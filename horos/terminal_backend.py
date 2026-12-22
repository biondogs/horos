"""The ``horos`` Hermes terminal backend (R2-04 B1): an agent profile whose terminal lives on one inventory machine.

A profile sets ``terminal.backend: horos`` and ``plugins.entries.horos.settings.terminal_machine: <machine>``.
Its ``terminal`` tool, the file tools (which run through ``execute()``), ``execute_code`` and background commands then
run on that machine through its ``horos-agentd``, over the gateway's pooled bridge, as ``exec.script`` with the command
as the script body (no ssh string, no quoting). Every command passes the same checks as ``hw_exec``/``hw_script``: the
record's agent access (connected, live agent, not frozen, level allows agent actions) and the machine's agent policy.

The Hermes classes are imported lazily: the plugin also loads where Hermes is not importable (unit tests, the MCP
server), and only Hermes ever builds an environment.
"""

from __future__ import annotations

import os
import threading

from . import agent, agent_tools
from .agent import AgentError, AgentRefused, RpcFailure
from .store import HorosError

NAME = "horos"
NOT_RUN_EXIT = 126  # the command never ran: refused by Horos or the bridge failed
MAX_TIMEOUT_S = 86_400


class _Handle:
    """Hermes' ProcessHandle duck type for a call that runs on another thread (poll/kill/wait/stdout/returncode)."""

    def __init__(self, exec_fn):
        r, w = os.pipe()
        self._stdout = os.fdopen(r, "r", encoding="utf-8", errors="replace")
        self._w, self._done, self._rc = w, threading.Event(), None

        def work():
            try:
                out, self._rc = exec_fn()
                os.write(self._w, out.encode("utf-8", "replace"))
            except Exception as exc:  # noqa: BLE001 - surfaces as the command's output, never a crash
                self._rc = NOT_RUN_EXIT
                os.write(self._w, f"[Horos: {type(exc).__name__}: {exc}]".encode())
            finally:
                os.close(self._w)
                self._done.set()

        threading.Thread(target=work, name="horos-terminal", daemon=True).start()

    @property
    def stdout(self):
        return self._stdout

    @property
    def returncode(self):
        return self._rc if self._done.is_set() else None

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        self._done.wait(timeout)
        return self._rc

    def kill(self):
        """The daemon enforces timeout_s on the process group; an in-flight exec.script cannot be cancelled early."""


def refused_text(machine, exc):
    return (f"[Horos refused this command on {machine}: {exc}. Do not reach the machine another way; tell the "
            "operator.]")


def _session(machine):
    rec = agent_tools._entity({"machine": machine})
    return rec, agent_tools._pool().session(rec)


def environment_class():
    """The BaseEnvironment subclass, built on first use so importing this module never imports Hermes."""
    from tools.environments.base import BaseEnvironment

    class HorosEnvironment(BaseEnvironment):
        _stdin_mode = "payload"
        is_local = False
        uses_host_filesystem = False

        def __init__(self, machine, cwd, timeout):
            self.machine = machine
            if cwd in (None, "", "~"):
                _rec, s = _session(machine)  # refuses here, before Hermes starts using the environment
                cwd = s.hello.get("home") or "/"
            super().__init__(cwd=cwd, timeout=timeout)
            self.init_session()

        def _run_bash(self, cmd_string, *, login=False, timeout=120, stdin_data=None):
            machine, task = self.machine, getattr(self, "_session_id", "")
            timeout_s = max(1, min(int(timeout or self.timeout), MAX_TIMEOUT_S))
            params = {"body": "exec 2>&1\n" + cmd_string, "interpreter": ["bash", "-l"] if login else ["bash"],
                      "timeout_s": timeout_s}
            if stdin_data is not None:
                params["stdin"] = stdin_data

            def exec_fn():
                try:
                    _rec, s = _session(machine)
                    reply = s.call("exec.script", params, caller=agent.caller("agent", agent.hermes_profile(), task,
                                                                                "terminal"))
                except (AgentRefused, RpcFailure, AgentError, HorosError) as exc:
                    return refused_text(machine, exc), NOT_RUN_EXIT
                r = reply.result
                out = (r.get("stdout") or "") + (r.get("stderr") or "")
                if r.get("truncated"):
                    out += "\n[Horos: output truncated by the machine's agent policy (limits.max_output_bytes)]"
                code = r.get("exit_code")
                return out, int(code) if isinstance(code, int) else 128 + int(bool(r.get("signal")))

            return _Handle(exec_fn)

        def _prepare_command(self, command):
            """Sent as written: this host's sudo password and cache belong to this host, never the machine."""
            return command, None

        def fetch_file(self, remote_path, local_dest, *, max_bytes):
            """fs.read through the agent (the same path policy as hw_read), bounded at max_bytes."""
            from pathlib import Path
            from tools.environments.base import FileFetchError

            try:
                _rec, s = _session(self.machine)
                reply = s.call("fs.read", {"path": remote_path, "length": max_bytes + 1},
                               caller=agent.caller("agent", agent.hermes_profile(), self._session_id, "fetch_file"))
            except (AgentRefused, RpcFailure, AgentError, HorosError) as exc:
                raise FileFetchError(f"could not read {remote_path!r} on {self.machine}: {exc}") from exc
            data = reply.streams.get(reply.result.get("stream"), b"")
            if len(data) > max_bytes:
                raise FileFetchError(f"{remote_path!r} exceeds the {max_bytes // (1024 * 1024)} MB delivery limit")
            Path(local_dest).write_bytes(data)

        def cleanup(self):
            """Nothing to stop here: the gateway pool owns the bridge and the daemon owns the processes."""

    return HorosEnvironment


def provider(machine_of):
    """The terminal environment provider for one profile. ``machine_of()`` names the bound machine (empty = not usable);
    it is read on every call, so hw bind / unbind reach a running gateway without a restart (R2-04 P1)."""
    from agent.terminal_env_provider import TerminalEnvironmentProvider

    class HorosProvider(TerminalEnvironmentProvider):
        name = NAME
        display_name = "Horos machine"
        is_remote = True
        is_container = True
        supports_streams = False

        @property
        def skip_container_guards(self):
            return False  # real hardware: Hermes' dangerous-command approval stays on

        @property
        def default_cwd(self):
            return "~"

        @property
        def description(self):
            return "Run commands on a Horos inventory machine through its agent daemon."

        @property
        def env_description(self):
            machine = machine_of()
            if not machine:
                return "a Horos machine (none bound)"
            text = f"the Horos machine {machine} (Linux, through its horos-agentd)"
            try:  # R2-04 T1: the machine's notes reach the agent that lives on it
                notes = agent_tools._inventory().get(machine).get("notes") or ""
            except Exception:  # noqa: BLE001 - a prompt hint never breaks the terminal
                notes = ""
            return text + (f". Operator notes: {notes[:300]}" if notes else "")

        def is_available(self):
            return bool(machine_of())

        def probe(self):
            machine = machine_of()
            if not machine:
                return ("needs_setup", "set plugins.entries.horos.settings.terminal_machine to a connected machine")
            return ("ready", f"bound to {machine}")

        def setup_instructions(self):
            return ["Set plugins.entries.horos.settings.terminal_machine to the inventory machine this agent lives on.",
                    "The machine must be connected (its agent installed) in Horos."]

        def create_environment(self, *, cwd, timeout, task_id="default", image=None, container_config=None, **kw):
            machine = machine_of()
            if not machine:
                raise ValueError("terminal.backend is horos but no machine is bound: set "
                                 "plugins.entries.horos.settings.terminal_machine")
            return environment_class()(machine, cwd, timeout)

    return HorosProvider()
