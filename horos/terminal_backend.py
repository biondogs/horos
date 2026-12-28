"""The ``horos`` Hermes terminal backend (R2-04 B1): an agent profile whose terminal lives on one inventory machine.

A profile sets ``terminal.backend: horos`` and ``plugins.entries.horos.settings.terminal_machine: <machine>``.
Its ``terminal`` tool, the file tools (which run through ``execute()``), ``execute_code`` and background commands then
run on that machine through its ``horos-agentd``, over the gateway's pooled bridge, as ``exec.script`` with the command
in a Bash script (no ssh string). Every command passes the same checks as ``hw_exec``/``hw_script``: the
record's agent access (connected, live agent, not frozen, a level that lets agents write) and the machine's agent policy.
A terminal runs commands, so a machine whose level only observes refuses it as a whole.

The Hermes classes are imported lazily: the plugin also loads where Hermes is not importable (unit tests, the MCP
server), and only Hermes ever builds an environment.
"""

from __future__ import annotations

import base64
import contextvars
import os
import threading
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from hermes_sdk.terminal import ShellScript, TerminalEnvironment

from . import agent, agent_tools
from .agent import AgentError, RpcFailure
from .store import HorosError

NAME = "horos"
NOT_RUN_EXIT = 126  # the command never ran: refused by Horos or the bridge failed
TIMED_OUT_EXIT = 124
UNKNOWN_EXIT = 125  # it was started, and Horos lost sight of it
MAX_TIMEOUT_S = 86_400
HAND_OVER_S = 2  # a job can be killed, but its output stays on the machine for a while: quick commands leave none
_EVAL_PREFIX = 'eval "$(printf %s '
_EVAL_SUFFIX = ' | base64 -d)"'


class _Handle:
    """Hermes' ProcessHandle duck type for a call that runs on another thread (poll/kill/wait/stdout/returncode)."""

    def __init__(self, exec_fn):
        r, w = os.pipe()
        self._stdout = os.fdopen(r, "r", encoding="utf-8", errors="replace")
        self._w, self._done, self._rc = w, threading.Event(), None
        self._cancel = threading.Event()

        def work():
            try:
                out, self._rc = exec_fn(self._cancel)
                os.write(self._w, out.encode("utf-8", "replace"))
            except Exception as exc:  # noqa: BLE001 - surfaces as the command's output, never a crash
                self._rc = NOT_RUN_EXIT
                os.write(self._w, f"[Horos: {type(exc).__name__}: {exc}]".encode())
            finally:
                os.close(self._w)
                self._done.set()

        context = contextvars.copy_context()
        threading.Thread(target=context.run, args=(work,), name="horos-terminal", daemon=True).start()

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
        """Remember cancellation even while waiting for the daemon to return a handle."""
        self._cancel.set()


def refused_text(machine, exc):
    return (f"[Horos refused this command on {machine}: {exc}. Do not reach the machine another way; tell the "
            "operator.]")


def timed_out_text(machine, exc):
    return f"[{machine} ended this command at its time limit: {exc}]"


def lost_text(machine, exc):
    state = ("its helper no longer knows it, and a restart or upgrade of the helper ends what runs"
             if getattr(exc, "code", None) == "not_found" else "it may run on until its time limit")
    return (f"[Horos can no longer follow this command on {machine}: {exc}. It was started; {state}. Its output and exit code "
            "are unknown. Do not start it again or reach the machine another way; tell the operator.]")


def _session(machine):
    rec = agent_tools._allowed("terminal", {"machine": machine})
    return rec, agent_tools._pool().session(rec)


def _finish(session: agent.Session, handle: str, caller: dict, cancel: threading.Event) -> dict:
    """Only the worker touches the job. A completed spool includes the initial reply's output."""
    if not agent_tools.HANDLE_RE.fullmatch(handle):
        raise AgentError("the daemon answered with a handle of an unknown form")
    job = {"handle": handle}
    while True:
        if cancel.wait(0.1):
            session.call("proc.kill", {**job, "signal": "SIGKILL"}, caller=caller)
            cancel.clear()
        result = session.call("proc.poll", job, caller=caller).result
        if not result["running"]:
            break
    if result.get("timed_out"):
        seconds = result["duration_ms"] / 1000
        raise RpcFailure("timeout", f"killed the process group after {seconds:.1f}s")
    for stream in ("stdout", "stderr"):
        if result.get(stream + "_bytes") == 0:
            continue
        # One read per stream: proc.read applies the same max_output_bytes as exec.script.
        reply = session.call("proc.read", {**job, "stream": stream}, caller=caller)
        data = reply.streams[reply.result["data"]]
        result[stream] = data.decode("utf-8", "replace")
        if len(data) < reply.result["size"]:
            result["truncated"] = True
    return result


class FileFetchError(RuntimeError):
    """A machine refusal or a file too large for delivery."""


class _Environment:
    def __init__(self, inner: TerminalEnvironment, machine: str, task: str):
        object.__setattr__(self, "_inner", inner)
        object.__setattr__(self, "machine", machine)
        object.__setattr__(self, "_task", task)

    def __getattr__(self, name):
        return getattr(self._inner, name)

    def __setattr__(self, name, value):
        setattr(self._inner, name, value)

    def execute(self, command: str, cwd: str = "", **kw):
        # Hermes decides whether to prepend its sudo password *before* ScriptBackend.prepare.
        try:
            encoded = base64.b64encode(command.encode()).decode("ascii")
        except UnicodeEncodeError:
            return {"output": refused_text(self.machine, "the command is not valid text"), "returncode": NOT_RUN_EXIT}
        return self._inner.execute(f"{_EVAL_PREFIX}{encoded}{_EVAL_SUFFIX}", cwd, **kw)

    def fetch_file(self, remote_path: str, local_dest: str | Path, *, max_bytes: int) -> None:
        """Keep machine path policy and the delivery limit, never a shell fallback."""
        try:
            _rec, session = _session(self.machine)
            reply = session.call("fs.read", {"path": remote_path, "length": max_bytes + 1},
                                 caller=agent.caller("agent", agent.hermes_profile(), self._task, "fetch_file"))
        except (AgentError, HorosError) as exc:
            raise FileFetchError(f"could not read {remote_path!r} on {self.machine}: {exc}") from exc
        data = reply.streams.get(reply.result.get("stream"), b"")
        if len(data) > max_bytes:
            raise FileFetchError(f"{remote_path!r} exceeds the {max_bytes // (1024 * 1024)} MB delivery limit")
        Path(local_dest).write_bytes(data)


def provider(machine_of):
    """The terminal environment provider for one profile. ``machine_of()`` names the bound machine (empty = not usable);
    it is read on every call, so hw bind / unbind reach a running gateway without a restart (R2-04 P1)."""
    from hermes_sdk.terminal import ScriptBackend, TerminalEnvironmentProvider

    class Backend(ScriptBackend):
        def __init__(self, machine: str, task: str):
            self.machine, self.task = machine, task

        def prepare(self, command: str, cwd: str) -> str:
            # Sudo processing is over. Let Hermes' own eval capture PIPESTATUS and
            # keep the base64 expansion out of the size-limited exec.script frame.
            if command.startswith(_EVAL_PREFIX) and command.endswith(_EVAL_SUFFIX):
                encoded = command[len(_EVAL_PREFIX):-len(_EVAL_SUFFIX)]
                return base64.b64decode(encoded, validate=True).decode()
            return command

        def start(self, request: ShellScript) -> _Handle:
            def run(cancel: threading.Event) -> tuple[str, int]:
                try:
                    _rec, session = _session(self.machine)
                    caller = agent.caller("agent", agent.hermes_profile(), self.task, "terminal")
                    params = {"body": "exec 2>&1\n" + request.script,
                              "interpreter": ["bash", "-l"] if request.login else ["bash"],
                              "timeout_s": max(1, min(int(request.timeout), MAX_TIMEOUT_S))}
                    if request.stdin is not None:
                        params["stdin"] = request.stdin
                    if "exec.background" in session.hello.get("caps", ()):
                        params["background_after_s"] = HAND_OVER_S
                    try:
                        r = session.call("exec.script", params, caller=caller).result
                    except RpcFailure as exc:
                        if exc.code != "timeout":
                            raise
                        return timed_out_text(self.machine, exc), TIMED_OUT_EXIT
                    except (agent.FrameError, OSError) as exc:  # it was sent
                        return lost_text(self.machine, exc), UNKNOWN_EXIT
                    if r.get("running"):
                        try:
                            r = _finish(session, r["handle"], caller, cancel)
                        except Exception as exc:  # noqa: BLE001 - whatever it is, the command was started
                            if getattr(exc, "code", None) == "timeout":
                                return timed_out_text(self.machine, exc), TIMED_OUT_EXIT
                            return lost_text(self.machine, exc), UNKNOWN_EXIT
                except (AgentError, HorosError) as exc:
                    return refused_text(self.machine, exc), NOT_RUN_EXIT
                out = (r.get("stdout") or "") + (r.get("stderr") or "")
                if r.get("truncated"):
                    out += "\n[Horos: output truncated by the machine's agent policy (limits.max_output_bytes)]"
                code = r.get("exit_code")
                return out, int(code) if isinstance(code, int) else 128 + int(bool(r.get("signal")))

            return _Handle(run)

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
            if cwd in (None, "", "~"):
                _rec, session = _session(machine)
                cwd = session.hello.get("home") or "/"
            inner = Backend(machine, task_id).open(cwd=cwd, timeout=timeout, scratch="/tmp")
            return _Environment(inner, machine, task_id)

    return HorosProvider()
