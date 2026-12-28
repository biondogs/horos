"""R2-01 M5 tests: the hw_proc_* and hw_pty_* agent tools against the in-process fake daemon (tests/fake_agentd).

Covers each tool's method mapping and params (8.3), refusal without access, policy denial per group (proc, pty),
and the structured results the tools return. No fixed sleeps: everything is synchronous over the socketpair.
"""

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from horos import agent, agent_tools  # noqa: E402
from horos.agent_policy import preset_policy  # noqa: E402
from horos.store import Inventory  # noqa: E402
from tests.fake_agentd import FakeDaemon  # noqa: E402

SHA = "ab" * 32
BIN = "/home/u/.horos/agentd/0.1.0-9f2c1a7e/horos-agentd"
ALIAS = "m1-ssh"


class Rig:
    def __init__(self):
        self.daemons = []

    def spawn(self, argv):
        daemon = FakeDaemon(SHA)
        daemon.start()
        self.daemons.append(daemon)
        return agent.Connection(*daemon.client_files())

    def env(self):
        return agent.BridgeEnv("/dev/null", frozenset({ALIAS}), self.spawn)

    def methods(self, i=-1):
        return [r["method"] for r in self.daemons[i].requests]

    def last(self, i=-1):
        return self.daemons[i].requests[-1]


def agent_block(level="dev", **over):
    return {"state": "installed", "version": "0.1.0", "sha256": SHA, "target": "x86_64-unknown-linux-musl",
            "bin": BIN, "unit": "user", "run_as": "u", "installed_at": "2026-12-20T17:00:00Z",
            "policy": preset_policy(level), **over}


class M5ToolsCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.inv = Inventory(Path(tmp.name) / "inventory.yaml")
        self.rig = Rig()
        agent_tools.configure(inventory=self.inv, env=self.rig.env())
        self.addCleanup(agent_tools.configure)
        self.call = lambda name, args: json.loads(agent_tools.HANDLERS[name](args))

    def make(self, name="m1", type="dev", lock=None, contact="connected"):
        self.inv.add(name, "b", "ssh", type, console={"kinds": ["ssh"], "ssh_alias": ALIAS})
        self.inv.set_agent(name, agent_block(type or "production"))
        if contact:
            self.inv.set_contact(name, contact, operator=True)
        return self.inv.set_lock(name, lock) if lock else self.inv.get(name)

    # mapping: each tool sends its 8.3 method with the spec's param names -----------------
    def test_proc_tools_map_to_proc_methods(self):
        self.make("m1")
        out = self.call("hw_proc_start", {"machine": "m1", "argv": ["sleep", "30"], "cwd": "/tmp",
                                          "env": {"K": "v"}, "name": "job"})
        self.assertEqual(self.rig.last()["method"], "proc.spawn")
        self.assertEqual(self.rig.last()["params"], {"argv": ["sleep", "30"], "cwd": "/tmp",
                                                     "env": {"K": "v"}, "name": "job"})
        self.assertEqual(out, {"handle": "proc-1", "pid": 4242})
        out = self.call("hw_proc_start", {"machine": "m1", "script": {"body": "echo hi", "interpreter": ["sh"]}})
        self.assertEqual(self.rig.last()["params"], {"script": {"body": "echo hi", "interpreter": ["sh"]}})
        self.assertEqual(self.call("hw_proc_poll", {"machine": "m1", "handle": "proc-1"}),
                         {"handle": "proc-1", "name": "job", "pid": 4242, "running": True, "exit_code": None,
                          "signal": None, "started_at": "2026-12-20T17:00:00Z", "ended_at": None,
                          "duration_ms": 0, "stdout_bytes": 0, "stderr_bytes": 0})
        self.assertEqual(self.rig.last()["params"], {"handle": "proc-1"})
        out = self.call("hw_proc_read", {"machine": "m1", "handle": "proc-1", "stream": "stderr", "offset": 3})
        self.assertEqual(self.rig.last()["params"], {"handle": "proc-1", "stream": "stderr", "offset": 3})
        self.assertEqual(out["text"], "proc-1:stderr\n")
        self.assertEqual(self.call("hw_proc_read", {"machine": "m1", "handle": "proc-1"}),
                         {"handle": "proc-1", "stream": "stdout", "offset": 0, "length": 14,
                          "next_offset": 14, "size": 14, "running": True, "eof": False,
                          "text": "proc-1:stdout\n"})
        self.assertEqual(self.call("hw_proc_kill", {"machine": "m1", "handle": "proc-1"}),
                         {"handle": "proc-1", "signal": "SIGTERM", "sent": True, "running": False})
        self.assertEqual(self.rig.last()["method"], "proc.kill")
        self.assertEqual(self.call("hw_proc_poll", {"machine": "m1", "handle": "proc-1"})["running"], False)

    def test_pty_tools_map_to_pty_methods(self):
        self.make("m1")
        out = self.call("hw_pty_open", {"machine": "m1", "argv": ["tmux"], "cols": 120, "rows": 40,
                                        "name": "term", "shell_integration": False})
        self.assertEqual(self.rig.last()["method"], "pty.open")
        self.assertEqual(self.rig.last()["params"], {"argv": ["tmux"], "cols": 120, "rows": 40,
                                                     "name": "term", "shell_integration": False})
        self.assertEqual(out, {"sid": "pty-1", "pid": 4343, "shell_integration": "none"})
        out = self.call("hw_pty_run", {"machine": "m1", "sid": "pty-1", "command": "true", "timeout_s": 5})
        self.assertEqual(self.rig.last()["params"], {"sid": "pty-1", "command": "true", "timeout_s": 5})
        self.assertEqual(out, {"sid": "pty-1", "output": "true\n", "exit_code": 0, "done": True, "truncated": False})
        out = self.call("hw_pty_send", {"machine": "m1", "sid": "pty-1", "data": "ls\r"})
        self.assertEqual(self.rig.last()["method"], "pty.write")
        self.assertEqual(self.rig.last()["params"], {"sid": "pty-1", "data": "ls\r"})
        self.assertEqual(out["written"], 3)
        out = self.call("hw_pty_screen", {"machine": "m1", "sid": "pty-1"})
        self.assertEqual(self.rig.last()["method"], "pty.snapshot")
        self.assertEqual(self.rig.last()["params"], {"sid": "pty-1"})
        self.assertEqual(out["rows"], [])
        self.assertEqual(self.call("hw_pty_close", {"machine": "m1", "sid": "pty-1"}),
                         {"sid": "pty-1", "closed": True, "exit_code": None})
        self.assertEqual(self.rig.last()["method"], "pty.close")

    def test_optional_params_are_omitted(self):
        self.make("m1")
        self.call("hw_pty_open", {"machine": "m1"})
        self.assertEqual(self.rig.last()["params"], {})  # daemon defaults: login shell, 200x50, integration on
        self.call("hw_pty_run", {"machine": "m1", "sid": "pty-1", "command": "false"})
        self.assertEqual(self.rig.last()["params"], {"sid": "pty-1", "command": "false"})

    def test_required_args(self):
        self.make("m1")
        self.assertIn("error", self.call("hw_proc_start", {"machine": "m1"}))
        self.assertIn("error", self.call("hw_pty_send", {"machine": "m1", "sid": "pty-1"}))

    # refusal without access --------------------------------------------------------------
    def test_every_m5_tool_refuses_without_access_and_never_raises(self):
        self.make("off", contact=None)
        self.make("froz", lock="frozen")
        self.make("rest", type="restricted")
        args = {"machine": "off", "argv": ["ls"], "handle": "proc-1", "sid": "pty-1", "data": "x",
                "command": "true"}
        for name in ("hw_proc_start", "hw_proc_poll", "hw_proc_read", "hw_proc_kill",
                     "hw_pty_open", "hw_pty_run", "hw_pty_send", "hw_pty_screen", "hw_pty_close"):
            self.assertIn("no agent access", self.call(name, args)["error"], name)
            args = {**args, "machine": "froz"}
            self.assertIn("frozen", self.call(name, args)["error"], name)
            args = {**args, "machine": "rest"}  # restricted: agent_actions none
            self.assertIn("no agent access", self.call(name, args)["error"], name)

    # policy denial per group --------------------------------------------------------------
    def test_proc_group_denied_on_observe(self):
        self.make("obs")
        self.inv.set_agent("obs", {"policy": preset_policy("production")})  # observe: proc off
        out = self.call("hw_proc_start", {"machine": "obs", "argv": ["sleep", "1"]})
        self.assertEqual(out["rule"], "groups.proc")
        self.assertEqual(self.rig.methods(), ["sys.hello", "sys.set_policy"], "a denied call is never sent")

    def test_pty_group_denied_on_observe(self):
        self.make("obs")
        self.inv.set_agent("obs", {"policy": preset_policy("production")})  # observe: pty off
        out = self.call("hw_pty_open", {"machine": "obs"})
        self.assertEqual(out["rule"], "groups.pty")
        self.assertEqual(self.rig.methods(), ["sys.hello", "sys.set_policy"])

    def test_full_preset_allows_both_groups(self):
        self.make("dev", type="dev")  # full: proc and pty on
        self.assertEqual(self.call("hw_proc_start", {"machine": "dev", "argv": ["sleep", "1"]}),
                         {"handle": "proc-1", "pid": 4242})
        self.assertEqual(self.call("hw_pty_open", {"machine": "dev"}),
                         {"sid": "pty-1", "pid": 4343, "shell_integration": "bash"})

    # structured results ------------------------------------------------------------------
    def test_daemon_errors_surface_with_code(self):
        self.make("m1")
        out = self.call("hw_proc_poll", {"machine": "m1", "handle": "nope"})
        self.assertEqual((out["code"], out["error"].split(":")[0]), ("not_found", "not_found"))
        out = self.call("hw_pty_close", {"machine": "m1", "sid": "nope"})
        self.assertEqual(out["code"], "not_found")


if __name__ == "__main__":
    unittest.main()
