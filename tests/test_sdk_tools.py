"""The hermes_sdk declarations of the 37 hw_* tools: names, required inputs, what a handler gets and what comes back."""

import json
import queue
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from hermes_sdk.testing import FakeServices, TestHost  # noqa: E402
from hermes_sdk.tools import ArgumentError  # noqa: E402

import horos  # noqa: E402
from horos import agent, agent_tools, job_watch, mcp_server, sdk_tools  # noqa: E402
from horos.store import Inventory  # noqa: E402
from tests.test_agent_tools_m5 import ALIAS, SHA, Rig, agent_block  # noqa: E402
from tests.test_long_calls import LongDaemon  # noqa: E402

REQUIRED = {
    "hw_list": [], "hw_add": ["machine", "board", "access"], "hw_retire": ["machine"], "hw_type": ["machine", "type"],
    "hw_board": ["machine", "board"], "hw_lock": ["machine", "lock"], "hw_watch": ["machine", "state"],
    "hw_contact": ["machine", "contact"], "hw_report": [],
    "hw_stats": ["machine"], "hw_exec": ["machine", "argv"], "hw_script": ["machine"], "hw_read": ["machine", "path"],
    "hw_write": ["machine", "path"], "hw_patch": ["machine", "path", "edits"], "hw_ls": ["machine", "path"],
    "hw_search": ["machine", "path", "regex"],
    "hw_proc_start": ["machine"], "hw_proc_poll": ["machine", "handle"], "hw_proc_read": ["machine", "handle"],
    "hw_proc_kill": ["machine", "handle"],
    "hw_pty_open": ["machine"], "hw_pty_run": ["machine", "sid", "command"], "hw_pty_send": ["machine", "sid", "data"],
    "hw_pty_screen": ["machine", "sid"], "hw_pty_close": ["machine", "sid"],
    "hw_oob_status": ["machine"], "hw_oob_sensors": ["machine"], "hw_oob_log": ["machine"], "hw_oob_screen": ["machine"],
    "hw_oob_power": ["machine", "action"], "hw_oob_boot": ["machine", "device"], "hw_oob_keys": ["machine"],
    "hw_oob_serial": ["machine"],
    "hw_cred_list": [], "hw_cred_due": [], "hw_cred_plan": ["machine", "id"],
}


class SdkTools(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.inv = Inventory(Path(tmp.name) / "inventory.yaml")
        self.inv.add("box-a", "b", "ssh", "dev", console={"kinds": ["ssh"], "ssh_alias": ALIAS})
        self.inv.set_agent("box-a", agent_block("dev"))
        self.inv.set_contact("box-a", "connected", operator=True)
        self.inv.cred_add("box-a", {"id": "login-key", "kind": "ssh-key", "vault_ref": "horos/login-key",
                                    "login_user": "u", "created": "2026-01-01", "rotation": {"interval_days": 180}})
        self.addCleanup(horos._state["cfg"].__setitem__, "inventory_path", horos._state["cfg"]["inventory_path"])
        horos._state["cfg"]["inventory_path"] = str(self.inv.path)
        self.rig = Rig()
        agent_tools.configure(inventory=self.inv, env=self.rig.env())
        self.addCleanup(agent_tools.configure)
        self.host = self.serve("s1")

    def serve(self, session_id):
        host = TestHost(sdk_tools.group, services=FakeServices(session_id=session_id))
        self.addCleanup(host.dispose)
        return host

    def call(self, tool, /, **args):
        text = self.host.call_tool(tool, args)
        self.assertIsInstance(text, str)  # Hermes passes a string on as it is
        return json.loads(text)

    def test_names_and_required_inputs(self):
        declared = {tool.name: tool.schema["parameters"] for tool in self.host.plugin.tools}
        self.assertEqual({name: schema["required"] for name, schema in declared.items()}, REQUIRED)
        self.assertEqual(set(declared), set(horos.HANDLERS))
        self.assertEqual({tool.toolset for tool in self.host.plugin.tools}, {"horos"})
        self.assertEqual({t["name"]: t["inputSchema"] for t in mcp_server._tools()}, declared)

    def test_inputs_are_published_as_plain_types(self):
        for name, schema in horos.SCHEMAS.items():
            self.assertIs(schema["additionalProperties"], False, name)
            for key, prop in schema["properties"].items():
                self.assertEqual(set(prop), {"type", "description"}, f"{name}.{key}")

    def test_inventory_tools(self):
        self.assertEqual(self.call("hw_add", machine="box-b", board="b", access="none")["contact"], "never")
        self.assertEqual([m["machine"] for m in self.call("hw_list", board="b")["machines"]], ["box-a", "box-b"])
        self.assertEqual(self.call("hw_type", machine="nope", type="dev"), {"error": "unknown machine 'nope'"})

    def test_credential_tools(self):
        self.assertEqual([c["id"] for c in self.call("hw_cred_list", machine="box-a")["credentials"]], ["login-key"])

    def test_machine_tools_send_only_what_was_given_and_name_the_session(self):
        self.call("hw_exec", machine="box-a", argv=["ls", "-l"], timeout_s=5, cwd=None)
        sent = self.rig.last()
        self.assertEqual((sent["method"], sent["params"]), ("exec.run", {"argv": ["ls", "-l"], "timeout_s": 5}))
        self.assertIs(type(sent["params"]["timeout_s"]), int)  # the daemon takes whole numbers only
        self.assertEqual((sent["ctx"]["caller"]["session"], sent["ctx"]["caller"]["tool"]), ("s1", "hw_exec"))

    def test_without_a_session_the_task_is_named(self):
        self.serve("").call_tool("hw_stats", {"machine": "box-a"}, task_id="t1")
        self.assertEqual(self.rig.last()["ctx"]["caller"]["session"], "t1")

    def test_a_long_command_is_watched_for_the_session_of_the_call(self):
        ended = type("Ended", (LongDaemon,), {"polled": queue.Queue(), "job": {"running": False, "exit_code": 0}})

        def spawn(argv):
            daemon = ended(SHA)
            daemon.start()
            return agent.Connection(*daemon.client_files())
        with mock.patch.object(job_watch, "POLL_S", 3600):  # the watch itself never gets to ask
            agent_tools.configure(env=agent.BridgeEnv("/dev/null", frozenset({ALIAS}), spawn))
        self.assertIn("One message", self.call("hw_exec", machine="box-a", argv=["make"])["note"])
        jobs = agent_tools._state["watch"]._jobs
        self.assertEqual(jobs["box-a", "exec-1", horos.host.profile_home()].session.session_id, "s1")
        self.assertIsNone(job_watch.current_session.get())
        self.call("hw_proc_poll", machine="box-a", handle="exec-1")  # this session has now seen the end
        self.assertEqual(jobs, {})

    def test_job_and_terminal_tools(self):
        out = self.call("hw_proc_start", machine="box-a", argv=["sleep", "30"], name="job")
        self.assertEqual(out["handle"], "proc-1")
        self.assertEqual(self.rig.last()["params"], {"argv": ["sleep", "30"], "name": "job"})
        self.call("hw_pty_open", machine="box-a", cols=80)
        self.assertEqual((self.rig.last()["method"], self.rig.last()["params"]), ("pty.open", {"cols": 80}))

    def test_the_result_is_the_text_of_the_handler(self):
        for name, args in (("hw_list", {}), ("hw_report", {}), ("hw_report", {"format": None}),
                           ("hw_exec", {"machine": "box-a", "argv": []}), ("hw_ls", {"machine": "nope", "path": "/"})):
            with self.subTest(name, args=args):
                self.assertEqual(self.host.call_tool(name, args), horos.HANDLERS[name](args))

    def test_a_number_boolean_or_object_sent_as_text_is_read_as_one(self):
        self.call("hw_exec", machine="box-a", argv=["ls"], timeout_s="5", env='{"A": "1"}')
        self.assertEqual({k: self.rig.last()["params"][k] for k in ("timeout_s", "env")}, {"timeout_s": 5, "env": {"A": "1"}})
        self.call("hw_write", machine="box-a", path="/x", content="5", create_dirs="True")
        self.assertIs(self.rig.last()["params"]["create_dirs"], True)

    def test_refused_inputs_reach_no_machine(self):
        for bad in ({}, {"argv": None}, {"argv": ["ls"], "bogus": 1}, {"argv": ["ls"], "timeout_s": "soon"},
                    {"argv": ["ls"], "timeout_s": "true"}, {"argv": ["ls"], "env": "[]"}):
            with self.subTest(bad), self.assertRaises(ArgumentError):
                self.host.call_tool("hw_exec", {"machine": "box-a", **bad})
        self.assertEqual(self.rig.daemons, [])


if __name__ == "__main__":
    unittest.main()
