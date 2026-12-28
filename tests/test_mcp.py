"""MCP server (R2 item 4): stdio JSON-RPC against a real subprocess on a temp inventory. No network."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PARENT = str(Path(__file__).resolve().parents[1])
sys.path.insert(0, PARENT)

from horos import HANDLERS, mcp_server  # noqa: E402
from horos.store import LEVEL_DEFAULTS, Inventory  # noqa: E402


class McpServerTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "inventory.yaml"
        inv = Inventory(self.path)
        inv.add("vault-box", "rpi", "none", "restricted")
        inv.add("sandbox", "rpi", "none", "dev")
        self.proc = subprocess.Popen([sys.executable, "-m", "horos.mcp_server", "--inventory", str(self.path)],
                                     cwd=PARENT, env={**os.environ, "HERMES_HOME": tmp.name}, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.addCleanup(self._stop)
        self.transcript = []
        self._id = 0

    def _stop(self):
        self.proc.stdin.close()
        self.proc.wait(timeout=10)
        self.proc.stdout.close()

    def _send(self, method, params=None, notify=False):
        msg = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        if not notify:
            self._id += 1
            msg["id"] = self._id
        self.transcript.append(("->", msg))
        self.proc.stdin.write(json.dumps(msg) + "\n")
        self.proc.stdin.flush()
        if notify:
            return None
        resp = json.loads(self.proc.stdout.readline())
        self.transcript.append(("<-", resp))
        self.assertEqual(resp["id"], self._id)
        return resp["result"]

    def _call(self, name, args):
        return self._send("tools/call", {"name": name, "arguments": args})

    def test_exchange(self):
        init = self._send("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                         "clientInfo": {"name": "t", "version": "0"}})
        self.assertEqual(init["protocolVersion"], "2025-06-18")
        self._send("notifications/initialized", notify=True)

        tools = {t["name"]: t for t in self._send("tools/list")["tools"]}
        self.assertEqual(set(tools), {"hw_list", "hw_add", "hw_retire", "hw_type", "hw_board", "hw_lock", "hw_watch",
                                      "hw_contact", "hw_report", "hw_cred_list", "hw_cred_due", "hw_cred_plan",
                                      "hw_stats", "hw_exec", "hw_script", "hw_read",
                                      "hw_write", "hw_patch", "hw_ls", "hw_search", "hw_proc_start", "hw_proc_poll",
                                      "hw_proc_read", "hw_proc_kill", "hw_oob_boot", "hw_oob_keys", "hw_oob_log", "hw_oob_power", "hw_oob_screen", "hw_oob_sensors",
                                  "hw_oob_serial", "hw_oob_status", "hw_pty_open", "hw_pty_run", "hw_pty_send",
                                      "hw_pty_screen", "hw_pty_close"})
        for t in tools.values():
            self.assertEqual(t["inputSchema"]["type"], "object")
            self.assertNotIn("agent_ssh", t["inputSchema"]["properties"])  # only the operator sets it

        before = self.path.read_bytes()
        refused = self._call("hw_lock", {"machine": "vault-box", "lock": "frozen"})
        self.assertTrue(refused["isError"])
        self.assertIn("restricted", refused["content"][0]["text"])
        self.assertEqual(self.path.read_bytes(), before)

        listed = self._call("hw_list", {})
        self.assertFalse(listed["isError"])
        self.assertEqual({m["machine"] for m in json.loads(listed["content"][0]["text"])["machines"]},
                         {"vault-box", "sandbox"})

        allowed = self._call("hw_lock", {"machine": "sandbox", "lock": "frozen"})
        self.assertFalse(allowed["isError"])
        self.assertEqual(Inventory(self.path).get("sandbox")["lock"], "frozen")
        self.assertNotEqual(self.path.read_bytes(), before)

        print("\n".join(f"{d} {json.dumps(m)}" for d, m in self.transcript))

    def test_observe_level_and_untagged_add_refused(self):
        self._send("initialize", {})
        Inventory(self.path).add("prod-box", "x86", "none", "production")
        before = self.path.read_bytes()
        out = self._call("hw_watch", {"machine": "prod-box", "state": "off"})
        self.assertTrue(out["isError"])
        self.assertIn("production", out["content"][0]["text"])
        out = self._call("hw_add", {"machine": "newbox", "board": "x86", "access": "none"})
        self.assertTrue(out["isError"])
        self.assertEqual(self.path.read_bytes(), before)

    def test_the_guard_lets_writes_through_only_where_the_level_proposes(self):
        inv = Inventory(self.path)
        for level in LEVEL_DEFAULTS:
            inv.add(f"lvl-{level}", "rpi", "none", level)
            for name in sorted(set(HANDLERS) - {"hw_add"}):
                with self.subTest(level=level, tool=name):
                    refusal = mcp_server.guard(name, {"machine": f"lvl-{level}"}, inv)
                    allowed = name in mcp_server.READ_TOOLS or level in ("test", "dev", "prototype")
                    self.assertEqual(refusal is None, allowed, refusal)
                    self.assertTrue(allowed or refusal.startswith(f"refused: {name} is a write"), refusal)

    def test_an_operator_only_change_is_refused_at_a_level_that_allows_writes(self):
        self._send("initialize", {})
        out = self._call("hw_contact", {"machine": "sandbox", "contact": "watched"})
        self.assertTrue(out["isError"])
        self.assertIn("hermes hw contact sandbox watched", out["content"][0]["text"])
        self.assertEqual(Inventory(self.path).get("sandbox")["contact"], "never")

    def test_unknown_method_is_jsonrpc_error(self):
        self.proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 9, "method": "nope"}) + "\n")
        self.proc.stdin.flush()
        self.assertEqual(json.loads(self.proc.stdout.readline())["error"]["code"], -32601)


if __name__ == "__main__":
    unittest.main()
