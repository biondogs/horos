"""R2-01 M4 tests RA33-RA42: the hw_* agent tools against an in-process fake daemon (same framing as proto.rs).

EchoDaemon collects data streams and echoes every request back (method + params + received stream bytes), so a tool
call can be checked for its method, its params and a byte-identical round-trip. One test also pins that
plugin.yaml's provides_tools is exactly the set register() registers.
"""

import base64
import json
import socket
import struct
import sys
import tempfile
import threading
import unittest
import unittest.mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import horos  # noqa: E402
from horos import agent, agent_tools  # noqa: E402
from horos.agent_policy import READ_TOOLS, preset_named, preset_policy  # noqa: E402
from horos.store import Inventory  # noqa: E402

SHA = "ab" * 32
BIN = "/home/u/.horos/agentd/0.1.0-9f2c1a7e/horos-agentd"
ALIAS = "m1-ssh"
PLUGIN_YAML = Path(__file__).resolve().parents[1] / "horos" / "plugin.yaml"


def pack(kind, stream, payload=b""):
    return struct.pack(">IBI", len(payload) + 5, kind, stream) + payload


class EchoDaemon(threading.Thread):
    """Answers the handshake, echoes every other request as {method, params, streams?}, and serves fs.read bytes."""

    def __init__(self, sha=SHA, home="/home/u", fail=None, read_bytes=b"file-bytes\n"):
        super().__init__(daemon=True)
        self.sha, self.home, self.fail, self.read_bytes = sha, home, fail, read_bytes
        self.requests, self.policy = [], None
        self.client_sock, self.sock = socket.socketpair()

    def client_files(self):
        return self.client_sock.makefile("rb"), self.client_sock.makefile("wb"), self.client_sock.close

    def run(self):
        r, w = self.sock.makefile("rb"), self.sock.makefile("wb")
        streams = {}
        while len(head := r.read(4)) == 4:
            body = r.read(struct.unpack(">I", head)[0])
            kind, stream = body[0], struct.unpack(">I", body[1:5])[0]
            if kind == 1:
                streams.setdefault(stream, bytearray()).extend(body[5:])
                continue
            if kind == 2:
                continue
            req = json.loads(body[5:])
            self.requests.append(req)
            method = req["method"]
            if self.fail and self.fail[0] == method:
                _m, code, message, rule = self.fail
                reply = {"id": req["id"], "error": {"code": code, "message": message, "data": {"rule": rule}}}
            elif method == "sys.hello":
                reply = {"id": req["id"], "result": {"protocol": 1, "build": "fake", "sha256": self.sha,
                                                     "host": "h", "user": "u", "uid": 1000, "home": self.home,
                                                     "caps": [], "policy_sha256": None}}
            elif method == "sys.set_policy":
                self.policy = req["params"]["policy"]
                import hashlib

                digest = hashlib.sha256(json.dumps(self.policy, sort_keys=True,
                                                   separators=(",", ":")).encode()).hexdigest()
                reply = {"id": req["id"], "result": {"sha256": digest}}
            elif method == "fs.read":
                data, streams = self.read_bytes, {}
                reply = {"id": req["id"], "result": {"stream": 7, "size": len(data), "sha256": "x" * 64,
                                                     "mode": 420, "mtime": 0, "is_text": True}}
                w.write(pack(1, 7, data) + pack(2, 7) + pack(0, 0, json.dumps(reply).encode()))
                w.flush()
                continue
            else:
                result = {"method": method, "params": req["params"]}
                if streams:
                    result["streams"] = {str(s): base64.b64encode(bytes(b)).decode() for s, b in streams.items()}
                    streams = {}
                reply = {"id": req["id"], "result": result}
            w.write(pack(0, 0, json.dumps(reply).encode()))
            w.flush()
        self.sock.close()


class Rig:
    def __init__(self, **daemon_kw):
        self.daemon_kw, self.daemons = daemon_kw, []

    def spawn(self, argv):
        daemon = EchoDaemon(**self.daemon_kw)
        daemon.start()
        self.daemons.append(daemon)
        return agent.Connection(*daemon.client_files())

    def env(self):
        return agent.BridgeEnv("/dev/null", frozenset({ALIAS}), self.spawn)

    def methods(self, i=0):
        return [r["method"] for r in self.daemons[i].requests]


def agent_block(level="dev", **over):
    return {"state": "installed", "version": "0.1.0", "sha256": SHA, "target": "x86_64-unknown-linux-musl",
            "bin": BIN, "unit": "user", "run_as": "u", "installed_at": "2026-12-20T17:00:00Z",
            "policy": preset_policy(level), **over}


class ToolsCase(unittest.TestCase):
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

    # RA33 ------------------------------------------------------------------
    def test_failed_resolution_tells_the_operator_to_check_the_config(self):
        self.make()
        env = agent.BridgeEnv(str(self.inv.path.parent / "missing"), frozenset({ALIAS}), self.rig.spawn)
        agent_tools.configure(inventory=self.inv, env=env)
        message = self.call("hw_stats", {"machine": "m1"})["error"]
        self.assertIn("ssh could not resolve", message)
        self.assertIn("check", message)
        self.assertIn("config", message)
        self.assertEqual(self.rig.daemons, [])

    def test_ra33_hw_stats(self):
        self.assertIn("error", self.call("hw_stats", {"machine": "m1"}))  # no access: unknown machine
        self.make("m1")
        out = self.call("hw_stats", {"machine": "m1"})
        self.assertEqual(self.rig.methods(), ["sys.hello", "sys.set_policy", "stats.current"])
        self.assertEqual(out["sample"]["method"], "stats.current")
        out = self.call("hw_stats", {"machine": "m1", "since": "2026-12-20T00:00:00Z"})
        self.assertEqual(self.rig.methods()[-1], "stats.since")
        self.assertEqual(self.rig.daemons[-1].requests[-1]["params"], {"ts": "2026-12-20T00:00:00Z"})
        self.assertIn("samples", out)

    # RA34 ------------------------------------------------------------------
    def test_a_command_whose_answer_is_lost_is_not_called_failed(self):
        for lost in (agent.FrameError("connection closed before the reply"), BrokenPipeError("broken pipe")):
            with unittest.mock.patch.object(agent_tools, "_run", side_effect=lost):
                said = json.loads(agent_tools.hw_exec({"machine": "m1", "argv": ["true"]}))["error"]
            self.assertIn("may have run", said)

    def test_a_command_too_large_to_send_is_not_called_started(self):
        self.make("m1")
        said = self.call("hw_script", {"machine": "m1", "body": "#" * (agent.MAX_PAYLOAD + 1)})["error"]
        self.assertIn("nothing was sent", said)
        self.assertNotIn("may have run", said)

    def test_a_home_folder_nobody_expanded_is_pointed_out(self):
        self.make("m1")
        for tool in ("hw_exec", "hw_proc_start"):
            note = self.call(tool, {"machine": "m1", "argv": ["rm", "-f", "~/x"]})["note"]
            self.assertIn("~/x: no shell ran", note)
            for argv in (["rm", "/home/u/x"], ["sh", "-c", "rm ~/x"], ["grep", "a~/b", "f"]):
                self.assertNotIn("note", self.call(tool, {"machine": "m1", "argv": argv}), argv)
        with unittest.mock.patch.object(agent_tools, "_run_command", return_value={"running": True, "note": "Still running."}):
            self.assertRegex(self.call("hw_exec", {"machine": "m1", "argv": ["ls", "~"]})["note"], "^Still running. ~: no shell ran")

    def test_ra34_hw_exec(self):
        self.make("m1")
        out = self.call("hw_exec", {"machine": "m1", "argv": ["ls", "-la", "a b"], "cwd": "/tmp",
                                    "env": {"K": "v"}, "stdin": "x", "timeout_s": 5})
        req = self.rig.daemons[-1].requests[-1]
        self.assertEqual(req["method"], "exec.run")
        self.assertEqual(req["params"], {"argv": ["ls", "-la", "a b"], "cwd": "/tmp", "env": {"K": "v"},
                                         "stdin": "x", "timeout_s": 5})
        self.assertEqual(out["method"], "exec.run")
        self.assertIn("error", self.call("hw_exec", {"machine": "m1"}))  # argv required
        self.inv.set_lock("m1", "frozen")
        self.assertIn("frozen", self.call("hw_exec", {"machine": "m1", "argv": ["ls"]})["error"])

    def test_a_profile_bound_to_a_machine_gets_its_terminal_not_hw_tools(self):
        """R2-04 P1: bound (terminal on one machine) and board access (hw_* tools) are exclusive per profile."""
        self.make("m1")
        bound = {"machine": "m2"}
        agent_tools.configure(binding=lambda: bound["machine"])
        out = self.call("hw_exec", {"machine": "m1", "argv": ["ls"]})
        self.assertIn("bound to m2", out["error"])
        self.assertIn("terminal", out["error"])
        self.assertEqual(self.rig.daemons, [])                        # nothing reached any machine
        self.assertNotIn("error", self.call("hw_stats", {"machine": "m1"}))  # monitoring stays
        bound["machine"] = ""                                          # unbound: board access via hw_* again
        self.assertEqual(self.call("hw_exec", {"machine": "m1", "argv": ["ls"]})["method"], "exec.run")

    # RA35 ------------------------------------------------------------------
    def test_ra35_hw_script_maps_to_exec_script(self):
        self.make("m1")
        self.call("hw_script", {"machine": "m1", "body": "echo hi"})
        req = self.rig.daemons[-1].requests[-1]
        self.assertEqual(req["method"], "exec.script")
        self.assertEqual(req["params"], {"body": "echo hi"})  # interpreter defaults live in the daemon
        self.call("hw_script", {"machine": "m1", "body": "true", "interpreter": ["/bin/sh"], "args": ["a"],
                                "cwd": "/tmp", "timeout_s": 3})
        self.assertEqual(self.rig.daemons[-1].requests[-1]["params"],
                         {"body": "true", "interpreter": ["/bin/sh"], "args": ["a"], "cwd": "/tmp", "timeout_s": 3})
        self.assertIn("error", self.call("hw_script", {"machine": "m1"}))  # body required

    # RA36 ------------------------------------------------------------------
    def test_ra36_hw_read(self):
        self.make("m1")
        out = self.call("hw_read", {"machine": "m1", "path": "/etc/hosts", "offset": 3, "length": 4})
        self.assertEqual(self.rig.daemons[-1].requests[-1]["params"], {"path": "/etc/hosts", "offset": 3, "length": 4})
        self.assertEqual(out["text"], "file-bytes\n")
        self.assertEqual(out["mode"], 420)
        self.rig.daemons.clear()
        rig2 = Rig(read_bytes=b"\xff\xfe\x00")
        agent_tools.configure(env=rig2.env())
        out = self.call("hw_read", {"machine": "m1", "path": "/x"})
        self.assertEqual(base64.b64decode(out["base64"]), b"\xff\xfe\x00")
        self.assertNotIn("text", out)

    # RA37 ------------------------------------------------------------------
    def test_ra37_hw_write(self):
        self.make("m1")
        out = self.call("hw_write", {"machine": "m1", "path": "/tmp/x", "content": "hi\n", "mode": 420,
                                     "create_dirs": True, "if_sha256": "cd" * 32})
        req = self.rig.daemons[-1].requests[-1]
        self.assertEqual(req["method"], "fs.write")
        self.assertEqual(req["params"]["path"], "/tmp/x")
        self.assertEqual(req["params"]["stream"], 1)
        self.assertEqual((req["params"]["mode"], req["params"]["create_dirs"], req["params"]["if_sha256"]),
                         (420, True, "cd" * 32))
        self.assertEqual(base64.b64decode(out["streams"]["1"]), b"hi\n")
        out = self.call("hw_write", {"machine": "m1", "path": "/tmp/y", "content_b64": base64.b64encode(b"\x00\xff").decode()})
        req = self.rig.daemons[-1].requests[-1]
        self.assertEqual(base64.b64decode(out["streams"][str(req["params"]["stream"])]), b"\x00\xff")
        self.assertIn("error", self.call("hw_write", {"machine": "m1", "path": "/tmp/z"}))

    # RA38 ------------------------------------------------------------------
    def test_ra38_hw_patch(self):
        self.make("m1")
        edits = [{"old": "a", "new": "b"}, {"old": "c", "new": "d", "count": 2}]
        out = self.call("hw_patch", {"machine": "m1", "path": "/tmp/x", "edits": edits, "if_sha256": "ab" * 32})
        req = self.rig.daemons[-1].requests[-1]
        self.assertEqual(req["method"], "fs.patch")
        self.assertEqual(req["params"], {"path": "/tmp/x", "edits": edits, "if_sha256": "ab" * 32})
        self.assertEqual(out["method"], "fs.patch")
        self.assertIn("error", self.call("hw_patch", {"machine": "m1", "path": "/tmp/x"}))

    # RA39 ------------------------------------------------------------------
    def test_ra39_hw_ls_and_hw_search(self):
        self.make("m1")
        self.call("hw_ls", {"machine": "m1", "path": "/tmp", "depth": 2, "glob": "*.log"})
        self.assertEqual(self.rig.daemons[-1].requests[-1]["params"], {"path": "/tmp", "depth": 2, "glob": "*.log"})
        self.call("hw_ls", {"machine": "m1", "path": "/tmp"})
        self.assertEqual(self.rig.daemons[-1].requests[-1]["params"], {"path": "/tmp"})
        self.call("hw_search", {"machine": "m1", "path": "/src", "regex": "fn main", "max_results": 5})
        self.assertEqual(self.rig.daemons[-1].requests[-1]["params"], {"path": "/src", "regex": "fn main",
                                                                       "max_results": 5})
        self.assertIn("error", self.call("hw_search", {"machine": "m1", "path": "/src"}))

    # RA40 ------------------------------------------------------------------
    def test_ra40_policy_honoured_and_rules_surface(self):
        self.make("obs")
        self.inv.set_agent("obs", {"policy": preset_policy("production")})  # observe preset: no exec
        out = self.call("hw_exec", {"machine": "obs", "argv": ["ls"]})
        self.assertEqual(out["rule"], "groups.exec")
        self.assertEqual(self.rig.methods(), ["sys.hello", "sys.set_policy"], "a denied call is never sent")
        out = self.call("hw_read", {"machine": "obs", "path": "~/.ssh/id_ed25519"})
        self.assertEqual(out["rule"], "paths.deny:~/.ssh")
        self.make("w", type="dev")
        rig = Rig(fail=("exec.run", "policy_denied", "denied by daemon", "groups.exec"))
        agent_tools.configure(env=rig.env())
        out = self.call("hw_exec", {"machine": "w", "argv": ["ls"]})
        self.assertEqual((out["code"], out["rule"]), ("policy_denied", "groups.exec"))

    def test_an_observe_level_answers_read_tools_only_whatever_policy_is_installed(self):
        args = {"argv": ["ls"], "body": "x", "path": "/x", "content": "c", "edits": [{"old": "a", "new": "b"}],
                "handle": "proc-1", "sid": "pty-1", "data": "x", "command": "true"}
        for level in ("staging", "production", None):
            name = level or "untagged"
            self.make(name, type=level)
            self.inv.set_agent(name, {"policy": preset_named("full")})
            for tool in sorted(set(agent_tools.HANDLERS) - READ_TOOLS):
                with self.subTest(level=level, tool=tool):
                    self.assertIn(f"no agent access: {tool} is a write", self.call(tool, {"machine": name, **args})["error"])
        self.assertEqual(self.rig.daemons, [], "refused before a bridge is opened")
        self.assertEqual(self.call("hw_read", {"machine": "staging", "path": "/etc/hosts"})["text"], "file-bytes\n")
        self.assertIn("sample", self.call("hw_stats", {"machine": "untagged"}))
        self.assertEqual(self.inv.get("staging")["agent"]["policy"], preset_named("full"))  # the stored policy stays

    # RA41 ------------------------------------------------------------------
    def test_ra41_every_tool_refuses_without_access_and_never_raises(self):
        self.make("off", contact=None)  # connected never: no agent access
        self.make("froz", lock="frozen")
        self.make("rest", type="restricted")
        for name in agent_tools.HANDLERS:
            args = {"machine": "off", "argv": ["ls"], "body": "x", "path": "/x", "content": "c",
                    "edits": [{"old": "a", "new": "b"}], "regex": "r", "handle": "proc-1", "sid": "pty-1",
                    "data": "x", "command": "true"}
            self.assertIn("no agent access", self.call(name, args)["error"], name)
            args = {**args, "machine": "froz"}
            self.assertIn("frozen", self.call(name, args)["error"], name)
            args = {**args, "machine": "rest"}  # restricted: agent_actions none
            self.assertIn("no agent access", self.call(name, args)["error"], name)
        self.assertIn("error", self.call("hw_stats", {}))  # machine required
        self.assertIn("error", self.call("hw_exec", {"machine": "m1", "argv": []}))

    # RA42 ------------------------------------------------------------------
    def test_ra42_hw_script_body_round_trips_byte_identical(self):
        self.make("m1")
        body = "echo 'it\\'s' \"$VARS\" a\\\\b\ncat <<EOF\nEOF\r\ntail -c 1\n"
        out = self.call("hw_script", {"machine": "m1", "body": body})
        self.assertEqual(self.rig.daemons[-1].requests[-1]["params"]["body"], body)
        self.assertEqual(out["params"]["body"], body)
        raw = bytes(range(256))
        out = self.call("hw_script", {"machine": "m1", "body_b64": base64.b64encode(raw).decode()})
        req = self.rig.daemons[-1].requests[-1]
        self.assertNotIn("body", req["params"])
        self.assertEqual(base64.b64decode(out["streams"][str(req["params"]["body_stream"])]), raw)


class ManifestCase(unittest.TestCase):
    def test_provides_tools_is_exactly_the_registered_set(self):
        lines = PLUGIN_YAML.read_text().splitlines()
        start = lines.index("provides_tools:")
        listed = []
        for line in lines[start + 1:]:
            if line.startswith("  - "):
                listed.append(line[4:].strip())
            elif line.strip():
                break
        self.assertEqual(sorted(listed), sorted(horos.HANDLERS))
        self.assertEqual(sorted(listed), sorted(horos.SCHEMAS))


if __name__ == "__main__":
    unittest.main()
