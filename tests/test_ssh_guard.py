"""R2-04 G1 tests: the ssh guard (a Hermes pre_tool_call hook) refuses terminal/code calls that ssh to an inventory machine.

Run: TMPDIR=$(mktemp -d /tmp/horos.XXXXXX) python3 -m unittest discover -s tests -t . -p 'test_ssh_guard.py'
"""

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import horos  # noqa: E402
from horos import ssh_guard  # noqa: E402
from horos.console import Audit  # noqa: E402
from horos.store import Inventory  # noqa: E402

BLOCK = ["ssh box-a uptime", "ssh -p 22 -i ~/.ssh/k root@box-a-ssh 'ls -la'", "sudo -u root ssh box-b", "env A=1 ssh box-a",
         "scp ./f box-a:/tmp/", "rsync -av ./d user@box-b:/srv", "bash -c 'ssh box-a id'", 'sh -lc "cd /; ssh box-b ls"',
         "echo hi && ssh box-a", "x=$(ssh box-a hostname)", "timeout 5 ssh box-a true", "ssh -J box-b other-host",
         "git clone git@box-a:repo.git", "git push ssh://me@box-a/srv/repo", "sftp box-b", "mosh box-a",
         "ssh -o ProxyJump=box-a host9", "sshpass -p x ssh box-a", "/usr/bin/ssh BOX-A", "ls | xargs -I{} ssh box-a {}",
         "rsync -e 'ssh -p 2222' f box-a:/x", "ssh box-a.example.test id"]
ALLOW = ["ls -la", "echo ssh box-a", "ssh other-host", "grep box-a /etc/hosts", "cat notes-box-a.txt", "scp a b",
         "git clone https://github.com/x/box-a", "python3 -c 'print(1)'", "ssh-keygen -t ed25519", "curl http://box-a:8080/"]


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="horos guard "))  # a space on purpose: paths with spaces must work
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.inv = Inventory(self.tmp / "inventory.yaml")
        self.inv.add("box-a", "board-x", "ssh", "dev", console={"kinds": ["ssh"], "ssh_alias": "box-a-ssh"})
        self.inv.add("box-b", "board-x", "ssh", "dev")
        self.cfg = self.tmp / "ssh config"
        self.cfg.write_text("Host box-a-ssh\n  HostName box-a.example.test\n  User u\n")
        self.audit_path = self.tmp / "audit.jsonl"
        self.enabled = True
        ssh_guard.configure(inventory=lambda: self.inv, enabled=lambda: self.enabled, audit=lambda: Audit(self.audit_path),
                            ssh_config=lambda: self.cfg)
        self.addCleanup(ssh_guard._state.update, {"resolve": None, "cache": None})

    def hook(self, command, tool="terminal"):
        return ssh_guard.pre_tool_call(tool_name=tool, args={ssh_guard.TOOLS[tool]: command}, session_id="s1",
                                       task_id="t1", tool_call_id="c1")


class Matching(Base):
    def test_every_ssh_route_to_an_inventory_machine_is_refused(self):
        for cmd in BLOCK:
            with self.subTest(cmd=cmd):
                r = self.hook(cmd)
                self.assertEqual((r or {}).get("action"), "block", cmd)

    def test_commands_that_open_no_ssh_to_the_inventory_pass(self):
        for cmd in ALLOW:
            with self.subTest(cmd=cmd):
                self.assertIsNone(self.hook(cmd), cmd)

    def test_the_resolved_hostname_of_the_console_alias_is_a_target(self):
        """ssh -G reads the gateway config (a path with a space), so the alias's HostName is caught too."""
        self.assertEqual([r["machine"] for r in ssh_guard.matches("terminal", "ssh u@box-a.example.test")], ["box-a"])

    def test_code_that_names_an_ssh_library_and_a_machine_is_refused(self):
        self.assertEqual(self.hook("import subprocess\nsubprocess.run(['ssh', 'box-a', 'id'])", "execute_code")["action"],
                         "block")
        self.assertIsNone(self.hook("print('box-a')\nimport subprocess\nsubprocess.run(['ls'])", "execute_code"))

    def test_other_tools_and_malformed_args_are_never_touched(self):
        self.assertIsNone(ssh_guard.pre_tool_call(tool_name="read_file", args={"path": "ssh box-a"}))
        self.assertIsNone(ssh_guard.pre_tool_call(tool_name="terminal", args={"command": ["ssh", "box-a"]}))
        self.assertIsNone(ssh_guard.pre_tool_call(tool_name="terminal", args=None))

    def test_unbalanced_quotes_fall_back_to_the_word_match(self):
        self.assertEqual(self.hook("ssh box-a 'echo hi")["action"], "block")
        self.assertIsNone(self.hook("echo 'unterminated box-a"))


class Messages(Base):
    def test_a_connected_machine_is_pointed_at_hw_exec_and_hw_script(self):
        self.inv.set_agent("box-a", {"state": "installed"})
        self.inv.set_contact("box-a", "connected", operator=True)
        msg = self.hook("ssh box-a id")["message"]
        self.assertIn("hw_exec (machine='box-a'", msg)
        self.assertIn("hw_script", msg)

    def test_a_machine_that_is_not_connected_sends_the_agent_to_the_operator(self):
        msg = self.hook("ssh box-b id")["message"]
        self.assertIn("box-b is not connected", msg)
        self.assertIn("ask the operator", msg)
        self.assertNotIn("hw_exec (machine='box-b'", msg)


class Behaviour(Base):
    def test_a_refusal_is_audited_with_a_hash_never_the_command(self):
        self.hook("ssh box-a 'cat /etc/secret-token-123'")
        lines = [json.loads(ln) for ln in self.audit_path.read_text().splitlines()]
        self.assertEqual([(x["event"], x["machines"], x["tool"], x["session_id"]) for x in lines],
                         [("ssh_guard_refused", ["box-a"], "terminal", "s1")])
        self.assertNotIn("secret-token-123", self.audit_path.read_text())
        self.assertEqual(len(lines[0]["command_sha256"]), 64)

    def test_the_setting_turns_it_off(self):
        self.enabled = False
        self.assertIsNone(self.hook("ssh box-a id"))

    def test_a_machine_added_later_is_guarded_without_a_restart(self):
        self.assertIsNone(self.hook("ssh box-c id"))
        self.inv.add("box-c", "board-x", "ssh", "dev")
        self.assertEqual(self.hook("ssh box-c id")["action"], "block")

    def test_a_broken_inventory_fails_open(self):
        ssh_guard.configure(inventory=lambda: (_ for _ in ()).throw(OSError("unreadable")))
        with self.assertLogs("horos.ssh_guard", "WARNING"):
            self.assertIsNone(self.hook("ssh box-a id"))

    def test_the_audit_failing_still_refuses(self):
        ssh_guard.configure(audit=lambda: Audit(self.tmp / "no-dir" / "x" / "audit.jsonl"))
        with mock.patch.object(Audit, "write", side_effect=OSError("disk full")), \
                self.assertLogs("horos.ssh_guard", "WARNING"):
            self.assertEqual(self.hook("ssh box-a id")["action"], "block")


class Registration(unittest.TestCase):
    def test_register_installs_the_hook_and_the_setting_defaults_on(self):
        hooks, cfg = [], {}

        class Ctx:
            def get_config(self, k, d=None):
                return cfg.get(k, d)

            def register_tool(self, **kw):
                pass

            def register_cli_command(self, *a, **kw):
                pass

            def register_skill(self, *a, **kw):
                pass

            def register_hook(self, name, fn, **kw):
                hooks.append((name, fn))

        horos.register(Ctx(), entries={})
        self.assertEqual(hooks, [("pre_tool_call", ssh_guard.pre_tool_call)])
        self.assertIs(horos._state["cfg"]["ssh_guard"], True)
        cfg["ssh_guard"] = False
        horos.register(Ctx(), entries={})
        self.assertIs(horos._state["cfg"]["ssh_guard"], False)
        self.assertFalse(ssh_guard._state["enabled"]())


if __name__ == "__main__":
    unittest.main()
