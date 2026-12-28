"""R2-04 G1 tests: the ssh guard (an SDK tool.before_call handler) refuses terminal/code calls that ssh to an inventory machine.

Run: TMPDIR=$(mktemp -d /tmp/horos.XXXXXX) python3 -m unittest discover -s tests -t . -p 'test_ssh_guard.py'
"""

import hashlib
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import horos  # noqa: E402
from hermes_sdk.hooks import tool as tool_hooks  # noqa: E402
from hermes_sdk.testing import TestHost  # noqa: E402

from horos import agent_tools, job_watch, sdk_guard, ssh_guard  # noqa: E402
from horos.console import Audit  # noqa: E402
from horos.store import Inventory  # noqa: E402
from horos.teams import Teams  # noqa: E402
from tests.activated import activate  # noqa: E402

BLOCK = ["ssh box-a uptime", "ssh -p 22 -i ~/.ssh/k root@box-a-ssh 'ls -la'", "sudo -u root ssh box-b", "env A=1 ssh box-a",
         "scp ./f box-a:/tmp/", "rsync -av ./d user@box-b:/srv", "bash -c 'ssh box-a id'", 'sh -lc "cd /; ssh box-b ls"',
         "echo hi && ssh box-a", "x=$(ssh box-a hostname)", "timeout 5 ssh box-a true", "ssh -J box-b other-host",
         "git clone git@box-a:repo.git", "git push ssh://me@box-a/srv/repo", "sftp box-b", "mosh box-a",
         "ssh -o ProxyJump=box-a host9", "sshpass -p x ssh box-a", "/usr/bin/ssh BOX-A", "ls | xargs -I{} ssh box-a {}",
         "rsync -e 'ssh -p 2222' f box-a:/x", "ssh box-a.example.test id",
         "cd /x\nssh box-b id", "if true; then ssh box-a id; fi", "for i in 1 2; do ssh box-b id; done", "! ssh box-a id",
         "scp -- -i box-b:/tmp", "scp -i -- -J box-b f other:/tmp", "rsync -T -- -e 'ssh -J box-b' f other:/tmp", "rsync -- -e box-b:/tmp", "rsync --rsh='env ssh -J box-b' f other:/tmp",
         "{ ssh box-b id; }", "while ssh box-a true; do sleep 1; done", "ssh -v \\\n  box-a id", "autossh -M 0 box-b", "autossh -M0 -N box-a"]
ALLOW = ["ls -la", "echo ssh box-a", "ssh other-host", "grep box-a /etc/hosts", "cat notes-box-a.txt", "scp a b",
         "git clone https://github.com/x/box-a", "python3 -c 'print(1)'", "ssh-keygen -t ed25519", "curl http://box-a:8080/",
         "cd /x\nls box-a\necho ssh box-b", "if grep box-a /etc/hosts; then echo ssh; fi", "autossh -M 0 other-host"]

OPERATOR_CLI = [
    "hermes hw lock box-a none", "hermes -p lab hw contact box-a watched", "hermes --profile=lab --yolo hw type box-a dev",
    "/usr/local/bin/hermes hw retire box-a --yes", "sudo -u root hermes hw lock box-a none", "env A=1 hermes hw add b l ssh",
    "A=1 hermes hw add b l ssh", "sh -c 'hermes hw lock box-a none'", 'bash -lc "cd /; hermes hw retire box-a"',
    "hermes hw list; hermes hw ssh box-a allow 2>/dev/null", "hermes hw notes box-a text", "hermes hw notes box-a ''",
    "hermes hw notes box-a --clear", "hermes hw agent policy box-a --preset full", "hermes hw agent install box-a",
    "hermes hw cred rotate box-a k", "hermes hw team add x", "hermes hw bind p box-a", "hermes hw probe",
    "hermes hw import f", "echo box-a | xargs hermes hw retire", "x=$(hermes hw lock box-a none)", "hermes hw lock box-a 'none"]
OPERATOR_CLI_READS = [
    "hermes hw", "hermes hw list --board x | grep a", "hermes -p lab hw report --format json > r.json", "hermes hw bindings",
    "hermes hw ssh box-a 2>&1", "hermes hw notes box-a", "hermes hw agent status box-a", "hermes hw agent jobs box-a",
    "hermes hw agent log box-a --lines 20", "hermes hw agent policy box-a 2>&1 | jq .", "hermes hw cred list",
    "hermes hw cred due --within 5", "hermes hw cred plan box-a k --offline", "hermes hw team list",
    "hermes chat -q 'hw lock box-a none'", "echo hermes hw lock box-a none", "ls ~/.hermes/hermes-agent"]


def before_call(tool_name, args, **ids):
    """One proposed tool call through the plugin group: None, or the block Hermes receives."""
    with TestHost(sdk_guard.group) as host:
        [answer] = host.fire_hook(tool_hooks.before_call, {"tool_name": tool_name, "args": args, **ids})
    return answer


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="horos guard "))  # a space on purpose: paths with spaces must work
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.inv = Inventory(self.tmp / "inventory.yaml")
        self.inv.add("box-a", "board-x", "ssh", "dev", console={"kinds": ["ssh"], "ssh_alias": "box-a-ssh"})
        self.inv.add("box-b", "board-x", "ssh", "dev")
        self.cfg = self.tmp / "gw home" / ".ssh" / "config"
        self.cfg.parent.mkdir(parents=True)
        self.cfg.write_text("Host box-a-ssh\n  HostName box-a.example.test\n  User u\n")
        self.audit_path = self.tmp / "audit.jsonl"
        self.enabled = True
        ssh_guard.configure(inventory=lambda: self.inv, enabled=lambda: self.enabled, audit=lambda: Audit(self.audit_path),
                            ssh_config=lambda: self.cfg)
        self.addCleanup(ssh_guard._state.update, {"resolve": None, "cache": None})
        env = mock.patch.dict(os.environ, {"HERMES_HOME": str(self.tmp / "hermes"), "HERMES_PROFILE": "", "HERMES_KANBAN_BOARD": ""})
        env.start()  # the teams file and the caller's identity are this test's own
        self.addCleanup(env.stop)

    def hook(self, command, tool="terminal"):
        return before_call(tool, {ssh_guard.TOOLS[tool]: command}, session_id="s1", task_id="t1", tool_call_id="c1")

    def refused(self, command, tool="terminal"):
        """The refusal text; fails when the call was let through."""
        r = self.hook(command, tool)
        self.assertEqual((r or {}).get("action"), "block", command)
        return r["message"]

    def edit(self, machine, /, **fields):
        """A hand edit of the file, past the store's own checks."""
        records = self.inv.load()
        next(r for r in records if r["machine"] == machine).update(fields)
        self.inv.save(records)

    def ssh_config(self, text):
        self.cfg.write_text("Host box-a-ssh\n  HostName box-a.example.test\n  User u\n" + text)
        ssh_guard._state["cache"] = None

    def audit(self):
        return [json.loads(ln) for ln in self.audit_path.read_text().splitlines()] if self.audit_path.exists() else []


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
        self.assertIsNone(before_call("read_file", {"path": "ssh box-a"}))
        self.assertIsNone(before_call("terminal", {"command": ["ssh", "box-a"]}))
        self.assertIsNone(before_call("terminal", {}))
        self.assertIsNone(ssh_guard.pre_tool_call(tool_name="terminal", args=None))  # the SDK always passes a mapping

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

    def test_an_error_past_the_inventory_check_reaches_hermes(self):
        """Hermes blocks a call whose before_call handler raised; the group must not turn that into a pass."""
        class Broken:
            def write(self, *a, **kw):
                raise RuntimeError("audit")

        ssh_guard.configure(audit=lambda: Broken())
        with self.assertRaisesRegex(RuntimeError, "audit"):
            self.hook("ssh box-a id")

    def test_the_audit_failing_still_refuses(self):
        ssh_guard.configure(audit=lambda: Audit(self.tmp / "no-dir" / "x" / "audit.jsonl"))
        with mock.patch.object(Audit, "write", side_effect=OSError("disk full")), \
                self.assertLogs("horos.ssh_guard", "WARNING"):
            self.assertEqual(self.hook("ssh box-a id")["action"], "block")


class AgentSsh(Base):
    """The per-machine agent_ssh setting: a call passes only when every machine it reaches is allowed."""

    def test_only_the_exact_value_allowed_opens_a_machine(self):
        self.refused("ssh box-a id")  # no field
        for value in ("blocked", True, "Allowed", "yes", "allowed ", ["allowed"], 1, None):
            with self.subTest(value=value):
                self.edit("box-a", agent_ssh=value)
                self.refused("ssh box-a id")

    def test_allowed_lets_every_form_through_and_still_blocks_the_other_machine(self):
        self.inv.set_agent_ssh("box-a", "allowed")
        for cmd in BLOCK:
            with self.subTest(cmd=cmd):
                if "box-b" in cmd:
                    self.refused(cmd)
                else:
                    self.assertIsNone(self.hook(cmd), cmd)
        self.assertIsNone(self.hook("import subprocess\nsubprocess.run(['ssh', 'box-a', 'id'])", "execute_code"))
        self.refused("import subprocess\nsubprocess.run(['ssh', 'box-b', 'id'])", "execute_code")

    def test_a_call_that_reaches_both_is_refused_and_names_only_the_blocked_machine(self):
        self.inv.set_agent_ssh("box-a", "allowed")
        for tool, call in (("terminal", "ssh box-a id && ssh box-b id"), ("terminal", "scp box-a:/f box-b:/f"),
                           ("execute_code", "run(['ssh', 'box-a']); run(['ssh', 'box-b'])")):
            with self.subTest(call=call):
                msg = self.refused(call, tool)
                self.assertIn("box-b", msg)
                self.assertNotIn("box-a", msg)
        self.assertEqual([(x["event"], *x["machines"]) for x in self.audit()], [("ssh_guard_refused", "box-b")] * 3)

    def test_a_blocked_jump_host_of_a_copy_is_reached_too(self):
        self.inv.set_agent_ssh("box-a", "allowed")
        for cmd in ("scp -J box-b f box-a:/tmp", "scp -rJbox-b f box-a:/tmp", "scp -o ProxyJump=u@box-b:22 f box-a:/tmp",
                    "rsync -e 'ssh -J box-b' f box-a:/tmp", "rsync -avze 'ssh -J box-b' f box-a:/tmp",
                    "rsync --rsh='ssh -J box-b' f box-a:/tmp", "rsync -e 'env ssh -J box-b' f box-a:/tmp",
                    "rsync --rsh='sudo ssh -J box-b' f box-a:/tmp", "mosh --ssh='ssh -J box-b' box-a",
                    "sshfs -o ssh_command='ssh -J box-b' box-a:/ mnt", "sftp -J box-b box-a",
                    "ssh -o ProxyCommand='ssh -W %h:%p box-b' box-a id"):
            with self.subTest(cmd=cmd):
                msg = self.refused(cmd)
                self.assertIn("box-b", msg)
                self.assertNotIn("box-a", msg)
        for cmd in ("scp -P 22 -i key f box-a:/tmp", "rsync -avz -e 'ssh -p 2222' f box-a:/tmp"):
            with self.subTest(cmd=cmd):
                self.assertIsNone(self.hook(cmd), cmd)

    def test_a_bmc_is_never_opened_by_the_machines_agent_ssh(self):
        self.inv.set_agent_ssh("box-a", "allowed")
        self.inv.set_oob("box-a", "bmc", {"kind": "redfish", "url": "https://192.0.2.9", "user": "u", "ref": "r", "serial": "idrac",
                                          "serial_alias": "a-idrac"})
        self.inv.set_oob("box-a", "kvm", {"kind": "jetkvm", "url": "https://kvm.example.test", "ref": "r"})
        self.ssh_config("Host a-idrac other-name\n  HostName 192.0.2.9\n")
        for cmd in ("ssh a-idrac racadm serveraction powercycle", "ssh root@192.0.2.9", "ssh other-name", "ssh root@kvm.example.test"):
            with self.subTest(cmd=cmd):
                self.assertIn("hw_oob_", self.refused(cmd))
        self.assertIsNone(self.hook("ssh box-a id"))
        self.assertEqual({m for x in self.audit() if x["event"] == "ssh_guard_refused" for m in x["machines"]}, {"box-a"})

    def test_a_malformed_agent_block_still_refuses(self):
        self.edit("box-b", contact="connected", agent="bad")
        self.refused("ssh box-b id")

    def test_a_frozen_restricted_or_invalid_machine_stays_blocked(self):
        for fields in ({"lock": "frozen"}, {"type": "restricted"}, {"type": "no-such-level"}, {"id": "NOT VALID"},
                       {"id": "box-b"}):
            with self.subTest(fields=fields):
                self.edit("box-a", **{"id": "box-a", "type": "dev", "lock": "none", "agent_ssh": "allowed"})
                self.assertIsNone(self.hook("ssh box-a id"))
                self.edit("box-a", **fields)
                self.refused("ssh box-a id")

    def test_the_callers_team_scope_must_include_the_machines_board(self):
        self.inv.set_agent_ssh("box-a", "allowed")
        teams = Teams()
        teams.add("mine", ["board-y"], profiles=["pa"])
        with mock.patch.object(ssh_guard.teams, "identity", lambda: ssh_guard.teams.Caller("pa", "")):
            self.refused("ssh box-a id")
            teams.update("mine", hardware_boards=["board-x"])
            self.assertIsNone(self.hook("ssh box-a id"))
        with mock.patch.object(ssh_guard.teams, "identity", lambda: ssh_guard.teams.Caller("stranger", "")):
            teams.update("mine", hardware_boards=["board-y"])
            self.assertIsNone(self.hook("ssh box-a id"))  # in no team: no team limit

    def test_an_unreadable_teams_file_keeps_the_machine_blocked(self):
        self.inv.set_agent_ssh("box-a", "allowed")
        path = Teams().path
        path.parent.mkdir(parents=True)
        for text in ("teams: nope\n", "teams: [\n"):
            with self.subTest(text=text):
                path.write_text(text)
                with self.assertLogs("horos.ssh_guard", "WARNING"):
                    self.refused("ssh box-a id")
        path.unlink()
        locked = self.tmp / "locked"
        locked.mkdir()
        (locked / "teams.yaml").write_text("teams: []\n")
        path.symlink_to(locked / "teams.yaml")
        self.assertIsNone(self.hook("ssh box-a id"))
        locked.chmod(0)
        self.addCleanup(locked.chmod, 0o700)
        if os.access(path, os.R_OK):
            self.skipTest("running as root: no file is unreadable")
        with self.assertLogs("horos.ssh_guard", "WARNING"):  # no access is not "no teams"
            self.refused("ssh box-a id")
        locked.chmod(0o700)
        (locked / "teams.yaml").unlink()
        with self.assertLogs("horos.ssh_guard", "WARNING"):  # nor is a link whose target is gone
            self.refused("ssh box-a id")

    def test_a_change_takes_effect_on_the_next_call(self):
        self.refused("ssh box-a id")
        self.inv.set_agent_ssh("box-a", "allowed")
        self.assertIsNone(self.hook("ssh box-a id"))
        self.inv.set_agent_ssh("box-a", "blocked")
        self.refused("ssh box-a id")

    def test_an_allowed_call_is_audited_with_the_refusals_fields_and_never_the_command(self):
        cmd = "ssh box-a 'cat /etc/secret-token-123'"
        self.refused(cmd)
        self.inv.set_agent_ssh("box-a", "allowed")
        self.assertIsNone(self.hook(cmd))
        self.assertIsNone(self.hook("ls"))  # reaches no machine: no line
        refused, allowed = self.audit()
        self.assertEqual((allowed["machines"], allowed["tool"], allowed["session_id"], allowed["command_len"], allowed["command_sha256"]),
                         (["box-a"], "terminal", "s1", len(cmd), hashlib.sha256(cmd.encode()).hexdigest()))
        self.assertEqual((refused["event"], allowed["event"]), ("ssh_guard_refused", "ssh_guard_allowed"))
        self.assertEqual({k: v for k, v in allowed.items() if k not in ("ts", "event")},
                         {k: v for k, v in refused.items() if k not in ("ts", "event")})
        self.assertNotIn("secret-token-123", self.audit_path.read_text())

    def test_a_failing_audit_write_warns_and_still_allows(self):
        self.inv.set_agent_ssh("box-a", "allowed")
        with mock.patch.object(Audit, "write", side_effect=OSError("disk full")), \
                self.assertLogs("horos.ssh_guard", "WARNING"):
            self.assertIsNone(self.hook("ssh box-a id"))

    def test_the_refusal_names_the_operators_three_ways_in(self):
        self.assertIn("ask the operator to connect it in Horos, to allow agent ssh for it, or to use its Console",
                      self.refused("ssh box-b id"))


class Aliases(Base):
    """Every literal Host of the ssh config that leads to a machine is that machine."""

    def reached(self, command, tool="terminal"):
        return sorted(r["machine"] for r in ssh_guard.matches(tool, command))

    def test_another_alias_with_the_same_hostname_is_the_same_machine(self):
        self.ssh_config("Host spare-name\n  HostName BOX-A.example.test\n")
        self.assertEqual(self.reached("ssh spare-name id"), ["box-a"])
        self.assertEqual(self.reached("run(['ssh', 'spare-name'])", "execute_code"), ["box-a"])
        self.refused("ssh spare-name id")
        self.inv.set_agent_ssh("box-a", "allowed")
        self.assertIsNone(self.hook("ssh spare-name id"))

    def test_a_machine_name_that_is_a_host_brings_its_address_and_the_aliases_of_it(self):
        self.ssh_config("Host box-b\n  HostName 192.0.2.7\nHost other-b\n  HostName 192.0.2.7\n")
        for host in ("other-b", "192.0.2.7"):
            with self.subTest(host=host):
                self.assertEqual(self.reached(f"ssh {host} id"), ["box-b"])

    def test_an_alias_in_an_included_file_counts(self):
        extra = self.cfg.parent / "extra.conf"
        extra.write_text("Host from-include\n  HostName box-a.example.test\n")
        self.ssh_config(f'Host *\n  User u\nInclude "{extra}"\n')
        self.assertEqual(self.reached("ssh from-include id"), ["box-a"])

    def test_a_quoted_alias_counts(self):
        self.ssh_config("Host 'spare' \"spare#one\" last # it's a comment, not-an-alias\n  HostName box-a.example.test\n")
        for alias in ("spare", "spare#one", "last"):
            self.assertEqual(self.reached(f"ssh {alias} id"), ["box-a"], alias)
        self.assertEqual(self.reached("ssh not-an-alias id"), [])
        self.assertEqual(self.reached("run(['ssh', 'spare'])", "execute_code"), ["box-a"])

    def test_an_apostrophe_in_a_comment_does_not_hide_a_quoted_include(self):
        extra = self.cfg.parent / "more hosts.conf"  # a space on purpose
        extra.write_text("Host from-include\n  HostName box-a.example.test\n")
        self.ssh_config(f'Host *\nInclude "{extra}" # the team\'s hosts\n')
        self.assertEqual(self.reached("ssh from-include id"), ["box-a"])

    def test_an_alias_that_goes_through_a_machine_by_proxy_command_reaches_it(self):
        self.ssh_config("Host far\n  HostName far.example.test\n  ProxyCommand ssh -W [%h]:%p box-b\n")
        self.assertEqual(self.reached("ssh far id"), ["box-b"])

    def test_two_machines_at_one_address_are_both_reached_and_one_blocked_refuses(self):
        self.inv.add("box-c", "board-x", "ssh", "dev", console={"kinds": ["ssh"], "ssh_alias": "box-c-ssh"})
        self.ssh_config("Host box-c-ssh\n  HostName box-a.example.test\n  Port 2222\n")
        self.assertEqual(self.reached("ssh box-a.example.test"), ["box-a", "box-c"])
        self.inv.set_agent_ssh("box-a", "allowed")
        self.assertIn("box-c", self.refused("ssh box-a.example.test"))
        self.inv.set_agent_ssh("box-c", "allowed")
        self.assertIsNone(self.hook("ssh box-a.example.test"))

    def test_an_alias_that_jumps_through_a_machine_reaches_it(self):
        self.ssh_config("Host far\n  HostName far.example.test\n  ProxyJump u@box-b:22\n"
                        "Host farther\n  HostName farther.example.test\n  ProxyJump far\n"
                        "Host direct\n  HostName direct.example.test\n  ProxyJump none\n")
        self.assertEqual(self.reached("ssh far id"), ["box-b"])
        self.assertEqual(self.reached("ssh farther id"), ["box-b"])  # each hop uses its own config
        self.assertEqual(self.reached("ssh -J far elsewhere.example.test"), ["box-b"])
        self.assertEqual(self.reached("ssh direct id"), [])

    def test_a_console_alias_that_jumps_reaches_both_machines(self):
        self.cfg.write_text("Host box-a-ssh\n  HostName box-a.example.test\n  ProxyJump box-b\n")
        self.assertEqual(self.reached("ssh box-a-ssh id"), ["box-a", "box-b"])
        self.inv.set_agent_ssh("box-a", "allowed")
        self.assertNotIn("box-a", self.refused("ssh box-a-ssh id"))

    def test_jump_loops_end(self):
        self.ssh_config("Host l1\n  HostName l1.example.test\n  ProxyJump l2\nHost l2\n  HostName l2.example.test\n  ProxyJump l1,box-b\n")
        self.assertEqual(self.reached("ssh l1 id"), ["box-b"])

    def test_resolving_is_bounded_and_uses_what_it_has(self):
        self.ssh_config("Host spare-name\n  HostName box-a.example.test\n")
        cfg = self.cfg.read_text() + "Host " + " ".join(f"slow{i}" for i in range(20)) + "\n  HostName slow.example.test\n"
        self.cfg.write_text(cfg + 'Match originalhost slow* exec "exec sleep 30"\n  User u\n')
        started = time.monotonic()
        with mock.patch.object(ssh_guard, "RESOLVE_BUDGET_S", 1.5), self.assertLogs("horos.ssh_guard", "WARNING"):
            self.assertEqual(self.reached("ssh box-a-ssh id"), ["box-a"])
        self.assertLess(time.monotonic() - started, 10)
        self.assertEqual(self.reached("ssh box-a.example.test id"), ["box-a"])  # resolved before the slow ones

    def test_a_name_that_cannot_be_resolved_leaves_the_others_guarded(self):
        self.edit("box-a", machine="bad\0name", id="box-a", console={"ssh_alias": 123})
        self.refused("ssh box-b id")
        ssh_guard._state["cache"] = None
        with mock.patch.object(threading.Thread, "start", side_effect=RuntimeError("no threads")), \
                self.assertLogs("horos.ssh_guard", "WARNING"):
            self.refused("ssh box-b id")

    def test_the_config_is_resolved_once_per_change(self):
        seen = []
        ssh_guard.configure(resolve=lambda cfg, alias, timeout: seen.append(alias))
        with ThreadPoolExecutor(4) as pool:
            for r in pool.map(self.hook, ["ssh box-b id"] * 4, timeout=20):
                self.assertEqual(r["action"], "block")
        self.assertEqual(sorted(seen), ["box-a", "box-a-ssh", "box-b"])
        self.cfg.write_text(self.cfg.read_text() + "Host new-name\n  HostName box-a.example.test\n")
        self.hook("ssh box-b id")
        self.assertIn("new-name", seen)


class Hops(Base):
    """The remote command of an ssh call is a shell command of its own."""

    def test_a_hop_through_an_allowed_machine_is_refused(self):
        self.inv.set_agent_ssh("box-a", "allowed")
        for cmd in ("ssh box-a 'ssh box-b id'", "ssh box-a ssh box-b id", "ssh -t u@box-a -- ssh box-b", "ssh box-a -J box-b id",
                    "ssh box-a \"bash -c 'scp /f box-b:/tmp'\"", "ssh box-a 'cd /x && rsync -a . u@box-b:/srv'",
                    "ssh box-a 'if true; then ssh box-b id; fi'", "ssh box-a 'for i in 1 2; do ssh box-b id; done'",
                    "ssh box-a 'cd /x\nssh box-b id'", "ssh -o RemoteCommand='ssh box-b id' box-a", "ssh box-a -o 'RemoteCommand ssh box-b id'",
                    "ssh other-host 'ssh box-b id'", "mosh box-a -- ssh box-b", "ssh box-a \"ssh box-a 'ssh box-b id'\""):
            with self.subTest(cmd=cmd):
                msg = self.refused(cmd)
                self.assertIn("box-b", msg)
                self.assertNotIn("box-a", msg)

    def test_a_remote_command_that_opens_no_ssh_passes(self):
        self.inv.set_agent_ssh("box-a", "allowed")
        for cmd in ("ssh box-a uptime", "ssh box-a 'echo ssh box-b'", "ssh box-a -p 22 'grep box-b /etc/hosts'"):
            with self.subTest(cmd=cmd):
                self.assertIsNone(self.hook(cmd), cmd)


class OperatorCli(Base):
    """hermes hw is the operator's: an agent may read with it, not change anything."""

    def test_every_way_to_run_a_change_is_refused(self):
        for cmd in OPERATOR_CLI:
            with self.subTest(cmd=cmd):
                self.assertIn("Ask the operator to run: hermes ", self.refused(cmd))
        self.assertTrue(self.refused("cd /x && sudo /opt/hermes hw lock box-a none").endswith("run: hermes hw lock box-a none"))

    def test_reading_and_other_hermes_commands_pass(self):
        for cmd in OPERATOR_CLI_READS:
            with self.subTest(cmd=cmd):
                self.assertIsNone(self.hook(cmd), cmd)

    def test_code_that_runs_a_change_is_refused_and_code_that_reads_passes(self):
        for code in ("subprocess.run(['hermes', 'hw', 'lock', 'box-a', 'none'])",
                     "subprocess.run([\n    'hermes',\n    'hw',\n    'retire',\n    'box-a',\n])",
                     "os.system('/x/bin/hermes -p lab hw contact box-a watched')"):
            with self.subTest(code=code):
                self.refused(code, "execute_code")
        for code in ("subprocess.run(['hermes', 'hw', 'notes', 'box-a'], capture_output=True)",
                     "os.system('hermes hw list')\nx = 'lock'", "open('/x/.hermes/hw')"):
            with self.subTest(code=code):
                self.assertIsNone(self.hook(code, "execute_code"), code)

    def test_it_holds_with_the_ssh_guard_off_and_an_empty_or_broken_inventory(self):
        self.enabled = False
        self.refused("hermes hw lock box-a none")
        self.enabled = True
        self.inv.save([])
        self.refused("hermes hw lock box-a none")
        ssh_guard.configure(inventory=lambda: (_ for _ in ()).throw(OSError("unreadable")))
        self.refused("hermes hw lock box-a none")

    def test_a_refusal_is_audited_with_a_hash_never_the_command(self):
        cmd = "hermes hw notes box-a secret-text-123"
        self.refused(cmd)
        [line] = self.audit()
        self.assertEqual((line["event"], line["tool"], line["session_id"], line["command_sha256"]),
                         ("operator_cli_refused", "terminal", "s1", hashlib.sha256(cmd.encode()).hexdigest()))
        self.assertNotIn("secret-text-123", self.audit_path.read_text())


class Registration(unittest.TestCase):
    def test_the_group_subscribes_the_guard_to_before_call_only(self):
        self.assertEqual([(s.hook, s.callback) for s in sdk_guard.group.subscriptions],
                         [(tool_hooks.before_call, sdk_guard.guard_ssh)])

    def test_a_plugin_reload_keeps_the_watched_jobs_and_a_tool_call_brings_a_live_session(self):
        self.addCleanup(agent_tools.configure)
        activate(self)
        watch = agent_tools._state["watch"]
        activate(self)
        self.assertIs(agent_tools._state["watch"], watch)
        with mock.patch.object(job_watch, "latest_session", None):
            before_call("terminal", {"command": "ls"})
            self.assertIsNotNone(job_watch.latest_session)

    def test_setup_turns_the_guard_on_unless_the_setting_is_off(self):
        self.assertIn("pre_tool_call", horos.plugin.declarations()["provides_hooks"])
        activate(self)
        self.assertTrue(ssh_guard._state["enabled"]())
        activate(self, {"ssh_guard": False})
        self.assertFalse(ssh_guard._state["enabled"]())


if __name__ == "__main__":
    unittest.main()
