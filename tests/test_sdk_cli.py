"""The hw command tree declared in sdk_cli.py: every command form through hermes_sdk's TestHost.

Synthetic machines and a temp inventory only; what would leave this host (agent, vault, CA, notify, probe) is faked. ROWS
runs top to bottom on one inventory, and its exit codes, stdout and stderr are the ones 2.3.0 gives.
"""

import argparse
import contextlib
import io
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from hermes_sdk import CliUI  # noqa: E402
from hermes_sdk.commands import CliCommand  # noqa: E402
from hermes_sdk.testing import TestHost  # noqa: E402

import horos  # noqa: E402
from horos import agent_lifecycle, agent_policy, bindings, cred_ca, credentials, oob_tools, probe, report  # noqa: E402
from horos.sdk_cli import group  # noqa: E402
from horos.store import Inventory  # noqa: E402

COMMANDS = {c.name: c for c in group.extensions if isinstance(c, CliCommand)}


def split(argv):
    """argv after ``hw`` -> (the declared command it names, the arguments left)."""
    words, rest = ["hw"], list(argv)
    while rest and " ".join([*words, rest[0]]) in COMMANDS:
        words.append(rest.pop(0))
    return " ".join(words), rest


def hw(*argv, ui=None):
    """Run ``hw ARGV`` through the declared tree -> the exit code. A usage error exits 2, as Hermes' parser does."""
    name, rest = split(argv)
    with TestHost(group, ui=ui) as host:
        try:
            return host.run_command(name, rest).status
        except argparse.ArgumentError as exc:
            raise SystemExit(2) from exc


def terminal(answer, prompts=None):
    """A CliUI that shows prompts and reads answers as Hermes does; ``answer`` None is end of input, nobody there."""
    def ask(prompt, default, _secret):
        if prompts is not None:
            prompts.append(prompt + (f" [{default}]" if default else "") + ": ")
        return None if answer is None else answer or default

    return CliUI(None, None, ask, None, None, interactive=answer is not None)


ENDS = ("ends on box-a:\n  job exec-1: make, running 61 s\n"
        "not shown, because the policy of box-a turns them off: terminals\n")
# (hw ..., exit code, stdout[, stderr[, what is typed at the prompt, the prompt]])
ROWS = [
    ('', 0,
     'hw: list|add|retire|type|lock|watch|contact|ssh|agent|report|import|migrate-contact|console|notes|team|perm|oob|discover|probe\n'),
    ('migrate-contact', 0,
     'would set old: contact watched\nskipped old-frozen: frozen (unlock, then migrate)\ndry run; nothing written (use --write)\n'),
    ('migrate-contact --write', 0,
     'migrated old: contact watched\nskipped old-frozen: frozen (unlock, then migrate)\nbackup: FILE\n'),
    ('add box-a lab ssh --id a1 --type dev --vault horos/a --vault horos/b --contact on-request', 0, 'added box-a\n'),
    ('add box-b lab none', 0, 'added box-b\n'),
    ('add box-b lab none', 1, '', "hw: 'box-b' (id 'box-b') already exists\n"),
    ('list', 0,
     'old\tattic\tproduction\tnone\twatched\tconsole=confirm\tagent=observe\tssh=blocked\tpolicy=-\n'
     'old-frozen\tattic\tproduction\tfrozen\tnever\tconsole=confirm\tagent=observe\tssh=blocked\tpolicy=-\n'
     'box-a\tlab\tdev\tnone\ton-request\tconsole=confirm\tagent=propose\tssh=blocked\tpolicy=-\n'
     'box-b\tlab\tproduction\tnone\tnever\tconsole=confirm\tagent=observe\tssh=blocked\tpolicy=-\n'),
    ('list --board lab --type dev --watched no --contact on-request', 0,
     'box-a\tlab\tdev\tnone\ton-request\tconsole=confirm\tagent=propose\tssh=blocked\tpolicy=-\n'),
    ('list --board nowhere', 0, '', 'hw: no machine matches\n'),
    ('list --watched yes', 0,
     'old\tattic\tproduction\tnone\twatched\tconsole=confirm\tagent=observe\tssh=blocked\tpolicy=-\n'),
    ('type box-b test', 0, 'ok\n'),
    ('board box-b lab-2', 0, 'ok\n'),
    ('lock box-b frozen', 0, 'ok\n'),
    ('board box-b lab', 1, '', "hw: 'box-b' is frozen; board change refused\n"),
    ('lock box-b none', 0, 'ok\n'),
    ('watch box-b on', 0, 'ok\n'),
    ('watch box-b off', 0, 'ok\n'),
    ('contact box-b on-request', 0, 'ok\n'),
    ('ssh box-b', 0, 'blocked\n'),
    ('ssh box-b allow', 0, 'box-b: agent ssh allowed\n'),
    ('ssh box-b block', 0, 'box-b: agent ssh blocked\n'),
    ('console box-a --kind ssh --kind url --ssh-alias box-a --url https://box-a.example.test/', 0, 'ok\n'),
    ('oob', 2, '', 'hw oob: show|set|rm|status|sensors|log|screen|power|boot\n'),
    ('oob set box-a bmc --kind redfish --url https://bmc.example.test --user root --ref bmc-a --cert-sha256 ' + 'ab' * 32
     + ' --serial idrac --serial-alias box-a', 0, 'ok\n'),
    ('oob show box-a', 0,
     '{"bmc": {"cert_sha256": "' + 'ab' * 32 + '", "kind": "redfish", "ref": "bmc-a", "serial": "idrac", "serial_alias": "box-a", '
     '"url": "https://bmc.example.test", "user": "root"}}\n'),
    ('oob status box-a', 0, '{"did": "status", "value": null}\n'),
    ('oob sensors box-a', 0, '{"did": "sensors", "value": null}\n'),
    ('oob log box-a', 0, '{"did": "log", "value": null}\n'),
    ('oob screen box-a shot.png', 0, 'saved shot.png (png)\n'),
    ('oob boot box-a bios', 0, '{"did": "boot", "value": "bios"}\n'),
    ('oob power box-a reset', 1, '', 'hw: not confirmed; nothing changed\n', 'n', 'reset box-a? What runs on it ends. [y/N]: '),
    ('oob power box-a reset --yes', 0, '{"did": "power", "value": "reset"}\n'),
    ('oob rm box-a bmc', 0, 'ok\n'),
    ('perm', 2, '', 'hw perm: list|set|rm\n'),
    ('perm set coder --machine box-a --allow oob_power --deny exec --clear sudo', 0,
     'saved the permissions of coder on box-a\n'),
    ('perm rm coder --machine box-a', 0, 'removed the permissions set for coder on box-a\n'),
    ('perm list', 0,
     '{"agents": {}, "defaults": {"exec": true, "fs_read": true, "fs_write": true, '
     '"oob_console": false, "oob_power": false, "oob_read": true, "proc": true, "pty": true, "script": true, "stats": true, '
     '"sudo": true}}\n'),
    ('notes box-a rack-4', 0, 'ok\n'),
    ('notes box-a', 0, 'rack-4\n'),
    ('notes box-a --clear', 0, 'ok\n'),
    ('notes box-a', 0, '\n'),
    ('import {tmp}/seed.yaml', 0, 'imported: box-c; skipped: none\n'),
    ('import {tmp}/missing.yaml', 1,
     '', "hw: cannot read seed file: [Errno 2] No such file or directory: '{tmp}/missing.yaml'\n"),
    ('report', 0, 'report as md\n'),
    ('report --format json --notify', 0, 'report as json\nnotified\n'),
    ('discover', 0, 'discovery is off (plugins.entries.horos.settings.discovery=false)\n'),
    ('probe box-a', 0, '{"probed": ["box-a"]}\n'),
    ('probe nope', 1, '', "hw: unknown machine 'nope'\n"),
    ('bindings', 0, '{"bindings": [{"backend": "horos", "bound": true, "machine": "box-a", "profile": "coder"}]}\n'),
    ('bind coder box-a', 0, 'bound coder to box-a\n'),
    ('bind nope box-a', 1, '', "hw: unknown hermes profile 'nope'\n"),
    ('unbind coder', 0, 'unbound coder\n'),
    ('unbind nope', 1, '', "hw: unknown hermes profile 'nope'\n"),
    ('team', 2, '', 'hw team: list|add|set|rm\n'),
    ('team list', 0, '[]\n'),
    ('team add ops --board lab --board lab-2 --kanban k --agent coder', 0, 'added team ops\n'),
    ('team set ops --board lab --kanban k1 --kanban k2 --agent coder --agent writer', 0, 'updated team ops\n'),
    ('team list', 0,
     '[{"hardware_boards": ["lab"], "kanban_boards": ["k1", "k2"], "name": "ops", "profiles": ["coder", "writer"]}]\n'),
    ('team rm ops', 0, 'removed team ops\n'),
    ('team rm ops', 1, '', "hw: unknown team 'ops'\n"),
    ('agent install box-a', 1, '', 'hw: not confirmed; nothing changed\n', 'n',
     'install the agent on box-a via box-a (u@192.0.2.1:22)? It is copied there over ssh and runs as that login. [y/N]: '),
    ('agent install box-a --yes --unit background', 0, 'installed box-a: 0.3.0 (background, run as u)\n'),
    ('agent install box-a', 1,
     ENDS,
     'hw: not confirmed; nothing changed\n',
     'n',
     'install the agent on box-a via box-a (u@192.0.2.1:22)? Running background jobs and PTY sessions on it end. [y/N]: '),
    ('agent install box-a', 0,
     ENDS + 'installed box-a: 0.3.0 (auto unit, run as u)\n',
     '',
     'y',
     'install the agent on box-a via box-a (u@192.0.2.1:22)? Running background jobs and PTY sessions on it end. [y/N]: '),
    ('agent upgrade box-a', 1,
     ENDS,
     'hw: not confirmed; nothing changed\n',
     None,
     'upgrade the agent on box-a via box-a (u@192.0.2.1:22)? Running background jobs and PTY sessions on it end. [y/N]: '),
    ('agent upgrade box-a', 1,
     ENDS,
     'hw: not confirmed; nothing changed\n',
     '',
     'upgrade the agent on box-a via box-a (u@192.0.2.1:22)? Running background jobs and PTY sessions on it end. [y/N]: '),
    ('agent upgrade --yes box-a --unit user', 0,
     ENDS + 'upgraded box-a: 0.3.0 (user unit, run as u)\nnote: the install turned linger on for u on box-a (undo: loginctl disable-linger u)\n'),
    ('agent status box-a', 0,
     '{"agent": {"state": "installed", "version": "0.3.0"}, "contact": "connected", "machine": "box-a", "pinned_sha256": null}\n'),
    ('agent jobs box-a', 0,
     'exec-1\tjob\trunning\t61 s\tmake\n', 'hw: the policy of box-a turns terminals off, so they are not listed\n'),
    ('agent log box-a', 0, '50 lines\n{"a": 2, "b": 1}\n'),
    ('agent log box-a --lines 2', 0, '2 lines\n{"a": 2, "b": 1}\n'),
    ('agent policy box-b', 0, '{"preset": "test"}\n'),
    ('agent policy box-a --preset full', 0, '{"policy": null, "preset": "full"}\n'),
    ('agent policy box-a --file {tmp}/policy.json', 0, '{"policy": "operate", "preset": null}\n'),
    ('agent policy box-a --file {tmp}/missing.json', 1,
     '', "hw: cannot read the policy file: [Errno 2] No such file or directory: '{tmp}/missing.json'\n"),
    ('cred', 2, '', 'hw cred: list|due|add|adopt|edit|retire|mark-rotated|plan|rotate|resume|rollback|issue|ca|ca-check\n'),
    ('cred list', 0, ''),
    ('cred add box-a key --kind ssh-key --ref horos/key --purpose login --interval-days 90 --expires 2099-01-01 --login-user u --also-on box-b', 0,
     'added box-a/key\n'),
    ('cred add box-a key --kind ssh-key --ref horos/key', 1, '', "hw cred: credential 'key' already exists on 'box-a'\n"),
    ('cred adopt box-a horos/a --kind token --id tok', 0, 'adopted horos/a as box-a/tok\n'),
    ('cred adopt box-a nope --kind token', 1, '', "hw cred: 'nope' is not one of 'box-a''s vault refs\n"),
    ('cred edit box-a tok --purpose api --ref horos/b --expires 2020-01-01 --interval-days 30 --warn-days 5', 0, 'ok\n'),
    ('cred mark-rotated box-a tok --date 2026-01-02', 0, 'ok\n'),
    ('cred mark-rotated box-a tok --date nope', 1, '', 'hw cred: --date must be an ISO date (YYYY-MM-DD)\n'),
    ('cred list', 0,
     'box-a\tkey\tssh-key\tok\t2099-01-01\t-\thoros/key\nbox-a\ttok\ttoken\texpired\t2020-01-01\t2026-01-02\thoros/b\n'),
    ('cred list box-a --kind token', 0, 'box-a\ttok\ttoken\texpired\t2020-01-01\t2026-01-02\thoros/b\n'),
    ('cred list --status retired', 0, ''),
    ('cred due', 0, 'box-a\ttok\ttoken\texpired\t2020-01-01\t2026-01-02\thoros/b\n'),
    ('cred due --within 0', 0, 'box-a\ttok\ttoken\texpired\t2020-01-01\t2026-01-02\thoros/b\n'),
    ('cred plan box-a key', 0, 'plan online=True gates=None\n'),
    ('cred plan box-a key --offline', 0, 'plan online=False gates=None\n'),
    ('cred plan box-a nope', 1, '', "hw cred: unknown credential 'nope' on 'box-a'\n"),
    ('cred rotate box-a key', 2, '', 'hw cred: rotate needs --yes (or a terminal to type yes)\n'),
    ('cred rotate box-a key --dry-run', 0, 'plan online=True gates=None\n'),
    ('cred rotate box-a key --yes', 0, 'plan online=False gates=None\nrotated box-a/key state=active old=- new=None\n'),
    ('cred rotate box-a key', 0,
     'plan online=False gates=None\nrotated box-a/key state=active old=- new=None\n',
     '',
     'yes',
     'type yes to rotate box-a/key: '),
    ('cred rotate box-a key', 3,
     'plan online=False gates=None\n', 'hw cred: not confirmed; nothing changed\n', 'y', 'type yes to rotate box-a/key: '),
    ('cred rotate box-a key', 3,
     'plan online=False gates=None\n', 'hw cred: not confirmed; nothing changed\n', '', 'type yes to rotate box-a/key: '),
    ('cred resume box-a key', 2, '', 'hw cred: resume needs --yes (or a terminal to type yes)\n'),
    ('cred resume box-a key --yes', 4, 'rolled_back box-a/key state=active old=- new=SHA256:n failed_step=5 error=None\n'),
    ('cred resume box-a key', 4,
     'rolled_back box-a/key state=active old=- new=SHA256:n failed_step=5 error=None\n',
     '',
     'yes',
     'type yes to resume box-a/key: '),
    ('cred rollback box-a key', 2, '', 'hw cred: rollback needs --yes (or a terminal to type yes)\n'),
    ('cred rollback box-a key --yes', 5, 'failed box-a/key state=active old=- new=SHA256:n failed_step=5 error=None\n'),
    ('cred rollback box-a key', 3,
     '', 'hw cred: not confirmed; nothing changed\n', 'no', 'type yes to rollback box-a/key: '),
    ('cred issue box-a key', 3,
     'issue user certificate box-a/key: principals u, validity 1h, signer ca\n', '', None, 'Issue it? [y/N]: '),
    ('cred issue box-a key', 3,
     'issue user certificate box-a/key: principals u, validity 1h, signer ca\n', '', 'n', 'Issue it? [y/N]: '),
    ('cred issue box-a key', 0,
     'issue user certificate box-a/key: principals u, validity 1h, signer ca\nissued box-a/key serial=1 principals=u not_after=later\n',
     '',
     'y',
     'Issue it? [y/N]: '),
    ('cred issue box-a key', 3, 'issue user certificate box-a/key: principals u, validity 1h, signer ca\n', '', 'yes',
     'Issue it? [y/N]: '),
    ('cred issue box-a key --yes --host', 0,
     'issue host certificate box-a/key: principals u, validity 1h, signer ca\nissued box-a/key serial=1 principals=u not_after=later\n'),
    ('cred ca-check box-a', 1, '', "hw cred: no ssh-cert credential on 'box-a'\n"),
    ('cred add box-a cert --kind ssh-cert --ref horos/ca --login-user u', 0, 'added box-a/cert\n'),
    ('cred ca box-a cert --signer command --pubkey /none.pub --principal u --validity 1h --sign-with s --ca-public-key /none.pub'
     ' --auto-renew on --host-certs on --host-principal h', 1, '', 'hw cred: the CA public key is not readable\n'),
    ('cred ca box-a key --signer vault', 1, '',
     "hw cred: 'key' is a ssh-key credential; certificates need --kind ssh-cert\n"),
    ('cred ca-check box-a', 0, '== box-a/cert\nchecklist\ncert\n'),
    ('cred ca-check box-a --id cert', 0, '== box-a/cert\nchecklist\ncert\n'),
    ('cred ca-check box-a --id key', 1, '', "hw cred: no ssh-cert credential on 'box-a'\n"),
    ('type box-a production', 0, 'ok\n'),
    ('cred rotate box-a key --yes', 3,
     'plan online=False gates=None\n', 'hw cred: box-a is production/restricted: pass --yes and --confirm-id box-a\n'),
    ('cred rotate box-a key --yes --confirm-id box-a', 0,
     'plan online=False gates=None\nrotated box-a/key state=active old=- new=box-a\n'),
    ('cred resume box-a key --yes --confirm-id box-a', 4,
     'rolled_back box-a/key state=active old=- new=SHA256:n failed_step=5 error=box-a\n'),
    ('cred rollback box-a key --yes', 3, '', 'hw cred: box-a is production/restricted: pass --yes and --confirm-id box-a\n'),
    ('cred rollback box-a key --yes --confirm-id box-a', 5,
     'failed box-a/key state=active old=- new=SHA256:n failed_step=5 error=box-a\n'),
    ('lock box-a frozen', 0, 'ok\n'),
    ('cred rotate box-a key --dry-run', 3, 'plan online=True gates=frozen\n'),
    ('cred rotate box-a key --yes', 3, 'plan online=False gates=frozen\n'),
    ('cred retire box-a tok', 3, '', "hw cred: 'box-a' is frozen; credential retire refused\n"),
    ('lock box-a none', 0, 'ok\n'),
    ('cred retire box-a tok', 0, 'ok\n'),
    ('cred list --status retired', 0, 'box-a\ttok\ttoken\tretired\t2020-01-01\t2026-01-02\thoros/b\n'),
    ('retire box-b', 0, 'retired box-b\n'),
    ('retire box-b', 1, '', "hw: unknown machine 'box-b'\n"),
    ('retire box-a', 1,
     ENDS,
     'hw: not confirmed; nothing changed\n',
     None,
     'uninstall the agent and retire box-a via box-a (u@192.0.2.1:22)? '
     'Running background jobs and PTY sessions on it end. [y/N]: '),
    ('agent uninstall box-a --yes', 0, ENDS + 'uninstalled the agent on box-a\n'),
    ('agent install box-a --yes', 0, 'installed box-a: 0.3.0 (auto unit, run as u)\n'),
    ('agent uninstall box-a --yes --force-forget', 0, ENDS + 'forgot box-a\n'),
    ('agent install box-a --yes', 0, 'installed box-a: 0.3.0 (auto unit, run as u)\n'),
    ('retire box-a --yes --force-forget', 0, ENDS + 'forgot box-a\nretired box-a\n'),
]


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        (self.tmp / ".ssh").mkdir()
        (self.tmp / ".ssh/config").write_text("Host box-a\n  User u\n  HostName 192.0.2.1\n  Port 22\n")
        (self.tmp / "seed.yaml").write_text("records:\n  - {id: box-c, machine: box-c, board: lab}\n")
        (self.tmp / "policy.json").write_text(json.dumps(agent_policy.preset_named("operate")))
        self.inv = Inventory(self.tmp / "inventory.yaml")
        coder = self.tmp / "profiles/coder"
        coder.mkdir(parents=True)
        (coder / "config.yaml").write_text(json.dumps({"plugins": {"entries": {"horos": {
            "settings": {"inventory_path": str(self.inv.path)}}}}}))
        cfg = {**horos._CFG, "inventory_path": str(self.inv.path), "notify_target": "https://notify.example.test/"}
        rotated = {"outcome": "rotated", "machine": "box-a", "cred": "key", "state": "active", "old_fp": None,
                   "new_fp": "SHA256:n", "failed_step": None, "error": None}

        def done(_life, _machine, unit="auto"):
            return {"version": "0.3.0", "unit": unit, "run_as": "u", "linger_enabled": unit == "user"}

        def uninstall(life, machine, force=False):
            life.inv.set_agent(machine, None)
            return {"warning": f"forgot {machine}"} if force else {}

        def recover(_rec, _cred, _actor, _env, how, **kw):
            return {**rotated, "outcome": "rolled_back" if how == "resume" else "failed", "failed_step": 5,
                    "error": str(kw["confirm_id"])}

        for target in (
                mock.patch.dict(os.environ, {"HERMES_HOME": str(self.tmp), "HOME": str(self.tmp)}),
                mock.patch.dict(horos._state, {
                    "cfg": cfg, "hermes_root": self.tmp,
                    "hermes_runner": lambda argv: subprocess.CompletedProcess(argv, 0, "", "")}),
                mock.patch.multiple(agent_lifecycle.Lifecycle, install=done, upgrade=done, uninstall=uninstall),
                mock.patch.multiple(
                    horos.cli,
                    agent_jobs=lambda *_: {"jobs": [{"handle": "exec-1", "argv": ["make"], "running": True,
                                                     "duration_ms": 61_000}], "terminals": [], "hidden": ["terminals"]},
                    agent_log_tail=lambda _inv, _machine, _env, lines: [f"{lines} lines", {"b": 1, "a": 2}],
                    agent_policy_view=lambda rec: {"preset": rec["type"]},
                    agent_policy_set=lambda _inv, _machine, _env, policy, preset: {
                        "policy": policy and policy["preset"], "preset": preset}),
                mock.patch.multiple(report, render=lambda _inv, fmt, _health: f"report as {fmt}",
                                    notify=lambda _text, target: bool(target)),
                mock.patch.object(oob_tools, "operate", lambda _rec, op, value=None, **_kw: (
                    ("redfish", b"\x89PNG", "") if op == "screen" else {"did": op, "value": value})),
                mock.patch.object(pathlib.Path, "write_bytes", lambda _path, data: len(data)),
                mock.patch.object(probe, "run", lambda inv, only=None: {"probed": [inv.get(only)["machine"]]}),
                mock.patch.object(bindings, "list_bindings", lambda _root=None: [
                    {"profile": "coder", "backend": "horos", "machine": "box-a", "bound": True}]),
                mock.patch.multiple(
                    credentials,
                    issue_plan=lambda rec, cred, actor, **kw: {"gates": credentials.gates(rec, cred, actor),
                                                               "online": "vault" in kw},
                    render_plan=lambda p: f"plan online={p['online']} gates={p['gates']['reason']}",
                    apply=lambda *_, **kw: {**rotated, "new_fp": str(kw["confirm_id"])}, recover=recover),
                mock.patch.multiple(
                    cred_ca, ca_check=lambda _rec, cred, **_: ["checklist", cred["id"]],
                    describe=lambda _rec, _cred, host: {"type": "host" if host else "user", "principals": ["u"],
                                                        "validity": "1h", "signer": "ca"},
                    issue=lambda *_, **__: {"serial": 1, "principals": ["u"], "not_after": "later"})):
            target.start()
            self.addCleanup(target.stop)

    def run_hw(self, line, ui=None):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = hw(*line.replace("{tmp}", str(self.tmp)).split(), ui=ui)
        clean = [re.sub("(?m)^backup: .*", "backup: FILE", t.getvalue().replace(str(self.tmp), "{tmp}")) for t in (out, err)]
        return rc, *clean


class Commands(Base):
    def test_every_command_form(self):
        self.inv.save([{"machine": "old", "board": "attic", "access": "none", "watched": True},
                       {"machine": "old-frozen", "board": "attic", "access": "none", "lock": "frozen"}])
        for line, rc, out, *more in ROWS:
            err, answer, prompt = (*more, *("", None, None)[len(more):])
            prompts = []
            with self.subTest(hw=line, answer=answer):
                self.assertEqual(self.run_hw(line, terminal(answer, prompts)), (rc, out, err))
                self.assertEqual(prompts, [prompt] if prompt else [])
            if line.startswith("agent install") and rc == 0:  # what a real install leaves in the record
                self.inv.set_agent("box-a", {"state": "installed", "version": "0.3.0"})
                self.inv.set_contact("box-a", "connected", operator=True)

    def test_a_machine_gone_from_the_ssh_config_is_only_forgotten_when_forced(self):
        self.run_hw("add box-a lab ssh --type dev")
        self.run_hw("console box-a --kind ssh --ssh-alias box-a")
        self.inv.set_agent("box-a", {"state": "installed", "version": "0.3.0"})
        self.inv.set_contact("box-a", "connected", operator=True)
        (self.tmp / ".ssh/config").write_text("")
        for line in ("agent uninstall box-a --yes", "retire box-a --yes"):
            rc, _out, err = self.run_hw(line)
            self.assertEqual(rc, 1)
            self.assertIn("--force-forget", err)
        prompts = []
        rc, out, err = self.run_hw("retire box-a --force-forget", terminal("n", prompts))
        self.assertEqual((rc, out), (1, ""))
        self.assertIn("nothing changed", err)
        self.assertIn("without contacting it", prompts[0])
        self.assertEqual(self.run_hw("retire box-a --force-forget", terminal("y", []))[:2], (0, "forgot box-a\nretired box-a\n"))

    def test_an_empty_inventory_says_how_to_add_a_machine(self):
        self.inv.save([])
        rc, out, err = self.run_hw("list")
        self.assertEqual((rc, out), (0, ""))
        self.assertIn("hw add <machine> <board> ssh", err)

    def test_the_rows_use_every_command_and_every_option_shown_in_help(self):
        used = {}
        for line, *_ in ROWS:
            name, rest = split(line.split())
            used.setdefault(name, set()).update(a for a in rest if a.startswith("--"))
        used["hw agent"] = set()  # prints usage; test_usage_errors_exit_2
        self.assertEqual(used, {name: {a.name for a in c.arguments if a.is_option and not a.hidden}
                                for name, c in COMMANDS.items()})

    def test_every_agent_action_takes_every_agent_option(self):
        options = "--preset full --file f --lines 3 --yes --force-forget --unit user".split()
        for action in ("install", "upgrade", "uninstall", "status", "jobs", "policy", "log"):
            with self.subTest(action=action), mock.patch.object(horos.cli, "cli", return_value=0) as cli:
                self.assertEqual(hw("agent", action, "box-a", *options), 0)
                args = cli.call_args.args[0]
                self.assertEqual((args.hw_command, args.action, args.machine, args.preset, args.file, args.lines, args.yes,
                                  args.force_forget, args.unit), ("agent", action, "box-a", "full", "f", 3, True, True, "user"))

    def test_every_field_option_reaches_the_record(self):
        for line in ("add box-b lab none", "add box-a lab ssh --id a1 --type dev --vault v1 --vault v2",
                     "console box-a --kind ssh --kind url --ssh-alias alias-a --url https://box-a.example.test/",
                     "cred add box-a key --kind ssh-key --ref v1 --purpose login --interval-days 90 --expires 2099-01-01 "
                     "--login-user u --also-on box-b", "cred adopt box-a v2 --kind token --id tok",
                     "cred edit box-a tok --purpose api --ref v3 --expires 2098-01-01 --interval-days 30 --warn-days 5",
                     "cred mark-rotated box-a tok --date 2026-01-02"):
            self.assertEqual(self.run_hw(line)[0], 0, line)
        rec = self.inv.get("box-a")
        self.assertEqual((rec["id"], rec["type"], rec["vault"]), ("a1", "dev", ["v1", "v2"]))
        self.assertEqual(rec["console"], {"kinds": ["ssh", "url"], "ssh_alias": "alias-a", "url": "https://box-a.example.test/"})
        key, tok = rec["credentials"]
        self.assertEqual({k: key[k] for k in ("id", "kind", "vault_ref", "purpose", "expires", "login_user", "also_on")},
                         {"id": "key", "kind": "ssh-key", "vault_ref": "v1", "purpose": "login", "expires": "2099-01-01",
                          "login_user": "u", "also_on": ["box-b"]})
        self.assertEqual(key["rotation"]["interval_days"], 90)
        self.assertEqual({k: tok[k] for k in ("purpose", "vault_ref", "expires", "last_rotated")},
                         {"purpose": "api", "vault_ref": "v3", "expires": "2098-01-01", "last_rotated": "2026-01-02"})
        self.assertEqual((tok["rotation"]["interval_days"], tok["rotation"]["warn_days"]), (30, 5))

    def test_usage_errors_exit_2(self):
        for line, err in (("agent", "hw agent: install|upgrade|uninstall|status|jobs|policy|log\n"),
                          ("cred add box-a k", "hw cred add: the following arguments are required: --kind, --ref\n"),
                          ("cred add box-a k --kind token", "hw cred add: the following arguments are required: --ref\n"),
                          ("cred adopt box-a v", "hw cred adopt: the following arguments are required: --kind\n")):
            with self.subTest(hw=line):
                self.assertEqual(self.run_hw(line), (2, "", err))
        for line in ("add box-a", "watch box-a maybe", "contact box-a sometimes", "ssh box-a yes", "list --watched maybe",
                     "agent install", "agent install box-a --unit cron", "agent policy box-a --preset bogus",
                     "agent log box-a --lines many", "agent restart box-a", "report --format html", "console box-a --kind rdp",
                     "cred add box-a k --kind pin --ref v", "cred due --within soon", "bogus"):
            with self.subTest(hw=line), self.assertRaises(SystemExit) as cm:
                self.run_hw(line)
            self.assertEqual(cm.exception.code, 2)
        self.assertEqual(self.inv.list(), [])


if __name__ == "__main__":
    unittest.main()
