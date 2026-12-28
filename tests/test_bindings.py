"""R2-04 P1: bindings.py (which Hermes profiles run their terminal on a machine) and the hw bindings/bind/unbind CLI.

A fake Hermes root with a default profile and named profiles; bind/unbind go through an injected runner that applies
``hermes [-p P] config set|unset`` to the fake config.yaml files. Synthetic machines only; no real hermes is run.
"""

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import yaml  # noqa: E402

import horos  # noqa: E402
from horos import bindings  # noqa: E402
from horos.console import Audit  # noqa: E402
from horos.store import HorosError, Inventory  # noqa: E402
from tests.activated import activate  # noqa: E402
from tests.test_sdk_cli import hw  # noqa: E402

BOUND = {"terminal": {"backend": "horos"},
         "plugins": {"entries": {"horos": {"settings": {"terminal_machine": "box-a"}}}}}


def write_profile(root, name, cfg):
    d = Path(root) if name == "default" else Path(root) / "profiles" / name
    d.mkdir(parents=True, exist_ok=True)
    if cfg is not None:
        (d / "config.yaml").write_text(yaml.safe_dump(cfg))


class FakeHermes:
    """Runner: records every argv and applies ``hermes [-p P] config set KEY VALUE|unset KEY`` to the fake root."""

    def __init__(self, root, fail_on=None):
        self.root, self.calls, self.fail_on = Path(root), [], fail_on

    def __call__(self, argv):
        self.calls.append(list(argv))
        if self.fail_on is not None and len(self.calls) == self.fail_on:
            return subprocess.CompletedProcess(argv, 1, "", "boom")
        rest = argv[1:]
        name = "default"
        if rest[0] == "-p":
            name, rest = rest[1], rest[2:]
        assert rest[0] == "config", argv
        path = (self.root if name == "default" else self.root / "profiles" / name) / "config.yaml"
        cfg = yaml.safe_load(path.read_text()) or {}
        keys = rest[2].split(".")
        node = cfg
        for k in keys[:-1]:
            node = node.setdefault(k, {})
        if rest[1] == "set":
            node[keys[-1]] = rest[3]
        else:
            node.pop(keys[-1], None)
        path.write_text(yaml.safe_dump(cfg))
        return subprocess.CompletedProcess(argv, 0, "", "")


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="horos bind ")  # a space in the path on purpose
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.root = self.tmp / "hermes root"
        write_profile(self.root, "default", {**BOUND, "plugins": {"entries": {"horos": {"settings": {
            "terminal_machine": "box-a", "shared_with": ["coder", "noconfig"]}}}}})
        write_profile(self.root, "coder", {"terminal": {"backend": "local"}})
        write_profile(self.root, "ops", {**BOUND, "plugins": {"entries": {"horos": {"settings": {"terminal_machine": "box-w"}}}}})
        write_profile(self.root, "noconfig", {})
        (self.root / "profiles" / "ghost").mkdir()  # a dir without a config.yaml is no profile
        self.inv = Inventory(self.root / "plugin-data/horos/inventory.yaml")
        self.inv.add("box-a", "board-x", "ssh")
        self.inv.add("box-w", "board-x", "ssh")
        self.audit = Audit(self.tmp / "audit.jsonl")
        self.who = {"user_id": "op", "provider": "test"}
        self.hermes = FakeHermes(self.root)

    def audited(self):
        p = self.audit.path
        return [json.loads(line) for line in p.read_text().splitlines()] if p.exists() else []

    def bind(self, profile, machine, **kw):
        return bindings.bind(self.inv, profile, machine, audit=self.audit, who=self.who, runner=self.hermes,
                             root=self.root, **kw)

    def unbind(self, profile, **kw):
        return bindings.unbind(profile, audit=self.audit, who=self.who, runner=self.hermes, root=self.root, **kw)


class Listing(Base):
    def test_every_profile_with_its_backend_machine_and_bound_flag(self):
        got = {b["profile"]: b for b in bindings.list_bindings(self.root)}
        self.assertEqual(list(got), ["default", "coder", "noconfig", "ops"])  # default first; ghost has no config.yaml
        self.assertEqual(got["default"], {"profile": "default", "backend": "horos", "machine": "box-a", "bound": True})
        self.assertEqual(got["ops"]["machine"], "box-w")
        self.assertEqual((got["coder"]["backend"], got["coder"]["machine"], got["coder"]["bound"]), ("local", None, False))
        self.assertEqual((got["noconfig"]["backend"], got["noconfig"]["bound"]), (None, False))

    def test_bound_means_backend_horos_not_just_a_machine_setting(self):
        write_profile(self.root, "half", {"terminal": {"backend": "local"}, "plugins": BOUND["plugins"]})
        half = next(b for b in bindings.list_bindings(self.root) if b["profile"] == "half")
        self.assertEqual((half["bound"], half["machine"]), (False, "box-a"))
        self.assertEqual(bindings.bound_agents("box-a", self.root), ["default"])
        self.assertEqual(bindings.bound_agents("box-w", self.root), ["ops"])

    def test_an_unreadable_config_is_unbound_not_a_crash(self):
        (self.root / "profiles" / "coder" / "config.yaml").write_text("{ not: [yaml")
        coder = next(b for b in bindings.list_bindings(self.root) if b["profile"] == "coder")
        self.assertEqual((coder["backend"], coder["bound"]), (None, False))

    def test_a_root_without_profiles_lists_the_default_only(self):
        write_profile(self.tmp / "bare", "default", None)
        self.assertEqual([b["profile"] for b in bindings.list_bindings(self.tmp / "bare")], ["default"])


class BindUnbind(Base):
    def test_child_gets_only_cli_environment_and_root(self):
        keep = {"PATH": "/bin", "HOME": str(self.tmp), "LANG": "C", "LC_ALL": "C", "LC_MESSAGES": "C",
                "TMPDIR": str(self.tmp), "USER": "op", "LOGNAME": "op", "HERMES_DATA_DIR_SUFFIX": "-test"}
        private = dict.fromkeys(("BW_SESSION", "HERMES_PROFILE", "HERMES_PROFILE_NAME", "HERMES_KANBAN_TASK",
                                 "HERMES_KANBAN_BOARD", "API_TOKEN", "LC_SECRET"), "private")
        with mock.patch.dict(os.environ, {**keep, **private, "HERMES_HOME": str(self.root / "profiles/coder")}, clear=True):
            child = bindings.run_hermes(["/usr/bin/env"])
        self.assertEqual(dict(line.split("=", 1) for line in child.stdout.splitlines()), {**keep, "HERMES_HOME": str(self.root)})

    def test_failed_second_write_restores_the_original_backend(self):
        for name, operation in (("coder", lambda: self.bind("coder", "box-a")),
                                ("noconfig", lambda: self.bind("noconfig", "box-w")),
                                ("ops", lambda: self.unbind("ops"))):
            with self.subTest(profile=name):
                before = bindings.list_bindings(self.root)
                self.hermes = FakeHermes(self.root, fail_on=2)
                with self.assertRaisesRegex(HorosError, "boom"):
                    operation()
                self.assertEqual(bindings.list_bindings(self.root), before)
                self.assertEqual(self.audited(), [])

    def test_bind_issues_exactly_the_documented_argv_and_the_config_follows(self):
        out = self.bind("coder", "box-a")
        self.assertEqual(self.hermes.calls, [
            ["hermes", "-p", "coder", "config", "set", "terminal.backend", "horos"],
            ["hermes", "-p", "coder", "config", "set", "plugins.entries.horos.settings.terminal_machine", "box-a"]])
        self.assertEqual(out, {"profile": "coder", "machine": "box-a", "backend": "horos", "bound": True})
        self.assertEqual(bindings.bound_agents("box-a", self.root), ["default", "coder"])

    def test_explicit_default_does_not_follow_the_active_profile(self):
        (self.root / "active_profile").write_text("coder")
        self.bind("default", "box-w")
        self.assertEqual(self.hermes.calls[0], ["hermes", "-p", "default", "config", "set", "terminal.backend", "horos"])
        self.assertEqual(bindings.bound_agents("box-w", self.root), ["default", "ops"])

    def test_unbind_unsets_both_keys(self):
        out = self.unbind("ops")
        self.assertEqual(self.hermes.calls, [
            ["hermes", "-p", "ops", "config", "unset", "terminal.backend"],
            ["hermes", "-p", "ops", "config", "unset", "plugins.entries.horos.settings.terminal_machine"]])
        self.assertEqual(out, {"profile": "ops", "machine": None, "backend": None, "bound": False})
        self.assertEqual(bindings.bound_agents("box-w", self.root), [])

    def test_unbind_for_a_machine_refuses_a_profile_bound_elsewhere_or_not_at_all(self):
        for profile in ("ops", "coder"):
            with self.subTest(profile=profile), self.assertRaises(HorosError):
                self.unbind(profile, machine="box-a")
        self.assertEqual(self.hermes.calls, [])
        self.unbind("ops", machine="box-w")
        self.assertEqual(len(self.hermes.calls), 2)

    def test_an_unknown_profile_or_machine_is_refused_before_hermes_runs(self):
        for call in (lambda: self.bind("nope", "box-a"), lambda: self.bind("coder", "nope"),
                     lambda: self.bind("../etc", "box-a"), lambda: self.bind("ghost", "box-a"),
                     lambda: self.unbind("nope")):
            with self.subTest(), self.assertRaises(HorosError):
                call()
        self.assertEqual((self.hermes.calls, self.audited()), ([], []))

    def test_audit_lines_name_profile_machine_and_actor(self):
        self.bind("coder", "box-a")
        self.unbind("coder")
        bound, unbound = self.audited()
        self.assertEqual((bound["event"], bound["profile"], bound["machine"], bound["who"]),
                         ("agent_bound", "coder", "box-a", self.who))
        self.assertEqual((unbound["event"], unbound["profile"], unbound["machine"], unbound["who"]),
                         ("agent_unbound", "coder", "box-a", self.who))  # the machine it was bound to

    def test_a_failing_hermes_is_an_error_with_its_text_and_no_audit_line(self):
        self.hermes = FakeHermes(self.root, fail_on=1)
        with self.assertRaisesRegex(HorosError, "boom"):
            self.bind("coder", "box-a")
        self.assertEqual(len(self.hermes.calls), 1)  # the second set never ran
        self.assertEqual(self.audited(), [])

    def test_a_missing_hermes_binary_is_an_error(self):
        def gone(argv):
            raise FileNotFoundError("hermes")
        self.hermes = gone
        with self.assertRaisesRegex(HorosError, "not found"):
            self.bind("coder", "box-a")

    def test_the_default_runner_passes_an_argv_list_and_never_a_shell(self):
        with mock.patch.object(bindings.subprocess, "run",
                               return_value=subprocess.CompletedProcess([], 0, "", "")) as run:
            bindings.bind(self.inv, "coder", "box-a", audit=self.audit, who=self.who, root=self.root)
        self.assertEqual(run.call_count, 2)
        for call in run.call_args_list:
            self.assertIsInstance(call.args[0], list)
            self.assertIs(call.kwargs["shell"], False)
            self.assertEqual(call.kwargs["timeout"], bindings.TIMEOUT_S)
            self.assertEqual(call.kwargs["env"]["HERMES_HOME"], str(self.root))


def hw_cli(case, inv_path):
    """The plugin running for one test case; -> run(*argv) -> (rc, output) through the declared hw tree."""
    activate(case, {"inventory_path": str(inv_path)})

    def run(*argv, ui=None):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            rc = hw(*argv, ui=ui)
        return rc, out.getvalue()
    return run


class Cli(Base):
    def test_shared_profiles_bind_and_see_only_their_teams_boards(self):
        with mock.patch.dict(os.environ, {"HERMES_HOME": str(self.root), "HERMES_KANBAN_BOARD": ""}):
            activate(self, profile_home=self.root)
            self.assertEqual(self.cli("board", "box-w", "board-y")[0], 0)
            for name, board in (("coder", "board-x"), ("noconfig", "board-y")):
                self.assertEqual(self.cli("team", "add", name, "--board", board, "--agent", name)[0], 0)
            rc, out = self.cli("bind", "coder", "box-w")
            self.assertEqual(rc, 1)
            self.assertIn("team scope", out)
            self.assertEqual(self.hermes.calls, [])
            self.assertEqual(self.cli("bind", "coder", "box-a")[0], 0)
            for name, visible in (("coder", "box-a"), ("noconfig", "box-w")):
                served = activate(self, profile=name, profile_home=self.root / "profiles" / name)
                rows = json.loads(served.call_tool("hw_list", {}))["machines"]
                self.assertEqual([row["machine"] for row in rows], [visible])
            self.assertEqual(bindings.bound_agents("box-a", self.root), ["default", "coder"])

    def test_bind_refuses_a_private_inventory_even_with_the_same_machine_name(self):
        write_profile(self.root, "default", BOUND)
        Inventory(self.root / "profiles/coder/plugin-data/horos/inventory.yaml").add("box-a", "other")
        rc, out = self.cli("bind", "coder", "box-a")
        self.assertEqual(rc, 1)
        self.assertIn("plugins.entries.horos.settings.shared_with", out)
        self.assertEqual(self.hermes.calls, [])

    def test_unbind_cannot_erase_an_unrelated_terminal_backend(self):
        rc, out = self.cli("unbind", "coder")
        self.assertEqual(rc, 1, out)
        self.assertIn("not bound", out)
        self.assertEqual(self.hermes.calls, [])

    def setUp(self):
        super().setUp()
        self.cli = hw_cli(self, self.inv.path)
        for target in (mock.patch.dict(horos._state, {"hermes_runner": self.hermes, "hermes_root": self.root}),
                       mock.patch.object(horos.cli, "data_dir", return_value=self.tmp)):
            target.start()
            self.addCleanup(target.stop)

    def test_bindings_prints_json(self):
        rc, out = self.cli("bindings")
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out)["bindings"], bindings.list_bindings(self.root))

    def test_bind_then_unbind_run_the_same_hermes_argv_and_audit(self):
        self.assertEqual(self.cli("bind", "coder", "box-a")[0], 0)
        self.assertEqual(self.hermes.calls[0], ["hermes", "-p", "coder", "config", "set", "terminal.backend", "horos"])
        self.assertEqual(bindings.bound_agents("box-a", self.root), ["default", "coder"])
        self.assertEqual(self.cli("unbind", "coder")[0], 0)
        self.assertEqual(bindings.bound_agents("box-a", self.root), ["default"])
        self.audit = Audit(self.tmp / "console-audit.jsonl")  # the CLI's own audit file under the patched data dir
        events = [(a["event"], a["profile"], a["who"]["provider"]) for a in self.audited()]
        self.assertEqual(events, [("agent_bound", "coder", "cli"), ("agent_unbound", "coder", "cli")])

    def test_unknown_profile_or_machine_exit_1_and_run_nothing(self):
        n = len(self.hermes.calls)
        for argv in (("bind", "nope", "box-a"), ("bind", "coder", "nope"), ("unbind", "nope")):
            with self.subTest(argv=argv):
                rc, out = self.cli(*argv)
                self.assertEqual(rc, 1)
                self.assertIn("hw:", out)
        self.assertEqual(len(self.hermes.calls), n)


if __name__ == "__main__":
    unittest.main()
