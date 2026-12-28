"""Horos acceptance tests A1-A7 plus amendment tests (stdlib unittest; pytest also runs them).

Synthetic hosts only; temp inventory only; sockets and subprocesses are blocked for every test.
Run: TMPDIR=$(mktemp -d /tmp/horos.XXXXXX) python3 -m unittest discover -s tests -t .
"""

import contextlib
import io
import json
import os
import re
import socket
import stat
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

import yaml  # noqa: E402
from hermes_sdk.commands import CliCommand, Skill  # noqa: E402
from hermes_sdk.tools import ArgumentError  # noqa: E402

import horos  # noqa: E402
from horos import probe, report, store  # noqa: E402
from horos.console import Audit, AuditError  # noqa: E402
from horos.store import HorosError, Inventory  # noqa: E402
from tests.activated import activate  # noqa: E402
from tests.test_sdk_cli import hw  # noqa: E402

PLUGIN_DIR = REPO_ROOT / "horos"
_real_subprocess_popen = subprocess.Popen  # Base.setUp blocks subprocess for the code under test; guard plumbing needs the real one

# Whole tokens only: a site name inside a hex/alphanumeric run (a lockfile checksum) is not a host name.
SITE_STRINGS = re.compile(
    r"(?<![0-9A-Za-z])(?:" + "|".join(("e0" + "1", "m4" + "16", "ga0" + "1", "gar" + "gantua", "skip" + "jack",
                                       "/local/" + "compound", "compound" + "-hw", "tal" + "ly")) + r")(?![0-9A-Za-z])", re.I)


def _boom(*a, **k):
    raise AssertionError("network/subprocess contact attempted")


def rows(inv):
    return store._load(inv.path.read_text())["records"]


def write_seed(dirname, text):
    p = Path(dirname) / "seed.yaml"
    p.write_text(text)
    return p


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.path = self.tmp / "t" / "inventory.yaml"
        self.inv = Inventory(self.path)
        for target in (mock.patch.object(socket.socket, "connect", _boom),
                       mock.patch.object(subprocess, "run", _boom),
                       mock.patch.object(subprocess, "Popen", _boom),
                       mock.patch.dict(os.environ, {"HERMES_HOME": str(self.tmp / "home")})):
            target.start()
            self.addCleanup(target.stop)

    def audit(self):
        p = self.tmp / "home" / "plugin-data" / "horos" / "console-audit.jsonl"
        return [json.loads(ln) for ln in p.read_text().splitlines()] if p.exists() else []

    def fleet(self):
        """Synthetic fleet: one machine per contact policy."""
        self.inv.add("host-never", "board-a", "ssh")
        self.inv.add("host-onreq", "board-a", "ssh", contact="on-request")
        self.inv.add("host-watch", "board-a", "ssh", contact="watched")


class Tests(Base):
    def test_a1_roundtrip_defaults(self):
        inv = self.inv
        inv.add("box1", "board-a", "ssh")
        [r] = inv.list()
        self.assertEqual((r["machine"], r["board"], r["access"]), ("box1", "board-a", "ssh"))
        self.assertEqual((r["lock"], r["watched"], r["contact"], r["vault"]), ("none", False, "never", []))
        raw = rows(inv)[0]
        self.assertNotIn("type", raw)
        self.assertIs(raw["watched"], False)
        self.assertEqual(raw["contact"], "never")
        for args in (("box1", "board-a", "ssh"), ("b2", "board-a", "telnet")):
            with self.assertRaises(HorosError):
                inv.add(*args)
        with self.assertRaises(HorosError):
            inv.add("b3", "board-a", "ssh", vault=["has a space value"])
        with self.assertRaises(HorosError):
            inv.add("b4", "board-a", "ssh", contact="always")

    def test_a2_untagged_is_production_cap_l0(self):
        inv = self.inv
        inv.add("u", "board-a", "none")
        inv.add("t", "board-a", "none", type="test")
        u, t = inv.get("u"), inv.get("t")
        self.assertEqual((u["type"], u["cap"], u["tagged"]), ("production", "L0", False))
        self.assertEqual((t["type"], t["cap"]), ("test", None))
        self.assertEqual([r["machine"] for r in inv.list(type="production")], ["u"])

    def test_a3_only_watched_contacted_by_scheduled_probe(self):
        self.fleet()
        log, calls = [], []
        res = probe.run(self.inv, runner=lambda m, a: calls.append(m) or {}, probe_log=log)
        self.assertEqual((log, calls, res["probed"]), (["host-watch"], ["host-watch"], ["host-watch"]))
        self.assertEqual({m for m, _ in res["skipped"]}, {"host-never", "host-onreq"})

    def test_a3_never_not_contacted_even_when_named(self):
        self.fleet()
        log = []
        res = probe.run(self.inv, runner=lambda m, a: {}, only="host-never", probe_log=log)
        self.assertEqual((log, res["probed"]), ([], []))
        probe.run(self.inv, runner=lambda m, a: {}, only="host-onreq", probe_log=log)
        probe.run(self.inv, runner=lambda m, a: {}, only="host-watch", probe_log=log)
        self.assertEqual(log, ["host-onreq", "host-watch"])
        with self.assertRaises(HorosError):
            probe.run(self.inv, runner=_boom, only="nope", probe_log=log)

    def test_a3_default_runner_has_no_transport(self):
        self.inv.add("w1", "board-a", "ssh", contact="watched")
        res = probe.run(self.inv, probe_log=[])
        self.assertEqual(res["probed"], [])
        self.assertIn("error", res["skipped"][0][1])

    def test_no_name_based_exclusion(self):
        """Policy only: any name is probed when watched, never when contact is never."""
        for m in ("alpha", "beta-01", "x"):
            self.inv.add(m, "b", "ssh", contact="watched")
        log = []
        probe.run(self.inv, runner=lambda m, a: {}, probe_log=log)
        self.assertEqual(log, ["alpha", "beta-01", "x"])

    def test_a4_frozen_blocks_mutation(self):
        inv = self.inv
        inv.add("f", "board-a", "ssh")
        inv.set_lock("f", "frozen")
        for fn in (lambda: inv.set_type("f", "dev", operator=True), lambda: inv.set_watch("f", True, operator=True),
                   lambda: inv.set_watch("f", False), lambda: inv.set_contact("f", "watched", operator=True),
                   lambda: inv.retire("f")):
            with self.assertRaisesRegex(HorosError, "is frozen"):
                fn()
        self.assertEqual((inv.get("f")["type"], inv.get("f")["watched"]), ("production", False))
        inv.set_lock("f", "none", operator=True)
        self.assertEqual(inv.set_type("f", "dev", operator=True)["type"], "dev")

    def test_a4b_board_moves_a_machine_and_keeps_the_rules(self):
        inv = self.inv
        inv.add("m", "board-a", "ssh")
        self.assertEqual(inv.set_board("m", "  board-b ", operator=True)["board"], "board-b")
        self.assertEqual([r["machine"] for r in inv.list(board="board-b")], ["m"])
        with self.assertRaises(HorosError):
            inv.set_board("m", "  ", operator=True)
        inv.set_lock("m", "frozen")
        with self.assertRaisesRegex(HorosError, "is frozen"):
            inv.set_board("m", "board-c", operator=True)
        inv.add("r", "board-a", "ssh", "restricted")
        with self.assertRaises(HorosError):
            inv.set_board("r", "board-c")                       # the agent path
        self.assertEqual(inv.set_board("r", "board-c", operator=True)["board"], "board-c")

    def test_a5_report_matches_file(self):
        inv = self.inv
        for m in ("p1", "p2", "p3"):
            inv.add(m, "board-a" if m != "p3" else "board-b", "none")
        inv.set_type("p2", "dev", operator=True)
        data = json.loads(report.render(inv, "json"))
        recs = rows(inv)
        got = {r["machine"] for rs in data["boards"].values() for r in rs}
        self.assertEqual(got, {r["machine"] for r in recs})
        self.assertEqual(data["total"], len(recs))
        self.assertEqual((data["counts_by_type"]["dev"], data["counts_by_type"]["production"]), (1, 2))
        self.assertEqual(data["unwatched"], sorted(r["machine"] for r in recs))
        md = report.render(inv, "md")
        for r in recs:
            self.assertIn(f"| {r['machine']} |", md)
        self.assertIn("## Unwatched", md)
        self.assertIn("## Counts by type", md)
        self.assertIn("| contact |", md)
        with self.assertRaises(HorosError):
            report.render(inv, "xml")

    def test_a6_plugin_registers_and_cli(self):
        host = activate(self, {"inventory_path": str(self.path)})
        tools = {t.name: t for t in horos.plugin.tools}
        self.assertEqual(set(tools), {"hw_list", "hw_add", "hw_retire", "hw_type", "hw_board", "hw_lock",
                                          "hw_watch", "hw_contact", "hw_report", "hw_cred_list", "hw_cred_due",
                                          "hw_cred_plan", "hw_stats", "hw_exec",
                                          "hw_script", "hw_read", "hw_write", "hw_patch", "hw_ls", "hw_search",
                                          "hw_proc_start", "hw_proc_poll", "hw_proc_read", "hw_proc_kill",
                                          "hw_oob_boot", "hw_oob_keys", "hw_oob_log", "hw_oob_power", "hw_oob_screen", "hw_oob_sensors",
                                      "hw_oob_serial", "hw_oob_status", "hw_pty_open", "hw_pty_run", "hw_pty_send", "hw_pty_screen", "hw_pty_close"})
        self.assertEqual({t.toolset for t in tools.values()}, {"horos"})
        self.assertIn("hw", {c.name for c in horos.plugin.extensions if isinstance(c, CliCommand)})
        skill, = (s for s in horos.plugin.extensions if isinstance(s, Skill))
        self.assertEqual(skill.name, "horos")  # skill_view("horos:horos")
        text = skill.resolve(PLUGIN_DIR).read_text()
        self.assertEqual(text.splitlines()[1], "name: horos")
        # Hermes lists a plugin skill with the description it is handed: it must be the file's own, parsed
        desc, fm = skill.description, yaml.safe_load(text.split("\n---", 1)[0].removeprefix("---"))
        self.assertEqual((fm["name"], fm["metadata"]["hermes"]["requires_tools"]), ("horos", ["hw_list"]))
        self.assertEqual(desc, fm["description"])
        self.assertTrue(desc)
        self.assertEqual(horos._state["cfg"]["inventory_path"], str(self.path))
        call = lambda n, a: json.loads(host.call_tool(n, a))  # noqa: E731
        self.assertIs(call("hw_add", {"machine": "x", "board": "board-a", "access": "ssh"})["watched"], False)
        self.assertEqual(call("hw_add", {"machine": "x2", "board": "board-a", "access": "ssh"})["contact"], "never")
        self.inv.set_contact("x", "watched", operator=True)
        self.inv.set_contact("x2", "watched", operator=True)
        self.assertEqual(call("hw_contact", {"machine": "x2", "contact": "on-request"})["contact"], "on-request")
        self.assertIn("error", call("hw_contact", {"machine": "x2", "contact": "bogus"}))
        self.assertIn("error", call("hw_type", {"machine": "nope", "type": "dev"}))
        self.assertEqual(call("hw_list", {"watched": True})["machines"][0]["machine"], "x")
        self.assertEqual(call("hw_report", {"format": "json"})["report"]["total"], 2)

        def run(*a):
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = hw(*a)
            return rc, out.getvalue()

        rc, out = run("list", "--watched", "no")
        self.assertEqual(rc, 0)
        self.assertIn("x2", out)
        self.assertEqual(run("lock", "x", "frozen")[0], 0)
        self.assertEqual(run("watch", "x", "off")[0], 1)
        self.assertEqual(run("contact", "x2", "never")[0], 0)
        self.assertEqual((run("board", "x2", "board-c")[0], self.inv.get("x2")["board"]), (0, "board-c"))
        self.assertIn("nothing sent", run("report", "--notify")[1])
        self.assertIn("discovery is off", run("discover")[1])

    def test_every_registered_tool_tells_hermes_its_arguments(self):
        """Hermes builds the definition as {**schema, "name": ...} and reads the arguments from schema["parameters"]."""
        tools = {t.name: t for t in horos.plugin.tools}
        for name, tool in tools.items():
            with self.subTest(tool=name):
                schema = tool.schema
                self.assertEqual(schema["description"], tool.description)
                self.assertEqual(schema["parameters"]["type"], "object")
                self.assertTrue(schema["parameters"]["properties"])  # every hw_* tool takes at least one argument
        self.assertEqual(tools["hw_type"].schema["parameters"]["required"], ["machine", "type"])

    def test_notify_only_when_target_set(self):
        sent = []
        self.assertFalse(report.notify("x", ""))
        self.assertTrue(report.notify("x", "http://notify.invalid/t", sender=lambda u, b: sent.append(u)))
        self.assertEqual(sent, ["http://notify.invalid/t"])

    def test_a7_discovery_proposes_not_sets(self):
        inv = self.inv
        inv.add("twin-box", "board-a", "ssh", contact="watched")
        res = probe.run(inv, runner=lambda m, a: {}, probe_log=[])
        self.assertEqual(res["proposed"], {"twin-box": "test"})
        raw = rows(inv)[0]
        self.assertEqual(raw["proposed_type"], "test")
        self.assertNotIn("type", raw)
        self.assertEqual(inv.get("twin-box")["type"], "production")
        inv.set_type("twin-box", "test", operator=True)
        self.assertNotIn("proposed_type", rows(inv)[0])

    # -- settings load, read the way Hermes reads it -----------------------
    @staticmethod
    def _hermes_ctx(config, plugin_id="horos"):
        """get_config walks plugins.entries.<id>.settings like plugins_state/plugins_context."""

        def nested(root, segs, default):
            cur = root
            for s in segs:
                if not isinstance(cur, dict) or s not in cur:
                    return default
                cur = cur[s]
            return cur

        class Ctx:
            def get_config(self, key, default=None):
                entry = nested(config, ("plugins", "entries", plugin_id), None)
                if not isinstance(entry, dict):
                    return default
                unset = object()
                v = nested(entry.get("settings"), (key,), unset)
                if v is not unset:
                    return v
                return nested(entry.get("config"), (key,), default)

        return Ctx()

    def test_settings_path_takes_effect_for_every_key(self):
        want = {"inventory_path": str(self.path), "discovery": True, "notify_target": "http://notify.invalid/t", "ssh_guard": False,
                "terminal_machine": "box-a"}
        cfg = horos.configure(self._hermes_ctx({"plugins": {"entries": {"horos": {"settings": want}}}}).get_config)
        self.assertEqual(cfg, want)

    def test_settings_wrong_type_falls_back_to_default(self):
        bad = {"inventory_path": 5, "discovery": "yes", "notify_target": ["x"], "ssh_guard": "off", "terminal_machine": 7}
        cfg = horos.configure(self._hermes_ctx({"plugins": {"entries": {"horos": {"settings": bad}}}}).get_config)
        self.assertEqual(cfg, horos._CFG)

    def test_other_plugin_ids_are_not_read(self):
        wrong = {"plugins": {"entries": {"other": {"settings": {"discovery": True, "inventory_path": "/nope"}}},
                             "horos": {"discovery": True}}}
        cfg = horos.configure(self._hermes_ctx(wrong).get_config)
        self.assertEqual(cfg, horos._CFG)

    def test_a_system_wide_service_is_off_until_the_operator_turns_it_on(self):
        from horos import agent_lifecycle, settings
        entry = lambda **s: {"plugins": {"entries": {"horos": {"settings": s}}}}  # noqa: E731
        for config, want in (({}, False), (entry(), False), (entry(system_service="yes"), False),
                             (entry(system_service=False), False), (entry(system_service=True), True)):
            with self.subTest(config=config), mock.patch.object(settings.host, "config", return_value=config):
                self.assertIs(agent_lifecycle.make_env({}, data=self.tmp, home=self.tmp).system_service, want)
        with mock.patch.object(settings.host, "config", side_effect=OSError):
            self.assertIs(settings.system_service(), False)

    def test_defaults_are_neutral(self):
        self.assertEqual(horos._CFG, {"inventory_path": "", "discovery": False, "notify_target": "", "ssh_guard": True,
                                          "terminal_machine": ""})  # the guard contacts nothing; no machine is bound
        self.assertEqual(store.PLUGIN_ID, "horos")
        with mock.patch.dict(os.environ, {"HERMES_HOME": str(self.tmp / "home")}):
            self.assertEqual(Inventory().path, self.tmp / "home" / "plugin-data" / "horos" / "inventory.yaml")
            horos._state["cfg"] = dict(horos._CFG)
            self.assertEqual(horos._inv().path, Inventory().path)

    def test_register_uses_settings_path(self):
        config = {"plugins": {"entries": {"horos": {"settings": {"inventory_path": str(self.path)}}}}}
        host = activate(self, config["plugins"]["entries"]["horos"]["settings"])
        self.assertEqual(horos._state["cfg"]["inventory_path"], str(self.path))
        json.loads(host.call_tool("hw_add", {"machine": "z", "board": "board-a", "access": "none"}))
        self.assertTrue(self.path.exists())

    def test_discover_cli_runs_only_when_discovery_on(self):
        self.inv.add("w1", "board-a", "ssh", contact="watched")
        self.inv.add("n1", "board-a", "ssh")
        for flag, expect_run in ((False, False), (True, True)):
            activate(self, {"inventory_path": str(self.path), "discovery": flag})
            out = io.StringIO()
            with mock.patch.object(probe, "run", return_value={"probed": []}) as run_mock, \
                    contextlib.redirect_stdout(out):
                rc = hw("discover")
            self.assertEqual((rc, run_mock.called), (0, expect_run))

    # -- contact precedence ------------------------------------------------
    def test_contact_precedence(self):
        ec = store.effective_contact
        self.assertEqual(ec({}), "never")
        self.assertEqual(ec({"watched": True}), "never")   # leftover flag grants nothing (spec 3.2)
        self.assertEqual(ec({"watched": False}), "never")
        self.assertEqual(ec({"contact": "on-request"}), "on-request")
        self.assertEqual(ec({"contact": "never", "watched": True}), "never")      # explicit beats flag
        self.assertEqual(ec({"contact": "watched", "watched": False}), "watched")  # explicit beats flag
        self.assertEqual(ec({"contact": "bogus", "watched": True}), "never")      # invalid -> never
        self.assertEqual(ec({"contact": "Watched"}), "never")

    def test_contact_precedence_drives_probe_from_file(self):
        self.inv.save([
            {"machine": "legacy-w", "board": "b", "access": "ssh", "watched": True},
            {"machine": "explicit-w", "board": "b", "access": "ssh", "contact": "watched"},
            {"machine": "conflict", "board": "b", "access": "ssh", "contact": "never", "watched": True},
            {"machine": "typo", "board": "b", "access": "ssh", "contact": "bogus", "watched": True},
            {"machine": "plain", "board": "b", "access": "ssh"},
        ])
        log = []
        probe.run(self.inv, runner=lambda m, a: {}, probe_log=log)
        self.assertEqual(log, ["explicit-w"])

    def test_set_watch_keeps_contact_and_flag_consistent(self):
        self.inv.add("m", "b", "ssh")
        self.assertEqual(self.inv.set_watch("m", True, operator=True)["contact"], "watched")
        raw = rows(self.inv)[0]
        self.assertEqual((raw["contact"], raw["watched"]), ("watched", True))
        self.assertEqual(self.inv.set_watch("m", False)["contact"], "never")
        self.inv.set_contact("m", "on-request", operator=True)
        self.assertEqual(self.inv.set_watch("m", False)["contact"], "on-request")
        self.assertEqual([r["machine"] for r in self.inv.list(contact="on-request")], ["m"])

    # -- file mode and locking --------------------------------------------
    def test_file_mode_is_private(self):
        old = os.umask(0)
        try:
            self.inv.add("m", "b", "none")
        finally:
            os.umask(old)
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)

    def test_concurrent_mutators_lose_no_write(self):
        import threading
        import time

        real_save = Inventory.save

        def slow_save(inv, records):  # widen the load->save window so unlocked callers collide
            time.sleep(0.03)
            real_save(inv, records)

        names = [f"m{i}" for i in range(8)]
        errors = []

        def work(n):
            try:
                Inventory(self.path).add(n, "board-a", "none")
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        with mock.patch.object(Inventory, "save", slow_save):
            threads = [threading.Thread(target=work, args=(n,)) for n in names]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
        self.assertEqual(errors, [])
        self.assertEqual(sorted(r["machine"] for r in rows(self.inv)), sorted(names))
        self.assertTrue(self.path.with_name("inventory.yaml.lock").exists())

    # -- optional seed import ---------------------------------------------
    def test_no_builtin_seeds(self):
        self.assertFalse(hasattr(store, "SEEDS"))
        self.assertFalse(hasattr(Inventory, "seed"))
        self.assertEqual(self.inv.list(), [])

    def test_shipped_example_imports_idempotently(self):
        example = PLUGIN_DIR / "examples" / "seed.yaml"
        res = self.inv.import_seed(example)
        self.assertEqual(res, {"added": ["example-a", "example-b"], "skipped": []})
        self.assertEqual(self.inv.get("example-a")["contact"], "never")
        self.assertEqual(self.inv.get("example-b")["contact"], "on-request")
        before = self.path.read_text()
        self.assertEqual(self.inv.import_seed(example), {"added": [], "skipped": ["example-a", "example-b"]})
        self.assertEqual(self.path.read_text(), before)

    def test_import_existing_record_left_unchanged(self):
        self.inv.add("example-a", "other", "none", type="dev")
        self.inv.import_seed(PLUGIN_DIR / "examples" / "seed.yaml")
        self.assertEqual(self.inv.get("example-a")["board"], "other")

    def test_import_is_all_or_nothing(self):
        seed = write_seed(self.tmp, "records:\n  - {machine: ok-1, board: b}\n  - {machine: bad-1, board: b, access: telnet}\n")
        with self.assertRaises(HorosError):
            self.inv.import_seed(seed)
        self.assertFalse(self.path.exists())
        for text in ("records:\n  - {machine: a, board: b}\n  - {machine: a, board: b}\n",
                     "records:\n  - {machine: a, board: b, contact: bogus}\n",
                     "nothing: 1\n"):
            with self.assertRaises(HorosError):
                self.inv.import_seed(write_seed(self.tmp, text))
        self.assertEqual(self.inv.list(), [])

    def test_import_applies_contact_precedence(self):
        seed = write_seed(self.tmp, "records:\n  - {machine: a, board: b, watched: true}\n"
                                    "  - {machine: c, board: b, contact: never, watched: true}\n")
        self.inv.import_seed(seed)
        self.inv.import_seed(write_seed(self.tmp, "records:\n  - {machine: d, board: b, contact: watched, watched: false}\n"))
        self.assertEqual([self.inv.get(m)["contact"] for m in "acd"], ["never", "never", "watched"])

    def test_seed_record_without_contact_is_never(self):
        self.inv.import_seed(write_seed(self.tmp, "records:\n  - {machine: bare, board: b}\n"))
        self.assertEqual(self.inv.get("bare")["contact"], "never")
        raw = rows(self.inv)[0]
        self.assertEqual((raw["contact"], raw["watched"]), ("never", False))

    def test_cli_add_without_contact_is_never(self):
        activate(self, {"inventory_path": str(self.path)})
        with contextlib.redirect_stdout(io.StringIO()):
            rc = hw("add", "m", "b", "ssh")
        self.assertEqual(rc, 0)
        raw = rows(self.inv)[0]
        self.assertEqual((raw["contact"], raw["watched"]), ("never", False))
        self.assertEqual(self.inv.get("m")["contact"], "never")

    # -- migrate-contact -------------------------------------------------------
    def _legacy(self):
        self.inv.save([
            {"machine": "lw", "board": "b", "access": "ssh", "watched": True},
            {"machine": "lf", "board": "b", "access": "ssh", "watched": False},
            {"machine": "la", "board": "b", "access": "ssh"},
            {"machine": "ex", "board": "b", "access": "ssh", "contact": "on-request", "watched": True},
            {"machine": "fz", "board": "b", "access": "ssh", "watched": True, "lock": "frozen"},
        ])

    def _migrate_cli(self, *argv):
        activate(self, {"inventory_path": str(self.path)})
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = hw("migrate-contact", *argv)
        return rc, out.getvalue()

    def test_migrate_contact_dry_run_writes_nothing(self):
        self._legacy()
        before = self.path.read_bytes()
        rc, out = self._migrate_cli()
        self.assertEqual(rc, 0)
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual([p.name for p in self.path.parent.iterdir() if ".bak" in p.name], [])
        self.assertIn("would set lw: contact watched", out)
        self.assertIn("would set la: contact never", out)
        self.assertIn("dry run", out)
        self.assertNotIn("ex:", out)

    def test_migrate_contact_write_makes_backup_and_mapping(self):
        self._legacy()
        before = self.path.read_bytes()
        rc, out = self._migrate_cli("--write")
        self.assertEqual(rc, 0)
        backups = [p for p in self.path.parent.iterdir() if ".bak" in p.name]
        self.assertEqual(len(backups), 1)
        self.assertEqual(backups[0].read_bytes(), before)
        self.assertEqual(stat.S_IMODE(backups[0].stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)
        got = {r["machine"]: r for r in rows(self.inv)}
        self.assertEqual([(got[m]["contact"], got[m]["watched"]) for m in ("lw", "lf", "la")],
                         [("watched", True), ("never", False), ("never", False)])
        self.assertEqual(got["ex"]["contact"], "on-request")   # explicit contact untouched
        self.assertNotIn("contact", got["fz"])                  # frozen skipped
        self.assertIn("skipped fz: frozen", out)
        self.assertIn("backup:", out)
        log = []
        probe.run(self.inv, runner=lambda m, a: {}, probe_log=log)
        self.assertEqual(log, ["lw"])
        rc, out = self._migrate_cli("--write")      # second run: only the frozen one remains, no new backup
        self.assertEqual(len([p for p in self.path.parent.iterdir() if ".bak" in p.name]), 1)

    def test_migrate_contact_frozen_migrates_after_unlock(self):
        self._legacy()
        self.inv.set_lock("fz", "none", operator=True)
        self.inv.migrate_contact(write=True)
        self.assertEqual(rows(self.inv)[4]["contact"], "watched")

    def test_migrate_contact_holds_the_lock(self):
        self._legacy()
        import fcntl
        seen = []
        real = fcntl.flock
        with mock.patch.object(fcntl, "flock", side_effect=lambda fd, op: (seen.append(op), real(fd, op))[1]):
            self.inv.migrate_contact(write=True)
        self.assertIn(fcntl.LOCK_EX, seen)

    def test_import_cli(self):
        activate(self, {"inventory_path": str(self.path)})
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = hw("import", str(PLUGIN_DIR / "examples" / "seed.yaml"))
        self.assertEqual(rc, 0)
        self.assertIn("example-a", out.getvalue())
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(hw("import", str(self.tmp / "missing.yaml")), 1)

    # -- no session launcher / no stored credentials ----------------------
    def test_no_session_launcher_tool(self):
        activate(self, {"inventory_path": str(self.path)})
        # M4 agent tools take argv/env as data (spec 9.2: argv array, never a shell string, no credentials).
        agent_tools = {"hw_exec", "hw_script", "hw_proc_start", "hw_pty_open"}  # M4/M5: argv/env as data (spec 9.2), never a shell string
        for tool in horos.plugin.tools:
            name, props = tool.name, set(tool.schema["parameters"]["properties"])
            banned = {"command", "argv", "cmd", "env", "password", "token", "secret", "url"}
            allowed = ({"argv", "env"} if name in agent_tools else set()) | ({"command"} if name == "hw_pty_run" else set())
            self.assertFalse(props & (banned - allowed), name)
            self.assertNotRegex(name, r"console|session|connect|ssh|shell")

    # -- generic: no site-specific facts anywhere in the plugin tree ------
    def test_site_string_guard_can_fail(self):
        for planted in ("ssh e0" + "1.lan", "/local/" + "compound/x", "host=M4" + "16", "tal" + "ly:"):
            self.assertTrue(SITE_STRINGS.search(planted), planted)
        # inside a hex/alphanumeric run (a lockfile checksum) it is not a host name
        self.assertIsNone(SITE_STRINGS.search("checksum = \"9a3e0" + "1f4c7b\""))

    def test_plugin_tree_has_no_site_specific_strings(self):
        bad = SITE_STRINGS
        # Guard the tracked + untracked-not-ignored tree (gitignored build output like agentd/target cannot fail it);
        # outside a git checkout, fall back to the full walk minus agentd/target.
        try:
            proc = _real_subprocess_popen(["git", "ls-files", "-co", "--exclude-standard"],
                                          cwd=REPO_ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            tracked_out, _ = proc.communicate()
            tracked = type("R", (), {"returncode": proc.returncode, "stdout": tracked_out})()
        except OSError:
            tracked = None
        if tracked is not None and tracked.returncode == 0 and tracked.stdout:
            files = [REPO_ROOT / line for line in tracked.stdout.splitlines()
                     if (REPO_ROOT / line).is_file() and "__pycache__" not in Path(line).parts
                     and not line.endswith(".pyc")]
        else:
            files = [p for p in REPO_ROOT.rglob("*")
                     if p.is_file() and "__pycache__" not in p.parts and p.suffix != ".pyc"
                     and p.relative_to(REPO_ROOT).parts[:2] != ("agentd", "target")]
        hits = []
        for p in files:
            # binary files (docs/media screenshots) are scanned too: a host name in image metadata still fails
            for n, line in enumerate(p.read_bytes().decode("utf-8", "replace").splitlines(), 1):
                if bad.search(line):
                    hits.append(f"{p.relative_to(REPO_ROOT)}:{n}")
        self.assertEqual(hits, [])


class Levels(Base):
    """R2 item 2: the level drives policy defaults through store.LEVEL_DEFAULTS; an explicit value wins."""

    def cli(self, *argv):
        host = activate(self, {"inventory_path": str(self.path)}, profile_home=self.tmp / "home")
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            rc = hw(*argv)
        return rc, out.getvalue(), host

    def test_table_has_one_row_per_type_and_restricted_is_the_most_locked_down(self):
        self.assertEqual(tuple(store.LEVEL_DEFAULTS), store.TYPES)
        self.assertEqual(store.LEVEL_DEFAULTS["restricted"], {"contact": "never", "console": "disabled", "agent_actions": "none"})
        self.assertEqual(store.LEVEL_DEFAULTS["production"], {"contact": "never", "console": "confirm", "agent_actions": "observe"})
        for row in store.LEVEL_DEFAULTS.values():
            self.assertEqual(set(row), {"contact", "console", "agent_actions"})
            self.assertIn(row["contact"], store.CONTACTS)

    def test_untagged_is_production_and_the_default_fills_only_a_missing_value(self):
        inv = self.inv
        inv.add("u", "board-a", "none")
        inv.add("r", "board-a", "none", type="restricted")
        inv.add("d", "board-a", "none", type="dev", contact="watched")
        u, r, d = inv.get("u"), inv.get("r"), inv.get("d")
        self.assertEqual((u["level"], u["console_mode"], u["agent_actions"], u["cap"]), ("production", "confirm", "observe", "L0"))
        self.assertEqual((r["level"], r["contact"], r["console_mode"], r["agent_actions"]), ("restricted", "never", "disabled", "none"))
        self.assertEqual((d["contact"], d["agent_actions"]), ("watched", "propose"))  # explicit contact beats the default
        self.assertEqual(store.effective_contact({"type": "restricted"}), "never")
        self.assertEqual(store.effective_contact({"type": "dev", "contact": "on-request"}), "on-request")
        self.assertEqual(store.level_of({"type": "bogus"}), "restricted")  # an unknown level fails closed

    def test_restricted_refuses_a_raised_contact_unless_the_operator_path_sets_it(self):
        host = activate(self, {"inventory_path": str(self.path)})
        call = lambda n, a: json.loads(host.call_tool(n, a))  # noqa: E731
        self.inv.add("r1", "b", "ssh", type="restricted")
        self.assertIn("operator-only", call("hw_contact", {"machine": "r1", "contact": "on-request"})["error"])
        self.assertIn("error", call("hw_watch", {"machine": "r1", "state": "on"}))
        self.assertEqual(call("hw_contact", {"machine": "r1", "contact": "never"})["contact"], "never")
        self.assertEqual(self.inv.get("r1")["contact"], "never")
        rc, out, _ = self.cli("contact", "r1", "on-request")
        self.assertEqual((rc, self.inv.get("r1")["contact"]), (0, "on-request"))
        self.assertEqual(self.cli("watch", "r1", "on")[0], 0)
        self.assertEqual(self.inv.get("r1")["contact"], "watched")

    def test_agent_hw_type_cannot_retype_a_restricted_machine(self):
        host = activate(self, {"inventory_path": str(self.path)})
        call = lambda n, a: json.loads(host.call_tool(n, a))  # noqa: E731
        self.inv.add("r1", "b", "ssh", type="restricted")
        self.assertIn("operator-only", call("hw_type", {"machine": "r1", "type": "dev"}).get("error", ""))
        self.assertIn("error", call("hw_contact", {"machine": "r1", "contact": "on-request"}))
        self.assertEqual((self.inv.get("r1")["type"], self.inv.get("r1")["contact"]), ("restricted", "never"))

    def test_operator_path_can_retype_out_of_restricted(self):
        self.inv.add("r1", "b", "ssh", type="restricted")
        self.assertEqual(self.cli("type", "r1", "dev")[0], 0)
        self.assertEqual(self.inv.get("r1")["type"], "dev")

    def test_entering_restricted_drops_a_raised_contact_to_never(self):
        self.inv.add("w1", "b", "ssh", type="dev", contact="watched", operator=True)
        rec = self.inv.set_type("w1", "restricted", operator=True)
        self.assertEqual((rec["level"], rec["contact"]), ("restricted", "never"))
        self.assertEqual(self.inv.get("w1")["contact"], "never")
        self.assertFalse(self.inv.get("w1")["watched"])

    def test_watch_off_does_not_undo_a_never_set_at_the_same_moment(self):
        self.inv.add("w2", "b", "ssh", type="dev", contact="on-request", operator=True)
        class Meanwhile(Inventory):
            def set_contact(self, *a, **kw):
                Inventory(self.path).set_contact("w2", "never", operator=True)
                return super().set_contact(*a, **kw)
        self.assertEqual(Meanwhile(self.inv.path).set_watch("w2", False)["contact"], "never")

    def test_restricted_is_refused_while_the_agent_is_being_installed(self):
        self.inv.add("w3", "b", "ssh", type="dev")
        for state in ("installing", "installed"):  # installed: connected a moment later
            self.inv.set_agent("w3", {"state": state})
            with self.assertRaisesRegex(HorosError, "uninstall it before"):
                self.inv.set_type("w3", "restricted", operator=True)
        self.assertEqual(self.inv.get("w3")["type"], "dev")
        self.inv.set_agent("w3", None)
        self.assertEqual(self.inv.set_type("w3", "restricted", operator=True)["type"], "restricted")

    def test_restricted_has_no_console_buttons_even_with_an_explicit_contact(self):
        con = {"kinds": ["ssh"], "ssh_alias": "box"}
        self.inv.add("rbox", "b", "ssh", type="restricted", contact="on-request", console=con, operator=True)
        self.inv.add("dbox", "b", "ssh", type="dev", contact="on-request", console=con)
        from horos import console as console_mod
        buttons = lambda m: console_mod.buttons_for(self.inv.get(m), gated=True, aliases={"box"})  # noqa: E731
        self.assertEqual(buttons("rbox"), [])
        self.assertEqual([b["kind"] for b in buttons("dbox")], ["ssh"])

    def test_cli_list_shows_the_effective_defaults(self):
        self.inv.add("r1", "board-a", "none", type="restricted")
        self.inv.add("plain", "board-a", "none")
        rc, out, _ = self.cli("list")
        self.assertEqual(rc, 0)
        self.assertEqual(out.splitlines(), ["r1\tboard-a\trestricted\tnone\tnever\tconsole=disabled\tagent=none\tssh=blocked\tpolicy=-",
                                           "plain\tboard-a\tproduction\tnone\tnever\tconsole=confirm\tagent=observe\tssh=blocked\tpolicy=-"])

    def test_cli_list_shows_the_installed_policy_which_may_differ_from_the_level(self):
        from horos.agent_policy import preset_named, preset_policy
        self.inv.add("plain", "board-a", "none")
        full = preset_named("full")
        limited = " (level production limits agents to reading)"
        for policy, shown in ((full, "full" + limited), (preset_policy("restricted"), "observe"),
                              ({**full, "tools": {"hw_exec": False}}, "full+edited" + limited)):
            self.inv.set_agent("plain", {"policy": policy})
            self.assertEqual(self.cli("list")[1].rstrip("\n").split("\t")[-3:], ["agent=observe", "ssh=blocked", f"policy={shown}"])
        self.inv.set_type("plain", "dev", operator=True)  # a level that lets agents write limits nothing
        self.assertTrue(self.cli("list")[1].endswith("\tpolicy=full+edited\n"))

    def test_agent_status_and_policy_say_when_the_level_limits_the_installed_policy(self):
        from horos.agent_policy import preset_named
        self.inv.add("stage", "board-a", "none", type="staging")
        self.inv.set_agent("stage", {"policy": preset_named("operate")})
        for asked in (("status",), ("policy",), ("policy", "--preset", "operate")):
            rc, out, err = self.cli("agent", asked[0], "stage", *asked[1:])
            self.assertEqual((rc, json.loads(out)["note"]), (0, "level staging limits agents to reading"), err)
        self.assertNotIn("note", json.loads(self.cli("agent", "policy", "stage", "--preset", "observe")[1]))

    def test_report_carries_the_level_defaults(self):
        self.inv.add("r1", "board-a", "none", type="restricted")
        data = json.loads(report.render(self.inv, "json"))
        row = data["boards"]["board-a"][0]
        self.assertEqual((row["console_mode"], row["agent_actions"]), ("disabled", "none"))
        self.assertEqual(data["counts_by_type"]["restricted"], 1)
        self.assertIn("| console | agent |", report.render(self.inv, "md"))


class OperatorOnlyChanges(Base):
    """What widens an agent's reach is refused in the shared handlers, whatever the level, and audited."""

    def setUp(self):
        super().setUp()
        cfg = mock.patch.dict(horos._state, cfg=horos.configure(None, inventory_path=str(self.path)))
        cfg.start()
        self.addCleanup(cfg.stop)
        self.inv.add("box-a", "board-a", "ssh", type="dev", contact="on-request")
        self.inv.add("box-f", "board-a", "ssh", type="dev")
        self.inv.set_lock("box-f", "frozen")

    def call(self, name, **args):
        return json.loads(horos.HANDLERS[name](args))

    def test_each_is_refused_with_the_operators_command_and_audited(self):
        self.inv.add("box-c", "board-a", "ssh", type="dev")
        self.inv.set_agent("box-c", {"state": "installed"})
        self.inv.set_contact("box-c", "connected", operator=True)
        before = self.path.read_bytes()
        asked = [("hw_lock", {"machine": "box-f", "lock": "none"}, "lock box-f none"),
                 ("hw_contact", {"machine": "box-a", "contact": "watched"}, "contact box-a watched"),
                 ("hw_contact", {"machine": "box-a", "contact": "connected"}, "agent install box-a"),
                 ("hw_contact", {"machine": "box-c", "contact": "never"}, "agent uninstall box-c"),
                 ("hw_watch", {"machine": "box-a", "state": "on"}, "contact box-a watched"),
                 ("hw_retire", {"machine": "box-a"}, "retire box-a"),
                 ("hw_type", {"machine": "box-a", "type": "test"}, "type box-a test"),
                 ("hw_board", {"machine": "box-a", "board": "board b"}, "board box-a 'board b'"),
                 ("hw_add", {"machine": "box-n", "board": "board-a", "access": "ssh", "contact": "on-request"},
                  "contact box-n on-request")]
        for name, args, command in asked:
            with self.subTest(tool=name, args=args):
                self.assertTrue(self.call(name, **args)["error"].endswith(f"Ask the operator to run: hermes hw {command}"))
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual([(x["event"], x["tool"], x["machine"], x["profile"]) for x in self.audit()],
                         [("operator_only", name, args["machine"], "") for name, args, _command in asked])

    def test_freezing_lowering_and_a_plain_add_stay_open(self):
        self.assertEqual(self.call("hw_lock", machine="box-a", lock="none")["lock"], "none")  # it is not frozen: nothing changes
        self.assertEqual(self.call("hw_contact", machine="box-a", contact="never")["contact"], "never")
        self.inv.set_contact("box-a", "watched", operator=True)
        self.assertEqual(self.call("hw_watch", machine="box-a", state="off")["contact"], "never")
        self.assertEqual(self.call("hw_lock", machine="box-a", lock="frozen")["lock"], "frozen")
        self.assertEqual(self.call("hw_add", machine="box-n", board="board-a", access="ssh", contact="never")["contact"], "never")
        self.assertEqual(self.audit(), [])

    def test_a_type_given_with_hw_add_is_only_a_proposal(self):
        out = self.call("hw_add", machine="box-n", board="board-a", access="ssh", type="dev")
        self.assertEqual((out["proposed_type"], out["tagged"], out["agent_actions"]), ("dev", False, "observe"))
        self.assertNotIn("type", rows(self.inv)[-1])
        self.assertIn("type must be one of", self.call("hw_add", machine="box-m", board="board-a", access="ssh", type="x")["error"])

    def test_the_stored_contact_decides_not_the_one_read_before(self):
        class Meanwhile(Inventory):
            def set_contact(self, *a, **kw):
                Inventory(self.path).set_contact("box-a", "never", operator=True)
                return super().set_contact(*a, **kw)
        with mock.patch("horos.tools._inv", lambda: Meanwhile(self.path)):
            self.assertIn("from never to on-request", self.call("hw_contact", machine="box-a", contact="on-request")["error"])
        self.assertEqual(self.inv.get("box-a")["contact"], "never")

    def test_an_audit_that_cannot_be_written_still_refuses(self):
        with mock.patch.object(Audit, "write", side_effect=AuditError("disk full")):
            self.assertIn("disk full", self.call("hw_lock", machine="box-f", lock="none")["error"])
        self.assertEqual(self.inv.get("box-f")["lock"], "frozen")


class AgentSshSetting(Base):
    """agent_ssh, the operator's per-machine permission for an agent's own ssh (the guard's side: test_ssh_guard)."""

    cli = Levels.cli

    def setUp(self):
        super().setUp()
        self.inv.add("box-a", "board-a", "ssh", type="dev")

    def test_an_existing_inventory_loads_unchanged_and_every_machine_reads_blocked(self):
        self.path.write_text("records:\n- {id: old-a, machine: old-a, board: b, access: ssh, lock: none, contact: watched, "
                             "watched: true, vault: []}\n- {machine: old-b, board: b}\n")
        before = self.path.read_bytes()
        self.assertEqual([r["agent_ssh"] for r in self.inv.list()], ["blocked", "blocked"])
        self.assertEqual(self.path.read_bytes(), before)

    def test_set_and_clear(self):
        self.assertEqual(self.inv.set_agent_ssh("box-a", "allowed")["agent_ssh"], "allowed")
        self.assertEqual((rows(self.inv)[0]["agent_ssh"], self.inv.get("box-a")["contact"]), ("allowed", "never"))
        self.assertEqual(self.inv.set_agent_ssh("box-a", "blocked")["agent_ssh"], "blocked")
        self.assertNotIn("agent_ssh", rows(self.inv)[0])  # blocked is the default: nothing is written
        for bad in ("yes", True, None, ""):
            with self.subTest(bad=bad), self.assertRaises(HorosError):
                self.inv.set_agent_ssh("box-a", bad)

    def test_frozen_refuses_both_values_and_restricted_refuses_allowed(self):
        self.inv.set_lock("box-a", "frozen")
        for value in store.AGENT_SSH:
            with self.subTest(value=value), self.assertRaisesRegex(HorosError, "frozen"):
                self.inv.set_agent_ssh("box-a", value)
        self.inv.add("r1", "board-a", "ssh", type="restricted")
        with self.assertRaisesRegex(HorosError, "restricted"):
            self.inv.set_agent_ssh("r1", "allowed")
        self.assertEqual(self.inv.set_agent_ssh("r1", "blocked")["agent_ssh"], "blocked")

    def test_retyping_to_restricted_removes_the_field_for_good(self):
        self.inv.set_agent_ssh("box-a", "allowed")
        self.assertEqual(self.inv.set_type("box-a", "test", operator=True)["agent_ssh"], "allowed")
        self.assertEqual(self.inv.set_type("box-a", "restricted", operator=True)["agent_ssh"], "blocked")
        self.assertNotIn("agent_ssh", rows(self.inv)[0])
        self.assertEqual(self.inv.set_type("box-a", "dev", operator=True)["agent_ssh"], "blocked")

    def test_seed_carries_the_field_and_refuses_a_bad_value(self):
        good = write_seed(self.tmp, "records:\n  - {machine: s1, board: b, type: dev, agent_ssh: allowed}\n  - {machine: s2, board: b, agent_ssh: blocked}\n")
        self.inv.import_seed(good)
        self.assertEqual([self.inv.get(m)["agent_ssh"] for m in ("s1", "s2")], ["allowed", "blocked"])
        for fields in ("agent_ssh: yes", "agent_ssh: allowed, type: restricted"):
            with self.subTest(fields=fields), self.assertRaisesRegex(HorosError, "seed record 0"):
                self.inv.read_seed(write_seed(self.tmp, "records:\n  - {machine: s3, board: b, %s}\n" % fields))

    def test_cli_sets_prints_and_audits_who_changed_it(self):
        self.assertEqual(self.cli("ssh", "box-a")[:2], (0, "blocked\n"))
        self.assertEqual(self.cli("ssh", "box-a", "allow")[:2], (0, "box-a: agent ssh allowed\n"))
        self.assertEqual(self.cli("ssh", "box-a")[:2], (0, "allowed\n"))
        self.assertEqual(self.cli("ssh", "box-a", "allow")[0], 0)  # nothing changed: no audit line
        self.assertEqual(self.cli("ssh", "box-a", "block")[0], 0)
        self.assertEqual([(x["event"], x["machine"], x["old"], x["new"], x["who"]["provider"]) for x in self.audit()],
                         [("agent_ssh_set", "box-a", "blocked", "allowed", "cli"), ("agent_ssh_set", "box-a", "allowed", "blocked", "cli")])
        self.assertTrue(self.audit()[0]["who"]["user_id"])

    def test_retyping_an_allowed_machine_to_restricted_is_audited(self):
        self.inv.set_agent_ssh("box-a", "allowed")
        self.assertEqual(self.cli("type", "box-a", "restricted")[0], 0)
        self.assertEqual(self.cli("type", "box-a", "dev")[0], 0)
        self.assertEqual([(x["event"], x["old"], x["new"]) for x in self.audit()], [("agent_ssh_set", "allowed", "blocked")])

    def test_the_audit_line_is_written_with_the_change_and_not_at_all_without_it(self):
        audit = Audit(self.tmp / "changes.jsonl")
        with mock.patch.object(Audit, "write", side_effect=AuditError("disk full")), self.assertRaisesRegex(HorosError, "audit"):
            horos.agent_ssh_set(self.inv, "box-a", "allowed", audit, {})
        self.assertEqual(self.inv.get("box-a")["agent_ssh"], "blocked")
        real_write = os.write
        with mock.patch.object(os, "write", side_effect=lambda fd, data: real_write(fd, data[:10])):  # short writes
            horos.agent_ssh_set(self.inv, "box-a", "allowed", audit, {})
        with mock.patch.object(os, "replace", side_effect=OSError("cannot replace")), self.assertRaises(OSError):
            horos.agent_ssh_set(self.inv, "box-a", "blocked", audit, {})  # not saved: the log must not end on blocked
        with ThreadPoolExecutor(8) as pool:
            changes = [pool.submit(horos.agent_ssh_set, Inventory(self.path), "box-a", v, audit, {}) for v in store.AGENT_SSH * 10]
            for change in changes:
                change.result(20)
        lines = [json.loads(ln) for ln in audit.path.read_text().splitlines()]
        steps = [("start", "blocked")] + [(x["old"], x["new"]) for x in lines] + [(self.inv.get("box-a")["agent_ssh"], "end")]
        self.assertTrue(all(a[1] == b[0] for a, b in zip(steps, steps[1:])), steps)  # an unbroken chain up to the stored value

    def test_a_failed_audit_write_leaves_no_line_and_no_change(self):
        audit = Audit(self.tmp / "audit.jsonl")
        audit.write("before")
        kept, real_write, calls = audit.path.read_bytes(), os.write, []

        def full_disk(fd, data):
            calls.append(data)
            if len(calls) > 1:
                raise OSError("no space left")
            return real_write(fd, data[:10])

        for patch in (mock.patch.object(os, "write", side_effect=full_disk),
                      mock.patch.object(os, "fsync", side_effect=OSError("sync failed"))):
            with self.subTest(patch=patch.attribute), patch, self.assertRaises(HorosError):
                horos.agent_ssh_set(self.inv, "box-a", "allowed", audit, {"user_id": "op"})
            self.assertEqual((audit.path.read_bytes(), self.inv.get("box-a")["agent_ssh"]), (kept, "blocked"))

    def test_cli_refusals_exit_1_and_write_no_audit_line(self):
        self.inv.set_lock("box-a", "frozen")
        self.assertEqual((self.cli("ssh", "box-a", "allow")[0], self.cli("ssh", "nope", "allow")[0]), (1, 1))
        self.assertEqual(self.audit(), [])

    def test_cli_list_carries_agent_ssh(self):
        for value in ("allowed", "blocked"):
            self.inv.set_agent_ssh("box-a", value)
            self.assertIn(f"ssh={value}", self.cli("list")[1].rstrip("\n").split("\t"))

    def test_agents_can_read_the_value_and_no_tool_can_set_it(self):
        self.inv.set_agent_ssh("box-a", "allowed")
        _, _, host = self.cli("list")
        call = lambda n, a: json.loads(host.call_tool(n, a))  # noqa: E731
        self.assertEqual([m["agent_ssh"] for m in call("hw_list", {})["machines"]], ["allowed"])
        for name, schema in horos.SCHEMAS.items():
            self.assertNotIn("agent_ssh", schema["properties"], name)
        asked = {"machine": "x", "board": "board-a", "access": "ssh", "type": "dev", "agent_ssh": "allowed"}
        with self.assertRaisesRegex(ArgumentError, "agent_ssh"):
            call("hw_add", asked)
        self.assertEqual(len(rows(self.inv)), 1)
        added = json.loads(horos.HANDLERS["hw_add"](asked))  # the MCP server calls the handler directly
        self.assertEqual((added["agent_ssh"], "agent_ssh" in rows(self.inv)[1]), ("blocked", False))
        self.assertNotIn("hw_ssh", {t.name for t in horos.plugin.tools})

    def test_the_report_carries_the_value_in_json_and_md(self):
        self.inv.set_agent_ssh("box-a", "allowed")
        self.assertEqual(json.loads(report.render(self.inv, "json"))["boards"]["board-a"][0]["agent_ssh"], "allowed")
        md = report.render(self.inv, "md").splitlines()
        head, row = (next(ln for ln in md if ln.startswith(p)).split("|") for p in ("| machine", "| box-a"))
        self.assertEqual(row[head.index(" agent ssh ")], " allowed ")


if __name__ == "__main__":
    unittest.main()
