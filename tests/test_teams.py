"""R2-04 T1: teams (hardware boards <-> kanban boards + profiles), machine notes, and their enforcement on agent paths."""

import argparse
import contextlib
import io
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import horos  # noqa: E402
from horos import agent_tools, store, teams  # noqa: E402
from horos.agent import AgentRefused  # noqa: E402
from horos.store import HorosError, Inventory, NOTES_MAX  # noqa: E402
from tests.test_agent_tools import ALIAS, Rig, agent_block  # noqa: E402


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        env = mock.patch.dict(os.environ, {"HERMES_HOME": str(self.tmp / "home"), "HERMES_KANBAN_BOARD": ""})
        env.start()
        self.addCleanup(env.stop)
        self.inv = Inventory(self.tmp / "inventory.yaml")
        self.teams = teams.Teams()
        self.profile = ""
        patch = mock.patch("horos.agent.hermes_profile", lambda: self.profile)
        patch.start()
        self.addCleanup(patch.stop)
        agent_tools.configure(inventory=self.inv, env=Rig().env())
        self.addCleanup(agent_tools.configure)
        old = dict(horos._state["cfg"])
        horos._state["cfg"] = {**old, "inventory_path": str(self.inv.path)}
        self.addCleanup(horos._state.__setitem__, "cfg", old)

    def caller(self, profile="", board=""):
        self.profile = profile
        os.environ["HERMES_KANBAN_BOARD"] = board

    def audit_lines(self):
        path = store.data_dir() / "console-audit.jsonl"
        return [json.loads(x) for x in path.read_text().splitlines()] if path.exists() else []


class TeamsStoreTests(Base):
    def test_validation(self):
        bad = [("Bad Name", ["b"], ["k"], []), ("", ["b"], ["k"], []), ("-x", ["b"], ["k"], []),
               ("t", [], ["k"], []), ("t", ["b"], [], []), ("t", ["b c"], ["k"], []), ("t", ["b"], ["k\n"], []),
               ("t", ["b"], [""], []), ("t", "b", ["k"], []), ("t", ["b"], [], [7])]
        for name, hw, kb, prof in bad:
            with self.subTest(name=name, hw=hw, kb=kb, prof=prof), self.assertRaises(HorosError):
                self.teams.add(name, hw, kb, prof)
        self.assertEqual(self.teams.load(), [])

    def test_team_shape_dedup_sorted(self):
        t = self.teams.add("ops", ["b2", "b1", "b2"], profiles=["p2", "p1"])
        self.assertEqual(t, {"name": "ops", "hardware_boards": ["b1", "b2"], "kanban_boards": [],
                             "profiles": ["p1", "p2"]})
        self.assertEqual(self.teams.get("ops"), t)

    def test_atomic_0600_write(self):
        self.teams.add("ops", ["b"], ["k"])
        self.assertEqual(stat.S_IMODE(self.teams.path.stat().st_mode), 0o600)
        self.assertEqual(self.teams.path, store.data_dir() / "teams.yaml")
        self.assertEqual([p.name for p in self.teams.path.parent.glob(".teams-*")], [])
        with mock.patch("horos.teams.os.replace", side_effect=OSError("boom")), self.assertRaises(OSError):
            self.teams.add("two", ["b"], ["k"])
        self.assertEqual([t["name"] for t in self.teams.load()], ["ops"])
        self.assertEqual([p.name for p in self.teams.path.parent.glob(".teams-*")], [])

    def test_add_update_remove(self):
        self.teams.add("ops", ["b"], ["k"], ["p"])
        with self.assertRaises(HorosError):
            self.teams.add("ops", ["b"], ["k"])
        self.assertEqual(self.teams.update("ops", hardware_boards=["c"]),
                         {"name": "ops", "hardware_boards": ["c"], "kanban_boards": ["k"], "profiles": ["p"]})
        self.teams.update("ops", kanban_boards=[])  # profiles still satisfy the rule
        with self.assertRaises(HorosError):
            self.teams.update("ops", profiles=[])
        with self.assertRaises(HorosError):
            self.teams.update("nope", profiles=["p"])
        self.assertEqual(self.teams.remove("ops"), {"removed": "ops"})
        with self.assertRaises(HorosError):
            self.teams.remove("ops")
        with self.assertRaises(HorosError):
            self.teams.get("ops")

    def test_unreadable_file_raises(self):
        self.teams.path.parent.mkdir(parents=True)
        self.teams.path.write_text("teams: {not: a list}\n")
        with self.assertRaises(HorosError):
            self.teams.load()


class ScopeTests(Base):
    def setUp(self):
        super().setUp()
        self.t = [{"name": "a", "hardware_boards": ["b1"], "kanban_boards": ["ka"], "profiles": ["pa"]},
                  {"name": "b", "hardware_boards": ["b2"], "kanban_boards": ["kb"], "profiles": []}]

    def test_scope_profile_board_both_neither(self):
        C = teams.Caller
        self.assertEqual(teams.scope(C("pa", ""), self.t), frozenset({"b1"}))
        self.assertEqual(teams.scope(C("", "kb"), self.t), frozenset({"b2"}))
        self.assertEqual(teams.scope(C("pa", "kb"), self.t), frozenset({"b1", "b2"}))
        self.assertIsNone(teams.scope(C("other", "none"), self.t))
        self.assertIsNone(teams.scope(C("", ""), self.t + [{"name": "c", "hardware_boards": ["b3"],
                                                              "kanban_boards": [""], "profiles": [""]}]))

    def test_refusal_text(self):
        rec = {"machine": "m1", "board": "b9"}
        self.assertIsNone(teams.refusal(None, rec))
        self.assertIsNone(teams.refusal(frozenset({"b9"}), rec))
        msg = teams.refusal(frozenset({"b2", "b1"}), rec)
        self.assertIn("m1", msg)
        self.assertIn("b9", msg)
        self.assertIn("b1, b2", msg)

    def test_identity_reads_profile_and_board(self):
        self.caller("pa", "kb")
        self.assertEqual(teams.identity(), teams.Caller("pa", "kb"))


class NotesTests(Base):
    def test_default_and_add(self):
        self.assertEqual(self.inv.add("m1", "b", "none")["notes"], "")
        self.assertEqual(self.inv.add("m2", "b", "none", notes="gpu box\n\tdo not reboot")["notes"],
                         "gpu box\n\tdo not reboot")
        self.assertEqual(self.inv.get("m2")["notes"], "gpu box\n\tdo not reboot")
        self.assertNotIn("notes", self.inv.load()[0])  # empty notes are not written

    def test_limits(self):
        self.inv.add("m1", "b", "none")
        self.assertEqual(self.inv.set_notes("m1", "x" * NOTES_MAX)["notes"], "x" * NOTES_MAX)
        for bad in ("x" * (NOTES_MAX + 1), "a\x00b", "a\x1bb", "a\rb", 5):
            with self.subTest(bad=bad), self.assertRaises(HorosError):
                self.inv.set_notes("m1", bad)
        with self.assertRaises(HorosError):
            self.inv.add("m2", "b", "none", notes="a\x07")

    def test_set_and_clear(self):
        self.inv.add("m1", "b", "none")
        self.inv.set_notes("m1", "hello")
        self.assertEqual(self.inv.get("m1")["notes"], "hello")
        self.inv.set_notes("m1", "")
        self.assertEqual(self.inv.get("m1")["notes"], "")
        self.assertNotIn("notes", self.inv.load()[0])

    def test_frozen_refuses(self):
        self.inv.add("m1", "b", "none", notes="keep")
        self.inv.set_lock("m1", "frozen")
        with self.assertRaises(HorosError):
            self.inv.set_notes("m1", "changed")
        self.assertEqual(self.inv.get("m1")["notes"], "keep")

    def test_unknown_machine(self):
        with self.assertRaises(HorosError):
            self.inv.set_notes("nope", "x")

    def test_hw_list_rows_carry_notes(self):
        self.inv.add("m1", "b", "none", notes="n1")
        rows = json.loads(horos.hw_list({}))["machines"]
        self.assertEqual(rows[0]["notes"], "n1")


class EntityTests(Base):
    def setUp(self):
        super().setUp()
        for name, board in (("m1", "b1"), ("m2", "b2")):
            self.inv.add(name, board, "ssh", "dev", console={"kinds": ["ssh"], "ssh_alias": ALIAS})
            self.inv.set_agent(name, agent_block("dev"))
            self.inv.set_contact(name, "connected", operator=True)
        self.teams.add("one", ["b1"], profiles=["pa"])

    def test_in_scope_and_no_team_pass(self):
        self.caller("pa")
        self.assertEqual(agent_tools._entity({"machine": "m1"})["machine"], "m1")
        self.caller("stranger")  # in no team: unrestricted
        self.assertEqual(agent_tools._entity({"machine": "m2"})["machine"], "m2")
        self.assertEqual(self.audit_lines(), [])

    def test_out_of_scope_refused_and_audited(self):
        self.caller("pa", "kx")
        with self.assertRaises(AgentRefused) as cm:
            agent_tools._entity({"machine": "m2"})
        self.assertIn("b2", str(cm.exception))
        self.assertIn("b1", str(cm.exception))
        (line,) = self.audit_lines()
        self.assertEqual({k: line[k] for k in ("event", "machine", "board", "profile", "kanban_board")},
                         {"event": "team_refused", "machine": "m2", "board": "b2", "profile": "pa",
                          "kanban_board": "kx"})

    def test_team_check_runs_before_access_checks(self):
        self.inv.set_contact("m2", "never", operator=True, force_forget=True)  # no agent, no contact: the team text wins
        self.inv.set_type("m2", "restricted", operator=True)  # agent_actions none: also loses to the team check
        self.caller("pa")
        with self.assertRaises(AgentRefused) as cm:
            agent_tools._entity({"machine": "m2"})
        self.assertIn("team scope", str(cm.exception))
        self.assertEqual(len(self.audit_lines()), 1)

    def test_agent_tool_returns_refusal(self):
        self.caller("pa")
        out = json.loads(agent_tools.HANDLERS["hw_stats"]({"machine": "m2"}))
        self.assertIn("team scope", out["error"])


class HandlerTests(Base):
    def setUp(self):
        super().setUp()
        self.inv.add("m1", "b1", "none")
        self.inv.add("m2", "b2", "none")
        for m in ("m1", "m2"):
            self.inv.cred_add(m, {"id": "c1", "kind": "password", "vault_ref": f"ref-{m}",
                                  "expires": "2020-01-01"})
        self.teams.add("one", ["b1"], profiles=["pa"])

    def call(self, name, args):
        return json.loads(horos.HANDLERS[name](args))

    def names(self, out, key="machines"):
        return sorted(r["machine"] for r in out[key])

    def test_listing_tools_filtered(self):
        self.caller("pa")
        self.assertEqual(self.names(self.call("hw_list", {})), ["m1"])
        rep = self.call("hw_report", {"format": "json"})["report"]
        self.assertEqual(rep["total"], 1)
        self.assertEqual(list(rep["boards"]), ["b1"])
        self.assertEqual([c["machine"] for c in rep["credentials"]], ["m1"])
        self.assertIn("m1", self.call("hw_report", {"format": "md"})["report"])
        self.assertNotIn("m2", self.call("hw_report", {"format": "md"})["report"])
        self.assertEqual(self.names(self.call("hw_cred_list", {}), "credentials"), ["m1"])
        self.assertEqual(self.names(self.call("hw_cred_due", {}), "credentials"), ["m1"])

    def test_caller_in_no_team_unrestricted(self):
        self.caller("stranger")
        self.assertEqual(self.names(self.call("hw_list", {})), ["m1", "m2"])
        self.assertEqual(self.call("hw_report", {"format": "json"})["report"]["total"], 2)
        self.assertEqual(self.names(self.call("hw_cred_list", {}), "credentials"), ["m1", "m2"])
        self.assertEqual(self.call("hw_lock", {"machine": "m2", "lock": "frozen"})["lock"], "frozen")
        self.assertEqual(self.call("hw_board", {"machine": "m1", "board": "elsewhere"})["board"], "elsewhere")

    def test_writes_out_of_scope_refused(self):
        self.caller("pa")
        writes = [("hw_retire", {}), ("hw_type", {"type": "dev"}), ("hw_board", {"board": "b1"}),
                  ("hw_lock", {"lock": "frozen"}), ("hw_watch", {"state": "on"}),
                  ("hw_contact", {"contact": "on-request"}), ("hw_cred_plan", {"id": "c1"})]
        for name, extra in writes:
            with self.subTest(tool=name):
                out = self.call(name, {"machine": "m2", **extra})
                self.assertIn("team scope", out.get("error", ""))
        m2 = self.inv.get("m2")
        self.assertEqual((m2["board"], m2["lock"], m2["contact"]), ("b2", "none", "never"))
        lines = self.audit_lines()  # every refused write is audited, like _entity's refusals
        self.assertEqual([(x["event"], x["machine"], x["profile"]) for x in lines], [("team_refused", "m2", "pa")] * len(writes))

    def test_writes_in_scope_work(self):
        self.caller("pa")
        self.assertEqual(self.call("hw_lock", {"machine": "m1", "lock": "frozen"})["lock"], "frozen")
        self.assertEqual(self.call("hw_cred_plan", {"machine": "m1", "id": "c1"})["bindable"], False)

    def test_add_and_board_targets_refused(self):
        self.caller("pa")
        self.assertIn("team scope", self.call("hw_add", {"machine": "m3", "board": "b2", "access": "none"})["error"])
        self.assertEqual(self.call("hw_add", {"machine": "m3", "board": "b1", "access": "none"})["board"], "b1")
        self.assertIn("team scope", self.call("hw_board", {"machine": "m1", "board": "b2"})["error"])
        self.assertEqual(self.inv.get("m1")["board"], "b1")
        self.assertEqual(self.call("hw_board", {"machine": "m1", "board": "b1"})["board"], "b1")
        self.assertEqual(sorted(r["machine"] for r in self.inv.list()), ["m1", "m2", "m3"])


class CliTests(Base):
    def run_cli(self, *argv):
        parser = argparse.ArgumentParser()
        horos.setup_cli(parser)
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = horos.cli(parser.parse_args(list(argv)))
        return code, out.getvalue(), err.getvalue()

    def test_team_list_add_set_rm(self):
        self.assertEqual(self.run_cli("team", "list")[1].strip(), "[]")
        code, out, _ = self.run_cli("team", "add", "ops", "--board", "b2", "--board", "b1", "--kanban", "k",
                                    "--agent", "p")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(self.run_cli("team", "list")[1]),
                         [{"name": "ops", "hardware_boards": ["b1", "b2"], "kanban_boards": ["k"],
                           "profiles": ["p"]}])
        self.assertEqual(self.run_cli("team", "set", "ops", "--board", "b3")[0], 0)  # only the given list changes
        self.assertEqual(self.teams.get("ops"), {"name": "ops", "hardware_boards": ["b3"], "kanban_boards": ["k"],
                                                 "profiles": ["p"]})
        code, _, err = self.run_cli("team", "add", "bad", "--board", "b")
        self.assertEqual(code, 1)
        self.assertIn("hw:", err)
        self.assertEqual(self.run_cli("team", "rm", "ops")[0], 0)
        self.assertEqual(self.run_cli("team", "rm", "ops")[0], 1)
        self.assertEqual(self.teams.load(), [])

    def test_a_teams_file_that_cannot_be_read_is_an_error_and_not_an_empty_list(self):
        path = self.teams.path
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists():
            path.unlink()
        path.symlink_to(path.with_name("gone"))
        rc, _, err = self.run_cli("team", "list")
        self.assertEqual((rc, "hw:" in err), (1, True), err)

    def test_notes(self):
        self.inv.add("m1", "b", "none")
        self.assertEqual(self.run_cli("notes", "m1")[1], "\n")
        self.assertEqual(self.run_cli("notes", "m1", "gpu box")[0], 0)
        self.assertEqual(self.run_cli("notes", "m1")[1], "gpu box\n")
        self.assertEqual(self.run_cli("notes", "m1", "--clear")[0], 0)
        self.assertEqual(self.inv.get("m1")["notes"], "")
        self.assertEqual(self.run_cli("notes", "m1", "x" * (NOTES_MAX + 1))[0], 1)
        self.inv.set_lock("m1", "frozen")
        self.assertEqual(self.run_cli("notes", "m1", "x")[0], 1)

    def test_cli_is_not_scoped(self):
        self.inv.add("m2", "b2", "none")
        self.teams.add("one", ["b1"], profiles=["pa"])
        self.caller("pa")
        self.assertEqual(self.run_cli("notes", "m2", "operator note")[0], 0)
        self.assertEqual(self.run_cli("lock", "m2", "frozen")[0], 0)


if __name__ == "__main__":
    unittest.main()
