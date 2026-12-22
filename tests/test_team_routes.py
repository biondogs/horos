"""R2-04 T1: the page's team routes and the machine notes edit (dashboard/plugin_api.py).

GET /teams, PUT /teams/{name} (create or replace) and DELETE /teams/{name} are operator clicks on the machine routes'
rule: a signed-in browser cookie session only. teams.py validates: its refusal is a 409 that carries its text, a body of
the wrong shape a 422. PATCH /machines/{id} takes notes, and every /entities row carries them. Synthetic machines only.
"""

import os
import stat
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import gated_app  # noqa: E402
import test_console  # noqa: E402
from horos import teams  # noqa: E402
from horos.store import HorosError, NOTES_MAX  # noqa: E402

API = "/api/plugins/horos"
OPS = {"hardware_boards": ["board-x"], "kanban_boards": ["ops-board"], "profiles": ["ops-agent"]}
TOKENS = ({"Authorization": "Bearer tok-alice"}, {"X-Hermes-Session-Token": gated_app.LEGACY_TOKEN})


class Base(test_console.Env):
    def setUp(self):
        super().setUp()
        self.c = self.client()

    def put(self, name, body):
        return self.c.put(f"{API}/teams/{name}", json=body)

    def listed(self):
        r = self.c.get(API + "/teams")
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()["teams"]

    def stored(self):
        """The file as teams.py reads it for the agent paths."""
        return teams.Teams(self.rt.data_dir / "teams.yaml").load()

    def refused(self, r, status=409):
        """A refusal is JSON {detail: text}; the page shows that text as it is."""
        self.assertEqual(r.status_code, status, r.text)
        self.assertIsInstance(r.json()["detail"], str)
        return r.json()["detail"]


class Auth(Base):
    def test_team_routes_and_the_notes_edit_need_a_signed_in_browser_session(self):
        self.assertEqual(self.put("ops", OPS).status_code, 200)  # a stored team: only the missing session can refuse
        anon = self.client(user=None)
        for method, path, body in (("GET", "/teams", None), ("PUT", "/teams/ops", dict(OPS, profiles=["other"])),
                                   ("DELETE", "/teams/ops", None), ("PATCH", "/machines/box-a", {"notes": "x"})):
            with self.subTest(method=method, path=path):
                self.assertEqual(anon.request(method, API + path, json=body).status_code, 401)
                for headers in TOKENS:  # a token leg sets a session too, but not the cookie's; a cookie beside a token is refused as well
                    for c in (anon, self.c):
                        r = c.request(method, API + path, json=body, headers=headers)
                        self.assertEqual(self.refused(r, 403), "console_requires_cookie_session")
        self.assertEqual(self.stored(), [dict(OPS, name="ops")])  # nothing was replaced or removed
        self.assertEqual(self.inv.get("box-a")["notes"], "")


class RoundTrip(Base):
    def test_put_creates_get_lists_put_replaces_and_delete_removes(self):
        self.assertEqual(self.listed(), [])
        r = self.put("ops", {"hardware_boards": ["lab", "board-x", "lab"], "kanban_boards": ["ops-board"]})
        ops = {"name": "ops", "hardware_boards": ["board-x", "lab"], "kanban_boards": ["ops-board"], "profiles": []}
        self.assertEqual((r.status_code, r.json()), (200, {"created": True, "team": ops}))  # de-duplicated and sorted by teams.py
        self.assertEqual(self.put("lab", {"hardware_boards": ["lab"], "profiles": ["lab-agent"]}).status_code, 200)
        self.assertEqual((self.listed()[0], [t["name"] for t in self.listed()]), (ops, ["ops", "lab"]))
        r = self.put("ops", {"hardware_boards": ["board-x"], "profiles": ["ops-agent"]})  # PUT carries all three lists: one left out is emptied
        ops = {"name": "ops", "hardware_boards": ["board-x"], "kanban_boards": [], "profiles": ["ops-agent"]}
        self.assertEqual((r.status_code, r.json()), (200, {"created": False, "team": ops}))
        self.assertEqual((self.listed()[0], self.listed()), (ops, self.stored()))
        r = self.c.delete(API + "/teams/ops")
        self.assertEqual((r.status_code, r.json()), (200, {"removed": "ops"}))
        self.assertEqual([t["name"] for t in self.listed()], ["lab"])

    def test_the_routes_write_the_0600_file_the_agent_paths_scope_by(self):
        self.put("ops", OPS)
        self.assertEqual(stat.S_IMODE((self.rt.data_dir / "teams.yaml").stat().st_mode), 0o600)
        for caller in (teams.Caller("ops-agent", ""), teams.Caller("", "ops-board")):
            self.assertEqual(teams.scope(caller, self.stored()), frozenset({"board-x"}))
        self.assertIsNone(teams.scope(teams.Caller("someone-else", ""), self.stored()))  # in no team: not limited
        self.c.delete(API + "/teams/ops")
        self.assertIsNone(teams.scope(teams.Caller("ops-agent", ""), self.stored()))  # removing the team lifts its limit

    def test_without_a_data_dir_override_the_file_is_teams_own_default(self):
        """In production the runtime has no data_dir: the page then edits the very file the agent paths load."""
        with mock.patch.dict(os.environ, {"HERMES_HOME": str(self.tmp / "home")}):
            self.rt.data_dir = None
            self.assertEqual(self.put("ops", OPS).status_code, 200)
            self.assertTrue(teams.default_path().is_relative_to(self.tmp / "home"))
            self.assertEqual(teams.Teams().load(), [dict(OPS, name="ops")])


class Refusals(Base):
    def reason(self, name, body):
        """teams.py's own refusal of this team, from a scratch store: the route must answer with that text."""
        with self.assertRaises(HorosError) as cm:
            teams.Teams(self.tmp / "scratch.yaml").add(name, body.get("hardware_boards", []),
                                                       body.get("kanban_boards", []), body.get("profiles", []))
        return str(cm.exception)

    def test_a_team_that_teams_py_refuses_is_a_409_with_its_text_and_writes_nothing(self):
        for name, body in (("Bad Name", OPS), ("-x", OPS), ("ops", dict(OPS, hardware_boards=[])),
                           ("ops", {"hardware_boards": ["board-x"]}), ("ops", dict(OPS, kanban_boards=["two words"])),
                           ("ops", dict(OPS, profiles=[""]))):
            with self.subTest(name=name, body=body):
                self.assertEqual(self.refused(self.put(name, body)), self.reason(name, body))
        self.assertEqual(self.listed(), [])
        self.assertFalse((self.rt.data_dir / "teams.yaml").exists())

    def test_a_body_of_the_wrong_shape_is_a_422_before_teams_py_sees_it(self):
        for body in ({}, {"hardware_boards": "board-x", "profiles": ["p"]}, dict(OPS, hardware_boards=[7]),
                     dict(OPS, kanban_boards=None), dict(OPS, members=["x"])):
            with self.subTest(body=body):
                self.assertEqual(self.put("ops", body).status_code, 422)
        self.assertEqual(self.listed(), [])

    def test_a_refused_replace_leaves_the_stored_team_as_it_was(self):
        self.put("ops", OPS)
        self.refused(self.put("ops", dict(OPS, hardware_boards=[])))
        self.assertEqual(self.listed(), [dict(OPS, name="ops")])

    def test_removing_an_unknown_team_is_a_409_and_removes_nothing(self):
        self.put("ops", OPS)
        self.refused(self.c.delete(API + "/teams/nope"))
        self.assertEqual(self.listed(), [dict(OPS, name="ops")])

    def test_a_teams_file_that_cannot_be_read_is_a_json_refusal_and_is_left_as_it_is(self):
        path = self.rt.data_dir / "teams.yaml"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("teams: 5\n")  # YAML of the wrong shape: teams.py's own refusal, on every route
        for r in (self.c.get(API + "/teams"), self.put("ops", OPS), self.c.delete(API + "/teams/ops")):
            self.refused(r)
        self.assertEqual(path.read_text(), "teams: 5\n")
        path.write_text("teams: [\n")  # not YAML at all: the panel's read still answers {detail}, as /entities does
        r = self.c.get(API + "/teams")
        self.assertGreaterEqual(r.status_code, 400)
        self.assertIsInstance(r.json()["detail"], str)


class MachineNotes(Base):
    def patch(self, machine, body):
        return self.c.patch(f"{API}/machines/{machine}", json=body)

    def test_patch_writes_notes_every_entities_row_carries_them_and_empty_clears(self):
        text = "rack 3, left PSU dead\n\task before a reboot"
        r = self.patch("box-a", {"notes": text})
        self.assertEqual((r.status_code, r.json()["notes"], self.inv.get("box-a")["notes"]), (200, text, text))
        rows = {e["id"]: e["notes"] for e in self.c.get(API + "/entities").json()["entities"]}
        self.assertEqual((rows["box-a"], rows["box-w"]), (text, ""))
        r = self.patch("box-a", {"notes": ""})
        self.assertEqual((r.status_code, r.json()["notes"], self.inv.get("box-a")["notes"]), (200, "", ""))

    def test_notes_ride_with_the_other_fields_of_one_patch_and_a_patch_without_them_keeps_them(self):
        r = self.patch("box-a", {"board": "board-y", "notes": "moved"})
        self.assertEqual((r.status_code, r.json()["board"], r.json()["notes"]), (200, "board-y", "moved"))
        self.assertEqual(self.patch("box-a", {"type": "dev"}).json()["notes"], "moved")

    def test_notes_the_store_refuses_are_a_409_and_a_non_string_is_a_422(self):
        for bad in ("x" * (NOTES_MAX + 1), "bell\x07"):
            with self.subTest(bad=bad[:8]):
                self.refused(self.patch("box-a", {"notes": bad}))
        self.assertEqual(self.patch("box-a", {"notes": 7}).status_code, 422)
        self.assertEqual(self.inv.get("box-a")["notes"], "")
        self.assertEqual(self.patch("box-a", {"notes": "x" * NOTES_MAX}).status_code, 200)  # the limit itself fits

    def test_a_frozen_machine_refuses_notes_until_the_same_patch_unlocks_it(self):
        self.refused(self.patch("box-f", {"notes": "x"}))
        self.assertEqual(self.inv.get("box-f")["notes"], "")
        r = self.patch("box-f", {"lock": "none", "notes": "x"})  # lock is applied first: unlock, then write
        self.assertEqual((r.status_code, r.json()["lock"], r.json()["notes"]), (200, "none", "x"))


if __name__ == "__main__":
    unittest.main()
