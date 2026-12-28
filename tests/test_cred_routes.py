"""R2-03 C4 tests: dashboard routes, /metrics gauge and the report Credentials section
(CR29-CR32, CR36, CR37, stdlib unittest).

The gated fixture app (tests/gated_app.py) supplies the cookie session; the fake vault stands in for
the real backend. Every response is scanned for secret-shaped strings (PEM header, ssh- key body,
AKIA..., ://user:pw@ and the canary), per the C4 exit rule.
Run: TMPDIR=$(mktemp -d /tmp/horos.XXXXXX) python3 -m unittest discover -s tests -t .
"""

import datetime
import json
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from horos import credentials, report  # noqa: E402
from tests.fake_vault import FakeVault, canary  # noqa: E402
from tests.test_console import Env, FakeClock  # noqa: E402
import gated_app  # noqa: E402

REF = "horos/login-key"
# The C4 exit scan: no secret-shaped string may appear in any route response.
SECRET_SHAPES = (re.compile(r"-----BEGIN"), re.compile(r"ssh-[a-z0-9-]+ [A-Za-z0-9+/=]{16,}"),
                 re.compile(r"AKIA[0-9A-Z]{8}"), re.compile(r"://[^/\s\"]*:[^/\s\"]*@"))


def assert_no_secret_shape(case, text, *values):
    for shape in SECRET_SHAPES:
        case.assertIsNone(shape.search(text), shape.pattern)
    for value in values:
        case.assertNotIn(value, text)


class CredEnv(Env):
    """Env plus one credential on box-a (untagged = production) and a ready fake vault.

    hermes_cli is absent in this checkout, so the cookie reader is stubbed with the fixture's own
    cookie name: the cookie leg then behaves exactly as the real stack's does.
    """

    def setUp(self):
        super().setUp()
        self.c = canary()
        self.rt.cred_vault = FakeVault({REF: self.c.encode()})
        self.inv.cred_add("box-a", self._cred())
        self.inv.cred_add("box-w", self._cred(id="pw", kind="password", login_user=None,
                                               rotation={"interval_days": 180}))

    def _cred(self, **over):
        fields = {"id": "login-key", "kind": "ssh-key", "vault_ref": REF, "login_user": "u",
                  "created": "2026-01-01", "fingerprint": "SHA256:old", "rotation": {"interval_days": 180}}
        fields.update(over)
        return fields

    def scan(self, response, *extra):
        assert_no_secret_shape(self, response.text, self.c, *(extra or ()))


class CR29Routes(CredEnv):
    def test_routes_need_the_signed_in_session(self):
        anon = self.client(user=None)
        for r in (anon.get("/api/plugins/horos/credentials"),
                  anon.get("/api/plugins/horos/machines/box-a/credentials"),
                  anon.post("/api/plugins/horos/machines/box-a/credentials/login-key/plan"),
                  anon.get("/api/plugins/horos/vault/status")):
            self.assertEqual(r.status_code, 401)

    def test_overview_lists_rows_worst_first_with_no_values(self):
        r = self.client().get("/api/plugins/horos/credentials")
        self.assertEqual(r.status_code, 200)
        rows = r.json()["credentials"]
        self.assertEqual([x["id"] for x in rows], ["login-key", "pw"])  # overdue (box-a) before unscheduled
        self.assertEqual(rows[0]["status"], "overdue")
        self.assertEqual(rows[0]["vault_ref"], REF)
        self.scan(r)

    def test_machine_rows_and_vault_status(self):
        c = self.client()
        r = c.get("/api/plugins/horos/machines/box-a/credentials")
        self.assertEqual([x["id"] for x in r.json()["credentials"]], ["login-key"])
        self.scan(r)
        self.assertEqual(c.get("/api/plugins/horos/vault/status").json(), {"vault": "ready"})
        self.rt.cred_vault.state = "locked"
        self.assertEqual(c.get("/api/plugins/horos/vault/status").json(), {"vault": "locked"})

    def test_add_edit_retire_round_trip_and_refusals_never_echo_a_value(self):
        c = self.client()
        r = c.post("/api/plugins/horos/machines/box-a/credentials",
                   json={"id": "k2", "kind": "ssh-key", "vault_ref": "horos/k2"})
        self.assertEqual(r.status_code, 200, r.text)
        self.scan(r)
        r = c.put("/api/plugins/horos/machines/box-a/credentials/k2", json={"purpose": "p"})
        self.assertEqual(r.json()["credential"]["purpose"], "p")
        bad = c.post("/api/plugins/horos/machines/box-a/credentials",
                     json={"id": "k3", "kind": "ssh-key", "vault_ref": "-----BEGIN KEY-----"})
        self.assertEqual(bad.status_code, 409)
        self.assertNotIn("BEGIN", bad.text)
        self.assertEqual(c.delete("/api/plugins/horos/machines/box-a/credentials/k2").json()["credential"]["state"],
                         "retired")

    def test_unknown_machine_and_credential_are_409(self):
        c = self.client()
        self.assertEqual(c.get("/api/plugins/horos/machines/ghost/credentials").status_code, 409)
        self.assertEqual(c.post("/api/plugins/horos/machines/box-a/credentials/nope/plan").status_code, 409)
        for path in ("ghost/credentials/login-key", "box-a/credentials/nope"):
            r = c.post(f"/api/plugins/horos/machines/{path}/nonce", json={"confirm": True})
            self.assertEqual((r.status_code, "unknown" in r.json()["detail"]), (409, True))


class CR30Apply(CredEnv):
    def test_nonce_cannot_confirm_another_credential_on_the_same_machine(self):
        self.inv.cred_add("box-a", self._cred(id="other"))
        c = self.client()
        plan_id, nonce = self.plan_nonce(c)
        r = c.post("/api/plugins/horos/machines/box-a/credentials/other/apply",
                   json={"plan_id": plan_id, "nonce": nonce})
        self.assertEqual((r.status_code, r.json()["detail"]), (403, "nonce_invalid"))

    def test_rotate_nonce_refuses_a_changed_ssh_destination(self):
        c = self.client()
        plan_id, nonce = self.plan_nonce(c)
        self.inv.set_console("box-a", ["ssh"], "box-b")
        r = c.post("/api/plugins/horos/machines/box-a/credentials/login-key/apply",
                   json={"plan_id": plan_id, "nonce": nonce})
        self.assertEqual((r.status_code, r.json()["detail"]), (409, "destination_changed"))

    def plan_nonce(self, c, entity="box-a", cid="login-key"):
        p = c.post(f"/api/plugins/horos/machines/{entity}/credentials/{cid}/plan")
        self.assertEqual(p.status_code, 200, p.text)
        self.assertTrue(p.json()["bindable"])
        n = c.post(f"/api/plugins/horos/machines/{entity}/credentials/{cid}/nonce", json={"confirm": True})
        self.assertEqual(n.status_code, 200, n.text)
        return p.json()["plan_id"], n.json()["nonce"]

    def test_apply_needs_plan_id_and_a_valid_nonce_then_the_engine_admits_or_refuses(self):
        c = self.client()
        plan_id, nonce = self.plan_nonce(c)
        r = c.post("/api/plugins/horos/machines/box-a/credentials/login-key/apply",
                   json={"plan_id": plan_id, "nonce": nonce, "confirm_id": "box-a"})
        # past session, nonce and typed id: spec 6.4 admission refuses an ssh-key with no delivery path, unchanged
        self.assertEqual((r.status_code, r.json()["detail"]), (409, "no_delivery"))
        self.assertEqual(self.inv.get("box-a")["credentials"][0]["fingerprint"], "SHA256:old")
        for body in ({"nonce": nonce}, {"plan_id": plan_id}):  # a missing field is a 422, never an apply
            self.assertEqual(c.post("/api/plugins/horos/machines/box-a/credentials/login-key/apply",
                                    json=body).status_code, 422)

    def test_replay_wrong_session_and_expiry_are_refused(self):
        self.rt.clock = FakeClock()
        c = self.client()
        plan_id, nonce = self.plan_nonce(c)
        url = "/api/plugins/horos/machines/box-a/credentials/login-key/apply"
        body = {"plan_id": plan_id, "nonce": nonce, "confirm_id": "box-a"}
        self.assertEqual(c.post(url, json=body).json()["detail"], "no_delivery")  # the nonce was accepted once
        self.assertEqual(c.post(url, json=body).json()["detail"], "nonce_invalid")  # single use
        bob = self.client(user="bob")
        self.assertEqual(bob.post(url, json=body).json()["detail"], "nonce_invalid")  # session-bound
        plan_id2, nonce2 = self.plan_nonce(self.client())
        self.rt.clock.t += 31  # past the 30 s nonce TTL
        self.assertEqual(self.client().post(url, json={"plan_id": plan_id2, "nonce": nonce2}).json()["detail"],
                         "nonce_invalid")

    def test_a_stale_plan_is_refused_plan_stale(self):
        c = self.client()
        plan_id, nonce = self.plan_nonce(c)
        self.inv.cred_edit("box-a", "login-key", {"purpose": "changed"})  # new record revision
        r = c.post("/api/plugins/horos/machines/box-a/credentials/login-key/apply",
                   json={"plan_id": plan_id, "nonce": nonce})
        self.assertEqual(r.json()["detail"], "plan_stale")


class CR31TypedId(CredEnv):
    """box-a is untagged = production: the confirm needs the typed machine id."""

    def test_production_confirm_needs_the_typed_machine_id(self):
        c = self.client()
        url = "/api/plugins/horos/machines/box-a/credentials/login-key/apply"
        for bad in (None, "box-w", "BOX-A"):
            plan_id, nonce = CR30Apply.plan_nonce(self, c)
            r = c.post(url, json={"plan_id": plan_id, "nonce": nonce, "confirm_id": bad})
            self.assertEqual((r.status_code, r.json()["detail"]), (422, "confirm_id"), bad)
        plan_id, nonce = CR30Apply.plan_nonce(self, c)
        r = c.post(url, json={"plan_id": plan_id, "nonce": nonce, "confirm_id": "box-a"})
        self.assertEqual((r.status_code, r.json()["detail"]), (409, "no_delivery"))  # typed id accepted

    def test_staging_is_a_plain_yes_confirm(self):
        self.inv.set_type("box-w", "staging", operator=True)
        c = self.client()
        plan_id, nonce = CR30Apply.plan_nonce(self, c, "box-w", "pw")
        r = c.post("/api/plugins/horos/machines/box-w/credentials/pw/apply",
                   json={"plan_id": plan_id, "nonce": nonce})
        self.assertEqual(r.status_code, 501)


class CR32Frozen(CredEnv):
    def test_frozen_machine_route_refuses_frozen_after_a_still_allowed_plan(self):
        self.inv.set_lock("box-w", "frozen")
        c = self.client()
        p = c.post("/api/plugins/horos/machines/box-w/credentials/pw/plan")  # a plan is always allowed
        self.assertEqual(p.status_code, 200)
        n = c.post("/api/plugins/horos/machines/box-w/credentials/pw/nonce", json={"confirm": True})
        r = c.post("/api/plugins/horos/machines/box-w/credentials/pw/apply",
                   json={"plan_id": p.json()["plan_id"], "nonce": n.json()["nonce"]})
        self.assertEqual(r.json()["detail"], "frozen")

    def test_mark_rotated_and_issue_routes(self):
        c = self.client()
        r = c.post("/api/plugins/horos/machines/box-w/credentials/pw/mark-rotated", json={"confirm": True})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["credential"]["last_rotated"], datetime.date.today().isoformat())
        self.assertEqual(c.post("/api/plugins/horos/machines/box-a/credentials/login-key/issue").status_code,
                         501)


class CR36Metrics(CredEnv):
    def test_gauge_carries_names_only_and_an_anonymous_scrape_is_401(self):
        c = self.client()
        r = c.get("/api/plugins/horos/metrics")
        self.assertEqual(r.status_code, 200)
        self.assertRegex(r.text, r'horos_credential_days_remaining\{machine="box-a",credential="login-key",'
                                r'kind="ssh-key"\} -?\d+')
        self.assertNotIn(REF, r.text)  # no vault refs, no values
        self.assertEqual(self.client(user=None).get("/api/plugins/horos/metrics").status_code, 401)

    def test_gauge_is_negative_when_past_and_absent_when_unscheduled(self):
        from horos import metrics
        self.inv.cred_add("box-n", self._cred(id="free", login_user=None, rotation=None))  # no interval, no expiry
        out = metrics.render(self.inv.list(), {}, today=datetime.date(2026, 12, 21))
        self.assertIn('horos_credential_days_remaining{machine="box-a",credential="login-key",kind="ssh-key"} '
                      '-174', out)
        self.assertNotIn('credential="free"', out)
        out2 = metrics.render(self.inv.list(), {}, today=datetime.date(2026, 1, 10))
        self.assertIn('credential="pw",kind="password"} 171', out2)


class CR37Report(CredEnv):
    def test_md_and_json_carry_the_credentials_section_with_status_and_dates_and_no_values(self):
        md = report.render(self.inv, "md")
        self.assertIn("## Credentials", md)
        self.assertIn("| box-a | login-key | ssh-key | overdue | - | - |", md)
        data = json.loads(report.render(self.inv, "json"))
        self.assertEqual([c["id"] for c in data["credentials"]], ["login-key", "pw"])
        self.assertEqual(data["credentials"][0]["status"], "overdue")
        assert_no_secret_shape(self, md + json.dumps(data), self.c)


if __name__ == "__main__":
    unittest.main()
