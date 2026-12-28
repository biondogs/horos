"""R2-03 C3 tests: audit and plan engine (CR21-CR28, stdlib unittest).

Fake vault, injected preflight and clock; sockets and subprocesses are blocked for every test (Base).
Run: TMPDIR=$(mktemp -d /tmp/horos.XXXXXX) python3 -m unittest discover -s tests -t .
"""

import json
import os
import re
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from horos import credentials  # noqa: E402
from horos.cred_vault import BackendNotConfigured  # noqa: E402
from horos.store import HorosError, TYPES  # noqa: E402
from tests.fake_vault import FakeVault, assert_no_secret, canary, fake_pem  # noqa: E402
from tests.test_cred_model import Base as ModelBase  # noqa: E402

OP = {"kind": "operator", "user_id": "op", "provider": "test"}
AGENT = {"kind": "agent", "user_id": "bot", "provider": "test"}
REF = "horos/login-key"


def _boom(*a, **k):
    raise AssertionError("must not be called")


class Base(ModelBase):
    def setUp(self):
        super().setUp()
        patch = mock.patch.dict(os.environ, {"HERMES_HOME": str(self.tmp / "home")})
        patch.start()
        self.addCleanup(patch.stop)
        self.data = self.tmp / "home" / "plugin-data" / "horos"
        self.audit_path = self.data / "console-audit.jsonl"
        self.audit = credentials_audit(self.audit_path)
        self.plans = self.data / "cred-plans"

    def setup_cred(self, name="m1", cred=None, lock=None, **machine):
        """A machine with one credential; a lock is applied last because frozen refuses credential edits."""
        self.machine(name, **machine)
        self.inv.cred_add(name, cred or self.cred())
        if lock:
            self.inv.set_lock(name, lock)

    def view(self, name="m1"):
        rec = self.inv.get(name)
        return rec, rec["credentials"][0]

    def gate(self, name="m1", actor=OP, **kw):
        rec, cred = self.view(name)
        return credentials.gates(rec, cred, actor, **kw)

    def audit_lines(self):
        return [json.loads(line) for line in self.audit_path.read_text().splitlines()] if self.audit_path.exists() else []


def credentials_audit(path):
    from horos.console import Audit
    return Audit(path)


def normalize(text):
    return re.sub(r"expires_at=\d+", "expires_at=N", re.sub(r"[0-9a-f]{32}", "ID", text))


class CR21Gates(Base):
    """One test per row of the spec 6.3 refusal table."""

    def test_frozen_owner(self):
        self.setup_cred(type="staging", contact="on-request", lock="frozen")
        self.assertEqual(self.gate(), {"allowed": False, "reason": "frozen", "confirm": None})

    def test_frozen_also_on_machine(self):
        self.machine("m2", type="staging", contact="on-request")
        self.setup_cred(type="staging", contact="on-request", cred=self.cred(also_on=["m2"]))
        self.inv.set_lock("m2", "frozen")
        self.assertEqual(self.gate(others=[self.inv.get("m2")])["reason"], "frozen")

    def test_contact_never(self):
        self.setup_cred(type="staging", contact="never")
        self.assertEqual(self.gate()["reason"], "contact_never")

    def test_contact_never_on_also_on_machine(self):
        self.machine("m2", type="staging", contact="never")
        self.setup_cred(type="staging", contact="on-request", cred=self.cred(also_on=["m2"]))
        self.assertEqual(self.gate(others=[self.inv.get("m2")])["reason"], "contact_never")

    def test_restricted_refused_without_allow_restricted(self):
        self.setup_cred(type="restricted", contact="on-request", operator=True)
        self.assertEqual(self.gate()["reason"], "restricted")

    def test_restricted_with_allow_restricted_is_gated_as_production(self):
        self.setup_cred(type="restricted", contact="on-request", operator=True,
                        cred=self.cred(rotation={"allow_restricted": True}))
        self.assertEqual(self.gate(), {"allowed": True, "reason": None, "confirm": "typed_id"})
        self.assertEqual(self.gate(preflight_ok=False)["reason"], "preflight_not_green")

    def test_production_and_untagged_need_typed_id_and_green_preflight(self):
        for kw in ({"type": "production"}, {}):  # untagged is production
            with self.subTest(kw=kw):
                self.inv = type(self.inv)(self.tmp / ("t%d" % len(kw)) / "inventory.yaml")
                self.setup_cred(contact="on-request", **kw)
                self.assertEqual(self.gate(), {"allowed": True, "reason": None, "confirm": "typed_id"})
                self.assertEqual(self.gate(preflight_ok=False)["reason"], "preflight_not_green")

    def test_staging_is_a_normal_confirm(self):
        self.setup_cred(type="staging", contact="on-request")
        self.assertEqual(self.gate(), {"allowed": True, "reason": None, "confirm": "yes"})
        self.assertTrue(self.gate(preflight_ok=False)["allowed"])  # the green-preflight rule is production-class only

    def test_test_dev_prototype_are_normal_confirms(self):
        for i, level in enumerate(("test", "dev", "prototype")):
            with self.subTest(level=level):
                self.inv = type(self.inv)(self.tmp / ("l%d" % i) / "inventory.yaml")
                self.setup_cred(type=level, contact="on-request")
                self.assertEqual(self.gate(), {"allowed": True, "reason": None, "confirm": "yes"})

    def test_vault_state(self):
        self.setup_cred(type="staging", contact="on-request")
        for state in ("locked", "unreachable", "not_configured"):
            self.assertEqual(self.gate(vault=state)["reason"], f"vault_{state}")
        self.assertTrue(self.gate(vault="ready")["allowed"])

    def test_stale_plan(self):
        self.setup_cred(type="staging", contact="on-request")
        rec, cred = self.view()
        p = credentials.plan(rec, cred, OP, clock=lambda: 1000)
        self.assertTrue(self.gate(plan=p, now=1000)["allowed"])
        self.assertEqual(self.gate(plan=p, now=1000 + credentials.PLAN_TTL_S)["reason"], "plan_stale")

    def test_concurrent_apply(self):
        self.setup_cred(type="staging", contact="on-request")
        self.inv.cred_edit("m1", "login-key", {"state": "rotating"})
        self.assertEqual(self.gate()["reason"], "apply_running")
        for state, reason in (("retired", "retired"), ("failed", "unfinished"), ("failed:rollback", "unfinished")):
            self.inv.cred_edit("m1", "login-key", {"state": state})
            self.assertEqual(self.gate()["reason"], reason)

    def test_non_operator_and_unbindable_plan_are_refused(self):
        self.setup_cred(type="staging", contact="on-request")
        rec, cred = self.view()
        self.assertEqual(credentials.gates(rec, cred, AGENT)["reason"], "not_operator")
        self.assertEqual(credentials.gates(rec, cred, {})["reason"], "not_operator")
        agent_plan = credentials.plan(rec, cred, AGENT)
        self.assertEqual(credentials.gates(rec, cred, OP, plan=agent_plan)["reason"], "not_bindable")

    def test_rows_are_evaluated_in_table_order(self):
        self.setup_cred(type="restricted", contact="never", operator=True, lock="frozen")
        self.assertEqual(self.gate()["reason"], "frozen")
        self.inv.set_lock("m1", "none", operator=True)
        self.assertEqual(self.gate(vault="locked")["reason"], "contact_never")


class CR22Offline(Base):
    def test_offline_plan_at_every_level_contact_and_lock(self):
        vault = FakeVault({REF: b"x"})
        for i, level in enumerate(TYPES):
            for j, contact in enumerate(("never", "on-request")):
                for lock in (None, "frozen"):
                    with self.subTest(level=level, contact=contact, lock=lock):
                        self.inv = type(self.inv)(self.tmp / f"i{i}{j}{lock}" / "inventory.yaml")
                        self.setup_cred(type=level, contact=contact, lock=lock, operator=True)
                        rec, cred = self.view()
                        p = credentials.plan(rec, cred, OP, vault=vault, preflight=_boom if contact == "never" or lock else None)
                        self.assertFalse(p["online"])
                        self.assertFalse(p["verified"])
                        self.assertEqual(p["findings"], [])
        self.assertEqual(vault.calls, [])  # no vault read, no subprocess (Base blocks them), no preflight

    def test_agent_asking_for_online_still_gets_offline(self):
        self.setup_cred(type="staging", contact="on-request")
        rec, cred = self.view()
        vault = FakeVault({REF: b"x"})
        p = credentials.plan(rec, cred, AGENT, vault=vault, preflight=_boom)
        self.assertEqual((p["online"], p["bindable"]), (False, False))
        self.assertEqual(vault.calls, [])

    def test_only_a_key_rotation_plan_describes_a_rollback(self):
        self.setup_cred(type="staging", contact="on-request")
        rec, cred = self.view()
        self.assertEqual(credentials.plan(rec, cred, OP)["rollback"], credentials._ROLLBACK)
        self.assertEqual(credentials.plan(rec, {**cred, "kind": "password"}, OP)["rollback"], credentials._NO_ROLLBACK)

    def test_plan_is_deterministic_apart_from_id_and_time(self):
        self.setup_cred(type="staging", contact="on-request", cred=self.cred(delivery={"mode": "file", "path": "~/.ssh/k"}))
        rec, cred = self.view()
        a, b = (credentials.plan(rec, cred, OP, clock=lambda: 5) for _ in range(2))
        self.assertNotEqual(a["plan_id"], b["plan_id"])
        self.assertEqual(normalize(credentials.render_plan(a)), normalize(credentials.render_plan(b)))
        self.assertIn("~/.ssh/k", "\n".join(a["steps"]))
        self.assertEqual(len(a["steps"]), 9)


class CR23Online(Base):
    def setUp(self):
        super().setUp()
        self.setup_cred(type="staging", contact="on-request", cred=self.cred(fingerprint="SHA256:abc"))
        self.vault = FakeVault({REF: canary().encode()})
        self.calls = []

    def online(self, result, vault=None, **kw):
        def preflight(rec, cred):
            self.calls.append((rec["machine"], cred["id"]))
            if isinstance(result, Exception):
                raise result
            return result

        rec, cred = self.view()
        return credentials.plan(rec, cred, OP, vault=vault or self.vault, preflight=preflight, **kw)

    def test_clean_preflight_is_ok_and_verified(self):
        sha = "a" * 64
        p = self.online({"findings": [], "ak_sha256": sha, "ak_lines": 3})
        self.assertEqual((p["online"], p["verified"], p["findings"], p["ak_sha256"], p["ak_lines"]),
                         (True, True, [], sha, 3))
        self.assertEqual(self.calls, [("m1", "login-key")])
        self.assertEqual(self.vault.calls, [("exists", REF)])  # existence only: no value is read

    def test_blocking_findings_are_recorded(self):
        for code in ("old_key_missing", "old_key_duplicate", "delivery_bad_mode"):
            self.assertEqual(self.online({"findings": [code]})["findings"], [code])

    def test_missing_vault_item(self):
        p = self.online({"findings": []}, vault=FakeVault({}))
        self.assertEqual(p["findings"], ["vault_item_missing"])

    def test_remote_text_never_becomes_a_finding(self):
        p = self.online({"findings": ["old key /home/u/.ssh/id missing", 7], "ak_sha256": "not-a-hash", "ak_lines": True})
        self.assertEqual(p["findings"], ["invalid_finding", "invalid_finding"])
        self.assertNotIn("ak_sha256", p)
        self.assertNotIn("ak_lines", p)

    def test_preflight_exception_text_is_dropped(self):
        c = canary()
        p = self.online(RuntimeError(c))
        self.assertEqual(p["findings"], ["preflight_failed"])
        assert_no_secret(self, c, json.dumps(p))

    def test_online_needs_contact_unfrozen_and_a_ready_vault(self):
        for vault in (FakeVault({REF: b"x"}, state="locked"), FakeVault({REF: b"x"}, state="unreachable"),
                      BackendNotConfigured()):
            self.assertFalse(self.online({"findings": []}, vault=vault)["online"])
        self.assertEqual(self.calls, [])
        self.inv.set_contact("m1", "never", operator=True)
        self.assertFalse(self.online({"findings": []})["online"])
        self.inv.set_contact("m1", "on-request", operator=True)
        self.inv.set_lock("m1", "frozen")
        self.assertFalse(self.online({"findings": []})["online"])
        self.assertEqual(self.calls, [])

    def test_nothing_is_written_remotely_or_locally(self):
        before = self.path.read_text()
        self.online({"findings": ["old_key_missing"]})  # Base blocks subprocess and sockets
        self.assertEqual(self.path.read_text(), before)
        self.assertFalse(self.plans.exists())


class CR24Binding(Base):
    def setUp(self):
        super().setUp()
        self.setup_cred(type="staging", contact="on-request")
        self.rec, self.cred_ = self.view()
        self.plan = credentials.plan(self.rec, self.cred_, OP, clock=lambda: 1000)

    def test_expires_after_ten_minutes_on_the_injected_clock(self):
        self.assertEqual(self.plan["expires_at"] - self.plan["created_at"], 600)
        self.assertTrue(self.gate(plan=self.plan, now=1599)["allowed"])
        self.assertEqual(self.gate(plan=self.plan, now=1600)["reason"], "plan_stale")

    def test_editing_the_credential_record_invalidates_the_plan(self):
        self.inv.cred_edit("m1", "login-key", {"purpose": "changed"})
        self.assertEqual(self.gate(plan=self.plan, now=1000)["reason"], "plan_stale")

    def test_changing_type_or_contact_invalidates_the_plan(self):
        self.inv.set_type("m1", "dev", operator=True)
        self.assertEqual(self.gate(plan=self.plan, now=1000)["reason"], "plan_stale")
        self.inv.set_type("m1", "staging", operator=True)
        self.assertTrue(self.gate(plan=self.plan, now=1000)["allowed"])
        self.inv.set_contact("m1", "watched", operator=True)
        self.assertEqual(self.gate(plan=self.plan, now=1000)["reason"], "plan_stale")

    def test_the_lock_is_part_of_the_revision(self):
        before = credentials.revision(*self.view())
        self.inv.set_lock("m1", "frozen")
        self.assertNotEqual(credentials.revision(*self.view()), before)
        self.inv.set_lock("m1", "none", operator=True)
        self.assertEqual(credentials.revision(*self.view()), before)

    def test_plan_ids_are_128_bit_and_load_validates_them(self):
        self.assertRegex(self.plan["plan_id"], r"^[0-9a-f]{32}$")
        for bad in ("../x", "", "A" * 32, None):
            with self.assertRaises(HorosError):
                credentials.load_plan(self.plans, bad)
        with self.assertRaises(HorosError):
            credentials.load_plan(self.plans, "0" * 32)


class CR25AgentPlans(Base):
    def setUp(self):
        super().setUp()
        self.setup_cred(type="staging", contact="on-request")
        self.rec, self.cred_ = self.view()

    def test_agent_plan_is_never_bindable_and_cannot_pass_the_gate(self):
        p = credentials.issue_plan(self.rec, self.cred_, AGENT, audit=self.audit, plans_dir=self.plans)
        self.assertFalse(p["bindable"])
        self.assertFalse(credentials.load_plan(self.plans, p["plan_id"])["bindable"])
        self.assertEqual(credentials.gates(self.rec, self.cred_, OP, plan=p)["reason"], "not_bindable")
        self.assertEqual(credentials.gates(self.rec, self.cred_, AGENT, plan=p)["reason"], "not_operator")
        self.assertFalse(p["gates"]["allowed"])

    def test_operator_plan_is_bindable(self):
        p = credentials.issue_plan(self.rec, self.cred_, OP, audit=self.audit, plans_dir=self.plans)
        self.assertTrue(p["bindable"])
        self.assertTrue(credentials.gates(self.rec, self.cred_, OP, plan=p)["allowed"])

    def test_no_cli_route_applies_a_plan(self):
        before = self.path.read_text()
        rc, out = self.cli("cred", "rotate", "m1", "login-key")
        self.assertEqual(rc, 2)
        self.assertEqual(self.path.read_text(), before)
        self.assertFalse(self.plans.exists())
        self.assertEqual(self.audit_lines(), [])
        self.assertNotIn("rotate", {n for n in dir(credentials) if n.startswith(("apply", "rotate"))})


class CR26PlanFile(Base):
    def test_plan_file_is_0600_and_carries_no_value(self):
        c, pem = canary(), fake_pem()
        self.setup_cred(type="staging", contact="on-request",
                        cred=self.cred(fingerprint="SHA256:abcdEFGH", delivery={"mode": "file", "path": "~/.ssh/k"}))
        vault = FakeVault({REF: c.encode(), "horos/other": pem.encode()})
        rec, cred = self.view()
        p = credentials.issue_plan(rec, cred, OP, audit=self.audit, plans_dir=self.plans, vault=vault,
                                   preflight=lambda r, k: {"findings": []})
        f = self.plans / f"{p['plan_id']}.json"
        self.assertEqual(f.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.plans.stat().st_mode & 0o777, 0o700)
        self.assertEqual(json.loads(f.read_text()), p)
        self.assertEqual(p["old_fp"], "SHA256:abcdEFGH")
        self.assertEqual(vault.calls, [("exists", REF)])
        for value in (c, pem):
            assert_no_secret(self, value, f.read_bytes(), self.audit_path.read_bytes(), credentials.render_plan(p))

    def test_a_plan_id_is_never_reused(self):
        self.setup_cred(type="staging", contact="on-request")
        rec, cred = self.view()
        p = credentials.plan(rec, cred, OP)
        credentials.save_plan(self.plans, p)
        with self.assertRaises(FileExistsError):
            credentials.save_plan(self.plans, p)

    def test_cli_output_audit_and_files_hold_no_canary(self):
        c = canary()
        self.setup_cred(type="staging", contact="on-request", cred=self.cred(fingerprint="SHA256:abc"))
        with mock.patch.dict(horos_state(), {"cred_vault": FakeVault({REF: c.encode()}),
                                                "cred_preflight": lambda r, k: {"findings": []}}):
            rc, out = self.cli("cred", "plan", "m1", "login-key")
        self.assertEqual(rc, 0)
        self.assertIn("online=true", out)
        artefacts = [out, self.audit_path.read_text(), self.path.read_text()] + \
            [f.read_text() for f in self.plans.iterdir()]
        assert_no_secret(self, c, *artefacts)


def horos_state():
    import horos
    return horos._state


class CR27Audit(Base):
    PLAN_FIELDS = {"ts", "event", "machine", "cred", "kind", "plan_id", "online", "bindable", "actor", "level", "findings"}
    DENIED_FIELDS = {"ts", "event", "machine", "cred", "reason", "actor", "level"}

    def test_cred_plan_line_carries_the_spec_9_fields_and_nothing_else(self):
        self.setup_cred(type="staging", contact="on-request")
        rec, cred = self.view()
        vault = FakeVault({REF: b"x"})
        p = credentials.issue_plan(rec, cred, {**OP, "token": canary()}, audit=self.audit, plans_dir=self.plans,
                                   vault=vault, preflight=lambda r, k: {"findings": ["old_key_missing"]})
        (line,) = self.audit_lines()
        self.assertEqual(set(line), self.PLAN_FIELDS)
        self.assertEqual({k: line[k] for k in line if k not in ("ts", "plan_id")},
                         {"event": "cred_plan", "machine": "m1", "cred": "login-key", "kind": "ssh-key", "online": True,
                          "bindable": True, "actor": OP, "level": "staging", "findings": ["old_key_missing"]})
        self.assertEqual(line["plan_id"], p["plan_id"])
        self.assertEqual(self.audit_path.stat().st_mode & 0o777, 0o600)

    def test_cred_denied_line_carries_the_spec_9_fields_and_nothing_else(self):
        self.setup_cred(type="staging", contact="never")
        rec, cred = self.view()
        credentials.audit_denied(self.audit, rec, cred, "contact_never", {**OP, "session": "s"})
        (line,) = self.audit_lines()
        self.assertEqual(set(line), self.DENIED_FIELDS)
        self.assertEqual({k: line[k] for k in line if k != "ts"},
                         {"event": "cred_denied", "machine": "m1", "cred": "login-key", "reason": "contact_never",
                          "actor": OP, "level": "staging"})

    def test_audit_failure_stops_the_plan_before_any_file_exists(self):
        self.setup_cred(type="staging", contact="on-request")
        rec, cred = self.view()
        self.audit_path.mkdir(parents=True)  # a directory: the append fails
        with self.assertRaises(OSError):
            credentials.issue_plan(rec, cred, OP, audit=self.audit, plans_dir=self.plans)
        self.assertFalse(self.plans.exists())


class CR28Cli(Base):
    def setUp(self):
        super().setUp()
        self.setup_cred(type="staging", contact="on-request")

    def test_plan_and_dry_run_print_the_same_plan(self):
        rc1, plan_out = self.cli("cred", "plan", "m1", "login-key")
        rc2, dry_out = self.cli("cred", "rotate", "m1", "login-key", "--dry-run")
        self.assertEqual((rc1, rc2), (0, 0))
        self.assertEqual(normalize(plan_out), normalize(dry_out))
        self.assertIn("gates: allowed (confirm: yes)", plan_out)
        self.assertEqual([line["event"] for line in self.audit_lines()], ["cred_plan", "cred_plan"])
        self.assertEqual(len(list(self.plans.iterdir())), 2)

    def test_gate_refusal_exits_3_on_dry_run_only_and_audits_the_denial(self):
        self.inv.set_lock("m1", "frozen")
        rc1, plan_out = self.cli("cred", "plan", "m1", "login-key")
        rc2, dry_out = self.cli("cred", "rotate", "m1", "login-key", "--dry-run")
        self.assertEqual((rc1, rc2), (0, 3))  # a plan is always allowed; the rotate gate refuses
        self.assertEqual(normalize(plan_out), normalize(dry_out))
        self.assertIn("gates: refused frozen", dry_out)
        self.assertEqual([(line["event"], line.get("reason")) for line in self.audit_lines()],
                         [("cred_plan", None), ("cred_plan", None), ("cred_denied", "frozen")])

    def test_offline_flag_skips_the_injected_preflight(self):
        with mock.patch.dict(horos_state(), {"cred_vault": FakeVault({REF: b"x"}), "cred_preflight": _boom}):
            rc, out = self.cli("cred", "plan", "m1", "login-key", "--offline")
        self.assertEqual(rc, 0)
        self.assertIn("online=false verified=false", out)

    def test_offline_plan_with_contact_never_and_restricted(self):
        self.machine("r1", type="restricted")
        self.inv.cred_add("r1", self.cred())
        rc, out = self.cli("cred", "plan", "r1", "login-key")
        self.assertEqual(rc, 0)
        self.assertIn("level=restricted", out)
        self.assertIn("gates: refused contact_never", out)

    def test_usage_errors(self):
        self.assertEqual(self.cli("cred", "plan", "m1", "nope")[0], 1)
        self.assertEqual(self.cli("cred", "plan", "ghost", "login-key")[0], 1)
        self.assertEqual(self.cli("cred", "rotate", "m1", "login-key")[0], 2)


if __name__ == "__main__":
    unittest.main()
