"""R2-03 C1 tests: credential model, validation, due/overdue (CR1-CR12, stdlib unittest).

Synthetic hosts and temp inventories only; sockets and subprocesses are blocked for every test.
Run: TMPDIR=$(mktemp -d /tmp/horos.XXXXXX) python3 -m unittest discover -s tests -t .
"""

import contextlib
import datetime
import io
import os
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import horos  # noqa: E402
from horos import credentials  # noqa: E402
from horos.store import HorosError, Inventory  # noqa: E402
from tests.activated import activate  # noqa: E402
from tests.test_sdk_cli import hw  # noqa: E402

TODAY = datetime.date(2026, 12, 21)


def _boom(*a, **k):
    raise AssertionError("network/subprocess contact attempted")


def rows(inv):
    return Inventory.load(inv)[0]


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.path = self.tmp / "t" / "inventory.yaml"
        self.inv = Inventory(self.path)
        for target in (mock.patch.object(socket.socket, "connect", _boom),
                       mock.patch.object(subprocess, "run", _boom),
                       mock.patch.object(subprocess, "Popen", _boom)):
            target.start()
            self.addCleanup(target.stop)

    def cli(self, *argv, ui=None):
        activate(self, {"inventory_path": str(self.path)}, profile_home=self.tmp / "home")
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            rc = hw(*argv, ui=ui)
        return rc, out.getvalue()

    def machine(self, name="m1", **kw):
        self.inv.add(name, "board-a", "ssh", **kw)

    def cred(self, **over):
        fields = {"id": "login-key", "kind": "ssh-key", "vault_ref": "horos/login-key",
                  "login_user": "u", "created": "2026-01-01"}
        fields.update(over)
        return fields


class Model(Base):
    def test_cr1_roundtrip_unknown_keys_dropped_and_v1_loads(self):
        self.machine()
        res = self.inv.cred_add("m1", self.cred(bogus=1))
        self.assertEqual(res["warnings"], ["dropped unknown key 'bogus'"])
        self.assertNotIn("bogus", res["credential"])
        self.assertEqual(self.inv.get("m1")["credentials"][0]["id"], "login-key")
        self.machine("v1")  # a v1 record carries no credentials key at all
        self.assertEqual(self.inv.get("v1")["credentials"], [])
        self.assertNotIn("credentials", Inventory.load(self.inv)[1])

    def test_cr2_kind_state_id_login_user_also_on_and_kind_fields(self):
        self.machine()
        self.machine("m2")
        for bad in (self.cred(kind="pem"), self.cred(state="sleeping"), self.cred(id="Bad Id"),
                    self.cred(login_user="U!"), self.cred(kind="password", login_user="u"),
                    self.cred(kind="password", delivery={"mode": "file", "path": "/x"}),
                    self.cred(kind="ssh-key", ca={"signer": "vault"}),
                    self.cred(rotation={"interval_days": 0}),
                    self.cred(rotation={"interval_days": 5, "warn_days": 5}),
                    self.cred(also_on=["m1"]), self.cred(also_on=["nope"]),
                    self.cred(expires="2026-13-01")):
            with self.assertRaises(HorosError):
                self.inv.cred_add("m1", bad)
        self.inv.cred_add("m1", self.cred(also_on=["m2"]))  # exists and differs from the owner
        self.assertEqual(self.inv.get("m1")["credentials"][-1]["also_on"], ["m2"])

    def test_cr3_ref_refusals_never_echo_the_value(self):
        self.machine()
        canary = "a" * 40  # a bare high-entropy run: refused, and never lands on disk
        for bad in ("", "has space", "x" * 129, "-----BEGIN KEY-----", "ssh-ed25519 AAAA",
                    "AKIAIOSFODNN7EXAMPLE", "https://user:pw@host/item", canary):
            with self.assertRaises(HorosError) as caught:
                self.inv.cred_add("m1", self.cred(vault_ref=bad))
            self.assertNotIn(bad or "x", str(caught.exception).replace("at most 128", ""))
        self.assertNotIn(canary, self.path.read_text())
        credentials.check_ref("horos/login-key#private_key")  # a field suffix is still a name

    def test_cr4_r1_vault_list_is_hardened_by_the_same_check(self):
        self.inv.add("m1", "board-a", "ssh", vault=["horos/login-key", "ok-name"])
        self.assertEqual(self.inv.get("m1")["vault"], ["horos/login-key", "ok-name"])
        for bad in ("", " ", "x" * 129, "-----BEGIN", "ssh-rsa AAAA", "AKIA1234", "://" + "u:p@h", "b" * 32):
            with self.assertRaises(HorosError):
                self.inv.add("bad", "board-a", "ssh", vault=[bad])

    def test_cr5_status_table_at_each_boundary(self):
        st = credentials.status
        sched = {"rotation": {"interval_days": 180, "warn_days": 14}, "created": "2026-01-01"}
        end = datetime.date(2026, 6, 30)  # created + 180
        self.assertEqual(st(sched, end - datetime.timedelta(days=15)), "ok")
        self.assertEqual(st(sched, end - datetime.timedelta(days=14)), "due")
        self.assertEqual(st(sched, end), "due")
        self.assertEqual(st(sched, end + datetime.timedelta(days=1)), "overdue")
        self.assertEqual(st({"expires": "2026-03-01", "rotation": {"warn_days": 14}},
                           datetime.date(2026, 2, 14)), "ok")
        self.assertEqual(st({"expires": "2026-03-01", "rotation": {"warn_days": 14}},
                           datetime.date(2026, 2, 15)), "expiring")
        self.assertEqual(st({"expires": "2026-03-01"}, datetime.date(2026, 3, 1)), "expiring")
        self.assertEqual(st({"expires": "2026-03-01"}, datetime.date(2026, 3, 2)), "expired")
        self.assertEqual(st({"rotation": {"interval_days": 180}, "last_rotated": "2026-07-01"},
                           datetime.date(2026, 12, 31)), "overdue")  # last_rotated beats created
        self.assertEqual(st({}, TODAY), "unscheduled")
        self.assertEqual(st({"state": "retired"}, TODAY), "retired")

    def test_cr6_worst_status_wins_and_overview_sorts_worst_first(self):
        both = {"rotation": {"interval_days": 180}, "created": "2026-01-01", "expires": "2026-06-01"}
        self.assertEqual(credentials.status(both, TODAY), "expired")  # expired beats overdue
        self.assertEqual(credentials.status({"rotation": {"interval_days": 180}, "created": "2026-01-01",
                                            "expires": "2027-01-01"}, TODAY), "overdue")
        creds = [{"id": a, "kind": "ssh-key", "vault_ref": "horos/x", "state": "active", **b}
                 for a, b in (("a", {}), ("b", {"rotation": {"interval_days": 180}, "created": "2026-01-01"}),
                              ("c", {"expires": "2026-12-01"}))]
        order = sorted(creds, key=lambda c: credentials.STATUS_RANK.index(credentials.status(c, TODAY)))
        self.assertEqual([c["id"] for c in order], ["c", "b", "a"])

    def test_cr7_mutations_write_only_the_inventory_at_mode_0600(self):
        self.machine(vault=["horos/login-key"])
        self.inv.cred_add("m1", self.cred())
        self.inv.cred_edit("m1", "login-key", {"purpose": "gateway login"})
        self.inv.cred_adopt("m1", "horos/login-key", "ssh-key")
        self.inv.cred_retire("m1", "login-key")
        self.assertEqual(oct(os.stat(self.path).st_mode & 0o777), "0o600")
        self.assertEqual([p.name for p in self.tmp.rglob("*") if p.is_file() and not p.name.endswith(".lock")],
                         ["inventory.yaml"])

    def test_a_credential_retired_while_it_is_rotated_stays_retired(self):
        self.machine(vault=["horos/login-key"])
        self.inv.cred_add("m1", self.cred())
        self.inv.cred_set_runtime("m1", "login-key", expect_state=("active",), state="rotating")
        self.inv.cred_retire("m1", "login-key")
        done = self.inv.cred_set_runtime("m1", "login-key", state="active", last_rotated="2026-12-01")["credential"]
        self.assertEqual((done["state"], done["last_rotated"]), ("retired", "2026-12-01"))
        with self.assertRaisesRegex(HorosError, "apply_running"):
            self.inv.cred_set_runtime("m1", "login-key", expect_state=("active",), state="rotating")

    def test_cr8_adopt_promotes_and_keeps_the_r1_name(self):
        self.machine(vault=["horos/login-key"])
        res = self.inv.cred_adopt("m1", "horos/login-key", "ssh-key")
        self.assertEqual(res["credential"]["id"], "horos-login-key")
        self.assertEqual(res["credential"]["vault_ref"], "horos/login-key")
        self.assertEqual(self.inv.get("m1")["vault"], ["horos/login-key"])
        with self.assertRaises(HorosError):
            self.inv.cred_adopt("m1", "horos/other", "ssh-key")

    def test_cr9_machine_retire_takes_its_credentials_and_retired_is_hidden(self):
        self.machine()
        self.inv.cred_add("m1", self.cred())
        self.inv.retire("m1")
        self.assertEqual(Inventory.load(self.inv), [])
        self.inv.add("m1", "board-a", "ssh")
        self.inv.cred_add("m1", self.cred())
        self.inv.cred_retire("m1", "login-key")
        self.assertEqual(self.cli("cred", "list")[1].strip(), "")
        self.assertIn("retired", self.cli("cred", "list", "--status", "retired")[1])

    def test_cr10_mark_rotated_password_token_only_and_date_validated(self):
        self.machine()
        self.inv.cred_add("m1", self.cred(kind="password", id="pw", login_user=None))
        self.inv.cred_add("m1", self.cred(id="login-key"))
        res = self.inv.cred_mark_rotated("m1", "pw", date="2026-12-20")
        self.assertEqual(res["credential"]["last_rotated"], "2026-12-20")
        with self.assertRaises(HorosError):
            self.inv.cred_mark_rotated("m1", "login-key")
        with self.assertRaises(HorosError):
            self.inv.cred_mark_rotated("m1", "pw", date="nope")
        self.assertEqual(self.cli("cred", "mark-rotated", "m1", "pw", "--date", "nope")[0], 1)

    def test_cr11_frozen_refuses_mutations_but_list_and_due_still_work(self):
        self.machine()
        self.inv.cred_add("m1", self.cred(rotation={"interval_days": 180}))
        self.inv.set_lock("m1", "frozen")
        for call in (lambda: self.inv.cred_add("m1", self.cred(id="x")),
                     lambda: self.inv.cred_edit("m1", "login-key", {"purpose": "p"}),
                     lambda: self.inv.cred_retire("m1", "login-key"),
                     lambda: self.inv.cred_mark_rotated("m1", "login-key")):
            with self.assertRaises(HorosError):
                call()
        self.assertEqual(self.cli("cred", "add", "m1", "x", "--kind", "ssh-key", "--ref", "horos/x")[0], 3)
        self.assertEqual(self.cli("cred", "list")[0], 0)
        self.assertEqual(self.cli("cred", "due")[0], 0)

    def test_cr12_yaml_holds_only_record_fields_and_import_migrate_accept_credentials(self):
        self.machine(vault=["horos/login-key"])
        self.inv.cred_add("m1", self.cred())
        rec = rows(self.inv)
        self.assertEqual(set(rec), {"id", "machine", "board", "access", "lock", "contact", "watched",
                                    "vault", "credentials"})
        self.assertTrue(set(rec["credentials"][0]) <= credentials.CRED_FIELDS)
        seed = self.tmp / "seed.yaml"
        seed.write_text("records:\n- machine: s1\n  board: b\n  access: ssh\n  credentials:\n"
                        "    - id: k1\n      kind: ssh-key\n      vault_ref: horos/k1\n")
        self.inv.import_seed(seed)
        self.assertEqual(Inventory.load(self.inv)[1]["credentials"][0]["id"], "k1")
        res = self.inv.migrate_contact(write=True)
        self.assertEqual(Inventory.load(self.inv)[1]["credentials"][0]["id"], "k1")
        self.assertNotIn("migrated", str(res))


class Cli(Base):
    def test_due_view_filters_and_within(self):
        class Dec21(datetime.date):  # the CLI reads today's date: pin it, or the 12-day edge drifts into --within 10
            @classmethod
            def today(cls):
                return cls(2026, 12, 21)
        patch = mock.patch.object(datetime, "date", Dec21)
        patch.start()
        self.addCleanup(patch.stop)
        self.machine()
        self.inv.cred_add("m1", self.cred(rotation={"interval_days": 180}))  # created 2026-01-01: overdue
        self.inv.cred_add("m1", self.cred(id="soon", expires="2026-12-25"))
        self.inv.cred_add("m1", self.cred(id="edge", expires="2027-01-02"))  # expiring, 12 days out
        self.inv.cred_add("m1", self.cred(id="calm", rotation={"interval_days": 3650}))
        rc, out = self.cli("cred", "due")
        self.assertEqual(rc, 0)
        self.assertEqual({line.split("\t")[1] for line in out.splitlines()}, {"login-key", "soon", "edge"})
        rc, out = self.cli("cred", "due", "--within", "10")
        self.assertEqual({line.split("\t")[1] for line in out.splitlines()}, {"login-key", "soon"})
        rc, out = self.cli("cred", "list", "--kind", "password")
        self.assertEqual((rc, out), (0, ""))


if __name__ == "__main__":
    unittest.main()
