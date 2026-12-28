"""R2-03 C2b tests: the `bw` CLI backend against a stub `bw` run as a real subprocess (CR14-CR17, stdlib unittest).

The stub records argv, env names and stdin per call and answers from a scripted table (no network, no real vault).
Run: TMPDIR=$(mktemp -d /tmp/horos.XXXXXX) python3 -m unittest discover -s tests -t .
"""

import base64
import json
import logging
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from horos import cred_vault  # noqa: E402
from horos.cred_vault import (BackendNotConfigured, BwResolver, ItemMissing, Redactor, VaultError,  # noqa: E402
                                 VaultLocked, VaultNotConfigured, VaultServerMismatch, VaultUnreachable)
from tests.fake_vault import assert_no_secret, canary  # noqa: E402

STUB = """#!{py}
import json, os, sys
here = os.path.dirname(os.path.abspath(__file__))
argv = sys.argv[1:]
stdin = sys.stdin.buffer.read().decode() if "create" in argv or "edit" in argv else ""
with open(os.path.join(here, "calls.jsonl"), "a") as f:
    f.write(json.dumps({{"argv": argv, "env": sorted(os.environ), "session": os.environ.get("BW_SESSION"), "stdin": stdin}}) + "\\n")
table = json.load(open(os.path.join(here, "table.json")))
hit = table.get(" ".join(argv[:-1]), {{"rc": 1, "err": "stub: unexpected call"}})
sys.stdout.write(hit.get("out", ""))
sys.stderr.write(hit.get("err", ""))
sys.exit(hit.get("rc", 0))
"""
ITEM_ID = "11111111-2222-3333-4444-555555555555"
REV = "2026-12-21T10:00:00.000Z"


def status(state="unlocked", url="https://vault.example.test"):
    return {"out": json.dumps({"status": state, "serverUrl": url, "userEmail": "op@example.test"})}


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.bw = self.dir / "bw"
        self.bw.write_text(STUB.format(py=sys.executable))
        self.bw.chmod(self.bw.stat().st_mode | stat.S_IXUSR)
        self.session = canary()
        self.environ = {"PATH": os.environ.get("PATH", ""), "HOME": str(self.dir), "BW_SESSION": self.session,
                        "OTHER_SECRET": canary()}
        self.redactor = Redactor()
        self.addCleanup(logging.setLogRecordFactory, logging.getLogRecordFactory())
        self.table({})

    def table(self, rows):
        (self.dir / "table.json").write_text(json.dumps(rows))

    def calls(self):
        p = self.dir / "calls.jsonl"
        return [json.loads(line) for line in p.read_text().splitlines()] if p.exists() else []

    def argvs(self):
        return [c["argv"] for c in self.calls()]

    def resolver(self, profile="vaultwarden", **kw):
        kw = {"server": "https://vault.example.test/"} if profile == "vaultwarden" and not kw else kw
        return BwResolver(profile, bw=str(self.bw), environ=self.environ, redactor=self.redactor, **kw)

    def item(self, notes, name="horos/k"):
        return {"out": json.dumps({"id": ITEM_ID, "name": name, "revisionDate": REV, "type": 2, "notes": notes,
                                   "secureNote": {"type": 0}})}


class CR14Argv(Base):
    def test_get_argv_exact_vaultwarden(self):
        c = canary()
        self.table({"status": status(), "get item horos/k": self.item(c)})
        with self.resolver().get("horos/k") as s:
            self.assertEqual(s.reveal(), c.encode())
        self.assertEqual(self.argvs(), [["status", "--nointeraction"], ["get", "item", "horos/k", "--nointeraction"]])

    def test_get_argv_exact_bitwarden_regions(self):
        c = canary()
        for region, url in (("com", None), ("com", "https://vault.bitwarden.com"), ("eu", "https://vault.bitwarden.eu")):
            self.table({"status": status(url=url), "get item horos/k": self.item(c)})
            self.assertEqual(self.resolver("bitwarden", region=region).get("horos/k").reveal(), c.encode())

    def test_session_only_in_child_env(self):
        self.table({"status": status(), "get item horos/k": self.item(canary())})
        self.resolver().get("horos/k")
        for call in self.calls():
            self.assertEqual(call["session"], self.session)
            self.assertNotIn("OTHER_SECRET", call["env"])
            self.assertNotIn(self.session, json.dumps(call["argv"]))
            self.assertEqual(call["stdin"], "")
        self.assertNotIn("BW_SESSION", os.environ)

    def test_no_session_in_env_when_unset(self):
        del self.environ["BW_SESSION"]
        self.table({"status": status("locked")})
        with self.assertRaises(VaultLocked):
            self.resolver().get("horos/k")
        self.assertNotIn("BW_SESSION", self.calls()[0]["env"])

    def test_field_suffix_and_exact_name(self):
        c = canary()
        pw = {"out": json.dumps({"id": ITEM_ID, "name": "horos/k", "revisionDate": REV, "login": {"password": c}})}
        self.table({"status": status(), "get item horos/k": pw})
        self.assertEqual(self.resolver().get("horos/k#password").reveal(), c.encode())
        self.assertEqual(self.argvs()[-1], ["get", "item", "horos/k", "--nointeraction"])
        with self.assertRaises(VaultError):
            self.resolver().get("horos/k#private_key")

    def test_substring_hit_is_not_the_item(self):
        self.table({"status": status(), "get item horos/k": self.item(canary(), name="horos/k-old")})
        with self.assertRaises(ItemMissing):
            self.resolver().get("horos/k")
        self.assertFalse(self.resolver().exists("horos/k"))

    def test_profile_config(self):
        for bad in (("vaultwarden", {}), ("vaultwarden", {"server": "ftp://x"}), ("vaultwarden", {"server": "https://u:p@x"}),
                    ("bitwarden", {"region": "us"}), ("other", {})):
            with self.assertRaises(VaultNotConfigured):
                BwResolver(bad[0], **bad[1])


class CR15Writes(Base):
    def test_create_json_on_stdin_only(self):
        c = canary()
        created = {"out": json.dumps({"id": ITEM_ID, "name": "horos/k", "revisionDate": REV, "notes": c, "extra": c})}
        self.table({"status": status(), "get item horos/k": {"rc": 1, "err": "Not found."},
                    "create item": created})
        from horos.cred_vault import SecretBytes
        meta = self.resolver().put_new_version("horos/k", SecretBytes(c))
        self.assertEqual(meta, {"id": ITEM_ID, "name": "horos/k", "revisionDate": REV})  # whitelisted fields only
        call = self.calls()[-1]
        self.assertEqual(call["argv"], ["create", "item", "--nointeraction"])
        sent = json.loads(base64.b64decode(call["stdin"]))
        self.assertEqual((sent["type"], sent["name"], sent["notes"]), (2, "horos/k", c))
        assert_no_secret(self, c, json.dumps([x["argv"] for x in self.calls()]))

    def test_edit_existing_item_by_id(self):
        old, new = canary(), canary()
        self.table({"status": status(), "get item horos/k": self.item(old), f"edit item {ITEM_ID}": self.item(new)})
        from horos.cred_vault import SecretBytes
        self.resolver().put_new_version("horos/k", SecretBytes(new))
        call = self.calls()[-1]
        self.assertEqual(call["argv"], ["edit", "item", ITEM_ID, "--nointeraction"])
        self.assertEqual(json.loads(base64.b64decode(call["stdin"]))["notes"], new)
        assert_no_secret(self, new, json.dumps([x["argv"] for x in self.calls()]))

    def test_failed_write_is_typed_without_text(self):
        c = canary()
        self.table({"status": status(), "get item horos/k": {"rc": 1, "err": "Not found."},
                    "create item": {"rc": 1, "err": f"boom {c}"}})
        from horos.cred_vault import SecretBytes
        with self.assertRaises(VaultUnreachable) as cm:
            self.resolver().put_new_version("horos/k", SecretBytes(c))
        assert_no_secret(self, c, str(cm.exception), repr(cm.exception))

    def test_a_failed_write_says_whether_it_was_sent(self):
        from horos.cred_vault import SecretBytes
        self.table({"status": status(), "get item horos/k": {"rc": 1, "err": "Not found."}, "create item": {"rc": 1}})
        real = subprocess.run

        def bw(create):
            def run(argv, **kw):
                return create(argv) if "create" in argv else real(argv, **kw)
            return mock.patch.object(cred_vault.subprocess, "run", run)

        def raises(exc):
            def create(argv):
                raise exc
            return create

        for create, sent in ((lambda argv: subprocess.CompletedProcess(argv, 1, b"", b""), True),
                             (lambda argv: subprocess.CompletedProcess(argv, 0, b"not json", b""), True),
                             (raises(subprocess.TimeoutExpired("bw", 60)), True), (raises(FileNotFoundError("bw")), False)):
            with bw(create), self.assertRaises(VaultUnreachable) as cm:
                self.resolver().put_new_version("horos/k", SecretBytes(canary()))
            self.assertIs(cm.exception.write_sent, sent)
        self.table({"status": status("locked")})
        with self.assertRaises(VaultError) as cm:
            self.resolver().put_new_version("horos/k", SecretBytes(canary()))
        self.assertIs(cm.exception.write_sent, False)


class CR16Errors(Base):
    def test_locked_stops_before_any_item_call(self):
        self.table({"status": status("locked")})
        r = self.resolver()
        for op in (lambda: r.get("horos/k"), lambda: r.exists("horos/k")):
            with self.assertRaises(VaultLocked):
                op()
        self.assertEqual({tuple(a) for a in self.argvs()}, {("status", "--nointeraction")})

    def test_unauthenticated_and_unreachable(self):
        for row in (status("unauthenticated"), {"rc": 1, "err": "network down"}, {"out": "not json"}):
            self.table({"status": row})
            with self.assertRaises(VaultUnreachable):
                self.resolver().get("horos/k")
        self.resolver().bw = "/nonexistent/bw"
        r = BwResolver("vaultwarden", server="https://vault.example.test", bw="/nonexistent/bw", environ=self.environ)
        with self.assertRaises(VaultUnreachable):
            r.get("horos/k")

    def test_server_mismatch_refused_without_echo(self):
        evil = "https://evil-" + canary().lower() + ".example"
        self.table({"status": status(url=evil), "get item horos/k": self.item(canary())})
        for r in (self.resolver(), self.resolver("bitwarden", region="com"), self.resolver("bitwarden", region="eu")):
            with self.assertRaises(VaultServerMismatch) as cm:
                r.get("horos/k")
            assert_no_secret(self, evil, str(cm.exception), repr(cm.exception))
            self.assertNotIn("evil", str(cm.exception))
        self.assertEqual({tuple(a) for a in self.argvs()}, {("status", "--nointeraction")})
        self.table({"status": status(url=None)})  # a self-hosted profile needs its own URL reported
        with self.assertRaises(VaultServerMismatch):
            self.resolver().get("horos/k")

    def test_item_missing_and_ambiguous(self):
        self.table({"status": status(), "get item horos/k": {"rc": 1, "err": "Not found."}})
        with self.assertRaises(ItemMissing):
            self.resolver().get("horos/k")
        self.assertFalse(self.resolver().exists("horos/k"))
        self.table({"status": status(), "get item horos/k": {"rc": 1, "err": "More than one result was found."}})
        with self.assertRaises(VaultError):
            self.resolver().get("horos/k")

    def test_status_states_via_vault_status(self):
        for row, want in ((status(), "ready"), (status("locked"), "locked"), (status("unauthenticated"), "unreachable"),
                          (status(url="https://other.example"), "server_mismatch")):
            self.table({"status": row})
            self.assertEqual(cred_vault.vault_status(self.resolver()), {"vault": want})
        self.assertEqual({tuple(a) for a in self.argvs()}, {("status", "--nointeraction")})

    def test_bad_ref_refused_before_bw_runs(self):
        with self.assertRaises(Exception):
            self.resolver().get("has space")
        self.assertEqual(self.calls(), [])


class CR17Canary(Base):
    def test_canary_in_no_log_exception_or_file(self):
        c = canary()
        records = []
        h = logging.Handler(logging.DEBUG)
        h.emit = records.append
        root = logging.getLogger()
        old = root.level
        root.addHandler(h)
        root.setLevel(logging.DEBUG)
        self.addCleanup(lambda: (root.removeHandler(h), root.setLevel(old)))
        self.table({"status": status(), "get item horos/k": self.item(c),
                    "get item horos/bad": {"rc": 1, "err": f"oops {c}"}})
        r = self.resolver()
        with r.get("horos/k") as s:
            logging.getLogger("t").info("got %s", c)  # the redactor learned the value at get()
            logging.getLogger("t").info("secret %r %s", s, s)
        errs = []
        try:
            r.get("horos/bad")
        except VaultError as exc:
            errs.append(f"{exc!r} {exc}")
        logs = " ".join(rec.getMessage() for rec in records)
        written = [p.read_bytes() for p in self.dir.rglob("*") if p.is_file() and p.name not in ("table.json", "calls.jsonl")]
        assert_no_secret(self, c, logs, *errs, *written)
        self.assertNotIn(self.session, logs + "".join(errs) + (self.dir / "calls.jsonl").read_text().replace(f'"session": "{self.session}"', ""))


class Config(Base):
    def test_default_fails_closed(self):
        for s in ({}, {"vault": None}, {"vault": {"backend": "nope"}}, {"vault": {"backend": "vaultwarden"}},
                  {"vault": {"backend": "bitwarden", "region": "mars"}}):
            self.assertIsInstance(cred_vault.from_settings(s), BackendNotConfigured)

    def test_profiles_from_settings(self):
        r = cred_vault.from_settings({"vault": {"backend": "vaultwarden", "server": "https://vault.example.test"}})
        self.assertIsInstance(r, BwResolver)
        self.assertEqual(r.servers, ("https://vault.example.test",))
        r = cred_vault.from_settings({"vault.backend": "bitwarden", "vault.region": "eu"})
        self.assertEqual(r.servers, cred_vault.BW_SERVERS["eu"])
        self.assertEqual(cred_vault.from_settings({"vault": {"backend": "bitwarden"}}).servers, cred_vault.BW_SERVERS["com"])


if __name__ == "__main__":
    unittest.main()
