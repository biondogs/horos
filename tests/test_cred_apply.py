"""R2-03 C5+C6 tests CR39-CR54, CR61: rotation apply through the agent daemon (python3 unittest).

Unit classes drive credentials.apply with an in-memory Remote and verifier. Live classes run the REAL agentd (the
binary at HOROS_AGENTD_BIN, else built with cargo into a temp target dir removed afterwards) on one socket per
machine, each with its own temp HOME holding the login user's key list file, and verify every login against the
docker sshd fixture (tests/fixtures/sshd/run.sh: unique container name, free port), whose sshd reads those same
files through a read-only mount. Without docker or cargo the live classes SKIP with the reason. No fixed sleeps.
Run: TMPDIR=$(mktemp -d /tmp/horos.XXXXXX) python3 -m unittest discover -s tests -t .
"""

import contextlib
import datetime
import hashlib
import io
import json
import logging
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

import horos  # noqa: E402
from horos import agent, cred_keys, cred_remote, cred_vault, credentials  # noqa: E402
from horos.agent_policy import preset_policy  # noqa: E402
from horos.console import Audit, AuditError  # noqa: E402
from horos.store import Inventory  # noqa: E402
from tests.fake_agentd import FakeDaemon  # noqa: E402
from tests.fake_vault import FakeVault, assert_no_secret, forms  # noqa: E402
from tests import test_cred_routes as routes  # noqa: E402  (a module: its cases are not re-collected here)

AK_NAME = "authorized_keys"
RUN_SH = REPO_ROOT / "tests" / "fixtures" / "sshd" / "run.sh"
REF = "horos/login-key"
OP = {"kind": "operator", "user_id": "op", "provider": "test"}
BIN = "/home/u/.horos/agentd/0.1.0-9f2c1a7e/horos-agentd"  # a BIN_RE-valid record path; the bridge is a socket here
ALIASES = {"m1": "cr-m1", "m2": "cr-m2"}
HOMES = {"m1": "h1", "m2": "h2"}


class Boom(Exception):
    code = "injected"


def fail_at(step, machine=None, exc=Boom):
    def hook(n, m):
        if n == step and (machine is None or m == machine):
            raise exc()
    return hook


def keygen(path, comment):
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", comment, "-f", str(path)], check=True)
    os.chmod(path, 0o600)
    return Path(str(path) + ".pub").read_text().strip()


def file_sha(path):
    return hashlib.sha256(Path(path).read_bytes() if Path(path).exists() else b"").hexdigest()


def agent_block(sha, level="dev"):
    return {"state": "installed", "version": "0.1.0", "sha256": sha, "target": "x86_64-unknown-linux-musl",
            "bin": BIN, "unit": "user", "run_as": "u", "installed_at": "2026-12-20T17:00:00Z",
            "policy": preset_policy(level)}


def audit_lines(path):
    return [json.loads(x) for x in Path(path).read_text().splitlines()] if Path(path).exists() else []


# -- in-memory transport for the unit classes ------------------------------------------------------
class FakeRemote(cred_remote.Remote):
    """Daemon semantics in memory: lines of (fingerprint, marker, body); a one-slot snapshot; a shared call log."""

    def __init__(self, machine, lines, log):
        self.machine, self.lines, self.log, self.backup = machine, list(lines), log, None

    def sha(self):
        return hashlib.sha256(json.dumps(self.lines).encode()).hexdigest()

    def _check(self, if_sha):
        if if_sha != self.sha():
            raise cred_remote.RemoteError("conflict")

    def list(self):
        self.log.append(("list", self.machine))
        return {"sha256": self.sha(), "lines": [{"n": i + 1, "fingerprint": fp, "marker": mk}
                                                 for i, (fp, mk, _b) in enumerate(self.lines)]}

    def add(self, pubkey, marker, if_sha256):
        self.log.append(("add", self.machine))
        self._check(if_sha256)
        self.backup = (self.sha(), list(self.lines))
        self.lines.append((cred_keys.fingerprint(pubkey), marker, pubkey.split()[1]))
        return self.sha()

    def remove(self, fingerprint, marker_prefix, if_sha256):
        self.log.append(("remove", self.machine))
        self._check(if_sha256)
        keep = [x for x in self.lines if not (x[0] == fingerprint and x[1] and x[1].startswith(marker_prefix))]
        removed = len(self.lines) - len(keep)
        if removed:
            self.backup = (self.sha(), list(self.lines))
            self.lines = keep
        return {"sha256": self.sha(), "removed": removed}

    def restore(self, expect_sha256_after, backup):
        self.log.append(("restore", self.machine))
        self._check(expect_sha256_after)
        if self.backup is None or self.backup[0] != backup:
            raise cred_remote.RemoteError("conflict")
        self.lines = list(self.backup[1])
        return self.sha()


class FakeVerifier:
    cfg = "/dev/null"

    def __init__(self, log, new_ok=True):
        self.log, self.new_ok = log, new_ok

    def expected_user(self, alias, login_user=None):
        return login_user or "tester"

    def key_logs_in(self, alias, user, agent_key=None, identity_file=None, *, confirmed):
        self.log.append(("login", alias))
        return self.new_ok

    def alias_logs_in(self, alias, user, *, confirmed):
        self.log.append(("login", alias))
        return True

    def key_rejected(self, alias, identity_file, *, confirmed):
        self.log.append(("login", alias))
        return True


class LogVault(FakeVault):
    def __init__(self, items, log):
        super().__init__(items)
        self.log = log

    def _put(self, ref, value):
        self.log.append(("vault_put", ref))
        return super()._put(ref, value)


class UnitBase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="cu-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.inv = Inventory(self.tmp / "inventory.yaml")
        self.audit_path = self.tmp / "data" / "console-audit.jsonl"
        self.audit = Audit(self.audit_path)
        self.log = []
        self.k0 = self.tmp / "id_k0"
        self.k0_pub = keygen(self.k0, "k0")
        self.k0_fp = cred_keys.fingerprint(self.k0_pub)
        self.vault = LogVault({REF: self.k0.read_bytes()}, self.log)
        self.remotes = {}

    def machine(self, name, type="dev", contact="connected", lock=None):
        self.inv.add(name, "b", "ssh", type, console={"kinds": ["ssh"], "ssh_alias": ALIASES.get(name, name)})
        self.inv.set_agent(name, agent_block("ab" * 32, type))
        if contact:
            self.inv.set_contact(name, contact, operator=True)
        self.remotes[name] = FakeRemote(name, [(self.k0_fp, "horos:login-key:seed", "k0"),
                                               ("SHA256:" + "A" * 43, None, "other")], self.log)
        if lock:
            self.inv.set_lock(name, lock)

    def cred(self, name="m1", **over):
        fields = {"id": "login-key", "kind": "ssh-key", "vault_ref": REF, "fingerprint": self.k0_fp,
                  "delivery": {"mode": "file", "path": str(self.k0)}, **over}
        self.inv.cred_add(name, fields)

    def env(self, **kw):
        def remote_for(m, user, plan_id, *, confirmed):
            if m.get("contact") != "connected":
                raise cred_remote.NeedsAgent("not connected")
            return self.remotes[m["machine"]]
        return credentials.ApplyEnv(inventory=self.inv, audit=self.audit, vault=self.vault, remote_for=remote_for,
                                    verifier=kw.pop("verifier", FakeVerifier(self.log)),
                                    locks_dir=self.tmp / "locks", **kw)

    def view(self, name="m1"):
        rec = self.inv.get(name)
        also = rec["credentials"][0].get("also_on") or []
        return rec, rec["credentials"][0], [self.inv.get(m) for m in also]

    def plan(self, name="m1"):
        rec, cred, others = self.view(name)
        return credentials.issue_plan(rec, cred, OP, audit=self.audit, plans_dir=self.tmp / "plans", others=others,
                                      ssh_cfg="/dev/null")

    def apply(self, name="m1", confirm_id=None, **kw):
        p = self.plan(name)
        rec, cred, others = self.view(name)
        return credentials.apply(rec, cred, OP, p, self.env(**kw), others=others, confirm_id=confirm_id)

    def mutations(self):
        return [c for c in self.log if c[0] in ("add", "remove", "restore")]


class CR39Keygen(unittest.TestCase):
    def test_ed25519_in_a_0700_dir_read_into_secretbytes_overwritten_unlinked_dir_gone(self):
        seen = {}

        def run(argv, **kw):
            d = os.path.dirname(argv[argv.index("-f") + 1])
            seen["mode"], seen["dir"], seen["argv"] = os.stat(d).st_mode & 0o777, d, list(argv)
            r = subprocess.run(argv, **kw)
            os.link(argv[argv.index("-f") + 1], Path(tmp) / "witness")  # a second name for the private file's inode
            return r

        tmp = tempfile.mkdtemp(prefix="cw-")
        self.addCleanup(shutil.rmtree, tmp, True)
        key = cred_keys.generate("horos:login-key:" + "a" * 32, run=run)
        self.assertEqual(seen["mode"], 0o700)
        self.assertEqual(seen["argv"][:8], ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C",
                                            "horos:login-key:" + "a" * 32])
        self.assertIsInstance(key.private, credentials_secret())
        self.assertEqual(repr(key.private), "<redacted>")
        self.assertIn(b"OPENSSH PRIVATE KEY", key.private.reveal())
        self.assertTrue(key.public.startswith("ssh-ed25519 "))
        self.assertEqual(key.fingerprint, cred_keys.fingerprint(key.public))
        self.assertTrue(key.dir_removed)
        self.assertFalse(os.path.exists(seen["dir"]))
        witness = (Path(tmp) / "witness").read_bytes()
        self.assertEqual(witness, bytes(len(witness)), "the private file was overwritten before the unlink")
        key.close()
        self.assertTrue(key.private.closed)

    def test_dir_gone_when_ssh_keygen_fails_or_its_output_is_bad(self):
        dirs = []

        def failing(argv, **kw):
            dirs.append(os.path.dirname(argv[argv.index("-f") + 1]))
            return subprocess.CompletedProcess(argv, 1)

        def bad_pub(argv, **kw):
            r = subprocess.run(argv, **kw)
            dirs.append(os.path.dirname(argv[argv.index("-f") + 1]))
            Path(argv[argv.index("-f") + 1] + ".pub").write_text("ssh-ed25519 notbase64!\n")
            return r

        for run in (failing, bad_pub):
            with self.assertRaises(cred_keys.KeyFailure):
                cred_keys.generate("horos:x", run=run)
        self.assertEqual(len(dirs), 2)
        self.assertFalse(any(os.path.exists(d) for d in dirs))
        with self.assertRaises(cred_keys.KeyFailure):
            cred_keys.generate("bad comment; rm", run=lambda *a, **k: self.fail("no subprocess"))

    def test_the_key_is_closed_when_its_dir_cannot_be_removed(self):
        read, real = [], cred_keys._read_private

        def keep(path):
            read.append(real(path))
            return read[-1]

        with mock.patch.object(cred_keys, "_read_private", keep), \
                mock.patch.object(cred_keys, "_remove_dir", side_effect=[OSError("busy"), True]) as remove:
            with self.assertRaises(OSError):
                cred_keys.generate("horos:x")
        shutil.rmtree(remove.call_args.args[0])
        self.assertTrue(read[0].closed)

    def test_private_agent_holds_the_key_and_its_dir_goes_on_exit(self):
        key = cred_keys.generate("horos:x")
        with cred_keys.private_agent(key.private) as ak:
            self.assertEqual(ak.fingerprint, key.fingerprint)
            d = os.path.dirname(ak.sock)
            self.assertEqual(os.stat(d).st_mode & 0o777, 0o700)
            self.assertEqual(sorted(os.listdir(d)), ["k.pub", "s"], "no private key file in the agent dir")
        self.assertFalse(os.path.exists(d))
        key.close()


def credentials_secret():
    from horos.cred_vault import SecretBytes
    return SecretBytes


class CR40VaultFirst(UnitBase):
    def test_vault_write_precedes_every_remote_change(self):
        self.machine("m1")
        self.machine("m2")
        self.cred(also_on=["m2"])
        self.assertEqual(self.apply()["outcome"], "rotated")
        kinds = [c[0] for c in self.log]
        self.assertLess(kinds.index("vault_put"), kinds.index("add"))
        self.assertNotIn("add", kinds[:kinds.index("vault_put")])
        self.assertEqual(self.vault.versions[REF], 1)

    def test_a_vault_failure_at_step_3_changes_nothing_remote(self):
        self.machine("m1")
        self.cred()
        self.vault.explode = RuntimeError("boom")
        res = self.apply()
        self.assertEqual((res["outcome"], res["state"], res["failed_step"]), ("rolled_back", "active", 3))
        self.assertEqual(self.mutations(), [])


class KeyLifetime(UnitBase):
    """The new key, in any form, is held only while the operation that needs it runs."""

    def setUp(self):
        super().setUp()
        self.machine("m1")
        self.cred()
        self.keys, self.values, self.runs = [], [], []
        close = credentials._Run.close

        def closed(run):
            close(run)
            self.runs.append(run)

        patch = mock.patch.object(credentials._Run, "close", closed)
        patch.start()
        self.addCleanup(patch.stop)

    def keygen(self, comment):
        self.keys.append(cred_keys.generate(comment))
        self.values.append(self.keys[-1].private.reveal())
        return self.keys[-1]

    def held(self):
        return [f for value in self.values for f in forms(value) if f in cred_vault.REDACTOR._forms]

    def assert_nothing_left(self):
        self.assertTrue(self.values)
        self.assertEqual(self.held(), [])
        self.assertTrue(all(k.private.closed for k in self.keys))
        self.assertTrue(self.runs)
        self.assertTrue(all(r.key is None and r.secret is None for r in self.runs))

    def test_no_form_of_the_key_remains_after_a_rotation_that_succeeds_or_fails(self):
        real, at_end = self.audit.write, []

        def write(event, **kw):
            if event == "cred_end":
                at_end.append(len(self.held()))
            return real(event, **kw)

        with mock.patch.object(self.audit, "write", side_effect=write):
            for step in (5, None):
                res = self.apply(keygen=self.keygen, hook=step and fail_at(step))
                self.assertEqual(res["outcome"], "rolled_back" if step else "rotated")
                self.assert_nothing_left()
        self.assertEqual(len(at_end), 2)
        self.assertTrue(all(at_end), "still masked when the last line of the operation is written")

    def test_no_form_of_the_key_remains_after_a_refusal(self):
        real = self.audit.write

        def write(event, **kw):
            if event == "cred_apply_start":
                raise AuditError("disk full")
            return real(event, **kw)

        with mock.patch.object(self.audit, "write", side_effect=write), \
                self.assertRaises(credentials.ApplyRefused):
            self.apply(keygen=self.keygen)
        self.assert_nothing_left()

    def interrupted(self):
        with self.assertRaises(KeyboardInterrupt):
            self.apply(keygen=self.keygen, hook=fail_at(5, exc=KeyboardInterrupt))

    def test_no_form_of_the_key_remains_after_an_interrupt_and_a_resume(self):
        self.interrupted()
        self.assert_nothing_left()
        rec, cred, _o = self.view()
        self.assertEqual(credentials.recover(rec, cred, OP, self.env(), "resume")["outcome"], "rotated")
        self.assert_nothing_left()

    def test_a_key_read_for_a_resume_is_closed_when_the_agent_does_not_take_it(self):
        self.interrupted()
        got = []

        @contextlib.contextmanager
        def no_agent(secret):
            got.append(secret)
            raise cred_keys.KeyFailure("agent_failed")
            yield

        rec, cred, _o = self.view()
        res = credentials.recover(rec, cred, OP, self.env(agent_key=no_agent), "resume")
        self.assertEqual((res["outcome"], res["error"]), ("rolled_back", "agent_failed"))
        self.assertTrue(got and all(s.closed for s in got))
        self.assert_nothing_left()


class UnusedVaultKey(UnitBase):
    """A rollback leaves the vault alone; the result says so once step 3 stored the new key."""

    def setUp(self):
        super().setUp()
        self.machine("m1")
        self.cred()

    def test_a_rolled_back_result_names_the_unused_key_only_after_step_3(self):
        old = self.vault.items[REF]
        for step in (2, 3):
            self.assertIsNone(self.apply(hook=fail_at(step))["vault_note"])
            self.assertEqual(self.vault.items[REF], old)
        res = self.apply(hook=fail_at(4))
        self.assertEqual((res["outcome"], res["vault_note"]), ("rolled_back", credentials.VAULT_UNUSED))
        self.assertNotEqual(self.vault.items[REF], old)
        self.assertEqual(self.vault.versions[REF], 1, "the rollback does not write the vault")
        self.assertIsNone(self.apply()["vault_note"])

    def test_a_write_the_vault_did_not_confirm_is_named_as_such(self):
        for exc, note in ((cred_vault.WriteUnconfirmed(), credentials.VAULT_UNCONFIRMED), (cred_vault.VaultLocked(), None)):
            with mock.patch.object(self.vault, "_put", side_effect=exc):
                res = self.apply()
            self.assertEqual((res["outcome"], res["failed_step"], res["vault_note"]), ("rolled_back", 3, note))

    def test_an_operators_rollback_reads_it_from_the_trail(self):
        for step, note in ((2, None), (3, credentials.VAULT_UNCONFIRMED), (6, credentials.VAULT_UNUSED)):
            with self.assertRaises(KeyboardInterrupt):
                self.apply(hook=fail_at(step, exc=KeyboardInterrupt))
            rec, cred, _o = self.view()
            res = credentials.recover(rec, cred, OP, self.env(), "rollback")
            self.assertEqual((res["outcome"], res["vault_note"]), ("rolled_back", note))

    def test_the_command_line_prints_it(self):
        from tests.activated import activate
        from tests.test_sdk_cli import hw
        activate(self, {"inventory_path": str(self.inv.path)})
        state = {"cred_vault": self.vault, "cred_remote_for": lambda m, user, plan_id, confirmed: self.remotes[m["machine"]],
                 "cred_verifier": FakeVerifier(self.log), "cred_hook": fail_at(5)}
        out = io.StringIO()
        with mock.patch.dict(os.environ, {"HERMES_HOME": str(self.tmp / "hermes")}), \
                mock.patch.dict(horos._state, state), contextlib.redirect_stdout(out):
            self.assertEqual(hw("cred", "rotate", "m1", "login-key", "--yes"), 4)
        self.assertIn(f"note: {credentials.VAULT_UNUSED}\n", out.getvalue())


class CR52AuditTrail(UnitBase):
    def test_one_start_and_exactly_one_end_on_every_exit_path(self):
        self.machine("m1")
        self.cred()
        for step in range(1, 10):
            hook = fail_at(step)
            self.apply(hook=hook)
            rec, cred, _o = self.view()
            if cred["state"] != "active":  # 8 and 9 leave failed:*; recover to start the next round clean
                credentials.recover(rec, cred, OP, self.env(), "resume")
        self.assertEqual(self.apply()["outcome"], "rotated")
        lines = audit_lines(self.audit_path)
        starts = [x for x in lines if x["event"] == "cred_apply_start"]
        ends = [x for x in lines if x["event"] == "cred_end"]
        self.assertEqual(len(starts), len(ends))
        self.assertEqual(len(starts), 9 + 2 + 1)  # nine injected applies, two resumes, one clean apply
        for s in starts:  # each start is followed by exactly one end of the same plan before the next start
            self.assertEqual(sum(1 for e in ends if e["plan_id"] == s["plan_id"]),
                             sum(1 for t in starts if t["plan_id"] == s["plan_id"]))

    def test_audit_failure_at_start_aborts_with_no_remote_change(self):
        self.machine("m1")
        self.cred()
        p = self.plan()
        rec, cred, _o = self.view()
        real = self.audit.write

        def write(event, **kw):
            if event == "cred_apply_start":
                raise AuditError("disk full")
            return real(event, **kw)

        with mock.patch.object(self.audit, "write", side_effect=write):
            with self.assertRaises(credentials.ApplyRefused) as cm:
                credentials.apply(rec, cred, OP, p, self.env())
        self.assertEqual(cm.exception.reason, "audit_failed")
        self.assertEqual(self.mutations(), [])
        self.assertNotIn("vault_put", [c[0] for c in self.log])
        self.assertEqual(self.inv.get("m1")["credentials"][0]["state"], "active")
        self.assertNotIn("cred_end", [x["event"] for x in audit_lines(self.audit_path)])


class RotationDestination(UnitBase):
    def setUp(self):
        super().setUp()
        self.machine("m1")
        self.cred()

    def test_redirect_before_add_blocks_the_write_and_rollback(self):
        def redirect(step, machine):
            if step == 4:
                self.inv.set_console(machine, ["ssh"], "box-b")

        result = self.apply(hook=redirect)
        self.assertEqual((result["error"], result["state"]), ("destination_changed", "failed:rollback"))
        self.assertEqual(self.mutations(), [])
        self.assertFalse(any(row[0] == "login" for row in self.log))

    def test_redirect_after_add_blocks_verification_and_restore(self):
        def redirect(step, machine):
            if step == 5:
                self.inv.set_console(machine, ["ssh"], "box-b")

        result = self.apply(hook=redirect)
        self.assertEqual((result["error"], result["state"]), ("destination_changed", "failed:rollback"))
        self.assertEqual(self.mutations(), [("add", "m1")])
        self.assertEqual(self.log[-1], ("add", "m1"))

    def test_redirect_between_list_and_revoke_blocks_remove(self):
        original = self.remotes["m1"].list

        def redirect():
            listing = original()
            self.inv.set_console("m1", ["ssh"], "box-b")
            return listing

        def hook(step, machine):
            if step == 8:
                self.remotes[machine].list = redirect

        result = self.apply(hook=hook)
        self.assertEqual((result["error"], result["state"]), ("destination_changed", "failed:revoke"))
        self.assertEqual(self.mutations(), [("add", "m1")])

    def test_recovery_rejects_a_redirect_on_another_machine_before_contact(self):
        self.machine("m2")
        self.inv.cred_edit("m1", "login-key", {"also_on": ["m2"]})
        with self.assertRaises(KeyboardInterrupt):
            self.apply(hook=fail_at(5, exc=KeyboardInterrupt))
        rec, cred, others = self.view()
        start = next(x for x in audit_lines(self.audit_path) if x["event"] == "cred_apply_start")
        self.assertEqual(start["destinations"], {m: agent.destination("/dev/null", ALIASES[m]) for m in ("m1", "m2")})
        self.inv.set_console("m2", ["ssh"], "box-b")
        self.log.clear()
        for mode in ("resume", "rollback"):
            with self.subTest(mode=mode), self.assertRaisesRegex(credentials.ApplyRefused, "destination_changed"):
                credentials.recover(rec, cred, OP, self.env(), mode, others=others)
        self.assertEqual(self.log, [])

    def test_legacy_trail_can_roll_back_and_records_its_first_binding(self):
        with self.assertRaises(KeyboardInterrupt):
            self.apply(hook=fail_at(5, exc=KeyboardInterrupt))
        rows = audit_lines(self.audit_path)
        for row in rows:
            row.pop("destinations", None)
        self.audit_path.write_text("".join(json.dumps(row) + "\n" for row in rows))
        rec, cred, _ = self.view()
        result = credentials.recover(rec, cred, OP, self.env(), "rollback")
        self.assertEqual(result["outcome"], "rolled_back")
        trail = credentials.read_trail(self.audit_path, "m1", "login-key")
        self.assertEqual(trail["destinations"], {"m1": agent.destination("/dev/null", ALIASES["m1"])})

    def test_redirect_during_operator_rollback_reports_the_reason_without_restoring(self):
        with self.assertRaises(KeyboardInterrupt):
            self.apply(hook=fail_at(5, exc=KeyboardInterrupt))
        rec, cred, _ = self.view()
        write = self.audit.write

        def redirect(event, **fields):
            result = write(event, **fields)
            if event == "cred_apply_start":
                self.inv.set_console("m1", ["ssh"], "box-b")
            return result

        with mock.patch.object(self.audit, "write", redirect):
            result = credentials.recover(rec, cred, OP, self.env(), "rollback")
        self.assertEqual((result["state"], result["error"]), ("failed:rollback", "destination_changed"))
        self.assertEqual(self.mutations(), [("add", "m1")])
        self.assertFalse(any(row[0] == "login" for row in self.log))


class CR53GatesAtApply(UnitBase):
    def test_also_on_alias_changed_after_plan_refuses_before_preflight(self):
        self.machine("m1")
        self.machine("m2")
        self.cred(also_on=["m2"])
        plan = self.plan()
        rec, cred, others = self.view()
        self.inv.set_console("m2", ["ssh"], "box-b")
        with self.assertRaisesRegex(credentials.ApplyRefused, "plan_stale"):
            credentials.apply(rec, cred, OP, plan, self.env(), others=others)
        self.assertEqual(self.log, [])

    def refused(self, reason, **kw):
        with self.assertRaises(credentials.ApplyRefused) as cm:
            self.apply(**kw)
        self.assertEqual(cm.exception.reason, reason)
        self.assertEqual(self.mutations(), [])
        self.assertNotIn("vault_put", [c[0] for c in self.log])
        denied = [x for x in audit_lines(self.audit_path) if x["event"] == "cred_denied"]
        self.assertEqual(denied[-1]["reason"], reason)

    def test_production_needs_the_typed_id(self):
        self.machine("m1", type="production")
        self.cred()
        self.refused("confirm_id")
        self.refused("confirm_id", confirm_id="m2")
        self.assertEqual(self.apply(confirm_id="m1")["outcome"], "rotated")

    def test_restricted_needs_allow_restricted_and_then_the_typed_id(self):
        self.machine("m1", type="restricted")
        self.cred()
        self.refused("restricted", confirm_id="m1")
        self.inv.cred_edit("m1", "login-key", {"rotation": {"allow_restricted": True}})
        self.refused("confirm_id")
        self.assertEqual(self.apply(confirm_id="m1")["outcome"], "rotated")

    def test_contact_never_frozen_and_needs_agent_leave_no_remote_call(self):
        self.machine("m1", contact=None)
        self.cred()
        self.refused("contact_never")
        self.machine("m2", contact="on-request")
        self.cred("m2")
        self.refused("needs_agent", name="m2")
        self.machine("m3")
        self.cred("m3")
        self.inv.set_lock("m3", "frozen")
        self.refused("frozen", name="m3")
        self.assertEqual([c for c in self.log if c[0] == "list"], [])

    def test_an_also_on_machine_without_agent_refuses_all(self):
        self.machine("m1")
        self.machine("m2", contact="on-request")
        self.cred(also_on=["m2"])
        self.refused("needs_agent")

    def test_preflight_findings_refuse(self):
        self.machine("m1")
        self.cred()
        self.remotes["m1"].lines[0] = (self.k0_fp, None, "k0")
        self.refused("old_key_unmarked")
        self.remotes["m1"].lines = [(self.k0_fp, "horos:a", "k0"), (self.k0_fp, "horos:b", "k0")]
        self.refused("old_key_duplicate")
        self.remotes["m1"].lines = []
        self.refused("old_key_missing")
        os.chmod(self.k0, 0o644)
        self.refused("delivery_mode")


class CR54FixedArgv(unittest.TestCase):
    def test_each_verifier_refuses_a_different_destination_before_login(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "config"
            cfg.write_text("Host box-a\n  Port 22\n")
            target = agent.destination(cfg, "box-a")
            cfg.write_text("Host box-a\n  Port 23\n")

            def resolve_only(argv, **kw):
                self.assertEqual(argv[1], "-G", "a login reached the new destination")
                return subprocess.run(argv, **kw)

            verifier = cred_remote.SshVerifier(cfg, run=resolve_only)
            for call, args in ((verifier.alias_logs_in, {"expect_user": "u"}),
                               (verifier.key_logs_in, {"expect_user": "u", "identity_file": "/k/id"}),
                               (verifier.key_rejected, {"identity_file": "/k/id"})):
                with self.subTest(call=call), self.assertRaisesRegex(cred_remote.RemoteError, "destination_changed"):
                    call("box-a", confirmed=target, **args)

    def test_verify_argv_is_fixed_and_bad_tokens_refuse_before_any_subprocess(self):
        calls = []

        def run(argv, **kw):
            calls.append(argv)
            if argv[1] == "-G":
                return subprocess.CompletedProcess(argv, 0, b"user tester\nhostname 192.0.2.7\nport 22\n", b"")
            return subprocess.CompletedProcess(argv, 0, b"tester\n", b"")

        v = cred_remote.SshVerifier("/c/cfg", run=run)
        self.assertTrue(v.alias_logs_in("m1-ssh", "tester"))
        self.assertEqual(calls[-1], ["ssh", "-F", "/c/cfg", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5",
                                     "-o", "ConnectionAttempts=1", "-o", "ControlMaster=no", "-o", "ControlPath=none",
                                     "--", "m1-ssh", "id", "-un"])
        self.assertTrue(v.key_logs_in("m1-ssh", "tester", identity_file="/k/id"))
        self.assertEqual(calls[-2], ["ssh", "-G", "-F", "/c/cfg", "--", "m1-ssh"])
        self.assertEqual(calls[-1][3:], ["-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "-o", "ConnectionAttempts=1",
                                         "-o", "ControlMaster=no", "-o", "ControlPath=none", "--", "m1-ssh", "id", "-un"])
        n = len(calls)
        for bad in ("-oProxyCommand=x", "a b", "a;rm", "", None):
            with self.assertRaises(cred_remote.RemoteError):
                v.alias_logs_in(bad, "tester")
        with self.assertRaises(cred_remote.RemoteError):
            v.key_logs_in("m1-ssh", "tester", identity_file='/k/"x\nProxyCommand evil')
        self.assertEqual(len(calls), n + 1, "only the -G read ran; no login for a bad token")

    def test_agent_remote_validates_every_token_before_the_daemon(self):
        sent = []

        class Sess:
            def call(self, method, params, caller=None):
                sent.append(method)
                raise AssertionError("must not be reached")

        r = cred_remote.AgentRemote("m1", Sess())
        pub = keygen(Path(tempfile.mkdtemp(prefix="ck-")) / "k", "c")
        b64 = pub.split()[1]
        sha = "0" * 64
        bad_adds = [(f'command="sh" ssh-ed25519 {b64}', "horos:x", sha), (f"ssh-ed25519 {b64}\nssh-rsa x", "horos:x", sha),
                    (f"ssh-rsa {b64}", "horos:x", sha), (pub, "horos:x y", sha), (pub, "other:x", sha),
                    (pub, "horos:", sha), (pub, "horos:x", "z" * 64)]
        for args in bad_adds:
            with self.assertRaises(cred_remote.RemoteError, msg=args[1:]):
                r.add(*args)
        for args in [("SHA256:short", "horos:", sha), ("SHA256:" + "A" * 43, "x", sha)]:
            with self.assertRaises(cred_remote.RemoteError):
                r.remove(*args)
        with self.assertRaises(cred_remote.RemoteError):
            r.restore("x", sha)
        self.assertEqual(sent, [])


class CR42SpacedPaths(unittest.TestCase):
    def test_a_key_check_config_keeps_known_hosts_paths_with_spaces_whole(self):
        """8.4: ssh -G prints file lists unquoted; the isolated config must quote each path, never split one."""
        seen = []

        def run(argv, **kw):
            if argv[1] == "-G":
                return subprocess.CompletedProcess(argv, 0, b"user tester\nhostname 192.0.2.7\nport 22\n"
                                                   b"userknownhostsfile /h/App Support/kh /h/.ssh/kh2\n"
                                                   b"globalknownhostsfile /etc/ssh/g k\n", b"")
            seen.append(Path(argv[argv.index("-F") + 1]).read_text())
            return subprocess.CompletedProcess(argv, 0, b"tester\n", b"")

        self.assertTrue(cred_remote.SshVerifier("/c/cfg", run=run).key_logs_in("m1-ssh", "tester", identity_file="/k/my id"))
        cfg = seen[0].splitlines()
        self.assertIn('  userknownhostsfile "/h/App Support/kh" "/h/.ssh/kh2"', cfg)
        self.assertIn('  globalknownhostsfile "/etc/ssh/g k"', cfg)
        self.assertIn('  IdentityFile "/k/my id"', cfg)


class CR42NoMux(unittest.TestCase):
    def test_a_key_check_never_multiplexes_even_with_a_gateway_control_dir(self):
        """9.1 mux is for the gateway's own ssh; 8.4 verify logins stay fresh (ControlMaster=no, ControlPath=none)."""
        calls = []

        def run(argv, **kw):
            calls.append(argv)
            if argv[1] == "-G":
                return subprocess.CompletedProcess(argv, 0, b"user tester\nhostname 192.0.2.7\nport 22\n", b"")
            return subprocess.CompletedProcess(argv, 0, b"tester\n", b"")

        with mock.patch.object(agent, "mux_dir", return_value=Path("/m")):
            self.assertIn("ControlMaster=auto", agent.ssh_argv("/dev/null", "m1-ssh"))
            v = cred_remote.SshVerifier("/c/cfg", run=run)
            self.assertTrue(v.alias_logs_in("m1-ssh", "tester"))
            self.assertTrue(v.key_logs_in("m1-ssh", "tester", identity_file="/k/id"))
        logins = [a for a in calls if a[1] != "-G"]
        self.assertEqual(len(logins), 2)
        for a in logins:
            i = a.index("--")
            self.assertEqual(a[i - 4:i], ["-o", "ControlMaster=no", "-o", "ControlPath=none"])
            self.assertEqual([x for x in a if x.startswith(("ControlMaster=auto", "ControlPersist", "ControlPath=/"))],
                             [])


class CR61Transport(unittest.TestCase):
    """The agent is the only transport: not connected or no ``cred`` cap -> needs_agent (no ssh fallback)."""

    def entity(self, contact="connected"):
        return {"id": "m1", "machine": "m1", "valid": True, "contact": contact, "access": "ssh", "lock": "none",
                "agent": agent_block("ab" * 32), "console": {"ssh_alias": "cr-m1"}}

    def test_not_connected_refuses_without_touching_the_pool(self):
        for contact in ("on-request", "watched", "never"):
            with self.assertRaises(cred_remote.NeedsAgent):
                cred_remote.for_machine(self.entity(contact), lambda: self.fail("pool touched"))

    def test_a_daemon_without_the_cred_cap_is_needs_agent(self):
        def spawn(argv):
            d = FakeDaemon("ab" * 32)
            d.start()
            return agent.Connection(*d.client_files())

        pool = agent.Pool(agent.BridgeEnv("/dev/null", frozenset({"cr-m1"}), spawn))
        self.addCleanup(pool.close)
        with self.assertRaises(cred_remote.NeedsAgent) as cm:
            cred_remote.for_machine(self.entity(), lambda: pool)
        self.assertIn("cred", str(cm.exception.data["why"]))


class PageApplyRoute(routes.CredEnv):
    """Spec 6.2: the page apply route runs the nine steps once plan id, nonce and typed id pass (C5 enables it)."""

    def setUp(self):
        super().setUp()
        self.log = []
        k0 = self.tmp / "id_k0"
        fp = cred_keys.fingerprint(keygen(k0, "k0"))
        self.inv.set_agent("box-a", agent_block("ab" * 32, "production"))
        self.inv.set_contact("box-a", "connected", operator=True)
        self.inv.cred_edit("box-a", "login-key", {"fingerprint": fp, "delivery": {"mode": "file", "path": str(k0)}})
        self.remote = FakeRemote("box-a", [(fp, "horos:login-key:seed", "k0")], self.log)
        self.rt.cred_remote_for = lambda m, user, plan_id, confirmed=None: self.remote
        self.rt.cred_verifier = FakeVerifier(self.log)
        self.rt.cred_verifier.cfg = self.rt.home / ".ssh/config"
        cv = self.api._cred_vault_mod()  # plugin_api's second package: its SecretBytes is a look-alike class
        self.rt.cred_vault = FakeVault(self.rt.cred_vault.items, redactor=cv.REDACTOR)
        self.url = "/api/plugins/horos/machines/box-a/credentials/login-key/apply"

    def test_apply_rotates_and_the_nonce_stays_single_use(self):
        c = self.client()
        plan_id, nonce = routes.CR30Apply.plan_nonce(self, c)
        body = {"plan_id": plan_id, "nonce": nonce, "confirm_id": "box-a"}
        r = c.post(self.url, json=body)
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual((r.json()["outcome"], r.json()["state"]), ("rotated", "active"))
        self.scan(r)
        self.assertEqual(c.post(self.url, json=body).json()["detail"], "nonce_invalid")
        self.assertEqual(self.inv.get("box-a")["credentials"][0]["fingerprint"], r.json()["new_fp"])

    def test_log_lines_of_a_rotation_are_masked_with_both_copies_of_the_package_loaded(self):
        self.addCleanup(logging.setLogRecordFactory, logging.getLogRecordFactory())
        logging.setLogRecordFactory(logging.LogRecord)
        copies = (cred_vault.REDACTOR, self.rt.cred_vault.redactor)
        self.assertIsNot(*copies)
        shown = []

        def hook(step, machine):
            if step == 5:
                shown.append(self.rt.cred_vault.items[routes.REF])
                with self.assertLogs("horos.rotation") as cap:
                    logging.getLogger("horos.rotation").info("key %s", forms(shown[0])[1])
                shown.extend(cap.output)

        self.rt.cred_hook = hook
        c = self.client()
        plan_id, nonce = routes.CR30Apply.plan_nonce(self, c)
        self.assertEqual(c.post(self.url, json={"plan_id": plan_id, "nonce": nonce, "confirm_id": "box-a"}).status_code, 200)
        assert_no_secret(self, shown[0], shown[1])
        self.assertIn("<redacted>", shown[1])
        for redactor in copies * 3:
            with redactor.scope():
                redactor.register("some-value")
        chain, factory = [], logging.getLogRecordFactory()
        while factory is not logging.LogRecord:
            chain.append(factory.redactor)
            factory = factory.__wrapped__
        self.assertEqual(chain, list(copies), "one factory for each copy, however often a value is registered")

    def test_a_failed_apply_answers_409_with_its_outcome(self):
        self.rt.cred_hook = fail_at(5)
        c = self.client()
        plan_id, nonce = routes.CR30Apply.plan_nonce(self, c)
        r = c.post(self.url, json={"plan_id": plan_id, "nonce": nonce, "confirm_id": "box-a"})
        self.assertEqual((r.status_code, r.json()["detail"], r.json()["state"]), (409, "rolled_back:injected", "active"))
        self.scan(r)

    def test_without_a_connected_agent_the_route_refuses_needs_agent(self):
        self.rt.cred_remote_for = None
        self.inv.set_contact("box-a", "on-request", operator=True, force_forget=True)  # drops the agent block
        c = self.client()
        plan_id, nonce = routes.CR30Apply.plan_nonce(self, c)
        r = c.post(self.url, json={"plan_id": plan_id, "nonce": nonce, "confirm_id": "box-a"})
        self.assertEqual((r.status_code, r.json()["detail"]), (409, "needs_agent"))
        self.assertEqual(self.log, [])


# -- live: the real agentd + the docker sshd fixture -------------------------------------------------
class _Live:
    state = None


def _agentd():
    given = os.environ.get("HOROS_AGENTD_BIN")
    if given:
        if not Path(given).is_file():
            raise unittest.SkipTest(f"HOROS_AGENTD_BIN={given} does not exist")
        return Path(given)
    cargo = shutil.which("cargo")
    if not cargo:
        raise unittest.SkipTest("cargo is not installed and HOROS_AGENTD_BIN is unset (the real agentd is needed)")
    target = Path(tempfile.mkdtemp(prefix="cr-target-"))
    unittest.addModuleCleanup(shutil.rmtree, target, True)
    subprocess.run([cargo, "build", "--release", "--quiet"], cwd=REPO_ROOT / "agentd", check=True, timeout=1800,
                   env={**os.environ, "CARGO_TARGET_DIR": str(target)})
    return target / "release" / "horos-agentd"


def _wait_socket(sock, proc):
    for _ in range(400):
        if proc.poll() is not None:
            raise RuntimeError("agentd exited before its socket appeared")
        try:
            return agent.Connection.from_socket(sock)
        except OSError:
            time.sleep(0.025)
    raise RuntimeError("agentd socket never appeared")


def _start_live():
    docker = shutil.which("docker")
    if not docker or subprocess.run([docker, "info"], capture_output=True, timeout=60).returncode != 0:
        raise unittest.SkipTest("docker is not available (the sshd fixture verifies the logins)")
    binp = _agentd()
    root = Path(tempfile.mkdtemp(prefix="cr-"))
    unittest.addModuleCleanup(shutil.rmtree, root, True)
    for h in HOMES.values():
        (root / h / ".ssh").mkdir(parents=True)
        os.chmod(root / h / ".ssh", 0o700)
    fx = root / "fx"
    r = subprocess.run(["bash", str(RUN_SH), str(fx)], env={**os.environ, "HOROS_SSHD_MOUNT": str(root)},
                       capture_output=True, text=True, timeout=900)
    envsh = {}
    if (fx / "env.sh").exists():
        for line in (fx / "env.sh").read_text().splitlines():
            k, _, v = line.removeprefix("export ").partition("=")
            envsh[k] = shlex.split(v)[0]
    name = envsh.get("HOROS_SSHD_NAME")
    if name:
        unittest.addModuleCleanup(subprocess.run, [docker, "rmi", f"{name}:test"], capture_output=True)
        unittest.addModuleCleanup(subprocess.run, [docker, "rm", "-f", name], capture_output=True)
    if r.returncode != 0:
        raise RuntimeError(f"sshd fixture failed: {r.stderr[-400:]}")
    port = envsh["HOROS_SSHD_PORT"]
    socks = {}
    for m, h in HOMES.items():
        sock = root / f"{h}.sock"
        proc = subprocess.Popen([str(binp), "run", "--socket", str(sock)], stderr=subprocess.DEVNULL,
                                env={"HOME": str(root / h), "XDG_RUNTIME_DIR": str(root / h), "PATH": "/usr/bin:/bin",
                                     "SHELL": "/bin/bash"})
        unittest.addModuleCleanup(proc.wait)
        unittest.addModuleCleanup(proc.terminate)
        _wait_socket(sock, proc).close()
        socks[ALIASES[m]] = sock

    def host(m, identity):
        h = HOMES[m]
        block = [f"Host {ALIASES[m]}", "  HostName 127.0.0.1", "  User tester",
                 f"  ProxyCommand docker exec -i {name} /usr/sbin/sshd -i -e "
                 f"-o AuthorizedKeysFile=/horos-mount/{h}/.ssh/{AK_NAME} -o StrictModes=no",
                 f"  HostKeyAlias [127.0.0.1]:{port}", f'  UserKnownHostsFile "{fx}/home/.ssh/known_hosts"',
                 "  StrictHostKeyChecking yes", "  IdentitiesOnly yes"]
        if identity:  # the gateway config: one IdentityFile (the delivery path), multiplexing on
            block += [f'  IdentityFile "{root}/gw/id_shared"', "  ControlMaster auto",
                      f"  ControlPath /tmp/horos-cm-{os.getpid()}-%C", "  ControlPersist 60"]
        return "\n".join(block)

    (root / "gw").mkdir()
    (root / "ssh_config").write_text("\n".join(host(m, True) for m in HOMES) + "\n")
    (root / "ssh_bare").write_text("\n".join(host(m, False) for m in HOMES) + "\n")
    return {"root": root, "bin": binp, "pin": hashlib.sha256(binp.read_bytes()).hexdigest(), "socks": socks,
            "cfg": root / "ssh_config", "bare": root / "ssh_bare", "name": name}


def live():
    if _Live.state is None:
        try:
            _Live.state = _start_live()
        except unittest.SkipTest as exc:
            _Live.state = exc
    if isinstance(_Live.state, unittest.SkipTest):
        raise _Live.state
    return _Live.state


class LiveBase(unittest.TestCase):
    """A fresh world per test: both homes' key list files, the gateway's identity file, inventory, audit, vault."""

    def setUp(self):
        L = self.L = live()
        root = self.root = L["root"]
        for d in ("data", "keys"):
            shutil.rmtree(root / d, ignore_errors=True)
            (root / d).mkdir()
        for h in HOMES.values():
            for f in (root / h / ".ssh").iterdir():
                f.unlink()
        self.k0 = root / "keys" / "k0"
        self.k0_pub = keygen(self.k0, "k0")
        self.k0_fp = cred_keys.fingerprint(self.k0_pub)
        self.kop_pub = keygen(root / "keys" / "kop", "operator-laptop")
        self.ak = {m: root / h / ".ssh" / AK_NAME for m, h in HOMES.items()}
        t, b64 = self.k0_pub.split()[:2]
        for m, path in self.ak.items():
            path.write_text(f"# operator note for {m}\n{t} {b64} horos:login-key:seed\n{self.kop_pub}\n")
            os.chmod(path, 0o600)
        self.snap = {m: file_sha(p) for m, p in self.ak.items()}
        self.gw = root / "gw" / "id_shared"
        for f in root.joinpath("gw").iterdir():
            f.unlink()
        shutil.copyfile(self.k0, self.gw)
        os.chmod(self.gw, 0o600)
        self.inv = Inventory(root / "data" / "inventory.yaml")
        self.audit_path = root / "data" / "console-audit.jsonl"
        self.audit = Audit(self.audit_path)
        self.vault = FakeVault({REF: self.k0.read_bytes()})
        self.pool = agent.Pool(agent.BridgeEnv(str(L["cfg"]), frozenset(ALIASES.values()), self.spawn))
        self.addCleanup(self.pool.close)
        self.tweak = None
        self.verifier = cred_remote.SshVerifier(L["cfg"])

    def spawn(self, argv):
        return agent.Connection.from_socket(self.L["socks"][argv[argv.index("--") + 1]])

    def machine(self, name, type="dev"):
        self.inv.add(name, "b", "ssh", type, console={"kinds": ["ssh"], "ssh_alias": ALIASES[name]})
        self.inv.set_agent(name, agent_block(self.L["pin"], type))
        self.inv.set_contact(name, "connected", operator=True)

    def cred(self, **over):
        self.inv.cred_add("m1", {"id": "login-key", "kind": "ssh-key", "vault_ref": REF, "fingerprint": self.k0_fp,
                                 "delivery": {"mode": "file", "path": str(self.gw)}, **over})

    def remote_for(self, m, user, plan_id, *, confirmed):
        r = cred_remote.for_machine(m, lambda: self.pool, user=user, plan_id=plan_id, confirmed=confirmed)
        return self.tweak(r) if self.tweak else r

    def env(self, **kw):
        return credentials.ApplyEnv(inventory=self.inv, audit=self.audit, vault=self.vault,
                                    remote_for=self.remote_for, verifier=kw.pop("verifier", self.verifier),
                                    locks_dir=self.root / "data" / "cred-locks", **kw)

    def view(self):
        rec = self.inv.get("m1")
        cred = rec["credentials"][0]
        return rec, cred, [self.inv.get(m) for m in cred.get("also_on") or []]

    def apply(self, **kw):
        rec, cred, others = self.view()
        p = credentials.issue_plan(rec, cred, OP, audit=self.audit, plans_dir=self.root / "data" / "plans",
                                   others=others, ssh_cfg=self.L["cfg"])
        return credentials.apply(rec, cred, OP, p, self.env(**kw), others=others)

    def recover(self, mode, **kw):
        rec, cred, others = self.view()
        return credentials.recover(rec, cred, OP, self.env(**kw), mode, others=others)

    def logs_in(self, keyfile, m="m1"):
        r = subprocess.run(["ssh", "-F", str(self.L["bare"]), "-o", "BatchMode=yes", "-o", "IdentityAgent=none",
                            "-o", f'IdentityFile="{keyfile}"', "-o", "ConnectTimeout=5", "--", ALIASES[m], "id", "-un"],
                           capture_output=True, timeout=60)
        return r.returncode == 0 and r.stdout.decode().strip() == "tester"

    def vault_key(self):
        p = self.root / "keys" / "vault-new"
        p.write_bytes(self.vault.items[REF])
        os.chmod(p, 0o600)
        return p

    def events(self, name=None):
        return [x for x in audit_lines(self.audit_path) if name is None or x["event"] == name]

    def assert_unchanged(self, machines=("m1",)):
        """The rollback promise: every key list file hashes as its snapshot, the old key logs in, the identity
        file is the old key again and no previous-file copy is left."""
        for m in machines:
            self.assertEqual(file_sha(self.ak[m]), self.snap[m], m)
            self.assertTrue(self.logs_in(self.k0, m), m)
        self.assertEqual(self.gw.read_bytes(), self.k0.read_bytes())
        self.assertEqual(os.stat(self.gw).st_mode & 0o777, 0o600)
        self.assertFalse(self.gw.with_name(self.gw.name + ".horos-prev").exists())
        self.assertEqual(self.inv.get("m1")["credentials"][0]["fingerprint"], self.k0_fp)


class CR41HappyPath(LiveBase):
    def test_new_accepted_old_rejected_marker_line_in_other_lines_byte_for_byte(self):
        self.machine("m1")
        self.cred()
        before = self.ak["m1"].read_text().splitlines()
        inode = os.stat(self.gw).st_ino
        res = self.apply()
        self.assertEqual((res["outcome"], res["state"]), ("rotated", "active"), res)
        new = self.vault_key()
        self.assertTrue(self.logs_in(new))
        self.assertFalse(self.logs_in(self.k0))
        after = self.ak["m1"].read_text().splitlines()
        t, b64 = cred_keys.parse_pubkey(cred_keys.public_of(new))
        self.assertIn(f"{t} {b64} horos:login-key:{res['plan_id']}", after)
        self.assertFalse(any(self.k0_pub.split()[1] in line for line in after))
        self.assertEqual([x for x in after if b64 not in x], [x for x in before if self.k0_pub.split()[1] not in x])
        self.assertEqual(self.gw.read_bytes(), new.read_bytes())
        self.assertNotEqual(os.stat(self.gw).st_ino, inode, "replaced by rename, not rewritten in place")
        self.assertEqual(os.stat(self.gw).st_mode & 0o777, 0o600)
        self.assertFalse(self.gw.with_name(self.gw.name + ".horos-prev").exists())
        cred = self.inv.get("m1")["credentials"][0]
        self.assertEqual((cred["fingerprint"], cred["last_rotated"], cred["state"]),
                         (res["new_fp"], datetime.date.today().isoformat(), "active"))
        steps = self.events("cred_step")
        self.assertEqual([(s["step"], s["ok"]) for s in steps], [(n, True) for n in range(1, 10)])
        self.assertEqual([(v["which"], v["ok"]) for v in self.events("cred_verify")],
                         [("new", True), ("new-via-alias", True), ("old-rejected", True), ("new", True)])
        self.assertEqual([e["outcome"] for e in self.events("cred_end")], ["rotated"])
        start = self.events("cred_apply_start")[0]
        self.assertEqual((start["old_fp"], start["new_fp"], start["key_dir_removed"]), (self.k0_fp, res["new_fp"], True))
        artefacts = [self.audit_path.read_text(), self.inv.path.read_text(), json.dumps(res)]
        artefacts += [p.read_text() for p in (self.root / "data" / "plans").iterdir()]
        for secret in (self.k0.read_bytes(), new.read_bytes()):
            assert_no_secret(self, secret, *artefacts)

    def test_cli_rotate_with_yes_and_production_needs_confirm_id(self):
        self.machine("m1", type="production")
        self.cred()
        data = self.root / "data" / "hermes"
        state = {"cred_vault": self.vault, "cred_remote_for": self.remote_for, "cred_verifier": self.verifier}
        with mock.patch.dict(os.environ, {"HERMES_HOME": str(data)}), mock.patch.dict(horos._state, state):
            rc, out = self.cli("cred", "rotate", "m1", "login-key", "--yes")
            self.assertEqual(rc, 3, out)
            self.assertEqual(file_sha(self.ak["m1"]), self.snap["m1"])
            rc, out = self.cli("cred", "rotate", "m1", "login-key", "--yes", "--confirm-id", "m1")
        self.assertEqual(rc, 0, out)
        self.assertIn("rotated m1/login-key state=active", out)
        self.assertFalse(self.logs_in(self.k0))
        self.assertTrue(self.logs_in(self.vault_key()))

    def cli(self, *argv):
        from tests.activated import activate
        from tests.test_sdk_cli import hw
        activate(self, {"inventory_path": str(self.inv.path)})
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            rc = hw(*argv)
        return rc, out.getvalue()


class CR42FreshVerify(LiveBase):
    def test_config_edit_after_add_prevents_login_and_rollback_on_another_destination(self):
        self.machine("m1")
        self.cred()
        cfg = self.root / "data" / "config"
        cfg.write_text(Path(self.L["cfg"]).read_text())
        self.L = {**self.L, "cfg": cfg}
        self.pool = agent.Pool(agent.BridgeEnv(str(cfg), frozenset(ALIASES.values()), self.spawn))
        self.addCleanup(self.pool.close)
        logins = []

        def verify(argv, **kw):
            if argv[1] == "-G":
                return subprocess.run(argv, **kw)
            logins.append(argv)
            return subprocess.CompletedProcess(argv, 0, b"tester\n", b"")

        def redirect(step, machine):
            if step == 5:
                cfg.write_text("Host *\n  HostName 192.0.2.2\n")

        result = self.apply(hook=redirect, verifier=cred_remote.SshVerifier(cfg, run=verify))
        self.assertEqual((result["error"], result["state"]), ("destination_changed", "failed:rollback"))
        self.assertEqual(logins, [])
        self.assertNotEqual(file_sha(self.ak["m1"]), self.snap["m1"], "no restore on the redirected connection")

    def test_every_login_is_fresh_unmultiplexed_and_a_key_check_offers_only_that_key(self):
        self.machine("m1")
        self.cred()
        logins, configs = [], []
        real = subprocess.run

        def run(argv, **kw):
            if argv[0] == "ssh" and argv[1] != "-G":
                logins.append(list(argv))
                if argv[2] != str(self.L["cfg"]):
                    configs.append(Path(argv[2]).read_text())
            return real(argv, **kw)

        res = self.apply(verifier=cred_remote.SshVerifier(self.L["cfg"], run=run))
        self.assertEqual(res["outcome"], "rotated")
        self.assertEqual(len(logins), 4)  # step 5 new, 7 via alias, 8 old rejected, 8 new
        for argv in logins:
            self.assertIn("ControlMaster=no", argv)
            self.assertIn("ControlPath=none", argv)
        self.assertEqual(len(configs), 3)
        for text in configs:
            self.assertIn("IdentitiesOnly yes", text)
            self.assertEqual(sum(1 for x in text.splitlines() if x.strip().startswith("IdentityFile")), 1)
            self.assertNotIn("Control", text)
        self.assertIn("IdentityAgent", configs[0])
        self.assertRegex(configs[0], r"IdentityFile \".*/k\.pub\"", "step 5 offers the agent-held key by its .pub")
        self.assertEqual(list(Path("/tmp").glob(f"horos-cm-{os.getpid()}-*")), [], "no master was ever opened")


class CR43FailureInjection(LiveBase):
    """A failure injected at each of steps 1-9: the key list file equals the snapshot and the old key logs in,
    or the documented failed:* state with its audit line."""

    def test_each_step(self):
        for step in range(1, 10):
            with self.subTest(step=step):
                if step > 1:
                    self.setUp()
                self.machine("m1")
                self.cred()
                res = self.apply(hook=fail_at(step))
                self.assertEqual(res["failed_step"], step)
                failed = [s for s in self.events("cred_step") if not s["ok"]]
                self.assertEqual([(s["step"], s["error"]) for s in failed], [(step, "injected")])
                self.assertEqual(len(self.events("cred_end")), 1)
                state = self.inv.get("m1")["credentials"][0]["state"]
                if step <= 7:
                    self.assertEqual((res["outcome"], state), ("rolled_back", "active"))
                    self.assert_unchanged()
                    rb = self.events("cred_rollback")
                    if step >= 5:  # the hook fires before a step: at 4 the add never ran, nothing to undo
                        self.assertEqual([(r["ok"], r["remote_sha256_expected"], r["remote_sha256_actual"])
                                          for r in rb], [(True, self.snap["m1"], self.snap["m1"])])
                        self.assertEqual(self.events("cred_verify")[-1], {**self.events("cred_verify")[-1],
                                                                          "which": "old", "ok": True})
                    else:
                        self.assertEqual(rb, [])
                elif step == 8:
                    self.assertEqual((res["outcome"], state), ("failed", "failed:revoke"))
                    self.assertTrue(self.logs_in(self.k0), "revoke never ran: the old line is still there")
                    self.assertTrue(self.logs_in(self.vault_key()))
                    self.assertEqual(self.events("cred_end")[0]["state"], "failed:revoke")
                else:
                    self.assertEqual((res["outcome"], state), ("failed", "failed:finish"))
                    self.assertFalse(self.logs_in(self.k0))
                    self.assertEqual(self.events("cred_end")[0]["state"], "failed:finish")
                if step >= 8:  # Retry: resume from the trail finishes the rotation
                    again = self.recover("resume")
                    self.assertEqual((again["outcome"], again["state"]), ("rotated", "active"))
                    self.assertFalse(self.logs_in(self.k0))
                    self.assertTrue(self.logs_in(self.vault_key()))
                    self.assertFalse(self.gw.with_name(self.gw.name + ".horos-prev").exists())


class CR44To47Rollback(LiveBase):
    def test_cr44_add_fails_after_the_write_and_the_file_is_restored(self):
        self.machine("m1")
        self.cred()

        def tweak(r):
            real = r.add

            def add(*a):
                real(*a)
                raise cred_remote.RemoteError("remote_unreachable")  # the reply was lost after the daemon wrote
            r.add = add
            return r

        self.tweak = tweak
        res = self.apply()
        self.assertEqual((res["outcome"], res["failed_step"], res["error"]), ("rolled_back", 4, "remote_unreachable"))
        self.assert_unchanged()

    def test_cr45_new_key_not_accepted_rolls_back_and_the_vault_holds_the_unused_key(self):
        self.machine("m1")
        self.cred()
        poison = keygen(self.root / "keys" / "poison", "poison")

        def tweak(r):
            real = r.add
            r.add = lambda pubkey, marker, if_sha: real(poison, marker, if_sha)
            return r

        self.tweak = tweak
        res = self.apply()
        self.assertEqual((res["outcome"], res["failed_step"], res["error"]), ("rolled_back", 5, "verify_failed"))
        self.assert_unchanged()
        self.assertEqual(self.vault.versions[REF], 1)
        self.assertEqual(res["vault_note"], credentials.VAULT_UNUSED)
        self.assertEqual(cred_keys.fingerprint(cred_keys.public_of(self.vault_key())), res["new_fp"])
        self.assertEqual([(v["which"], v["ok"]) for v in self.events("cred_verify")], [("new", False), ("old", True)])

    def test_cr46_revoke_that_leaves_the_old_key_working_is_failed_revoke_then_retry_succeeds(self):
        self.machine("m1")
        self.cred()

        def tweak(r):
            r.remove = lambda fp, prefix, if_sha: {"sha256": if_sha, "removed": 1}  # claims, removes nothing
            return r

        self.tweak = tweak
        res = self.apply()
        self.assertEqual((res["outcome"], res["state"], res["failed_step"], res["error"]),
                         ("failed", "failed:revoke", 8, "revoke_failed"))
        self.assertEqual(self.events("cred_verify")[-1]["which"], "old-rejected")
        self.assertFalse(self.events("cred_verify")[-1]["ok"])
        self.assertTrue(self.logs_in(self.k0))
        self.assertTrue(self.gw.with_name(self.gw.name + ".horos-prev").exists(), "kept until revoke succeeds")
        self.tweak = None
        again = self.recover("resume")
        self.assertEqual((again["outcome"], again["state"]), ("rotated", "active"))
        self.assertFalse(self.logs_in(self.k0))
        self.assertEqual([s["step"] for s in self.events("cred_step")][-2:], [8, 9])

    def test_cr47_rollback_failure_is_failed_rollback_with_both_hashes(self):
        self.machine("m1")
        self.cred()

        def tweak(r):
            def no(*a):
                raise cred_remote.RemoteError("internal")
            r.restore = r.remove = no
            return r

        self.tweak = tweak
        res = self.apply(hook=fail_at(5))
        self.assertEqual((res["outcome"], res["state"]), ("failed", "failed:rollback"))
        rb = self.events("cred_rollback")[-1]
        add = [s for s in self.events("cred_step") if s["step"] == 4][0]
        self.assertEqual((rb["ok"], rb["remote_sha256_expected"], rb["remote_sha256_actual"]),
                         (False, self.snap["m1"], add["remote_sha256_after"]))
        self.assertEqual(self.events("cred_end")[-1]["state"], "failed:rollback")
        self.assertEqual(self.inv.get("m1")["credentials"][0]["state"], "failed:rollback")
        self.tweak = None
        with self.assertRaises(credentials.ApplyRefused) as cm:
            self.recover("resume")
        self.assertEqual(cm.exception.reason, "rollback_failed")
        again = self.recover("rollback")  # the operator retries the rollback once the transport works
        self.assertEqual(again["outcome"], "rolled_back")
        self.assert_unchanged()


class CR48MarkerRule(LiveBase):
    def test_an_unmarked_line_with_the_same_fingerprint_is_refused(self):
        self.machine("m1")
        t, b64 = self.k0_pub.split()[:2]
        self.ak["m1"].write_text(f"{t} {b64} operator-own-line\n{self.kop_pub}\n")
        os.chmod(self.ak["m1"], 0o600)
        snap = file_sha(self.ak["m1"])
        r = cred_remote.for_machine(self.inv.get("m1"), lambda: self.pool)
        with self.assertRaises(cred_remote.RemoteError) as cm:
            r.remove(self.k0_fp, "horos:", snap)
        self.assertEqual(cm.exception.code, "unmarked_line")
        self.assertEqual(file_sha(self.ak["m1"]), snap)
        self.cred()
        with self.assertRaises(credentials.ApplyRefused) as cm:
            self.apply()
        self.assertEqual(cm.exception.reason, "old_key_unmarked")
        self.assertEqual(file_sha(self.ak["m1"]), snap)
        self.assertTrue(self.logs_in(self.k0))


class CR49MutexCrashResume(LiveBase):
    def test_concurrent_apply_is_refused(self):
        self.machine("m1")
        self.cred()
        rec, cred, _o = self.view()
        with credentials._cred_lock(self.root / "data" / "cred-locks", rec["id"], cred["id"]):
            with self.assertRaises(credentials.ApplyRefused) as cm:
                self.apply()
        self.assertEqual(cm.exception.reason, "apply_running")
        self.assertEqual(file_sha(self.ak["m1"]), self.snap["m1"])

    def test_an_interrupt_leaves_rotating_and_rollback_from_the_trail_restores(self):
        self.machine("m1")
        self.cred()
        with self.assertRaises(KeyboardInterrupt):
            self.apply(hook=fail_at(7, exc=KeyboardInterrupt))
        self.assertEqual(self.inv.get("m1")["credentials"][0]["state"], "rotating")
        self.assertEqual([(e["outcome"], e["state"]) for e in self.events("cred_end")], [("failed", "rotating")])
        with self.assertRaises(credentials.ApplyRefused) as cm:
            self.apply()
        self.assertEqual(cm.exception.reason, "apply_running")
        res = self.recover("rollback")
        self.assertEqual((res["outcome"], res["state"]), ("rolled_back", "active"))
        self.assert_unchanged()

    def test_one_retired_during_an_interrupted_rotation_can_still_be_cleared_up(self):
        self.machine("m1")
        self.cred()
        with self.assertRaises(KeyboardInterrupt):
            self.apply(hook=fail_at(7, exc=KeyboardInterrupt))
        self.inv.cred_retire("m1", "login-key")
        self.assertEqual(self.recover("rollback")["outcome"], "rolled_back")
        self.assert_unchanged()
        self.assertEqual(self.inv.get("m1")["credentials"][0]["state"], "retired")
        with self.assertRaises(credentials.ApplyRefused) as cm:
            self.recover("rollback")
        self.assertEqual(cm.exception.reason, "not_interrupted")

    def test_a_rotation_over_an_unfinished_one_does_not_hide_it(self):
        self.machine("m1")
        self.cred()
        with self.assertRaises(KeyboardInterrupt):
            self.apply(hook=fail_at(5, exc=KeyboardInterrupt))
        stale = self.view()
        for state, reason in (("retired", "retired"), ("failed:rollback", "unfinished")):
            self.inv.cred_edit("m1", "login-key", {"state": state})
            with self.assertRaises(credentials.ApplyRefused) as cm:
                self.apply()
            self.assertEqual(cm.exception.reason, reason)
            rec, cred, others = stale  # read while it still looked free to rotate
            cred = {**cred, "state": "active"}
            plan = credentials.issue_plan(rec, cred, OP, audit=self.audit, plans_dir=self.root / "data" / "plans",
                                          others=others, ssh_cfg=self.L["cfg"])
            with self.assertRaises(credentials.ApplyRefused) as cm:
                credentials.apply(rec, cred, OP, plan, self.env(), others=others)
            self.assertEqual(cm.exception.reason, reason)
        self.assertEqual(len(self.events("cred_apply_start")), 1)
        self.assertEqual(self.recover("rollback")["outcome"], "rolled_back")
        self.assert_unchanged()

    def test_one_retired_during_an_interrupted_rotation_can_be_finished(self):
        self.machine("m1")
        self.cred()
        with self.assertRaises(KeyboardInterrupt):
            self.apply(hook=fail_at(8, exc=KeyboardInterrupt))
        self.inv.cred_retire("m1", "login-key")
        self.assertEqual(self.recover("resume")["outcome"], "rotated")
        self.assertFalse(self.logs_in(self.k0), "the old key is gone from the machine")
        self.assertEqual(self.inv.get("m1")["credentials"][0]["state"], "retired")

    def test_an_interrupt_then_resume_finishes(self):
        self.machine("m1")
        self.cred()
        with self.assertRaises(KeyboardInterrupt):
            self.apply(hook=fail_at(5, exc=KeyboardInterrupt))
        res = self.recover("resume")
        self.assertEqual((res["outcome"], res["state"]), ("rotated", "active"))
        self.assertTrue(self.logs_in(self.vault_key()))
        self.assertFalse(self.logs_in(self.k0))
        self.assertEqual([s["step"] for s in self.events("cred_step") if s["ok"]][-5:], [5, 6, 7, 8, 9])

    def test_a_hard_crash_leaves_no_end_and_resume_follows_the_trail(self):
        """os._exit mid-apply: no finally runs, no cred_end. The trail and the remote agree, so Resume finishes."""
        self.machine("m1")
        self.cred()
        rec, cred, _o = self.view()
        p = credentials.issue_plan(rec, cred, OP, audit=self.audit, plans_dir=self.root / "data" / "plans",
                                   ssh_cfg=self.L["cfg"])
        vault_file = self.root / "data" / "vault.bin"
        child = (
            "import os, sys, json\n"
            f"sys.path.insert(0, {str(REPO_ROOT)!r})\n"
            "from tests import test_cred_apply as t\n"
            "t.child_apply(json.loads(sys.argv[1]))\n")
        args = {"socks": {k: str(v) for k, v in self.L["socks"].items()}, "cfg": str(self.L["cfg"]),
                "inventory": str(self.inv.path), "audit": str(self.audit_path), "locks": str(self.root / "data" / "cred-locks"),
                "plan": p, "vault": str(vault_file), "k0": str(self.k0), "crash_at": 6}
        r = subprocess.run([sys.executable, "-c", child, json.dumps(args)], capture_output=True, timeout=300)
        self.assertEqual(r.returncode, 9, r.stderr.decode()[-500:])
        self.assertEqual(self.events("cred_end"), [])
        self.assertEqual(self.inv.get("m1")["credentials"][0]["state"], "rotating")
        self.vault.items[REF] = vault_file.read_bytes()  # the child stored the new version at step 3
        res = self.recover("resume")
        self.assertEqual((res["outcome"], res["state"]), ("rotated", "active"))
        self.assertTrue(self.logs_in(self.vault_key()))
        self.assertFalse(self.logs_in(self.k0))


def child_apply(args):
    """The crash child of CR49: the same wiring, a file-backed vault, and os._exit at ``crash_at``."""
    class FileVault(FakeVault):
        def _put(self, ref, value):
            out = super()._put(ref, value)
            Path(args["vault"]).write_bytes(value.reveal())
            return out

    def spawn(argv):
        return agent.Connection.from_socket(args["socks"][argv[argv.index("--") + 1]])

    def hook(n, m):
        if n == args["crash_at"]:
            os._exit(9)

    pool = agent.Pool(agent.BridgeEnv(args["cfg"], frozenset(args["socks"]), spawn))
    inv = Inventory(args["inventory"])
    env = credentials.ApplyEnv(
        inventory=inv, audit=Audit(args["audit"]), vault=FileVault({REF: Path(args["k0"]).read_bytes()}),
        remote_for=lambda m, user, plan_id, confirmed: cred_remote.for_machine(
            m, lambda: pool, user=user, plan_id=plan_id, confirmed=confirmed),
        verifier=cred_remote.SshVerifier(args["cfg"]), locks_dir=args["locks"], hook=hook)
    rec = inv.get("m1")
    credentials.apply(rec, rec["credentials"][0], OP, args["plan"], env)


class CR50Delivery(LiveBase):
    def test_previous_file_kept_until_revoke_and_failures_leave_the_old_file(self):
        prev = None
        for step, kept in ((6, False), (7, False), (8, True)):
            with self.subTest(step=step):
                self.setUp()
                self.machine("m1")
                self.cred()
                prev = self.gw.with_name(self.gw.name + ".horos-prev")
                self.apply(hook=fail_at(step))
                if kept:  # failed:revoke: the new key is installed, the old file waits for the revoke
                    self.assertEqual(prev.read_bytes(), self.k0.read_bytes())
                    self.assertEqual(os.stat(self.gw).st_mode & 0o777, 0o600)
                    self.assertEqual(self.gw.read_bytes(), self.vault.items[REF])
                else:
                    self.assertEqual(self.gw.read_bytes(), self.k0.read_bytes())
                    self.assertFalse(prev.exists())
        self.assertFalse((prev.parent / f".{self.gw.name}.horos-new").exists(), "no temp file left")


class CR51AlsoOn(LiveBase):
    def setUp(self):
        super().setUp()
        self.machine("m1")
        self.machine("m2")
        self.cred(also_on=["m2"])

    def test_both_rotate(self):
        res = self.apply()
        self.assertEqual(res["outcome"], "rotated")
        new = self.vault_key()
        for m in ("m1", "m2"):
            self.assertTrue(self.logs_in(new, m))
            self.assertFalse(self.logs_in(self.k0, m))
        self.assertEqual([(s["step"], s["machine"]) for s in self.events("cred_step") if s["step"] in (4, 5, 8)],
                         [(4, "m1"), (4, "m2"), (5, "m1"), (5, "m2"), (8, "m1"), (8, "m2")])

    def test_failure_on_the_second_machine_rolls_back_in_reverse_order(self):
        for step in (4, 5):
            with self.subTest(step=step):
                if step == 5:
                    self.setUp()
                res = self.apply(hook=fail_at(step, "m2"))
                self.assertEqual(res["outcome"], "rolled_back")
                self.assert_unchanged(("m1", "m2"))
                # at 4 m2's add never ran (only m1 changed); at 5 both were added: undone m2 first
                self.assertEqual([r["machine"] for r in self.events("cred_rollback")],
                                 ["m1"] if step == 4 else ["m2", "m1"])

    def test_revoke_failure_on_the_second_machine_then_retry(self):
        res = self.apply(hook=fail_at(8, "m2"))
        self.assertEqual(res["state"], "failed:revoke")
        self.assertFalse(self.logs_in(self.k0, "m1"))
        self.assertTrue(self.logs_in(self.k0, "m2"))
        again = self.recover("resume")
        self.assertEqual(again["outcome"], "rotated")
        self.assertFalse(self.logs_in(self.k0, "m2"))
        with self.assertRaises(credentials.ApplyRefused) as cm:  # nothing is interrupted any more
            self.recover("rollback")
        self.assertEqual(cm.exception.reason, "not_interrupted")


class CliVault(unittest.TestCase):
    """Spec 4: `hw cred plan|rotate|resume|rollback` use the vault configured in plugin settings, as the page does."""

    def setUp(self):
        self.saved = horos._state.pop("cred_vault", None)
        self.addCleanup(lambda: self.saved is not None and horos._state.__setitem__("cred_vault", self.saved))
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        env = mock.patch.dict(os.environ, {"HERMES_HOME": tmp.name})
        env.start()
        self.addCleanup(env.stop)

    def test_settings_select_the_bw_backend(self):
        vault = {"backend": "vaultwarden", "server": "https://192.0.2.10"}
        with mock.patch.object(horos.host, "setting", {"vault": vault}.get):
            self.assertIsInstance(horos.cli._cred_vault(), cred_vault.BwResolver)

    def test_flat_vault_keys_select_the_bw_backend(self):
        (self.home / "config.yaml").write_text(
            "plugins: {entries: {horos: {settings: {vault.backend: vaultwarden, vault.server: 'https://192.0.2.10'}}}}")
        self.assertIsInstance(horos.cli._cred_vault(), cred_vault.BwResolver)

    def test_no_settings_or_no_hermes_config_fails_closed(self):
        with mock.patch.object(horos.host, "setting", {}.get):
            self.assertIsInstance(horos.cli._cred_vault(), cred_vault.BackendNotConfigured)
        with mock.patch.object(horos.host, "setting", side_effect=RuntimeError("no Hermes config")):
            self.assertIsInstance(horos.cli._cred_vault(), cred_vault.BackendNotConfigured)


if __name__ == "__main__":
    unittest.main()
