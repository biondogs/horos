"""R2-03 C2 tests: vault resolver and redaction core (CR13-CR20, stdlib unittest).

Fake vault only; the real backend is unconfigured and fails closed. CR14 (the exact `bw` argv against a stub
`bw` subprocess) waits on plan Q1: no `bw` backend exists, so no such test exists.
Run: TMPDIR=$(mktemp -d /tmp/horos.XXXXXX) python3 -m unittest discover -s tests -t .
"""

import copy
import json
import logging
import os
import pickle
import socket
import subprocess
import sys
import tempfile
import threading
import traceback
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from hermes_sdk.testing import FakeServices  # noqa: E402
from horos import cred_vault, host  # noqa: E402
from horos.console import Audit  # noqa: E402
from horos.cred_vault import (BackendNotConfigured, ItemMissing, Redactor, SecretBytes,  # noqa: E402
                                 VaultError, VaultLocked, VaultNotConfigured, VaultUnreachable)
from horos.store import HorosError  # noqa: E402
from tests.fake_vault import FakeVault, assert_no_secret, canary, fake_pem, forms  # noqa: E402

log = logging.getLogger("horos.test_cred_vault")


def _boom(*a, **k):
    raise AssertionError("network/subprocess contact attempted")


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        env = mock.patch.dict(os.environ, {"HOME": str(self.home)})
        env.start()
        self.addCleanup(env.stop)
        self.redactor = Redactor()
        self.factory = logging.getLogRecordFactory()
        self.addCleanup(logging.setLogRecordFactory, self.factory)

    def tree_bytes(self):
        return [p.read_bytes() for p in self.home.rglob("*") if p.is_file()]


class CR13SecretBytes(Base):
    def test_never_shows_content(self):
        c = canary()
        s = SecretBytes(c)
        for out in (repr(s), str(s), f"{s}", f"{s!r}", "%s" % s, "{:>40}".format(s), format(s, "x")):
            self.assertEqual(out, "<redacted>")
        self.assertEqual(repr([s, {"k": s}]), "[<redacted>, {'k': <redacted>}]")

    def test_not_serialisable_or_copyable(self):
        s = SecretBytes(canary())
        with self.assertRaises(TypeError):
            json.dumps({"v": s})
        for proto in range(pickle.HIGHEST_PROTOCOL + 1):
            with self.assertRaises(TypeError):
                pickle.dumps(s, protocol=proto)
        with self.assertRaises(TypeError):
            copy.copy(s)
        with self.assertRaises(TypeError):
            copy.deepcopy(s)
        with self.assertRaises(AttributeError):
            s.extra = 1

    def test_close_zeroes(self):
        s = SecretBytes(b"super-secret-bytes")
        buf = s._buf
        s.close()
        self.assertEqual(bytes(buf), bytes(len(b"super-secret-bytes")))
        self.assertTrue(s.closed)
        self.assertEqual(len(s), 0)
        with self.assertRaises(ValueError):
            s.reveal()
        s.close()

    def test_context_manager_closes(self):
        with SecretBytes(canary()) as s:
            self.assertTrue(s.reveal())
        self.assertTrue(s.closed)

    def test_rejects_other_types(self):
        with self.assertRaises(TypeError):
            SecretBytes(12)


class CR15Meta(Base):
    def test_only_whitelisted_fields_selected(self):
        c = canary()
        out = {"id": "i1", "name": "n", "revisionDate": "2026-12-21", "login": {"password": c}, "notes": c,
               "fields": [{"value": c}]}
        meta = cred_vault.select_meta(json.dumps(out))
        self.assertEqual(meta, {"id": "i1", "name": "n", "revisionDate": "2026-12-21"})
        assert_no_secret(self, c, json.dumps(meta))

    def test_unreadable_output_error_does_not_echo(self):
        c = canary()
        for bad in (c, json.dumps([c]), json.dumps(c)):
            with self.assertRaises(VaultError) as cm:
                cred_vault.select_meta(bad)
            assert_no_secret(self, c, str(cm.exception))
        with self.assertRaises(VaultError):
            cred_vault.select_meta(None)


class CR16TypedErrors(Base):
    def test_codes(self):
        self.assertEqual([e.code for e in (VaultLocked(), VaultUnreachable(), ItemMissing())],
                         ["vault_locked", "vault_unreachable", "item_missing"])
        for e in (VaultLocked, VaultUnreachable, ItemMissing, VaultNotConfigured):
            self.assertTrue(issubclass(e, HorosError))

    def test_each_state_raises_for_every_operation(self):
        for state, exc in (("locked", VaultLocked), ("unreachable", VaultUnreachable)):
            v = FakeVault({"horos/k": b"x" * 8}, state=state, redactor=self.redactor)
            with self.assertRaises(exc):
                v.get("horos/k")
            with self.assertRaises(exc):
                v.put_new_version("horos/k", SecretBytes(canary()))
            with self.assertRaises(exc):
                v.exists("horos/k")

    def test_missing_item(self):
        v = FakeVault(redactor=self.redactor)
        with self.assertRaises(ItemMissing):
            v.get("horos/none")
        self.assertFalse(v.exists("horos/none"))

    def test_stops_before_any_remote_call(self):
        remote = mock.Mock()
        for state in ("locked", "unreachable"):
            v = FakeVault({"horos/k": b"x" * 8}, state=state, redactor=self.redactor)
            with self.assertRaises(VaultError):
                key = v.get("horos/k")
                remote.add_key(key)
        remote.add_key.assert_not_called()

    def test_bad_ref_refused_without_echo(self):
        c = canary()
        v = FakeVault(redactor=self.redactor)
        bad = "-----BEGIN " + c
        for op in (lambda: v.get(bad), lambda: v.exists(bad), lambda: v.put_new_version(bad, SecretBytes(c))):
            with self.assertRaises(HorosError) as cm:
                op()
            assert_no_secret(self, bad, str(cm.exception))
        self.assertEqual(v.calls, [])


class CR17Canary(Base):
    def test_canary_through_every_operation(self):
        c, pem = canary(), fake_pem()
        log.setLevel(logging.DEBUG)
        v = FakeVault({"horos/old": c.encode()}, redactor=self.redactor)
        audit = Audit(self.home / "console-audit.jsonl")
        outputs = []
        with self.assertLogs("horos", logging.DEBUG) as cap:
            got = v.get("horos/old")
            outputs.append(repr(got))
            log.debug("resolved %s", got.reveal().decode())
            meta = v.put_new_version("horos/new", SecretBytes(pem))
            log.info("stored %s (%s)", pem, meta)
            audit.write("cred_plan", machine="m1", cred="k1", meta=meta, note=f"{got}")
            self.assertTrue(v.exists("horos/old"))
            for exc in (VaultLocked(), ItemMissing()):
                try:
                    raise exc
                except VaultError:
                    log.exception("vault op failed for %s", c)
            log.error("pem %s", pem)
        for value in (c, pem):
            assert_no_secret(self, value, "\n".join(cap.output), *outputs, *self.tree_bytes())
        got.close()

    def test_exception_paths_carry_no_value(self):
        c = canary()
        for exc in (RuntimeError(f"bw said {c}"), OSError(c), ValueError(forms(c)[1])):
            v = FakeVault({"horos/k": c.encode()}, redactor=self.redactor)
            v.explode = exc
            for op in (lambda: v.get("horos/k"), lambda: v.exists("horos/k"),
                       lambda: v.put_new_version("horos/k", SecretBytes(c))):
                with self.assertRaises(VaultUnreachable) as cm:
                    op()
                text = "".join(traceback.format_exception(cm.exception)) + repr(cm.exception) + str(cm.exception)
                assert_no_secret(self, c, text)
                self.assertTrue(cm.exception.__suppress_context__)

    def test_nothing_lands_on_disk(self):
        c = canary()
        v = FakeVault(redactor=self.redactor)
        v.put_new_version("horos/k", SecretBytes(c))
        with v.get("horos/k") as s:
            self.assertEqual(s.reveal(), c.encode())
        v.exists("horos/k")
        self.assertEqual(self.tree_bytes(), [])
        assert_no_secret(self, c, *self.tree_bytes())

    def test_unconfigured_backend_fails_closed(self):
        b = BackendNotConfigured(redactor=self.redactor)
        with mock.patch.object(subprocess, "Popen", _boom), mock.patch.object(subprocess, "run", _boom), \
                mock.patch.object(socket.socket, "connect", _boom):
            for op in (lambda: b.get("horos/k"), lambda: b.exists("horos/k"),
                       lambda: b.put_new_version("horos/k", SecretBytes(canary())), b.check):
                with self.assertRaises(VaultNotConfigured) as cm:
                    op()
                self.assertEqual(cm.exception.code, "vault_not_configured")
                self.assertEqual(str(cm.exception), "vault backend not configured")


class CR18Filter(Base):
    def test_masks_log_record(self):
        c, pem = canary(), fake_pem()
        self.redactor.register(c)
        with self.assertLogs("horos.test_cred_vault", logging.DEBUG) as cap:
            log.debug("plain %s b64 %s hex %s", c, forms(c)[1], forms(c)[3])
            log.warning(f"fstring {c} and {pem}")
        text = "\n".join(cap.output)
        assert_no_secret(self, c, text)
        self.assertIn("<redacted>", text)
        self.assertEqual(cap.records[0].args, None)

    def test_masks_exception_chain(self):
        c = canary()
        self.redactor.register(c)
        with self.assertLogs("horos.test_cred_vault", logging.DEBUG) as cap:
            try:
                try:
                    raise RuntimeError(f"inner {forms(c)[1]}")
                except RuntimeError as inner:
                    raise ValueError(f"outer {c}") from inner
            except ValueError:
                log.exception("failed")
        handler_out = logging.Formatter().format(cap.records[0])
        assert_no_secret(self, c, handler_out, "\n".join(cap.output))
        self.assertIn("ValueError", handler_out)

    def test_a_record_without_a_secret_is_left_as_it_was(self):
        self.redactor.register(canary())
        args = ("127.0.0.1:1", "GET", "/", "1.1", 200)
        try:
            raise ValueError("plain")
        except ValueError:
            info = sys.exc_info()
        rec = logging.getLogRecordFactory()("x", logging.INFO, __file__, 1, '%s - "%s %s HTTP/%s" %d', args, info,
                                            None, "stack")
        self.assertEqual((rec.msg, rec.args), ('%s - "%s %s HTTP/%s" %d', args))
        self.assertEqual((rec.exc_info, rec.exc_text, rec.stack_info), (info, None, "stack"))

    def test_a_bad_format_string_does_not_raise_in_the_caller(self):
        self.redactor.register(canary())
        rec = logging.getLogRecordFactory()("x", logging.INFO, __file__, 1, "%d of %d", ("one",), None)
        self.assertEqual((rec.msg, rec.args), ("%d of %d", ("one",)))

    def test_filter_works_standalone(self):
        c = canary()
        self.redactor.register(c)
        rec = logging.LogRecord("x", logging.INFO, __file__, 1, "v=%s", (c,), None)
        cred_vault.RedactionFilter(self.redactor).filter(rec)
        assert_no_secret(self, c, rec.getMessage())
        logging.setLogRecordFactory(self.factory)
        rec = logging.getLogRecordFactory()("x", logging.INFO, __file__, 1, "v=%s", (c,), None)
        self.assertIn(c, rec.getMessage())

    def test_a_value_stays_masked_until_its_operation_ends_then_no_form_is_left(self):
        c = canary()
        v = FakeVault({"horos/k": c.encode()}, redactor=self.redactor)
        with self.assertRaises(RuntimeError), self.redactor.scope():
            with self.redactor.scope():  # a nested operation belongs to the outer one
                v.get("horos/k").close()
            try:
                raise RuntimeError(c)
            except RuntimeError:
                assert_no_secret(self, c, *(self.redactor.scrub(f) for f in forms(c)))
                raise
        self.assertEqual(self.redactor._forms, {})

    def test_two_operations_with_the_same_value_stay_masked_until_both_end(self):
        c = canary()
        v = FakeVault({"horos/k": c.encode()}, redactor=self.redactor)
        holds, end = threading.Event(), threading.Event()

        def other():
            with self.redactor.scope(), v.get("horos/k"):
                holds.set()
                end.wait(30)

        t = threading.Thread(target=other)
        with self.redactor.scope(), v.get("horos/k"):
            t.start()
            self.assertTrue(holds.wait(30))
        assert_no_secret(self, c, *(self.redactor.scrub(f) for f in forms(c)))
        end.set()
        t.join(30)
        self.assertEqual(self.redactor._forms, {})

    def test_outside_an_operation_a_value_is_masked_until_closed_and_a_write_until_it_returns(self):
        c, new = canary(), canary()
        v = FakeVault({"horos/k": c.encode()}, redactor=self.redactor)
        with v.get("horos/k"):
            v.put_new_version("horos/k", SecretBytes(new))
            self.assertEqual(self.redactor.scrub(f"{c} {new}"), f"<redacted> {new}")
        self.assertEqual(self.redactor._forms, {})

    def test_short_values_are_not_registered(self):
        self.redactor.register("ab")
        self.redactor.register("ab==")  # nor is what is left of a longer one without its padding
        self.assertEqual(self.redactor.scrub("ab cab"), "ab cab")


class CR19ChildEnv(Base):
    def test_allow_list(self):
        c = canary()
        environ = {"PATH": "/usr/bin", "HOME": "/h", "BW_SESSION": c, "AWS_SECRET_ACCESS_KEY": c, "TOKEN": c}
        env = cred_vault.child_env(environ)
        self.assertEqual(env, {"PATH": "/usr/bin", "HOME": "/h"})
        self.assertEqual(cred_vault.child_env(environ, {"BW_SESSION": c})["BW_SESSION"], c)

    def test_the_session_comes_through_hermes_secret_route_not_the_process_env(self):
        """Catalog rule 11: under Hermes the bw session is the active profile's (Services.secrets), never os.environ's."""
        self.addCleanup(host.bind, None)
        with mock.patch.dict(os.environ, {"BW_SESSION": "from-environ"}):
            with FakeServices(secrets={"BW_SESSION": "from-scope"}) as services:
                host.bind(services.to_services())
                self.assertEqual(cred_vault._bw_session(), "from-scope")
            with FakeServices() as services:   # the profile has none: another's in the process env is not used
                host.bind(services.to_services())
                self.assertIsNone(cred_vault._bw_session())
            host.bind(None)   # outside Hermes: the process env
            self.assertEqual(cred_vault._bw_session(), "from-environ")

    def test_real_child_sees_only_allow_listed_env(self):
        c = canary()
        with mock.patch.dict(os.environ, {"BW_SESSION": c, "OTHER_SECRET": c}):
            env = cred_vault.child_env()
        out = subprocess.run([sys.executable, "-I", "-c", "import os,json;print(json.dumps(sorted(os.environ)))"],
                             env=env, capture_output=True, text=True, check=True).stdout
        names = json.loads(out)
        self.assertNotIn("BW_SESSION", names)
        self.assertNotIn("OTHER_SECRET", names)
        self.assertTrue(set(names) <= set(cred_vault.CHILD_ENV) | {"LC_CTYPE", "__CF_USER_TEXT_ENCODING"})
        assert_no_secret(self, c, out)


class CR20Status(Base):
    def test_states(self):
        for state, want in (("ready", "ready"), ("locked", "locked"), ("unreachable", "unreachable")):
            v = FakeVault(state=state, redactor=self.redactor)
            self.assertEqual(cred_vault.vault_status(v), {"vault": want})
            self.assertEqual(v.status(), want)
        self.assertEqual(cred_vault.vault_status(BackendNotConfigured()), {"vault": "not_configured"})

    def test_unexpected_failure_is_unreachable_without_text(self):
        c = canary()
        v = FakeVault(redactor=self.redactor)
        v.check = mock.Mock(side_effect=RuntimeError(c))
        out = cred_vault.vault_status(v)
        self.assertEqual(out, {"vault": "unreachable"})
        assert_no_secret(self, c, json.dumps(out))

    def test_status_reads_no_item(self):
        v = FakeVault({"horos/k": canary().encode()}, redactor=self.redactor)
        cred_vault.vault_status(v)
        self.assertEqual(v.calls, [])


if __name__ == "__main__":
    unittest.main()
