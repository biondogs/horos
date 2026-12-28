"""R2-03 C7 tests: SSH CA signer, issue, renewal and checklist (CR63-CR74, stdlib unittest).

Real ssh-keygen / ssh-agent, a CA generated per run (never a repo file), a fake vault holding its key. The live
legs (CR68, the CR72 probe) log in to the docker sshd fixture, which trusts the per-run CA, and SKIP without docker.
Run: TMPDIR=$(mktemp -d /tmp/horos.XXXXXX) python3 -m unittest discover -s tests -t .
"""

import contextlib
import datetime
import io
import json
import logging
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import horos  # noqa: E402
from horos import cli, cred_ca, credentials  # noqa: E402
from horos.console import Audit  # noqa: E402
from horos.store import HorosError, Inventory  # noqa: E402
from tests.fake_vault import FakeVault, assert_no_secret, canary, forms  # noqa: E402
from tests.test_cred_model import Base as ModelBase  # noqa: E402
from tests.test_cred_routes import CredEnv, assert_no_secret_shape  # noqa: E402
from tests.test_sdk_cli import hw, terminal  # noqa: E402

FIX = Path(__file__).resolve().parent / "fixtures" / "sshd"
TOOLS = all(shutil.which(t) for t in ("ssh", "ssh-keygen", "ssh-agent", "ssh-add"))
OP = {"kind": "operator", "user_id": "op", "provider": "test"}
AGENT = {"kind": "agent", "user_id": "bot", "provider": "test"}
CA_REF = "horos/ca-key"
SIGNER = """import json, subprocess, sys, tempfile
ca, bad = sys.argv[1], len(sys.argv) > 2
req = json.load(sys.stdin)
with tempfile.TemporaryDirectory() as d:
    open(d + "/s.pub", "w").write(req["public_key"] + "\\n")
    argv = ["ssh-keygen", "-q", "-s", ca, "-I", req["key_id"], "-n", "mallory" if bad else ",".join(req["principals"]),
            "-V", req["start"] + ":+" + req["validity"], "-z", str(req["serial"])]
    argv += ["-h"] if req["type"] == "host" else ["-O", "clear", "-O", "permit-pty"]
    subprocess.run(argv + [d + "/s.pub"], check=True, capture_output=True)
    sys.stdout.write(open(d + "/s-cert.pub").read())
"""
BASE = None  # per-run work dir: the CA (key file lives here, outside every scanned tree) and the signer script
CA_KEY = CA_PEM = CA_BODY = CA_LINE = SIGNER_PY = None


def keygen(path):
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "horos-test", "-f", str(path)], check=True)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return str(s.getsockname()[1])


def setUpModule():
    global BASE, CA_KEY, CA_PEM, CA_BODY, CA_LINE, SIGNER_PY
    if not TOOLS:
        raise unittest.SkipTest("ssh, ssh-keygen, ssh-agent and ssh-add are needed for the CA tests")
    BASE = Path(tempfile.mkdtemp(prefix="horos-ca-run-"))
    unittest.addModuleCleanup(shutil.rmtree, BASE, True)
    CA_KEY = BASE / "ca"
    keygen(CA_KEY)
    CA_PEM = CA_KEY.read_bytes()
    CA_BODY = [ln for ln in CA_PEM.decode().splitlines() if ln and not ln.startswith("-----")]
    CA_LINE = " ".join(Path(f"{CA_KEY}.pub").read_text().split()[:2])
    SIGNER_PY = BASE / "signer.py"
    SIGNER_PY.write_text(SIGNER)


def key_material(data):
    """True when bytes carry the CA private key: the PEM marker or any line of its body."""
    data = data if isinstance(data, bytes) else str(data).encode("latin-1", "replace")
    return b"PRIVATE KEY" in data or any(ln.encode() in data for ln in CA_BODY)


class Watch:
    """A ``subprocess`` stand-in for cred_ca: snapshots the scanned temp tree and every process's argv around each call."""
    TimeoutExpired, DEVNULL = subprocess.TimeoutExpired, subprocess.DEVNULL

    def __init__(self, root):
        self.root, self.calls, self.snaps, self.leaks, self.agents = Path(root), [], [], [], []

    def _snap(self, what):
        names = []
        try:
            for p in self.root.rglob("*"):
                names.append(p.name)
                if p.is_file() and key_material(p.read_bytes()):
                    self.leaks.append((what, p.name))
        except OSError:
            pass
        ps = subprocess.run(["ps", "-axo", "args="], capture_output=True, text=True).stdout
        if key_material(ps):
            self.leaks.append((what, "ps"))
        self.snaps.append((what, names))

    def run(self, argv, **kw):
        self.calls.append((list(argv), kw.get("input")))
        self._snap(argv[:2])
        done = subprocess.run(argv, **kw)
        self._snap(argv[:2])
        return done

    def Popen(self, argv, **kw):  # noqa: N802 - mirrors subprocess.Popen
        self.calls.append((list(argv), None))
        agent = subprocess.Popen(argv, **kw)
        self.agents.append(agent)
        return agent


class CA(ModelBase):
    """A temp inventory with ssh-cert credentials, a fake vault holding the CA key, and real signing tools."""

    def setUp(self):  # not ModelBase.setUp: that blocks subprocess; these tests run the real ssh tools
        self.tmp = Path(tempfile.mkdtemp(prefix="c-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.path = self.tmp / "t" / "inventory.yaml"
        self.inv = Inventory(self.path)
        patch = mock.patch.dict(os.environ, {"HERMES_HOME": str(self.tmp / "home")})
        patch.start()
        self.addCleanup(patch.stop)
        self.data = self.tmp / "home" / "plugin-data" / "horos"
        self.audit = Audit(self.data / "console-audit.jsonl")
        self.certs = self.data / "certs"
        self.scan = self.tmp / "s"
        self.scan.mkdir()
        old = tempfile.tempdir
        tempfile.tempdir = str(self.scan)
        self.addCleanup(setattr, tempfile, "tempdir", old)
        self.subject = self.tmp / "subject"
        keygen(self.subject)
        self.vault = FakeVault({CA_REF: CA_PEM})
        horos._state["cred_vault"] = self.vault
        self.addCleanup(horos._state.pop, "cred_vault", None)
        self.addCleanup(horos._state.pop, "cred_ca_probe", None)

    def ca(self, **over):
        base = {"signer": "vault", "principals": ["tester"], "validity": "8h", "pubkey": f"{self.subject}.pub"}
        return {**base, **over}

    def cred(self, cid="cert1", rotation=None, **ca):
        return {"id": cid, "kind": "ssh-cert", "vault_ref": CA_REF, "login_user": "tester", "created": "2026-01-01",
                "expires": "2020-01-01", "ca": self.ca(**ca), **({"rotation": rotation} if rotation else {})}

    def add(self, name="box-ca", type="dev", contact="on-request", **kw):
        self.inv.add(name, "board-a", "ssh", type, contact=contact, operator=True)
        self.inv.cred_add(name, self.cred(**kw))

    def view(self, name="box-ca", cid="cert1"):
        rec = self.inv.get(name)
        return rec, next(c for c in rec["credentials"] if c["id"] == cid)

    def issue(self, name="box-ca", cid="cert1", actor=OP, **kw):
        rec, cred = self.view(name, cid)
        kw.setdefault("resolver", self.vault)
        return cred_ca.issue(rec, cred, actor, inv=self.inv, audit=self.audit, certs_dir=self.certs, **kw)

    def info(self, name="box-ca.cert1.cert"):
        return cred_ca.inspect_cert((self.certs / name).read_text())

    def audit_lines(self):
        p = self.data / "console-audit.jsonl"
        return [json.loads(ln) for ln in p.read_text().splitlines()] if p.exists() else []


class CR63VaultSigner(CA):
    def test_key_goes_to_a_private_agent_over_stdin_and_never_exists_as_a_file_or_argv(self):
        self.add()
        w = Watch(self.scan)
        self.issue(proc=w)
        self.assertEqual(w.leaks, [])
        self.assertTrue(any("a.sock" in names for _, names in w.snaps), "the scan saw the private agent dir")
        self.assertTrue(any("ca.pub" in names for _, names in w.snaps))
        argvs = [a for a, _ in w.calls]
        self.assertIn(["ssh-add", "-"], argvs)
        self.assertEqual([i for a, i in w.calls if a == ["ssh-add", "-"]], [CA_PEM])
        self.assertTrue(any(a[:2] == ["ssh-agent", "-D"] for a in argvs))
        self.assertTrue(any(a[:1] == ["ssh-keygen"] and "-U" in a for a in argvs))
        self.assertFalse(any(key_material(" ".join(a)) for a in argvs))
        self.assertTrue(all(a.poll() is not None for a in w.agents), "the private agent was killed")
        self.assertEqual(list(self.scan.iterdir()), [], "the agent dir is removed")
        self.assertEqual(self.vault.calls, [("get", CA_REF)])

    def test_the_operators_agent_is_never_used(self):
        self.add()
        with mock.patch.dict(os.environ, {"SSH_AUTH_SOCK": str(self.tmp / "operator.sock")}):
            self.issue()
        self.assertEqual(self.info()["principals"], ["tester"])


class CR64CommandSigner(CA):
    def command(self, *extra):
        return [sys.executable, str(SIGNER_PY), str(CA_KEY), *extra]

    def test_fixed_argv_request_on_stdin_cert_on_stdout_validated_with_ssh_keygen_L(self):
        self.add(signer="command", command=self.command())
        w = Watch(self.scan)
        res = self.issue(proc=w)
        runs = [(a, i) for a, i in w.calls if a == self.command()]
        self.assertEqual(len(runs), 1)
        req = json.loads(runs[0][1])
        self.assertEqual((req["principals"], req["type"], req["serial"], req["start"], req["validity"]),
                         (["tester"], "user", 1, "-5m", "8h"))
        self.assertEqual(req["public_key"], " ".join(Path(f"{self.subject}.pub").read_text().split()[:2]))
        self.assertTrue(any(a[:3] == ["ssh-keygen", "-L", "-f"] for a, _ in w.calls))
        self.assertEqual(self.vault.calls, [], "the vault key is not read for a command signer")
        self.assertEqual(self.info()["key_id"], "horos:box-ca:cert1:1")
        self.assertEqual(res["signer"], "command")

    def test_a_cert_that_does_not_match_the_request_is_refused_and_not_stored(self):
        self.add(signer="command", command=self.command("bad"))
        with self.assertRaisesRegex(HorosError, "does not match"):
            self.issue()
        self.assertFalse(self.certs.exists() and any(self.certs.iterdir()))

    def issue_edited(self, edit):
        """An issue during which the operator's ``edit`` lands, right after the signer has answered."""
        test = self

        class Editing(Watch):
            def run(self, argv, **kw):
                done = super().run(argv, **kw)
                if list(argv) == test.command():
                    edit()
                return done
        return self.issue(proc=Editing(self.scan))

    def test_a_setting_changed_while_signing_is_kept(self):
        self.add(signer="command", command=self.command())
        ca = self.view()[1]["ca"]
        self.issue_edited(lambda: self.inv.cred_edit("box-ca", "cert1", {"ca": {**ca, "host_principals": ["box-ca.lan"]}}))
        now = self.view()[1]["ca"]
        self.assertEqual(now["host_principals"], ["box-ca.lan"])
        self.assertIn("not_after", now)

    def test_a_certificate_for_withdrawn_access_is_not_kept(self):
        self.add(signer="command", command=self.command(), principals=["tester", "admin"])
        ca = {**self.view()[1]["ca"], "principals": ["tester"], "validity": "1h"}
        for edit in (lambda: self.inv.cred_edit("box-ca", "cert1", {"ca": ca}), lambda: self.inv.cred_retire("box-ca", "cert1")):
            with self.assertRaisesRegex(HorosError, "was changed while"):
                self.issue_edited(edit)
            self.assertFalse(self.certs.exists() and any(self.certs.iterdir()))
            self.assertEqual({k: self.view()[1]["ca"][k] for k in ("principals", "validity")},
                             {"principals": ["tester"], "validity": "1h"})
            if self.view()[1].get("state") != "retired":
                self.assertEqual(self.issue()["principals"], ["tester"])
                next(self.certs.iterdir()).unlink()

    def test_a_machine_frozen_while_signing_gets_no_certificate(self):
        self.add(signer="command", command=self.command())
        with self.assertRaisesRegex(HorosError, "was frozen"):
            self.issue_edited(lambda: self.inv.set_lock("box-ca", "frozen"))
        self.assertFalse(self.certs.exists() and any(self.certs.iterdir()))

    def test_two_issues_at_once_never_share_a_serial(self):
        self.add(signer="command", command=self.command())
        seen = self.view()  # both start from this read
        first, second = (cred_ca.issue(*seen, OP, resolver=self.vault, inv=self.inv, audit=self.audit, certs_dir=self.certs)
                         for _ in range(2))
        self.assertEqual((first["serial"], second["serial"]), (1, 2))

    def test_a_failing_command_and_garbage_output_are_refused_with_fixed_text(self):
        for argv, text in ((["false"], "exit 1"), (["echo", "not a cert"], "one certificate line")):
            self.add(f"box-{text[:4].strip()}", signer="command", command=argv)
            with self.assertRaisesRegex(HorosError, text):
                self.issue(f"box-{text[:4].strip()}")


class CR65Principals(CA):
    def cfg(self, **ca):
        return cred_ca.ca_config({"machine": "box-p"}, {"kind": "ssh-cert", "login_user": "tester", "ca": self.ca(**ca)})

    def test_default_is_the_login_user(self):
        self.assertEqual(self.cfg(principals=None)["principals"], ["tester"])
        self.assertEqual(self.cfg(principals=["a", "b_1"])["principals"], ["a", "b_1"])

    def test_wildcard_and_bad_names_are_refused(self):
        for bad in (["*"], ["tester", "*"], ["Root"], ["a b"], ["x;rm"], ["-x"], ["a" * 33], [""], [1], "tester",
                    ["a", "a"], [f"u{i}" for i in range(17)]):
            with self.assertRaises(HorosError, msg=repr(bad)):
                self.cfg(principals=bad)
        with self.assertRaises(HorosError):  # no principals and no login user
            cred_ca.ca_config({"machine": "m"}, {"kind": "ssh-cert", "ca": self.ca(principals=None)})


class CR66Validity(CA):
    def cfg(self, host=False, **ca):
        return cred_ca.ca_config({"machine": "box-v"}, {"kind": "ssh-cert", "login_user": "tester",
                                                         "ca": self.ca(host_certs=True, **ca)}, host)

    def test_user_default_and_maximum(self):
        self.assertEqual(self.cfg()["seconds"], 8 * 3600)
        self.assertEqual(self.cfg(validity="24h")["seconds"], 86400)
        self.assertEqual(self.cfg(validity="1440m")["seconds"], 86400)
        for bad in ("25h", "1441m", "2d", "0h", "8", "h8", "8 h", "8H", "-8h", 8):
            with self.assertRaises(HorosError, msg=repr(bad)):
                self.cfg(validity=bad)

    def test_host_default_and_maximum(self):
        self.assertEqual(self.cfg(host=True)["seconds"], 90 * 86400)
        self.assertEqual(self.cfg(host=True, host_validity="365d")["seconds"], 365 * 86400)
        with self.assertRaises(HorosError):
            self.cfg(host=True, host_validity="366d")

    def test_signing_is_back_dated_five_minutes(self):
        self.add()
        w = Watch(self.scan)
        self.issue(proc=w)
        sign = next(a for a, _ in w.calls if a[:1] == ["ssh-keygen"] and "-s" in a)
        self.assertEqual(sign[sign.index("-V") + 1], "-5m:+8h")
        info = self.info()
        self.assertEqual((info["not_after"] - info["not_before"]).total_seconds(), 8 * 3600 + 300)
        left = (info["not_after"] - datetime.datetime.now(datetime.timezone.utc)).total_seconds()
        self.assertLess(abs(left - 8 * 3600), 120)

    def test_over_max_is_refused_before_any_vault_or_signer_contact(self):
        self.add(validity="48h")
        with self.assertRaises(HorosError):
            self.issue()
        self.assertEqual(self.vault.calls, [])


class CR67KeyIdAndSerial(CA):
    def test_key_id_format_and_a_monotonic_persisted_serial(self):
        self.add()
        first, second = self.issue(), self.issue()
        self.assertEqual((first["serial"], second["serial"]), (1, 2))
        rec, _ = self.view()
        self.assertEqual(self.info()["key_id"], f"horos:{rec['id']}:cert1:2")
        fresh = Inventory(self.path).get("box-ca")
        self.assertEqual(fresh["credentials"][0]["ca"]["serial"], 2)
        self.vault.items[CA_REF] = b"not a key"  # a failed signing still burns its serial: never reused
        with self.assertRaises(HorosError):
            self.issue()
        self.vault.items[CA_REF] = CA_PEM
        self.assertEqual(self.issue()["serial"], 4)
        self.assertEqual(self.info()["serial"], 4)


@unittest.skipUnless(shutil.which("docker"), "docker is not available: CR68 needs the sshd fixture")
class Live(CA):
    """The docker sshd fixture, trusting this run's CA (TrustedUserCAKeys), a unique name and a free port."""
    NAME = PORT = OUT = None

    @classmethod
    def setUpClass(cls):
        if subprocess.run(["docker", "info"], capture_output=True).returncode != 0:
            raise unittest.SkipTest("docker is not available: CR68 needs the sshd fixture")
        cls.NAME, cls.PORT = f"dev-horos-sshd-ca-{uuid.uuid4().hex[:8]}", free_port()
        cls.OUT = Path(tempfile.mkdtemp(prefix="horos-ca-live-"))
        cls.addClassCleanup(shutil.rmtree, cls.OUT, True)
        cls.addClassCleanup(subprocess.run, ["docker", "rmi", "-f", f"{cls.NAME}:test"], capture_output=True)
        cls.addClassCleanup(subprocess.run, ["docker", "rm", "-f", cls.NAME], capture_output=True)
        env = {**os.environ, "HOROS_SSHD_NAME": cls.NAME, "HOROS_SSHD_PORT": cls.PORT}
        subprocess.run(["bash", str(FIX / "run.sh"), str(cls.OUT)], check=True, env=env, capture_output=True)
        subprocess.run(["docker", "cp", f"{CA_KEY}.pub", f"{cls.NAME}:/etc/ssh/ca_user.pub"], check=True, capture_output=True)
        subprocess.run(["docker", "exec", cls.NAME, "chown", "root:root", "/etc/ssh/ca_user.pub"], check=True, capture_output=True)

    def login(self, user, cert=None):
        argv = ["ssh", "-F", "/dev/null", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", f'IdentityFile="{self.subject}"']
        argv += ["-o", f'CertificateFile="{cert}"'] if cert else []
        argv += ["-o", f'UserKnownHostsFile="{self.OUT}/home/.ssh/known_hosts"', "-o", "StrictHostKeyChecking=yes",
                 "-o", f"ProxyCommand=docker exec -i {self.NAME} /usr/sbin/sshd -i -e", "-p", self.PORT, "-l", user,
                 "127.0.0.1", "true"]
        return subprocess.run(argv, capture_output=True, text=True, timeout=60)

    def test_an_issued_cert_logs_in_and_the_bare_key_does_not(self):
        self.add()
        self.issue()
        self.assertNotEqual(self.login("tester").returncode, 0, "the subject key alone is not authorized")
        done = self.login("tester", self.certs / "box-ca.cert1.cert")
        self.assertEqual(done.returncode, 0, done.stderr)

    def test_an_expired_back_dated_cert_is_rejected(self):
        old = self.tmp / "old"
        subprocess.run(["ssh-keygen", "-q", "-s", str(CA_KEY), "-I", "old", "-n", "tester", "-V", "-2h:-1h", "-z", "9",
                        f"{self.subject}.pub"], check=True, capture_output=True)
        shutil.move(f"{self.subject}-cert.pub", old)
        self.assertNotEqual(self.login("tester", old).returncode, 0)

    def test_a_wrong_principal_cert_is_rejected(self):
        self.add(principals=["sudoer"])
        self.issue()
        cert = self.certs / "box-ca.cert1.cert"
        self.assertEqual(self.login("sudoer", cert).returncode, 0, "the cert is good for its own principal")
        self.assertNotEqual(self.login("tester", cert).returncode, 0)

    def test_ca_check_probe_sees_the_trusted_ca(self):
        self.add()
        rec, cred = self.view()
        run = lambda r, argv: subprocess.run(["docker", "exec", self.NAME, *argv], capture_output=True, text=True).stdout  # noqa: E731
        lines = cred_ca.ca_check(rec, cred, resolver=self.vault, certs_dir=self.certs, probe=run)
        self.assertTrue(lines[-1].endswith(": trusted"), lines[-1])


class CR69Additive(CA):
    def test_production_needs_no_extra_gate_and_nothing_is_revoked(self):
        self.add("prod-box", type=None)
        res = self.issue("prod-box")
        self.assertEqual(self.view("prod-box")[0]["level"], "production")
        self.assertEqual(res["serial"], 1)
        self.assertEqual([c for c in self.vault.calls if c[0] != "get"], [], "no put, no delete: additive")
        self.assertEqual([r["event"] for r in self.audit_lines()], ["cred_issue"])

    def test_frozen_contact_vault_and_actor_gates_still_apply(self):
        self.add("a-frozen")
        self.inv.set_lock("a-frozen", "frozen")
        self.add("a-never", contact="never")
        self.add("a-ok")
        cases = [("a-frozen", OP, "frozen"), ("a-never", OP, "contact_never"), ("a-ok", AGENT, "not_operator"),
                 ("a-ok", {"kind": "webhook"}, "not_operator")]
        for name, actor, reason in cases:
            with self.assertRaises(cred_ca.Refused) as cm:
                self.issue(name, actor=actor)
            self.assertEqual(cm.exception.reason, reason)
        for state in ("locked", "unreachable"):
            with self.assertRaises(cred_ca.Refused) as cm:
                self.issue("a-ok", resolver=FakeVault({CA_REF: CA_PEM}, state=state))
            self.assertEqual(cm.exception.reason, f"vault_{state}")
        self.inv.cred_retire("a-ok", "cert1")
        with self.assertRaises(cred_ca.Refused):
            self.issue("a-ok")
        self.assertEqual(self.vault.calls, [])
        self.assertFalse(self.certs.exists())

    def test_the_operator_turns_signing_on_from_the_command_line(self):
        self.inv.add("box-cli", "board-a", "ssh", "dev", contact="on-request", operator=True)
        self.assertEqual(self.cli("cred", "add", "box-cli", "cert1", "--kind", "ssh-cert", "--ref", CA_REF, "--login-user", "tester")[0], 0)
        self.assertIn("no ca configuration", self.cli("cred", "issue", "box-cli", "cert1", "--yes")[1], "off until it is set up")
        rc, out = self.cli("cred", "ca", "box-cli", "cert1", "--signer", "vault", "--pubkey", f"{self.subject}.pub")
        self.assertEqual(rc, 0, out)
        self.assertIn("signer vault, principals tester, validity 8h, automatic renewal off", out)
        rc, out = self.cli("cred", "ca", "box-cli", "cert1", "--validity", "1h", "--auto-renew", "on")
        self.assertIn("validity 1h, automatic renewal on", out)
        rc, out = self.cli("cred", "issue", "box-cli", "cert1", "--yes")
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.info("box-cli.cert1.cert")["principals"], ["tester"])
        self.assertIn("automatic renewal off", self.cli("cred", "ca", "box-cli", "cert1", "--auto-renew", "off")[1])

    def test_a_setup_that_could_not_sign_is_refused_and_not_stored(self):
        self.add()
        before = self.view()[1]["ca"]
        for args, text in ((("--validity", "48h"), "maximum"), (("--principal", "*"), "principals"),
                           (("--pubkey", "/nowhere.pub"), "not readable"), (("--pubkey", str(self.subject)), "single public key"),
                           (("--signer", "command"), "argv")):
            rc, out = self.cli("cred", "ca", "box-ca", "cert1", *args)
            self.assertEqual((rc, text in out), (1, True), out)
        self.assertEqual(self.view()[1]["ca"], before)
        self.inv.cred_add("box-ca", {"id": "key1", "kind": "ssh-key", "vault_ref": "horos/k"})
        self.assertIn("--kind ssh-cert", self.cli("cred", "ca", "box-ca", "key1", "--signer", "vault")[1])

    def test_the_command_line_signs_with_the_vault_the_operator_configured(self):
        self.add()
        self.cli("cred", "list")  # loads the plugin
        injected = cli._state.pop("cred_vault", None)
        self.addCleanup(lambda: cli._state.update(cred_vault=injected))
        with mock.patch.object(cli.cred_vault_mod, "from_settings", return_value=self.vault):
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                self.assertEqual(hw("cred", "issue", "box-ca", "cert1", "--yes"), 0, out.getvalue())
                self.assertEqual(hw("cred", "ca-check", "box-ca"), 0)
        self.assertNotIn("unavailable", out.getvalue())

    def test_no_agent_tool_shows_the_signer_command(self):
        from horos import tools
        self.add(signer="command", command=["sign", "--token", "s3cr3t-token"])
        self.cli("cred", "list")  # loads the plugin
        for name, args in (("hw_list", {}), ("hw_board", {"board": "board-b"}), ("hw_lock", {"lock": "frozen"}), ("hw_report", {}),
                           ("hw_cred_list", {}), ("hw_cred_due", {}), ("hw_cred_plan", {"id": "cert1"})):
            said = tools.HANDLERS[name]({"machine": "box-ca", **args})
            self.assertNotIn("s3cr3t-token", said, name)
        self.assertIn("cert1", tools.HANDLERS["hw_list"]({}))

    def test_turning_signing_on_is_audited_without_the_command(self):
        self.add()
        done = self.cli("cred", "ca", "box-ca", "cert1", "--signer", "command", "--sign-with", "sign --token s3cr3t-token", "--host-certs",
                        "on", "--host-principal", "box-ca.lan")
        self.assertEqual(done[0], 0, done[1])
        line = next(x for x in self.audit_lines() if x["event"] == "cred_ca")
        self.assertEqual((line["signer"], line["principals"], line["auto"]), ("command", ["tester"], False))
        self.assertNotIn("s3cr3t-token", json.dumps(self.audit_lines()) + done[1])
        self.assertEqual(self.view()[1]["ca"]["host_principals"], ["box-ca.lan"])
        self.assertEqual(self.cli("cred", "ca", "box-ca", "cert1", "--host-certs", "off")[0], 0)
        self.assertIs(self.view()[1]["ca"]["host_certs"], False)
        self.assertIn("principals", self.cli("cred", "ca", "box-ca", "cert1", "--host-certs", "on", "--host-principal", "NO_NAME")[1])
        self.inv.cred_retire("box-ca", "cert1")
        self.assertIn("is retired", self.cli("cred", "ca", "box-ca", "cert1", "--auto-renew", "on")[1])

    def test_a_relative_key_path_and_a_note_without_its_last_line_break_still_sign(self):
        self.add()
        here = os.getcwd()
        self.addCleanup(os.chdir, here)
        os.chdir(Path(self.subject).parent)
        self.assertEqual(self.cli("cred", "ca", "box-ca", "cert1", "--pubkey", f"{Path(self.subject).name}.pub")[0], 0)
        os.chdir("/")
        self.issue(resolver=FakeVault({CA_REF: CA_PEM.rstrip(b"\n") if isinstance(CA_PEM, bytes) else CA_PEM.rstrip("\n")}))

    def test_two_credentials_never_share_a_file(self):
        names = {cred_ca.cert_path("/c", {"id": m}, {"id": c}, host) for m, c, host in (
            ("web", "one-login", False), ("web-one", "login", False), ("web", "k", True), ("web", "k-host", False))}
        self.assertEqual(len(names), 4)

    def test_two_machines_may_use_one_credential_id(self):
        self.add()
        self.add("box-two")
        self.issue()
        self.issue("box-two")
        self.assertEqual(self.info("box-ca.cert1.cert")["key_id"], "horos:box-ca:cert1:1")
        self.assertEqual(self.info("box-two.cert1.cert")["key_id"], "horos:box-two:cert1:1")

    def test_cli_issue_confirms_prints_and_refuses_with_exit_3(self):
        self.add()
        self.assertEqual(self.cli("cred", "issue", "box-ca", "cert1", ui=terminal(None))[0], 3)
        rc, out = self.cli("cred", "issue", "box-ca", "cert1", "--yes")
        self.assertEqual(rc, 0, out)
        self.assertIn("serial=1 principals=tester", out)
        self.add("box-fz")
        self.inv.set_lock("box-fz", "frozen")
        rc, out = self.cli("cred", "issue", "box-fz", "cert1", "--yes")
        self.assertEqual(rc, 3)
        self.assertIn("refused: frozen", out)
        denied = [r for r in self.audit_lines() if r["event"] == "cred_denied"]
        self.assertEqual([(r["reason"], r["actor"]["provider"]) for r in denied], [("frozen", "cli")])


class CR70Renewal(CA):
    def setUp(self):
        super().setUp()
        self.t0 = datetime.datetime.now(datetime.timezone.utc).timestamp()
        self.now = self.t0
        auto, manual = {"auto": True}, {"auto": False}
        self.add("dev-auto", rotation=auto)
        self.add("dev-manual", rotation=manual)
        self.add("prod-auto", type=None, rotation=auto)
        self.inv.add("rs-auto", "board-a", "ssh", "restricted", contact="on-request", operator=True)
        self.inv.cred_add("rs-auto", self.cred(rotation=auto))
        self.add("frozen-auto", rotation=auto)
        self.inv.set_lock("frozen-auto", "frozen")

    def pass_at(self, hours, vault=None):
        self.now = self.t0 + hours * 3600
        return cred_ca.renew_due(self.inv, resolver=vault or self.vault, audit=self.audit, certs_dir=self.certs,
                                 clock=lambda: self.now)

    def test_only_auto_non_production_unfrozen_with_a_ready_vault_and_the_clock_decides(self):
        self.assertEqual(self.pass_at(0), [("dev-auto", "cert1", "issued")])
        self.assertEqual(self.pass_at(1), [], "fresh cert: not within half its validity of the end")
        self.assertEqual(self.pass_at(5), [("dev-auto", "cert1", "issued")])
        locked = FakeVault({CA_REF: CA_PEM}, state="locked")
        self.assertEqual(self.pass_at(14, locked), [])
        self.assertEqual(locked.calls, [])
        self.assertEqual(self.pass_at(14), [("dev-auto", "cert1", "issued")])
        serials = {m: self.view(m)[1]["ca"].get("serial") for m in ("dev-auto", "dev-manual", "prod-auto", "rs-auto", "frozen-auto")}
        self.assertEqual(serials, {"dev-auto": 3, "dev-manual": None, "prod-auto": None, "rs-auto": None, "frozen-auto": None})
        lines = [r for r in self.audit_lines() if r["event"] == "cred_issue"]
        self.assertEqual(len(lines), 3)
        self.assertTrue(all(r["actor"] == {"kind": "scheduler"} and r["machine"] == "dev-auto" for r in lines))

    def test_a_failing_signer_is_audited_with_a_fixed_reason_and_does_not_stop_the_pass(self):
        self.vault.items[CA_REF] = b"not a key"
        self.assertEqual(self.pass_at(0), [("dev-auto", "cert1", "failed")])
        denied = [r for r in self.audit_lines() if r["event"] == "cred_denied"]
        self.assertEqual([(r["reason"], r["actor"]) for r in denied], [("issue_failed", {"kind": "scheduler"})])

    def test_the_scheduler_route_wiring_runs_the_pass(self):
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import gated_app
        api = gated_app.load_plugin_api()
        rt = api.reset_runtime()
        rt.inventory_path, rt.data_dir, rt.cred_vault = self.path, self.data, self.vault
        rt.clock = lambda: self.t0
        self.assertEqual(rt.pump_renewals(), [("dev-auto", "cert1", "issued")])
        self.assertEqual(len(list((self.data / "certs").glob("*.cert1.cert"))), 1)


class CR71Expires(CA):
    def test_expires_and_status_come_from_the_issued_cert(self):
        self.add(rotation={"interval_days": 30})
        rec, cred = self.view()
        today = datetime.date(2026, 12, 21)
        self.assertEqual(credentials.status(cred, today), "expired")
        res = self.issue()
        rec, cred = self.view()
        self.assertEqual(cred["expires"], self.info()["not_after"].date().isoformat())
        self.assertEqual(cred["expires"], res["not_after"][:10])
        self.assertEqual(cred["last_rotated"], datetime.datetime.now(datetime.timezone.utc).date().isoformat())
        self.assertTrue(cred["fingerprint"].startswith("SHA256:"))
        self.assertNotEqual(credentials.status(cred, cred_ca.datetime.date.fromisoformat(cred["expires"])), "expired")
        self.assertEqual(oct((self.certs / "box-ca.cert1.cert").stat().st_mode & 0o777), "0o644")


class CR72CaCheck(CA):
    def test_prints_the_checklist_and_changes_nothing(self):
        self.add()
        rec, cred = self.view()
        before = self.snapshot()
        asked = []
        for output, want in (("trustedusercakeys /etc/ssh/ca_user.pub\n", "trusted"), ("trustedusercakeys none\n", "not trusted"),
                             ("port 22\n", "unknown")):
            lines = cred_ca.ca_check(rec, cred, resolver=self.vault, certs_dir=self.certs,
                                     probe=lambda r, argv, o=output: asked.append(argv) or o)
            self.assertTrue(lines[-1].split("): ", 1)[1].startswith(want), lines[-1])
        text = "\n".join(lines)
        self.assertIn(CA_LINE, lines)
        self.assertIn("AuthorizedPrincipalsFile", text)
        self.assertIn("holding: tester", text)
        self.assertIn(f"CertificateFile {self.certs / 'box-ca.cert1.cert'}", text)
        self.assertEqual(asked, [("sshd", "-T")] * 3)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual({c[0] for c in self.vault.calls}, {"get"})

    def snapshot(self):
        tree = sorted(str(p.relative_to(self.tmp)) for p in self.tmp.rglob("*") if "subject" not in p.name and p.parent != self.scan)
        return self.path.read_bytes(), tree

    def test_cli_prints_the_same_checklist_with_no_transport_noted(self):
        self.add()
        before = self.snapshot()
        rc, out = self.cli("cred", "ca-check", "box-ca")
        self.assertEqual(rc, 0, out)
        self.assertIn(CA_LINE, out)
        self.assertIn("trust probe (sshd -T): not run", out)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.cli("cred", "ca-check", "box-ca", "--id", "nope")[0], 1)

    def test_a_command_signer_without_a_public_key_line_says_so(self):
        self.add(signer="command", command=["true"])
        rec, cred = self.view()
        self.assertIn("(unavailable: ca.public_key is not set)", cred_ca.ca_check(rec, cred, resolver=self.vault, certs_dir=self.certs))


class CR73HostCerts(CA):
    def test_host_certs_only_when_enabled_with_validated_host_principals(self):
        self.add()
        with self.assertRaisesRegex(HorosError, "not enabled"):
            self.issue(host=True)
        self.inv.cred_edit("box-ca", "cert1", {"ca": self.ca(host_certs=True)})
        res = self.issue(host=True)
        info = self.info("box-ca.cert1.host.cert")
        self.assertEqual((info["type"], info["principals"], res["type"]), ("host", ["box-ca"], "host"))
        self.assertEqual((info["not_after"] - info["not_before"]).total_seconds(), 90 * 86400 + 300)
        self.assertEqual(self.view()[1]["expires"], "2020-01-01", "a host cert does not touch the user cert's expiry")
        self.assertEqual(self.issue()["serial"], 2, "one serial counter per credential")
        self.assertEqual(self.info()["type"], "user")

    def test_bad_host_principals_and_validity_are_refused(self):
        for bad in (["*.example.test"], ["Bad Name"], ["a b"], ["-x"], ["x;y"], ["a", "a"]):
            self.add(f"h{abs(hash(str(bad)))}", host_certs=True, host_principals=bad)
            with self.assertRaises(HorosError, msg=repr(bad)):
                self.issue(f"h{abs(hash(str(bad)))}", host=True)
        self.add("h-long", host_certs=True, host_validity="400d")
        with self.assertRaises(HorosError):
            self.issue("h-long", host=True)


class KeyLifetime(CA):
    """The CA key, in any form, is masked while an issue runs and gone when it ends."""

    def test_no_form_of_the_ca_key_remains_after_an_issue_that_succeeds_or_fails(self):
        self.add()
        during, real = [], cred_ca.inspect_cert

        def inspect(text, proc):  # runs after the key was closed: the operation is not over yet
            during.append(set(forms(CA_PEM)) <= set(self.vault.redactor._forms))
            return real(text, proc)

        with mock.patch.object(cred_ca, "inspect_cert", inspect):
            self.issue()
        self.assertEqual(during, [True])
        self.assertFalse(set(forms(CA_PEM)) & set(self.vault.redactor._forms))
        self.vault.items[CA_REF] = b"not a key"
        with self.assertRaises(HorosError):
            self.issue()
        self.assertFalse(set(forms("not a key")) & set(self.vault.redactor._forms))

    def test_no_form_of_the_ca_key_remains_after_its_public_line_was_read(self):
        self.add()
        cred_ca.ca_public_line(self.view()[1], self.vault)
        self.assertFalse(set(forms(CA_PEM)) & set(self.vault.redactor._forms))


class CR74Canary(CA):
    def test_ca_key_and_canary_are_in_no_artefact(self):
        secret = canary()
        logs = []
        handler = logging.Handler()
        handler.emit = lambda record: logs.append(record.getMessage())
        root = logging.getLogger()
        old = root.level
        root.setLevel(logging.DEBUG)
        root.addHandler(handler)
        self.addCleanup(root.removeHandler, handler)
        self.addCleanup(root.setLevel, old)
        self.add()
        self.issue()
        self.vault.items[CA_REF] = secret.encode()
        with self.assertRaises(HorosError) as cm:
            self.issue()
        failure = str(cm.exception)
        self.vault.items[CA_REF] = CA_PEM
        rc, out = self.cli("cred", "issue", "box-ca", "cert1", "--yes")
        self.assertEqual(rc, 0, out)
        rc2, out2 = self.cli("cred", "ca-check", "box-ca")
        files = [p.read_bytes() for p in self.tmp.rglob("*") if p.is_file() and "subject" not in p.name]
        artefacts = [failure, out, out2, "\n".join(logs), *files]
        self.assertTrue(any(f.startswith(b"ssh-ed25519-cert") for f in files), "the cert was among the scanned files")
        for art in artefacts:
            self.assertFalse(key_material(art))
        assert_no_secret(self, secret, *artefacts)
        assert_no_secret(self, CA_PEM, *artefacts)


class CR69CR71Routes(CredEnv):
    """The dashboard route: plan, nonce and issue, on the production-class box-a (issue adds no extra gate)."""

    def setUp(self):
        super().setUp()
        self.subject = self.tmp / "subject"
        keygen(self.subject)
        self.rt.cred_vault = FakeVault({CA_REF: CA_PEM})
        self.inv.cred_add("box-a", {"id": "cert1", "kind": "ssh-cert", "vault_ref": CA_REF, "login_user": "u",
                                    "created": "2026-01-01", "expires": "2020-01-01",
                                    "ca": {"signer": "vault", "pubkey": f"{self.subject}.pub"}})

    def issue(self, c, entity="box-a", **body):
        base = f"/api/plugins/horos/machines/{entity}/credentials/cert1"
        plan = c.post(f"{base}/plan").json()
        nonce = c.post(f"{base}/nonce", json={"confirm": True}).json()["nonce"]
        return c.post(f"{base}/issue", json={"plan_id": plan["plan_id"], "nonce": nonce, **body})

    def test_issue_nonce_and_plan_each_refuse_a_changed_destination(self):
        c = self.client()
        base = "/api/plugins/horos/machines/box-a/credentials/cert1"
        plan_id = c.post(f"{base}/plan").json()["plan_id"]
        nonce = c.post(f"{base}/nonce", json={"confirm": True}).json()["nonce"]
        (self.rt.home / ".ssh/config").write_text("Host box-a\n  Port 2222\n")
        for reason in ("destination_changed", "plan_stale"):
            r = c.post(f"{base}/issue", json={"plan_id": plan_id, "nonce": nonce})
            self.assertEqual(r.json()["detail"], reason)
            if reason == "destination_changed":
                nonce = c.post(f"{base}/nonce", json={"confirm": True}).json()["nonce"]
        self.assertFalse(self.rt.certs_dir().joinpath("box-a.cert1.cert").exists())

    def test_issue_writes_the_public_cert_updates_expires_and_audits_the_operator(self):
        c = self.client()
        r = self.issue(c)
        self.assertEqual(r.status_code, 200, r.text)
        body = r.json()
        self.assertEqual((body["principals"], body["serial"], body["type"]), (["u"], 1, "user"))
        assert_no_secret_shape(self, r.text)
        cert = self.rt.data_dir / "certs" / "box-a.cert1.cert"
        self.assertEqual(oct(cert.stat().st_mode & 0o777), "0o644")
        row = next(x for x in c.get("/api/plugins/horos/credentials").json()["credentials"] if x["id"] == "cert1")
        self.assertEqual(row["expires"], body["not_after"][:10])
        self.assertNotEqual(row["status"], "expired")
        issued = [x for x in self.audit_lines() if x["event"] == "cred_issue"]
        self.assertEqual([(x["serial"], x["actor"]["kind"], x["signer"]) for x in issued], [(1, "operator", "vault")])

    def test_refusals_are_typed_and_the_plan_and_nonce_are_single_use(self):
        c = self.client()
        base = "/api/plugins/horos/machines/box-a/credentials/cert1"
        self.assertEqual(c.post(f"{base}/issue").json()["detail"], "plan_required")
        nonce = c.post(f"{base}/nonce", json={"confirm": True}).json()["nonce"]
        plan = c.post(f"{base}/plan").json()
        self.assertEqual(c.post(f"{base}/issue", json={"plan_id": plan["plan_id"], "nonce": nonce}).status_code, 200)
        again = c.post(f"{base}/issue", json={"plan_id": plan["plan_id"], "nonce": nonce})
        self.assertEqual((again.status_code, again.json()["detail"]), (403, "nonce_invalid"))
        stale = c.post(f"{base}/plan").json()  # the issue above changed the record: an older plan is stale
        self.inv.cred_edit("box-a", "cert1", {"purpose": "changed"})
        n2 = c.post(f"{base}/nonce", json={"confirm": True}).json()["nonce"]
        r = c.post(f"{base}/issue", json={"plan_id": stale["plan_id"], "nonce": n2})
        self.assertEqual((r.status_code, r.json()["detail"]), (403, "plan_stale"))
        self.rt.cred_vault = FakeVault({CA_REF: CA_PEM}, state="locked")
        self.assertEqual(self.issue(c).json()["detail"], "vault_locked")
        self.inv.set_lock("box-a", "frozen")
        self.assertEqual(self.issue(c).json()["detail"], "frozen")
        self.assertEqual([x["reason"] for x in self.audit_lines() if x["event"] == "cred_denied"],
                         ["plan_stale", "vault_locked", "frozen"])


if __name__ == "__main__":
    unittest.main()
