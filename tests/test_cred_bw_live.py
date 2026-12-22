"""R2-03 C2b live test: BwResolver against a disposable Vaultwarden with the real `bw` CLI (CR14-CR17, stdlib unittest).

Needs docker (the server, a node image with @bitwarden/cli when `bw` is not on the host, and an account
registration script run in that image). SKIPs with the reason when docker or the image is unavailable.
Run: TMPDIR=$(mktemp -d /tmp/horos.XXXXXX) python3 -m unittest discover -s tests -t .
"""

import json
import logging
import os
import shutil
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from horos import cred_vault  # noqa: E402
from horos.cred_vault import BwResolver, ItemMissing, Redactor, SecretBytes, VaultLocked, VaultServerMismatch  # noqa: E402
from tests.fake_vault import assert_no_secret, canary  # noqa: E402

BW_IMAGE = "horos-test-bwcli:1"
VW_IMAGE = "vaultwarden/server:latest"
EMAIL, PASSWORD = "op@example.test", "correct horse battery staple"
DOCKERFILE = "FROM node:22-slim\nRUN npm install -g @bitwarden/cli\nENV BITWARDENCLI_APPDATA_DIR=/data\nENTRYPOINT [\"bw\"]\n"
# Registration (bw has no register command): the web client's verify-then-finish flow with client-side KDF keys.
REGISTER_JS = r"""const c=require('crypto');
const [url,email,pw]=process.argv.slice(2);
const iter=600000;
const mk=c.pbkdf2Sync(pw,email.toLowerCase(),iter,32,'sha256');
const hash=c.pbkdf2Sync(mk,pw,1,32,'sha256').toString('base64');
const expand=(k,info)=>c.createHmac('sha256',k).update(Buffer.concat([Buffer.from(info),Buffer.from([1])])).digest();
const enc=expand(mk,'enc'),mac=expand(mk,'mac');
const encStr=(d,e,m)=>{const iv=c.randomBytes(16),ci=c.createCipheriv('aes-256-cbc',e,iv),ct=Buffer.concat([ci.update(d),ci.final()]);
return '2.'+iv.toString('base64')+'|'+ct.toString('base64')+'|'+c.createHmac('sha256',m).update(iv).update(ct).digest('base64')};
const sym=c.randomBytes(64);
const kp=c.generateKeyPairSync('rsa',{modulusLength:2048,publicKeyEncoding:{type:'spki',format:'der'},privateKeyEncoding:{type:'pkcs8',format:'der'}});
const post=(p,b)=>fetch(url+p,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(b)});
(async()=>{
const v=await post('/identity/accounts/register/send-verification-email',{email,name:'horos-test',receiveMarketingEmails:false});
const token=(await v.text()).replace(/"/g,'');
if(!v.ok){console.error('verify',v.status);process.exit(1)}
const r=await post('/identity/accounts/register/finish',{email,emailVerificationToken:token,masterPasswordHash:hash,masterPasswordHint:null,
userSymmetricKey:encStr(sym,enc,mac),userAsymmetricKeys:{publicKey:kp.publicKey.toString('base64'),encryptedPrivateKey:encStr(kp.privateKey,sym.subarray(0,32),sym.subarray(32))},
kdf:0,kdfIterations:iter});
if(!r.ok){console.error('finish',r.status,(await r.text()).slice(0,300));process.exit(1)}
})();
"""
WRAPPER = """#!/bin/sh
exec docker run --rm -i --user {uid}:{gid} --network container:{server} -e BW_SESSION -e BW_PASSWORD -e NODE_EXTRA_CA_CERTS=/ssl/cert.pem -v "{ssl}:/ssl:ro" -v "{data}:/data" {image} "$@"
"""


def wait_until(cond, what, timeout=90.0):
    """Bounded condition wait (no fixed sleep): poll ``cond`` until it holds or ``timeout`` passes."""
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if cond():
            return
        time.sleep(0.25)
    raise AssertionError(f"timed out waiting for {what}")


def docker(*args, **kw):
    return subprocess.run(["docker", *args], capture_output=True, text=True, **kw)


def alive(url):
    try:
        with urllib.request.urlopen(url + "/alive", timeout=2, context=ssl._create_unverified_context()):
            return True
    except OSError:
        return False


class LiveVaultwarden(unittest.TestCase):
    container = None
    tmp = None

    @classmethod
    def setUpClass(cls):
        if shutil.which("docker") is None or docker("info").returncode != 0:
            raise unittest.SkipTest("docker is not available (disposable Vaultwarden needs it)")
        cls.tmp = Path(tempfile.mkdtemp(prefix="horos-bwlive-"))
        try:
            cls._start()
        except unittest.SkipTest:
            cls._teardown()
            raise
        except BaseException:
            cls._teardown()
            raise

    @classmethod
    def _start(cls):
        if docker("image", "inspect", BW_IMAGE).returncode != 0:
            ctx = cls.tmp / "image"
            ctx.mkdir()
            (ctx / "Dockerfile").write_text(DOCKERFILE)
            built = docker("build", "-q", "-t", BW_IMAGE, str(ctx))
            if built.returncode != 0:
                raise unittest.SkipTest("cannot build the bw CLI image (node image / npm registry unreachable)")
        cls.ssl = cls.tmp / "ssl"
        cls.ssl.mkdir()
        cert = subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=localhost",
                               "-addext", "subjectAltName=DNS:localhost", "-keyout", str(cls.ssl / "key.pem"),
                               "-out", str(cls.ssl / "cert.pem")], capture_output=True)
        if cert.returncode != 0:
            raise unittest.SkipTest("openssl cannot make the throwaway TLS certificate")
        for f in cls.ssl.iterdir():
            f.chmod(0o644)
        cls.name = f"horos-vw-{uuid.uuid4().hex[:12]}"
        run = docker("run", "-d", "--name", cls.name, "-p", "127.0.0.1::443", "--tmpfs", "/data", "-v", f"{cls.ssl}:/ssl:ro",
                     "-e", "SIGNUPS_ALLOWED=true", "-e", "ROCKET_PORT=443", "-e", 'ROCKET_TLS={certs="/ssl/cert.pem",key="/ssl/key.pem"}', VW_IMAGE)
        if run.returncode != 0:
            raise unittest.SkipTest("cannot start the vaultwarden/server container (image unavailable)")
        cls.container = cls.name
        hostport = docker("port", cls.name, "443").stdout.split()[0].rsplit(":", 1)[1]
        wait_until(lambda: alive(f"https://127.0.0.1:{hostport}"), "vaultwarden to answer /alive")
        cls.url = "https://localhost"  # bw refuses plain http: the server serves a throwaway self-signed cert
        (cls.tmp / "reg.js").write_text(REGISTER_JS)
        reg = docker("run", "--rm", "--network", f"container:{cls.name}", "-e", "NODE_EXTRA_CA_CERTS=/ssl/cert.pem", "-v", f"{cls.ssl}:/ssl:ro", "-v", f"{cls.tmp}:/w:ro",
                     "--entrypoint", "node", BW_IMAGE, "/w/reg.js", cls.url, EMAIL, PASSWORD)
        assert reg.returncode == 0, f"account registration failed: {reg.stderr[-200:]}"
        cls.data = cls.tmp / "bwdata"
        cls.data.mkdir()
        cls.bw = cls.tmp / "bw"
        cls.bw.write_text(WRAPPER.format(uid=os.getuid(), gid=os.getgid(), data=cls.data, image=BW_IMAGE,
                                                  server=cls.name, ssl=cls.ssl))
        cls.bw.chmod(cls.bw.stat().st_mode | stat.S_IXUSR)
        env = {**os.environ, "BW_PASSWORD": PASSWORD}
        for args in (["config", "server", cls.url], ["login", EMAIL, "--passwordenv", "BW_PASSWORD", "--raw", "--nointeraction"]):
            out = subprocess.run([str(cls.bw), *args], env=env, capture_output=True, text=True)
            assert out.returncode == 0, f"bw {args[0]} failed: {out.stderr[-200:]}"
        cls.session = out.stdout.strip()

    @classmethod
    def _teardown(cls):
        if cls.container:
            docker("rm", "-f", cls.container)
        if cls.tmp:
            shutil.rmtree(cls.tmp, ignore_errors=True)

    @classmethod
    def tearDownClass(cls):
        cls._teardown()
        if cls.container:
            assert docker("ps", "-a", "-q", "--filter", f"name={cls.container}").stdout.strip() == ""

    def setUp(self):
        self.redactor = Redactor()
        self.environ = {"PATH": os.environ["PATH"], "HOME": os.environ["HOME"], "BW_SESSION": self.session}
        self.records = []
        h = logging.Handler(logging.DEBUG)
        h.emit = self.records.append
        root = logging.getLogger()
        old = root.level
        root.addHandler(h)
        root.setLevel(logging.DEBUG)
        self.addCleanup(lambda: (root.removeHandler(h), root.setLevel(old)))
        cred_vault.install(self.redactor)
        self.addCleanup(cred_vault.uninstall)

    def resolver(self, server=None):
        return BwResolver("vaultwarden", server=server or self.url, bw=str(self.bw), environ=self.environ,
                          redactor=self.redactor)

    def test_write_resolve_rewrite_and_no_leak(self):
        ref, first, second = f"horos/live-{uuid.uuid4().hex[:8]}", canary(), canary()
        r = self.resolver()
        self.assertEqual(cred_vault.vault_status(r), {"vault": "ready"})
        self.assertFalse(r.exists(ref))
        with self.assertRaises(ItemMissing):
            r.get(ref)
        meta = r.put_new_version(ref, SecretBytes(first))
        self.assertEqual(meta["name"], ref)
        self.assertEqual(sorted(meta), ["id", "name", "revisionDate"])
        with r.get(ref) as s:
            self.assertEqual(s.reveal(), first.encode())
        self.assertTrue(r.exists(ref))
        meta2 = r.put_new_version(ref, SecretBytes(second))
        self.assertEqual(meta2["id"], meta["id"])
        with r.get(ref) as s:
            self.assertEqual(s.reveal(), second.encode())
        logs = " ".join(rec.getMessage() for rec in self.records)
        tree = [p.read_bytes() for p in self.tmp.rglob("*")
                if p.is_file() and self.ssl not in p.parents]
        server_log = docker("logs", self.container)
        for value in (first, second):
            assert_no_secret(self, value, logs, server_log.stdout, server_log.stderr, *tree)
        self.assertNotIn(self.session, logs)

    def test_locked_and_wrong_server(self):
        locked = {**self.environ}
        del locked["BW_SESSION"]
        r = BwResolver("vaultwarden", server=self.url, bw=str(self.bw), environ=locked, redactor=self.redactor)
        self.assertEqual(cred_vault.vault_status(r), {"vault": "locked"})
        with self.assertRaises(VaultLocked):
            r.get("horos/none")
        other = self.resolver("https://vault.example.test")
        self.assertEqual(cred_vault.vault_status(other), {"vault": "server_mismatch"})
        with self.assertRaises(VaultServerMismatch):
            other.get("horos/none")


if __name__ == "__main__":
    unittest.main()
