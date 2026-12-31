"""The credentials suite with the certificate guide of INSTALL.md followed on the remote (a disposable machine with sudo)."""
import os, re, runpy, sys
sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parents[2]))
from e2e import checks_credentials as c
from e2e.core_support import ev

def hw(self, *a):
    rc, out, err = self.c.exec(["hermes", "hw", "cred", *a]); return rc, (out + err).strip()

def back(self):
    """The server answers again after a reload; says how long that took."""
    import time
    t = time.time()
    while time.time() - t < 30:
        if self.remote.sh("true")[0] == 0: return time.time() - t
        time.sleep(0.5)
    raise AssertionError("sshd did not come back after the reload")

def guide(self):
    self.need("vault"); D = c.DIR; ref = self.ref + "-ca"; M = c.MACHINE; said = []; user, addr = self.target().split("@")
    def cfg(*lines):
        body = ["Host cert-box", "  HostName " + addr, "  User " + user, "  IdentityFile %s/ident" % D, "  IdentitiesOnly yes", "  StrictHostKeyChecking accept-new", *lines]
        self.must("cat > %s/cfg <<'E'\n%s\nE" % (D, "\n".join(body)))
    ok = lambda *o: self.c.exec(["ssh", "-F", D + "/cfg", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", *o, "cert-box", "true"])[0] == 0
    proof = lambda: self.sh("ssh -F %s/cfg -v -o ControlPath=none cert-box true 2>&1 | grep 'Server accepts key.*CERT'" % D)[1].strip()  # step 6, verbatim
    root = lambda script: self.remote.ok("sudo -n sh -c '%s'" % script)
    AK = "~/.ssh/authorized_keys"; self.remote.ok("cp %s ~/ak.before" % AK)
    self.must("ssh-keygen -q -t ed25519 -N '' -C ident -f %s/ident" % D); pub = self.must("cat %s/ident.pub" % D)
    self.remote.ok("echo '%s' >> %s" % (pub, AK)); cfg(); assert ok(), "the plain key logs in"
    files = lambda: self.remote.ok("sudo -n sha256sum /etc/ssh/sshd_config; ls /etc/ssh /etc/ssh/sshd_config.d"); before = files()
    self.must("ssh-keygen -q -t ed25519 -N '' -C horos-ca -f %s/horos_ca" % D)  # 1
    self.py(c.SEED, self.vault.url, ref, D + "/horos_ca", session=True); self.must("rm %s/horos_ca" % D)
    rc, out = hw(self, "add", M, "login-cert", "--kind", "ssh-cert", "--ref", ref, "--login-user", user); assert rc == 0, out  # 2
    rc, out = hw(self, "ca", M, "login-cert", "--signer", "vault", "--pubkey", D + "/ident.pub"); assert rc == 0 and "validity 8h" in out, out
    rc, check = hw(self, "ca-check", M); assert rc == 0 and "unavailable" not in check, check
    line = next(x for x in check.splitlines() if x.startswith("ssh-ed25519 ")); cert = re.search(r"CertificateFile (\S+)", check).group(1)
    rc, out = hw(self, "issue", M, "login-cert", "--yes"); assert rc == 0 and "issued" in out, out
    cfg("  CertificateFile " + cert); assert ok() and proof() == "", "the check must stay silent while the machine does not trust the CA"
    said.append("before the machine trusts the CA: the login works with the plain key and the check of step 6 prints nothing")
    root("echo \"%s\" > /etc/ssh/horos_ca.pub; echo TrustedUserCAKeys /etc/ssh/horos_ca.pub > /etc/ssh/sshd_config.d/60-horos-ca.conf" % line)  # 3
    root("sshd -t && systemctl reload ssh"); back(self)  # 4
    assert "/etc/ssh/horos_ca.pub" in root("sshd -T | grep -i trustedusercakeys")
    got = proof(); assert "CERT" in got, got  # 6
    self.remote.ok("cp ~/ak.before %s" % AK); assert ok("-o", "ControlPath=none"), "certificates only"; cfg(); assert not ok("-o", "ControlPath=none"), "without the certificate nobody gets in now"
    said.append("after step 6 printed %r: the plain key removed, the certificate alone logs in" % got[:70])
    cfg("  CertificateFile " + cert); self.remote.ok("echo '%s' >> %s" % (pub, AK))  # off, 1
    cfg(); assert ok("-o", "ControlPath=none"), "off, 2: the plain key is back"
    rc, out = hw(self, "retire", M, "login-cert"); assert rc == 0, out
    root("rm /etc/ssh/horos_ca.pub /etc/ssh/sshd_config.d/60-horos-ca.conf && sshd -t && systemctl reload ssh"); back(self)
    assert ok("-o", "ControlPath=none") and files() == before; cfg("  CertificateFile " + cert); assert proof() == "", "the certificate must be worthless now"
    self.remote.ok("mv ~/ak.before %s" % AK); said.append("turned off in the order of the guide: never locked out, the certificate is no longer accepted, sshd's files as before")
    return ev("; ".join(said), limit=900)

c.Suite.ce11 = guide
sys.argv = ["e2e.run", "--suite", "credentials"]
runpy.run_module("e2e.run", run_name="__main__")
