"""A disposable Vaultwarden plus the real `bw` CLI for the credentials suite (R2-03 C2b backend, no host install).

The server runs in its own container on a private docker network, serving a throwaway self-signed certificate for its
own container name; the Hermes container joins that network. `bw` is the node bundle copied out of the image the live
test builds (`horos-test-bwcli:1`) and run by the Hermes image's own node. Logging in happens inside the Hermes
container, and the session key reaches the gateway only through the home's .env (gateway restart), never an argv.
"""
import shutil
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

from e2e.lib import HOME, REPO, E2EError, docker

BW_DIR = HOME + "/bwcli"
BW_DATA = HOME + "/bwdata"
BW_WRAPPER = ("#!/bin/sh\nexport NODE_EXTRA_CA_CERTS=%s/cert.pem BITWARDENCLI_APPDATA_DIR=%s\n"
              "exec node %s/build/bw.js \"$@\"\n" % (BW_DIR, BW_DATA, BW_DIR))
ENV_FILE = HOME + "/.env"
READY_TIMEOUT_S = 90


def _live():
    """Constants shared with the C2b live test (image names, account, the registration script)."""
    sys.path.insert(0, str(REPO))
    from tests import test_cred_bw_live as live  # noqa: E402
    return live


def _alive(url):
    try:
        with urllib.request.urlopen(url + "/alive", timeout=2, context=ssl._create_unverified_context()):
            return True
    except OSError:
        return False


class Vaultwarden:
    def __init__(self, run_id):
        self.name = "horos-e2e-vw-%s" % run_id
        self.net = "horos-e2e-net-%s" % run_id
        self.url = "https://" + self.name
        self.tmp = self.session = None
        self.live = _live()

    def start(self):
        live = self.live
        self.tmp = Path(tempfile.mkdtemp(prefix="horos-e2e-vw-"))
        ssl_dir = self.tmp / "ssl"
        ssl_dir.mkdir()
        if docker("image", "inspect", live.BW_IMAGE, check=False).returncode != 0:
            ctx = self.tmp / "image"
            ctx.mkdir()
            (ctx / "Dockerfile").write_text(live.DOCKERFILE)
            docker("build", "-q", "-t", live.BW_IMAGE, str(ctx))
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=" + self.name,
                        "-addext", "subjectAltName=DNS:" + self.name, "-keyout", str(ssl_dir / "key.pem"),
                        "-out", str(ssl_dir / "cert.pem")], capture_output=True, check=True)
        for f in ssl_dir.iterdir():
            f.chmod(0o644)
        docker("network", "create", self.net)
        docker("run", "-d", "--name", self.name, "--network", self.net, "-p", "127.0.0.1::443", "--tmpfs", "/data",
               "-v", "%s:/ssl:ro" % ssl_dir, "-e", "SIGNUPS_ALLOWED=true", "-e", "ROCKET_PORT=443",
               "-e", 'ROCKET_TLS={certs="/ssl/cert.pem",key="/ssl/key.pem"}', live.VW_IMAGE)
        port = docker("port", self.name, "443").stdout.split()[0].rsplit(":", 1)[1]
        deadline = time.monotonic() + READY_TIMEOUT_S
        while not _alive("https://127.0.0.1:%s" % port):
            if time.monotonic() > deadline:
                raise E2EError("vaultwarden did not answer /alive within %ds" % READY_TIMEOUT_S)
            time.sleep(0.5)
        (self.tmp / "reg.js").write_text(live.REGISTER_JS)
        docker("run", "--rm", "--network", self.net, "-e", "NODE_EXTRA_CA_CERTS=/ssl/cert.pem", "-v", "%s:/ssl:ro" % ssl_dir,
               "-v", "%s:/w:ro" % self.tmp, "--entrypoint", "node", live.BW_IMAGE, "/w/reg.js", self.url, live.EMAIL,
               live.PASSWORD)

    def install_cli(self, c):
        """Join the Hermes container to the network and give it `bw` (node bundle + the server's certificate)."""
        docker("network", "connect", self.net, c.name)
        holder = "%s-cli" % self.name
        docker("create", "--name", holder, self.live.BW_IMAGE)
        try:
            docker("cp", holder + ":/usr/local/lib/node_modules/@bitwarden/cli", str(self.tmp / "cli"))
        finally:
            docker("rm", "-f", holder, check=False)
        docker("cp", str(self.tmp / "cli"), "%s:%s" % (c.name, BW_DIR))
        docker("cp", str(self.tmp / "ssl" / "cert.pem"), "%s:%s/cert.pem" % (c.name, BW_DIR))
        (self.tmp / "bw").write_text(BW_WRAPPER)
        docker("cp", str(self.tmp / "bw"), "%s:/usr/local/bin/bw" % c.name)
        for argv in (["chmod", "755", "/usr/local/bin/bw"], ["chown", "-R", "hermes:hermes", BW_DIR],
                     ["install", "-d", "-o", "hermes", "-g", "hermes", "-m", "700", BW_DATA]):
            rc, out, err = c.exec(argv, user="root")
            if rc != 0:
                raise E2EError("%s failed: %s" % (argv[0], (err or out)[-300:]))

    def login(self, c):
        """`bw config server`, `bw login`; the session key goes into the home's .env (0600) and the gateway restarts."""
        rc, out, err = c.exec(["bw", "config", "server", self.url])
        if rc != 0:
            raise E2EError("bw config server failed: %s" % (err or out)[-300:])
        rc, out, err = c.exec(["env", "BW_PASSWORD=" + self.live.PASSWORD, "bw", "login", self.live.EMAIL,
                               "--passwordenv", "BW_PASSWORD", "--raw", "--nointeraction"])
        if rc != 0 or not out.strip():
            raise E2EError("bw login failed: %s" % (err or out)[-300:])
        self.session = out.strip()
        self.set_session(c, self.session)

    def set_session(self, c, session):
        """Write (or, with None, clear) BW_SESSION in the home's .env and restart the gateway so it re-reads it."""
        body = "" if session is None else "BW_SESSION=%s\n" % session
        f = self.tmp / "env"
        f.write_text(body)
        f.chmod(0o600)
        docker("cp", str(f), "%s:%s" % (c.name, ENV_FILE))
        rc, out, err = c.exec(["sh", "-c", "chown hermes:hermes %s && chmod 600 %s" % (ENV_FILE, ENV_FILE)], user="root")
        if rc != 0:
            raise E2EError("chown of .env failed: %s" % (err or out)[-300:])
        c.restart_gateway()

    def stop(self, c):
        docker("network", "disconnect", "-f", self.net, c.name, check=False)
        docker("rm", "-f", "-v", self.name, self.name + "-cli", check=False)
        docker("network", "rm", self.net, check=False)
        if self.tmp:
            shutil.rmtree(self.tmp, ignore_errors=True)

    def leftovers(self):
        """`docker ps -a` and network lines that still name this run's server or network (must be empty)."""
        ps = docker("ps", "-a", "--filter", "name=" + self.name, "--format", "{{.Names}}").stdout.split()
        nets = docker("network", "ls", "--filter", "name=" + self.net, "--format", "{{.Name}}").stdout.split()
        return ps + nets
