"""Real Hermes in a local Docker container with this plugin mounted, a signed-in webapp session and an ssh remote.

Setup is the image's documented path (Hermes docs: user-guide/docker.md "Running the Webapp"): `gateway run` under s6, the
webapp bound on 0.0.0.0 (which engages the sign-in gate) and the bundled `basic` username/password provider configured
by HERMES_DASHBOARD_BASIC_AUTH_* env. The session comes from the real POST /auth/password-login route.
"""
import json
import os
import secrets
import shutil
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
PLUGIN_SRC = REPO / "horos"
IMAGE_DEFAULT = "nousresearch/hermes-agent:v1.1.1"
WEBAPP_PORT = 9120
HOME = "/opt/data"
PLUGIN_DIR = HOME + "/plugins/horos"
KEY_PATH = HOME + "/.ssh/e2e_key"
USERNAME = "e2e"
PYTHON = "/opt/hermes/.venv/bin/python"
ENABLE_IN_CONFIG = (
    "import yaml,pathlib;p=pathlib.Path('" + HOME + "/config.yaml');c=yaml.safe_load(p.read_text()) or {};"
    "c.setdefault('plugins',{})['enabled']=['horos'];p.write_text(yaml.safe_dump(c))")
READY_TIMEOUT_S = 180

CONFIG_YAML = """kanban:
  dispatch_in_gateway: false
webapp:
  enabled: true
  host: 0.0.0.0
  port: %d
""" % WEBAPP_PORT

SSH_CONFIG = """Host e2e-remote
  HostName {host}
  User {user}
  IdentityFile %s
  IdentitiesOnly yes
  BatchMode yes
  ConnectTimeout 5
  StrictHostKeyChecking accept-new

Host e2e-down
  HostName 192.0.2.1
  User {user}
  IdentityFile %s
  IdentitiesOnly yes
  BatchMode yes
  ConnectTimeout 5
  StrictHostKeyChecking accept-new
""" % (KEY_PATH, KEY_PATH)


class E2EError(RuntimeError):
    pass


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def remote_from_env():
    """(user, host, key_path) from HOROS_E2E_REMOTE / HOROS_E2E_KEY; None when neither is set (local-only
    suites run without a remote); E2EError when only one half is set or the key is unreadable."""
    remote, key = os.environ.get("HOROS_E2E_REMOTE", ""), os.environ.get("HOROS_E2E_KEY", "")
    user, at, host = remote.partition("@")
    if not (user and at and host):
        if not remote and not key:
            return None
        raise E2EError("set HOROS_E2E_REMOTE=user@host")
    if not key or not os.path.isfile(key):
        raise E2EError("set HOROS_E2E_KEY to a readable private key file")
    return user, host, key


def docker(*argv, check=True, input=None):
    r = subprocess.run(["docker", *argv], capture_output=True, text=True, input=input)
    if check and r.returncode != 0:
        raise E2EError("docker %s failed (%d): %s" % (" ".join(argv[:2]), r.returncode, r.stderr.strip()[-400:]))
    return r


class HermesContainer:
    def __init__(self, name, port=None, image=None):
        self.name = name
        self.port = port or free_port()
        self.image = image or os.environ.get("HOROS_E2E_IMAGE") or IMAGE_DEFAULT
        self.password = secrets.token_urlsafe(24)
        self._cookie = None
        self._tmp = None
        self.enable_via = None
        self.enable_error = ""

    @property
    def base(self):
        return "http://127.0.0.1:%d" % self.port

    def start(self):
        remote = remote_from_env()
        self.remote_configured = remote is not None
        self._tmp = Path(tempfile.mkdtemp(prefix="horos-e2e-"))
        try:
            self._create(*(remote or (None, None, None)))
            docker("start", self.name)
            self._wait_ready()
            self._own_ssh_files()
            self._enable_plugin()
        except BaseException:
            self.stop()
            raise
        return self

    def _create(self, user, host, key):
        env_file = self._tmp / "env"
        env_file.write_text("HERMES_KANBAN_DISPATCH_IN_GATEWAY=0\nHERMES_DASHBOARD_BASIC_AUTH_USERNAME=%s\n"
                            "HERMES_DASHBOARD_BASIC_AUTH_PASSWORD=%s\n" % (USERNAME, self.password))
        env_file.chmod(0o600)
        docker("create", "--name", self.name, "-p", "127.0.0.1:%d:%d" % (self.port, WEBAPP_PORT),
               "--env-file", str(env_file), "-v", "%s:%s:ro" % (self._plugin_tree(), PLUGIN_DIR), self.image,
               "gateway", "run")
        files = self._tmp / "files"
        (files / ".ssh").mkdir(parents=True)
        (files / "config.yaml").write_text(CONFIG_YAML)
        if key:  # a remote is configured: give the container its ssh alias and key
            (files / ".ssh" / "config").write_text(SSH_CONFIG.format(host=host, user=user))
            shutil.copyfile(key, files / ".ssh" / "e2e_key")
            for p in (files / ".ssh" / "config", files / ".ssh" / "e2e_key"):
                p.chmod(0o600)
        docker("cp", str(files / "config.yaml"), "%s:%s/config.yaml" % (self.name, HOME))
        docker("cp", str(files / ".ssh"), "%s:%s/.ssh" % (self.name, HOME))
        env_file.unlink()

    def _plugin_tree(self):
        """The files an install would ship (tracked + untracked-not-ignored), never e2e-out/ or caches: the install
        scan in `plugins validate` reads every file under the plugin dir."""
        out = subprocess.run(["git", "-C", str(PLUGIN_SRC), "ls-files", "-co", "--exclude-standard", "-z"],
                             capture_output=True, check=True).stdout.decode()
        tree = self._tmp / "plugin"
        for rel in filter(None, out.split("\0")):
            src = PLUGIN_SRC / rel
            if src.is_file():
                (tree / rel).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, tree / rel)
        return tree

    def _own_ssh_files(self):
        rc, out, err = self.exec(["chown", "-R", "hermes:hermes", HOME + "/.ssh", HOME + "/config.yaml"], user="root")
        if rc != 0:
            raise E2EError("chown of copied files failed: %s" % (err or out)[-300:])

    def _wait_ready(self, timeout=READY_TIMEOUT_S):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self._status() == 200 and self._providers_ready():
                return
            if docker("inspect", "-f", "{{.State.Running}}", self.name, check=False).stdout.strip() != "true":
                raise E2EError("container exited before the webapp answered:\n" + self.logs()[-1500:])
            time.sleep(1)
        raise E2EError("webapp not ready after %ds:\n%s" % (timeout, self.logs()[-1500:]))

    def _status(self):
        try:
            with urllib.request.urlopen(self.base + "/api/auth/providers", timeout=3) as r:
                return r.status
        except urllib.error.HTTPError as e:
            return e.code
        except OSError:
            return 0

    def _providers_ready(self):
        with urllib.request.urlopen(self.base + "/api/auth/providers", timeout=3) as r:
            return any(p["name"] == "basic" for p in json.load(r)["providers"])

    def _enable_plugin(self):
        """`hermes plugins enable horos`. A refusal is recorded (enable_error) and the smoke check fails on it; the
        plugin stays disabled unless HOROS_E2E_ENABLE_FALLBACK=1 lists it in plugins.enabled to run the other suites."""
        rc, out, err = self.exec(["hermes", "plugins", "enable", "horos"], timeout=600)  # Hermes re-locks its packages over the network
        if rc == 0:
            self.enable_via = "cli"
        else:
            self.enable_error = err or out
            if os.environ.get("HOROS_E2E_ENABLE_FALLBACK") != "1":
                self.enable_via = "refused"
                return
            self.enable_via = "config"
            rc, out, err = self.exec([PYTHON, "-c", ENABLE_IN_CONFIG])
            if rc != 0:
                raise E2EError("cannot enable horos in config.yaml: %s" % (err or out)[-400:])
        self.restart_gateway()

    def restart_gateway(self):
        """`hermes gateway restart` (re-reads config and the home's .env), then wait for the plugin routes."""
        rc, out, err = self.exec(["hermes", "gateway", "restart"])
        if rc != 0:
            raise E2EError("hermes gateway restart failed: %s" % (err or out)[-400:])
        self._cookie = None
        self._wait_restarted()

    def _wait_restarted(self):
        deadline = time.monotonic() + READY_TIMEOUT_S
        while time.monotonic() < deadline:
            if self._status() == 200 and self.http("GET", "/api/plugins/horos/entities")[0] == 200:
                return
            time.sleep(1)
        raise E2EError("horos routes not served after gateway restart:\n" + self.logs()[-1500:])

    def exec(self, argv, user="hermes", timeout=120):
        """Run argv inside the container (as the image's `hermes` user): (returncode, stdout, stderr)."""
        r = subprocess.run(["docker", "exec", "-u", user, self.name, *argv], capture_output=True, text=True,
                           timeout=timeout)
        return r.returncode, r.stdout, r.stderr

    def logs(self):
        r = docker("logs", self.name, check=False)
        return r.stdout + r.stderr

    def login(self):
        """POST the real /auth/password-login route; keep the hermes_session_* cookies it sets."""
        req = urllib.request.Request(
            self.base + "/auth/password-login", method="POST",
            data=json.dumps({"provider": "basic", "username": USERNAME, "password": self.password}).encode(),
            headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=30) as r:
            cookies = [c.split(";", 1)[0] for c in r.headers.get_all("Set-Cookie") or []]
        if not any(c.startswith("hermes_session_") for c in cookies):
            raise E2EError("login set no hermes_session_* cookie (got %s)" % [c.split("=")[0] for c in cookies])
        self._cookie = "; ".join(cookies)

    def http(self, method, path, body=None, signed_in=True):
        """(status, parsed JSON or raw text). ``signed_in=False`` sends no cookie."""
        if signed_in and self._cookie is None:
            self.login()
        headers = {"Cookie": self._cookie} if signed_in else {}
        data = None
        if body is not None:
            data, headers["Content-Type"] = json.dumps(body).encode(), "application/json"
        req = urllib.request.Request(self.base + path, method=method, data=data, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                status, raw = r.status, r.read()
        except urllib.error.HTTPError as e:
            status, raw = e.code, e.read()
        try:
            return status, json.loads(raw)
        except ValueError:
            return status, raw.decode("utf-8", "replace")

    def stop(self):
        docker("rm", "-f", "-v", self.name, check=False)
        if self._tmp:
            shutil.rmtree(self._tmp, ignore_errors=True)
