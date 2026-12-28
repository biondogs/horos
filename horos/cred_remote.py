"""Horos rotation transport (R2-03 spec 8.2, 8.4, 14.1).

``Remote`` is the one interface the apply code sees (``list``, ``add``, ``remove``, ``restore`` on a machine's login
user key list file). ``AgentRemote`` is its only transport: the agent daemon's ``cred.*`` methods (operator decision
2026-12-21: no ssh fallback; a machine without a connected agent, or a daemon without the ``cred`` cap, refuses with
``needs_agent``). ``SshVerifier`` runs the verify logins: fixed argv, a fresh connection with no multiplexing, and,
for a key check, an isolated config that offers only the one identity. Every token is validated before a subprocess.
"""

from __future__ import annotations

import contextlib
import os
import re
import shutil
import subprocess
import tempfile

from . import agent
from .cred_keys import FP_RE, parse_pubkey
from .cred_vault import child_env
from .console import ALIAS_RE
from .store import AGENT_LIVE, CONNECTED, HorosError

CRED_CAP = "cred"
MARKER_RE = re.compile(r"^horos:[A-Za-z0-9._:@/+=-]{0,191}$")  # agentd marker / marker_prefix rule
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
DAEMON_CODES = ("conflict", "unmarked_line", "not_found", "unsupported", "invalid_params", "policy_denied", "internal")
REMOTE_CMD = ("id", "-un")  # spec 8.4: the login must succeed and name the expected user
TIMEOUT_S = 30
# ssh -G keys carried into an isolated verify config: where to connect and how to trust the host, nothing else.
_G_KEYS = ("hostname", "port", "user", "proxycommand", "proxyjump", "hostkeyalias", "userknownhostsfile",
           "globalknownhostsfile", "stricthostkeychecking", "hostkeyalgorithms", "addressfamily")
_G_BOOL = {"true": "yes", "false": "no"}
_G_PATHS = ("userknownhostsfile", "globalknownhostsfile")  # ssh -G prints these as an unquoted, space-joined list


class RemoteError(HorosError):
    """A transport refusal or failure; ``code`` is a fixed token, ``data`` only hashes/line numbers."""

    def __init__(self, code, data=None):
        super().__init__(code)
        self.code, self.data = code, data or {}


class NeedsAgent(RemoteError):
    def __init__(self, why):
        super().__init__("needs_agent", {"why": why})


class Remote:
    """Spec 8.2 interface over one machine's key list file. ``sha256`` is the hex hash of the whole file."""
    machine = None

    def list(self) -> dict:
        """-> ``{sha256, lines: [{n, fingerprint, marker}]}`` (public facts only)."""
        raise NotImplementedError

    def add(self, pubkey, marker, if_sha256) -> str:
        raise NotImplementedError

    def remove(self, fingerprint, marker_prefix, if_sha256) -> dict:
        """-> ``{sha256, removed}``."""
        raise NotImplementedError

    def restore(self, expect_sha256_after, backup) -> str:
        raise NotImplementedError


def _sha(value):
    if not isinstance(value, str) or not SHA256_RE.match(value):
        raise RemoteError("invalid_reply")
    return value


def _marker(value, what="marker"):
    if not isinstance(value, str) or not MARKER_RE.match(value) or (what == "marker" and value == "horos:"):
        raise RemoteError(f"invalid_{what}")
    return value


class AgentRemote(Remote):
    """The ``cred.*`` transport (agentd/DECISIONS.md "cred.*"). Caller kind ``operator``; ``ctx`` names
    the plan. Replies are reduced to hashes, fingerprints, markers and line numbers before anything sees them."""

    def __init__(self, machine, session, user=None, plan_id=""):
        self.machine, self.session, self.user, self.plan_id = machine, session, user, plan_id

    def _call(self, method, params):
        try:
            return self.session.call(method, params, caller=agent.caller("operator", "", self.plan_id, method)).result
        except agent.DestinationRefused as exc:
            raise RemoteError(exc.code) from exc
        except agent.RpcFailure as exc:
            code = exc.code if exc.code in DAEMON_CODES else "internal"
            data = exc.data if isinstance(exc.data, dict) else {}
            keep = {k: data[k] for k in ("sha256", "backup_sha256") if isinstance(data.get(k), str)
                    and SHA256_RE.match(data[k])}
            if isinstance(data.get("lines"), list):
                keep["lines"] = [n for n in data["lines"] if isinstance(n, int)]
            raise RemoteError(code, keep) from None
        except (agent.AgentError, OSError, ValueError):
            raise RemoteError("remote_unreachable") from None

    def list(self):
        res = self._call("cred.ak_list", {"user": self.user} if self.user else {})
        lines = []
        for line in res.get("lines") or []:
            fp = line.get("fingerprint")
            if not isinstance(fp, str) or not FP_RE.match(fp):
                raise RemoteError("invalid_reply")
            marker = line.get("marker")
            lines.append({"n": line.get("n"), "fingerprint": fp,
                          "marker": marker if isinstance(marker, str) and MARKER_RE.match(marker) else None})
        return {"sha256": _sha(res.get("sha256")), "lines": lines}

    def add(self, pubkey, marker, if_sha256):
        try:
            parse_pubkey(pubkey)
        except HorosError:
            raise RemoteError("invalid_public_key") from None
        params = {"pubkey": pubkey, "marker": _marker(marker), "if_sha256": _sha(if_sha256)}
        return _sha(self._call("cred.ak_add", params).get("sha256"))

    def remove(self, fingerprint, marker_prefix, if_sha256):
        if not isinstance(fingerprint, str) or not FP_RE.match(fingerprint):
            raise RemoteError("invalid_fingerprint")
        res = self._call("cred.ak_remove", {"fingerprint": fingerprint,
                                             "marker_prefix": _marker(marker_prefix, "marker_prefix"),
                                             "if_sha256": _sha(if_sha256)})
        removed = res.get("removed")
        return {"sha256": _sha(res.get("sha256")), "removed": removed if isinstance(removed, int) else 0}

    def restore(self, expect_sha256_after, backup):
        params = {"expect_sha256_after": _sha(expect_sha256_after), "backup": _sha(backup)}
        return _sha(self._call("cred.ak_restore", params).get("sha256"))


def for_machine(entity, pool_fn, *, user=None, plan_id="", confirmed=None) -> AgentRemote:
    """CR61: the agent transport when the record grants it, else ``needs_agent`` (no ssh fallback). ``pool_fn``
    returns the gateway's ``agent.Pool``; it is not touched for a machine that is not connected."""
    if entity.get("contact") != CONNECTED:
        raise NeedsAgent(f"contact is {entity.get('contact')}, not connected")
    if (entity.get("agent") or {}).get("state", "none") not in AGENT_LIVE:
        raise NeedsAgent(f"agent state is {(entity.get('agent') or {}).get('state', 'none')}")
    if user is not None and not USER_RE.match(user):
        raise RemoteError("invalid_user")
    pool = pool_fn()
    why = agent.access_refusal(entity, pool.env.aliases)
    if why:
        raise NeedsAgent(why)
    try:
        session = pool.pinned(entity, confirmed)
    except agent.DestinationRefused as exc:
        raise RemoteError(exc.code) from exc
    except agent.AgentRefused as exc:
        raise NeedsAgent(str(exc)) from None
    except (agent.AgentError, OSError):
        raise RemoteError("remote_unreachable") from None
    if CRED_CAP not in (session.hello.get("caps") or []):
        raise NeedsAgent("the agent daemon has no cred capability (upgrade the agent)")
    return AgentRemote(entity["machine"], session, user, plan_id)


# -- verify (spec 8.4) ---------------------------------------------------------------
def _quoted(path):
    path = str(path)
    if any(c in path for c in '"\r\n') or not path:
        raise RemoteError("invalid_path")
    return f'"{path}"'


def _path_list(value):
    """An ``ssh -G`` file list back to quoted config tokens: a path starts at / or ~, any other space is in the path."""
    paths = []
    for tok in value.split(" "):
        if paths and not tok.startswith(("/", "~")):
            paths[-1] += " " + tok
        else:
            paths.append(tok)
    return " ".join(_quoted(p) for p in paths if p)


class SshVerifier:
    """Spec 8.4 verify logins. ``cfg`` is the operator's checked ssh config. Every login is a fresh process with
    ``ControlMaster=no`` and ``ControlPath=none``; a key check writes an isolated config holding only the target's
    connection facts (from ``ssh -G``) and the one identity, because ``-o IdentityFile`` adds to the config's list."""

    def __init__(self, cfg, *, run=subprocess.run, tmp_root=None):
        self._cfg, self.run, self.tmp_root = cfg, run, tmp_root

    @property
    def cfg(self):
        """The config path; a callable is resolved on first use (a refused apply never reads the ssh config)."""
        if callable(self._cfg):
            self._cfg = self._cfg()
        return str(self._cfg)

    @staticmethod
    def _alias(alias):
        if not isinstance(alias, str) or not ALIAS_RE.fullmatch(alias):
            raise RemoteError("invalid_alias")
        return alias

    def resolve(self, alias, confirmed=None) -> dict:
        try:
            resolved = agent.resolve_destination(self.cfg, self._alias(alias), run=self.run)
        except agent.DestinationRefused as exc:
            raise RemoteError(exc.code) from exc
        if confirmed is not None and resolved.digest != confirmed:
            raise RemoteError("destination_changed")
        return {k: _G_BOOL.get(v, v) for k, v in resolved.options.items() if k in _G_KEYS and v and v != "none"}

    def expected_user(self, alias, login_user=None):
        return login_user or self.resolve(alias).get("user")

    def _ssh(self, cfg, alias):
        argv = ["ssh", "-F", str(cfg), "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "-o", "ConnectionAttempts=1",
                "-o", "ControlMaster=no", "-o", "ControlPath=none", "--", self._alias(alias), *REMOTE_CMD]
        try:
            r = self.run(argv, stdin=subprocess.DEVNULL, capture_output=True, env=child_env(), timeout=TIMEOUT_S)
        except subprocess.TimeoutExpired:
            return 255, "", "timeout"
        return r.returncode, r.stdout.decode("utf-8", "replace").strip(), r.stderr.decode("utf-8", "replace")

    @contextlib.contextmanager
    def _isolated(self, alias, *, agent_key=None, identity_file=None, confirmed=None):
        facts = self.resolve(alias, confirmed)
        d = tempfile.mkdtemp(prefix="cv-", dir=self.tmp_root)
        try:
            os.chmod(d, 0o700)
            lines = [f"Host {self._alias(alias)}"]
            lines += [f"  {k} {_path_list(v) if k in _G_PATHS else v}" for k, v in facts.items()
                      if "\n" not in v and "\r" not in v]
            lines += ["  IdentitiesOnly yes", "  PubkeyAuthentication yes", "  PasswordAuthentication no",
                      "  KbdInteractiveAuthentication no", "  CertificateFile none"]
            if agent_key is not None:
                lines += [f"  IdentityAgent {_quoted(agent_key.sock)}", f"  IdentityFile {_quoted(agent_key.pub_path)}"]
            else:
                lines += ["  IdentityAgent none", f"  IdentityFile {_quoted(identity_file)}"]
            cfg = os.path.join(d, "config")
            fd = os.open(cfg, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as fh:
                fh.write("\n".join(lines) + "\n")
            yield cfg
        finally:
            shutil.rmtree(d, ignore_errors=True)

    def key_logs_in(self, alias, expect_user, *, agent_key=None, identity_file=None, confirmed=None) -> bool:
        """Spec 8.4: a fresh login offering only this key; exit 0 and the expected user."""
        with self._isolated(alias, agent_key=agent_key, identity_file=identity_file, confirmed=confirmed) as cfg:
            rc, out, _err = self._ssh(cfg, alias)
        return rc == 0 and bool(expect_user) and out == expect_user

    def key_rejected(self, alias, identity_file, *, confirmed=None) -> bool:
        """Spec 8.4: after revoke the old key must be refused: exit 255 and ``Permission denied``."""
        with self._isolated(alias, identity_file=identity_file, confirmed=confirmed) as cfg:
            rc, _out, err = self._ssh(cfg, alias)
        return rc == 255 and "Permission denied" in err

    def alias_logs_in(self, alias, expect_user, *, confirmed=None) -> bool:
        """Spec 6.4 step 7: the normal alias path (the operator's config, which now names the new key file)."""
        if confirmed is not None:
            self.resolve(alias, confirmed)
        rc, out, _err = self._ssh(self.cfg, alias)
        return rc == 0 and bool(expect_user) and out == expect_user
