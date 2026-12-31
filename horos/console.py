"""Horos Console core (spec rev 2, sec 2-4). Stdlib only, no Hermes imports.

Pure rules (validation, button resolution, cookie-only rule, nonce, limits, audit) plus a
session runner with an injected spawner. Nothing here is a Hermes tool: a session is opened only
by the dashboard routes in ``dashboard/plugin_api.py`` after a confirmed click.
"""

from __future__ import annotations

import asyncio
import fcntl
import glob
import itertools
import json
import os
import re
import secrets
import signal
import time
import uuid
from pathlib import Path
from urllib.parse import urlsplit

ALIAS_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")
ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
KINDS = ("ssh", "url")
URL_MAX = 2048
NONCE_TTL_S = 30
FIRST_FRAME_S = 5
SPAWN_ENV_KEYS = ("HOME", "USER", "LOGNAME", "LANG")
SPAWN_PATH = "/usr/bin:/bin"

# Defaults; config may only lower them (sec 2.4).
DEFAULT_LIMITS = {"idle_timeout_s": 900, "max_session_s": 14400,
                  "max_sessions_per_user": 2, "max_sessions_global": 4}


class ConsoleRefused(Exception):
    """A request refused with an HTTP status and a stable reason string."""

    def __init__(self, status, reason):
        super().__init__(reason)
        self.status, self.reason = status, reason


# -- validation ----------------------------------------------------------
def valid_alias_syntax(alias) -> bool:
    return isinstance(alias, str) and bool(ALIAS_RE.fullmatch(alias))


def valid_url(url) -> bool:
    if not isinstance(url, str) or not url or len(url) > URL_MAX:
        return False
    if any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in url):
        return False
    try:
        parts = urlsplit(url)
        host = parts.hostname
        parts.port  # noqa: B018 - raises ValueError on a bad port
    except ValueError:
        return False
    if parts.scheme != "https" or not parts.netloc or not host:
        return False
    return "@" not in parts.netloc


_QUOTED = r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\''
CONFIG_QUOTED = re.compile(_QUOTED)
CONFIG_WORD = re.compile(r"(?:" + _QUOTED + r"|\\.|[^\s\"'\\])+|\S")


def _config_words(rest: str) -> list:
    """The arguments of an ssh config line, quoted as ssh reads them, up to a word that starts a comment."""
    words = itertools.takewhile(lambda w: not w.startswith("#"), CONFIG_WORD.findall(rest))
    return [re.sub(r'\\(["\'\\ ])', r"\1", CONFIG_QUOTED.sub(lambda m: m.group()[1:-1], w)) for w in words]


def _host_tokens(path: Path, ssh_dir: Path, seen: set, depth: int, out: set):
    if depth > 8 or path in seen:
        return
    seen.add(path)
    try:
        lines = path.read_text(errors="replace").splitlines()
    except OSError:
        return
    for raw in lines:
        line = raw.strip()
        m = re.match(r"(?i)^(host|include)(?:\s+|\s*=\s*)(.+)$", line)
        if not m:
            continue
        key, rest = m.group(1).lower(), m.group(2).strip()
        if key == "host":
            for tok in _config_words(rest):
                if not any(c in tok for c in "*?!"):
                    out.add(tok)
        else:
            for pat in _config_words(rest):
                pat = os.path.expanduser(pat)
                if not os.path.isabs(pat):
                    pat = str(ssh_dir / pat)  # relative Include is relative to ~/.ssh
                for hit in sorted(glob.glob(pat)):
                    _host_tokens(Path(hit), ssh_dir, seen, depth + 1, out)


def ssh_config_aliases(home=None, include_dir=None) -> set:
    """Literal ``Host`` tokens of <home>/.ssh/config and its Includes. Read only; never runs ssh.

    ``include_dir``: where ssh itself resolves a *relative* Include (always the passwd home's ~/.ssh, whatever
    $HOME says); default is <home>/.ssh.
    """
    home = Path(home or os.environ.get("HOME") or os.path.expanduser("~"))
    ssh_dir = home / ".ssh"
    out: set = set()
    _host_tokens(ssh_dir / "config", Path(include_dir) if include_dir else ssh_dir, set(), 0, out)
    return out


def validate_console(console):
    """-> (kinds, ssh_alias, url, warnings). Bad pieces are dropped with a warning."""
    warnings, kinds = [], []
    if console in (None, {}):
        return [], None, None, warnings
    if not isinstance(console, dict):
        return [], None, None, ["console must be a mapping"]
    for k in sorted(set(console) - {"kinds", "ssh_alias", "url"}):
        warnings.append(f"unknown console field {k!r} ignored")
    raw = console.get("kinds") or []
    if not isinstance(raw, list):
        warnings.append("console.kinds must be a list")
        raw = []
    for k in raw:
        if k in KINDS:
            if k not in kinds:
                kinds.append(k)
        else:
            warnings.append(f"unknown console kind {k!r} ignored")
    alias, url = console.get("ssh_alias"), console.get("url")
    if alias is not None and not valid_alias_syntax(alias):
        warnings.append("console.ssh_alias is not an allowed alias")
        alias = None
    if url is not None and not valid_url(url):
        warnings.append("console.url must be a plain https url")
        url = None
    return kinds, alias, url, warnings


# -- button resolution (sec 2.1) ------------------------------------------
def buttons_for(entity: dict, *, gated: bool, aliases: set) -> list:
    """Buttons for one effective entity (``store.effective`` output). Reads data only.

    ssh: shown, or disabled with a reason when the dashboard is not in gated auth mode.
    """
    if (entity.get("contact") == "never" or entity.get("lock") == "frozen" or not entity.get("valid", True)
            or entity.get("console_mode") == "disabled"):
        return []
    kinds, alias, url, _w = validate_console(entity.get("console"))
    out = []
    if "ssh" in kinds and alias and alias in aliases:
        if gated:
            out.append({"kind": "ssh", "alias": alias, "enabled": True})
        else:
            out.append({"kind": "ssh", "alias": alias, "enabled": False,
                        "reason": "Console needs dashboard sign-in"})
    if "url" in kinds and url:
        out.append({"kind": "url", "url": url, "enabled": True})
    return out


# -- cookie-only rule (sec 2.5, N2) ----------------------------------------
_REFUSE_HEADERS = ("authorization", "x-hermes-session-token", "x-hermes-gateway-ticket")
_REFUSE_QUERY = ("token", "ticket", "relay_ticket")


def check_cookie_session(*, gated: bool, headers, query, cookie_present: bool, session,
                         token_authenticated=False, native_principal=None):
    """Raise ConsoleRefused(403, console_requires_cookie_session) unless this is a browser cookie session.

    The middleware does not record which leg set ``request.state.session``, so the plugin
    refuses every non-cookie credential it can see and requires a session cookie.
    """
    no = ConsoleRefused(403, "console_requires_cookie_session")
    if not gated or session is None or not cookie_present:
        raise no
    if token_authenticated or native_principal:
        raise no
    if getattr(session, "provider", None) == "session-token":  # the deployment's shared token: Hermes offers no sign-in with it
        raise no
    h = {k.lower() for k in headers}
    if any(name in h for name in _REFUSE_HEADERS):
        raise no
    if any(q in query for q in _REFUSE_QUERY):
        raise no


# -- limits ---------------------------------------------------------------
def effective_limits(cfg: dict | None) -> dict:
    """Config may only lower the defaults; a bad value falls back to the default."""
    out = dict(DEFAULT_LIMITS)
    for k, default in DEFAULT_LIMITS.items():
        v = (cfg or {}).get(k)
        if isinstance(v, int) and not isinstance(v, bool) and 1 <= v <= default:
            out[k] = v
    return out


# -- audit (sec 4) ----------------------------------------------------------
class AuditError(OSError):
    pass


class Audit:
    """Append-only JSONL, mode 0600. start is fsynced before spawn (fail closed). A write that fails leaves no line, not
    even part of one: the lock keeps other writers out until it is whole or gone."""

    def __init__(self, path):
        self.path = Path(path)

    def write(self, event: str, *, durable=True, **fields):
        rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "event": event, **fields}
        line = json.dumps(rec, sort_keys=True) + "\n"
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(str(self.path), os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                end, data = os.fstat(fd).st_size, line.encode()
                try:
                    while data:  # a short write is not an audit line yet
                        done = os.write(fd, data)
                        if not done:
                            raise OSError("nothing could be written")
                        data = data[done:]
                    if durable:
                        os.fsync(fd)
                except OSError:
                    os.ftruncate(fd, end)
                    raise
            finally:
                os.close(fd)
        except OSError as exc:
            raise AuditError(str(exc)) from exc
        return rec


# -- nonces and session registry ---------------------------------------------
class Registry:
    """Single-use, 30 s, session-bound nonces plus concurrency caps."""

    def __init__(self, limits: dict, clock=time.monotonic):
        self.limits, self.clock = limits, clock
        self._nonces: dict = {}
        self._active: dict = {}  # session_id -> user key

    def _purge(self):
        now = self.clock()
        for n in [n for n, r in self._nonces.items() if r["exp"] <= now]:
            del self._nonces[n]

    def issue(self, *, user_id, provider, entity_id, destination, credential_id=None, session_id=None) -> str:
        self._purge()
        user = (provider, user_id)
        per_user = sum(1 for u in self._active.values() if u == user) + \
            sum(1 for r in self._nonces.values() if r["user"] == user)
        total = len(self._active) + len(self._nonces)
        if per_user >= self.limits["max_sessions_per_user"] or total >= self.limits["max_sessions_global"]:
            raise ConsoleRefused(429, "too_many_sessions")
        nonce = secrets.token_urlsafe(32)
        # Each confirmed click owns its nonce and the session id its audit lines will carry (R2 item 6).
        self._nonces[nonce] = {"user": user, "entity_id": entity_id, "session_id": session_id or new_session_id(),
                               "destination": destination, "credential_id": credential_id,
                               "exp": self.clock() + NONCE_TTL_S}
        return nonce

    def claim(self, nonce, *, user_id, provider, credential_id=None):
        """Consume on first presentation (valid or not). -> the nonce record (entity_id, session_id) or None."""
        self._purge()
        rec = self._nonces.pop(nonce, None) if isinstance(nonce, str) else None
        if rec is None or rec["user"] != (provider, user_id) or rec["credential_id"] != credential_id:
            return None
        return rec

    @staticmethod
    def verify(claimed, destination):
        if claimed["destination"] != destination:
            raise ConsoleRefused(409, "destination_changed")

    def begin(self, session_id, user_id, provider):
        self._active[session_id] = (provider, user_id)

    def end(self, session_id):
        self._active.pop(session_id, None)


# -- session -----------------------------------------------------------------
def spawn_env(environ=None) -> dict:
    environ = os.environ if environ is None else environ
    env = {k: environ[k] for k in SPAWN_ENV_KEYS if k in environ}
    env["TERM"] = "xterm-256color"
    env["PATH"] = SPAWN_PATH
    if "SSH_AUTH_SOCK" in environ:
        env["SSH_AUTH_SOCK"] = environ["SSH_AUTH_SOCK"]
    return env


def spawn_argv(cfg: Path, alias: str) -> list:
    return ["ssh", "-F", str(cfg), "-o", "ControlPath=none", "--", alias]


def default_spawner(argv, env, cols=80, rows=24):
    """Real PTY spawn (ptyprocess). argv[0] is resolved on PATH=/usr/bin:/bin only."""
    import ptyprocess

    exe = None
    for d in SPAWN_PATH.split(":"):
        cand = os.path.join(d, argv[0])
        if os.access(cand, os.X_OK):
            exe = cand
            break
    if exe is None:
        raise FileNotFoundError(argv[0])
    return ptyprocess.PtyProcess.spawn([exe] + argv[1:], env=env, dimensions=(rows, cols))


RESIZE_RE = re.compile(rb"^\x1b\[RESIZE:(\d{1,4});(\d{1,4})\]$")


async def run_session(ws, proc, *, audit: Audit, base: dict, limits: dict, clock=time.monotonic, poll=1.0):
    """Pump bytes between an accepted websocket-like ``ws`` and a PTY ``proc``.

    ``ws`` needs ``receive()`` -> dict(bytes|text|disconnect) and ``send_bytes``/``send_text``/``close``.
    Writes exactly one ``end`` audit record, whatever the exit path.
    """
    loop = asyncio.get_running_loop()
    start = clock()
    last_in = [start]
    reason = {"v": "error"}
    done = asyncio.Event()

    def stop(r):
        if not done.is_set():
            reason["v"] = r
            done.set()

    async def pty_to_ws():
        while not done.is_set():
            try:
                data = await loop.run_in_executor(None, _read_chunk, proc)
            except EOFError:
                return stop("remote_exit")
            except Exception:  # noqa: BLE001
                return stop("error")
            if data:
                try:
                    await ws.send_bytes(data)
                except Exception:  # noqa: BLE001
                    return stop("client_close")

    async def ws_to_pty():
        while not done.is_set():
            try:
                msg = await ws.receive()
            except Exception:  # noqa: BLE001
                return stop("client_close")
            if msg.get("type") == "websocket.disconnect":
                return stop("client_close")
            data = msg.get("bytes")
            if data is None and msg.get("text") is not None:
                data = msg["text"].encode()
            if not data:
                continue
            last_in[0] = clock()
            m = RESIZE_RE.match(data)
            try:
                if m:
                    proc.setwinsize(max(1, min(int(m.group(2)), 1000)), max(1, min(int(m.group(1)), 2000)))
                else:
                    await loop.run_in_executor(None, proc.write, data)  # a big paste blocks while ssh is not reading
            except Exception:  # noqa: BLE001
                return stop("remote_exit")

    async def watchdog():
        while not done.is_set():
            await asyncio.sleep(poll)
            now = clock()
            if now - start >= limits["max_session_s"]:
                return stop("max_duration")
            if now - last_in[0] >= limits["idle_timeout_s"]:
                return stop("idle_timeout")

    tasks = [asyncio.ensure_future(f()) for f in (pty_to_ws, ws_to_pty, watchdog)]
    try:
        await done.wait()
    except asyncio.CancelledError:
        stop("server_shutdown")
        raise
    finally:
        for t in tasks:
            t.cancel()
        status = await loop.run_in_executor(None, _terminate, proc)
        dur = round(clock() - start, 3)
        try:
            audit.write("end", **base, end_reason=reason["v"], exit_status=status, duration_s=dur)
        except AuditError:
            import logging
            logging.getLogger(__name__).error("horos console: end audit write failed for %s", base.get("session_id"))
    return reason["v"], status


def _read_chunk(proc):
    return proc.read(4096)


def _terminate(proc, grace=5.0):
    """SIGHUP, then SIGKILL after the grace; returns the exit status (or None)."""
    try:
        if proc.isalive():
            proc.kill(signal.SIGHUP)
            end = time.monotonic() + grace
            while proc.isalive() and time.monotonic() < end:
                time.sleep(0.05)
            if proc.isalive():
                proc.kill(signal.SIGKILL)
        proc.wait()
    except Exception:  # noqa: BLE001
        pass
    return getattr(proc, "exitstatus", None)


def new_session_id() -> str:
    return str(uuid.uuid4())
