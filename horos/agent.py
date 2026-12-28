"""Horos agent client (R2-01 M2): framing (8.1), handshake (8.2), bridge argv (9.1), access (5.2), pool.

Stdlib only. Framing matches agentd/src/proto.rs byte for byte. Nothing is spawned unless the record grants agent
access and the bridge argv validates; nothing is sent unless the client-side policy pre-check passes.
"""

from __future__ import annotations

import contextlib
import hashlib
import itertools
import json
import os
import socket
import stat
import struct
import subprocess
import threading
import time
import uuid
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Callable, NamedTuple

from . import host, permissions
from .agent_policy import PolicyDenied, check_policy, policy_sha256
from .console import ALIAS_RE, spawn_env
from .store import AGENT_LIVE, BIN_RE, CONNECTED, HorosError, data_dir

PROTOCOL = 1
CLIENT = "horos/r2"
MAX_PAYLOAD = 1 << 20
HEADER = 5  # kind (1) + stream (4); the length field covers it plus the payload
JSON, DATA, END = 0, 1, 2
AGENT = {"kind": "agent"}
GATEWAY = {"kind": "gateway"}
PURPOSES = ("tool", "stats", "install", "upgrade", "uninstall")


class AgentError(Exception):
    """Base for every refusal or failure of the agent client."""


class AgentRefused(AgentError):
    """The record does not grant agent access for this purpose (5.2)."""


def refusal_text(code: str) -> str:
    if code == "destination_unresolved":
        return "destination_unresolved: ssh could not resolve the alias from the config file; check the file and its Includes"
    return code


class DestinationRefused(AgentRefused):
    """A stable wire token, with setup advice for the CLI and tools."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(refusal_text(code))


class FrameError(AgentError):
    """A frame broke the 8.1 rules; the connection is unusable."""


class HandshakeError(AgentError):
    """The daemon's hello did not satisfy 8.2 (protocol, or a policy push that did not take)."""


class ShaMismatch(HandshakeError):
    """The binary answering is not the pinned one: someone replaced it, so tools refuse (8.2)."""


class RpcFailure(AgentError):
    def __init__(self, code, message, data=None):
        super().__init__(f"{code}: {message}")
        self.code, self.data = code, data


class BridgeDown(AgentError):
    """9.1: the bridge never produced a reply - ssh could not connect or the daemon died. Carries ssh's last stderr
    and the bridge process's exit status (None while still running or unknown)."""

    def __init__(self, message, stderr="", returncode=None):
        super().__init__(message)
        self.stderr = stderr
        self.returncode = returncode


class Reply(NamedTuple):
    result: dict
    streams: dict


def encode_frame(kind: int, stream: int, payload: bytes = b"") -> bytes:
    if kind not in (JSON, DATA, END) or len(payload) > MAX_PAYLOAD:
        raise RpcFailure("too_large", "a message to the daemon may be 1 MiB at most; nothing was sent")
    return struct.pack(">IBI", len(payload) + HEADER, kind, stream) + payload


def _read_exact(f, n):
    data = f.read(n)
    if len(data) != n:
        raise FrameError("connection ended inside a frame")
    return data


def read_frame(f):
    """-> (kind, stream, payload), or None on a clean end before a new frame."""
    first = f.read(4)
    if not first:
        return None
    (length,) = struct.unpack(">I", first + _read_exact(f, 4 - len(first)))
    if length < HEADER or length > MAX_PAYLOAD + HEADER:
        raise FrameError(f"frame length {length} outside 5..{MAX_PAYLOAD + HEADER}")
    kind, stream = struct.unpack(">BI", _read_exact(f, HEADER))
    if kind not in (JSON, DATA, END):
        raise FrameError(f"unknown frame kind {kind}")
    return kind, stream, _read_exact(f, length - HEADER)


def stream_frames(stream: int, data: bytes) -> bytes:
    chunks = [encode_frame(DATA, stream, data[i:i + MAX_PAYLOAD]) for i in range(0, len(data), MAX_PAYLOAD)]
    return b"".join(chunks) + encode_frame(END, stream)


def caller(kind="agent", profile="", session="", tool=""):
    return {"kind": kind, "profile": profile, "session": session, "tool": tool}


def hermes_profile():
    """13.1: Hermes passes a tool handler no profile kwarg; host.py names the calling profile. Outside Hermes (the MCP
    server) there is none: "" matches no narrowing entry."""
    return host.profile()


def caller_from_kwargs(kwargs, tool=""):
    """The caller label for an agent tool handler's ``**kwargs`` (agentd/DECISIONS.md, 13.1)."""
    return caller("agent", hermes_profile(), kwargs.get("session_id") or kwargs.get("task_id") or "", tool)


class Connection:
    """One framed RPC connection: sequential calls, events queued in ``events``.

    ``start_reader()`` moves frame reading to a background thread for event-driven connections
    (9.1 stats.subscribe): events land in ``events``, replies in an inbox the calls wait on.
    """

    def __init__(self, rfile, wfile, closer=lambda: None, sock=None):
        self._r, self._w, self._closer = rfile, wfile, closer
        self._sock = sock
        self._lock, self._next_id, self._next_stream = threading.Lock(), 0, 0
        self.events, self.broken = [], False
        self._cv, self._inbox, self._reader = threading.Condition(), [], False
        self.stderr_tail = lambda: ""  # spawn_bridge replaces this with the ssh stderr drain (9.1: keep the last error)
        self.returncode = lambda: None  # spawn_bridge replaces this with proc.poll() (9.1: 255 means ssh failed)

    @classmethod
    def from_socket(cls, path):
        sock = socket.socket(socket.AF_UNIX)
        try:
            sock.connect(str(path))
        except OSError:
            sock.close()
            raise
        return cls(sock.makefile("rb"), sock.makefile("wb"), sock.close, sock)

    def new_stream(self) -> int:
        """A stream id never used before on this connection: the daemon refuses data after a stream's end."""
        with self._lock:
            self._next_stream += 1
            return self._next_stream

    def start_reader(self):
        """Background frame reader for a subscribed connection: heartbeats land in ``events`` without a call."""
        self._reader = True

        def loop():
            try:
                while not self.broken:
                    frame = read_frame(self._r)
                    if frame is None:
                        break
                    kind, _stream, payload = frame
                    if kind != JSON:
                        continue  # a subscribed connection carries no data streams
                    msg = json.loads(payload)
                    with self._cv:
                        (self.events if "event" in msg else self._inbox).append(msg)
                        self._cv.notify_all()
            except (OSError, FrameError, ValueError):
                pass
            self.broken = True
            with self._cv:
                self._cv.notify_all()

        host.worker("horos-events", loop).start()

    def call(self, method, params=None, *, caller=AGENT, streams=None, request_id=None) -> Reply:
        with self._lock:
            try:
                return self._call(method, params, caller, streams or {}, request_id)
            except (OSError, FrameError):
                self.broken = True
                raise

    def _call(self, method, params, caller, streams, request_id):
        self._next_id += 1
        ctx = {"request_id": request_id or uuid.uuid4().hex, "caller": caller}
        msg = {"id": self._next_id, "method": method, "params": params or {}, "ctx": ctx}
        out = b"".join(stream_frames(s, data) for s, data in streams.items())
        self._w.write(out + encode_frame(JSON, 0, json.dumps(msg).encode()))
        self._w.flush()
        inbound = {}
        if self._reader:
            with self._cv:
                while True:
                    for i, reply in enumerate(self._inbox):
                        if reply.get("id") == self._next_id:
                            del self._inbox[i]
                            break
                    else:
                        if self.broken:
                            raise FrameError("connection closed before the reply")
                        self._cv.wait(0.2)
                        continue
                    break
        else:
            while True:
                frame = read_frame(self._r)
                if frame is None:
                    raise FrameError("connection closed before the reply")
                kind, stream, payload = frame
                if kind != JSON:
                    inbound.setdefault(stream, bytearray()).extend(payload)
                    continue
                reply = json.loads(payload)
                if "event" in reply:
                    self.events.append(reply)
                elif reply.get("id") != self._next_id:
                    raise FrameError(f"reply id {reply.get('id')!r} does not match request {self._next_id}")
                else:
                    break
        if "error" in reply:
            e = reply["error"]
            raise RpcFailure(e["code"], e["message"], e.get("data"))
        return Reply(reply["result"], {s: bytes(b) for s, b in inbound.items()})

    def abort(self):
        """Ends the bridge under a call another thread is still waiting in; close() would wait for that call."""
        self.broken = True
        if self._sock is not None:
            with contextlib.suppress(OSError):
                self._sock.shutdown(socket.SHUT_RDWR)
        self._closer()

    def close(self):
        self.broken = True
        with self._cv:
            self._cv.notify_all()
        if self._sock is not None:  # wake a blocked reader before closing the makefiles it holds
            with contextlib.suppress(OSError):
                self._sock.shutdown(socket.SHUT_RDWR)
        for part in (self._w, self._r):
            with contextlib.suppress(OSError):
                part.close()
        self._closer()


ANSWER_S = 15  # a short question to a machine: ssh's own connect timeout, the handshake and the answer


def within(seconds, spawn, work):
    """``work(spawn)`` for a question that must not hang on a daemon or network that stopped answering: after ``seconds``
    its bridges are ended and the machine counts as not reached."""
    opened, box, lock = [], {}, threading.Lock()

    def dial(argv):
        conn = spawn(argv)
        with lock:
            opened.append(conn)
            late = "late" in box
        if late:
            conn.abort()
        return conn

    def go():
        try:
            box["result"] = work(dial)
        except Exception as exc:  # noqa: BLE001 - raised again in the caller below
            box["error"] = exc

    worker = host.worker("horos-question", go)
    worker.start()
    worker.join(seconds)
    if worker.is_alive():
        with lock:
            box["late"] = True
        for conn in opened:
            conn.abort()
        raise BridgeDown(f"no answer within {seconds:g} s")
    if isinstance(box.get("error"), OSError):
        raise BridgeDown(str(box["error"]) or "the bridge ended") from box["error"]
    if "error" in box:
        raise box["error"]
    return box["result"]


MUX_PERSIST_S = 60  # an idle master lives this long: a revoked key stops opening channels soon after its last use
_SUN_MAX = 100  # sun_path is 104 (macOS) / 108 (Linux); ssh binds <dir>/<socket name>.<16 random> before renaming
_SOCK_LEN = 12 + 1 + 40  # <state and destination key>-<%C: 40 hex>


def _mux_candidates():
    return (data_dir() / "mux", Path(f"/tmp/horos-mux-{os.getuid()}"))


def mux_dir(candidates=None):
    """The private ssh control dir: the first candidate that is, or is made, a real 0700 dir owned by this uid.
    A pre-existing dir that fails a check (symlink, other owner, group/other bits) is skipped, never repaired."""
    for d in candidates or _mux_candidates():
        d = Path(d)
        # BIN_RE's charset: ssh would split a ControlPath at a space and expand a %
        if not BIN_RE.fullmatch(str(d)) or len(str(d)) + 1 + _SOCK_LEN + 17 > _SUN_MAX:
            continue
        try:
            d.parent.mkdir(parents=True, exist_ok=True)
            with contextlib.suppress(FileExistsError):
                d.mkdir(mode=0o700)
            st = os.lstat(d)
        except OSError:
            continue
        if stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid() and not st.st_mode & 0o077:
            return d
    return None


class Resolved(NamedTuple):
    digest: str
    options: dict[str, str]

    @property
    def address(self) -> str:
        host = self.options["hostname"]
        if ":" in host:
            host = f"[{host}]"
        return f"{self.options['user']}@{host}:{self.options['port']}"


def resolve_destination(cfg: str | Path, alias: str, *, run=None, env=None) -> Resolved:
    """Bind the alias and every effective option, including settings from Include files. ``env``: what the ssh that follows
    runs with, when that is not the bridge's own."""
    if not isinstance(alias, str) or not ALIAS_RE.fullmatch(alias):
        raise DestinationRefused("destination_unresolved")
    run = run or subprocess.run
    try:
        result = run(["ssh", "-G", "-F", str(cfg), "--", alias], stdin=subprocess.DEVNULL,
                     capture_output=True, env=env or spawn_env(), timeout=5)
    except (OSError, subprocess.TimeoutExpired, ValueError) as exc:
        raise DestinationRefused("destination_unresolved") from exc
    lines = result.stdout.decode("utf-8", "replace").splitlines()
    options = dict(line.split(" ", 1) for line in lines if " " in line)
    if result.returncode or not all(options.get(k) for k in ("hostname", "user", "port")):
        raise DestinationRefused("destination_unresolved")
    return Resolved(hashlib.sha256(alias.encode() + b"\0" + result.stdout).hexdigest(), options)


def destination(cfg: str | Path, alias: str, *, env=None) -> str:
    return resolve_destination(cfg, alias, env=env).digest


def mux_options(target: str, candidates=None) -> list:
    """Keep state directories separate even when both profiles need the short /tmp fallback."""
    d = mux_dir(candidates)
    if d is None:
        return ["-o", "ControlPath=none"]
    key = hashlib.sha256(os.fsencode(data_dir().resolve()) + b"\0" + target.encode()).hexdigest()[:12]
    return ["-o", "ControlMaster=auto", "-o", f"ControlPath={d}/{key}-%C", "-o", f"ControlPersist={MUX_PERSIST_S}s"]


def ssh_argv(cfg, alias, *remote, target=None) -> list:
    """9.1: the fixed ssh prefix (checked config, no prompts, bounded connect, mux) every agent command shares."""
    if not isinstance(alias, str) or not ALIAS_RE.fullmatch(alias):
        raise AgentError(f"ssh alias {alias!r} is not an allowed alias")
    mux = mux_options(target or destination(cfg, alias))
    return ["ssh", "-F", str(cfg), "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "-o", "ConnectionAttempts=1",
            "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=3", *mux, "--", alias, *remote]


def bridge_argv(cfg, alias, bin_path, *, target=None) -> list:
    """9.1: the fixed bridge argv. Only validated tokens reach the remote shell; a bad one runs nothing."""
    if not isinstance(alias, str) or not ALIAS_RE.fullmatch(alias):
        raise AgentError(f"ssh alias {alias!r} is not an allowed alias")
    if not isinstance(bin_path, str) or not BIN_RE.fullmatch(bin_path):
        raise AgentError(f"agent.bin must match {BIN_RE.pattern} (got {bin_path!r})")
    return ssh_argv(cfg, alias, bin_path, "bridge", target=target)


def spawn_bridge(argv) -> Connection:
    proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, env=spawn_env())
    tail: list = []  # 9.1: ssh's last error must survive, so stderr is drained instead of discarded

    def drain():
        for line in proc.stderr:
            tail.append(line.decode("utf-8", "replace"))
            if len(tail) > 20:
                del tail[0]

    host.worker("horos-bridge-stderr", drain).start()

    def reap():
        proc.terminate()
        proc.wait()

    conn = Connection(proc.stdout, proc.stdin, reap)
    conn.stderr_tail = lambda: "".join(tail).strip()
    conn.returncode = lambda: proc.poll()
    return conn


def handshake(conn: Connection, pin, policy) -> dict:
    """8.2: protocol must match, the binary must be the pinned one, and a stale policy is pushed first."""
    local = policy_sha256(policy)
    hello = {"protocol": PROTOCOL, "client": CLIENT, "want_sha256": pin, "policy_sha256": local}
    try:
        info = conn.call("sys.hello", hello, caller=GATEWAY).result
    except RpcFailure as exc:
        raise HandshakeError(f"hello refused: {exc}") from exc
    if info.get("protocol") != PROTOCOL:
        raise HandshakeError(f"daemon speaks protocol {info.get('protocol')!r}, client {PROTOCOL}")
    if not pin or info.get("sha256") != pin:
        raise ShaMismatch(f"binary sha256 {info.get('sha256')!r} is not the pinned {pin!r}")
    if info.get("policy_sha256") != local:
        pushed = conn.call("sys.set_policy", {"policy": policy}, caller=GATEWAY).result
        if pushed.get("sha256") != local:
            raise HandshakeError("policy push did not produce the local policy hash")
    return info


def access_refusal(entity: dict, aliases, purpose="tool"):
    """5.2/5.1: why this record grants no agent access for ``purpose``, or None. Frozen refuses all but stats."""
    agent = entity.get("agent") or {}
    alias = (entity.get("console") or {}).get("ssh_alias")
    if not entity.get("valid", False):
        return "record is invalid"
    if entity.get("lock") == "frozen" and purpose != "stats":
        return "machine is frozen"
    if purpose in ("tool", "stats"):
        if entity.get("contact") != CONNECTED:
            return f"contact is {entity.get('contact')}, not connected"
        if agent.get("state", "none") not in AGENT_LIVE:
            return f"agent state is {agent.get('state', 'none')}"
    if entity.get("access") != "ssh":
        return "access is not ssh"
    return alias_refusal(alias, aliases)


def alias_refusal(alias, aliases):
    if not isinstance(alias, str) or not ALIAS_RE.fullmatch(alias) or alias not in aliases:
        return ("no ssh alias that is a literal Host in the gateway's ssh config: add the machine there, then "
                "hw console <machine> --kind ssh --ssh-alias <Host>")
    return None


@dataclass(frozen=True)
class BridgeEnv:
    """What opening a bridge needs besides the record: the checked ssh config and its literal aliases."""

    cfg: str
    aliases: frozenset
    spawn: Callable = spawn_bridge
    report: Callable | None = None  # report(state, error) on a handshake that proves the binary is not the pin
    confirmed: str | None = None  # a lifecycle operation must not follow a redirect during policy settlement


class Session:
    """A handshaken connection plus the policy it was opened with; every call is pre-checked first."""

    entity = None  # the machine's record, for the sessions open_session and Pool hand out

    def __init__(self, conn, policy, hello):
        self.conn, self.policy, self.hello = conn, policy, hello

    def call(self, method, params=None, *, caller=AGENT, streams=None, request_id=None) -> Reply:
        try:
            refused = self.entity and permissions.call_refusal(self.entity, method, params, caller)
        except HorosError as exc:  # a broken permissions file, not a machine that does not answer
            raise RpcFailure("policy_denied", str(exc), {"rule": "agent"}) from exc
        if refused:
            raise RpcFailure("policy_denied", refused[1], {"rule": f"agent.{refused[0]}"})
        try:
            check_policy(self.policy, method, params, caller, self.hello.get("home"))
        except PolicyDenied as exc:
            raise RpcFailure("policy_denied", str(exc), {"rule": exc.rule}) from exc
        return self.conn.call(method, params, caller=caller, streams=streams, request_id=request_id)

    def ask(self, method, params=None, *, caller) -> Reply:
        """A short question: a daemon that stopped answering is given up, and the bridge with it."""
        late = threading.Timer(ANSWER_S, host.call_context().run, args=(self.conn.abort,))
        late.daemon = True
        late.start()
        try:
            return self.call(method, params, caller=caller)
        except RpcFailure:
            raise
        except (AgentError, OSError, ValueError) as exc:
            raise BridgeDown(f"no answer to {method}: {exc}") from None  # the daemon, not ssh
        finally:
            late.cancel()

    @property
    def alive(self) -> bool:
        return not self.conn.broken and self.conn.returncode() is None

    def new_stream(self) -> int:
        return self.conn.new_stream()

    def close(self):
        self.conn.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def open_session(entity: dict, env: BridgeEnv, purpose="tool") -> Session:
    """Check access, validate the argv, spawn the bridge, handshake. The per-call bridge outside the gateway."""
    if purpose not in PURPOSES:
        raise AgentError(f"unknown purpose {purpose!r}")
    why = access_refusal(entity, env.aliases, purpose)
    if why:
        raise AgentRefused(why)
    agent = entity["agent"]
    alias = entity["console"]["ssh_alias"]
    target = destination(env.cfg, alias)
    if env.confirmed is not None and target != env.confirmed:
        raise DestinationRefused("destination_changed")
    conn = env.spawn(bridge_argv(env.cfg, alias, agent.get("bin"), target=target))
    policy = agent.get("policy") or {}
    try:
        hello = handshake(conn, agent.get("sha256"), policy)
    except ShaMismatch as exc:
        conn.close()
        if env.report:
            env.report("failed", str(exc))
        raise
    except FrameError as exc:
        stderr = conn.stderr_tail()  # ssh could not connect or the daemon died before replying: keep ssh's last error
        rc = conn.returncode()  # 255 is ssh's own exit code for connection/auth errors (9.1)
        conn.close()
        raise BridgeDown(str(exc) or "bridge produced no reply", stderr, rc) from exc
    except AgentError:
        conn.close()
        raise
    held = Session(conn, policy, hello)
    held.entity, held.key = entity, _bridge_key(entity, target)
    return held


class PooledSession(Session):
    """A machine's session for any number of callers. A bridge serves one call at a time, so each call has one to itself and
    waits for no other, except to change files on the machine or to run in the same open terminal."""

    def __init__(self, pool, entity, purpose, confirmed=None):
        self._pool, self.entity, self.purpose = pool, entity, purpose
        self.confirmed = confirmed
        with pool._bridge(self) as held:
            super().__init__(None, held.policy, held.hello)

    def call(self, method, params=None, *, caller=AGENT, streams=None, request_id=None) -> Reply:
        turn = self._pool._turn(self._shared(method, params or {}), hangs=method != "pty.run")
        with turn, self._pool._bridge(self) as held:
            return held.call(method, params, caller=caller, streams=streams, request_id=request_id)

    def _shared(self, method, params):
        """What a call must have to itself. The daemon reads a file and writes it back, and only it knows when two paths are
        one file; a terminal has one prompt."""
        if method == "pty.run":
            return self.entity["id"], params.get("sid")
        return (self.entity["id"], "files") if method in ("fs.write", "fs.patch") else None

    def new_stream(self) -> int:
        return next(self._pool.streams)

    def close(self):
        """The bridges are the pool's."""


IDLE_MAX = 4  # bridges kept open per machine between calls
OPENING_MAX = 4  # per machine at once: sshd drops logins at random when many come in together (MaxStartups)


class Turn:
    def __init__(self):
        self.lock, self.wanted, self.since = threading.Lock(), 0, time.monotonic()  # since: when its holder got it


def _bridge_key(entity, target):
    agent = entity["agent"]
    return agent.get("bin"), agent.get("sha256"), policy_sha256(agent.get("policy") or {}), target


class Pool:
    """The gateway's long-lived bridges, per connected machine (9.1). Access is re-checked for every session and before a
    bridge is opened. ``record(machine)`` reads the machine's record as it is now: a session may be older than an edit, and
    opening a bridge puts its policy in force. Without it the session's own record counts."""

    def __init__(self, env, record=None):
        self._env, self._record, self._lock = env, record, threading.Lock()  # never held while talking to a machine
        self._idle, self._opening = {}, {}  # machine id -> (key, sessions nobody uses), -> how many may open at once
        self._turns = {}  # what calls take turns for -> Turn
        self.streams = itertools.count(1)  # never one id twice, whichever bridge the call gets

    @property
    def env(self) -> BridgeEnv:
        """A callable env is re-read on each use: a Host added to the ssh config needs no gateway restart."""
        return self._env() if callable(self._env) else self._env

    def session(self, entity: dict, purpose="tool") -> PooledSession:
        """The machine's session, checked for ``purpose`` on every use."""
        self._check(entity, purpose)
        return PooledSession(self, entity, purpose)

    def pinned(self, entity, confirmed=None) -> PooledSession:
        """A multi-call operation may reconnect but must not follow an SSH redirect."""
        env = self.env
        self._check(entity, "tool", env)
        if confirmed is None:
            confirmed = destination(env.cfg, entity["console"]["ssh_alias"])
        return PooledSession(self, entity, "tool", confirmed)

    def open(self, entity, purpose, *, confirmed=None) -> Session:
        """A new bridge for the caller alone, who closes it. A machine that does not answer is given up. Opening puts the
        record's policy in force, so a record edited meanwhile is opened again: only a new bridge puts its policy back."""
        while True:
            env = self.env
            if confirmed is not None:
                env = replace(env, confirmed=confirmed)
            try:
                held = within(ANSWER_S, env.spawn, lambda spawn: open_session(entity, replace(env, spawn=spawn), purpose))
            except BaseException:
                self._use(entity["id"], None)  # it may have put its policy in force first: the next call must open again
                raise
            try:
                entity, key = self.current(entity, purpose, confirmed=env.confirmed)
                if key == held.key:
                    return held
            except BaseException:
                held.close()
                raise
            held.close()

    def current(self, entity, purpose, *, confirmed=None):
        """Read the record and destination outside the pool lock. Never reuse a bridge after a failed lookup."""
        if self._record:
            entity = self._record(entity["machine"])
        env = self.env
        alias = (entity.get("console") or {}).get("ssh_alias")
        if confirmed is not None and alias not in env.aliases:
            self._use(entity["id"], None)
            raise DestinationRefused("destination_changed")
        self._check(entity, purpose, env)
        try:
            target = destination(env.cfg, alias)
        except AgentRefused:
            self._use(entity["id"], None)
            raise
        key = _bridge_key(entity, target)
        self._use(entity["id"], key)
        if confirmed is not None and target != confirmed:
            raise DestinationRefused("destination_changed")
        return entity, key

    def _check(self, entity, purpose, env=None):
        why = access_refusal(entity, (env or self.env).aliases, purpose)
        if why:
            self._use(entity["id"], None)
            raise AgentRefused(why)

    @contextlib.contextmanager
    def _turn(self, what, hangs=False):
        """``hangs``: whoever holds the turn longer than ANSWER_S is taken for stuck, and the others go on without it."""
        if what is None:
            yield
            return
        while True:
            with self._lock:
                turn = self._turns.setdefault(what, Turn())
                turn.wanted += 1
            left = turn.since + ANSWER_S - time.monotonic()
            got = turn.lock.acquire(timeout=max(left, 0.01) if hangs else -1)
            with self._lock:
                if got and self._turns.get(what) is turn:
                    turn.since = time.monotonic()
                    break
                if got:  # taken from its holder before it came back: others are past it
                    turn.lock.release()
                self._leave(what, turn)
                if time.monotonic() - turn.since >= ANSWER_S and self._turns.get(what) is turn:
                    del self._turns[what]
        try:
            yield
        finally:
            turn.lock.release()
            with self._lock:
                self._leave(what, turn)

    def _leave(self, what, turn):
        turn.wanted -= 1
        if not turn.wanted and self._turns.get(what) is turn:
            del self._turns[what]

    @contextlib.contextmanager
    def _bridge(self, session):
        machine = session.entity["id"]
        held = self._reach(session)
        try:
            yield held
        except RpcFailure:
            raise  # an answer: the bridge is fine
        except BaseException:
            held.conn.broken = True  # its answer may still come, and must not meet the next call
            raise
        finally:
            self._give(machine, held)

    def _reach(self, session):
        """A bridge under the machine's record as it is now, which the session takes on."""
        now, key = self.current(session.entity, session.purpose, confirmed=session.confirmed)
        machine = now["id"]
        held = self._take(machine, key)
        if held is None:
            with self._lock:
                opening = self._opening.setdefault(machine, threading.BoundedSemaphore(OPENING_MAX))
            with opening:
                now, key = self.current(now, session.purpose, confirmed=session.confirmed)
                held = self._take(machine, key) or self.open(now, session.purpose, confirmed=session.confirmed)
        session.entity, session.policy, session.hello = held.entity, held.policy, held.hello
        return held

    def _use(self, machine, key):
        """From now on only bridges opened under ``key`` serve the machine."""
        with self._lock:
            kept, idle = self._idle.get(machine, (None, []))
            if kept == key:
                return
            self._idle[machine] = (key, [])
        for session in idle:
            session.close()

    def _take(self, machine, key):
        with self._lock:
            kept, idle = self._idle.get(machine, (None, []))
            if kept != key:
                return None
            live = [s for s in idle if s.alive]
            done = [s for s in idle if s not in live]
            held = live.pop() if live else None
            self._idle[machine] = (key, live)
        for session in done:
            session.close()
        return held

    def _give(self, machine, held):
        with self._lock:
            kept, idle = self._idle.get(machine, (None, []))
            if held.alive and kept == held.key and len(idle) < IDLE_MAX:
                idle.append(held)
                return
            done = [held]
            if not held.alive and kept == held.key:  # only the others on its own connection
                done += idle
                idle.clear()
        for session in done:
            session.close()

    def close(self):
        with self._lock:
            done = [s for _key, idle in self._idle.values() for s in idle]
            self._idle.clear()
        for session in done:
            session.close()
