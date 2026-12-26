"""Horos agent client (R2-01 M2): framing (8.1), handshake (8.2), bridge argv (9.1), access (5.2), pool.

Stdlib only. Framing matches agentd/src/proto.rs byte for byte. Nothing is spawned unless the record grants agent
access and the bridge argv validates; nothing is sent unless the client-side policy pre-check passes.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import socket
import stat
import struct
import subprocess
import threading
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, NamedTuple

from .agent_policy import PolicyDenied, check_policy, policy_sha256
from .console import ALIAS_RE, spawn_env
from .store import AGENT_LIVE, BIN_RE, CONNECTED, data_dir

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
        raise FrameError(f"cannot send kind {kind} with {len(payload)} payload bytes")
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
    """13.1: Hermes passes a tool handler no profile kwarg (task_id, session_id, conversation_id, user_task only), but the
    handler runs in the calling task's context. Named through the public hermes_constants API (catalog rule 9), in
    Hermes' own order: outside a home override a launcher pin (the kanban dispatcher's HERMES_PROFILE_NAME/HERMES_PROFILE),
    else the profile owning the active home. Outside Hermes (the MCP server) there is none: "" matches no narrowing entry."""
    try:
        from hermes_constants import get_hermes_home, get_hermes_home_override, profile_name_for_home
    except ImportError:
        return ""
    if get_hermes_home_override() is None:
        for env_name in ("HERMES_PROFILE_NAME", "HERMES_PROFILE"):
            pinned = (os.environ.get(env_name) or "").strip()
            if pinned:
                return pinned
    return profile_name_for_home(get_hermes_home()) or ""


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

        threading.Thread(target=loop, name="horos-events", daemon=True).start()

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
    opened, box = [], {}

    def dial(argv):
        opened.append(spawn(argv))
        return opened[-1]

    def go():
        try:
            box["result"] = work(dial)
        except Exception as exc:  # noqa: BLE001 - raised again in the caller below
            box["error"] = exc

    worker = threading.Thread(target=go, name="horos-question", daemon=True)
    worker.start()
    worker.join(seconds)
    if worker.is_alive():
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
_SOCK_LEN = 12 + 1 + 40  # <alias key>-<%C: 40 hex>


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


def mux_options(alias, candidates=None) -> list:
    """9.1: one ssh connection per alias, reused through ControlMaster channels; no safe control dir -> no mux.
    The socket is keyed on the alias as well as %C (host, port, user): two aliases for one user@host with different
    IdentityFile/SetEnv must not share a master. A key check never uses these (cred_remote: a rotated key must
    prove a fresh login)."""
    d = mux_dir(candidates)
    if d is None:
        return []
    key = hashlib.sha256(alias.encode()).hexdigest()[:12]
    return ["-o", "ControlMaster=auto", "-o", f"ControlPath={d}/{key}-%C", "-o", f"ControlPersist={MUX_PERSIST_S}s"]


def ssh_argv(cfg, alias, *remote) -> list:
    """9.1: the fixed ssh prefix (checked config, no prompts, bounded connect, mux) every agent command shares."""
    if not isinstance(alias, str) or not ALIAS_RE.fullmatch(alias):
        raise AgentError(f"ssh alias {alias!r} is not an allowed alias")
    return ["ssh", "-F", str(cfg), "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "-o", "ConnectionAttempts=1",
            "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=3", *mux_options(alias), "--", alias, *remote]


def bridge_argv(cfg, alias, bin_path) -> list:
    """9.1: the fixed bridge argv. Only validated tokens reach the remote shell; a bad one runs nothing."""
    if not isinstance(alias, str) or not ALIAS_RE.fullmatch(alias):
        raise AgentError(f"ssh alias {alias!r} is not an allowed alias")
    if not isinstance(bin_path, str) or not BIN_RE.fullmatch(bin_path):
        raise AgentError(f"agent.bin must match {BIN_RE.pattern} (got {bin_path!r})")
    return ssh_argv(cfg, alias, bin_path, "bridge")


def spawn_bridge(argv) -> Connection:
    proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, env=spawn_env())
    tail: list = []  # 9.1: ssh's last error must survive, so stderr is drained instead of discarded

    def drain():
        for line in proc.stderr:
            tail.append(line.decode("utf-8", "replace"))
            if len(tail) > 20:
                del tail[0]

    threading.Thread(target=drain, name="horos-bridge-stderr", daemon=True).start()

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
    if not isinstance(alias, str) or not ALIAS_RE.fullmatch(alias) or alias not in aliases:
        return "no console.ssh_alias that is a literal Host in the ssh config"
    return None


@dataclass(frozen=True)
class BridgeEnv:
    """What opening a bridge needs besides the record: the checked ssh config and its literal aliases."""

    cfg: str
    aliases: frozenset
    spawn: Callable = spawn_bridge
    report: Callable | None = None  # report(state, error) on a handshake that proves the binary is not the pin


class Session:
    """A handshaken connection plus the policy it was opened with; every call is pre-checked first."""

    def __init__(self, conn, policy, hello):
        self.conn, self.policy, self.hello = conn, policy, hello

    def call(self, method, params=None, *, caller=AGENT, streams=None, request_id=None) -> Reply:
        try:
            check_policy(self.policy, method, params, caller, self.hello.get("home"))
        except PolicyDenied as exc:
            raise RpcFailure("policy_denied", str(exc), {"rule": exc.rule}) from exc
        return self.conn.call(method, params, caller=caller, streams=streams, request_id=request_id)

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
    conn = env.spawn(bridge_argv(env.cfg, entity["console"]["ssh_alias"], agent.get("bin")))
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
    return Session(conn, policy, hello)


class Pool:
    """The gateway's long-lived bridges, one per connected machine (9.1). Access is re-checked on every use."""

    def __init__(self, env):
        self._env, self._open, self._lock = env, {}, threading.Lock()

    @property
    def env(self) -> BridgeEnv:
        """A callable env is re-read on each use: a Host added to the ssh config needs no gateway restart."""
        return self._env() if callable(self._env) else self._env

    def session(self, entity: dict, purpose="tool") -> Session:
        """The machine's bridge, checked for ``purpose`` on every use (5.2: the health monitor asks for stats)."""
        env = self.env
        why = access_refusal(entity, env.aliases, purpose)
        if why:
            raise AgentRefused(why)
        agent = entity["agent"]
        key = (agent.get("bin"), agent.get("sha256"), policy_sha256(agent.get("policy") or {}))
        with self._lock:
            held = self._open.get(entity["id"])
            if held and held[0] == key and not held[1].conn.broken:
                return held[1]
            if held:
                held[1].close()
            session = open_session(entity, env, purpose)
            self._open[entity["id"]] = (key, session)
            return session

    def close(self):
        with self._lock:
            for _key, session in self._open.values():
                session.close()
            self._open.clear()
