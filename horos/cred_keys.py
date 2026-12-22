"""Horos key material for rotation (R2-03 spec 8.3, 7.1 mechanics, 14.1).

ed25519 generation with ``ssh-keygen`` into a fresh 0700 directory (tmpfs where present): the private file is read
into ``SecretBytes``, overwritten and unlinked at once, and the directory is gone on every exit path. A private
``ssh-agent`` (key loaded by ``ssh-add -`` from stdin) lets a verify use a key that is never written. Public key
lines are parsed, never interpolated: the blob must decode and name its own type. Fixed argv everywhere.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import os
import re
import signal
import struct
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

from .cred_vault import SecretBytes, child_env
from .store import HorosError

COMMENT_RE = re.compile(r"^[A-Za-z0-9._:@/+=-]{1,200}$")  # the agentd marker alphabet (no spaces)
PUB_TYPES = ("ssh-ed25519", "ssh-rsa", "ssh-dss", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384",
             "ecdsa-sha2-nistp521", "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com")
FP_RE = re.compile(r"^SHA256:[A-Za-z0-9+/]{43}$")
_B64_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")
_AGENT_PID_RE = re.compile(r"^SSH_AGENT_PID=(\d+);", re.MULTILINE)
TIMEOUT_S = 30


class KeyFailure(HorosError):
    """A key operation failed; ``code`` is the stable token, the text is fixed (never key material)."""

    def __init__(self, code):
        super().__init__(code.replace("_", " "))
        self.code = code


def parse_pubkey(line):
    """Spec 14.1: ``<type> <base64> [comment]`` on one line -> (type, base64). Refuses options, control chars and
    a blob that does not decode to its own type. The error never echoes the line."""
    if not isinstance(line, str) or any(ord(c) < 32 or ord(c) == 127 for c in line):
        raise KeyFailure("invalid_public_key")
    parts = line.split()
    if len(parts) not in (2, 3) or parts[0] not in PUB_TYPES or not _B64_RE.match(parts[1]):
        raise KeyFailure("invalid_public_key")
    try:
        blob = base64.b64decode(parts[1], validate=True)
        (n,) = struct.unpack(">I", blob[:4])
        named = blob[4:4 + n].decode("ascii")
    except (ValueError, struct.error, UnicodeDecodeError):
        raise KeyFailure("invalid_public_key") from None
    if named != parts[0]:
        raise KeyFailure("invalid_public_key")
    return parts[0], parts[1]


def fingerprint(line):
    """``SHA256:<b64>`` of the key blob, as ssh-keygen -l prints it (unpadded)."""
    _type, b64 = parse_pubkey(line)
    digest = hashlib.sha256(base64.b64decode(b64)).digest()
    return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")


def _tmpfs():
    """Spec 8.3: tmpfs where available; elsewhere the default temp dir (risk R3, documented residual)."""
    return "/dev/shm" if os.path.isdir("/dev/shm") and os.access("/dev/shm", os.W_OK) else None


def _shred(path):
    """Overwrite a file's bytes with zeros, fsync, unlink."""
    with contextlib.suppress(FileNotFoundError):
        fd = os.open(path, os.O_WRONLY)
        try:
            size = os.fstat(fd).st_size
            os.write(fd, bytes(size))
            os.fsync(fd)
        finally:
            os.close(fd)
        os.unlink(path)


def _remove_dir(d) -> bool:
    """Shred every file in the key dir, then remove it. -> True when the directory is gone."""
    with contextlib.suppress(FileNotFoundError):
        for name in os.listdir(d):
            p = os.path.join(d, name)
            if os.path.isfile(p) and not os.path.islink(p):
                _shred(p)
            else:
                with contextlib.suppress(OSError):
                    os.unlink(p)
        with contextlib.suppress(OSError):
            os.rmdir(d)
    return not os.path.exists(d)


def _key_dir(tmp_root):
    d = tempfile.mkdtemp(prefix="ck-", dir=tmp_root if tmp_root is not None else _tmpfs())
    os.chmod(d, 0o700)
    return d


def _read_private(path) -> SecretBytes:
    """Read the private file into SecretBytes through a buffer that is zeroed after; then shred the file."""
    size = os.stat(path).st_size
    buf = bytearray(size)
    try:
        with open(path, "rb", buffering=0) as fh:
            if fh.readinto(buf) != size:
                raise KeyFailure("keygen_failed")
        return SecretBytes(buf)
    finally:
        buf[:] = bytes(size)
        _shred(path)


@dataclass
class NewKey:
    """A generated key: ``private`` (SecretBytes), the public line, its fingerprint, and whether the dir is gone."""
    private: SecretBytes
    public: str
    fingerprint: str
    dir_removed: bool

    def close(self):
        self.private.close()


def generate(comment, *, run=subprocess.run, tmp_root=None) -> NewKey:
    """Spec 8.3: ``ssh-keygen -t ed25519 -N ''`` into a fresh 0700 dir; the dir is removed on every exit path."""
    if not isinstance(comment, str) or not COMMENT_RE.match(comment):
        raise KeyFailure("invalid_comment")
    d = _key_dir(tmp_root)
    private = None
    try:
        path = os.path.join(d, "k")
        r = run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", comment, "-f", path],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                env=child_env(), timeout=TIMEOUT_S)
        if r.returncode != 0 or not os.path.isfile(path):
            raise KeyFailure("keygen_failed")
        private = _read_private(path)
        public = Path(path + ".pub").read_text().strip()
        fp = fingerprint(public)
    except BaseException:
        if private is not None:
            private.close()
        _remove_dir(d)
        raise
    return NewKey(private, public, fp, _remove_dir(d))


def public_of(path, *, run=subprocess.run):
    """The public line of a private key file (``ssh-keygen -y``; prints the public half only), or None."""
    r = run(["ssh-keygen", "-y", "-f", str(path)], stdin=subprocess.DEVNULL, capture_output=True,
            env=child_env(), timeout=TIMEOUT_S)
    if r.returncode != 0:
        return None
    try:
        line = r.stdout.decode().strip()
        parse_pubkey(line)
    except (UnicodeDecodeError, KeyFailure):
        return None
    return line


@dataclass(frozen=True)
class AgentKey:
    """A key held only by a private agent: its socket, the public file a verify names, and the public facts."""
    sock: str
    pub_path: str
    public: str
    fingerprint: str


@contextlib.contextmanager
def private_agent(secret: SecretBytes, *, run=subprocess.run, tmp_root=None):
    """Spec 8.3/7.1: ``ssh-agent -a <sock>`` in a fresh 0700 dir, the key loaded by ``ssh-add -`` from stdin.
    Yields an AgentKey; the agent is killed and the dir removed in ``finally``."""
    d = _key_dir(tmp_root)
    pid = None
    try:
        sock = os.path.join(d, "s")
        r = run(["ssh-agent", "-a", sock, "-s"], stdin=subprocess.DEVNULL, capture_output=True,
                env=child_env(), timeout=TIMEOUT_S)
        m = _AGENT_PID_RE.search(r.stdout.decode("utf-8", "replace")) if r.returncode == 0 else None
        if m is None:
            raise KeyFailure("agent_failed")
        pid = int(m.group(1))
        env = child_env(extra={"SSH_AUTH_SOCK": sock})
        if run(["ssh-add", "-q", "-"], input=secret.reveal(), capture_output=True, env=env,
               timeout=TIMEOUT_S).returncode != 0:
            raise KeyFailure("agent_add_failed")
        r = run(["ssh-add", "-L"], stdin=subprocess.DEVNULL, capture_output=True, env=env, timeout=TIMEOUT_S)
        lines = r.stdout.decode("utf-8", "replace").splitlines() if r.returncode == 0 else []
        if len(lines) != 1:
            raise KeyFailure("agent_add_failed")
        public = lines[0].strip()
        fp = fingerprint(public)
        pub_path = os.path.join(d, "k.pub")
        Path(pub_path).write_text(public + "\n")
        yield AgentKey(sock, pub_path, public, fp)
    finally:
        if pid is not None:
            with contextlib.suppress(ProcessLookupError):
                os.kill(pid, signal.SIGTERM)
        _remove_dir(d)
