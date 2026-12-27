"""Pinned daemon artifacts (R2-01 7.1 step 1, 13.2): <plugin data dir>/agentd/PINNED.json plus the binaries beside it.

PINNED.json: {"version": "0.1.0", "targets": {"x86_64-unknown-linux-musl": {"sha256": ..., "file": ...}, ...}}.
Nothing is read from the node: `uname -sm` only selects a target here, and a file whose bytes do not hash to its
pin is refused before anything is uploaded.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path

from .agent import AgentError

TARGETS = {"Linux x86_64": "x86_64-unknown-linux-musl", "Linux aarch64": "aarch64-unknown-linux-musl"}
VERSION_RE = re.compile(r"^[A-Za-z0-9._-]+$")
SHA_RE = re.compile(r"^[0-9a-f]{64}$")
FILE_RE = re.compile(r"^[A-Za-z0-9._-]+$")


class PinError(AgentError):
    """No usable pinned artifact."""


@dataclass(frozen=True)
class Artifact:
    version: str
    target: str
    sha256: str
    data: bytes

    @property
    def dirname(self) -> str:
        """<ver>-<sha8>: a build tag's `+` cannot appear in a remote path (agent.bin), so it becomes `-`."""
        return f"{self.version.replace('+', '-')}-{self.sha256[:8]}"


def target_for(uname: str) -> str:
    """`uname -sm` -> target triple; anything but Linux x86_64 / aarch64 fails before upload."""
    try:
        return TARGETS[uname.strip()]
    except KeyError:
        raise PinError(f"unsupported platform {uname.strip()!r}: v1 supports Linux x86_64 and Linux aarch64") from None


def pinned_sha256(pins_dir, target) -> str:
    """The pinned hash for ``target`` (what an installed binary is compared with); no file read."""
    return _entry(_load(pins_dir), target)["sha256"]


def load_artifact(pins_dir, target) -> Artifact:
    pins = _load(pins_dir)
    entry = _entry(pins, target)
    path = Path(pins_dir) / entry["file"]
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise PinError(f"pinned artifact for {target} is unreadable: {exc}") from exc
    if hashlib.sha256(data).hexdigest() != entry["sha256"]:
        raise PinError(f"{entry['file']} does not match its pinned sha256; refusing to upload it")
    return Artifact(pins["version"], target, entry["sha256"], data)


def _load(pins_dir) -> dict:
    path = Path(pins_dir) / "PINNED.json"
    try:
        pins = json.loads(path.read_text())
    except FileNotFoundError as exc:
        raise PinError(f"no helper to install yet: build it and copy its files to {path.parent} (install/INSTALL.md, Quick start)") from exc
    except (OSError, ValueError) as exc:
        raise PinError(f"no readable {path}: {exc}") from exc
    version = pins.get("version") if isinstance(pins, dict) else None
    if not isinstance(version, str) or not VERSION_RE.fullmatch(version.replace("+", "-")):
        raise PinError("PINNED.json needs a version made of [A-Za-z0-9._+-]")
    if not isinstance(pins.get("targets"), dict):
        raise PinError("PINNED.json needs a targets mapping")
    return pins


def _entry(pins: dict, target: str) -> dict:
    entry = pins["targets"].get(target)
    if not (isinstance(entry, dict) and SHA_RE.fullmatch(str(entry.get("sha256"))) and FILE_RE.fullmatch(str(entry.get("file")))):
        raise PinError(f"no pinned artifact for {target}")
    return entry
