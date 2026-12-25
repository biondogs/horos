"""Horos teams (R2-04 T1): bind hardware boards to Hermes kanban boards and agent profiles.

A caller (agent profile + kanban board) in one or more teams reaches only those teams' hardware boards; a caller in
no team keeps today's access. Teams are operator-edited (CLI, page), never by an agent tool. One YAML file,
atomic 0600 writes; stdlib + the store's yaml helpers only.
"""

from __future__ import annotations

import contextlib
import fcntl
import os
import re
import tempfile
from collections import namedtuple
from pathlib import Path

from .console import ID_RE
from .store import HorosError, FILE_MODE, _dump, _load, data_dir

Caller = namedtuple("Caller", "profile kanban_board")
_BAD_ITEM = re.compile(r"[\s\x00-\x1f\x7f]")


def default_path() -> Path:
    return data_dir() / "teams.yaml"


def identity() -> Caller:
    """The calling task's profile and kanban board (both "" outside Hermes: such a caller is in no team)."""
    from . import agent
    return Caller(agent.hermes_profile(), os.environ.get("HERMES_KANBAN_BOARD", ""))


def _items(values, what) -> list:
    if isinstance(values, str) or not isinstance(values, (list, tuple, set, frozenset)):
        raise HorosError(f"{what} must be a list of names")
    for v in values:
        if not isinstance(v, str) or not v or _BAD_ITEM.search(v):
            raise HorosError(f"{what}: each entry must be a non-empty name without whitespace or control "
                                f"characters (got {v!r})")
    return sorted(set(values))


def _team(name, hardware_boards, kanban_boards, profiles) -> dict:
    if not isinstance(name, str) or not ID_RE.match(name):
        raise HorosError(f"team name must match {ID_RE.pattern} (got {name!r})")
    team = {"name": name, "hardware_boards": _items(hardware_boards, "hardware_boards"),
            "kanban_boards": _items(kanban_boards, "kanban_boards"), "profiles": _items(profiles, "profiles")}
    if not team["hardware_boards"]:
        raise HorosError("a team needs at least one hardware board")
    if not (team["kanban_boards"] or team["profiles"]):
        raise HorosError("a team needs at least one kanban board or profile")
    return team


class Teams:
    def __init__(self, path=None):
        self.path = Path(path) if path else default_path()

    @contextlib.contextmanager
    def _locked(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.path.with_name(self.path.name + ".lock"), "a") as fh:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)

    def load(self) -> list:
        try:
            text = self.path.read_text()
        except OSError as exc:  # only a missing file means no teams: one that cannot be read must not lift every limit
            if isinstance(exc, FileNotFoundError) and not self.path.is_symlink():
                return []
            raise HorosError(f"{self.path}: the teams file cannot be read: {exc}") from exc
        data = _load(text) or {}
        raw = data.get("teams", []) if isinstance(data, dict) else None
        if not isinstance(raw, list):
            raise HorosError(f"{self.path}: 'teams' must be a list")
        out = []
        for t in raw:  # an unreadable teams file fails closed: the caller sees the error, never an open scope
            if not isinstance(t, dict):
                raise HorosError(f"{self.path}: each team must be a mapping")
            out.append(_team(t.get("name"), t.get("hardware_boards") or [], t.get("kanban_boards") or [],
                             t.get("profiles") or []))
        return out

    def _save(self, teams: list) -> None:
        text = _dump({"teams": teams})
        fd, tmp = tempfile.mkstemp(dir=str(self.path.parent), prefix=".teams-", suffix=".tmp")
        try:
            os.fchmod(fd, FILE_MODE)
            with os.fdopen(fd, "w") as fh:
                fh.write(text)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self.path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    def get(self, name) -> dict:
        for t in self.load():
            if t["name"] == name:
                return t
        raise HorosError(f"unknown team {name!r}")

    def add(self, name, hardware_boards, kanban_boards=(), profiles=()) -> dict:
        team = _team(name, hardware_boards, kanban_boards, profiles)
        with self._locked():
            teams = self.load()
            if any(t["name"] == name for t in teams):
                raise HorosError(f"team {name!r} already exists")
            self._save(teams + [team])
        return team

    def update(self, name, *, hardware_boards=None, kanban_boards=None, profiles=None) -> dict:
        """Each given list replaces the team's list; None keeps it."""
        with self._locked():
            teams = self.load()
            cur = next((t for t in teams if t["name"] == name), None)
            if cur is None:
                raise HorosError(f"unknown team {name!r}")
            new = _team(name, cur["hardware_boards"] if hardware_boards is None else hardware_boards,
                        cur["kanban_boards"] if kanban_boards is None else kanban_boards,
                        cur["profiles"] if profiles is None else profiles)
            self._save([new if t["name"] == name else t for t in teams])
        return new

    def remove(self, name) -> dict:
        with self._locked():
            teams = self.load()
            if not any(t["name"] == name for t in teams):
                raise HorosError(f"unknown team {name!r}")
            self._save([t for t in teams if t["name"] != name])
        return {"removed": name}


def scope(caller: Caller, teams: list):
    """None: the caller is in no team (no team limit). Else the union of its teams' hardware boards.
    An empty profile or kanban board matches nothing."""
    mine = [t for t in teams if (caller.profile and caller.profile in t["profiles"])
            or (caller.kanban_board and caller.kanban_board in t["kanban_boards"])]
    if not mine:
        return None
    return frozenset(b for t in mine for b in t["hardware_boards"])


def refusal(scope_, rec: dict):
    """None when the machine's board is in scope (or there is no scope); else the refusal text."""
    if scope_ is None or rec["board"] in scope_:
        return None
    return (f"team scope: {rec['machine']!r} is on board {rec['board']!r}, outside your team's boards "
            f"({', '.join(sorted(scope_))})")


class Scoped:
    """An inventory view limited to a scope's boards (hw_report, credential listings): only list() is offered."""

    def __init__(self, inv, scope_):
        self.inv, self.scope = inv, scope_

    def list(self, *a, **k) -> list:
        rows = self.inv.list(*a, **k)
        return rows if self.scope is None else [r for r in rows if r["board"] in self.scope]
