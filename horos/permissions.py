"""Per-agent permissions: what one agent (a Hermes profile) may do, on every machine or on one.

They only narrow. A machine's level and policy stay the ceiling; an agent without an entry has DEFAULTS. A machine entry
wins over the agent's own, which wins over DEFAULTS. The operator edits them (CLI, page), never an agent tool. The gateway
enforces them, as it is the gateway that tells a machine's daemon which profile is calling.
"""

from __future__ import annotations

from pathlib import Path

import yaml

from .agent_policy import GROUPS, needed_groups
from .console import Audit
from .store import HorosError, YamlFile, _load, data_dir
from .teams import _items

OOB = ("oob_read", "oob_power", "oob_console")  # a machine's management controller or IP-KVM, beside its system
RIGHTS = GROUPS + OOB
# The groups are on: the machine's policy decides. Power and console input reach past that policy, so each is a grant.
DEFAULTS = {**dict.fromkeys(GROUPS, True), "oob_read": True, "oob_power": False, "oob_console": False}


def default_path() -> Path:
    return data_dir() / "permissions.yaml"


def _rights(raw, what) -> dict:
    if not isinstance(raw, dict):
        raise HorosError(f"{what}: rights must be a mapping")
    for name, on in raw.items():
        if name not in RIGHTS:
            raise HorosError(f"{what}: unknown right {name!r} (one of {', '.join(RIGHTS)})")
        if not isinstance(on, bool):
            raise HorosError(f"{what}: {name} must be true or false")
    return dict(raw)


def _entry(agent, raw) -> dict:
    _items([agent], "agent")
    if not isinstance(raw, dict) or set(raw) - {"rights", "machines"}:
        raise HorosError(f"agent {agent!r}: an entry holds rights and machines")
    machines = raw.get("machines") or {}
    if not isinstance(machines, dict):
        raise HorosError(f"agent {agent!r}: machines must be a mapping")
    _items(list(machines), f"agent {agent!r}: machines")
    machines = {m: _rights(r, f"agent {agent!r} on {m!r}") for m, r in machines.items()}
    return {"rights": _rights(raw.get("rights") or {}, f"agent {agent!r}"), "machines": {m: r for m, r in machines.items() if r}}


class Permissions(YamlFile):
    def __init__(self, path=None):
        super().__init__(path or default_path())

    def load(self) -> dict:
        """agent -> {rights, machines}. A file that cannot be read or is malformed raises: it never lifts a limit."""
        try:
            text = self.path.read_text()
        except OSError as exc:
            if isinstance(exc, FileNotFoundError) and not self.path.is_symlink():
                return {}
            raise HorosError(f"{self.path}: the permissions file cannot be read: {exc}") from exc
        try:
            data = _load(text) or {}
        except yaml.YAMLError as exc:
            raise HorosError(f"{self.path}: not valid YAML: {exc}") from exc
        raw = data.get("agents", {}) if isinstance(data, dict) and not set(data) - {"agents"} else None
        if not isinstance(raw, dict):
            raise HorosError(f"{self.path}: 'agents' must be a mapping, and the only key")
        try:
            return {agent: _entry(agent, entry) for agent, entry in raw.items()}
        except HorosError as exc:
            raise HorosError(f"{self.path}: {exc}") from exc

    def _save(self, agents):
        self._write({"agents": {a: e for a, e in agents.items() if e["rights"] or e["machines"]}}, ".permissions-")

    def put(self, agent, rights, machines) -> dict:
        """Replace an agent's whole entry. A machine without a right of its own is left out."""
        entry = _entry(agent, {"rights": rights, "machines": machines})
        with self._locked():
            self._save({**self.load(), agent: entry})
        return entry

    def change(self, agent, changes, machine=None) -> dict:
        """Set rights to True or False, or drop them with None, for every machine or for one."""
        with self._locked():
            agents = self.load()
            entry = agents.get(agent) or {"rights": {}, "machines": {}}
            rights = entry["rights"] if machine is None else entry["machines"].setdefault(machine, {})
            for name, on in changes.items():
                rights.pop(name, None)
                if on is not None:
                    rights[name] = on
            agents[agent] = _entry(agent, entry)
            self._save(agents)
        return agents[agent]

    def remove(self, agent, machine=None) -> None:
        with self._locked():
            agents = self.load()
            if agent not in agents or (machine is not None and machine not in agents[agent]["machines"]):
                raise HorosError(f"no permissions are set for {agent!r}" + (f" on {machine!r}" if machine else ""))
            if machine is None:
                del agents[agent]
            else:
                del agents[agent]["machines"][machine]
            self._save(agents)

    def forget(self, machine) -> None:
        """A retired machine takes its entries along: a new one of that name starts without its grants."""
        if not self.load():
            return
        with self._locked():
            agents = self.load()
            if any(machine in entry["machines"] for entry in agents.values()):
                for entry in agents.values():
                    entry["machines"].pop(machine, None)
                self._save(agents)


def effective(agents: dict, profile: str, machine: str) -> dict:
    entry = agents.get(profile) or {"rights": {}, "machines": {}}
    return {**DEFAULTS, **entry["rights"], **entry["machines"].get(machine, {})}


def missing(profile: str, machine: str, needed) -> str:
    """The first right in ``needed`` the agent lacks on the machine, or ""."""
    rights = effective(Permissions().load(), profile, machine)
    return next((name for name in needed if not rights[name]), "")


def refusal(profile: str, machine: str, needed, tool="") -> tuple:
    """(right, text) of an audited refusal, or None when the agent has every right in ``needed``."""
    right = missing(profile, machine, needed)
    if not right:
        return None
    Audit(data_dir() / "console-audit.jsonl").write(
        "permission_refused", machine=machine, profile=profile, right=right, tool=tool)
    return right, f"agent {profile or '(no profile)'!r} does not have the {right} permission on {machine!r}; ask the operator"


def call_refusal(entity: dict, method: str, params: dict, caller: dict) -> tuple:
    """``refusal`` for one daemon call; the operator's and the gateway's own calls are not an agent's."""
    if caller.get("kind") != "agent":
        return None
    return refusal(caller.get("profile", ""), entity["machine"], needed_groups(method, params), caller.get("tool", ""))
