"""R2-04 P1: which Hermes profiles run their terminal on a machine through the horos backend.

Bound = the profile's config.yaml has ``terminal.backend: horos``; its machine is
``plugins.entries.horos.settings.terminal_machine`` (terminal_backend.py reads the same two keys). bind and unbind
change them only through Hermes' own CLI (``hermes -p PROFILE config set|unset KEY [VALUE]``), as an argv: no shell,
no direct write to a profile's config. The runner is injectable; the default is subprocess.run with a timeout.
"""

from __future__ import annotations

import os
import subprocess
from functools import partial
from pathlib import Path

import yaml

from . import host, teams
from .console import AuditError
from .store import HorosError, data_dir, sharing_hint

BACKEND = "horos"
BACKEND_KEY = "terminal.backend"
MACHINE_KEY = "plugins.entries.horos.settings.terminal_machine"
DEFAULT = "default"
TIMEOUT_S = 30
_CLI_ENV = ("PATH", "HOME", "TMPDIR", "USER", "LOGNAME", "HERMES_DATA_DIR_SUFFIX", "LANG", "LANGUAGE", "LC_ALL",
            "LC_COLLATE", "LC_CTYPE", "LC_MESSAGES", "LC_MONETARY", "LC_NUMERIC", "LC_TIME", "LC_ADDRESS",
            "LC_IDENTIFICATION", "LC_MEASUREMENT", "LC_NAME", "LC_PAPER", "LC_TELEPHONE")


def _names(root: Path) -> list:
    """Profile names: ``default`` first, then the dirs under <root>/profiles holding a config.yaml (Hermes' own layout;
    its profile listing is not a public plugin surface)."""
    base = root / "profiles"
    try:
        found = sorted(d.name for d in base.iterdir() if (d / "config.yaml").is_file())
    except OSError:
        found = []
    return [DEFAULT] + found


def _profile_dir(root: Path, name: str) -> Path:
    return root if name == DEFAULT else root / "profiles" / name


def _read(path: Path) -> dict:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, yaml.YAMLError):
        return {}
    return data if isinstance(data, dict) else {}


def _dig(data, *keys):
    for k in keys:
        data = data.get(k) if isinstance(data, dict) else None
    return data


def list_bindings(root=None) -> list:
    """Every Hermes profile: {"profile", "backend", "machine", "bound"}. ``backend`` is the profile's
    terminal.backend (None when unset), ``machine`` its terminal_machine, ``bound`` is backend == horos."""
    root = Path(root) if root else host.hermes_root()
    out = []
    for name in _names(root):
        cfg = _read(_profile_dir(root, name) / "config.yaml")
        backend = _dig(cfg, "terminal", "backend")
        machine = _dig(cfg, "plugins", "entries", BACKEND, "settings", "terminal_machine")
        out.append({"profile": name, "backend": backend if isinstance(backend, str) else None,
                    "machine": machine if isinstance(machine, str) and machine else None,
                    "bound": backend == BACKEND})
    return out


def bound_agents(machine: str, root=None) -> list:
    """The profiles bound to this machine, in list order."""
    return [b["profile"] for b in list_bindings(root) if b["bound"] and b["machine"] == machine]


def run_hermes(argv: list[str], *, root: Path | None = None) -> subprocess.CompletedProcess[str]:
    """Start at the root we listed. Only -p selects the profile."""
    env = {key: os.environ[key] for key in _CLI_ENV if key in os.environ}
    env["HERMES_HOME"] = str(root or host.hermes_root())
    return subprocess.run(argv, env=env, capture_output=True, text=True, timeout=TIMEOUT_S, shell=False, check=False)


def _hermes(profile: str, *args: str) -> list:
    # An implicit default follows the gateway's active profile instead.
    return ["hermes", "-p", profile, "config", *args]


def _run(runner, argv: list):
    try:
        res = runner(argv)
    except FileNotFoundError as exc:
        raise HorosError("hermes was not found on PATH") from exc
    except OSError as exc:
        raise HorosError(f"could not run hermes: {exc}") from exc
    except subprocess.TimeoutExpired as exc:
        raise HorosError(f"hermes timed out after {TIMEOUT_S}s: {' '.join(argv[1:])}") from exc
    if res.returncode != 0:
        tail = ((res.stderr or res.stdout or "").strip()[-200:]) or f"exit {res.returncode}"
        raise HorosError(f"hermes {' '.join(argv[1:])} failed: {tail}")


def _known(profile: str, root):
    for row in list_bindings(root):
        if row["profile"] == profile:
            return row
    raise HorosError(f"unknown hermes profile {profile!r}")


def _change(now, machine: str | None, runner) -> None:
    """Hermes changes one setting per command. Undo the backend change if the machine write fails."""
    profile = now["profile"]

    def write(key: str, value: str | None) -> None:
        args = ("unset", key) if value is None else ("set", key, value)
        _run(runner, _hermes(profile, *args))

    backend = BACKEND if machine is not None else None
    write(BACKEND_KEY, backend)
    try:
        write(MACHINE_KEY, machine)
    except HorosError as exc:
        if now["backend"] != backend:
            try:
                write(BACKEND_KEY, now["backend"])
            except HorosError as rollback:
                raise HorosError(f"{exc}; could not restore {profile!r}'s backend: {rollback}") from exc
        raise


def _audit(audit, event: str, **fields):
    try:
        audit.write(event, **fields)
    except AuditError as exc:
        raise HorosError(f"{event} changed hermes config but its audit line could not be written: {exc}") from exc


def bind(inv, profile: str, machine: str, *, audit, who: dict, runner=None, root=None) -> dict:
    """A name in another inventory may point to a different machine. Check before either write."""
    rec = inv.get(machine)
    root = Path(root) if root else host.hermes_root()
    now = _known(profile, root)
    home = _profile_dir(root, profile)
    data = data_dir(home=home, root=root)
    path = _dig(_read(home / "config.yaml"), "plugins", "entries", BACKEND, "settings", "inventory_path")
    target = Path(path) if isinstance(path, str) and path else data / "inventory.yaml"
    if target.resolve() != inv.path.resolve():
        raise HorosError(f"Profile {profile!r} cannot see {machine!r} in this inventory. {sharing_hint(profile)}")
    scope = teams.scope(teams.Caller(profile, ""), teams.Teams(data / "teams.yaml").load())
    if why := teams.refusal(scope, rec):
        raise HorosError(f"Profile {profile!r} cannot see {machine!r}: {why}. {sharing_hint(profile)}")
    _change(now, machine, runner or partial(run_hermes, root=root))
    _audit(audit, "agent_bound", profile=profile, machine=machine, who=who)
    return {"profile": profile, "machine": machine, "backend": BACKEND, "bound": True}


def unbind(profile: str, *, audit, who: dict, runner=None, root=None, machine=None) -> dict:
    """Unset both keys. With ``machine`` given, refuse a profile that is not bound to that machine."""
    root = Path(root) if root else host.hermes_root()
    now = _known(profile, root)
    if not now["bound"]:
        raise HorosError(f"profile {profile!r} is not bound to horos")
    if machine is not None and now["machine"] != machine:
        raise HorosError(f"profile {profile!r} is not bound to {machine!r}")
    _change(now, None, runner or partial(run_hermes, root=root))
    _audit(audit, "agent_unbound", profile=profile, machine=now["machine"], who=who)
    return {"profile": profile, "machine": None, "backend": None, "bound": False}
