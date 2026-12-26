"""What Hermes supplies to Horos: the serving profile, its home, settings, secrets and terminal backend.

The plugin's setup hands its Services to ``bind``; every other module asks here. Unbound (the MCP server, the tests,
the dashboard's own copy of the package) the answers come from $HERMES_HOME, its config.yaml and the environment.
"""

from __future__ import annotations

import os
from pathlib import Path

import yaml

PLUGIN_ID = "horos"  # the one place the codename lives
SERVING_ROLES = ("gateway", "serve")  # processes that name the profile they serve on every call

_services = None
_home: Path | None = None  # the profile's home and the process role, kept past an unload: terminals opened before go on
_role = ""
_unbound_secret = os.environ.get


def bind(services) -> None:
    """Keep the Services of this activation; None unbinds. Hermes loads the package once per profile."""
    global _services, _home, _role
    _services = services
    _home = None if services is None else Path(services.profile_home)
    _role = "" if services is None else services.process_role


def read_secrets_with(read) -> None:
    """How ``secret`` reads while no Services are bound: the dashboard passes Hermes' per-profile lookup."""
    global _unbound_secret
    _unbound_secret = read


def process_home() -> Path:
    """The home this process was started with, whichever profile a call is served for."""
    return Path(os.environ.get("HERMES_HOME") or os.path.join(os.path.expanduser("~"), ".hermes"))


def profile_home() -> Path:
    """The serving profile's home."""
    return process_home() if _home is None else _home


def hermes_root() -> Path:
    """The default profile's home: ~/.hermes, or a custom root without its profiles/<name> suffix."""
    home, native = process_home(), Path.home() / ".hermes"
    if home.resolve().is_relative_to(native.resolve()):
        return native
    return home.parent.parent if home.parent.name == "profiles" else home


def _profile_of(home: Path) -> str:
    """The profile owning a home: the folder's own name, as Services.profile calls a linked or oddly named one "custom"."""
    root = hermes_root()
    for spelled in (home, home.resolve()):
        if spelled in (root, root.resolve()):
            return "default"
        if spelled.parent.name == "profiles" and not spelled.name.startswith("."):
            return spelled.name
    return ""


def _process_role() -> str:
    global _role
    try:
        _role = _services.process_role
    except RuntimeError:  # unloaded: the last answer stands
        pass
    return _role


def profile() -> str:
    """The calling profile, for teams and policy narrowing (access control). A launcher pin (the kanban dispatcher's
    HERMES_PROFILE_NAME/HERMES_PROFILE) names it, but only in a process that works for its own profile alone. "" when no
    profile is known: it matches no team and no narrowing entry."""
    if _services is None:
        return ""
    if _home.resolve() == process_home().resolve() and _process_role() not in SERVING_ROLES:
        for name in ("HERMES_PROFILE_NAME", "HERMES_PROFILE"):
            pinned = (os.environ.get(name) or "").strip()
            if pinned:
                return pinned
    return _profile_of(_home)


def _dig(data, *keys):
    for key in keys:
        data = data.get(key) if isinstance(data, dict) else None
    return data


def config() -> dict:
    """The serving profile's config.yaml as written; {} when missing or unreadable."""
    try:
        data = yaml.safe_load((profile_home() / "config.yaml").read_text(encoding="utf-8"))
    except (OSError, UnicodeError, yaml.YAMLError):
        return {}
    return data if isinstance(data, dict) else {}


def setting(key: str, default=None):
    """One of this plugin's settings, read live; a dotted key reaches into a mapping."""
    if _services is not None:
        return _services.settings.get(key, default)
    value = _dig(config(), "plugins", "entries", PLUGIN_ID, "settings", *key.split("."))
    return default if value is None else value


def secret(name: str) -> str | None:
    """A secret the manifest declares, from the serving profile."""
    return _unbound_secret(name) if _services is None else _services.secrets.get(name)


def terminal_backend_name() -> str:
    """The serving profile's terminal.backend, "" when unset."""
    name = _dig(config(), "terminal", "backend") if _services is None else _services.host_settings.get("terminal.backend")
    return name if isinstance(name, str) else ""
