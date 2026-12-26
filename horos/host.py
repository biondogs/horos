"""What Hermes supplies to Horos: the serving profile, its home, settings, secrets and terminal backend.

The plugin's setup hands its Services to ``bind``; every other module asks here. Unbound (the MCP server, the tests,
the dashboard's own copy of the package) the answers come from $HERMES_HOME, its config.yaml and the environment.
"""

from __future__ import annotations

import os
from pathlib import Path

import yaml

PLUGIN_ID = "horos"  # the one place the codename lives
UNNAMED = "custom"  # Hermes' name for a home that is no profile

_services = None


def bind(services) -> None:
    """Keep the Services of this activation; None unbinds. Hermes loads the package once per profile."""
    global _services
    _services = services


def process_home() -> Path:
    """The home this process was started with, whichever profile a call is served for."""
    return Path(os.environ.get("HERMES_HOME") or os.path.join(os.path.expanduser("~"), ".hermes"))


def profile_home() -> Path:
    """The serving profile's home."""
    return process_home() if _services is None else Path(_services.profile_home)


def hermes_root() -> Path:
    """The default profile's home: ~/.hermes, or a custom root without its profiles/<name> suffix."""
    home, native = process_home(), Path.home() / ".hermes"
    if home.resolve().is_relative_to(native.resolve()):
        return native
    return home.parent.parent if home.parent.name == "profiles" else home


def _process_profile() -> str:
    """The profile owning the process home, named the way Services.profile names it."""
    home, root = process_home().resolve(), hermes_root().resolve()
    if home == root:
        return "default"
    return home.name if home.parent == root / "profiles" else UNNAMED


def profile() -> str:
    """The calling profile, for teams and policy narrowing (access control). A launcher pin (the kanban dispatcher's
    HERMES_PROFILE_NAME/HERMES_PROFILE) names it, but only while this process serves its own profile: a call served for
    another profile is that profile's. "" when no profile is known: it matches no team and no narrowing entry."""
    if _services is None:
        return ""
    serving = _services.profile
    if serving == _process_profile():
        for name in ("HERMES_PROFILE_NAME", "HERMES_PROFILE"):
            pinned = (os.environ.get(name) or "").strip()
            if pinned:
                return pinned
    if serving == UNNAMED and profile_home().parent.name != "profiles":
        return ""
    return serving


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
    """A secret the manifest declares, from the serving profile; unbound, from the process environment."""
    return os.environ.get(name) if _services is None else _services.secrets.get(name)


def terminal_backend_name() -> str:
    """The serving profile's terminal.backend, "" when unset."""
    name = _dig(config(), "terminal", "backend") if _services is None else _services.host_settings.get("terminal.backend")
    return name if isinstance(name, str) else ""
