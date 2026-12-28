"""What Hermes supplies to Horos: the serving profile, its home, settings, secrets and terminal backend.

The plugin's setup hands its Services to ``bind``; every other module asks here. Unbound (the MCP server, the tests,
the dashboard's own copy of the package) the answers come from $HERMES_HOME, its config.yaml and the environment.
"""

from __future__ import annotations

import os
import threading
from collections.abc import Callable
from contextvars import Context, ContextVar, copy_context
from pathlib import Path
from typing import TYPE_CHECKING

import yaml

if TYPE_CHECKING:
    from hermes_sdk.services import Services

PLUGIN_ID = "horos"  # the one place the codename lives


class _Activation:
    """Keep the last home with its Services for terminals that outlive an unload."""

    def __init__(self, services: Services) -> None:
        self.services = services
        self.home = Path(services.profile_home)
        self.inventory = ""


_active: _Activation | None = None
_serving: ContextVar[_Activation | None] = ContextVar("horos_serving")
_unbound_secret = os.environ.get


def bind(services: Services | None) -> None:
    """Keep the Services of this activation; None unbinds. Hermes loads the package once per profile."""
    global _active
    # Fresh SDK threads use this package's activation. Copied terminal and job contexts keep their own.
    activation = None if services is None else _Activation(services)
    _active = activation
    _serving.set(activation)


def services() -> Services | None:
    activation = _serving.get(_active)
    return activation.services if activation else None


def call_context() -> Context:
    """Pin the package activation too when a fresh SDK thread has no local binding."""
    context = copy_context()
    context.run(_serving.set, _serving.get(_active))
    return context


def worker(name: str, work: Callable[[], None]) -> threading.Thread:
    """A daemon thread that runs in the caller's profile."""
    return threading.Thread(target=call_context().run, args=(work,), name=name, daemon=True)


def inventory_path(standalone: str) -> str:
    """Remember the last explicit path for an open terminal after unload."""
    activation = _serving.get(_active)
    if activation is None:
        return standalone
    try:
        path = activation.services.settings.get("inventory_path", "")
    except RuntimeError:
        if not _unloaded(activation.services):
            raise
        return activation.inventory
    activation.inventory = path if isinstance(path, str) else ""
    return activation.inventory


def read_secrets_with(read) -> None:
    """How ``secret`` reads while no Services are bound: the dashboard passes Hermes' per-profile lookup."""
    global _unbound_secret
    _unbound_secret = read


def _unloaded(bound: Services) -> bool:
    try:
        bound.process_role
    except RuntimeError:
        return True
    return False


def profile_home() -> Path:
    """The serving profile's home, asked for on every call: a linked profile can be renamed while Hermes runs. Hermes'
    refusal of a profile that moved away stands; only an unloaded plugin goes by the last answer."""
    activation = _serving.get(_active)
    if activation is None:
        return process_home()
    try:
        home = Path(activation.services.profile_home)
    except RuntimeError:
        if not _unloaded(activation.services):
            raise
        return activation.home
    activation.home = home
    return home


def _plain(home: Path) -> Path:
    """A home without "..", which climbs from a link's target as the OS does; the spelling is kept otherwise."""
    if os.pardir not in home.parts:
        return home
    plain = Path(home.anchor)
    for part in home.absolute().parts[1:]:
        plain = (plain.resolve() if plain.is_symlink() else plain).parent if part == os.pardir else plain / part
    return plain


def _native_home() -> Path:
    return Path.home() / (".hermes" + os.environ.get("HERMES_DATA_DIR_SUFFIX", ""))


def process_home() -> Path:
    """The home this process was started with, whichever profile a call is served for."""
    given = os.environ.get("HERMES_HOME", "").strip()
    return Path(os.path.expanduser(os.path.expandvars(given))) if given else _native_home()


def hermes_root() -> Path:
    """The default profile's home: Hermes' default one, or a custom root without its profiles/<name> suffix."""
    home, native = _plain(process_home()), _native_home()
    if home.resolve().is_relative_to(native.resolve()):
        return native
    return home.parent.parent if home.parent.name == "profiles" else home


def _holds_profiles(folder: Path) -> bool:
    """Whether a folder named profiles belongs to a Hermes home."""
    root = folder.parent
    return (root.name == ".hermes" or any((root / mark).exists() for mark in ("config.yaml", ".env", "state.db"))
            or (folder / ".deleted").is_dir() or root.resolve() == hermes_root().resolve())


def _profile_of(home: Path) -> str:
    """The profile owning a home, by the rule Hermes itself uses for a path (it names a home below a profile's too).
    Services.profile is no substitute: it calls a linked, oddly named or nested one "custom", which is in no team."""
    root, home = hermes_root(), _plain(home)
    for spelled in (home, home.resolve()):
        if spelled in (root, root.resolve()):
            return "default"
        for folder in (spelled, *spelled.parents):
            if folder.parent.name == "profiles" and not folder.name.startswith(".") and _holds_profiles(folder.parent):
                return folder.name
            if folder.name == ".hermes":
                break
        if spelled.parent.name == "profiles" and not spelled.name.startswith("."):
            return spelled.name
    return ""


def profile() -> str:
    """The calling profile, for teams and policy narrowing (access control): the one owning the serving home. Only a kanban
    worker goes by the name its dispatcher pinned (HERMES_PROFILE_NAME/HERMES_PROFILE), while it works for its own home; in
    any other process such a variable is a leftover. "" when no profile is known: it matches no team and no narrowing entry."""
    if services() is None:
        return ""
    home = profile_home()
    if os.environ.get("HERMES_KANBAN_TASK") and home.resolve() == process_home().resolve():
        for name in ("HERMES_PROFILE_NAME", "HERMES_PROFILE"):
            pinned = (os.environ.get(name) or "").strip()
            if pinned:
                return pinned
    return _profile_of(home)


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
    bound = services()
    if bound is not None:
        return bound.settings.get(key, default)
    value = _dig(config(), "plugins", "entries", PLUGIN_ID, "settings", *key.split("."))
    return default if value is None else value


def secret(name: str) -> str | None:
    """A secret the manifest declares, from the serving profile."""
    bound = services()
    return _unbound_secret(name) if bound is None else bound.secrets.get(name)


def terminal_backend_name() -> str:
    """The serving profile's terminal.backend, "" when unset."""
    bound = services()
    name = _dig(config(), "terminal", "backend") if bound is None else bound.host_settings.get("terminal.backend")
    return name if isinstance(name, str) else ""
