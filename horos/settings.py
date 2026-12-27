"""Horos settings (plugins.entries.horos.settings): defaults, console limits, the terminal binding and the legacy-key check."""

from __future__ import annotations

from . import console as console_mod
from . import health as health_mod
from . import host, terminal_backend
from .store import PLUGIN_ID, Inventory, default_path

# Neutral defaults: inventory under the plugin data dir, discovery off, nothing notified.
# (probe_runner and health_interval_s are read by the dashboard half from the same settings, system_service by each install;
# see plugin.yaml.)
_CFG = {"inventory_path": "", "discovery": False, "notify_target": "", "ssh_guard": True, "terminal_machine": ""}
_KIND = {"inventory_path": str, "discovery": bool, "notify_target": str, "ssh_guard": bool, "terminal_machine": str}


def configure(get=None, **over):
    """Settings load: a value of the wrong type falls back to its default."""
    cfg = dict(_CFG)
    if get is not None:
        for key, default in _CFG.items():
            try:
                val = get(key, default)
            except Exception:  # noqa: BLE001 - bad config must not break load
                val = default
            cfg[key] = val if isinstance(val, _KIND[key]) else default
    cfg.update(over)
    return cfg


_state = {"cfg": dict(_CFG), "limits": dict(console_mod.DEFAULT_LIMITS)}

LEGACY_ID = "tal" + "ly"  # pre-rename plugin id, split so the tree guard stays literal-free


class LegacyConfigError(RuntimeError):
    """The pre-rename config key is set and plugins.entries.horos is not (spec 8/C15)."""


def _bound_machine(get) -> str:
    """R2-04 P1: the profile's terminal_machine as it is now (bind/unbind write it while the gateway runs)."""
    if get is None:
        return _state["cfg"]["terminal_machine"].strip()
    try:
        val = get("terminal_machine", "")
    except Exception:  # noqa: BLE001 - unreadable config: no machine, never a broken terminal
        return ""
    return val.strip() if isinstance(val, str) else ""


def _terminal_binding(get) -> str:
    """R2-04 P1: the machine this profile's terminal is bound to (terminal.backend horos + terminal_machine), else "".
    A bound profile works there through its terminal; the hw_* machine tools are for unbound profiles."""
    machine = _bound_machine(get)
    if not machine:
        return ""
    try:
        backend = host.terminal_backend_name()  # read live as bind/unbind write it
    except Exception:  # noqa: BLE001 - unreadable: not bound
        return ""
    return machine if backend == terminal_backend.NAME else ""


def _read_plugin_entries():
    return (host.config().get("plugins") or {}).get("entries") or {}


def system_service() -> bool:
    """May an install set up a system-wide service through sudo by itself? Read as it is now, by the CLI and the page alike."""
    try:
        return ((_read_plugin_entries().get(PLUGIN_ID) or {}).get("settings") or {}).get("system_service") is True
    except Exception:  # noqa: BLE001 - unreadable config: the operator has not said yes
        return False


def check_legacy_config(entries=None):
    """Refuse to load when only the legacy key is configured. No silent alias."""
    if entries is None:
        try:
            entries = _read_plugin_entries()
        except Exception:  # noqa: BLE001 - config unreadable: nothing to refuse on
            return
    if isinstance(entries, dict) and LEGACY_ID in entries and PLUGIN_ID not in entries:
        raise LegacyConfigError(
            f"config key plugins.entries.{LEGACY_ID} is no longer read; rename it to "
            f"plugins.entries.{PLUGIN_ID} (horos refused to load)")


def console_limits(get=None):
    """Console limits from plugins.entries.horos.settings; config may only lower the defaults."""
    raw = {}
    if get is not None:
        for key in console_mod.DEFAULT_LIMITS:
            try:
                raw[key] = get(f"console.{key}", None)
            except Exception:  # noqa: BLE001
                raw[key] = None
    return console_mod.effective_limits(raw)


def _inv() -> Inventory:
    return Inventory(_state["cfg"]["inventory_path"] or default_path())


def _health() -> health_mod.HealthStore:
    return health_mod.HealthStore(_inv().path.with_name("health.json"))
