"""Discovery probe: read-only, policy-driven, proposes a type, never sets it.

Who may be contacted comes only from each record's effective ``contact``:
scheduled discovery contacts ``watched`` records; ``only=<machine>`` (an explicit
operator action) also contacts ``on-request``. ``never`` is never contacted.
There are no built-in host names or exclusion patterns.

The transport is injected (`runner(machine, access) -> facts dict`). No live
transport ships. Every contact attempt is appended to `probe_log` so a reviewer
can prove a machine was never touched.
"""

from __future__ import annotations

from .store import HorosError, Inventory


def default_runner(machine, access):
    """No live transport ships in this build; callers must inject a runner."""
    raise RuntimeError("no probe transport installed; inject a runner")


def suggest_type(machine: str, facts: dict):
    """Heuristic name/fact hint. Returns a type or None. Only ever a suggestion."""
    hint = facts.get("type_hint")
    if hint:
        return hint
    name = machine.lower()
    for key, t in (("twin", "test"), ("test", "test"), ("stag", "staging"), ("dev", "dev"), ("proto", "prototype")):
        if key in name:
            return t
    return None


def run(inv: Inventory, runner=None, only=None, probe_log=None) -> dict:
    runner = runner or default_runner
    log = probe_log if probe_log is not None else []
    result = {"probed": [], "skipped": [], "proposed": {}}
    allowed = ("watched", "on-request") if only is not None else ("watched",)
    rows = inv.list()
    if only is not None:
        rows = [r for r in rows if r["machine"] == only]
        if not rows:
            raise HorosError(f"unknown machine {only!r}")
    for rec in rows:
        m = rec["machine"]
        if rec["contact"] not in allowed:
            result["skipped"].append((m, f"contact={rec['contact']}"))
            continue
        log.append(m)
        try:
            facts = runner(m, rec["access"]) or {}
        except Exception as exc:  # one dead machine must not stop the sweep
            result["skipped"].append((m, f"error: {exc}"))
            continue
        result["probed"].append(m)
        proposed = suggest_type(m, facts)
        if proposed and not rec["tagged"]:
            inv.propose_type(m, proposed)
            result["proposed"][m] = proposed
    return result
