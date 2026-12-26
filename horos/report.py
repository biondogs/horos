"""hw_report: render the inventory file as markdown or json. Reads the file only."""

from __future__ import annotations

import datetime
import json
import urllib.request

from . import credentials as credentials_mod
from . import health as health_mod
from .store import Inventory, TYPES, HorosError


def _health_of(r: dict, store) -> dict:
    v = health_mod.view(r, store.get(r["machine"]) if store is not None else {})
    return {"status": v["status"], "last_check": v["at"], "latency_ms": v["latency_ms"], "last_error": v["error"],
            "stats": v.get("stats"), "stats_at": v.get("stats_at")}


def _stats_note(stats) -> str:
    """Compact one-line stats summary for the md report (RA58); empty when there is no sample."""
    if not isinstance(stats, dict):
        return ""
    bits = []
    load = stats.get("load")
    if isinstance(load, list) and load:
        bits.append(f"load {load[0]}")
    mem = stats.get("mem") or {}
    if mem.get("total"):
        bits.append(f"mem {100 * mem.get('used', 0) // mem['total']}%")
    for d in (stats.get("disks") or [])[:1]:
        if d.get("pct_used") is not None:
            bits.append(f"disk {d.get('mount', '?')} {d['pct_used']}%")
    for g in stats.get("gpus") or []:
        bits.append(f"gpu {g.get('name', 'gpu')} {g.get('util_pct', '?')}%")
    return " | " + ", ".join(bits) if bits else ""


def build(inv: Inventory, health=None) -> dict:
    """``health`` is a HealthStore; None = no results yet (never -> not-monitored, others unknown)."""
    rows = inv.list()
    boards: dict = {}
    for r in rows:
        boards.setdefault(r["board"], []).append(r)
    counts = {t: 0 for t in TYPES}
    for r in rows:
        counts[r["type"]] += 1
    today = datetime.date.today()
    return {
        "total": len(rows),
        "boards": {
            b: [
                {**{k: r[k] for k in ("machine", "board", "type", "lock", "watched", "contact", "console_mode", "agent_actions", "agent_ssh", "cap",
                                                  "proposed_type") if k in r},
                 "health": _health_of(r, health)}
                for r in rs
            ]
            for b, rs in sorted(boards.items())
        },
        "counts_by_type": counts,
        "unwatched": sorted(r["machine"] for r in rows if not r["watched"]),
        # Spec 10/11: the Credentials section. Status and dates only; retired rows are hidden, as in
        # ``hw cred list``, and no field can carry a value.
        "credentials": [
            {"machine": r["machine"], "id": c["id"], "kind": c.get("kind"), "level": r["level"],
             "status": credentials_mod.status(c, today), "expires": c.get("expires"),
             "last_rotated": c.get("last_rotated"), "fingerprint": c.get("fingerprint")}
            for r in rows for c in r.get("credentials") or [] if c.get("state") != "retired"
        ],
    }


def render(inv: Inventory, fmt: str = "md", health=None) -> str:
    data = build(inv, health)
    if fmt == "json":
        return json.dumps(data, indent=2, sort_keys=True)
    if fmt != "md":
        raise HorosError("format must be md or json")
    lines = ["# Horos hardware report", "", f"Machines: {data['total']}", ""]
    for board, rs in data["boards"].items():
        lines += [f"## {board}", "", "| machine | board | type | lock | contact | console | agent | agent ssh | watched | health |",
                  "|---|---|---|---|---|---|---|---|---|---|"]
        for r in rs:
            t = r["type"] + (f" (untagged, cap {r['cap']})" if r.get("cap") else "")
            h = r["health"]
            hs = h["status"] + (f" ({h['latency_ms']} ms)" if h["latency_ms"] is not None else "") + (f": {h['last_error']}" if h["last_error"] else "")
            if r["contact"] == "connected":
                hs += _stats_note(h.get("stats"))
            lines.append(f"| {r['machine']} | {r['board']} | {t} | {r['lock']} | {r['contact']} | {r['console_mode']} | {r['agent_actions']} | {r['agent_ssh']} | "
                         f"{'yes' if r['watched'] else 'no'} | {hs} |")
        lines.append("")
    lines += ["## Counts by type", ""]
    lines += [f"- {t}: {n}" for t, n in data["counts_by_type"].items()]
    lines += ["", "## Unwatched", ""]
    lines += [f"- {m}" for m in data["unwatched"]] or ["- none"]
    lines += ["", "## Credentials", ""]
    if data["credentials"]:
        lines += ["| machine | credential | kind | status | expires | last rotated |", "|---|---|---|---|---|---|"]
        lines += [f"| {c['machine']} | {c['id']} | {c['kind']} | {c['status']} | {c['expires'] or '-'} | "
                  f"{c['last_rotated'] or '-'} |" for c in data["credentials"]]
    else:
        lines += ["- none"]
    return "\n".join(lines) + "\n"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """The target URL may carry a credential: a redirect is an HTTPError, never a second request."""

    def redirect_request(self, *args):
        return None


def _post(url: str, body: bytes) -> None:
    request = urllib.request.Request(url, data=body, method="POST")
    with urllib.request.build_opener(_NoRedirect).open(request, timeout=10) as reply:
        reply.read()


def notify(text: str, target: str, sender=None) -> bool:
    """POST the report to the configured notification target URL.

    Only called on explicit request. An empty target is a no-op: nothing is sent.
    """
    if not target:
        return False
    if sender is None:
        sender = _post

    sender(target, text.encode())
    return True
