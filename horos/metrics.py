"""Prometheus text exposition (format 0.0.4) of the stored health data — R2 item 5.

One pure function: ``render(records, health)`` takes the effective inventory records
(``Inventory.list()``) and the raw stored health map (``HealthStore.load()``) and returns the whole
export. It reads files only: it never triggers a check and never contacts a machine.

Sample choice for unknown / not-monitored: OMITTED, not NaN. An absent ``horos_machine_up``
series is exactly what an alert rule keys on ("never answered"), while a NaN would scrape as a
value and pollute ``up == 0`` queries. Latency and last-check samples ride along only when the
stored record carries them.
"""

from __future__ import annotations

import datetime

from . import credentials
from .health import view


def _esc(v) -> str:
    """Label-value escaping per the exposition spec: backslash, double quote, newline."""
    return str(v).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _labels(rec: dict) -> str:
    return f'machine="{_esc(rec["machine"])}",id="{_esc(rec["id"])}",level="{_esc(rec["level"])}"'


def render(records, health, today=None) -> str:
    up, lat, ts, info, cred = [], [], [], [], []
    today = today or datetime.date.today()
    for rec in records:
        hv = view(rec, health.get(rec["machine"], {}))  # the same view the page and the report use
        if hv["status"] == "up":
            up.append(f"horos_machine_up{{{ _labels(rec) }}} 1")
        elif hv["status"] in ("down", "degraded"):  # 9.1: a connected machine that missed heartbeats is not up
            up.append(f"horos_machine_up{{{ _labels(rec) }}} 0")
        # unknown and not-monitored: no up sample (see module docstring)
        if hv["latency_ms"] is not None:
            lat.append(f"horos_machine_latency_seconds{{{ _labels(rec) }}} {hv['latency_ms'] / 1000!r}")
        if hv["at"] is not None:
            ts.append(f"horos_machine_last_check_timestamp_seconds{{{ _labels(rec) }}} {float(hv['at'])!r}")
        info.append(f'horos_machine_contact_info{{machine="{_esc(rec["machine"])}",contact="{_esc(rec["contact"])}"}} 1')
        for c in rec.get("credentials") or []:  # spec 10: the days gauge; names only, never refs or values
            days = credentials.days_remaining(c, today)
            if days is not None:
                cred.append(f'horos_credential_days_remaining{{machine="{_esc(rec["machine"])}",'
                            f'credential="{_esc(c["id"])}",kind="{_esc(c.get("kind"))}"}} {days}')
    lines = [
        "# HELP horos_machine_up 1 when the last stored check said up, 0 when down or degraded; no sample when unknown or not-monitored.",
        "# TYPE horos_machine_up gauge",
        "# HELP horos_machine_latency_seconds Duration of the last stored check, in seconds.",
        "# TYPE horos_machine_latency_seconds gauge",
        "# HELP horos_machine_last_check_timestamp_seconds Unix time of the last stored check.",
        "# TYPE horos_machine_last_check_timestamp_seconds gauge",
        "# HELP horos_machine_contact_info Always 1; the label carries the contact policy.",
        "# TYPE horos_machine_contact_info gauge",
        "# HELP horos_inventory_machines Number of records in the inventory.",
        "# TYPE horos_inventory_machines gauge",
        "# HELP horos_credential_days_remaining Days until the credential's nearest deadline (expiry or "
        "rotation end); negative when past. Names only; no vault refs.",
        "# TYPE horos_credential_days_remaining gauge",
    ]
    lines += up + lat + ts + info + cred + [f"horos_inventory_machines {len(records)}"]
    return "\n".join(lines) + "\n"