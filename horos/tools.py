"""The hw_* inventory and credential handlers; HANDLERS adds those of agent_tools. sdk_tools declares the tools.

The inventory tools mutate the inventory file only. No tool here opens a session, and no credential value is returned.
What widens an agent's reach (unfreeze, more contact, type, board, retire) is the operator's: refused here and audited.
"""

from __future__ import annotations

import datetime
import getpass
import json
import logging

from . import agent_tools, oob_tools
from . import console as console_mod
from . import credentials as credentials_mod
from . import report as report_mod
from . import teams as teams_mod
from .sdk_tools import SCHEMAS  # noqa: F401 - the package and the MCP server take it from here
from .settings import _health, _inv
from .store import CONTACTS, PLUGIN_ID, HorosError, OperatorOnly, contact_command, data_dir

logger = logging.getLogger(__name__)


def _shown(out):
    """Agents see a credential's names and dates. How a certificate is signed stays out: a signer command may hold anything.
    Of a BMC or IP-KVM they see the kind, not the address: they reach it through hw_oob_* alone."""
    for rec in out.get("machines") or [out] if isinstance(out, dict) else ():
        if isinstance(rec, dict) and isinstance(rec.get("oob"), dict):
            rec["oob"] = {slot: e.get("kind") if isinstance(e, dict) else None for slot, e in rec["oob"].items()}
        if isinstance(rec, dict) and isinstance(rec.get("credentials"), list):
            rec["credentials"] = [{k: v for k, v in c.items() if k != "ca"} for c in rec["credentials"]]
    return out


def _tool(fn):
    """Handlers take (args, **kw) and return a JSON string; never raise."""

    def run(args):
        try:
            return fn(args)
        except OperatorOnly:
            console_mod.Audit(data_dir() / "console-audit.jsonl").write(
                "operator_only", tool=fn.__name__, machine=args["machine"], profile=teams_mod.identity().profile)
            raise

    def wrapper(args, **kwargs):
        try:
            return json.dumps(_shown(run(args or {})), sort_keys=True)
        except HorosError as exc:
            return json.dumps({"error": str(exc)})
        except Exception as exc:  # noqa: BLE001
            logger.debug("%s: tool failed", PLUGIN_ID, exc_info=True)
            return json.dumps({"error": f"failed: {exc}"})

    wrapper.__name__ = fn.__name__
    return wrapper


def _need(args, *keys):
    for k in keys:
        if args.get(k) in (None, ""):
            raise HorosError(f"{k} is required")


def _onoff(v):
    if v in (True, "on", "true", "yes"):
        return True
    if v in (False, "off", "false", "no"):
        return False
    raise HorosError("state must be on or off")


def _scoped_inv():
    """R2-04 T1: the inventory as the calling profile / kanban board's teams see it (agent tools only)."""
    return teams_mod.Scoped(_inv(), teams_mod.scope(teams_mod.identity(), teams_mod.Teams().load()))


def _team_guard(rec):
    """R2-04 T1: refuse a write whose machine (or target board) is outside the caller's teams."""
    caller = teams_mod.identity()
    why = teams_mod.refusal(teams_mod.scope(caller, teams_mod.Teams().load()), rec)
    if why:  # audited like agent_tools._entity's refusals
        console_mod.Audit(data_dir() / "console-audit.jsonl").write(
            "team_refused", machine=rec["machine"], board=rec["board"], profile=caller.profile,
            kanban_board=caller.kanban_board)
        raise HorosError(why)


def _guarded(machine):
    rec = _inv().get(machine)
    _team_guard(rec)
    return rec


@_tool
def hw_list(a):
    scoped = _scoped_inv()
    machines = scoped.list(a.get("board"), a.get("type"), a.get("watched"), a.get("contact"))
    if not machines and (hint := scoped.inv.upgrade_hint()):
        return {"machines": machines, "hint": hint}
    return {"machines": machines}


@_tool
def hw_add(a):
    _need(a, "machine", "board", "access")
    _team_guard({"machine": a["machine"], "board": a["board"]})
    contact = a.get("contact") or "never"
    if contact in CONTACTS and contact != "never":
        raise OperatorOnly(f"{a['machine']!r} was not added: contact {contact} is operator-only. Add it without contact first",
                           *contact_command(a["machine"], contact))
    return _inv().add(a["machine"], a["board"], a["access"], vault=a.get("vault"), contact=contact,
                      proposed_type=a.get("type"))


@_tool
def hw_retire(a):
    _need(a, "machine")
    _guarded(a["machine"])
    raise OperatorOnly(f"retiring {a['machine']!r} is operator-only", "retire", a["machine"])


@_tool
def hw_type(a):
    _need(a, "machine", "type")
    _guarded(a["machine"])
    return _inv().set_type(a["machine"], a["type"])


@_tool
def hw_board(a):
    _need(a, "machine", "board")
    _guarded(a["machine"])
    _team_guard({"machine": a["machine"], "board": a["board"]})
    return _inv().set_board(a["machine"], a["board"])


@_tool
def hw_lock(a):
    _need(a, "machine", "lock")
    _guarded(a["machine"])
    return _inv().set_lock(a["machine"], a["lock"])


@_tool
def hw_watch(a):
    _need(a, "machine", "state")
    _guarded(a["machine"])
    return _inv().set_watch(a["machine"], _onoff(a["state"]))


@_tool
def hw_contact(a):
    _need(a, "machine", "contact")
    _guarded(a["machine"])
    return _inv().set_contact(a["machine"], a["contact"])


@_tool
def hw_report(a):
    fmt = a.get("format", "md")
    text = report_mod.render(_scoped_inv(), fmt, _health())
    return {"format": fmt, "report": json.loads(text) if fmt == "json" else text}


HANDLERS = {"hw_list": hw_list, "hw_add": hw_add, "hw_retire": hw_retire, "hw_type": hw_type, "hw_board": hw_board,
            "hw_lock": hw_lock, "hw_watch": hw_watch, "hw_contact": hw_contact, "hw_report": hw_report}
HANDLERS.update(agent_tools.HANDLERS)
HANDLERS.update(oob_tools.HANDLERS)


def _cred_rows(inv, machine=None, status=None, kind=None):
    """Spec 10 view: names, dates and status only. Retired rows are hidden unless asked for by --status."""
    today = datetime.date.today()
    out = []
    for r in inv.list():
        if machine and r["machine"] != machine:
            continue
        for c in r.get("credentials") or []:
            st = credentials_mod.status(c, today)
            if st == "retired" and status != "retired":
                continue
            if status and st != status:
                continue
            if kind and c.get("kind") != kind:
                continue
            out.append((r["machine"], c, st, today))
    return out


# -- agent-facing credential surface (spec 13, C8): reads and an offline plan, never a value or an apply path.
def _cred_view(c, st):
    """Spec 13: a tool result carries names, dates, statuses and fingerprints only."""
    return {"id": c["id"], "kind": c["kind"], "status": st, "expires": c.get("expires"),
            "last_rotated": c.get("last_rotated"), "fingerprint": c.get("fingerprint")}


@_tool
def hw_cred_list(a):
    return {"credentials": [{"machine": m, **_cred_view(c, st)}
                            for m, c, st, _ in _cred_rows(_scoped_inv(), a.get("machine"), a.get("status"), a.get("kind"))]}


@_tool
def hw_cred_due(a):
    today = datetime.date.today()
    out = []
    for m, c, st, _t in _cred_rows(_scoped_inv(), a.get("machine")):
        if st not in ("due", "overdue", "expiring", "expired"):
            continue
        left = credentials_mod.days_remaining(c, today)
        if a.get("within") is not None and left is not None and left > a["within"]:
            continue
        out.append({"machine": m, "days_remaining": left, **_cred_view(c, st)})
    return {"credentials": out}


@_tool
def hw_cred_plan(a):
    """Spec 13: offline plan only, actor.kind agent, so bindable is always false and nothing binds."""
    _need(a, "machine", "id")
    inv = _inv()
    rec = _guarded(a["machine"])
    cred = next((c for c in rec["credentials"] if c.get("id") == a["id"]), None)
    if cred is None:
        raise HorosError(f"unknown credential {a['id']!r} on {a['machine']!r}")
    also = cred.get("also_on") or []
    actor = {"kind": "agent", "user_id": getpass.getuser(), "provider": "tool"}
    data = data_dir()
    audit = console_mod.Audit(data / "console-audit.jsonl")
    return credentials_mod.issue_plan(rec, cred, actor, audit=audit, plans_dir=data / "cred-plans",
                                      others=[r for r in inv.list() if r["machine"] in also or r["id"] in also])


HANDLERS.update({"hw_cred_list": hw_cred_list, "hw_cred_due": hw_cred_due, "hw_cred_plan": hw_cred_plan})
