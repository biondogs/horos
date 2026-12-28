"""Horos credentials: record schema, validation, due/overdue status, the rotation plan engine and the apply
orchestration (R2-03 spec 3, 6, 8.4-8.7, 9, 10).

A credential carries a Vaultwarden reference *name*, never a value (spec 3.2): anything secret-shaped is
refused here, so no secret can reach the inventory through this module. Plans resolve SSH settings locally.
Callers inject ``today``, ``clock``, and the only vault or remote contact
is the online plan's injected ``vault`` / ``preflight`` (spec 6.1). ``apply`` / ``recover`` (spec 6.4, 8.6) reach
the vault, the remote and the key tools only through an injected ``ApplyEnv``.
"""

from __future__ import annotations

import contextlib
import datetime
import fcntl
import hashlib
import json
import os
import re
import secrets
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from .store import CONTACTS, HorosError

KINDS = ("ssh-key", "ssh-cert", "password", "token")
STATES = ("active", "rotating", "failed", "failed:revoke", "failed:rollback", "failed:finish", "retired")
STATE_REFUSALS = {"rotating": "apply_running", "retired": "retired"}  # any other but active: "unfinished"
FAILED_STATES = ("failed", "failed:revoke", "failed:rollback", "failed:finish")  # spec 8.4 matrix
SSH_KINDS = ("ssh-key", "ssh-cert")
CRED_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")  # spec 3.1
LOGIN_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")  # spec 3.1 login_user
REF_MAX = 128
# Spec 3.2: a 32+ letter/digit run with no separator looks like a raw secret, not a name.
_ENTROPY_RE = re.compile(r"[A-Za-z0-9]{32,}")
CRED_FIELDS = frozenset(("id", "kind", "purpose", "vault_ref", "login_user", "also_on", "fingerprint",
                         "created", "expires", "last_rotated", "state", "rotation", "delivery", "ca"))
ROTATION_FIELDS = frozenset(("interval_days", "warn_days", "grace_days", "auto", "allow_restricted"))
CA_SIGNERS = ("vault", "command")
# Spec 10, worst first: the first rule that matches wins.
STATUS_RANK = ("expired", "overdue", "expiring", "due", "ok", "unscheduled", "retired")
DEFAULT_WARN_DAYS = 14


def check_ref(name, what="vault ref"):
    """Spec 3.2: a ref is a name. Refuses empty, whitespace, over-long, PEM/key/token material, URL
    userinfo and bare high-entropy runs. The error text never echoes the refused value."""
    if not isinstance(name, str) or not name:
        raise HorosError(f"{what} must be a non-empty reference name")
    if any(c.isspace() for c in name):
        raise HorosError(f"{what} must not contain whitespace")
    if len(name) > REF_MAX:
        raise HorosError(f"{what} must be at most {REF_MAX} chars")
    if "-----BEGIN" in name:
        raise HorosError(f"{what} looks like a PEM body, not a name")
    if "ssh-" in name:
        raise HorosError(f"{what} looks like a key body, not a name")
    if "AKIA" in name:
        raise HorosError(f"{what} looks like an access key id, not a name")
    if "://" in name and re.search(r"://[^/?#]*@", name):
        raise HorosError(f"{what} must not carry URL userinfo")
    if _ENTROPY_RE.search(name):
        raise HorosError(f"{what} looks like a raw secret run, not a name")
    return name


def _date(value, what):
    if value is None:
        return None
    if isinstance(value, datetime.date):
        return value
    try:
        return datetime.date.fromisoformat(str(value))
    except ValueError:
        raise HorosError(f"{what} must be an ISO date (YYYY-MM-DD)")


def normalize(cred):
    """Spec 3.1: unknown keys are dropped with a warning. Returns (cred, warnings)."""
    out = {k: v for k, v in cred.items() if k in CRED_FIELDS}
    warnings = [f"dropped unknown key {k!r}" for k in sorted(set(cred) - set(out))]
    rot = cred.get("rotation")
    if isinstance(rot, dict):
        out["rotation"] = {k: v for k, v in rot.items() if k in ROTATION_FIELDS}
        warnings += [f"dropped unknown rotation key {k!r}" for k in sorted(set(rot) - set(out["rotation"]))]
    return out, warnings


def credential_problems(cred, owner_id=None):
    """Spec 3.1 validation in record_problems style: a non-empty list means the record is invalid."""
    problems = []
    cid = cred.get("id")
    if not isinstance(cid, str) or not CRED_ID_RE.match(cid):
        problems.append(f"credential id must match {CRED_ID_RE.pattern}")
    kind = cred.get("kind")
    if kind not in KINDS:
        problems.append(f"kind must be one of {', '.join(KINDS)}")
    if cred.get("state", "active") not in STATES:
        problems.append(f"state must be one of {', '.join(STATES)}")
    purpose = cred.get("purpose")
    if purpose is not None:
        if not isinstance(purpose, str) or len(purpose) > 200:
            problems.append("purpose must be text of at most 200 chars")
        elif "-----BEGIN" in purpose or _ENTROPY_RE.search(purpose):
            problems.append("purpose must not look like a secret")
    try:
        check_ref(cred.get("vault_ref"))
    except HorosError as exc:
        problems.append(str(exc))
    login = cred.get("login_user")
    if login is not None:
        if kind not in SSH_KINDS:
            problems.append("login_user is ssh-key/ssh-cert only")
        elif not isinstance(login, str) or not LOGIN_RE.match(login):
            problems.append(f"login_user must match {LOGIN_RE.pattern}")
    also = cred.get("also_on")
    if also is not None:
        if not isinstance(also, list) or any(not isinstance(a, str) for a in also):
            problems.append("also_on must be a list of machine ids")
        elif owner_id is not None and owner_id in also:
            problems.append("also_on must differ from the owner")
    for field in ("created", "expires", "last_rotated"):
        try:
            _date(cred.get(field), field)
        except HorosError as exc:
            problems.append(str(exc))
    rot = cred.get("rotation") or {}
    if not isinstance(rot, dict):
        problems.append("rotation must be a mapping")
    else:
        interval = rot.get("interval_days")
        if interval is not None and (not isinstance(interval, int) or isinstance(interval, bool)
                                     or not 1 <= interval <= 3650):
            problems.append("rotation.interval_days must be an int in 1-3650")
        warn = rot.get("warn_days", DEFAULT_WARN_DAYS)
        if not isinstance(warn, int) or isinstance(warn, bool) or warn < 0:
            problems.append("rotation.warn_days must be an int >= 0")
        elif interval is not None and warn >= interval:
            problems.append("rotation.warn_days must be below interval_days")
        grace = rot.get("grace_days")  # accepted in stored records; it has no effect
        if grace is not None and (not isinstance(grace, int) or isinstance(grace, bool) or grace < 0):
            problems.append("rotation.grace_days must be an int >= 0")
        if "auto" in rot and (not isinstance(rot["auto"], bool) or (kind != "ssh-cert" and rot["auto"])):
            problems.append("rotation.auto is a boolean, ssh-cert only")
        if "allow_restricted" in rot and not isinstance(rot["allow_restricted"], bool):
            problems.append("rotation.allow_restricted must be a boolean")
    if cred.get("delivery") is not None and kind != "ssh-key":
        problems.append("delivery is ssh-key only")
    if cred.get("ca") is not None and kind != "ssh-cert":
        problems.append("ca is ssh-cert only")
    return problems


def build(fields, today=None):
    """Build a validated credential record from CLI fields (hw cred add / adopt).

    Returns (cred, warnings); raises HorosError on the first problem. ``created`` defaults to today.
    """
    cred, warnings = normalize(dict(fields))
    cred.setdefault("state", "active")
    if cred.get("created") is None:
        cred["created"] = (today or datetime.date.today()).isoformat()
    problems = credential_problems(cred)
    if problems:
        raise HorosError("; ".join(problems))
    return cred, warnings


def status(cred, today):
    """Spec 10: due/overdue status computed on read from the record and today's date.

    Worst match wins (expired > overdue > expiring > due > ok); retired and unscheduled stand apart.
    """
    if cred.get("state") == "retired":
        return "retired"
    rot = cred.get("rotation") or {}
    warn = rot.get("warn_days", DEFAULT_WARN_DAYS)
    expires = _date(cred.get("expires"), "expires")
    interval = rot.get("interval_days")
    base = _date(cred.get("last_rotated") or cred.get("created"), "last_rotated")
    end = base + datetime.timedelta(days=interval) if interval and base else None
    if expires and today > expires:
        return "expired"
    if end and end < today:
        return "overdue"
    if expires and (expires - today).days <= warn:
        return "expiring"
    if end and (end - today).days <= warn:
        return "due"
    if interval or expires:
        return "ok"
    return "unscheduled"


def days_remaining(cred, today):
    """Days until the nearest deadline (expiry or rotation end); negative when past; None when unscheduled."""
    rot = cred.get("rotation") or {}
    interval = rot.get("interval_days")
    base = _date(cred.get("last_rotated") or cred.get("created"), "last_rotated")
    ends = []
    if cred.get("expires"):
        ends.append((_date(cred["expires"], "expires") - today).days)
    if interval and base:
        ends.append((base + datetime.timedelta(days=interval) - today).days)
    return min(ends) if ends else None

# -- rotation plan engine (spec 6.1-6.3, 9): plan, bind, gate, audit. --
PLAN_TTL_S = 600  # spec 6.1: a plan expires after 10 minutes
PLAN_ID_RE = re.compile(r"^[0-9a-f]{32}$")  # 128 bit
FINDING_RE = re.compile(r"^[a-z0-9_]{1,40}$")  # a preflight finding is a code, never remote text
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
GATED_LEVELS = ("production", "restricted")  # spec 6.3: typed machine id and a green preflight
_REMOTE_STEPS = (
    "revalidate gates, plan revision and preflight; write the fsynced cred_apply_start line",
    "record the sha256 of the remote authorized_keys (the machine's helper saves the file before each change to it)",
    "create the new key and store it in the vault first (replaces the item's value in place; Horos keeps no older one)",
    "add the new public key to the remote authorized_keys with marker horos:{id}:{plan_id}",
    "verify the new key logs in on a fresh connection that uses only it",
    "install the new private key at {delivery} (atomic, 0600), keep the old one only as {delivery}.horos-prev, "
    "and update the record",
    "verify again through the normal alias path",
    "revoke the old public key (Horos-marked lines carrying the old fingerprint); verify old rejected, new accepted",
    "overwrite and unlink {delivery}.horos-prev; set state active; write cred_end",
)
_ROLLBACK = ("up to step 7: restore authorized_keys on every touched machine and the old private key at the delivery path; "
             "the old key stays valid until step 8. The vault is not rolled back: from step 3 on its item holds the new "
             "key, which no machine accepts after a rollback")
_NO_ROLLBACK = "none: Horos changes nothing on the machine for this kind of credential"
VAULT_UNUSED = ("the vault item holds the new key, which no machine accepts; the key in use is the old one at the delivery "
                "path, and the next rotation replaces the vault item")
VAULT_UNCONFIRMED = ("the vault did not confirm step 3, so its item may hold the new key, which no machine accepts; the key "
                     "in use is the old one at the delivery path, and the next rotation replaces the vault item")


def actor_view(actor):
    """The audit/plan form of an actor (spec 9): kind, user_id, provider and nothing else."""
    return {k: actor[k] for k in ("kind", "user_id", "provider") if actor.get(k) is not None}


def also_on(inv, cred):
    """The other machines in inventory order, whether named by machine or id."""
    names = cred.get("also_on") or []
    return [r for r in inv.list() if r["machine"] in names or r["id"] in names] if names else []


def _destinations(machines, ssh_cfg):
    from .agent import destination
    from .health import SshRunner

    cfg = ssh_cfg or SshRunner().config_file()
    targets = {}
    for machine in machines:
        alias = (machine.get("console") or {}).get("ssh_alias")
        targets[machine["machine"]] = destination(cfg, alias) if alias is not None else None
    return targets


def revision(rec, cred, *, others=(), ssh_cfg=None, destinations=None):
    """The digests checked at admission must be the same ones used for every step."""
    machines = [rec, *others]
    if destinations is None:
        destinations = _destinations(machines, ssh_cfg)
    targets = [(m["machine"], (m.get("console") or {}).get("ssh_alias"), destinations[m["machine"]]) for m in machines]
    basis = {"cred": cred, "lock": rec.get("lock", "none"), "type": rec.get("type"), "contact": rec.get("contact"),
             "targets": targets}
    return hashlib.sha256(json.dumps(basis, sort_keys=True, default=str).encode()).hexdigest()


def gates(rec, cred, actor, *, others=(), vault="ready", plan=None, now=None, preflight_ok=True, ssh_cfg=None,
          destinations=None):
    """Spec 6.3 refusal table in table order; the first row that matches refuses.

    ``rec`` is the owner's effective record, ``others`` the effective records of the ``also_on`` machines
    (every touched machine is gated). ``vault`` is the resolver status, ``plan`` the plan being confirmed
    (None at plan time), ``preflight_ok`` whether the agent/ssh preflight is green. -> ``{allowed, reason,
    confirm}``: ``reason`` is the 6.3 token, ``confirm`` is ``typed_id`` (production class) or ``yes``.
    """
    touched = [rec, *others]

    def refuse(reason):
        return {"allowed": False, "reason": reason, "confirm": None}

    if actor.get("kind") != "operator":  # spec 6.2: never an agent, the scheduler or a webhook
        return refuse("not_operator")
    if plan is not None and not plan.get("bindable"):
        return refuse("not_bindable")
    if any(m.get("lock") == "frozen" for m in touched):
        return refuse("frozen")
    if any(m.get("contact") == "never" for m in touched):
        return refuse("contact_never")
    if any(m.get("level") == "restricted" for m in touched) and (cred.get("rotation") or {}).get("allow_restricted") is not True:
        return refuse("restricted")
    gated = any(m.get("level") in GATED_LEVELS for m in touched)
    if gated and not preflight_ok:
        return refuse("preflight_not_green")
    if vault != "ready":
        return refuse(f"vault_{vault}")
    if plan is not None and ((time.time() if now is None else now) >= plan["expires_at"]
                             or plan["revision"] != revision(rec, cred, others=others, ssh_cfg=ssh_cfg,
                                                             destinations=destinations)):
        return refuse("plan_stale")
    state = cred.get("state", "active")
    if state != "active":
        return refuse(STATE_REFUSALS.get(state, "unfinished"))
    return {"allowed": True, "reason": None, "confirm": "typed_id" if gated else "yes"}


def _steps(machine, cred, plan_id):
    kind = cred.get("kind")
    if kind == "ssh-key":
        delivery = (cred.get("delivery") or {}).get("path") or "the delivery path"
        return [s.format(id=cred["id"], plan_id=plan_id, delivery=delivery) for s in _REMOTE_STEPS]
    if kind == "ssh-cert":
        return ["issue a new short-lived certificate (spec 7.3)", "verify it logs in on a fresh connection"]
    return ["rotate the value in the target service yourself (Horos never reads or sets it)",
            f"hw cred mark-rotated {machine} {cred['id']} records the date"]


def plan(rec, cred, actor, *, others=(), vault=None, preflight=None, clock=time.time, ssh_cfg=None):
    """Spec 6.1: a deterministic description of what an apply would do. Always allowed.

    Offline (default) uses the inventory and local ssh -G: no remote contact, no vault read, ``verified: false``.
    Online needs an operator actor, a ``preflight(rec, cred) -> {findings: [code...], ak_sha256?, ak_lines?}``
    callable, every touched machine unfrozen at contact on-request or above, and a ``vault`` resolver that is
    ready; it adds the read-only preflight and a vault item-exists check. Only an operator's plan is bindable.
    """
    touched = [rec, *others]
    rev = revision(rec, cred, others=others, ssh_cfg=ssh_cfg)
    online = bool(preflight and vault is not None and actor.get("kind") == "operator"
                  and all(m.get("lock") != "frozen" and CONTACTS.index(m["contact"]) >= CONTACTS.index("on-request")
                          for m in touched)
                  and vault.status() == "ready")
    findings, facts = [], {}
    if online:
        try:
            result = preflight(rec, cred) or {}
        except Exception:  # noqa: BLE001 - the injected preflight is a boundary; its text never reaches a plan
            result = {"findings": ["preflight_failed"]}
        findings = [f if isinstance(f, str) and FINDING_RE.match(f) else "invalid_finding"
                    for f in result.get("findings") or []]
        if isinstance(result.get("ak_sha256"), str) and SHA256_RE.match(result["ak_sha256"]):
            facts["ak_sha256"] = result["ak_sha256"]
        if isinstance(result.get("ak_lines"), int) and not isinstance(result["ak_lines"], bool):
            facts["ak_lines"] = result["ak_lines"]
        try:
            if not vault.exists(cred["vault_ref"]):
                findings.append("vault_item_missing")
        except HorosError:  # typed vault errors (item_missing, locked, unreachable): code only
            findings.append("vault_item_missing")
    now = clock()
    plan_id = secrets.token_hex(16)
    return {"plan_id": plan_id, "machine": rec["machine"], "machines": [m["machine"] for m in touched],
            "cred": cred["id"], "kind": cred.get("kind"), "level": rec.get("level"), "actor": actor_view(actor),
            "online": online, "verified": online, "findings": findings, **facts,
            "bindable": actor.get("kind") == "operator", "old_fp": cred.get("fingerprint"),
            "steps": _steps(rec["machine"], cred, plan_id),
            "rollback": _ROLLBACK if cred.get("kind") == "ssh-key" else _NO_ROLLBACK,
            "gates": gates(rec, cred, actor, others=others), "revision": rev,
            "created_at": now, "expires_at": now + PLAN_TTL_S}


def agent_preflight(remote_for):
    """Spec 6.1 / CR23: the online plan's read-only preflight over the agent transport (``cred.ak_list``: counts,
    hashes and fingerprints only). Reports whether the record's current key is on the machine exactly once;
    no agent or no cred capability is the ``needs_agent`` finding, so the plan stays offline-capable."""
    def preflight(rec, cred):
        try:
            listing = remote_for(rec, cred.get("login_user"), "").list()
        except HorosError as exc:
            return {"findings": [_code(exc)]}
        hits = sum(1 for x in listing["lines"] if x["fingerprint"] == cred.get("fingerprint"))
        return {"findings": [] if hits == 1 else ["old_key_missing" if not hits else "old_key_duplicate"],
                "ak_sha256": listing["sha256"], "ak_lines": len(listing["lines"])}
    return preflight


def render_plan(p):
    """Plain text for ``hw cred plan``: names, fingerprints, codes and step text only."""
    gate = p["gates"]
    out = [f"plan {p['plan_id']} {p['machine']}/{p['cred']} kind={p['kind']} level={p['level']}",
           f"online={str(p['online']).lower()} verified={str(p['verified']).lower()} "
           f"bindable={str(p['bindable']).lower()} expires_at={int(p['expires_at'])}",
           f"revision {p['revision']}", f"machines: {', '.join(p['machines'])}", f"old fingerprint: {p['old_fp'] or '-'}"]
    out += [f"step {i}: {s}" for i, s in enumerate(p["steps"], 1)]
    out.append("gates: " + (f"allowed (confirm: {gate['confirm']})" if gate["allowed"] else f"refused {gate['reason']}"))
    out.append("findings: " + (", ".join(p["findings"]) or "none"))
    out.append(f"rollback: {p['rollback']}")
    return "\n".join(out)


def save_plan(plans_dir, p):
    """Spec 3.3: ``cred-plans/<plan_id>.json``, created 0600; plan text, steps, fingerprints, revision, expiry."""
    plans_dir = Path(plans_dir)
    plans_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(plans_dir / f"{p['plan_id']}.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(json.dumps(p, sort_keys=True, indent=1) + "\n")


def load_plan(plans_dir, plan_id):
    if not isinstance(plan_id, str) or not PLAN_ID_RE.match(plan_id):
        raise HorosError("unknown plan")
    try:
        return json.loads((Path(plans_dir) / f"{plan_id}.json").read_text())
    except FileNotFoundError:
        raise HorosError("unknown plan") from None


def issue_plan(rec, cred, actor, *, audit, plans_dir, **kw):
    """Plan, audit ``cred_plan`` (spec 9), then write the plan file. An audit failure raises before any file exists."""
    p = plan(rec, cred, actor, **kw)
    audit.write("cred_plan", machine=p["machine"], cred=p["cred"], kind=p["kind"], plan_id=p["plan_id"],
                online=p["online"], bindable=p["bindable"], actor=p["actor"], level=p["level"],
                findings=p["findings"])
    save_plan(plans_dir, p)
    return p


def audit_denied(audit, rec, cred, reason, actor):
    """Spec 9 ``cred_denied``: the 6.3 token, never a value."""
    audit.write("cred_denied", machine=rec["machine"], cred=cred["id"], reason=reason, actor=actor_view(actor),
                level=rec.get("level"))


# -- rotation apply (spec 6.4, 8.3-8.7, 9): verify before revoke, the rollback matrix, resume from the audit trail --
PER_MACHINE_STEPS = (2, 4, 5, 8)  # spec 8.7: steps 4, 5 and 8 per machine; 2 too, each machine has its own snapshot
DESTINATION_ERRORS = ("destination_changed", "destination_unresolved")
MARKER_PREFIX = "horos:"
PREV_SUFFIX = ".horos-prev"  # spec 8.3: the previous identity file, removed only after revoke


class ApplyRefused(HorosError):
    """Refused before any change: a 6.3 token, a preflight finding or a transport refusal (``reason``)."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


class StepFailed(HorosError):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _code(exc):
    code = getattr(exc, "code", None) or getattr(exc, "reason", None)
    return code if isinstance(code, str) and FINDING_RE.match(code) else "error"


@dataclass
class ApplyEnv:
    """What an apply reaches besides the records. ``remote_for(entity, user, plan_id, confirmed=...)`` -> a pinned Remote
    (raises NeedsAgent); ``verifier`` is a cred_remote.SshVerifier. ``hook(step, machine)`` runs at the start of
    every step: a raise there is a failure at that step (plan C5 failure injection)."""
    inventory: object
    audit: object
    vault: object
    remote_for: Callable
    verifier: object
    locks_dir: Path
    keygen: Callable | None = None
    agent_key: Callable | None = None
    public_of: Callable | None = None
    hook: Callable | None = None
    clock: Callable = time.time
    today: Callable = datetime.date.today

    def __post_init__(self):
        from . import cred_keys
        self.keygen = self.keygen or cred_keys.generate
        self.agent_key = self.agent_key or cred_keys.private_agent
        self.public_of = self.public_of or cred_keys.public_of
        self.locks_dir = Path(self.locks_dir)


@contextlib.contextmanager
def _cred_lock(locks_dir, rid, cid):
    """The in-flight half of the mutex (one apply/resume/rollback per credential across processes); ``state:
    rotating`` is the persisted half a crash leaves behind (spec 6.3)."""
    locks_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    with open(locks_dir / f"{rid}.{cid}.lock", "a") as fh:
        try:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ApplyRefused("apply_running") from None
        yield


def _delivery(cred):
    d = cred.get("delivery") or {}
    path = d.get("path")
    if d.get("mode", "file") != "file" or not isinstance(path, str) or not path:
        raise ApplyRefused("no_delivery")
    p = Path(os.path.expanduser(path))
    if not p.is_absolute():
        raise ApplyRefused("no_delivery")
    return p


def read_trail(audit_path, machine, cid):
    """Spec 8.6: the last apply's trail for one credential: its plan id, machines, fingerprints and every
    ``cred_step`` line under that plan id (all sessions: apply, resume), and the state it ended in. None when there is
    none."""
    try:
        text = Path(audit_path).read_text()
    except FileNotFoundError:
        return None
    lines = []
    for raw in text.splitlines():
        with contextlib.suppress(ValueError):
            lines.append(json.loads(raw))
    starts = [x for x in lines if x.get("event") == "cred_apply_start" and x.get("machine") == machine
              and x.get("cred") == cid]
    if not starts:
        return None
    plan_id = starts[-1]["plan_id"]
    first = next(x for x in starts if x["plan_id"] == plan_id)
    binding = next((x for x in starts if x["plan_id"] == plan_id and "destinations" in x), {})
    last = [x for x in lines if x.get("plan_id") == plan_id and x.get("event") in ("cred_apply_start", "cred_end")][-1]
    return {"plan_id": plan_id, "machines": first.get("machines") or [machine], "old_fp": first.get("old_fp"),
            **({"destinations": binding["destinations"]} if binding else {}),
            "new_fp": first.get("new_fp"), "state": last.get("state") or "rotating",
            "steps": [x for x in lines if x.get("event") == "cred_step" and x.get("plan_id") == plan_id]}


class _Run:
    """One apply/resume/rollback session: the step loop, its audit lines and the rollback matrix (spec 8.4)."""

    def __init__(self, env, rec, cred, actor, plan_id, machines, mode, confirm):
        self.env, self.rec, self.cred, self.actor = env, rec, cred, actor
        self.plan_id, self.machines, self.mode, self.confirm = plan_id, machines, mode, confirm
        self.owner, self.cid = rec["machine"], cred["id"]
        self.old_fp, self.new_fp, self.key, self.secret = cred.get("fingerprint"), None, None, None
        self.marker = f"{MARKER_PREFIX}{self.cid}:{plan_id}"
        try:
            self.path = _delivery(cred)
            self.prev = self.path.with_name(self.path.name + PREV_SUFFIX)
        except ApplyRefused:
            self.path = self.prev = None  # refused in _admit, after the gate table
        self.remotes, self.users, self.pre = {}, {}, {}
        self.destinations = _destinations(machines, env.verifier.cfg)
        self.rollback_error = None
        self.sha0, self.sha1, self.added, self.done4 = {}, {}, [], set()
        self.installed, self.mutex, self.ended = False, False, False
        self.vault_note = None  # what a rollback leaves in the vault item
        self.t0 = env.clock()
        self.before = self.after = None

    # -- audit ------------------------------------------------------------------
    def _audit(self, event, **fields):
        return self.env.audit.write(event, plan_id=self.plan_id, **fields)

    def _verify(self, machine, which, ok):
        self._audit("cred_verify", machine=machine, which=which, ok=ok)
        return ok

    def alias(self, machine):
        """The inventory can change independently of the SSH file the transports check."""
        alias = (self.env.inventory.get(machine).get("console") or {}).get("ssh_alias")
        original = next(m for m in self.machines if m["machine"] == machine)
        if not alias or alias != (original.get("console") or {}).get("ssh_alias"):
            raise StepFailed("destination_changed")
        return alias

    def remote(self, machine):
        self.alias(machine)
        return self.remotes[machine]

    # -- admission (refusals: nothing changed, no start line) ---------------------
    def refuse(self, reason):
        with contextlib.suppress(OSError):
            audit_denied(self.env.audit, self.rec, self.cred, reason, self.actor)
        raise ApplyRefused(reason)

    def connect(self):
        """Spec 8.2: every touched machine needs the agent transport; the expected login user is resolved now."""
        for m in self.machines:
            name = m["machine"]
            if not self.destinations[name]:
                self.refuse("needs_agent")
            try:
                self.remotes[name] = self.env.remote_for(m, self.cred.get("login_user"), self.plan_id,
                                                         confirmed=self.destinations[name])
                self.users[name] = self.env.verifier.expected_user(self.alias(name), self.cred.get("login_user"))
            except HorosError as exc:
                self.refuse(_code(exc))
            if not self.users[m["machine"]]:
                self.refuse("no_login_user")

    def preflight(self):
        """Spec 6.1/6.4 step 1: the old key is on every machine exactly once, Horos-marked (a removal needs the
        marker, 8.4); the delivery file exists, is regular and 0600, with no previous file left over."""
        try:
            st = os.lstat(self.path)
        except FileNotFoundError:
            self.refuse("delivery_missing")
        if not (st.st_mode & 0o170000 == 0o100000):
            self.refuse("delivery_missing")
        if st.st_mode & 0o077:
            self.refuse("delivery_mode")
        if os.path.lexists(self.prev):
            self.refuse("delivery_prev_exists")
        if self._file_fp(self.path) != self.old_fp:
            self.refuse("delivery_mismatch")  # the record's old key is not the file the gateway logs in with
        for machine in self.remotes:
            try:
                listing = self.remote(machine).list()
            except HorosError as exc:
                self.refuse(_code(exc))
            hits = [x for x in listing["lines"] if x["fingerprint"] == self.old_fp]
            if not hits:
                self.refuse("old_key_missing")
            if len(hits) > 1:
                self.refuse("old_key_duplicate")
            if not hits[0]["marker"]:
                self.refuse("old_key_unmarked")
            self.pre[machine] = listing["sha256"]

    def start(self, expect_state):
        """Step 1 tail: the fsynced cred_apply_start (fail closed), then the rotating mutex. Refused before that line when
        the credential is in another state by now: an empty rotation in the trail would hide the unfinished one."""
        stored = next((c for c in self.env.inventory.get(self.owner).get("credentials") or [] if c.get("id") == self.cid), {})
        state = stored.get("state", "active")
        if state not in expect_state:
            self.refuse(STATE_REFUSALS.get(state, "unfinished"))
        try:
            self.env.audit.write("cred_apply_start", plan_id=self.plan_id, machine=self.owner, cred=self.cid,
                                 destinations=self.destinations,
                                 machines=[m["machine"] for m in self.machines], old_fp=self.old_fp,
                                 new_fp=self.new_fp, actor=actor_view(self.actor), level=self.rec.get("level"),
                                 lock=self.rec.get("lock", "none"), confirm=self.confirm, mode=self.mode,
                                 key_dir_removed=self.key.dir_removed if self.key else None)
        except OSError:
            raise ApplyRefused("audit_failed") from None
        try:
            self.env.inventory.cred_set_runtime(self.owner, self.cid, expect_state=expect_state, state="rotating")
        except HorosError:
            self.end("failed", self.cred.get("state", "active"))
            raise ApplyRefused("apply_running") from None
        self.mutex = True

    def end(self, outcome, state):
        """Exactly one cred_end per cred_apply_start (spec 9); the mutex is cleared to the final state."""
        try:
            if self.mutex:
                self.env.inventory.cred_set_runtime(self.owner, self.cid, state=state)
        finally:
            if not self.ended:
                self.ended = True
                self._audit("cred_end", outcome=outcome, state=state,
                            duration_s=round(self.env.clock() - self.t0, 3))

    # -- the step loop -----------------------------------------------------------
    def run(self, first):
        """-> None when every step from ``first`` passed, else (step, machine, code) of the failure."""
        for n in range(first, 10):
            for machine in [m["machine"] for m in self.machines] if n in PER_MACHINE_STEPS else [self.owner]:
                self.before = self.after = None
                try:
                    if self.env.hook:
                        self.env.hook(n, machine)
                    getattr(self, f"s{n}")(machine)
                except Exception as exc:  # noqa: BLE001 - every failure is a typed code in the audit, then the matrix
                    self._audit("cred_step", step=n, machine=machine, ok=False, error=_code(exc),
                                remote_sha256_before=self.before, remote_sha256_after=self.after)
                    return n, machine, _code(exc)
                self._audit("cred_step", step=n, machine=machine, ok=True, error=None,
                            remote_sha256_before=self.before, remote_sha256_after=self.after)
        return None

    def private(self):
        """The new private key: the generated one, or (resume) the vault item's value, checked by fingerprint."""
        if self.key is not None:
            return self.key.private
        if self.secret is None:
            secret = self.env.vault.get(self.cred["vault_ref"])
            try:
                with self.env.agent_key(secret) as ak:
                    if ak.fingerprint != self.new_fp:
                        raise StepFailed("vault_mismatch")
            except BaseException:
                secret.close()
                raise
            self.secret = secret
        return self.secret

    def s1(self, machine):
        """Gates, preflight, start line and mutex ran before the loop; the line records step 1 complete."""

    def s2(self, machine):
        sha = self.remote(machine).list()["sha256"]
        self.after = sha
        if sha != self.pre[machine]:
            raise StepFailed("conflict")
        self.sha0[machine] = sha

    def s3(self, machine):
        try:
            self.env.vault.put_new_version(self.cred["vault_ref"], self.private())
        except Exception as exc:
            if getattr(exc, "write_sent", False):
                self.vault_note = VAULT_UNCONFIRMED
            raise
        self.vault_note = VAULT_UNUSED

    def s4(self, machine):
        self.before = self.sha0[machine]
        if machine in self.done4:  # resume: added and verified against the trail already
            self.after = self.sha1[machine]
            return
        if machine not in self.added:
            self.added.append(machine)
        public = self.key_public()
        self.after = self.sha1[machine] = self.remote(machine).add(public, self.marker, self.sha0[machine])

    def key_public(self):
        if self.key is not None:
            return self.key.public
        with self.env.agent_key(self.private()) as ak:
            return ak.public

    def s5(self, machine):
        with self.env.agent_key(self.private()) as ak:
            ok = self.env.verifier.key_logs_in(self.alias(machine), self.users[machine], agent_key=ak,
                                               confirmed=self.destinations[machine])
        if not self._verify(machine, "new", ok):
            raise StepFailed("verify_failed")

    def s6(self, machine):
        self.install()
        self.env.inventory.cred_set_runtime(self.owner, self.cid, fingerprint=self.new_fp)

    def s7(self, machine):
        ok = self.env.verifier.alias_logs_in(self.alias(machine), self.users[machine], confirmed=self.destinations[machine])
        if not self._verify(machine, "new-via-alias", ok):
            raise StepFailed("verify_failed")

    def s8(self, machine):
        listing = self.remote(machine).list()
        self.before = self.after = listing["sha256"]
        if any(x["fingerprint"] == self.old_fp for x in listing["lines"]):
            res = self.remote(machine).remove(self.old_fp, MARKER_PREFIX, listing["sha256"])
            self.after = res["sha256"]
            if res["removed"] < 1:
                raise StepFailed("revoke_failed")
        rejected = self.env.verifier.key_rejected(self.alias(machine), self.prev, confirmed=self.destinations[machine])
        if not self._verify(machine, "old-rejected", rejected):
            raise StepFailed("revoke_failed")
        works = self.env.verifier.key_logs_in(self.alias(machine), self.users[machine], identity_file=self.path,
                                              confirmed=self.destinations[machine])
        if not self._verify(machine, "new", works):
            raise StepFailed("verify_failed")

    def s9(self, machine):
        from .cred_keys import _shred
        if os.path.lexists(self.prev):
            _shred(self.prev)  # the old private key: overwritten, then unlinked
        self.env.inventory.cred_set_runtime(self.owner, self.cid, state="active", fingerprint=self.new_fp,
                                            last_rotated=self.env.today().isoformat())
        self.mutex = False

    # -- delivery file (spec 8.3) ------------------------------------------------------
    def _file_fp(self, path):
        from .cred_keys import fingerprint
        line = self.env.public_of(path) if os.path.isfile(path) else None
        return fingerprint(line) if line else None

    def install(self):
        """Atomic replace at the delivery path (0600); the previous file stays as a hard link until revoke."""
        if os.path.lexists(self.prev):  # an interrupted step 6
            if self._file_fp(self.path) == self.new_fp:
                self.installed = True
                return
            os.unlink(self.prev)
        tmp = self.path.with_name(f".{self.path.name}.horos-new")
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)
        replaced = False
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                os.write(fd, self.private().reveal())
                os.fsync(fd)
            finally:
                os.close(fd)
            os.link(self.path, self.prev)
            os.replace(tmp, self.path)
            replaced = True
            dfd = os.open(self.path.parent, os.O_RDONLY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
        finally:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(tmp)
            if not replaced:
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(self.prev)
        self.installed = True

    def restore_delivery(self):
        """Steps 6-7 rollback: the kept previous file comes back at the delivery path; the record names the old key."""
        try:
            if os.path.lexists(self.prev):
                if self._file_fp(self.path) == self.old_fp:
                    os.unlink(self.prev)
                else:
                    os.replace(self.prev, self.path)
            self.installed = False
            self.env.inventory.cred_set_runtime(self.owner, self.cid, fingerprint=self.old_fp)
            return self._file_fp(self.path) == self.old_fp
        except (OSError, HorosError):
            return False

    # -- rollback matrix (spec 8.4) -------------------------------------------------------
    def undo(self, machine, reason):
        """Undo one machine's add: restore the daemon's snapshot (exact bytes), else remove the new marker line;
        then compare the file hash with the snapshot. The cred_rollback line carries both hashes."""
        expected, actual = self.sha0[machine], None
        try:
            listing = self.remote(machine).list()
            actual = listing["sha256"]
            if actual != expected:
                try:
                    actual = self.remote(machine).restore(actual, expected)
                except HorosError as exc:
                    if _code(exc) in DESTINATION_ERRORS:
                        raise
                    if any(x["fingerprint"] == self.new_fp and x["marker"] == self.marker for x in listing["lines"]):
                        actual = self.remote(machine).remove(self.new_fp, self.marker, actual)["sha256"]
        except HorosError as exc:
            if _code(exc) in DESTINATION_ERRORS:
                self.rollback_error = reason = _code(exc)
        ok = actual == expected
        self._audit("cred_rollback", machine=machine, reason=reason, ok=ok, remote_sha256_expected=expected,
                    remote_sha256_actual=actual)
        return ok

    def roll_back(self, reason):
        """Steps 4-7: the old identity file first, then every changed machine in reverse order, then the old key
        must still log in on each. -> True when everything is back as it was."""
        ok = True
        if self.installed or os.path.lexists(self.prev) or self._file_fp(self.path) != self.old_fp:
            ok = self.restore_delivery() and ok
        for machine in reversed(self.added):
            ok = self.undo(machine, reason) and ok
        for machine in self.added:
            try:
                works = self.env.verifier.key_logs_in(self.alias(machine), self.users[machine],
                                                      identity_file=self.path, confirmed=self.destinations[machine])
            except HorosError as exc:
                if _code(exc) in DESTINATION_ERRORS:
                    self.rollback_error = _code(exc)
                works = False
            ok = self._verify(machine, "old", works) and ok
        return ok

    def settle(self, failure):
        """Map a failed step to the spec 8.4 matrix -> (outcome, state)."""
        n, _machine, code = failure
        if n <= 3:  # no machine was changed
            return "rolled_back", "active"
        if n <= 7:
            return ("rolled_back", "active") if self.roll_back(code) else ("failed", "failed:rollback")
        if n == 8:  # new key installed, old line kept: Retry revoke (resume)
            return "failed", "failed:revoke"
        return "failed", "failed:finish"

    def close(self):
        """The session is over: close the private key and drop it."""
        for s in (self.key, self.secret):
            if s is not None:
                s.close()
        self.key = self.secret = None

    def result(self, outcome, state, failure=None):
        return {"outcome": outcome, "state": state, "plan_id": self.plan_id, "machine": self.owner,
                "cred": self.cid, "machines": [m["machine"] for m in self.machines], "old_fp": self.old_fp,
                "new_fp": self.new_fp, "failed_step": failure[0] if failure else None,
                "error": self.rollback_error or (failure[2] if failure else None),
                "vault_note": self.vault_note if outcome == "rolled_back" else None}

    def drive(self, first):
        """Run the loop, settle a failure by the matrix, always end. An interrupt (KeyboardInterrupt, SystemExit)
        runs no rollback: the credential stays ``rotating`` for Resume/Rollback (spec 8.6)."""
        try:
            failure = self.run(first)
            outcome, state = self.settle(failure) if failure else ("rotated", "active")
        except BaseException:
            self.mutex = False
            self.end("failed", "rotating")
            raise
        self.end(outcome, state)
        return self.result(outcome, state, failure)


def _admit(run, plan, others, confirm_id, gate_cred):
    """Spec 6.3 at apply start: the gate table, the typed id, the kind and the old fingerprint."""
    env, rec, cred, actor = run.env, run.rec, run.cred, run.actor
    gate = gates(rec, gate_cred, actor, others=others, vault=env.vault.status(), plan=plan,
                 destinations=run.destinations)
    if not gate["allowed"]:
        run.refuse(gate["reason"])
    if gate["confirm"] == "typed_id" and confirm_id != rec["machine"]:
        run.refuse("confirm_id")
    if cred.get("kind") != "ssh-key":  # spec 8.1: ssh-cert is issue (7.3); password/token are mark-rotated
        run.refuse("kind_not_rotatable")
    if not isinstance(run.old_fp, str) or not run.old_fp.startswith("SHA256:"):
        run.refuse("old_fp_unknown")
    if run.path is None:
        run.refuse("no_delivery")


def apply(rec, cred, actor, plan, env, *, others=(), confirm_id=None, confirm="page"):
    """Spec 6.4: the nine steps, all-or-nothing across ``also_on`` (8.7). Raises ApplyRefused before any change;
    otherwise returns ``{outcome: rotated|rolled_back|failed, state, ...}`` with exactly one cred_end written.
    ``vault_note`` says so when a rollback left the new, unused key in the vault item, or may have."""
    with env.vault.redactor.scope(), _cred_lock(env.locks_dir, rec["id"], cred["id"]):
        rec = env.inventory.get(rec["machine"])
        others = [env.inventory.get(m["machine"]) for m in others]
        run = _Run(env, rec, cred, actor, plan["plan_id"], [rec, *others], "apply", confirm)
        if plan.get("machine") != rec["machine"] or plan.get("cred") != cred["id"] \
                or plan.get("machines") != [m["machine"] for m in run.machines]:
            run.refuse("plan_stale")
        _admit(run, plan, others, confirm_id, cred)
        run.connect()
        run.preflight()
        if plan.get("ak_sha256") and plan["ak_sha256"] != run.pre[rec["machine"]]:
            run.refuse("plan_stale")  # the online plan saw a different file
        try:
            run.key = env.keygen(run.marker)
        except HorosError:
            run.refuse("keygen_failed")
        try:
            run.new_fp = run.key.fingerprint
            run.start(("active",))
            return run.drive(1)
        finally:
            run.close()


def recover(rec, cred, actor, env, mode, *, others=(), confirm_id=None, confirm="cli"):
    """Spec 8.6: Resume from the last audited step when the trail and the remote agree, or Rollback by the matrix
    using a fresh preflight. Confirm-gated like an apply (the gate table on the credential as if active)."""
    if mode not in ("resume", "rollback"):
        raise ApplyRefused("invalid_mode")
    with env.vault.redactor.scope(), _cred_lock(env.locks_dir, rec["id"], cred["id"]):
        rec = env.inventory.get(rec["machine"])
        state, trail = cred.get("state"), read_trail(env.audit.path, rec["machine"], cred["id"])
        if state == "retired" and trail:  # retired while it was rotated: the rotation can still be cleared up
            state = trail["state"]
        if state not in ("rotating", *FAILED_STATES):
            raise ApplyRefused("not_interrupted")
        if trail is None:
            raise ApplyRefused("no_trail")
        by_name = {m["machine"]: m for m in [rec, *others]}
        if trail["machines"][0] != rec["machine"] or any(m not in by_name for m in trail["machines"]):
            raise ApplyRefused("trail_mismatch")
        others = [env.inventory.get(m) for m in trail["machines"][1:]]
        run = _Run(env, rec, {**cred, "fingerprint": trail["old_fp"]}, actor, trail["plan_id"], [rec, *others], mode,
                   confirm)
        run.new_fp = trail["new_fp"]
        if "destinations" in trail and run.destinations != trail["destinations"]:
            run.refuse("destination_changed")
        _admit(run, None, others, confirm_id, {**cred, "state": "active"})
        run.connect()
        names = [m["machine"] for m in run.machines]
        ok = {(s.get("step"), s.get("machine")) for s in trail["steps"] if s.get("ok")}
        last = 0
        for n in range(1, 10):
            if not all((n, m) in ok for m in (names if n in PER_MACHINE_STEPS else [run.owner])):
                break
            last = n
        if last >= 2:  # a trail that stops before step 3 passed does not tell whether the write was sent
            run.vault_note = VAULT_UNUSED if last >= 3 else VAULT_UNCONFIRMED
        for s in trail["steps"]:
            m, after = s.get("machine"), s.get("remote_sha256_after")
            if s.get("step") == 2 and s.get("ok"):
                run.sha0[m] = after
            if s.get("step") == 4 and m in names and m not in run.added:
                run.added.append(m)  # attempted: undo checks the file either way
            if s.get("step") == 4 and s.get("ok"):
                run.sha1[m] = after
                run.done4.add(m)
        current = {}
        for m in names:
            try:
                current[m] = run.remote(m).list()
            except HorosError as exc:
                run.refuse(_code(exc))
        revoked = [m for m in names if m in run.sha0
                   and not any(x["fingerprint"] == run.old_fp for x in current[m]["lines"])]
        run.added = [m for m in run.added if m in run.sha0]
        if mode == "rollback" and revoked:
            run.refuse("revoked")  # the old key is gone there: rolling back would lock the operator out
        if mode == "resume":
            if state == "failed:rollback":
                run.refuse("rollback_failed")
            if last < 3:
                run.refuse("restart")  # no machine changed, no proof that the key was stored: roll back, plan again
            for m in names:
                want = run.sha1.get(m, run.sha0.get(m)) if m not in revoked else current[m]["sha256"]
                if current[m]["sha256"] != want:
                    run.refuse("trail_mismatch")
            run.pre = {m: run.sha0[m] for m in names}
        try:
            run.start(("rotating", "retired", *FAILED_STATES))
            if mode == "resume":
                return run.drive(last + 1)
            try:
                outcome, state = ("rolled_back", "active") if run.roll_back("operator") else ("failed", "failed:rollback")
            except BaseException:
                run.mutex = False
                run.end("failed", "rotating")
                raise
            run.end(outcome, state)
            return run.result(outcome, state)
        finally:
            run.close()
