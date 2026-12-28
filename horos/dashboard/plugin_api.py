"""Horos dashboard routes, mounted at /api/plugins/horos/ (spec rev 2, sec 2.4/2.5).

  GET  /entities                      machines with their buttons (reads the inventory only; no contact)
  POST /console/{entity_id}/nonce     per-click nonce; body {"confirm": true}; cookie sessions only
  WS   /console/ws                    first frame {"nonce": "..."} then raw PTY bytes

The client never sends an alias, argv, command, env or path: the server takes them from the
nonce record and the inventory. This module is not an agent tool and registers none.
"""

# No `from __future__ import annotations`: pydantic must resolve NonceBody's annotations even when
# this file is loaded by path (not registered in sys.modules).
import asyncio
import base64
import datetime
import importlib.util
import json
import logging
import os
import re
import sys
import time
from pathlib import Path
from typing import Literal, Optional, List

from fastapi import APIRouter, Request, WebSocket
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import BaseModel, ConfigDict

log = logging.getLogger("horos.console")
router = APIRouter()

_PLUGIN_DIR = Path(__file__).resolve().parents[1]
_PKG = "horos_dash_pkg"


def _pkg():
    """The plugin package under a private name (this file may be loaded outside the package)."""
    if _PKG not in sys.modules:
        spec = importlib.util.spec_from_file_location(
            _PKG, _PLUGIN_DIR / "__init__.py", submodule_search_locations=[str(_PLUGIN_DIR)])
        mod = importlib.util.module_from_spec(spec)
        sys.modules[_PKG] = mod
        spec.loader.exec_module(mod)
        try:
            from agent.secret_scope import get_secret  # public plugin API: the active profile's value, never another's
        except ImportError:  # outside Hermes (tests): the process environment
            pass
        else:
            mod.host.read_secrets_with(get_secret)
    return sys.modules[_PKG]


def _mods():
    p = _pkg()
    return p, sys.modules[f"{_PKG}.console"], sys.modules[f"{_PKG}.store"]


def _health_mod():
    _pkg()
    return sys.modules[f"{_PKG}.health"]


def _lifecycle_mod():
    _pkg()
    return sys.modules[f"{_PKG}.agent_lifecycle"]


def _metrics_mod():
    _pkg()
    return importlib.import_module(f"{_PKG}.metrics")


def _policy_mod():
    _pkg()
    return sys.modules[f"{_PKG}.agent_policy"]


def _agent_mod():
    _pkg()
    return sys.modules[f"{_PKG}.agent"]


def _agent_tools_mod():
    _pkg()
    return sys.modules[f"{_PKG}.agent_tools"]


def _cred_mod():
    _pkg()
    return sys.modules[f"{_PKG}.credentials"]


def _cred_ca_mod():
    _pkg()
    return sys.modules[f"{_PKG}.cred_ca"]


def _cred_vault_mod():
    _pkg()
    return importlib.import_module(f"{_PKG}.cred_vault")


def _teams_mod():
    _pkg()
    return sys.modules[f"{_PKG}.teams"]


def _oob_mods():
    """(oob, oob_tools)"""
    _pkg()
    return sys.modules[f"{_PKG}.oob"], sys.modules[f"{_PKG}.oob_tools"]


def _permissions_mod():
    _pkg()
    return sys.modules[f"{_PKG}.permissions"]


def _bindings_mod():
    _pkg()
    return sys.modules[f"{_PKG}.bindings"]


# -- runtime wiring (tests replace these) ---------------------------------------
class Runtime:
    def __init__(self):
        self.inventory_path = None   # None -> plugin default / settings
        self.data_dir = None         # None -> store.data_dir()
        self.home = None             # ssh config home; None -> $HOME
        self.spawner = None          # None -> console.default_spawner
        self.limits = None           # None -> settings
        self.clock = None
        self.poll = 1.0              # watchdog tick (tests shorten it)
        self._registry = None
        self.runner = None           # health transport; None -> settings.probe_runner
        self.agent_env = None        # who -> LifecycleEnv (tests inject the ssh transport); None -> the operator's ssh config
        self.cred_vault = None       # R2-03: Resolver for /vault/status and plans; None -> settings.vault, else BackendNotConfigured (fails closed)
        self.cred_preflight = None   # R2-03 C5: override of the online plan preflight; None -> the agent's cred.ak_list
        self.cred_remote_for = None  # None -> the agent pool's cred.* transport
        self.cred_verifier = None    # R2-03 C5: SshVerifier; None -> the operator's ssh config
        self.cred_hook = None        # R2-03 C5: failure injection for tests
        self.hermes_root = None      # R2-04 P1: the Hermes root bindings read; None -> Hermes' own resolver
        self.hermes_runner = None    # R2-04 P1: argv runner for hermes config set/unset; None -> subprocess.run
        self.interval = None         # scheduled-check seconds; None -> settings
        self.tick = 15.0             # scheduler wake-up (tests shorten it)
        self._sched = None
        self._monitors = {}
        import threading
        self._cache_lock = threading.Lock()
        self._stop = threading.Event()

    def stop_scheduler(self):
        self._stop.set()
        if self._sched is not None:
            self._sched.join(timeout=5)

    def settings(self):
        try:
            from hermes_cli.config import load_config_readonly  # public plugin API
            entry = (((load_config_readonly() or {}).get("plugins") or {}).get("entries") or {}).get("horos") or {}
            return entry.get("settings") or {}
        except Exception:  # noqa: BLE001
            return {}

    def get_limits(self):
        _p, con, _s = _mods()
        if self.limits is not None:
            return con.effective_limits(self.limits)
        s = self.settings()
        raw = s.get("console") if isinstance(s.get("console"), dict) else {}
        return con.effective_limits({**raw, **{k[len("console."):]: v for k, v in s.items() if k.startswith("console.")}})

    def registry(self):
        _p, con, store = _mods()
        key = self.data_dir or store.data_dir(), self.inventory().path
        with self._cache_lock:
            if self._registry is None or self._registry[0] != key:
                kw = {"clock": self.clock} if self.clock else {}
                self._registry = key, con.Registry(self.get_limits(), **kw)
            return self._registry[1]

    def inventory(self):
        _p, _c, store = _mods()
        path = self.inventory_path or self.settings().get("inventory_path") or None
        return store.Inventory(path or (Path(self.data_dir) / "inventory.yaml" if self.data_dir else None))

    # -- health ------------------------------------------------------------
    def health_store(self, inventory=None):
        return _health_mod().HealthStore((inventory or self.inventory()).path.with_name("health.json"))

    def health_runner(self):
        if self.runner is not None:
            return self.runner
        h = _health_mod()
        try:
            return h.load_runner(self.settings().get("probe_runner") or "", self.home)
        except Exception:  # noqa: BLE001 - a bad runner spec means no transport, never a crash
            log.exception("horos health: probe_runner could not be loaded")
            return h.no_transport_runner

    def health_interval(self):
        if self.interval is not None:
            return self.interval
        h = _health_mod()
        v = self.settings().get("health_interval_s")
        return h.DEFAULT_INTERVAL_S if v is None else h.clamp_interval(v)

    def ensure_scheduler(self):
        """Start the scheduled sweep once (a daemon thread); it only ever touches ``watched`` records."""
        if self._sched is not None or self.health_interval() <= 0:
            return
        if self.runner is None and (self.settings().get("probe_runner") or "").strip().lower() == "none":
            return  # transport switched off: nothing to schedule (Check now still answers 'unknown')
        def loop():
            h = _health_mod()
            while True:
                try:
                    inv = self.inventory()
                    done = h.sweep(inv, self.health_store(inv), self.health_runner(),
                                   self.health_interval(), time.time)
                    connected = self.pump_connected()
                    _broadcast_health({"trigger": "scheduled", "machines": done, "connected": connected})
                except Exception:  # noqa: BLE001
                    log.exception("horos health: scheduled sweep failed")
                try:
                    self.pump_renewals()
                except Exception:  # noqa: BLE001
                    log.exception("horos credentials: scheduled renewal failed")
                if self._stop.wait(self.tick):
                    return

        self._sched = _pkg().host.worker("horos-health", loop)
        self._sched.start()

    def audit(self):
        _p, con, store = _mods()
        d = Path(self.data_dir) if self.data_dir else store.data_dir()
        return con.Audit(d / "console-audit.jsonl")

    def plans_dir(self):
        _p, _c, store = _mods()
        d = Path(self.data_dir) if self.data_dir else store.data_dir()
        return d / "cred-plans"

    def certs_dir(self):
        _p, _c, store = _mods()
        d = Path(self.data_dir) if self.data_dir else store.data_dir()
        return d / "certs"

    def teams(self):
        """R2-04 T1: the teams file the agent paths scope by (teams.default_path); a test data_dir moves it."""
        tm = _teams_mod()
        return tm.Teams(Path(self.data_dir) / tm.default_path().name) if self.data_dir else tm.Teams()

    def permissions(self):
        """The permissions file the agent paths check; a test data_dir moves it."""
        pm = _permissions_mod()
        return pm.Permissions(Path(self.data_dir) / pm.default_path().name) if self.data_dir else pm.Permissions()

    def pump_renewals(self):
        """Spec 7.4: one scheduler pass of ssh-cert renewals (auto: true only); actor ``scheduler``."""
        return _cred_ca_mod().renew_due(self.inventory(), resolver=self.cred_resolver(), audit=self.audit(),
                                        certs_dir=self.certs_dir(), clock=self.clock or time.time)

    def cred_resolver(self):
        return self.cred_vault if self.cred_vault is not None else _cred_vault_mod().from_settings(self.settings())

    def cred_remote(self):
        """Spec 8.2: pinned agent transport only (no SSH fallback)."""
        remote, tools = importlib.import_module(f"{_PKG}.cred_remote"), _agent_tools_mod()
        inv = self.inventory()
        return self.cred_remote_for or (
            lambda m, user, plan_id, confirmed=None: remote.for_machine(
                m, lambda: tools._pool(inv), user=user, plan_id=plan_id, confirmed=confirmed))

    def cred_env(self):
        """Spec 6.4 wiring: the agent transport, the verifier, the vault, audit, locks."""
        _p, _c, store = _mods()
        remote = importlib.import_module(f"{_PKG}.cred_remote")
        d = Path(self.data_dir) if self.data_dir else store.data_dir()
        return _cred_mod().ApplyEnv(
            inventory=self.inventory(), audit=self.audit(), vault=self.cred_resolver(), remote_for=self.cred_remote(),
            verifier=self.cred_verifier or remote.SshVerifier(_ssh_cfg),
            locks_dir=d / "cred-locks", hook=self.cred_hook)

    def connected_monitor(self, inventory=None):
        """9.1: the gateway's connected-machine monitor: one bridge per machine, stats into health.json."""
        inv = inventory or self.inventory()
        pool = _agent_tools_mod()._pool(inv)
        with self._cache_lock:
            if pool not in self._monitors:
                self._monitors[pool] = _health_mod().ConnectedMonitor(self.health_store(inv), pool)
            return self._monitors[pool]

    def pump_connected(self) -> list:
        """One scheduler pass over connected records; returns the machines whose status changed."""
        inv = self.inventory()
        mon, changed = self.connected_monitor(inv), []
        mon.history_every = self.health_interval()  # a steady machine logs one Recent checks row per interval
        for rec in inv.list():
            if rec.get("contact") != "connected":
                continue
            before = mon.store.get(rec["machine"]).get("status")
            mon.update(rec)
            if mon.store.get(rec["machine"]).get("status") != before:
                changed.append(rec["machine"])


RT = Runtime()

_BROADCAST_OK = True


def _broadcast_health(payload: dict):
    """Push horos.health.updated to connected dashboards; silent when no gateway (tests, validate)."""
    global _BROADCAST_OK
    if not _BROADCAST_OK:
        return
    try:
        from hermes_cli.plugin_events import broadcast_plugin_event
        broadcast_plugin_event("horos", "health.updated", payload)
    except Exception:  # noqa: BLE001 - fire-and-forget: never fail a sweep or a check for it
        _BROADCAST_OK = False


def reset_runtime():
    global RT
    RT = Runtime()
    return RT


# -- helpers ----------------------------------------------------------------------
def _gated(app) -> bool:
    return bool(getattr(app.state, "auth_required", False))


# hermes_session_at / _rt: a prefix over HTTPS, and on the Webapp a suffix that names the gateway
SESSION_COOKIE = re.compile(r"(?:__Host-|__Secure-)?hermes_session_(?:at|rt)(?:_[0-9a-f]+)?")


def has_session_cookie(request) -> bool:
    """True when the request carries a dashboard session cookie, whichever gateway's: Hermes verified the session before the
    route ran, and check_cookie_session refuses the other ways to one (bearer, session header, ticket, deployment token).
    A native app's own token sent as this cookie cannot be told apart: it has the same user and provider."""
    return any(value and SESSION_COOKIE.fullmatch(name) for name, value in request.cookies.items())


def _who(session) -> dict:
    return {"user_id": getattr(session, "user_id", None), "provider": getattr(session, "provider", None)}


def _ip(conn) -> str:
    return conn.client.host if getattr(conn, "client", None) else ""


def _entity(entity_id):
    _p, con, store = _mods()
    # the one record with this id; None when unknown or ambiguous (a duplicated id is refused)
    hits = [rec for rec in RT.inventory().list() if rec.get("id") == entity_id]
    return hits[0] if len(hits) == 1 else None


def _refuse_audit(event_fields: dict, reason: str):
    _p, con, _s = _mods()
    try:
        RT.audit().write("refused", durable=False, refusal_reason=reason, **event_fields)
    except con.AuditError:
        log.error("horos console: refused audit write failed (%s)", reason)


class NonceBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    confirm: Literal[True]


# -- routes -------------------------------------------------------------------------
@router.get("/entities")
async def entities(request: Request):
    """Read inventory, SSH and profile files only: no socket, DNS or subprocess."""
    try:
        _p, con, _s = _mods()
        aliases = con.ssh_config_aliases(RT.home)
        gated = _gated(request.app)
        RT.ensure_scheduler()
        hs, stored = _health_mod(), RT.health_store().load()
        bound = {}  # R2-04 P1: machine -> the Hermes profiles whose terminal runs on it
        try:
            _user_click(request)
            operator = True
        except con.ConsoleRefused:
            operator = False
        for b in _bindings_mod().list_bindings(RT.hermes_root) if operator else ():
            if b["bound"] and b["machine"]:
                bound.setdefault(b["machine"], []).append(b["profile"])
        out = []
        for rec in RT.inventory().list():
            out.append({"bound_agents": bound.get(rec["machine"], []),
                "ssh_alias": con.validate_console(rec.get("console"))[1] if operator else None,
                "oob": rec.get("oob") if operator and rec["valid"] else None,  # addresses and reference names, never a value
                "id": rec["id"], "machine": rec["machine"], "board": rec["board"], "type": rec["type"],
                "lock": rec["lock"], "contact": rec["contact"], "valid": rec["valid"],
                "console_mode": rec["console_mode"], "agent_actions": rec["agent_actions"],
                "access": rec["access"], "watched": rec["watched"], "tagged": rec["tagged"], "notes": rec["notes"],
                "agent_ssh": rec["agent_ssh"],
                "vault": [v for v in rec["vault"] if isinstance(v, str)],  # reference names only
                "problems": rec["problems"], "warnings": rec["console_warnings"],
                "buttons": con.buttons_for(rec, gated=gated, aliases=aliases),
                "health": hs.view(rec, stored.get(rec["machine"], {})),
            })
        return {"entities": out, "gated": gated, "types": list(_mods()[2].TYPES),
                "contacts": list(_mods()[2].CONTACTS), "accesses": list(_mods()[2].ACCESS)}
    except Exception as e:  # noqa: BLE001 - dashboard rule: JSON errors, never a bare 500
        return JSONResponse(status_code=500, content={"detail": str(e)})


# -- credentials (R2-03 spec 11): names, dates, statuses and fingerprints only; never a value --
def _cred_of(entity_id, cid):
    rec = _entity(entity_id)
    if rec is None:
        raise _mods()[2].HorosError(f"unknown machine id {entity_id!r}")
    cred = next((c for c in rec.get("credentials") or [] if c.get("id") == cid), None)
    if cred is None:
        raise _mods()[2].HorosError(f"unknown credential {cid!r} on {entity_id!r}")
    return rec, cred


def _ssh_cfg():
    return _health_mod().SshRunner(RT.home).config_file()


def _detail(exc):
    return exc.code if isinstance(exc, _agent_mod().DestinationRefused) else str(exc)


def _destination(cfg, alias):
    agent = _agent_mod()
    try:
        return agent.destination(cfg, alias)
    except agent.DestinationRefused as exc:
        raise _mods()[1].ConsoleRefused(409, exc.code) from exc


async def _claim_credential(nonce, actor, rec, cid):
    reg = RT.registry()
    claimed = reg.claim(nonce, user_id=actor["user_id"], provider=actor["provider"], credential_id=cid)
    if claimed is None or claimed["entity_id"] != rec["id"]:
        raise _mods()[1].ConsoleRefused(403, "nonce_invalid")
    target = await asyncio.to_thread(_destination, _ssh_cfg(), (rec.get("console") or {}).get("ssh_alias"))
    reg.verify(claimed, target)


def _cred_row(rec, cred):
    """Spec 11: the row the page and the overview render. No field here can carry a value."""
    rotation = cred.get("rotation") or {}
    return {"machine": rec["machine"], "id": cred["id"], "kind": cred.get("kind"), "purpose": cred.get("purpose"),
            "interval_days": rotation.get("interval_days"), "warn_days": rotation.get("warn_days"),
            "vault_ref": cred.get("vault_ref"), "login_user": cred.get("login_user"),
            "expires": cred.get("expires"), "last_rotated": cred.get("last_rotated"),
            "state": cred.get("state", "active"), "fingerprint": cred.get("fingerprint"),
            "level": rec.get("level"), "status": _cred_mod().status(cred, datetime.date.today())}


class CredAddBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str
    kind: str
    vault_ref: str
    purpose: Optional[str] = None
    login_user: Optional[str] = None
    also_on: List[str] = []
    expires: Optional[str] = None
    interval_days: Optional[int] = None
    warn_days: Optional[int] = None


class CredAdoptBody(BaseModel):  # R2-04 P1: store.cred_adopt's arguments
    model_config = ConfigDict(extra="forbid")
    name: str
    kind: str
    id: Optional[str] = None


class CredEditBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    purpose: Optional[str] = None
    vault_ref: Optional[str] = None
    expires: Optional[str] = None
    interval_days: Optional[int] = None
    warn_days: Optional[int] = None


class CredNonceBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    confirm: Literal[True]


class CredApplyBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    plan_id: str
    nonce: str
    confirm_id: Optional[str] = None


class CredIssueBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    plan_id: str
    nonce: str
    host: bool = False


class CredMarkBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    confirm: Literal[True]
    date: Optional[str] = None


@router.get("/credentials")
async def credentials_overview(request: Request, status: Optional[str] = None, kind: Optional[str] = None,
                               level: Optional[str] = None):
    """Spec 11 overview: every credential worst-first; status/kind/level filters; the header chips count
    overdue and expiring. Reads the inventory file only."""
    try:
        cm, today = _cred_mod(), datetime.date.today()
        rows = []
        for rec in RT.inventory().list():
            if level and rec.get("level") != level:
                continue
            for cred in rec.get("credentials") or []:
                st = cm.status(cred, today)
                if (status and st != status) or (kind and cred.get("kind") != kind):
                    continue
                rows.append(_cred_row(rec, cred))
        rows.sort(key=lambda r: cm.STATUS_RANK.index(r["status"]))
        counts = {s: sum(1 for r in rows if r["status"] == s) for s in ("overdue", "expiring", "expired", "due")}
        return {"credentials": rows, "counts": counts}
    except Exception as e:  # noqa: BLE001 - dashboard rule: JSON errors, never a bare 500
        return JSONResponse(status_code=500, content={"detail": str(e)})


@router.get("/machines/{entity_id}/credentials")
async def machine_credentials(entity_id: str, request: Request):
    def go():
        rec = _entity(entity_id)
        if rec is None:
            raise _mods()[2].HorosError(f"unknown machine id {entity_id!r}")
        return {"credentials": [_cred_row(rec, c) for c in rec.get("credentials") or []]}
    return _guarded(request, go)


@router.post("/machines/{entity_id}/credentials")
async def add_credential(entity_id: str, body: CredAddBody, request: Request):
    def go():
        fields = {"id": body.id, "kind": body.kind, "vault_ref": body.vault_ref, "purpose": body.purpose,
                  "login_user": body.login_user, "also_on": body.also_on, "expires": body.expires}
        if body.interval_days is not None or body.warn_days is not None:
            fields["rotation"] = {k: v for k, v in (("interval_days", body.interval_days),
                                                    ("warn_days", body.warn_days)) if v is not None}
        res = RT.inventory().cred_add(_machine_of(entity_id), fields)
        return {"credential": _cred_row(_entity(entity_id), res["credential"]), "warnings": res["warnings"]}
    return _guarded(request, go)


@router.post("/machines/{entity_id}/credentials/adopt")
async def adopt_credential(entity_id: str, body: CredAdoptBody, request: Request):
    """R2-04 P1: promote one of the machine's vault names to a credential (what hw cred adopt does)."""
    def go():
        res = RT.inventory().cred_adopt(_machine_of(entity_id), body.name, body.kind, id=body.id)
        return {"credential": _cred_row(_entity(entity_id), res["credential"]), "warnings": res["warnings"]}
    return _guarded(request, go)


@router.put("/machines/{entity_id}/credentials/{cid}")
async def edit_credential(entity_id: str, cid: str, body: CredEditBody, request: Request):
    def go():
        fields = {k: v for k, v in (("purpose", body.purpose), ("vault_ref", body.vault_ref),
                                    ("expires", body.expires)) if v is not None}
        if body.interval_days is not None or body.warn_days is not None:
            fields["rotation"] = {k: v for k, v in (("interval_days", body.interval_days),
                                                    ("warn_days", body.warn_days)) if v is not None}
        res = RT.inventory().cred_edit(_machine_of(entity_id), cid, fields)
        return {"credential": _cred_row(_entity(entity_id), res["credential"])}
    return _guarded(request, go)


@router.delete("/machines/{entity_id}/credentials/{cid}")
async def retire_credential(entity_id: str, cid: str, request: Request):
    def go():
        res = RT.inventory().cred_retire(_machine_of(entity_id), cid)
        return {"credential": _cred_row(_entity(entity_id), res["credential"])}
    return _guarded(request, go)


@router.post("/machines/{entity_id}/credentials/{cid}/plan")
async def cred_plan(entity_id: str, cid: str, request: Request):
    """Spec 6.1: a plan is always allowed. The online form (agent preflight, vault check) applies when the vault
    is ready and the contact allows it. An operator's plan is bindable; the plan file and the cred_plan audit line follow."""
    def go():
        rec, cred = _cred_of(entity_id, cid)
        cm = _cred_mod()
        actor = {"kind": "operator", **_who(getattr(request.state, "session", None))}
        return cm.issue_plan(rec, cred, actor, audit=RT.audit(), plans_dir=RT.plans_dir(),
                             others=cm.also_on(RT.inventory(), cred), ssh_cfg=_ssh_cfg(),
                             vault=RT.cred_resolver(),
                             preflight=RT.cred_preflight or cm.agent_preflight(RT.cred_remote()))
    return await asyncio.to_thread(_guarded, request, go)


@router.post("/machines/{entity_id}/credentials/{cid}/nonce")
async def cred_nonce(entity_id: str, cid: str, body: CredNonceBody, request: Request):
    """Spec 6.2: the Console nonce mechanism (single-use, 30 s, session-bound) for the Rotate confirm."""
    _p, con, store = _mods()
    sess = getattr(request.state, "session", None)
    try:
        _user_click(request)
        rec, _cred = _cred_of(entity_id, cid)
        target = await asyncio.to_thread(_destination, _ssh_cfg(), (rec.get("console") or {}).get("ssh_alias"))
        nonce = RT.registry().issue(user_id=_who(sess)["user_id"], provider=_who(sess)["provider"],
                                    entity_id=entity_id, destination=target, credential_id=cid)
    except con.ConsoleRefused as exc:
        return JSONResponse(status_code=exc.status, content={"detail": exc.reason})
    except store.HorosError as exc:
        return JSONResponse(status_code=409, content={"detail": str(exc)})
    return {"nonce": nonce, "expires_in_s": con.NONCE_TTL_S, "entity_id": entity_id}


@router.post("/machines/{entity_id}/credentials/{cid}/apply")
async def cred_apply(entity_id: str, cid: str, body: CredApplyBody, request: Request):
    """Spec 6.2-6.4: plan_id + the single-use nonce + the signed-in cookie session; production adds the typed
    machine id. credentials.apply runs the gate table again at apply start, then the nine steps. 200 rotated,
    409 rolled back / failed (outcome and state in the body), 403/409/422 refusals; ssh-cert/password/token
    have no apply here (spec 8.1) and answer 501."""
    _p, con, store = _mods()
    cm = _cred_mod()
    sess = getattr(request.state, "session", None)
    try:
        _user_click(request)
        rec, cred = _cred_of(entity_id, cid)
        actor = {"kind": "operator", **_who(sess)}
        await _claim_credential(body.nonce, actor, rec, cid)
        p = cm.load_plan(RT.plans_dir(), body.plan_id)
        others = cm.also_on(RT.inventory(), cred)
    except con.ConsoleRefused as exc:
        return JSONResponse(status_code=exc.status, content={"detail": exc.reason})
    except store.HorosError as exc:
        return JSONResponse(status_code=409, content={"detail": str(exc)})

    def go():
        try:
            res = cm.apply(rec, cred, actor, p, RT.cred_env(), others=others, confirm_id=body.confirm_id,
                           confirm="page")
        except cm.ApplyRefused as exc:
            if exc.reason == "kind_not_rotatable":
                return JSONResponse(status_code=501, content={"detail": "not_implemented"})
            status = 422 if exc.reason == "confirm_id" else 403 if exc.reason in _GATE_TOKENS else 409
            return JSONResponse(status_code=status, content={"detail": exc.reason})
        except (store.HorosError, _agent_mod().AgentRefused) as exc:
            return JSONResponse(status_code=409, content={"detail": _detail(exc)})
        if res["outcome"] == "rotated":
            return res
        return JSONResponse(status_code=409, content={"detail": f"{res['outcome']}:{res['error']}", **res})
    return await asyncio.to_thread(go)  # ssh verifies and agent calls block; keep the loop free


# spec 6.3 refusal tokens (403); preflight findings and transport refusals are 409
_GATE_TOKENS = frozenset(("not_operator", "not_bindable", "frozen", "contact_never", "restricted",
                          "preflight_not_green", "vault_locked", "vault_unreachable", "vault_not_configured",
                          "vault_error", "plan_stale", "apply_running", "retired", "unfinished"))


@router.post("/machines/{entity_id}/credentials/{cid}/issue")
async def cred_issue(entity_id: str, cid: str, request: Request, body: Optional[CredIssueBody] = None):
    """Spec 7.3: short-lived cert issue, the same two-phase flow as apply (plan id + nonce + cookie session). Issue is
    additive, so the production/restricted rows of 6.3 are not applied; ssh-cert only (other kinds: 501)."""
    _p, con, store = _mods()
    cm, ca = _cred_mod(), _cred_ca_mod()
    sess = getattr(request.state, "session", None)
    try:
        _user_click(request)
        rec, cred = _cred_of(entity_id, cid)
        if cred.get("kind") != "ssh-cert":
            return JSONResponse(status_code=501, content={"detail": "not_implemented"})
        if body is None:
            raise con.ConsoleRefused(422, "plan_required")
        actor = {"kind": "operator", **_who(sess)}
        await _claim_credential(body.nonce, actor, rec, cid)
        plan = cm.load_plan(RT.plans_dir(), body.plan_id)
        if (plan.get("machine"), plan.get("cred")) != (rec["machine"], cid):
            raise con.ConsoleRefused(403, "plan_mismatch")
        try:
            return await asyncio.to_thread(ca.issue, rec, cred, actor, resolver=RT.cred_resolver(), inv=RT.inventory(),
                                           audit=RT.audit(), certs_dir=RT.certs_dir(), host=body.host, plan=plan,
                                           clock=RT.clock or time.time, ssh_cfg=_ssh_cfg())
        except ca.Refused as exc:
            cm.audit_denied(RT.audit(), rec, cred, exc.reason, actor)
            raise con.ConsoleRefused(403, exc.reason)
    except con.ConsoleRefused as exc:
        return JSONResponse(status_code=exc.status, content={"detail": exc.reason})
    except (store.HorosError, _agent_mod().AgentRefused) as exc:
        return JSONResponse(status_code=409, content={"detail": _detail(exc)})


@router.post("/machines/{entity_id}/credentials/{cid}/mark-rotated")
async def cred_mark_rotated(entity_id: str, cid: str, body: CredMarkBody, request: Request):
    """Spec 8.5: password/token only; the operator rotated it elsewhere, Horos reads no value."""
    def go():
        res = RT.inventory().cred_mark_rotated(_machine_of(entity_id), cid, date=body.date)
        return {"credential": _cred_row(_entity(entity_id), res["credential"])}
    return _guarded(request, go)


@router.get("/vault/status")
async def vault_status(request: Request):
    """Spec 4: one state token (ready/locked/unreachable/not_configured), no secret text."""
    return _cred_vault_mod().vault_status(RT.cred_resolver())


@router.get("/metrics")
async def metrics():
    """Prometheus export (R2 item 5): stored health only, same gating as /entities; never checks or contacts."""
    try:
        return PlainTextResponse(_metrics_mod().render(RT.inventory().list(), RT.health_store().load()),
                                 media_type="text/plain; version=0.0.4; charset=utf-8")
    except Exception as e:  # noqa: BLE001 - dashboard rule: JSON errors, never a bare 500
        return JSONResponse(status_code=500, content={"detail": str(e)})


# -- operator mutations and checks (user clicks only) -------------------------------
class AddBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    machine: str
    board: str
    access: str
    type: Optional[str] = None
    contact: str = "never"
    vault: List[str] = []
    ssh_alias: Optional[str] = None  # R2-04 P1: a literal Host of the gateway ssh config


class EditBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    type: Optional[str] = None
    contact: Optional[str] = None
    lock: Optional[str] = None
    board: Optional[str] = None
    notes: Optional[str] = None  # R2-04 T1: "" clears
    agent_ssh: Optional[Literal["blocked", "allowed"]] = None
    ssh_alias: Optional[str] = None  # R2-04 P1: "" clears the ssh console


class TeamBody(BaseModel):  # R2-04 T1: the three lists replace the team's; teams.py validates the names
    model_config = ConfigDict(extra="forbid")
    hardware_boards: List[str]
    kanban_boards: List[str] = []
    profiles: List[str] = []


class OobEntryBody(BaseModel):  # oob.py validates the fields
    model_config = ConfigDict(extra="forbid")
    kind: str
    url: str
    ref: str
    user: Optional[str] = None
    cert_sha256: Optional[str] = None
    serial: Optional[str] = None
    serial_alias: Optional[str] = None


class OobBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    confirm: Literal[True]
    op: Literal["status", "sensors", "log", "screen", "power", "boot"]
    value: Optional[str] = None


class PermissionsBody(BaseModel):  # replaces the agent's entry; permissions.py validates the rights
    model_config = ConfigDict(extra="forbid")
    rights: dict
    machines: dict = {}


class RetireBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    confirm: Literal[True]
    force_forget: bool = False
    destination: Optional[str] = None


class AgentBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    confirm: Literal[True]
    unit: Literal["auto", "user", "system", "background"] = "auto"
    force_forget: bool = False
    destination: Optional[str] = None


class PolicyBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    confirm: Literal[True]
    policy: Optional[dict] = None
    preset: Optional[Literal["observe", "operate", "full"]] = None


def _user_click(request: Request):
    """Same rule as the Console: a signed-in browser session only (no tokens, no headers, no loopback)."""
    _p, con, _s = _mods()
    sess = getattr(request.state, "session", None)
    con.check_cookie_session(
        gated=_gated(request.app), headers=request.headers.keys(), query=set(request.query_params.keys()),
        cookie_present=has_session_cookie(request), session=sess,
        token_authenticated=getattr(request.state, "token_authenticated", False),
        native_principal=getattr(request.state, "native_http_principal", None))


def _guarded(request: Request, fn):
    """Run ``fn`` after the click check; refusals are JSON {detail}. The Inventory methods are the ones hw_* wrap."""
    _p, con, store = _mods()
    try:
        _user_click(request)
        return fn()
    except con.ConsoleRefused as exc:
        return JSONResponse(status_code=exc.status, content={"detail": exc.reason})
    except (store.HorosError, _lifecycle_mod().AgentError) as exc:
        return JSONResponse(status_code=409, content={"detail": _detail(exc)})


def _machine_of(entity_id):
    rec = _entity(entity_id)
    if rec is None:
        _p, _c, store = _mods()
        raise store.HorosError(f"unknown machine id {entity_id!r}")
    return rec["machine"]


def _row(rec):
    return {k: rec[k] for k in ("id", "machine", "board", "type", "lock", "contact", "access", "watched", "notes",
                                "agent_ssh")}


def _check_alias(alias):
    """R2-04 P1: a console alias must be a literal Host of the gateway's ssh config (what the Console spawns)."""
    if alias and alias not in _mods()[1].ssh_config_aliases(RT.home):
        raise _mods()[2].HorosError(f"{alias!r} is not a Host in the ssh config")


def _set_ssh_alias(inv, name, alias):
    """R2-04 P1: a non-empty alias puts ssh in the console kinds with that alias; "" drops both. The url stays."""
    con = inv.get(name).get("console") or {}
    kinds = [k for k in con.get("kinds") or [] if k != "ssh"]
    return inv.set_console(name, (["ssh"] if alias else []) + kinds, alias or None, con.get("url"))


@router.get("/ssh-hosts")
async def ssh_hosts(request: Request):
    """R2-04 P1: the literal Host aliases the Add/Edit alias picker offers. Reads ssh config files only."""
    return _guarded(request, lambda: {"hosts": sorted(_mods()[1].ssh_config_aliases(RT.home))})


@router.get("/bindings")
async def bindings_list(request: Request):
    """R2-04 P1: every Hermes profile with its terminal backend and machine; bound = backend horos."""
    return _guarded(request, lambda: {"bindings": _bindings_mod().list_bindings(RT.hermes_root)})


def _bind_kw(request: Request):
    return {"audit": RT.audit(), "who": _who(getattr(request.state, "session", None)), "runner": RT.hermes_runner,
            "root": RT.hermes_root}


@router.put("/machines/{entity_id}/bindings/{profile}")
async def bind_profile(entity_id: str, profile: str, request: Request):
    """R2-04 P1: run the profile's terminal on this machine (hermes config set, argv only); hermes blocks, so a thread."""
    return await asyncio.to_thread(_guarded, request, lambda: _bindings_mod().bind(
        RT.inventory(), profile, _machine_of(entity_id), **_bind_kw(request)))


@router.delete("/machines/{entity_id}/bindings/{profile}")
async def unbind_profile(entity_id: str, profile: str, request: Request):
    """R2-04 P1: unset the binding; refused when the profile is not bound to this machine."""
    return await asyncio.to_thread(_guarded, request, lambda: _bindings_mod().unbind(
        profile, machine=_machine_of(entity_id), **_bind_kw(request)))


@router.post("/machines")
async def add_machine(body: AddBody, request: Request):
    def go():
        _check_alias(body.ssh_alias)
        console = {"kinds": ["ssh"], "ssh_alias": body.ssh_alias} if body.ssh_alias else None
        rec = RT.inventory().add(body.machine, body.board, body.access, body.type, body.vault, body.contact,
                                 console=console, operator=True)
        return _row(rec)
    return _guarded(request, go)


@router.patch("/machines/{entity_id}")
async def edit_machine(entity_id: str, body: EditBody, request: Request):
    """Type, contact, lock, agent ssh, board and notes. Frozen refuses the others (the store's own rule); lock is the way out."""
    def go():
        inv, name = RT.inventory(), _machine_of(entity_id)
        operator = RT.audit(), _who(getattr(request.state, "session", None))
        _check_alias(body.ssh_alias)  # R2-04 P1: refused before anything changes
        rec = None
        if body.lock is not None:  # lock first, so {lock: none, type: x} unlocks then edits
            rec = inv.set_lock(name, body.lock, operator=True)
        if body.contact is not None:
            rec = inv.set_contact(name, body.contact, operator=True)
        if body.type is not None:
            rec = inv.set_type(name, body.type, operator=True, changed=_pkg().agent_ssh_audit(name, *operator))
        if body.board is not None:
            rec = inv.set_board(name, body.board, operator=True)
        if body.notes is not None:  # R2-04 T1
            rec = inv.set_notes(name, body.notes)
        if body.ssh_alias is not None:  # R2-04 P1
            rec = _set_ssh_alias(inv, name, body.ssh_alias)
        if body.agent_ssh is not None:  # last: an edit refused at any other field must not leave ssh open
            rec = _pkg().agent_ssh_set(inv, name, body.agent_ssh, *operator)
        return _row(rec if rec is not None else inv.get(name))
    return _guarded(request, go)


@router.post("/machines/{entity_id}/retire")
async def retire_machine(entity_id: str, body: RetireBody, request: Request):
    def go():
        name = _machine_of(entity_id)
        out = _lifecycle(request, body.destination or "").retire(name, body.force_forget)
        RT.health_store().forget(name)
        RT.permissions().forget(name)
        return out
    return await asyncio.to_thread(_guarded, request, go)


# -- R2-04 T1: teams (operator clicks only; the agent paths read the same file and never write it) --
@router.get("/teams")
async def list_teams(request: Request):
    """The Teams panel's read: the teams file only."""
    try:
        return _guarded(request, lambda: {"teams": RT.teams().load()})
    except Exception as e:  # noqa: BLE001 - dashboard rule: JSON errors, never a bare 500 (a hand-edited file that does not parse)
        return JSONResponse(status_code=500, content={"detail": str(e)})


@router.put("/teams/{name}")
async def put_team(name: str, body: TeamBody, request: Request):
    """Create the team, or replace all three lists of an existing one. A refusal is teams.py's own text."""
    def go():
        teams = RT.teams()
        lists = {"hardware_boards": body.hardware_boards, "kanban_boards": body.kanban_boards, "profiles": body.profiles}
        created = all(t["name"] != name for t in teams.load())
        return {"team": teams.add(name, **lists) if created else teams.update(name, **lists), "created": created}
    return _guarded(request, go)


@router.delete("/teams/{name}")
async def delete_team(name: str, request: Request):
    """Remove the team: a member that is in no other team is then not limited by teams."""
    return _guarded(request, lambda: RT.teams().remove(name))


# -- BMC and IP-KVM (operator clicks only) --
def _oob_set(request, entity_id, slot, entry):
    rec = RT.inventory().set_oob(_machine_of(entity_id), slot, entry)
    block = rec.get("oob") or {}
    RT.audit().write("oob_changed", machine=rec["machine"], slot=slot, entry=block.get(slot),
                     who=_who(getattr(request.state, "session", None)), client_ip=_ip(request))
    return {"oob": block}


@router.put("/machines/{entity_id}/oob/{slot}")
async def put_oob(entity_id: str, slot: str, body: OobEntryBody, request: Request):
    return _guarded(request, lambda: _oob_set(request, entity_id, slot, body.model_dump(exclude_none=True)))


@router.delete("/machines/{entity_id}/oob/{slot}")
async def delete_oob(entity_id: str, slot: str, request: Request):
    return _guarded(request, lambda: _oob_set(request, entity_id, slot, None))


@router.post("/machines/{entity_id}/oob")
async def use_oob(entity_id: str, body: OobBody, request: Request):
    """One operation on the machine's BMC or IP-KVM. This contacts the device, so it is a POST and only ever a click."""
    def go():
        oob, oob_tools = _oob_mods()
        rec = RT.inventory().get(_machine_of(entity_id))
        out = oob_tools.operate(rec, body.op, body.value if body.op in ("power", "boot") else None, audit=RT.audit(),
                                who={**_who(getattr(request.state, "session", None)), "client_ip": _ip(request)},
                                made=oob.Controllers(rec, RT.cred_resolver()))
        if body.op == "screen":
            via, image, text = out
            data = base64.b64encode(image).decode()
            return {"via": via, "text": text, "image": f"data:image/{oob_tools.image_type(image)};base64,{data}"}
        return out
    return await asyncio.to_thread(_guarded, request, go)


# -- per-agent permissions (operator clicks only; the agent paths read the same file and never write it) --
@router.get("/permissions")
async def list_permissions(request: Request):
    """What is set per agent, what applies without it, and the Hermes profiles it can be set for."""
    def go():
        pm = _permissions_mod()
        return {"agents": RT.permissions().load(), "rights": list(pm.RIGHTS), "defaults": pm.DEFAULTS,
                "profiles": [b["profile"] for b in _bindings_mod().list_bindings(RT.hermes_root)]}
    try:
        return _guarded(request, go)
    except Exception as e:  # noqa: BLE001 - dashboard rule: JSON errors, never a bare 500 (a hand-edited file that does not parse)
        return JSONResponse(status_code=500, content={"detail": str(e)})


def _permissions_audit(request, agent, operation, **fields):
    RT.audit().write("permissions_changed", agent=agent, operation=operation, **fields,
                     who=_who(getattr(request.state, "session", None)), client_ip=_ip(request))


@router.put("/permissions/{agent}")
async def put_permissions(agent: str, body: PermissionsBody, request: Request):
    def go():
        entry = RT.permissions().put(agent, body.rights, body.machines)
        _permissions_audit(request, agent, "set", changes=entry)
        return {"agent": agent, **entry}
    return _guarded(request, go)


@router.delete("/permissions/{agent}")
async def delete_permissions(agent: str, request: Request):
    def go():
        RT.permissions().remove(agent)
        _permissions_audit(request, agent, "rm")
        return {"removed": agent}
    return _guarded(request, go)


def _lifecycle(request: Request, confirmed=None):
    """The lifecycle for this click: audit lines carry who clicked and from where (9.4)."""
    lc = _lifecycle_mod()
    who = {**_who(getattr(request.state, "session", None)), "client_ip": _ip(request)}
    env = RT.agent_env(who) if RT.agent_env else lc.make_env(who, data=RT.data_dir, home=RT.home)
    return lc.Lifecycle(RT.inventory(), env, confirmed=confirmed)


async def _agent_click(request: Request, entity_id: str, op: str, fn, confirmed=None):
    """Operator lifecycle click (9.3/9.4): cookie session only; a refusal is audited as ``refused``. ssh blocks, so a thread."""
    _p, con, store = _mods()
    sess = getattr(request.state, "session", None)
    base = {"entity_id": entity_id, "operation": op, "who": _who(sess), "client_ip": _ip(request)}

    def go():
        try:
            _user_click(request)
            return fn(_lifecycle(request, confirmed), _machine_of(entity_id))
        except con.ConsoleRefused as exc:
            _refuse_audit(base, exc.reason)
            return JSONResponse(status_code=exc.status, content={"detail": exc.reason})
        except (store.HorosError, _lifecycle_mod().AgentError) as exc:
            return JSONResponse(status_code=409, content={"detail": _detail(exc)})
    return await asyncio.to_thread(go)


@router.post("/machines/{entity_id}/agent/install")
async def agent_install(entity_id: str, body: AgentBody, request: Request):
    return await _agent_click(request, entity_id, "install", lambda lc, m: lc.install(m, body.unit), body.destination or "")


@router.post("/machines/{entity_id}/agent/upgrade")
async def agent_upgrade(entity_id: str, body: AgentBody, request: Request):
    return await _agent_click(request, entity_id, "upgrade", lambda lc, m: lc.upgrade(m, body.unit), body.destination or "")


@router.post("/machines/{entity_id}/agent/uninstall")
async def agent_uninstall(entity_id: str, body: AgentBody, request: Request):
    return await _agent_click(request, entity_id, "uninstall", lambda lc, m: lc.uninstall(m, body.force_forget),
                              body.destination or "")


@router.get("/machines/{entity_id}/agent/status")
async def agent_status(entity_id: str, request: Request):
    return await _agent_click(request, entity_id, "status", lambda lc, m: {**lc.status(m), **lc.preview(m)})


@router.get("/machines/{entity_id}/agent/policy")
async def agent_policy_get(entity_id: str, request: Request):
    """9.3: the policy editor's read: the record's policy, the level's default, and whether they differ."""
    def go():
        rec = _entity(entity_id)
        if rec is None:
            raise _mods()[2].HorosError(f"unknown machine id {entity_id!r}")
        return _pkg().agent_policy_view(rec)  # R2-04 P1: the code hw agent policy prints
    return _guarded(request, go)


@router.put("/machines/{entity_id}/agent/policy")
async def agent_policy_put(entity_id: str, body: PolicyBody, request: Request):
    """9.3: the operator's save click. Stores on the record's agent block; pushes to the daemon only when connected."""
    def go():
        rec = _entity(entity_id)
        if rec is None:
            raise _mods()[2].HorosError(f"unknown machine id {entity_id!r}")
        try:  # R2-04 P1: the code hw agent policy --preset/--file runs
            return _pkg().agent_policy_set(RT.inventory(), rec["machine"], _lifecycle(request).env,
                                           body.policy, body.preset)
        except _policy_mod().PolicyError as exc:
            return JSONResponse(status_code=422, content={"detail": str(exc)})
    return await asyncio.to_thread(_guarded, request, go)


@router.get("/machines/{entity_id}/agent/stats")
async def agent_stats(entity_id: str, request: Request):
    """9.3 panel read: the record's agent block plus health.json's stored stats (9.1: ``stats`` is the last
    sample, ``stats_at`` its time; ``series`` the capped {t, cpu, mem} chart points, oldest first). Pure file reads:
    no contact, no bridge, whatever the connection state is."""
    def go():
        rec = _entity(entity_id)
        if rec is None:
            raise _mods()[2].HorosError(f"unknown machine id {entity_id!r}")
        ag = rec.get("agent") or {}
        blk = RT.health_store().get(rec["machine"])
        return {"state": ag.get("state", "none"), "version": ag.get("version"), "unit": ag.get("unit"),
                "run_as": ag.get("run_as"), "last_heartbeat": blk.get("stats_at"), "sample": blk.get("stats"),
                "series": blk.get("series", [])}
    return _guarded(request, go)


@router.get("/machines/{entity_id}/agent/log")
async def agent_log(entity_id: str, request: Request, lines: int = 50):
    """9.3: the daemon log tail, operator only (sys.log_tail demands an operator/gateway caller). Opens a bridge,
    so a machine that is not connected is refused; N is capped at the daemon's own 500-line tail."""
    def go():
        name = _machine_of(entity_id)
        return {"lines": _pkg().agent_log_tail(RT.inventory(), name, _lifecycle(request).env, lines)}  # R2-04 P1: shared with hw agent log
    try:
        return await asyncio.to_thread(_guarded, request, go)
    except ValueError as exc:  # the bound check above: an input error, not a conflict
        return JSONResponse(status_code=422, content={"detail": str(exc)})


@router.get("/machines/{entity_id}/agent/jobs")
async def agent_jobs(entity_id: str, request: Request):
    """What an upgrade or uninstall would end, named (the code hw agent jobs prints). Opens a bridge, as the log does."""
    def go():
        pkg = _pkg()
        now = pkg.agent_jobs(RT.inventory(), _machine_of(entity_id), _lifecycle(request).env)
        return {"running": [pkg.job_label(j) for j in now["jobs"] if j.get("running")],
                "terminals": [pkg.job_label(t) for t in now["terminals"]], "hidden": now["hidden"]}
    return await asyncio.to_thread(_guarded, request, go)


@router.post("/health/{entity_id}/check")
async def check_now(entity_id: str, request: Request):
    """Check now: a user click. contact never is refused and never contacted; on-request and watched may be."""
    h = _health_mod()

    def go():
        rec = _entity(entity_id)
        if rec is None:
            raise _mods()[2].HorosError(f"unknown machine id {entity_id!r}")
        if rec["contact"] == "never":
            return JSONResponse(status_code=403, content={"detail": "contact_never"})
        if rec["contact"] == "connected":  # 9.1: Check now on a connected machine = sys.ping + stats.current
            try:
                health = RT.connected_monitor().check_now(rec)
            except _agent_mod().AgentError as exc:
                RT.health_store().set_connected(rec["machine"], "down", time.time(), str(exc)[:200], trigger="manual")
                health = h.view(rec, RT.health_store().get(rec["machine"]))
            _broadcast_health({"trigger": "manual", "id": entity_id, "health": health})
            return {"id": entity_id, "health": health}
        runner = RT.health_runner()
        health = h.check(rec, RT.health_store(), runner, "manual")
        _broadcast_health({"trigger": "manual", "id": entity_id, "health": health})
        return {"id": entity_id, "health": health}
    return await asyncio.to_thread(_guarded, request, go)  # a transport may block; keep the loop free


@router.post("/console/{entity_id}/nonce")
async def issue_nonce(entity_id: str, body: NonceBody, request: Request):
    _p, con, _s = _mods()
    sess = getattr(request.state, "session", None)
    base = {"entity_id": entity_id, "kind": "ssh", "alias": None, "who": _who(sess), "client_ip": _ip(request),
            "session_id": None}
    try:
        _user_click(request)
        rec = _entity(entity_id)
        if rec is None:
            raise con.ConsoleRefused(404, "unknown_entity")
        if rec["lock"] == "frozen":
            raise con.ConsoleRefused(403, "entity_frozen")
        if rec["contact"] == "never":
            raise con.ConsoleRefused(403, "contact_never")
        if rec["console_mode"] == "disabled":
            raise con.ConsoleRefused(403, "console_disabled")
        btns = [b for b in con.buttons_for(rec, gated=True, aliases=con.ssh_config_aliases(RT.home)) if b["kind"] == "ssh"]
        if not btns:
            raise con.ConsoleRefused(409, "no_ssh_console")
        base["alias"] = btns[0]["alias"]
        target = await asyncio.to_thread(_destination, _ssh_cfg(), base["alias"])
        sid = con.new_session_id()
        nonce = RT.registry().issue(user_id=base["who"]["user_id"], provider=base["who"]["provider"],
                                    entity_id=entity_id, session_id=sid, destination=target)
    except con.ConsoleRefused as exc:
        _refuse_audit(base, exc.reason)
        return JSONResponse(status_code=exc.status, content={"detail": exc.reason})
    return {"nonce": nonce, "expires_in_s": con.NONCE_TTL_S, "entity_id": entity_id, "alias": base["alias"],
            "session_id": sid}


@router.websocket("/console/ws")
async def console_ws(ws: WebSocket):
    _p, con, _s = _mods()
    principal = (ws.scope.get("state") or {}).get("plugin_ws_ticket_principal")
    if not _gated(ws.app) or not principal or not principal.get("user_id"):
        await ws.close(code=4401, reason="auth: console_requires_cookie_session")
        return
    protos = ws.scope.get("subprotocols") or []
    await ws.accept(subprotocol=protos[0] if protos else None)
    who = {"user_id": principal.get("user_id"), "provider": principal.get("provider")}
    base = {"entity_id": None, "kind": "ssh", "alias": None, "who": who, "client_ip": _ip(ws), "session_id": None}

    async def refuse(code, reason, audit=True):
        if audit:
            _refuse_audit(base, reason)
        await ws.close(code=code, reason=reason[:100])

    try:
        first = await asyncio.wait_for(ws.receive_text(), timeout=con.FIRST_FRAME_S)
        nonce = json.loads(first).get("nonce")
    except Exception:  # noqa: BLE001 - timeout, disconnect, or not JSON
        return await refuse(4401, "nonce_missing")
    claimed = RT.registry().claim(nonce, user_id=who["user_id"], provider=who["provider"])
    if claimed is None:
        return await refuse(4401, "nonce_invalid")
    entity_id = base["entity_id"] = claimed["entity_id"]
    rec = _entity(entity_id)
    btns = []
    if rec is not None and rec["lock"] != "frozen":
        btns = [b for b in con.buttons_for(rec, gated=True, aliases=con.ssh_config_aliases(RT.home)) if b["kind"] == "ssh"]
    if not btns:
        return await refuse(4403, "entity_not_allowed")
    alias = base["alias"] = btns[0]["alias"]
    sid = base["session_id"] = claimed["session_id"]
    cfg = _ssh_cfg()
    reg = RT.registry()
    reg.begin(sid, who["user_id"], who["provider"])  # reserve the claimed slot across the lookup
    try:
        audit = RT.audit()
        try:
            base["destination"] = await asyncio.to_thread(_destination, cfg, alias)
            reg.verify(claimed, base["destination"])
            audit.write("start", **base)  # durable before anything is spawned
        except con.ConsoleRefused as exc:
            return await refuse(4403, exc.reason)
        except con.AuditError:
            log.error("horos console: start audit write failed; nothing spawned")
            return await refuse(1011, "audit_unavailable", audit=False)
        spawner = RT.spawner or con.default_spawner
        try:
            proc = spawner(con.spawn_argv(cfg, alias), con.spawn_env())
        except Exception:  # noqa: BLE001
            log.exception("horos console: spawn failed")
            audit.write("end", **base, end_reason="error", exit_status=None, duration_s=0)
            return await ws.close(code=1011, reason="spawn_failed")
        reason, status = await con.run_session(
            ws, proc, audit=audit, base=base, limits=RT.get_limits(), poll=RT.poll,
            **({"clock": RT.clock} if RT.clock else {}))
        try:
            await ws.send_text(json.dumps({"exit": status}))
            await ws.close(code=1000)
        except Exception:  # noqa: BLE001 - client already gone
            pass
    finally:
        reg.end(sid)
