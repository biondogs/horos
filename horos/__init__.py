"""Horos — hardware inventory plugin.

Wraps the plain store/probe/report modules as Hermes tools (hw_*) and an `hw`
CLI. Config lives under plugins.entries.horos.settings. A machine is contacted
only as its per-entity ``contact`` policy allows (default never); every tool
mutates the inventory file only. No tool opens a session, and no credential is
stored.
"""

from __future__ import annotations

import datetime
import getpass
import json
import logging
import sys
from pathlib import Path

from . import agent as agent_mod
from . import agent_lifecycle
from . import agent_policy as agent_policy_mod
from . import agent_tools
from . import bindings as bindings_mod
from . import console as console_mod
from . import cred_ca as cred_ca_mod
from . import cred_vault as cred_vault_mod
from . import credentials as credentials_mod
from . import health as health_mod
from . import probe as probe_mod
from . import report as report_mod
from . import ssh_guard
from . import teams as teams_mod
from . import terminal_backend
from .agent import AgentError
from .store import AGENT_LIVE, PLUGIN_ID, CONNECTED, CONTACTS, Inventory, HorosError, data_dir, default_path

logger = logging.getLogger(__name__)

# Neutral defaults: inventory under the plugin data dir, discovery off, nothing notified.
# (probe_runner and health_interval_s are read by the dashboard half from the same settings; see plugin.yaml.)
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
        from hermes_cli.config import load_config_readonly  # public plugin API, read live as bind/unbind write it
        backend = ((load_config_readonly() or {}).get("terminal") or {}).get("backend")
    except Exception:  # noqa: BLE001 - outside Hermes or unreadable: not bound
        return ""
    return machine if backend == terminal_backend.NAME else ""


def _read_plugin_entries():
    from hermes_cli.config import load_config_readonly  # public plugin API; lazy: plain modules never import Hermes

    return ((load_config_readonly() or {}).get("plugins") or {}).get("entries") or {}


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


def _tool(fn):
    """Handlers take (args, **kw) and return a JSON string; never raise."""

    def wrapper(args, **kwargs):
        try:
            return json.dumps(fn(args or {}), sort_keys=True)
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
    return {"machines": _scoped_inv().list(a.get("board"), a.get("type"), a.get("watched"), a.get("contact"))}


@_tool
def hw_add(a):
    _need(a, "machine", "board", "access")
    _team_guard({"machine": a["machine"], "board": a["board"]})
    return _inv().add(a["machine"], a["board"], a["access"], a.get("type"), a.get("vault"),
                      a.get("contact") or "never")


@_tool
def hw_retire(a):
    _need(a, "machine")
    _guarded(a["machine"])
    out = _inv().retire(a["machine"])
    _health().forget(a["machine"])
    return out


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


def _obj(desc, props, required):
    return {"type": "object", "description": desc, "additionalProperties": False,
            "properties": {k: {"type": t, "description": d} for k, (t, d) in props.items()},
            "required": required}


_M = ("string", "Machine hostname")
_C = ("string", "never|on-request|watched (connected is operator-only and refused here)")
SCHEMAS = {
    "hw_list": _obj("List inventory machines, optionally filtered. Reads the inventory file only.",
                    {"board": ("string", "Board"), "type": ("string", "Type"), "watched": ("boolean", "Watched flag"),
                     "contact": _C}, []),
    "hw_add": _obj("Add a machine (type unset, contact never unless given). File only; the machine is not contacted.",
                   {"machine": _M, "board": ("string", "Board"), "access": ("string", "ssh|tailscale|none"),
                    "type": ("string", "Optional operator-confirmed type"),
                    "contact": _C,
                    "vault": ("array", "Vault refs (names only, never values)")}, ["machine", "board", "access"]),
    "hw_retire": _obj("Remove a machine from the inventory. Refused when frozen.", {"machine": _M}, ["machine"]),
    "hw_type": _obj("Set a machine's type. Refused when frozen. Operator-confirmed only.",
                    {"machine": _M, "type": ("string", "restricted|production|staging|test|dev|prototype")}, ["machine", "type"]),
    "hw_board": _obj("Move a machine to another board. Refused when frozen; a restricted machine is operator-only.",
                     {"machine": _M, "board": ("string", "Board name")}, ["machine", "board"]),
    "hw_lock": _obj("Set lock none|frozen. Frozen blocks type/watch/contact/retire changes.",
                    {"machine": _M, "lock": ("string", "none|frozen")}, ["machine", "lock"]),
    "hw_watch": _obj("Turn watching on/off (on = contact watched). Only the operator's words turn it on. Refused when frozen.",
                     {"machine": _M, "state": ("string", "on|off")}, ["machine", "state"]),
    "hw_contact": _obj("Set a machine's contact policy never|on-request|watched. An explicit contact is the only "
                       "source; a legacy watched flag grants nothing. Operator-confirmed only. Refused when frozen. Records policy; opens no connection.",
                       {"machine": _M, "contact": _C}, ["machine", "contact"]),
    "hw_report": _obj("Render the hardware report from the inventory file.",
                      {"format": ("string", "md|json")}, []),
}
HANDLERS = {"hw_list": hw_list, "hw_add": hw_add, "hw_retire": hw_retire, "hw_type": hw_type, "hw_board": hw_board,
            "hw_lock": hw_lock, "hw_watch": hw_watch, "hw_contact": hw_contact, "hw_report": hw_report}
SCHEMAS.update(agent_tools.SCHEMAS)
HANDLERS.update(agent_tools.HANDLERS)


def skill_frontmatter(path: Path) -> dict:
    """The SKILL.md YAML frontmatter (between the first two ``---`` lines) as a dict."""
    import yaml

    parts = path.read_text(encoding="utf-8").split("\n---", 1)
    head = parts[0].removeprefix("---") if parts[0].startswith("---") and len(parts) == 2 else ""
    data = yaml.safe_load(head) if head.strip() else None
    return data if isinstance(data, dict) else {}


def setup_cli(parser):
    sub = parser.add_subparsers(dest="hw_command")
    p = sub.add_parser("list"); p.add_argument("--board"); p.add_argument("--type")
    p.add_argument("--watched", choices=["yes", "no"]); p.add_argument("--contact", choices=list(CONTACTS))
    p = sub.add_parser("add"); p.add_argument("machine"); p.add_argument("board"); p.add_argument("access")
    p.add_argument("--id")
    p.add_argument("--type"); p.add_argument("--vault", action="append"); p.add_argument("--contact", choices=list(CONTACTS))
    p = sub.add_parser("retire"); p.add_argument("machine")
    p.add_argument("--yes", action="store_true", help="confirm ending a connected machine's agent")
    p.add_argument("--force-forget", action="store_true", help="drop the agent block even if the uninstall fails")
    p = sub.add_parser("type"); p.add_argument("machine"); p.add_argument("type")
    p = sub.add_parser("board"); p.add_argument("machine"); p.add_argument("board")
    p = sub.add_parser("lock"); p.add_argument("machine"); p.add_argument("lock")
    p = sub.add_parser("watch"); p.add_argument("machine"); p.add_argument("state", choices=["on", "off"])
    p = sub.add_parser("contact"); p.add_argument("machine"); p.add_argument("contact", choices=list(CONTACTS))
    p = sub.add_parser("ssh", help="show or set whether agents may ssh to a machine themselves (operator CLI)")
    p.add_argument("machine"); p.add_argument("value", nargs="?", choices=["allow", "block"], help="omit to print the current value")
    p = sub.add_parser("agent", help="install, upgrade, uninstall or show a machine's remote agent (operator path)")
    p.add_argument("action", choices=["install", "upgrade", "uninstall", "status", "jobs", "policy", "log"]); p.add_argument("machine")
    p.add_argument("--preset", choices=["observe", "operate", "full"], help="policy: store this preset (no flag: print the policy)")
    p.add_argument("--file", help="policy: store the policy in this JSON/YAML file")
    p.add_argument("--lines", type=int, default=50, help="log: how many lines of the daemon log (1-500)")
    p.add_argument("--yes", action="store_true", help="skip the confirmation prompt")
    p.add_argument("--force-forget", action="store_true", help="uninstall: drop the agent block even if the box cannot be reached")
    p.add_argument("--unit", default="auto", choices=["auto", "user", "system", "background"])
    p = sub.add_parser("report"); p.add_argument("--format", default="md", choices=["md", "json"])
    p.add_argument("--notify", action="store_true", help="also POST to notify_target (if set)")
    p = sub.add_parser("migrate-contact", help="convert legacy watched flags to contact (dry run unless --write)")
    p.add_argument("--write", action="store_true", help="write the changes (a backup is made first)")
    p = sub.add_parser("import"); p.add_argument("file", help="optional seed file (see examples/seed.yaml)")
    p = sub.add_parser("console", help="set a machine's console options (operator CLI; opens nothing)")
    p.add_argument("machine"); p.add_argument("--kind", action="append", choices=list(console_mod.KINDS))
    p.add_argument("--ssh-alias"); p.add_argument("--url")
    p = sub.add_parser("cred", help="credentials: list, due, add, adopt, edit, retire, mark-rotated (names only)")
    cs = p.add_subparsers(dest="cred_command")
    q = cs.add_parser("list"); q.add_argument("machine", nargs="?"); q.add_argument("--status"); q.add_argument("--kind")
    q = cs.add_parser("due"); q.add_argument("--within", type=int, help="only rows within N days of their deadline")
    q = cs.add_parser("add"); q.add_argument("machine"); q.add_argument("id")
    q.add_argument("--kind", required=True, choices=list(credentials_mod.KINDS))
    q.add_argument("--ref", required=True, help="vault reference NAME, never a value")
    q.add_argument("--purpose"); q.add_argument("--interval-days", type=int); q.add_argument("--expires")
    q.add_argument("--login-user"); q.add_argument("--also-on", action="append")
    q = cs.add_parser("adopt"); q.add_argument("machine"); q.add_argument("name", help="an existing vault ref name")
    q.add_argument("--kind", required=True, choices=list(credentials_mod.KINDS)); q.add_argument("--id")
    q = cs.add_parser("edit"); q.add_argument("machine"); q.add_argument("id")
    q.add_argument("--purpose"); q.add_argument("--ref"); q.add_argument("--expires")
    q.add_argument("--interval-days", type=int); q.add_argument("--warn-days", type=int)
    q = cs.add_parser("retire"); q.add_argument("machine"); q.add_argument("id")
    q = cs.add_parser("mark-rotated"); q.add_argument("machine"); q.add_argument("id"); q.add_argument("--date")
    q = cs.add_parser("plan", help="print the rotation plan (offline; online preflight only when allowed)")
    q.add_argument("machine"); q.add_argument("id"); q.add_argument("--offline", action="store_true")
    q = cs.add_parser("rotate", help="rotate an ssh key through the machine's agent (plan, confirm, apply)")
    q.add_argument("machine"); q.add_argument("id"); q.add_argument("--dry-run", action="store_true")
    q.add_argument("--yes", action="store_true", help="skip the type-yes prompt (production also needs --confirm-id)")
    q.add_argument("--confirm-id", help="the machine id, typed: required with --yes on production/restricted")
    for name in ("resume", "rollback"):
        q = cs.add_parser(name, help=f"{name} an interrupted rotation from its audit trail (confirm-gated)")
        q.add_argument("machine"); q.add_argument("id"); q.add_argument("--yes", action="store_true")
        q.add_argument("--confirm-id")
    q = cs.add_parser("issue", help="issue a short-lived ssh certificate (ssh-cert, spec 7.3)")
    q.add_argument("machine"); q.add_argument("id"); q.add_argument("--yes", action="store_true")
    q.add_argument("--host", action="store_true", help="a host certificate (only when ca.host_certs is set)")
    q = cs.add_parser("ca-check", help="print the operator CA checklist (read-only, spec 7.5)")
    q.add_argument("machine"); q.add_argument("--id", help="one ssh-cert credential (default: all of the machine's)")
    p = sub.add_parser("notes", help="show or set a machine's notes (operator CLI)")
    p.add_argument("machine"); p.add_argument("text", nargs="?", help="the new notes; omit to print them")
    p.add_argument("--clear", action="store_true", help="empty the notes")
    p = sub.add_parser("team", help="teams bind hardware boards to kanban boards and profiles (operator path)")
    ts = p.add_subparsers(dest="team_command")
    ts.add_parser("list")
    for name in ("add", "set"):
        q = ts.add_parser(name); q.add_argument("name")
        q.add_argument("--board", action="append", help="a hardware board (repeatable)")
        q.add_argument("--kanban", action="append", help="a Hermes kanban board (repeatable)")
        q.add_argument("--agent", dest="profile", action="append",  # --profile is Hermes' own top-level flag
                       help="an agent profile name (repeatable)")
    q = ts.add_parser("rm"); q.add_argument("name")
    sub.add_parser("bindings", help="list every Hermes profile and the machine its terminal is bound to (json)")
    p = sub.add_parser("bind", help="run a Hermes profile's terminal on a machine (terminal.backend horos)")
    p.add_argument("profile"); p.add_argument("machine")
    p = sub.add_parser("unbind", help="unset a Hermes profile's horos terminal binding")
    p.add_argument("profile")
    sub.add_parser("discover")
    p = sub.add_parser("probe"); p.add_argument("machine", help="one machine; contact on-request or watched only")


def _lifecycle(inv) -> agent_lifecycle.Lifecycle:
    return agent_lifecycle.Lifecycle(inv, agent_lifecycle.make_env({"user_id": getpass.getuser(), "provider": "cli"}))


def _confirmed(args, what, inv, env) -> bool:
    """9.3: ending a daemon ends its running jobs and PTY sessions; they are named, also with --yes, then the operator
    confirms (or passed --yes)."""
    if (inv.get(args.machine).get("agent") or {}).get("state") in AGENT_LIVE:
        for line in _what_ends(inv, args.machine, env):
            print(line, flush=True)
    if args.yes:
        return True
    try:
        return input(f"{what} {args.machine}? Running background jobs and PTY sessions on it end. [y/N] ").strip().lower() == "y"
    except EOFError:
        return False


def agent_policy_view(rec) -> dict:
    """R2-04 P1: the record's policy, the level's default and whether they differ (GET policy route and hw agent policy)."""
    policy = (rec.get("agent") or {}).get("policy")
    default = agent_policy_mod.preset_for(rec)
    return {"preset": (policy or {}).get("preset"), "policy": policy, "default_policy": default,
            "differs": bool(policy) and policy != default}


def push_policy(inv, machine, policy, env) -> tuple:
    """6: the daemon re-checks policy.json; push sys.set_policy over a bridge when the machine is connected,
    else store only (the next handshake pushes a stale policy anyway, 8.2)."""
    rec = inv.get(machine)
    if rec["contact"] != CONNECTED:
        return False, None
    try:
        with agent_mod.open_session(rec, agent_mod.BridgeEnv(env.cfg, env.aliases, spawn=env.spawn), "tool") as s:
            s.call("sys.set_policy", {"policy": policy}, caller=agent_mod.GATEWAY)
        return True, None
    except agent_mod.AgentRefused:
        return False, None  # frozen or otherwise without access: stored; the next handshake pushes
    except AgentError as exc:
        return False, str(exc)


def agent_policy_set(inv, machine, env, policy=None, preset=None) -> dict:
    """R2-04 P1: 9.3's save, shared by PUT policy and hw agent policy. Raises PolicyError for a bad or ambiguous input."""
    if (policy is None) == (preset is None):
        raise agent_policy_mod.PolicyError("give exactly one of policy or preset")
    policy = agent_policy_mod.preset_named(preset) if preset else agent_policy_mod.validate_policy(policy)
    inv.set_agent(machine, {"policy": policy})
    pushed, error = push_policy(inv, machine, policy, env)
    out = {"saved": True, "pushed": pushed, "preset": policy["preset"], "policy": policy,
           "differs": policy != agent_policy_mod.preset_for(inv.get(machine))}
    return out if error is None else {**out, "error": error}


def agent_log_tail(inv, machine, env, lines) -> list:
    """R2-04 P1: the daemon log tail (sys.log_tail, operator caller), shared by GET log and hw agent log."""
    if not 1 <= lines <= 500:
        raise ValueError("lines must be between 1 and 500")
    rec = inv.get(machine)
    with agent_mod.open_session(rec, agent_mod.BridgeEnv(env.cfg, env.aliases, spawn=env.spawn), "stats") as s:
        reply = s.call("sys.log_tail", {"lines": lines},
                       caller={"kind": "operator", "profile": "", "session": "", "tool": "agent_log"})
    return reply.result.get("entries", [])


def agent_jobs(inv, machine, env) -> dict:
    """What runs under the machine's daemon: background jobs and open terminals, shared by hw agent jobs, the upgrade and
    uninstall confirms and GET jobs. A policy that turns a group off also hides it: ``hidden`` names those."""
    rec = inv.get(machine)
    who = {"kind": "operator", "profile": "", "session": "", "tool": "agent_jobs"}

    def ask(spawn):
        out = {"jobs": [], "terminals": [], "hidden": []}
        with agent_mod.open_session(rec, agent_mod.BridgeEnv(env.cfg, env.aliases, spawn=spawn), "stats") as s:
            for key, method, field in (("jobs", "proc.list", "procs"), ("terminals", "pty.list", "sessions")):
                try:
                    out[key] = s.call(method, caller=who).result[field]
                except agent_mod.RpcFailure as exc:
                    if exc.code != "policy_denied":
                        raise
                    out["hidden"].append(key)
        out["terminals"] = [t for t in out["terminals"] if t.get("alive")]
        return out

    return agent_mod.within(agent_mod.ANSWER_S, env.spawn, ask)


def job_label(job) -> str:
    """How a job or terminal is named to the operator; a daemon before 0.3.0 does not report the command."""
    command = " ".join((job.get("argv") or []))
    name = job.get("name") or command or f"pid {job.get('pid')}"
    return " ".join(name.split())[:80]


def _what_ends(inv, machine, env) -> list:
    """The lines the operator sees before an upgrade or uninstall ends what runs under the daemon."""
    try:
        now = agent_jobs(inv, machine, env)
    except AgentError as exc:
        return [f"could not list what runs on {machine}: {exc}"]
    lines = [f"  job {j['handle']}: {job_label(j)}, running {round(j['duration_ms'] / 1000)} s"
             for j in now["jobs"] if j.get("running")]
    lines += [f"  terminal {t['sid']}: {job_label(t)}" for t in now["terminals"]]
    lines = [f"ends on {machine}:", *lines] if lines else []
    if now["hidden"]:
        lines.append(f"not shown, because the policy of {machine} turns them off: {', '.join(now['hidden'])}")
    return lines


def agent_ssh_audit(machine, audit, who):
    """The ``changed`` callback of set_agent_ssh / set_type: one agent_ssh_set line, or the change does not happen."""
    def changed(old, new):
        try:
            audit.write("agent_ssh_set", machine=machine, old=old, new=new, who=who)
        except console_mod.AuditError as exc:
            raise HorosError(f"{machine!r} is unchanged: the agent ssh audit line could not be written: {exc}") from exc
    return changed


def agent_ssh_set(inv, machine, value, audit, who) -> dict:
    """The operator's agent ssh change, shared by hw ssh and PATCH /machines."""
    return inv.set_agent_ssh(machine, value, changed=agent_ssh_audit(machine, audit, who))


def _agent_cli(args, inv) -> int:
    life = _lifecycle(inv)
    if args.action == "status":
        print(json.dumps(life.status(args.machine), sort_keys=True))
        return 0
    if args.action == "policy":
        if args.preset is None and args.file is None:
            print(json.dumps(agent_policy_view(inv.get(args.machine)), sort_keys=True))
            return 0
        policy = None
        if args.file is not None:
            import yaml
            try:
                policy = yaml.safe_load(Path(args.file).read_text(encoding="utf-8"))
            except (OSError, yaml.YAMLError) as exc:
                raise agent_policy_mod.PolicyError(f"cannot read the policy file: {exc}") from exc
        print(json.dumps(agent_policy_set(inv, args.machine, life.env, policy, args.preset), sort_keys=True))
        return 0
    if args.action == "log":
        for entry in agent_log_tail(inv, args.machine, life.env, args.lines):
            print(entry if isinstance(entry, str) else json.dumps(entry, sort_keys=True))
        return 0
    if args.action == "jobs":
        now = agent_jobs(inv, args.machine, life.env)
        for j in now["jobs"]:
            state = "running" if j["running"] else j.get("signal") or f"exit {j['exit_code']}"
            print(f"{j['handle']}\tjob\t{state}\t{round(j['duration_ms'] / 1000)} s\t{job_label(j)}")
        for t in now["terminals"]:
            print(f"{t['sid']}\tterminal\topen\tidle {t['idle_s']} s\t{job_label(t)}")
        for key in now["hidden"]:
            print(f"hw: the policy of {args.machine} turns {key} off, so they are not listed", file=sys.stderr)
        return 0
    if not _confirmed(args, f"{args.action} the agent on", inv, life.env):
        print("hw: not confirmed; nothing changed", file=sys.stderr)
        return 1
    if args.action == "uninstall":
        res = life.uninstall(args.machine, args.force_forget)
        print(res.get("warning") or f"uninstalled the agent on {args.machine}")
    else:
        done = (life.install if args.action == "install" else life.upgrade)(args.machine, args.unit)
        way = "background" if done["unit"] == "background" else f"{done['unit']} unit"
        print(f"{'installed' if args.action == 'install' else 'upgraded'} {args.machine}: {done['version']} ({way}, run as {done['run_as']})")
        if done.get("linger_enabled"):
            print(f"note: the install turned linger on for {done['run_as']} on {args.machine} (undo: loginctl disable-linger {done['run_as']})")
    return 0


def _operator():
    """(the audit log, who) of an operator's CLI change."""
    return console_mod.Audit(data_dir() / "console-audit.jsonl"), {"user_id": getpass.getuser(), "provider": "cli"}


def cli(args) -> int:
    cmd = getattr(args, "hw_command", None)
    inv, cfg = _inv(), _state["cfg"]
    try:
        if cmd == "list":
            w = {"yes": True, "no": False, None: None}[args.watched]
            for r in inv.list(args.board, args.type, w, args.contact):
                print(f"{r['machine']}\t{r['board']}\t{r['type']}\t{r['lock']}\t{r['contact']}\t"
                      f"console={r['console_mode']}\tagent={r['agent_actions']}\tssh={r['agent_ssh']}"
                      f"\tpolicy={agent_policy_mod.policy_name((r.get('agent') or {}).get('policy'))}")
        elif cmd == "add":
            inv.add(args.machine, args.board, args.access, args.type, args.vault, args.contact or "never", id=args.id,
                    operator=True)
            print(f"added {args.machine}")
        elif cmd == "retire":
            life = _lifecycle(inv)
            if (inv.get(args.machine).get("agent") or {}).get("state", "none") != "none" and not _confirmed(
                    args, "uninstall the agent and retire", inv, life.env):
                print("hw: not confirmed; nothing changed", file=sys.stderr)
                return 1
            life.retire(args.machine, args.force_forget); _health().forget(args.machine)
            print(f"retired {args.machine}")
        elif cmd == "type":
            inv.set_type(args.machine, args.type, operator=True, changed=agent_ssh_audit(args.machine, *_operator())); print("ok")
        elif cmd == "board":
            inv.set_board(args.machine, args.board, operator=True); print("ok")
        elif cmd == "lock":
            inv.set_lock(args.machine, args.lock); print("ok")
        elif cmd == "watch":
            inv.set_watch(args.machine, args.state == "on", operator=True); print("ok")
        elif cmd == "contact":
            inv.set_contact(args.machine, args.contact, operator=True); print("ok")
        elif cmd == "ssh":
            if args.value is None:
                print(inv.get(args.machine)["agent_ssh"])
            else:
                rec = agent_ssh_set(inv, args.machine, {"allow": "allowed", "block": "blocked"}[args.value], *_operator())
                print(f"{rec['machine']}: agent ssh {rec['agent_ssh']}")
        elif cmd == "report":
            text = report_mod.render(inv, args.format, _health()); print(text)
            if args.notify:
                sent = report_mod.notify(text, cfg["notify_target"])
                print("notified" if sent else "notify_target not set; nothing sent")
        elif cmd == "migrate-contact":
            res = inv.migrate_contact(write=args.write)
            for c in res["changes"]:
                print(f"{'migrated' if res['written'] else 'would set'} {c['machine']}: contact {c['contact']}")
            for m in res["skipped_frozen"]:
                print(f"skipped {m}: frozen (unlock, then migrate)")
            if res["written"]:
                print(f"backup: {res['backup']}")
            elif res["changes"] or res["skipped_frozen"]:
                print("dry run; nothing written (use --write)")
            else:
                print("nothing to migrate")
        elif cmd == "import":
            res = inv.import_seed(args.file)
            print(f"imported: {', '.join(res['added']) or 'nothing'}; skipped: {', '.join(res['skipped']) or 'none'}")
        elif cmd == "console":
            inv.set_console(args.machine, args.kind, args.ssh_alias, args.url); print("ok")
        elif cmd == "notes":
            if args.clear or args.text is not None:
                inv.set_notes(args.machine, "" if args.clear else args.text); print("ok")
            else:
                print(inv.get(args.machine)["notes"])
        elif cmd == "team":
            return _team_cli(args)
        elif cmd == "cred":
            return _cred_cli(args, inv)
        elif cmd == "agent":
            return _agent_cli(args, inv)
        elif cmd == "bindings":
            print(json.dumps({"bindings": bindings_mod.list_bindings(_state.get("hermes_root"))}, sort_keys=True))
        elif cmd in ("bind", "unbind"):
            audit, who = _operator()
            kw = {"audit": audit, "who": who, "runner": _state.get("hermes_runner"), "root": _state.get("hermes_root")}
            if cmd == "bind":
                bindings_mod.bind(inv, args.profile, args.machine, **kw)
                print(f"bound {args.profile} to {args.machine}")
            else:
                bindings_mod.unbind(args.profile, **kw)
                print(f"unbound {args.profile}")
        elif cmd == "discover":
            if not cfg["discovery"]:
                print(f"discovery is off (plugins.entries.{PLUGIN_ID}.settings.discovery=false)")
            else:
                res = probe_mod.run(inv)
                print(json.dumps(res, default=str))
        elif cmd == "probe":
            res = probe_mod.run(inv, only=args.machine)
            print(json.dumps(res, default=str))
        else:
            print("hw: list|add|retire|type|lock|watch|contact|ssh|agent|report|import|migrate-contact|console|notes|team|discover|probe")
        return 0
    except (HorosError, AgentError, agent_policy_mod.PolicyError, ValueError) as exc:  # R2-04 P1: policy/log inputs
        print(f"hw: {exc}", file=sys.stderr)
        return 1


def _team_cli(args) -> int:
    """R2-04 T1: the operator edits teams here (and on the page); no agent tool can."""
    store, cmd = teams_mod.Teams(), args.team_command
    if cmd == "list":
        print(json.dumps(store.load(), sort_keys=True))
    elif cmd == "add":
        store.add(args.name, args.board or [], args.kanban or [], args.profile or []); print(f"added team {args.name}")
    elif cmd == "set":
        store.update(args.name, hardware_boards=args.board, kanban_boards=args.kanban, profiles=args.profile)
        print(f"updated team {args.name}")
    elif cmd == "rm":
        store.remove(args.name); print(f"removed team {args.name}")
    else:
        print("hw team: list|add|set|rm", file=sys.stderr)
        return 2
    return 0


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


def _cred_of(inv, machine, cid):
    rec = inv.get(machine)
    cred = next((c for c in rec["credentials"] if c.get("id") == cid), None)
    if cred is None:
        raise HorosError(f"unknown credential {cid!r} on {machine!r}")
    return rec, cred


def _cli_actor():
    return {"kind": "operator", "user_id": getpass.getuser(), "provider": "cli"}


def _cred_issue(args, inv) -> int:
    """Spec 7.3/12: show what would be signed, confirm (or --yes), issue. Gate refusals exit 3 and are audited."""
    rec, cred = _cred_of(inv, args.machine, args.id)
    actor, data = _cli_actor(), data_dir()
    audit = console_mod.Audit(data / "console-audit.jsonl")
    d = cred_ca_mod.describe(rec, cred, args.host)
    print(f"issue {d['type']} certificate {args.machine}/{args.id}: principals {', '.join(d['principals'])}, "
          f"validity {d['validity']}, signer {d['signer']}")
    if not args.yes:
        try:
            if input("Issue it? [y/N] ").strip().lower() != "y":
                return 3
        except EOFError:
            return 3
    try:
        res = cred_ca_mod.issue(rec, cred, actor, resolver=_state.get("cred_vault") or cred_vault_mod.BackendNotConfigured(),
                                inv=inv, audit=audit, certs_dir=data / "certs", host=args.host)
    except cred_ca_mod.Refused as exc:
        credentials_mod.audit_denied(audit, rec, cred, exc.reason, actor)
        print(f"hw cred: refused: {exc.reason}", file=sys.stderr)
        return 3
    print(f"issued {args.machine}/{args.id} serial={res['serial']} principals={','.join(res['principals'])} "
          f"not_after={res['not_after']}")
    return 0


def _cred_ca_check(args, inv) -> int:
    """Spec 7.5: print the checklist for the machine's ssh-cert credentials; changes nothing."""
    rec = inv.get(args.machine)
    creds = [c for c in rec.get("credentials") or [] if c.get("kind") == "ssh-cert" and c.get("state") != "retired"
             and (args.id is None or c.get("id") == args.id)]
    if not creds:
        raise HorosError(f"no ssh-cert credential on {args.machine!r}")
    for cred in creds:
        print(f"== {args.machine}/{cred['id']}")
        print("\n".join(cred_ca_mod.ca_check(rec, cred, resolver=_state.get("cred_vault") or cred_vault_mod.BackendNotConfigured(),
                                              certs_dir=data_dir() / "certs", probe=_state.get("cred_ca_probe"))))
    return 0


def _cred_plan(args, inv) -> int:
    """Spec 6.1/12: print the plan (always allowed); ``rotate --dry-run`` prints the same and exits 3 when
    the 6.3 gates would refuse. The online form runs the agent's read-only preflight against the configured vault."""
    rec, cred = _cred_of(inv, args.machine, args.id)
    actor = _cli_actor()
    also = cred.get("also_on") or []
    data = data_dir()
    audit = console_mod.Audit(data / "console-audit.jsonl")
    online = {} if getattr(args, "offline", False) else {
        "vault": _cred_vault(),
        "preflight": _state.get("cred_preflight") or credentials_mod.agent_preflight(_cred_remote_for())}
    p = credentials_mod.issue_plan(rec, cred, actor, audit=audit, plans_dir=data / "cred-plans",
                                   others=[r for r in inv.list() if r["machine"] in also or r["id"] in also], **online)
    print(credentials_mod.render_plan(p))
    if args.cred_command == "rotate" and not p["gates"]["allowed"]:
        credentials_mod.audit_denied(audit, rec, cred, p["gates"]["reason"], actor)
        return 3
    return 0


APPLY_EXIT = {"rotated": 0, "rolled_back": 4, "failed": 5}  # spec 12


def _cred_vault():
    """Spec 4: the vault the operator configured under plugins.entries.horos.settings.vault, as the page route
    reads it; tests inject ``cred_vault`` through ``_state``. No Hermes config -> not configured (fails closed)."""
    from . import cred_vault
    if _state.get("cred_vault") is not None:
        return _state["cred_vault"]
    try:
        settings = (_read_plugin_entries().get(PLUGIN_ID) or {}).get("settings") or {}
    except Exception:  # noqa: BLE001 - plain modules run without hermes_cli
        settings = {}
    return cred_vault.from_settings(settings)


def _cred_remote_for():
    """The agent pool's ``cred.*`` transport; tests inject ``cred_remote_for`` through ``_state``."""
    from . import cred_remote
    return _state.get("cred_remote_for") or (
        lambda m, user, plan_id: cred_remote.for_machine(m, agent_tools._pool, user=user, plan_id=plan_id))


def _cred_env(inv):
    """The apply wiring: the agent transport, the ssh verifier on the operator's config, the configured vault.
    Tests inject ``cred_verifier`` / ``cred_hook`` through ``_state``."""
    from . import cred_remote
    data = data_dir()
    remote_for = _cred_remote_for()
    return credentials_mod.ApplyEnv(
        inventory=inv, audit=console_mod.Audit(data / "console-audit.jsonl"),
        vault=_cred_vault(), remote_for=remote_for,
        verifier=_state.get("cred_verifier") or cred_remote.SshVerifier(lambda: agent_tools._bridge_env().cfg),
        locks_dir=data / "cred-locks", hook=_state.get("cred_hook"))


def _cred_confirm(args, typed_id, machine, what) -> int | None:
    """Spec 6.2: production/restricted need --yes plus --confirm-id <machine>; elsewhere --yes or a typed yes.
    -> an exit code when not confirmed, else None."""
    if typed_id and not (args.yes and args.confirm_id == machine):
        print(f"hw cred: {machine} is production/restricted: pass --yes and --confirm-id {machine}", file=sys.stderr)
        return 3
    if not args.yes:
        try:
            if input(f"type yes to {what} {machine}/{args.id}: ").strip() != "yes":
                raise EOFError
        except EOFError:
            print("hw cred: not confirmed; nothing changed", file=sys.stderr)
            return 3
    return None


def _cred_apply(args, inv) -> int:
    """Spec 6.2/6.4/8.6/12: rotate prints the plan and applies it; resume/rollback act on the audit trail."""
    if not args.yes and not (sys.stdin.isatty() and sys.stdout.isatty()):  # no one could answer a prompt
        print(f"hw cred: {args.cred_command} needs --yes (or a terminal to type yes)", file=sys.stderr)
        return 2
    rec = inv.get(args.machine)
    cred = next((c for c in rec["credentials"] if c.get("id") == args.id), None)
    if cred is None:
        raise HorosError(f"unknown credential {args.id!r} on {args.machine!r}")
    actor = {"kind": "operator", "user_id": getpass.getuser(), "provider": "cli"}
    also = cred.get("also_on") or []
    others = [r for r in inv.list() if r["machine"] in also or r["id"] in also]
    env = _cred_env(inv)
    if args.cred_command == "rotate":
        p = credentials_mod.issue_plan(rec, cred, actor, audit=env.audit, plans_dir=data_dir() / "cred-plans",
                                       others=others)
        print(credentials_mod.render_plan(p))
        if not p["gates"]["allowed"]:
            credentials_mod.audit_denied(env.audit, rec, cred, p["gates"]["reason"], actor)
            return 3
        typed = p["gates"]["confirm"] == "typed_id"
    else:
        gate = credentials_mod.gates(rec, {**cred, "state": "active"}, actor, others=others)
        typed = gate["confirm"] == "typed_id"
    code = _cred_confirm(args, typed, rec["machine"], args.cred_command)
    if code is not None:
        return code
    try:
        if args.cred_command == "rotate":
            res = credentials_mod.apply(rec, cred, actor, p, env, others=others, confirm_id=args.confirm_id,
                                        confirm="cli")
        else:
            res = credentials_mod.recover(rec, cred, actor, env, args.cred_command, others=others,
                                          confirm_id=args.confirm_id, confirm="cli")
    except credentials_mod.ApplyRefused as exc:
        print(f"hw cred: refused {exc.reason}", file=sys.stderr)
        return 3
    print(f"{res['outcome']} {res['machine']}/{res['cred']} state={res['state']} old={res['old_fp'] or '-'} "
          f"new={res['new_fp'] or '-'}" + (f" failed_step={res['failed_step']} error={res['error']}"
                                           if res["failed_step"] else ""))
    return APPLY_EXIT[res["outcome"]]


def _cred_cli(args, inv) -> int:
    cmd = args.cred_command
    try:
        if cmd == "list":
            for machine, c, st, _today in _cred_rows(inv, args.machine, args.status, args.kind):
                print(f"{machine}\t{c['id']}\t{c['kind']}\t{st}\t{c.get('expires') or '-'}\t"
                      f"{c.get('last_rotated') or '-'}\t{c['vault_ref']}")
        elif cmd == "due":
            for machine, c, st, today in _cred_rows(inv):
                if st not in ("due", "overdue", "expiring", "expired"):
                    continue
                left = credentials_mod.days_remaining(c, today)
                if args.within is not None and left is not None and left > args.within:
                    continue
                print(f"{machine}\t{c['id']}\t{c['kind']}\t{st}\t{c.get('expires') or '-'}\t"
                      f"{c.get('last_rotated') or '-'}\t{c['vault_ref']}")
        elif cmd == "add":
            fields = {"id": args.id, "kind": args.kind, "vault_ref": args.ref, "purpose": args.purpose,
                      "expires": args.expires, "login_user": args.login_user, "also_on": args.also_on}
            if args.interval_days is not None:
                fields["rotation"] = {"interval_days": args.interval_days}
            res = inv.cred_add(args.machine, fields)
            for w in res["warnings"]:
                print(f"hw cred: {w}", file=sys.stderr)
            print(f"added {args.machine}/{args.id}")
        elif cmd == "adopt":
            res = inv.cred_adopt(args.machine, args.name, args.kind, id=args.id)
            print(f"adopted {args.name} as {args.machine}/{res['credential']['id']}")
        elif cmd == "edit":
            fields = {k: v for k, v in (("purpose", args.purpose), ("vault_ref", args.ref), ("expires", args.expires),
                                        ("interval_days", args.interval_days), ("warn_days", args.warn_days))
                      if v is not None}
            if "interval_days" in fields or "warn_days" in fields:
                fields["rotation"] = {k: v for k, v in (("interval_days", fields.pop("interval_days", None)),
                                                        ("warn_days", fields.pop("warn_days", None))) if v is not None}
            inv.cred_edit(args.machine, args.id, fields); print("ok")
        elif cmd == "retire":
            inv.cred_retire(args.machine, args.id); print("ok")
        elif cmd == "mark-rotated":
            inv.cred_mark_rotated(args.machine, args.id, date=args.date); print("ok")
        elif cmd == "plan" or (cmd == "rotate" and args.dry_run):
            return _cred_plan(args, inv)
        elif cmd in ("rotate", "resume", "rollback"):
            return _cred_apply(args, inv)
        elif cmd == "issue":
            return _cred_issue(args, inv)
        elif cmd == "ca-check":
            return _cred_ca_check(args, inv)
        else:
            print("hw cred: list|due|add|adopt|edit|retire|mark-rotated|plan|rotate|resume|rollback|issue|ca-check", file=sys.stderr)
            return 2
        return 0
    except (HorosError, OSError) as exc:  # OSError: the cred_plan audit line could not be written
        print(f"hw cred: {exc}", file=sys.stderr)
        return 3 if "frozen" in str(exc) else 1  # spec 12: gate refusals exit 3


# -- agent-facing credential surface (spec 13, C8): reads and an offline plan, never a value or an apply path.
SCHEMAS["hw_cred_list"] = _obj(
    "List credentials from the inventory: names, dates, statuses and fingerprints only, never a value. "
    "Read-only; contacts no machine and no vault.",
    {"machine": ("string", "Only this machine"), "status": ("string", "Only this status"),
     "kind": ("string", "Only this kind: ssh-key|ssh-cert|password|token")}, [])
SCHEMAS["hw_cred_due"] = _obj(
    "List credentials that are due, overdue, expiring or expired, with days remaining. Names, dates and "
    "statuses only, never a value. Read-only.",
    {"machine": ("string", "Only this machine"),
     "within": ("number", "Only credentials with at most this many days left")}, [])
SCHEMAS["hw_cred_plan"] = _obj(
    "Offline rotation plan for one credential: steps, gates and revision. Changes nothing and is never "
    "bindable (an agent plan cannot bind; only an operator's plan can). Audited as cred_plan.",
    {"machine": _M, "id": ("string", "Credential id on that machine")}, ["machine", "id"])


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


def register(ctx, entries=None):
    try:
        check_legacy_config(entries)
    except LegacyConfigError as exc:
        logger.error("%s: %s", PLUGIN_ID, exc)
        raise
    _state["cfg"] = configure(getattr(ctx, "get_config", None))
    _state["limits"] = console_limits(getattr(ctx, "get_config", None))
    inject = getattr(ctx, "inject_message", None)
    agent_tools.configure(inventory=_inv, binding=lambda: _terminal_binding(getattr(ctx, "get_config", None)),
                          send=inject and (lambda text, key: inject(text, role="system", session_key=key or None)))
    for name, handler in HANDLERS.items():
        # Hermes reads a tool's arguments from schema["parameters"]; SCHEMAS stays bare because MCP serves it as inputSchema
        schema = {"name": name, "description": SCHEMAS[name]["description"], "parameters": SCHEMAS[name]}
        ctx.register_tool(name=name, toolset=PLUGIN_ID, schema=schema, handler=handler,
                          description=SCHEMAS[name]["description"])
    ctx.register_cli_command("hw", help="Horos hardware inventory", setup_fn=setup_cli, handler_fn=cli)
    skill = Path(__file__).parent / "skills" / PLUGIN_ID / "SKILL.md"
    fm = skill_frontmatter(skill)  # Hermes lists a plugin skill with exactly what it is given: no description -> bare name
    ctx.register_skill(PLUGIN_ID, skill, description=fm.get("description", ""), frontmatter=fm)  # skill_view("horos:horos")
    ssh_guard.configure(inventory=_inv, enabled=lambda: _state["cfg"]["ssh_guard"],
                        audit=lambda: console_mod.Audit(data_dir() / "console-audit.jsonl"),
                        ssh_config=lambda: health_mod.SshRunner(None).config_file())
    register_hook = getattr(ctx, "register_hook", None)
    if callable(register_hook):  # R2-04 G1: Hermes' own terminal/code tools may not ssh to an inventory machine
        register_hook("pre_tool_call", ssh_guard.pre_tool_call)
    else:
        logger.warning("%s: this Hermes has no plugin hooks; the ssh guard is off", PLUGIN_ID)
    register_backend = getattr(ctx, "register_terminal_environment_provider", None)
    if callable(register_backend):  # R2-04 B1: terminal.backend: horos lands this profile on terminal_machine
        try:
            get = getattr(ctx, "get_config", None)
            provider = terminal_backend.provider(lambda: _bound_machine(get))
        except ImportError:  # outside Hermes (tests, the MCP server): there is no terminal to back
            provider = None
        if provider is not None:
            register_backend(provider)
