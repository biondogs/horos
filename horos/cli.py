"""The operator's ``hw`` CLI, and the operator actions the dashboard page shares with it."""

from __future__ import annotations

import getpass
import json
import shlex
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
from . import host
from . import oob as oob_mod
from . import oob_tools
from . import permissions as permissions_mod
from . import probe as probe_mod
from . import report as report_mod
from . import teams as teams_mod
from .agent import AgentError
from .settings import _health, _inv, _read_plugin_entries, _state
from .store import AGENT_LIVE, CONNECTED, PLUGIN_ID, HorosError, data_dir
from .tools import _cred_rows


def _lifecycle(inv) -> agent_lifecycle.Lifecycle:
    return agent_lifecycle.Lifecycle(inv, agent_lifecycle.make_env({"user_id": getpass.getuser(), "provider": "cli"}))


def _says_y(ui, question) -> bool:
    """Only y goes ahead. CliUI.confirm would also take yes."""
    return ui is not None and (ui.ask(f"{question} [y/N]") or "").strip().lower() == "y"


def _confirmed(args, what, life, ends=False) -> bool:
    """9.3: ending a daemon ends its running jobs and PTY sessions; they are named, also with --yes, then the operator
    confirms (or passed --yes). ``ends``: --force-forget may drop a machine that can no longer be reached."""
    try:
        preview = life.preview(args.machine, ends and args.force_forget)
    except AgentError as exc:
        if not ends:
            raise
        raise AgentError(f"{exc}. If the machine is gone, --force-forget drops its agent without contacting it") from exc
    life.confirmed = preview["destination"]
    if lost := preview.get("unreachable"):
        print(f"hw: {args.machine} cannot be reached: {lost}", file=sys.stderr)
        return args.yes or _says_y(args.ui, f"{what} {args.machine} without contacting it? Its helper is not removed and may still run.")
    state = (life.inv.get(args.machine).get("agent") or {}).get("state", "none")
    if state in AGENT_LIVE:
        for line in _what_ends(life.inv, args.machine, life.env):
            print(line, flush=True)
    note = ("It is copied there over ssh and runs as that login." if state == "none" else
            "Running background jobs and PTY sessions on it end.")
    return args.yes or _says_y(args.ui, f"{what} {args.machine} via {preview['ssh_alias']} ({preview['address']})? {note}")


def _with_level_note(out, rec) -> dict:
    """``out`` plus a note when the machine's level leaves agents less than its installed policy allows."""
    note = agent_policy_mod.level_note(rec)
    return {**out, "note": note} if note else out


def agent_policy_view(rec) -> dict:
    """R2-04 P1: the record's policy, the level's default and whether they differ (GET policy route and hw agent policy)."""
    policy = (rec.get("agent") or {}).get("policy")
    default = agent_policy_mod.preset_for(rec)
    return _with_level_note({"preset": (policy or {}).get("preset"), "policy": policy, "default_policy": default,
                             "differs": bool(policy) and policy != default}, rec)


def _open(inv, rec, env, purpose):
    return agent_mod.Pool(agent_mod.BridgeEnv(env.cfg, env.aliases, spawn=env.spawn), inv.get).open(rec, purpose)


def push_policy(inv, machine, env) -> tuple:
    """6: opening a bridge puts the stored policy in force. Store only when the machine is not connected (the next handshake
    pushes a stale policy anyway, 8.2)."""
    rec = inv.get(machine)
    if rec["contact"] != CONNECTED:
        return False, None
    try:
        _open(inv, rec, env, "tool").close()
        return True, None
    except agent_mod.DestinationRefused as exc:
        return False, str(exc)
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
    pushed, error = push_policy(inv, machine, env)
    rec = inv.get(machine)
    out = _with_level_note({"saved": True, "pushed": pushed, "preset": policy["preset"], "policy": policy,
                            "differs": policy != agent_policy_mod.preset_for(rec)}, rec)
    return out if error is None else {**out, "error": error}


def agent_log_tail(inv, machine, env, lines) -> list:
    """R2-04 P1: the daemon log tail (sys.log_tail, operator caller), shared by GET log and hw agent log."""
    if not 1 <= lines <= 500:
        raise ValueError("lines must be between 1 and 500")
    with _open(inv, inv.get(machine), env, "stats") as s:
        reply = s.ask("sys.log_tail", {"lines": lines},
                      caller={"kind": "operator", "profile": "", "session": "", "tool": "agent_log"})
    return reply.result.get("entries", [])


def agent_jobs(inv, machine, env) -> dict:
    """What runs under the machine's daemon: background jobs and open terminals, shared by hw agent jobs, the upgrade and
    uninstall confirms and GET jobs. A policy that turns a group off also hides it: ``hidden`` names those."""
    who, out = {"kind": "operator", "profile": "", "session": "", "tool": "agent_jobs"}, {"jobs": [], "terminals": [], "hidden": []}
    with _open(inv, inv.get(machine), env, "stats") as s:
        for key, method, field in (("jobs", "proc.list", "procs"), ("terminals", "pty.list", "sessions")):
            try:
                out[key] = s.ask(method, caller=who).result[field]
            except agent_mod.RpcFailure as exc:
                if exc.code != "policy_denied":
                    raise
                out["hidden"].append(key)
    out["terminals"] = [t for t in out["terminals"] if t.get("alive")]
    return out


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
    if args.action is None:
        print("hw agent: install|upgrade|uninstall|status|jobs|policy|log", file=sys.stderr)
        return 2
    life = _lifecycle(inv)
    if args.action == "status":
        print(json.dumps(_with_level_note(life.status(args.machine), inv.get(args.machine)), sort_keys=True))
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
    if not _confirmed(args, f"{args.action} the agent on", life, args.action == "uninstall"):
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
        if done.get("not_as"):
            print(f"note: it does not run in the first way tried. {done['not_as']}")
        if done.get("could_be_system"):
            print(f"note: it runs in the background and starts with Horos' next connection after a reboot. To run it as a system-wide "
                  f"service through sudo: hw agent upgrade {args.machine} --unit system")
    return 0


def _operator():
    """(the audit log, who) of an operator's CLI change."""
    return console_mod.Audit(data_dir() / "console-audit.jsonl"), {"user_id": getpass.getuser(), "provider": "cli"}


def cli(args) -> int:
    cmd = args.hw_command
    inv, cfg = _inv(), _state["cfg"]
    try:
        if cmd == "list":
            w = {"yes": True, "no": False, None: None}[args.watched]
            rows = inv.list(args.board, args.type, w, args.contact)
            if not rows:
                if hint := inv.upgrade_hint():
                    print(f"hw: {hint}", file=sys.stderr)
                print("hw: no machine matches" if inv.list() else
                      "hw: no machines yet; add one: hw add <machine> <board> ssh --type dev", file=sys.stderr)
            for r in rows:
                note = agent_policy_mod.level_note(r)
                print(f"{r['machine']}\t{r['board']}\t{r['type']}\t{r['lock']}\t{r['contact']}\t"
                      f"console={r['console_mode']}\tagent={r['agent_actions']}\tssh={r['agent_ssh']}"
                      f"\tpolicy={agent_policy_mod.policy_name((r.get('agent') or {}).get('policy'))}"
                      + (f" ({note})" if note else ""))
        elif cmd == "add":
            inv.add(args.machine, args.board, args.access, args.type, args.vault, args.contact or "never", id=args.id,
                    operator=True)
            print(f"added {args.machine}")
        elif cmd == "retire":
            life = _lifecycle(inv)
            life.confirmed = ""  # no agent now: a concurrent install has no uninstall confirmation
            if (inv.get(args.machine).get("agent") or {}).get("state", "none") != "none" and not _confirmed(
                    args, "uninstall the agent and retire", life, True):
                print("hw: not confirmed; nothing changed", file=sys.stderr)
                return 1
            res = life.retire(args.machine, args.force_forget); _health().forget(args.machine)
            permissions_mod.Permissions().forget(args.machine)
            if warning := (res.get("uninstall") or {}).get("warning"):
                print(warning)
            print(f"retired {args.machine}")
        elif cmd == "type":
            inv.set_type(args.machine, args.type, operator=True, changed=agent_ssh_audit(args.machine, *_operator())); print("ok")
        elif cmd == "board":
            inv.set_board(args.machine, args.board, operator=True); print("ok")
        elif cmd == "lock":
            inv.set_lock(args.machine, args.lock, operator=True); print("ok")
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
        elif cmd == "perm":
            return _perm_cli(args, inv)
        elif cmd == "oob":
            return _oob_cli(args, inv)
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
            print("hw: list|add|retire|type|lock|watch|contact|ssh|agent|report|import|migrate-contact|console|notes|team|perm|oob|discover|probe")
        return 0
    except (HorosError, AgentError, agent_policy_mod.PolicyError, ValueError) as exc:  # R2-04 P1: policy/log inputs
        print(f"hw: {exc}", file=sys.stderr)
        return 1


def _team_cli(args) -> int:
    """R2-04 T1: the operator edits teams here (and on the page); no agent tool can."""
    store, cmd = teams_mod.Teams(), args.action
    if cmd == "list":
        print(json.dumps(store.load(), sort_keys=True))
    elif cmd == "add":
        store.add(args.name, args.board or [], args.kanban or [], args.agent or []); print(f"added team {args.name}")
    elif cmd == "set":
        store.update(args.name, hardware_boards=args.board, kanban_boards=args.kanban, profiles=args.agent)
        print(f"updated team {args.name}")
    elif cmd == "rm":
        store.remove(args.name); print(f"removed team {args.name}")
    else:
        print("hw team: list|add|set|rm", file=sys.stderr)
        return 2
    return 0


def _oob_cli(args, inv) -> int:
    """A machine's BMC and IP-KVM: what is recorded, and the operator's own use of them."""
    op = args.action
    if op is None:
        print("hw oob: show|set|rm|status|sensors|log|screen|power|boot", file=sys.stderr)
        return 2
    rec, (audit, who) = inv.get(args.machine), _operator()
    if op == "show":
        print(json.dumps(rec.get("oob") or {}, sort_keys=True))
    elif op in ("set", "rm"):
        entry = {k: getattr(args, k) for k in oob_mod.FIELDS} if op == "set" else None
        rec = inv.set_oob(args.machine, args.slot, entry)
        audit.write("oob_changed", machine=args.machine, slot=args.slot, entry=(rec.get("oob") or {}).get(args.slot), who=who)
        print("ok")
        if entry and args.url.startswith("http:"):
            print("hw: over http the token crosses the network unencrypted; turn on HTTPS on the device if you can", file=sys.stderr)
        if entry and rec["contact"] == "never":
            print(f"hw: contact is never, which covers this too; allow it with: hw contact {args.machine} on-request", file=sys.stderr)
    elif op == "screen":
        _via, image, _text = oob_tools.operate(rec, op, audit=audit, who=who)
        Path(args.out).write_bytes(image)
        print(f"saved {args.out} ({oob_tools.image_type(image)})")
    else:
        value = {"power": getattr(args, "what", None), "boot": getattr(args, "device", None)}.get(op)
        if op == "power" and value != "on" and not (args.yes or _says_y(args.ui, f"{value} {args.machine}? What runs on it ends.")):
            print("hw: not confirmed; nothing changed", file=sys.stderr)
            return 1
        print(json.dumps(oob_tools.operate(rec, op, value, audit=audit, who=who), sort_keys=True))
    return 0


def _perm_cli(args, inv) -> int:
    """The operator edits per-agent permissions here (and on the page); no agent tool can."""
    store, cmd = permissions_mod.Permissions(), args.action
    if cmd == "list":
        print(json.dumps({"agents": store.load(), "defaults": permissions_mod.DEFAULTS}, sort_keys=True))
        return 0
    if cmd not in ("set", "rm"):
        print("hw perm: list|set|rm", file=sys.stderr)
        return 2
    where = f"{args.agent} on {args.machine}" if args.machine else args.agent
    if cmd == "rm":
        store.remove(args.agent, args.machine)
        changes, said = {}, f"removed the permissions set for {where}"
    else:
        named = [*(args.allow or []), *(args.deny or []), *(args.clear or [])]
        if not named or len(named) != len(set(named)):
            raise HorosError("give each right once, with --allow, --deny or --clear")
        if args.machine:
            inv.get(args.machine)
        if args.agent not in [b["profile"] for b in bindings_mod.list_bindings(_state.get("hermes_root"))]:
            raise HorosError(f"unknown hermes profile {args.agent!r}")
        changes = {**dict.fromkeys(args.allow or [], True), **dict.fromkeys(args.deny or [], False),
                   **dict.fromkeys(args.clear or [])}
        store.change(args.agent, changes, args.machine)
        said = f"saved the permissions of {where}"
    audit, who = _operator()
    audit.write("permissions_changed", agent=args.agent, machine=args.machine, operation=cmd, changes=changes, who=who)
    print(said)
    return 0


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
    plan = credentials_mod.plan(rec, cred, actor, others=credentials_mod.also_on(inv, cred))
    print(f"issue {d['type']} certificate {args.machine}/{args.id}: principals {', '.join(d['principals'])}, "
          f"validity {d['validity']}, signer {d['signer']}")
    if not args.yes and not _says_y(args.ui, "Issue it?"):
        return 3
    try:
        rec, cred = _cred_of(inv, args.machine, args.id)
        res = cred_ca_mod.issue(rec, cred, actor, resolver=_cred_vault(), plan=plan,
                                inv=inv, audit=audit, certs_dir=data / "certs", host=args.host)
    except cred_ca_mod.Refused as exc:
        credentials_mod.audit_denied(audit, rec, cred, exc.reason, actor)
        print(f"hw cred: refused: {exc.reason}", file=sys.stderr)
        return 3
    print(f"issued {args.machine}/{args.id} serial={res['serial']} principals={','.join(res['principals'])} "
          f"not_after={res['not_after']}")
    return 0


def _cred_ca(args, inv) -> int:
    """Turn an ssh-cert credential's signing on or change it: names, paths and limits only, never a key."""
    rec, cred = _cred_of(inv, args.machine, args.id)
    if cred.get("kind") != "ssh-cert":
        raise HorosError(f"{args.id!r} is a {cred.get('kind')} credential; certificates need --kind ssh-cert")
    if cred.get("state") == "retired":
        raise HorosError(f"{args.id!r} is retired")
    new = {key: value for key, value in (
        ("signer", args.signer), ("pubkey", str(Path(args.pubkey).expanduser().absolute()) if args.pubkey else None), ("principals", args.principal), ("validity", args.validity),
        ("command", shlex.split(args.sign_with) if args.sign_with else None),
        ("public_key", cred_ca_mod.read_subject(args.ca_public_key, "the CA public key") if args.ca_public_key else None),
        ("host_certs", args.host_certs == "on"), ("host_principals", args.host_principal)) if value}
    if args.host_certs == "off":
        new["host_certs"] = False
    fields = {"rotation": {"auto": args.auto_renew == "on"}} if args.auto_renew else {}
    ca = cred_ca_mod.configured(rec, cred, new)
    if new or fields:
        inv.cred_edit(args.machine, args.id, fields, ca=new)
        cred = _cred_of(inv, args.machine, args.id)[1]
    auto = (cred.get("rotation") or {}).get("auto") is True
    d = cred_ca_mod.describe(rec, {**cred, "ca": ca})
    print(f"{args.machine}/{args.id}: signer {d['signer']}, principals {', '.join(d['principals'])}, validity {d['validity']}, "
          f"automatic renewal {'on' if auto else 'off'}")
    if new or fields:  # never the signer command: it may hold anything
        console_mod.Audit(data_dir() / "console-audit.jsonl").write(
            "cred_ca", machine=args.machine, cred=args.id, signer=d["signer"], principals=d["principals"], validity=d["validity"],
            auto=auto, actor=credentials_mod.actor_view(_cli_actor()))
    if auto and rec.get("level") in credentials_mod.GATED_LEVELS:
        print(f"note: {args.machine} is {rec['level']}: its certificates are never renewed by themselves")
    print(f"next: hw cred ca-check {args.machine} prints what to set up on the machine; Horos does not change it")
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
        print("\n".join(cred_ca_mod.ca_check(rec, cred, resolver=_cred_vault(),
                                              certs_dir=data_dir() / "certs", probe=_state.get("cred_ca_probe"))))
    return 0


def _cred_plan(args, inv) -> int:
    """Spec 6.1/12: print the plan (always allowed); ``rotate --dry-run`` prints the same and exits 3 when
    the 6.3 gates would refuse. The online form runs the agent's read-only preflight against the configured vault."""
    rec, cred = _cred_of(inv, args.machine, args.id)
    actor = _cli_actor()
    data = data_dir()
    audit = console_mod.Audit(data / "console-audit.jsonl")
    online = {} if getattr(args, "offline", False) else {
        "vault": _cred_vault(),
        "preflight": _state.get("cred_preflight") or credentials_mod.agent_preflight(_cred_remote_for())}
    p = credentials_mod.issue_plan(rec, cred, actor, audit=audit, plans_dir=data / "cred-plans",
                                   others=credentials_mod.also_on(inv, cred), **online)
    print(credentials_mod.render_plan(p))
    if args.action == "rotate" and not p["gates"]["allowed"]:
        credentials_mod.audit_denied(audit, rec, cred, p["gates"]["reason"], actor)
        return 3
    return 0


APPLY_EXIT = {"rotated": 0, "rolled_back": 4, "failed": 5}  # spec 12


def _cred_vault():
    """Spec 4: the vault the operator configured under plugins.entries.horos.settings.vault, as the page route
    reads it; tests inject ``cred_vault`` through ``_state``. No Hermes config -> not configured (fails closed)."""
    if _state.get("cred_vault") is not None:
        return _state["cred_vault"]
    try:
        settings = (_read_plugin_entries().get(PLUGIN_ID) or {}).get("settings") or {}  # holds flat vault.<key> settings
        settings = {**settings, "vault": host.setting("vault")}
    except Exception:  # noqa: BLE001 - unreadable settings: not configured
        settings = {}
    return cred_vault_mod.from_settings(settings)


def _cred_remote_for():
    """The agent pool's ``cred.*`` transport; tests inject ``cred_remote_for`` through ``_state``."""
    from . import cred_remote
    return _state.get("cred_remote_for") or (
        lambda m, user, plan_id, confirmed=None: cred_remote.for_machine(
            m, agent_tools._pool, user=user, plan_id=plan_id, confirmed=confirmed))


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
    if not args.yes and (args.ui.ask(f"type yes to {what} {machine}/{args.id}") or "").strip() != "yes":
        print("hw cred: not confirmed; nothing changed", file=sys.stderr)
        return 3
    return None


def _cred_apply(args, inv) -> int:
    """Spec 6.2/6.4/8.6/12: rotate prints the plan and applies it; resume/rollback act on the audit trail."""
    if not args.yes and not (args.ui is not None and args.ui.interactive):  # no one could answer a prompt
        print(f"hw cred: {args.action} needs --yes (or a terminal to type yes)", file=sys.stderr)
        return 2
    rec = inv.get(args.machine)
    cred = next((c for c in rec["credentials"] if c.get("id") == args.id), None)
    if cred is None:
        raise HorosError(f"unknown credential {args.id!r} on {args.machine!r}")
    actor = {"kind": "operator", "user_id": getpass.getuser(), "provider": "cli"}
    others = credentials_mod.also_on(inv, cred)
    env = _cred_env(inv)
    if args.action == "rotate":
        p = credentials_mod.issue_plan(rec, cred, actor, audit=env.audit, plans_dir=data_dir() / "cred-plans",
                                       others=others, ssh_cfg=env.verifier.cfg)
        print(credentials_mod.render_plan(p))
        if not p["gates"]["allowed"]:
            credentials_mod.audit_denied(env.audit, rec, cred, p["gates"]["reason"], actor)
            return 3
        typed = p["gates"]["confirm"] == "typed_id"
    else:
        gate = credentials_mod.gates(rec, {**cred, "state": "active"}, actor, others=others)
        typed = gate["confirm"] == "typed_id"
    code = _cred_confirm(args, typed, rec["machine"], args.action)
    if code is not None:
        return code
    try:
        if args.action == "rotate":
            rec, cred = _cred_of(inv, args.machine, args.id)
            res = credentials_mod.apply(rec, cred, actor, p, env, others=others, confirm_id=args.confirm_id,
                                        confirm="cli")
        else:
            res = credentials_mod.recover(rec, cred, actor, env, args.action, others=others,
                                          confirm_id=args.confirm_id, confirm="cli")
    except credentials_mod.ApplyRefused as exc:
        print(f"hw cred: refused {agent_mod.refusal_text(exc.reason)}", file=sys.stderr)
        return 3
    step = f" failed_step={res['failed_step']}" if res["failed_step"] else ""
    error = f" error={agent_mod.refusal_text(res['error'])}" if res["error"] or step else ""
    print(f"{res['outcome']} {res['machine']}/{res['cred']} state={res['state']} old={res['old_fp'] or '-'} "
          f"new={res['new_fp'] or '-'}{step}{error}")
    if res.get("vault_note"):
        print(f"note: {res['vault_note']}")
    return APPLY_EXIT[res["outcome"]]


def _cred_cli(args, inv) -> int:
    cmd = args.action
    needs = {"add": ("kind", "ref"), "adopt": ("kind",)}.get(cmd, ())  # the SDK has no required options
    if missing := [f"--{name}" for name in needs if getattr(args, name) is None]:
        print(f"hw cred {cmd}: the following arguments are required: {', '.join(missing)}", file=sys.stderr)
        return 2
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
        elif cmd == "ca":
            return _cred_ca(args, inv)
        elif cmd == "ca-check":
            return _cred_ca_check(args, inv)
        else:
            print("hw cred: list|due|add|adopt|edit|retire|mark-rotated|plan|rotate|resume|rollback|issue|ca|ca-check", file=sys.stderr)
            return 2
        return 0
    except (HorosError, AgentError, OSError) as exc:  # OSError: the cred_plan audit line could not be written
        print(f"hw cred: {exc}", file=sys.stderr)
        return 3 if "frozen" in str(exc) else 1  # spec 12: gate refusals exit 3
