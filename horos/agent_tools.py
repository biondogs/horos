"""Horos agent tools (R2-01 9.2): the hw_* tools an agent calls on a connected machine.

Every tool takes ``machine`` first and refuses (no contact) unless effective agent access holds (5.2: valid record,
contact connected, live agent state, not frozen, ssh access, literal alias) and the level allows the tool: a level that
only observes answers read tools, whatever policy is installed (agent_policy.level_refusal).
The call then goes through the gateway Pool (agent.Pool); the client policy pre-check (agent_policy) runs inside
Session.call, so a denial surfaces the rule that refused it. Results are structured JSON, never raw ssh output;
handlers follow the plugin rule: (args, **kwargs) -> JSON string, never raise. proc/pty tools are M5.
"""

from __future__ import annotations

import base64
import json
import logging
import re
import threading

from . import agent, job_watch
from . import teams
from .agent import AgentError, AgentRefused, RpcFailure
from .agent_policy import level_refusal
from .console import Audit
from .store import HorosError, Inventory, data_dir

log = logging.getLogger("horos.agent")

_state = {"inventory": None, "env": None, "pools": {}, "binding": None, "watch": None}
_pool_lock = threading.Lock()
HANDLE_RE = re.compile(r"exec-[0-9a-f]{1,64}")
BACKGROUND_AFTER_S = 20  # hw_exec/hw_script stop waiting here; Hermes itself gives a tool call up after 420 s
# R2-04 P1: what a profile whose terminal is bound to a machine may still call (monitoring, no action on a machine)
BOUND_ALLOWED = frozenset({"hw_stats"})


def configure(inventory=None, env=None, binding=None):
    """Wire the inventory, the bridge env and the calling profile's terminal binding (``binding()`` -> machine or "").
    No arguments resets the binding (unbound) and forgets the watched jobs; a plugin reload keeps them."""
    if inventory is not None:
        _state["inventory"] = inventory
    if env is not None:
        _state["env"] = env
    _state["binding"] = binding
    if inventory is None and env is None and binding is None:
        _state["watch"] = None
    elif _state["watch"] is None:
        _state["watch"] = job_watch.JobWatch(_job, job_watch.POLL_S)
    with _pool_lock:
        old, _state["pools"] = _state["pools"], {}
    for pool in old.values():
        pool.close()


def _inventory() -> Inventory:
    inv = _state["inventory"]
    return inv() if callable(inv) else (inv or Inventory())


def _bridge_env() -> agent.BridgeEnv:
    env = _state["env"]
    if env is not None:
        return env() if callable(env) else env
    from .agent_lifecycle import make_env  # lazy: the tool path must not pay the lifecycle import at load
    import getpass

    lc = make_env({"user_id": getpass.getuser(), "provider": "tool"})
    return agent.BridgeEnv(lc.cfg, lc.aliases)


def _pool(inventory: Inventory | None = None) -> agent.Pool:
    """A retained session re-reads its record in the inventory it started in."""
    inv = inventory or _inventory()
    key = data_dir(), inv.path
    with _pool_lock:
        pools = _state["pools"]
        if key not in pools:
            pools[key] = agent.Pool(_bridge_env, inv.get)
        return pools[key]


def _caller(kwargs, tool):
    """13.1: the caller label carries the Hermes tool context (profile, session, tool)."""
    return agent.caller_from_kwargs(kwargs, tool)


def _in_scope(args):
    """The record of the machine a call names, once the caller's team and the machine's level let an agent near it."""
    machine = args.get("machine")
    if not machine or not isinstance(machine, str):
        raise HorosError("machine is required")
    rec = _inventory().get(machine)
    caller = teams.identity()  # R2-04 T1: the team check runs before access, and every refusal is audited
    why = teams.refusal(teams.scope(caller, teams.Teams().load()), rec)
    if why:
        Audit(data_dir() / "console-audit.jsonl").write(
            "team_refused", machine=machine, board=rec["board"], profile=caller.profile,
            kanban_board=caller.kanban_board)
        raise AgentRefused(why)
    if rec["agent_actions"] == "none":
        raise AgentRefused(f"level {rec['level']} allows no agent actions")
    return rec


def scoped(tool, args):
    """``_in_scope``, once the level leaves ``tool`` to agents; the machine's daemon is not needed."""
    rec = _in_scope(args)
    if why := level_refusal(rec["level"], tool):
        raise AgentRefused(why)
    return rec


def _entity(args):
    rec = _in_scope(args)
    why = agent.access_refusal(rec, _bridge_env().aliases)
    if why:
        raise AgentRefused(why)
    return rec


def _allowed(tool, args):
    """The record of the machine a call names, once its level leaves ``tool`` to agents. No bridge is open yet."""
    rec = _entity(args)
    why = level_refusal(rec["level"], tool)
    if why:
        raise AgentRefused(why)
    return rec


def _checked(tool, args):
    """The record of the machine a call names, once the caller may use ``tool`` on it."""
    bound = _state["binding"]() if _state["binding"] and tool not in BOUND_ALLOWED else ""
    if bound:  # R2-04 P1: a bound profile works on its machine through its terminal; hw_* is the unbound profiles' path
        raise AgentRefused(f"this profile's terminal is bound to {bound}: run commands there with your terminal tool "
                           f"(and the file tools), not {tool}")
    return _allowed(tool, args)


def _run(tool, args, kwargs, method, build):
    """One agent call: access check, pool session, method with params/streams built from the session."""
    session = _pool().session(_checked(tool, args))
    params, streams = build(session)
    reply = session.call(method, params, caller=_caller(kwargs, tool), streams=streams)
    return reply.result, reply.streams


def _job(machine, handle):
    """A job's state, asked for as the agent whose context this runs in. Over a bridge of its own, which can be
    ended when the machine does not answer."""
    if (_inventory().get(machine).get("agent") or {}).get("state") == "installing":
        raise AgentError("the daemon is being upgraded")  # the next answer tells whether the job outlived it
    rec, who = _checked("hw_proc_poll", {"machine": machine}), _caller({}, "hw_proc_poll")
    with _pool().open(rec, "tool") as session:
        return session.ask("proc.poll", {"handle": handle}, caller=who).result


def _as_typed(argv, result) -> dict:
    """No shell reads an argv, so a "~" is a folder of that name: "rm -f ~/x" removes nothing and still exits 0."""
    odd = [a for a in argv or () if isinstance(a, str) and (a == "~" or a.startswith("~/"))]
    if not odd:
        return result
    said = (f"{', '.join(odd[:3])}: no shell ran, so ~ was not turned into the home folder and the command got it as typed. Use "
            "the full path, or hw_script.")
    return {**result, "note": f"{result['note']} {said}" if result.get("note") else said}


def _run_command(tool, args, kwargs, method, build):
    """exec.*: the result, or a handle when the command outlasts BACKGROUND_AFTER_S (daemons from 0.3.0 on)."""
    def with_limit(session):
        params, streams = build(session)
        if "exec.background" in session.hello.get("caps", ()):
            params["background_after_s"] = BACKGROUND_AFTER_S
        return params, streams

    try:
        result, _ = _run(tool, args, kwargs, method, with_limit)
    except (agent.FrameError, OSError) as exc:
        raise AgentError(f"{exc}. The command was sent and may have run: check before you run it again") from exc
    if not result.get("running"):
        return result
    if not HANDLE_RE.fullmatch(str(result.get("handle"))):
        raise AgentError("the daemon answered with a handle of an unknown form")
    note = (f"Still running after {BACKGROUND_AFTER_S} s, so it goes on in the background, up to its time limit. Do not "
            "start it again. hw_proc_poll and hw_proc_read take this handle at any time, hw_proc_kill ends it.")
    if _state["watch"] and _state["watch"].watch(tool, args["machine"], result["handle"]):
        note += " One message comes to this session when it ends, if the operator lets Horos post here."
    return {**result, "note": note}


def _seen_ended(args):
    if _state["watch"]:
        _state["watch"].forget(args["machine"], args["handle"])


def _text_or_b64(data: bytes):
    try:
        return {"text": data.decode()}
    except UnicodeDecodeError:
        return {"base64": base64.b64encode(data).decode()}


def _bytes_arg(args, text_key, b64_key):
    if args.get(b64_key):
        return base64.b64decode(args[b64_key])
    if args.get(text_key) is not None:
        return args[text_key].encode()
    return None


def _tool(fn):
    """Handlers take (args, **kw) and return a JSON string; never raise."""

    def wrapper(args, **kwargs):
        try:
            return json.dumps(fn(args or {}, kwargs), sort_keys=True)
        except AgentRefused as exc:
            return json.dumps({"error": f"no agent access: {exc}"}, sort_keys=True)
        except RpcFailure as exc:
            out = {"error": str(exc), "code": exc.code}
            if isinstance(exc.data, dict) and "rule" in exc.data:
                out["rule"] = exc.data["rule"]
            return json.dumps(out, sort_keys=True)
        except (AgentError, HorosError) as exc:
            return json.dumps({"error": str(exc)}, sort_keys=True)
        except Exception as exc:  # noqa: BLE001
            log.debug("%s: %s failed", PLUGIN, fn.__name__, exc_info=True)
            return json.dumps({"error": f"failed: {exc}"}, sort_keys=True)

    wrapper.__name__ = fn.__name__
    return wrapper


PLUGIN = "horos"


@_tool
def hw_stats(args, kwargs):
    if args.get("since"):
        result, _ = _run("hw_stats", args, kwargs, "stats.since", lambda s: ({"ts": args["since"]}, None))
        return {"samples": result.get("samples", result)}
    result, _ = _run("hw_stats", args, kwargs, "stats.current", lambda s: ({}, None))
    return {"sample": result}


@_tool
def hw_exec(args, kwargs):
    argv = args.get("argv")
    if not isinstance(argv, list) or not argv:
        raise HorosError("argv is required: a non-empty list of strings")

    def build(_s):
        params = {"argv": argv}
        for key in ("cwd", "env", "stdin", "timeout_s"):
            if args.get(key) is not None:
                params[key] = args[key]
        return params, None

    return _as_typed(argv, _run_command("hw_exec", args, kwargs, "exec.run", build))


@_tool
def hw_script(args, kwargs):
    if args.get("body") is None and not args.get("body_b64"):
        raise HorosError("body is required (or body_b64 for non-UTF-8 scripts)")

    def build(session):
        params = {}
        streams = None
        if args.get("body_b64"):
            sid = session.new_stream()
            params["body_stream"] = sid
            streams = {sid: base64.b64decode(args["body_b64"])}
        else:
            params["body"] = args["body"]
        for key in ("interpreter", "args", "cwd", "env", "stdin", "timeout_s"):
            if args.get(key) is not None:
                params[key] = args[key]
        return params, streams

    return _run_command("hw_script", args, kwargs, "exec.script", build)


@_tool
def hw_read(args, kwargs):
    def build(_s):
        params = {"path": args["path"]}
        if args.get("offset") is not None:
            params["offset"] = args["offset"]
        if args.get("length") is not None:
            params["length"] = args["length"]
        return params, None

    result, streams = _run("hw_read", args, kwargs, "fs.read", build)
    out = {k: v for k, v in result.items() if k != "stream"}
    data = streams.get(result.get("stream"), b"")
    return {**out, **_text_or_b64(data)}


@_tool
def hw_write(args, kwargs):
    data = _bytes_arg(args, "content", "content_b64")
    if data is None:
        raise HorosError("content is required (or content_b64 for non-UTF-8 bytes)")

    def build(session):
        sid = session.new_stream()
        params = {"path": args["path"], "stream": sid}
        for key in ("mode", "create_dirs", "atomic", "if_sha256"):
            if args.get(key) is not None:
                params[key] = args[key]
        return params, {sid: data}

    result, _ = _run("hw_write", args, kwargs, "fs.write", build)
    return result


@_tool
def hw_patch(args, kwargs):
    edits = args.get("edits")
    if not isinstance(edits, list) or not edits:
        raise HorosError("edits is required: a non-empty list of {old, new, count?}")

    def build(_s):
        params = {"path": args["path"], "edits": edits}
        if args.get("if_sha256") is not None:
            params["if_sha256"] = args["if_sha256"]
        return params, None

    result, _ = _run("hw_patch", args, kwargs, "fs.patch", build)
    return result


@_tool
def hw_ls(args, kwargs):
    def build(_s):
        params = {"path": args["path"]}
        for key in ("depth", "glob"):
            if args.get(key) is not None:
                params[key] = args[key]
        return params, None

    result, _ = _run("hw_ls", args, kwargs, "fs.list", build)
    return {"entries": result.get("entries", result)}


@_tool
def hw_search(args, kwargs):
    def build(_s):
        params = {"path": args["path"], "regex": args["regex"]}
        for key in ("glob", "max_results"):
            if args.get(key) is not None:
                params[key] = args[key]
        return params, None

    result, _ = _run("hw_search", args, kwargs, "fs.search", build)
    return {"matches": result.get("matches", result)}


@_tool
def hw_proc_start(args, kwargs):
    argv, script = args.get("argv"), args.get("script")
    if not argv and not script:
        raise HorosError("argv or script is required")

    def build(_s):
        params = {"argv": argv} if argv else {"script": script}
        for key in ("cwd", "env", "name"):
            if args.get(key) is not None:
                params[key] = args[key]
        return params, None

    result, _ = _run("hw_proc_start", args, kwargs, "proc.spawn", build)
    return _as_typed(argv, result)


@_tool
def hw_proc_poll(args, kwargs):
    result, _ = _run("hw_proc_poll", args, kwargs, "proc.poll", lambda _s: ({"handle": args["handle"]}, None))
    if not result.get("running"):
        _seen_ended(args)
    return result


@_tool
def hw_proc_read(args, kwargs):
    def build(_s):
        params = {"handle": args["handle"]}
        for key in ("stream", "offset"):
            if args.get(key) is not None:
                params[key] = args[key]
        return params, None

    result, streams = _run("hw_proc_read", args, kwargs, "proc.read", build)
    out = {k: v for k, v in result.items() if k != "data"}
    return {**out, **_text_or_b64(streams.get(result.get("data"), b""))}


@_tool
def hw_proc_kill(args, kwargs):
    result, _ = _run("hw_proc_kill", args, kwargs, "proc.kill", lambda _s: ({"handle": args["handle"]}, None))
    if not result.get("running"):
        _seen_ended(args)
    return result


@_tool
def hw_pty_open(args, kwargs):
    def build(_s):
        params = {}
        for key in ("argv", "cols", "rows", "env", "name", "shell_integration"):
            if args.get(key) is not None:
                params[key] = args[key]
        return params, None

    result, _ = _run("hw_pty_open", args, kwargs, "pty.open", build)
    return result


@_tool
def hw_pty_run(args, kwargs):
    def build(_s):
        params = {"sid": args["sid"], "command": args["command"]}
        if args.get("timeout_s") is not None:
            params["timeout_s"] = args["timeout_s"]
        return params, None

    result, _ = _run("hw_pty_run", args, kwargs, "pty.run", build)
    return result


@_tool
def hw_pty_send(args, kwargs):
    if args.get("data") is None:
        raise HorosError("data is required")
    result, _ = _run("hw_pty_send", args, kwargs, "pty.write", lambda _s: ({"sid": args["sid"], "data": args["data"]}, None))
    return result


@_tool
def hw_pty_screen(args, kwargs):
    result, _ = _run("hw_pty_screen", args, kwargs, "pty.snapshot", lambda _s: ({"sid": args["sid"]}, None))
    return result


@_tool
def hw_pty_close(args, kwargs):
    result, _ = _run("hw_pty_close", args, kwargs, "pty.close", lambda _s: ({"sid": args["sid"]}, None))
    return result


HANDLERS = {"hw_stats": hw_stats, "hw_exec": hw_exec, "hw_script": hw_script, "hw_read": hw_read,
            "hw_write": hw_write, "hw_patch": hw_patch, "hw_ls": hw_ls, "hw_search": hw_search,
            "hw_proc_start": hw_proc_start, "hw_proc_poll": hw_proc_poll, "hw_proc_read": hw_proc_read,
            "hw_proc_kill": hw_proc_kill, "hw_pty_open": hw_pty_open, "hw_pty_run": hw_pty_run,
            "hw_pty_send": hw_pty_send, "hw_pty_screen": hw_pty_screen, "hw_pty_close": hw_pty_close}
