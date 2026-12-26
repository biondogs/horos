"""Horos agent tools (R2-01 9.2): the hw_* tools an agent calls on a connected machine.

Every tool takes ``machine`` first and refuses (no contact) unless effective agent access holds (5.2: valid record,
contact connected, live agent state, not frozen, ssh access, literal alias) and the level allows agent actions.
The call then goes through the gateway Pool (agent.Pool); the client policy pre-check (agent_policy) runs inside
Session.call, so a denial surfaces the rule that refused it. Results are structured JSON, never raw ssh output;
handlers follow the plugin rule: (args, **kwargs) -> JSON string, never raise. proc/pty tools are M5.
"""

from __future__ import annotations

import base64
import dataclasses
import json
import logging
import re

from . import agent, job_watch
from . import teams
from .agent import AgentError, AgentRefused, RpcFailure
from .console import Audit
from .store import HorosError, Inventory, data_dir

log = logging.getLogger("horos.agent")

# Spec 9.2: descriptions steer agents. hw_script carries the script as body (never compose ssh or nested quotes);
# hw_patch is the edit tool; a PTY (M5) is only for interactive programs.
SCHEMAS = {}


def _obj(desc, props, required):
    return {"type": "object", "description": desc, "additionalProperties": False,
            "properties": {k: {"type": t, "description": d} for k, (t, d) in props.items()},
            "required": required}


_M = ("string", "Machine hostname (first argument of every agent tool)")
SCHEMAS["hw_stats"] = _obj(
    "Read the machine's horos-agentd stats: the latest sample, or the samples since a timestamp "
    "(stats.current / stats.since). Read-only; no command runs.",
    {"machine": _M, "since": ("string", "ISO timestamp: return the ring-buffer samples since it")}, ["machine"])
SCHEMAS["hw_exec"] = _obj(
    "Run one command on the machine through its agent daemon as an argv array (exec.run). Nothing is shell-parsed: "
    "pass the program and each argument as its own list item, quotes and $VARS included. On a connected machine "
    "use the hw_* tools for every command; never run ssh/scp/rsync to it from your own terminal or compose ssh "
    "strings; for multi-line work use hw_script. A command still running after 20 s goes on in the background: the "
    "result then has running=true and a handle for hw_proc_poll, hw_proc_read and hw_proc_kill.",
    {"machine": _M, "argv": ("array", "Program and arguments, each a separate item"),
     "cwd": ("string", "Working directory"), "env": ("object", "Extra environment variables"),
     "stdin": ("string", "Text sent to the process on stdin"),
     "timeout_s": ("number", "Kill the whole process group after this many seconds")},
    ["machine", "argv"])
SCHEMAS["hw_script"] = _obj(
    "Run a script on the machine (exec.script): pass the script as body, raw data — the daemon writes it to a "
    "0600 file and runs interpreter + file + args. On a connected machine use the hw_* tools for every command; "
    "never run ssh/scp/rsync to it from your own terminal, compose ssh strings or nest quotes; single quotes, double "
    "quotes, $VARS, backslashes and heredocs pass through byte-identical. Default interpreter is bash -l. "
    "Non-UTF-8 bodies go as body_b64. A script still running after 20 s goes on in the background, as with hw_exec.",
    {"machine": _M, "body": ("string", "The script text"), "body_b64": ("string", "Script bytes, base64 (non-UTF-8)"),
     "interpreter": ("array", 'Interpreter argv, default ["bash", "-l"]'), "args": ("array", "Arguments for the script"),
     "cwd": ("string", "Working directory"), "env": ("object", "Extra environment variables"),
     "stdin": ("string", "Text sent on stdin"), "timeout_s": ("number", "Kill after this many seconds")},
    ["machine"])
SCHEMAS["hw_read"] = _obj(
    "Read a file on the machine (fs.read): returns size/sha256/mode plus the bytes as text when UTF-8, else "
    "base64. offset/length slice the file.",
    {"machine": _M, "path": ("string", "File path on the machine"), "offset": ("number", "Byte offset, default 0"),
     "length": ("number", "Max bytes to read")}, ["machine", "path"])
SCHEMAS["hw_write"] = _obj(
    "Write a file on the machine (fs.write): atomic by default; if_sha256 refuses when the file changed since you "
    "read it. Content is data, never shell.",
    {"machine": _M, "path": ("string", "File path on the machine"), "content": ("string", "Text to write"),
     "content_b64": ("string", "Bytes to write, base64 (non-UTF-8)"), "mode": ("number", "File mode, e.g. 493"),
     "create_dirs": ("boolean", "Create missing parent directories"), "atomic": ("boolean", "Write via rename, default true"),
     "if_sha256": ("string", "Refuse unless the file's sha256 equals this")}, ["machine", "path"])
SCHEMAS["hw_patch"] = _obj(
    "Edit a file on the machine (fs.patch): each edit's old must match exactly count times (default 1). Prefer "
    "this over hw_write for changes; edits apply in order.",
    {"machine": _M, "path": ("string", "File path on the machine"),
     "edits": ("array", "List of {old, new, count?}"), "if_sha256": ("string", "Refuse unless the file's sha256 equals this")},
    ["machine", "path", "edits"])
SCHEMAS["hw_ls"] = _obj(
    "List a directory on the machine (fs.list): entries with depth and optional glob filter.",
    {"machine": _M, "path": ("string", "Directory path on the machine"), "depth": ("number", "Recursion depth, default 1"),
     "glob": ("string", "Glob filter for entries")}, ["machine", "path"])
SCHEMAS["hw_search"] = _obj(
    "Search files on the machine (fs.search): ripgrep-style regex, honours .gitignore, native on the node.",
    {"machine": _M, "path": ("string", "Root directory to search"), "regex": ("string", "Search pattern"),
     "glob": ("string", "File glob filter"), "max_results": ("number", "Cap on matches, default 200")},
    ["machine", "path", "regex"])

_H = ("string", "Handle from hw_proc_start, or from hw_exec/hw_script when running=true")
_SID = ("string", "Session id from hw_pty_open")
SCHEMAS["hw_proc_start"] = _obj(
    "Start a background process on the machine (proc.spawn): pass argv, or script {body, interpreter}. The job "
    "belongs to the daemon and survives disconnects; its output is spooled and read back with hw_proc_read. "
    "For one-shot commands prefer hw_exec; for interactive programs use a PTY (hw_pty_open).",
    {"machine": _M, "argv": ("array", "Program and arguments, each a separate item"),
     "script": ("object", "{body, interpreter?} to run as a script instead of argv"),
     "cwd": ("string", "Working directory"), "env": ("object", "Extra environment variables"),
     "name": ("string", "Label for the job in proc.list")}, ["machine"])
SCHEMAS["hw_proc_poll"] = _obj(
    "Poll a background job (proc.poll), started with hw_proc_start or handed over by hw_exec/hw_script: running state "
    "and exit code.",
    {"machine": _M, "handle": _H}, ["machine", "handle"])
SCHEMAS["hw_proc_read"] = _obj(
    "Read spooled output of a background job (proc.read): text or bytes since offset on stdout or stderr. "
    "Output survives disconnects; pass the returned next_offset as offset to read the next chunk.",
    {"machine": _M, "handle": _H, "stream": ("string", "'stdout' or 'stderr', default stdout"),
     "offset": ("number", "Byte offset, default 0")}, ["machine", "handle"])
SCHEMAS["hw_proc_kill"] = _obj(
    "Kill a background job (proc.kill), started with hw_proc_start or handed over by hw_exec/hw_script.",
    {"machine": _M, "handle": _H}, ["machine", "handle"])
SCHEMAS["hw_pty_open"] = _obj(
    "Open a PTY session on the machine (pty.open), owned by the daemon and surviving disconnects. Use a PTY only "
    "for interactive programs (REPLs, TUIs, prompts); for ordinary commands use hw_exec or hw_script. Default is "
    "the login shell with shell integration.",
    {"machine": _M, "argv": ("array", "Program and arguments; default is the login shell"),
     "cols": ("number", "Columns, default 200"), "rows": ("number", "Rows, default 50"),
     "env": ("object", "Extra environment variables"), "name": ("string", "Label for pty.list"),
     "shell_integration": ("boolean", "OSC 133 hooks so pty.run works, default true")}, ["machine"])
SCHEMAS["hw_pty_run"] = _obj(
    "Run one command in a PTY session and wait for it (pty.run); needs shell integration. Returns output, exit "
    "code and done. For interactive programs use hw_pty_send and hw_pty_screen instead.",
    {"machine": _M, "sid": _SID, "command": ("string", "Command line for the session's shell"),
     "timeout_s": ("number", "Give up after this many seconds")}, ["machine", "sid", "command"])
SCHEMAS["hw_pty_send"] = _obj(
    "Send raw input to a PTY session (pty.write): keystrokes or text, sent as data, never shell-parsed here.",
    {"machine": _M, "sid": _SID, "data": ("string", "Text to send to the terminal")}, ["machine", "sid", "data"])
SCHEMAS["hw_pty_screen"] = _obj(
    "Read the rendered screen of a PTY session (pty.snapshot): rows without ANSI, cursor, alt-screen flag, "
    "title and last command. Read-only; does not change the session.",
    {"machine": _M, "sid": _SID}, ["machine", "sid"])
SCHEMAS["hw_pty_close"] = _obj(
    "Close a PTY session started with hw_pty_open (pty.close).",
    {"machine": _M, "sid": _SID}, ["machine", "sid"])

_state = {"inventory": None, "env": None, "pool": None, "binding": None, "watch": None}
HANDLE_RE = re.compile(r"exec-[0-9a-f]{1,64}")
BACKGROUND_AFTER_S = 20  # hw_exec/hw_script stop waiting here; Hermes itself gives a tool call up after 420 s
# R2-04 P1: what a profile whose terminal is bound to a machine may still call (monitoring, no action on a machine)
BOUND_ALLOWED = frozenset({"hw_stats"})


def configure(inventory=None, env=None, binding=None, send=None):
    """Wire the inventory, the bridge env, the calling profile's terminal binding (``binding()`` -> machine or "") and
    ``send(text, session_key)``, which posts to a Hermes session (tests inject; register() installs the real ones).
    No arguments resets the binding (unbound) and the messages (none)."""
    if inventory is not None:
        _state["inventory"] = inventory
    if env is not None:
        _state["env"] = env
    _state["binding"] = binding
    _state["watch"] = job_watch.JobWatch(_job, send, job_watch.POLL_S) if send else None
    _state["pool"] = None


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


def _pool() -> agent.Pool:
    if _state["pool"] is None:
        _state["pool"] = agent.Pool(_bridge_env)  # re-read per session (9.1 monitor outlives ssh config edits)
    return _state["pool"]


def _caller(kwargs, tool):
    """13.1: the caller label carries the Hermes tool context (profile, session, tool)."""
    return agent.caller_from_kwargs(kwargs, tool)


def _entity(args):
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
    why = agent.access_refusal(rec, _bridge_env().aliases)
    if why:
        raise AgentRefused(why)
    return rec


def _checked(tool, args):
    """The record of the machine a call names, once the caller may use ``tool`` on it."""
    bound = _state["binding"]() if _state["binding"] and tool not in BOUND_ALLOWED else ""
    if bound:  # R2-04 P1: a bound profile works on its machine through its terminal; hw_* is the unbound profiles' path
        raise AgentRefused(f"this profile's terminal is bound to {bound}: run commands there with your terminal tool "
                           f"(and the file tools), not {tool}")
    return _entity(args)


def _run(tool, args, kwargs, method, build):
    """One agent call: access check, pool session, method with params/streams built from the session."""
    session = _pool().session(_checked(tool, args))
    params, streams = build(session)
    reply = session.call(method, params, caller=_caller(kwargs, tool), streams=streams)
    return reply.result, reply.streams


def _job(machine, handle):
    """A job's state, asked for as the agent whose context this runs in. Over a bridge of its own: the pool's is shared by
    every agent, and a machine that does not answer must keep none of them waiting."""
    if (_inventory().get(machine).get("agent") or {}).get("state") == "installing":
        raise AgentError("the daemon is being upgraded")  # the next answer tells whether the job outlived it
    rec, env, who = _checked("hw_proc_poll", {"machine": machine}), _bridge_env(), _caller({}, "hw_proc_poll")

    def ask(spawn):
        with agent.open_session(rec, dataclasses.replace(env, spawn=spawn)) as session:
            return session.call("proc.poll", {"handle": handle}, caller=who).result

    return agent.within(agent.ANSWER_S, env.spawn, ask)


def _run_command(tool, args, kwargs, method, build):
    """exec.*: the result, or a handle when the command outlasts BACKGROUND_AFTER_S (daemons from 0.3.0 on)."""
    def with_limit(session):
        params, streams = build(session)
        if "exec.background" in session.hello.get("caps", ()):
            params["background_after_s"] = BACKGROUND_AFTER_S
        return params, streams

    result, _ = _run(tool, args, kwargs, method, with_limit)
    if not result.get("running"):
        return result
    if not HANDLE_RE.fullmatch(str(result.get("handle"))):
        raise AgentError("the daemon answered with a handle of an unknown form")
    note = (f"Still running after {BACKGROUND_AFTER_S} s, so it goes on in the background, up to its time limit. Do not "
            "start it again. hw_proc_poll and hw_proc_read take this handle at any time, hw_proc_kill ends it.")
    if _state["watch"]:
        _state["watch"].watch(tool, args["machine"], result["handle"])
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

    return _run_command("hw_exec", args, kwargs, "exec.run", build)


@_tool
def hw_script(args, kwargs):
    if args.get("body") is None and not args.get("body_b64"):
        raise HorosError("body is required (or body_b64 for non-UTF-8 scripts)")

    def build(session):
        params = {}
        streams = None
        if args.get("body_b64"):
            sid = session.conn.new_stream()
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
        sid = session.conn.new_stream()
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
    return result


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