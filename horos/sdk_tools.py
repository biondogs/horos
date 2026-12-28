"""The 37 hw_* tools as Hermes sees them: names, descriptions and inputs, declared once with hermes_sdk.

``group`` is included by the plugin; ``SCHEMAS`` is what the MCP server lists, read back from the same declarations. The
work is done by the handlers in tools.py and agent_tools.py, which take the arguments as a dict and return JSON text.
"""

import json
from typing import Annotated, Any

from hermes_sdk import Plugin, ToolCall, ToolParams
from pydantic import BeforeValidator, ConfigDict, Field, WithJsonSchema, create_model

from .job_watch import current_session

_TYPES = {"string": str, "boolean": bool, "number": int | float, "array": list[Any], "object": dict[str, Any]}


def _spelled(kind):
    """Models often send a number, boolean or object as text ("5", "true", "{...}"): read it as the declared kind."""
    accepted = {"boolean": bool, "number": (int, float), "object": dict}.get(kind)

    def read(value):
        if accepted is None or not isinstance(value, str):
            return value
        try:
            parsed = json.loads(value.lower() if kind == "boolean" else value)
        except ValueError:
            return value
        return parsed if isinstance(parsed, accepted) and (kind == "boolean" or not isinstance(parsed, bool)) else value

    return BeforeValidator(read)


def _published(schema):
    """An input a handler does without is shown as not required, never as one that defaults to null."""
    for prop in schema["properties"].values():
        prop.pop("default", None)
        prop.pop("title", None)


class _Inputs(ToolParams):
    model_config = ConfigDict(json_schema_extra=_published)


def _required(kind, description):
    return Annotated[_TYPES[kind], _spelled(kind), WithJsonSchema({"type": kind})], Field(description=description)


def _optional(kind, description):
    return (Annotated[_TYPES[kind] | None, _spelled(kind), WithJsonSchema({"type": kind})],
            Field(default=None, description=description))


group = Plugin()


def _tool(name, description, /, **inputs):
    params = create_model(name, __base__=_Inputs, __doc__=description, **inputs)

    def run(call: ToolCall, args: params) -> str:
        from .tools import HANDLERS  # tools.py publishes SCHEMAS from here, so it cannot be imported at the top

        token = current_session.set(call.session)  # where the end of a long command is told
        try:
            # only what the caller sent: a handler tells an absent argument from a null one
            return HANDLERS[name](args.model_dump(exclude_unset=True), session_id=call.session_id, task_id=call.task_id)
        finally:
            current_session.reset(token)

    run.__name__, run.__doc__ = name, description
    group.tool(run, toolset="horos")


_MACHINE = _required("string", "Machine hostname")
_AGENT_MACHINE = _required("string", "Machine hostname (first argument of every agent tool)")
_HANDLE = _required("string", "Handle from hw_proc_start, or from hw_exec/hw_script when running=true")
_SID = _required("string", "Session id from hw_pty_open")

_tool("hw_list",
      "List inventory machines, optionally filtered. Reads the inventory file only.",
      board=_optional("string", "Board"), type=_optional("string", "Type"),
      watched=_optional("boolean", "Watched flag"), contact=_optional("string", "never|on-request|watched|connected"))
_tool("hw_add",
      "Add a machine at contact never, without a type. A type you give is stored as a proposal for the operator to confirm. "
      "File only; the machine is not contacted.",
      machine=_MACHINE, board=_required("string", "Board"), access=_required("string", "ssh|tailscale|none"),
      type=_optional("string", "Proposed type: restricted|production|staging|test|dev|prototype"),
      contact=_optional("string", "never; anything higher is operator-only and refused"),
      vault=_optional("array", "Vault refs (names only, never values)"))
_tool("hw_retire",
      "Operator-only, always refused for agents: removing a machine from the inventory. The refusal names the command to ask "
      "the operator for.",
      machine=_MACHINE)
_tool("hw_type",
      "Operator-only, always refused for agents: setting a machine's type, which decides what agents may do on it. The "
      "refusal names the command to ask the operator for.",
      machine=_MACHINE, type=_required("string", "restricted|production|staging|test|dev|prototype"))
_tool("hw_board",
      "Operator-only, always refused for agents: moving a machine to another board, which decides the teams that reach it. "
      "The refusal names the command to ask the operator for.",
      machine=_MACHINE, board=_required("string", "Board name"))
_tool("hw_lock",
      "Freeze a machine: no command runs on it and its type, contact and board stay as they are. Only the operator unfreezes "
      "it; lock none on a frozen machine is refused.",
      machine=_MACHINE, lock=_required("string", "frozen (none is operator-only on a frozen machine)"))
_tool("hw_watch",
      "Turn watching off (contact never; an on-request machine stays on-request). Turning it on raises contact and is "
      "operator-only. Refused when frozen.",
      machine=_MACHINE, state=_required("string", "off (on is operator-only)"))
_tool("hw_contact",
      "Lower a machine's contact policy (never < on-request < watched). Raising it is operator-only, and so is leaving "
      "connected. Refused when frozen. Records policy; opens no connection.",
      machine=_MACHINE, contact=_required("string", "never|on-request|watched, not above what it is now"))
_tool("hw_report",
      "Render the hardware report from the inventory file.",
      format=_optional("string", "md|json"))

# Spec 9.2: descriptions steer agents. hw_script carries the script as body (never compose ssh or nested quotes);
# hw_patch is the edit tool; a PTY is only for interactive programs. Writes need a level with agent_actions=propose.
_WRITES = " Refused where the machine's level only lets agents read (hw_list: agent_actions=observe)."
_tool("hw_stats",
      "Read the machine's horos-agentd stats: the latest sample, or the samples since a timestamp (stats.current / "
      "stats.since). Read-only; no command runs.",
      machine=_AGENT_MACHINE, since=_optional("string", "ISO timestamp: return the ring-buffer samples since it"))
_tool("hw_exec",
      "Run one command on the machine through its agent daemon as an argv array (exec.run). Nothing is shell-parsed: "
      "pass the program and each argument as its own list item, quotes and $VARS included; ~ and * are not expanded, so "
      "give full paths or use hw_script. On a connected machine "
      "use the hw_* tools for every command; never run ssh/scp/rsync to it from your own terminal or compose ssh "
      "strings; for multi-line work use hw_script. A command still running after 20 s goes on in the background: the "
      "result then has running=true and a handle for hw_proc_poll, hw_proc_read and hw_proc_kill." + _WRITES,
      machine=_AGENT_MACHINE, argv=_required("array", "Program and arguments, each a separate item"),
      cwd=_optional("string", "Working directory"), env=_optional("object", "Extra environment variables"),
      stdin=_optional("string", "Text sent to the process on stdin"),
      timeout_s=_optional("number", "Kill the whole process group after this many seconds"))
_tool("hw_script",
      "Run a script on the machine (exec.script): pass the script as body, raw data — the daemon writes it to a 0600 "
      "file and runs interpreter + file + args. On a connected machine use the hw_* tools for every command; never "
      "run ssh/scp/rsync to it from your own terminal, compose ssh strings or nest quotes; single quotes, double "
      "quotes, $VARS, backslashes and heredocs pass through byte-identical. Default interpreter is bash -l. "
      "Non-UTF-8 bodies go as body_b64. A script still running after 20 s goes on in the background, as with hw_exec." + _WRITES,
      machine=_AGENT_MACHINE, body=_optional("string", "The script text"),
      body_b64=_optional("string", "Script bytes, base64 (non-UTF-8)"),
      interpreter=_optional("array", 'Interpreter argv, default ["bash", "-l"]'),
      args=_optional("array", "Arguments for the script"), cwd=_optional("string", "Working directory"),
      env=_optional("object", "Extra environment variables"), stdin=_optional("string", "Text sent on stdin"),
      timeout_s=_optional("number", "Kill after this many seconds"))
_tool("hw_read",
      "Read a file on the machine (fs.read): returns size/sha256/mode plus the bytes as text when UTF-8, else "
      "base64. offset/length slice the file.",
      machine=_AGENT_MACHINE, path=_required("string", "File path on the machine"),
      offset=_optional("number", "Byte offset, default 0"), length=_optional("number", "Max bytes to read"))
_tool("hw_write",
      "Write a file on the machine (fs.write): atomic by default; if_sha256 refuses when the file changed since you "
      "read it. Content is data, never shell." + _WRITES,
      machine=_AGENT_MACHINE, path=_required("string", "File path on the machine"),
      content=_optional("string", "Text to write"),
      content_b64=_optional("string", "Bytes to write, base64 (non-UTF-8)"),
      mode=_optional("number", "File mode, e.g. 493"),
      create_dirs=_optional("boolean", "Create missing parent directories"),
      atomic=_optional("boolean", "Write via rename, default true"),
      if_sha256=_optional("string", "Refuse unless the file's sha256 equals this"))
_tool("hw_patch",
      "Edit a file on the machine (fs.patch): each edit's old must match exactly count times (default 1). Prefer "
      "this over hw_write for changes; edits apply in order." + _WRITES,
      machine=_AGENT_MACHINE, path=_required("string", "File path on the machine"),
      edits=_required("array", "List of {old, new, count?}"),
      if_sha256=_optional("string", "Refuse unless the file's sha256 equals this"))
_tool("hw_ls",
      "List a directory on the machine (fs.list): entries with depth and optional glob filter.",
      machine=_AGENT_MACHINE, path=_required("string", "Directory path on the machine"),
      depth=_optional("number", "Recursion depth, default 1"), glob=_optional("string", "Glob filter for entries"))
_tool("hw_search",
      "Search files on the machine (fs.search): ripgrep-style regex, honours .gitignore, native on the node.",
      machine=_AGENT_MACHINE, path=_required("string", "Root directory to search"),
      regex=_required("string", "Search pattern"), glob=_optional("string", "File glob filter"),
      max_results=_optional("number", "Cap on matches, default 200"))
_tool("hw_proc_start",
      "Start a background process on the machine (proc.spawn): pass argv, or script {body, interpreter}. The job "
      "belongs to the daemon and survives disconnects; its output is spooled and read back with hw_proc_read. For "
      "one-shot commands prefer hw_exec; for interactive programs use a PTY (hw_pty_open)." + _WRITES,
      machine=_AGENT_MACHINE, argv=_optional("array", "Program and arguments, each a separate item"),
      script=_optional("object", "{body, interpreter?} to run as a script instead of argv"),
      cwd=_optional("string", "Working directory"), env=_optional("object", "Extra environment variables"),
      name=_optional("string", "Label for the job in proc.list"))
_tool("hw_proc_poll",
      "Poll a background job (proc.poll), started with hw_proc_start or handed over by hw_exec/hw_script: running "
      "state and exit code.",
      machine=_AGENT_MACHINE, handle=_HANDLE)
_tool("hw_proc_read",
      "Read spooled output of a background job (proc.read): text or bytes since offset on stdout or stderr. Output "
      "survives disconnects; pass the returned next_offset as offset to read the next chunk.",
      machine=_AGENT_MACHINE, handle=_HANDLE, stream=_optional("string", "'stdout' or 'stderr', default stdout"),
      offset=_optional("number", "Byte offset, default 0"))
_tool("hw_proc_kill",
      "Kill a background job (proc.kill), started with hw_proc_start or handed over by hw_exec/hw_script.",
      machine=_AGENT_MACHINE, handle=_HANDLE)
_tool("hw_pty_open",
      "Open a PTY session on the machine (pty.open), owned by the daemon and surviving disconnects. Use a PTY only "
      "for interactive programs (REPLs, TUIs, prompts); for ordinary commands use hw_exec or hw_script. Default is "
      "the login shell with shell integration." + _WRITES,
      machine=_AGENT_MACHINE, argv=_optional("array", "Program and arguments; default is the login shell"),
      cols=_optional("number", "Columns, default 200"), rows=_optional("number", "Rows, default 50"),
      env=_optional("object", "Extra environment variables"), name=_optional("string", "Label for pty.list"),
      shell_integration=_optional("boolean", "OSC 133 hooks so pty.run works, default true"))
_tool("hw_pty_run",
      "Run one command in a PTY session and wait for it (pty.run); needs shell integration. Returns output, exit "
      "code and done. For interactive programs use hw_pty_send and hw_pty_screen instead.",
      machine=_AGENT_MACHINE, sid=_SID, command=_required("string", "Command line for the session's shell"),
      timeout_s=_optional("number", "Give up after this many seconds"))
_tool("hw_pty_send",
      "Send raw input to a PTY session (pty.write): keystrokes or text, sent as data, never shell-parsed here.",
      machine=_AGENT_MACHINE, sid=_SID, data=_required("string", "Text to send to the terminal"))
_tool("hw_pty_screen",
      "Read the rendered screen of a PTY session (pty.snapshot): rows without ANSI, cursor, alt-screen flag, title "
      "and last command. Read-only; does not change the session.",
      machine=_AGENT_MACHINE, sid=_SID)
_tool("hw_pty_close",
      "Close a PTY session started with hw_pty_open (pty.close).",
      machine=_AGENT_MACHINE, sid=_SID)

# A machine's BMC (Redfish, IPMI) and IP-KVM: they answer while its own system does not.
_GRANT = " Needs the operator's {} grant for you (hw_oob_status: you_may), and is refused where the machine's level only lets agents read."
_tool("hw_oob_status",
      "Ask the machine's BMC (iDRAC, iLO, IPMI) and IP-KVM, which answer while its system is down or hung: power state, health, "
      "boot progress, what they can do (can) and what you may do (you_may). Start here when a machine does not answer.",
      machine=_MACHINE)
_tool("hw_oob_sensors", "Read temperatures, fans, power and voltages from the machine's BMC. Read-only.", machine=_MACHINE)
_tool("hw_oob_log", "Read the newest entries of the hardware event log in the machine's BMC. Read-only.", machine=_MACHINE)
_tool("hw_oob_screen",
      "Take a screenshot of the machine's display through its IP-KVM or iDRAC: BIOS, boot menu, kernel panic, login prompt. "
      "Returns the path of an image: open it with vision_analyze. Read-only.",
      machine=_MACHINE, region=_optional("array", "[x, y, width, height] in screenshot pixels, for more detail (JetKVM only)"))
_tool("hw_oob_power",
      "Switch the machine's power through its BMC or IP-KVM. Prefer a clean reboot from the system itself (hw_exec) while it "
      "still answers; reset, cycle and force_off cut it off and can lose data." + _GRANT.format("oob_power"),
      machine=_MACHINE, action=_required("string", "on|off (asks the system to shut down)|force_off|reset|cycle"))
_tool("hw_oob_boot",
      "Choose what the machine boots from the next time only, through its BMC. It does not restart it." + _GRANT.format("oob_power"),
      machine=_MACHINE, device=_required("string", "pxe|disk|cd|usb|bios (enter setup)|none (as usual)"))
_tool("hw_oob_keys",
      "Type on the machine's keyboard through its IP-KVM: text first, then keys one after another. Look with hw_oob_screen "
      "before and after. Whatever has the focus gets the input." + _GRANT.format("oob_console"),
      machine=_MACHINE, text=_optional("string", "Text to type, 2000 characters at most; \\n is Enter"),
      keys=_optional("array", 'Keys or combinations to press in turn, e.g. ["f2"], ["down", "enter"], ["ctrl+alt+delete"]'))
_tool("hw_oob_serial",
      "Use the machine's serial console through its BMC or JetKVM: boot messages, GRUB, a login prompt, as text. The first call "
      "opens it; it stays open between calls and closes after 10 idle minutes. Returns the output since your last call; open it "
      "before a reset to catch the whole boot." + _GRANT.format("oob_console"),
      machine=_MACHINE, input=_optional("string", "Text to send as it is; \\r is Enter. Omit to only read"),
      wait_s=_optional("number", "Longest wait for output, default 8, at most 60"),
      close=_optional("boolean", "Close the console"))

# Spec 13, C8: reads and an offline plan, never a value or an apply path.
_tool("hw_cred_list",
      "List credentials from the inventory: names, dates, statuses and fingerprints only, never a value. Read-only; "
      "contacts no machine and no vault.",
      machine=_optional("string", "Only this machine"), status=_optional("string", "Only this status"),
      kind=_optional("string", "Only this kind: ssh-key|ssh-cert|password|token"))
_tool("hw_cred_due",
      "List credentials that are due, overdue, expiring or expired, with days remaining. Names, dates and statuses "
      "only, never a value. Read-only.",
      machine=_optional("string", "Only this machine"),
      within=_optional("number", "Only credentials with at most this many days left"))
_tool("hw_cred_plan",
      "Offline rotation plan for one credential: steps, gates and revision. Changes nothing and is never bindable "
      "(an agent plan cannot bind; only an operator's plan can). Audited as cred_plan.",
      machine=_MACHINE, id=_required("string", "Credential id on that machine"))

SCHEMAS = {tool.name: tool.schema["parameters"] for tool in group.tools}
