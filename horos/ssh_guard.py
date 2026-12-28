"""SSH guard: Hermes' own terminal and code tools may not open ssh to an inventory machine (R2-04 G1).

``sdk_guard`` runs it before each tool call. A ``terminal`` command or ``execute_code`` body that would run ssh, scp,
sftp, rsync, mosh, sshfs or ssh-copy-id against an inventory machine (its name, its console ssh alias or that alias's
resolved HostName, or any other alias in the ssh config that leads to it, directly or as a jump host), or that names it
as a ``user@host:`` / ``ssh://`` remote, is refused with a message pointing at the Horos path for that machine:
``hw_exec`` / ``hw_script`` when it is connected, the operator otherwise. The command an ssh call runs remotely is
checked too. The operator may let agents ssh to a machine (its ``agent_ssh`` setting); a call passes only when every
machine it reaches is allowed. Every refusal and every call let through by that setting is audited (command hash and
length only, never the command).

It also refuses the operator CLI (``hermes hw ...``) for everything but reading: what the hw_* tools leave to the operator
an agent may not do through a shell either. That part does not depend on the ssh_guard setting or the inventory.

Best effort against a model, not a sandbox: an obfuscated command can still slip past; the parser reads shell syntax, the
code check is a word match.

Fails open: a guard error is logged and the call proceeds, so a broken inventory cannot take the terminal down.
"""

from __future__ import annotations

import hashlib
import logging
import os
import re
import shlex
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import urlsplit

from . import permissions, teams
from .agent_policy import GROUPS
from .console import ssh_config_aliases
from .health import _passwd_home
from .store import AGENT_LIVE, CONNECTED

log = logging.getLogger("horos.ssh_guard")

TOOLS = {"terminal": "command", "execute_code": "code"}  # Hermes tool -> the argument holding what it runs
SSH_PROGS = {"ssh", "slogin", "mosh", "autossh", "ssh-copy-id", "sftp"}  # first positional is the host
COPY_PROGS = {"scp", "rsync", "sshfs"}  # a [user@]host:path argument is the remote
SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "fish"}
WRAPPERS = {"sudo", "doas", "env", "command", "exec", "nohup", "time", "nice", "timeout", "stdbuf", "xargs", "watch",
            "sshpass", "builtin"}
WRAPPER_VALUE_OPTS = {"sudo": "ugpChDrtUT", "doas": "uC", "nice": "n", "timeout": "sk", "watch": "nd", "sshpass": "pfdP",
                      "env": "uSC", "xargs": "nPsdEIL", "stdbuf": "ioe"}
SSH_VALUE_OPTS = "BbcDEeFIiJLlmOoPpQRSWw"
COPY_VALUE_OPTS = {"scp": "cDFiJloPSX", "sshfs": "Fop", "rsync": "BefMT"}
# hermes hw subcommands that only read; ssh, notes and agent policy read only when nothing but the machine follows
HW_READS = {"list": None, "report": None, "bindings": None, "agent": {"status", "jobs", "log"},
            "cred": {"list", "due", "plan"}, "team": {"list"}}
# hermes and what follows it in the same call: up to a closing bracket, or a line end that is not inside a list
CODE_HERMES = re.compile(r"(?<![\w.-])hermes(?![\w./-])((?:[^\n;)\]|&]|(?<=[,\[])\n)*)")
CODE_HINT = re.compile(r"\b(ssh|slogin|scp|sftp|rsync|sshfs|mosh|autossh|paramiko|asyncssh|fabric|pexpect|ssh2)\b")
SEPARATORS = set(";|&()<>$`\n")
SHELL_WORDS = {"if", "then", "elif", "else", "while", "until", "do", "!", "{"}  # a command may follow these directly
SSH_URL = re.compile(r"^(?:ssh|sftp|scp)://(?:[^@/]+@)?(\[[^\]]+\]|[^:/]+)")
USER_REMOTE = re.compile(r"^[^@/:\s]+@(\[[^\]]+\]|[^:/\s]+):")
BARE_REMOTE = re.compile(r"^(\[[^\]]+\]|[A-Za-z0-9][A-Za-z0-9._-]*):(?!//)")
MAX_DEPTH = 4
RESOLVE_BUDGET_S = 5.0  # all ssh -G calls of one refresh together: Hermes blocks a tool call whose hook runs too long
RESOLVE_TIMEOUT_S = 3.0  # one ssh -G call
RESOLVE_WORKERS = 8

_state = {"inventory": None, "enabled": lambda: True, "audit": None, "ssh_config": None, "resolve": None, "cache": None}
_refresh = threading.Lock()  # concurrent tool calls share one refresh of the targets


def configure(inventory=None, enabled=None, audit=None, ssh_config=None, resolve=None):
    """Wire the guard: ``inventory`` -> Inventory, ``enabled`` -> bool, ``audit`` -> Audit, ``ssh_config`` -> Path."""
    for key, value in (("inventory", inventory), ("enabled", enabled), ("audit", audit), ("ssh_config", ssh_config),
                       ("resolve", resolve)):
        if value is not None:
            _state[key] = value
    _state["cache"] = None


def _host(token):
    token = token.strip().lower()
    if "@" in token:
        token = token.rsplit("@", 1)[1]
    if token.startswith("[") and "]" in token:
        return token[1:token.index("]")]
    return token.split(":", 1)[0] if token.count(":") == 1 else token


def _short_option(args, i, value_opts):
    """The getopt cluster at args[i]: (the letter that takes a value or "", that value, the next index)."""
    flag = args[i][1:]
    for j, ch in enumerate(flag):
        if ch in value_opts:
            return (ch, flag[j + 1:], i + 1) if flag[j + 1:] else (ch, " ".join(args[i + 1:i + 2]), i + 2)
    return "", "", i + 1


def _hop_hosts(opt, value, depth):
    """The hosts an option of ssh, scp or sshfs leads to: -J, or an -o naming a jump host, a HostName or a command to run."""
    if opt == "J":
        return value.split(",")
    m = re.match(r"(?is)\s*(proxyjump|hostname|proxycommand|remotecommand|ssh_command)(?:\s*=\s*|\s+)(.+)$", value) if opt == "o" else None
    if m is None:
        return []
    return m.group(2).split(",") if m.group(1).lower() in ("proxyjump", "hostname") else command_hosts(m.group(2), depth + 1)


def _ssh_hosts(args, depth, value_opts=SSH_VALUE_OPTS):
    """ssh-style argv after the program: the destination (first positional), every hop its options name, and the hosts
    the remote command reaches. ssh reads options after the destination too, and joins the command's words by spaces."""
    hosts, i, destination, remote = [], 0, False, []
    while i < len(args):
        a = args[i]
        if a == "--":
            if destination:
                remote = args[i + 1:]
                break
            hosts.extend(args[i + 1:i + 2])
            destination = True
            i += 2
        elif a.startswith("--"):
            if a.startswith("--ssh="):  # mosh: the ssh command it connects with
                hosts.extend(command_hosts(a[len("--ssh="):], depth + 1))
            i += 1
        elif a.startswith("-") and len(a) > 1:
            opt, value, i = _short_option(args, i, value_opts)
            hosts.extend(_hop_hosts(opt, value, depth))
        elif destination:
            remote = args[i:]
            break
        else:
            m = SSH_URL.match(a)
            hosts.append(m.group(1) if m else a)
            destination = True
            i += 1
    if remote:
        hosts.extend(command_hosts(" ".join(remote), depth + 1))
    return hosts


def _copy_hosts(prog, args, depth):
    """scp, rsync and sshfs: the [user@]host:path arguments, and the hops in their options or in rsync's remote shell."""
    hosts, i = [], 0
    while i < len(args):  # past a "--" too: it may be an option's value, and a file named like an option is rare
        a = args[i]
        if a.startswith("--"):
            name, eq, value = a.partition("=")
            i += 1
            if prog == "rsync" and name == "--rsh":
                hosts.extend(command_hosts(value if eq else " ".join(args[i:i + 1]), depth + 1))
        elif a.startswith("-") and len(a) > 1:
            opt, value, i = _short_option(args, i, COPY_VALUE_OPTS[prog])
            if prog != "rsync":
                hosts.extend(_hop_hosts(opt, value, depth))
            elif opt == "e":
                hosts.extend(command_hosts(value, depth + 1))
        else:
            i += 1
    for a in args:  # an option's value may look like a remote too
        m = None if a.startswith("-") else USER_REMOTE.match(a) or BARE_REMOTE.match(a) or SSH_URL.match(a)
        if m:
            hosts.append(m.group(1))
    return hosts


def _unwrap(words):
    """Strip env assignments and wrapper programs (sudo, env, timeout ...) down to the real program and its args."""
    i = 0
    while i < len(words):
        w = words[i]
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", w):
            i += 1
            continue
        name = os.path.basename(w)
        if name not in WRAPPERS:
            return words[i:]
        value_opts = WRAPPER_VALUE_OPTS.get(name, "")
        i += 1
        if name == "timeout" and i < len(words) and not words[i].startswith("-"):
            i += 1  # the duration
        while i < len(words) and words[i].startswith("-") and words[i] != "-":
            opt = words[i]
            i += 1
            if len(opt) == 2 and opt[1] in value_opts:
                i += 1
        if name == "timeout" and i < len(words) and re.match(r"^\d", words[i]):
            i += 1
    return []


def _segments(command):
    lexer = shlex.shlex(command.replace("\\\n", ""), posix=True, punctuation_chars=";|&()<>\n")
    lexer.whitespace_split = True
    lexer.whitespace = " \t\r"  # a newline ends a command
    lexer.commenters = ""
    words = []
    for tok in lexer:
        stripped = tok.strip("`")
        if tok and set(stripped) <= SEPARATORS:  # an empty tok is an empty argument
            if tok[0] in "<>" and words and re.fullmatch(r"\d", words[-1]):
                words.pop()  # the file descriptor of a redirection
            if words:
                yield words
            words = []
            continue
        if stripped.startswith("$("):
            if words:
                yield words
            words, stripped = [], stripped[2:]
        words.append(stripped)
    if words:
        yield words


def _programs(command, depth=0):
    """(program name, its arguments, depth) for all a shell command line runs, also behind wrappers, sh -c and eval."""
    for words in _segments(command) if depth <= MAX_DEPTH else ():
        words = _unwrap(words[next((i for i, w in enumerate(words) if w not in SHELL_WORDS), len(words)):])
        if not words:
            continue
        prog, args = os.path.basename(words[0]), words[1:]
        if prog in SHELLS or prog == "eval":
            inner = None
            if prog == "eval":
                inner = " ".join(args)
            else:
                for k, a in enumerate(args):
                    if a.startswith("-") and not a.startswith("--") and "c" in a[1:] and k + 1 < len(args):
                        inner = args[k + 1]
                        break
            if inner:
                yield from _programs(inner, depth + 1)
            continue
        yield prog, args, depth


def _operator_change(args):
    """Do these arguments of ``hermes`` run an hw subcommand that does more than read?"""
    i = 0
    while i < len(args) and args[i] != "hw":
        if not args[i].startswith("-") and (i == 0 or not args[i - 1].startswith("-")):
            return False  # another subcommand; a word right after a global flag may be the flag's value
        i += 1
    rest = args[i + 1:]
    words = [a for a in rest if not a.startswith("-")]
    if not words:
        return False  # the usage text
    if words[0] in ("ssh", "notes"):
        return len(rest) > 2
    if words[:2] == ["agent", "policy"]:
        return len(rest) > 3
    if words[0] not in HW_READS:
        return True
    actions = HW_READS[words[0]]
    return actions is not None and len(words) > 1 and words[1] not in actions


def operator_command(tool_name, text):
    """The first operator command that changes something in what a tool call runs, as one line; None without one."""
    if tool_name == "terminal":
        try:
            for prog, args, _depth in _programs(text):
                if prog == "hermes" and _operator_change(args):
                    return shlex.join([prog, *args])
            return None
        except ValueError:  # unbalanced quotes: the word match below
            pass
    for m in CODE_HERMES.finditer(text):
        args = re.findall(r"[^\s\"',\[\](){}]+", m.group(1))
        if _operator_change(args):
            return shlex.join(["hermes", *args])
    return None


def command_hosts(command, depth=0):
    """Every host a shell command line would open an ssh-based connection to (raw tokens, not yet matched)."""
    out = []
    for prog, args, at in _programs(command, depth):
        if prog in SSH_PROGS:
            out.extend(_ssh_hosts(args, at, SSH_VALUE_OPTS + ("M" if prog == "autossh" else "")))
        elif prog in COPY_PROGS:
            out.extend(_copy_hosts(prog, args, at))
        for a in args:  # git, curl and friends: an explicit ssh remote anywhere on the line
            m = SSH_URL.match(a) or USER_REMOTE.match(a)
            if m:
                out.append(m.group(1))
    return out


def _resolve_alias(cfg, alias, timeout):
    """(HostName, [jump hosts]) of an ssh config name, as ssh itself reads the config; (None, []) when it cannot tell."""
    try:
        r = subprocess.run(["ssh", "-G", "-F", str(cfg), "--", alias], capture_output=True, text=True, timeout=timeout,
                           stdin=subprocess.DEVNULL)
    except (OSError, ValueError, subprocess.SubprocessError):  # ValueError: a name no process can be given, or not text
        return None, []
    found = dict(line.split(" ", 1) for line in r.stdout.splitlines() if " " in line) if r.returncode == 0 else {}
    jumps = _hop_hosts("J", found.get("proxyjump", "none"), 0)
    try:
        jumps += _hop_hosts("o", "proxycommand " + found.get("proxycommand", "none"), 0)
    except ValueError:  # unbalanced quotes in the config's own command
        pass
    return found.get("hostname", "").strip() or None, [j for j in jumps if j.strip().lower() != "none"]


def _resolve_all(cfg, names):
    """{name: (HostName, [jump hosts])}, within RESOLVE_BUDGET_S; names it does not get to are left out."""
    resolve = _state["resolve"] or _resolve_alias
    deadline = time.monotonic() + RESOLVE_BUDGET_S

    def one(name):
        left = deadline - time.monotonic()
        return resolve(cfg, name, min(RESOLVE_TIMEOUT_S, left)) if left > 0 else None

    with ThreadPoolExecutor(RESOLVE_WORKERS) as pool:
        got = {name: res for name, res in zip(names, pool.map(one, names)) if res}
    if time.monotonic() >= deadline:
        log.warning("ssh guard: resolving the ssh config took over %s s; %d of %d names resolved", RESOLVE_BUDGET_S,
                    sum(1 for hostname, _jumps in got.values() if hostname), len(names))
    return got


def _stamp(path):
    try:
        return os.stat(path).st_mtime_ns
    except OSError:
        return None


def targets():
    """{lowercase token: [records]} for every name or address that leads to an inventory machine: its name, its console ssh
    alias, the HostName of either, every other ssh config alias with one of those addresses, and every alias that jumps
    through one of these."""
    inv = _state["inventory"]() if callable(_state["inventory"]) else _state["inventory"]
    cfg = _state["ssh_config"]() if callable(_state["ssh_config"]) else _state["ssh_config"]
    key = (str(inv.path), _stamp(inv.path), str(cfg), _stamp(cfg) if cfg else None)
    with _refresh:
        cache = _state["cache"]
        if cache and cache[0] == key:
            return cache[1]
        table, complete = _build_targets(inv, cfg)
        _state["cache"] = (key, table) if complete else None
        return table


def _controllers(rec):
    """[(record, names)] of the machine's BMC and IP-KVM: a login there is never an agent's, whatever agent ssh says."""
    out = []
    for entry in rec["oob"].values() if isinstance(rec.get("oob"), dict) else ():
        if not isinstance(entry, dict):
            continue
        try:
            address = urlsplit(str(entry.get("url"))).hostname
        except ValueError:
            address = None
        names = [n for n in (entry.get("serial_alias"), address) if n and isinstance(n, str)]
        out.append(({"machine": rec["machine"], "agent_ssh": "blocked", "lock": rec["lock"], "controller": entry.get("kind")}, names))
    return out


def _build_targets(inv, cfg):
    """(the targets table, False when the ssh config could not be resolved at all: tried again on the next call)."""
    out, complete = {}, True

    def add(token, recs):
        have = out.setdefault(token.lower(), [])
        new = [r for r in recs if not any(r is h for h in have)]
        have.extend(new)
        return bool(new)

    own = []  # (record, the names Horos itself knows it by)
    for rec in inv.list():
        console = rec.get("console")
        alias = console.get("ssh_alias") if isinstance(console, dict) else None
        own.append((rec, [rec["machine"], alias] if alias and isinstance(alias, str) else [rec["machine"]]))
        own += _controllers(rec)
    resolved = {}
    if own and cfg and Path(cfg).exists():
        aliases = ssh_config_aliases(Path(cfg).parent.parent, Path(_passwd_home()) / ".ssh")
        try:
            resolved = _resolve_all(cfg, list(dict.fromkeys([n for _, names in own for n in names] + sorted(aliases))))
        except RuntimeError:  # no thread to be had: the names Horos knows are still guarded
            log.warning("ssh guard could not resolve the ssh config", exc_info=True)
            complete = False
    for rec, names in own:
        for n in names:
            add(n, [rec])
            hostname = resolved.get(n, (None, []))[0]
            if hostname:
                add(hostname, [rec])
    addresses = {token: list(recs) for token, recs in out.items()}
    for name, (hostname, _jumps) in resolved.items():
        add(name, addresses.get((hostname or "").lower(), []))
    grew = True
    while grew:  # a jump host may itself jump
        grew = any([add(name, out.get(_host(hop), [])) for name, (_h, jumps) in resolved.items() for hop in jumps])
    return out, complete


def _word_hits(text, table):
    return _unique(r for token, recs in table.items() for r in recs
                   if re.search(r"(?<![\w.-])" + re.escape(token) + r"(?![\w-])", text, re.I))


def _unique(recs):
    return list({id(r): r for r in recs}.values())


def matches(tool_name, text):
    """The inventory records a tool call would reach over ssh; [] when it reaches none."""
    table = targets()
    if not table:
        return []
    if tool_name == "execute_code":
        return _word_hits(text, table) if CODE_HINT.search(text) else []
    try:
        hosts = command_hosts(text)
    except ValueError:  # unbalanced quotes: fall back to the word match the code check uses
        return _word_hits(text, table) if CODE_HINT.search(text) else []
    return _unique(r for h in hosts for r in table.get(_host(h), []))


def _blocked(recs):
    """The records of ``recs`` the calling agent may not ssh to. Anything unclear counts as blocked."""
    allowed = [r for r in recs if r["agent_ssh"] == "allowed" and r["lock"] != "frozen"]
    if allowed:
        try:
            caller = teams.identity()
            scope = teams.scope(caller, teams.Teams().load())
            # a login can do all of it, so an agent denied any of it has no login of its own
            allowed = [r for r in allowed if teams.refusal(scope, r) is None
                       and not permissions.missing(caller.profile, r["machine"], GROUPS)]
        except Exception:  # noqa: BLE001 - fail closed: without a team scope and permissions no machine is allowed
            log.warning("ssh guard could not read the caller's team scope and permissions", exc_info=True)
            allowed = []
    return [r for r in recs if not any(r is a for a in allowed)]


def message(tool_name, recs):
    parts = []
    for rec in recs:
        m = rec["machine"]
        agent = rec.get("agent")
        live = rec.get("contact") == CONNECTED and isinstance(agent, dict) and agent.get("state") in AGENT_LIVE
        if rec.get("controller"):
            parts.append(f"that is the BMC or IP-KVM of {m}, which you reach with the hw_oob_* tools only (machine={m!r}; "
                         "hw_oob_serial for its console)")
        elif live:
            parts.append(f"{m} is connected: run it with hw_exec (machine={m!r}, argv list) or hw_script (machine={m!r}, "
                         "the script as body), and use hw_read/hw_write/hw_patch for files")
        else:
            parts.append(f"{m} is not connected (contact {rec.get('contact')!r}): ask the operator to connect it in "
                         "Horos, to allow agent ssh for it, or to use its Console")
    return (f"Horos refused this {tool_name} call: it would open ssh to a machine in the Horos inventory. "
            "Horos holds these machines' access; do not ssh, scp or rsync to them yourself, and do not retry another "
            "way. " + "; ".join(parts) + ".")


def _audit(event, tool_name, text, ids, **fields):
    audit = _state["audit"]() if callable(_state["audit"]) else _state["audit"]
    if audit is None:
        return
    data = text.encode("utf-8", "replace")
    try:
        audit.write(event, tool=tool_name, **fields, **ids, command_sha256=hashlib.sha256(data).hexdigest(),
                    command_len=len(data))
    except OSError:
        log.warning("ssh guard could not write its audit line", exc_info=True)


def pre_tool_call(tool_name=None, args=None, session_id="", task_id="", tool_call_id="", **_kw):
    """The decision on one tool call: {"action": "block", "message"} or None."""
    key = TOOLS.get(tool_name)
    if key is None or not isinstance(args, dict) or not isinstance(args.get(key), str):
        return None
    text, ids = args[key], {"session_id": session_id, "task_id": task_id, "tool_call_id": tool_call_id}
    command = operator_command(tool_name, text)
    if command:
        _audit("operator_cli_refused", tool_name, text, ids)
        return {"action": "block", "message": (
            f"Horos refused this {tool_name} call: hermes hw is the operator's CLI, and agents may only read with it. "
            f"Do not retry another way. Ask the operator to run: {command}")}
    try:
        if not _state["enabled"]():
            return None
        recs = matches(tool_name, text)
    except Exception:  # noqa: BLE001 - fail open: a broken inventory must not take the terminal down
        log.warning("ssh guard could not check a %s call", tool_name, exc_info=True)
        return None
    if not recs:
        return None
    blocked = _blocked(recs)
    _audit("ssh_guard_refused" if blocked else "ssh_guard_allowed", tool_name, text, ids,
           machines=sorted(r["machine"] for r in blocked or recs))
    return {"action": "block", "message": message(tool_name, blocked)} if blocked else None
