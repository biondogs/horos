"""SSH guard: Hermes' own terminal and code tools may not open ssh to an inventory machine (R2-04 G1).

Registered as a Hermes ``pre_tool_call`` hook. A ``terminal`` command or ``execute_code`` body that would run ssh, scp,
sftp, rsync, mosh, sshfs or ssh-copy-id against an inventory machine (its name, its console ssh alias or that alias's
resolved HostName), or that names it as a ``user@host:`` / ``ssh://`` remote, is refused with a message pointing at the
Horos path for that machine: ``hw_exec`` / ``hw_script`` when it is connected, the operator otherwise. Every refusal
is audited (command hash and length only, never the command). Best effort against a model, not a sandbox: an
obfuscated command can still slip past; the parser reads shell syntax, the code check is a word match.

Fails open: a guard error is logged and the call proceeds, so a broken inventory cannot take the terminal down.
"""

from __future__ import annotations

import hashlib
import logging
import os
import re
import shlex
import subprocess
from pathlib import Path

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
CODE_HINT = re.compile(r"\b(ssh|slogin|scp|sftp|rsync|sshfs|mosh|autossh|paramiko|asyncssh|fabric|pexpect|ssh2)\b")
SEPARATORS = set(";|&()<>$`")
SSH_URL = re.compile(r"^(?:ssh|sftp|scp)://(?:[^@/]+@)?(\[[^\]]+\]|[^:/]+)")
USER_REMOTE = re.compile(r"^[^@/:\s]+@(\[[^\]]+\]|[^:/\s]+):")
BARE_REMOTE = re.compile(r"^(\[[^\]]+\]|[A-Za-z0-9][A-Za-z0-9._-]*):(?!//)")
MAX_DEPTH = 4

_state = {"inventory": None, "enabled": lambda: True, "audit": None, "ssh_config": None, "resolve": None, "cache": None}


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


def _ssh_hosts(args):
    """ssh-style argv after the program: the destination (first positional) plus every -J / ProxyJump hop."""
    hosts, i = [], 0
    while i < len(args):
        a = args[i]
        if a == "--":
            if i + 1 < len(args):
                hosts.append(args[i + 1])
            break
        if a.startswith("-") and len(a) > 1 and not a.startswith("--"):
            flag = a[1:]
            for j, ch in enumerate(flag):
                if ch in SSH_VALUE_OPTS:
                    value = flag[j + 1:] or (args[i + 1] if i + 1 < len(args) else "")
                    if not flag[j + 1:]:
                        i += 1
                    if ch == "J":
                        hosts.extend(value.split(","))
                    elif ch == "o" and re.match(r"(?i)(proxyjump|hostname)\s*=?", value):
                        hosts.extend(re.split(r"\s*=\s*|\s+", value, maxsplit=1)[-1].split(","))
                    break
            i += 1
            continue
        if a.startswith("--"):
            i += 1
            continue
        m = SSH_URL.match(a)
        hosts.append(m.group(1) if m else a)
        break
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
    lexer = shlex.shlex(command, posix=True, punctuation_chars=";|&()<>")
    lexer.whitespace_split = True
    lexer.commenters = ""
    words = []
    for tok in lexer:
        stripped = tok.strip("`")
        if not stripped or set(stripped) <= SEPARATORS:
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


def command_hosts(command, depth=0):
    """Every host a shell command line would open an ssh-based connection to (raw tokens, not yet matched)."""
    out = []
    for words in _segments(command):
        words = _unwrap(words)
        if not words:
            continue
        prog, args = os.path.basename(words[0]), words[1:]
        if prog in SHELLS or prog == "eval":
            script = None
            if prog == "eval":
                script = " ".join(args)
            else:
                for k, a in enumerate(args):
                    if a.startswith("-") and not a.startswith("--") and "c" in a[1:] and k + 1 < len(args):
                        script = args[k + 1]
                        break
            if script and depth < MAX_DEPTH:
                out.extend(command_hosts(script, depth + 1))
            continue
        if prog in SSH_PROGS:
            out.extend(_ssh_hosts(args))
        elif prog in COPY_PROGS:
            for a in args:
                if a.startswith("-"):
                    for inner in re.findall(r"(?:^|\s)ssh\s.*", a) if prog == "rsync" else ():
                        out.extend(_ssh_hosts(shlex.split(inner)[1:]))
                    continue
                m = USER_REMOTE.match(a) or BARE_REMOTE.match(a) or SSH_URL.match(a)
                if m:
                    out.append(m.group(1))
        for a in args:  # git, curl and friends: an explicit ssh remote anywhere on the line
            m = SSH_URL.match(a) or USER_REMOTE.match(a)
            if m:
                out.append(m.group(1))
    return out


def _resolve_hostname(cfg, alias):
    try:
        r = subprocess.run(["ssh", "-G", "-F", str(cfg), "--", alias], capture_output=True, text=True, timeout=3,
                           stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return None
    for line in r.stdout.splitlines() if r.returncode == 0 else ():
        key, _, value = line.partition(" ")
        if key == "hostname" and value:
            return value.strip()
    return None


def _stamp(path):
    try:
        return os.stat(path).st_mtime_ns
    except OSError:
        return None


def targets():
    """{lowercase token: record} for every inventory machine: its name, console ssh alias and the alias's HostName."""
    inv = _state["inventory"]() if callable(_state["inventory"]) else _state["inventory"]
    cfg = _state["ssh_config"]() if callable(_state["ssh_config"]) else _state["ssh_config"]
    key = (str(inv.path), _stamp(inv.path), str(cfg), _stamp(cfg) if cfg else None)
    cache = _state["cache"]
    if cache and cache[0] == key:
        return cache[1]
    resolve = _state["resolve"] or _resolve_hostname
    out = {}
    for rec in inv.list():
        names = {rec["machine"]}
        alias = (rec.get("console") or {}).get("ssh_alias")
        if alias:
            names.add(alias)
            hostname = resolve(cfg, alias) if cfg and Path(cfg).exists() else None
            if hostname:
                names.add(hostname)
        for n in names:
            out.setdefault(n.lower(), rec)
    _state["cache"] = (key, out)
    return out


def _word_hits(text, table):
    hits = []
    for token, rec in table.items():
        if re.search(r"(?<![\w.-])" + re.escape(token) + r"(?![\w-])", text, re.I):
            hits.append(rec)
    return hits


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
    found = {}
    for h in hosts:
        rec = table.get(_host(h))
        if rec is not None:
            found[rec["machine"]] = rec
    return list(found.values())


def message(tool_name, recs):
    parts = []
    for rec in recs:
        m = rec["machine"]
        live = rec.get("contact") == CONNECTED and (rec.get("agent") or {}).get("state") in AGENT_LIVE
        if live:
            parts.append(f"{m} is connected: run it with hw_exec (machine={m!r}, argv list) or hw_script (machine={m!r}, "
                         "the script as body), and use hw_read/hw_write/hw_patch for files")
        else:
            parts.append(f"{m} is not connected (contact {rec.get('contact')!r}): ask the operator to connect it in "
                         "Horos or to use its Console")
    return (f"Horos refused this {tool_name} call: it would open ssh to a machine in the Horos inventory. "
            "Horos holds these machines' access; do not ssh, scp or rsync to them yourself, and do not retry another "
            "way. " + "; ".join(parts) + ".")


def pre_tool_call(tool_name=None, args=None, session_id="", task_id="", tool_call_id="", **_kw):
    """Hermes pre_tool_call hook: {"action": "block", "message"} or None."""
    key = TOOLS.get(tool_name)
    if key is None or not isinstance(args, dict) or not isinstance(args.get(key), str):
        return None
    try:
        if not _state["enabled"]():
            return None
        recs = matches(tool_name, args[key])
    except Exception:  # noqa: BLE001 - fail open: a broken inventory must not take the terminal down
        log.warning("ssh guard could not check a %s call", tool_name, exc_info=True)
        return None
    if not recs:
        return None
    text = args[key].encode("utf-8", "replace")
    audit = _state["audit"]() if callable(_state["audit"]) else _state["audit"]
    if audit is not None:
        try:
            audit.write("ssh_guard_refused", tool=tool_name, machines=sorted(r["machine"] for r in recs),
                        session_id=session_id, task_id=task_id, tool_call_id=tool_call_id,
                        command_sha256=hashlib.sha256(text).hexdigest(), command_len=len(text))
        except OSError:
            log.warning("ssh guard could not write its audit line", exc_info=True)
    return {"action": "block", "message": message(tool_name, recs)}
