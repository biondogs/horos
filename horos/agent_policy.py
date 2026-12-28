"""Agent policy (R2-01 6): presets, the policy hash and the client-side pre-check.

The pre-check mirrors agentd/src/policy.rs + paths.rs + exec.rs (group, then sudo, then paths) so the same call is
refused before it is sent. It is a guardrail, not the boundary: paths are checked lexically here, and the daemon
(which also resolves symlinks on the node) stays authoritative. So a path outside the allowed roots is sent on: it may
be another name for one inside them (a home that is a link), and the daemon refuses it when it is not.

The level is a ceiling above every policy: ``level_refusal`` says which tools a machine's level leaves to agents.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import PurePosixPath

from .store import LEVEL_DEFAULTS, level_of

GROUPS = ("stats", "fs_read", "fs_write", "exec", "script", "proc", "pty", "sudo")
_OBSERVE = ("stats", "fs_read")
_OPERATE = _OBSERVE + ("fs_write", "exec", "script", "proc")
PRESET_GROUPS = {"observe": _OBSERVE, "operate": _OPERATE, "full": _OPERATE + ("pty", "sudo")}
# 6: observe for production/untagged and staging, full for test/dev/prototype; restricted is observe
# with fs_read narrowed to nothing (stats only). Applied once, at install, from the record's level.
LEVEL_PRESET = {"restricted": "observe", "production": "observe", "staging": "observe",
                "test": "full", "dev": "full", "prototype": "full"}
# The one read/write split of the tools. Reads change neither the box nor the file: hw_list/hw_report read the inventory;
# hw_stats/hw_read/hw_ls/hw_search read the machine; hw_proc_poll/hw_proc_read/hw_pty_screen only observe daemon state; the
# hw_cred_* trio reads the inventory view and plans offline (spec 13). Everything else is a write, a bound terminal included.
READ_TOOLS = frozenset({"hw_list", "hw_report", "hw_stats", "hw_read", "hw_ls", "hw_search",
                        "hw_proc_poll", "hw_proc_read", "hw_pty_screen",
                        "hw_cred_list", "hw_cred_due", "hw_cred_plan",
                        "hw_oob_status", "hw_oob_sensors", "hw_oob_log", "hw_oob_screen"})
DEFAULT_DENY = ["~/.ssh", "~/.horos", "~/.gnupg"]
BUILTIN_DENY = "~/.horos"  # the daemon always denies it, whatever the file says
METHOD_GROUP = {
    **{m: "stats" for m in ("sys.ping", "sys.env_refresh", "sys.log_tail", "stats.current", "stats.since",
                            "stats.subscribe")},
    "exec.run": "exec", "exec.script": "script",
    **{f"fs.{m}": "fs_read" for m in ("read", "stat", "list", "search")},
    **{f"fs.{m}": "fs_write" for m in ("write", "patch", "mkdir", "move", "remove")},
    **{f"proc.{m}": "proc" for m in ("spawn", "poll", "read", "kill", "list")},
    **{f"pty.{m}": "pty" for m in ("open", "run", "write", "read", "snapshot", "resize", "close", "list")},
}
OPERATOR_CALLERS = ("operator", "gateway")
LIMIT_FIELDS = ("exec_timeout_s", "max_output_bytes", "max_procs", "max_pty_sessions", "pty_idle_timeout_s")
POLICY_FIELDS = ("preset", "groups", "paths", "limits", "tools", "profiles")


class PolicyError(ValueError):
    """An operator-saved policy is not of the shape section 6 defines."""


class PolicyDenied(Exception):
    """The client-side pre-check refused a call; ``rule`` is the daemon's rule name for the same refusal."""

    def __init__(self, rule):
        super().__init__(f"denied by policy rule {rule}")
        self.rule = rule


def preset_policy(level: str) -> dict:
    """The full policy a record at ``level`` is installed with (every field written; the daemon defaults to off)."""
    return _policy_for(LEVEL_PRESET[level], level == "restricted")


def preset_named(preset: str) -> dict:
    """The full policy for an explicit preset (the page's Reset to preset), independent of the record's level."""
    if preset not in PRESET_GROUPS:
        raise PolicyError("preset must be one of " + ", ".join(PRESET_GROUPS))
    return _policy_for(preset)


def _policy_for(preset: str, restricted: bool = False) -> dict:
    return {
        "preset": preset,
        "groups": {g: g in PRESET_GROUPS[preset] for g in GROUPS},
        "paths": {"read": [] if restricted else ["/"], "write": ["~", "/tmp", "/var/tmp"],
                  "deny": list(DEFAULT_DENY)},
        "limits": {"exec_timeout_s": 600, "max_output_bytes": 1048576, "max_procs": 8, "max_pty_sessions": 4,
                   "pty_idle_timeout_s": 14400},
        "tools": {},
        "profiles": {},
    }


def preset_for(rec: dict) -> dict:
    return preset_policy(level_of(rec))


def level_refusal(level: str, tool: str):
    """Why agents may not use ``tool`` on a machine of this level, or None. No installed policy widens it."""
    actions = LEVEL_DEFAULTS[level]["agent_actions"]
    if tool in READ_TOOLS or actions == "propose":
        return None
    return (f"{tool} is a write and level {level} has agent_actions={actions} "
            f"(agents may write only at levels with agent_actions=propose; ask the operator)")


def level_note(rec: dict) -> str:
    """What the operator is told when the installed policy allows more than the level leaves to agents, else ""."""
    groups = ((rec.get("agent") or {}).get("policy") or {}).get("groups") or {}
    level = level_of(rec)
    if LEVEL_DEFAULTS[level]["agent_actions"] != "observe" or not any(on for g, on in groups.items() if g not in _OBSERVE):
        return ""
    return f"level {level} limits agents to reading"


def policy_name(policy) -> str:
    """The installed policy in one word: its preset, "+edited" when the operator changed it, "-" without one."""
    if not policy:
        return "-"
    preset = policy.get("preset")
    known = [_policy_for(preset), _policy_for(preset, True)] if preset in PRESET_GROUPS else []
    return preset if policy in known else f"{preset}+edited"


def validate_policy(policy) -> dict:
    """The page's save path (9.3): every field present and of the right shape, or PolicyError. Returns it."""
    if not isinstance(policy, dict):
        raise PolicyError("policy must be a mapping")
    extra = sorted(set(policy) - set(POLICY_FIELDS))
    if extra:
        raise PolicyError(f"unknown policy fields: {', '.join(extra)}")
    if policy.get("preset") not in PRESET_GROUPS:
        raise PolicyError("preset must be one of " + ", ".join(PRESET_GROUPS))
    groups = policy.get("groups")
    if not isinstance(groups, dict) or set(groups) != set(GROUPS) or any(not isinstance(v, bool) for v in groups.values()):
        raise PolicyError("groups must give one boolean per group: " + ", ".join(GROUPS))
    paths = policy.get("paths")
    if (not isinstance(paths, dict) or set(paths) != {"read", "write", "deny"}
            or any(not isinstance(v, list) or any(not isinstance(x, str) for x in v) for v in paths.values())):
        raise PolicyError("paths.read, paths.write and paths.deny must each be a list of strings")
    limits = policy.get("limits")
    if (not isinstance(limits, dict) or set(limits) != set(LIMIT_FIELDS)
            or any(not isinstance(v, int) or isinstance(v, bool) or v <= 0 for v in limits.values())):
        raise PolicyError("limits must give positive integers for " + ", ".join(LIMIT_FIELDS))
    for key in ("tools", "profiles"):
        if not isinstance(policy.get(key), dict):
            raise PolicyError(f"{key} must be a mapping")
    return policy


def policy_sha256(policy: dict) -> str:
    """agentd/DECISIONS.md: sha256 of compact JSON with sorted keys (integers, never floats)."""
    text = json.dumps(policy, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode()).hexdigest()


def _group_on(policy, group, profile):
    narrowed = ((policy.get("profiles") or {}).get(profile) or {}).get("groups", {}).get(group)
    if not (policy.get("groups") or {}).get(group) or narrowed is False:
        raise PolicyDenied(f"groups.{group}")


def _lexical(path: str) -> str:
    parts = []
    for part in path.split("/"):
        if part == "..":
            if parts:
                parts.pop()
        elif part not in ("", "."):
            parts.append(part)
    return "/" + "/".join(parts)


def _expand(raw, home):
    if raw == "~" or (isinstance(raw, str) and raw.startswith("~/")):
        return _lexical(f"{home}/{raw[2:]}")
    return _lexical(raw) if isinstance(raw, str) and raw.startswith("/") else None


def _under(path, root):
    return root == "/" or path == root or path.startswith(root + "/")


def _check_path(paths, raw, access, home):
    expanded = _expand(raw, home)
    if expanded is None:
        return  # relative: the daemon answers invalid_params; nothing to deny here
    for rule in [*(paths.get("deny", DEFAULT_DENY)), BUILTIN_DENY]:
        root = _expand(rule, home)
        if root is not None and _under(expanded, root):
            raise PolicyDenied(f"paths.deny:{rule}")
    if not paths.get(access):
        raise PolicyDenied(f"paths.{access}")


def _fs_paths(method, params):
    if method == "fs.move":
        return [(params.get("from"), "write"), (params.get("to"), "write")]
    access = ("read", "write") if method == "fs.patch" else (("write",) if METHOD_GROUP[method] == "fs_write" else ("read",))
    return [(params.get("path"), a) for a in access]


def needed_groups(method: str, params=None) -> list:
    """The policy groups a call needs, in the order the daemon checks them."""
    params, group = params or {}, METHOD_GROUP.get(method)
    argv = {"exec.run": params.get("argv"), "exec.script": params.get("interpreter") or ["bash", "-l"]}.get(method)
    sudo = bool(argv) and PurePosixPath(argv[0]).name == "sudo"
    return ([group] if group else []) + (["sudo"] if sudo else [])


def check_policy(policy: dict, method: str, params=None, caller=None, home=None) -> None:
    """Raise PolicyDenied when the daemon would refuse ``method``; return None when it would not (6, 8.3)."""
    params, caller = params or {}, caller or {}
    kind, profile = caller.get("kind", "agent"), caller.get("profile", "")
    if method == "sys.hello":
        return
    group = METHOD_GROUP.get(method)
    for needed in needed_groups(method, params):
        _group_on(policy, needed, profile)
    if method in ("sys.set_policy", "sys.log_tail") and kind not in OPERATOR_CALLERS:
        raise PolicyDenied(f"caller:{method}")
    if group in ("fs_read", "fs_write"):
        for raw, access in _fs_paths(method, params):
            _check_path(policy.get("paths") or {}, raw, access, home)
