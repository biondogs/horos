"""One process serving several profiles, as the Hermes gateway does it. profiles_probe.py isolated|shared"""
import hashlib
import json
import logging
import os
import sys
from pathlib import Path

import yaml

logging.disable(logging.CRITICAL)
from gateway.run import _profile_runtime_scope
from hermes_cli.plugins import get_plugin_manager
from hermes_cli.profiles import get_profile_dir
from tools.registry import registry

ROOT = Path(os.environ["HERMES_HOME"])
A, B = "rv-a", "rv-b"
failed = 0


def ok(name, cond, got=""):
    global failed
    failed += not cond
    print("PASS" if cond else "FAIL", name, "" if cond else str(got)[:500], flush=True)


def tool(profile, name, **args):
    home = ROOT if profile == "default" else get_profile_dir(profile)
    with _profile_runtime_scope(home):
        get_plugin_manager().discover_and_load()
        res = registry.dispatch(name, args)
    return json.loads(res) if isinstance(res, str) else res


def names(profile):
    res = tool(profile, "hw_list")
    return sorted(m["machine"] for m in res["machines"]) if "machines" in res else res


def share_with(profiles):
    path = ROOT / "config.yaml"
    cfg = yaml.safe_load(path.read_text())
    cfg["plugins"].setdefault("entries", {}).setdefault("horos", {}).setdefault("settings", {})["shared_with"] = profiles
    path.write_text(yaml.safe_dump(cfg))


inventory = ROOT / "plugin-data" / "horos" / "inventory.yaml"
before = hashlib.sha256(inventory.read_bytes()).hexdigest()
if sys.argv[1] == "isolated":
    ok("the default profile still has its machine", names("default") == ["old-box"], names("default"))
    ok("another profile does not see it", names(A) == [], tool(A, "hw_list"))
    tool(A, "hw_add", machine="a-box", board="lab", access="none")
    ok("a profile has machines of its own", names(A) == ["a-box"], names(A))
    ok("the next profile sees neither", names(B) == [], names(B))
    ok("the default profile's inventory file is unchanged", hashlib.sha256(inventory.read_bytes()).hexdigest() == before)
    print("MESSAGE", json.dumps(tool(B, "hw_stats", machine="old-box")))
else:
    share_with([B])
    ok("a profile the operator lists sees the shared machine", names(B) == ["old-box"], names(B))
    ok("a profile not listed keeps its own", names(A) == ["a-box"], names(A))
    share_with([])
    ok("taken off the list, it no longer sees it", names(B) == [], names(B))
print("RESULT", sys.argv[1], "failed", failed)
