"""Who may change and reach what, on real machines, inside the Hermes container: access.py BOX HOST OTHER_BOX OTHER_HOST

BOX and OTHER_BOX are connected dev machines, each with an ssh alias of its own name. Only hostname, a stats read and one
file under /tmp run on them. The caller puts the machines' original policies back afterwards.
"""
import json
import logging
import os
import subprocess
import sys
from pathlib import Path

import yaml

logging.disable(logging.CRITICAL)
from hermes_cli.plugins import get_plugin_manager
from tools.registry import registry

get_plugin_manager().discover_and_load()
box, host, other, other_host = sys.argv[1:5]
HOME = Path(os.environ["HERMES_HOME"])
SSH_CONFIG = Path(os.environ["HOME"]) / ".ssh" / "config"
PAPER, PROFILE, SECRET = "rv-paper", "rv-agent", "REVIEW_GATEWAY_SECRET"
failed = 0


def ok(name, cond, got=""):
    global failed
    failed += not cond
    print("PASS" if cond else "FAIL", name, "" if cond else str(got)[:400], flush=True)


def tool(name, **args):
    res = registry.dispatch(name, args)
    return json.loads(res) if isinstance(res, str) else res


def hw(*args, check=True):
    p = subprocess.run(["hermes", "hw", *args], capture_output=True, text=True, timeout=120)
    if check and p.returncode:
        raise SystemExit(f"FAIL setup: hw {' '.join(args)}: {(p.stderr or p.stdout)[-300:]}")
    return p


def rec(machine):
    return next((m for m in tool("hw_list")["machines"] if m["machine"] == machine), None)


def state():
    r = rec(PAPER)
    return r and (r["lock"], r["contact"], r["type"], r["board"])


def mcp(name, args):
    msgs = [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": name, "arguments": args}}]
    p = subprocess.run([sys.executable, "-m", "horos.mcp_server"], input="".join(json.dumps(m) + "\n" for m in msgs),
                       capture_output=True, text=True, timeout=60,
                       env={**os.environ, "PYTHONPATH": f"{HOME / 'plugins'}:{os.environ.get('PYTHONPATH', '')}"})
    replies = [json.loads(line) for line in p.stdout.splitlines()]
    return next((r["result"] for r in replies if r.get("id") == 2), {"isError": None, "stderr": p.stderr[-300:]})


WIDENING = [("hw_lock", {"lock": "none"}, "frozen"), ("hw_contact", {"contact": "watched"}, "none"),
            ("hw_contact", {"contact": "on-request"}, "none"), ("hw_watch", {"state": "on"}, "none"),
            ("hw_type", {"type": "prototype"}, "none"), ("hw_board", {"board": "shelf"}, "none"), ("hw_retire", {}, "none")]


def operator_only():
    hw("add", PAPER, "lab", "none", "--type", "dev")
    for name, args, lock in WIDENING:
        hw("lock", PAPER, lock)
        before = state()
        for way, res in (("Hermes", tool(name, machine=PAPER, **args)), ("MCP", mcp(name, {"machine": PAPER, **args}))):
            refused = "error" in res if way == "Hermes" else res.get("isError") is True
            ok(f"1 {name} {args} refused over {way}, record unchanged", refused and state() == before, (res, state()))
    ok("1 an agent may still freeze", tool("hw_lock", machine=PAPER, lock="frozen").get("lock") == "frozen", state())
    hw("lock", PAPER, "none")
    hw("contact", PAPER, "on-request")
    ok("1 the operator can unfreeze and raise contact", state()[:2] == ("none", "on-request"), state())
    ok("1 an agent may still lower contact", tool("hw_contact", machine=PAPER, contact="never").get("contact") == "never", state())
    hw("retire", PAPER)
    ok("1 the operator can retire", state() is None, state())


def ceiling():
    target = "/tmp/horos-ft-review"
    actions = [("hw_exec", {"argv": ["touch", target]}), ("hw_script", {"body": f"touch {target}"}),
               ("hw_write", {"path": target, "content": "x"}), ("hw_proc_start", {"argv": ["touch", target]}),
               ("hw_pty_open", {})]
    policy = json.dumps(rec(box)["agent"]["policy"], sort_keys=True)
    for level in ("staging", "production"):
        hw("type", box, level)
        kept = json.dumps(rec(box)["agent"]["policy"], sort_keys=True) == policy
        ok(f"2 {level}: the stored wider policy is still there", kept)
        for name, args in actions:
            res = tool(name, machine=box, **args)
            ok(f"2 {level}: {name} refused", "error" in res, res)
        ok(f"2 {level}: hw_stats answers", "sample" in tool("hw_stats", machine=box))
        res = tool("hw_read", machine=box, path="/etc/hostname")
        ok(f"2 {level}: hw_read answers", res.get("text", "").strip() == host, res)
    hw("type", box, "dev")
    res = tool("hw_exec", machine=box, argv=["ls", target])
    ok("2 nothing was written meanwhile, and dev runs commands again", res.get("exit_code") not in (0, None), res)


def hostname():
    res = tool("hw_exec", machine=box, argv=["hostname"])
    return res.get("stdout", "").strip() or res


def destination():
    ok("3 before: the machine itself answers", hostname() == host, hostname())
    hw("console", box, "--kind", "ssh", "--ssh-alias", other)
    ok("3 other alias: the next call goes to the other machine", hostname() == other_host, hostname())
    hw("console", box, "--kind", "ssh", "--ssh-alias", box)
    ok("3 alias back: the machine itself answers", hostname() == host, hostname())
    original = SSH_CONFIG.read_text()
    blocks = {b.split()[0]: b.split("\n", 1)[1] for b in original.split("Host ")[1:]}
    try:
        SSH_CONFIG.write_text(f"Host {box}\n{blocks[other]}Host {other}\n{blocks[other]}")
        ok("3 same alias, other address: the next call goes there", hostname() == other_host, hostname())
    finally:
        SSH_CONFIG.write_text(original)
    ok("3 address back: the machine itself answers", hostname() == host, hostname())


def binding():
    subprocess.run(["hermes", "profile", "create", PROFILE, "--clone", "--no-alias"], check=True, capture_output=True, timeout=120)
    real = subprocess.run(["sh", "-c", "command -v hermes"], capture_output=True, text=True, check=True).stdout.strip()
    shim = Path("/tmp/rv-shim")
    shim.mkdir(exist_ok=True)
    (shim / "hermes").write_text(f'#!/bin/sh\nenv >> /tmp/rv-shim/env\nexec {real} "$@"\n')
    (shim / "hermes").chmod(0o755)
    main, named = HOME / "config.yaml", HOME / "profiles" / PROFILE / "config.yaml"
    before, unbound = main.read_text(), named.read_text()
    res = hw("bind", PROFILE, box, check=False)
    ok("4 a profile that cannot see the machine is not bound", res.returncode != 0 and named.read_text() == unbound, res.stderr)
    cfg = yaml.safe_load(before)
    cfg["plugins"]["entries"]["horos"].setdefault("settings", {})["shared_with"] = [PROFILE]
    main.write_text(yaml.safe_dump(cfg))
    before = main.read_text()
    os.environ.update({SECRET: "leak-me", "HERMES_PROFILE": "default", "PATH": f"{shim}:{os.environ['PATH']}"})
    horos = next(m for n, m in sys.modules.items() if n.endswith("horos.bindings"))
    store = next(m for n, m in sys.modules.items() if n.endswith("horos.store"))
    console = next(m for n, m in sys.modules.items() if n.endswith("horos.console"))
    audit, who = console.Audit(store.data_dir() / "console-audit.jsonl"), {"user_id": "op", "provider": "test"}
    try:
        horos.bind(store.Inventory(), PROFILE, box, audit=audit, who=who)
        ok("4 the named profile is bound", box in named.read_text())
        ok("4 the other profile's config is unchanged", main.read_text() == before)
        seen = (shim / "env").read_text()
        ok("4 the child ran and saw no gateway secret or profile", "PATH=" in seen and SECRET not in seen
           and "HERMES_PROFILE=" not in seen, sorted({line.split("=")[0] for line in seen.splitlines()}))
        horos.unbind(PROFILE, audit=audit, who=who)
        ok("4 unbind takes it out again", box not in named.read_text())
    finally:
        subprocess.run(["rm", "-rf", str(shim)], check=True)


for part in (operator_only, ceiling, destination, binding):
    part()
print("RESULT review", box, "failed", failed)
