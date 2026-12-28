"""Core, agent-facing half: the stdio MCP server run inside the container, and the plugin skill through Hermes."""
import hashlib
import json
import subprocess

from e2e.core_support import BOARD, INVENTORY, NEVER, REMOTE, RESTRICTED, SKILL_SCRIPT, ev
from e2e.lib import PLUGIN_DIR, PLUGIN_SRC, PYTHON

# every plugin tool, exactly: R1 inventory tools, R2-01 M4/M5 agent tools, R2-03 C8 credential reads
HW_TOOLS = ["hw_add", "hw_board", "hw_contact", "hw_cred_due", "hw_cred_list", "hw_cred_plan", "hw_exec", "hw_list", "hw_lock",
            "hw_ls", "hw_oob_boot", "hw_oob_keys", "hw_oob_log", "hw_oob_power", "hw_oob_screen", "hw_oob_sensors",
            "hw_oob_serial", "hw_oob_status", "hw_patch", "hw_proc_kill", "hw_proc_poll", "hw_proc_read", "hw_proc_start", "hw_pty_close",
            "hw_pty_open", "hw_pty_run", "hw_pty_screen", "hw_pty_send", "hw_read", "hw_report", "hw_retire",
            "hw_script", "hw_search", "hw_stats", "hw_type", "hw_watch", "hw_write"]


def mcp_session(k, *calls):
    """One `python3 -m horos.mcp_server --inventory <inventory>` process in the container; returns {id: result}."""
    msgs = [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}]
    msgs += [{"jsonrpc": "2.0", "id": 10 + i, "method": "tools/call", "params": {"name": n, "arguments": a}}
             for i, (n, a) in enumerate(calls)]
    r = subprocess.run(["docker", "exec", "-i", "-u", "hermes", "-e", "PYTHONPATH=" + PLUGIN_DIR.rsplit("/", 1)[0],
                        k.c.name, "python3", "-m", "horos.mcp_server", "--inventory", INVENTORY],
                       input="".join(json.dumps(m) + "\n" for m in msgs), capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, "mcp_server rc=%d %s" % (r.returncode, r.stderr[-300:])
    return {m["id"]: m.get("result", m.get("error")) for m in map(json.loads, r.stdout.splitlines())}


def mcp_server(k):
    before_bytes, before_list = k.root("sha256sum", INVENTORY), k.cli("list")
    out = mcp_session(k, ("hw_list", {}), ("hw_type", {"machine": RESTRICTED, "type": "dev"}),
                      ("hw_contact", {"machine": RESTRICTED, "contact": "watched"}),
                      ("hw_lock", {"machine": NEVER, "lock": "frozen"}),
                      ("hw_add", {"machine": "mcp-prod", "board": BOARD, "access": "none"}))
    assert out[1]["serverInfo"]["name"] == "horos" and out[1]["protocolVersion"] == "2025-06-18", out[1]
    names = sorted(t["name"] for t in out[2]["tools"])
    assert names == HW_TOOLS and len(names) == 37, names
    listed = out[10]
    assert listed["isError"] is False and any(m["machine"] == REMOTE for m in json.loads(listed["content"][0]["text"])["machines"]), listed
    refused = [out[i] for i in (11, 12, 13, 14)]
    for r in refused:
        assert r["isError"] is True and r["content"][0]["text"].startswith("refused:"), r
    assert k.root("sha256sum", INVENTORY) == before_bytes, "a refused write changed the inventory bytes"
    k.cli("add", "mcp-dev", BOARD, "none", "--type", "dev")
    k.cli("lock", "mcp-dev", "frozen")
    before_bytes = k.root("sha256sum", INVENTORY)
    operator_only = mcp_session(k, ("hw_lock", {"machine": "mcp-dev", "lock": "none"}),
                                ("hw_contact", {"machine": "mcp-dev", "contact": "watched"}),
                                ("hw_watch", {"machine": "mcp-dev", "state": "on"}),
                                ("hw_retire", {"machine": "mcp-dev"}))
    assert all(operator_only[i]["isError"] is True for i in (10, 11, 12, 13)), operator_only
    assert k.root("sha256sum", INVENTORY) == before_bytes, "a refused change at dev level changed the inventory bytes"
    k.cli("lock", "mcp-dev", "none")
    allowed = mcp_session(k, ("hw_lock", {"machine": "mcp-dev", "lock": "frozen"}))
    assert allowed[10]["isError"] is False and k.rows()["mcp-dev"]["lock"] == "frozen", allowed
    k.retire("mcp-dev")
    assert k.cli("list") == before_list, "the dev machine left a trace"
    return ev("initialize ok, tools/list =", len(names), "tools, hw_list ok; refused (isError, inventory sha256 unchanged):",
              [r["content"][0]["text"][:90] for r in refused[:2]], "| at dev level: freezing allowed; unfreeze, raise, watch and "
              "retire refused:", operator_only[10]["content"][0]["text"][:120])


def skill(k):
    rc, out, err = k.c.exec([PYTHON, "-c", SKILL_SCRIPT])
    line = next((ln for ln in reversed(out.splitlines()) if ln.startswith("RESULT")), None)
    assert line, "no result (rc=%d): %s" % (rc, (err or out)[-300:])
    info = json.loads(line[len("RESULT"):])
    assert info["ok"] and info["listed"] == ["horos"], info["raw"]
    assert info["path"] == PLUGIN_DIR + "/skills/horos/SKILL.md", info["path"]
    text = (PLUGIN_SRC / "skills" / "horos" / "SKILL.md").read_text()
    body = text.split("\n---\n", 1)[1].strip()
    assert body in info["content"], "skill_view content does not carry the repo's SKILL.md body"
    mounted = k.root("sha256sum", info["path"]).split()[0]
    assert mounted == hashlib.sha256(text.encode()).hexdigest(), "mounted SKILL.md differs from the repo file"
    return ev("skill_view('horos:horos') ok via plugin manager;", info["path"], "| body (%d chars) equals the repo's "
              "horos/skills/horos/SKILL.md; mounted file sha256 %s" % (len(body), mounted[:12]))


def steps(k):
    return [("mcp", "MCP server in the container: initialize, 37 tools, hw_list, restricted write refused, bytes unchanged", mcp_server),
            ("skill", "horos:horos loads through Hermes and is the repo's SKILL.md", skill)]
