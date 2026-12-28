"""Horos MCP server (R2 item 4): the hw_* tools over stdio, with level-aware guardrails.

JSON-RPC 2.0, newline-delimited, MCP protocolVersion 2025-06-18. Tool schemas (read from the hermes_sdk declarations in
sdk_tools) and handlers are the plugin's own; this module adds only transport and the agent_actions gate. Run:
``python3 -m horos.mcp_server --inventory <path>``.
"""

from __future__ import annotations

import argparse
import json
import sys

from . import SCHEMAS, HANDLERS, _inv, _state, configure
from .agent_policy import READ_TOOLS, level_refusal
from .store import HorosError, level_of

PROTOCOL = "2025-06-18"


def _target_level(inv, name, args):
    """Level the write lands on: hw_add creates a record (untagged => production); others name a machine."""
    if name == "hw_add":
        return level_of({"type": args.get("type")})
    try:
        return inv.get(args.get("machine"))["level"]
    except HorosError:
        return None  # unknown machine: the handler reports it; nothing can be written


def guard(name, args, inv):
    """Refusal text for a write the machine's level does not allow, else None (spec R2 item 4)."""
    if name.startswith("hw_cred_"):  # spec 13: the trio above are the only cred tools; every other hw_cred_* is refused
        return None if name in READ_TOOLS else (
            f"refused: {name} is not a credential read; cred apply/issue/mark/reveal/rotate exist "
            "only on the page and the CLI")
    if name in READ_TOOLS:
        return None
    level = _target_level(inv, name, args)
    if level is None:
        return None
    why = level_refusal(level, name)
    return f"refused: {why}" if why else None


def call_tool(name, args):
    """Run one tools/call; returns (text, is_error). A refusal never reaches a handler."""
    if name not in HANDLERS:
        return f"unknown tool {name!r}", True
    refusal = guard(name, args, _inv())
    if refusal:
        return refusal, True
    text = HANDLERS[name](args)
    return text, "error" in json.loads(text)


def _tools():
    return [{"name": n, "description": s["description"], "inputSchema": s} for n, s in SCHEMAS.items()]


def handle(msg):
    """One JSON-RPC message -> response dict, or None for a notification."""
    mid, method, params = msg.get("id"), msg.get("method"), msg.get("params") or {}
    if mid is None:
        return None
    if method == "initialize":
        result = {"protocolVersion": PROTOCOL, "capabilities": {"tools": {}},
                  "serverInfo": {"name": "horos", "version": "1"}}
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": _tools()}
    elif method == "tools/call":
        text, is_error = call_tool(params.get("name"), params.get("arguments") or {})
        result = {"content": [{"type": "text", "text": text}], "isError": is_error}
    else:
        return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"method not found: {method}"}}
    return {"jsonrpc": "2.0", "id": mid, "result": result}


def serve(stdin=sys.stdin, stdout=sys.stdout):
    for line in stdin:
        if not line.strip():
            continue
        try:
            resp = handle(json.loads(line))
        except json.JSONDecodeError:
            resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}}
        if resp is not None:
            stdout.write(json.dumps(resp) + "\n")
            stdout.flush()


def main(argv=None):
    p = argparse.ArgumentParser(prog="horos.mcp_server")
    p.add_argument("--inventory", default="", help="inventory file (empty = plugin data dir default)")
    _state["cfg"] = configure(inventory_path=p.parse_args(argv).inventory)
    serve()


if __name__ == "__main__":
    main()
