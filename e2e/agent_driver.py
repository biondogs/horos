"""Runs INSIDE the Hermes container (venv python): `agent_driver.py <scenario> <json args>`; prints one JSON line.

It drives the real plugin client (horos.agent over `ssh e2e-remote <bin> bridge`) and reports what it observed; the
host-side checks in checks_agent.py assert on it. Errors come back as {"err": {code, message, data}}, never as a crash.
"""
import base64
import hashlib
import json
import sys

sys.path.insert(0, "/opt/data/plugins")
from horos import agent, agent_policy  # noqa: E402

ALIAS = "e2e-remote"
TRICKY_ARGV = ["it's \"quoted\"", "$HOME ${PATH} $(id) `id`", "*", "line1\nline2", "", "-n", "--help", "back\\slash \\n", "h\u00e9llo \u2603"]
SCRIPT_RAW = (b'exec base64 -w0 "$0"\n# it\'s "q" $HOME `id` \\n \\\\ $(id)\ncat <<\'EOF\'\nEOF\n'
              + bytes([0xFF, 0xFE, 0x80, 0xC3, 0x28]) + b"\n")
SCRIPT_TEXT = "cat <<'EOF'\nit's \"q\" $HOME \\n \\\\ `id` $(id)\nEOF\nprintf '[%s]' \"$@\"\n"
SCRIPT_ARGS = ["a b", "$X", "'"]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def policies():
    return {"stale": agent_policy.preset_policy("production"), "granted": agent_policy.preset_policy("staging")}


def err(exc):
    code = getattr(exc, "code", type(exc).__name__)
    return {"err": {"code": code, "message": str(exc), "data": getattr(exc, "data", None)}}


def attempt(fn):
    try:
        value = fn()
        return {"ok": value.result if isinstance(value, agent.Reply) else value}
    except agent.AgentError as exc:
        return err(exc)


def open_conn(a):
    return agent.spawn_bridge(agent.bridge_argv(a["cfg"], ALIAS, a["bin"]))


def open_session(a):
    policy = policies()["granted"]
    conn = open_conn(a)
    return agent.Session(conn, policy, agent.handshake(conn, a["pin"], policy))


def handshake(a):
    granted = policies()["granted"]
    out = {"local_sha": agent_policy.policy_sha256(granted)}
    for label in ("first", "second"):
        conn = open_conn(a)
        out[label] = agent.handshake(conn, a["pin"], granted)
        conn.close()
    conn = open_conn(a)
    out["wrong_pin"] = attempt(lambda: agent.handshake(conn, "0" * 64, granted))
    conn.close()
    conn = open_conn(a)
    out["bad_protocol"] = attempt(lambda: conn.call("sys.hello", {"protocol": 2}, caller=agent.GATEWAY))
    conn.close()
    return out


def sysinfo(a):
    with open_session(a) as s:
        ping, env = s.call("sys.ping").result, s.call("sys.env_refresh").result
        return {"hello": s.hello, "ping": ping, "env_refresh": env}


def exec_run(a):
    with open_session(a) as s:
        r = s.call("exec.run", {"argv": ["printf", "%s\\0", *TRICKY_ARGV]}).result
        return {"sent": TRICKY_ARGV, "exit_code": r["exit_code"], "echoed": r["stdout"].split("\0")[:-1]}


def exec_script(a):
    with open_session(a) as s:
        sid = s.conn.new_stream()
        raw = s.call("exec.script", {"body_stream": sid, "interpreter": ["bash"]}, streams={sid: SCRIPT_RAW}).result
        text = s.call("exec.script", {"body": SCRIPT_TEXT, "interpreter": ["bash"], "args": SCRIPT_ARGS}).result
        expected = "it's \"q\" $HOME \\n \\\\ `id` $(id)\n" + "".join("[%s]" % x for x in SCRIPT_ARGS)
        return {"raw_sent_sha": sha(SCRIPT_RAW), "raw_sent_len": len(SCRIPT_RAW), "raw_exit": raw["exit_code"],
                "raw_back_sha": sha(base64.b64decode(raw["stdout"])), "text_exit": text["exit_code"],
                "text_stdout": text["stdout"], "text_expected": expected}


def write(s, path, data, **extra):
    sid = s.conn.new_stream()
    return s.call("fs.write", {"path": path, "stream": sid, **extra}, streams={sid: data})


def fs_roundtrip(a):
    data, newer = bytes(range(256)) * 13 + b"tail\n", b"replacement\n"
    path = "~/e2e-roundtrip.bin"
    with open_session(a) as s:
        w = write(s, path, data).result
        r = s.call("fs.read", {"path": path})
        back = r.streams[r.result["stream"]]
        conflict = attempt(lambda: write(s, path, newer, if_sha256="0" * 64))
        kept = s.call("fs.read", {"path": path}).result["sha256"]
        matched = attempt(lambda: write(s, path, newer, if_sha256=w["sha256"]))
        return {"sent_sha": sha(data), "write": w, "read_sha": r.result["sha256"], "read_payload_sha": sha(back),
                "conflict": conflict, "sha_after_conflict": kept, "newer_sha": sha(newer), "matched": matched}


def stats(a):
    with open_session(a) as s:
        return {"current": s.call("stats.current").result}


def denials(a):
    with open_session(a) as s:
        deny_path, hosts = "~/.horos/agentd/policy.json", "~/x/../.horos/agentd/hosts"
        return {
            "client_group": attempt(lambda: s.call("pty.open", {})),
            "daemon_group": attempt(lambda: s.conn.call("pty.open", {})),
            "daemon_sudo": attempt(lambda: s.conn.call("exec.run", {"argv": ["sudo", "-n", "true"]})),
            "client_path": attempt(lambda: s.call("fs.read", {"path": deny_path})),
            "daemon_path": attempt(lambda: s.conn.call("fs.read", {"path": deny_path})),
            "daemon_traversal": attempt(lambda: s.conn.call("fs.list", {"path": hosts})),
            "client_write": attempt(lambda: s.call("fs.write", {"path": "~/.horos/agentd/p.json", "stream": 1})),
            "daemon_set_policy": attempt(lambda: s.conn.call("sys.set_policy", {"policy": s.policy}, caller=agent.AGENT)),
        }


SCENARIOS = {"policies": lambda a: policies(), "handshake": handshake, "sysinfo": sysinfo, "exec_run": exec_run,
             "exec_script": exec_script, "fs": fs_roundtrip, "stats": stats, "denials": denials}

if __name__ == "__main__":
    print(json.dumps(SCENARIOS[sys.argv[1]](json.loads(sys.argv[2]))))
