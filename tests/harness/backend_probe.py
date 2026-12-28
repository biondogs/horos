"""Drive the horos terminal backend through Hermes' real BaseEnvironment (run under Hermes' own Python).

argv: <hermes source dir> <dir holding the horos package> <scratch dir>. The agent session is a stand-in that runs
exec.script the way horos-agentd does (interpreter + a file holding the body, stdin, timeout) and fs.read from disk,
so the run exercises Hermes' snapshot, cwd tracking and output handling end to end. Prints one RESULT<json> line.
"""
import json
import os
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

hermes, pkg_parent, scratch = sys.argv[1:4]
sys.path[:0] = [hermes, pkg_parent]

from horos import agent_tools, terminal_backend  # noqa: E402
from horos.agent import AgentRefused  # noqa: E402

HOME = Path(scratch) / "machine home"  # a space on purpose
HOME.mkdir(parents=True, exist_ok=True)
HOSTILE = "it's \"q\" $HOME `id` back\\slash \\n"
calls = []


class Reply:
    def __init__(self, result, streams=None):
        self.result, self.streams = result, streams or {}


class Session:
    hello = {"home": str(HOME)}

    def call(self, method, params, caller=None, streams=None):
        calls.append({"method": method, "caller": caller, "interpreter": params.get("interpreter"),
                      "timeout_s": params.get("timeout_s")})
        if method == "exec.script":
            with tempfile.NamedTemporaryFile("w", suffix=".sh", dir=scratch, delete=False) as fh:
                fh.write(params["body"])
            try:
                r = subprocess.run([*params["interpreter"], fh.name], input=params.get("stdin"), capture_output=True,
                                   text=True, timeout=params["timeout_s"], cwd=HOME)
            finally:
                os.unlink(fh.name)
            return Reply({"stdout": r.stdout, "stderr": r.stderr, "exit_code": r.returncode, "truncated": False})
        if method == "fs.read":
            data = Path(params["path"]).read_bytes()[: params.get("length")]
            return Reply({"size": len(data), "stream": 7}, {7: data})
        raise AssertionError("unexpected method %s" % method)


def entity(args):
    if args["machine"] == "refused-box":
        raise AgentRefused("machine is frozen")
    return {"machine": args["machine"], "id": args["machine"], "level": "dev"}


agent_tools._entity = entity
agent_tools.configure(inventory=lambda: type("Inv", (), {"get": staticmethod(
    lambda m: {"machine": m, "notes": "restart nginx with systemctl, never reboot" if m == "box-a" else ""})})())
agent_tools._pool = lambda: type("Pool", (), {"session": staticmethod(lambda rec: Session())})()

out = {}
p = terminal_backend.provider(lambda: "box-a")
out["flags"] = {"name": p.name, "is_remote": p.is_remote, "is_container": p.is_container,
                "skip_container_guards": p.skip_container_guards, "default_cwd": p.default_cwd,
                "available": p.is_available(), "probe": p.probe()[0], "env": p.env_description,
                "env_plain": terminal_backend.provider(lambda: "box-z").env_description}
unbound = terminal_backend.provider(lambda: "")
out["unbound"] = {"available": unbound.is_available(), "probe": unbound.probe()[0]}
try:
    unbound.create_environment(cwd="~", timeout=30)
    out["unbound"]["create"] = "created"
except ValueError as exc:
    out["unbound"]["create"] = str(exc)

env = p.create_environment(cwd="~", timeout=30, task_id="t1")
out["cwd_start"] = env.cwd
r = env.execute("echo hello; echo oops >&2; exit 3")
out["echo"] = {"output": r.get("output"), "returncode": r.get("returncode")}
env.execute("mkdir -p sub && cd sub")
out["cwd_kept"] = env.execute("pwd").get("output", "").strip()
out["hostile"] = env.execute("printf '%s' " + shlex.quote(HOSTILE)).get("output")
env.execute("export HOROS_X=kept")
out["env_kept"] = env.execute('printf %s "$HOROS_X"').get("output")
(HOME / "f.bin").write_bytes(b"\x00\x01payload\xff")
dest = Path(scratch) / "fetched.bin"
env.fetch_file(str(HOME / "f.bin"), dest, max_bytes=1024)
out["fetched"] = dest.read_bytes() == b"\x00\x01payload\xff"
try:
    env.fetch_file(str(HOME / "f.bin"), dest, max_bytes=4)
    out["fetch_limit"] = "no error"
except Exception as exc:  # FileFetchError
    out["fetch_limit"] = type(exc).__name__
out["methods"] = sorted({c["method"] for c in calls})
out["callers"] = sorted({c["caller"]["tool"] for c in calls if isinstance(c.get("caller"), dict)})
out["timeouts_bounded"] = all(1 <= (c["timeout_s"] or 1) <= terminal_backend.MAX_TIMEOUT_S for c in calls)

refused_env = terminal_backend.provider(lambda: "refused-box").create_environment(cwd="/tmp", timeout=30)
rr = refused_env.execute("echo should-not-run")
out["refused"] = {"output": rr.get("output"), "returncode": rr.get("returncode")}
try:
    terminal_backend.provider(lambda: "refused-box").create_environment(cwd="~", timeout=30)
    out["refused_create"] = "created"
except AgentRefused as exc:
    out["refused_create"] = str(exc)
print("RESULT" + json.dumps(out))
