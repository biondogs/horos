"""Backend: the horos terminal backend (R2-04 B1) against the real remote, through Hermes' own tool registry.

The agent is installed as the tools suite does. The container's config.yaml then binds the profile:
``terminal.backend: horos`` and ``plugins.entries.horos.settings.terminal_machine: <machine>`` (the original file
is saved and restored). Hermes' real ``terminal``, ``write_file`` and ``read_file`` tools are dispatched through
tools/registry.py in a fresh process (plugins loaded, the provider registered with the bound machine), so each command
runs on the remote through horos-agentd. A frozen record must refuse with nothing run. The remote is snapshotted
before and after by names+modes. Checks share state: a failed prerequisite makes the dependent checks SKIP.
"""
import json
import re

from e2e.agent_remote import Remote
from e2e.checks_lifecycle import BIN_ENV, PINS, artifact, base_version, pin
from e2e.checks_tools import SNAPSHOT
from e2e.core_support import BOARD, Core, ev
from e2e.lib import HOME, PYTHON
from e2e.report import Skip

AREA = "backend"
MACHINE = "e2e-backend-box"
ALIAS = "e2e-remote"
ORIG = "/tmp/e2e-backend-config.yaml"
HOSTILE = "it's \"q\" $HOME `id` back\\slash \\n"
TMP_RE = re.compile(r"^/.*/\.horos-e2e-backend\.[A-Za-z0-9]+$")
BIND = (
    "import pathlib,shutil,sys,yaml\n"
    "h=pathlib.Path('" + HOME + "');shutil.copy2(h/'config.yaml','" + ORIG + "')\n"
    "c=yaml.safe_load((h/'config.yaml').read_text()) or {}\n"
    "c.setdefault('terminal',{})['backend']='horos'\n"
    "c.setdefault('plugins',{}).setdefault('entries',{}).setdefault('horos',{}).setdefault('settings',{})"
    "['terminal_machine']=sys.argv[1]\n"
    "(h/'config.yaml').write_text(yaml.safe_dump(c))")
# Hermes' built-in tools (terminal, read_file, write_file) register on discovery, not on plugin load
DISPATCH = (
    "import json,sys;from tools.registry import discover_builtin_tools,registry;discover_builtin_tools()\n"
    "from hermes_cli.plugins import get_plugin_manager;get_plugin_manager().discover_and_load();out=[]\n"
    "for n,a in json.loads(sys.argv[1]):\n"
    "    r=registry.dispatch(n,a,task_id='e2e-backend');out.append(json.loads(r) if isinstance(r,str) else r)\n"
    "print('RESULT'+json.dumps(out))")
RESTORE = "import shutil;shutil.copy2('" + ORIG + "','" + HOME + "/config.yaml')"


def run(ctx):
    c, k, remote, st = ctx.container, Core(ctx.container), Remote(ctx.container), {}

    def tools(*calls, safe_root=None):
        pre = ["env", "HERMES_WRITE_SAFE_ROOT=" + safe_root] if safe_root else []  # file tools judge paths lexically
        rc, out, err = c.exec([*pre, PYTHON, "-c", DISPATCH, json.dumps(calls)], timeout=300)
        line = next((ln for ln in reversed(out.splitlines()) if ln.startswith("RESULT")), None)
        assert line, "tool dispatch printed no result (rc=%d): %s" % (rc, (err or out)[-400:])
        return json.loads(line[len("RESULT"):])

    def tool(name, **args):
        return tools((name, args))[0]

    def need(key):
        if key not in st:
            raise Skip("prerequisite check did not pass (no %s)" % key)
        return st[key]

    def save_snapshot(label, text):
        ctx.report.dir.mkdir(parents=True, exist_ok=True)
        (ctx.report.dir / ("remote-backend-%s.txt" % label)).write_text(text)

    def prerequisites():
        remote.ok("true")
        arch = remote.ok("uname -sm").strip()
        if arch != "Linux x86_64":
            raise Skip("remote is %r; the pinned builds are x86_64-linux" % arch)
        st["bin"] = artifact(BIN_ENV)
        if "Linger=yes" not in remote.ok('loginctl show-user "$(id -un)" -p Linger 2>&1; true'):
            raise Skip("linger is off on the remote: the auto unit would not be a user unit")
        st["before"] = remote.ok(SNAPSHOT)
        save_snapshot("before", st["before"])
        assert "horos-agentd" not in st["before"], "a horos-agentd unit or socket already exists:\n" + st["before"]
        st["node"] = remote.ok("uname -n").strip()
        return ev("snapshot before saved (%d lines); build %s" % (st["before"].count("\n"), st["bin"].name))

    def install_and_bind():
        need("bin")
        k.cli("add", MACHINE, BOARD, "ssh", "--type", "dev", "--contact", "on-request")
        k.cli("console", MACHINE, "--kind", "ssh", "--ssh-alias", ALIAS)
        st["added"] = True
        pin(k, c, base_version(), st["bin"], "agentd-backend")
        out = k.cli("agent", "install", MACHINE, "--yes")
        st["installed"] = True
        rc, o, e = c.exec([PYTHON, "-c", BIND, MACHINE])
        assert rc == 0, "binding the profile failed: %s" % (e or o)[-300:]
        st["bound"] = True
        return ev("hw agent install -> %r; config.yaml: terminal.backend=horos, terminal_machine=%s" % (out, MACHINE))

    def terminal_runs_on_the_machine():
        need("bound")
        res = tool("terminal", command="uname -n; printf '%s' '" + HOSTILE.replace("'", "'\\''") + "'")
        out = res.get("output", "")
        assert res.get("exit_code", res.get("returncode")) in (0, None) and out.startswith(st["node"] + "\n"), res
        assert out.endswith(HOSTILE), "hostile string changed: %r" % out[-80:]
        tmp = tool("terminal", command="mktemp -d ~/.horos-e2e-backend.XXXXXX && cd ~ && pwd")
        lines = tmp.get("output", "").strip().splitlines()
        assert lines and TMP_RE.fullmatch(lines[0]), tmp
        st["tmpdir"] = lines[0]
        return ev("Hermes terminal tool (registry dispatch) -> uname -n on the remote and the %d-byte quote-hostile string "
                  "byte-identical; mktemp in the remote home" % len(HOSTILE.encode()))

    def file_tools_run_on_the_machine():
        d = need("tmpdir")
        path = d + "/note.txt"
        w, r = tools(("write_file", {"path": path, "content": "from hermes " + HOSTILE}), ("read_file", {"path": path}), safe_root=d)
        assert not w.get("error"), w
        on_remote = remote.ok('cat "%s"' % path)
        assert on_remote == "from hermes " + HOSTILE, "remote file is %r" % on_remote
        assert HOSTILE in json.dumps(r) or "from hermes" in str(r.get("content", "")), r
        return ev("with HERMES_WRITE_SAFE_ROOT set to the remote dir (the image pins it to /opt/data, a host path), write_file "
                  "put the text on the remote (cat there matches byte for byte) and read_file read it back")

    def frozen_refuses():
        need("bound")
        k.cli("lock", MACHINE, "frozen")
        try:
            res = tool("terminal", command="touch ~/.horos-e2e-backend-frozen-marker")
        finally:
            k.cli("lock", MACHINE, "none")
        text = json.dumps(res)
        assert "Horos refused" in text or "frozen" in text, res
        assert "MISSING" in remote.ok("test -e ~/.horos-e2e-backend-frozen-marker && echo PRESENT || echo MISSING"), \
            "a frozen machine ran the command"
        return ev("frozen record: terminal -> %r; the marker file was not created on the remote" % text[:200])

    def cleanup():
        fails = []

        def step(what, fn):
            try:
                fn()
            except Exception as exc:
                fails.append("%s: %s: %s" % (what, type(exc).__name__, exc))

        if st.pop("bound", False):
            def restore():
                rc, o, e = c.exec([PYTHON, "-c", RESTORE])
                assert rc == 0, (e or o)[-300:]
            step("restore config.yaml", restore)
        if st.get("tmpdir"):
            step("remove the remote tmpdir", lambda: remote.sh('rm -rf "%s"' % st["tmpdir"]))
        step("end %s" % MACHINE, lambda: k.end(MACHINE))
        step("remove pins", lambda: k.root("rm", "-rf", PINS, ORIG))
        st["installed"] = st["added"] = False
        if fails:
            ctx.report.fail(AREA, "cleanup", "; ".join(fails))
            return "cleanup recorded %d failure(s): %s" % (len(fails), "; ".join(fails))
        return "config.yaml restored, remote tmpdir removed, agent uninstalled, machine retired, pins removed"

    def snapshot_after():
        before = need("before")
        after = remote.ok(SNAPSHOT)
        save_snapshot("after", after)
        assert after == before, "remote changed:\n--- before\n%s\n--- after\n%s" % (before, after)
        return "snapshot after == snapshot before (%d lines, names+modes identical)" % after.count("\n")

    try:
        for name, fn in (("remote snapshot before, prerequisites", prerequisites),
                         ("agent installed, profile bound: terminal.backend horos + terminal_machine", install_and_bind),
                         ("Hermes terminal tool runs on the machine (quote-hostile string byte-identical)",
                          terminal_runs_on_the_machine),
                         ("Hermes write_file/read_file act on the machine", file_tools_run_on_the_machine),
                         ("a frozen machine refuses, nothing runs", frozen_refuses),
                         ("cleanup: config restored, agent uninstalled, machine retired", cleanup),
                         ("remote snapshot after equals before", snapshot_after)):
            ctx.check(AREA, name, fn)
    finally:
        if st.get("installed") or st.get("added") or st.get("bound"):
            cleanup()
