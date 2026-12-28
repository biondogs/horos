"""Tools: the eight hw_* agent tools (R2-01 M4, spec 9.2) against the real remote, driven from inside the container.

The agent is installed through the operator CLI `hermes hw agent install` (auto unit, pinned build, as the lifecycle
suite does); every tool call goes through Hermes' REAL tool registry dispatch inside the container (the same
in-process path the core suite uses for hw_* tools: tools/registry.py registry.dispatch via core_support.TOOL_SCRIPT)
with Hermes-shaped kwargs. The policy flip goes through the real dashboard route with the real session. The remote is
snapshotted before and after by names+modes (never mtimes). Checks share state: a failed prerequisite makes the
dependent checks SKIP (never a silent pass).
"""
import base64
import hashlib
import json
import re

from e2e.agent_remote import Remote
from e2e.checks_lifecycle import BIN_ENV, PINS, artifact, base_version, pin
from e2e.core_support import BOARD, Core, ev
from e2e.lib import HOME
from e2e.report import Skip

AREA = "tools"
MACHINE = "e2e-tools-box"
RESTRICTED = "e2e-tools-restricted"
ALIAS = "e2e-remote"
DISPATCH = "tools/registry.py registry.dispatch (core_support.TOOL_SCRIPT, the in-process path an agent turn takes)"
TMP_RE = re.compile(r"^/.*/\.horos-e2e-tools\.[A-Za-z0-9]+$")
# Names + modes only, never mtimes: the daemon's logs and the unit files are what must vanish by uninstall.
SNAPSHOT = (
    'echo "--- home top"; find ~ -mindepth 1 -maxdepth 1 -printf "%m %f\\n" 2>&1 | sort; '
    'echo "--- ~/.horos"; find ~/.horos -printf "%m %p\\n" 2>&1 | sort; '
    'echo "--- systemd user dir"; find ~/.config/systemd -name "*horos*" -printf "%m %p\\n" 2>&1 | sort; '
    'echo "--- user units"; systemctl --user list-units --all --no-legend "horos*" 2>&1; '
    'systemctl --user list-unit-files --no-legend "horos*" 2>&1; '
    'echo "--- socket dir"; ls -1A "$XDG_RUNTIME_DIR" | grep -i horos; true')
DAEMON_LOGS = 'cat ~/.horos/agentd/hosts/*/log/agentd.jsonl 2>/dev/null | wc -l'
# hw_exec argv: nothing is shell-parsed, so quotes, $VARS, backticks, backslashes and a newline pass through as data.
TRICKY_ARGV = ["it's \"quoted\"", "$HOME ${PATH} $(id) `id`", "*", "back\\slash \\n", "tab\there",
               "line1\nline2", "héllo ☃", ";|&$", "-n", "--help"]
# hw_script body: single+double quotes, $VARS, backslashes, a heredoc marker, CRLF endings and non-UTF-8 bytes.
# The script hashes its own file ($0), so the remote sha256 proves the byte-identical round trip.
SCRIPT_BODY = (b'sha256sum "$0"\n'
               b"# it's \"q\" $VARS \\\\ EOF\r\n"
               b"# bytes \xff\xfe\x80\r\n")


def run(ctx):
    c, k, remote, st = ctx.container, Core(ctx.container), Remote(ctx.container), {}

    def need(key):
        if key not in st:
            raise Skip("prerequisite check did not pass (no %s)" % key)
        return st[key]

    def save_snapshot(label, text):
        ctx.report.dir.mkdir(parents=True, exist_ok=True)
        (ctx.report.dir / ("remote-tools-%s.txt" % label)).write_text(text)

    def snap():
        return remote.ok(SNAPSHOT)

    def log_lines():
        return int(remote.ok(DAEMON_LOGS).strip())

    def prerequisites():
        remote.ok("true")
        arch = remote.ok("uname -sm").strip()
        if arch != "Linux x86_64":
            raise Skip("remote is %r; the pinned builds are x86_64-linux" % arch)
        st["bin"] = artifact(BIN_ENV)
        st["linger"] = "Linger=yes" in remote.ok('loginctl show-user "$(id -un)" -p Linger 2>&1; true')
        st["before"] = snap()
        save_snapshot("before", st["before"])
        assert "horos-agentd" not in st["before"], "a horos-agentd unit or socket already exists:\n" + st["before"]
        return ev("snapshot before saved (%d lines, names+modes); linger=%s; build %s" % (
            st["before"].count("\n"), st["linger"], st["bin"].name))

    def add_machine():
        if not need("linger"):
            raise Skip("linger is off on the remote: the auto unit would not be a user unit")
        k.cli("add", MACHINE, BOARD, "ssh", "--type", "dev", "--contact", "on-request")
        k.cli("console", MACHINE, "--kind", "ssh", "--ssh-alias", ALIAS)
        st["version"] = base_version()
        st["sha"] = pin(k, c, st["version"], need("bin"), "agentd-tools")
        return ev("machine %s (ssh alias %s, contact on-request); PINNED.json version %s sha256 %s in %s" % (
            MACHINE, ALIAS, st["version"], st["sha"][:16], PINS))

    def install():
        need("sha")
        out = k.cli("agent", "install", MACHINE, "--yes")
        st["installed"] = True
        s = json.loads(k.cli("agent", "status", MACHINE))
        assert (s["contact"], s["agent"]["state"], s["agent"]["unit"]) == ("connected", "installed", "user"), s
        return ev("hw agent install -> %r; status connected/installed, unit=user" % out)

    def stats():
        need("installed")
        res = k.tool("hw_stats", machine=MACHINE)
        sample = res["sample"]
        assert sample["mem"]["total"] > 0, "stats.current gave no sample: %s" % sample
        return ev("hw_stats -> stats.current through %s: mem total=%d used=%d" % (
            DISPATCH, sample["mem"]["total"], sample["mem"]["used"]))

    def exec_tool():
        need("installed")
        res = k.tool("hw_exec", machine=MACHINE, argv=["printf", "%s\\0", *TRICKY_ARGV])
        assert res["exit_code"] == 0, "printf exited %s: %s" % (res["exit_code"], res)
        echoed = res["stdout"].split("\0")[:-1]
        assert echoed == TRICKY_ARGV, "argv not echoed verbatim:\nsent   %r\nechoed %r" % (TRICKY_ARGV, echoed)
        return ev("hw_exec exec.run argv %r echoed byte-for-byte through %s" % (TRICKY_ARGV, DISPATCH))

    def script_tool():
        need("installed")
        sent = hashlib.sha256(SCRIPT_BODY).hexdigest()
        res = k.tool("hw_script", machine=MACHINE, body_b64=base64.b64encode(SCRIPT_BODY).decode())
        assert res["exit_code"] == 0, "script exited %s: %s" % (res["exit_code"], res)
        back = res["stdout"].split()[0]
        assert back == sent, "script file sha %s != sent sha %s" % (back, sent)
        return ev("hw_script body_b64 (%d bytes: quotes, $VARS, backslashes, EOF marker, CRLF, 0xff 0xfe 0x80) -> "
                  "daemon script file sha256=%s identical (self-hashed via $0)" % (len(SCRIPT_BODY), sent[:16]))

    def fs_tools():
        need("installed")
        d = remote.ok('mktemp -d ~/.horos-e2e-tools.XXXXXX').strip()
        st["tmpdir"] = d
        assert TMP_RE.match(d), "unexpected temp dir %r" % d
        path = d + "/note.txt"
        content = "alpha\nbeta gamma\n"
        w = k.tool("hw_write", machine=MACHINE, path=path, content=content)
        r = k.tool("hw_read", machine=MACHINE, path=path)
        assert (w["sha256"], r["sha256"]) == (w["sha256"],) * 2 and r["text"] == content, (w, r)
        p = k.tool("hw_patch", machine=MACHINE, path=path, edits=[{"old": "beta gamma", "new": "beta delta"}])
        r2 = k.tool("hw_read", machine=MACHINE, path=path)
        assert r2["text"] == "alpha\nbeta delta\n" and r2["sha256"] != w["sha256"], (p, r2)
        ls = k.tool("hw_ls", machine=MACHINE, path=d)
        names = [e["path"] for e in ls["entries"]]
        assert "note.txt" in names, ls
        se = k.tool("hw_search", machine=MACHINE, path=d, regex="delta")
        assert se["matches"], se
        out = remote.ok('rm -rf "%s"; if test -e "%s"; then echo PRESENT; else echo GONE; fi' % (d, d)).strip()
        assert out == "GONE", out
        st.pop("tmpdir")
        return ev("hw_write/hw_read sha256=%s equal, hw_patch exact edit -> %r, hw_ls sees note.txt, hw_search 'delta' "
                  "matches; temp dir removed (%s)" % (w["sha256"][:16], r2["text"], out))

    def frozen():
        need("installed")
        before = log_lines()
        k.cli("lock", MACHINE, "frozen")
        try:
            res = k.tool("hw_exec", machine=MACHINE, argv=["true"])
        finally:
            k.cli("lock", MACHINE, "none")
        assert "frozen" in res.get("error", ""), "frozen hw_exec should refuse, got %s" % res
        after = log_lines()
        assert after == before, "a refused call contacted the daemon: log lines %d -> %d" % (before, after)
        return ev("frozen record: hw_exec -> %r; daemon log lines %d == %d (no contact)" % (res["error"], before, after))

    def staging_reads_only():
        need("installed")
        policy = json.loads(k.cli("agent", "policy", MACHINE))["policy"]
        assert policy["groups"]["exec"], "the installed policy should have exec on: %s" % policy["groups"]
        k.cli("type", MACHINE, "staging")
        try:
            before = log_lines()
            refused = k.tools(*[(name, {"machine": MACHINE, **args}) for name, args in (
                ("hw_exec", {"argv": ["true"]}), ("hw_script", {"body": "true"}), ("hw_proc_start", {"argv": ["true"]}),
                ("hw_write", {"path": "/tmp/horos-e2e-staging", "content": "x"}), ("hw_pty_open", {}))])
            after = log_lines()
            assert all("level staging" in r.get("error", "") for r in refused), refused
            assert after == before, "a refused call contacted the daemon: log lines %d -> %d" % (before, after)
            assert json.loads(k.cli("agent", "policy", MACHINE))["policy"] == policy, "the installed policy changed"
            assert k.tool("hw_stats", machine=MACHINE)["sample"]["mem"]["total"] > 0
            assert k.tool("hw_read", machine=MACHINE, path="/etc/hostname")["text"]
        finally:
            k.cli("type", MACHINE, "dev")
        assert k.tool("hw_exec", machine=MACHINE, argv=["true"])["exit_code"] == 0
        return ev("staging with the dev policy still installed: exec, script, proc_start, write and pty_open refused without "
                  "contact, hw_stats and hw_read answer; back at dev hw_exec works:", refused[0]["error"])

    def restricted_tool():
        k.cli("add", RESTRICTED, BOARD, "none", "--type", "restricted")
        try:
            res = k.tool("hw_stats", machine=RESTRICTED)
            assert "level restricted allows no agent actions" in res.get("error", ""), res
            return ev("restricted-level record: hw_stats -> %r" % res["error"])
        finally:
            k.retire(RESTRICTED)

    def policy_flip():
        need("installed")
        status, body = c.http("GET", "/api/plugins/horos/machines/%s/agent/policy" % MACHINE)
        assert status == 200, "policy GET -> %s %s" % (status, str(body)[:200])
        policy = body["policy"]
        assert policy["groups"]["exec"], "the dev preset should have exec on: %s" % policy["groups"]
        policy["groups"]["exec"] = False
        status, body = c.http("PUT", "/api/plugins/horos/machines/%s/agent/policy" % MACHINE,
                              {"policy": policy, "confirm": True})
        assert status == 200 and body["saved"] and body["pushed"], "policy PUT -> %s %s" % (status, str(body)[:300])
        res = k.tool("hw_exec", machine=MACHINE, argv=["true"])
        assert (res.get("code"), res.get("rule")) == ("policy_denied", "groups.exec"), res
        s = k.tool("hw_stats", machine=MACHINE)
        assert s["sample"]["mem"]["total"] > 0, "hw_stats must still work with exec off: %s" % s
        return ev("PUT .../agent/policy {groups.exec:false, confirm:true} with the real session -> pushed; hw_exec -> "
                  "code=policy_denied rule=groups.exec; hw_stats still returns a sample")

    def uninstall():
        need("installed")
        out = k.cli("agent", "uninstall", MACHINE, "--yes")
        st["installed"] = False
        s = json.loads(k.cli("agent", "status", MACHINE))
        assert (s["contact"], s["agent"]["state"]) == ("on-request", "none"), s
        return ev("hw agent uninstall -> %r; record left connected (agent none)" % out)

    def snapshot_after():
        after = snap()
        save_snapshot("after", after)
        before = need("before")
        assert after == before, "remote changed:\n--- before\n%s\n--- after\n%s" % (before, after)
        return "snapshot after == snapshot before (%d lines, names+modes identical; remote-tools-after.txt saved)" % \
            after.count("\n")

    def cleanup():
        """Idempotent, order-safe teardown; never raises — a failed step is a FAIL row, not an exception."""
        fails = []

        def step(what, fn):
            try:
                fn()
            except Exception as exc:
                fails.append("%s: %s: %s" % (what, type(exc).__name__, exc))

        step("end %s" % MACHINE, lambda: k.end(MACHINE))
        step("end %s" % RESTRICTED, lambda: k.end(RESTRICTED))
        if st.get("tmpdir"):
            step("remove tmpdir", lambda: remote.sh('rm -rf "%s"' % st["tmpdir"]))
        step("remove pins", lambda: k.root("rm", "-rf", PINS))
        if fails:
            ctx.report.fail(AREA, "cleanup", "; ".join(fails))
            return "cleanup recorded %d failure(s): %s" % (len(fails), "; ".join(fails))
        return "machine(s) retired, %s removed" % PINS

    try:
        for name, fn in (("remote snapshot before (names+modes), prerequisites", prerequisites),
                         ("machine added, pinned build in the plugin data dir", add_machine),
                         ("install (auto -> user unit) via hermes hw agent install", install),
                         ("hw_stats: current sample through the real registry", stats),
                         ("hw_exec: tricky argv echoed verbatim", exec_tool),
                         ("hw_script: body_b64 round trip byte-identical by remote sha256", script_tool),
                         ("hw_write/hw_read/hw_patch/hw_ls/hw_search in a temp dir under the remote home", fs_tools),
                         ("frozen record refuses with no contact (daemon log unchanged)", frozen),
                         ("staging limits agents to reading, whatever policy is installed", staging_reads_only),
                         ("restricted-level record refuses", restricted_tool),
                         ("dashboard PUT turns the exec group off: policy_denied with the rule", policy_flip),
                         ("uninstall via hermes hw agent uninstall", uninstall),
                         ("machine retired, pins removed", cleanup),
                         ("remote snapshot after equals before", snapshot_after)):
            ctx.check(AREA, name, fn)
    finally:
        if st.get("installed") or st.get("tmpdir") or MACHINE in k.rows():
            cleanup()