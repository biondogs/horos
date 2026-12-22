"""Proof: the R2-01 M7 end-to-end release proof against the real remote, driven from inside the container.

One box, one record, the whole operator surface in order: a user-unit install with heartbeat and the three tool
families (hw_exec / hw_script / hw_proc_start), an upgrade to the e2eup build WHILE a ~20 s job runs (the confirm
text warns that running jobs and PTY sessions end; the old handle ends; a new job works; health recovers),
uninstall, a system-unit install with heartbeat and one hw_exec, decommission (install auto, then retire with the
confirmation gate), and the remote proven clean: names+modes+bash_history snapshot after == before, no active unit
and no daemon process. Checks share state: a failed prerequisite makes the dependent checks SKIP (never a silent
pass); missing upgrade bin, linger or passwordless sudo SKIP only the step that needs them.
"""
import json
import re

from e2e.agent_remote import Remote
from e2e.checks_lifecycle import BIN_ENV, PINS, UP_ENV, artifact, base_version, pin
from e2e.core_support import BOARD, Core, ev, wait_for
from e2e.report import Skip

AREA = "proof"
MACHINE = "e2e-proof-box"
ALIAS = "e2e-remote"
# A job that runs ~20 s: one tick per second, so the upgrade in step 3 happens while it is still alive.
JOB = "i=0; while [ $i -lt 20 ]; do echo tick$i; i=$((i+1)); sleep 1; done"
# names + modes of everything the suite can leave behind, plus the history file the PTY-less steps must not touch
SNAPSHOT = (
    'echo "--- home top"; find ~ -mindepth 1 -maxdepth 1 -printf "%m %f\\n" 2>&1 | sort; '
    'echo "--- ~/.horos"; find ~/.horos -printf "%m %p\\n" 2>&1 | sort; '
    'echo "--- systemd user dir"; find ~/.config/systemd -name "*horos*" -printf "%m %p\\n" 2>&1 | sort; '
    'echo "--- systemd system dir"; find /etc/systemd/system -name "*horos*" -printf "%m %p\\n" 2>&1 | sort; '
    'echo "--- user units"; systemctl --user list-units --all --no-legend "horos*" 2>&1; '
    'systemctl --user list-unit-files --no-legend "horos*" 2>&1; '
    'echo "--- system units"; systemctl list-units --all --no-legend "horos*" 2>&1; '
    'systemctl list-unit-files --no-legend "horos*" 2>&1; '
    'echo "--- bash history"; wc -c ~/.bash_history 2>/dev/null; sha256sum ~/.bash_history 2>/dev/null; '
    'echo "--- socket dir"; ls -1A "$XDG_RUNTIME_DIR" | grep -i horos; true')
# the confirm prompt both the upgrade and the retire print before touching a live agent (spec 9.3)
CONFIRM_WARN = "Running background jobs and PTY sessions on it end"


def run(ctx):
    c, k, remote, st = ctx.container, Core(ctx.container), Remote(ctx.container), {}

    def need(key):
        if key not in st:
            raise Skip("prerequisite check did not pass (no %s)" % key)
        return st[key]

    def save_snapshot(label, text):
        ctx.report.dir.mkdir(parents=True, exist_ok=True)
        (ctx.report.dir / ("remote-proof-%s.txt" % label)).write_text(text)

    def snap():
        return remote.ok(SNAPSHOT)

    def health_up(what, timeout=180):
        return wait_for(lambda: k.entities()[MACHINE]["health"]
                        if k.entities()[MACHINE]["health"]["status"] == "up" else None, what, timeout)

    def prerequisites():
        remote.ok("true")
        arch = remote.ok("uname -sm").strip()
        if arch != "Linux x86_64":
            raise Skip("remote is %r; the pinned builds are x86_64-linux" % arch)
        st["bin"], st["up"] = artifact(BIN_ENV), artifact(UP_ENV)
        st["linger"] = "Linger=yes" in remote.ok('loginctl show-user "$(id -un)" -p Linger 2>&1; true')
        st["sudo"] = remote.sh("sudo -n true")[0] == 0
        st["user"] = remote.ok('id -un').strip()
        st["before"] = snap()
        save_snapshot("before", st["before"])
        assert "horos-agentd" not in st["before"], "a horos-agentd unit or socket already exists:\n" + st["before"]
        return ev("snapshot before saved (%d lines: home names+modes, ~/.horos, both systemd dirs, unit lists, "
                  "socket dir, bash_history size+sha256); linger=%s passwordless sudo=%s; builds %s, %s" % (
                      st["before"].count("\n"), st["linger"], st["sudo"], st["bin"].name, st["up"].name))

    def user_install_and_tools():
        k.cli("add", MACHINE, BOARD, "ssh", "--type", "dev", "--contact", "on-request")
        st["added"] = True
        k.cli("console", MACHINE, "--kind", "ssh", "--ssh-alias", ALIAS)
        st["version"] = base_version()
        st["sha"] = pin(k, c, st["version"], need("bin"), "agentd-proof")
        out = k.cli("agent", "install", MACHINE, "--yes", "--unit", "user")
        st["installed"] = True
        s = json.loads(k.cli("agent", "status", MACHINE))
        assert (s["contact"], s["agent"]["state"], s["agent"]["unit"]) == ("connected", "installed", "user"), s
        h = health_up("connected status up with a heartbeat")
        ex = k.tool("hw_exec", machine=MACHINE, argv=["true"])
        assert ex.get("exit_code") == 0, "hw_exec -> %s" % ex
        sc = k.tool("hw_script", machine=MACHINE, body="echo PROOFSCRIPT\n")
        assert sc.get("exit_code") == 0 and "PROOFSCRIPT" in sc["stdout"], "hw_script -> %s" % sc
        job = k.tool("hw_proc_start", machine=MACHINE, argv=["sh", "-c", JOB])
        st["job"] = job["handle"]
        assert job["handle"], "hw_proc_start gave no handle: %s" % job
        return ev("install --unit user -> %r (connected/installed); heartbeat up (health.json status %s); hw_exec "
                  "exit 0; hw_script echoed PROOFSCRIPT; hw_proc_start %s running a ~20 s counter job" % (
                      out, h["status"], st["job"]))

    def upgrade_while_job_runs():
        need("installed")
        # the confirm gate: no --yes and no stdin, so the prompt prints and the upgrade is refused
        rc, out, err = c.exec(["hermes", "hw", "agent", "upgrade", MACHINE])
        assert rc != 0 and "not confirmed" in err, "unconfirmed upgrade should be refused: rc=%d %s" % (rc, err)
        assert CONFIRM_WARN in out and MACHINE in out, "confirm text lacks the warning: %r" % out
        up = need("up")
        st["up_version"] = base_version() + "+e2eup"
        st["up_sha"] = pin(k, c, st["up_version"], up, "agentd-up")
        stale = json.loads(k.cli("agent", "status", MACHINE))["agent"]["state"]
        assert stale == "update-available", "new pin not noticed: state %s" % stale
        out = k.cli("agent", "upgrade", MACHINE, "--yes")
        a = json.loads(k.cli("agent", "status", MACHINE))["agent"]
        assert (a["state"], a["version"], a["sha256"]) == ("installed", st["up_version"], st["up_sha"]), a
        poll = k.tool("hw_proc_poll", machine=MACHINE, handle=need("job"))
        assert poll.get("code") == "not_found" or poll.get("running") is False, \
            "the pre-upgrade job survived the upgrade: %s" % poll
        new = k.tool("hw_proc_start", machine=MACHINE, argv=["sh", "-c", "echo NEWJOB"])
        done = wait_for(lambda: new if not k.tool("hw_proc_poll", machine=MACHINE, handle=new["handle"])["running"]
                        else None, "the post-upgrade job to finish", 60)
        poll = k.tool("hw_proc_poll", machine=MACHINE, handle=new["handle"])
        assert poll["exit_code"] == 0, "post-upgrade job did not end cleanly: %s" % poll
        assert "NEWJOB" in k.tool("hw_proc_read", machine=MACHINE, handle=new["handle"])["text"], "no output"
        health_up("health up again after the upgrade")
        return ev("unconfirmed upgrade refused with %r (rc=%d); upgrade -> %r; version %s -> %s; old job handle %s "
                  "reports %s; new job %s exits 0 with NEWJOB read back; health up again" % (
                      CONFIRM_WARN, rc, out, st["version"], a["version"], need("job"),
                      poll.get("code") or "ended exit %d" % poll["exit_code"], new["handle"]))

    def uninstall():
        need("installed")
        out = k.cli("agent", "uninstall", MACHINE, "--yes")
        st["installed"] = False
        s = json.loads(k.cli("agent", "status", MACHINE))
        assert (s["contact"], s["agent"]["state"]) == ("on-request", "none"), s
        files = remote.ok('find ~/.config/systemd /etc/systemd/system -name "*horos*" 2>&1; true').strip()
        assert not files, "unit files left after the user uninstall: %s" % files
        return ev("hw agent uninstall -> %r; record contact on-request (agent none); no horos unit file in either "
                  "systemd dir" % out)

    def system_install():
        need("added")
        if not st.get("sudo"):
            raise Skip("no passwordless sudo on the remote (sudo -n true failed): the system unit cannot install")
        inst = k.cli("agent", "install", MACHINE, "--yes", "--unit", "system")
        st["installed"] = True
        s = json.loads(k.cli("agent", "status", MACHINE))
        assert (s["contact"], s["agent"]["state"], s["agent"]["unit"]) == ("connected", "installed", "system"), s
        health_up("connected status up with a heartbeat on the system unit")
        ex = k.tool("hw_exec", machine=MACHINE, argv=["true"])
        assert ex["exit_code"] == 0, "hw_exec on the system unit -> %s" % ex
        out = k.cli("agent", "uninstall", MACHINE, "--yes")
        st["installed"] = False
        files = remote.ok('ls /etc/systemd/system | grep horos; true').strip()
        assert not files, "system unit file left after uninstall: %s" % files
        return ev("install --unit system -> %r (system unit horos-agentd-%s.service); heartbeat up; hw_exec exit "
                  "0; uninstall -> %r; /etc/systemd/system has no horos file" % (inst, st["user"], out))

    def decommission():
        need("added")
        if not st.get("linger"):
            raise Skip("linger is off on the remote: the auto unit would not be a user unit")
        out = k.cli("agent", "install", MACHINE, "--yes")
        st["installed"] = True
        assert json.loads(k.cli("agent", "status", MACHINE))["contact"] == "connected", "auto install not connected"
        rc, prompt, err = c.exec(["hermes", "hw", "retire", MACHINE])  # no --yes: the confirmation gate
        assert rc != 0 and "not confirmed" in err, "retire of a connected record should be refused: rc=%d %s" % (rc, err)
        assert CONFIRM_WARN in prompt and MACHINE in prompt, "retire confirm text lacks the warning: %r" % prompt
        k.cli("retire", MACHINE, "--yes")
        st["installed"] = False
        assert MACHINE not in k.rows(), "record still listed after retire"
        return ev("auto install -> %r; retire without --yes refused with %r (rc=%d); retire --yes -> record gone "
                  "from hw list, agent uninstalled with it" % (out, CONFIRM_WARN, rc))

    def snapshot_after():
        after = snap()
        save_snapshot("after", after)
        before = need("before")
        assert after == before, "remote changed:\n--- before\n%s\n--- after\n%s" % (before, after)
        return "snapshot after == snapshot before (%d lines, names+modes+bash_history identical; " \
               "remote-proof-after.txt saved)" % after.count("\n")

    def units_quiet():
        user = need("user")
        for scope, unit in (("--user", "horos-agentd"), ("", "horos-agentd-%s" % user)):
            out = remote.ok("systemctl %s is-active %s 2>&1; true" % (scope, unit)).strip()
            assert not re.search(r"^active$", out, re.M), "%s %s is still active: %r" % (scope or "system", unit, out)
        rc, out, _ = remote.sh("pgrep -fa horos-agentd")
        assert rc != 0 or not out.strip(), "a horos-agentd process is still running: %r" % out
        return ev("systemctl --user is-active horos-agentd and systemctl is-active horos-agentd-%s both not "
                  "active; pgrep -fa horos-agentd finds no process" % user)

    def cleanup():
        """Idempotent, order-safe teardown; never raises — a failed step is a FAIL row, not an exception."""
        fails = []

        def step(what, fn):
            try:
                fn()
            except Exception as exc:
                fails.append("%s: %s: %s" % (what, type(exc).__name__, exc))

        step("end %s" % MACHINE, lambda: k.end(MACHINE))
        step("remove pins", lambda: k.root("rm", "-rf", PINS))
        if fails:
            ctx.report.fail(AREA, "cleanup", "; ".join(fails))
            return "cleanup recorded %d failure(s): %s" % (len(fails), "; ".join(fails))
        return "machine retired, %s removed" % PINS

    try:
        for name, fn in (("remote snapshot before (names+modes, unit dirs, sockets, bash_history), prerequisites",
                          prerequisites),
                         ("user-unit install: heartbeat up, hw_exec, hw_script, ~20 s hw_proc_start job",
                          user_install_and_tools),
                         ("upgrade to the e2eup build while the job runs: confirm warns, old job ends, new job, "
                          "health up", upgrade_while_job_runs),
                         ("uninstall: record leaves connected, user unit file gone", uninstall),
                         ("system-unit install: heartbeat up, one hw_exec, uninstall leaves no unit file",
                          system_install),
                         ("decommission: auto install, retire refused without --yes, retire --yes retires",
                          decommission),
                         ("machine retired, pins removed", cleanup),
                         ("remote snapshot after equals before", snapshot_after),
                         ("no active horos unit, no horos-agentd process", units_quiet)):
            ctx.check(AREA, name, fn)
    finally:
        if st.get("installed") or st.get("added"):
            cleanup()