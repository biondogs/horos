"""Proc + PTY: the hw_proc_* and hw_pty_* agent tools (R2-01 M5, spec 9.2) against the real remote, driven from
inside the container, through Hermes' REAL tool registry (core_support.TOOL_SCRIPT) exactly as the tools suite does.

Proves the daemon-owned job/session model: a job whose bridge is killed keeps running and its output keeps spooling;
pty.run exit codes and the password-requiring sudo case; a gateway restart leaves the PTY session alive; close ends
it. The remote is snapshotted before and after by names+modes (never mtimes). Checks share state: a failed
prerequisite makes the dependent checks SKIP (never a silent pass).
"""
import base64
import json
import re

from e2e.agent_remote import Remote
from e2e.checks_lifecycle import BIN_ENV, PINS, artifact, base_version, pin
from e2e.core_support import BOARD, DATA_DIR, Core, ev, wait_for
from e2e.lib import HOME, PYTHON
from e2e.report import Skip

AREA = "proc_pty"
MACHINE = "e2e-proc-pty-box"
ALIAS = "e2e-remote"
DISPATCH = "tools/registry.py registry.dispatch (core_support.TOOL_SCRIPT, the in-process path an agent turn takes)"
# ~6 s of output: a counter line every 0.2 s.
COUNTER = "i=0; while [ $i -lt 30 ]; do echo tick$i; i=$((i+1)); sleep 0.2; done"
# A holder that opens one Pool bridge, spawns the job through the real hw_proc_start handler and keeps the
# connection alive, so the check has a live gateway-side bridge ssh to kill mid-flight.
HOLDER = "/tmp/horos-m5-holder.py"
HOLDER_JSON = "/tmp/horos-m5-holder.json"
HOLDER_SCRIPT = (
    "import sys, time\n"
    "sys.path.insert(0, '/opt/data/plugins')\n"
    "import horos.agent_tools as at\n"
    "from horos.agent import BridgeEnv\n"
    "from horos.store import Inventory\n"
    "at.configure(inventory=Inventory('%s/inventory.yaml'),\n"
    "            env=BridgeEnv('%s/.ssh/config', frozenset({'%s'})))\n"
    "out = at.HANDLERS['hw_proc_start']({'machine': '%s', 'argv': ['sh', '-c', %r]})\n"
    "open('%s', 'w').write(out)\n"
    "time.sleep(60)\n" % (DATA_DIR, HOME, ALIAS, MACHINE, COUNTER, HOLDER_JSON))
SNAPSHOT = (
    'echo "--- home top"; find ~ -mindepth 1 -maxdepth 1 -printf "%m %f\\n" 2>&1 | sort; '
    'echo "--- ~/.horos"; find ~/.horos -printf "%m %p\\n" 2>&1 | sort; '
    'echo "--- systemd user dir"; find ~/.config/systemd -name "*horos*" -printf "%m %p\\n" 2>&1 | sort; '
    'echo "--- user units"; systemctl --user list-units --all --no-legend "horos*" 2>&1; '
    'systemctl --user list-unit-files --no-legend "horos*" 2>&1; '
    'echo "--- bash history"; wc -c ~/.bash_history 2>/dev/null; sha256sum ~/.bash_history 2>/dev/null; '
    'echo "--- socket dir"; ls -1A "$XDG_RUNTIME_DIR" | grep -i horos; true')

def run(ctx):
    c, k, remote, st = ctx.container, Core(ctx.container), Remote(ctx.container), {}

    def need(key):
        if key not in st:
            raise Skip("prerequisite check did not pass (no %s)" % key)
        return st[key]

    def save_snapshot(label, text):
        ctx.report.dir.mkdir(parents=True, exist_ok=True)
        (ctx.report.dir / ("remote-proc-pty-%s.txt" % label)).write_text(text)

    def snap():
        return remote.ok(SNAPSHOT)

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
        st["sha"] = pin(k, c, st["version"], need("bin"), "agentd-proc-pty")
        return ev("machine %s (ssh alias %s, contact on-request); PINNED.json version %s sha256 %s in %s" % (
            MACHINE, ALIAS, st["version"], st["sha"][:16], PINS))

    def install():
        need("sha")
        out = k.cli("agent", "install", MACHINE, "--yes")
        st["installed"] = True
        s = json.loads(k.cli("agent", "status", MACHINE))
        assert (s["contact"], s["agent"]["state"], s["agent"]["unit"]) == ("connected", "installed", "user"), s
        return ev("hw agent install -> %r; status connected/installed, unit=user" % out)

    def proc_bridge_drop():
        need("installed")
        k.root("sh", "-c", "printf '%%s' '%s' | base64 -d > %s && rm -f %s" % (
            base64.b64encode(HOLDER_SCRIPT.encode()).decode(), HOLDER, HOLDER_JSON))
        c.exec(["sh", "-c", "nohup %s %s >/tmp/horos-m5-holder.log 2>&1 &" % (PYTHON, HOLDER)])
        wait_for(lambda: c.exec(["test", "-s", HOLDER_JSON])[0] == 0, "the holder to spawn the job", 30)
        handle = json.loads(c.exec(["cat", HOLDER_JSON])[1])["handle"]
        st["job"] = handle

        def bridge_procs():
            rc, out, _ = c.exec(["pgrep", "-fa", "ssh.*e2e-remote"])
            return out.strip()

        before = bridge_procs()
        assert before, "no live bridge ssh to kill: %r" % before
        rc, out, err = c.exec(["pkill", "-f", "ssh.*e2e-remote"])
        after = bridge_procs()
        assert rc == 0 and after == "", "bridge ssh not killed: pkill rc=%d; before=%r; after=%r" % (rc, before, after)
        poll = k.tool("hw_proc_poll", machine=MACHINE, handle=handle)
        assert poll["running"], "job died with the bridge: %s" % poll
        wait_for(lambda: not k.tool("hw_proc_poll", machine=MACHINE, handle=handle)["running"],
                 "the job to finish after the reconnect", 30)
        poll = k.tool("hw_proc_poll", machine=MACHINE, handle=handle)
        assert poll["exit_code"] == 0, "job did not end cleanly: %s" % poll
        text = k.tool("hw_proc_read", machine=MACHINE, handle=handle)["text"]
        ticks = [ln for ln in text.splitlines() if re.fullmatch(r"tick\d+", ln)]
        assert len(ticks) == 30 and ticks[-1] == "tick29", "spooled ticks %d..%d, expected 30" % (
            len(ticks), len(ticks) - 1)
        return ev("hw_proc_start %s (counter every 0.2 s ~6 s) through a holder that keeps one Pool bridge open; "
                  "killed that bridge ssh inside the container (was: %r); reconnected and hw_proc_poll on the SAME "
                  "handle: running, then exit_code 0; hw_proc_read from offset 0 shows all 30 ticks (output "
                  "continued past the drop) through %s" % (handle, before, DISPATCH))

    def pty_exit_codes():
        need("installed")
        # HISTFILE=/dev/null: bash writes history when the PTY shell exits; the suite must not touch the
        # remote user's ~/.bash_history (the snapshot asserts its size+sha256 before == after).
        sid = k.tool("hw_pty_open", machine=MACHINE, env={"HISTFILE": "/dev/null"})["sid"]
        st["sid"] = sid
        false = k.tool("hw_pty_run", machine=MACHINE, sid=sid, command="false")
        true = k.tool("hw_pty_run", machine=MACHINE, sid=sid, command="true")
        assert (false["exit_code"], false["done"]) == (1, True), "pty.run false -> %s" % false
        assert (true["exit_code"], true["done"]) == (0, True), "pty.run true -> %s" % true
        sudo = k.tool("hw_pty_run", machine=MACHINE, sid=sid, command="sudo -k; sudo -n -u nobody true")
        if sudo["exit_code"] == 0:
            # This remote's sudoers lets the user run as nobody without a password, so the password-requiring
            # case is su against nobody's locked password instead; it must fail non-zero and be reported.
            sudo = k.tool("hw_pty_run", machine=MACHINE, sid=sid,
                          command="su -s /bin/sh -c true nobody < /dev/null", timeout_s=20)
            assert sudo["exit_code"] != 0, "su -s /bin/sh -c true nobody exited 0: %s" % sudo
            sudo_cmd = "su -s /bin/sh -c true nobody < /dev/null"
        else:
            sudo_cmd = "sudo -k; sudo -n -u nobody true"
        assert sudo["done"], "sudo case not done: %s" % sudo
        k.tool("hw_pty_run", machine=MACHINE, sid=sid, command="echo PTYMARK42")
        screen = k.tool("hw_pty_screen", machine=MACHINE, sid=sid)
        text = "\n".join(screen["rows"])
        assert "PTYMARK42" in text, "snapshot lacks the last command's output: %r" % text
        assert "\x1b" not in text and not re.search(r"[\x00-\x08\x0b-\x1f]", text), "ANSI/control chars in snapshot"
        return ev("pty.open %s; pty.run 'false' -> exit_code 1, 'true' -> 0 (done); asserted '%s' -> exit_code %d "
                  "(non-zero, done) on a remote whose user has passwordless sudo (sudo -n -u nobody true exits 0 "
                  "there, so the password-requiring case is su against nobody's locked password); hw_pty_screen "
                  "shows PTYMARK42 with no ANSI escapes or control chars" % (sid, sudo_cmd, sudo["exit_code"]))
    def pty_gateway_restart():
        need("installed")
        sid = need("sid")
        rc, out, err = c.exec(["hermes", "gateway", "restart"])
        assert rc == 0, "hermes gateway restart -> rc=%d %s" % (rc, (err or out).strip()[-300:])
        c._cookie = None  # the restart invalidates the session; http() must sign in again

        def served():
            try:
                return c.http("GET", "/api/plugins/horos/entities")[0] == 200
            except OSError:
                return False

        wait_for(served, "the gateway to serve horos routes after restart", 180)
        res = k.tool("hw_pty_run", machine=MACHINE, sid=sid, command="echo ALIVE")
        assert res["exit_code"] == 0 and "ALIVE" in res["output"], "session died with the gateway: %s" % res
        return ev("hermes gateway restart (the way the harness starts it); hw_pty_run 'echo ALIVE' on the SAME sid %s "
                  "-> exit_code 0 with ALIVE in the output: the session survived" % sid)

    def pty_close():
        need("installed")
        sid = need("sid")
        closed = k.tool("hw_pty_close", machine=MACHINE, sid=sid)
        assert closed["closed"] is True, closed
        reuse = k.tool("hw_pty_run", machine=MACHINE, sid=sid, command="true")
        assert reuse.get("code") == "not_found", "closed session still answers: %s" % reuse
        job = k.tool("hw_proc_poll", machine=MACHINE, handle=need("job"))
        assert not job["running"] and job["exit_code"] == 0, "the counter job is still around: %s" % job
        return ev("hw_pty_close %s -> closed; reuse -> not_found; the counter job ended (exit_code 0), so nothing "
                  "is left running. proc.list/pty.list have no hw_ tool in the M5 surface (spec 9.2 lists the nine "
                  "tools), so emptiness is proven by the job's ended state and the closed session" % sid)

    def uninstall():
        need("installed")
        out = k.cli("agent", "uninstall", MACHINE, "--yes")
        st["installed"] = False
        s = json.loads(k.cli("agent", "status", MACHINE))
        assert (s["contact"], s["agent"]["state"]) == ("on-request", "none"), s
        return ev("hw agent uninstall -> %r; record left connected (agent none)" % out)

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

    def snapshot_after():
        after = snap()
        save_snapshot("after", after)
        before = need("before")
        assert after == before, "remote changed:\n--- before\n%s\n--- after\n%s" % (before, after)
        return "snapshot after == snapshot before (%d lines, names+modes identical; remote-proc-pty-after.txt saved)" % \
            after.count("\n")

    try:
        for name, fn in (("remote snapshot before (names+modes), prerequisites", prerequisites),
                         ("machine added, pinned build in the plugin data dir", add_machine),
                         ("install (auto -> user unit) via hermes hw agent install", install),
                         ("counter job survives a killed bridge: same handle, output continues, exit 0", proc_bridge_drop),
                         ("pty.run exit codes, password-required sudo case, screen without ANSI", pty_exit_codes),
                         ("gateway restart: the same PTY session still runs commands", pty_gateway_restart),
                         ("hw_pty_close ends the session; no job left running", pty_close),
                         ("uninstall via hermes hw agent uninstall", uninstall),
                         ("machine retired, pins removed", cleanup),
                         ("remote snapshot after equals before", snapshot_after)):
            ctx.check(AREA, name, fn)
    finally:
        if st.get("installed") or MACHINE in k.rows():
            cleanup()