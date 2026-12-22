"""Connected health + Agent panel (R2-01 M6, spec 9.1/9.3) against the real remote, driven from inside the container.

The machine is installed with the auto (user) unit, so the gateway's ConnectedMonitor holds a live bridge: heartbeats
land in health.json as stats, /entities and `hw report` carry them, /metrics renders up=1. Then the unit is stopped on
the remote (status leaves up with the monitor's reason), the container's ssh alias is pointed at an unreachable
address without touching the remote (down with ssh's own error), and the Agent panel is driven in the container's
Chromium. The remote is snapshotted (names + modes) before and after; the checks share state, so a failed
prerequisite makes the dependent checks SKIP (never a silent pass).
"""
import json
import os
import re
import time

from e2e import ui_flow as fl
from e2e.agent_remote import Remote
from e2e.checks_lifecycle import PINS, artifact, base_version, pin
from e2e.core_support import BOARD, Core, ev, http_raw, wait_for
from e2e.lib import HOME, WEBAPP_PORT, docker
from e2e.report import Skip
from e2e.ui_browser import Browser

AREA = "health_connected"
MACHINE = "e2e-health-box"
ALIAS = "e2e-remote"
APP = "http://127.0.0.1:%d" % WEBAPP_PORT
HEALTH_JSON = HOME + "/plugin-data/horos/health.json"
SSH_CONFIG = HOME + "/.ssh/config"
SSH_BACKUP = "/tmp/horos-e2e-health-ssh-config.orig"
UNREACHABLE = "192.0.2.1"
REMOTE_HOST = os.environ.get("HOROS_E2E_REMOTE", "").partition("@")[2]
# names + modes of everything the install can leave behind on the remote
SNAPSHOT = (
    'echo "--- ~/.horos"; find ~/.horos -printf "%m %p\\n" 2>&1 | sort; '
    'echo "--- systemd user dir"; find ~/.config/systemd -name "*horos*" -printf "%m %p\\n" 2>&1 | sort; '
    'echo "--- systemd system dir"; find /etc/systemd/system -name "*horos*" -printf "%m %p\\n" 2>&1 | sort; '
    'echo "--- user units"; systemctl --user list-units --all --no-legend "horos*" 2>&1; '
    'systemctl --user list-unit-files --no-legend "horos*" 2>&1; '
    'echo "--- bash history"; wc -c ~/.bash_history 2>/dev/null; sha256sum ~/.bash_history 2>/dev/null; '
    'echo "--- socket dir"; ls -1A "$XDG_RUNTIME_DIR" | grep -i horos; true')
CHEV = "[data-testid=horos-expand][data-entity=%s]" % MACHINE
ROW = "tr[data-entity=%s]" % MACHINE
PANEL = "[data-testid=horos-agent]"


def run(ctx):
    c, k, remote, st = ctx.container, Core(ctx.container), Remote(ctx.container), {}

    def need(key):
        if key not in st:
            raise Skip("prerequisite check did not pass (no %s)" % key)
        return st[key]

    def save_snapshot(label, text):
        ctx.report.dir.mkdir(parents=True, exist_ok=True)
        (ctx.report.dir / ("remote-health-%s.txt" % label)).write_text(text)

    def snap():
        return remote.ok(SNAPSHOT)

    def health():
        return k.entities()[MACHINE]["health"]

    def stored():
        rc, out, _ = c.exec(["cat", HEALTH_JSON])
        return json.loads(out)[MACHINE] if rc == 0 else {}

    def prerequisites():
        remote.ok("true")
        arch = remote.ok("uname -sm").strip()
        if arch != "Linux x86_64":
            raise Skip("remote is %r; the pinned build is x86_64-linux" % arch)
        st["bin"] = artifact("HOROS_E2E_AGENTD_BIN")
        st["before"] = snap()
        save_snapshot("before", st["before"])
        assert "horos-agentd" not in st["before"], "a horos-agentd unit or socket already exists:\n" + st["before"]
        st["linger"] = "Linger=yes" in remote.ok('loginctl show-user "$(id -un)" -p Linger 2>&1; true')
        if not st["linger"]:
            raise Skip("linger is off on the remote: the auto unit would not be a user unit")
        docker("cp", str(ssh_config_backup_src()), "%s:%s" % (c.name, SSH_BACKUP))
        return "snapshot before saved (%d lines); linger on; build %s pinned next" % (st["before"].count("\n"), st["bin"].name)

    def ssh_config_backup_src():
        # the container's own ssh config, copied out so the unreachable-alias step can restore it exactly
        rc, out, _ = c.exec(["sh", "-c", "cat %s" % SSH_CONFIG])
        assert rc == 0
        import tempfile
        from pathlib import Path
        fh = tempfile.NamedTemporaryFile("w", suffix="-ssh-config", delete=False)
        fh.write(out)
        fh.close()
        return fh.name

    def add_install():
        k.cli("add", MACHINE, BOARD, "ssh", "--type", "dev", "--contact", "on-request")
        st["added"] = True
        k.cli("console", MACHINE, "--kind", "ssh", "--ssh-alias", ALIAS)
        st["version"] = base_version()
        st["sha"] = pin(k, c, st["version"], need("bin"), "agentd-base")
        out = k.cli("agent", "install", MACHINE, "--yes")
        st["installed"] = True
        s = k.cli("agent", "status", MACHINE)
        s = json.loads(s)
        assert (s["contact"], s["agent"]["state"], s["agent"]["unit"]) == ("connected", "installed", "user"), s
        rc, out2, err = c.exec(["hermes", "config", "set",
                                "plugins.entries.horos.settings.health_interval_s", "30"])
        assert rc == 0, err or out2
        return ev("hw agent install -> %r; contact=connected unit=user version=%s; health_interval_s=30" % (
            out, st["version"]))

    def up_with_heartbeat_stats():
        need("installed")
        h = wait_for(lambda: health() if health()["status"] == "up" and health().get("stats") else None,
                     "connected status up with a stats sample", 150)
        s = h["stats"]
        assert s.get("cpu") and s.get("mem") and s.get("disks"), "stats lack cpu/mem/disks: %s" % s
        ent = stored()
        assert ent["status"] == "up" and ent.get("stats") and ent.get("stats_at"), ent
        rows = {r["machine"]: r for rs in json.loads(k.cli("report", "--format", "json"))["boards"].values()
                for r in rs}
        rh = rows[MACHINE]["health"]
        assert rh["status"] == "up" and rh["stats"] and rh["stats"]["disks"], rh
        status, ctype, text = http_raw(k.c, "GET", "/api/plugins/horos/metrics")
        assert status == 200 and re.search(r'^horos_machine_up\{machine="%s"[^}]*\} 1$' % MACHINE, text, re.M), text
        return ev("status up with heartbeat; stats cpu/mem/disks present in GET /entities, health.json and hw report "
                  "json; /metrics up=1; sample disks=%d cpus=%d" % (
                      len(s["disks"]), len(s["cpu"].get("per_cpu", []) if isinstance(s["cpu"], dict) else [])))

    def unit_stop_and_recover():
        need("installed")
        t0 = time.monotonic()
        remote.ok("systemctl --user stop horos-agentd")
        st["stopped_at"] = t0
        # ssh still connects, the bridge dies on the socket: 9.1 says exactly degraded with the bridge's reason
        h = wait_for(lambda: health() if health()["status"] == "degraded" and health().get("error") else None,
                     "degraded with a reason after the unit stopped", 180)
        assert re.search(r"sock|horos-agentd|daemon", h["error"]), "reason lacks socket/daemon: %r" % h["error"]
        st["stopped_status"] = h["status"]
        st["stopped_reason"] = h["error"]
        st["stop_took"] = time.monotonic() - t0
        t1 = time.monotonic()
        remote.ok("systemctl --user start horos-agentd")
        wait_for(lambda: health()["status"] == "up" and (health().get("stats") or health().get("error") is None),
                 "up again after the unit restarted", 180)
        st["recovery_s"] = time.monotonic() - t1
        return ev("unit stopped -> status %r with reason %r after %.0f s; unit started -> up again after %.0f s "
                  "(reconnect backoff 5 s doubling, pump every 15 s)" % (
                      h["status"], h["error"], st["stop_took"], st["recovery_s"]))

    def unreachable_alias():
        need("installed")
        # point the container's e2e-remote alias at an unreachable address and break the live bridge so the
        # monitor must reconnect; the remote itself is never touched
        c.exec(["sh", "-c", "sed -i '/Host e2e-remote/,/^$/ s/HostName .*/HostName %s/' %s" % (UNREACHABLE, SSH_CONFIG)])
        c.exec(["sh", "-c", "pkill -f ' bridge' || true"])
        # down exactly: ssh-level failure only (9.1); the wait condition already pins status == "down"
        h = wait_for(lambda: health() if health()["status"] == "down" and health().get("error") else None,
                     "down with ssh's own error once the alias is unreachable", 120)
        assert UNREACHABLE in h["error"] or "timed out" in h["error"], h["error"]
        st["down_error"] = h["error"]
        c.exec(["sh", "-c", "sed -i '/Host e2e-remote/,/^$/ s/HostName .*/HostName %s/' %s" % (REMOTE_HOST, SSH_CONFIG)])
        rc, out, _ = c.exec(["sh", "-c", "sed -n '/Host e2e-remote/,/^$/p' %s | grep -c 'HostName %s' || true" % (SSH_CONFIG, UNREACHABLE)])
        assert out.strip() == "0", "ssh config still points at %s: %s" % (UNREACHABLE, out)
        wait_for(lambda: health()["status"] == "up" and (health().get("stats") or health().get("error") is None),
                 "up again once the alias is restored", 300)
        return ev("alias -> %s and bridge killed -> status down with %r; alias restored -> up again" % (
            UNREACHABLE, h["error"]))

    def agent_panel():
        need("installed")
        with Browser(c, ctx.report.dir) as b:
            fl.enable_desktop_half(b, APP)
            b.click("button,a", "^Horos$", pre=fl.CLEAR)
            b.wait(fl.ready("document.querySelector('[data-testid=horos-table]')"), "inventory table", 90)
            b.wait("!!document.querySelector('%s')" % ROW, "the machine row", 30)
            b.click(CHEV, pre=fl.CLEAR)
            b.wait("document.querySelector('%s').getAttribute('aria-expanded')==='true'" % CHEV, "row expanded", 15)
            b.wait("!!document.querySelector('%s')" % PANEL, "Agent panel", 15)
            b.wait("document.querySelector('%s').textContent.indexOf('installed')>=0 && "
                   "document.querySelector('%s').textContent.indexOf('never')<0" % (PANEL, PANEL),
                   "panel filled with state and a heartbeat", 30)
            text = b.js("document.querySelector('%s').textContent" % PANEL)
            assert st["version"] in text and "user" in text, text[:400]
            pcts = b.js("[].map.call(document.querySelectorAll('[data-testid=horos-agent-disk]'),"
                        "function(e){return Number(e.dataset.pct)})")
            assert pcts and pcts == sorted(pcts, reverse=True), "disks not sorted by %% full: %s" % pcts
            assert b.js("!!document.querySelector('[data-testid=horos-agent-cpu]')") and \
                b.js("!!document.querySelector('[data-testid=horos-agent-mem]')"), "no cpu/mem in the panel"
            # C11: the CPU chart has its series (two heartbeats) or says it is still collecting; a series always has a path
            chart = "%s [data-testid=horos-chart-cpu]" % PANEL
            b.wait("(function(){var c=document.querySelector('%s');return !!c&&(Number(c.dataset.points)>=2||"
                   "document.querySelector('%s').textContent.indexOf('collecting history')>=0)})()" % (chart, PANEL),
                   "the CPU chart with a series, or collecting history", 90)
            points = b.js("Number(document.querySelector('%s').dataset.points)" % chart)
            assert points < 2 or b.js("!!document.querySelector('%s path')" % chart), "a %d-point series drew no path" % points
            shot = b.shot("hc-1-agent-panel")
            b.click("[data-testid=horos-agent-logtail]", pre=fl.CLEAR)
            b.wait("document.querySelector('[data-testid=horos-agent-logout]').textContent.length>0 && "
                   "document.querySelector('[data-testid=horos-agent-logout]').textContent!=='(no log lines)'",
                   "log tail lines", 30)
            log = b.js("document.querySelector('[data-testid=horos-agent-logout]').textContent")
            shot2 = b.shot("hc-2-agent-panel-logtail")
            # C11: the row's CPU bar shows GET /entities' cpu.total_pct to one decimal. Refresh re-renders the row, so the
            # page's read lies between the two reads taken here (a heartbeat may land in between).
            meter = "%s [data-testid=horos-meter][data-kind=cpu]" % ROW
            assert b.js("!!document.querySelector('%s')" % meter), "no CPU meter in the machine row"

            def meter_agrees():
                want = [health()["stats"]["cpu"]["total_pct"]]
                b.js("document.querySelector('%s').setAttribute('data-e2e-seen','1')" % meter)
                b.click("[data-testid=horos-refresh]", pre=fl.CLEAR)
                b.wait("(function(){var m=document.querySelector('%s');return !!m&&!m.hasAttribute('data-e2e-seen')})()" % meter,
                       "the row re-rendered by Refresh", 30)
                got = float(b.js("document.querySelector('%s').dataset.pct" % meter))
                want.append(health()["stats"]["cpu"]["total_pct"])
                return (got, want) if any(abs(got - w) <= 0.05 + 1e-9 for w in want) else None

            got, want = wait_for(meter_agrees, "the row's CPU meter at GET /entities' cpu.total_pct to one decimal", 90)
            return ev("Agent panel: state=installed version=%s unit=user, heartbeat shown, disks sorted %% full %s, "
                      "CPU chart %s, row CPU meter %.1f%% of /entities %s, Log tail rendered %d lines; screenshots %s, %s" % (
                          st["version"], pcts, "%d points" % points if points >= 2 else "collecting history", got, want,
                          len(log.splitlines()), shot, shot2))

    def uninstall_snapshot():
        need("installed")
        out = k.cli("agent", "uninstall", MACHINE, "--yes")
        st["installed"] = False
        after = snap()
        save_snapshot("after", after)
        assert after == need("before"), "remote not clean after uninstall:\n--- before\n%s\n--- after\n%s" % (
            need("before"), after)
        return ev("hw agent uninstall -> %r; remote snapshot (names+modes) after == before (%d lines)" % (
            out, after.count("\n")))

    def cleanup():
        c.exec(["sh", "-c", "sed -i '/Host e2e-remote/,/^$/ s/HostName .*/HostName %s/' %s" % (REMOTE_HOST, SSH_CONFIG)])
        if st.get("added"):
            k.end(MACHINE)
            st["added"] = False
        k.root("rm", "-rf", PINS)
        return "machine retired, %s removed, ssh config restored" % PINS

    try:
        for name, fn in (("remote snapshot before (names+modes), prerequisites", prerequisites),
                         ("machine added, build pinned, install (auto user unit), short health interval", add_install),
                         ("up with heartbeat: stats in /entities, health.json, hw report; /metrics up 1", up_with_heartbeat_stats),
                         ("unit stopped -> non-up with reason; unit started -> up (recovery timed)", unit_stop_and_recover),
                         ("ssh alias unreachable in the container -> down with ssh error; restore -> up", unreachable_alias),
                         ("Agent panel in Chromium: state/version/unit/heartbeat, disks sorted, log tail", agent_panel),
                         ("uninstall: remote snapshot after == before", uninstall_snapshot),
                         ("machine retired, pins removed, ssh config restored", cleanup)):
            ctx.check(AREA, name, fn)
    finally:
        if st.get("installed") or "before" in st:
            cleanup()