"""Lifecycle: agent install, upgrade, uninstall (R2-01 M3) against the real remote, driven from inside the container.

Every step goes through the operator CLI `hermes hw agent ...` except one install through the dashboard route with the
real session. The harness pins the build artifacts in the container's plugin data dir (PINNED.json + binaries); the
remote is snapshotted before and after, and again after the first uninstall. The checks share state: a failed
prerequisite makes the dependent checks SKIP (never a silent pass).
"""
import hashlib
import json
import os
import re
import shutil
import tempfile
from pathlib import Path

from e2e.agent_remote import Remote
from e2e.core_support import BOARD, DATA_DIR, Core, ev
from e2e.lib import HOME, PYTHON, REPO, docker
from e2e.report import Skip

AREA = "lifecycle"
MACHINE = "e2e-lifecycle-box"
ALIAS = "e2e-remote"
PINS = DATA_DIR + "/agentd"
AUDIT = DATA_DIR + "/console-audit.jsonl"
DRIVER_DEST = "/tmp/agent_driver.py"
BIN_ENV, UP_ENV = "HOROS_E2E_AGENTD_BIN", "HOROS_E2E_AGENTD_UPGRADE_BIN"
UP_TAG = "e2eup"
TARGET = "x86_64-unknown-linux-musl"
SNAPSHOT = (
    'echo "--- ~/.horos"; find ~/.horos 2>&1 | sort; '
    'echo "--- systemd user dir"; find ~/.config/systemd -name "*horos*" 2>&1 | sort; '
    'echo "--- systemd system dir"; find /etc/systemd/system -name "*horos*" 2>&1 | sort; '
    'echo "--- user units"; systemctl --user list-units --all --no-legend "horos*" 2>&1; '
    'systemctl --user list-unit-files --no-legend "horos*" 2>&1; '
    'echo "--- system units"; systemctl list-units --all --no-legend "horos*" 2>&1; '
    'systemctl list-unit-files --no-legend "horos*" 2>&1; '
    'echo "--- socket dir"; ls -1A "$XDG_RUNTIME_DIR" | grep -i horos; true')
ACTIVE = 'systemctl %s list-units --no-legend "horos-agentd*" 2>&1; true'
# ssh -O check against the gateway's control path (agent.mux_options) for the test alias; run as the hermes user.
MUX_CHECK = (
    "import subprocess,sys;sys.path.insert(0,'/opt/data/plugins');from horos import agent\n"
    "o=agent.mux_options(agent.destination(sys.argv[1],sys.argv[2]))\n"
    "if 'ControlPath=none' in o: sys.exit('MUXOFF no safe control dir: agent.mux_dir() is None')\n"
    "r=subprocess.run(['ssh','-F',sys.argv[1],*o,'-O','check','--',sys.argv[2]],capture_output=True,text=True)\n"
    "print('RC=%d %s %s'%(r.returncode,o[3],(r.stdout+r.stderr).strip()))")


def artifact(env):
    path = Path(os.environ.get(env, ""))
    if not path.is_file():
        raise Skip("no agentd build: set %s to an x86_64-linux horos-agentd (e2e/build_agentd_linux.sh <outdir>; "
                   "HOROS_AGENTD_BUILD_TAG=%s for the upgrade build)" % (env, UP_TAG))
    return path


def base_version():
    return re.search(r'^version = "([^"]+)"', (REPO / "agentd" / "Cargo.toml").read_text(), re.M).group(1)


def dirname(version, sha):
    return "%s-%s" % (version.replace("+", "-"), sha[:8])


def pin(k, c, version, binary, name):
    """PINNED.json + the binary into the container's plugin data dir, owned by the gateway user."""
    sha = hashlib.sha256(binary.read_bytes()).hexdigest()
    tmp = Path(tempfile.mkdtemp(prefix="horos-e2e-pins-"))
    try:
        shutil.copyfile(binary, tmp / name)
        (tmp / "PINNED.json").write_text(json.dumps({"version": version, "targets": {TARGET: {"sha256": sha, "file": name}}}))
        k.root("sh", "-c", "rm -rf /tmp/pins && mkdir -p /tmp/pins")
        docker("cp", str(tmp) + "/.", "%s:/tmp/pins" % c.name)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    k.root("sh", "-c", "mkdir -p %s && cp /tmp/pins/* %s/ && chown -R hermes:hermes %s && rm -rf /tmp/pins" % (PINS, PINS, DATA_DIR))
    return sha


def run(ctx):
    c, k, remote, st = ctx.container, Core(ctx.container), Remote(ctx.container), {}

    def need(key):
        if key not in st:
            raise Skip("prerequisite check did not pass (no %s)" % key)
        return st[key]

    def save_snapshot(label, text):
        ctx.report.dir.mkdir(parents=True, exist_ok=True)
        (ctx.report.dir / ("remote-lifecycle-%s.txt" % label)).write_text(text)

    def snap():
        return remote.ok(SNAPSHOT)

    def status():
        return json.loads(k.cli("agent", "status", MACHINE))

    def audit_lines():
        rc, out, _ = c.exec(["cat", AUDIT])
        return [json.loads(ln) for ln in out.splitlines()] if rc == 0 else []

    def units_active(scope):
        out = remote.ok(ACTIVE % scope)
        assert re.search(r"horos-agentd\S*\.service\s+loaded\s+active\s+running", out), "no active horos unit (%s): %s" % (scope, out)
        return out.strip()

    def prerequisites():
        remote.ok("true")
        arch = remote.ok("uname -sm").strip()
        if arch != "Linux x86_64":
            raise Skip("remote is %r; the pinned builds are x86_64-linux" % arch)
        st["bin"], st["up"] = artifact(BIN_ENV), artifact(UP_ENV)
        st["before"] = snap()
        save_snapshot("before", st["before"])
        assert "horos-agentd" not in st["before"], "a horos-agentd unit or socket already exists:\n" + st["before"]
        st["linger"] = "Linger=yes" in remote.ok('loginctl show-user "$(id -un)" -p Linger 2>&1; true')
        st["sudo"] = remote.sh("sudo -n true")[0] == 0
        docker("cp", str(Path(__file__).with_name("agent_driver.py")), "%s:%s" % (c.name, DRIVER_DEST))
        return "snapshot before saved (%d lines); linger=%s passwordless sudo=%s; builds %s, %s" % (
            st["before"].count("\n"), st["linger"], st["sudo"], st["bin"].name, st["up"].name)

    def add_machine():
        k.cli("add", MACHINE, BOARD, "ssh", "--type", "dev", "--contact", "on-request")
        k.cli("console", MACHINE, "--kind", "ssh", "--ssh-alias", ALIAS)
        st["added"], st["version"] = True, base_version()
        st["sha"] = pin(k, c, st["version"], need("bin"), "agentd-base")
        return "machine %s (ssh alias %s, contact on-request); PINNED.json version %s sha256 %s in %s" % (
            MACHINE, ALIAS, st["version"], st["sha"][:16], PINS)

    def install_auto():
        if not need("linger"):
            raise Skip("linger is off on the remote: the auto unit would not be a user unit")
        need("sha")
        out = k.cli("agent", "install", MACHINE, "--yes")
        st["installed"] = True
        s = status()
        a = s["agent"]
        assert out.endswith("(user unit, run as %s)" % a["run_as"]), "install printed %r" % out
        assert (s["contact"], a["state"], a["unit"], a["version"], a["sha256"]) == ("connected", "installed", "user", st["version"], st["sha"]), s
        unit = units_active("--user")
        st["bin_path"], st["old_dir"] = a["bin"], dirname(st["version"], st["sha"])
        beat = json.loads(c.exec([PYTHON, DRIVER_DEST, "stats", json.dumps(
            {"cfg": HOME + "/.ssh/config", "bin": a["bin"], "pin": st["sha"]})])[1].strip().splitlines()[-1])["current"]
        assert beat["mem"]["total"] > 0, "stats.current gave no sample: %s" % beat
        return ev("hw agent install -> %r; status installed/connected, unit=user, version=%s; remote: %s; live stats.current "
                  "through the bridge mem total=%d" % (out, a["version"], unit, beat["mem"]["total"]))

    def mux_master():
        need("installed")
        rc, out, err = c.exec([PYTHON, "-c", MUX_CHECK, HOME + "/.ssh/config", ALIAS])
        assert "MUXOFF" not in out + err, "no ControlMaster possible: %s" % (out + err).strip()[-300:]
        line = next((ln for ln in out.splitlines() if ln.startswith("RC=")), None)
        assert line and line.startswith("RC=0 "), "ssh -O check found no live master (rc=%d): %s" % (rc, (out + err).strip()[-300:])
        return ev("ssh -F <cfg> <agent.mux_options> -O check -- %s as the hermes user: %s (a master from the install's ssh steps is live)" % (ALIAS, line))

    def upgrade():
        need("installed")
        up = need("up")
        st["up_version"] = "%s+%s" % (st["version"], UP_TAG)
        st["up_sha"] = pin(k, c, st["up_version"], up, "agentd-up")
        stale = status()["agent"]["state"]
        assert stale == "update-available", "new pin not noticed: state %s" % stale
        out = k.cli("agent", "upgrade", MACHINE, "--yes")
        a = status()["agent"]
        assert (a["state"], a["version"], a["sha256"]) == ("installed", st["up_version"], st["up_sha"]), a
        new_dir = dirname(st["up_version"], st["up_sha"])
        listing = remote.ok("ls -1 ~/.horos/agentd").split()
        assert new_dir in listing and st["old_dir"] not in listing, "version dirs after upgrade: %s" % listing
        units_active("--user")
        return ev("pin changed -> state update-available; hw agent upgrade -> %r; version %s -> %s; ~/.horos/agentd now %s "
                  "(old %s removed); user unit active" % (out, st["version"], a["version"], listing, st["old_dir"]))

    def uninstall():
        need("installed")
        out = k.cli("agent", "uninstall", MACHINE, "--yes")
        st["installed"] = False
        s = status()
        assert (s["contact"], s["agent"]["state"]) == ("on-request", "none"), s
        after = snap()
        assert after == need("before"), "remote not clean after uninstall:\n--- before\n%s\n--- after\n%s" % (st["before"], after)
        return ev("hw agent uninstall -> %r; record left connected (contact on-request, agent none); remote snapshot == before" % out)

    def install_system():
        if not need("sha") or not st["sudo"]:
            raise Skip("no passwordless sudo on the remote (sudo -n true failed)")
        need("up_sha")
        base = "/api/plugins/horos/machines/%s/agent/" % MACHINE
        unseen = c.http("POST", base + "install", {"confirm": True, "unit": "system"})
        assert unseen == (409, {"detail": "destination_changed"}), "install without a destination -> %s %s" % unseen
        assert snap() == need("before"), "a refused install left a trace on the remote"
        status_code, shown = c.http("GET", base + "status")
        assert status_code == 200 and shown["destination"], "agent status -> %s %s" % (status_code, str(shown)[:300])
        status_code, body = c.http("POST", base + "install",
                                   {"confirm": True, "unit": "system", "destination": shown["destination"]})
        assert status_code == 200, "dashboard install -> %s %s" % (status_code, str(body)[:300])
        st["installed"] = True
        assert (body["state"], body["unit"], body["version"]) == ("installed", "system", st["up_version"]), body
        unit = units_active("")
        s = status()
        assert s["contact"] == "connected", s
        out = k.cli("agent", "uninstall", MACHINE, "--yes")
        st["installed"] = False
        after = snap()
        assert after == need("before"), "remote not clean after the system uninstall:\n" + after
        return ev("POST .../agent/install without the destination -> 409, remote untouched; with the one the status route "
                  "shows, {unit: system} -> 200 %s; system unit: %s; "
                  "uninstall -> %r; remote snapshot == before" % (json.dumps({k_: body[k_] for k_ in ("state", "unit", "version", "run_as")}), unit, out))

    def refused():
        need("added")
        before_lines = [ln for ln in audit_lines() if ln["event"] == "refused"]
        k.cli("lock", MACHINE, "frozen")
        try:
            rc, out, err = k.cli_rc("agent", "install", MACHINE, "--yes")
        finally:
            k.cli("lock", MACHINE, "none")
        assert rc != 0 and "frozen" in err, "frozen install should be refused: rc=%d %s" % (rc, out + err)
        assert snap() == need("before"), "a refused install left a trace on the remote"
        new = [ln for ln in audit_lines() if ln["event"] == "refused"][len(before_lines):]
        assert len(new) == 1 and (new[0]["operation"], new[0]["entity_id"]) == ("install", MACHINE), new
        return ev("frozen record: hw agent install -> rc=%d %r; remote snapshot == before; audit line %s" % (
            rc, err.strip(), json.dumps(new[0], sort_keys=True)))

    def snapshot_after():
        after = snap()
        save_snapshot("after", after)
        assert after == need("before"), "remote changed:\n--- before\n%s\n--- after\n%s" % (st["before"], after)
        return "snapshot after == snapshot before (%d lines, byte-identical; remote-lifecycle-after.txt saved)" % after.count("\n")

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
        for name, fn in (("remote snapshot before, prerequisites", prerequisites),
                         ("machine added, builds pinned in the plugin data dir", add_machine),
                         ("install (auto -> user unit): installed, heartbeat", install_auto),
                         ("ssh reuses a ControlMaster channel", mux_master),
                         ("upgrade to the e2eup build: version changes, old dir removed", upgrade),
                         ("uninstall: record leaves connected, remote clean", uninstall),
                         ("install --unit system through the dashboard route, then uninstall", install_system),
                         ("refused install (frozen) leaves no trace, audits 'refused'", refused),
                         ("machine retired, pins removed", cleanup),
                         ("remote snapshot after equals before", snapshot_after)):
            ctx.check(AREA, name, fn)
    finally:
        if st.get("installed") or st.get("added"):
            cleanup()
