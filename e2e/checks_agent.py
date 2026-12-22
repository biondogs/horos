"""Agent: horos-agentd (R2-01 M1) and agent.py (M2) against the real remote, driven from inside the container.

The daemon runs from a mktemp dir with HOME inside it; the real remote home is never written. The checks run in order and
share state; a failed prerequisite makes the dependent checks SKIP (never a silent pass).
"""
import json
import os
from pathlib import Path

from e2e.agent_remote import Remote, sha256_file
from e2e.lib import HOME, PYTHON, REPO, docker
from e2e.report import Skip

DRIVER_DEST = "/tmp/agent_driver.py"
BIN_ENV = "HOROS_E2E_AGENTD_BIN"
BIN_FALLBACK = REPO / "e2e-out" / "agentd-linux" / "horos-agentd"
AREA = "agent"


def local_binary():
    path = Path(os.environ.get(BIN_ENV) or BIN_FALLBACK)
    if not path.is_file():
        raise Skip("no agentd binary: set %s to an x86_64-linux horos-agentd (e2e/build_agentd_linux.sh <outdir> "
                   "builds one); %s is also tried" % (BIN_ENV, BIN_FALLBACK))
    return path


def run(ctx):
    c, remote, st = ctx.container, Remote(ctx.container), {}

    def need(key):
        if key not in st:
            raise Skip("prerequisite check did not pass (no %s)" % key)
        return st[key]

    def drive(scenario, **extra):
        args = {"cfg": HOME + "/.ssh/config", "bin": need("bin"), "pin": need("sha"), **extra}
        rc, out, err = c.exec([PYTHON, DRIVER_DEST, scenario, json.dumps(args)], timeout=180)
        assert rc == 0 and out.strip(), "driver %s -> rc=%d\n%s" % (scenario, rc, (err or out)[-800:])
        return json.loads(out.strip().splitlines()[-1])

    def failure(result, code, rule=None):
        e = result.get("err")
        assert e, "expected error %s, got %s" % (code, json.dumps(result)[:300])
        assert e["code"] == code, "expected %s, got %s: %s" % (code, e["code"], e["message"])
        if rule:
            assert (e["data"] or {}).get("rule") == rule, "expected rule %s, got %s" % (rule, e["data"])
        return e

    def save_snapshot(label, text):
        ctx.report.dir.mkdir(parents=True, exist_ok=True)
        (ctx.report.dir / ("remote-%s.txt" % label)).write_text(text)

    def snapshot_before():
        st["before"] = remote.snapshot()
        save_snapshot("before", st["before"])
        assert "horos-agentd" not in st["before"], "a horos-agentd socket already exists on the remote:\n" + st["before"]
        return "ssh e2e-remote '<snapshot>' (%d lines; saved as remote-before.txt)\n%s" % (
            st["before"].count("\n"), st["before"][-400:])

    def upload():
        binary = local_binary()
        arch = remote.ok("uname -sm").strip()
        if arch != "Linux x86_64":
            raise Skip("remote is %r; the daemon build is x86_64-linux" % arch)
        local = sha256_file(binary)
        pinned = binary.with_name(binary.name + ".sha256")
        if pinned.is_file():
            assert pinned.read_text().split()[0] == local, "%s does not match the binary" % pinned
        st["workdir"] = remote.make_workdir()
        remote_sha = remote.upload(binary, st["workdir"])
        st["bin"], st["sha"] = st["workdir"] + "/horos-agentd", local
        assert remote_sha == local, "remote sha256 %s != local %s" % (remote_sha, local)
        return "uploaded over ssh stdin to %s; sha256sum remote = local = %s" % (st["bin"], local)

    def start():
        docker("cp", str(Path(__file__).with_name("agent_driver.py")), "%s:%s" % (c.name, DRIVER_DEST))
        rc, out, err = c.exec([PYTHON, DRIVER_DEST, "policies", "{}"])
        assert rc == 0, "container cannot import the plugin client: %s" % (err or out)[-600:]
        st["policies"] = json.loads(out.strip().splitlines()[-1])
        started = remote.start_daemon(need("workdir"), json.dumps(st["policies"]["stale"]))
        st["daemon"] = True
        return "HOME=<workdir>/home horos-agentd run, policy.json = production preset (0600): %s" % started

    def handshake():
        r = drive("handshake")
        first, second, local = r["first"], r["second"], r["local_sha"]
        assert first["protocol"] == 1 and second["protocol"] == 1, "protocol %s/%s" % (first["protocol"], second["protocol"])
        assert first["sha256"] == need("sha") == second["sha256"], "daemon sha %s, pinned %s" % (first["sha256"], need("sha"))
        assert first["policy_sha256"] != local, "daemon already had the client policy; the push was not exercised"
        assert second["policy_sha256"] == local, "policy not applied by the push: daemon has %s, local %s" % (
            second["policy_sha256"], local)
        failure(r["wrong_pin"], "ShaMismatch")
        failure(r["bad_protocol"], "unsupported")
        return "protocol=1 sha256=%s (= pin); policy hash %s... differed (pushed), then equal %s...; wrong pin -> ShaMismatch; " \
               "protocol 2 -> unsupported" % (first["sha256"][:12], first["policy_sha256"][:12], local[:12])

    def sysinfo():
        r = drive("sysinfo")
        h = r["hello"]
        assert h["user"] and h["host"] and r["ping"]["now"] and r["env_refresh"], "incomplete sys.* info: %s" % r
        assert h["home"] == need("workdir") + "/home", "daemon home %s is not the temp home" % h["home"]
        assert "exec.run" in h["caps"] and "fs.read" in h["caps"], "caps %s" % h["caps"]
        return "sys.hello build=%s user=%s host=%s uid=%s home=%s; sys.ping now=%s; env_refresh=%s" % (
            h["build"], h["user"], h["host"], h["uid"], h["home"], r["ping"]["now"], json.dumps(r["env_refresh"])[:120])

    def exec_run():
        r = drive("exec_run")
        assert r["exit_code"] == 0, "printf exited %s" % r["exit_code"]
        assert r["echoed"] == r["sent"], "argv not echoed verbatim:\nsent   %r\nechoed %r" % (r["sent"], r["echoed"])
        return "exec.run printf '%%s\\0' <9 tricky args> echoed byte-for-byte: %r" % r["echoed"]

    def exec_script():
        r = drive("exec_script")
        assert r["raw_exit"] == 0 and r["text_exit"] == 0, "script exits %s/%s" % (r["raw_exit"], r["text_exit"])
        assert r["raw_back_sha"] == r["raw_sent_sha"], "script file differs from the body sent (sha %s vs %s)" % (
            r["raw_back_sha"], r["raw_sent_sha"])
        assert r["text_stdout"] == r["text_expected"], "script output %r != %r" % (r["text_stdout"], r["text_expected"])
        return "body_stream (%d bytes incl. 0xff 0xfe 0x80, quotes, $VARS, backslashes, heredoc EOF) read back from the " \
               "script file sha256=%s identical; text body ran with args, stdout %r" % (
                   r["raw_sent_len"], r["raw_sent_sha"][:16], r["text_stdout"][:60])

    def fs_roundtrip():
        r = drive("fs")
        assert r["write"]["sha256"] == r["sent_sha"] == r["read_sha"] == r["read_payload_sha"], json.dumps(r)[:400]
        e = failure(r["conflict"], "conflict")
        assert r["sha_after_conflict"] == r["sent_sha"], "file changed by a conflicting write"
        assert r["matched"].get("ok", {}).get("sha256") == r["newer_sha"], "matching if_sha256 write failed: %s" % r["matched"]
        return "fs.write -> fs.read sha256=%s (stream payload identical); wrong if_sha256 -> conflict (%s), file unchanged; " \
               "matching if_sha256 write accepted" % (r["sent_sha"][:16], e["message"])

    def stats():
        s = drive("stats")["current"]
        assert s["cpu"]["total_pct"] is not None and s["cpu"]["per_core_pct"], "cpu: %s" % s["cpu"]
        assert s["mem"]["total"] > 0 and s["mem"]["used"] > 0, "mem: %s" % s["mem"]
        assert s["disks"] and all("mount" in d for d in s["disks"]), "disks: %s" % s["disks"]
        return "stats.current cpu=%.1f%% (%d cores) mem=%d/%d disks=%s" % (
            s["cpu"]["total_pct"], len(s["cpu"]["per_core_pct"]), s["mem"]["used"], s["mem"]["total"],
            [d["mount"] for d in s["disks"]][:4])

    def policy_denied_group():
        r = drive("denials")
        client = failure(r["client_group"], "policy_denied", "groups.pty")
        daemon = failure(r["daemon_group"], "policy_denied", "groups.pty")
        failure(r["daemon_sudo"], "policy_denied", "groups.sudo")
        failure(r["daemon_set_policy"], "policy_denied", "caller:sys.set_policy")
        st["denials"] = r
        return "pty.open (group off): client pre-check '%s', daemon '%s'; sudo -> groups.sudo; agent set_policy -> " \
               "caller:sys.set_policy" % (client["message"], daemon["message"])

    def policy_denied_path():
        r = need("denials")
        rule = "paths.deny:~/.horos"
        client = failure(r["client_path"], "policy_denied", rule)
        daemon = failure(r["daemon_path"], "policy_denied", rule)
        failure(r["daemon_traversal"], "policy_denied", rule)
        failure(r["client_write"], "policy_denied", rule)
        return "fs.read ~/.horos/...: client '%s', daemon '%s'; ~/x/../.horos traversal and fs.write denied too" % (
            client["message"], daemon["message"])

    def stop():
        out = remote.stop_daemon(need("workdir"))
        st["daemon"] = False
        assert "EXITED" in out and "SOCKET_GONE" in out, "after SIGTERM: %s" % out
        assert '"event":"stop"' in out, "no stop line in the daemon log: %s" % out
        return "kill -TERM <pid>: " + out.replace("\n", " | ")[:400]

    def delete():
        out = remote.delete_workdir(need("workdir"))
        assert out == "GONE", "temp dir still present: %s" % out
        st.pop("workdir")
        return "rm -rf <workdir> -> " + out

    def snapshot_after():
        after = remote.snapshot()
        save_snapshot("after", after)
        before = need("before")
        assert after == before, "remote changed:\n--- before\n%s\n--- after\n%s" % (before, after)
        return "snapshot after == snapshot before (%d lines, byte-identical; remote-after.txt saved)" % after.count("\n")

    try:
        for name, fn in (("remote snapshot before", snapshot_before),
                         ("binary uploaded over ssh stdin, sha256 verified remotely", upload),
                         ("daemon starts under a temp HOME with a granted policy", start),
                         ("handshake: protocol, pinned sha, policy push", handshake),
                         ("sys.* info (hello, ping, env_refresh)", sysinfo),
                         ("exec.run echoes tricky argv verbatim", exec_run),
                         ("exec.script round-trips a nasty body byte-identically", exec_script),
                         ("fs.write/fs.read sha round trip; if_sha256 conflict", fs_roundtrip),
                         ("stats sample has cpu, mem and disks", stats),
                         ("call in a group the policy turns off -> policy_denied", policy_denied_group),
                         ("path under denied ~/.horos -> policy_denied", policy_denied_path),
                         ("SIGTERM stops the daemon and removes the socket", stop),
                         ("temp dir deleted", delete),
                         ("remote snapshot after equals before", snapshot_after)):
            ctx.check(AREA, name, fn)
    finally:
        remote.force_cleanup(st.get("workdir"))
