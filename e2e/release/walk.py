"""Three users who only follow the docs, against disposable machines: walk.py COMMIT BOX_1 BOX_2 (container names of horos-rig-box)."""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

commit, box1, box2 = sys.argv[1:4]
REPO = str(Path(__file__).resolve().parents[2])
AGENTD = os.environ["HOROS_AGENTD_DIR"]
GW = "horos-rv-walk-%d" % os.getpid()
HH = "/opt/data"
failed = 0


def run(*argv, input=None, timeout=240):
    return subprocess.run(argv, capture_output=True, text=True, input=input, timeout=timeout)


def ok(who, what, cond, got=""):
    global failed
    failed += not cond
    print("PASS" if cond else "FAIL", who, "|", what, "" if cond else "| " + str(got)[-500:], flush=True)


def sh(cmd, home=HH, input=None):
    r = run("docker", "exec", "-i", "-u", "hermes", "-w", "/opt/hermes", "-e", "HERMES_HOME=" + home, "-e", "HOME=/opt/data/uh",
            "-e", "PYTHONPATH=/opt/hermes", GW, "sh", "-c", cmd, input=input)
    return r.returncode, (r.stdout + r.stderr).strip()


def typed(cmd, answer, home=HH):
    """The command in a terminal, with an answer typed to its question."""
    return sh("script -qec '%s' /dev/null" % cmd, home, input=answer + "\n")


def tool(name, home=HH, profile=None, **args):
    script = ("import json,sys\nfrom hermes_cli.plugins import get_plugin_manager\nfrom tools.registry import registry\n"
              "get_plugin_manager().discover_and_load()\nr=registry.dispatch(sys.argv[1],json.loads(sys.argv[2]))\n"
              "print('RESULT'+(r if isinstance(r,str) else json.dumps(r)))")
    r = run("docker", "exec", "-u", "hermes", "-w", "/opt/hermes", "-e", "HERMES_HOME=" + home, "-e", "HOME=/opt/data/uh", "-e",
            "PYTHONPATH=/opt/hermes", GW, "/opt/hermes/.venv/bin/python3", "-c", script, name, json.dumps(args))
    line = next((x for x in reversed(r.stdout.splitlines()) if x.startswith("RESULT")), None)
    return json.loads(line[6:]) if line else {"error": "no result: " + r.stderr[-300:]}


def staged(ref, home):
    """INSTALL step 1, staged: export, move the running copy out of plugins/, copy, compare."""
    with tempfile.TemporaryDirectory(prefix="hwalk.", dir="/tmp") as stage:
        subprocess.run("git -C '%s' archive %s horos/ | tar -x -C %s" % (REPO, ref, stage), shell=True, check=True)
        run("docker", "exec", GW, "sh", "-c", "mkdir -p %s/plugins %s/plugin-backups && if test -e %s/plugins/horos; then mv %s/plugins/horos "
            "%s/plugin-backups/horos.bak-%s; fi" % (home, home, home, home, home, ref))
        run("docker", "cp", stage + "/horos", "%s:%s/plugins/horos" % (GW, home))
        run("docker", "cp", "%s:%s/plugins/horos" % (GW, home), stage + "/check")
        same = run("diff", "-r", stage + "/horos", stage + "/check").returncode == 0
    run("docker", "exec", GW, "chown", "-R", "hermes:hermes", HH)
    return same


def ip(name):
    return run("docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", name).stdout.strip()


def upgrader():
    who, coder = "upgrade from 2.4.1", HH + "/profiles/coder"
    ok(who, "2.4.1 installed", staged("v2.4.1", HH))
    sh("hermes hw add web-01 lab ssh --type staging && hermes hw console web-01 --kind ssh --ssh-alias web-01")
    rc, out = sh("hermes hw agent install web-01 --yes")
    ok(who, "a staging machine connected under 2.4.1", rc == 0, out)
    ok(who, "2.4.1 let an agent run commands there", tool("hw_exec", machine="web-01", argv=["true"]).get("exit_code") == 0)
    sh("hermes profile create coder --clone --no-alias")
    before = sh("sha256sum %s/plugin-data/horos/inventory.yaml" % HH)[1]
    rc, out = sh("grep -H '^version' %s/plugins/horos/plugin.yaml %s/profiles/*/plugins/horos/plugin.yaml" % (HH, HH))
    ok(who, "the guide's command lists both copies", out.count("2.4.1") == 2, out)
    ok(who, "both copies updated and byte-identical", staged(commit, HH) and staged(commit, coder))
    rc, out = sh("hermes hw list")
    ok(who, "the machine is still there and connected, its old policy still stored", "connected" in out and "policy=operate" in out
       and "limits agents to reading" in out, out)
    ok(who, "the inventory file is unchanged", sh("sha256sum %s/plugin-data/horos/inventory.yaml" % HH)[1] == before)
    for name, args in (("hw_exec", {"argv": ["true"]}), ("hw_write", {"path": "/tmp/walk", "content": "x"}), ("hw_script", {"body": "true"}),
                       ("hw_proc_start", {"argv": ["true"]}), ("hw_pty_open", {})):
        r = tool(name, machine="web-01", **args)
        ok(who, name + " is refused on staging under the policy 2.4.1 stored", "level staging" in r.get("error", ""), r)
    ok(who, "reading still works there", "sample" in tool("hw_stats", machine="web-01") and "text" in tool(
        "hw_read", machine="web-01", path="/etc/hostname"))
    rc, out = sh("hermes -p coder hw list")
    ok(who, "the other profile is told what to do", "shared_with" in out and "web-01" not in out, out)
    sh("hermes -p default config set plugins.entries.horos.settings.shared_with '[\"coder\"]'")
    ok(who, "after the guide's command it sees the machine again", "web-01" in sh("hermes -p coder hw list")[1])
    rc, out = sh("hermes hw type web-01 dev")
    r = tool("hw_exec", machine="web-01", argv=["hostname"])
    ok(who, "after hw type dev agents can act again", rc == 0 and r.get("stdout", "").strip() == box1, (out, r))


def first_time():
    who, home = "first-time user", HH + "/profiles/fresh"
    sh("hermes profile create fresh --no-alias --no-credentials")
    ok(who, "installed, staged", staged(commit, home))
    rc, out = sh("hermes plugins enable horos", home)
    ok(who, "enabled", rc == 0, out)
    rc, out = sh("hermes hw list", home)
    ok(who, "an empty list says what to do next", "hw add" in out, out)
    run("docker", "exec", GW, "sh", "-c", "mkdir -p %s/plugin-data/horos && cp -r %s/plugin-data/horos/agentd %s/plugin-data/horos/ && chown -R "
        "hermes:hermes %s" % (home, HH, home, home))
    rc1, o1 = sh("hermes hw add lab-02 lab ssh --type dev", home)
    rc2, o2 = sh("hermes hw console lab-02 --kind ssh --ssh-alias lab-02", home)
    rc3, o3 = typed("hermes hw agent install lab-02", "y", home)
    ok(who, "the install question names user, host and port", "tester@%s:22" % ip(box2) in o3, o3)
    ok(who, "the machine is connected after y", (rc1, rc2) == (0, 0) and "installed" in o3 and "connected" in sh("hermes hw list", home)[1], o1 + o2 + o3)
    r = tool("hw_exec", home, machine="lab-02", argv=["hostname"])
    ok(who, "an agent runs hostname on it", r.get("stdout", "").strip() == box2, r)


def careless():
    who, home = "careless user", HH + "/profiles/fresh"
    rc, out = sh("hermes hw contact lab-2 watched", home)
    ok(who, "a mistyped machine is named, nothing breaks", rc != 0 and "lab-2" in out and "Traceback" not in out, out)
    rc, out = sh("hermes hw agent install lab-02 --yes", home)
    ok(who, "installing twice leaves it connected", "Traceback" not in out and "connected" in sh("hermes hw list", home)[1], out)
    rc, out = typed("hermes hw retire lab-02", "n", home)
    ok(who, "answering n to retire changes nothing", "nothing changed" in out and "lab-02" in sh("hermes hw list", home)[1], out)
    rc, out = typed("hermes hw agent uninstall lab-02", "", home)
    ok(who, "pressing Enter at the uninstall question changes nothing", "nothing changed" in out and "connected" in sh("hermes hw list", home)[1], out)
    a = [subprocess.Popen(["docker", "exec", "-u", "hermes", "-e", "HERMES_HOME=" + home, "-e", "HOME=/opt/data/uh", GW, "hermes", "hw", "type",
                           "lab-02", t], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True) for t in ("staging", "staging")]
    outs = [p.communicate(timeout=120)[0] for p in a]
    ok(who, "the same command twice at once does no harm", "\tstaging\t" in sh("hermes hw list", home)[1] and "Traceback" not in "".join(outs), outs)
    r = tool("hw_exec", home, machine="lab-02", argv=["true"])
    ok(who, "the changed type counts at once", "level staging" in r.get("error", ""), r)
    r = tool("hw_type", home, machine="lab-02", type="dev")
    ok(who, "asking the agent to change it back is refused with the command", "hermes hw type lab-02 dev" in r.get("error", ""), r)
    sh("sed -i 's/HostName %s/HostName 192.0.2.1/' ~/.ssh/config" % ip(box2), home)
    r = tool("hw_stats", home, machine="lab-02")
    ok(who, "a wrong address gives an error, not the old machine", "error" in r, r)
    rc, out = sh("hermes hw bind default web-01x", home)
    ok(who, "binding to a machine that does not exist is refused", rc != 0 and "Traceback" not in out, out)
    sh("sed -i 's/HostName 192.0.2.1/HostName %s/' ~/.ssh/config" % ip(box2), home)
    rc, out = typed("hermes hw retire lab-02", "y", home)
    ok(who, "answering y to retire removes the helper and the machine", "lab-02" not in sh("hermes hw list", home)[1].replace("hw add", "")
       and run("docker", "exec", box2, "sh", "-c", "ls -d /home/tester/.horos").returncode != 0, out)


try:
    run("docker", "run", "-d", "--init", "--name", GW, "--entrypoint", "sleep", "nousresearch/hermes-agent:v1.1.1", "infinity")
    run("docker", "exec", GW, "mkdir", "-p", HH + "/plugins", HH + "/uh/.ssh", HH + "/plugin-data/horos")
    run("docker", "cp", AGENTD, GW + ":" + HH + "/plugin-data/horos/agentd")
    run("docker", "cp", "/tmp/horos-rig/key", GW + ":" + HH + "/uh/.ssh/key")
    config = "".join("Host %s\n  HostName %s\n  User tester\n  IdentityFile /opt/data/uh/.ssh/key\n  IdentitiesOnly yes\n  StrictHostKeyChecking "
                     "accept-new\n  UserKnownHostsFile /opt/data/uh/.ssh/known_hosts\n" % (n, ip(b)) for n, b in (("web-01", box1), ("lab-02", box2)))
    run("docker", "exec", "-i", GW, "sh", "-c", "cat > %s/uh/.ssh/config" % HH, input=config)
    run("docker", "exec", "-i", GW, "sh", "-c", "cat > %s/config.yaml" % HH, input="plugins:\n  enabled: [horos]\n")
    run("docker", "exec", GW, "sh", "-c", "chown -R hermes:hermes %s; chmod 700 %s/uh/.ssh; chmod 600 %s/uh/.ssh/*" % (HH, HH, HH))
    for part in (upgrader, first_time, careless):
        try:
            part()
        except Exception as exc:  # noqa: BLE001 - one user's trouble must not hide the others
            ok(part.__name__, "ran to its end", False, "%s: %s" % (type(exc).__name__, exc))
finally:
    run("docker", "rm", "-f", "-v", GW)
print("RESULT walk failed", failed)
