"""--force-forget used for real in a Hermes container: forget.py COMMIT BOX (container name of a horos-rig-box)."""
import os
import subprocess
import sys
import tempfile
from pathlib import Path

commit, box = sys.argv[1:3]
REPO = str(Path(__file__).resolve().parents[2])
AGENTD = os.environ["HOROS_AGENTD_DIR"]
GW, HH = "horos-rv-forget-%d" % os.getpid(), "/opt/data"
failed = 0


def run(*argv, input=None):
    return subprocess.run(argv, capture_output=True, text=True, input=input, timeout=240)


def ok(what, cond, got=""):
    global failed
    failed += not cond
    print("PASS" if cond else "FAIL", what, "" if cond else "| " + str(got)[-600:], flush=True)


def sh(cmd, input=None):
    r = run("docker", "exec", "-i", "-u", "hermes", "-w", "/opt/hermes", "-e", "HERMES_HOME=" + HH, "-e", "HOME=/opt/data/uh",
            "-e", "PYTHONPATH=/opt/hermes", GW, "sh", "-c", cmd, input=input)
    return r.returncode, (r.stdout + r.stderr).strip()


def typed(cmd, answer):
    return sh("script -qec '%s' /dev/null" % cmd, input=answer + "\n")


def listed():
    return sh("hermes hw list")[1]


def helper():
    return run("docker", "exec", box, "sh", "-c", "pgrep -f '[h]oros-agentd' >/dev/null && ls -d /home/tester/.horos").returncode == 0


def entry(on):
    run("docker", "exec", "-u", "hermes", "-i", GW, "sh", "-c", "cat > /opt/data/uh/.ssh/config", input=CONFIG if on else "Host other\n  HostName 192.0.2.9\n")


def connect():
    entry(True)
    if "box-1" not in listed():
        sh("hermes hw add box-1 lab ssh --type dev && hermes hw console box-1 --kind ssh --ssh-alias box-1")
    rc, out = sh("hermes hw agent install box-1 --yes")
    return rc == 0 and "connected" in listed() and helper(), out


try:
    ip = run("docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", box).stdout.strip()
    CONFIG = ("Host box-1\n  HostName %s\n  User tester\n  IdentityFile /opt/data/uh/.ssh/key\n  IdentitiesOnly yes\n  StrictHostKeyChecking "
              "accept-new\n  UserKnownHostsFile /opt/data/uh/.ssh/known_hosts\n" % ip)
    run("docker", "run", "-d", "--init", "--name", GW, "--entrypoint", "sleep", "nousresearch/hermes-agent:v1.1.1", "infinity")
    run("docker", "exec", GW, "mkdir", "-p", HH + "/plugins", HH + "/uh/.ssh", HH + "/plugin-data/horos")
    with tempfile.TemporaryDirectory(prefix="hforget.", dir="/tmp") as t:
        subprocess.run("git -C '%s' archive %s horos | tar -x -C %s" % (REPO, commit, t), shell=True, check=True)
        run("docker", "cp", t + "/horos", GW + ":" + HH + "/plugins/horos")
    run("docker", "cp", AGENTD, GW + ":" + HH + "/plugin-data/horos/agentd")
    run("docker", "cp", "/tmp/horos-rig/key", GW + ":" + HH + "/uh/.ssh/key")
    run("docker", "exec", "-i", GW, "sh", "-c", "cat > %s/config.yaml" % HH, input="plugins:\n  enabled: [horos]\n")
    run("docker", "exec", GW, "sh", "-c", "chown -R hermes:hermes %s; chmod 700 %s/uh/.ssh; chmod 600 %s/uh/.ssh/*" % (HH, HH, HH))

    good, out = connect()
    ok("a machine with a running helper is connected", good, out)
    entry(False)
    for cmd in ("agent uninstall", "retire"):
        rc, out = sh("hermes hw %s box-1 --yes" % cmd)
        ok(cmd + " without the flag refuses and names --force-forget", rc != 0 and "--force-forget" in out and "Traceback" not in out, out)
    rc, out = typed("hermes hw agent uninstall box-1 --force-forget", "n")
    ok("the question says nothing is contacted and the helper stays", "without contacting it" in out and "not removed" in out, out)
    ok("answering n changes nothing", "nothing changed" in out and "connected" in listed(), out)
    sh("hermes hw lock box-1 frozen")
    rc, out = sh("hermes hw agent uninstall box-1 --yes --force-forget")
    ok("a frozen machine is still refused", rc != 0 and "frozen" in out and "connected" in listed(), out)
    sh("hermes hw lock box-1 none")
    rc, out = typed("hermes hw agent uninstall box-1 --force-forget", "y")
    row = listed()
    ok("answering y drops the agent and says so", rc == 0 and "may still run" in out and "box-1" in row and "\tconnected" not in row, (out, row))
    ok("the helper on the machine was not touched", helper())
    good, out = connect()
    ok("with the ssh entry back it connects again", good, out)
    entry(False)
    rc, out = sh("hermes hw retire box-1 --yes --force-forget")
    ok("retire --force-forget removes the machine", rc == 0 and "retired box-1" in out and "box-1\t" not in listed(), out)
    good, out = connect()
    rc, out2 = sh("hermes hw retire box-1 --yes --force-forget")
    ok("on a machine that answers, the flag still uninstalls the helper", good and rc == 0 and not helper(), (out, out2))
    rc, out = sh("tail -n 40 %s/plugin-data/horos/console-audit.jsonl" % HH)
    ok("both forgets are in the audit log", out.count('"forgotten": true') + out.count('"forgotten":true') == 2, out)
finally:
    run("docker", "rm", "-f", "-v", GW)
print("RESULT forget failed", failed)
