"""A real Redfish BMC through real Hermes with its password in a real Vaultwarden. Usage: bmc_hermes.py, with PYTHONPATH=$HOROS_SDK.

BMC_URL, BMC_USER, BMC_PW and BMC_PIN (the certificate's sha256) come from the environment.
Sets the next boot and puts it back; never touches the power.
"""
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from e2e import checks_oob as oob  # noqa: E402
from e2e.cred_vaultwarden import Vaultwarden  # noqa: E402
from e2e.lib import HOME, PYTHON, HermesContainer  # noqa: E402

URL, USER, PW, PIN = (os.environ[k] for k in ("BMC_URL", "BMC_USER", "BMC_PW", "BMC_PIN"))
BOX = "box-a"
TRUSTED, PLAIN = oob.TRUSTED, oob.PLAIN
rid = str(os.getpid())
c = HermesContainer("horos-e2e-%s-bmc" % rid)
vw = Vaultwarden(rid)
failed = 0


def ok(name, cond, got=""):
    global failed
    failed += not cond
    print("PASS" if cond else "FAIL", name, "" if cond else str(got)[:600].replace(PW, "***"), flush=True)


def ex(argv, want=0):
    rc, out, err = c.exec(argv, timeout=300)
    assert want is None or rc == want, ("%s rc=%d %s" % (argv[:4], rc, (err or out)[-500:])).replace(PW, "***")
    return (out + err).strip() if want is None else out.strip()


def hw(*argv, want=0):
    return ex(["hermes", "hw", *argv], want)


def agent(profile, tool, **args):
    out = ex(["env", "HERMES_HOME=%s/profiles/%s" % (HOME, profile), PYTHON, "-c", oob.DISPATCH, json.dumps([[tool, {"machine": BOX, **args}]])])
    line = next(ln for ln in reversed(out.splitlines()) if ln.startswith("RESULT"))
    return json.loads(line[len("RESULT"):])[0]


try:
    c.start()
    vw.start()
    vw.install_cli(c)
    for p in (TRUSTED, PLAIN):
        ex(["hermes", "profile", "create", p, "--clone", "--no-alias"])
    ex([PYTHON, "-c", oob.CONFIG, vw.url, TRUSTED, PLAIN])
    vw.login(c)
    item = ex([PYTHON, "-c", oob.ITEM, PW])
    ex(["sh", "-c", ". %s/.env; export BW_SESSION; bw create item %s >/dev/null" % (HOME, item)])
    for p in (TRUSTED, PLAIN):
        for f in ("config.yaml", ".env"):
            ex(["cp", "%s/%s" % (HOME, f), "%s/profiles/%s/%s" % (HOME, p, f)])
    hw("add", BOX, "lab", "none", "--type", "dev", "--contact", "on-request")
    record = ("oob", "set", BOX, "bmc", "--kind", "redfish", "--url", URL, "--user", USER, "--ref", oob.REF)
    hw(*record)
    said = hw("oob", "status", BOX, want=None)
    ok("an unknown certificate is refused and named", PIN in said, said)
    hw(*record, "--cert-sha256", PIN)

    got = json.loads(hw("oob", "status", BOX))["bmc"]
    ok("CLI status, password from the vault", got.get("power") == "on" and got.get("model"), got)
    ok("CLI sensors", len(json.loads(hw("oob", "sensors", BOX))["sensors"]) > 0)
    ok("CLI log", json.loads(hw("oob", "log", BOX))["total"] >= 0)
    hw("oob", "screen", BOX, "/tmp/shot.jpg")
    ok("CLI screenshot is a JPEG", ex(["sh", "-c", "head -c 3 /tmp/shot.jpg | od -An -tx1"]).split() == ["ff", "d8", "ff"])
    said = ex(["hermes", "hw", "oob", "power", BOX, "reset"], want=1)
    ok("CLI reset without a confirmation does nothing", json.loads(hw("oob", "status", BOX))["bmc"]["boot_progress"] == "OSRunning")

    got = agent(PLAIN, "hw_oob_status")
    ok("agent without grants reads the status", got.get("bmc", {}).get("power") == "on" and got["you_may"] == {"control_power": False, "use_console": False}, got)
    ok("and reads the sensors", len(agent(PLAIN, "hw_oob_sensors").get("sensors", [])) > 0)
    got = agent(PLAIN, "hw_oob_boot", device="pxe")
    ok("and may not choose the next boot", "oob_power" in got.get("error", ""), got)
    hw("perm", "set", TRUSTED, "--machine", BOX, "--allow", "oob_power")
    got = agent(TRUSTED, "hw_oob_screen")
    ok("granted agent gets a screenshot in its own profile", "/profiles/%s/" % TRUSTED in got.get("image", ""), got)
    try:
        got = agent(TRUSTED, "hw_oob_boot", device="pxe")
        seen = agent(TRUSTED, "hw_oob_status")["bmc"]["next_boot"]
        ok("granted agent sets the next boot", "error" not in got and seen == {"device": "Pxe", "enabled": "Once"}, (got, seen))
    finally:
        agent(TRUSTED, "hw_oob_boot", device="none")
        seen = agent(TRUSTED, "hw_oob_status")["bmc"]["next_boot"]
        ok("and puts it back", seen == {"device": "None", "enabled": "Disabled"}, seen)
    hits = ex(["sh", "-c", "grep -rlF -- \"$0\" %s /tmp 2>/dev/null | head" % HOME, PW], want=None)
    ok("the password is in no file of the Hermes home or /tmp", not hits, hits)
    ok("nor in the log", PW not in c.logs())
finally:
    for stop in (lambda: vw.stop(c), c.stop):
        try:
            stop()
        except Exception as exc:  # noqa: BLE001 - both must be tried
            print("FAIL cleanup", type(exc).__name__, str(exc)[:300])
print("RESULT failed", failed)
