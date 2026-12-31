"""RESTARTS A REAL MACHINE TWICE through its Redfish BMC and the hw_oob_* handlers: clean off, on, forced reset. Ask its owner first.

Usage: HW_HOST=<ssh config Host of the machine> bmc_power.py <output dir>, with PYTHONPATH=$HOROS_SDK. BMC_URL, BMC_USER, BMC_PW and BMC_PIN (the certificate's sha256) come from the environment.
Stops without forcing anything when the clean shutdown stalls, and skips the forced reset unless the first boot was healthy.
"""
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from unittest import mock

REPO = str(Path(__file__).resolve().parents[3])
OUT = Path(sys.argv[1])
OUT.mkdir(parents=True, exist_ok=True)
HOST = os.environ["HW_HOST"]
HOME = tempfile.mkdtemp(prefix="horos-bmc-")
os.environ.update(HERMES_HOME=HOME, HERMES_KANBAN_BOARD="")
sys.path.insert(0, REPO)

from horos import agent_tools, oob, oob_tools, permissions, store  # noqa: E402
from horos.cred_vault import Resolver, SecretBytes  # noqa: E402

T0 = time.monotonic()


def say(*parts):
    print(f"[{time.monotonic() - T0:6.0f}s]", *parts, flush=True)


class Vault(Resolver):
    def check(self):
        pass

    def _get(self, ref):
        return SecretBytes(os.environ["BMC_PW"].encode())


inv = store.Inventory(Path(HOME) / "inventory.yaml")
inv.add("box-a", "lab", "ssh", "dev", contact="on-request", operator=True)
inv.set_oob("box-a", "bmc", {"kind": "redfish", "url": os.environ["BMC_URL"], "user": os.environ["BMC_USER"], "ref": "bmc",
                           "cert_sha256": os.environ["BMC_PIN"]})
agent_tools.configure(inventory=inv)
oob_tools._state["controllers"] = lambda rec: oob.Controllers(rec, Vault())
permissions.Permissions().change("coder", {"oob_power": True}, "box-a")


def call(tool, **args):
    return json.loads(oob_tools.HANDLERS[tool]({"machine": "box-a", **args}))


def boot_id():
    try:
        p = subprocess.run(["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "-o", "ControlPath=none", HOST,
                            "cat /proc/sys/kernel/random/boot_id; uname -r; systemctl is-system-running"],
                           capture_output=True, text=True, timeout=20)
        return p.stdout.split()
    except subprocess.TimeoutExpired:
        return []


def shot(name):
    got = call("hw_oob_screen")
    if "error" in got:
        return say("screen", name, "->", got["error"])
    src = Path(got["image"])
    (OUT / (name + src.suffix)).write_bytes(src.read_bytes())
    say("screen", name, "->", src.stat().st_size, "bytes")


def wait_power(wanted, limit):
    end = time.monotonic() + limit
    while time.monotonic() < end:
        bmc = call("hw_oob_status").get("bmc", {})
        if bmc.get("power") == wanted:
            return True
        time.sleep(5)
    return False


def wait_boot(old, label, limit=1200):
    """Follow boot_progress and take a screenshot at each change, until ssh answers with a new boot id."""
    end, last = time.monotonic() + limit, None
    while time.monotonic() < end:
        bmc = call("hw_oob_status").get("bmc", {})
        now = (bmc.get("power"), bmc.get("boot_progress"), bmc.get("error"))
        if now != last:
            say(label, "power", now[0], "| progress", now[1], "|", now[2] or "")
            shot(f"{label}-{str(now[1] or now[0]).lower()}")
            last = now
        got = boot_id()
        if got and got[0] != old:
            say(label, "ssh is back:", got)
            return got
        time.sleep(8)
    return None


with mock.patch("horos.agent.hermes_profile", lambda: "coder"):
    say("commit", subprocess.run(["git", "-C", REPO, "describe", "--always", "--dirty"], capture_output=True, text=True).stdout.strip())
    first = boot_id()
    say("before", first, call("hw_oob_status")["you_may"])
    say("CLEAN OFF", call("hw_oob_power", action="off"))
    if not wait_power("off", 420):
        shot("off-stalled")
        say("FAIL the clean shutdown did not finish in 7 minutes; nothing was forced")
        sys.exit(1)
    say("PASS clean shutdown: power is off")
    say("screenshot while off:", call("hw_oob_screen").get("error"))
    time.sleep(10)
    say("ON", call("hw_oob_power", action="on"))
    say("PASS power on" if wait_power("on", 90) else "FAIL power on")
    second = wait_boot(first[0], "boot1")
    if not second:
        say("FAIL the machine did not come back; no forced reset")
        sys.exit(1)
    say("PASS booted after a clean off/on")
    time.sleep(60)
    subprocess.run(["ssh", "-o", "BatchMode=yes", HOST, "sync"], timeout=60)
    say("FORCED RESET", call("hw_oob_power", action="reset"))
    third = wait_boot(second[0], "boot2")
    say("PASS booted after a forced reset" if third else "FAIL the machine did not come back after the reset")
    time.sleep(45)
    shot("final")
    say("final", call("hw_oob_status")["bmc"])
    say("log", call("hw_oob_log")["entries"][:6])
    for line in (store.data_dir() / "console-audit.jsonl").read_text().splitlines():
        say("audit", line)
say("DONE")
