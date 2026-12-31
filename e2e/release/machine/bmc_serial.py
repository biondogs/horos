"""The serial console through a real iDRAC's ssh: text in the first call must reach the machine, not the iDRAC's own shell.

Usage: HW_HOST=<ssh config Host> BMC_ADDR=... BMC_USER=... BMC_PW=... bmc_serial.py, with PYTHONPATH=$HOROS_SDK. HW_HOST's login needs sudo
without a password for SERIAL_PORT (default ttyS0). ssh gets the password through SSH_ASKPASS, so the iDRAC needs no key.
"""
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from horos import oob  # noqa: E402

HOST, ADDR, USER = (os.environ[k] for k in ("HW_HOST", "BMC_ADDR", "BMC_USER"))
PORT = "/dev/" + os.environ.get("SERIAL_PORT", "ttyS0")
tmp = Path(tempfile.mkdtemp(prefix="horos-serial-"))
(tmp / ".ssh").mkdir(mode=0o700)
(tmp / ".ssh/config").write_text(f"Host the-bmc\n  HostName {ADDR}\n  User {USER}\n  StrictHostKeyChecking accept-new\n"
                                 f"  UserKnownHostsFile {tmp}/kh\n  PubkeyAuthentication no\n")
ask = tmp / "ask"
ask.write_text('#!/bin/sh\nprintf "%s\\n" "$BMC_PW"\n')
ask.chmod(0o700)


class Pty:
    exitstatus = None

    def __init__(self, argv, env):
        self.fd, inner = os.openpty()
        self.child = subprocess.Popen(argv, stdin=inner, stdout=inner, stderr=inner, start_new_session=True, env=env)
        os.close(inner)

    def read(self, size):
        return os.read(self.fd, size)

    def write(self, data):
        return os.write(self.fd, data)

    def isalive(self):
        return self.child.poll() is None

    def kill(self, number):
        self.child.send_signal(number)

    def wait(self):
        self.child.wait()


def spawn(argv, env):
    return Pty(["BatchMode=no" if a == "BatchMode=yes" else a for a in argv],
               {**env, "SSH_ASKPASS": str(ask), "SSH_ASKPASS_REQUIRE": "force", "BMC_PW": os.environ["BMC_PW"]})


def on_machine(script):
    return subprocess.run(["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", HOST, "bash -s"], input=script,
                          capture_output=True, text=True, timeout=70).stdout


rec = {"machine": "box-a", "id": "box-a", "oob": {"bmc": {"kind": "redfish", "url": "https://" + ADDR, "user": USER, "ref": "x",
                                                      "serial": "idrac", "serial_alias": "the-bmc"}}}
c = oob.Controllers(rec, None, ssh_cfg=tmp / ".ssh/config", spawn=spawn, consoles=oob.Consoles())
try:
    got = {}
    reader = threading.Thread(target=lambda: got.update(r=on_machine(
        f"sudo -n stty -F {PORT} 115200 raw -echo; sudo -n timeout 40 head -c 11 {PORT} | tr '\\r' '!'")))
    reader.start()
    time.sleep(4)
    print("first call:", c.serial("HOROS-1ST-\r", 5))
    reader.join()
    print("PASS" if got["r"] == "HOROS-1ST-!" else "FAIL", "the machine received", repr(got["r"]))
    on_machine(f"sudo -n sh -c 'printf \"FROM-MACHINE\\r\\n\" > {PORT}'")
    back = c.serial(None, 6)
    print("PASS" if "FROM-MACHINE" in back["output"] else "FAIL", "Horos received", back)
    print("close:", c.serial_close())
    again = c.serial(None, 5)
    print("PASS" if "To end type" in again["output"] else "FAIL", "reopened", again)
finally:
    c.serial_close()
    shutil.rmtree(tmp)
