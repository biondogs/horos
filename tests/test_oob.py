"""BMCs and IP-KVMs: the record block, each controller against a simulated device, the agent tools and their limits."""

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import horos  # noqa: E402
import test_console  # noqa: E402
from horos import oob, oob_tools, permissions  # noqa: E402
from horos.store import HorosError  # noqa: E402
from tests import fake_oob, test_teams  # noqa: E402
from tests.fake_oob import SECRET, USER  # noqa: E402
from tests.fake_vault import FakeVault  # noqa: E402

REF = "bmc-item#password"


def setUpModule():
    global CERT, _tmp
    _tmp = tempfile.TemporaryDirectory()
    CERT = fake_oob.certificate(Path(_tmp.name))


def tearDownModule():
    _tmp.cleanup()


class Base(test_teams.Base):
    def setUp(self):
        super().setUp()
        self.machine = fake_oob.Machine()
        self.inv.add("m1", "b", "ssh", "dev", contact="on-request", operator=True)
        self.vault = FakeVault({REF: SECRET.encode()})
        self.consoles = oob.Consoles()
        self.spawned = None
        patch = mock.patch.dict(oob_tools._state, {"controllers": self.controllers})
        patch.start()
        self.addCleanup(patch.stop)

    def controllers(self, rec):
        return oob.Controllers(rec, self.vault, ssh_cfg=self.tmp / ".ssh/config", spawn=self.spawned, consoles=self.consoles)

    def device(self, kind, tls=True, **extra):
        server = fake_oob.serve(self.machine, kind, CERT if tls else None)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        entry = {"kind": kind, "url": server.url, "ref": REF, **({} if kind == "jetkvm" else {"user": USER}),
                 **({"cert_sha256": CERT[2]} if tls else {}), **extra}
        self.inv.set_oob("m1", oob.KINDS[kind], entry)
        return server

    def grant(self, **rights):
        permissions.Permissions().change("pa", rights)
        self.caller("pa")

    def call(self, tool, **args):
        return json.loads(horos.HANDLERS[tool]({"machine": "m1", **args}))


class RecordTests(Base):
    GOOD = {"kind": "redfish", "url": "https://192.0.2.5", "user": "root", "ref": REF}

    def test_what_a_record_takes(self):
        got = self.inv.set_oob("m1", "bmc", {**self.GOOD, "cert_sha256": "AB:" * 31 + "AB", "serial": "idrac", "serial_alias": "m1-idrac"})
        self.assertEqual(got["oob"]["bmc"]["cert_sha256"], "ab" * 32)
        bad = [{"url": "http://192.0.2.5"}, {"url": "https://u:p@192.0.2.5"}, {"url": "https://192.0.2.5/x"}, {"url": "https://192.0.2.5:99999"},
               {"url": "https://-oProxyCommand=x"}, {"kind": "jetkvm"}, {"user": None}, {"user": "-x"}, {"user": "a b"}, {"ref": None},
               {"ref": "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0"}, {"cert_sha256": "12"}, {"serial": "idrac"}, {"password": "x"},
               {"serial": "sh", "serial_alias": "x"}, {"serial": "idrac", "serial_alias": "-oX"}]
        for change in bad:
            with self.subTest(change=change), self.assertRaises(HorosError):
                self.inv.set_oob("m1", "bmc", {**self.GOOD, **change})
        with self.assertRaises(HorosError):
            self.inv.set_oob("m1", "kvm", {"kind": "jetkvm", "url": "http://192.0.2.6", "user": "x", "ref": REF})

    def test_a_hand_edited_block_that_is_wrong_makes_the_record_invalid(self):
        records = self.inv.load()
        records[0]["oob"] = {"bmc": {**self.GOOD, "url": "ftp://x"}}
        self.inv.save(records)
        self.assertFalse(self.inv.get("m1")["valid"])

    def test_agents_see_the_kind_and_not_the_address(self):
        self.inv.set_oob("m1", "bmc", self.GOOD)
        self.assertEqual(json.loads(horos.hw_list({}))["machines"][0]["oob"], {"bmc": "redfish"})

    def test_a_frozen_machine_keeps_its_block_and_removing_the_last_one_drops_it(self):
        self.inv.set_oob("m1", "bmc", self.GOOD)
        self.inv.set_lock("m1", "frozen")
        with self.assertRaises(HorosError):
            self.inv.set_oob("m1", "bmc", None)
        self.inv.set_lock("m1", "none", operator=True)
        self.assertNotIn("oob", self.inv.set_oob("m1", "bmc", None))


class AccessTests(Base):
    def test_reading_is_open_and_power_and_console_need_a_grant(self):
        server = self.device("redfish")
        self.device("jetkvm")
        self.caller("pa")
        out = self.call("hw_oob_status")
        self.assertEqual((out["bmc"]["power"], out["you_may"]), ("on", {"control_power": False, "use_console": False}))
        before = len(server.seen)
        for tool, args, right in (("hw_oob_power", {"action": "reset"}, "oob_power"), ("hw_oob_boot", {"device": "bios"}, "oob_power"),
                                  ("hw_oob_keys", {"text": "x"}, "oob_console"), ("hw_oob_serial", {}, "oob_console")):
            with self.subTest(tool=tool):
                self.assertIn(right, self.call(tool, **args)["error"])
        self.assertEqual((len(server.seen), self.machine.boots), (before, 0))
        self.grant(oob_power=True)
        self.assertEqual(self.call("hw_oob_power", action="reset")["via"], "redfish")
        self.assertIn("oob_console", self.call("hw_oob_keys", text="x")["error"])
        self.grant(oob_read=False)
        self.assertIn("oob_read", self.call("hw_oob_status")["error"])

    def test_the_level_contact_lock_and_team_are_limits_a_grant_does_not_lift(self):
        server = self.device("redfish")
        self.grant(oob_power=True, oob_console=True)
        self.inv.set_type("m1", "production", operator=True)
        self.assertIn("level production", self.call("hw_oob_power", action="reset")["error"])
        self.assertEqual(self.call("hw_oob_status")["you_may"], {"control_power": False, "use_console": False})
        self.inv.set_type("m1", "dev", operator=True)
        server.seen.clear()
        self.inv.set_contact("m1", "never", operator=True)
        self.assertIn("contact never", self.call("hw_oob_status")["error"])
        self.inv.set_contact("m1", "on-request", operator=True)
        self.inv.set_lock("m1", "frozen")
        self.assertIn("frozen", self.call("hw_oob_power", action="reset")["error"])
        self.inv.set_lock("m1", "none", operator=True)
        self.teams.add("other", ["b2"], profiles=["pa"])
        self.assertIn("team scope", self.call("hw_oob_status")["error"])
        self.assertEqual((server.seen, self.machine.boots), ([], 0))

    def test_what_changes_something_is_audited_without_what_was_typed(self):
        self.device("jetkvm")
        self.grant(oob_power=True, oob_console=True)
        self.call("hw_oob_keys", text="hunter2\n", keys=["enter"])
        self.call("hw_oob_power", action="reset")
        lines = [x for x in self.audit_lines() if x["event"] == "oob"]
        self.assertEqual([(x["tool"], x["machine"], x["profile"]) for x in lines], [("hw_oob_keys", "m1", "pa"), ("hw_oob_power", "m1", "pa")])
        self.assertNotIn("hunter2", json.dumps(lines))

    def test_a_machine_without_controllers_says_who_adds_them(self):
        self.assertIn("hermes hw oob set", self.call("hw_oob_status")["error"])


class TlsTests(Base):
    def test_nothing_is_sent_to_a_device_whose_certificate_is_not_trusted(self):
        server = self.device("redfish", cert_sha256=None)
        said = self.call("hw_oob_status")["bmc"]["error"]
        self.assertIn(CERT[2], said)
        self.device("redfish", cert_sha256="0" * 64)
        self.assertIn("not the recorded one", self.call("hw_oob_status")["bmc"]["error"])
        self.assertEqual(server.seen, [])

    def test_a_wrong_password_is_said_and_never_repeated(self):
        self.device("redfish")
        self.vault.items[REF] = b"wrong-pass"
        out = json.dumps(self.call("hw_oob_status"))
        self.assertIn("refused the login", out)
        self.assertNotIn("wrong-pass", out)

    def test_a_redirect_is_not_followed(self):
        server = self.device("redfish")
        with mock.patch.object(fake_oob.Handler, "redfish", lambda h, *_: h.reply(302, b"{}", headers={"Location": "https://192.0.2.1/"})):
            self.assertIn("error", self.call("hw_oob_status")["bmc"])
        self.assertEqual(len(server.seen), 1)


class RedfishTests(Base):
    def test_status_sensors_and_log(self):
        self.device("redfish")
        out = self.call("hw_oob_status")
        self.assertEqual(out["can"], ["status", "sensors", "log", "power", "boot", "screen"])
        self.assertEqual({k: out["bmc"][k] for k in ("kind", "power", "health", "model", "serial_number")},
                         {"kind": "redfish", "power": "on", "health": "Warning", "model": "Dell Inc. PowerEdge R650", "serial_number": "ABC1234"})
        sensors = self.call("hw_oob_sensors")["sensors"]
        self.assertEqual([(s["name"], s["value"], s["unit"]) for s in sensors],
                         [("CPU1 Temp", 61, "C"), ("Fan1", 6200, "RPM"), ("System Power", 210, "W")])
        log = self.call("hw_oob_log")
        self.assertEqual((log["log"], log["entries"][0]["message"], log["total"]), ("sel", "Drive 0 is removed.", 2))

    def test_every_power_action_and_boot_device(self):
        server = self.device("redfish")
        self.grant(oob_power=True)
        for action, sent in oob.Redfish.RESET.items():
            self.assertNotIn("error", self.call("hw_oob_power", action=action))
            self.assertEqual(json.loads(server.seen[-1][3]), {"ResetType": sent})
        for device, sent in oob.Redfish.TARGET.items():
            self.assertEqual(self.call("hw_oob_boot", device=device)["next_boot"], device)
            self.assertEqual(json.loads(server.seen[-1][3])["Boot"]["BootSourceOverrideTarget"], sent)
        for tool, args in (("hw_oob_power", {"action": "explode"}), ("hw_oob_boot", {"device": "floppy"}), ("hw_oob_power", {})):
            before = len(server.seen)
            self.assertIn("must be one of", self.call(tool, **args)["error"])
            self.assertEqual(len(server.seen), before)

    def test_an_idrac_screenshot_is_kept_for_the_owner_alone(self):
        self.device("redfish")
        path = Path(self.call("hw_oob_screen")["image"])
        self.assertIn(b"kernel panic", path.read_bytes())
        self.assertEqual((path.suffix, stat.S_IMODE(path.stat().st_mode)), (".png", 0o600))
        self.machine.power("ForceOff")
        self.assertIn("powered off", self.call("hw_oob_screen")["error"])


class KvmTests(Base):
    def test_a_kvm_alone_switches_the_power_and_on_and_off_do_not_toggle(self):
        self.grant(oob_power=True)
        for kind in ("jetkvm", "pikvm"):
            with self.subTest(kind=kind):
                self.machine.__init__()
                self.device(kind)
                self.assertNotIn("error", self.call("hw_oob_power", action="on"))
                self.assertTrue(self.machine.on)
                self.call("hw_oob_power", action="force_off")
                self.assertEqual(self.call("hw_oob_status")["kvm"]["power"], "off")
                self.call("hw_oob_power", action="off")
                self.assertFalse(self.machine.on)
                self.assertIn("error", self.call("hw_oob_screen"))
                self.call("hw_oob_power", action="on")
                self.assertTrue(self.machine.on)
                self.assertIn("offer cycle", self.call("hw_oob_power", action="cycle")["error"])

    def test_a_person_at_the_jetkvm_goes_first(self):
        self.device("jetkvm").person = True
        self.grant(oob_console=True)
        self.assertIn("A person has control", self.call("hw_oob_keys", text="x")["error"])

    def test_old_jetkvm_firmware_is_named_as_the_reason(self):
        self.device("jetkvm")
        with mock.patch.object(fake_oob.Handler, "jetkvm", lambda h, *_: h.reply(404, b"")):
            self.assertIn("0.5.12", self.call("hw_oob_status")["kvm"]["error"])

    def test_bad_input_is_refused_before_anything_is_typed(self):
        server = self.device("pikvm")
        self.grant(oob_console=True)
        for args in ({}, {"keys": []}, {"keys": [5]}, {"keys": ["enter"] * 51}, {"text": "x" * 2001}, {"keys": "enter"}):
            with self.subTest(args=args):
                self.assertIn("error", self.call("hw_oob_keys", **args))
        self.assertEqual(server.seen, [])
        self.assertIn("unknown key", self.call("hw_oob_keys", keys=["ctrl+nope"])["error"])


class IpmiTests(Base):
    def setUp(self):
        super().setUp()
        tool = self.tmp / "ipmitool"
        tool.write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> "$(dirname "$0")/calls"\n[ "$IPMI_PASSWORD" = ' + SECRET + ' ] || { echo "Unable to establish session" >&2; exit 1; }\n'
                        'case "$*" in *"chassis status") printf "System Power         : off\\nPower Overload       : false\\nCooling/Fan Fault    : true\\n";;\n'
                        '*"sdr elist") printf "CPU Temp         | 01h | ok  |  3.1 | 45 degrees C\\nFan3 | 02h | ns | 29.1 | No Reading\\n";;\n'
                        '*"sel elist") printf "   1 | 12/01/2026 | 10:00:00 | Memory | Correctable ECC | Asserted\\n";; esac\n')
        tool.chmod(0o755)
        path = mock.patch.dict(os.environ, {"PATH": f"{self.tmp}:{os.environ['PATH']}"})
        path.start()
        self.addCleanup(path.stop)
        self.inv.set_oob("m1", "bmc", {"kind": "ipmi", "url": "ipmi://192.0.2.5", "user": "ADMIN", "ref": REF})

    def test_readings_power_and_no_password_on_the_command_line(self):
        self.grant(oob_power=True)
        self.assertEqual({k: self.call("hw_oob_status")["bmc"][k] for k in ("power", "health", "faults")},
                         {"power": "off", "health": "Critical", "faults": ["Cooling/Fan Fault"]})
        self.assertEqual(self.call("hw_oob_sensors")["sensors"], [{"name": "CPU Temp", "value": "45 degrees C", "health": "OK"}])
        self.assertIn("Correctable ECC", self.call("hw_oob_log")["entries"][0]["message"])
        self.call("hw_oob_power", action="off")
        self.call("hw_oob_boot", device="bios")
        calls = (self.tmp / "calls").read_text()
        self.assertIn("-H 192.0.2.5 -p 623 -U ADMIN -E chassis power soft", calls)
        self.assertIn("chassis bootdev bios", calls)
        self.assertNotIn(SECRET, calls)

    def test_closing_the_serial_console_ends_its_session_on_the_bmc_too(self):
        self.grant(oob_console=True)
        self.spawned = lambda _argv, env: Pty(["/bin/sh", "-c", "echo SOL; cat"])
        self.assertIn("SOL", self.call("hw_oob_serial")["output"])
        self.assertEqual(self.call("hw_oob_serial", close=True), {"closed": True})
        self.assertIn("sol deactivate", (self.tmp / "calls").read_text())

    def test_a_gateway_without_ipmitool_says_so(self):
        with mock.patch.dict(os.environ, {"PATH": "/nonexistent"}):
            self.assertIn("not installed", self.call("hw_oob_status")["bmc"]["error"])


class Pty:
    """What oob.Serial and console._terminate use of a ptyprocess, which the unit tests do without."""
    exitstatus = None

    def __init__(self, argv):
        self.fd, inner = os.openpty()
        self.child = subprocess.Popen(argv, stdin=inner, stdout=inner, stderr=inner, start_new_session=True)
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


class FakePty:
    """A BMC's ssh shell in a real PTY, as an iDRAC behaves: ssh's own warning first, its prompt later, and what is typed before
    the console is connected goes to the BMC."""
    SCRIPT = """
import os, select, sys, time
def say(text): os.write(1, text.encode())
say("** WARNING: a warning of ssh itself\\r\\n"); time.sleep(1); say("racadm>>")
command = sys.stdin.readline().strip(); time.sleep(1)
if select.select([0], [], [], 0)[0]: say("racadm got " + os.read(0, 999).decode())
if sys.argv[1] == "busy": say("Serial Device 2 is currently in use\\r\\nracadm>>"); time.sleep(60)
say("[" + command + "]\\r\\nConnected to Serial Device 2. To end type: ^\\\\\\r\\n\\033[1mGRUB\\033[0m menu\\r\\nbox login: ")
for line in sys.stdin: say("got " + line.strip() + "\\r\\nbox login: ")
"""

    def __init__(self):
        self.opened, self.state = [], "free"

    def __call__(self, argv, env=None):
        self.opened.append(argv)
        return Pty([sys.executable, "-u", "-c", self.SCRIPT, self.state])


class SerialTests(Base):
    def setUp(self):
        super().setUp()
        (self.tmp / ".ssh").mkdir()
        (self.tmp / ".ssh/config").write_text("Host m1-idrac\n  HostName 192.0.2.5\n")
        self.spawned = FakePty()
        self.inv.set_oob("m1", "bmc", {**RecordTests.GOOD, "serial": "idrac", "serial_alias": "m1-idrac"})
        self.grant(oob_console=True)
        self.addCleanup(lambda: self.consoles.close(("", "m1")))

    def test_the_console_stays_open_between_calls_and_loses_nothing(self):
        first = self.call("hw_oob_serial")
        self.assertNotIn("error", first)
        out = first["output"]
        self.assertIn("[console com2]", out)
        self.assertIn("GRUB menu\nbox login: ", out)
        self.assertIn("got root", self.call("hw_oob_serial", input="root\r")["output"])
        self.assertEqual(len(self.spawned.opened), 1)
        self.assertEqual(self.spawned.opened[0][-1], "m1-idrac")
        self.assertEqual(self.call("hw_oob_serial", close=True), {"closed": True})
        self.assertIn("GRUB", self.call("hw_oob_serial")["output"])
        self.assertEqual(len(self.spawned.opened), 2)

    def test_what_the_first_call_types_reaches_the_machine_and_not_the_bmc(self):
        out = self.call("hw_oob_serial", input="root\r")["output"]
        self.assertIn("got root", out)
        self.assertNotIn("racadm got", out)

    def test_a_console_the_bmc_does_not_open_is_an_error_and_nothing_is_typed(self):
        self.spawned.state = "busy"
        with mock.patch.object(oob, "OPEN_S", 3.0):
            said = self.call("hw_oob_serial", input="root\r")["error"]
        self.assertIn("currently in use", said)
        self.assertEqual(self.consoles._open, {})

    def test_an_alias_gone_from_the_ssh_config_opens_nothing(self):
        (self.tmp / ".ssh/config").write_text("")
        self.assertIn("not in the gateway's ssh config", self.call("hw_oob_serial")["error"])
        self.assertEqual(self.spawned.opened, [])


class CycleTests(Base):
    """What the feature is for: a hung machine is found, restarted, repaired at its console and seen to come back."""

    def cycle(self, screen_text):
        self.grant(oob_power=True, oob_console=True)
        self.assertIn("kernel panic", screen_text())
        self.assertNotIn("error", self.call("hw_oob_power", action="reset"))
        self.assertIn("rescue#", screen_text())
        self.assertNotIn("error", self.call("hw_oob_keys", text="fsck -y", keys=["enter"]))
        self.assertIn("clean", screen_text())
        self.assertNotIn("error", self.call("hw_oob_keys", text="reboot\n"))
        self.assertIn("box login:", screen_text())

    def seen(self):
        return Path(self.call("hw_oob_screen")["image"]).read_bytes().decode("latin-1")

    def test_with_an_idrac_and_a_jetkvm(self):
        self.device("redfish")
        self.device("jetkvm", tls=False)
        self.cycle(self.seen)

    def test_with_a_pikvm_alone_reading_the_screen_as_text(self):
        self.device("pikvm")
        self.cycle(lambda: self.call("hw_oob_screen")["text"])

    def test_into_the_firmware_setup_once(self):
        self.device("redfish")
        self.grant(oob_power=True)
        self.call("hw_oob_boot", device="bios")
        self.call("hw_oob_power", action="cycle")
        self.assertIn("BIOS SETUP", self.seen())
        self.call("hw_oob_power", action="cycle")
        self.assertIn("rescue#", self.seen())


class OperatorTests(Base):
    run_cli = test_teams.CliTests.run_cli

    def test_the_cli_records_uses_and_forgets_a_device(self):
        server = self.device("redfish")
        self.assertEqual(self.run_cli("oob", "rm", "m1", "bmc")[0], 0)
        self.assertIn("no BMC or IP-KVM", self.run_cli("oob", "status", "m1")[2])
        self.assertEqual(self.run_cli("oob", "set", "m1", "bmc", "--kind", "redfish", "--url", server.url, "--user", USER, "--ref", REF,
                                      "--cert-sha256", CERT[2])[0], 0)
        self.assertEqual(json.loads(self.run_cli("oob", "status", "m1")[1])["bmc"]["power"], "on")
        code, _out, err = self.run_cli("oob", "power", "m1", "reset")
        self.assertEqual((code, self.machine.boots), (1, 0), err)
        self.inv.set_type("m1", "production", operator=True)
        self.assertEqual(self.run_cli("oob", "power", "m1", "reset", "--yes")[0], 0)
        self.assertEqual(self.machine.boots, 1)
        shot = self.tmp / "shot.png"
        self.assertEqual(self.run_cli("oob", "screen", "m1", str(shot))[0], 0)
        self.assertIn(b"rescue#", shot.read_bytes())
        self.assertEqual([x["event"] for x in self.audit_lines()], ["oob_changed", "oob_changed", "oob"])

    def test_plain_http_and_contact_never_are_pointed_out(self):
        self.inv.add("m2", "b", "none")
        err = self.run_cli("oob", "set", "m2", "kvm", "--kind", "jetkvm", "--url", "http://192.0.2.6", "--ref", REF)[2]
        self.assertIn("unencrypted", err)
        self.assertIn("hw contact m2 on-request", err)


class RouteTests(test_console.Env):
    def setUp(self):
        super().setUp()
        self.c, self.machine = self.client(), fake_oob.Machine()
        self.rt.cred_vault = FakeVault({REF: SECRET.encode()})
        self.addCleanup(setattr, self.rt, "cred_vault", None)
        self.server = fake_oob.serve(self.machine, "jetkvm", CERT)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.inv.set_contact("box-a", "on-request", operator=True)
        self.entry = {"kind": "jetkvm", "url": self.server.url, "ref": REF, "cert_sha256": CERT[2]}

    def use(self, op, **more):
        return self.c.post("/api/plugins/horos/machines/box-a/oob", json={"confirm": True, "op": op, **more})

    def test_record_check_look_switch_and_forget(self):
        path = "/api/plugins/horos/machines/box-a/oob/kvm"
        self.assertEqual(self.c.put(path, json={**self.entry, "url": "ftp://x"}).status_code, 409)
        self.assertEqual(self.c.put(path, json=self.entry).status_code, 200)
        self.assertEqual(self.server.seen, [])
        rows = {e["id"]: e for e in self.c.get("/api/plugins/horos/entities").json()["entities"]}
        self.assertEqual(rows["box-a"]["oob"], {"kvm": self.entry})
        self.assertEqual(self.use("status").json()["kvm"]["power"], "on")
        self.assertTrue(self.use("screen").json()["image"].startswith("data:image/jpeg;base64,"))
        self.assertEqual(self.use("power", value="reset").status_code, 200)
        self.assertEqual(self.machine.boots, 1)
        self.assertEqual(self.use("power").status_code, 409)
        self.assertEqual(self.c.post("/api/plugins/horos/machines/box-a/oob", json={"op": "status"}).status_code, 422)
        self.assertEqual(self.c.delete(path).status_code, 200)
        self.assertEqual(self.use("status").status_code, 409)

    def test_only_a_signed_in_browser_may(self):
        self.inv.set_oob("box-a", "kvm", self.entry)
        anon = self.client(user=None)
        for method, path in (("PUT", "/oob/kvm"), ("DELETE", "/oob/kvm"), ("POST", "/oob")):
            r = anon.request(method, "/api/plugins/horos/machines/box-a" + path, json={"confirm": True, "op": "status"})
            self.assertEqual(r.status_code, 401)
        self.assertEqual(self.server.seen, [])


if __name__ == "__main__":
    unittest.main()
