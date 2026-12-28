"""oob: per-agent permissions and BMC / IP-KVM control in a real Hermes, local only.

The devices are tests/fake_oob.py inside the Hermes container: one simulated machine behind an iDRAC-like BMC, a JetKVM and a
PiKVM on real HTTPS ports. Their secret is an item of a real Vaultwarden that the plugin reads with the real `bw`. Two Hermes
profiles that share the inventory are the agents: one gets the grants, one does not. Tools run through Hermes' own registry, the
operator's side through `hermes hw` and the page in the container's Chromium.
"""
import json
import time

from e2e import ui_flow as fl
from e2e.checks_creds_ui import APP, THEMES, VIEWPORTS, set_theme
from e2e.core_support import Core, ev
from e2e.cred_vaultwarden import Vaultwarden
from e2e.lib import HOME, PYTHON, REPO, docker
from e2e.ui_browser import Browser

AREA = "oob"
BOX, PROD = "e2e-oob-box", "e2e-oob-prod"
TRUSTED, PLAIN = "e2e-trusted", "e2e-plain"
DEVICES = "/tmp/oob-devices"
REF = "horos-bmc#password"
DISPATCH = (
    "import json,sys;from hermes_cli.env_loader import load_hermes_dotenv;load_hermes_dotenv();"  # as the hermes launcher does
    "from hermes_cli.plugins import get_plugin_manager;from tools.registry import registry;"
    "get_plugin_manager().discover_and_load();out=[]\n"
    "for n,a in json.loads(sys.argv[1]):\n"
    "    r=registry.dispatch(n,a);out.append(json.loads(r) if isinstance(r,str) else r)\n"
    "print('RESULT'+json.dumps(out))")
CONFIG = ("import sys,yaml,pathlib;p=pathlib.Path(%r);d=yaml.safe_load(p.read_text()) or {};"
          "s=d.setdefault('plugins',{}).setdefault('entries',{}).setdefault('horos',{}).setdefault('settings',{});"
          "s['vault']={'backend':'vaultwarden','server':sys.argv[1]};s['shared_with']=sys.argv[2:];"
          "p.write_text(yaml.safe_dump(d))" % (HOME + "/config.yaml"))
ITEM = ("import base64,json,sys;print(base64.b64encode(json.dumps({'type':1,'name':'horos-bmc','favorite':False,"
        "'login':{'username':'horos','password':sys.argv[1]}}).encode()).decode())")


def run(ctx):
    c, k, st = ctx.container, Core(ctx.container), {}
    vw = Vaultwarden(c.name.rsplit("-", 2)[-2])

    def ok(argv, user="hermes", timeout=120):
        rc, out, err = c.exec(argv, user=user, timeout=timeout)
        assert rc == 0, "%s -> rc=%d %s" % (" ".join(argv[:4]), rc, (err or out).strip()[-400:])
        return out.strip()

    def agent(profile, *calls):
        """What the profile's agent gets from each (tool, args)."""
        out = ok(["env", "HERMES_HOME=%s/profiles/%s" % (HOME, profile), PYTHON, "-c", DISPATCH, json.dumps(calls)], timeout=300)
        line = next(ln for ln in reversed(out.splitlines()) if ln.startswith("RESULT"))
        return json.loads(line[len("RESULT"):])

    def one(profile, tool, **args):
        return agent(profile, (tool, {"machine": BOX, **args}))[0]

    def setup():
        import sys
        sys.path.insert(0, str(REPO))
        from tests.fake_oob import SECRET, USER
        ok(["mkdir", "-p", DEVICES])
        docker("cp", str(REPO / "tests" / "fake_oob.py"), "%s:/tmp/fake_oob.py" % c.name)
        docker("exec", "-d", "-u", "hermes", c.name, PYTHON, "/tmp/fake_oob.py", DEVICES)
        deadline = time.monotonic() + 30
        while c.exec(["test", "-f", DEVICES + "/devices.json"])[0] != 0:
            assert time.monotonic() < deadline, "the simulated devices did not start"
            time.sleep(0.2)
        st["dev"] = json.loads(ok(["cat", DEVICES + "/devices.json"]))
        st["secret"], st["user"] = SECRET, USER
        vw.start()
        vw.install_cli(c)
        for profile in (TRUSTED, PLAIN):
            ok(["hermes", "profile", "create", profile, "--clone", "--no-alias"], timeout=300)
        ok([PYTHON, "-c", CONFIG, vw.url, TRUSTED, PLAIN])
        for profile in (TRUSTED, PLAIN):
            ok(["cp", HOME + "/config.yaml", "%s/profiles/%s/config.yaml" % (HOME, profile)])
        vw.login(c)
        item = ok([PYTHON, "-c", ITEM, SECRET])
        ok(["sh", "-c", ". %s/.env; export BW_SESSION; bw create item %s >/dev/null" % (HOME, item)])
        for profile in (TRUSTED, PLAIN):
            ok(["cp", HOME + "/.env", "%s/profiles/%s/.env" % (HOME, profile)])
        k.cli("add", BOX, "lab", "none", "--type", "dev", "--contact", "on-request")
        k.cli("add", PROD, "lab", "none", "--type", "production", "--contact", "on-request")
        return ev("three simulated devices, Vaultwarden item, profiles %s and %s on one inventory" % (TRUSTED, PLAIN))

    def record(machine, slot, kind, *extra):
        user = () if kind == "jetkvm" else ("--user", st["user"])
        return k.cli("oob", "set", machine, slot, "--kind", kind, "--url", st["dev"][kind], "--ref", REF, *user, *extra)

    def operator():
        record(BOX, "bmc", "redfish")
        said = json.loads(k.cli("oob", "status", BOX))["bmc"]["error"]
        assert st["dev"]["cert_sha256"] in said, "an unknown certificate was not named: %s" % said
        for machine in (BOX, PROD):
            record(machine, "bmc", "redfish", "--cert-sha256", st["dev"]["cert_sha256"])
        record(BOX, "kvm", "jetkvm", "--cert-sha256", st["dev"]["cert_sha256"])
        got = json.loads(k.cli("oob", "status", BOX))
        assert got["bmc"]["power"] == got["kvm"]["power"] == "on", got
        assert json.loads(k.cli("oob", "log", BOX))["entries"][0]["severity"] == "Critical"
        k.cli("oob", "screen", BOX, "/tmp/oob-shot.jpg")
        rc, _out, err = c.exec(["hermes", "hw", "oob", "power", BOX, "reset"])
        assert rc == 1 and "not confirmed" in err, "an unconfirmed reset went ahead: %d %s" % (rc, err)
        return ev("certificate refused with its sha256, then pinned; status through both devices with the secret from Vaultwarden; "
                  "reset without a confirmation refused")

    def defaults():
        listed = [m for m in agent(PLAIN, ("hw_list", {}))[0]["machines"] if m["machine"] == BOX][0]
        assert listed["oob"] == {"bmc": "redfish", "kvm": "jetkvm"}, listed["oob"]
        status, power, keys, serial = agent(PLAIN, *[(t, {"machine": BOX, **a}) for t, a in (
            ("hw_oob_status", {}), ("hw_oob_power", {"action": "reset"}), ("hw_oob_keys", {"text": "x"}), ("hw_oob_serial", {}))])
        assert status["bmc"]["power"] == "on" and status["you_may"] == {"control_power": False, "use_console": False}, status
        assert "oob_power" in power["error"] and "oob_console" in keys["error"] and "oob_console" in serial["error"], (power, keys, serial)
        return ev("an agent without grants reads status, sees no address, and is refused power, typing and the serial console")

    def grants():
        k.cli("perm", "set", TRUSTED, "--machine", BOX, "--allow", "oob_power", "--allow", "oob_console")
        k.cli("perm", "set", TRUSTED, "--allow", "oob_power")
        prod = agent(TRUSTED, ("hw_oob_power", {"machine": PROD, "action": "reset"}))[0]
        assert "level production" in prod["error"], prod
        rc, _out, err = c.exec(["hermes", "hw", "perm", "set", "nobody-here", "--deny", "exec"])
        assert rc == 1 and "unknown hermes profile" in err, err
        return ev("grants for one agent on one machine; its general power grant does not reach the production machine")

    def cycle():
        """The whole job as the granted agent does it, from finding the crash to the login prompt."""
        def screen():
            got = one(TRUSTED, "hw_oob_screen")
            assert "error" not in got, got
            return ok(["sh", "-c", "tr -cd '[:print:]\\n' < '%s'" % got["image"]]), got["image"]
        seen, path = screen()
        assert "kernel panic" in seen, seen
        assert "/profiles/%s/" % TRUSTED in path, "the screenshot is not in the agent's own profile: %s" % path
        assert "error" not in one(TRUSTED, "hw_oob_power", action="reset")
        assert "rescue#" in screen()[0]
        assert "error" not in one(TRUSTED, "hw_oob_keys", text="fsck -y", keys=["enter"])
        assert "clean" in screen()[0]
        assert "error" not in one(TRUSTED, "hw_oob_keys", text="reboot\n")
        serial = one(TRUSTED, "hw_oob_serial")
        assert "box login:" in serial.get("output", ""), serial
        assert one(TRUSTED, "hw_oob_status")["bmc"]["power"] == "on"
        audit = [json.loads(x) for x in ok(["cat", HOME + "/plugin-data/horos/console-audit.jsonl"]).splitlines()]
        done = [(x["tool"], x["profile"]) for x in audit if x["event"] == "oob" and x.get("tool")]
        assert done == [("hw_oob_power", TRUSTED), ("hw_oob_keys", TRUSTED), ("hw_oob_keys", TRUSTED)], done
        assert any(x["event"] == "permission_refused" and x["profile"] == PLAIN for x in audit)
        return ev("panic seen on the screen, reset, repaired at the rescue prompt, rebooted, login prompt read back; three audit lines")

    def pikvm():
        record(BOX, "kvm", "pikvm", "--cert-sha256", st["dev"]["cert_sha256"])
        got = one(TRUSTED, "hw_oob_screen")
        assert "box login:" in got["text"], got
        assert "error" not in one(TRUSTED, "hw_oob_keys", keys=["ctrl+alt+delete"])
        return ev("a PiKVM in the same place: screen as text, a key combination")

    def no_secret():
        found = ok(["sh", "-c", "grep -rIl --exclude=.env --exclude-dir=bwdata --exclude-dir=bwcli -e \"$1\" %s /tmp 2>/dev/null | grep -v fake_oob || true"
                    % HOME, "sh", st["secret"]], user="root")
        assert not found, "the secret is in: %s" % found
        assert st["secret"] not in c.logs(), "the secret is in the container's log"
        return "the BMC secret is in no file of the Hermes home, in /tmp or in the log"

    def page():
        with Browser(c, ctx.report.dir) as b:
            fl.enable_desktop_half(b, APP)
            b.click("button,a", "^Horos$", pre=fl.CLEAR)
            b.wait(fl.ready("document.querySelector('[data-testid=horos-table]')"), "inventory table", 90)
            b.click("[data-testid=horos-perms-toggle]", pre=fl.CLEAR)
            row = "tr[data-agent=%s]" % PLAIN
            b.wait("!!document.querySelector('%s')" % row, "agent permissions", 30)
            b.click(row + " [data-testid=horos-perm-edit]", pre=fl.CLEAR)
            b.js("(function(){var s=document.querySelector('[data-testid=horos-perm-right][data-right=exec]');s.value='deny';"
                 "s.dispatchEvent(new Event('change',{bubbles:true}))})()")
            b.shot("oob-permissions-form")
            b.click("[data-testid=horos-perm-save]", pre=fl.CLEAR)
            b.wait("/Deny: Run commands/.test(document.querySelector('%s').textContent)" % row, "the saved permission", 30)
            stored = json.loads(k.cli("perm", "list"))["agents"][PLAIN]
            assert stored == {"rights": {"exec": False}, "machines": {}}, stored
            shots = [b.shot("oob-permissions")]
            b.click("[data-testid=horos-perms-toggle]", pre=fl.CLEAR)

            def details():
                b.click("[data-testid=horos-expand][data-entity=%s]" % BOX, pre=fl.CLEAR)
                b.wait("!!document.querySelector('[data-testid=horos-oob]')", "BMC and IP-KVM section", 30)
            details()
            result = "document.querySelector('[data-testid=horos-oob-result]').textContent"
            b.click("[data-testid=horos-oob-status]", pre=fl.CLEAR)
            b.wait("/PowerEdge/.test(%s)" % result, "status", 60)
            b.click("[data-testid=horos-oob-power]", pre=fl.CLEAR)
            b.wait("!!document.querySelector('[data-testid=horos-oob-ask]')", "power confirm", 30)
            shots.append(b.shot("oob-power-confirm"))
            b.click("[data-testid=horos-oob-cancel]", pre=fl.CLEAR)
            b.click("[data-testid=horos-oob-edit-bmc]", pre=fl.CLEAR)
            b.wait("!!document.querySelector('[data-testid=horos-oob-form]')", "BMC form", 30)
            shots.append(b.shot("oob-form"))
            b.click("[data-testid=horos-oob-f-cancel]", pre=fl.CLEAR)
            b.click("[data-testid=horos-oob-sensors]", pre=fl.CLEAR)
            b.wait("/CPU1 Temp/.test(%s)" % result, "sensors", 60)
            b.click("[data-testid=horos-oob-status]", pre=fl.CLEAR)
            b.wait("/PowerEdge/.test(%s)" % result, "status again", 60)
            for width, height, mobile in VIEWPORTS:
                b.viewport(width, height, mobile)
                for theme, name, label in THEMES:
                    if set_theme(b, name, label) == "store":
                        details()
                    b.js("document.querySelector('[data-testid=horos-oob]').scrollIntoView({block:'start'})")
                    shots.append(b.shot("oob-details-%d-%s" % (width, theme)))
            assert st["secret"] not in b.js("document.body.innerText")
        return ev("permission set on the page and stored; status, sensors, power confirm and the form in Chromium; %d screenshots" % len(shots))

    def retired():
        k.cli("retire", BOX, "--yes")
        k.cli("retire", PROD, "--yes")
        agents = json.loads(k.cli("perm", "list"))["agents"]
        assert all(BOX not in a["machines"] for a in agents.values()), agents
        return "a retired machine takes its grants along"

    try:
        for name, fn in (("simulated devices, real vault, two agent profiles", setup),
                         ("operator records a BMC and a JetKVM and uses them from the CLI", operator),
                         ("an agent without grants reads and is refused the rest", defaults),
                         ("grants reach one agent and stop at the machine's level", grants),
                         ("a granted agent runs a whole reboot and repair cycle", cycle),
                         ("the same with a PiKVM", pikvm),
                         ("the secret is nowhere it should not be", no_secret),
                         ("both features on the page in Chromium", page),
                         ("retire", retired)):
            ctx.check(AREA, name, fn)
    finally:
        vw.stop(c)
