"""Out-of-band controllers: a machine's BMC (Redfish: iDRAC, iLO, Supermicro and others; or IPMI) and its IP-KVM (JetKVM, PiKVM).

They answer while the machine's own system is down. A record's ``oob`` block holds one ``bmc`` and one ``kvm`` entry: kind,
url, login name, the vault ref of the password or token (never a value), a pinned certificate, how its serial console is
reached. ``Controllers`` does one operation on whichever of the two can do it. Every contact is one call asked for by an
operator or an agent; nothing here polls. Access is decided by the callers (``refusal`` here, oob_tools for agents).
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
import logging
import os
import re
import shutil
import socket
import ssl
import subprocess
import threading
import time
from urllib.parse import quote, urlencode, urlsplit

from .store import HorosError

log = logging.getLogger("horos.oob")

KINDS = {"redfish": "bmc", "ipmi": "bmc", "jetkvm": "kvm", "pikvm": "kvm"}
SLOTS = ("bmc", "kvm")
SCHEMES = {"redfish": ("https",), "ipmi": ("ipmi",), "jetkvm": ("https", "http"), "pikvm": ("https",)}
FIELDS = ("kind", "url", "user", "ref", "cert_sha256", "serial", "serial_alias")
# What starts the serial console in a BMC's own ssh shell; ipmi uses serial-over-LAN instead.
SERIAL = {"idrac": "console com2", "ilo": "vsp", "supermicro": "start /system1/sol1"}
POWER = ("on", "off", "force_off", "reset", "cycle")
BOOT = ("pxe", "disk", "cd", "usb", "bios", "none")
URL_RE = re.compile(r"(https?|ipmi)://([A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?|\[[0-9A-Fa-f:]+\])(:\d{1,5})?/?")
USER_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._@-]{0,63}")
CERT_RE = re.compile(r"[0-9a-f]{64}")
TIMEOUT_S = 30
MAX_BODY = 16 * 1024 * 1024
LOG_MAX = 50
LOG_PAGES = 40  # a BMC that lists its oldest entries first is read to the end, within reason
TEXT_MAX = 2000


class OobError(HorosError):
    """A controller refused, failed or cannot do what was asked. The text holds no secret."""


# -- the record block ---------------------------------------------------------
def check_entry(slot, entry) -> dict:
    from .console import valid_alias_syntax
    from .credentials import check_ref

    if slot not in SLOTS or not isinstance(entry, dict):
        raise HorosError(f"oob holds a mapping for each of {', '.join(SLOTS)}")
    if extra := sorted(set(entry) - set(FIELDS)):
        raise HorosError(f"oob.{slot}: unknown fields: {', '.join(map(str, extra))}")
    entry = {k: v for k, v in entry.items() if v is not None}
    kind, url = entry.get("kind"), entry.get("url")
    if KINDS.get(kind) != slot:
        raise HorosError(f"oob.{slot}.kind must be one of {', '.join(k for k, s in KINDS.items() if s == slot)}")
    if not isinstance(url, str) or not URL_RE.fullmatch(url) or url.split("://")[0] not in SCHEMES[kind]:
        raise HorosError(f"oob.{slot}.url must look like {SCHEMES[kind][0]}://host or {SCHEMES[kind][0]}://host:port")
    try:
        urlsplit(url).port
    except ValueError as exc:
        raise HorosError(f"oob.{slot}.url: {exc}") from None
    check_ref(entry.get("ref"), f"oob.{slot}.ref")
    user = entry.get("user")
    if kind == "jetkvm":
        if user is not None:
            raise HorosError("a JetKVM logs in with an API token alone: leave the user out")
    elif not isinstance(user, str) or not USER_RE.fullmatch(user):
        raise HorosError(f"oob.{slot}.user is required (letters, digits and . _ @ -)")
    cert = entry.get("cert_sha256")
    if cert is not None:
        if not isinstance(cert, str) or not url.startswith("https:"):
            raise HorosError(f"oob.{slot}.cert_sha256 belongs to an https url")
        entry["cert_sha256"] = cert = cert.replace(":", "").lower()
        if not CERT_RE.fullmatch(cert):
            raise HorosError(f"oob.{slot}.cert_sha256 must be a sha256 fingerprint (64 hex digits)")
    if (entry.get("serial") is None) != (entry.get("serial_alias") is None):
        raise HorosError(f"oob.{slot}: serial and serial_alias go together")
    if entry.get("serial") is not None:
        if kind != "redfish" or entry["serial"] not in SERIAL:
            raise HorosError(f"serial is for a redfish BMC, one of {', '.join(SERIAL)}")
        if not valid_alias_syntax(entry["serial_alias"]):
            raise HorosError("serial_alias must be a Host alias of the gateway's ssh config")
    return entry


def problems(rec) -> list:
    """record_problems style: a hand-edited block that is not valid makes the record invalid."""
    block = rec.get("oob")
    if block is None:
        return []
    if not isinstance(block, dict):
        return ["oob must be a mapping"]
    out = []
    for slot, entry in block.items():
        try:
            check_entry(slot, entry)
        except HorosError as exc:
            out.append(str(exc))
    return out


def refusal(rec) -> str:
    """Why nobody may reach this machine's controllers now, or ""."""
    if not rec["valid"]:
        return "the record is invalid"
    if not rec.get("oob"):
        return f"{rec['machine']!r} has no BMC or IP-KVM recorded; the operator adds one with: hermes hw oob set"
    if rec["lock"] == "frozen":
        return f"{rec['machine']!r} is frozen"
    if rec["contact"] == "never":
        return f"{rec['machine']!r} has contact never, which covers its BMC and IP-KVM too"
    return ""


# -- transport ----------------------------------------------------------------
class Http:
    """One request per connection, to the recorded address only: no redirect is followed and no proxy is used."""

    def __init__(self, entry, headers):
        parts = urlsplit(entry["url"])
        self.tls, self.host, self.port = parts.scheme == "https", parts.hostname, parts.port
        self.pin, self.headers = entry.get("cert_sha256"), headers

    def _connect(self, timeout):
        if not self.tls:
            conn = http.client.HTTPConnection(self.host, self.port, timeout=timeout)
            conn.connect()
            return conn
        ctx = ssl.create_default_context()
        if self.pin:  # the pin replaces the CA check: these devices sign their own certificates
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        conn = http.client.HTTPSConnection(self.host, self.port, timeout=timeout, context=ctx)
        try:
            conn.connect()
        except ssl.SSLCertVerificationError:
            raise OobError(f"the certificate of {self.host} is not signed by a known authority. Its sha256 is "
                           f"{self._fingerprint(timeout)}: compare it on the device, then record it as the certificate to "
                           "trust. Nothing was sent") from None
        if self.pin and hashlib.sha256(conn.sock.getpeercert(True)).hexdigest() != self.pin:
            conn.close()
            raise OobError(f"the certificate of {self.host} is not the recorded one. Nothing was sent; check the device "
                           "before you record the new one")
        return conn

    def _fingerprint(self, timeout) -> str:
        ctx = ssl.create_default_context()
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        with socket.create_connection((self.host, self.port or 443), timeout) as raw, ctx.wrap_socket(raw) as tls:
            return hashlib.sha256(tls.getpeercert(True)).hexdigest()

    def send(self, method, path, body=None, headers=None, timeout=TIMEOUT_S):
        """-> (status, headers, body bytes)"""
        try:
            conn = self._connect(timeout)
        except (OSError, http.client.HTTPException) as exc:
            raise OobError(f"could not reach {self.host}: {exc}") from None
        try:
            conn.request(method, path, body, {**self.headers, **(headers or {})})
            reply = conn.getresponse()
            data = reply.read(MAX_BODY + 1)
        except (OSError, http.client.HTTPException) as exc:
            sent = "" if method == "GET" else ". The request was sent and may have been carried out: check before you repeat it"
            raise OobError(f"no answer from {self.host}: {str(exc) or type(exc).__name__}{sent}") from None
        finally:
            conn.close()
        if len(data) > MAX_BODY:
            raise OobError(f"{self.host} answered with more than {MAX_BODY} bytes")
        if reply.status in (401, 403):
            raise OobError(f"{self.host} refused the login or its rights (HTTP {reply.status}): check the user, the vault item "
                           "and the account's role")
        return reply.status, reply.headers, data

    def json(self, method, path, body=None, headers=None):
        """-> (status, headers, decoded body or {})"""
        raw = None if body is None else json.dumps(body).encode()
        extra = {"Accept": "application/json", **({"Content-Type": "application/json"} if raw is not None else {}), **(headers or {})}
        status, got, data = self.send(method, path, raw, extra)
        try:
            return status, got, json.loads(data) if data.strip() else {}
        except ValueError:
            raise OobError(f"{self.host} did not answer in JSON (HTTP {status}): is the url right?") from None


def _basic(user, secret) -> dict:
    return {"Authorization": "Basic " + base64.b64encode(f"{user}:{secret}".encode()).decode()}


# -- controllers --------------------------------------------------------------
class Redfish:
    can = frozenset({"status", "sensors", "log", "power", "boot", "screen"})
    RESET = {"on": "On", "off": "GracefulShutdown", "force_off": "ForceOff", "reset": "ForceRestart", "cycle": "PowerCycle"}
    TARGET = {"pxe": "Pxe", "disk": "Hdd", "cd": "Cd", "usb": "Usb", "bios": "BiosSetup", "none": "None"}

    def __init__(self, entry, secret):
        self.http = Http(entry, _basic(entry["user"], secret))

    def _call(self, method, path, body=None, headers=None):
        if not isinstance(path, str) or not path.startswith("/redfish/"):
            raise OobError("the BMC linked to a place outside its Redfish API")
        status, got, data = self.http.json(method, path, body, headers)
        if status >= 400:
            info = (data.get("error") or {}) if isinstance(data, dict) else {}
            said = [m.get("Message") for m in info.get("@Message.ExtendedInfo") or [] if isinstance(m, dict)]
            raise OobError(f"the BMC refused {path.rsplit('/', 1)[-1]} (HTTP {status}): "
                           + (" ".join(filter(None, said)) or info.get("message") or "no reason given")[:400])
        return got, data

    def _get(self, path):
        return self._call("GET", path)[1]

    def _only(self, collection):
        root = self._get("/redfish/v1/")
        members = self._get((root.get(collection) or {}).get("@odata.id")).get("Members") or []
        if len(members) != 1:
            raise OobError(f"the BMC lists {len(members)} {collection.lower()}; Horos handles one per BMC")
        return self._call("GET", members[0].get("@odata.id"))

    def status(self):
        system = self._only("Systems")[1]
        boot = system.get("Boot") or {}
        return {"power": str(system.get("PowerState") or "unknown").lower(),
                "health": (system.get("Status") or {}).get("Health"),
                "model": " ".join(filter(None, (system.get("Manufacturer"), system.get("Model")))),
                "serial_number": system.get("SKU") or system.get("SerialNumber"), "bios": system.get("BiosVersion"),
                "boot_progress": (system.get("BootProgress") or {}).get("LastState"),
                "next_boot": {"device": boot.get("BootSourceOverrideTarget"), "enabled": boot.get("BootSourceOverrideEnabled")}}

    def sensors(self):
        root, out = self._get("/redfish/v1/"), []
        for member in self._get((root.get("Chassis") or {}).get("@odata.id")).get("Members") or []:
            chassis = self._get(member.get("@odata.id"))
            for link, lists in (("Thermal", (("Temperatures", "ReadingCelsius", "C"), ("Fans", "Reading", None))),
                                ("Power", (("PowerControl", "PowerConsumedWatts", "W"), ("Voltages", "ReadingVolts", "V"),
                                           ("PowerSupplies", "PowerInputWatts", "W")))):
                if link not in chassis:
                    continue
                data = self._get(chassis[link].get("@odata.id"))
                out += [{"name": s.get("Name") or s.get("FanName"), "value": s.get(field), "unit": unit or s.get("ReadingUnits"),
                         "health": (s.get("Status") or {}).get("Health")}
                        for key, field, unit in lists for s in data.get(key) or []]
            if "Thermal" not in chassis and "Sensors" in chassis:  # newer BMCs dropped Thermal and Power
                path = chassis["Sensors"].get("@odata.id")
                for s in self._get(f"{path}?$expand=*($levels=1)").get("Members") or []:
                    out.append({"name": s.get("Name"), "value": s.get("Reading"), "unit": s.get("ReadingUnits"),
                                "health": (s.get("Status") or {}).get("Health")})
        return {"sensors": [s for s in out if s["value"] is not None or s["health"] not in (None, "OK")]}

    def log(self):
        """The newest entries of the hardware event log, wherever this BMC keeps it."""
        found = {}
        for owner in ("Managers", "Systems"):
            services = (self._only(owner)[1].get("LogServices") or {}).get("@odata.id")
            for member in (self._get(services).get("Members") or []) if services else []:
                path = member.get("@odata.id") or ""
                found.setdefault(path.rstrip("/").rsplit("/", 1)[-1].lower(), path)
        name = next((n for n in ("sel", "iml", "log1", "eventlog") if n in found), next(iter(found), None))
        if name is None:
            raise OobError("the BMC offers no event log")
        rows, path = [], (self._get(found[name]).get("Entries") or {}).get("@odata.id")
        for _page in range(LOG_PAGES):
            page = self._get(path)
            rows += [{"at": e.get("Created"), "severity": e.get("Severity"), "message": e.get("Message")}
                     for e in page.get("Members") or [] if "Message" in e]
            path = page.get("Members@odata.nextLink")
            newest_first = len(rows) > 1 and (rows[0]["at"] or "") > (rows[-1]["at"] or "")
            if not path or (newest_first and len(rows) >= LOG_MAX):
                break
        return {"log": name, "entries": sorted(rows, key=lambda r: r["at"] or "", reverse=True)[:LOG_MAX],
                "total": max(len(rows), page.get("Members@odata.count") or 0)}

    def power(self, action):
        system = self._only("Systems")[1]
        reset = (system.get("Actions") or {}).get("#ComputerSystem.Reset") or {}
        allowed = reset.get("ResetType@Redfish.AllowableValues")
        if not allowed and "@Redfish.ActionInfo" in reset:
            info = self._get(reset["@Redfish.ActionInfo"])
            allowed = next((p.get("AllowableValues") for p in info.get("Parameters") or [] if p.get("Name") == "ResetType"), None)
        kind = self.RESET[action]
        if allowed and kind not in allowed:
            offers = [ours for ours, theirs in self.RESET.items() if theirs in allowed]
            raise OobError(f"this BMC does not offer {action}; it offers {', '.join(offers) or 'nothing Horos knows'}")
        self._call("POST", reset.get("target"), {"ResetType": kind})

    def boot(self, device):
        headers, system = self._only("Systems")
        body = {"Boot": {"BootSourceOverrideEnabled": "Disabled" if device == "none" else "Once",
                         "BootSourceOverrideTarget": self.TARGET[device]}}
        etag = headers.get("ETag") or system.get("@odata.etag")  # some BMCs refuse a change without it
        self._call("PATCH", system.get("@odata.id"), body, {"If-Match": etag} if etag else None)

    def screen(self, region=None):
        if region:
            raise OobError("this BMC sends the whole screen only")
        manager = self._only("Managers")[1].get("@odata.id") or ""
        if not manager.endswith("/iDRAC.Embedded.1"):
            raise OobError("this BMC's API has no screenshot (iDRAC has one); use the serial console or an IP-KVM")
        action = "DellLCService/Actions/DellLCService.ExportServerScreenShot"
        try:
            got = self._call("POST", f"{manager}/Oem/Dell/{action}", {"FileType": "ServerScreenShot"})[1]
        except OobError as exc:
            if "HTTP 404" not in str(exc):
                raise
            got = self._call("POST", f"/redfish/v1/Dell/Managers/iDRAC.Embedded.1/{action}", {"FileType": "ServerScreenShot"})[1]
        try:
            return base64.b64decode(got["ServerScreenShotFile"]), ""
        except (KeyError, TypeError, ValueError):
            raise OobError("the iDRAC sent no screenshot (is the server on?)") from None


class Ipmi:
    can = frozenset({"status", "sensors", "log", "power", "boot"})
    POWER = {"on": "on", "off": "soft", "force_off": "off", "reset": "reset", "cycle": "cycle"}
    BOOT = {"pxe": "pxe", "disk": "disk", "cd": "cdrom", "usb": "floppy", "bios": "bios", "none": "none"}

    def __init__(self, entry, secret):
        self.entry, self.secret = entry, secret

    def argv(self, *args) -> list:
        exe = shutil.which("ipmitool")
        if exe is None:
            raise OobError("ipmitool is not installed on the gateway. Install it there, or use the BMC's Redfish API")
        parts = urlsplit(self.entry["url"])
        return [exe, "-I", "lanplus", "-H", parts.hostname, "-p", str(parts.port or 623), "-U", self.entry["user"], "-E", *args]

    def env(self) -> dict:
        """The password goes in the child's environment (-E), never on its command line."""
        return {"PATH": os.environ.get("PATH", ""), "TERM": "xterm-256color", "IPMI_PASSWORD": self.secret}

    def _run(self, *args) -> str:
        try:
            done = subprocess.run(self.argv(*args), env=self.env(), capture_output=True, text=True, errors="replace",
                                  timeout=2 * TIMEOUT_S, check=False, stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired:
            raise OobError(f"the BMC did not answer ipmitool within {2 * TIMEOUT_S} s") from None
        if done.returncode:
            raise OobError(f"ipmitool: {done.stderr.strip()[-300:] or 'failed'}")
        return done.stdout

    def status(self):
        text = self._run("chassis", "status")
        rows = dict(re.findall(r"(?m)^(.+?)\s*:\s*(.*?)\s*$", text))
        faults = [k for k in ("Power Overload", "Main Power Fault", "Power Control Fault", "Drive Fault", "Cooling/Fan Fault")
                  if rows.get(k) == "true"]
        return {"power": rows.get("System Power", "unknown"), "health": "Critical" if faults else "OK", "faults": faults}

    def sensors(self):
        rows = [[c.strip() for c in line.split("|")] for line in self._run("sdr", "elist").splitlines()]
        return {"sensors": [{"name": r[0], "value": r[4], "health": {"ok": "OK", "nc": "Warning", "cr": "Critical", "nr": "Critical"}.get(r[2])}
                            for r in rows if len(r) == 5 and r[2] != "ns"]}

    def log(self):
        rows = [[c.strip() for c in line.split("|")] for line in self._run("sel", "elist").splitlines() if "|" in line]
        entries = [{"at": " ".join(r[1:3]), "severity": None, "message": " | ".join(r[3:])} for r in rows]
        return {"log": "sel", "entries": entries[::-1][:LOG_MAX], "total": len(entries)}

    def power(self, action):
        self._run("chassis", "power", self.POWER[action])

    def boot(self, device):
        self._run("chassis", "bootdev", self.BOOT[device])


class JetKvm:
    """Firmware 0.5.12 or later, with "Allow agents and API access" on and a token of the Control role."""
    can = frozenset({"status", "power", "screen", "keys", "serial"})

    def __init__(self, entry, secret):
        self.http = Http(entry, {"Authorization": f"Bearer {secret}"})

    @staticmethod
    def _error(status, data) -> str:
        error = data.get("error") if isinstance(data, dict) else None
        if status == 404 and not error:
            return "this JetKVM has no API: update its firmware to 0.5.12 or later"
        said = (error.get("data") or error.get("message")) if isinstance(error, dict) else error
        return f"the JetKVM refused (HTTP {status}): {said or 'no reason given'}"

    def _post(self, path, method, params):
        status, _headers, data = self.http.json("POST", path, {"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
        if status >= 400 or not isinstance(data, dict) or data.get("error"):
            raise OobError(self._error(status, data))
        return data.get("result")

    def _tool(self, name, **args) -> str:
        result = self._post("/api/mcp", "tools/call", {"name": name, "arguments": args}) or {}
        text = "\n".join(c.get("text", "") for c in result.get("content") or [] if c.get("type") == "text")
        if result.get("isError"):
            raise OobError(f"the JetKVM refused: {text or 'no reason given'}")
        return text

    def _powered(self):
        """(extension, whether the power is on or None)"""
        active = self._post("/api/rpc", "getActiveExtension", {})
        if active == "atx-power":
            return active, bool((self._post("/api/rpc", "getATXState", {}) or {}).get("power"))
        if active == "dc-power":
            return active, bool((self._post("/api/rpc", "getDCPowerState", {}) or {}).get("isOn"))
        return active, None

    def status(self):
        active, on = self._powered()
        video = self._post("/api/rpc", "getVideoState", {}) or {}
        return {"power": "unknown" if on is None else "on" if on else "off", "extension": active or None,
                "video": {k: video.get(k) for k in ("ready", "error", "width", "height") if video.get(k) not in (None, "")}}

    def power(self, action):
        active, on = self._powered()
        if on is None:
            raise OobError("this JetKVM cannot switch the power: it needs its ATX or DC power extension, connected and active")
        if (action == "on") == on and action in ("on", "off"):
            return
        steps = {"atx-power": {"on": "press_power", "off": "press_power", "force_off": "hold_power", "reset": "press_reset"},
                 "dc-power": {"on": "dc_on", "force_off": "dc_off"}}[active]
        if action not in steps:
            raise OobError(f"the JetKVM's {active} extension does not offer {action}; it offers {', '.join(steps)}")
        self._tool("power", action=steps[action])

    def screen(self, region=None):
        path = "/api/screenshot" + (f"?region={','.join(map(str, region))}" if region else "")
        status, _headers, data = self.http.send("GET", path)
        if status != 200:
            try:
                data = json.loads(data)
            except ValueError:
                data = None
            raise OobError(self._error(status, data))
        return data, ""

    def type_text(self, text):
        self._tool("type_text", text=text)

    def press(self, keys):
        self._tool("press_key", keys=keys)

    def serial(self, data) -> str:
        return self._tool("serial", **({"input": data} if data else {}))


class PiKvm:
    can = frozenset({"status", "power", "screen", "keys"})
    POWER = {"on": "on", "off": "off", "force_off": "off_hard", "reset": "reset_hard"}
    KEYS = {"ctrl": "ControlLeft", "shift": "ShiftLeft", "alt": "AltLeft", "altgr": "AltRight", "meta": "MetaLeft",
            "enter": "Enter", "esc": "Escape", "tab": "Tab", "space": "Space", "backspace": "Backspace", "delete": "Delete",
            "insert": "Insert", "home": "Home", "end": "End", "pageup": "PageUp", "pagedown": "PageDown", "up": "ArrowUp",
            "down": "ArrowDown", "left": "ArrowLeft", "right": "ArrowRight", "minus": "Minus", "slash": "Slash",
            **{f"f{n}": f"F{n}" for n in range(1, 13)}, **{str(n): f"Digit{n}" for n in range(10)},
            **{c: f"Key{c.upper()}" for c in "abcdefghijklmnopqrstuvwxyz"}}

    def __init__(self, entry, secret):
        self.http = Http(entry, {"X-KVMD-User": entry["user"], "X-KVMD-Passwd": secret})

    def _call(self, method, path, body=None):
        status, _headers, data = self.http.send(method, path, body)
        if status == 200:
            return data
        try:
            said = json.loads(data)["result"]["error_msg"]
        except (ValueError, KeyError, TypeError):
            said = "no picture from the machine" if status == 503 else "no reason given"
        raise OobError(f"the PiKVM refused (HTTP {status}): {said}")

    def status(self):
        atx = json.loads(self._call("GET", "/api/atx")).get("result") or {}
        on = (atx.get("leds") or {}).get("power")
        return {"power": ("on" if on else "off") if atx.get("enabled") else "unknown"}

    def power(self, action):
        if action not in self.POWER:
            raise OobError(f"a PiKVM does not offer {action}; it offers {', '.join(self.POWER)}")
        self._call("POST", f"/api/atx/power?action={self.POWER[action]}&wait=1")

    def screen(self, region=None):
        if region:
            raise OobError("a PiKVM sends the whole screen only")
        image = self._call("GET", "/api/streamer/snapshot")
        try:
            text = self._call("GET", "/api/streamer/snapshot?ocr=1").decode("utf-8", "replace")
        except OobError:  # text recognition is an extra a PiKVM may lack; the picture is the answer
            text = ""
        return image, text

    def type_text(self, text):
        self._call("POST", "/api/hid/print?limit=0", text.encode())

    def press(self, keys):
        unknown = [k for k in keys.split("+") if k not in self.KEYS]
        if unknown:
            raise OobError(f"unknown key {unknown[0]!r}; for example enter, esc, f2, up, ctrl+alt+delete")
        self._call("POST", "/api/hid/events/send_shortcut?" + urlencode({"keys": ",".join(self.KEYS[k] for k in keys.split("+"))}))


CONTROLLERS = {"redfish": Redfish, "ipmi": Ipmi, "jetkvm": JetKvm, "pikvm": PiKvm}


# -- serial console over ssh or serial-over-LAN -------------------------------
ANSI = re.compile(rb"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[ -/]*[0-~])")
BUFFER_MAX = 64 * 1024
QUIET_S, ANSWER_S, OPEN_S, IDLE_S = 0.7, 8.0, 20.0, 600.0
PROMPT = re.compile(r">\s*\Z")  # racadm>>, hpiLO->, ->
# What iDRAC, iLO and Supermicro say once the console is open: each names the keys that leave it.
CONNECTED = re.compile(r"(?i)to end type|to return to the CLI|to terminate session")


class Serial:
    """One open serial console. Output is kept from the start, so a boot is not lost between two calls."""

    def __init__(self, proc, start=b"", after=lambda: None):
        self.proc, self.used, self._after = proc, time.monotonic(), after
        self._buf, self._dropped, self._last, self._ended = bytearray(), False, time.monotonic(), False
        self._news = threading.Condition()
        self._turn = threading.Lock()
        threading.Thread(target=self._read, name="horos-oob-serial", daemon=True).start()
        if start:
            # until the BMC's own shell has handed over, what is typed would be a command to the BMC
            said = self._until(PROMPT) + self._until(CONNECTED, start)
            with self._news:
                self._buf[:0] = said.encode()

    def _read(self):
        while True:
            try:
                data = self.proc.read(4096)
            except (EOFError, OSError):
                break
            if not data:
                break
            with self._news:
                self._buf += data
                if len(self._buf) > BUFFER_MAX:
                    del self._buf[:-BUFFER_MAX]
                    self._dropped = True
                self._last = time.monotonic()
                self._news.notify_all()
        with self._news:
            self._ended = True
            self._news.notify_all()

    def _until(self, wanted, data=b"") -> str:
        end, said = time.monotonic() + OPEN_S, self.exchange(data)
        while not wanted.search(said) and self.alive and time.monotonic() < end:
            said += self.exchange(b"", 1.0)
        if not wanted.search(said):
            self.close()
            raise OobError(f"the BMC did not open its serial console. It said: {said.strip()[-300:] or 'nothing'}")
        return said

    @property
    def alive(self):
        return not self._ended

    def exchange(self, data: bytes, wait_s=ANSWER_S) -> str:
        """Send ``data``, wait until the console has been quiet for a moment (at most ``wait_s``), return what is new."""
        with self._turn:
            self.used = time.monotonic()
            if data:
                if self._ended:
                    raise OobError("the serial console ended; the next call opens it again")
                self.proc.write(data)
            began = time.monotonic()
            with self._news:
                while not self._ended:
                    now = time.monotonic()
                    quiet = self._last + QUIET_S if self._buf and self._last >= began else began + wait_s
                    left = min(quiet, began + wait_s) - now
                    if left <= 0:
                        break
                    self._news.wait(left)
                raw, self._buf = bytes(self._buf), bytearray()
                cut, self._dropped = self._dropped, False
            self.used = time.monotonic()
        text = re.sub(rb"\r+\n", b"\n", ANSI.sub(b"", raw)).replace(b"\x00", b"").decode("utf-8", "replace")
        return ("[older output was dropped]\n" if cut else "") + text

    def close(self):
        from .console import _terminate
        _terminate(self.proc, 1.0)
        try:
            self._after()
        except OobError as exc:
            log.warning("the BMC may still hold the serial console that was closed: %s", exc)


class Consoles:
    """The open serial consoles, one per machine. An idle one is closed: a BMC serves one console session at a time."""

    def __init__(self):
        self._open, self._lock = {}, threading.Lock()

    def get(self, key, make):
        with self._lock:
            self._sweep()
            held = self._open.get(key)
            if held is None or not held.alive:
                held = self._open[key] = make()
                self._later()
            return held

    def _sweep(self):
        for key, held in list(self._open.items()):
            if not held.alive or time.monotonic() - held.used > IDLE_S:
                del self._open[key]
                held.close()

    def _later(self):
        def look():
            with self._lock:
                self._sweep()
                if self._open:
                    self._later()
        timer = threading.Timer(IDLE_S / 4, look)
        timer.daemon = True
        timer.start()

    def close(self, key) -> bool:
        with self._lock:
            held = self._open.pop(key, None)
        if held:
            held.close()
        return held is not None


CONSOLES = Consoles()


def _spawn_serial(entry, ssh_cfg, secret, spawn):
    """-> an open Serial through the BMC's ssh shell (the operator's key and alias) or ipmitool's serial-over-LAN."""
    from .console import default_spawner, spawn_env, ssh_config_aliases

    if entry["kind"] == "ipmi":
        tool = Ipmi(entry, secret())
        # an ipmitool that is ended leaves its session open on the BMC, which then refuses the next one
        return Serial((spawn or default_spawner)(tool.argv("sol", "activate"), tool.env()),
                      after=lambda: tool._run("sol", "deactivate"))
    alias = entry["serial_alias"]
    if alias not in ssh_config_aliases(ssh_cfg.parent.parent):
        raise OobError(f"the serial console's ssh alias {alias!r} is not in the gateway's ssh config")
    argv = ["ssh", "-F", str(ssh_cfg), "-tt", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "ControlMaster=no",
            "-o", "ControlPath=none", "-e", "none", "--", alias]
    return Serial((spawn or default_spawner)(argv, spawn_env()), SERIAL[entry["serial"]].encode() + b"\r")


# -- one operation on a machine -----------------------------------------------
class Controllers:
    """A machine's controllers for one call. ``vault`` resolves refs; a secret lives as long as the call that needs it."""

    ORDER = {"screen": ("kvm", "bmc"), "keys": ("kvm",)}  # else the BMC first: it knows the power state for certain

    def __init__(self, rec, vault, *, ssh_cfg=None, spawn=None, make=None, consoles=CONSOLES, scope=""):
        self.rec, self.vault, self.ssh_cfg, self.spawn = rec, vault, ssh_cfg, spawn
        self.make, self.consoles, self.key = make or CONTROLLERS, consoles, (str(scope), rec["id"])

    def _can(self, slot, op) -> bool:
        entry = (self.rec.get("oob") or {}).get(slot)
        if entry is None:
            return False
        if op == "serial" and slot == "bmc":
            return entry["kind"] == "ipmi" or bool(entry.get("serial"))
        return op in self.make[entry["kind"]].can

    def _slot(self, op) -> str:
        for slot in self.ORDER.get(op, SLOTS):
            if self._can(slot, op):
                return slot
        have = ", ".join(e["kind"] for e in (self.rec.get("oob") or {}).values())
        needs = {"keys": "typing needs an IP-KVM", "serial": "a serial console needs a BMC with serial set, or a JetKVM"}
        raise OobError(f"{self.rec['machine']!r} cannot do {op} out of band with what it has ({have})"
                       + (f": {needs[op]}" if op in needs else ""))

    def _secret(self, slot):
        try:
            return self.vault.get(self.rec["oob"][slot]["ref"])
        except HorosError as exc:
            raise OobError(f"the {slot}'s secret could not be read: {exc}. The Hermes profile this runs in needs the vault settings "
                           "and an unlocked BW_SESSION of its own; the operator sets them") from None

    def _with(self, slot, work):
        entry = self.rec["oob"][slot]
        with self._secret(slot) as secret:
            return work(self.make[entry["kind"]](entry, secret.reveal().decode().strip()))

    def _do(self, op, work):
        slot = self._slot(op)
        return {"via": self.rec["oob"][slot]["kind"], **(self._with(slot, work) or {})}

    def capabilities(self) -> list:
        ops = ("status", "sensors", "log", "power", "boot", "screen", "keys", "serial")
        return [op for op in ops if any(self._can(slot, op) for slot in SLOTS)]

    def status(self):
        """Every controller's own answer: one that fails does not hide the other."""
        out = {"can": self.capabilities()}
        for slot in SLOTS:
            if self._can(slot, "status"):
                try:
                    out[slot] = {"kind": self.rec["oob"][slot]["kind"], **self._with(slot, lambda c: c.status())}
                except HorosError as exc:
                    out[slot] = {"kind": self.rec["oob"][slot]["kind"], "error": str(exc)}
        return out

    def sensors(self):
        return self._do("sensors", lambda c: c.sensors())

    def log(self):
        return self._do("log", lambda c: c.log())

    def power(self, action):
        if action not in POWER:
            raise OobError(f"action must be one of {', '.join(POWER)}")
        return {**self._do("power", lambda c: c.power(action)), "asked": action}

    def boot(self, device):
        if device not in BOOT:
            raise OobError(f"device must be one of {', '.join(BOOT)}")
        return {**self._do("boot", lambda c: c.boot(device)), "next_boot": device}

    def screen(self, region=None):
        """-> (via, image bytes, recognised text or "")"""
        if region is not None and (not isinstance(region, list) or len(region) != 4
                                   or any(not isinstance(n, int) or isinstance(n, bool) or n < 0 for n in region)):
            raise OobError("region must be [x, y, width, height] in screenshot pixels")
        slot = self._slot("screen")
        image, text = self._with(slot, lambda c: c.screen(region))
        return self.rec["oob"][slot]["kind"], image, text

    def keys(self, text=None, keys=None):
        """Type ``text``, then press each combination of ``keys`` in turn."""
        if keys is not None and not isinstance(keys, list):
            raise OobError("keys is a list, such as [\"f2\"] or [\"ctrl+alt+delete\"]")
        combos = [k.lower().replace(" ", "") for k in keys or [] if isinstance(k, str)]
        if (not text and not combos) or len(combos) != len(keys or []) or not all(combos) or len(combos) > 50:
            raise OobError("give text to type, keys to press (a list of at most 50, such as [\"f2\"] or [\"ctrl+alt+delete\"]), or both")
        if text and (not isinstance(text, str) or len(text) > TEXT_MAX):
            raise OobError(f"text is limited to {TEXT_MAX} characters a call")

        def send(controller):
            if text:
                controller.type_text(text)
            for combo in combos:
                controller.press(combo)
        return self._do("keys", send)

    def serial(self, data=None, wait_s=None):
        """Send ``data`` as it is (Enter is \\r) and return what the console said since the last call."""
        if data is not None and (not isinstance(data, str) or len(data) > TEXT_MAX):
            raise OobError(f"input is text of at most {TEXT_MAX} characters")
        wait = ANSWER_S if wait_s is None else max(0.0, min(float(wait_s), 60.0))
        slot = self._slot("serial")
        entry = self.rec["oob"][slot]
        if slot == "kvm":
            return {"via": entry["kind"], "output": self._with(slot, lambda c: c.serial(data))}

        def secret():
            with self._secret(slot) as held:
                return held.reveal().decode().strip()
        try:
            console = self.consoles.get(self.key, lambda: _spawn_serial(entry, self.ssh_cfg, secret, self.spawn))
            output = console.exchange((data or "").encode(), wait)
        except OSError as exc:
            raise OobError(f"the serial console could not be used: {exc}") from None
        return {"via": entry["kind"], "output": output, "open": console.alive}

    def serial_close(self):
        return {"closed": self.consoles.close(self.key)}
