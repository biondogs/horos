"""One simulated machine behind an iDRAC-like Redfish BMC, a JetKVM and a PiKVM, on real HTTP(S) ports.

The machine boots when powered: POST, then the firmware setup, a rescue prompt (its disk entry is broken) or a login prompt.
At the rescue prompt ``fsck -y`` repairs it. Paths, fields and refusals follow the vendors' published APIs.
"""

import base64
import hashlib
import json
import ssl
import struct
import subprocess
import sys
import threading
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

USER, SECRET = "horos", "s3cret-pass"
SYSTEM = "/redfish/v1/Systems/System.Embedded.1"
MANAGER = "/redfish/v1/Managers/iDRAC.Embedded.1"
CHASSIS = "/redfish/v1/Chassis/System.Embedded.1"
SHOT = "/Oem/Dell/DellLCService/Actions/DellLCService.ExportServerScreenShot"


def png(text) -> bytes:
    """A valid 1x1 PNG that carries what the screen shows as a text chunk, so a test can read the picture."""
    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 0, 0, 0, 0))
            + chunk(b"tEXt", b"screen\0" + text.encode("latin-1", "replace")) + chunk(b"IDAT", zlib.compress(b"\0\0")) + chunk(b"IEND", b""))


def jpeg(text) -> bytes:
    body = text.encode()
    return b"\xff\xd8\xff\xe0\x00\x04\x00\x00\xff\xfe" + struct.pack(">H", len(body) + 2) + body + b"\xff\xd9"


class Machine:
    def __init__(self, on=True, broken=True):
        self.lock = threading.RLock()
        self.on, self.broken, self.override, self.typed, self.boots = on, broken, None, "", 0
        self.screen = "kernel panic - not syncing" if on else ""

    def power(self, kind):
        with self.lock:
            if kind in ("ForceOff", "GracefulShutdown"):
                self.on, self.screen = False, ""
            elif kind in ("On", "ForceRestart", "PowerCycle"):
                self.on, self.typed, self.boots = True, "", self.boots + 1
                target, self.override = self.override, None
                self.screen = ("BIOS SETUP" if target == "BiosSetup" else "PXE boot" if target == "Pxe"
                               else "rescue# " if self.broken else "box login: ")

    def type(self, text):
        with self.lock:
            for char in text.replace("\r", "\n"):
                if char != "\n":
                    self.typed += char
                    continue
                line, self.typed = self.typed.strip(), ""
                if self.screen.startswith("rescue#"):
                    if line == "fsck -y":
                        self.broken = False
                        self.screen = "rescue# fsck -y\nclean\nrescue# "
                    elif line == "reboot":
                        self.power("ForceRestart")

    def press(self, combo):
        if combo == "enter":
            self.type("\n")
        elif combo == "ctrl+alt+delete":
            self.power("ForceRestart")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_args):
        pass

    def reply(self, status, body=b"", kind="application/json", headers=None):
        raw = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(status)
        for name, value in {"Content-Type": kind, "Content-Length": str(len(raw)), **(headers or {})}.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(raw)

    def handle_any(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        url = urlsplit(self.path)
        self.server.seen.append((self.command, self.path, dict(self.headers), raw))
        if url.path.startswith("/redfish"):
            return self.redfish(url.path, json.loads(raw) if raw else {})
        if self.server.vendor == "jetkvm":
            return self.jetkvm(url.path, json.loads(raw) if raw else {})
        return self.pikvm(url.path, {k: v[0] for k, v in parse_qs(url.query).items()}, raw)

    do_GET = do_POST = do_PATCH = handle_any

    # -- Redfish --------------------------------------------------------------
    def refuse(self, status, text):
        self.reply(status, {"error": {"code": "x", "message": "general", "@Message.ExtendedInfo": [{"Message": text}]}})

    def redfish(self, path, body):
        m, link = self.server.machine, lambda p: {"@odata.id": p}
        if path == "/redfish/v1/":
            return self.reply(200, {k: link(f"/redfish/v1/{k}") for k in ("Systems", "Managers", "Chassis")})
        if self.headers.get("Authorization") != "Basic " + base64.b64encode(f"{USER}:{SECRET}".encode()).decode():
            return self.refuse(401, "Unauthorized")
        if (self.command, path) == ("POST", SYSTEM + "/Actions/ComputerSystem.Reset"):
            m.power(body["ResetType"])
            return self.reply(204)
        if (self.command, path) == ("PATCH", SYSTEM):
            if self.headers.get("If-Match") != 'W/"1"':
                return self.refuse(412, "The ETag does not match")
            m.override = body["Boot"]["BootSourceOverrideTarget"]
            return self.reply(200, {})
        if (self.command, path) == ("POST", MANAGER + SHOT):
            if not m.on:
                return self.refuse(400, "The server is powered off")
            return self.reply(200, {"ServerScreenShotFile": base64.b64encode(png(m.screen)).decode()})
        pages = {
            "/redfish/v1/Systems": {"Members": [link(SYSTEM)]}, "/redfish/v1/Managers": {"Members": [link(MANAGER)]},
            "/redfish/v1/Chassis": {"Members": [link(CHASSIS)]},
            SYSTEM: {"@odata.id": SYSTEM, "PowerState": "On" if m.on else "Off", "Status": {"Health": "Warning"}, "Manufacturer": "Dell Inc.",
                     "Model": "PowerEdge R650", "SKU": "ABC1234", "BiosVersion": "1.2.3", "BootProgress": {"LastState": "OSRunning"},
                     "Boot": {"BootSourceOverrideTarget": m.override or "None", "BootSourceOverrideEnabled": "Once" if m.override else "Disabled"},
                     "Actions": {"#ComputerSystem.Reset": {"target": SYSTEM + "/Actions/ComputerSystem.Reset", "ResetType@Redfish.AllowableValues":
                                                           ["On", "ForceOff", "ForceRestart", "GracefulShutdown", "PowerCycle", "Nmi"]}}},
            MANAGER: {"@odata.id": MANAGER, "LogServices": link(MANAGER + "/LogServices")},
            MANAGER + "/LogServices": {"Members": [link(MANAGER + "/LogServices/Lclog"), link(MANAGER + "/LogServices/Sel")]},
            MANAGER + "/LogServices/Sel": {"Entries": link(MANAGER + "/LogServices/Sel/Entries")},
            MANAGER + "/LogServices/Sel/Entries": {"Members@odata.count": 2, "Members": [
                {"Created": "2026-12-01T00:00:00Z", "Severity": "OK", "Message": "Log cleared."}],
                "Members@odata.nextLink": MANAGER + "/LogServices/Sel/Entries/Page2"},
            MANAGER + "/LogServices/Sel/Entries/Page2": {"Members": [
                {"Created": "2026-12-27T03:00:00Z", "Severity": "Critical", "Message": "Drive 0 is removed."}]},
            CHASSIS: {"Thermal": link(CHASSIS + "/Thermal"), "Power": link(CHASSIS + "/Power")},
            CHASSIS + "/Thermal": {"Temperatures": [{"Name": "CPU1 Temp", "ReadingCelsius": 61, "Status": {"Health": "OK"}}],
                                   "Fans": [{"FanName": "Fan1", "Reading": 6200, "ReadingUnits": "RPM", "Status": {"Health": "OK"}},
                                            {"FanName": "Fan2", "Reading": None, "Status": {"Health": None}}]},
            CHASSIS + "/Power": {"PowerControl": [{"Name": "System Power", "PowerConsumedWatts": 210}]}}
        if self.command != "GET" or path not in pages:
            return self.refuse(404, "The resource does not exist")
        return self.reply(200, pages[path], headers={"ETag": 'W/"1"'})

    # -- JetKVM -----------------------------------------------------------------
    def jetkvm(self, path, body):
        m = self.server.machine
        if self.headers.get("Authorization") != f"Bearer {SECRET}":
            return self.reply(401, {"jsonrpc": "2.0", "error": {"code": -32001, "message": "The token is not valid"}})
        if path == "/api/screenshot":
            if not m.on:
                return self.reply(503, {"jsonrpc": "2.0", "error": {"code": -32603, "message": "The computer sends no picture"}})
            return self.reply(200, jpeg(m.screen), "image/jpeg")
        if path == "/api/rpc":
            results = {"getActiveExtension": "atx-power", "getATXState": {"power": m.on, "hdd": False, "responding": True},
                       "getVideoState": {"ready": m.on, "width": 1280, "height": 720, "error": "" if m.on else "no_signal"}}
            return self.reply(200, {"jsonrpc": "2.0", "id": 1, "result": results[body["method"]]})
        if path != "/api/mcp":
            return self.reply(404)
        tool, args = body["params"]["name"], body["params"]["arguments"]
        if self.server.person:
            return self.reply(200, {"id": 1, "result": {"isError": True, "content": [{"type": "text", "text": "A person has control"}]}})
        said = "ok"
        if tool == "type_text":
            m.type(args["text"])
        elif tool == "press_key":
            m.press(args["keys"])
        elif tool == "power":
            m.power({"press_reset": "ForceRestart", "hold_power": "ForceOff", "press_power": "ForceOff" if m.on else "On"}[args["action"]])
        elif tool == "serial":
            if args.get("input"):
                m.type(args["input"])
            said = m.screen
        return self.reply(200, {"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": said}]}})

    # -- PiKVM ------------------------------------------------------------------
    def pikvm(self, path, query, raw):
        m = self.server.machine
        if (self.headers.get("X-KVMD-User"), self.headers.get("X-KVMD-Passwd")) != (USER, SECRET):
            return self.reply(403, {"ok": False, "result": {"error": "ForbiddenError", "error_msg": "Forbidden"}})
        if path == "/api/atx":
            return self.reply(200, {"ok": True, "result": {"enabled": True, "busy": False, "leds": {"power": m.on, "hdd": False}}})
        if path == "/api/atx/power":
            m.power({"on": "On", "off": "GracefulShutdown", "off_hard": "ForceOff", "reset_hard": "ForceRestart"}[query["action"]])
        elif path == "/api/streamer/snapshot":
            if not m.on:
                return self.reply(503, {"ok": False, "result": {"error": "UnavailableError", "error_msg": "Service Unavailable"}})
            return self.reply(200, m.screen.encode() if query.get("ocr") else jpeg(m.screen), "text/plain" if query.get("ocr") else "image/jpeg")
        elif path == "/api/hid/print":
            m.type(raw.decode())
        elif path == "/api/hid/events/send_shortcut":
            m.press({"Enter": "enter", "ControlLeft,AltLeft,Delete": "ctrl+alt+delete"}.get(query["keys"], query["keys"]))
        else:
            return self.reply(404, {"ok": False, "result": {"error_msg": "no route"}})
        return self.reply(200, {"ok": True, "result": {}})


def certificate(folder):
    """-> (cert file, key file, sha256 fingerprint) of a new self-signed certificate."""
    cert, key = folder / "oob.crt", folder / "oob.key"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=bmc",
                    "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True)
    der = ssl.PEM_cert_to_DER_cert(cert.read_text())
    return cert, key, hashlib.sha256(der).hexdigest()


def serve(machine, vendor, cert=None, host="127.0.0.1"):
    """vendor: redfish, jetkvm or pikvm. ``cert``: what certificate() returned; without it plain HTTP."""
    server = ThreadingHTTPServer((host, 0), Handler)
    server.daemon_threads = True
    server.handle_error = lambda *_: None  # a client that refuses the certificate hangs up
    server.machine, server.vendor, server.person, server.seen = machine, vendor, False, []
    if cert:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert[0], cert[1])
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True).start()
    server.url = f"{'https' if cert else 'http'}://{host}:{server.server_address[1]}"
    return server


def main(folder):
    """For the e2e suite: one machine behind all three devices, their urls and the certificate's sha256 in devices.json."""
    folder = Path(folder)
    cert, machine = certificate(folder), Machine()
    urls = {vendor: serve(machine, vendor, cert).url for vendor in ("redfish", "jetkvm", "pikvm")}
    ready = folder / "devices.tmp"
    ready.write_text(json.dumps({**urls, "cert_sha256": cert[2]}))
    ready.rename(folder / "devices.json")
    threading.Event().wait()


if __name__ == "__main__":
    main(sys.argv[1])
