"""Drive a real (headless Chromium) browser through the Console flow against the harness server.

  python3 browser_session.py <evidence-dir> [base-url]

Real mouse and key events over CDP: login -> list -> click Console -> Confirm -> type commands -> exit.
Writes screenshots, the DOM transcript and a JSON result into <evidence-dir>. Only talks to the harness
on 127.0.0.1 (which talks only to the sshd fixture container, named in that fixture's env.sh).
"""

from __future__ import annotations

import base64
import json
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

from websockets.sync.client import connect

CHROME = Path(Path("/etc/hermes/chromium-executable-path").read_text().strip())


class Cdp:
    def __init__(self, url):
        self.ws = connect(url, max_size=64 * 1024 * 1024)
        self.n = 0

    def call(self, method, **params):
        self.n += 1
        self.ws.send(json.dumps({"id": self.n, "method": method, "params": params}))
        while True:
            m = json.loads(self.ws.recv())
            if m.get("id") == self.n:
                if "error" in m:
                    raise RuntimeError(f"{method}: {m['error']}")
                return m.get("result", {})

    def js(self, expr):
        r = self.call("Runtime.evaluate", expression=expr, returnByValue=True, awaitPromise=True)
        return r.get("result", {}).get("value")


def main():
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    base = sys.argv[2] if len(sys.argv) > 2 else "http://127.0.0.1:8765"
    prof = tempfile.mkdtemp(prefix="chrome-prof-", dir=str(out))
    chrome = subprocess.Popen([str(CHROME), "--headless=new", "--no-sandbox", "--disable-gpu", "--remote-debugging-port=9333",
                               f"--user-data-dir={prof}", "--window-size=1100,800", "about:blank"],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    result = {"steps": []}
    try:
        tabs = None
        for _ in range(60):
            try:
                tabs = json.load(urllib.request.urlopen("http://127.0.0.1:9333/json", timeout=2))
                break
            except Exception:  # noqa: BLE001
                time.sleep(0.3)
        page = [t for t in tabs if t["type"] == "page"][0]
        c = Cdp(page["webSocketDebuggerUrl"])
        c.call("Page.enable")
        c.call("Runtime.enable")

        def shot(name):
            data = c.call("Page.captureScreenshot", format="png")["data"]
            (out / f"{name}.png").write_bytes(base64.b64decode(data))

        def wait_for(expr, what, secs=30):
            end = time.time() + secs
            while time.time() < end:
                if c.js(expr):
                    return
                time.sleep(0.2)
            raise AssertionError(f"timeout waiting for {what}")

        def click(selector):
            box = c.js(f"(function(){{var e=document.querySelector({json.dumps(selector)});if(!e)return null;"
                       "var r=e.getBoundingClientRect();return [r.x+r.width/2,r.y+r.height/2];})()")
            assert box, f"no element {selector}"
            for t in ("mouseMoved", "mousePressed", "mouseReleased"):
                c.call("Input.dispatchMouseEvent", type=t, x=box[0], y=box[1], button="left", clickCount=1)

        def type_text(s):
            for ch in s:
                if ch == "\n":
                    c.call("Input.dispatchKeyEvent", type="keyDown", key="Enter", code="Enter", windowsVirtualKeyCode=13, text="\r")
                    c.call("Input.dispatchKeyEvent", type="keyUp", key="Enter", code="Enter", windowsVirtualKeyCode=13)
                else:
                    c.call("Input.dispatchKeyEvent", type="keyDown", key=ch, text=ch)
                    c.call("Input.dispatchKeyEvent", type="keyUp", key=ch)

        c.call("Page.navigate", url=f"{base}/login/alice")
        wait_for("!!document.querySelector('[data-testid=horos-table]')", "entity table")
        wait_for("!!document.querySelector('tr[data-entity=sshd-fixture] [data-testid=horos-console-ssh]')", "ssh button on fixture row")
        rows = c.js("Array.from(document.querySelectorAll('tr[data-entity]')).map(r=>({id:r.dataset.entity,"
                    "ssh:!!r.querySelector('[data-testid=horos-console-ssh]'),"
                    "url:(r.querySelector('[data-testid=horos-console-url]')||{}).outerHTML||null}))")
        result["rows"] = rows
        shot("1-list")
        byid = {r["id"]: r for r in rows}
        assert byid["sshd-fixture"]["ssh"] is True
        assert byid["example-never"]["ssh"] is False, "contact never must have no button"
        assert byid["example-frozen"]["ssh"] is False, "frozen must have no button"
        assert byid["example-web"]["ssh"] is False and 'rel="noopener noreferrer"' in byid["example-web"]["url"]
        result["steps"].append("list ok: button only for contact on-request, not never/frozen; url entity is a rel=noopener link")

        assert c.js("!!document.querySelector('[data-testid=horos-confirm]')") is False
        click("tr[data-entity=sshd-fixture] [data-testid=horos-console-ssh]")
        wait_for("!!document.querySelector('[data-testid=horos-confirm]')", "confirm dialog")
        result["dialog_text"] = c.js("document.querySelector('[data-testid=horos-confirm]').textContent")
        # clicking must not have requested a nonce or opened a socket yet
        assert c.js("!document.querySelector('[data-testid=horos-term]')") is True
        shot("2-confirm-dialog")
        result["steps"].append("click shows confirm dialog; no terminal yet")

        click("[data-testid=horos-confirm-ok]")
        wait_for("(document.querySelector('[data-testid=horos-status]')||{textContent:''}).textContent.indexOf('connected')===0", "connected")
        wait_for("/\\$ $/.test(document.querySelector('[data-testid=horos-out]').textContent)", "shell prompt", 40)  # ssh handshake through the fixture
        c.js("document.querySelector('[data-testid=horos-out]').focus()")
        type_text("echo browser-ok-$((20+22))\n")
        wait_for("document.querySelector('[data-testid=horos-out]').textContent.indexOf('browser-ok-42\\n')>=0 || "
                 "/browser-ok-42\\s*$/m.test(document.querySelector('[data-testid=horos-out]').textContent)", "command output", 40)
        type_text("id -un\n")
        wait_for("/(^|\\n)tester(\\r?\\n|$)/.test(document.querySelector('[data-testid=horos-out]').textContent)", "id -un output", 40)
        shot("3-session")
        type_text("exit\n")
        wait_for("document.querySelector('[data-testid=horos-status]').textContent.indexOf('session ended')===0", "session end", 40)
        shot("4-ended")
        result["transcript"] = c.js("document.querySelector('[data-testid=horos-out]').textContent")
        result["final_status"] = c.js("document.querySelector('[data-testid=horos-status]').textContent")
        result["steps"].append("confirm -> session -> typed commands -> exit")
        (out / "transcript.txt").write_text(result["transcript"])
        (out / "result.json").write_text(json.dumps(result, indent=2))
        print(json.dumps({k: result[k] for k in ("steps", "final_status", "dialog_text")}, indent=2))
        print("--- transcript ---")
        print(result["transcript"])
    finally:
        chrome.terminate()
        try:
            chrome.wait(10)
        except Exception:  # noqa: BLE001
            chrome.kill()


if __name__ == "__main__":
    main()
