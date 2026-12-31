"""In-container headless-Chromium driver for the e2e ui suite (runs under the image's python, which has `websockets`).

Reads one JSON command per stdin line, answers one JSON line per command: {"ok": value} or {"err": message}.
Same CDP approach as tests/harness/browser_session.py (real mouse and key events); the host side is e2e/ui_browser.py.
Commands: js(expr) | wait(expr, secs) | click(sel) | right_click(sel) | key(key) | type(text) | paste(text) | shot(path) | goto(url) | viewport(width, height, mobile) | log | quit.
"""
import json
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

from websockets.sync.client import connect

CHROME = Path("/etc/hermes/chromium-executable-path").read_text().strip()
PORT = 9333
CLICK_WAIT_S = 20
KEYS = {"Escape": 27, "Enter": 13, "Tab": 9, "Backspace": 8}


class Cdp:
    def __init__(self, url):
        self.ws = connect(url, max_size=64 * 1024 * 1024)
        self.n = 0
        self.log = []

    def call(self, method, **params):
        self.n += 1
        self.ws.send(json.dumps({"id": self.n, "method": method, "params": params}))
        while True:
            m = json.loads(self.ws.recv())
            if m.get("id") == self.n:
                if "error" in m:
                    raise RuntimeError("%s: %s" % (method, m["error"]))
                return m.get("result", {})
            if m.get("method") == "Runtime.consoleAPICalled":
                self.log.append("console.%s: %s" % (m["params"]["type"], " ".join(str(a.get("value", a.get("description", ""))) for a in m["params"]["args"])))
            elif m.get("method") == "Log.entryAdded":
                e = m["params"]["entry"]
                self.log.append("%s %s: %s" % (e["level"], e["source"], e["text"]))

    def js(self, expr):
        r = self.call("Runtime.evaluate", expression=expr, returnByValue=True, awaitPromise=True, userGesture=True)
        if "exceptionDetails" in r:
            raise RuntimeError("js error: %s" % r["exceptionDetails"].get("exception", {}).get("description", r["exceptionDetails"]))
        return r.get("result", {}).get("value")


def launch():
    prof = tempfile.mkdtemp(prefix="ui-prof-")
    proc = subprocess.Popen([CHROME, "--headless=new", "--no-sandbox", "--disable-gpu", "--remote-debugging-port=%d" % PORT,
                             "--user-data-dir=" + prof, "--window-size=1440,900", "about:blank"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        try:
            tabs = json.load(urllib.request.urlopen("http://127.0.0.1:%d/json" % PORT, timeout=2))
            return proc, [t for t in tabs if t["type"] == "page"][0]["webSocketDebuggerUrl"]
        except (OSError, IndexError):
            time.sleep(0.2)
    proc.kill()
    raise RuntimeError("chromium did not expose CDP within 30 s")


def wait(c, expr, secs):
    deadline = time.monotonic() + secs
    last = "condition false"
    while time.monotonic() < deadline:
        try:
            if c.js(expr):
                return True
        except RuntimeError as exc:
            last = str(exc)
        time.sleep(0.15)
    raise RuntimeError("timeout after %ss waiting for: %s (last: %s)" % (secs, expr, last))


LOCATE = ("(function(){var re=%s;var e=[].slice.call(document.querySelectorAll(%s)).filter(function(n){"
          "return !re||re.test(n.innerText||'')})[0];if(!e)return 'no element';e.scrollIntoView({block:'center'});"
          "var r=e.getBoundingClientRect();var x=r.x+r.width/2,y=r.y+r.height/2;var h=document.elementFromPoint(x,y);"
          "if(!h||!(e===h||e.contains(h)))return 'obscured by '+(h?h.outerHTML.slice(0,120):'nothing');return [x,y]})()")


def click(c, selector, text=None, pre=None, button="left"):
    """Real mouse click on the first match (optionally whose text matches), retried while something covers it;
    `pre` is JS run before each attempt to clear the way (dismiss a card or toast)."""
    expr = LOCATE % ("new RegExp(%s)" % json.dumps(text) if text else "null", json.dumps(selector))
    deadline = time.monotonic() + CLICK_WAIT_S
    while True:
        if pre:
            c.js(pre)
        box = c.js(expr)
        if isinstance(box, list):
            break
        if time.monotonic() > deadline:
            raise RuntimeError("cannot click %s: %s" % (selector, box))
        time.sleep(0.15)
    for t in ("mouseMoved", "mousePressed", "mouseReleased"):
        c.call("Input.dispatchMouseEvent", type=t, x=box[0], y=box[1], button=button, clickCount=1)


def key(c, name):
    code = KEYS.get(name)
    if code is None:
        c.call("Input.dispatchKeyEvent", type="keyDown", key=name, text=name)
        c.call("Input.dispatchKeyEvent", type="keyUp", key=name)
        return
    c.call("Input.dispatchKeyEvent", type="keyDown", key=name, code=name, windowsVirtualKeyCode=code, text="\r" if name == "Enter" else "")
    c.call("Input.dispatchKeyEvent", type="keyUp", key=name, code=name, windowsVirtualKeyCode=code)


def paste(c, text):
    """Put text on the browser's clipboard, as a copy elsewhere would, and press a real Ctrl+V in the focused element."""
    c.js("(function(){var a=document.activeElement,t=document.createElement('textarea');t.value=%s;document.body.appendChild(t);"
         "t.select();var ok=document.execCommand('copy');t.remove();a.focus();if(!ok)throw new Error('copy refused')})()" % json.dumps(text))
    for t in ("rawKeyDown", "keyUp"):
        c.call("Input.dispatchKeyEvent", type=t, key="v", code="KeyV", windowsVirtualKeyCode=86, modifiers=2)


def handle(c, cmd):
    op = cmd["op"]
    if op == "js":
        return c.js(cmd["expr"])
    if op == "wait":
        return wait(c, cmd["expr"], cmd.get("secs", 30))
    if op == "click":
        return click(c, cmd["sel"], cmd.get("text"), cmd.get("pre"))
    if op == "right_click":
        return click(c, cmd["sel"], button="right")
    if op == "paste":
        return paste(c, cmd["text"])
    if op == "key":
        return key(c, cmd["key"])
    if op == "type":
        for ch in cmd["text"]:
            key(c, "Enter" if ch == "\n" else ch)
        return True
    if op == "shot":
        import base64
        Path(cmd["path"]).parent.mkdir(parents=True, exist_ok=True)
        Path(cmd["path"]).write_bytes(base64.b64decode(c.call("Page.captureScreenshot", format="png")["data"]))
        return cmd["path"]
    if op == "log":
        out, c.log = c.log, []
        return out
    if op == "goto":
        c.call("Page.navigate", url=cmd["url"])
        return True
    if op == "viewport":
        c.call("Emulation.setDeviceMetricsOverride", width=cmd["width"], height=cmd["height"],
               deviceScaleFactor=cmd.get("scale", 1), mobile=bool(cmd.get("mobile", False)))
        return True
    raise RuntimeError("unknown op " + op)


def main():
    proc, ws_url = launch()
    c = Cdp(ws_url)
    c.call("Page.enable")
    c.call("Runtime.enable")
    c.call("Log.enable")
    print(json.dumps({"ok": "ready"}), flush=True)
    try:
        for line in sys.stdin:
            cmd = json.loads(line)
            if cmd["op"] == "quit":
                break
            try:
                out = {"ok": handle(c, cmd)}
            except Exception as exc:  # reported to the host, which fails the check
                out = {"err": "%s: %s" % (type(exc).__name__, exc)}
            print(json.dumps(out), flush=True)
    finally:
        proc.terminate()


if __name__ == "__main__":
    main()
