"""Host-side handle on the in-container Chromium driver (e2e/ui_driver.py): stdlib only, line-JSON over `docker exec -i`."""
import json
import subprocess
from pathlib import Path

from e2e.lib import PYTHON, E2EError, docker

DRIVER_SRC = Path(__file__).with_name("ui_driver.py")
DRIVER_DST = "/tmp/ui_driver.py"
SHOT_DIR = "/tmp/ui-shots"


class Browser:
    def __init__(self, container, out_dir):
        self.c, self.out_dir = container, Path(out_dir)
        self.proc = None

    def __enter__(self):
        docker("cp", str(DRIVER_SRC), "%s:%s" % (self.c.name, DRIVER_DST))
        self.proc = subprocess.Popen(["docker", "exec", "-i", "-u", "hermes", self.c.name, PYTHON, DRIVER_DST],
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)
        ready = json.loads(self.proc.stdout.readline() or "{}")
        if ready.get("ok") != "ready":
            raise E2EError("browser driver did not start: %s" % ready)
        return self

    def __exit__(self, *exc):
        try:
            self.proc.stdin.write('{"op":"quit"}\n')
            self.proc.stdin.flush()
            self.proc.wait(15)
        except (OSError, subprocess.TimeoutExpired):
            self.proc.kill()

    def cmd(self, op, **kw):
        self.proc.stdin.write(json.dumps(dict(kw, op=op)) + "\n")
        self.proc.stdin.flush()
        line = self.proc.stdout.readline()
        if not line:
            raise E2EError("browser driver exited")
        reply = json.loads(line)
        if "err" in reply:
            raise AssertionError("browser %s failed: %s" % (op, reply["err"]))
        return reply["ok"]

    def js(self, expr):
        return self.cmd("js", expr=expr)

    def wait(self, expr, what, secs=30):
        try:
            return self.cmd("wait", expr=expr, secs=secs)
        except AssertionError as exc:
            raise AssertionError("timed out waiting for %s (%s)" % (what, exc))

    def click(self, sel, text=None, pre=None):
        return self.cmd("click", sel=sel, text=text, pre=pre)

    def right_click(self, sel):
        return self.cmd("right_click", sel=sel)

    def paste(self, text):
        return self.cmd("paste", text=text)

    def console_log(self):
        return self.cmd("log")

    def key(self, name):
        return self.cmd("key", key=name)

    def type(self, text):
        return self.cmd("type", text=text)

    def goto(self, url):
        return self.cmd("goto", url=url)

    def viewport(self, width, height, mobile=False):
        """Resize the emulated viewport (real mobile viewport when mobile=True)."""
        return self.cmd("viewport", width=width, height=height, mobile=mobile)

    def shot(self, name):
        """Screenshot the viewport; the file lands in out_dir/<name>.png on the host. Returns that path."""
        self.cmd("shot", path="%s/%s.png" % (SHOT_DIR, name))
        self.out_dir.mkdir(parents=True, exist_ok=True)
        dst = self.out_dir / (name + ".png")
        docker("cp", "%s:%s/%s.png" % (self.c.name, SHOT_DIR, name), str(dst))
        return str(dst)
