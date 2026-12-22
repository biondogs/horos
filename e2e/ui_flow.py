"""Operator-flow helpers for the ui suite: seeding, real sign-in, enabling the desktop half, remote before/after listing."""
import json
import tempfile
from pathlib import Path

from e2e.lib import HOME, USERNAME, docker

REMOTE = "e2e-remote"
RESTRICTED = "e2e-restricted"
FILLER = 31
SEED_PATH = "/tmp/horos-ui-seed.yaml"
DISMISS_ONBOARDING = ("[].slice.call(document.querySelectorAll('button')).filter(function(e){"
                      "return /choose a provider later/.test(e.innerText)}).forEach(function(e){e.click()})")
DISMISS_TOASTS = ("[].slice.call(document.querySelectorAll('p')).filter(function(p){return /Software rendering active/.test(p.innerText)})"
                  ".forEach(function(p){var n=p,x=null;for(var i=0;i<5&&!x&&n.parentNode;i++){n=n.parentNode;x=n.querySelector('button')}"
                  "if(x)x.click()})")
CLEAR = DISMISS_ONBOARDING + ";" + DISMISS_TOASTS
SWITCH = "button[role=switch][aria-label=Horos]"
ROW_LAST = "var r=document.querySelectorAll('tr[data-entity]');r[r.length-1]"
HISTORY_FILES = (".bash_history", ".zsh_history", ".ash_history", ".sh_history", ".lesshst", ".viminfo")
REMOTE_LISTING = ("ls -A ~ | sort; for f in %s; do [ -e ~/$f ] && echo \"SIZE $f $(wc -c < ~/$f)\"; done; true"
                  % " ".join(HISTORY_FILES))


def seed_yaml():
    """FILLER contact-never machines, the restricted one and e2e-remote (contact on-request, console ssh alias)."""
    rows = ["records:"]
    for i in range(1, FILLER + 1):
        rows += ["  - machine: e2e-m%02d" % i, "    board: board-%d" % (i % 4), "    access: none",
                 "    type: %s" % ("test" if i % 3 else "dev"), "    contact: never"]
    for name, board in ((RESTRICTED, "board-0"), (REMOTE, "board-ssh")):
        rows += ["  - machine: " + name, "    board: " + board, "    access: ssh", "    type: test",
                 "    contact: on-request", "    console:", "      kinds: [ssh]", "      ssh_alias: " + REMOTE]
    return "\n".join(rows) + "\n"


def seed(c):
    """Import the seed with `hermes hw import`, retype one machine restricted, then give it on-request contact."""
    with tempfile.TemporaryDirectory() as d:
        (Path(d) / "seed.yaml").write_text(seed_yaml())
        docker("cp", str(Path(d) / "seed.yaml"), "%s:%s" % (c.name, SEED_PATH))
    steps = []
    for argv in (["hermes", "hw", "import", SEED_PATH], ["hermes", "hw", "type", RESTRICTED, "restricted"],
                 ["hermes", "hw", "contact", RESTRICTED, "on-request"]):
        rc, out, err = c.exec(argv)
        assert rc == 0, "%s -> rc=%d %s" % (" ".join(argv), rc, (err or out)[-300:])
        steps.append("%s -> rc=0" % " ".join(argv[:4]))
    return steps


def sign_in(b, base):
    """Fill and submit the real /login form."""
    b.goto(base + "/login")
    b.wait("!!document.querySelector('input[name=username]')", "login form")
    b.click("input[name=username]")
    b.type(USERNAME)
    b.click("input[name=password]")
    b.type(b.c.password)
    b.click("button[type=submit]")
    b.wait("location.pathname!=='/login'", "redirect after sign-in", 30)


def ready(cond):
    """JS condition that also dismisses the onboarding card if it is showing."""
    return "(function(){%s;return !!(%s)})()" % (CLEAR, cond)


def enable_desktop_half(b, base):
    """Sign in, then Hermes Market > Plugins > Installed > the Horos switch; returns the stored decision."""
    sign_in(b, base)
    b.wait(ready("document.querySelector('[aria-label=\"Collapse sidebar\"]')"), "app shell", 120)
    b.click("button", text="^Hermes Market", pre=CLEAR)
    b.wait(ready("[].slice.call(document.querySelectorAll('button')).some(function(e){return /^Installed/.test(e.innerText)})"),
           "Installed filter", 60)
    b.click("button", text="^Installed", pre=CLEAR)
    b.wait(ready("document.querySelector('%s')" % SWITCH), "Horos switch", 60)
    b.click(SWITCH, pre=CLEAR)
    b.wait("document.querySelector('%s').getAttribute('aria-checked')==='true'" % SWITCH, "Horos switch on", 60)
    return b.js("localStorage.getItem('hermes.desktop.pluginDecisions.v2')")


def remote_listing(c):
    rc, out, err = c.exec(["ssh", REMOTE, REMOTE_LISTING], timeout=30)
    assert rc == 0, "remote listing failed: %s" % err.strip()[-300:]
    names = [ln for ln in out.splitlines() if not ln.startswith("SIZE ")]
    sizes = {ln.split()[1]: int(ln.split()[2]) for ln in out.splitlines() if ln.startswith("SIZE ")}
    return {"names": names, "sizes": sizes}


def restore_remote(c, before):
    """Undo what an interactive shell leaves behind (shell history files). Returns the commands run."""
    after = remote_listing(c)
    ran = []
    for f in HISTORY_FILES:
        if f in after["sizes"] and f not in before["sizes"]:
            ran.append("rm -f ~/%s" % f)
        elif f in after["sizes"] and after["sizes"][f] != before["sizes"][f]:
            ran.append("truncate -s %d ~/%s" % (before["sizes"][f], f))
    for cmd in ran:
        rc, out, err = c.exec(["ssh", REMOTE, cmd], timeout=30)
        assert rc == 0, "%s failed: %s" % (cmd, err.strip()[-200:])
    return ran, after


def audit_records(c):
    rc, out, err = c.exec(["sh", "-c", "cat %s/plugin-data/horos/console-audit.jsonl 2>/dev/null; true" % HOME])
    return [json.loads(ln) for ln in out.splitlines() if ln.strip()]
