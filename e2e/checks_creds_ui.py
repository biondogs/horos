"""creds_ui: the Credentials panel and overview (R2-03 C4) in a real Hermes, local only.

No remote host and no real vault. The suite adds two machines and their credentials with `hermes hw cred add`
inside the container — an overdue ssh-key on a dev machine (the CLI record's last_rotated is backdated through
the inventory so the record is past its rotation end) and a password on a frozen machine — then opens the
Horos page in the container's Chromium and checks: the vault shows not configured, the overview's summary
chips are separate elements on a flex chip row, the frozen machine's Rotate is disabled, and no secret-shaped
text appears anywhere on the page. The panel and the overview are screenshotted at 1280 px and 390 px (real
mobile viewport) in both themes through the page's real theme switch (or, on a build whose shell does not
render the picker, through the app's own theme store the switch writes). The machines are retired at the end.
"""
import datetime
import json
import re
from pathlib import Path

from e2e import ui_flow as fl
from e2e.core_support import INVENTORY, Core, ev
from e2e.lib import PYTHON, WEBAPP_PORT
from e2e.ui_browser import Browser

AREA = "creds_ui"
DEV, FROZEN = "e2e-cred-dev", "e2e-cred-frozen"
BOARD = "e2e-board"
APP = "http://127.0.0.1:%d" % WEBAPP_PORT
# (theme, the theme name the app stores, the label its option carries in the real ThemeSwitcher);
# the default theme is Hermes Teal; both shipped themes are light, so shots are named after the theme
THEMES = (("nous-blue", "nous-blue", "Nous Blue"), ("hermes-teal", "default", "Hermes Teal"))
VIEWPORTS = ((1280, 900, False), (390, 844, True))
SECRET_SHAPES = (r"-----BEGIN", r"ssh-(rsa|ed25519|dss)\s+AAA", r"AKIA[0-9A-Z]{16}", r"://[^/\s:]+:[^@\s]+@")
BACKDATED = (datetime.date.today() - datetime.timedelta(days=300)).isoformat()
BACKDATE = ("import yaml,pathlib;p=pathlib.Path(%r);d=yaml.safe_load(p.read_text());"
            "r=next(x for x in d['records'] if x['machine']==%r);c=r['credentials'][0];"
            "c['last_rotated']=%r;p.write_text(yaml.safe_dump(d))" % (INVENTORY, DEV, BACKDATED))
SWITCH = "button[aria-label='Switch theme'],button[title^='Switch theme']"


def set_theme(b, name, label):
    """The page's real theme switch: open the header picker, pick the option by its label, wait for it to stick.
    A build whose shell does not render the picker falls back to the app's own theme store (the same
    localStorage key the switch writes) plus a reload; returns how the theme was applied."""
    try:
        b.click(SWITCH, pre=fl.CLEAR)
        b.wait("document.querySelector(%s).getAttribute('aria-expanded')==='true'" % json.dumps(SWITCH.split(',')[0]),
               "theme menu", 20)
        b.click("[role=option]", text="^%s$" % label, pre=fl.CLEAR)
        b.wait("document.querySelector(%s).title.indexOf(%s)>=0" % (json.dumps(SWITCH.split(',')[0]), json.dumps(label)),
               "theme %s applied" % label, 20)
        return "switch"
    except AssertionError:
        b.js("localStorage.setItem('hermes-dashboard-theme', %s)" % json.dumps(name))
        b.goto(APP)
        b.wait(fl.ready("document.querySelector('[data-testid=horos-table]')"), "app after theme reload", 90)
        return "store"


def run(ctx):
    c, k, st = ctx.container, Core(ctx.container), {}

    def seed():
        k.cli("add", DEV, BOARD, "ssh", "--type", "dev", "--contact", "on-request")
        k.cli("add", FROZEN, BOARD, "ssh", "--type", "dev", "--contact", "on-request")
        k.cli("cred", "add", DEV, "login-key", "--kind", "ssh-key", "--ref", "horos/%s/login-key" % DEV,
              "--interval-days", "30", "--login-user", "deploy")
        k.cli("cred", "add", FROZEN, "admin-pass", "--kind", "password", "--ref", "horos/%s/admin-pass" % FROZEN)
        rc, out, err = c.exec([PYTHON, "-c", BACKDATE])  # the CLI cannot backdate an ssh-key: past its rotation end
        assert rc == 0, "backdating %s/last_rotated -> rc=%d %s" % (DEV, rc, (err or out).strip()[-300:])
        k.cli("lock", FROZEN, "frozen")
        st["seeded"] = True
        rows = k.cli("cred", "list")
        assert re.search(r"^%s\tlogin-key\tssh-key\toverdue\t" % DEV, rows, re.M), rows
        assert re.search(r"^%s\tadmin-pass\tpassword\t" % FROZEN, rows, re.M), rows
        return ev("hw add x2 + hw cred add x2 (ssh-key overdue via last_rotated=%s, password on frozen); "
                  "hw cred list shows %s/last_rotated overdue and %s/admin-pass" % (BACKDATED, DEV, FROZEN))

    def page():
        with Browser(c, ctx.report.dir) as b:
            fl.enable_desktop_half(b, APP)
            b.click("button,a", "^Horos$", pre=fl.CLEAR)
            b.wait(fl.ready("document.querySelector('[data-testid=horos-table]')"), "inventory table", 90)
            b.click("[data-testid=horos-expand][data-entity=%s]" % DEV, pre=fl.CLEAR)
            b.wait("!!document.querySelector('[data-testid=horos-creds]')", "Credentials panel", 30)
            vault = b.js("document.querySelector('[data-testid=horos-vault]').textContent")
            assert "not_configured" in vault, "vault banner: %r" % vault
            chips = b.js("['horos-cred-chip-overdue','horos-cred-chip-expiring'].map(function(id){"
                         "var e=document.querySelector('[data-testid='+id+']');"
                         "return e&&{text:e.textContent,row:e.parentNode.getAttribute('style')}})")
            assert chips and chips[0] and chips[1], "summary chips missing: %s" % chips
            assert chips[0]["text"] != chips[1]["text"], "chips run together: %s" % chips
            assert all("flex" in (ch["row"] or "") and "gap" in (ch["row"] or "") for ch in chips), chips
            b.click("[data-testid=horos-expand][data-entity=%s]" % FROZEN, pre=fl.CLEAR)
            b.wait("!!document.querySelector('[aria-label=\"Credentials for %s\"]')" % FROZEN, "frozen panel", 30)
            rot = b.js("(function(){var p=document.querySelector('[aria-label=\"Credentials for %s\"]');var r="
                       "p.querySelector('[data-testid=horos-cred-rotate]');return r&&{disabled:r.disabled,title:r.title}})()"
                       % FROZEN)
            assert rot and rot["disabled"] and "frozen" in rot["title"].lower(), "frozen Rotate: %s" % rot
            text = b.js("document.body.innerText")
            for pat in SECRET_SHAPES:
                assert not re.search(pat, text), "secret-shaped text %r on the page" % pat
            shots = []
            for width, height, mobile in VIEWPORTS:
                b.viewport(width, height, mobile)
                per_theme = {}
                for theme, name, label in THEMES:
                    how = set_theme(b, name, label)
                    if how == "store":  # a reload closed the panel: reopen it for the shot
                        b.click("[data-testid=horos-expand][data-entity=%s]" % DEV, pre=fl.CLEAR)
                        b.wait("!!document.querySelector('[data-testid=horos-creds]')", "Credentials panel", 30)
                    b.js("document.querySelector('[data-testid=horos-creds]').scrollIntoView({block:'start'})")
                    per_theme[theme] = b.shot("creds-panel-%d-%s" % (width, theme))
                    b.js("document.querySelector('[data-testid=horos-cred-overview]').scrollIntoView({block:'start'})")
                    per_theme["ov-" + theme] = b.shot("creds-overview-%d-%s" % (width, theme))
                    shots += [per_theme[theme], per_theme["ov-" + theme]]
                assert Path(per_theme["nous-blue"]).read_bytes() != Path(per_theme["hermes-teal"]).read_bytes(), \
                    "the two themes' screenshots are identical at %d px" % width
                assert Path(per_theme["ov-nous-blue"]).read_bytes() != Path(per_theme["ov-hermes-teal"]).read_bytes(), \
                    "the two themes' overviews are identical at %d px" % width
            return ev("vault=%r; chips separate (%s); frozen Rotate disabled (%r); no secret-shaped text; "
                      "Nous Blue / Hermes Teal screenshots differ at both widths; screenshots %s" % (
                          vault, [ch["text"] for ch in chips], rot, ", ".join(shots)))

    def cleanup():
        if not st.get("seeded"):
            return "nothing to retire"
        for m in (DEV, FROZEN):
            k.cli("lock", m, "none")  # a frozen record cannot be retired
            k.cli("retire", m, "--yes")
        rows = k.cli("list")
        assert DEV not in rows and FROZEN not in rows, rows
        st["seeded"] = False
        return "both machines retired; hw list holds neither"

    try:
        for name, fn in (("machines and credentials added via hermes hw cred add", seed),
                         ("Horos page in Chromium: vault not configured, chips separate, frozen Rotate "
                          "disabled, no secret text, 1280/390 px screenshots in both themes", page),
                         ("machines retired", cleanup)):
            ctx.check(AREA, name, fn)
    finally:
        if st.get("seeded"):
            cleanup()