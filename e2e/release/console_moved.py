"""A Console confirm made before the ssh destination changed, through the real page in real Hermes (criterion 3)."""
import os
import runpy
import sys

sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parents[2]))
from e2e import checks_ui, ui_flow as fl
from e2e.lib import HOME
from e2e.ui_browser import Browser

ROW = "tr[data-entity=%s]" % fl.REMOTE
CONFIG = HOME + "/.ssh/config"
HOLD = ("(function(){var f=window.fetch;window.__held=0;window.__go=null;window.fetch=function(u,o){var p=f.apply(this,arguments);"
        "if(!/\\/console\\/[^/]+\\/nonce/.test(String(u&&u.url||u)))return p;"
        "return p.then(function(r){return new Promise(function(done){window.__held=r.status;window.__go=function(){done(r)}})})}})()")
STATUS = "(document.querySelector('[data-testid=horos-term] [data-testid=horos-status]')||{}).textContent||''"


def run(ctx):
    c = ctx.container

    def sh(cmd):
        rc, out, err = c.exec(["sh", "-c", cmd], timeout=60)
        assert rc == 0, (cmd, err or out)
        return out

    with Browser(c, ctx.report.dir) as b:
        def tap(sel, text=None):
            b.click(sel, text, pre=fl.CLEAR)

        def confirm():
            tap(ROW + " [data-testid=horos-console-ssh]")
            b.wait("!!document.querySelector('[data-testid=horos-confirm]')", "confirm", 15)
            tap("[data-testid=horos-confirm-ok]")

        def moved():
            fl.seed(c)
            fl.enable_desktop_half(b, checks_ui.APP)
            b.js(HOLD)
            tap("button,a", "^Horos$")
            b.wait(fl.ready("document.querySelector('%s')" % ROW), "inventory", 90)
            sh("cp -p %s %s.keep" % (CONFIG, CONFIG))
            try:
                confirm()
                b.wait("window.__held===200", "the nonce, held in the page", 30)
                sh("sed -i '/^Host %s$/,/^Host /s/HostName .*/HostName 192.0.2.1/' %s" % (fl.REMOTE, CONFIG))
                b.js("window.__go()")
                b.wait("/refused/.test(%s)" % STATUS, "the refusal in the pane", 30)
                text = b.js(STATUS)
                shot = b.shot("console-destination-changed")
            finally:
                sh("mv %s.keep %s" % (CONFIG, CONFIG))
            assert "destination changed" in text and "start again" in text, text
            recs = fl.audit_records(c)
            assert [r["refusal_reason"] for r in recs if r["event"] == "refused"] == ["destination_changed"], recs
            assert not [r for r in recs if r["event"] == "start"], "a session was started: %s" % recs
            tap("[data-testid=horos-term-close]")
            b.js("window.__held=0")
            confirm()
            b.wait("window.__held===200", "the second nonce", 30)
            b.js("window.__go()")
            b.wait("/^connected/.test(%s)" % STATUS, "a new confirm connects", 60)
            tap("[data-testid=horos-term-close]")
            return ("address changed after the confirm: pane says %r, audit has one refusal destination_changed and no start; with the "
                    "config restored a new confirm connects; screenshot %s" % (text, shot))

        ctx.check("console", "a confirm made before the destination changed is refused", moved)


checks_ui.run = run
sys.argv = ["e2e.run", "--suite", "ui"]
runpy.run_module("e2e.run", run_name="__main__")
