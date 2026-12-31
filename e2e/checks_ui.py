"""ui suite: the operator pages in the container's own Chromium against the real webapp, plus real Console sessions."""
import os
import re
import secrets
import time

from e2e import ui_flow as fl
from e2e.lib import WEBAPP_PORT, docker
from e2e.report import Skip
from e2e.ui_browser import Browser

APP = "http://127.0.0.1:%d" % WEBAPP_PORT
DASH_PORT = 9119
DASH = "http://127.0.0.1:%d" % DASH_PORT
ROWS = fl.FILLER + 2
CHEV = "[data-testid=horos-expand][data-entity=%s]" % fl.REMOTE
REMOTE_ROW = "tr[data-entity=%s]" % fl.REMOTE
PANE = "[data-testid=horos-term][data-session=\"%s\"]"
GEOMETRY = ("(function(){var tr=document.querySelector('%s'),inl=document.querySelector('[data-testid=horos-inline]'),"
            "ch=tr.querySelector('[data-testid=horos-expand]'),i=inl.getBoundingClientRect(),c=ch.getBoundingClientRect(),"
            "rows=document.querySelectorAll('tr[data-entity]'),box=[0,innerHeight];for(var p=inl.parentElement;p;p=p.parentElement)"
            "if(/auto|scroll/.test(getComputedStyle(p).overflowY)&&p.scrollHeight>p.clientHeight){"
            "var t=p.getBoundingClientRect().top+p.clientTop;box=[t,t+p.clientHeight];break}"
            "return {adjacent:tr.nextElementSibling===inl,row:tr.getBoundingClientRect().top,box:box,"
            "expanded:ch.getAttribute('aria-expanded'),last:rows[rows.length-1].dataset.entity,"
            "inline:[i.top,i.bottom],chevron:[c.top,c.bottom],viewport:innerHeight}})()") % REMOTE_ROW
FOCUS = ("(function(){var f=document.querySelector('[data-testid=horos-form]'),a=document.activeElement;"
         "return {first:f.querySelector('select,input,button,textarea')===a,field:a.getAttribute('data-testid')}})()")
DOCK = "[data-testid=horos-dock]"
DOCK_SHOWN = "(function(){var d=document.querySelector('%s');return !!d&&getComputedStyle(d).display!=='none'})()" % DOCK
# where the Confirm box sits relative to the clicked row's Console button, and whether it is on screen
CONFIRM_AT = ("(function(){var b=document.querySelector('[data-testid=horos-confirm]'),r=document.querySelector('%s'),c=b.previousElementSibling,"
              "k=b.getBoundingClientRect();return {in_row:r.contains(b),next:!!c&&!!c.querySelector('[data-testid=horos-console-ssh]'),"
              "in_dock:!!b.closest('%s'),visible:k.top>=0&&k.bottom<=innerHeight}})()") % (REMOTE_ROW, DOCK)
# a pane's place: inside the dock, its top inside the viewport, the inventory table still visible to its left
PANE_AT = ("(function(){var p=document.querySelector('%%s'),d=document.querySelector('%s'),"
           "t=document.querySelector('[data-testid=horos-table]').parentElement.getBoundingClientRect(),"
           "r=p.getBoundingClientRect(),k=d.getBoundingClientRect();return {in_dock:d.contains(p),top:r.top,bottom:r.bottom,"
           "dock_left:k.left,table_left:t.left,table_right:t.right,viewport:innerHeight,"
           "popout:!!p.querySelector('[data-testid=horos-term-popout]')}})()") % DOCK
BUTTONS = ("[].map.call(document.querySelectorAll('[data-testid=horos-console-ssh]'),"
           "function(e){return {off:e.disabled,title:e.title}})")
# Split view: every pane's box against the part of the dock that can be seen, i.e. the dock cut down to the viewport and to
# every ancestor that clips (the page's own scroller ends above the shell's status bar, well inside the viewport)
SPLIT_AT = ("(function(){var d=document.querySelector('%s'),k=d.getBoundingClientRect(),top=Math.max(k.top,0),bottom=Math.min(k.bottom,innerHeight);"
            "for(var a=d.parentElement;a&&a!==document.body;a=a.parentElement){if(getComputedStyle(a).overflowY!=='visible'&&a.clientHeight){"
            "var t=a.getBoundingClientRect().top+a.clientTop;top=Math.max(top,t);bottom=Math.min(bottom,t+a.clientHeight)}}"
            "return {dock:[k.top,k.bottom],seen:[top,bottom],viewport:innerHeight,panes:[].map.call(document.querySelectorAll('[data-testid=horos-term]'),"
            "function(p){var r=p.getBoundingClientRect(),o=p.querySelector('[data-testid=horos-out]').getBoundingClientRect();"
            "return {sid:p.dataset.session,top:r.top,bottom:r.bottom,out:o.height}})}})()") % DOCK
PX = 1          # layout rounds to sub-pixels
MIN_OUT = 40    # two lines of terminal text


def wait_until(predicate, what, secs=30):
    deadline = time.monotonic() + secs
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(0.5)
    raise AssertionError("%s not observed within %ds" % (what, secs))


def split_fits(g):
    """SPLIT_AT's answer: every pane lies wholly inside the part of the dock that can be seen, the panes share it equally
    and each has room for output. Returns the evidence text."""
    top, bottom = g["seen"]
    heights = [p["bottom"] - p["top"] for p in g["panes"]]
    for p in g["panes"]:
        assert p["top"] >= top - PX and p["bottom"] <= bottom + PX, "pane %s is not fully visible in Split view: %s" % (p["sid"], g)
        assert p["out"] >= MIN_OUT, "pane %s has no room for its output in Split view: %s" % (p["sid"], g)
    assert max(heights) - min(heights) <= PX, "the panes do not share the dock equally in Split view: %s" % g
    return "every pane fully visible (%s) within the dock's visible %d-%d of viewport %d" % (
        ", ".join("%s at %d-%d with %dpx of output" % (p["sid"][:8], p["top"], p["bottom"], p["out"]) for p in g["panes"]),
        top, bottom, g["viewport"])


def run(ctx):
    c, state = ctx.container, {}
    with Browser(c, ctx.report.dir) as b:
        def need(key):
            if key not in state:
                raise Skip("prerequisite check did not pass: " + key)

        def tap(sel, text=None):
            b.click(sel, text, pre=fl.CLEAR)

        def panes():
            return b.js("document.querySelectorAll('[data-testid=horos-term]').length")

        def start_console():
            tap(REMOTE_ROW + " [data-testid=horos-console-ssh]")
            b.wait("!!document.querySelector('[data-testid=horos-confirm]')", "confirm dialog", 15)
            dialog = b.js("document.querySelector('[data-testid=horos-confirm]').textContent")
            where = b.js(CONFIRM_AT)
            assert where["in_row"] and where["next"] and not where["in_dock"], "Confirm is not next to the clicked Console button: %s" % where
            assert where["visible"], "Confirm is outside the viewport: %s" % where
            tap("[data-testid=horos-confirm-ok]")
            return dialog

        def pane_in_dock(sid):
            g = b.js(PANE_AT % (PANE % sid))
            assert g["in_dock"], "pane is not inside the dock: %s" % g
            assert 0 <= g["top"] < g["viewport"], "pane top outside the viewport: %s" % g
            assert g["table_left"] >= 0 and g["table_right"] <= g["dock_left"] + 1, "inventory is not left of the dock: %s" % g
            return g

        def open_console():
            before = panes()
            if not before:
                assert b.js(DOCK_SHOWN) is False, "dock is shown with no console open"
            dialog = start_console()
            if not before:
                b.wait(DOCK_SHOWN, "dock shown after Confirm", 30)
            b.wait("document.querySelectorAll('[data-testid=horos-term]').length==%d" % (before + 1), "new pane", 30)
            sid = b.js("[].slice.call(document.querySelectorAll('[data-testid=horos-term]')).pop().dataset.session")
            b.wait("document.querySelector('%s [data-testid=horos-status]').textContent.indexOf('connected')===0"
                   % (PANE % sid), "pane connected", 60)
            assert pane_in_dock(sid)["popout"], "docked pane has no Pop out button"
            return sid, dialog

        def answer(sid):
            """Type into this pane's PTY and read the executed (not echoed) token back from the pane text."""
            token = secrets.token_hex(6)
            b.js("document.querySelector('%s [data-testid=horos-out]').focus()" % (PANE % sid))
            b.type("unset HISTFILE; T=%s; hostname; echo HOROS_E2E_$T\n" % token)
            out = "document.querySelector('%s [data-testid=horos-out]').textContent" % (PANE % sid)
            b.wait("new RegExp('^HOROS_E2E_%s\\\\r?$','m').test(%s)" % (token, out), "token %s in pane" % token, 60)
            lines = [ln.strip() for ln in b.js(out).splitlines()]
            return token, lines[lines.index("HOROS_E2E_" + token) - 1]

        def seed():
            steps = fl.seed(c)
            state["remote_before"] = fl.remote_listing(c)
            status, body = c.http("GET", "/api/plugins/horos/entities")
            by = {e["id"]: e for e in body["entities"]}
            assert status == 200 and len(by) == ROWS, "entities: %s %d" % (status, len(by))
            assert by[fl.REMOTE]["buttons"] == [{"kind": "ssh", "alias": fl.REMOTE, "enabled": True}], by[fl.REMOTE]["buttons"]
            assert by[fl.RESTRICTED]["buttons"] == [] and by[fl.RESTRICTED]["console_mode"] == "disabled", by[fl.RESTRICTED]
            rc, shell, _ = c.exec(["ssh", fl.REMOTE, "echo $SHELL"], timeout=30)
            return "%d machines (32 + %s); %s; %s contact=%s console_mode=%s; remote login shell %s" % (
                len(by), fl.REMOTE, "; ".join(steps), fl.RESTRICTED, by[fl.RESTRICTED]["contact"],
                by[fl.RESTRICTED]["console_mode"], shell.strip())

        def enable_half():
            decision = fl.enable_desktop_half(b, APP)
            state["enabled"] = True
            return "Capabilities > Plugins > Installed > Horos switch on; localStorage hermes.desktop.pluginDecisions.v2=%s" % decision

        def inventory():
            need("enabled")
            tap("button,a", "^Horos$")
            b.wait(fl.ready("document.querySelector('[data-testid=horos-table]')"), "inventory table", 90)
            b.wait("document.querySelectorAll('tr[data-entity]').length==%d" % ROWS, "%d rows" % ROWS, 30)
            assert not b.js("!!document.querySelector('[data-testid=horos-unsupported],[data-testid=horos-error]')"), \
                "page shows the unsupported/error banner"
            state["inventory"] = True
            return "%d rows at %s; screenshot %s" % (ROWS, b.js("location.href"), b.shot("ui-1-inventory"))

        def expand_last():
            need("inventory")
            tap(REMOTE_ROW + " [data-testid=horos-expand]")
            b.wait("document.querySelector('%s').getAttribute('aria-expanded')==='true'" % CHEV, "aria-expanded true", 15)
            g = b.js(GEOMETRY)
            assert g["last"] == fl.REMOTE and g["adjacent"] and g["expanded"] == "true", g
            top, bottom = g["box"]
            fits = g["inline"][1] - g["row"] <= bottom - top + PX  # otherwise the page puts the row at the top
            assert g["inline"][1] <= bottom + PX if fits else abs(g["row"] - top) <= PX, "details not scrolled into view: %s" % g
            assert top - PX <= g["chevron"][0] and g["chevron"][1] <= bottom, "chevron outside the visible area: %s" % g
            state["expanded"] = True
            return "last row %s: aria-expanded=true, inline row is its next sibling, rect %s, %s in the visible %s; screenshot %s" % (
                g["last"], g["inline"], "whole" if fits else "its row at the top", g["box"], b.shot("ui-2-last-row-expanded"))

        def edit_escape():
            need("expanded")
            tap("[data-testid=horos-inline] [data-testid=horos-edit]")
            b.wait("!!document.querySelector('[data-testid=horos-inline] [data-testid=horos-form]')", "inline edit form", 15)
            f = b.js(FOCUS)
            assert f["first"], "focus is not on the first field: %s" % f
            edit_shot = b.shot("ui-3a-edit-focus")
            b.key("Escape")
            b.wait("document.activeElement===document.querySelector('%s') && document.querySelector('%s')"
                   ".getAttribute('aria-expanded')==='false'" % (CHEV, CHEV), "focus back on the chevron, collapsed", 15)
            assert not b.js("!!document.querySelector('[data-testid=horos-inline]')"), "inline row still in the table"
            return "Edit focused the first field (%s); Escape closed the row and focus returned to the %s chevron; screenshots %s, %s" % (
                f["field"], fl.REMOTE, edit_shot, b.shot("ui-3b-escape-focus-chevron"))

        def install_confirm():
            need("inventory")
            before = c.http("GET", "/api/plugins/horos/entities")[1]["entities"]
            tap(REMOTE_ROW + " [data-testid=horos-expand]")
            tap("[data-testid=horos-inline] [data-testid=horos-edit]")
            b.wait("!!document.querySelector('[data-testid=horos-inline] [data-testid=horos-f-contact]')", "contact field", 15)
            b.js("(function(){var s=document.querySelector('[data-testid=horos-inline] [data-testid=horos-f-contact]');"
                 "s.value='connected';s.dispatchEvent(new Event('change',{bubbles:true}))})()")
            tap("[data-testid=horos-inline] [data-testid=horos-f-save]")
            b.wait("!!document.querySelector('[data-testid=horos-agent-install]')", "install confirm", 15)
            text = b.js("document.querySelector('[data-testid=horos-agent-install]').textContent")
            shot = b.shot("ui-3c-install-confirm")
            tap("[data-testid=horos-agent-install-cancel]")
            b.wait("!document.querySelector('[data-testid=horos-agent-install]')", "confirm closed", 15)
            b.key("Escape")
            target = os.environ["HOROS_E2E_REMOTE"] + ":22"
            assert "ssh alias " + fl.REMOTE in text and target in text, "the confirm does not show where it goes: %r" % text
            assert not re.search("[0-9a-f]{64}", text), "the confirm shows a digest: %r" % text
            assert c.http("GET", "/api/plugins/horos/entities")[1]["entities"] == before, "a cancelled install changed the inventory"
            return "Contact connected > Save asks first and shows the ssh alias with user@host:port as ssh resolves them; Cancel changed nothing; screenshot %s" % shot

        def first_console():
            need("inventory")
            sid, dialog = open_console()
            assert fl.REMOTE in dialog, dialog
            token, host = answer(sid)
            rc, out, _ = c.exec(["ssh", fl.REMOTE, "hostname"], timeout=30)
            assert rc == 0 and host == out.strip(), "pane hostname %r != remote %r" % (host, out.strip())
            state["A"] = sid
            g = pane_in_dock(sid)
            return ("Confirm sat next to the clicked Console button: %r; pane docked right of the inventory (top %d of %d, dock x=%d, table right edge x=%d); "
                    "PTY answered: hostname line %r and HOROS_E2E_%s executed; session %s; screenshot %s") % (
                dialog.strip(), g["top"], g["viewport"], g["dock_left"], g["table_right"], host, token, sid, b.shot("ui-4-console"))

        def paste():
            need("A")
            sel = PANE % state["A"] + " [data-testid=horos-out]"
            out, token = "document.querySelector('%s').textContent" % sel, secrets.token_hex(6)

            def ran(line):
                b.wait("new RegExp('^%s\\\\r?$','m').test(%s)" % (line, out), "%s in pane" % line, 60)
            b.js("document.querySelector('%s').focus()" % sel)
            b.paste("P=%s; echo ONE_$P" % token)
            b.wait("%s.indexOf('ONE_$P')>=0" % out, "the pasted text echoed", 60)
            assert "ONE_" + token not in b.js(out), "a paste without a line end ran by itself"
            b.key("Enter")
            ran("ONE_" + token)
            b.paste("echo TWO_$P\r\necho THREE_$P é\r\n")
            b.wait("%s.indexOf('THREE_$P é')>=0" % out, "both pasted lines echoed", 60)
            b.key("Enter")
            ran("TWO_" + token)
            ran("THREE_%s é" % token)
            b.right_click(sel)
            assert b.js("document.querySelector('%s').isContentEditable" % sel), "a right click offers no Paste"
            b.paste("echo FOUR_$P")
            b.key("Enter")
            ran("FOUR_" + token)
            assert not b.js("document.querySelector('%s').isContentEditable" % sel), "the pane stayed editable"
            return "Ctrl+V pasted one line, two lines and, after a right click, a third time; each ran on the machine (%s); screenshot %s" % (
                token, b.shot("ui-4b-paste"))

        def second_console():
            need("A")
            sid, _ = open_console()
            token_b, _ = answer(sid)
            tap("[data-testid=horos-split]")
            b.wait("[].every.call(document.querySelectorAll('[data-testid=horos-term]'),function(e){return e.offsetParent!==null})"
                   " && document.querySelectorAll('[data-testid=horos-term]').length==2", "split view with both panes visible", 15)
            token_a, _ = answer(state["A"])
            state["B"] = sid
            assert b.js("[].every.call(document.querySelectorAll('[data-testid=horos-term]'),function(e){return document.querySelector('%s').contains(e)})" % DOCK), \
                "a pane left the dock"
            pane_in_dock(state["A"]); pane_in_dock(sid)
            fit = split_fits(b.js(SPLIT_AT))
            return "both panes live in Split view inside the dock: session %s answered HOROS_E2E_%s then %s answered HOROS_E2E_%s; %s; screenshot %s" % (
                sid, token_b, state["A"], token_a, fit, b.shot("ui-5-split-view"))

        def third_refused():
            need("B")
            start_console()
            b.wait("/Console limit reached/.test((document.querySelector('[data-testid=horos-msg]')||{}).textContent||'')",
                   "limit message", 30)
            msg = b.js("document.querySelector('[data-testid=horos-msg]').textContent")
            buttons = b.js(BUTTONS)
            assert panes() == 2, "a third pane opened"
            assert buttons and all(x["off"] and "limit" in x["title"] for x in buttons), buttons
            return "third Console refused, panes=2, message %r, Console buttons disabled with title %r; screenshot %s" % (
                msg, buttons[0]["title"], b.shot("ui-6-limit-refused"))

        def close_one():
            need("B")
            tap(PANE % state["A"] + " [data-testid=horos-term-close]")
            b.wait("document.querySelectorAll('[data-testid=horos-term]').length==1", "one pane left", 15)
            assert b.js(DOCK_SHOWN) is True, "dock hid while one console is still open"
            token, _ = answer(state["B"])
            b.wait("[].every.call(document.querySelectorAll('[data-testid=horos-console-ssh]'),function(e){return !e.disabled})",
                   "Console buttons enabled again", 15)
            return "closed session %s; session %s still answered HOROS_E2E_%s; Console buttons enabled again; screenshot %s" % (
                state["A"], state["B"], token, b.shot("ui-7-one-closed"))

        def audit():
            need("B")
            tap(PANE % state["B"] + " [data-testid=horos-term-close]")
            sids = (state["A"], state["B"])

            def both_ended():
                recs = fl.audit_records(c)
                return recs if all(any(r["event"] == "end" and r["session_id"] == s for r in recs) for s in sids) else None
            recs = wait_until(both_ended, "an end record for both sessions", 60)
            lines = []
            for s in sids:
                mine = [r["event"] for r in recs if r.get("session_id") == s]
                assert mine.count("start") == 1 and mine.count("end") == 1, "session %s audit events %s" % (s, mine)
                lines.append("%s: %s" % (s, "+".join(mine)))
            refused = [r.get("refusal_reason") for r in recs if r["event"] == "refused"]
            assert sids[0] != sids[1] and "too_many_sessions" in refused, (sids, refused)
            return "console-audit.jsonl: two start/end pairs with distinct ids (%s); refused records: %s" % ("; ".join(lines), refused)

        def pop_out():
            need("inventory")
            sid, _ = open_console()
            token, _ = answer(sid)
            b.js("window.__popped=null;window.open=function(u,t,f){window.__popped=[u,t,f];return null}")
            tap(PANE % sid + " [data-testid=horos-term-popout]")
            b.wait("document.querySelectorAll('[data-testid=horos-term]').length==0", "docked pane closed by Pop out", 15)
            assert b.js(DOCK_SHOWN) is False, "dock still shown after the last pane popped out"
            popped = b.js("window.__popped")
            assert popped and popped[0] == "/?horos_console=%s#/" % fl.REMOTE and popped[1] == "_blank", popped
            # the harness browser has no second tab: the popped URL is cold-loaded in this one (the query differs, so a
            # full page load like a new tab's, not a hash change with the plugin already loaded)
            b.goto(APP + popped[0])
            b.wait("location.hash.indexOf('#/horos/console?machine=%s')===0 && location.search.indexOf('horos_console')<0"
                   % fl.REMOTE, "cold-loaded tab moved to the console route and dropped the parameter", 90)
            b.wait(fl.ready("document.querySelector('[data-testid=horos-confirm]')"), "Confirm on the console route", 90)
            first = b.js("({panes:document.querySelectorAll('[data-testid=horos-term]').length,dock:!!document.querySelector('%s'),"
                         "text:document.querySelector('[data-testid=horos-confirm]').textContent})" % DOCK)
            assert first["panes"] == 0 and not first["dock"] and fl.REMOTE in first["text"], first
            tap("[data-testid=horos-confirm-ok]")
            b.wait("document.querySelectorAll('[data-testid=horos-term]').length==1", "console route pane", 30)
            sid2 = b.js("document.querySelector('[data-testid=horos-term]').dataset.session")
            b.wait("document.querySelector('%s [data-testid=horos-status]').textContent.indexOf('connected')===0" % (PANE % sid2), "route pane connected", 60)
            geo = b.js("(function(){var r=document.querySelector('[data-testid=horos-term]').getBoundingClientRect();"
                       "return {top:r.top,bottom:r.bottom,viewport:innerHeight,popout:!!document.querySelector('[data-testid=horos-term-popout]')}})()")
            assert sid2 != sid and 0 <= geo["top"] < geo["viewport"] and not geo["popout"], (sid, sid2, geo)
            token2, _ = answer(sid2)
            shot = b.shot("ui-10-popout-route")
            tap(PANE % sid2 + " [data-testid=horos-term-close]")
            b.wait("document.querySelectorAll('[data-testid=horos-term]').length==0", "route pane closed", 15)

            def both_ended():
                recs = fl.audit_records(c)
                return recs if all(any(r["event"] == "end" and r["session_id"] == s for r in recs) for s in (sid, sid2)) else None
            recs = wait_until(both_ended, "an end record for the popped-out and the route session", 60)
            lines = []
            for s in (sid, sid2):
                mine = [r["event"] for r in recs if r.get("session_id") == s]
                assert mine.count("start") == 1 and mine.count("end") == 1, "session %s audit events %s" % (s, mine)
                lines.append("%s: %s" % (s, "+".join(mine)))
            return ("Pop out closed docked session %s (answered HOROS_E2E_%s) and opened %s; the route asked for its own Confirm, "
                    "new session %s answered HOROS_E2E_%s (pane top %d of %d, full height); audit: %s; screenshot %s") % (
                sid, token, popped[0], sid2, token2, geo["top"], geo["viewport"], "; ".join(lines), shot)

        def restricted_no_button():
            need("inventory")
            row = "tr[data-entity=%s]" % fl.RESTRICTED
            b.wait("!!document.querySelector('%s')" % row, "restricted row", 15)
            own = b.js("document.querySelectorAll('%s [data-testid=horos-console-ssh]').length" % row)
            total = b.js("document.querySelectorAll('[data-testid=horos-console-ssh]').length")
            assert own == 0 and total == 1, "restricted buttons=%d, page total=%d" % (own, total)
            b.js("document.querySelector('%s').scrollIntoView({block:'center'})" % row)
            return "%s (type restricted, contact on-request, same ssh alias as %s) has no Console button; the page has %d in total (%s only); screenshot %s" % (
                fl.RESTRICTED, fl.REMOTE, total, fl.REMOTE, b.shot("ui-8-restricted-row"))

        def dashboard_tab():
            c.exec(["hermes", "dashboard", "--stop"], timeout=60)
            docker("exec", "-d", "-u", "hermes", c.name, "sh", "-c",
                   "hermes dashboard --host 0.0.0.0 --port %d --no-open --skip-build >/tmp/horos-ui-dashboard.log 2>&1" % DASH_PORT)
            wait_until(lambda: c.exec(["curl", "-sf", "http://127.0.0.1:%d/api/auth/providers" % DASH_PORT])[0] == 0,
                       "the dashboard answering on %d" % DASH_PORT, 90)
            fl.sign_in(b, DASH)
            b.goto(DASH + "/horos")
            b.wait("document.querySelectorAll('tr[data-entity]').length==%d" % ROWS, "dashboard tab with %d rows" % ROWS, 90)
            return "dashboard (hermes dashboard --host 0.0.0.0, port %d, same sign-in) /horos tab lists %d machines; screenshot %s" % (
                DASH_PORT, ROWS, b.shot("ui-9-dashboard-tab"))

        def remote_restored():
            need("remote_before")
            ran, after = fl.restore_remote(c, state["remote_before"])
            now = fl.remote_listing(c)
            assert now == state["remote_before"], "remote listing differs: before %s, now %s" % (state["remote_before"], now)
            return "remote ~ listing before: %s %s; after: %s %s; identical; restore commands run: %s" % (
                state["remote_before"]["names"], state["remote_before"]["sizes"], now["names"], now["sizes"], ran or "none needed")

        for name, fn in (("seed 32 machines + e2e-remote (hw import, restricted retype)", seed),
                         ("desktop half enabled in Capabilities > Plugins", enable_half),
                         ("1 inventory page loaded with all rows", inventory),
                         ("2 last row chevron expands with inline details in view", expand_last),
                         ("3 Edit focuses first field; Escape returns focus to chevron", edit_escape),
                         ("3c install confirm shows where the ssh alias leads; Cancel changes nothing", install_confirm),
                         ("4 Console on e2e-remote: Confirm next to the button, pane docked, real PTY answers", first_console),
                         ("4b paste into the Console: one line, several lines, after a right click", paste),
                         ("5 second Console: both panes live in split view in the dock", second_console),
                         ("6 third Console refused at the per-user limit with reason", third_refused),
                         ("7 closing one pane leaves the other live", close_one),
                         ("8 console-audit.jsonl: two start/end pairs, distinct ids", audit),
                         ("9 restricted machine shows no Console button", restricted_no_button),
                         ("10 Pop out: console route asks its own Confirm, real PTY, audit gains the session", pop_out),
                         ("dashboard tab variant loads the page", dashboard_tab),
                         ("remote side unchanged (before/after listing)", remote_restored)):
            ctx.check("ui", name, fn)
        c.exec(["hermes", "dashboard", "--stop"], timeout=60)
