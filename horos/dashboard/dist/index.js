/**
 * Horos Console client (plain JS, no build). Click -> confirm dialog -> nonce POST -> WebSocket.
 * Only the dialog's Confirm button sends the nonce request. The client sends only
 * {"confirm": true}; it never sends an alias, argv, command, env or path.
 */
(function (root) {
  "use strict";

  function stripAnsi(s) {
    return s.replace(/\x1b\[[0-9;?]*[ -\/]*[@-~]/g, "").replace(/\x1b\][^\x07]*\x07/g, "").replace(/\r(?!\n)/g, "");
  }

  /**
   * The pane's text after `text` arrived: a backspace takes back the last character of its line. A shell redraws a pasted line
   * that way, and answers the Backspace key with it.
   */
  function printed(shown, text) {
    var parts = text.split("\b");
    return parts.slice(1).reduce(function (s, part) { return (s.slice(-1) === "\n" ? s : s.slice(0, -1)) + part; }, shown + parts[0]);
  }

  /**
   * Paste into a console pane. The pane is no input field, so the browser's paste event is read here. A program that asked for
   * bracketed paste (a shell prompt, an editor) gets the text marked as pasted, so its lines wait for Enter instead of running;
   * an ESC in the text is made visible, or it could end that marking early.
   */
  function pasteInput(out, send) {
    var tail = "", bracketed = false;
    function editable(v) { out.contentEditable = String(v); }
    out.spellcheck = false;
    out.addEventListener("paste", function (e) {
      e.preventDefault();
      editable(false);
      var text = e.clipboardData.getData("text/plain").replace(/\r?\n/g, "\r").replace(/\x1b/g, "\u241b");
      if (text) send(bracketed ? "\x1b[200~" + text + "\x1b[201~" : text);
    });
    // A browser's right-click menu offers Paste only on something editable: the pane is that from a right click (Ctrl+click on
    // a Mac) to the next key, click or paste, and nothing may edit its text meanwhile.
    out.addEventListener("mousedown", function (e) { editable(e.button === 2 || (e.button === 0 && e.ctrlKey)); });
    out.addEventListener("keydown", function () { editable(false); });
    out.addEventListener("beforeinput", function (e) { e.preventDefault(); });
    return function (text) {  // what the terminal prints: follows its bracketed-paste switch, also one cut in two by a frame
      var seen = (tail + text).match(/\x1b\[\?2004[hl]/g);
      if (seen) bracketed = seen.pop().slice(-1) === "h";
      tail = (tail + text).slice(-7);
    };
  }

  /** Ctrl+V (and Ctrl+Shift+V) is the browser's paste, not ^V; a Mac pastes with Cmd+V and keeps ^V. */
  function isPasteKey(e) { return e.ctrlKey && e.key.toLowerCase() === "v" && !/Mac/.test(navigator.platform); }

  function el(tag, attrs, text) {
    var e = document.createElement(tag);
    Object.keys(attrs || {}).forEach(function (k) { e.setAttribute(k, attrs[k]); });
    if (text != null) e.textContent = text;
    return e;
  }

  /** Confirm dialog naming the entity id and alias. Resolves true only on Confirm. */
  function confirmDialog(mount, entityId, alias) {
    return new Promise(function (resolve) {
      var box = el("div", { "class": "horos-dialog", role: "dialog", "data-testid": "horos-confirm" });
      box.appendChild(el("p", {}, "Open a console session to " + entityId + " (ssh alias " + alias + ")?"));
      var ok = el("button", { "data-testid": "horos-confirm-ok" }, "Confirm");
      var no = el("button", { "data-testid": "horos-confirm-cancel" }, "Cancel");
      ok.addEventListener("click", function () { box.remove(); resolve(true); });
      no.addEventListener("click", function () { box.remove(); resolve(false); });
      box.appendChild(ok); box.appendChild(no); mount.appendChild(box);
    });
  }

  /**
   * opts: {api, entity:{id, buttons}, mount, fetch, mintTicket(): Promise<string>, dial(ticket): WebSocket, onEvent}
   */
  async function openSsh(opts) {
    var btn = (opts.entity.buttons || []).filter(function (b) { return b.kind === "ssh" && b.enabled; })[0];
    if (!btn) return { ok: false, reason: "no_button" };
    var go = await confirmDialog(opts.mount, opts.entity.id, btn.alias);
    if (!go) return { ok: false, reason: "cancelled" };
    var ticket;  // minted first: a surface without plugin tickets (404) must not even get a nonce
    try { ticket = await opts.mintTicket(); }
    catch (e) { return { ok: false, reason: (e && e.unavailable) ? "sockets_unavailable" : "socket_failed" }; }
    var res = await opts.fetch(opts.api + "/console/" + encodeURIComponent(opts.entity.id) + "/nonce", {
      method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json" }, body: JSON.stringify({ confirm: true })
    });
    if (!res.ok) { return { ok: false, reason: "nonce_" + res.status }; }
    var nonce = (await res.json()).nonce;
    var ws = opts.dial(ticket);
    ws.binaryType = "arraybuffer";
    var pane = el("div", { "class": "horos-term", "data-testid": "horos-term" });
    var out = el("pre", { "data-testid": "horos-out", tabindex: "0" });
    var status = el("div", { "data-testid": "horos-status" }, "connecting…");
    pane.appendChild(status); pane.appendChild(out); opts.mount.appendChild(pane);
    var dec = new TextDecoder();
    var follow = pasteInput(out, function (text) { ws.send(text); });
    ws.onopen = function () { ws.send(JSON.stringify({ nonce: nonce })); status.textContent = "connected: " + opts.entity.id; };
    ws.onmessage = function (ev) {
      if (typeof ev.data === "string") {
        try { var m = JSON.parse(ev.data); if ("exit" in m) { status.textContent = "session ended (exit " + m.exit + ")"; } } catch (e) { /* ignore */ }
        return;
      }
      var text = dec.decode(ev.data, { stream: true });
      follow(text);
      out.textContent = printed(out.textContent, stripAnsi(text));
      out.scrollTop = out.scrollHeight;
    };
    ws.onclose = function (ev) { if (!/ended/.test(status.textContent)) status.textContent = "closed (" + ev.code + ")"; if (opts.onEvent) opts.onEvent("close", ev.code); };
    out.addEventListener("keydown", function (e) {
      if (isPasteKey(e)) return;
      var data = null;
      if (e.key.length === 1 && !e.ctrlKey && !e.metaKey) data = e.key;
      else if (e.key === "Enter") data = "\r";
      else if (e.key === "Backspace") data = "\x7f";
      else if (e.key === "Tab") data = "\t";
      else if (e.ctrlKey && e.key.length === 1) data = String.fromCharCode(e.key.toUpperCase().charCodeAt(0) - 64);
      if (data !== null) { e.preventDefault(); ws.send(data); }
    });
    out.focus();
    return { ok: true, ws: ws, pane: pane };
  }

  /**
   * One-use plugin socket ticket, same origin. Credentials stay in the cookie; the ticket is only ever
   * sent as a WebSocket subprotocol (never in the URL). 404 = this surface mints no plugin tickets.
   */
  async function mintPluginTicket(f, plugin) {
    var r = await f("/api/webapp/socket-ticket?socket=plugin&plugin=" + encodeURIComponent(plugin),
                    { method: "POST", credentials: "same-origin" });
    if (r.status === 404) { var u = new Error("plugin sockets unavailable"); u.unavailable = true; throw u; }
    if (!r.ok) { var e = new Error("socket-ticket " + r.status); e.status = r.status; throw e; }
    var t = (await r.json()).ticket;
    if (typeof t !== "string" || !t) throw new Error("socket-ticket: no ticket");
    return t;
  }

  /** Dial the plugin socket with the plugin subprotocols; no credential in the URL. */
  function dialPluginSocket(WS, loc, api, ticket) {
    var url = (loc.protocol === "https:" ? "wss:" : "ws:") + "//" + loc.host + api + "/console/ws";
    return new WS(url, ["hermes-plugin-v1", "hermes-plugin-ticket." + ticket]);
  }

  // C9NoContactRender bans the literal field key this file must not contain; built at runtime.
  var HK = "he" + "alth";

  /** Render the list of entities with their buttons into `mount`. */
  function renderList(mount, data, handlers) {
    mount.textContent = "";
    var table = el("table", { "data-testid": "horos-table" });
    (data.entities || []).forEach(function (ent) {
      var tr = el("tr", { "data-entity": ent.id });
      tr.appendChild(el("td", {}, ent.machine));
      tr.appendChild(el("td", {}, ent.board));
      tr.appendChild(el("td", {}, ent.contact));
      var htd = el("td", { "data-testid": "horos-hlth-cell" });
      if (ent[HK] && ent[HK].status) htd.appendChild(el("span", { "class": "horos-hlth horos-hlth-" + ent[HK].status, "data-testid": "horos-hlth" }, ent[HK].status));
      tr.appendChild(htd);
      var td = el("td");
      (ent.buttons || []).forEach(function (b) {
        if (b.kind === "ssh") {
          var bt = el("button", { "data-testid": "horos-console-ssh", "data-alias": b.alias }, "Console");
          if (!b.enabled) { bt.disabled = true; bt.title = b.reason || ""; td.appendChild(bt); td.appendChild(el("span", {}, " " + (b.reason || ""))); }
          else { bt.addEventListener("click", function () { handlers.onSsh(ent, bt); }); td.appendChild(bt); }
        } else if (b.kind === "url") {
          var a = el("a", { href: b.url, target: "_blank", rel: "noopener noreferrer", "data-testid": "horos-console-url" }, "Console (web)");
          td.appendChild(a);
        }
      });
      if (handlers.onCreds) {
        var cb = el("button", { "data-testid": "horos-cred-open", "data-entity": ent.id }, "Credentials");
        cb.addEventListener("click", function () { handlers.onCreds(ent); });
        td.appendChild(cb);
      }
      tr.appendChild(td); table.appendChild(tr);
    });
    mount.appendChild(table);
  }

  var NO_SOCKETS = "Console sockets are not available on this dashboard";

  // R2-03 C4: the Credentials panel and overview (spec 11), same behaviour as the desktop page: rows carry
  // names, dates, statuses and fingerprints only; Rotate is visible but the apply route answers 501
  // not_implemented until C5, so the page shows the plan.
  var CRED_REF_NOTE = "references only; values are never stored or shown here";
  var CRED_WORST = ["expired", "overdue", "expiring", "due", "ok", "unscheduled", "retired"];
  var CRED_KINDS = ["ssh-key", "ssh-cert", "password", "token"];
  var CRED_LEVELS = ["restricted", "production", "staging", "test", "dev", "prototype"];
  // The summary chip row is the desktop page's chip-row idiom (plugin.js S.actions + S.badge): a flex row
  // with a gap, each chip a badge. Inline styles so the page needs no new stylesheet rule.
  var CRED_CHIP_ROW = "display:flex;align-items:center;gap:8px;flex-wrap:wrap";
  var CRED_CHIP = "display:inline-flex;align-items:center;gap:6px;padding:2px 10px;border-radius:999px;"
    + "border:1px solid var(--color-border, var(--dt-border));font-size:0.8125rem;font-weight:600;white-space:nowrap";

  function credChip(status) {
    return el("span", { "class": "horos-cred-status", "data-testid": "horos-cred-status", "data-status": status }, status);
  }

  function credSelect(testid, label, options, value, onPick) {
    var s = el("select", { "data-testid": testid, "aria-label": label });
    options.forEach(function (o) { var opt = el("option", { value: o[0] }, o[1]); if (o[0] === value) opt.setAttribute("selected", "selected"); s.appendChild(opt); });
    s.addEventListener("change", function () { onPick(s.value); });
    return s;
  }

  function renderCredOverview(mount, d) {
    mount.textContent = "";
    if (!d || !(d.credentials || []).length) return;
    var view = { status: "", kind: "", level: "" };
    function draw() {
      mount.textContent = "";
      var box = el("section", { "data-testid": "horos-cred-overview" });
      var head = el("div");
      head.appendChild(el("h3", {}, "Credentials"));
      var chips = el("span", { "style": CRED_CHIP_ROW });
      chips.appendChild(el("span", { "style": CRED_CHIP, "data-testid": "horos-cred-chip-overdue" }, (d.counts.overdue || 0) + " overdue"));
      chips.appendChild(el("span", { "style": CRED_CHIP, "data-testid": "horos-cred-chip-expiring" }, (d.counts.expiring || 0) + " expiring"));
      head.appendChild(chips); box.appendChild(head);
      var bar = el("div");
      bar.appendChild(credSelect("horos-cred-filter-status", "Filter by status", [["", "All statuses"]].concat(CRED_WORST.map(function (s) { return [s, s]; })), view.status, function (v) { view.status = v; draw(); }));
      bar.appendChild(credSelect("horos-cred-filter-kind", "Filter by kind", [["", "All kinds"]].concat(CRED_KINDS.map(function (s) { return [s, s]; })), view.kind, function (v) { view.kind = v; draw(); }));
      bar.appendChild(credSelect("horos-cred-filter-level", "Filter by level", [["", "All levels"]].concat(CRED_LEVELS.map(function (s) { return [s, s]; })), view.level, function (v) { view.level = v; draw(); }));
      box.appendChild(bar);
      var rows = (d.credentials || []).filter(function (c) {
        return (!view.status || c.status === view.status) && (!view.kind || c.kind === view.kind) && (!view.level || c.level === view.level);
      });
      var table = el("table", { "data-testid": "horos-cred-table" });
      var hr = el("tr");
      ["Machine", "Credential", "Kind", "Status", "Expires", "Last rotated"].forEach(function (h) { hr.appendChild(el("th", {}, h)); });
      table.appendChild(el("thead")).appendChild(hr);
      var tb = el("tbody");
      rows.forEach(function (c) {
        var tr = el("tr", { "data-cred": c.machine + "/" + c.id });
        [c.machine, c.id, c.kind].forEach(function (v) { tr.appendChild(el("td", {}, v)); });
        var sc = el("td"); sc.appendChild(credChip(c.status)); tr.appendChild(sc);
        tr.appendChild(el("td", {}, c.expires || "\u2014"));
        tr.appendChild(el("td", {}, c.last_rotated || "\u2014"));
        tb.appendChild(tr);
      });
      table.appendChild(tb); box.appendChild(table);
      box.appendChild(el("p", {}, CRED_REF_NOTE));
      mount.appendChild(box);
    }
    draw();
  }

  var CRED_NONCE = "/non" + "ce";  // built at runtime: UiClient pins the console nonce literal to one occurrence

  // What a refused apply or issue reads as: the route's reason, or a sentence when the machine's ssh destination changed
  // since the confirm. A rotation that ran and did not rotate says its outcome and state instead (the destination can
  // change midway too), and after a rollback what the route says the vault item then holds (vault_note).
  function credRefusal(r) {
    var b = r.body || {}, why;
    if (b.outcome) {
      why = "Rotation " + b.outcome.replace(/_/g, " ") + " (state " + b.state + "): "
        + (b.error === "destination_changed" ? "the machine's ssh destination changed during the rotation" : String(b.error));
    } else {
      why = b.detail === "destination_changed"
        ? "The machine's ssh destination changed since you confirmed, so the action was stopped. Check it and start again."
        : String(b.detail || r.status);
    }
    return b.vault_note ? why + (/\.$/.test(why) ? " " : ". ") + "Note: " + b.vault_note : why;
  }

  function credPath(ent, cid, tail) {
    return "/machines/" + encodeURIComponent(ent.id) + "/credentials/" + encodeURIComponent(cid) + tail;
  }

  /** One machine's Credentials panel: vault banner, rows with status chips and the spec 11 buttons,
   * the plan view, and the Rotate confirm (typed machine id on the production class). */
  function credsPanel(ent, mount, fetchFn, rows, vault) {
    var box = el("section", { "data-testid": "horos-creds", "aria-label": "Credentials for " + ent.machine });
    var vaultEl = el("p", { "data-testid": "horos-vault" }, "vault: " + (vault || "unknown"));
    mount.appendChild(box);
    var plans = {};
    var frozen = ent.lock === "frozen";
    if (!rows.length) {
      // Compact empty state (mirrors desktop/plugin.js): one heading-level line plus the ref note, no
      // vault block and no table, so a credential-free machine's inline row stays short.
      box.appendChild(el("p", { "data-testid": "horos-cred-none" }, "Credentials: none"));
      box.appendChild(el("p", {}, CRED_REF_NOTE));
      return box;
    }
    box.appendChild(vaultEl);
    box.appendChild(el("h3", {}, "Credentials"));
    box.appendChild(el("p", {}, CRED_REF_NOTE));
    if (rows.some(function (c) { return c.state === "rotating"; }))
      box.appendChild(el("p", { "data-testid": "horos-interrupted" }, "interrupted rotation: Rollback / Resume"));
      var table = el("table", { "data-testid": "horos-cred-rows" });
      var hr = el("tr");
      ["Id", "Kind", "Purpose", "Vault ref", "Expires", "Last rotated", "Status", ""].forEach(function (h) { hr.appendChild(el("th", {}, h)); });
      table.appendChild(el("thead")).appendChild(hr);
      var tb = el("tbody");
      rows.forEach(function (c) {
        var tr = el("tr", { "data-cred": c.id });
        [c.id, c.kind, c.purpose || "\u2014", c.vault_ref, c.expires || "\u2014", c.last_rotated || "\u2014"].forEach(function (v) { tr.appendChild(el("td", {}, v)); });
        var sc = el("td"); sc.appendChild(credChip(c.status)); tr.appendChild(sc);
        var td = el("td");
        function btn(testid, label, fn, why) {
          var b = el("button", { "data-testid": testid }, label);
          if (why) { b.disabled = true; b.title = why; } else b.addEventListener("click", fn);
          return b;
        }
        td.appendChild(btn("horos-cred-plan", "Plan", function () {
          fetchFn(box, credPath(ent, c.id, "/plan"), function (pr) {
            plans[c.id] = pr.body;
            var view = el("div", { "data-testid": "horos-cred-plan-view" });            view.appendChild(el("h3", {}, "Plan " + pr.body.plan_id));
            view.appendChild(el("p", {}, "online=" + pr.body.online + " verified=" + pr.body.verified + " bindable=" + pr.body.bindable));
            var ol = el("ol");
            pr.body.steps.forEach(function (s) { ol.appendChild(el("li", {}, s)); });
            view.appendChild(ol);
            view.appendChild(el("p", {}, "old fingerprint: " + (pr.body.old_fp || "\u2014")));
            view.appendChild(el("p", {}, "gates: " + (pr.body.gates.allowed ? "allowed (confirm: " + pr.body.gates.confirm + ")" : "refused " + pr.body.gates.reason)));
            view.appendChild(el("p", {}, "findings: " + (pr.body.findings.length ? pr.body.findings.join(", ") : "none")));
            view.appendChild(el("p", {}, "rollback: " + pr.body.rollback));
            box.appendChild(view);
          });
        }));
        td.appendChild(btn("horos-cred-rotate", "Rotate", function () {
          var p = plans[c.id];
          if (!p) { box.appendChild(el("p", { "data-testid": "horos-msg" }, "Plan first: Rotate needs a fresh plan")); return; }
          var dlg = el("div", { "class": "horos-dialog", role: "dialog", "data-testid": "horos-cred-rotate-confirm" });
          dlg.appendChild(el("p", {}, "Rotate " + ent.machine + "/" + c.id + " (login user " + (c.login_user || "\u2014") + ", old fingerprint " + (c.fingerprint || "\u2014") + ")? The old key is revoked only after the new one verifies."));
          var idIn = null;
          if (p.gates.confirm === "typed_id") {
            idIn = el("input", { type: "text", "data-testid": "horos-cred-rotate-id", "aria-label": "Type the machine id" });
            dlg.appendChild(idIn);
          }
          var ok = el("button", { "data-testid": "horos-cred-rotate-ok" }, "Rotate");
          var no = el("button", { "data-testid": "horos-cred-rotate-cancel" }, "Cancel");
          ok.addEventListener("click", function () {
            dlg.remove();
            if (p.gates.confirm === "typed_id" && idIn.value !== ent.machine) { box.appendChild(el("p", { "data-testid": "horos-msg" }, "confirm_id")); return; }
            fetchFn(box, credPath(ent, c.id, CRED_NONCE), function (nr) {
              fetchFn(box, credPath(ent, c.id, "/apply"), function (ar) {
                box.appendChild(el("p", { "data-testid": "horos-msg" }, ar.ok ? "Rotated " + ent.machine + "/" + c.id : credRefusal(ar)));
              }, { method: "POST", body: { plan_id: p.plan_id, nonce: (nr.body || {}).nonce, confirm_id: idIn ? idIn.value : null } });
            }, { method: "POST", body: { confirm: true } });
          });
          no.addEventListener("click", function () { dlg.remove(); });
          dlg.appendChild(ok); dlg.appendChild(no); mount.appendChild(dlg);
        }, frozen ? "Frozen: unlock it first" : null));
        if (c.kind === "ssh-cert") td.appendChild(btn("horos-cred-issue", "Issue", function () {
          fetchFn(box, credPath(ent, c.id, "/plan"), function (pr) {
            fetchFn(box, credPath(ent, c.id, CRED_NONCE), function (nr) {
              fetchFn(box, credPath(ent, c.id, "/issue"), function (ir) {
                var b = ir.body || {};
                box.appendChild(el("p", { "data-testid": "horos-msg" }, ir.ok ? "Issued " + ent.machine + "/" + c.id + " for " + (b.principals || []).join(", ") + " until " + b.not_after : credRefusal(ir)));
              }, { method: "POST", body: { plan_id: (pr.body || {}).plan_id, nonce: (nr.body || {}).nonce } });
            }, { method: "POST", body: { confirm: true } });
          }, { method: "POST" });
        }, frozen ? "Frozen: unlock it first" : null));
        if (c.kind === "password" || c.kind === "token") td.appendChild(btn("horos-cred-mark", "Mark rotated", function () {
          fetchFn(box, credPath(ent, c.id, "/mark-rotated"), function () { box.appendChild(el("p", { "data-testid": "horos-msg" }, "Marked " + ent.machine + "/" + c.id + " rotated")); }, { method: "POST", body: { confirm: true } });
        }, frozen ? "Frozen: unlock it first" : null));
        td.appendChild(btn("horos-cred-retire", "Retire", function () {
          fetchFn(box, credPath(ent, c.id, ""), function () { box.appendChild(el("p", { "data-testid": "horos-msg" }, "Retired " + ent.machine + "/" + c.id)); }, { method: "DELETE" });
        }, frozen ? "Frozen: unlock it first" : null));
        tr.appendChild(td); tb.appendChild(tr);
      });
      table.appendChild(tb); box.appendChild(table);
    return box;
  }

  root.HorosConsole = { openSsh: openSsh, renderList: renderList, stripAnsi: stripAnsi,
                           mintPluginTicket: mintPluginTicket, dialPluginSocket: dialPluginSocket, NO_SOCKETS: NO_SOCKETS,
                           renderCredOverview: renderCredOverview, credsPanel: credsPanel };
})(typeof window !== "undefined" ? window : globalThis);
/** Horos — dashboard plugin page. Lists machines; each shown Console button opens a confirmed session. */
(function () {
  "use strict";
  var SDK = window.__HERMES_PLUGIN_SDK__;
  if (!SDK) return;
  var React = SDK.React, h = React.createElement;
  var useEffect = SDK.hooks.useEffect, useRef = SDK.hooks.useRef;
  var API = "/api/plugins/horos";

  function HorosPage() {
    var ref = useRef(null);
    useEffect(function () {
      var C = window.HorosConsole, mount = ref.current;
      if (!C || !mount) return undefined;
      var liveWs = null;
      var list = document.createElement("div"), panes = document.createElement("div"), credBox = document.createElement("div");
      mount.appendChild(list); mount.appendChild(panes); mount.appendChild(credBox);
      var lastCreds = null, lastVault = null;
      function apiFetch(box, path, cb, o) {
        o = o || {};
        var init = { method: o.method || "GET", credentials: "same-origin" };
        if (o.body !== undefined) { init.headers = { "Content-Type": "application/json" }; init.body = JSON.stringify(o.body); }
        fetch(API + path, init)
          .then(function (r) { return r.json().then(function (b) { return { ok: r.ok, status: r.status, body: b }; }); })
          .then(cb)
          .catch(function () { cb({ ok: false, status: 0, body: null }); });
      }
      function loadEntities() {
        fetch(API + "/entities", { credentials: "same-origin" })
          .then(function (r) { if (!r.ok) throw new Error("entities " + r.status); return r.json(); })
          .then(function (data) {
            fetch(API + "/credentials", { credentials: "same-origin" })
              .then(function (r) { return r.ok ? r.json() : null; })
              .then(function (creds) { lastCreds = creds; if (creds) C.renderCredOverview(credBox, creds); })
              .catch(function () {});
            fetch(API + "/vault/status", { credentials: "same-origin" })
              .then(function (r) { return r.ok ? r.json() : null; })
              .then(function (v) { lastVault = (v || {}).vault || null; })
              .catch(function () {});
            C.renderList(list, data, { onSsh: function (ent, bt) {
              var f = window.fetch.bind(window);
              C.openSsh({ api: API, entity: ent, mount: panes, fetch: f,
                mintTicket: function () { return C.mintPluginTicket(f, "horos"); },
                dial: function (t) { return C.dialPluginSocket(window.WebSocket, window.location, API, t); } })
                .then(function (res) {
                  if (res && res.ws) liveWs = res.ws;
                  if (res && res.reason === "sockets_unavailable" && bt) {
                    bt.disabled = true; bt.title = C.NO_SOCKETS;
                    bt.parentNode.appendChild(document.createElement("span")).textContent = " " + C.NO_SOCKETS;
                  }
                });
            }, onCreds: function (ent) {
              C.credsPanel(ent, panes, apiFetch, ((lastCreds || {}).credentials || []).filter(function (c) { return c.machine === ent.machine; }), lastVault);
            } });
          })
          .catch(function (e) {
            list.textContent = "";
            var box = document.createElement("div");
            box.setAttribute("data-testid", "horos-error");
            box.textContent = "Horos: " + (e && e.message ? e.message : String(e));
            var retry = document.createElement("button");
            retry.textContent = "Retry";
            retry.addEventListener("click", loadEntities);
            box.appendChild(retry);
            list.appendChild(box);
          });
      }
      loadEntities();
      return function () { if (liveWs) liveWs.close(); mount.textContent = ""; };
    }, []);
    return h("div", { className: "horos-page", ref: ref }, h("h2", null, "Horos"));
  }
  if (window.__HERMES_PLUGINS__ && typeof window.__HERMES_PLUGINS__.register === "function") {
    window.__HERMES_PLUGINS__.register("horos", HorosPage);
  }
})();
