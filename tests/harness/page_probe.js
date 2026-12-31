// Runs the SHIPPED dashboard/dist/index.js (unmodified) against a stub __HERMES_PLUGIN_SDK__ /
// __HERMES_PLUGINS__ and a tiny fake DOM, clicks Console -> Confirm, and prints what the page did.
//   node page_probe.js <index.js> <ok|no-plugin-tickets|ticket-500|https|rolled-back|changed>
// rolled-back / changed: the apply route answers a rolled-back rotation with its vault note / destination_changed.
// The stub SDK's buildWsUrl returns a ?ticket= URL on purpose: a page that still dials through it is caught.
"use strict";
const fs = require("fs");
const vm = require("vm");

const file = process.argv[2], mode = process.argv[3] || "ok";

function mkEl(tag) {
  return {
    tag, attrs: {}, children: [], listeners: {}, parentNode: null, disabled: false, title: "", _text: "",
    setAttribute(k, v) { this.attrs[k] = v; },
    appendChild(c) { c.parentNode = this; this.children.push(c); return c; },
    addEventListener(t, f) { (this.listeners[t] = this.listeners[t] || []).push(f); },
    remove() { if (this.parentNode) this.parentNode.children = this.parentNode.children.filter((x) => x !== this); },
    focus() {},
    get textContent() { return this._text + this.children.map((c) => c.textContent).join(""); },
    set textContent(v) { this._text = String(v); this.children = []; },
  };
}
function find(root, testid) {
  if (root.attrs && root.attrs["data-testid"] === testid) return root;
  for (const c of root.children || []) { const r = find(c, testid); if (r) return r; }
  return null;
}
function findAllId(root, testid, out = []) {
  if (root.attrs && root.attrs["data-testid"] === testid) out.push(root);
  for (const c of root.children || []) findAllId(c, testid, out);
  return out;
}
const click = (el) => (el.listeners.click || []).forEach((f) => f({}));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

(async () => {
  const calls = [], sockets = [], effects = [], registered = {};
  const mount = mkEl("div");
  const entity = { id: "box-a", machine: "box-a", board: "b", contact: "on-request", buttons: [{ kind: "ssh", alias: "box-a", enabled: true }] };
  const frozen = { id: "box-f", machine: "box-f", board: "b", lock: "frozen", contact: "on-request", buttons: [] };
  const CRED_A = { machine: "box-a", id: "login-key", kind: "ssh-key", purpose: "gateway login", vault_ref: "horos/login-key", login_user: "u", expires: null, last_rotated: null, state: "active", fingerprint: "SHA256:old", level: "production", status: "overdue" };
  const CRED_B = { machine: "box-f", id: "pw", kind: "password", purpose: null, vault_ref: "horos/pw", login_user: null, expires: "2027-01-01", last_rotated: null, state: "rotating", fingerprint: null, level: "production", status: "expiring" };
  const PLAN = { plan_id: "p".repeat(32), machine: "box-a", machines: ["box-a"], cred: "login-key", kind: "ssh-key", level: "production", actor: { kind: "operator" }, online: false, verified: false, findings: [], bindable: true, old_fp: "SHA256:old", steps: ["step one", "step two"], rollback: "restore snapshot", gates: { allowed: true, reason: null, confirm: "typed_id" }, revision: "r", created_at: 1, expires_at: 601 };
  const VAULT_NOTE = "the vault item holds a key that no machine accepts";
  const ROLLED_BACK = { detail: "rolled_back:conflict", outcome: "rolled_back", state: "active", plan_id: PLAN.plan_id, machine: "box-a", cred: "login-key", machines: ["box-a"],
    old_fp: "SHA256:old", new_fp: "SHA256:new", failed_step: 4, error: "conflict", vault_note: VAULT_NOTE };
  const ctx = {
    document: { createElement: mkEl },
    navigator: {}, TextDecoder, JSON, Promise, encodeURIComponent, setTimeout,
    location: { protocol: mode === "https" ? "https:" : "http:", host: "dash.example.invalid:9119" },
    fetch: async (url, opts) => {
      opts = opts || {};
      calls.push({ url, method: opts.method || "GET", credentials: opts.credentials, body: opts.body });
      const json = (status, o) => ({ ok: status < 400, status, json: async () => o });
      if (url.indexOf("/api/webapp/socket-ticket") === 0) {
        if (mode === "no-plugin-tickets") return json(404, { detail: "Not Found" });
        if (mode === "ticket-500") return json(500, {});
        return json(200, { ticket: "TICKET1" });
      }
      if (url.endsWith("/entities")) return json(200, { entities: [entity, frozen], gated: true });
      if (url.endsWith("/vault/status")) return json(200, { vault: "ready" });
      if (url.indexOf("/machines/") >= 0 && (url.endsWith("/credentials") || url.endsWith("/credentials/"))) return json(200, { credentials: url.indexOf("box-a") >= 0 ? [CRED_A] : [CRED_B] });
      if (url.endsWith("/credentials")) return json(200, { credentials: [CRED_A, CRED_B], counts: { overdue: 1, expiring: 1, expired: 0, due: 0 } });
      if (url.endsWith("/plan")) return json(200, PLAN);
      if (url.endsWith("/apply")) return mode === "rolled-back" ? json(409, ROLLED_BACK) : mode === "changed" ? json(409, { detail: "destination_changed" }) : json(501, { detail: "not_implemented" });
      if (url.endsWith("/nonce")) return json(200, { nonce: "NONCE1" });
      return json(404, {});
    },
    WebSocket: class { constructor(url, protocols) { this.url = url; this.protocols = protocols; sockets.push(this); } send() {} },
    __HERMES_PLUGINS__: { register(name, C) { registered[name] = C; } },
  };
  ctx.window = ctx;
  ctx.__HERMES_PLUGIN_SDK__ = {
    React: { createElement: (t, props, ...ch) => ({ t, props, ch }) },
    hooks: { useEffect: (f) => effects.push(f), useRef: () => ({ current: mount }) },
    buildWsUrl: async (p) => "ws://" + ctx.location.host + p + "?ticket=GATEWAY-TICKET",
    fetchJSON: async () => ({}),
  };
  vm.runInNewContext(fs.readFileSync(file, "utf8"), ctx, { filename: file });
  if (!registered.horos) throw new Error("page did not register as 'horos'");
  registered.horos();
  effects.forEach((f) => f());
  await sleep(30);
  if (process.argv[4] === "creds") {
    const out = { calls: [] };
    const credBtns = () => findAllId(mount, "horos-cred-open");
    const btnFor = (id) => credBtns().filter((b) => b.attrs["data-entity"] === id)[0] || null;
    // overview rendered worst-first with chips
    out.overview_text = (find(mount, "horos-cred-overview") || { textContent: null }).textContent;
    const chip = (id) => { const e = find(mount, id); return e && { text: e.textContent, style: e.attrs.style || null, row: (e.parentNode && e.parentNode.attrs && e.parentNode.attrs.style) || null }; };
    out.chips = [chip("horos-cred-chip-overdue"), chip("horos-cred-chip-expiring")];
    click(btnFor("box-a")); await sleep(30);
    const panel = find(mount, "horos-creds");
    out.panel_text = panel ? panel.textContent : null;
    out.vault = (find(mount, "horos-vault") || { textContent: null }).textContent;
    click(find(mount, "horos-cred-plan")); await sleep(30);
    out.plan_text = (find(mount, "horos-cred-plan-view") || { textContent: null }).textContent;
    click(find(mount, "horos-cred-rotate")); await sleep(30);
    out.dialog = !!find(mount, "horos-cred-rotate-confirm");
    out.rotate_id_field = !!find(mount, "horos-cred-rotate-id");
    const idIn = find(mount, "horos-cred-rotate-id");
    if (idIn) idIn.value = "box-a";
    click(find(mount, "horos-cred-rotate-ok")); await sleep(60);
    out.msg = (find(mount, "horos-msg") || { textContent: null }).textContent;
    out.vault_note = VAULT_NOTE;
    click(btnFor("box-f")); await sleep(30);
    out.interrupted = !!find(mount, "horos-interrupted");
    const fz = findAllId(mount, "horos-cred-rotate").filter((b) => b.title && /frozen/i.test(b.title));
    out.frozen_rotate_disabled = fz.length > 0;
    const stSel = find(mount, "horos-cred-filter-status");
    stSel.value = "expiring";
    (stSel.listeners.change || []).forEach((f) => f({}));
    await sleep(10);
    out.filter_expiring = (find(mount, "horos-cred-overview") || { textContent: null }).textContent;
    out.calls = calls.map((c) => c.method + " " + c.url);
    console.log(JSON.stringify(out));
    return;
  }
  const btn = find(mount, "horos-console-ssh");
  if (process.argv[4] === "noclick") {   // state before any click: what a visitor sees on load
    console.log(JSON.stringify({ mode, calls, sockets: sockets.length, button_disabled: btn.disabled, button_title: btn.title, row_text: mount.textContent }));
    return;
  }
  click(btn);
  await sleep(30);
  const ok = find(mount, "horos-confirm-ok");
  click(ok);
  await sleep(60);
  if (process.argv[4] === "paste") {
    console.log(JSON.stringify(require("./paste_steps.js")(find(mount, "horos-out"), sockets[0], ctx.navigator)));
    return;
  }
  const after = find(mount, "horos-console-ssh");
  console.log(JSON.stringify({
    mode, calls, sockets: sockets.map((s) => ({ url: s.url, protocols: s.protocols })),
    button_disabled: after.disabled, button_title: after.title, row_text: mount.textContent,
  }));
})().catch((e) => { console.error(e); process.exit(1); });
