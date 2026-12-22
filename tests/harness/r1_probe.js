// Drives the SHIPPED desktop/plugin.js through the R1 inventory/health flows against an in-memory fake backend
// (fake DOM, fake fetch). Prints one JSON object of observations.   node r1_probe.js <plugin.js>
"use strict";
const fs = require("fs");
const vm = require("vm");
const file = process.argv[2];

function mkEl(tag) {
  return {
    tag, attrs: {}, children: [], listeners: {}, parentNode: null, disabled: false, title: "", _text: "", value: "",
    setAttribute(k, v) { this.attrs[k] = v; },
    appendChild(c) { c.parentNode = this; this.children.push(c); return c; },
    addEventListener(t, f) { (this.listeners[t] = this.listeners[t] || []).push(f); },
    remove() { if (this.parentNode) this.parentNode.children = this.parentNode.children.filter((x) => x !== this); },
    focus() {},
    scrollIntoView() {},   // the inline row (issue #1) scrolls itself into view when a machine is expanded
    get textContent() { return this._text + this.children.map((c) => c.textContent).join(""); },
    set textContent(v) { this._text = String(v); this.children = []; },
  };
}
const all = (root, pred, out = []) => { if (pred(root)) out.push(root); (root.children || []).forEach((c) => all(c, pred, out)); return out; };
const tid = (root, id) => all(root, (n) => n.attrs && n.attrs["data-testid"] === id);
const one = (root, id) => tid(root, id)[0] || null;
const fire = (e, t, ev = {}) => (e.listeners[t] || []).forEach((f) => f(Object.assign({ preventDefault() {} }, ev)));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

(async () => {
  const calls = [];
  const T0 = 1700000000;
  const mk = (id, board, type, contact, lock, extra) => Object.assign({
    id, machine: id, board, type, tagged: true, access: "ssh", lock, contact, watched: contact === "watched", valid: true,
    vault: [], problems: [], warnings: [], buttons: [],
    health: { status: contact === "never" ? "not-monitored" : "unknown", at: null, latency_ms: null, error: null, history: [] },
  }, extra || {});
  const db = {
    entities: [
      mk("m-up", "alpha", "dev", "watched", "none", { vault: ["ref-one", "ref-two"], buttons: [{ kind: "ssh", alias: "m-up", enabled: true }],
        health: { status: "up", at: T0, latency_ms: 42, error: null, history: [{ status: "down", at: T0 - 900, latency_ms: 3, error: "oldest-check" }].concat([600, 500, 400, 300].map((s) => ({ status: "up", at: T0 - s, latency_ms: 4, error: null })),
          [{ status: "down", at: T0 - 60, latency_ms: 5, error: "timeout" }, { status: "up", at: T0, latency_ms: 42, error: null }]) } }),
      mk("m-down", "alpha", "test", "watched", "none", { health: { status: "down", at: T0, latency_ms: 9, error: "connection refused", history: [{ status: "down", at: T0, latency_ms: 9, error: "connection refused" }] } }),
      mk("m-req", "beta", "dev", "on-request", "none"),
      mk("m-never", "beta", "staging", "never", "none"),
      mk("m-frozen", "gamma", "production", "on-request", "frozen"),
    ],
    types: ["restricted", "production", "staging", "test", "dev", "prototype"], contacts: ["never", "on-request", "watched"], accesses: ["ssh", "tailscale", "none"], gated: true,
  };
  const json = (status, o) => ({ ok: status < 400, status, json: async () => o });
  const find = (id) => db.entities.filter((e) => e.id === id)[0];
  const win = {
    document: { createElement: mkEl },
    TextDecoder, JSON, Promise, encodeURIComponent, setTimeout, clearTimeout, String, Object, Error, RegExp, Date, Array,
    location: { protocol: "http:", host: "webapp.example.invalid:9119" },
    fetch: async (url, opts) => {
      opts = opts || {};
      const method = opts.method || "GET", body = opts.body ? JSON.parse(opts.body) : undefined;
      calls.push({ method, url, body, credentials: opts.credentials });
      if (url.indexOf("/api/webapp/socket-ticket") === 0) return json(400, { detail: "Invalid plugin id" });
      const p = url.replace("/api/plugins/horos", "");
      if (p === "/entities") return json(200, db);
      if (p === "/machines" && method === "POST") {
        if (find(body.machine)) return json(409, { detail: "'" + body.machine + "' (id '" + body.machine + "') already exists" });
        db.entities.push(mk(body.machine, body.board, body.type || "production", body.contact, "none", { access: body.access, vault: body.vault, tagged: !!body.type }));
        return json(200, {});
      }
      let m = /^\/machines\/([^/]+)$/.exec(p);
      if (m && method === "PATCH") {
        const e = find(decodeURIComponent(m[1]));
        if (body.lock) e.lock = body.lock;
        if ((body.type || body.contact) && e.lock === "frozen") return json(409, { detail: "'" + e.machine + "' is frozen; change refused" });
        if (body.type) e.type = body.type;
        if (body.contact) { e.contact = body.contact; e.watched = body.contact === "watched"; }
        return json(200, {});
      }
      m = /^\/machines\/([^/]+)\/retire$/.exec(p);
      if (m) { db.entities = db.entities.filter((e) => e.id !== decodeURIComponent(m[1])); return json(200, {}); }
      m = /^\/health\/([^/]+)\/check$/.exec(p);
      if (m) {
        const e = find(decodeURIComponent(m[1]));
        if (e.contact === "never") return json(403, { detail: "contact_never" });
        e.health = { status: "up", at: T0 + 100, latency_ms: 7, error: null, history: [{ status: "up", at: T0 + 100, latency_ms: 7, error: null }] };
        return json(200, { id: e.id, health: e.health });
      }
      return json(404, {});
    },
    WebSocket: class { constructor() { throw new Error("no socket in this probe"); } },
  };
  win.window = win;
  const mount = mkEl("div"), effects = [];
  const stubs = { ROUTES_AREA: "routes", SIDEBAR_NAV_AREA: "sidebar.nav", PALETTE_AREA: "palette", useEffect: (f) => effects.push(f), useRef: () => ({ current: mount }), jsx: (t, props) => ({ t, props }) };
  let src = fs.readFileSync(file, "utf8");
  src = src.replace(/^import \{([^}]*)\} from '[^']+'\s*$/gm, (_m, names) => `const {${names}} = __stubs;`);
  src = src.replace("export default", "__out.plugin =");
  const __out = {};
  vm.runInNewContext(src, Object.assign({ __stubs: stubs, __out }, win), { filename: file });
  const regs = [];
  __out.plugin.register({ registerMany: (cs) => regs.push(...cs), onEvent: () => () => {} });
  regs.find((r) => r.area === "routes").render().t({ ctx: { onEvent: () => () => {}, onDispose: () => {}, setTimeout: (f, ms) => setTimeout(f, ms), storage: { get: (k, d) => d, set() {} } } });
  effects.forEach((f) => f());
  await sleep(40);

  const rowsOf = () => all(mount, (n) => n.tag === "tr" && n.attrs["data-entity"]).map((r) => r.attrs["data-entity"]);
  const textOf = (id) => all(mount, (n) => n.tag === "tr" && n.attrs["data-entity"] === id)[0].textContent;
  const out = { calls_on_load: calls.map((c) => c.method + " " + c.url) };
  out.headers = all(mount, (n) => n.tag === "th").map((t) => t.textContent);
  out.rows0 = rowsOf();
  out.badges = {}; db.entities.forEach((e) => { const r = all(mount, (n) => n.tag === "tr" && n.attrs["data-entity"] === e.id)[0]; out.badges[e.id] = tid(r, "horos-health")[0].attrs["data-status"]; });
  out.row_up = textOf("m-up");
  out.check_buttons = tid(mount, "horos-check").length; // never gets none
  out.boards_opts = tid(mount, "horos-filter-board")[0].children.map((o) => o.attrs.value);

  // search
  const search = one(mount, "horos-search"); search.value = "down"; fire(search, "input");
  out.search_down = rowsOf();
  search.value = "zzz-nothing"; fire(search, "input");
  out.search_none = rowsOf(); out.nomatch = (one(mount, "horos-nomatch") || { textContent: null }).textContent;
  search.value = ""; fire(search, "input");
  // filters
  const fb = one(mount, "horos-filter-board"); fb.value = "beta"; fire(fb, "change"); out.filter_beta = rowsOf();
  const ft = one(mount, "horos-filter-type"); ft.value = "dev"; fire(ft, "change"); out.filter_beta_dev = rowsOf();
  fb.value = ""; fire(fb, "change"); ft.value = ""; fire(ft, "change");
  out.calls_after_filters = calls.filter((c) => c.method !== "GET").length;

  // detail: vault refs as names, health history
  fire(all(all(mount, (n) => n.tag === "tr" && n.attrs["data-entity"] === "m-up")[0], (n) => n.attrs && n.attrs["data-testid"] === "horos-details")[0], "click");
  const det = one(mount, "horos-detail");
  out.detail_text = det.textContent; out.history_rows = (one(det, "horos-history") || { children: [] }).children.length;

  // check now (user click) on on-request machine
  const before = calls.length;
  fire(all(all(mount, (n) => n.tag === "tr" && n.attrs["data-entity"] === "m-req")[0], (n) => n.attrs && n.attrs["data-testid"] === "horos-check")[0], "click");
  await sleep(40);
  out.check_calls = calls.slice(before).map((c) => c.method + " " + c.url);
  out.req_badge = tid(all(mount, (n) => n.tag === "tr" && n.attrs["data-entity"] === "m-req")[0], "horos-health")[0].attrs["data-status"];

  // add machine
  fire(one(mount, "horos-add"), "click");
  const form = one(mount, "horos-form");
  one(form, "horos-f-machine").value = "m-new"; one(form, "horos-f-board").value = "delta"; one(form, "horos-f-vault").value = "ref-x, ref-y";
  fire(form, "submit"); await sleep(40);
  out.after_add = rowsOf();
  out.add_call = calls.filter((c) => c.method === "POST" && c.url.endsWith("/machines")).map((c) => c.body)[0];
  fire(one(mount, "horos-add"), "click");
  const f2 = one(mount, "horos-form"); one(f2, "horos-f-machine").value = "m-new"; one(f2, "horos-f-board").value = "delta";
  fire(f2, "submit"); await sleep(40);
  out.dup_msg = (one(mount, "horos-msg") || { textContent: null }).textContent;
  fire(one(mount, "horos-f-cancel"), "click");

  // frozen: edit/retire disabled; edit refused if forced
  const rowBtn = (id, t) => all(all(mount, (n) => n.tag === "tr" && n.attrs["data-entity"] === id)[0], (n) => n.attrs && n.attrs["data-testid"] === t)[0];
  fire(rowBtn("m-frozen", "horos-details"), "click");
  out.frozen_edit_disabled = one(mount, "horos-edit").disabled; out.frozen_retire_disabled = one(mount, "horos-retire").disabled;
  out.frozen_lock_label = one(mount, "horos-lock").textContent;

  // unlock, then retire needs confirm
  fire(one(mount, "horos-lock"), "click"); await sleep(40);
  fire(rowBtn("m-frozen", "horos-details"), "click");
  out.unlocked_retire_disabled = one(mount, "horos-retire").disabled;
  const n0 = calls.filter((c) => c.url.endsWith("/retire")).length;
  fire(one(mount, "horos-retire"), "click");
  out.confirm_shown = !!one(mount, "horos-retire-confirm"); out.retire_calls_before_confirm = calls.filter((c) => c.url.endsWith("/retire")).length - n0;
  fire(one(mount, "horos-retire-cancel"), "click");
  out.retire_calls_after_cancel = calls.filter((c) => c.url.endsWith("/retire")).length - n0; out.confirm_gone = !one(mount, "horos-retire-confirm");
  fire(one(mount, "horos-retire"), "click"); fire(one(mount, "horos-retire-ok"), "click"); await sleep(40);
  out.retire_call = calls.filter((c) => c.url.endsWith("/retire")).map((c) => c.body);
  out.after_retire = rowsOf();

  // empty state after everything is retired
  db.entities = []; fire(one(mount, "horos-refresh"), "click"); await sleep(40);
  out.empty = (one(mount, "horos-empty") || { textContent: null }).textContent;
  out.add_visible_when_empty = !!one(mount, "horos-add");
  out.all_credentialed = calls.every((c) => c.credentials === "same-origin");
  out.non_get = calls.filter((c) => c.method !== "GET").map((c) => c.method + " " + c.url.replace("/api/plugins/horos", ""));
  console.log(JSON.stringify(out));
  process.exit(0);
})().catch((e) => { console.error(e); process.exit(1); });
