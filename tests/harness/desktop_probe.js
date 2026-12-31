// Runs the SHIPPED desktop/plugin.js (unmodified source; only its three import lines are bound to stubs) with
// a fake DOM and a fake fetch/WebSocket, as a stock-webapp tab would, and prints what it did.
//   node desktop_probe.js <plugin.js> <mode> [load|confirm|cancel]
// modes: ok | empty (no entities) | no-plugin-tickets (probe 404) | old-gateway (probe 400 Unknown socket) | signed-out (probe 401)
//        | probe-network (probe throws) | ticket-500 (probe ok, mint 500) | no-backend (entities 404)
//        | many (32 machines; step "inline" drives the expand chevron, Edit and Escape on the last row)
//        | limit (the third nonce is refused 429 too_many_sessions; step "multi" opens consoles one confirm at a time:
//          two panes, then (limit mode) a third refusal, then closes the first pane)
//        steps "dock" (no console: dock hidden; Console -> Confirm sits next to the clicked button; after Confirm the pane is in the dock;
//        a second console, tabs, Split view on (the styles from the dock down to each pane's output) and off again,
//        the grip resizes and persists the width, Pop out closes that pane's socket and
//        calls window.open with the console route; closing the last pane hides the dock again)
//        and "console" / "console-cancel" (the pop-out route #/horos/console?machine=box-a: Confirm first, then one
//        full-height pane with Close; modes restricted, unknown-machine, limit1 and the surface modes refuse as the inline button does)
//        steps "reconnect" (a dropped socket schedules its retry through ctx.setTimeout; closing the pane cancels it)
//        and "paste" (what paste, Ctrl+V and a right click do in an open pane: paste_steps.js) and "dispose" (running the ctx.onDispose callbacks closes every open pane's socket)
//        | agent-fail (the agent/install POST answers 500 needs_a_login_shell)
//        | target-unresolved (GET agent/status answers 409 destination_unresolved) | target-changed (the ssh config is edited
//          after the first status read: the digest that read gave is refused with destination_changed, later reads give the new one)
//        | retire-helper (box-a is not connected and its record still has a helper, as a failed install leaves one)
//        | policy-dev (a connected dev machine: the policy route's answer carries no note)
//        | creds-rolled-back / creds-changed (the apply route answers a rolled-back rotation with its vault note / destination_changed)
//        | creds-midway (the destination changed during the rotation: a rolled-back outcome whose error is destination_changed)
//        steps "retire" (Retire on a machine that is not connected) and "refused-socket" (the server closes a console's socket
//        with 4403 destination_changed) and "alias-install-cancel" (an alias picked in the Save that enters connected, then Cancel)
//        | decom (the machine is already connected; leaving connected drives the decommission confirm)
//        | retire-connected (a connected machine's Retire confirm is the decommission confirm)
//        | policy (a connected machine; expanding its row GETs /agent/policy and renders the editor)
//        | panel-failed / panel-update (the Agent panel's stats route answers state failed / update-available)
//        | panel-background (it answers unit background)
//        | panel-one (the stats route's series holds one point) | panel-stale (the connected machine is not up)
//        | meters (/entities carries health.stats; every run reports each row's Resources cell as "rows")
//        steps "agent" (edit -> pick connected -> install confirm -> Install), "agent-cancel" (same, Cancel),
//        "decom" (edit -> leave connected -> decommission confirm -> uninstall then PATCH) and
//        "retire-connected" (Retire on a connected machine -> uninstall then retire),
//        "policy" (expand -> Reset to preset PUTs the preset), "policy-save" (uncheck exec -> Save -> confirm
//        PUTs the edited policy) and "policy-cancel" (Save -> Cancel PUTs nothing),
//        "panel" (expand a connected machine: the Agent panel renders, Log tail GETs /agent/log, Upgrade and
//        Uninstall confirm then POST) and "panel-close" (expand then close: the stats poll timer is cancelled)
//        and "panel-poll" (expand, then the armed stats tick fires once: one more read, the charts redrawn in the same box)
//        | creds (expand a machine: the Credentials panel renders with the vault banner, Plan shows the plan
//          view, Rotate confirms with the typed machine id and POSTs nonce+apply; the frozen row disables Rotate)
//        | teams (two machines on boards b and lab; one stored team bound to b and to a board no machine is on; the team
//          routes run over that in-memory list) | teams-broken (GET /teams answers 409)
//        steps "teams" (the toolbar toggle opens the panel; Add, Add under a taken name, a refused save, Escape; Edit in the
//        row under its team; Remove with Cancel then Confirm; a refresh with nothing changed, with a form open, with a new
//        team) and "teams-open" (any mode: opens the panel and clicks Add team)
//        | notes (box-a has notes, box-n none, box-c is connected; PATCH writes notes back) | notes-refuse (every PATCH: 409)
//        steps "notes" (details, the edit form's field, a Save that changes nothing, a changed one, an emptied one, a
//        connected machine's) and "notes-install" (notes typed in the Save that enters connected: install, then one PATCH)
//        step "agent-ssh" (modes notes and restricted: the edit form's Agent ssh select, the type that disables it, and what a Save sends)
//        | parity (R2-04 P1: an in-memory backend of ssh hosts, Hermes profiles, machines and credentials. box-a has an ssh
//          alias, vault refs, a credential and a bound profile; box-n is contact never; box-f is frozen)
//        | parity-nolists (GET /ssh-hosts and GET /bindings answer 404) | parity-empty (both lists are empty)
//        steps "alias" (the Add and Edit forms' ssh alias picker: what it offers, what a save sends, a refused alias, a
//        failed call, a list read while the form is open), "alias-open" (any mode: opens both forms and reads the picker),
//        "alias-install" / "alias-install-refused" (an alias picked in the Save that enters connected),
//        "cred-forms" (Add credential, Adopt vault ref and a row's Edit: fields, bodies, refusals, a failed call, Escape, a
//        refresh while a form is open) and "bound" / "bound-open" (the Bound agents row, the Bind picker, Unbind's confirm)
"use strict";
const fs = require("fs");
const vm = require("vm");
const crypto = require("crypto");
const [file, mode = "ok", step = "confirm"] = process.argv.slice(2);
const doc = { activeElement: null, listeners: {}, addEventListener(t, f) { (this.listeners[t] = this.listeners[t] || []).push(f); },
  removeEventListener(t, f) { this.listeners[t] = (this.listeners[t] || []).filter((x) => x !== f); } }, scrolls = [];
const fire = (t, ev) => (doc.listeners[t] || []).slice().forEach((f) => f(ev));
let rootEl = null;   // focus + scrollIntoView are recorded: the fake DOM has no layout
// R2-04 P1: as a browser does, focus leaves an element that leaves the page (a re-render that drops the field being typed in shows)
const blur = (gone) => { if (doc.activeElement && gone.contains(doc.activeElement)) doc.activeElement = null; };

function mkEl(tag) {
  const e = {
    tag, attrs: {}, children: [], listeners: {}, parentNode: null, disabled: false, title: "", _text: "",
    setAttribute(k, v) { this.attrs[k] = v; },
    getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; },
    appendChild(c) { c.parentNode = this; this.children.push(c); return c; },
    addEventListener(t, f) { (this.listeners[t] = this.listeners[t] || []).push(f); },
    after(n) { n.remove(); const p = this.parentNode; p.children.splice(p.children.indexOf(this) + 1, 0, n); n.parentNode = p; },
    remove() { blur(this); if (this.parentNode) this.parentNode.children = this.parentNode.children.filter((x) => x !== this); this.parentNode = null; },
    get isConnected() { let x = this; while (x.parentNode) x = x.parentNode; return x === rootEl; },
    focus() { doc.activeElement = this; },
    scrollIntoView(o) { scrolls.push({ el: this, opts: o }); },
    contains(n) { for (let x = n; x; x = x.parentNode) if (x === this) return true; return false; },
    get textContent() { return this._text + this.children.map((c) => c.textContent).join(""); },
    set textContent(v) { this.children.forEach(blur); this._text = String(v); this.children.forEach((c) => { c.parentNode = null; }); this.children = []; },
  };
  // R2-04 P1: a select's value is one of its options' or empty, as in a browser: one set before its options exist does not
  // stick, an added option that says selected is, and the first is while none other is.
  if (tag === "select") {
    let picked = null;
    const has = (v) => e.children.some((o) => o.attrs.value === v), append = e.appendChild;
    e.appendChild = function (o) {
      append.call(this, o);
      if ("selected" in o.attrs) picked = o.attrs.value; else if (picked === null || !has(picked)) picked = this.children[0].attrs.value;
      return o;
    };
    Object.defineProperty(e, "value", { get: () => (picked !== null && has(picked) ? picked : ""), set: (v) => { picked = has(v) ? v : null; } });
  }
  return e;
}
const find = (root, id) => {
  if (root.attrs && root.attrs["data-testid"] === id) return root;
  for (const c of root.children || []) { const r = find(c, id); if (r) return r; }
  return null;
};
const findAll = (root, tag, out = []) => { if (root.tag === tag) out.push(root); (root.children || []).forEach((c) => findAll(c, tag, out)); return out; };
const findAllId = (root, id, out = []) => { if (root.attrs && root.attrs["data-testid"] === id) out.push(root); (root.children || []).forEach((c) => findAllId(c, id, out)); return out; };
const click = (e) => (e.listeners.click || []).forEach((f) => f({}));
const nextTo = (box, id) => { const p = box && box.parentNode, prev = p && p.children[p.children.indexOf(box) - 1]; return !!prev && !!find(prev, id); };
// R2-04 P1: a key bubbles from the focused element up until a handler stops it, along the path it had when it was pressed
// (as in a browser: a handler that removes its element does not cut the path short).
const press = (k) => {
  let stopped = false;
  const ev = { key: k, preventDefault() {}, stopPropagation() { stopped = true; } }, path = [];
  for (let e = doc.activeElement; e; e = e.parentNode) path.push(e);
  path.forEach((e) => { if (!stopped) (e.listeners.keydown || []).forEach((f) => f(ev)); });
};

(async () => {
  const calls = [], sockets = [], effects = [], opened = [], store = {}, replaced = [];
  let nonceN = 0;
  const mount = mkEl("div"), timers = [];
  let inflight = 0;   // mocked fetch calls in flight
  // settle: wait until every mocked fetch has resolved and no probe-tracked timer can still fire within the
  // deadline, observed twice in a row. Timers the code schedules on purpose (refresh tick, reconnect backoff)
  // outlive the deadline and stay under the test's control through the ctx stub, so settle never awaits them.
  async function settle(deadlineMs = 2000) {
    const end = Date.now() + deadlineMs;
    let quiet = 0;
    for (;;) {
      const pending = inflight + timers.filter((t) => !t.cancelled && !t.fired && t.ms < deadlineMs).length;
      if (pending === 0) { if (++quiet >= 2) return; } else quiet = 0;
      if (Date.now() > end) throw new Error("settle: deadline passed with " + pending + " pending");
      await new Promise((r) => setImmediate(r));
    }
  }
  rootEl = mount;
  const NOW = 1700000600;   // the page's clock (Date.now), so a sample's age is exact
  class Clock extends Date { static now() { return NOW * 1000; } }
  const entity = { id: "box-a", machine: "box-a", board: "b", type: "staging", lock: "none", contact: "on-request", ssh_alias: "box-a",
    buttons: [{ kind: "ssh", alias: "box-a", enabled: true }] };
  const connected = Object.assign({}, entity, { contact: "connected" });
  const connectedDev = Object.assign({}, connected, { type: "dev" });
  const restricted = Object.assign({}, entity, { type: "restricted", buttons: [], console_mode: "disabled" });
  const operate = { preset: "operate", groups: { stats: true, fs_read: true, fs_write: true, exec: true, script: true, proc: true, pty: false, sudo: false },
    paths: { read: ["/"], write: ["~", "/tmp", "/var/tmp"], deny: ["~/.ssh", "~/.horos", "~/.gnupg"] },
    limits: { exec_timeout_s: 600, max_output_bytes: 1048576, max_procs: 8, max_pty_sessions: 4, pty_idle_timeout_s: 14400 }, tools: {}, profiles: {} };
  const policyGet = { preset: "operate", policy: Object.assign({}, operate, { groups: Object.assign({}, operate.groups, { pty: true }) }),
    default_policy: operate, differs: true };
  // what the policy route adds when the machine's level leaves agents less than the stored policy allows (policy-dev: no note)
  const LEVEL_NOTE = "level staging limits agents to reading";
  // M6 Agent panel: the stats route's answer. Disks deliberately out of pct order: the panel must sort them.
  const statsSample = { ts: 1700000000, cpu: { total_pct: 12.5 }, mem: { used: 4000000000, total: 16000000000 },
    disks: [{ mount: "/", pct_used: 41.2, used: 40000000000, total: 100000000000 },
            { mount: "/data", pct_used: 87.5, used: 800000000000, total: 900000000000 },
            { mount: "/boot", pct_used: 9.0, used: 144955146, total: 1610612736 }],
    gpus: [{ name: "RTX-6000", mem_used: 1000000000, mem_total: 4000000000 }] };
  // C11: the route's chart series, oldest first. cpu is null once and the last heartbeat follows a hole in time, so the line has
  // several runs; every later read adds one heartbeat (the "panel-poll" step fires the stats tick).
  const SERIES = [[0, 10, 40], [15, 20, 41], [30, null, 42], [45, 40, 43], [60, 50, 44], [75, 60, 45], [600, 30, 46]].map(([t, cpu, mem]) => ({ t: 1700000000 + t, cpu, mem }));
  let statsReads = 0;
  const statsFor = (m) => {
    statsReads += 1;
    return { state: m === "panel-failed" ? "failed" : m === "panel-update" ? "update-available" : "installed",
      version: "0.1.0", unit: m === "panel-background" ? "background" : "user", run_as: "u", last_heartbeat: 1700000000, sample: statsSample,
      series: m === "panel-one" ? SERIES.slice(0, 1) : SERIES.concat(Array.from({ length: statsReads - 1 }, (_, i) => ({ t: 1700000615 + 15 * i, cpu: 35, mem: 47 }))) };
  };
  const CRED_A = { machine: "box-a", id: "login-key", kind: "ssh-key", purpose: "gateway login", vault_ref: "horos/login-key", login_user: "u", expires: null, last_rotated: null, state: "active", fingerprint: "SHA256:old", level: "production", status: "overdue" };
  const CRED_B = { machine: "box-f", id: "pw", kind: "password", purpose: null, vault_ref: "horos/pw", login_user: null, expires: "2027-01-01", last_rotated: null, state: "rotating", fingerprint: null, level: "production", status: "expiring" };
  const PLAN = { plan_id: "p".repeat(32), machine: "box-a", machines: ["box-a"], cred: "login-key", kind: "ssh-key", level: "production", actor: { kind: "operator" }, online: false, verified: false, findings: [], bindable: true, old_fp: "SHA256:old", steps: ["step one", "step two"], rollback: "restore snapshot", gates: { allowed: true, reason: null, confirm: "typed_id" }, revision: "r", created_at: 1, expires_at: 601 };
  const frozenEnt = Object.assign({}, entity, { id: "box-f", machine: "box-f", lock: "frozen", buttons: [] });
  // a rotation that ran and was rolled back: the apply route's 409 body, with what it says the vault item then holds
  const VAULT_NOTE = "the vault item holds a key that no machine accepts";
  const ROLLED_BACK = { detail: "rolled_back:conflict", outcome: "rolled_back", state: "active", plan_id: PLAN.plan_id, machine: "box-a", cred: "login-key", machines: ["box-a"],
    old_fp: "SHA256:old", new_fp: "SHA256:new", failed_step: 4, error: "conflict", vault_note: VAULT_NOTE };
  const MIDWAY = Object.assign({}, ROLLED_BACK, { detail: "rolled_back:destination_changed", error: "destination_changed" });
  const many = Array.from({ length: 32 }, (_, i) => Object.assign({}, entity, { id: "box-" + i, machine: "box-" + i, type: "dev", lock: "none" }));
  // R2-04 T1: the team routes' in-memory list, and the machines of the teams and notes modes
  const TEAM_REFUSAL = "a team needs at least one hardware board", TEAMS_BROKEN = "teams.yaml: 'teams' must be a list", PATCH_REFUSAL = "'box-a' is frozen; notes change refused";
  const teamsDb = mode === "teams" ? [{ name: "ops", hardware_boards: ["b", "gone"], kanban_boards: ["ops-board"], profiles: ["ops-agent"] }] : [];
  const teamEnts = [entity, Object.assign({}, entity, { id: "box-l", machine: "box-l", board: "lab" })];
  const noteEnts = [Object.assign({}, entity, { notes: "rack 3\nask before a reboot" }), Object.assign({}, entity, { id: "box-n", machine: "box-n" }),
    Object.assign({}, connected, { id: "box-c", machine: "box-c" })];
  // R2-03 C11: /entities carries the last agent sample as health.stats. box-a is up at 12/75/95 % (ok/warn/crit); box-s is not up,
  // with numbers on the level edges; box-e has a CPU number only; box-n has no sample.
  const health = (status, stats, age) => ({ status, at: NOW - age, latency_ms: null, error: null, history: [], stats, stats_at: stats ? NOW - age : null });
  const rowSample = { ts: NOW - 5, cpu: { total_pct: 12.34 }, mem: { used: 12 * 2 ** 30, total: 16 * 2 ** 30 },
    disks: [{ mount: "/", pct_used: 41.2, used: 40000000000, total: 100000000000 }, { mount: "/data", pct_used: 95, used: 1610612736, total: 1695381828 }] };
  const edgeSample = { ts: NOW - 240, cpu: { total_pct: 69.96 }, mem: { used: 8994, total: 10000 }, disks: [{ mount: "/", pct_used: 90, used: 900, total: 1000 }] };
  const meterEnts = [Object.assign({}, connected, { health: health("up", rowSample, 5) }),
    Object.assign({}, connected, { id: "box-s", machine: "box-s", health: health("degraded", edgeSample, 240) }),
    Object.assign({}, connected, { id: "box-e", machine: "box-e", health: health("up", { ts: NOW - 5, cpu: { total_pct: 69.94 }, mem: { used: 5, total: 0 }, disks: [] }, 5) }),
    Object.assign({}, entity, { id: "box-n", machine: "box-n", health: health("up", null, 5) })];
  const panelEnt = Object.assign({}, connected, { health: health(mode === "panel-stale" ? "degraded" : "up", statsSample, 600) });
  // the machines /entities lists in this mode (the parity modes keep their own, below)
  const ents = mode === "empty" ? [] : mode === "teams" ? teamEnts : mode.indexOf("notes") === 0 ? noteEnts : mode === "many" ? many : mode === "meters" ? meterEnts
    : mode.indexOf("panel") === 0 ? [panelEnt] : mode === "decom" || mode === "retire-connected" || mode === "policy" ? [connected] : mode === "policy-dev" ? [connectedDev]
      : mode.indexOf("creds") === 0 ? [entity, frozenEnt] : mode === "restricted" ? [restricted] : [entity];
  const json = (status, o) => ({ ok: status < 400, status, json: async () => o });
  // R2-04 P1: the parity modes' in-memory backend: the gateway's ssh hosts, Hermes' profiles, machines and credentials. A
  // refusal is the route's own text. `down` makes every write throw, as a network failure does.
  const parity = mode.indexOf("parity") === 0;
  const REFUSED = { alias: "'gone-host' is not a Host in the ssh config", dup: "credential 'login-key' already exists on 'box-a'", days: "rotation.warn_days must be below interval_days",
    ref: "vault ref must be a non-empty reference name", profile: "unknown hermes profile 'nope'", unbound: "profile 'default' is not bound to 'box-a'",
    unseen: "Profile 'outsider' cannot see 'box-a' in this inventory. Inventories are per profile since 2.5.0. To share the root inventory, add 'outsider' to plugins.entries.horos.settings.shared_with in the root config.yaml." };
  let down = false;
  const hostsDb = ["box-a", "box-b", "gone-host"];   // gone-host is still listed, but no longer a Host when a route checks it
  const profilesDb = [{ profile: "default", backend: "horos", machine: "box-a", bound: true }, { profile: "coder", backend: null, machine: null, bound: false },
    { profile: "reviewer", backend: "horos", machine: "box-n", bound: true }, { profile: "sandbox", backend: "docker", machine: null, bound: false }];
  const aliasOf = { "box-a": "box-a", "box-n": "box-b" };   // contact never hides the button, not the stored alias
  // 2.5.0: where a machine's ssh alias leads, as GET agent/status answers it: the address ssh resolves and the digest of that
  // lookup, which the lifecycle routes demand back (stale). `moved` is an ssh config edited since: another address and digest.
  const ADDRESS = { "box-a": "operator@192.0.2.1:2201", "box-b": "operator@192.0.2.2:22" }, statusReads = [];
  let moved = false;
  const targetOf = (alias) => {
    const address = moved ? "other@192.0.2.9:22" : ADDRESS[alias];
    return { ssh_alias: alias, address, destination: crypto.createHash("sha256").update(alias + "\0" + address).digest("hex") };
  };
  const idOf = (url) => decodeURIComponent(url.split("/machines/")[1].split("/")[0]);
  const leads = (url) => targetOf(parity ? aliasOf[idOf(url)] : "box-a");
  const stale = (url, body) => (JSON.parse(body).destination === leads(url).destination ? null : json(409, { detail: "destination_changed" }));
  const parityEnts = [Object.assign({}, entity, { vault: ["login-key", "deploy-token"] }), Object.assign({}, entity, { id: "box-n", machine: "box-n", contact: "never", vault: [] }),
    Object.assign({}, frozenEnt, { vault: ["pw-ref"] })];
  const credsDb = [Object.assign({}, CRED_A, { vault_ref: "login-key" }), Object.assign({}, CRED_B)];
  function parityRoute(url, method, body) {
    if (down && method !== "GET") throw new Error("down");
    const p = url.replace("/api/plugins/horos", "").split("?")[0].split("/").filter(Boolean).map(decodeURIComponent), no = (detail) => json(409, { detail });
    const row = (e) => Object.assign({}, e, { buttons: aliasOf[e.id] && e.contact !== "never" && e.lock !== "frozen" ? [{ kind: "ssh", alias: aliasOf[e.id], enabled: true }] : [],
      ssh_alias: aliasOf[e.id] || null, bound_agents: profilesDb.filter((x) => x.bound && x.machine === e.machine).map((x) => x.profile) });
    if (p[0] === "entities") return json(200, { entities: parityEnts.map(row), gated: true });
    if (p[0] === "ssh-hosts") return mode === "parity-nolists" ? json(404, { detail: "Not Found" }) : json(200, { hosts: mode === "parity-empty" ? [] : hostsDb.slice() });
    if (p[0] === "bindings") return mode === "parity-nolists" ? json(404, { detail: "Not Found" }) : json(200, { bindings: mode === "parity-empty" ? [] : profilesDb.map((x) => Object.assign({}, x)) });
    if (p[0] === "credentials") return json(200, { credentials: credsDb.map((c) => Object.assign({}, c)), counts: { overdue: 1, expiring: 1, expired: 0, due: 0 } });
    if (p[0] !== "machines") return null;   // the routes this backend does not own are the shared ones below
    if (p.length === 1) {
      if (body.ssh_alias === "gone-host") return no(REFUSED.alias);
      parityEnts.push(Object.assign({}, entity, { id: body.machine, machine: body.machine, board: body.board, type: body.type || "production", contact: body.contact, vault: body.vault }));
      if (body.ssh_alias) aliasOf[body.machine] = body.ssh_alias;
      return json(200, {});
    }
    const e = parityEnts.filter((x) => x.id === p[1])[0];
    if (p.length === 2 && method === "PATCH") {
      if (body.ssh_alias === "gone-host") return no(REFUSED.alias);
      Object.keys(body).forEach((k) => { if (k !== "ssh_alias") e[k] = body[k]; else if (body[k]) aliasOf[e.id] = body[k]; else delete aliasOf[e.id]; });
      return json(200, {});
    }
    if (p[2] === "bindings") {
      if (p[3] === "outsider") return no(REFUSED.unseen);   // a profile whose own inventory does not hold this machine
      const prof = profilesDb.filter((x) => x.profile === p[3])[0];
      if (!prof) return no("unknown hermes profile '" + p[3] + "'");
      if (method === "DELETE" && !(prof.bound && prof.machine === e.machine)) return no("profile '" + p[3] + "' is not bound to '" + e.machine + "'");
      Object.assign(prof, method === "DELETE" ? { backend: null, machine: null, bound: false } : { backend: "horos", machine: e.machine, bound: true });
      return json(200, Object.assign({}, prof));
    }
    if (p[2] !== "credentials" || p.length > 4 || (method !== "POST" && method !== "PUT")) return null;
    const mine = (id) => credsDb.filter((c) => c.machine === e.machine && c.id === id)[0];
    if (method === "PUT") {   // the fields it carries replace the row's
      if (body.vault_ref === "") return no(REFUSED.ref);
      return json(200, { credential: Object.assign(mine(p[3]), body) });
    }
    if (p[3] === "adopt") {
      if (e.vault.indexOf(body.name) < 0) return no("'" + body.name + "' is not one of '" + e.machine + "''s vault refs");
      body = { id: body.id || body.name, kind: body.kind, vault_ref: body.name };
    }
    if (mine(body.id)) return no("credential '" + body.id + "' already exists on '" + e.machine + "'");
    if (body.warn_days >= body.interval_days) return no(REFUSED.days);
    credsDb.push(Object.assign({ machine: e.machine, purpose: null, login_user: null, expires: null, last_rotated: null, state: "active", fingerprint: null, level: e.type, status: "unscheduled" }, body));
    return json(200, { credential: {}, warnings: [] });
  }
  const win = {
    document: Object.assign(doc, { createElement: mkEl, createElementNS: (_ns, tag) => mkEl(tag) }),
    TextDecoder, JSON, Promise, encodeURIComponent, setTimeout, String, Object, Error, RegExp, Date: Clock,
    history: { replaceState: (_s, _t, url) => { replaced.push(url); } },
    location: { protocol: "http:", host: "webapp.example.invalid:9119", pathname: "/", search: step === "popin" ? "?x=1&horos_console=box-a" : "", hash: step.indexOf("console") === 0 ? "#/horos/console?machine=" + (mode === "unknown-machine" ? "nope" : "box-a") : "" },
    open: (url, target, features) => { opened.push({ url, target, features }); return null; },
    fetch: async (url, opts) => {
      opts = opts || {};
      inflight += 1;
      try {
        calls.push({ url, method: opts.method || "GET", credentials: opts.credentials, headers: opts.headers || null, body: opts.body });
        if (url.indexOf("/api/webapp/socket-ticket") === 0) {
          const probe = url.indexOf("&plugin=") < 0;
          if (probe) {
            if (mode === "no-plugin-tickets") return json(404, { detail: "Not Found" });
            if (mode === "old-gateway") return json(400, { detail: "Unknown socket" });
            if (mode === "signed-out") return json(401, { detail: "Unauthorized" });
            if (mode === "probe-network") throw new Error("down");
            return json(400, { detail: "Invalid plugin id" });
          }
          if (mode === "ticket-500") return json(500, {});
          return json(200, { ticket: "TICKET1" });
        }
        // R2-04 P1: the parity backend first; every other mode has the two lists the forms pick from
        if (parity) { const r = parityRoute(url, opts.method || "GET", opts.body ? JSON.parse(opts.body) : null); if (r) return r; }
        if (url.endsWith("/ssh-hosts")) return json(200, { hosts: ["box-a", "box-b"] });
        if (url.endsWith("/bindings")) return json(200, { bindings: [{ profile: "default", backend: null, machine: null, bound: false }] });
        if (url.endsWith("/teams")) return mode === "teams-broken" ? json(409, { detail: TEAMS_BROKEN }) : json(200, { teams: teamsDb.map((t) => Object.assign({}, t)) });
        if (url.indexOf("/teams/") >= 0) {
          const name = decodeURIComponent(url.slice(url.lastIndexOf("/") + 1)), at = teamsDb.findIndex((t) => t.name === name);
          if (opts.method === "DELETE") { if (at >= 0) teamsDb.splice(at, 1); return at < 0 ? json(409, { detail: "unknown team" }) : json(200, { removed: name }); }
          const team = Object.assign({ name }, JSON.parse(opts.body));
          if (!team.hardware_boards.length) return json(409, { detail: TEAM_REFUSAL });
          if (at < 0) teamsDb.push(team); else teamsDb[at] = team;
          return json(200, { team, created: at < 0 });
        }
        if (url.endsWith("/entities")) return mode === "no-backend" ? json(404, { detail: "Not Found" }) : json(200, { entities: ents, gated: true });
        if (url.endsWith("/agent/status")) {   // the record's contact and helper, and where its alias leads now
          if (mode === "target-unresolved") return json(409, { detail: "destination_unresolved" });
          const e = (parity ? parityEnts : ents).filter((x) => x.id === idOf(url))[0];
          const body = Object.assign({ machine: e.machine, contact: e.contact, pinned_sha256: null,
            agent: { state: mode === "retire-helper" ? "failed" : e.contact === "connected" ? "installed" : "none" } }, leads(url));
          statusReads.push(body);
          if (mode === "target-changed") moved = true;
          return json(200, body);
        }
        if (url.endsWith("/agent/policy")) return opts.method === "PUT" ? json(200, { saved: true, pushed: true })
          : json(200, mode === "policy-dev" ? policyGet : Object.assign({ note: LEVEL_NOTE }, policyGet));
        if (url.endsWith("/agent/stats")) return json(200, statsFor(mode));
        if (url.indexOf("/agent/log") >= 0) return json(200, { lines: [{ ts: 1, method: "exec.run" }, { ts: 2, method: "fs.read" }] });
        if (url.endsWith("/agent/jobs")) return json(200, { running: ["make all"], terminals: ["build"], hidden: [] });
        if (url.endsWith("/agent/upgrade")) return stale(url, opts.body) || json(200, { ok: true, version: "0.1.1" });
        if (url.endsWith("/agent/install")) return stale(url, opts.body) || (mode === "agent-fail" ? json(500, { detail: "needs_a_login_shell" }) : json(200, { ok: true, unit: "user" }));
        if (url.endsWith("/agent/uninstall")) return stale(url, opts.body) || json(200, { ok: true, removed: [], binary_removed: true, refs_left: 0 });
        if (url.endsWith("/vault/status")) return json(200, { vault: "ready" });
        if (url.indexOf("/machines/") >= 0 && (url.endsWith("/credentials") || url.endsWith("/credentials/"))) return json(200, { credentials: url.indexOf("box-a") >= 0 ? [CRED_A] : [CRED_B] });
        if (url.endsWith("/credentials")) return json(200, mode === "empty" ? { credentials: [], counts: { overdue: 0, expiring: 0, expired: 0, due: 0 } } : { credentials: [CRED_A, CRED_B], counts: { overdue: 1, expiring: 1, expired: 0, due: 0 } });
        if (url.endsWith("/plan")) return json(200, PLAN);
        if (url.endsWith("/apply")) return mode === "creds-rolled-back" ? json(409, ROLLED_BACK) : mode === "creds-midway" ? json(409, MIDWAY) : mode === "creds-changed" ? json(409, { detail: "destination_changed" }) : json(501, { detail: "not_implemented" });
        if (opts.method === "PATCH") {   // the notes modes write notes back to the machine, so the next list read carries them
          if (mode === "notes-refuse") return json(409, { detail: PATCH_REFUSAL });
          const b = JSON.parse(opts.body), ent = mode === "notes" && noteEnts.filter((e) => url.endsWith("/machines/" + e.id))[0];
          if (ent && "notes" in b) ent.notes = b.notes;
          if (ent && "agent_ssh" in b) ent.agent_ssh = b.agent_ssh;
          return json(200, { ok: true });
        }
        if (url.endsWith("/retire")) return (mode === "retire-helper" && stale(url, opts.body)) || json(200, { ok: true });   // a retire that uninstalls checks too
        if (url.endsWith("/nonce")) {
          nonceN += 1;
          if ((mode === "limit" && nonceN > 2) || mode === "limit1") return json(429, { detail: "too_many_sessions" });
          return json(200, { nonce: "NONCE" + nonceN, session_id: "aaaa000" + nonceN + "-0000-0000-0000-000000000000" });
        }
        return json(404, {});
      } finally { inflight -= 1; }
    },
    WebSocket: class { constructor(url, protocols) { this.url = url; this.protocols = protocols; this.closed = false; sockets.push(this); } send() {} close() { this.closed = true; } },
  };
  win.window = win;
  win.navigator = {};
  const jsx = (t, props) => ({ t, props });
  const stubs = {
    ROUTES_AREA: "routes", SIDEBAR_NAV_AREA: "sidebar.nav", PALETTE_AREA: "palette",
    host: { navigate: (p) => { navs.push(p); } },
    useEffect: (f) => effects.push(f), useRef: () => ({ current: mount }), jsx,
  };
  const navs = [], disposed = [], events = [];
  let src = fs.readFileSync(file, "utf8");
  src = src.replace(/^import \{([^}]*)\} from '[^']+'\s*$/gm, (_m, names) => `const {${names}} = __stubs;`);
  src = src.replace("export default", "__out.plugin =");
  const __out = {};
  vm.runInNewContext(src, Object.assign({ __stubs: stubs, __out }, win), { filename: file });
  const plugin = __out.plugin;
  const regs = [];
  // ctx stub: same semantics as the real SDK — scoped timers return disposers, onEvent returns a disposer,
  // onDispose runs cleanup on unload.
  const ctxStub = {
    registerMany: (cs) => regs.push(...cs), register: (c) => regs.push(c),
    setTimeout: (fn, ms) => { const t = { ms, cancelled: false, fired: false, fn }; const id = setTimeout(() => { t.fired = true; fn(); }, ms); timers.push(t); if (id.unref) id.unref(); return () => { t.cancelled = true; clearTimeout(id); }; },
    setInterval: (fn, ms) => { const id = setInterval(fn, ms); if (id.unref) id.unref(); return () => clearInterval(id); },
    onDispose: (fn) => { disposed.push(fn); },
    onEvent: (type, listener) => { events.push({ type, listener }); return () => {}; },
    storage: { get: (k, d) => (k in store ? store[k] : d), set: (k, v) => { store[k] = v; }, remove: (k) => { delete store[k]; } },
  };
  plugin.register(ctxStub);
  const isConsole = step.indexOf("console") === 0;
  const pageR = regs.find((r) => r.id === (isConsole ? "console" : "page")).render();
  pageR.t(pageR.props);
  effects.forEach((f) => f());
  await settle();
  const snap = () => {
    const b = find(mount, "horos-console-ssh");
    return { button_disabled: b ? b.disabled : null, button_title: b ? b.title : null,
             unsupported: (find(mount, "horos-unsupported") || { textContent: null }).textContent,
             empty: (find(mount, "horos-empty") || { textContent: null }).textContent,
             headers: findAll(find(mount, "horos-table") || mount, "th").map((t) => t.textContent),
             th_styled: findAll(mount, "th").every((t) => /padding/.test(t.attrs.style || "")),
             td_styled: findAll(mount, "td").every((t) => /padding/.test(t.attrs.style || "")),
             button_style: b ? (b.attrs.style || "") : null, button_tag: b ? b.tag : null,
             error: (find(mount, "horos-error") || { textContent: null }).textContent, text: mount.textContent };
  };
  const onLoad = snap();
  // C11: each row's Resources cell as loaded. The fake DOM has no layout: a meter is its attributes, its label and its fill's style.
  const resAt = onLoad.headers.indexOf("Resources");
  const rows = findAll(mount, "tr").filter((r) => r.attrs["data-entity"]).map((r) => {
    const cell = r.children[resAt];
    return { id: r.attrs["data-entity"], cell: cell ? cell.textContent : null,
             meters: findAllId(cell || {}, "horos-meter").map((m) => Object.assign({ label: m.children[0].textContent, fill: m.children[1].children[0].attrs.style }, m.attrs)) };
  });
  const callsOnLoad = calls.map((c) => c.method + " " + c.url);
  const agentSteps = ["agent", "agent-cancel", "decom", "retire-connected", "retire"];
  const paritySteps = ["alias", "alias-open", "alias-install", "alias-install-refused", "alias-install-cancel", "cred-forms", "bound", "bound-open"];
  const policySteps = ["policy", "policy-save", "policy-cancel"];
  if (agentSteps.indexOf(step) < 0 && policySteps.indexOf(step) < 0 && step !== "load" && step !== "agent-ssh" && step !== "inline" && step !== "multi" && step !== "reconnect" && step !== "dispose" && step !== "refused-socket" && step !== "dock" && step !== "refresh" && step !== "popin" && step.indexOf("teams") !== 0 && step.indexOf("notes") !== 0 && paritySteps.indexOf(step) < 0 && !isConsole) {
    const b = find(mount, "horos-console-ssh");
    if (b && !b.disabled) {
      click(b); await settle();
      click(find(mount, step === "cancel" ? "horos-confirm-cancel" : "horos-confirm-ok")); await settle();
    }
  }
  let inline = null;
  if (step === "inline") {
    const rowOf = (id) => findAll(mount, "tr").filter((r) => r.attrs["data-entity"] === id)[0] || null;
    const chevs = () => findAll(mount, "button").filter((b) => b.attrs["data-testid"] === "horos-expand");
    const chev = (id) => chevs().filter((b) => b.attrs["data-entity"] === id)[0] || null;
    const expanded = (id) => { const c = chev(id); return c ? c.attrs["aria-expanded"] : null; };
    const inlineRows = () => findAll(mount, "tr").filter((r) => r.attrs["data-testid"] === "horos-inline");
    const next = (id) => { const r = rowOf(id); return r ? r.parentNode.children[r.parentNode.children.indexOf(r) + 1] : null; };
    const tap = async (c) => { if (c) click(c); await settle(); };
    const last = "box-31", seen = calls.length;
    const aria = [expanded(last)];
    await tap(chev(last));
    aria.push(expanded(last));
    const ir = inlineRows()[0] || null;
    const open = {
      adjacent: !!ir && next(last) === ir, colspan: ir ? ir.children[0].attrs.colspan : null, columns: findAll(find(mount, "horos-table") || mount, "th").length,
      scrolled: !!ir && scrolls.some((s) => s.el === ir && s.opts && s.opts.block === "nearest"),
      focus_inside: !!ir && !!doc.activeElement && ir.children[0].contains(doc.activeElement), has_detail: !!ir && !!find(ir, "horos-detail"),
    };
    await tap(chev(last));
    aria.push(expanded(last));
    const collapsed_rows = inlineRows().length;
    await tap(chev(last));
    await tap(find(mount, "horos-edit"));
    const ir2 = inlineRows()[0] || null, form = ir2 && find(ir2, "horos-form"), first = form && find(form, "horos-f-type");
    const edit = { same_row: !!form && ir2 === ir, adjacent: !!ir2 && next(last) === ir2, first_field_focused: !!first && doc.activeElement === first,
                   type_options: first ? first.children.map((o) => o.attrs.value) : [], type_value: first ? first.value : null,
                   board_value: form && find(form, "horos-f-board") ? find(form, "horos-f-board").value : null };
    press("Escape"); await settle();
    const esc = { rows: inlineRows().length, expanded: expanded(last), focus_on_chevron: !!chev(last) && doc.activeElement === chev(last),
                  chevron_scrolled: !!chev(last) && scrolls.some((s) => s.el === chev(last)) };
    await tap(chev("box-0")); await tap(chev(last));
    const one = { open: chevs().filter((b) => b.attrs["aria-expanded"] === "true").map((b) => b.attrs["data-entity"]),
                  rows: inlineRows().length, adjacent: !!inlineRows()[0] && next(last) === inlineRows()[0] };
    inline = { aria, open, collapsed_rows, edit, esc, one, fetches: calls.slice(seen).map((c) => c.method + " " + c.url) };
  }
  let agent = null;
  if (agentSteps.indexOf(step) >= 0) {
    const seen = calls.length;
    const rowOf = (id) => findAll(mount, "tr").filter((r) => r.attrs["data-entity"] === id)[0] || null;
    const chev = (id) => findAllId(mount, "horos-expand").filter((b) => b.attrs["data-entity"] === id)[0] || null;
    const tap = async (c) => { if (c) click(c); await settle(); };
    // msg_in_view: the message line was scrolled into view (the fake DOM has no layout: 'in view' is that recorded call)
    const shot = (extra) => {
      const m = find(mount, "horos-msg");
      return Object.assign({ calls: calls.slice(seen).map((c) => c.method + " " + c.url), bodies: calls.slice(seen).map((c) => c.body), msg: m ? m.textContent : null,
        msg_in_view: !!m && scrolls.some((s) => s.el === m.parentNode && s.opts && s.opts.block === "nearest") }, extra || {});
    };
    await tap(chev("box-a"));
    if (step === "retire-connected" || step === "retire") {
      await tap(find(mount, "horos-retire"));
      const box = find(mount, "horos-retire-confirm");
      await tap(find(mount, "horos-retire-ok")); await settle();
      agent = shot({ confirm_text: box ? box.textContent : null });
    } else {
      await tap(find(mount, "horos-edit"));
      const form = find(mount, "horos-form"), sel = find(mount, "horos-f-contact");
      const options = sel ? sel.children.map((o) => o.attrs.value) : null;
      sel.value = step === "decom" ? "watched" : "connected";
      (form.listeners.submit || []).forEach((f) => f({ preventDefault() {} }));
      await settle();
      if (step === "decom") {
        const box = find(mount, "horos-decom"), placed = nextTo(box, "horos-f-save");
        await tap(find(mount, "horos-decom-ok")); await settle();
        agent = shot({ options, placed, confirm_text: box ? box.textContent : null });
      } else {
        const box = find(mount, "horos-agent-install"), placed = nextTo(box, "horos-f-save");
        await tap(find(mount, step === "agent-cancel" ? "horos-agent-install-cancel" : "horos-agent-install-ok")); await settle();
        agent = shot({ options, placed, confirm_text: box ? box.textContent : null, dialog_left: !!find(mount, "horos-agent-install") });
        if (mode === "target-changed") {   // started again by the operator: a new read, and the confirm shows where the alias leads now
          (form.listeners.submit || []).forEach((f) => f({ preventDefault() {} }));
          await settle();
          const again = find(mount, "horos-agent-install");
          await tap(find(mount, "horos-agent-install-ok")); await settle();
          agent.again = shot({ confirm_text: again ? again.textContent : null });
        }
      }
    }
  }
  // C11: the Agent panel's stats as drawn: a chart is its svg's attributes and path data, a bar its row's cells and fill.
  const chartOf = (kind) => {
    const sv = find(mount, "horos-chart-" + kind), paths = sv ? findAll(sv, "path") : [];
    const part = (p) => (paths.filter((x) => x.attrs["data-part"] === p)[0] || { attrs: {} }).attrs.d || null;
    return sv && { tag: sv.tag, points: sv.attrs["data-points"], level: sv.attrs["data-level"], role: sv.attrs.role, label: sv.attrs["aria-label"],
                   style: sv.attrs.style, paths: paths.length, line: part("line"), area: part("area"), dots: part("dots") };
  };
  const barRow = (d) => ({ pct: d.attrs["data-pct"], level: d.attrs["data-level"], text: d.children.map((c) => c.textContent), fill: d.children[1].children[0].attrs.style });
  const drawn = () => ({ charts: { cpu: chartOf("cpu"), mem: chartOf("mem") },
    values: { cpu: (find(mount, "horos-agent-cpu") || {}).textContent, mem: (find(mount, "horos-agent-mem") || {}).textContent },
    collecting: findAllId(mount, "horos-chart-collecting").length, stale: (find(mount, "horos-agent-stats") || { attrs: {} }).attrs["data-stale"] || null,
    stats_text: (find(mount, "horos-agent-stats") || {}).textContent, disk_rows: findAllId(mount, "horos-agent-disk").map(barRow), gpu_rows: findAllId(mount, "horos-agent-gpu").map(barRow) });
  let panel = null;
  if (step === "panel-poll") {
    const gets = () => calls.filter((c) => c.url.endsWith("/agent/stats")).length, armed = () => timers.filter((t) => t.ms === 15000 && !t.cancelled && !t.fired);
    click(findAllId(mount, "horos-expand")[0]); await settle();
    const box = find(mount, "horos-agent"), before = { gets: gets(), armed: armed().length, points: drawn().charts.mem.points };
    const tick = armed()[0];
    tick.fired = true; tick.fn(); await settle();   // the 15 s tick, fired by hand: nothing here waits for time
    panel = { before, after: { gets: gets(), armed: armed().length, points: drawn().charts.mem.points, same_box: find(mount, "horos-agent") === box,
                               charts: findAllId(mount, "horos-chart-mem").length } };
  }
  if (step === "panel" || step === "panel-close") {
    const seen = calls.length;
    const chev = (id) => findAllId(mount, "horos-expand").filter((b) => b.attrs["data-entity"] === id)[0] || null;
    const txt = (id) => (find(mount, id) || { textContent: null }).textContent;
    click(chev("box-a")); await settle();
    const box = find(mount, "horos-agent");
    const section = !!box;
    const disks = findAllId(mount, "horos-agent-disk").map((d) => d.attrs["data-pct"]);
    const stats = drawn();
    click(find(mount, "horos-agent-logtail")); await settle();
    const logText = txt("horos-agent-logout");
    if (step === "panel") {
      click(find(mount, "horos-agent-upgrade")); await settle();
      const upDialog = !!find(mount, "horos-agent-upgrade-confirm"), upPlaced = nextTo(find(mount, "horos-agent-upgrade-confirm"), "horos-agent-upgrade");
      const upJobs = txt("horos-agent-upgrade-jobs"), upText = txt("horos-agent-upgrade-confirm");
      click(find(mount, "horos-agent-upgrade-ok")); await settle();
      click(find(mount, "horos-agent-uninstall")); await settle();
      const decomDialog = !!find(mount, "horos-decom"), decomPlaced = nextTo(find(mount, "horos-decom"), "horos-agent-uninstall"), decomText = txt("horos-decom");
      click(find(mount, "horos-decom-ok")); await settle();
      panel = Object.assign({ section, disks, log: logText, upDialog, upJobs, upText, upPlaced, decomDialog, decomText, decomPlaced, text: box ? box.textContent : null,
                calls: calls.slice(seen).map((c) => c.method + " " + c.url),
                bodies: calls.slice(seen).map((c) => c.body) }, stats);
    } else {
      const armed = timers.filter((t) => t.ms === 15000).map((t) => t.cancelled);
      click(find(mount, "horos-detail-close")); await settle();
      panel = { section, disks, log: logText, armed, after_close: timers.filter((t) => t.ms === 15000).map((t) => t.cancelled),
                gone: !find(mount, "horos-agent") };
    }
  }
  let policy = null;
  if (policySteps.indexOf(step) >= 0) {
    const seen = calls.length;
    const chev = (id) => findAllId(mount, "horos-expand").filter((b) => b.attrs["data-entity"] === id)[0] || null;
    click(chev("box-a")); await settle();
    const section = !!find(mount, "horos-policy");
    const differs = (find(mount, "horos-pol-differs") || { textContent: null }).textContent;
    const puts = () => calls.slice(seen).filter((c) => c.method === "PUT");
    if (step === "policy") {
      click(find(mount, "horos-pol-reset")); await settle();
      policy = { section, differs, note: (find(mount, "horos-pol-note") || { textContent: null }).textContent, note_sent: LEVEL_NOTE,
                 calls: calls.slice(seen).map((c) => c.method + " " + c.url), bodies: calls.slice(seen).map((c) => c.body) };
    } else if (step === "policy-save") {
      const exec = findAllId(mount, "horos-pol-group-exec")[0];
      if (exec) exec.checked = false;
      click(find(mount, "horos-pol-save")); await settle();
      const dialog = !!find(mount, "horos-pol-confirm"), placed = nextTo(find(mount, "horos-pol-confirm"), "horos-pol-save");
      click(find(mount, "horos-pol-save-ok")); await settle();
      policy = { section, differs, dialog, placed, calls: calls.slice(seen).map((c) => c.method + " " + c.url), bodies: calls.slice(seen).map((c) => c.body) };
    } else {
      click(find(mount, "horos-pol-save")); await settle();
      click(find(mount, "horos-pol-save-cancel")); await settle();
      policy = { section, differs, dialog_left: !!find(mount, "horos-pol-confirm"), puts: puts().length };
    }
  }
  let multi = null;
  if (step === "multi") {
    const openOne = async () => {
      click(find(mount, "horos-console-ssh")); await settle();
      const dialog = !!find(mount, "horos-confirm");
      click(find(mount, "horos-confirm-ok")); await settle();
      return dialog;
    };
    const shot = () => {
      const b = find(mount, "horos-console-ssh"), panes = findAllId(mount, "horos-term");
      return { panes: panes.length, sessions: panes.map((p) => p.attrs["data-session"]), texts: panes.map((p) => p.textContent),
               tabs: findAllId(mount, "horos-tab").length, sockets: sockets.length, closed: sockets.map((x) => x.closed),
               nonces: calls.filter((c) => c.url.endsWith("/nonce")).length, mints: calls.filter((c) => c.url.indexOf("&plugin=") >= 0).length,
               dialog_left: !!find(mount, "horos-confirm"), button_disabled: b ? b.disabled : null, button_title: b ? b.title : null,
               msg: (find(mount, "horos-msg") || { textContent: null }).textContent };
    };
    const dialogs = [await openOne(), await openOne()];
    const after_two = shot();
    let after_third = null;
    if (mode === "limit") { dialogs.push(await openOne()); after_third = shot(); }
    click(findAllId(mount, "horos-term-close")[0]); await settle();
    multi = { dialogs, after_two, after_third, after_close: shot() };
  }
  let life = null;
  if (step === "reconnect" || step === "dispose" || step === "refused-socket" || step === "paste") {
    const openOne = async () => { click(find(mount, "horos-console-ssh")); await settle(); click(find(mount, "horos-confirm-ok")); await settle(); };
    await openOne(); await openOne();
    if (step === "refused-socket") {   // the server refuses the nonce: its alias leads elsewhere than when it was confirmed
      sockets[0].onclose({ code: 4403, reason: "destination_changed" });
      life = { status: findAllId(mount, "horos-status")[0].textContent, retries: timers.filter((t) => t.ms === 2000).length, dials: sockets.length };
    } else if (step === "paste") {
      life = require("./paste_steps.js")(findAllId(mount, "horos-out")[0], sockets[0], win.navigator);
    } else if (step === "reconnect") {
      sockets[0].onclose({ code: 1006 });
      const retry = timers.filter((t) => t.ms === 2000).map((t) => ({ ms: t.ms, cancelled: t.cancelled }));
      click(findAllId(mount, "horos-term-close")[0]); await settle();
      life = { retry, after_close: timers.filter((t) => t.ms === 2000).map((t) => t.cancelled), closed: sockets.map((x) => x.closed), dials: sockets.length };
    } else {
      disposed.forEach((fn) => fn());
      life = { closed: sockets.map((x) => x.closed), panes_open: findAllId(mount, "horos-term").length };
    }
  }
  let dock = null;
  if (step === "dock") {
    const dockEl = find(mount, "horos-dock"), grip = find(mount, "horos-dock-grip");
    const hidden = (e) => /display:none/.test(e.attrs.style || "");
    const widthOf = () => Number(/width:(\d+)px/.exec(dockEl.attrs.style)[1]);
    const row = findAll(mount, "tr").filter((r) => r.attrs["data-entity"] === "box-a")[0];
    const before = { present: !!dockEl, hidden: hidden(dockEl), grip_hidden: hidden(grip), panes: findAllId(mount, "horos-term").length };
    click(find(mount, "horos-console-ssh")); await settle();
    const box = find(mount, "horos-confirm");
    const confirm = { in_dock: dockEl.contains(box), in_row: row.contains(box), next_to_button: nextTo(box, "horos-console-ssh"), dock_hidden: hidden(dockEl),
                      scrolled: scrolls.some((s) => s.el === box && s.opts && s.opts.block === "nearest"),
                      sockets: sockets.length, nonces: calls.filter((c) => c.url.endsWith("/nonce")).length };
    click(find(mount, "horos-confirm-ok")); await settle();
    const pane1 = findAllId(mount, "horos-term")[0];
    const one = { pane_in_dock: dockEl.contains(pane1), hidden: hidden(dockEl), grip_hidden: hidden(grip), confirm_left: !!find(mount, "horos-confirm"),
                  popouts: findAllId(mount, "horos-term-popout").length };
    click(find(mount, "horos-console-ssh")); await settle(); click(find(mount, "horos-confirm-ok")); await settle();
    const tabs = findAllId(mount, "horos-tab"), shown = () => findAllId(mount, "horos-term").map((p) => !hidden(p));
    // the fake DOM has no layout, so the styles that make it are recorded: the dock, the consoles, their body, each pane and output
    const styles = () => ({ dock: dockEl.attrs.style, consoles: find(mount, "horos-consoles").attrs.style, body: findAllId(mount, "horos-term")[0].parentNode.attrs.style,
                            panes: findAllId(mount, "horos-term").map((p) => p.attrs.style), outs: findAllId(mount, "horos-out").map((o) => o.attrs.style) });
    const tabbed = { tabs: tabs.length, shown: shown(), all_in_dock: findAllId(mount, "horos-term").every((p) => dockEl.contains(p)) };
    click(tabs[0]); const after_tab = shown(), tab_styles = styles();
    click(find(mount, "horos-split"));
    const split = { shown: shown(), pressed: find(mount, "horos-split").attrs["aria-pressed"], styles: styles() };
    click(find(mount, "horos-split"));
    const unsplit = { shown: shown(), pressed: find(mount, "horos-split").attrs["aria-pressed"], styles: styles() };
    click(find(mount, "horos-split"));   // on again: the grip, Pop out and Close below still run in Split view
    const w0 = widthOf();
    grip.focus(); press("ArrowLeft");
    const keyed = { w0, w1: widthOf(), stored: store.dockWidth };
    grip.listeners.pointerdown.forEach((f) => f({ clientX: 1000, preventDefault() {} }));
    fire("pointermove", { clientX: 900 });
    const dragging = widthOf();
    fire("pointerup", {});
    const dragged = { w: dragging, stored: store.dockWidth, listeners_left: (doc.listeners.pointermove || []).length + (doc.listeners.pointerup || []).length };
    const sid0 = findAllId(mount, "horos-term")[0].attrs["data-session"];
    click(findAllId(mount, "horos-term-popout")[0]); await settle();
    const popped = { closed: sockets.map((x) => x.closed), panes: findAllId(mount, "horos-term").map((p) => p.attrs["data-session"]), sid0, opened: opened.slice(), hidden: hidden(dockEl) };
    click(findAllId(mount, "horos-term-close")[0]); await settle();
    dock = { before, confirm, one, tabbed, after_tab, tab_styles, split, unsplit, keyed, dragged, popped, last: { hidden: hidden(dockEl), grip_hidden: hidden(grip), closed: sockets.map((x) => x.closed) } };
  }
  let refresh = null;
  if (step === "refresh") {   // a list refresh while a Confirm waits must keep it next to its (re-rendered) button
    click(find(mount, "horos-console-ssh")); await settle();
    const first = find(mount, "horos-confirm");
    events.forEach((e) => e.listener()); await settle();
    const box = find(mount, "horos-confirm");
    const placed = nextTo(box, "horos-console-ssh"), boxes = findAllId(mount, "horos-confirm").length;
    click(find(mount, "horos-confirm-ok")); await settle();
    refresh = { same_box: box === first, placed, boxes, panes: findAllId(mount, "horos-term").length, sockets: sockets.length, left: !!find(mount, "horos-confirm") };
  }
  let consolePage = null;
  if (isConsole) {
    const nonces = () => calls.filter((c) => c.url.endsWith("/nonce")).length, mints = () => calls.filter((c) => c.url.indexOf("&plugin=") >= 0).length;
    const msg = () => (find(mount, "horos-console-msg") || { textContent: null }).textContent;
    const before = { confirm: !!find(mount, "horos-confirm"), sockets: sockets.length, nonces: nonces(), mints: mints(),
                     panes: findAllId(mount, "horos-term").length, msg: msg(), dock: !!find(mount, "horos-dock"), text: mount.textContent };
    consolePage = { before };
    if (find(mount, "horos-confirm")) {
      click(find(mount, step === "console-cancel" ? "horos-confirm-cancel" : "horos-confirm-ok")); await settle();
      const panes = findAllId(mount, "horos-term");
      consolePage.after = { sockets: sockets.length, nonces: nonces(), mints: mints(), panes: panes.length, msg: msg(), popout: findAllId(mount, "horos-term-popout").length,
                            tabs: findAllId(mount, "horos-tab").length, split: !!find(mount, "horos-split"), protocols: sockets.map((s) => s.protocols), nonce_body: (calls.filter((c) => c.url.endsWith("/nonce"))[0] || {}).body };
      if (panes.length) {
        click(find(mount, "horos-term-close")); await settle();
        consolePage.closed = { sockets: sockets.map((x) => x.closed), panes: findAllId(mount, "horos-term").length, msg: msg() };
        disposed.forEach((fn) => fn());
      }
    }
  }
  let creds = null;
  if (step === "creds") {
    const seen = calls.length;
    const chev = (id) => findAllId(mount, "horos-expand").filter((b) => b.attrs["data-entity"] === id)[0] || null;
    const tap = async (c) => { if (c) click(c); await settle(); };
    const txt = (id) => (find(mount, id) || { textContent: null }).textContent;
    await tap(chev("box-a"));
    const panel = !!find(mount, "horos-creds");
    const panelText = (find(mount, "horos-creds") || { textContent: null }).textContent;
    const overview = txt("horos-cred-overview");
    const chip = (id) => { const e = find(mount, id); return e && { text: e.textContent, style: e.attrs.style || null, row: (e.parentNode && e.parentNode.attrs && e.parentNode.attrs.style) || null }; };
    click(find(mount, "horos-cred-plan")); await settle();
    const planText = txt("horos-cred-plan-view");
    click(find(mount, "horos-cred-rotate")); await settle();
    const rotatePlaced = nextTo(find(mount, "horos-cred-rotate-confirm"), "horos-cred-rotate");
    const idIn = find(mount, "horos-cred-rotate-id");
    const rotate_id_field = !!idIn;
    if (idIn) idIn.value = "box-a";
    click(find(mount, "horos-cred-rotate-ok")); await settle();
    await tap(chev("box-f"));
    const fz = findAllId(mount, "horos-cred-rotate").filter((b) => b.title && /frozen/i.test(b.title));
    const stSel = find(mount, "horos-cred-filter-status");
    if (stSel) { stSel.value = "expiring"; (stSel.listeners.change || []).forEach((f) => f({})); await settle(); }
    creds = { panel, vault: txt("horos-vault"), plan: planText, msg: txt("horos-msg"), vault_note: VAULT_NOTE, state: ROLLED_BACK.state, panel_text: panelText, overview,
              chips: [chip("horos-cred-chip-overdue"), chip("horos-cred-chip-expiring")],
              rotate_id_field, rotatePlaced,
              interrupted: !!find(mount, "horos-interrupted"),
              filter_expiring: txt("horos-cred-overview"),
              frozen_rotate_disabled: fz.length > 0,
              calls: calls.slice(seen).map((c) => c.method + " " + c.url),
              bodies: calls.slice(seen).map((c) => c.body) };
  }
  // R2-04 T1: the Teams panel against the in-memory team routes above; every reading is taken after settle().
  let teams = null;
  if (step === "teams" || step === "teams-open") {
    const tap = async (e) => { if (e) click(e); await settle(); };
    const sent = (from) => calls.slice(from).filter((c) => c.method !== "GET").map((c) => ({ call: c.method + " " + c.url, body: c.body ? JSON.parse(c.body) : null }));
    const toggle = find(mount, "horos-teams-toggle");
    const bar = () => ({ panel: !!find(mount, "horos-teams"), label: toggle.textContent, expanded: toggle.attrs["aria-expanded"], box: find(mount, "horos-teams-box").attrs.style });
    const msg = () => { const m = find(mount, "horos-msg"); return m ? { kind: m.attrs["data-kind"], text: m.textContent } : null; };
    const names = () => findAll(find(mount, "horos-teams") || mkEl("div"), "tr").filter((r) => r.attrs["data-team"]).map((r) => r.attrs["data-team"]);
    const rowOf = (name) => findAll(find(mount, "horos-teams"), "tr").filter((r) => r.attrs["data-team"] === name)[0];
    const lists = (name) => rowOf(name).children.slice(1, 4).map((td) => findAll(td, "span").map((s) => s.textContent));
    const after = (name) => { const r = rowOf(name); return r.parentNode.children[r.parentNode.children.indexOf(r) + 1]; };
    const at = (n) => n.parentNode.children.indexOf(n);
    const form = () => find(mount, "horos-team-form");
    const ticks = () => findAllId(form(), "horos-team-f-board").map((c) => ({ board: c.attrs["data-board"], checked: !!c.checked, label: c.parentNode.textContent }));
    const tick = (board, on) => { findAllId(form(), "horos-team-f-board").filter((c) => c.attrs["data-board"] === board)[0].checked = on; };
    const set = (id, v) => { find(form(), id).value = v; };
    const submit = async () => { (form().listeners.submit || []).forEach((f) => f({ preventDefault() {} })); await settle(); };
    const focused = (e) => !!e && doc.activeElement === e;
    const padded = (cells) => cells.every((x) => /padding/.test(x.attrs.style || ""));
    const said = () => { const s = find(mount, "horos-team-refused"); return !s || /display:none/.test(s.attrs.style) ? null : s.textContent; };   // the refusal repeated in the open form
    const closed = bar();
    await tap(toggle);
    if (step === "teams-open") {
      const add = find(mount, "horos-team-add"), err = find(mount, "horos-teams-error");
      teams = { closed, bar: bar(), add: add && { disabled: add.disabled, title: add.title }, error: err && err.textContent, broken: TEAMS_BROKEN,
                empty: !!find(mount, "horos-teams-empty"), table: !!find(mount, "horos-team-table"), th: findAll(find(mount, "horos-teams"), "th").length };
      await tap(add);
      teams.form_after_click = !!form();
    } else {
      const box = find(mount, "horos-teams");
      const open = Object.assign(bar(), { headers: findAll(find(mount, "horos-team-table"), "th").map((h) => h.textContent), names: names(), lists: lists("ops"),
        styled: padded(findAll(box, "th").concat(findAll(box, "td"))), sent: sent(0).filter((c) => c.call.indexOf("/teams") >= 0),
        order: [at(toggle.parentNode), at(box.parentNode), at(find(mount, "horos-table").parentNode.parentNode)] });
      let from = calls.length;
      await tap(find(mount, "horos-team-add"));
      const add = { in_panel: !!find(find(mount, "horos-teams"), "horos-team-form"), in_table: !!find(find(mount, "horos-team-table"), "horos-team-form"),
                    focus_on_name: focused(find(form(), "horos-team-f-name")), ticks: ticks(), said_before: said() };
      set("horos-team-f-name", "lab-team"); tick("lab", true); set("horos-team-f-kanban", "lab-board, shared  lab-board-2"); set("horos-team-f-profiles", "");
      await submit();
      Object.assign(add, { sent: sent(from), names: names(), bar: bar(), msg: msg(), form_left: !!form(), focus_back: focused(find(mount, "horos-team-add")),
        msg_between: at(toggle.parentNode) < at(find(mount, "horos-msg").parentNode) && at(find(mount, "horos-msg").parentNode) < at(find(mount, "horos-teams").parentNode) });
      from = calls.length;
      await tap(find(mount, "horos-team-add"));
      set("horos-team-f-name", "ops"); tick("b", true); set("horos-team-f-profiles", "p");
      await submit();
      const taken = { sent: sent(from), msg: msg(), said: said(), form_left: !!form() };
      set("horos-team-f-name", "fresh"); tick("b", false);
      await submit();
      const refused = { sent: sent(from), msg: msg(), said: said(), detail: TEAM_REFUSAL, form_left: !!form(), name_kept: form() && find(form(), "horos-team-f-name").value, names: names() };
      press("Escape"); await settle();
      const escaped = { form_left: !!form(), focus_back: focused(find(mount, "horos-team-add")) };
      from = calls.length;
      await tap(find(rowOf("ops"), "horos-team-edit"));
      const inline = find(mount, "horos-team-inline");
      const edit = { adjacent: !!inline && after("ops") === inline, colspan: inline && inline.children[0].attrs.colspan, columns: findAll(find(mount, "horos-team-table"), "th").length,
                     name_field: !!find(form(), "horos-team-f-name"), ticks: ticks(), kanban: find(form(), "horos-team-f-kanban").value, profiles: find(form(), "horos-team-f-profiles").value,
                     focus_on_first_tick: focused(findAllId(form(), "horos-team-f-board")[0]), styled: padded(findAll(find(mount, "horos-teams"), "td")) };
      tick("gone", false); tick("lab", true); set("horos-team-f-profiles", "ops-agent, second");
      await submit();
      Object.assign(edit, { sent: sent(from), lists: lists("ops"), inline_left: !!find(mount, "horos-team-inline"), msg: msg(), focus_back: focused(find(rowOf("ops"), "horos-team-edit")) });
      from = calls.length;
      await tap(find(rowOf("ops"), "horos-team-remove"));
      const ask = find(mount, "horos-team-remove-confirm");
      const remove = { adjacent: after("ops") === find(mount, "horos-team-inline"), role: ask && ask.attrs.role, names_team: !!ask && ask.textContent.indexOf("ops") >= 0,
                       focus_on_cancel: focused(find(mount, "horos-team-remove-cancel")), sent_before: sent(from).length };
      await tap(find(mount, "horos-team-remove-cancel"));
      remove.cancelled = { sent: sent(from).length, left: !!find(mount, "horos-team-remove-confirm"), focus_back: focused(find(rowOf("ops"), "horos-team-remove")), names: names() };
      await tap(find(rowOf("ops"), "horos-team-remove")); await tap(find(mount, "horos-team-remove-ok"));
      Object.assign(remove, { sent: sent(from), names: names(), bar: bar(), msg: msg(), focus_back: focused(find(mount, "horos-team-add")) });
      // a refresh is the health push's reload: with nothing changed, then with a form open while another team appears
      const box0 = find(mount, "horos-teams");
      events.forEach((e) => e.listener()); await settle();
      const same_panel = find(mount, "horos-teams") === box0;
      await tap(find(mount, "horos-team-add"));
      const form0 = form(); set("horos-team-f-name", "typing");
      teamsDb.push({ name: "pushed", hardware_boards: ["b"], kanban_boards: [], profiles: ["p"] });
      events.forEach((e) => e.listener()); await settle();
      const kept = { same_form: form() === form0, typed: find(form0, "horos-team-f-name").value, names: names() };
      await tap(find(mount, "horos-team-f-cancel"));
      const refreshed = { same_panel, kept, names: names(), bar: bar() };
      await tap(find(rowOf("pushed"), "horos-team-remove"));
      teamsDb.splice(teamsDb.findIndex((t) => t.name === "pushed"), 1);   // removed behind the page's back: its DELETE is refused
      await tap(find(mount, "horos-team-remove-ok"));
      const gone = { said: said(), msg: msg(), left: !!find(mount, "horos-team-remove-confirm") };
      await tap(find(mount, "horos-team-remove-cancel"));
      await tap(toggle);
      teams = { closed, open, add, taken, refused, escaped, edit, remove, refresh: refreshed, gone, shut: bar(), loads: callsOnLoad.filter((c) => c.indexOf("/teams") >= 0),
                credentialed: calls.every((c) => c.credentials === "same-origin") };
    }
  }
  // R2-04 T1: machine notes in the details and in the edit form (the notes mode's PATCH writes them back)
  let notes = null;
  if (step === "notes" || step === "notes-install") {
    const chev = (id) => findAllId(mount, "horos-expand").filter((b) => b.attrs["data-entity"] === id)[0];
    const tap = async (e) => { if (e) click(e); await settle(); };
    const sent = (from) => calls.slice(from).filter((c) => c.method !== "GET").map((c) => ({ call: c.method + " " + c.url, body: c.body ? JSON.parse(c.body) : null }));
    const msg = () => { const m = find(mount, "horos-msg"); return m ? { kind: m.attrs["data-kind"], text: m.textContent } : null; };
    const shown = () => { const n = find(mount, "horos-notes"); return { notes: n ? { text: n.textContent, style: n.attrs.style } : null,
      row: findAll(find(mount, "horos-detail") || mkEl("div"), "dt").some((d) => d.textContent === "Notes") }; };
    const field = () => find(mount, "horos-f-notes");
    const submit = async () => { const from = calls.length; (find(mount, "horos-form").listeners.submit || []).forEach((f) => f({ preventDefault() {} })); await settle(); return sent(from); };
    const fields = (root, out = []) => { if (["select", "input", "button", "textarea"].indexOf(root.tag) >= 0) out.push(root); (root.children || []).forEach((c) => fields(c, out)); return out; };
    await tap(chev("box-a"));
    const detail = shown();
    await tap(chev("box-n"));
    const none = shown();
    await tap(chev("box-a")); await tap(find(mount, "horos-edit"));
    const form = { tag: field().tag, value: field().value, first: fields(find(mount, "horos-form"))[0].attrs["data-testid"], focused: doc.activeElement.attrs["data-testid"] };
    if (step === "notes-install") {
      field().value = "typed with the install"; find(mount, "horos-f-contact").value = "connected";
      const before = await submit();
      const dialog = !!find(mount, "horos-agent-install"), from = calls.length;
      await tap(find(mount, "horos-agent-install-ok"));
      notes = { before, dialog, sent: sent(from), msg: msg(), refusal: PATCH_REFUSAL, form_left: !!find(mount, "horos-form") };
    } else {
      const unchanged = { sent: await submit(), form_left: !!find(mount, "horos-form") };
      await tap(chev("box-a")); await tap(find(mount, "horos-edit"));
      field().value = "new line one\nline two";
      const saved = { sent: await submit(), shown: shown(), msg: msg() };
      await tap(find(mount, "horos-edit"));
      const refilled = field().value;
      field().value = "";
      const cleared = { sent: await submit(), shown: shown() };
      await tap(chev("box-c")); await tap(find(mount, "horos-edit"));
      field().value = "on a connected machine";
      const onConnected = { sent: await submit(), dialog: !!find(mount, "horos-agent-install") || !!find(mount, "horos-decom"), shown: shown() };
      notes = { detail, none, form, unchanged, saved, refilled, cleared, connected: onConnected };
    }
  }
  // The operator's agent ssh setting in the details and the edit form
  let agentSsh = null;
  if (step === "agent-ssh") {
    const tap = async (e) => { click(e); await settle(); };
    const field = () => find(mount, "horos-f-agent-ssh");
    const read = () => ({ value: field().value, disabled: !!field().disabled, why: find(mount, "horos-f-agent-ssh-note").textContent });
    const row = () => { const dt = findAll(find(mount, "horos-detail"), "dt").filter((d) => d.textContent === "Agent ssh")[0], kids = dt.parentNode.children; return kids[kids.indexOf(dt) + 1].textContent; };
    const edit = async () => { if (!find(mount, "horos-edit")) await tap(findAllId(mount, "horos-expand")[0]); await tap(find(mount, "horos-edit")); };
    const pickType = (v) => { const t = find(mount, "horos-f-type"); t.value = v; (t.listeners.change || []).forEach((f) => f({})); };
    const save = async () => { const from = calls.length; find(mount, "horos-form").listeners.submit.forEach((f) => f({ preventDefault() {} })); await settle();
      return calls.slice(from).filter((c) => c.method !== "GET").map((c) => ({ call: c.method + " " + c.url, body: JSON.parse(c.body) })); };
    await tap(findAllId(mount, "horos-expand")[0]);
    const detail = row();
    await edit();
    agentSsh = { detail, open: read() };
    if (mode !== "restricted") {
      pickType("restricted"); agentSsh.picked_restricted = read();
      pickType("staging"); agentSsh.picked_back = read();
      agentSsh.unchanged = await save();
      await edit(); field().value = "allowed"; agentSsh.allowed = { sent: await save(), row: row() };
      await edit(); agentSsh.reopened = read(); pickType("restricted"); agentSsh.to_restricted = await save();
    }
  }
  // R2-04 P1: the parity steps (the ssh alias picker, the credential forms, bound agents). Every reading is taken after
  // settle(). same: the part of the page a refused or failed call could have changed reads as it did before the call.
  const P = {
    tap: async (e) => { if (e) click(e); await settle(); },
    sent: (from) => calls.slice(from).filter((c) => c.method !== "GET").map((c) => ({ call: c.method + " " + c.url, body: c.body ? JSON.parse(c.body) : null })),
    msg: () => { const m = find(mount, "horos-msg"); return m ? { kind: m.attrs["data-kind"], text: m.textContent } : null; },
    chev: (id) => findAllId(mount, "horos-expand").filter((b) => b.attrs["data-entity"] === id)[0],
    row: (id) => findAll(mount, "tr").filter((r) => r.attrs["data-entity"] === id)[0],
    names: () => findAll(mount, "tr").filter((r) => r.attrs["data-entity"]).map((r) => r.attrs["data-entity"]),
    submit: async (form) => { const from = calls.length; (form.listeners.submit || []).forEach((f) => f({ preventDefault() {} })); await settle(); return P.sent(from); },
    said: (id) => { const s = find(mount, id); return !s || /display:none/.test(s.attrs.style) ? null : s.textContent; },   // the refusal repeated in the open form
    opts: (sel) => sel.children.map((o) => [o.attrs.value, o.textContent]),
    shown: (e) => !!e && !/display:none/.test(e.attrs.style || ""),
    focused: (e) => !!e && doc.activeElement === e,
    active: () => (doc.activeElement ? doc.activeElement.attrs["data-testid"] : null),
    refresh: async () => { events.forEach((e) => e.listener()); await settle(); },   // the health push's reload: a list refresh
    controls: (root, out = []) => { if (["select", "input", "textarea"].indexOf(root.tag) >= 0) out.push(root); (root.children || []).forEach((c) => P.controls(c, out)); return out; },
    dts: () => findAll(find(mount, "horos-detail") || mkEl("div"), "dt").map((d) => d.textContent),
    bar: () => findAll(find(mount, "horos-edit").parentNode, "button").map((b) => b.attrs["data-testid"]),   // the details' row of buttons
  };
  let alias = null;
  if (step === "alias" || step === "alias-open") {
    const pick = () => find(mount, "horos-f-alias"), form = () => find(mount, "horos-form");
    const picker = () => ({ options: P.opts(pick()), value: pick().value, current: pick().attrs["data-current"], state: find(mount, "horos-f-alias-note").attrs["data-state"],
                            note: find(mount, "horos-f-alias-note").textContent, label: pick().attrs["aria-label"] });
    const consoleOf = (id) => { const b = find(P.row(id), "horos-console-ssh"); return b ? b.attrs["data-alias"] : null; };
    const page = () => JSON.stringify(P.names().map((n) => [n, consoleOf(n)]));
    const fill = (o) => Object.keys(o).forEach((k) => { find(form(), k).value = o[k]; });
    const seen = calls.length;
    await P.tap(find(mount, "horos-add"));
    const add = { open: picker(), fetches: calls.slice(seen).length };
    if (step === "alias-open") {
      await P.tap(find(mount, "horos-f-cancel"));
      await P.tap(P.chev("box-a")); await P.tap(find(mount, "horos-edit"));
      alias = { add: add.open, edit: picker(), fetches: calls.slice(seen).length };
    } else {
      fill({ "horos-f-machine": "box-z", "horos-f-board": "b" });
      add.none = { sent: await P.submit(form()), msg: P.msg() };                          // nothing picked
      await P.tap(find(mount, "horos-add"));
      fill({ "horos-f-machine": "box-y", "horos-f-board": "b", "horos-f-contact": "on-request", "horos-f-alias": "box-b" });
      add.picked = { sent: await P.submit(form()), console: consoleOf("box-y"), msg: P.msg(), form_left: !!form() };
      await P.tap(find(mount, "horos-add"));
      fill({ "horos-f-machine": "box-x", "horos-f-board": "b", "horos-f-alias": "gone-host" });
      const before = page(), kept = () => [find(form(), "horos-f-machine").value, pick().value];
      add.refused = { sent: await P.submit(form()), msg: P.msg(), form_left: !!form(), kept: kept(), same: page() === before };
      pick().value = "box-b"; down = true;
      add.failed = { sent: (await P.submit(form())).length, msg: P.msg(), form_left: !!form(), kept: kept(), same: page() === before };
      down = false;
      const form0 = form(); hostsDb.push("box-c");                                        // a list read lands while the form is open
      await P.refresh();
      add.refilled = { same_form: form() === form0, kept: kept(), options: P.opts(pick()).map((o) => o[0]) };
      hostsDb.pop();
      await P.refresh();
      await P.tap(find(mount, "horos-f-cancel"));
      await P.tap(P.chev("box-a")); await P.tap(find(mount, "horos-edit"));
      const edit = { open: picker(), first: P.controls(form())[0].attrs["data-testid"], focused: P.active() };
      edit.unchanged = { sent: await P.submit(form()), form_left: !!form() };
      await P.tap(P.chev("box-a")); await P.tap(find(mount, "horos-edit"));
      const was = page();
      pick().value = "gone-host";
      edit.refused = { sent: await P.submit(form()), msg: P.msg(), form_left: !!form(), kept: pick().value, same: page() === was };
      pick().value = "box-b"; down = true;
      edit.failed = { sent: (await P.submit(form())).length, msg: P.msg(), form_left: !!form(), kept: pick().value, same: page() === was };
      down = false;
      edit.changed = { sent: await P.submit(form()), console: consoleOf("box-a"), msg: P.msg(), form_left: !!form() };
      await P.tap(find(mount, "horos-edit"));
      edit.reopened = picker();
      pick().value = "";
      edit.removed = { sent: await P.submit(form()), console: consoleOf("box-a") };
      await P.tap(find(mount, "horos-edit"));
      edit.hidden = picker();                                                             // no Console button any more
      edit.kept = { sent: await P.submit(form()), form_left: !!form() };                  // "No change" sends nothing
      await P.tap(P.chev("box-n")); await P.tap(find(mount, "horos-edit"));
      const never = picker();
      pick().value = "box-a";
      never.sent = await P.submit(form());
      alias = { add, edit, never, refused: REFUSED.alias, hosts_read: callsOnLoad.filter((c) => c.indexOf("/ssh-hosts") >= 0),
                credentialed: calls.every((c) => c.credentials === "same-origin") };
    }
  }
  if (step.indexOf("alias-install") === 0) {   // an alias picked in the Save that enters connected: written, then the install is asked
    const form = () => find(mount, "horos-form");
    await P.tap(P.chev("box-a")); await P.tap(find(mount, "horos-edit"));
    find(form(), "horos-f-alias").value = step === "alias-install-refused" ? "gone-host" : "box-b";
    find(form(), "horos-f-contact").value = "connected"; find(form(), "horos-f-notes").value = "typed with the install";
    const before = await P.submit(form()), box = find(mount, "horos-agent-install"), from = calls.length;
    await P.tap(find(mount, step === "alias-install-cancel" ? "horos-agent-install-cancel" : "horos-agent-install-ok"));
    const said = find(mount, "horos-msg");
    alias = { before, confirm_text: box ? box.textContent : null, sent: P.sent(from), msg: P.msg(), refused: REFUSED.alias, form_left: !!form(),
              msg_in_view: !!said && scrolls.some((s) => s.el === said.parentNode && s.opts && s.opts.block === "nearest"),
              console: (find(P.row("box-a"), "horos-console-ssh") || { attrs: {} }).attrs["data-alias"] || null };
  }
  let credForms = null;
  if (step === "cred-forms") {
    const form = () => find(mount, "horos-cred-form"), f = (id) => find(form(), "horos-cred-f-" + id);
    const rows = () => { const t = find(mount, "horos-cred-rows"); return t ? findAll(t, "tr").filter((r) => r.attrs["data-cred"]).map((r) => r.children.slice(0, 5).map((td) => td.textContent)) : []; };
    const page = () => JSON.stringify(rows());
    const fields = () => P.controls(form()).map((c) => [c.attrs["data-testid"].replace("horos-cred-f-", ""), c.tag === "select" ? "select" : c.attrs.type]);
    const btn = (id) => { const b = find(mount, id); return b ? { disabled: b.disabled, title: b.title } : null; };
    const set = (o) => Object.keys(o).forEach((k) => { f(k).value = o[k]; });
    const refusal = () => ({ msg: P.msg(), said: P.said("horos-cred-refused"), form_left: !!form() });
    const change = (id) => (f(id).listeners.change || []).forEach((fn) => fn({}));
    const values = () => ({ cred: f("cred").value, ref: f("ref").value, purpose: f("purpose").value, expires: f("expires").value, interval: f("interval").value });
    const types = [];
    await P.tap(P.chev("box-n"));                                                         // no credential and no vault ref
    const bare = { add: btn("horos-cred-add"), adopt: btn("horos-cred-adopt"), edit: btn("horos-cred-edit"), none: !!find(mount, "horos-cred-none"), panel: !!find(mount, "horos-creds"), dts: P.dts(), bar: P.bar() };
    await P.tap(P.chev("box-f"));                                                         // frozen
    const frozen = { add: btn("horos-cred-add"), adopt: btn("horos-cred-adopt"), edit: btn("horos-cred-edit") };
    await P.tap(P.chev("box-a"));
    const bar = { add: btn("horos-cred-add"), adopt: btn("horos-cred-adopt"), edit: btn("horos-cred-edit"), rows: rows(), buttons: P.bar(),
                  row_buttons: findAll(findAll(find(mount, "horos-cred-rows"), "tr").filter((r) => r.attrs["data-cred"])[0], "button").map((b) => b.attrs["data-testid"]) };
    const seen = calls.length;
    await P.tap(find(mount, "horos-cred-add"));
    const add = { fields: fields(), placed: nextTo(form(), "horos-cred-add"), focus: P.active(), fetches: calls.slice(seen).length, label: form().attrs["aria-label"], said_before: P.said("horos-cred-refused") };
    types.push(...fields().map((x) => x[1]));
    add.empty = Object.assign({ sent: await P.submit(form()) }, refusal());               // no id and no ref
    set({ id: "login-key", ref: "deploy-ref" });
    const was = page(), kept = () => [f("id").value, f("ref").value];
    add.dup = Object.assign({ sent: await P.submit(form()), kept: kept(), same: page() === was }, refusal());
    set({ id: "deploy", interval: "30", warn: "30" });
    add.days = Object.assign({ sent: await P.submit(form()), same: page() === was }, refusal());
    down = true;
    add.failed = Object.assign({ sent: (await P.submit(form())).length, kept: kept(), same: page() === was }, refusal());
    down = false;
    set({ purpose: "ci deploys", login: "deploy", also: "box-n, box-f", expires: "2027-03-01", interval: "90", warn: "14" });
    add.saved = { sent: await P.submit(form()), rows: rows(), msg: P.msg(), form_left: !!form(), focus_back: P.focused(find(mount, "horos-cred-add")) };
    await P.tap(find(mount, "horos-cred-adopt"));
    const adopt = { fields: fields(), options: P.opts(f("name")), placed: nextTo(form(), "horos-cred-adopt"), focus: P.active() };
    types.push(...fields().map((x) => x[1]));
    const was2 = page();
    adopt.dup = Object.assign({ sent: await P.submit(form()), same: page() === was2 }, refusal());   // login-key is a credential already
    set({ name: "deploy-token", kind: "token", id: "ci" });
    adopt.saved = { sent: await P.submit(form()), rows: rows(), msg: P.msg(), form_left: !!form(), focus_back: P.focused(find(mount, "horos-cred-adopt")) };
    await P.tap(find(mount, "horos-cred-edit"));
    const edit = { fields: fields(), options: P.opts(f("cred")).map((o) => o[0]), values: values(), placed: nextTo(form(), "horos-cred-edit"), focus: P.active(), label: form().attrs["aria-label"] };
    types.push(...fields().map((x) => x[1]));
    set({ purpose: "typed, then another credential is picked", cred: "deploy" }); change("cred");
    edit.switched = Object.assign(values(), { warn: f("warn").value });
    edit.scheduled = await P.submit(form());
    await P.tap(find(mount, "horos-cred-edit"));
    set({ cred: "login-key" }); change("cred");
    edit.unchanged = { sent: await P.submit(form()), form_left: !!form(), focus_back: P.focused(find(mount, "horos-cred-edit")) };
    await P.tap(find(mount, "horos-cred-edit"));
    set({ ref: "" });
    const was3 = page();
    edit.refused = Object.assign({ sent: await P.submit(form()), same: page() === was3 }, refusal());
    set({ ref: "login-key-2", purpose: "gateway login, rotated quarterly", interval: "90" });
    edit.saved = { sent: await P.submit(form()), rows: rows(), msg: P.msg(), form_left: !!form(), focus_back: P.focused(find(mount, "horos-cred-edit")) };
    await P.tap(find(mount, "horos-cred-edit"));
    set({ cred: "ci" }); change("cred"); set({ expires: "2028-01-01" });
    edit.other = { sent: await P.submit(form()), rows: rows() };                           // the PUT goes to the one that is picked
    await P.tap(find(mount, "horos-cred-add"));                                             // a refresh while a form is open, then Escape
    const form1 = form(); set({ id: "typing" }); f("id").focus();
    await P.refresh();
    const refreshed = { same_form: form() === form1, typed: f("id").value, focused: P.focused(f("id")), placed: nextTo(form(), "horos-cred-add") };
    press("Escape"); await settle();
    const escaped = { form_left: !!form(), detail_left: !!find(mount, "horos-detail"), focus_back: P.focused(find(mount, "horos-cred-add")) };
    await P.tap(find(mount, "horos-cred-add")); await P.tap(find(mount, "horos-detail-close")); await P.tap(P.chev("box-a"));
    const reopened = !!form();                                                            // closed with its row
    await P.tap(find(mount, "horos-cred-add")); await P.tap(P.chev("box-f"));              // another row opened over it:
    const moved = !!form();                                                               // it is not carried there,
    await P.tap(P.chev("box-a"));                                                         // and is not waiting when its own row is back
    const returned = !!form();
    await P.tap(find(mount, "horos-cred-add")); await P.tap(find(mount, "horos-edit"));       // the machine's edit form takes the row, and saves
    find(mount, "horos-f-notes").value = "saved while a credential form was open";
    await P.submit(find(mount, "horos-form"));
    const after_edit = { form: !!form(), detail: !!find(mount, "horos-detail") };
    credForms = { bare, frozen, bar, add, adopt, edit, refreshed, escaped, reopened, moved, returned, after_edit, types, refused: REFUSED,
                  credentialed: calls.every((c) => c.credentials === "same-origin") };
  }
  let bound = null;
  if (step === "bound" || step === "bound-open") {
    const form = () => find(mount, "horos-bind-form"), ask = () => find(mount, "horos-unbind-confirm");
    const typed = () => find(form(), "horos-bind-name"), ticks = () => findAllId(form(), "horos-bind-check");
    const tick = (name, on) => { ticks().filter((c) => c.attrs["data-profile"] === name)[0].checked = on; };
    const agents = () => findAllId(mount, "horos-bound-agent").map((a) => a.attrs["data-profile"]), page = () => JSON.stringify(agents());
    const picker = () => ({ ticks: ticks().map((c) => [c.attrs["data-profile"], !!c.checked, !!c.disabled, c.parentNode.textContent]),
                            list: P.shown(find(form(), "horos-bind-list")), name: P.shown(typed()),
                            note: P.said("horos-bind-note"), state: find(form(), "horos-bind-note").attrs["data-state"], focus: P.active() });
    const unbindOf = (name) => findAllId(mount, "horos-unbind").filter((b) => b.attrs["aria-label"] === "Unbind " + name + " from box-a")[0];
    const refusal = (id, box) => ({ msg: P.msg(), said: P.said(id), left: !!box() });
    const seen = calls.length;
    if (step === "bound-open") {
      await P.tap(P.chev("box-a")); await P.tap(find(mount, "horos-bind"));
      bound = Object.assign(picker(), { agents: agents(), fetches: calls.slice(seen).length });
    } else {
      await P.tap(P.chev("box-f"));                                                       // frozen, and no profile bound to it
      const none = { dts: P.dts(), line: !!find(mount, "horos-bound"), bind: find(mount, "horos-bind").disabled };
      await P.tap(P.chev("box-a"));
      const dts = P.dts();
      const line = { dts, before: dts[dts.indexOf("Bound agents") - 1], agents: agents(), unbind: findAllId(mount, "horos-unbind").map((b) => b.attrs["aria-label"]), fetches: calls.slice(seen).length };
      await P.tap(find(mount, "horos-bind"));
      const bind = { open: picker(), placed: nextTo(form(), "horos-bind"), fetches: calls.slice(seen).length, label: form().attrs["aria-label"], said_before: P.said("horos-bind-refused") };
      bind.empty = Object.assign({ sent: await P.submit(form()) }, refusal("horos-bind-refused", form));   // nothing ticked or typed
      typed().value = "nope";                                                           // a name the route does not know
      const was = page();
      bind.refused = Object.assign({ sent: await P.submit(form()), kept: typed().value, same: page() === was }, refusal("horos-bind-refused", form));
      typed().value = "outsider";                                                       // a profile that cannot see this machine
      bind.unseen = Object.assign({ sent: await P.submit(form()), same: page() === was }, refusal("horos-bind-refused", form),
        { line_last_in_view: scrolls.length > 0 && scrolls[scrolls.length - 1].el === find(mount, "horos-bind-refused") });
      typed().value = "";
      tick("coder", true); down = true;
      bind.failed = Object.assign({ sent: (await P.submit(form())).length, kept: picker().ticks.filter((t) => t[1] && !t[2]).map((t) => t[0]), same: page() === was }, refusal("horos-bind-refused", form));
      down = false;
      tick("reviewer", true);                                                           // two at once
      bind.saved = { sent: await P.submit(form()), agents: agents(), msg: P.msg(), left: !!form(), focus_back: P.focused(find(mount, "horos-bind")) };
      await P.tap(find(mount, "horos-bind"));
      bind.again = picker();                                                              // coder and reviewer are bound here now
      tick("sandbox", true); typed().value = "nope";                                    // the first binds, the second is refused
      bind.partial = Object.assign({ sent: await P.submit(form()), agents: agents() }, refusal("horos-bind-refused", form));
      typed().value = "";
      const form0 = form(); profilesDb.push({ profile: "fresh", backend: null, machine: null, bound: false });
      await P.refresh();                                                                  // a list read lands while the picker is open
      tick("fresh", true); await P.refresh();                                            // and a tick survives the next one
      bind.refilled = { same_form: form() === form0, ticked: picker().ticks.filter((t) => t[1] && !t[2]).map((t) => t[0]),
                        names: picker().ticks.map((t) => t[0]), placed: nextTo(form(), "horos-bind") };
      press("Escape"); await settle();
      bind.escaped = { left: !!form(), detail_left: !!find(mount, "horos-detail"), focus_back: P.focused(find(mount, "horos-bind")) };
      let from = calls.length;
      await P.tap(unbindOf("default"));
      const unbind = { role: ask().attrs.role, text: ask().textContent, placed: nextTo(ask(), "horos-unbind"), focus_on_cancel: P.focused(find(mount, "horos-unbind-cancel")), sent_before: P.sent(from).length };
      await P.tap(find(mount, "horos-unbind-cancel"));
      unbind.cancelled = { sent: P.sent(from).length, left: !!ask(), agents: agents(), focus_back: P.focused(unbindOf("default")) };
      await P.tap(unbindOf("default"));
      const was2 = page();
      down = true; await P.tap(find(mount, "horos-unbind-ok"));
      unbind.failed = Object.assign({ same: page() === was2 }, refusal("horos-unbind-refused", ask));
      down = false;
      Object.assign(profilesDb[0], { backend: null, machine: null, bound: false });        // unbound behind the page's back: its DELETE is refused
      from = calls.length;
      await P.tap(find(mount, "horos-unbind-ok"));
      unbind.refused = Object.assign({ sent: P.sent(from), same: page() === was2 }, refusal("horos-unbind-refused", ask));
      await P.tap(find(mount, "horos-unbind-cancel"));
      for (const name of ["coder", "reviewer"]) { await P.tap(unbindOf(name)); await P.tap(find(mount, "horos-unbind-ok")); }
      from = calls.length;
      await P.tap(unbindOf("sandbox")); await P.tap(find(mount, "horos-unbind-ok"));
      unbind.saved = { sent: P.sent(from), agents: agents(), dts: P.dts(), msg: P.msg(), left: !!ask(), focus_back: P.focused(find(mount, "horos-bind")) };
      bound = { none, line, bind, unbind, refused: REFUSED, bindings_read: callsOnLoad.filter((c) => c.indexOf("/bindings") >= 0),
                credentialed: calls.every((c) => c.credentials === "same-origin") };
    }
  }
  console.log(JSON.stringify({
    mode, step, inline, multi, life, dock, refresh, consolePage, opened, store, agent, policy, panel, creds, teams, notes, agentSsh, alias, credForms, bound, rows, registered: regs.map((r) => ({ id: r.id, area: r.area, data: r.data })), plugin_id: plugin.id,
    default_enabled: plugin.defaultEnabled === undefined ? null : plugin.defaultEnabled,
    navs, replaced, disposed: disposed.length, events: events.map((e) => e.type),
    on_load: onLoad, calls_on_load: callsOnLoad, calls, status_reads: statusReads, sockets: sockets.map((s) => ({ url: s.url, protocols: s.protocols, closed: s.closed })), after: snap(),
  }));
})().catch((e) => { console.error(e); process.exit(1); });
