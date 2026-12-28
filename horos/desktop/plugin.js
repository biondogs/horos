// Horos — desktop plugin half (unified package: plugins/horos/desktop/plugin.js).
// Loaded by the stock Hermes webapp (/api/desktop-plugins/*, SurfacePolicy.desktop_plugins) and by native
// Desktop. One page: the inventory table (filter, search, detail with notes, add/edit/lock/retire), per-machine health
// with Check now, the agent's last stats sample as resource bars, the Teams panel (R2-04 T1: hardware boards bound to
// kanban boards and agent profiles), the operator controls the CLI also has (R2-04 P1: a machine's ssh alias, credential
// add / adopt / edit, bound agents) and the reviewed Console button. Consoles dock in a
// resizable panel beside the inventory (one pane per open session, hidden with none open); Pop out re-opens one machine
// on #/horos/console?machine=<id> in a new tab.
// Backend: /api/plugins/horos/{entities,machines,teams,permissions,ssh-hosts,bindings,health/<id>/check,console/<id>/nonce,console/ws}.
//
// Rules this file keeps (same as the reviewed dashboard page):
//  - credentials stay in the browser cookie: plain same-origin fetch, never ctx.rest (the webapp bridge
//    adds X-Hermes-Session-Token, which the nonce route refuses by design);
//  - rendering, filtering, expanding a row (details, edit form), Cancel and the list refresh make no contact; only the dialog's Confirm mints a
//    ticket, asks for a nonce and dials; only the Check now click asks the server to check one machine;
//    the client sends {"confirm": true} and never an alias, argv, command, env or path;
//  - the socket ticket rides only in the hermes-plugin-ticket.<t> subprotocol, never in a URL;
//  - a surface that mints no plugin tickets shows a visible unsupported state and disables Console;
//  - vault entries are shown as reference names only; no value is ever requested, typed in or rendered;
//  - every confirm box renders next to the control that opened it; Pop out closes the pane (audited end) and the new
//    tab confirms again, so a session, ticket or nonce is never handed from one tab to another;
//  - a confirm holds for the ssh destination it was made for: an agent install, upgrade or uninstall confirm shows the
//    alias and the address ssh resolves it to (read before it, without contact) and sends that lookup's digest back; a
//    route or the console socket that finds another destination by then refuses, which is said and never retried here.
import { PALETTE_AREA, ROUTES_AREA, SIDEBAR_NAV_AREA, host } from '@hermes/plugin-sdk'
import { useEffect, useRef } from 'react'
import { jsx } from 'react/jsx-runtime'

const PLUGIN = 'horos'
const API = '/api/plugins/' + PLUGIN
const PATH = '/horos'
const CONSOLE_PATH = PATH + '/console'
const DOCK_WIDTH = 'dockWidth' // ctx.storage key (hermes.plugin.horos.dockWidth)
const DOCK_DEFAULT = 560
const DOCK_MIN = 320
const NO_SOCKETS = 'Console sockets are not available on this surface'
const NEED_SIGN_IN = 'Console needs a signed-in browser session'
const AT_LIMIT = 'Console limit reached: close an open console to open another'
const NO_BACKEND = 'Horos backend is not mounted here: enable the horos plugin and restart the gateway'
// The two refusals about a machine's ssh destination get a sentence, as the operator has to act on them: the ssh config
// changed after a confirm (an install may have begun by then; started again, the action shows where the alias leads now),
// or ssh cannot resolve the alias.
const DEST_CHANGED = 'The machine\'s ssh destination changed since you confirmed, so the action was stopped. Check it and start again.'
const DEST_UNRESOLVED = 'ssh could not resolve the machine\'s alias from the gateway\'s ssh config. Check that file and its Includes.'
const REFRESH_MS = 30000
// R2-01 M6: the Agent panel's stats poll (host-tracked timer, stopped when the row closes or the page unloads).
const AGENT_STATS_MS = 15000
const AGENT_LOG_LINES = 50
// The inventory table's columns; the inline details row spans them all.
const COLUMNS = ['Machine', 'Board', 'Type', 'Access', 'Lock', 'Contact', 'Watched', 'Health', 'Resources', 'Last check', 'Actions']
// R2-01 6: the policy preset an install will apply, from the record's level (mirrors agent_policy.LEVEL_PRESET;
// untagged is treated as production, so anything unmapped falls to observe).
const AGENTD_PRESET = { restricted: 'observe', production: 'observe', staging: 'observe', test: 'full', dev: 'full', prototype: 'full' }
// R2-01 6: the policy editor's vocabulary (mirrors agent_policy.GROUPS / LIMIT_FIELDS / PRESET_GROUPS).
const POLICY_GROUPS = ['stats', 'fs_read', 'fs_write', 'exec', 'script', 'proc', 'pty', 'sudo']
const POLICY_LIMITS = ['exec_timeout_s', 'max_output_bytes', 'max_procs', 'max_pty_sessions', 'pty_idle_timeout_s']
const POLICY_PRESETS = ['observe', 'operate', 'full']
// R2-03 C4: the Credentials panel and overview (spec 11). Rows carry names, dates, statuses and
// fingerprints only; the page never sends or shows a value. Rotate is visible but the apply route answers
// 501 not_implemented until C5, so the page shows the plan. Worst-first order mirrors credentials.STATUS_RANK.
const CRED_REF_NOTE = 'references only; values are never stored or shown here'
const CRED_WORST = ['expired', 'overdue', 'expiring', 'due', 'ok', 'unscheduled', 'retired']
const CRED_KINDS = ['ssh-key', 'ssh-cert', 'pass' + 'word', 'token']
const CRED_PW = CRED_KINDS[2]
const CRED_LEVELS = ['restricted', 'production', 'staging', 'test', 'dev', 'prototype']
// R2-04 T1: the Teams panel's columns (a team's inline row spans them all) and the notes limit the edit form states
// (mirrors store.NOTES_MAX; the server is the authority).
const TEAM_COLUMNS = ['Team', 'Hardware boards', 'Kanban boards', 'Agent profiles', 'Actions']
const NOTES_MAX = 4096
// Per-agent permissions: what each right is called here (keys mirror permissions.RIGHTS; one this page does not know shows its key).
// BMC and IP-KVM: the kinds per slot with what their url looks like, and what each kind can do (mirrors oob.KINDS and the classes' can).
const OOB_SLOTS = [['bmc', 'BMC'], ['kvm', 'IP-KVM']]
const OOB_KINDS = { bmc: [['redfish', 'Redfish (iDRAC, iLO, Supermicro)'], ['ipmi', 'IPMI (needs ipmitool on the gateway)']], kvm: [['jetkvm', 'JetKVM (firmware 0.5.12 or later)'], ['pikvm', 'PiKVM']] }
const OOB_URLS = { redfish: 'https://', ipmi: 'ipmi://', jetkvm: 'https://', pikvm: 'https://' }
const OOB_CAN = { redfish: ['sensors', 'log', 'power', 'boot', 'screen'], ipmi: ['sensors', 'log', 'power', 'boot'], jetkvm: ['power', 'screen'], pikvm: ['power', 'screen'] }
const OOB_POWER = [['on', 'Power on'], ['off', 'Shut down (asks the system)'], ['reset', 'Reset'], ['cycle', 'Power cycle'], ['force_off', 'Force off']]
const OOB_BOOT = [['bios', 'Firmware setup'], ['pxe', 'Network (PXE)'], ['disk', 'Disk'], ['cd', 'CD'], ['usb', 'USB'], ['none', 'As usual']]
const PERM_COLUMNS = ['Agent', 'On every machine', 'Exceptions', 'Actions']
const PERM_LABELS = { stats: 'Read stats', fs_read: 'Read files', fs_write: 'Write files', exec: 'Run commands', script: 'Run scripts', proc: 'Background jobs', pty: 'Terminals', sudo: 'Use sudo', oob_read: 'See power, sensors and screen (BMC / KVM)', oob_power: 'Control power and boot (BMC / KVM)', oob_console: 'Type on the remote console (BMC / KVM)' }
// Recent checks in the details: the newest 5 of the 20 health.json keeps (health.HISTORY_MAX).
const HISTORY_SHOWN = 5
// R2-04 P1: the edit form's "leave the ssh alias as it is" choice. No Host of an ssh config can equal it: a Host token
// holds no whitespace.
const ALIAS_KEEP = 'no change'
// Set while the page is mounted; the health.updated event pushes reload() instead of waiting for the tick.
let healthReload = null

function stripAnsi(s) {
  return s.replace(/\x1b\[[0-9;?]*[ -\/]*[@-~]/g, '').replace(/\x1b\][^\x07]*\x07/g, '').replace(/\r(?!\n)/g, '')
}

function el(tag, attrs, text) {
  const e = document.createElement(tag)
  Object.keys(attrs || {}).forEach(k => e.setAttribute(k, attrs[k]))
  if (text != null) e.textContent = text
  return e
}

// Does this surface mint plugin socket tickets? The probe names no plugin, so a supporting surface answers
// 400 "Invalid plugin id" and mints nothing; a surface without plugin tickets answers 404 (dashboard,
// native gateway), an older webapp 400 "Unknown socket". Never a ticket, never a nonce, never a contact.
async function probeSurface(f) {
  let r
  try {
    r = await f('/api/webapp/socket-ticket?socket=plugin', { method: 'POST', credentials: 'same-origin' })
  } catch (e) {
    return { supported: false, reason: 'Console availability could not be checked (network error)' }
  }
  if (r.status === 401 || r.status === 403) return { supported: false, reason: NEED_SIGN_IN }
  if (r.status === 404) return { supported: false, reason: NO_SOCKETS }
  if (r.status === 400) {
    let detail = ''
    try { detail = (await r.json()).detail } catch (e) { /* not json */ }
    if (detail === 'Invalid plugin id') return { supported: true }
    return { supported: false, reason: NO_SOCKETS + ' (this gateway predates plugin sockets)' }
  }
  return { supported: false, reason: 'Console availability could not be checked (status ' + r.status + ')' }
}

// Styling: plain inline styles on the webapp's own theme variables (--color-*), so the page follows the
// active theme (light and dark) and needs no stylesheet of its own (a runtime plugin cannot add Tailwind
// classes that the host build did not already emit). No hardcoded colours. State is never colour-only:
// every status badge carries its word.
// R2-03 C11: the ink of a bar's outline and a chart's baseline: 3:1 against the card and the details row in both themes.
const AXIS_INK = 'color-mix(in srgb, var(--color-muted-foreground) 70%, transparent)'
const S = {
  wrap: 'display:flex;flex-direction:column;gap:14px;max-width:1280px', // C11: 100px wider, as the table gained Resources
  head: 'display:flex;align-items:flex-end;justify-content:space-between;gap:12px;flex-wrap:wrap',
  title: 'margin:0;font-size:1.25rem;font-weight:600',
  lead: 'margin:4px 0 0;color:var(--color-muted-foreground)',
  notice: 'margin:0;padding:8px 12px;border:1px solid var(--color-border, var(--dt-border));border-radius:8px;background:var(--color-muted, var(--dt-muted));color:var(--color-foreground)',
  bar: 'display:flex;align-items:center;gap:8px;flex-wrap:wrap',
  field: 'padding:6px 10px;border-radius:6px;border:1px solid var(--color-border, var(--dt-border));background:var(--color-background);color:var(--color-foreground);font:inherit;min-width:0',
  tableWrap: 'overflow-x:auto;border:1px solid var(--color-border, var(--dt-border));border-radius:8px;background:var(--color-card, var(--dt-card))',
  table: 'width:100%;border-collapse:collapse;color:var(--color-card-foreground, var(--dt-card-foreground))',
  // R2-03 C11: cells keep 8px at the sides (were 12px): eleven columns of that pay for the Resources column, so a row's buttons
  // wrap no sooner than before it.
  th: 'text-align:left;padding:8px;font-weight:600;font-size:0.75rem;text-transform:uppercase;letter-spacing:0.04em;color:var(--color-muted-foreground);border-bottom:1px solid var(--color-border, var(--dt-border));background:var(--color-muted, var(--dt-muted));white-space:nowrap',
  td: 'padding:10px 8px;vertical-align:middle;border-bottom:1px solid var(--color-border, var(--dt-border))',
  tdMain: 'padding:10px 8px;vertical-align:middle;border-bottom:1px solid var(--color-border, var(--dt-border));font-weight:600',
  actions: 'display:flex;align-items:center;gap:8px;flex-wrap:wrap',
  btn: 'display:inline-flex;align-items:center;justify-content:center;padding:6px 14px;border-radius:6px;border:1px solid var(--color-primary);background:var(--color-primary);color:var(--color-primary-foreground, var(--dt-primary-foreground));font:inherit;font-weight:600;cursor:pointer',
  btnGhost: 'display:inline-flex;align-items:center;justify-content:center;padding:6px 14px;border-radius:6px;border:1px solid var(--color-border, var(--dt-border));background:transparent;color:var(--color-foreground);font:inherit;font-weight:600;cursor:pointer',
  btnDanger: 'display:inline-flex;align-items:center;justify-content:center;padding:6px 14px;border-radius:6px;border:1px solid var(--color-destructive, var(--dt-destructive));background:transparent;color:var(--color-destructive, var(--dt-destructive));font:inherit;font-weight:600;cursor:pointer',
  btnOff: 'opacity:0.5;cursor:not-allowed',
  link: 'color:var(--color-primary);text-decoration:underline',
  why: 'color:var(--color-muted-foreground);font-size:0.8125rem',
  empty: 'padding:32px 16px;text-align:center;border:1px dashed var(--color-border, var(--dt-border));border-radius:8px;color:var(--color-muted-foreground)',
  panel: 'display:flex;flex-direction:column;gap:10px;padding:14px 16px;border:1px solid var(--color-border, var(--dt-border));border-radius:8px;background:var(--color-card, var(--dt-card));color:var(--color-card-foreground, var(--dt-card-foreground))',
  panelHead: 'display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap',
  panelIn: 'display:flex;flex-direction:column;gap:10px;padding:14px 16px;color:var(--color-card-foreground, var(--dt-card-foreground))',
  chev: 'display:inline-flex;align-items:center;justify-content:center;min-width:28px;min-height:28px;margin-right:6px;padding:0;border-radius:6px;border:1px solid transparent;background:transparent;color:var(--color-foreground);font:inherit;cursor:pointer',
  inlineCell: 'padding:0;border-bottom:1px solid var(--color-border, var(--dt-border));background:var(--color-muted, var(--dt-muted))',
  h3: 'margin:0;font-size:1rem;font-weight:600',
  dl: 'display:grid;grid-template-columns:max-content 1fr;gap:6px 16px;margin:0',
  dt: 'margin:0;color:var(--color-muted-foreground);font-size:0.8125rem',
  dd: 'margin:0;overflow-wrap:anywhere',
  badge: 'display:inline-flex;align-items:center;gap:6px;padding:2px 10px;border-radius:999px;border:1px solid var(--color-border, var(--dt-border));font-size:0.8125rem;font-weight:600;white-space:nowrap',
  dotUp: 'color:var(--color-primary)',
  dotDown: 'color:var(--color-destructive, var(--dt-destructive))',
  dotMuted: 'color:var(--color-muted-foreground)',
  histRow: 'display:grid;grid-template-columns:minmax(0,max-content) min(110px,20%) min(80px,18%) minmax(0,1fr);gap:4px 12px;font-size:0.8125rem;overflow-wrap:anywhere',
  // R2-04 T1: the forms' field grid, a wrapping row of ticks (checkbox + label), a team's names as chips, a machine's
  // notes as typed (line breaks kept; long notes scroll inside the details instead of stretching them), and a refusal
  // repeated inside the form it answers.
  formGrid: 'display:grid;grid-template-columns:repeat(auto-fit,minmax(min(200px,100%),1fr));gap:12px',
  checks: 'display:flex;flex-wrap:wrap;gap:10px',
  check: 'display:inline-flex;align-items:center;gap:4px',
  chips: 'display:flex;flex-wrap:wrap;gap:4px 6px',
  notes: 'white-space:pre-wrap;max-height:160px;overflow:auto',
  refused: 'margin:0;font-weight:600;color:var(--color-destructive, var(--dt-destructive))',
  // R2-03 C11 resource bars and charts: sizes from the page's own scale (0.75rem as the table head, a bar as thick as the
  // dock grip); every colour is a theme token (LEVEL_INK, AXIS_INK). Three meters are as tall as one row button (34px) and
  // no wider than the column's own header, so the cell adds no height and the least width.
  meters: 'display:grid;gap:2px;width:max-content',
  meter: 'display:grid;grid-template-columns:2rem 2.5rem;align-items:center;gap:4px;height:10px;font-size:0.75rem;line-height:10px;color:var(--color-muted-foreground)',
  barTrack: 'display:block;height:6px;border-radius:999px;overflow:hidden;background:var(--color-border, var(--dt-border));box-shadow:inset 0 0 0 1px ' + AXIS_INK,
  barFill: 'display:block;height:100%;border-radius:999px',
  num: 'font-variant-numeric:tabular-nums;white-space:nowrap',
  charts: 'display:grid;grid-template-columns:repeat(auto-fit,minmax(min(20rem,100%),1fr));gap:16px 24px',
  chart: 'display:flex;flex-direction:column;gap:6px;min-width:0',
  chartHead: 'display:flex;align-items:baseline;gap:4px 8px;flex-wrap:wrap',
  chartValue: 'font-size:1rem;font-weight:600;font-variant-numeric:tabular-nums',
  plotBox: 'position:relative;padding-left:2.25rem',
  plot: 'display:block;width:100%;height:64px;overflow:visible',
  caption: 'margin:0;padding-left:2.25rem;font-variant-numeric:tabular-nums',
  tick: 'position:absolute;left:0;width:1.75rem;text-align:right;transform:translateY(-50%);font-size:0.75rem;line-height:1;color:var(--color-muted-foreground);font-variant-numeric:tabular-nums',
  usage: 'display:grid;grid-template-columns:fit-content(16rem) minmax(6rem,20rem) repeat(3,max-content);align-items:center;gap:6px 12px',
  consoles: 'display:flex;flex-direction:column;gap:10px',
  stack: 'display:flex;flex-direction:column;gap:12px',
  // R2-03 C10 Split view: the open panes share the dock's height in equal rows and sit side by side once two terminals of the
  // dock's minimum width fit; under 160px a row the dock scrolls instead. fill hands a bounded height down a column.
  fill: 'flex:1 1 auto;min-height:0',
  grid: 'display:grid;grid-template-columns:repeat(auto-fit,minmax(min(' + DOCK_MIN + 'px,100%),1fr));grid-auto-rows:minmax(160px,1fr);gap:12px',
  splitOut: 'flex:1 1 360px;min-height:0;max-height:none',
  // Pane chrome uses the SDK's documented --ui-* theme variables (desktop-plugin-sdk.md, "The UI kit and theming") over the
  // stock --color-* fallbacks, and leaves the background to the host pane.
  term: 'display:flex;flex-direction:column;border:1px solid var(--ui-stroke-secondary, var(--color-border, var(--dt-border)));border-radius:8px;overflow:hidden',
  termBar: 'padding:6px 12px;border-bottom:1px solid var(--ui-stroke-secondary, var(--color-border, var(--dt-border)));color:var(--ui-text-secondary, var(--color-muted-foreground));font-size:0.8125rem;font-weight:600',
  termOut: 'margin:0;padding:10px 12px;min-height:160px;max-height:360px;overflow:auto;white-space:pre-wrap;word-break:break-all;font-family:var(--font-mono, ui-monospace, monospace);font-size:0.8125rem;outline:none',
  layout: 'display:flex;align-items:flex-start;gap:12px',
  grip: 'flex:0 0 6px;align-self:stretch;min-height:160px;border-radius:3px;cursor:col-resize;background:var(--color-border, var(--dt-border))',
  // R2-03 C10: as tall as the page's own scroller shows it. The stock shell puts the page in a card that ends above its status
  // bar, so the page's content box is 96px shorter than the viewport; a column, so the consoles can fill that height.
  dock: 'flex:0 0 auto;position:sticky;top:0;max-width:70%;max-height:calc(100vh - 96px);overflow:auto;display:flex;flex-direction:column',
  single: 'display:flex;flex-direction:column;gap:12px;height:100%',
  area: 'display:flex;flex-direction:column;flex:1 1 auto;min-height:0',
  termFullOut: 'margin:0;padding:10px 12px;flex:1 1 auto;min-height:240px;overflow:auto;white-space:pre-wrap;word-break:break-all;font-family:var(--font-mono, ui-monospace, monospace);font-size:0.8125rem;outline:none'
}

// R2-04 P1: keep the editor in the visible pane while the inventory columns scroll behind it.
const MACHINE_PANEL = S.panelIn + ';position:sticky;left:0;box-sizing:border-box;max-width:100cqi'
const CRED_BOX_STYLE = S.panelIn + ';border-top:1px solid var(--color-border, var(--dt-border))'
// R2-04 T1: the Add team form, inset in the Teams card as an inline row is in a table
const TEAM_ADD_STYLE = S.panelIn + ';border:1px solid var(--color-border, var(--dt-border));border-radius:8px;background:var(--color-muted, var(--dt-muted))'

function st(tag, style, text, attrs) { const e = el(tag, attrs, text); e.setAttribute('style', style); return e }

// Confirm boxes render next to the control that opened them: anchors[key] is that control's current element, and a
// re-render of it (refresh, health push) re-places any box still waiting for an answer.
function createPrompts() {
  const anchors = {}, pending = []
  return {
    anchors: anchors,
    // shown where it was asked for: a button near the edge must not leave its confirm off screen
    place(key, box) { pending.push({ key: key, box: box }); anchors[key].after(box); box.scrollIntoView({ block: 'nearest' }) },
    // R2-04 P1: a form closed by its own Cancel, or with its row, owes no answer; a box that already left is not counted twice
    drop(box) { const i = pending.findIndex(p => p.box === box); if (i >= 0) pending.splice(i, 1); box.remove() },
    answer(box, resolve, v) { this.drop(box); resolve(v) },
    restore() { pending.forEach(p => { const a = anchors[p.key]; if (a && a.isConnected && !p.box.isConnected) a.after(p.box) }) }
  }
}

function confirmDialog(prompts, key, entityId, alias) {
  return new Promise(resolve => {
    const box = st('div', S.notice + ';display:flex;align-items:center;gap:12px;flex-wrap:wrap', null, { class: 'horos-dialog', role: 'dialog', 'data-testid': 'horos-confirm' })
    box.appendChild(el('p', {}, 'Open a console session to ' + entityId + ' (ssh alias ' + alias + ')?'))
    const ok = st('button', S.btn, 'Confirm', { type: 'button', 'data-testid': 'horos-confirm-ok' })
    const no = st('button', S.btnGhost, 'Cancel', { type: 'button', 'data-testid': 'horos-confirm-cancel' })
    ok.addEventListener('click', () => prompts.answer(box, resolve, true))
    no.addEventListener('click', () => prompts.answer(box, resolve, false))
    box.appendChild(ok); box.appendChild(no); prompts.place(key, box)
  })
}

async function mintPluginTicket(f) {
  const r = await f('/api/webapp/socket-ticket?socket=plugin&plugin=' + encodeURIComponent(PLUGIN),
    { method: 'POST', credentials: 'same-origin' })
  if (r.status === 404) { const u = new Error('plugin sockets unavailable'); u.unavailable = true; throw u }
  if (!r.ok) { const e = new Error('socket-ticket ' + r.status); e.status = r.status; throw e }
  const t = (await r.json()).ticket
  if (typeof t !== 'string' || !t) throw new Error('socket-ticket: no ticket')
  return t
}

function dialPluginSocket(WS, loc, ticket) {
  const url = (loc.protocol === 'https:' ? 'wss:' : 'ws:') + '//' + loc.host + API + '/console/ws'
  return new WS(url, ['hermes-plugin-v1', 'hermes-plugin-ticket.' + ticket])
}

// One console pane: titled with its machine and session id, owns its Close; the docked one adds Pop out. `full` is the
// pop-out page's single full-height pane.
function makePane(ent, sid, full) {
  const short = sid.slice(0, 8)
  const c = { pane: st('div', S.term + (full ? ';flex:1 1 auto;min-height:0' : ''), null, { class: 'horos-term', role: 'tabpanel', 'data-testid': 'horos-term', 'data-session': sid }) }
  // The title and its status wrap beside the buttons, which keep their row at the trailing edge. Where the pane is too narrow
  // for both (a phone; a refusal's sentence in a narrow dock) the buttons go under the text.
  const label = st('span', 'flex:1 1 6rem;min-width:0', 'Terminal: ' + ent.machine + ' \u2014 session ' + short + ' \u2014 ', { title: sid })
  c.status = el('span', { 'data-testid': 'horos-status' }, 'connecting\u2026')
  label.appendChild(c.status)
  c.closeBtn = st('button', S.btnGhost, 'Close', { type: 'button', 'data-testid': 'horos-term-close', 'aria-label': 'Close console ' + ent.machine + ' session ' + short })
  const btns = st('div', S.actions + ';flex:0 0 auto;margin-left:auto')
  if (!full) {
    c.popBtn = st('button', S.btnGhost, 'Pop out', { type: 'button', 'data-testid': 'horos-term-popout', 'aria-label': 'Pop out console ' + ent.machine + ' session ' + short + ' to a new tab' })
    btns.appendChild(c.popBtn)
  }
  btns.appendChild(c.closeBtn)
  const tb = st('div', S.termBar + ';display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:12px')
  tb.appendChild(label); tb.appendChild(btns)
  c.out = st('pre', full ? S.termFullOut : S.termOut, null, { 'data-testid': 'horos-out', tabindex: '0', 'aria-label': 'Terminal output for ' + ent.machine + ' session ' + short + '; type here to send input' })
  c.pane.appendChild(tb); c.pane.appendChild(c.out)
  return c
}

// The dock: a resizable panel to the right of the inventory (grip drags, or Left/Right keys), hidden while no console is
// open. Width is kept per user through ctx.storage. Not PANES_AREA: see docs/sdk-review/audit-desktop.md (Console dock).
function createDock(layout, g, ctx) {
  const grip = st('div', S.grip, null, { role: 'separator', 'aria-orientation': 'vertical', 'aria-label': 'Resize consoles', tabindex: '0', 'data-testid': 'horos-dock-grip' })
  const pane = st('aside', S.dock, null, { 'data-testid': 'horos-dock', 'aria-label': 'Consoles dock' })
  let width = ctx.storage.get(DOCK_WIDTH, DOCK_DEFAULT), shown = false, drag = null
  function paint() {
    const off = shown ? '' : ';display:none'
    pane.setAttribute('style', S.dock + ';width:' + width + 'px' + off)
    grip.setAttribute('style', S.grip + off)
    grip.setAttribute('aria-valuenow', String(width))
  }
  function size(w) { width = Math.max(DOCK_MIN, Math.min(Math.max(DOCK_MIN, (g.innerWidth || 1200) - 360), Math.round(w))); paint() }
  function stopDrag() {
    if (!drag) return
    g.document.removeEventListener('pointermove', drag.move); g.document.removeEventListener('pointerup', drag.up); drag = null
  }
  grip.addEventListener('pointerdown', ev => {
    stopDrag()
    const x0 = ev.clientX, w0 = width
    drag = { move: e => size(w0 + x0 - e.clientX), up: () => { stopDrag(); ctx.storage.set(DOCK_WIDTH, width) } }
    g.document.addEventListener('pointermove', drag.move); g.document.addEventListener('pointerup', drag.up)
    ev.preventDefault()
  })
  grip.addEventListener('keydown', ev => {
    const d = ev.key === 'ArrowLeft' ? 24 : ev.key === 'ArrowRight' ? -24 : 0
    if (!d) return
    ev.preventDefault(); size(width + d); ctx.storage.set(DOCK_WIDTH, width)
  })
  layout.appendChild(grip); layout.appendChild(pane); paint()
  return { el: pane, show(on) { shown = on; paint() }, dispose: stopDrag }
}

// The Consoles area, inside the dock: one pane per open session (tabs, or with Split view every pane at once, sharing the
// dock's height). Every pane is titled with its machine and session id, owns its socket and its Close button; adding one
// never touches another.
function createConsoles(dock) {
  const root = st('section', S.consoles, null, { 'data-testid': 'horos-consoles', 'aria-label': 'Consoles' })
  const head = st('div', S.panelHead)
  head.appendChild(st('h3', S.h3, 'Consoles'))
  const bar = st('div', S.bar)
  const tabs = st('div', S.bar, null, { role: 'tablist', 'aria-label': 'Open consoles' })
  const splitBtn = st('button', S.btnGhost, 'Split view', { type: 'button', 'aria-pressed': 'false', 'data-testid': 'horos-split' })
  bar.appendChild(tabs); bar.appendChild(splitBtn); head.appendChild(bar)
  const body = el('div')
  root.appendChild(head); root.appendChild(body); dock.el.appendChild(root)
  const open = []
  let active = null, split = false
  function render() {
    dock.show(open.length > 0)
    root.setAttribute('style', S.consoles + (split ? ';' + S.fill : ''))
    body.setAttribute('style', split ? S.grid + ';' + S.fill : S.stack)
    splitBtn.setAttribute('aria-pressed', String(split))
    open.forEach(c => {
      c.pane.setAttribute('style', S.term + (split ? ';min-width:0;min-height:0' : c === active ? '' : ';display:none'))
      c.out.setAttribute('style', S.termOut + (split ? ';' + S.splitOut : ''))
      c.tab.setAttribute('aria-selected', String(c === active))
      c.tab.setAttribute('style', c === active ? S.btn : S.btnGhost)
    })
    // once every pane has its share of the dock: one that just shrank keeps its last line in view
    if (split) open.forEach(c => { c.out.scrollTop = c.out.scrollHeight })
  }
  splitBtn.addEventListener('click', () => { split = !split; render() })
  render()
  return {
    add(ent, sid) {
      const short = sid.slice(0, 8)
      const c = makePane(ent, sid, false)
      body.appendChild(c.pane)
      c.tab = st('button', S.btnGhost, ent.machine + ' \u00b7 ' + short, { type: 'button', role: 'tab', 'data-testid': 'horos-tab' })
      c.tab.addEventListener('click', () => { active = c; render(); c.out.focus() })
      tabs.appendChild(c.tab)
      c.remove = () => {
        c.pane.remove(); c.tab.remove()
        open.splice(open.indexOf(c), 1)
        if (active === c) active = open[open.length - 1] || null
        render()
      }
      open.push(c); active = c; render()
      return c
    }
  }
}

// The pop-out page's console: one full-height pane, no tabs.
function createSingleConsole(mount) {
  return { add(ent, sid) { const c = makePane(ent, sid, true); c.remove = () => c.pane.remove(); mount.appendChild(c.pane); return c } }
}

// What a refusal reads as. A sentence is the route's own text and is shown as it is; only a bare token (contact_never) is
// spaced out, and the two destination tokens have their sentence.
function reasonText(d) { return d === 'destination_changed' ? DEST_CHANGED : d === 'destination_unresolved' ? DEST_UNRESOLVED : /\s/.test(d) ? d : d.replace(/_/g, ' ') }

// opts.prompts/opts.anchor place the Confirm next to its control; opts.popOut(entity) (docked panes only) opens the machine's
// console route in a new tab. opts.consoles gets one pane per confirmed click; opts.onFreed() runs once when that session's slot is free again
// (pane closed, or the session ended), so the page can lift a limit refusal. opts.later is ctx.setTimeout (returns its
// disposer) and opts.track(close) registers the pane's socket teardown for ctx.onDispose (returns its untrack).
// The socket stays the ticketed plugin socket, not ctx.socket: ctx.socket authenticates with the bridge token/native
// grant, which the nonce route refuses by design (cookie-only rule), and carries no raw PTY bytes.
async function openSsh(opts) {
  const btn = (opts.entity.buttons || []).filter(b => b.kind === 'ssh' && b.enabled)[0]
  if (!btn) return { ok: false, reason: 'no_button' }
  const go = await confirmDialog(opts.prompts, opts.anchor, opts.entity.id, btn.alias)
  if (!go) return { ok: false, reason: 'cancelled' }
  let ticket // minted first: a surface without plugin tickets (404) must not even get a nonce
  try { ticket = await opts.mintTicket() } catch (e) { return { ok: false, reason: (e && e.unavailable) ? 'sockets_unavailable' : 'socket_failed' } }
  const res = await opts.fetch(API + '/console/' + encodeURIComponent(opts.entity.id) + '/nonce', {
    method: 'POST', credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ confirm: true })
  })
  if (!res.ok) {
    let detail = ''
    try { detail = (await res.json()).detail } catch (e) { /* no body */ }
    return { ok: false, reason: 'nonce_' + res.status, detail: detail }
  }
  const made = await res.json() // this click's own nonce and the session id its audit lines will carry
  const nonce = made.nonce
  let ws = opts.dial(ticket)
  ws.binaryType = 'arraybuffer'
  const sess = opts.consoles.add(opts.entity, made.session_id)
  const status = sess.status, out = sess.out
  const dec = new TextDecoder()
  let closed = false, freed = false, cancelRetry = null
  const teardown = () => { closed = true; if (cancelRetry) cancelRetry(); ws.close() }
  const untrack = opts.track(teardown)
  const free = () => { if (!freed) { freed = true; untrack(); opts.onFreed() } }
  // Bounded reconnect: max 3 retries at 2s/4s/8s, only while this pane is still mounted and not closed by the user. A close
  // with an application code is not a drop: the server refused this nonce (4403 destination_changed), which is said and
  // never dialled again.
  let retries = 0
  function attach(sock) {
    sock.onopen = () => { sock.send(JSON.stringify({ nonce: nonce })); status.textContent = 'connected: ' + opts.entity.id }
    sock.onmessage = ev => {
      if (typeof ev.data === 'string') {
        try { const m = JSON.parse(ev.data); if ('exit' in m) { status.textContent = 'session ended (exit ' + m.exit + ')'; free() } } catch (e) { /* ignore */ }
        return
      }
      out.textContent += stripAnsi(dec.decode(ev.data))
      out.scrollTop = out.scrollHeight
    }
    sock.onclose = ev => {
      if (closed || /ended/.test(status.textContent)) return
      if (ev.code >= 4000) { status.textContent = 'refused: ' + reasonText(ev.reason || String(ev.code)); free(); return }
      if (retries < 3 && sess.pane.isConnected) {
        const delay = 2000 * Math.pow(2, retries); retries += 1
        status.textContent = 'closed (' + ev.code + '), retrying\u2026'
        cancelRetry = opts.later(() => { cancelRetry = null; if (!closed && sess.pane.isConnected) { ws = opts.dial(ticket); attach(ws) } }, delay)
      } else { status.textContent = 'closed (' + ev.code + ')'; free() }
    }
  }
  attach(ws)
  sess.closeBtn.addEventListener('click', () => { teardown(); sess.remove(); free() })
  if (sess.popBtn) sess.popBtn.addEventListener('click', () => { teardown(); sess.remove(); free(); opts.popOut(opts.entity) })
  out.addEventListener('keydown', e => {
    let data = null
    if (e.key.length === 1 && !e.ctrlKey && !e.metaKey) data = e.key
    else if (e.key === 'Enter') data = '\r'
    else if (e.key === 'Backspace') data = '\x7f'
    else if (e.key === 'Tab') data = '\t'
    else if (e.ctrlKey && e.key.length === 1) data = String.fromCharCode(e.key.toUpperCase().charCodeAt(0) - 64)
    if (data !== null) { e.preventDefault(); ws.send(data) }
  })
  out.focus()
  return { ok: true, ws: ws, pane: sess.pane, sessionId: made.session_id }
}

// Pop out hands the machine to the new tab in the query, not the hash: the stock webapp routes a cold load before
// plugins register, so it drops any plugin route (even #/horos) and lands on #/, but keeps location.search.
// The new tab's register() takes it (takePopIn) and navigates to the console route, which asks for its own
// Confirm, nonce and session; the parameter only selects the machine.
const POP_PARAM = 'horos_console'
const POP_RE = new RegExp('([?&])' + POP_PARAM + '=([^&]*)&?')
function consoleUrl(loc, id) { return loc.pathname + (loc.search ? loc.search + '&' : '?') + POP_PARAM + '=' + encodeURIComponent(id) + '#/' }
function takePopIn(g, ctx) {
  const m = POP_RE.exec(g.location.search || '')
  if (!m) return
  g.history.replaceState(null, '', g.location.pathname + g.location.search.replace(POP_RE, '$1').replace(/[?&]$/, '') + g.location.hash)
  ctx.setTimeout(() => host.navigate(CONSOLE_PATH + '?machine=' + m[2]), 0)  // after this tick's route registration
}

// Why a machine's ssh Console button is off (empty when it is usable); shared by the inline button and the pop-out route.
function consoleWhy(b, surface, limit) { return !b.enabled ? (b.reason || '') : (!surface.supported ? surface.reason : (limit || '')) }

// The visible text for a refused openSsh result (null when there is nothing to show).
function refusalText(res) {
  if (res.reason === 'sockets_unavailable') return NO_SOCKETS
  if (res.reason === 'nonce_429') return AT_LIMIT + ' (' + String(res.detail || 'too_many_sessions').replace(/_/g, ' ') + ')'
  if (res.reason === 'socket_failed') return 'Console could not open: the socket ticket was refused'
  if (/^nonce_/.test(res.reason)) return 'Console refused: ' + reasonText(String(res.detail || res.reason))
  return null
}

// ---- health display ---------------------------------------------------------------------------------
const STATUS_LABEL = { up: 'Up', down: 'Down', unknown: 'Unknown', 'not-monitored': 'Not monitored' }

function when(at) {
  if (typeof at !== 'number') return 'never'
  try { return new Date(at * 1000).toLocaleString() } catch (e) { return String(at) }
}

function badge(status) {
  const s = STATUS_LABEL[status] ? status : 'unknown'
  const b = st('span', S.badge, null, { 'data-testid': 'horos-health', 'data-status': s })
  b.appendChild(st('span', s === 'up' ? S.dotUp : s === 'down' ? S.dotDown : S.dotMuted, s === 'up' ? '\u25CF' : s === 'down' ? '\u25A0' : '\u25CB', { 'aria-hidden': 'true' }))
  b.appendChild(el('span', {}, STATUS_LABEL[s]))
  return b
}

function healthOf(ent) { return ent.health || { status: ent.contact === 'never' ? 'not-monitored' : 'unknown', history: [] } }

function latencyText(h) { return typeof h.latency_ms === 'number' ? h.latency_ms + ' ms' : '\u2014' }

function field(label, node) {
  const row = st('label', 'display:flex;flex-direction:column;gap:2px;min-width:0')
  row.appendChild(st('span', S.dt, label))
  row.appendChild(node)
  return row
}

// R2-04 P1: (re)fill a select: a picker that is open when its list is read takes it in place
function setOptions(s, options, value) {
  s.textContent = ''
  options.forEach(o => { const opt = el('option', { value: o[0] }, o[1]); if (o[0] === value) opt.setAttribute('selected', 'selected'); s.appendChild(opt) })
  s.value = value
}

function select(options, value, testid, label) {
  const s = st('select', S.field, null, { 'data-testid': testid, 'aria-label': label })
  setOptions(s, options, value)
  return s
}

function button(label, style, testid, onClick, why) {
  const b = st('button', style, label, { type: 'button', 'data-testid': testid })
  if (why) { b.disabled = true; b.title = why; b.setAttribute('style', style + ';' + S.btnOff) } else b.addEventListener('click', onClick)
  return b
}

// ---- resource display (R2-03 C11) ---------------------------------------------------------------------
// The collapsed row's fill bars and the Agent panel's series charts and disk bars, from the agent's stats samples.
// A percent is ok below 70, warn below 90 and crit from 90, judged on the one-decimal number that is shown. Colour is
// never the only cue: the level's word rides in every title and label, and stands beside a panel bar that is not ok.
const LEVEL_WORD = { ok: 'ok', warn: 'warning', crit: 'critical' }
// ok and warn are the stock design system's success and warning inks (its ds-success / ds-warning utilities resolve to
// these same pairs); crit is the page's destructive.
const LEVEL_INK = {
  ok: 'var(--portal-status-online, var(--ui-green))',
  warn: 'var(--portal-status-attention, var(--ui-status-warning))',
  crit: 'var(--color-destructive, var(--dt-destructive))'
}
const STALE_INK = 'var(--color-muted-foreground)' // a reading that is not current keeps its length and drops its level colour
const BYTE_UNITS = ['B', 'KiB', 'MiB', 'GiB', 'TiB']
const SVG_NS = 'http://www.w3.org/2000/svg'
const PLOT_W = 600, PLOT_PAD = 2 // viewBox units: x spans the window, y is 100 minus the percent, padded so a stroke at 0 or 100 is whole
const GUIDES = [[70, 'warn'], [90, 'crit']]

function levelOf(p) { return p >= 90 ? 'crit' : p >= 70 ? 'warn' : 'ok' }
function pctOf(used, total) { return typeof used === 'number' && total > 0 ? 100 * used / total : null }
function fullest(disks) { return (disks || []).slice().sort((a, b) => (b.pct_used || 0) - (a.pct_used || 0)) }

function bytes(n) { // binary units, one decimal
  if (typeof n !== 'number') return '\u2014'
  let i = 0
  while (n >= 1023.95 && i < BYTE_UNITS.length - 1) { n /= 1024; i += 1 }
  return (i ? n.toFixed(1) : String(n)) + ' ' + BYTE_UNITS[i]
}
function amount(used, total) { return bytes(used) + ' / ' + bytes(total) }

function span(s) { return s < 90 ? Math.round(s) + ' s' : s < 5400 ? Math.round(s / 60) + ' min' : s < 172800 ? (s / 3600).toFixed(1) + ' h' : Math.round(s / 86400) + ' d' }
function age(at) { return typeof at === 'number' ? span(Math.max(0, Date.now() / 1000 - at)) : 'an unknown time' }

function svgEl(tag, attrs) {
  const e = document.createElementNS(SVG_NS, tag)
  Object.keys(attrs).forEach(k => e.setAttribute(k, attrs[k]))
  return e
}

// One fill bar: the track, and a fill as long as the percent in the given ink.
function fillBar(style, p, ink) {
  const track = st('span', style, null, { 'aria-hidden': 'true' })
  track.appendChild(st('span', S.barFill + ';width:' + Math.min(100, Math.max(0, p)) + '%;background:' + ink))
  return track
}

function meter(kind, short, name, value, detail, old) {
  const p = value.toFixed(1), lvl = levelOf(Number(p)), text = name + ' ' + p + '% (' + LEVEL_WORD[lvl] + ')'
  const m = st('div', S.meter, null, { 'data-testid': 'horos-meter', 'data-kind': kind, 'data-pct': p, 'data-level': lvl, role: 'meter',
    'aria-valuenow': p, 'aria-valuemin': '0', 'aria-valuemax': '100', 'aria-label': text, title: text + detail + old })
  if (old) m.setAttribute('data-stale', 'true')
  m.appendChild(el('span', {}, short)); m.appendChild(fillBar(S.barTrack, Number(p), old ? STALE_INK : LEVEL_INK[lvl]))
  return m
}

// The collapsed row's Resources cell: CPU, memory and the fullest disk of the last agent sample (health.stats); null
// without a sample. Off "up" the sample is not current: the bars are muted and the title says how old it is.
function meters(h) {
  const s = h.stats
  if (!s) return null
  const old = h.status === 'up' ? '' : '; last sample ' + age(h.stats_at != null ? h.stats_at : s.ts) + ' ago'
  const box = st('div', S.meters), mem = s.mem ? pctOf(s.mem.used, s.mem.total) : null, dk = fullest(s.disks)[0]
  if (s.cpu && typeof s.cpu.total_pct === 'number') box.appendChild(meter('cpu', 'CPU', 'CPU', s.cpu.total_pct, '', old))
  if (mem != null) box.appendChild(meter('mem', 'Mem', 'Memory', mem, ': ' + amount(s.mem.used, s.mem.total), old))
  if (dk && typeof dk.pct_used === 'number') box.appendChild(meter('disk', 'Disk', 'Disk ' + dk.mount, dk.pct_used, ': ' + amount(dk.used, dk.total), old))
  return box.children.length ? box : null
}

// One series chart of the Agent panel (cpu or mem of the stats route's series): the current value as text, min / avg / max
// and the span of the window, and a 0-100 % plot with the 70 and 90 % guides. A null value, or a hole in time of more
// than three typical steps, breaks the line: a gap is never drawn as zero or bridged. Under two points nothing is plotted.
function chart(kind, name, series, value, detail, old) {
  const pts = (series || []).filter(p => typeof p[kind] === 'number')
  const shown = typeof value === 'number' ? value.toFixed(1) : null, lvl = shown == null ? 'ok' : levelOf(Number(shown))
  const now = shown == null ? '\u2014' : shown + '%'
  let facts = null
  if (pts.length > 1) {
    const vals = pts.map(p => p[kind]), win = span(pts[pts.length - 1].t - pts[0].t)
    facts = ['min ' + Math.min.apply(null, vals).toFixed(1) + '%', 'avg ' + (vals.reduce((a, b) => a + b, 0) / vals.length).toFixed(1) + '%',
      'max ' + Math.max.apply(null, vals).toFixed(1) + '%', old ? win + ', ended ' + old + ' ago' : 'last ' + win]
  }
  const box = st('div', S.chart), head = st('div', S.chartHead)
  head.appendChild(st('span', 'font-weight:600', name))
  head.appendChild(st('span', S.chartValue, now, { 'data-testid': 'horos-agent-' + kind }))
  if (lvl !== 'ok') head.appendChild(st('span', 'font-weight:600', LEVEL_WORD[lvl]))
  if (detail) head.appendChild(st('span', S.why + ';' + S.num, detail))
  box.appendChild(head)
  const sv = svgEl('svg', { 'data-testid': 'horos-chart-' + kind, 'data-points': String(pts.length), 'data-level': lvl, role: 'img',
    'aria-label': name + ' ' + now + (shown == null ? '' : ' (' + LEVEL_WORD[lvl] + ')') + ', ' + (facts ? facts.join(', ') : 'collecting history'),
    viewBox: '0 ' + -PLOT_PAD + ' ' + PLOT_W + ' ' + (100 + 2 * PLOT_PAD), preserveAspectRatio: 'none', style: S.plot + ';color:' + (old ? STALE_INK : LEVEL_INK[lvl]) })
  sv.appendChild(svgEl('line', { x1: '0', y1: '100', x2: String(PLOT_W), y2: '100', stroke: 'currentColor', 'vector-effect': 'non-scaling-stroke', style: 'color:' + AXIS_INK }))
  GUIDES.forEach(g => sv.appendChild(svgEl('line', { x1: '0', y1: String(100 - g[0]), x2: String(PLOT_W), y2: String(100 - g[0]), stroke: 'currentColor',
    'stroke-dasharray': '3 3', 'vector-effect': 'non-scaling-stroke', style: 'color:' + LEVEL_INK[g[1]] })))
  if (facts) {
    const t0 = pts[0].t, dt = pts[pts.length - 1].t - t0
    const steps = pts.slice(1).map((p, i) => p.t - pts[i].t).sort((a, b) => a - b), hole = 3 * steps[steps.length >> 1]
    const x = p => ((p.t - t0) / dt * PLOT_W).toFixed(1), y = p => (100 - p[kind]).toFixed(1)
    const runs = []
    let run = null, prev = null
    series.forEach(p => {
      if (typeof p[kind] !== 'number') { run = null; return }
      if (!run || p.t - prev.t > hole) runs.push(run = [])
      run.push(p); prev = p
    })
    let line = '', area = '', dots = ''
    runs.forEach(r => {
      const path = r.map(p => x(p) + ',' + y(p)).join('L')
      line += 'M' + path
      if (r.length > 1) area += 'M' + x(r[0]) + ',100L' + path + 'L' + x(r[r.length - 1]) + ',100Z'
      else dots += 'M' + path + 'h0' // a sample alone between two gaps: a dot, since a line needs two
    })
    if (area) sv.appendChild(svgEl('path', { 'data-part': 'area', d: area, fill: 'currentColor', 'fill-opacity': '0.16' }))
    sv.appendChild(svgEl('path', { 'data-part': 'line', d: line, fill: 'none', stroke: 'currentColor', 'stroke-width': '1.5', 'stroke-linejoin': 'round', 'stroke-linecap': 'round', 'vector-effect': 'non-scaling-stroke' }))
    if (dots) sv.appendChild(svgEl('path', { 'data-part': 'dots', d: dots, fill: 'none', stroke: 'currentColor', 'stroke-width': '4', 'stroke-linecap': 'round', 'vector-effect': 'non-scaling-stroke' }))
  }
  const plot = st('div', S.plotBox)
  GUIDES.forEach(g => plot.appendChild(st('span', S.tick + ';top:' + (100 * (100 - g[0] + PLOT_PAD) / (100 + 2 * PLOT_PAD)).toFixed(2) + '%', g[0] + '%', { 'aria-hidden': 'true' })))
  plot.appendChild(sv); box.appendChild(plot)
  // under the plot, in a line that is always there (the plots of two charts stay level): the window's facts, or that there is none yet
  box.appendChild(facts ? st('p', S.why + ';' + S.caption, facts.join(' \u00b7 '))
    : st('p', S.why + ';' + S.caption, 'collecting history\u2026', { 'data-testid': 'horos-chart-collecting' }))
  return box
}

// One labelled bar of the panel (a disk, a GPU's memory): name, bar, "% used", used / total and, past ok, the level in words.
function usageRow(testid, name, p, used, total, old) {
  const shown = typeof p === 'number' ? p.toFixed(1) : null, lvl = shown == null ? null : levelOf(Number(shown))
  const row = st('div', 'display:contents', null, { 'data-testid': testid })
  if (lvl) row.setAttribute('data-level', lvl)
  row.appendChild(st('span', S.dd, name))
  row.appendChild(fillBar(S.barTrack + ';height:8px', lvl ? Number(shown) : 0, lvl && !old ? LEVEL_INK[lvl] : STALE_INK))
  row.appendChild(st('span', S.num + ';text-align:right', shown == null ? '\u2014' : shown + '% used'))
  row.appendChild(st('span', S.why + ';' + S.num, amount(used, total)))
  row.appendChild(st('span', 'font-weight:600', lvl && lvl !== 'ok' ? LEVEL_WORD[lvl] : ''))
  return row
}

function usage(title, rows) {
  const g = st('div', 'display:flex;flex-direction:column;gap:6px'), grid = st('div', S.usage)
  g.appendChild(st('h4', S.h3 + ';font-size:0.875rem', title))
  rows.forEach(r => grid.appendChild(r))
  g.appendChild(grid)
  return g
}

// The Agent panel's stats (spec 9.3): CPU and memory as series charts, then a bar per disk, fullest first, and per GPU.
// `up` is the machine's health: off it the sample is not current, which the panel says and the bars and lines show muted.
function agentStats(d, up) {
  const s = d.sample, old = up ? '' : age(d.last_heartbeat != null ? d.last_heartbeat : s.ts)
  const sw = st('div', S.stack + ';margin-top:4px', null, { 'data-testid': 'horos-agent-stats' })
  if (old) {
    sw.setAttribute('data-stale', 'true')
    sw.appendChild(st('p', S.why, 'Not current: the machine is not up. Last sample ' + old + ' ago.', { 'data-testid': 'horos-agent-stale' }))
  }
  const charts = st('div', S.charts)
  if (s.cpu) charts.appendChild(chart('cpu', 'CPU', d.series, s.cpu.total_pct, '', old))
  if (s.mem) charts.appendChild(chart('mem', 'Memory', d.series, pctOf(s.mem.used, s.mem.total), amount(s.mem.used, s.mem.total), old))
  if (charts.children.length) sw.appendChild(charts)
  const disks = fullest(s.disks).map(dk => {
    const row = usageRow('horos-agent-disk', dk.mount, dk.pct_used, dk.used, dk.total, old)
    row.setAttribute('data-pct', String(dk.pct_used == null ? '' : dk.pct_used))
    return row
  })
  if (disks.length) sw.appendChild(usage('Disks', disks))
  const gpus = (s.gpus || []).map(gp => usageRow('horos-agent-gpu', gp.name || gp.model || '\u2014', pctOf(gp.mem_used, gp.mem_total), gp.mem_used, gp.mem_total, old))
  if (gpus.length) sw.appendChild(usage('GPU memory', gpus))
  return sw
}

// ---- the page ------------------------------------------------------------------------------------------
async function start(list, dock, g, ctx) {
  const f = g.fetch.bind(g)
  const state = { data: { entities: [] }, q: '', board: '', type: '', selected: null, surface: { supported: true }, msg: null, busy: {}, form: null, retiring: null, limit: null, dead: false, timer: null, policy: null, agentStats: null, agentTimer: null, agentBox: null, creds: null, credStatus: '', credKind: '', credLevel: '', credPlan: {}, credRows: {}, credBoxes: {}, credVault: {}, vault: null, teams: null, teamsErr: null, teamsOpen: false, teamForm: null, perms: null, permsErr: null, permsOpen: false, permEdit: null, oob: {}, oobBusy: {}, hosts: null, bindings: null, sub: null }
  const json = { 'Content-Type': 'application/json' }

  async function call(method, path, body) {
    const o = { method: method, credentials: 'same-origin' }
    if (body !== undefined) { o.headers = json; o.body = JSON.stringify(body) }
    const r = await f(API + path, o)
    let j = null
    try { j = await r.json() } catch (e) { /* no body */ }
    return { ok: r.ok, status: r.status, body: j }
  }

  // the static frame is built once so typing in the search box never loses focus
  list.textContent = ''
  list.setAttribute('style', S.wrap + ';flex:1 1 0;min-width:0')
  const head = st('div', S.head)
  const heading = el('div')
  heading.appendChild(st('h2', S.title, 'Horos'))
  heading.appendChild(st('p', S.lead, 'Machines in the inventory, their health, and Console. Console opens a session only after you confirm.'))
  head.appendChild(heading)
  list.appendChild(head)
  const unsupported = el('div'), toolbar = st('div', S.bar), msgBox = el('div'), formBox = el('div'), tableBox = el('div')
  const credBox = el('div')
  const teamBox = st('div', 'display:none', null, { 'data-testid': 'horos-teams-box' }) // R2-04 T1: closed, it takes no room (not even a gap)
  const permBox = st('div', 'display:none', null, { 'data-testid': 'horos-perms-box' })
  ;[unsupported, toolbar, msgBox, formBox, teamBox, permBox, tableBox, credBox].forEach(n => list.appendChild(n))
  const consoles = createConsoles(dock)
  const prompts = createPrompts()
  const live = new Set() // teardown of every open pane's socket; ctx.onDispose (via dispose) closes them all

  // Issue #1: one persistent full-width row holds the open machine's details or edit form directly under its
  // row. renderTable only re-places it, so an open form keeps its typing and focus across list refreshes.
  const inlineCell = st('td', S.inlineCell, null, { colspan: String(COLUMNS.length) })
  const inlineRow = el('tr', { 'data-testid': 'horos-inline' })
  inlineRow.appendChild(inlineCell)
  inlineRow.addEventListener('keydown', ev => { if (ev.key === 'Escape') closeInline() })
  let chevs = {}
  let rowEls = {} // the clicked row's <tr> per machine, so a tall inline row can pin it to the top

  const search = st('input', S.field + ';flex:1 1 220px', null, { type: 'search', placeholder: 'Search machines', 'aria-label': 'Search machines', 'data-testid': 'horos-search' })
  const boardSel = el('div'), typeSel = el('div')
  toolbar.appendChild(search); toolbar.appendChild(boardSel); toolbar.appendChild(typeSel)
  const addBtn = button('Add machine', S.btn, 'horos-add', () => { collapse(); state.form = { kind: 'add' }; renderForm() })
  const refreshBtn = button('Refresh', S.btnGhost, 'horos-refresh', () => { reload() })
  // R2-04 T1: opens the Teams panel under the toolbar; its label carries the team count once the list is read
  const teamsBtn = button('Teams', S.btnGhost, 'horos-teams-toggle', () => { state.teamsOpen = !state.teamsOpen; state.teamForm = null; renderTeams() })
  teamsBtn.setAttribute('aria-expanded', 'false')
  toolbar.appendChild(addBtn); toolbar.appendChild(refreshBtn); toolbar.appendChild(teamsBtn)
  const permsBtn = toolbar.appendChild(button('Agent permissions', S.btnGhost, 'horos-perms-toggle', () => { state.permsOpen = !state.permsOpen; state.permEdit = null; renderPerms(); if (state.permsOpen) fetchPerms() }))
  permsBtn.setAttribute('aria-expanded', 'false')
  search.addEventListener('input', () => { state.q = search.value || ''; renderTable() })

  // The message line sits under the toolbar, so an error is brought into view: a click whose confirm has gone leaves nothing
  // else on screen to say how it ended. A form that repeats the refusal brings its own line back into view (refuse).
  function say(kind, text) {
    state.msg = text ? { kind: kind, text: text } : null
    renderMsg()
    if (kind === 'error') msgBox.scrollIntoView({ block: 'nearest' })
  }
  function renderMsg() {
    msgBox.textContent = ''
    if (state.msg) msgBox.appendChild(st('p', S.notice, state.msg.text, { role: 'status', 'data-testid': 'horos-msg', 'data-kind': state.msg.kind }))
  }

  function ents() { return state.data.entities || [] }
  function byId(id) { return ents().filter(e => e.id === id)[0] || null }
  function uniq(key) { const seen = {}; ents().forEach(e => { if (e[key]) seen[e[key]] = 1 }); return Object.keys(seen).sort() }

  function renderFilters() {
    boardSel.textContent = ''; typeSel.textContent = ''
    const b = select([['', 'All boards']].concat(uniq('board').map(x => [x, x])), state.board, 'horos-filter-board', 'Filter by board')
    const t = select([['', 'All types']].concat(uniq('type').map(x => [x, x])), state.type, 'horos-filter-type', 'Filter by type')
    b.addEventListener('change', () => { state.board = b.value; renderTable() })
    t.addEventListener('change', () => { state.type = t.value; renderTable() })
    boardSel.appendChild(b); typeSel.appendChild(t)
  }

  function visible() {
    const q = state.q.trim().toLowerCase()
    return ents().filter(e => {
      if (state.board && e.board !== state.board) return false
      if (state.type && e.type !== state.type) return false
      if (!q) return true
      return [e.machine, e.id, e.board, e.type, e.access, e.contact, e.lock].join(' ').toLowerCase().indexOf(q) >= 0
    })
  }

  function consoleControls(ent, host, key) {
    prompts.anchors[key] = host
    ;(ent.buttons || []).forEach(b => {
      if (b.kind === 'ssh') {
        const bt = st('button', S.btn, 'Console', { type: 'button', 'data-testid': 'horos-console-ssh', 'data-alias': b.alias })
        const why = consoleWhy(b, state.surface, state.limit)
        if (why) { bt.disabled = true; bt.title = why; bt.setAttribute('style', S.btn + ';' + S.btnOff); host.appendChild(bt); host.appendChild(st('span', S.why, why)) }
        else { bt.addEventListener('click', () => onSsh(ent, bt, key)); host.appendChild(bt) }
      } else if (b.kind === 'url') {
        host.appendChild(st('a', S.link, 'Console (web)', { href: b.url, target: '_blank', rel: 'noopener noreferrer', 'data-testid': 'horos-console-url' }))
      }
    })
  }

  function checkButton(ent) {
    if (ent.contact === 'never') return null
    const busy = !!state.busy[ent.id]
    return button(busy ? 'Checking\u2026' : 'Check now', S.btnGhost, 'horos-check', () => checkNow(ent), busy ? 'A check is already running' : null)
  }

  // Open/close one machine's inline row (one at a time: state.selected). Neither touches the network.
  function collapse() {
    state.selected = null; state.retiring = null
    stopAgentPoll()
    if (state.form && state.form.kind === 'edit') state.form = null
    renderForm(); renderDetail(); renderTable()
  }
  // A tall inline row (taller than the visible page) cannot fit under its row with block:'nearest':
  // that aligns the inline's bottom and pushes the clicked row off the top. Then pin the clicked row to
  // the top instead, so the row and the top of its details stay visible; short rows keep 'nearest'.
  // The visible height is the nearest scrolling ancestor's (the host shell scrolls the page inside a card,
  // shorter than the window), falling back to the window.
  function visibleHeight(node) {
    for (let p = node.parentElement; p; p = p.parentElement) {
      const oy = g.getComputedStyle(p).overflowY
      if ((oy === 'auto' || oy === 'scroll') && p.scrollHeight > p.clientHeight) return p.clientHeight
    }
    return g.innerHeight || 0
  }
  function scrollInlineIntoView() {
    const tr = state.selected && rowEls[state.selected]
    // the clicked row and its details must fit together; otherwise 'nearest' shows the details and loses the row
    if (tr && tr.offsetHeight + inlineRow.offsetHeight > visibleHeight(inlineRow)) tr.scrollIntoView({ block: 'start' })
    else inlineRow.scrollIntoView({ block: 'nearest' })
  }
  function openInline(id) {
    state.selected = id; state.retiring = null; state.form = null
    renderForm(); renderDetail(); renderTable()
    scrollInlineIntoView()
    inlineCell.children[0].focus({ preventScroll: true }) // a plain focus() re-scrolls the details to the top, hiding the row
  }
  // Collapse, Cancel and Escape land here: focus returns to the row's chevron, kept in view.
  function closeInline() {
    const id = state.selected
    collapse()
    const c = chevs[id]
    if (c) { c.focus(); c.scrollIntoView({ block: 'nearest' }) }
  }

  function renderTable() {
    const live = g.document.activeElement, keep = live && inlineCell.contains(live) ? live : null
    tableBox.textContent = ''
    chevs = {}
    rowEls = {}
    const all = ents()
    if (!all.length) {
      tableBox.appendChild(st('div', S.empty, 'No machines in the inventory yet. Use Add machine to create the first one.', { 'data-testid': 'horos-empty', role: 'status' }))
      return
    }
    const rows = visible()
    if (!rows.length) {
      tableBox.appendChild(st('div', S.empty, 'No machines match this filter. Clear the search or the board/type filters.', { 'data-testid': 'horos-nomatch', role: 'status' }))
      return
    }
    const wrap = st('div', S.tableWrap + ';container-type:inline-size')
    const table = st('table', S.table, null, { 'data-testid': 'horos-table' })
    const hd = el('thead'), hr = el('tr')
    COLUMNS.forEach(h => hr.appendChild(st('th', S.th, h, { scope: 'col', 'data-testid': 'horos-th' })))
    hd.appendChild(hr); table.appendChild(hd)
    const body = el('tbody')
    rows.forEach(ent => {
      const h = healthOf(ent)
      const tr = el('tr', { 'data-entity': ent.id })
      rowEls[ent.id] = tr
      const open = state.selected === ent.id
      const chev = st('button', S.chev, open ? '\u25BE' : '\u25B8', { type: 'button', 'aria-expanded': String(open), 'aria-label': ent.machine + ' details', 'data-testid': 'horos-expand', 'data-entity': ent.id })
      chev.addEventListener('click', () => { if (open) closeInline(); else openInline(ent.id) })
      chevs[ent.id] = chev
      const mc = st('td', S.tdMain + ';white-space:nowrap'); mc.appendChild(chev); mc.appendChild(el('span', {}, ent.machine)); tr.appendChild(mc) // C11: a name stays whole beside the wider table
      ;[ent.board, ent.type + (ent.tagged === false ? ' (untagged)' : ''), ent.access || '\u2014', ent.lock, ent.contact, ent.watched ? 'yes' : 'no'].forEach(v => tr.appendChild(st('td', S.td, v == null ? '\u2014' : v)))
      const hc = st('td', S.td); hc.appendChild(badge(h.status)); tr.appendChild(hc)
      const ms = meters(h), rc = st('td', S.td, ms ? null : '\u2014')
      if (ms) rc.appendChild(ms)
      tr.appendChild(rc)
      tr.appendChild(st('td', S.td, h.status === 'not-monitored' ? '\u2014' : when(h.at) + (h.at ? ' (' + latencyText(h) + ')' : '')))
      const td = st('td', S.td)
      const act = st('div', S.actions)
      act.appendChild(button('Details', S.btnGhost, 'horos-details', () => openInline(ent.id)))
      const cb = checkButton(ent); if (cb) act.appendChild(cb)
      consoleControls(ent, act, 'row:' + ent.id)
      td.appendChild(act); tr.appendChild(td); body.appendChild(tr)
      if (open) body.appendChild(inlineRow)
    })
    table.appendChild(body); wrap.appendChild(table); tableBox.appendChild(wrap)
    prompts.restore()
    if (keep) keep.focus()
  }

  function dlRow(dl, k, v) { const dt = dl.appendChild(st('dt', S.dt, k)), dd = st('dd', S.dd); if (typeof v === 'string') dd.textContent = v; else dd.appendChild(v); dl.appendChild(dd); return dt }

  function renderDetail() {
    if (state.form && state.form.kind === 'edit') return // the edit form owns the inline row
    const live = g.document.activeElement, keep = live && inlineCell.contains(live) ? live : null
    inlineCell.textContent = ''
    subOpeners = {}
    const ent = state.selected && byId(state.selected)
    // R2-04 P1: a form the details opened goes with its row: closed, retired, gone from the list, or another row in its place
    if (state.sub && !(ent && state.sub.id === ent.id)) closeSub()
    if (!ent) { state.selected = null; return }
    const h = healthOf(ent), frozen = ent.lock === 'frozen'
    const p = st('section', MACHINE_PANEL, null, { 'data-testid': 'horos-detail', 'aria-label': 'Details for ' + ent.machine, tabindex: '-1' })
    const top = st('div', S.panelHead)
    top.appendChild(st('h3', S.h3, ent.machine))
    top.appendChild(button('Close', S.btnGhost, 'horos-detail-close', () => closeInline()))
    p.appendChild(top)
    const dl = st('dl', S.dl)
    dlRow(dl, 'Id', ent.id || '\u2014'); dlRow(dl, 'Board', ent.board); dlRow(dl, 'Type', ent.type + (ent.tagged === false ? ' (untagged: treated as production, capped)' : ''))
    dlRow(dl, 'Access', ent.access || '\u2014'); dlRow(dl, 'Lock', ent.lock); dlRow(dl, 'Contact', ent.contact); dlRow(dl, 'Watched', ent.watched ? 'yes' : 'no')
    dlRow(dl, 'Agent ssh', ent.agent_ssh === 'allowed' && frozen ? 'allowed (blocked while frozen)' : ent.agent_ssh || 'blocked')
    // R2-04 T1: only a machine that has notes gets the row, so the details of one without are as short as before
    const notes = ent.notes ? st('div', S.notes, ent.notes, { 'data-testid': 'horos-notes' }) : null
    if (notes) dlRow(dl, 'Notes', notes)
    const refs = ent.vault || []
    dlRow(dl, 'Vault refs', refs.length ? refs.join(', ') + ' (references only; values are never shown)' : 'none (references only; values are never stored or shown here)')
    const cons = (ent.buttons || []).map(b => b.kind === 'ssh' ? 'ssh ' + b.alias + (b.enabled ? '' : ' (' + (b.reason || 'disabled') + ')') : 'web link').join('; ')
    dlRow(dl, 'Console', cons || 'none configured')
    // R2-04 P1: only a machine with bound agents gets the row (as notes), so the details of one without are as short as before
    if (boundOf(ent).length) {
      const line = boundLine(ent)
      // the label sits on the names' own baseline: the row is as tall as its buttons, and taller while Unbind asks
      dlRow(dl, 'Bound agents', line).setAttribute('style', S.dt + ';align-self:baseline')
      line.parentNode.setAttribute('style', S.dd + ';align-self:baseline')
    }
    if ((ent.problems || []).length) dlRow(dl, 'Problems', ent.problems.join('; '))
    if ((ent.warnings || []).length) dlRow(dl, 'Warnings', ent.warnings.join('; '))
    const hb = st('span', S.actions); hb.appendChild(badge(h.status))
    if (h.status === 'not-monitored') hb.appendChild(st('span', S.why, 'contact is never: this machine is not contacted'))
    dlRow(dl, 'Health', hb)
    dlRow(dl, 'Last check', h.status === 'not-monitored' ? '\u2014' : when(h.at))
    dlRow(dl, 'Latency', h.status === 'not-monitored' ? '\u2014' : latencyText(h))
    dlRow(dl, 'Last error', h.error || 'none')
    p.appendChild(dl)
    const hist = (h.history || []).slice(-HISTORY_SHOWN).reverse()
    p.appendChild(st('h3', S.h3 + ';font-size:0.875rem', 'Recent checks'))
    if (!hist.length) p.appendChild(st('p', S.why, 'No checks recorded yet.', { 'data-testid': 'horos-history-empty' }))
    else {
      const g2 = st('div', S.histRow, null, { 'data-testid': 'horos-history' })
      hist.forEach(x => {
        g2.appendChild(el('span', {}, when(x.at))); g2.appendChild(el('span', {}, STATUS_LABEL[x.status] || x.status))
        g2.appendChild(el('span', {}, latencyText(x))); g2.appendChild(st('span', S.why, x.error || ''))
      })
      p.appendChild(g2)
    }
    if (ent.contact === 'connected') { renderAgent(p, ent); renderPolicy(p, ent) }
    renderOob(p, ent)
    renderCreds(p, ent, dl)
    const act = st('div', S.actions)
    const cb = checkButton(ent); if (cb) act.appendChild(cb)
    consoleControls(ent, act, 'detail')
    act.appendChild(button('Edit', S.btnGhost, 'horos-edit', () => { state.form = { kind: 'edit', id: ent.id }; renderForm() }, frozen ? 'Frozen: unlock it first' : null))
    act.appendChild(button(frozen ? 'Unlock' : 'Lock (freeze)', S.btnGhost, 'horos-lock', () => setLock(ent, frozen ? 'none' : 'frozen')))
    // R2-04 P1: bind and cred add / adopt, as the CLI has them. They sit with the machine's other actions, where they add no
    // height to the details; their forms open under this row of buttons.
    subOpeners.bind = act.appendChild(button('Bind profiles', S.btnGhost, 'horos-bind', () => bindAsk(ent)))
    if (state.creds != null) credTools(ent, frozen).forEach(b => act.appendChild(b))
    prompts.anchors['acts:' + ent.id] = act
    act.appendChild(button('Retire', S.btnDanger, 'horos-retire', () => retireAsk(ent), frozen ? 'Frozen: unlock it first' : null))
    p.appendChild(act)
    const asked = state.retiring && state.retiring.id === ent.id ? state.retiring : null
    if (asked) {
      const t = asked.helper
      const box = st('div', S.notice + ';display:flex;align-items:center;gap:12px;flex-wrap:wrap', null, { role: 'alertdialog', 'data-testid': 'horos-retire-confirm' })
      // 7.3: retiring a machine that has a helper is decommission + retire, so this confirm says so, shows where the
      // uninstall goes and names what ends.
      box.appendChild(el('p', {}, t
        ? 'Retire ' + ent.machine + ' and decommission its agent (' + agentVia(t) + ')? Running jobs and PTY sessions on the machine end. This removes it from the inventory and its health history. It cannot be undone from this page.'
        : 'Retire ' + ent.machine + '? This removes it from the inventory and its health history. It cannot be undone from this page.'))
      box.appendChild(button('Confirm retire', S.btnDanger, 'horos-retire-ok', () => {
        if (!t) { retire(ent); return }
        // a target is good for one click: the confirm closes, and a refused retire is asked again with a new read
        state.retiring = null; renderDetail()
        if (ent.contact === 'connected') decomAndRetire(ent, t); else retire(ent, t)
      }))
      box.appendChild(button('Cancel', S.btnGhost, 'horos-retire-cancel', () => { state.retiring = null; renderDetail() }))
      p.appendChild(box)
    }
    inlineCell.appendChild(p)
    // R2-04 T1: notes taller than their box scroll inside it. Nothing else shows that, so the row says it, and the box takes
    // focus so the keys can scroll it.
    if (notes && notes.scrollHeight > notes.clientHeight) {
      notes.setAttribute('tabindex', '0')
      notes.parentNode.appendChild(st('div', S.why, 'More below: these notes scroll.', { 'data-testid': 'horos-notes-more' }))
    }
    prompts.restore()
    // R2-04 P1: a box that is still waiting was put back as it is: the field being typed in keeps the focus
    if (keep && keep.isConnected) keep.focus()
  }

  function renderForm() {
    formBox.textContent = ''
    const fm = state.form
    if (!fm) return
    const types = state.data.types || ['restricted', 'production', 'staging', 'test', 'dev', 'prototype']
    const contacts = state.data.contacts || ['never', 'on-request', 'watched', 'connected']
    const accesses = state.data.accesses || ['ssh', 'tailscale', 'none']
    const add = fm.kind === 'add'
    const ent = add ? null : byId(fm.id)
    if (!add && !ent) { state.form = null; return }
    const p = st('form', add ? S.panel : MACHINE_PANEL, null, { 'data-testid': 'horos-form', 'aria-label': add ? 'Add machine' : 'Edit ' + ent.machine })
    p.appendChild(st('h3', S.h3, add ? 'Add machine' : 'Edit ' + ent.machine))
    const grid = st('div', S.formGrid)
    let nameIn = null, boardIn = null, accSel = null, vaultIn = null, notesIn = null
    if (add) {
      nameIn = st('input', S.field, null, { type: 'text', 'data-testid': 'horos-f-machine', required: 'required' })
      boardIn = st('input', S.field, null, { type: 'text', 'data-testid': 'horos-f-board', required: 'required' })
      accSel = select(accesses.map(a => [a, a]), accesses[0], 'horos-f-access', 'Access')
      vaultIn = st('input', S.field, null, { type: 'text', placeholder: 'ref-name, other-ref', 'data-testid': 'horos-f-vault' })
      grid.appendChild(field('Machine', nameIn)); grid.appendChild(field('Board', boardIn)); grid.appendChild(field('Access', accSel))
    } else {  // edit: Board follows Type and Contact, so Type stays the field Edit focuses first
      boardIn = st('input', S.field, null, { type: 'text', 'data-testid': 'horos-f-board', required: 'required' })
      boardIn.value = ent.board
      // R2-04 T1: notes are plain text for the operator and for agents (hw_list rows carry them)
      notesIn = st('textarea', S.field + ';resize:vertical', null, { rows: '3', 'aria-label': 'Notes', 'data-testid': 'horos-f-notes' })
      notesIn.value = ent.notes || ''
    }
    // only add and untagged records offer Unset; a tagged record lists each type once with its own preselected
    const unset = add || ent.tagged === false
    const typeSel2 = select((unset ? [['', 'Unset (untagged)']] : []).concat(types.map(x => [x, x])), unset ? '' : ent.type, 'horos-f-type', 'Type')
    const contactSel = select(contacts.map(c => [c, c]), add ? 'never' : ent.contact, 'horos-f-contact', 'Contact policy')
    // R2-04 P1: the alias is offered after Type, Contact and Board, so Type stays the field Edit focuses first
    const alias = aliasPicker(!add, add ? null : ent.ssh_alias || (ent.buttons || []).find(b => b.kind === 'ssh')?.alias || null)
    fm.fill = alias.fill
    grid.appendChild(field('Type', typeSel2)); grid.appendChild(field('Contact policy', contactSel))
    if (!add) grid.appendChild(field('Board', boardIn))
    grid.appendChild(field('SSH alias', alias.sel))
    if (add) grid.appendChild(field('Vault refs (names only, never values)', vaultIn))
    const agentSsh = add ? null : agentSshPicker(ent, typeSel2)
    if (!add) grid.appendChild(field('Agent ssh', agentSsh.sel))
    p.appendChild(grid)
    p.appendChild(st('p', S.why, 'Contact never = not monitored. On-request = checked only when you click Check now. Watched = checked on a schedule. Connected installs the agent daemon on the machine (you confirm first); leaving it uninstalls.'))
    p.appendChild(alias.note)
    if (!add) {
      p.appendChild(agentSsh.note)
      p.appendChild(field('Notes', notesIn))
      p.appendChild(st('p', S.why, 'Plain text, up to ' + NOTES_MAX + ' characters. Agents read these notes with the machine: never put credentials here.'))
    }
    const act = st('div', S.actions)
    prompts.anchors.form = act
    const save = st('button', S.btn, add ? 'Add' : 'Save', { type: 'submit', 'data-testid': 'horos-f-save' })
    act.appendChild(save)
    act.appendChild(button('Cancel', S.btnGhost, 'horos-f-cancel', () => { if (add) { state.form = null; renderForm() } else closeInline() }))
    p.appendChild(act)
    p.addEventListener('submit', ev => {
      if (ev && ev.preventDefault) ev.preventDefault()
      if (add) {
        const refs = (vaultIn.value || '').split(',').map(x => x.trim()).filter(Boolean)
        const made = { machine: (nameIn.value || '').trim(), board: (boardIn.value || '').trim(), access: accSel.value, type: typeSel2.value || null, contact: contactSel.value, vault: refs }
        if (alias.pick() !== undefined) made.ssh_alias = alias.pick() // R2-04 P1: only a picked alias is sent
        mutate('POST', '/machines', made, 'Added ' + made.machine)
      } else {
        const body = {}
        if (typeSel2.value && typeSel2.value !== ent.type) body.type = typeSel2.value
        const board = (boardIn.value || '').trim()
        if (board && board !== ent.board) body.board = board
        if (notesIn.value !== (ent.notes || '')) body.notes = notesIn.value // R2-04 T1: as typed; empty clears them
        if (alias.pick() !== undefined) body.ssh_alias = alias.pick() // R2-04 P1: "" removes the ssh console
        if (agentSsh.pick() !== undefined) body.agent_ssh = agentSsh.pick()
        const rest = Object.assign({}, body) // what a Save into connected still has to write once the agent is installed
        if (contactSel.value !== ent.contact) body.contact = contactSel.value
        if (!Object.keys(body).length) { closeInline(); return }
        // R2-04 T1: only a change of contact installs or decommissions; any other edit of a connected machine is a PATCH
        if (body.contact === 'connected') { agentInstall(ent, rest); return } // 5.1: entering connected is the install, not a PATCH
        if (body.contact && ent.contact === 'connected') { agentLeave(ent, body); return } // 5.1: leaving connected is a decommission first
        mutate('PATCH', '/machines/' + encodeURIComponent(ent.id), body, 'Saved ' + ent.machine)
      }
    })
    if (add) formBox.appendChild(p)
    else { closeSub(); inlineCell.textContent = ''; inlineCell.appendChild(p); scrollInlineIntoView(); typeSel2.focus() } // R2-04 P1: it takes the details' place, and their open form with them
    prompts.restore()
  }

  // every mutation is the operator's own click; refusals (frozen, duplicate, bad value) are shown verbatim
  async function mutate(method, path, body, okText, done) {
    say('info', 'Working\u2026')
    try {
      const r = await call(method, path, body)
      if (!r.ok) { say('error', refusal(r)); return false }
      if (done) await done() // R2-04 T1: a team change re-reads the teams and closes its own form; the inventory is untouched
      else { state.form = null; state.retiring = null; await reload() }
      say('ok', okText)
      return true
    } catch (e) { say('error', 'Could not reach the Horos backend (network error)'); return false }
  }

  function refusal(r) {
    const d = r.body && r.body.detail
    if (r.status === 401) return 'Sign in to the webapp to change the inventory'
    if (typeof d === 'string') return reasonText(d)
    if (r.status === 422) return 'The server refused that input'
    return 'Request refused (status ' + r.status + ')'
  }

  function setLock(ent, lock) { mutate('PATCH', '/machines/' + encodeURIComponent(ent.id), { lock: lock }, (lock === 'frozen' ? 'Locked ' : 'Unlocked ') + ent.machine) }
  // a retire that uninstalls a helper carries the target its confirm showed; any other is the confirm alone
  function retire(ent, t) {
    mutate('POST', '/machines/' + encodeURIComponent(ent.id) + '/retire', t ? confirmed(t) : { confirm: true }, 'Retired ' + ent.machine)
      .then(ok => { if (ok) { state.selected = null; renderDetail() } })
  }
  // Retire uninstalls a machine's helper first (7.3), which needs the target as every lifecycle click does. Whether there
  // is a helper is the status read's to say: a failed install leaves one on a machine that is not connected. A machine
  // with no ssh alias has none that could be removed, so it is asked at once.
  async function retireAsk(ent) {
    const live = ent.contact === 'connected'
    const t = live || ent.ssh_alias ? await agentTarget(ent) : null
    if (state.selected !== ent.id) return // its row closed while the target was read
    if (live && !t.destination) { say('error', 'Retire not started: ' + t.why); return }
    state.retiring = { id: ent.id, helper: t && t.destination && t.agent.state !== 'none' ? t : null }
    renderDetail()
  }

  // ---- R2-01 M3: agent install / decommission (7.1, 7.3) --------------------------------------------
  function agentPreset(ent) { return AGENTD_PRESET[ent.type] || 'observe' }
  function agentReason(r) { const d = r.body && (r.body.detail || r.body.error); return typeof d === 'string' ? reasonText(d) : 'status ' + r.status }

  // Where a lifecycle click will go, read once before its confirm (GET agent/status: the record and ssh's own lookup of its
  // config, no contact): the machine's ssh alias, the address ssh resolves it to and the digest of that lookup. The confirm
  // shows alias and address and the click sends the digest back, so a server that resolves anything else by then refuses.
  // Without a target the answer is { why }.
  async function agentTarget(ent) {
    say('info', 'Reading the ssh destination of ' + ent.machine + '\u2026')
    let r = null
    try { r = await call('GET', '/machines/' + encodeURIComponent(ent.id) + '/agent/status') } catch (e) { /* network: the answer says so */ }
    say('info', '')
    return r && r.ok ? r.body : { why: r ? refusal(r) : 'could not reach the Horos backend (network error)' }
  }
  function agentVia(t) { return 'ssh alias ' + t.ssh_alias + ', ' + t.address }
  function confirmed(t) { return { confirm: true, destination: t.destination } }
  // One lifecycle click: read the target, ask with it shown, then run with it. Without a target, or once the machine's row
  // has closed, nothing is asked.
  async function agentClick(ent, what, ask, run) {
    const t = await agentTarget(ent)
    if (!t.destination) { say('error', what + ' not started: ' + t.why); return }
    if (state.selected === ent.id && await ask(t)) await run(t)
  }

  function agentInstallConfirm(ent, t) {
    return new Promise(resolve => {
      const box = st('div', S.notice + ';display:flex;align-items:center;gap:12px;flex-wrap:wrap', null, { class: 'horos-dialog', role: 'dialog', 'data-testid': 'horos-agent-install' })
      box.appendChild(el('p', {}, 'Install the agent on ' + ent.machine + ' (' + agentVia(t) + ')? It runs as that login user. Policy preset: ' + agentPreset(ent) + '. It runs always-on under systemd where the login may set that up, otherwise in the background, started when Horos connects.'))
      const ok = st('button', S.btn, 'Install', { type: 'button', 'data-testid': 'horos-agent-install-ok' })
      const no = st('button', S.btnGhost, 'Cancel', { type: 'button', 'data-testid': 'horos-agent-install-cancel' })
      ok.addEventListener('click', () => prompts.answer(box, resolve, true))
      no.addEventListener('click', () => prompts.answer(box, resolve, false))
      box.appendChild(ok); box.appendChild(no); prompts.place('form', box)
    })
  }

  function decomConfirm(ent, key, t) {
    return new Promise(resolve => {
      const box = st('div', S.notice + ';display:flex;align-items:center;gap:12px;flex-wrap:wrap', null, { class: 'horos-dialog', role: 'dialog', 'data-testid': 'horos-decom' })
      box.appendChild(el('p', {}, 'Decommission the agent on ' + ent.machine + ' (' + agentVia(t) + ')? Running jobs and PTY sessions on the machine end, and the daemon is uninstalled.'))
      const ok = st('button', S.btnDanger, 'Confirm', { type: 'button', 'data-testid': 'horos-decom-ok' })
      const no = st('button', S.btnGhost, 'Cancel', { type: 'button', 'data-testid': 'horos-decom-cancel' })
      ok.addEventListener('click', () => prompts.answer(box, resolve, true))
      no.addEventListener('click', () => prompts.answer(box, resolve, false))
      box.appendChild(ok); box.appendChild(no); prompts.place(key, box)
    })
  }

  async function agentUninstall(ent, t) { // 7.3: the POST is the decommission; refusal keeps the record connected
    say('info', 'Decommissioning agent on ' + ent.machine + '\u2026')
    try {
      const r = await call('POST', '/machines/' + encodeURIComponent(ent.id) + '/agent/uninstall', confirmed(t))
      if (!r.ok) { say('error', 'Decommission failed: ' + agentReason(r) + ' (contact left at connected)'); return false }
      return true
    } catch (e) { say('error', 'Decommission failed (network error)'); return false }
  }

  async function agentInstall(ent, rest) {
    // R2-04 P1: an alias picked in the same Save is written first: the install reaches the machine through it, so its
    // confirm shows where that alias leads. An install that then does not happen says that the alias was saved.
    const alias = rest.ssh_alias
    delete rest.ssh_alias
    const path = '/machines/' + encodeURIComponent(ent.id), kept = alias === undefined ? '' : ' (the ssh alias was saved)'
    // what stopped the install; after a saved alias the list is read again, so it shows the alias that is stored
    const stop = async (kind, text) => { say(kind, text + kept); if (kept) await reload() }
    let done = null, more = null
    try {
      if (alias !== undefined) {
        const a = await call('PATCH', path, { ssh_alias: alias })
        if (!a.ok) { say('error', 'Agent install not started, the ssh alias was refused: ' + refusal(a)); return }
      }
      const t = await agentTarget(ent)
      if (!t.destination) { await stop('error', 'Agent install not started: ' + t.why); return }
      if (state.selected !== ent.id || !await agentInstallConfirm(ent, t)) {
        // not an error, and still to be seen: the alias was saved although nothing was installed
        if (kept) { await stop('info', 'Agent install cancelled'); msgBox.scrollIntoView({ block: 'nearest' }) }
        return
      }
      say('info', 'Installing agent on ' + ent.machine + '\u2026')
      const r = await call('POST', path + '/agent/install', confirmed(t))
      if (!r.ok) { await stop('error', 'Agent install failed: ' + agentReason(r)); return }
      done = 'Agent installed on ' + ent.machine + (r.body && r.body.unit ? (r.body.unit === 'background' ? ' (in the background)' : ' (' + r.body.unit + ' service)') : '')
      // R2-04 T1: the same Save's other fields (type, board, notes) follow the install in one PATCH
      if (Object.keys(rest).length) more = await call('PATCH', path, rest)
    } catch (e) { if (!done) { say('error', 'Agent install failed (network error)'); return } }
    state.form = null
    await reload()
    if (!Object.keys(rest).length || (more && more.ok)) say('ok', done)
    else say('error', done + ', but its other changes were not saved' + (more ? ': ' + refusal(more) : ' (network error)'))
  }

  function agentLeave(ent, body) { // 5.1: uninstall first; only then is the contact change written
    return agentClick(ent, 'Decommission', t => decomConfirm(ent, 'form', t), async t => {
      if (!await agentUninstall(ent, t)) return
      state.form = null
      await mutate('PATCH', '/machines/' + encodeURIComponent(ent.id), body, 'Saved ' + ent.machine)
    })
  }

  async function decomAndRetire(ent, t) { // 7.3: retire = uninstall + retire; a failed uninstall retires nothing
    if (!await agentUninstall(ent, t)) return
    retire(ent)
  }

  // ---- R2-01 M6: the Agent panel (spec 9.3): state, version, run-as, unit, heartbeat, live stats, log tail,
  // Upgrade / Uninstall. Stats come from the read route (no contact server-side) and are polled while the row
  // is open; the poll is a host-tracked ctx.setTimeout, cancelled on close and on dispose.
  function stopAgentPoll() { if (state.agentTimer) state.agentTimer(); state.agentTimer = null }

  function renderAgent(panel, ent) {
    const box = st('section', S.panelIn + ';border-top:1px solid var(--color-border, var(--dt-border))', null,
      { 'data-testid': 'horos-agent', 'aria-label': 'Agent for ' + ent.machine })
    box.appendChild(st('p', S.why, 'Loading agent status\u2026'))
    panel.appendChild(box)
    prompts.anchors.agent = box
    state.agentBox = box
    const cached = state.agentStats && state.agentStats.id === ent.id ? state.agentStats.data : null
    if (cached) fillAgent(box, ent, cached)
    else fetchAgent(ent)
    startAgentPoll(ent)
  }

  function startAgentPoll(ent) { // one host-tracked timer, re-armed each tick; close and dispose cancel the handle
    stopAgentPoll()
    state.agentTimer = ctx.setTimeout(() => {
      state.agentTimer = null
      if (state.dead || state.selected !== ent.id) return
      fetchAgent(ent)
      if (!state.dead && state.selected === ent.id) startAgentPoll(ent)
    }, AGENT_STATS_MS)
  }

  function fetchAgent(ent) {
    call('GET', '/machines/' + encodeURIComponent(ent.id) + '/agent/stats').then(r => {
      const box = state.agentBox
      if (!box || !box.isConnected) return
      if (!r.ok) { box.textContent = ''; box.appendChild(st('p', S.why, 'Agent status could not be loaded.', { 'data-testid': 'horos-agent-error' })); return }
      state.agentStats = { id: ent.id, data: r.body }
      fillAgent(box, ent, r.body)
    })
  }

  function agentVal(v) { return v == null || v === '' ? '\u2014' : String(v) }

  function fillAgent(box, ent, d) {
    box.textContent = ''
    box.appendChild(st('h3', S.h3, 'Agent'))
    const dl = st('dl', S.dl)
    dlRow(dl, 'State', agentVal(d.state))
    dlRow(dl, 'Version', agentVal(d.version))
    dlRow(dl, 'Run as', agentVal(d.run_as))
    dlRow(dl, 'Unit', d.unit === 'background' ? 'Background (starts on connect)' : agentVal(d.unit))
    dlRow(dl, 'Last heartbeat', d.last_heartbeat == null ? 'never' : when(d.last_heartbeat))
    box.appendChild(dl)
    // R2-03 C11: charts and bars, rebuilt in this box by each poll (no timer or request of their own)
    if (d.sample) box.appendChild(agentStats(d, healthOf(ent).status === 'up'))
    else box.appendChild(st('p', S.why, 'No stats sample yet.', { 'data-testid': 'horos-agent-nostats' }))
    const out = st('pre', S.termOut + ';display:none', null, { 'data-testid': 'horos-agent-logout' }) // hidden until Log tail fills it (st() sets the style)
    box.appendChild(out)
    const act = st('div', S.actions)
    act.appendChild(button('Log tail', S.btnGhost, 'horos-agent-logtail', () => {
      call('GET', '/machines/' + encodeURIComponent(ent.id) + '/agent/log?lines=' + AGENT_LOG_LINES).then(r => {
        if (!out.isConnected) return
        if (!r.ok) { out.textContent = 'Log tail failed: ' + agentReason(r); out.setAttribute('style', S.termOut); return }
        const lines = ((r.body || {}).lines || []).map(x => typeof x === 'string' ? x : JSON.stringify(x))
        out.textContent = lines.length ? lines.join('\n') : '(no log lines)'
        out.setAttribute('style', S.termOut)
      })
    }))
    act.appendChild(button('Upgrade', S.btnGhost, 'horos-agent-upgrade', () => agentClick(ent, 'Agent upgrade', t => agentUpgradeConfirm(ent, t), t => agentUpgrade(ent, t))))
    act.appendChild(button('Uninstall', S.btnDanger, 'horos-agent-uninstall', () => agentClick(ent, 'Decommission', t => decomConfirm(ent, 'agent', t), t => agentUninstallAndReload(ent, t))))
    box.appendChild(act)
  }

  function agentUpgradeConfirm(ent, t) {
    return new Promise(resolve => {
      const box = st('div', S.notice + ';display:flex;align-items:center;gap:12px;flex-wrap:wrap', null, { class: 'horos-dialog', role: 'dialog', 'data-testid': 'horos-agent-upgrade-confirm' })
      box.appendChild(el('p', {}, 'Upgrade the agent on ' + ent.machine + ' (' + agentVia(t) + ')? Running jobs and PTY sessions on the machine end; everything else recovers.'))
      const ends = st('p', S.why + ';flex-basis:100%', 'Checking what runs on it\u2026', { 'data-testid': 'horos-agent-upgrade-jobs' })
      box.appendChild(ends)
      call('GET', '/machines/' + encodeURIComponent(ent.id) + '/agent/jobs').then(r => {
        const b = r.body || {}, named = (b.running || []).concat((b.terminals || []).map(t => 'terminal ' + t))
        const hidden = (b.hidden || []).length ? ' Its policy hides: ' + b.hidden.join(', ') + '.' : ''
        ends.textContent = !r.ok ? 'Could not list what runs on it: ' + agentReason(r)
          : (named.length ? 'This ends: ' + named.join('; ') + '.' : 'No job or terminal is running.') + hidden
      }, () => { ends.textContent = 'Could not list what runs on it (network error)' })
      const ok = st('button', S.btn, 'Upgrade', { type: 'button', 'data-testid': 'horos-agent-upgrade-ok' })
      const no = st('button', S.btnGhost, 'Cancel', { type: 'button', 'data-testid': 'horos-agent-upgrade-cancel' })
      ok.addEventListener('click', () => prompts.answer(box, resolve, true))
      no.addEventListener('click', () => prompts.answer(box, resolve, false))
      box.appendChild(ok); box.appendChild(no); prompts.place('agent', box)
    })
  }

  async function agentUpgrade(ent, t) {
    say('info', 'Upgrading agent on ' + ent.machine + '\u2026')
    try {
      const r = await call('POST', '/machines/' + encodeURIComponent(ent.id) + '/agent/upgrade', confirmed(t))
      if (!r.ok) { say('error', 'Agent upgrade failed: ' + agentReason(r)); return }
      await reload(); say('ok', 'Agent upgraded on ' + ent.machine)
    } catch (e) { say('error', 'Agent upgrade failed (network error)') }
  }

  async function agentUninstallAndReload(ent, t) {
    if (!await agentUninstall(ent, t)) return
    state.agentStats = null
    await reload(); say('ok', 'Agent uninstalled from ' + ent.machine)
  }

  // ---- R2-01 M4: the policy editor (spec 9.3, policy of section 6) ------------------------------------
  // Opening a connected machine's details is the one expand that reads: GET its policy. The result is cached
  // per machine and dropped on save, so a refresh never re-reads it and a save always re-reads.
  function renderPolicy(panel, ent) {
    const box = st('section', S.panelIn + ';border-top:1px solid var(--color-border, var(--dt-border))', null,
      { 'data-testid': 'horos-policy', 'aria-label': 'Agent policy for ' + ent.machine })
    box.appendChild(st('p', S.why, 'Loading policy\u2026'))
    panel.appendChild(box)
    prompts.anchors.policy = box
    const cached = state.policy && state.policy.id === ent.id ? state.policy : null
    if (cached) { fillPolicy(box, ent, cached); return }
    call('GET', '/machines/' + encodeURIComponent(ent.id) + '/agent/policy').then(r => {
      if (!box.isConnected) return
      if (!r.ok) { box.textContent = ''; box.appendChild(st('p', S.why, 'Policy could not be loaded.')); return }
      state.policy = { id: ent.id, data: r.body }
      fillPolicy(box, ent, state.policy)
    })
  }

  function policyList(v) { return (v || '').split(',').map(x => x.trim()).filter(Boolean) }

  function fillPolicy(box, ent, pol) {
    box.textContent = ''
    const d = pol.data, policy = d.policy || {}
    box.appendChild(st('h3', S.h3, 'Agent policy'))
    // 6: the page says so next to the editor: guardrail, not boundary.
    box.appendChild(st('p', S.why, 'Policy is a guardrail for well-behaved agents, not a security boundary: the login user and its sudo rules are.'))
    // the route's own note: set when the machine's level leaves agents less than this policy allows (agent_policy.level_note)
    if (d.note) box.appendChild(st('p', S.notice, d.note, { 'data-testid': 'horos-pol-note' }))
    if (d.differs) box.appendChild(st('p', S.notice, 'differs from the default for ' + (ent.type || 'production'), { 'data-testid': 'horos-pol-differs' }))
    const presetSel = select(POLICY_PRESETS.map(p => [p, p]), policy.preset || d.preset || 'observe', 'horos-pol-preset', 'Policy preset')
    box.appendChild(field('Preset', presetSel))
    const groups = {}
    const gWrap = st('div', S.checks)
    POLICY_GROUPS.forEach(g => {
      const c = st('input', null, null, { type: 'checkbox', 'data-testid': 'horos-pol-group-' + g })
      c.checked = !!((policy.groups || {})[g])
      const lab = st('label', S.check)
      lab.appendChild(c); lab.appendChild(el('span', {}, g))
      gWrap.appendChild(lab); groups[g] = c
    })
    box.appendChild(field('Groups', gWrap))
    const paths = policy.paths || {}
    const pathIn = {}
    ;['read', 'write', 'deny'].forEach(k => {
      pathIn[k] = st('input', S.field, null, { type: 'text', 'data-testid': 'horos-pol-' + k, value: (paths[k] || []).join(', ') })
      box.appendChild(field('Paths ' + k, pathIn[k]))
    })
    const limits = policy.limits || {}
    const lWrap = st('div', 'display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:8px')
    const limIn = {}
    POLICY_LIMITS.forEach(k => {
      limIn[k] = st('input', S.field, null, { type: 'number', 'data-testid': 'horos-pol-limit-' + k, value: String(limits[k] == null ? '' : limits[k]) })
      lWrap.appendChild(field(k, limIn[k]))
    })
    box.appendChild(field('Limits', lWrap))
    const act = st('div', S.actions)
    act.appendChild(button('Reset to preset', S.btnGhost, 'horos-pol-reset', () => policyPut(ent, { preset: presetSel.value })))
    act.appendChild(button('Save', S.btn, 'horos-pol-save', () => {
      const body = {
        policy: {
          preset: presetSel.value,
          groups: Object.fromEntries(POLICY_GROUPS.map(g => [g, groups[g].checked])),
          paths: { read: policyList(pathIn.read.value), write: policyList(pathIn.write.value), deny: policyList(pathIn.deny.value) },
          limits: Object.fromEntries(POLICY_LIMITS.map(k => [k, parseInt(limIn[k].value, 10)])),
          tools: policy.tools || {}, profiles: policy.profiles || {}
        }
      }
      policySaveConfirm(ent).then(go => { if (go) policyPut(ent, body) })
    }))
    box.appendChild(act)
  }

  function policySaveConfirm(ent) {
    return new Promise(resolve => {
      const box = st('div', S.notice + ';display:flex;align-items:center;gap:12px;flex-wrap:wrap', null, { class: 'horos-dialog', role: 'dialog', 'data-testid': 'horos-pol-confirm' })
      box.appendChild(el('p', {}, 'Save the agent policy for ' + ent.machine + '? The daemon gets it now, or on its next handshake.'))
      const ok = st('button', S.btn, 'Save', { type: 'button', 'data-testid': 'horos-pol-save-ok' })
      const no = st('button', S.btnGhost, 'Cancel', { type: 'button', 'data-testid': 'horos-pol-save-cancel' })
      ok.addEventListener('click', () => prompts.answer(box, resolve, true))
      no.addEventListener('click', () => prompts.answer(box, resolve, false))
      box.appendChild(ok); box.appendChild(no); prompts.place('policy', box)
    })
  }

  async function policyPut(ent, body) {
    say('info', 'Saving agent policy\u2026')
    try {
      const r = await call('PUT', '/machines/' + encodeURIComponent(ent.id) + '/agent/policy', Object.assign({ confirm: true }, body))
      if (!r.ok) { say('error', 'Policy save failed: ' + agentReason(r)); return }
      state.policy = null
      await reload()
      say('ok', 'Agent policy saved for ' + ent.machine)
    } catch (e) { say('error', 'Policy save failed (network error)') }
  }

  // ---- R2-03 C4: the Credentials panel and overview (spec 11) ------------------------------------
  function credChip(status) {
    return st('span', S.badge, status, { 'data-testid': 'horos-cred-status', 'data-status': status })
  }

  function fetchCreds() {
    const read = call('GET', '/credentials').then(r => {
      if (!r.ok) { state.creds = null; renderCredOverview(); return }
      state.creds = r.body
      renderCredOverview()
    })
    call('GET', '/vault/status').then(r => { state.vault = (r.body || {}).vault || 'unknown' })
    return read // R2-04 P1: a credential save waits for the list before it redraws the details
  }

  function renderCredOverview() {
    credBox.textContent = ''
    const d = state.creds
    if (!d || !(d.credentials || []).length) return
    const box = st('section', S.panel, null, { 'data-testid': 'horos-cred-overview', 'aria-label': 'Credentials' })
    const head = st('div', S.panelHead)
    head.appendChild(st('h3', S.h3, 'Credentials'))
    const chips = st('span', S.actions)
    chips.appendChild(st('span', S.badge, (d.counts.overdue || 0) + ' overdue', { 'data-testid': 'horos-cred-chip-overdue' }))
    chips.appendChild(st('span', S.badge, (d.counts.expiring || 0) + ' expiring', { 'data-testid': 'horos-cred-chip-expiring' }))
    head.appendChild(chips)
    box.appendChild(head)
    const bar = st('div', S.bar)
    const stSel = select([['', 'All statuses']].concat(CRED_WORST.map(s => [s, s])), state.credStatus, 'horos-cred-filter-status', 'Filter by status')
    const kindSel = select([['', 'All kinds']].concat(CRED_KINDS.map(s => [s, s])), state.credKind, 'horos-cred-filter-kind', 'Filter by kind')
    const levelSel = select([['', 'All levels']].concat(CRED_LEVELS.map(s => [s, s])), state.credLevel, 'horos-cred-filter-level', 'Filter by level')
    stSel.addEventListener('change', () => { state.credStatus = stSel.value; renderCredOverview() })
    kindSel.addEventListener('change', () => { state.credKind = kindSel.value; renderCredOverview() })
    levelSel.addEventListener('change', () => { state.credLevel = levelSel.value; renderCredOverview() })
    bar.appendChild(stSel); bar.appendChild(kindSel); bar.appendChild(levelSel)
    box.appendChild(bar)
    const rows = (d.credentials || []).filter(c =>
      (!state.credStatus || c.status === state.credStatus) &&
      (!state.credKind || c.kind === state.credKind) &&
      (!state.credLevel || c.level === state.credLevel))
    const wrap = st('div', S.tableWrap)
    const table = st('table', S.table, null, { 'data-testid': 'horos-cred-table' })
    const hd = el('thead'), hr = el('tr')
    ;['Machine', 'Credential', 'Kind', 'Status', 'Expires', 'Last rotated'].forEach(h => hr.appendChild(st('th', S.th, h)))
    hd.appendChild(hr); table.appendChild(hd)
    const tb = el('tbody')
    rows.forEach(c => {
      const tr = el('tr', { 'data-cred': c.machine + '/' + c.id })
      ;[c.machine, c.id, c.kind].forEach(v => tr.appendChild(st('td', S.td, v)))
      const sc = st('td', S.td); sc.appendChild(credChip(c.status)); tr.appendChild(sc)
      tr.appendChild(st('td', S.td, c.expires || '\u2014'))
      tr.appendChild(st('td', S.td, c.last_rotated || '\u2014'))
      tb.appendChild(tr)
    })
    table.appendChild(tb); wrap.appendChild(table); box.appendChild(wrap)
    box.appendChild(st('p', S.why, CRED_REF_NOTE))
    credBox.appendChild(box)
  }

  function renderCreds(panel, ent, dl) {
    if (state.creds == null) return  // the overview read failed: no panel, no extra request on expand
    const rows = credsOf(ent)
    if (!rows.length) {
      // No credentials: one details row (the Vault refs row carries the ref note), no section, so a
      // credential-free machine's details stay as short as before C4 and the clicked row stays in view.
      dlRow(dl, 'Credentials', el('span', { 'data-testid': 'horos-cred-none' }, 'none'))
      delete state.credBoxes[ent.id]
      return
    }
    const box = st('section', CRED_BOX_STYLE, null,
      { 'data-testid': 'horos-creds', 'aria-label': 'Credentials for ' + ent.machine })
    const vaultEl = st('p', S.notice, 'vault: ' + (state.vault || 'unknown'), { 'data-testid': 'horos-vault' })
    box.appendChild(vaultEl)
    panel.appendChild(box)
    prompts.anchors['cred:' + ent.id] = box
    state.credBoxes[ent.id] = box
    state.credVault[ent.id] = vaultEl
    fillCreds(box, ent, rows)
  }

  function fillCreds(box, ent, rows) {
    state.credRows[ent.id] = rows
    box.textContent = ''
    box.setAttribute('style', CRED_BOX_STYLE + (rows.length ? '' : ';padding:6px 16px'))
    if (!rows.length) {
      // Compact empty state: one line (heading text + ref note), no vault block and no table, so a
      // credential-free machine's inline row stays as short as before C4 and the clicked row stays in view.
      const none = st('p', S.h3, 'Credentials: none', { 'data-testid': 'horos-cred-none' })
      none.appendChild(st('span', S.why + ';font-weight:400;margin-left:8px', CRED_REF_NOTE))
      box.appendChild(none)
      return
    }
    box.appendChild(state.credVault[ent.id])
    box.appendChild(st('h3', S.h3, 'Credentials'))
    box.appendChild(st('p', S.why, CRED_REF_NOTE))
    if (rows.some(c => c.state === 'rotating'))
      box.appendChild(st('p', S.notice, 'interrupted rotation: Rollback / Resume', { 'data-testid': 'horos-interrupted' }))
    const frozen = ent.lock === 'frozen'
    const wrap = st('div', S.tableWrap)
    const table = st('table', S.table, null, { 'data-testid': 'horos-cred-rows' })
    const hd = el('thead'), hr = el('tr')
    ;['Id', 'Kind', 'Purpose', 'Vault ref', 'Expires', 'Last rotated', 'Status', ''].forEach(h => hr.appendChild(st('th', S.th, h)))
    hd.appendChild(hr); table.appendChild(hd)
    const tb = el('tbody')
    rows.forEach(c => {
      const tr = el('tr', { 'data-cred': c.id })
      ;[c.id, c.kind, c.purpose || '\u2014', c.vault_ref, c.expires || '\u2014', c.last_rotated || '\u2014'].forEach(v => tr.appendChild(st('td', S.td, v)))
      const sc = st('td', S.td); sc.appendChild(credChip(c.status)); tr.appendChild(sc)
      const td = st('td', S.td), act = st('div', S.actions)
      act.appendChild(button('Plan', S.btnGhost, 'horos-cred-plan', () => credPlan(ent, c)))
      act.appendChild(button('Rotate', S.btn, 'horos-cred-rotate', () => credRotate(ent, c), frozen ? 'Frozen: unlock it first' : null))
      if (c.kind === 'ssh-cert') act.appendChild(button('Issue', S.btnGhost, 'horos-cred-issue', () => credIssue(ent, c), frozen ? 'Frozen: unlock it first' : null))
      if (c.kind === CRED_PW || c.kind === 'token') act.appendChild(button('Mark rotated', S.btnGhost, 'horos-cred-mark', () => credMark(ent, c), frozen ? 'Frozen: unlock it first' : null))
      act.appendChild(button('Retire', S.btnDanger, 'horos-cred-retire', () => credRetire(ent, c), frozen ? 'Frozen: unlock it first' : null))
      td.appendChild(act); tr.appendChild(td); tb.appendChild(tr)
    })
    table.appendChild(tb); wrap.appendChild(table); box.appendChild(wrap)
    renderCredPlan(box, ent)
  }

  function credPath(ent, c, tail) {
    return '/machines/' + encodeURIComponent(ent.id) + '/credentials/' + encodeURIComponent(c.id) + tail
  }

  function credPlan(ent, c) {
    call('POST', credPath(ent, c, '/plan')).then(r => {
      if (!r.ok) { say('error', refusal(r)); return }
      state.credPlan[ent.id + '/' + c.id] = r.body
      const box = state.credBoxes[ent.id]
      if (box && box.isConnected) renderCredPlan(box, ent)
    })
  }

  function renderCredPlan(box, ent) {
    const key = Object.keys(state.credPlan).filter(k => k.indexOf(ent.id + '/') === 0)[0]
    const p = key && state.credPlan[key]
    if (!p) return
    const g = p.gates
    const view = st('div', S.panel + ';margin-top:10px', null, { 'data-testid': 'horos-cred-plan-view' })
    view.appendChild(st('h3', S.h3, 'Plan ' + p.plan_id))
    view.appendChild(st('p', S.why, 'online=' + p.online + ' verified=' + p.verified + ' bindable=' + p.bindable))
    const ol = el('ol')
    p.steps.forEach(s => ol.appendChild(el('li', {}, s)))
    view.appendChild(ol)
    view.appendChild(st('p', S.why, 'old fingerprint: ' + (p.old_fp || '\u2014')))
    view.appendChild(st('p', S.why, 'gates: ' + (g.allowed ? 'allowed (confirm: ' + g.confirm + ')' : 'refused ' + g.reason)))
    view.appendChild(st('p', S.why, 'findings: ' + (p.findings.length ? p.findings.join(', ') : 'none')))
    view.appendChild(st('p', S.why, 'rollback: ' + p.rollback))
    box.appendChild(view)
  }

  function credRotate(ent, c) {
    const p = state.credPlan[ent.id + '/' + c.id]
    if (!p) { say('error', 'Plan first: Rotate needs a fresh plan'); return }
    return new Promise(resolve => {
      const box = st('div', S.notice + ';display:flex;flex-direction:column;gap:8px', null,
        { class: 'horos-dialog', role: 'dialog', 'data-testid': 'horos-cred-rotate-confirm' })
      box.appendChild(el('p', {}, 'Rotate ' + ent.machine + '/' + c.id + ' (login user ' + (c.login_user || '\u2014') +
        ', old fingerprint ' + (c.fingerprint || '\u2014') + ')? The old key is revoked only after the new one verifies.'))
      let idIn = null
      if (p.gates.confirm === 'typed_id') {
        idIn = st('input', S.field, null, { type: 'text', placeholder: 'type the machine id', 'data-testid': 'horos-cred-rotate-id', 'aria-label': 'Type the machine id' })
        box.appendChild(idIn)
      }
      const ok = st('button', S.btn, 'Rotate', { type: 'button', 'data-testid': 'horos-cred-rotate-ok' })
      const no = st('button', S.btnGhost, 'Cancel', { type: 'button', 'data-testid': 'horos-cred-rotate-cancel' })
      ok.addEventListener('click', () => prompts.answer(box, resolve, idIn ? idIn.value : null))
      no.addEventListener('click', () => prompts.answer(box, resolve, false))
      box.appendChild(ok); box.appendChild(no); prompts.place('cred:' + ent.id, box)
    }).then(go => {
      if (go === false) return
      if (p.gates.confirm === 'typed_id' && go !== ent.machine) { say('error', 'confirm_id'); return }
      credApply(ent, c, p, go)
    })
  }

  // An apply that ran and did not rotate answers with its outcome, its state and the failed step's reason; after a rollback
  // the route also says what the vault item then holds (vault_note). The destination can change midway too: something was
  // done by then, so it is not said in the refusal's words. A refusal before it ran has only its reason.
  function applyRefusal(r) {
    const b = r.body || {}
    if (!b.outcome) return refusal(r)
    const why = b.error === 'destination_changed' ? 'the machine\'s ssh destination changed during the rotation' : reasonText(String(b.error))
    return 'Rotation ' + reasonText(b.outcome) + ' (state ' + b.state + '): ' + why +
      (b.vault_note ? (/\.$/.test(why) ? ' ' : '. ') + 'Note: ' + b.vault_note : '')
  }

  async function credApply(ent, c, p, confirmId) {
    say('info', 'Applying rotation\u2026')
    try {
      const n = await credNonce(ent, c)
      if (!n.ok) { say('error', refusal(n)); return }
      const r = await call('POST', credPath(ent, c, '/apply'),
        { plan_id: p.plan_id, nonce: n.body.nonce, confirm_id: confirmId || null })
      if (!r.ok) { say('error', applyRefusal(r)); return }
      say('ok', 'Rotated ' + ent.machine + '/' + c.id)
    } catch (e) { say('error', 'Rotate failed (network error)') }
  }

  function credNonce(ent, c) {
    return call('POST', credPath(ent, c, '/nonce'), { confirm: true })
  }

  // Spec 7.3: Issue is plan -> nonce -> issue; the certificate is public, the page shows principals and expiry.
  async function credIssue(ent, c) {
    try {
      const p = await call('POST', credPath(ent, c, '/plan'))
      if (!p.ok) { say('error', refusal(p)); return }
      const n = await credNonce(ent, c)
      if (!n.ok) { say('error', refusal(n)); return }
      const r = await call('POST', credPath(ent, c, '/issue'), { plan_id: p.body.plan_id, nonce: n.body.nonce })
      if (!r.ok) { say('error', refusal(r)); return }
      say('ok', 'Issued ' + ent.machine + '/' + c.id + ' for ' + r.body.principals.join(', ') + ' until ' + r.body.not_after)
      fetchCreds()
    } catch (e) { say('error', 'Issue failed (network error)') }
  }

  function credMark(ent, c) {
    call('POST', credPath(ent, c, '/mark-rotated'), { confirm: true }).then(r => {
      if (!r.ok) { say('error', refusal(r)); return }
      const box = state.credBoxes[ent.id]
      if (box && box.isConnected) fillCreds(box, ent, state.credRows[ent.id])
      say('ok', 'Marked ' + ent.machine + '/' + c.id + ' rotated')
    })
  }

  function credRetire(ent, c) {
    call('DELETE', credPath(ent, c, '')).then(r => {
      if (!r.ok) { say('error', refusal(r)); return }
      const box = state.credBoxes[ent.id]
      if (box && box.isConnected) fillCreds(box, ent, state.credRows[ent.id])
      say('ok', 'Retired ' + ent.machine + '/' + c.id)
    })
  }

  // ---- R2-04 P1: the lists the forms pick from ---------------------------------------------------------
  // The gateway's ssh Host aliases (GET /ssh-hosts: the Add / Edit alias picker) and Hermes' profiles (GET /bindings: the
  // Bind picker) are read with the inventory, so opening a row or a form still makes no request. state[key] is null until
  // the first read, then { list } or { err }; a picker that is open when a read lands takes the list in place.
  async function fetchPicks(key, path, redraw) {
    let r = null
    try { r = await call('GET', path) } catch (e) { /* network: the picker says so */ }
    const list = r && r.ok ? (r.body || {})[key] : null
    state[key] = Array.isArray(list) ? { list: list } : { err: 'could not be loaded' + (r ? ': ' + refusal(r) : ' (network error)') }
    redraw()
  }

  // May agents ssh to this machine themselves? A restricted machine never allows it, so the select follows the type picked
  // beside it: off and Blocked while that is restricted, back to the operator's choice when it is not.
  function agentSshPicker(ent, typeSel) {
    const cur = ent.agent_ssh || 'blocked', note = st('p', S.why, null, { 'data-testid': 'horos-f-agent-ssh-note' })
    const sel = select([['blocked', 'Blocked'], ['allowed', 'Allowed']], cur, 'horos-f-agent-ssh', 'Agent ssh')
    let choice = cur
    function follow() {
      const off = (typeSel.value || ent.type) === 'restricted'
      if (off && !sel.disabled) choice = sel.value
      sel.value = off ? 'blocked' : sel.disabled ? choice : sel.value
      sel.disabled = off
      sel.setAttribute('style', S.field + (off ? ';' + S.btnOff : ''))
      note.textContent = off ? 'Agent ssh: a restricted machine always blocks it. Pick another type to change it.'
        : 'Agent ssh: Allowed lets agents ssh to this machine themselves. Use it where the helper cannot run.'
    }
    typeSel.addEventListener('change', follow)
    follow()
    return { sel: sel, note: note, pick() { return sel.disabled || sel.value === cur ? undefined : sel.value } }
  }

  // The ssh alias picker of the Add and Edit forms: the Hosts of the gateway's ssh config are the only aliases the routes
  // accept. The stored alias need not have a Console button. A missing choice keeps it; "" removes it.
  function aliasPicker(edit, cur) {
    const own = edit ? [[ALIAS_KEEP, cur ? cur + ' (current)' : 'No change'], ['', 'None (remove the ssh console)']] : [['', 'None (no ssh console)']]
    // built with its own choices: a select's value is one of its options', so one set before they exist would not stick
    const sel = select(own, own[0][0], 'horos-f-alias', 'SSH alias'), note = st('p', S.why, null, { 'data-testid': 'horos-f-alias-note' })
    sel.setAttribute('data-current', cur || '')
    function fill() {
      const h = state.hosts || {}, opts = own.concat((h.list || []).filter(a => a && a !== cur).map(a => [a, a]))
      setOptions(sel, opts, opts.some(o => o[0] === sel.value) ? sel.value : own[0][0])
      note.setAttribute('data-state', !state.hosts ? 'loading' : h.err ? 'error' : h.list.length ? 'ready' : 'empty')
      note.textContent = (!state.hosts ? 'SSH alias: reading the gateway\'s ssh config\u2026' : h.err ? 'SSH alias: the gateway\'s ssh hosts ' + h.err + '.'
        : h.list.length ? 'SSH alias: the Host of the gateway\'s ssh config that Console opens. Console is offered only while contact is not never.'
          : 'SSH alias: the gateway\'s ssh config has no Host to offer.') +
        (edit && !cur ? ' No change keeps the existing console settings.' : '')
    }
    fill()
    return { sel: sel, note: note, fill: fill, pick() { return edit ? (sel.value === ALIAS_KEEP ? undefined : sel.value) : (sel.value || undefined) } }
  }

  // ---- R2-04 P1: the forms the details open -------------------------------------------------------------
  // Bind, Unbind and the credential forms open next to their control and are put back after a re-render as the confirm
  // boxes are (prompts), so a refresh keeps what is typed. One is open at a time; closing it, or its row, drops it and
  // focus returns to the button that opened it. Escape closes the form, not the row.
  let subOpeners = {} // opener name -> its button as last drawn

  function openSub(ent, at, opener, box, first, fill) {
    closeSub()
    state.sub = { id: ent.id, box: box, opener: opener, fill: fill }
    box.addEventListener('keydown', ev => { if (ev.key === 'Escape') { ev.stopPropagation(); closeSub(true) } })
    prompts.place(at + ':' + ent.id, box)
    first.focus()
  }
  function closeSub(back) {
    const s = state.sub
    if (!s) return
    state.sub = null
    prompts.drop(s.box)
    if (back) focusOpener(s.opener)
  }
  // an opener that is gone with its row (an unbound profile) hands the focus to Bind, which every details has
  function focusOpener(name) { const b = subOpeners[name] || subOpeners.bind; if (b) b.focus() }
  // after a save: the form closes, what it changed is read again, and focus goes to its opener on the redrawn details
  async function subSaved(box, read) {
    const mine = state.sub && state.sub.box === box, name = mine && state.sub.opener
    if (mine) closeSub()
    await read()
    if (mine) focusOpener(name)
  }

  // ---- R2-04 P1: bound agents ---------------------------------------------------------------------------
  // A bound agent is a Hermes profile whose terminal runs on this machine through the horos backend (the row's
  // bound_agents). Bind and Unbind change that profile's Hermes config through the routes, never the inventory, so a
  // frozen machine has them too. The route refuses a profile Hermes does not know: a typed name is safe to send.
  function boundOf(ent) { return ent.bound_agents || [] }
  function bindPath(ent, profile) { return '/machines/' + encodeURIComponent(ent.id) + '/bindings/' + encodeURIComponent(profile) }
  // what a bind would replace, said in the picker beside the profile's name
  function bindNote(b) { return b.bound && b.machine ? ' (now on ' + b.machine + ')' : b.bound ? ' (horos, no machine)' : b.backend ? ' (terminal: ' + b.backend + ')' : '' }

  function boundLine(ent) {
    const line = st('div', S.actions + ';gap:8px 16px', null, { 'data-testid': 'horos-bound' }) // each name sits closer to its own Unbind than to the next name
    boundOf(ent).forEach(name => {
      const one = line.appendChild(st('span', S.check, null, { 'data-testid': 'horos-bound-agent', 'data-profile': name }))
      one.appendChild(st('span', S.badge + ';font-weight:400', name))
      const b = one.appendChild(button('Unbind', S.btnGhost, 'horos-unbind', () => unbindAsk(ent, name)))
      b.setAttribute('aria-label', 'Unbind ' + name + ' from ' + ent.machine)
      subOpeners['unbind:' + name] = b
    })
    prompts.anchors['bound:' + ent.id] = line
    return line
  }

  // Bind: tick any of the profiles Hermes lists (several at once), or type names for the route to check. A bound profile's
  // terminal runs on this machine and its hw_* machine tools are off; an unbound one reaches its team's boards through them.
  function bindAsk(ent) {
    const box = st('form', S.notice + ';display:flex;flex-direction:column;gap:8px', null, { class: 'horos-dialog', 'aria-label': 'Bind profiles to ' + ent.machine, 'data-testid': 'horos-bind-form' })
    box.appendChild(el('p', {}, 'Bind Hermes profiles to ' + ent.machine + ': their terminal then runs on this machine, and they stop using the hw_* tools. Unbound profiles keep working on their team\'s boards through hw_* tools.'))
    const list = box.appendChild(st('div', S.checks, null, { role: 'group', 'aria-label': 'Profiles', 'data-testid': 'horos-bind-list' }))
    const row = box.appendChild(st('div', S.actions))
    const typed = row.appendChild(st('input', S.field, null, { type: 'text', placeholder: 'other profile names', 'aria-label': 'Other profile names', 'data-testid': 'horos-bind-name' }))
    row.appendChild(st('button', S.btn, 'Bind', { type: 'submit', 'data-testid': 'horos-bind-ok' }))
    row.appendChild(button('Cancel', S.btnGhost, 'horos-bind-cancel', () => closeSub(true)))
    const note = box.appendChild(st('p', 'display:none', null, { 'data-testid': 'horos-bind-note' })), said = box.appendChild(refusedLine('horos-bind-refused'))
    let ticks = []
    // every profile Hermes lists; those bound here are ticked and fixed (Unbind is beside their names); a refill keeps the ticks
    function fill() {
      const b = state.bindings || {}, all = b.list || [], here = boundOf(byId(ent.id) || ent)   // the row as last read, not as opened
      const kept = ticks.filter(c => c.checked && !c.disabled).map(c => c.getAttribute('data-profile'))
      const live = g.document.activeElement, focused = ticks.indexOf(live) >= 0 ? live.getAttribute('data-profile') : null
      list.textContent = ''
      ticks = all.map(x => {
        const on = here.indexOf(x.profile) >= 0
        const c = st('input', 'margin:0', null, { type: 'checkbox', 'data-testid': 'horos-bind-check', 'data-profile': x.profile })
        c.checked = on || kept.indexOf(x.profile) >= 0
        if (on) c.disabled = true
        const lab = list.appendChild(st('label', S.check))
        lab.appendChild(c); lab.appendChild(el('span', {}, x.profile + (on ? ' (bound here)' : bindNote(x))))
        return c
      })
      list.setAttribute('style', S.checks + (ticks.length ? '' : ';display:none'))
      const back = focused && ticks.filter(c => c.getAttribute('data-profile') === focused)[0]
      if (back) back.focus()   // a refill keeps the tick being worked on focused, so Escape still closes the form
      const free = ticks.some(c => !c.disabled)
      const why = !state.bindings ? 'Reading the profiles Hermes lists\u2026' : b.err ? 'The profiles Hermes lists ' + b.err + ': type their names.'
        : !all.length ? 'Hermes lists no profiles: type a name.' : free ? '' : 'Every profile Hermes lists is bound here already: type the name of another.'
      note.textContent = why
      note.setAttribute('style', why ? S.why : 'display:none')
      note.setAttribute('data-state', !state.bindings ? 'loading' : b.err ? 'error' : free ? 'ready' : 'none')
    }
    box.addEventListener('submit', async ev => {
      if (ev && ev.preventDefault) ev.preventDefault()
      const picked = ticks.filter(c => c.checked && !c.disabled).map(c => c.getAttribute('data-profile'))
      const want = picked.concat(names(typed.value).filter(n => picked.indexOf(n) < 0))
      if (!want.length) { refuse(said, 'Tick a profile or type its name'); return }
      say('info', 'Binding ' + want.join(', ') + '\u2026')
      const done = []
      for (const name of want) {   // one PUT per profile, in order; the first refusal stops the rest
        let r = null
        try { r = await call('PUT', bindPath(ent, name)) } catch (e) { /* network: said below */ }
        if (!r || !r.ok) {
          const why = (done.length ? 'Bound ' + done.join(', ') + '; ' : '') + name + ': ' + (r ? refusal(r) : 'could not reach the Horos backend (network error)')
          if (done.length) await reload()   // the ones that bound show in the row; the form stays with the rest
          refuse(said, why)
          return
        }
        done.push(name)
      }
      await subSaved(box, reload)
      say('ok', 'Bound ' + done.join(', ') + ' to ' + ent.machine)
    })
    fill()
    openSub(ent, 'acts', 'bind', box, ticks.filter(c => !c.disabled)[0] || typed, fill)
  }

  // Unbind asks first and says what it changes for the profile; focus starts on Cancel.
  function unbindAsk(ent, name) {
    const box = st('div', S.notice + ';display:flex;flex-direction:column;gap:8px;margin-top:8px', null, { class: 'horos-dialog', role: 'alertdialog', 'aria-label': 'Unbind ' + name + ' from ' + ent.machine, 'data-testid': 'horos-unbind-confirm' })
    box.appendChild(el('p', {}, 'Unbind ' + name + ' from ' + ent.machine + '? Its terminal then runs on Hermes\' default backend again.'))
    const row = box.appendChild(st('div', S.actions)), said = box.appendChild(refusedLine('horos-unbind-refused'))
    row.appendChild(button('Confirm unbind', S.btnDanger, 'horos-unbind-ok', () => mutate('DELETE', bindPath(ent, name), undefined, 'Unbound ' + name + ' from ' + ent.machine, () => subSaved(box, reload))
      .then(ok => { if (!ok) refuse(said, state.msg.text) })))
    openSub(ent, 'bound', 'unbind:' + name, box, row.appendChild(button('Cancel', S.btnGhost, 'horos-unbind-cancel', () => closeSub(true))))
  }

  // ---- R2-04 P1: credential add, adopt and edit (what hw cred add / adopt / edit do) -----------------------------
  // A credential is a record about a vault item: its id, kind, the item's reference name, dates and rotation days. Every
  // field is such a name, date or number: none takes a value, and the store refuses a ref that looks like one. The three
  // buttons sit in the details' row of buttons, not in the credential rows: a button more in each row costs the table the
  // width its ids, refs and dates need to stay on one line.
  function credsOf(ent) { return (state.creds.credentials || []).filter(c => c.machine === ent.machine) }

  function credTools(ent, frozen) {
    const why = frozen ? 'Frozen: unlock it first' : null, tools = []
    const tool = (kind, label) => { tools.push(subOpeners['cred-' + kind] = button(label, S.btnGhost, 'horos-cred-' + kind, () => credForm(ent, kind), why)) }
    tool('add', 'Add credential')
    // adopting promotes one of the machine's own vault refs and editing needs a credential: each is offered only then
    if ((ent.vault || []).length) tool('adopt', 'Adopt vault ref')
    if (credsOf(ent).length) tool('edit', 'Edit credential')
    return tools
  }

  // the credential rows the details draw come from the overview read: after a save it is read again, then they are redrawn
  async function credsRead() {
    try { await fetchCreds() } catch (e) { /* the save stands: the next refresh reads the list again */ }
    renderDetail()
  }

  // Edit picks one of the machine's credentials (c) and sends only what was changed.
  function credForm(ent, kind) {
    const mine = kind === 'edit' ? credsOf(ent) : []
    let c = mine[0]
    const title = kind === 'add' ? 'Add credential' : kind === 'adopt' ? 'Adopt a vault ref' : 'Edit a credential'
    const p = st('form', S.panel, null, { 'data-testid': 'horos-cred-form', 'data-kind': kind, 'aria-label': title + ' on ' + ent.machine })
    p.appendChild(st('h3', S.h3, title))
    const grid = p.appendChild(st('div', S.formGrid)), f = {}
    let first = null
    const put = (key, label, node) => { f[key] = node; first = first || node; grid.appendChild(field(label, node)) }
    const text = (key, label, attrs) => put(key, label, st('input', S.field, null, Object.assign({ type: 'text', 'aria-label': label, 'data-testid': 'horos-cred-f-' + key }, attrs)))
    const days = c ? { type: 'number', step: '1', placeholder: 'unchanged' } : { type: 'number', step: '1' }
    if (kind === 'add') text('id', 'Id (a-z, 0-9 and hyphens)', { required: 'required' })
    if (kind === 'adopt') put('name', 'Vault ref', select(ent.vault.map(v => [v, v]), ent.vault[0], 'horos-cred-f-name', 'Vault ref'))
    if (kind === 'edit') put('cred', 'Credential', select(mine.map(x => [x.id, x.id + ' (' + x.kind + ')']), c.id, 'horos-cred-f-cred', 'Credential'))
    else put('kind', 'Kind', select(CRED_KINDS.map(k => [k, k]), CRED_KINDS[0], 'horos-cred-f-kind', 'Kind'))
    if (kind === 'adopt') text('id', 'Id (optional: made from the ref\'s name)')
    else {
      text('ref', 'Vault ref (a name, never a value)', { required: 'required' })
      text('purpose', 'Purpose')
      if (kind === 'add') { text('login', 'Login user (ssh kinds only)'); text('also', 'Also on (machine ids)') }
      text('expires', 'Expires', { type: 'date' })
      text('interval', 'Rotate every (days)', Object.assign({ min: '1', max: '3650' }, days))
      text('warn', 'Warn before (days)', Object.assign({ min: '0' }, days))
    }
    // edit starts from the chosen credential's own values; picking another one starts again from that one's
    const own = () => {
      f.ref.value = c.vault_ref; f.purpose.value = c.purpose || ''; f.expires.value = c.expires || ''
      f.interval.value = String(c.interval_days ?? ''); f.warn.value = String(c.warn_days ?? '')
    }
    if (c) { own(); f.cred.addEventListener('change', () => { c = mine.filter(x => x.id === f.cred.value)[0]; own() }) }
    p.appendChild(st('p', S.why, kind === 'adopt'
      ? 'Makes one of this machine\'s vault refs a credential; the ref stays in its list. Edit the credential afterwards to give it a purpose, an expiry or rotation days.'
      : 'The vault ref is the name of the item in your vault: ' + CRED_REF_NOTE + '.' + (c ? ' Only what you change is saved; rotation days left empty stay as they are.' : ' Without an expiry or rotation days the credential is unscheduled.')))
    const said = p.appendChild(refusedLine('horos-cred-refused')), act = p.appendChild(st('div', S.actions))
    act.appendChild(st('button', S.btn, kind === 'add' ? 'Add' : kind === 'adopt' ? 'Adopt' : 'Save', { type: 'submit', 'data-testid': 'horos-cred-f-save' }))
    act.appendChild(button('Cancel', S.btnGhost, 'horos-cred-f-cancel', () => closeSub(true)))
    p.addEventListener('submit', ev => {
      if (ev && ev.preventDefault) ev.preventDefault()
      const v = k => (f[k].value || '').trim(), base = '/machines/' + encodeURIComponent(ent.id) + '/credentials'
      const num = (body, key, k) => { if (v(k) !== '' && (!c || Number(v(k)) !== c[key])) body[key] = Number(v(k)) }
      let method = 'POST', path = base, body = {}, done = null
      if (kind === 'adopt') {
        path = base + '/adopt'; body = { name: f.name.value, kind: f.kind.value }
        if (v('id')) body.id = v('id')
        done = 'Adopted ' + body.name + ' as a credential of ' + ent.machine
      } else if (kind === 'add') {
        if (!v('id') || !v('ref')) { refuse(said, 'Give the credential an id and a vault ref'); return }
        body = { id: v('id'), kind: f.kind.value, vault_ref: v('ref') }
        if (v('purpose')) body.purpose = v('purpose')
        if (v('login')) body.login_user = v('login')
        if (names(v('also')).length) body.also_on = names(v('also'))
        if (v('expires')) body.expires = v('expires')
        num(body, 'interval_days', 'interval'); num(body, 'warn_days', 'warn')
        done = 'Added credential ' + body.id + ' to ' + ent.machine
      } else {
        method = 'PUT'; path = credPath(ent, c, '')
        if (v('ref') !== c.vault_ref) body.vault_ref = v('ref')
        if (v('purpose') !== (c.purpose || '')) body.purpose = v('purpose')
        if (v('expires') !== (c.expires || '')) body.expires = v('expires')
        num(body, 'interval_days', 'interval'); num(body, 'warn_days', 'warn')
        if (!Object.keys(body).length) { closeSub(true); return } // nothing changed: nothing is sent
        done = 'Saved credential ' + ent.machine + '/' + c.id
      }
      mutate(method, path, body, done, () => subSaved(p, credsRead)).then(ok => { if (!ok) refuse(said, state.msg.text) })
    })
    openSub(ent, 'acts', 'cred-' + kind, p, first)
  }

  // ---- R2-04 T1: the Teams panel ---------------------------------------------------------------------
  // A team binds hardware boards (picked from the inventory's own) to Hermes kanban boards and agent profiles: its members
  // reach only those boards, and a caller in no team is not limited by teams. Only the operator edits teams (here and on
  // the CLI), never an agent. The Teams button opens the panel under the toolbar, beside the message line its saves and
  // refusals use. One form or confirm is open at a time, in a full-width row under its team (Add: under the head), and
  // closing it returns focus to the button that opened it. A refresh re-reads the list; it leaves an open form, and a
  // panel that would not change, as they are.
  let teamOpeners = {}, teamFirst = null, teamsDrawn = null

  function names(v) { return (v || '').split(/[\s,]+/).filter(Boolean) } // a name holds no whitespace, so both separate
  function teamsNow() { return JSON.stringify([state.teamsOpen, state.teams, state.teamsErr, uniq('board')]) }

  async function fetchTeams() {
    let r = null
    try { r = await call('GET', '/teams') } catch (e) { /* network: said below */ }
    state.teams = r && r.ok ? (r.body || {}).teams || [] : null
    state.teamsErr = state.teams ? null : 'Teams could not be loaded' + (r ? ': ' + refusal(r) : ' (network error)')
    if (!state.teamForm && teamsNow() !== teamsDrawn) renderTeams()
  }

  function openTeamForm(fm) { state.teamForm = fm; renderTeams(); teamFirst.focus() }
  function closeTeamForm() {
    const fm = state.teamForm
    state.teamForm = null
    renderTeams()
    const back = teamOpeners[fm.kind === 'add' ? 'add' : fm.kind + ':' + fm.name] || teamOpeners.add
    if (back) back.focus()
  }
  // after a save or a remove the list is re-read first, so the form closes onto the new list
  async function teamSaved() { await fetchTeams(); if (state.teamForm) closeTeamForm() }
  // A refusal is said in the message line, as everything on this page is, and repeated in the open form or confirm: a team
  // far down the list is not next to that line.
  function refusedLine(testid) { return st('p', 'display:none', null, { 'data-testid': testid }) } // R2-04 P1: the details' forms have one too
  function refuse(line, text) { say('error', text); line.textContent = text; line.setAttribute('style', S.refused); line.scrollIntoView({ block: 'nearest' }) }

  // one cell of names as chips; mark(name) adds a note in words (a board that no machine is on)
  function chipCell(list, mark) {
    const td = st('td', S.td, list.length ? null : '\u2014')
    if (list.length) {
      const box = td.appendChild(st('div', S.chips))
      list.forEach(n => box.appendChild(st('span', S.badge + ';font-weight:400', n + (mark ? mark(n) : ''))))
    }
    return td
  }

  function renderTeams() {
    teamBox.textContent = ''
    teamOpeners = {}; teamFirst = null; teamsDrawn = teamsNow()
    teamsBtn.textContent = 'Teams' + (state.teams ? ' (' + state.teams.length + ')' : '')
    teamsBtn.setAttribute('aria-expanded', String(state.teamsOpen))
    teamBox.setAttribute('style', state.teamsOpen ? '' : 'display:none')
    if (!state.teamsOpen) return
    const fm = state.teamForm, boards = uniq('board')
    const box = st('section', S.panel, null, { 'data-testid': 'horos-teams', 'aria-label': 'Teams' }), head = st('div', S.panelHead)
    head.appendChild(st('h3', S.h3, 'Teams'))
    box.appendChild(head)
    box.appendChild(st('p', S.why, 'The kanban boards and agent profiles of a team reach only its hardware boards. A caller in no team is not limited by teams.'))
    teamBox.appendChild(box)
    if (!state.teams) {
      box.appendChild(state.teamsErr ? st('p', S.notice, state.teamsErr, { role: 'status', 'data-testid': 'horos-teams-error' }) : st('p', S.why, 'Loading teams\u2026'))
      return
    }
    const tools = st('div', S.actions), why = boards.length ? null : 'Add a machine first: a team binds boards of the inventory'
    teamOpeners.add = tools.appendChild(button('Add team', S.btn, 'horos-team-add', () => openTeamForm({ kind: 'add' }), why))
    if (why) tools.appendChild(st('span', S.why, why))
    head.appendChild(tools)
    if (fm && fm.kind === 'add') box.appendChild(teamForm(null, boards))
    if (!state.teams.length) { box.appendChild(st('p', S.why, 'No teams yet: no caller is limited by teams.', { role: 'status', 'data-testid': 'horos-teams-empty' })); return }
    const wrap = st('div', S.tableWrap), table = st('table', S.table, null, { 'data-testid': 'horos-team-table' })
    const hd = el('thead'), hr = el('tr'), tb = el('tbody')
    TEAM_COLUMNS.forEach(h => hr.appendChild(st('th', S.th, h, { scope: 'col' })))
    hd.appendChild(hr); table.appendChild(hd)
    state.teams.forEach(t => {
      const tr = el('tr', { 'data-team': t.name }), td = st('td', S.td), act = st('div', S.actions)
      tr.appendChild(st('td', S.tdMain, t.name))
      tr.appendChild(chipCell(t.hardware_boards, b => boards.indexOf(b) < 0 ? ' (no machines)' : ''))
      tr.appendChild(chipCell(t.kanban_boards)); tr.appendChild(chipCell(t.profiles))
      ;[['edit', 'Edit', S.btnGhost], ['remove', 'Remove', S.btnDanger]].forEach(k => {
        const b = act.appendChild(button(k[1], k[2], 'horos-team-' + k[0], () => openTeamForm({ kind: k[0], name: t.name })))
        b.setAttribute('aria-label', k[1] + ' team ' + t.name)
        teamOpeners[k[0] + ':' + t.name] = b
      })
      td.appendChild(act); tr.appendChild(td); tb.appendChild(tr)
      if (fm && fm.name === t.name) { // the open form or confirm, in a full-width row under its team
        const cell = st('td', S.inlineCell, null, { colspan: String(TEAM_COLUMNS.length) }), row = el('tr', { 'data-testid': 'horos-team-inline' })
        cell.appendChild(fm.kind === 'edit' ? teamForm(t, boards) : teamRemove(t))
        row.appendChild(cell); tb.appendChild(row)
      }
    })
    table.appendChild(tb); wrap.appendChild(table); box.appendChild(wrap)
  }

  // Add (t is null) or edit one team. Hardware boards are ticked from the inventory's boards; a board of this team that no
  // machine is on any more stays listed, so a save keeps it unless it is unticked.
  function teamForm(t, boards) {
    const add = !t, mine = add ? [] : t.hardware_boards, all = boards.concat(mine.filter(b => boards.indexOf(b) < 0))
    const p = st('form', add ? TEAM_ADD_STYLE : S.panelIn, null, { 'data-testid': 'horos-team-form', 'aria-label': add ? 'Add team' : 'Edit team ' + t.name })
    p.appendChild(st('h3', S.h3, add ? 'Add team' : 'Edit team ' + t.name))
    let nameIn = null
    if (add) {
      nameIn = st('input', S.field + ';max-width:20rem', null, { type: 'text', required: 'required', 'aria-label': 'Team name', 'data-testid': 'horos-team-f-name' })
      p.appendChild(field('Name (lowercase letters, digits and hyphens)', nameIn))
    }
    const picks = st('div', S.checks, null, { role: 'group', 'aria-label': 'Hardware boards' })
    const ticks = all.map(b => {
      const c = st('input', 'margin:0', null, { type: 'checkbox', 'data-testid': 'horos-team-f-board', 'data-board': b })
      c.checked = mine.indexOf(b) >= 0
      const lab = picks.appendChild(st('label', S.check))
      lab.appendChild(c); lab.appendChild(el('span', {}, b + (boards.indexOf(b) < 0 ? ' (no machines)' : '')))
      return c
    })
    p.appendChild(field('Hardware boards', picks))
    const grid = st('div', S.formGrid)
    const kanbanIn = st('input', S.field, null, { type: 'text', placeholder: 'board-one, board-two', 'aria-label': 'Kanban boards', 'data-testid': 'horos-team-f-kanban' })
    const profIn = st('input', S.field, null, { type: 'text', placeholder: 'profile-one, profile-two', 'aria-label': 'Agent profiles', 'data-testid': 'horos-team-f-profiles' })
    kanbanIn.value = add ? '' : t.kanban_boards.join(', '); profIn.value = add ? '' : t.profiles.join(', ')
    grid.appendChild(field('Kanban boards', kanbanIn)); grid.appendChild(field('Agent profiles', profIn))
    p.appendChild(grid)
    p.appendChild(st('p', S.why, 'A team needs at least one hardware board and at least one kanban board or profile. Separate names with commas or spaces.'))
    const said = p.appendChild(refusedLine('horos-team-refused'))
    const act = st('div', S.actions)
    act.appendChild(st('button', S.btn, add ? 'Add' : 'Save', { type: 'submit', 'data-testid': 'horos-team-f-save' }))
    act.appendChild(button('Cancel', S.btnGhost, 'horos-team-f-cancel', closeTeamForm))
    p.appendChild(act)
    p.addEventListener('keydown', ev => { if (ev.key === 'Escape') closeTeamForm() })
    p.addEventListener('submit', ev => {
      if (ev && ev.preventDefault) ev.preventDefault()
      const name = add ? (nameIn.value || '').trim() : t.name
      if (!name) { refuse(said, 'Give the team a name'); return }
      // PUT replaces: an Add under a taken name would overwrite that team
      if (add && state.teams.some(x => x.name === name)) { refuse(said, 'Team ' + name + ' already exists: edit it instead'); return }
      mutate('PUT', '/teams/' + encodeURIComponent(name), { hardware_boards: all.filter((b, i) => ticks[i].checked), kanban_boards: names(kanbanIn.value), profiles: names(profIn.value) },
        (add ? 'Added team ' : 'Saved team ') + name, teamSaved).then(ok => { if (!ok) refuse(said, state.msg.text) })
    })
    teamFirst = add ? nameIn : ticks[0]
    return p
  }

  // The Remove confirm says what removing changes for the team's members; focus starts on Cancel.
  function teamRemove(t) {
    const pad = st('div', S.panelIn)
    const box = pad.appendChild(st('div', S.notice + ';display:flex;align-items:center;gap:12px;flex-wrap:wrap', null, { role: 'alertdialog', 'aria-label': 'Remove team ' + t.name, 'data-testid': 'horos-team-remove-confirm' }))
    box.appendChild(el('p', {}, 'Remove team ' + t.name + '? Its kanban boards and profiles that are in no other team are then not limited by teams.'))
    const said = refusedLine('horos-team-refused')
    box.appendChild(button('Confirm remove', S.btnDanger, 'horos-team-remove-ok', () => mutate('DELETE', '/teams/' + encodeURIComponent(t.name), undefined, 'Removed team ' + t.name, teamSaved)
      .then(ok => { if (!ok) refuse(said, state.msg.text) })))
    teamFirst = box.appendChild(button('Cancel', S.btnGhost, 'horos-team-remove-cancel', closeTeamForm))
    box.addEventListener('keydown', ev => { if (ev.key === 'Escape') closeTeamForm() })
    pad.appendChild(said)
    return pad
  }

  // ---- BMC and IP-KVM: what is recorded, and one operation per click. Rendering contacts nothing. ----
  function oobPath(ent, slot) { return '/machines/' + encodeURIComponent(ent.id) + '/oob' + (slot ? '/' + slot : '') }

  function renderOob(panel, ent) {
    const block = ent.oob || {}, have = OOB_SLOTS.filter(s => block[s[0]]), frozen = ent.lock === 'frozen'
    const box = panel.appendChild(st('div', CRED_BOX_STYLE, null, { 'data-testid': 'horos-oob' }))
    const head = box.appendChild(st('div', S.panelHead)), tools = st('div', S.actions)
    head.appendChild(st('h3', S.h3 + ';font-size:0.875rem', 'BMC and IP-KVM')); head.appendChild(tools)
    OOB_SLOTS.filter(s => !block[s[0]]).forEach(s => { subOpeners['oob-' + s[0]] = tools.appendChild(button('Add ' + s[1], S.btnGhost, 'horos-oob-add-' + s[0], () => oobForm(ent, s), frozen ? 'Frozen: unlock it first' : null)) })
    if (!have.length) { box.appendChild(st('p', S.why, 'None recorded. With a BMC (iDRAC, iLO, IPMI) or an IP-KVM you can see the screen, read the hardware log and switch the power while the system is down.')); return }
    const dl = box.appendChild(st('dl', S.dl))
    have.forEach(s => {
      const e = block[s[0]], row = st('span', S.actions)
      row.appendChild(el('span', {}, e.kind + ' at ' + e.url + (e.user ? ' as ' + e.user : '') + ', vault ref ' + e.ref + (e.serial ? ', serial console through ' + e.serial_alias : '')))
      if (/^https?:/.test(e.url)) row.appendChild(st('a', S.link, 'Open its web page', { href: e.url, target: '_blank', rel: 'noopener noreferrer', 'data-testid': 'horos-oob-open' }))
      subOpeners['oob-' + s[0]] = row.appendChild(button('Change', S.btnGhost, 'horos-oob-edit-' + s[0], () => oobForm(ent, s), frozen ? 'Frozen: unlock it first' : null))
      dlRow(dl, s[1], row).setAttribute('style', S.dt + ';align-self:baseline')
      row.setAttribute('style', S.actions + ';align-items:baseline')
      row.parentNode.setAttribute('style', S.dd + ';align-self:baseline')
    })
    const can = op => have.some(s => OOB_CAN[block[s[0]].kind].indexOf(op) >= 0), busy = state.oobBusy[ent.id]
    const off = busy ? 'Waiting for the device' : frozen ? 'Frozen: unlock it first' : ent.contact === 'never' ? 'Contact is never: set it to on-request first' : null
    const act = box.appendChild(st('div', S.actions))
    ;[['status', 'Status'], ['screen', 'Screenshot'], ['sensors', 'Sensors'], ['log', 'Event log']].forEach(o => {
      if (o[0] === 'status' || can(o[0])) act.appendChild(button(o[1], S.btnGhost, 'horos-oob-' + o[0], () => oobRun(ent, o[0]), off))
    })
    if (can('power')) act.appendChild(button('Power\u2026', S.btnDanger, 'horos-oob-power', () => oobAsk(ent, 'power'), off))
    if (can('boot')) act.appendChild(button('Next boot\u2026', S.btnGhost, 'horos-oob-boot', () => oobAsk(ent, 'boot'), off))
    if (off && !busy) box.appendChild(st('p', S.why, off))
    const out = box.appendChild(st('div', S.stack, null, { role: 'status', 'data-testid': 'horos-oob-result' }))
    if (busy) out.appendChild(st('p', S.why, 'Asking the device\u2026'))
    else if (state.oob[ent.id]) oobResult(out, ent, state.oob[ent.id])
  }

  function oobResult(out, ent, r) {
    out.appendChild(st('p', S.why, r.title + ', ' + when(r.at)))
    if (r.error) { out.appendChild(st('p', S.refused, r.error)); return }
    const b = r.body, dl = st('dl', S.dl)
    if (r.op === 'status') {
      OOB_SLOTS.filter(s => b[s[0]]).forEach(s => {
        const x = b[s[0]], next = x.next_boot && x.next_boot.enabled && x.next_boot.enabled !== 'Disabled' ? 'next boot: ' + x.next_boot.device : ''
        dlRow(dl, s[1], x.error || ['power ' + x.power, x.health && 'health ' + x.health, x.model, x.serial_number && 'serial ' + x.serial_number, x.bios && 'BIOS ' + x.bios, (x.faults || []).join(', '), next].filter(Boolean).join('; '))
      })
      out.appendChild(dl)
    } else if (r.op === 'screen') out.appendChild(st('img', 'display:block;max-width:100%;border:1px solid var(--color-border, var(--dt-border));border-radius:8px', null, { src: b.image, alt: 'Screen of ' + ent.machine + (b.text ? ': ' + b.text : ''), 'data-testid': 'horos-oob-image' }))
    else if (r.op === 'sensors') { b.sensors.forEach(x => dlRow(dl, x.name, [x.value == null ? 'no reading' : x.value + (x.unit ? ' ' + x.unit : ''), x.health && x.health !== 'OK' ? x.health : ''].filter(Boolean).join('; '))); out.appendChild(b.sensors.length ? dl : st('p', S.why, 'The BMC reports no sensors.')) }
    else if (r.op === 'log') { b.entries.forEach(x => dlRow(dl, x.at || '\u2014', (x.severity && x.severity !== 'OK' ? x.severity + ': ' : '') + x.message)); out.appendChild(b.entries.length ? dl : st('p', S.why, 'The event log is empty.')) }
    else out.appendChild(st('p', '', r.op === 'power' ? 'Sent. Ask for the status in a moment: a system takes from seconds to minutes.' : 'Set for the next boot only. It applies when the machine restarts.'))
  }

  async function oobRun(ent, op, value, title) {
    state.oobBusy[ent.id] = true; renderDetail()
    let r = null
    try { r = await call('POST', oobPath(ent), Object.assign({ confirm: true, op: op }, value ? { value: value } : {})) } catch (e) { /* network: said below */ }
    delete state.oobBusy[ent.id]
    state.oob[ent.id] = { op: op, at: Date.now() / 1000, title: title || { status: 'Status', screen: 'Screenshot', sensors: 'Sensors', log: 'Event log, newest first' }[op], body: r && r.ok ? r.body : null, error: r ? (r.ok ? null : refusal(r)) : 'Could not reach the Horos backend (network error)' }
    renderDetail()
  }

  function oobAsk(ent, op) {
    const power = op === 'power', list = power ? OOB_POWER : OOB_BOOT
    const p = st('form', S.panel, null, { 'data-testid': 'horos-oob-ask', 'aria-label': (power ? 'Power of ' : 'Next boot of ') + ent.machine })
    p.appendChild(st('h3', S.h3, (power ? 'Power of ' : 'Next boot of ') + ent.machine))
    const pick = select(list, list[0][0], 'horos-oob-pick', power ? 'Power action' : 'Boot from')
    p.appendChild(field(power ? 'Action' : 'Boot from, the next time only', pick))
    if (power) p.appendChild(st('p', S.notice, 'Everything but Power on ends what runs on the machine. Reset, power cycle and force off cut it off without a shutdown and can lose data.'))
    const act = p.appendChild(st('div', S.actions))
    act.appendChild(st('button', power ? S.btnDanger : S.btn, power ? 'Confirm' : 'Set', { type: 'submit', 'data-testid': 'horos-oob-ok' }))
    act.appendChild(button('Cancel', S.btnGhost, 'horos-oob-cancel', () => closeSub(true)))
    p.addEventListener('submit', ev => {
      if (ev && ev.preventDefault) ev.preventDefault()
      const value = pick.value, name = list.filter(x => x[0] === value)[0][1]
      closeSub()
      oobRun(ent, op, value, (power ? 'Power: ' : 'Next boot: ') + name)
    })
    openSub(ent, 'acts', 'bind', p, pick)
  }

  function oobForm(ent, s) {
    const slot = s[0], now = (ent.oob || {})[slot], f = {}, title = (now ? 'Change the ' : 'Add a ') + s[1]
    const p = st('form', S.panel, null, { 'data-testid': 'horos-oob-form', 'aria-label': title + ' of ' + ent.machine })
    p.appendChild(st('h3', S.h3, title))
    const grid = p.appendChild(st('div', S.formGrid)), rows = {}
    const put = (key, label, node) => { f[key] = node; rows[key] = grid.appendChild(field(label, node)) }
    const text = (key, label, attrs) => { put(key, label, st('input', S.field, null, Object.assign({ type: 'text', 'aria-label': label, 'data-testid': 'horos-oob-f-' + key }, attrs))); f[key].value = (now && now[key]) || '' }
    put('kind', 'Kind', select(OOB_KINDS[slot], now ? now.kind : OOB_KINDS[slot][0][0], 'horos-oob-f-kind', 'Kind'))
    text('url', 'Address', { required: 'required' })
    text('user', 'Login user')
    text('ref', 'Vault ref (a name, never a value)', { required: 'required', placeholder: 'item-name#' + CRED_PW })
    text('cert_sha256', 'Certificate to trust (sha256, for a self-signed one)')
    if (slot === 'bmc') {
      put('serial', 'Serial console', select([['', 'none'], ['idrac', 'iDRAC'], ['ilo', 'iLO'], ['supermicro', 'Supermicro']], (now && now.serial) || '', 'horos-oob-f-serial', 'Serial console'))
      text('serial_alias', 'Its ssh config Host (key login to the BMC)')
    }
    const styles = {}
    Object.keys(rows).forEach(x => { styles[x] = rows[x].getAttribute('style') || '' })
    const hint = p.appendChild(st('p', S.why, ''))
    function fit() { // only the fields the kind uses; the rest is neither shown nor sent
      const k = f.kind.value, show = { user: k !== 'jetkvm', cert_sha256: k !== 'ipmi', serial: k === 'redfish', serial_alias: k === 'redfish' }
      Object.keys(show).forEach(x => { if (rows[x]) rows[x].setAttribute('style', show[x] ? styles[x] : 'display:none') })
      if (!f.url.value || /^(https|ipmi):\/\/$/.test(f.url.value)) f.url.value = OOB_URLS[k]
      hint.textContent = k === 'jetkvm' ? 'On the JetKVM turn on Settings > Access > Agents and API, make a token with the Control role (not Admin) and store it in your vault.'
        : 'The ' + CRED_PW + ' stays in your vault; Horos reads it for each use. Saving contacts nothing: use Status afterwards. If the device signed its own certificate, Status shows the sha256 to compare and enter here.'
      return show
    }
    f.kind.addEventListener('change', fit); fit()
    const said = p.appendChild(refusedLine('horos-oob-refused')), act = p.appendChild(st('div', S.actions))
    act.appendChild(st('button', S.btn, 'Save', { type: 'submit', 'data-testid': 'horos-oob-save' }))
    if (now) act.appendChild(button('Remove', S.btnDanger, 'horos-oob-remove', () => mutate('DELETE', oobPath(ent, slot), undefined, 'Removed the ' + s[1] + ' of ' + ent.machine, () => { delete state.oob[ent.id]; return subSaved(p, reload) }).then(ok => { if (!ok) refuse(said, state.msg.text) })))
    act.appendChild(button('Cancel', S.btnGhost, 'horos-oob-f-cancel', () => closeSub(true)))
    p.addEventListener('submit', ev => {
      if (ev && ev.preventDefault) ev.preventDefault()
      const show = fit(), body = {}
      Object.keys(f).forEach(k => { const v = (f[k].value || '').trim(); if (v && show[k] !== false) body[k] = v })
      mutate('PUT', oobPath(ent, slot), body, 'Saved the ' + s[1] + ' of ' + ent.machine, () => { delete state.oob[ent.id]; return subSaved(p, reload) }).then(ok => { if (!ok) refuse(said, state.msg.text) })
    })
    openSub(ent, 'acts', 'oob-' + slot, p, f.kind)
  }

  // Per-agent permissions: every Hermes profile, what is set for it, and one open form. They only narrow; the server checks them.
  let permOpeners = {}, permsDrawn = null

  function permLabel(right) { return PERM_LABELS[right] || right }
  function permsNow() { return JSON.stringify([state.permsOpen, state.perms, state.permsErr]) }

  async function fetchPerms() {
    let r = null
    try { r = await call('GET', '/permissions') } catch (e) { /* network: said below */ }
    state.perms = r && r.ok ? r.body : null
    state.permsErr = state.perms ? null : 'Agent permissions could not be loaded' + (r ? ': ' + refusal(r) : ' (network error)')
    if (!state.permEdit && permsNow() !== permsDrawn) renderPerms()
  }

  function closePermForm() {
    const back = state.permEdit
    state.permEdit = null
    renderPerms()
    if (permOpeners[back]) permOpeners[back].focus()
  }
  async function permSaved() { await fetchPerms(); if (state.permEdit) closePermForm() }

  function rightsText(rights) {
    return state.perms.rights.filter(k => k in rights).map(k => (rights[k] ? 'Allow: ' : 'Deny: ') + permLabel(k))
  }

  function renderPerms() {
    permBox.textContent = ''
    permOpeners = {}; permsDrawn = permsNow()
    permsBtn.setAttribute('aria-expanded', String(state.permsOpen))
    permBox.setAttribute('style', state.permsOpen ? '' : 'display:none')
    if (!state.permsOpen) return
    const box = permBox.appendChild(st('section', S.panel, null, { 'data-testid': 'horos-perms', 'aria-label': 'Agent permissions' }))
    box.appendChild(st('h3', S.h3, 'Agent permissions'))
    box.appendChild(st('p', S.why, 'What each agent (a Hermes profile) may do. A machine\'s type and policy stay the limit: allowing a right here never goes past them.'))
    if (!state.perms) {
      box.appendChild(state.permsErr ? st('p', S.notice, state.permsErr, { role: 'status', 'data-testid': 'horos-perms-error' }) : st('p', S.why, 'Loading agent permissions\u2026'))
      return
    }
    const p = state.perms, off = p.rights.filter(k => !p.defaults[k]).map(permLabel)
    box.appendChild(st('p', S.why, 'Without a setting, everything is allowed except: ' + off.join('; ') + '.'))
    const gone = Object.keys(p.agents).filter(a => p.profiles.indexOf(a) < 0)
    const wrap = box.appendChild(st('div', S.tableWrap)), table = wrap.appendChild(st('table', S.table, null, { 'data-testid': 'horos-perm-table' }))
    const hr = table.appendChild(el('thead')).appendChild(el('tr')), tb = table.appendChild(el('tbody'))
    PERM_COLUMNS.forEach(h => hr.appendChild(st('th', S.th, h, { scope: 'col' })))
    p.profiles.concat(gone).forEach(agent => {
      const entry = p.agents[agent], tr = tb.appendChild(el('tr', { 'data-agent': agent })), own = entry ? rightsText(entry.rights) : []
      tr.appendChild(st('td', S.tdMain, agent + (gone.indexOf(agent) >= 0 ? ' (no such profile)' : '')))
      if (own.length) tr.appendChild(chipCell(own))
      else tr.appendChild(st('td', S.td, 'Defaults'))
      tr.appendChild(chipCell(entry ? Object.keys(entry.machines).sort().map(m => m + ' \u2014 ' + rightsText(entry.machines[m]).join(', ')) : []))
      const act = tr.appendChild(st('td', S.td)).appendChild(st('div', S.actions))
      const edit = act.appendChild(button('Edit', S.btnGhost, 'horos-perm-edit', () => { state.permEdit = agent; renderPerms() }))
      edit.setAttribute('aria-label', 'Edit permissions of ' + agent)
      permOpeners[agent] = edit
      if (state.permEdit === agent) {
        const cell = st('td', S.inlineCell, null, { colspan: String(PERM_COLUMNS.length) }), row = tb.appendChild(el('tr', { 'data-testid': 'horos-perm-inline' }))
        cell.appendChild(permForm(agent, entry || { rights: {}, machines: {} })); row.appendChild(cell)
      }
    })
  }

  // One Default / Allow / Deny choice per right, for every machine and for each machine with exceptions. Save replaces the entry.
  function permForm(agent, entry) {
    const p = state.perms, form = st('form', S.panelIn, null, { 'data-testid': 'horos-perm-form', 'aria-label': 'Permissions of ' + agent })
    const read = [] // [machine or null, () => rights]
    form.appendChild(st('h3', S.h3, 'Permissions of ' + agent))
    function choices(at, machine, rights) {
      const grid = at.appendChild(st('div', S.formGrid)), picks = p.rights.map(k => {
        const unset = machine ? 'Same as every machine' : 'Default (' + (p.defaults[k] ? 'allowed' : 'denied') + ')'
        const s = select([['', unset], ['allow', 'Allow'], ['deny', 'Deny']], k in rights ? (rights[k] ? 'allow' : 'deny') : '', 'horos-perm-right', permLabel(k) + (machine ? ' on ' + machine : ' on every machine'))
        s.setAttribute('data-right', k); s.setAttribute('data-machine', machine || '')
        grid.appendChild(field(permLabel(k), s))
        return [k, s]
      })
      const row = [machine, () => { const out = {}; picks.forEach(x => { if (x[1].value) out[x[0]] = x[1].value === 'allow' }); return out }]
      read.push(row)
      return row
    }
    form.appendChild(st('strong', '', 'On every machine'))
    choices(form, null, entry.rights)
    const extra = form.appendChild(st('div', S.stack)), adder = form.appendChild(st('div', S.actions))
    function fillAdder() {
      adder.textContent = ''
      const left = uniq('machine').filter(m => !read.some(r => r[0] === m))
      if (!left.length) return
      const pick = adder.appendChild(select([['', 'Choose a machine']].concat(left.map(m => [m, m])), '', 'horos-perm-machine', 'Machine for an exception'))
      adder.appendChild(button('Add exception', S.btnGhost, 'horos-perm-add', () => { if (pick.value) { addMachine(pick.value, {}); fillAdder() } }))
    }
    function addMachine(m, rights) {
      const box = extra.appendChild(st('div', TEAM_ADD_STYLE, null, { role: 'group', 'aria-label': 'Exceptions on ' + m, 'data-testid': 'horos-perm-exception' }))
      const top = box.appendChild(st('div', S.panelHead))
      top.appendChild(st('strong', '', 'Only on ' + m))
      const row = choices(box, m, rights)
      top.appendChild(button('Remove exception', S.btnGhost, 'horos-perm-drop', () => { read.splice(read.indexOf(row), 1); box.remove(); fillAdder() }))
    }
    Object.keys(entry.machines).sort().forEach(m => addMachine(m, entry.machines[m]))
    fillAdder()
    const said = form.appendChild(refusedLine('horos-perm-refused')), act = form.appendChild(st('div', S.actions))
    act.appendChild(st('button', S.btn, 'Save', { type: 'submit', 'data-testid': 'horos-perm-save' }))
    act.appendChild(button('Cancel', S.btnGhost, 'horos-perm-cancel', closePermForm))
    form.addEventListener('keydown', ev => { if (ev.key === 'Escape') closePermForm() })
    form.addEventListener('submit', ev => {
      if (ev && ev.preventDefault) ev.preventDefault()
      const body = { rights: {}, machines: {} }, path = '/permissions/' + encodeURIComponent(agent)
      read.forEach(r => { const got = r[1](); if (!r[0]) body.rights = got; else if (Object.keys(got).length) body.machines[r[0]] = got })
      const empty = !Object.keys(body.rights).length && !Object.keys(body.machines).length
      if (empty && !p.agents[agent]) { closePermForm(); return }
      mutate(empty ? 'DELETE' : 'PUT', path, empty ? undefined : body, 'Saved permissions of ' + agent, permSaved).then(ok => { if (!ok) refuse(said, state.msg.text) })
    })
    return form
  }

  async function checkNow(ent) {
    state.busy[ent.id] = true; renderTable(); renderDetail()
    try {
      const r = await call('POST', '/health/' + encodeURIComponent(ent.id) + '/check')
      if (!r.ok) say('error', refusal(r))
      else say('ok', ent.machine + ': ' + (STATUS_LABEL[r.body.health.status] || r.body.health.status))
    } catch (e) { say('error', 'Check failed (network error)') }
    delete state.busy[ent.id]
    await reload()
  }

  // A refused limit (429) disables every Console button with the reason until a session frees its slot; the
  // server stays the authority, so the next click after that asks it again.
  function setLimit(text) { state.limit = text; renderTable(); renderDetail() }

  function onSsh(ent, bt, key) {
    openSsh({
      entity: ent, prompts: prompts, anchor: key, consoles: consoles, fetch: f,
      mintTicket: () => mintPluginTicket(f),
      dial: t => dialPluginSocket(g.WebSocket, g.location, t),
      later: (fn, ms) => ctx.setTimeout(fn, ms),
      track: close => { live.add(close); return () => live.delete(close) },
      onFreed: () => { if (state.limit) { say('info', ''); setLimit(null) } },
      popOut: e => g.open(consoleUrl(g.location, e.id), '_blank', 'noopener')
    }).then(res => {
      if (!res || res.ok || res.reason === 'cancelled') return
      if (res.reason === 'sockets_unavailable' && bt) {
        bt.disabled = true; bt.title = NO_SOCKETS; bt.setAttribute('style', S.btn + ';' + S.btnOff)
        bt.parentNode.appendChild(st('span', S.why, NO_SOCKETS))
      } else if (res.reason === 'nonce_429') {
        say('error', refusalText(res))
        setLimit(AT_LIMIT)
      } else { const text = refusalText(res); if (text) say('error', text) }
    })
  }

  // The list read is the only thing the refresh timer does: it reads the inventory and stored results and
  // never contacts a machine. Open forms are left alone so typing is not lost.
  async function reload() {
    let r
    try { r = await f(API + '/entities', { credentials: 'same-origin' }) } catch (e) { return fail('Horos inventory could not be loaded (network error)') }
    if (r.status === 404) return fail(NO_BACKEND)
    if (!r.ok) return fail('Horos inventory could not be loaded (status ' + r.status + ')')
    state.data = await r.json()
    renderFilters(); renderTable()
    if (!state.form) { renderForm(); renderDetail() }
    fetchCreds(); fetchTeams()
    if (state.permsOpen) fetchPerms()
    // R2-04 P1: what the forms pick from; a picker that is open takes the new list in place
    fetchPicks('hosts', '/ssh-hosts', () => { if (state.form && state.form.fill) state.form.fill() })
    fetchPicks('bindings', '/bindings', () => { if (state.sub && state.sub.fill) state.sub.fill() })
    return true
  }

  function fail(text) {
    list.textContent = ''
    list.appendChild(st('p', S.notice, text, { 'data-testid': 'horos-error', role: 'status' }))
    return false
  }

  const first = await reload()
  if (first === false) return function () {}
  state.surface = await probeSurface(f)
  if (!state.surface.supported) {
    unsupported.appendChild(st('p', S.notice, 'Console unavailable: ' + state.surface.reason, { 'data-testid': 'horos-unsupported', role: 'status' }))
  }
  renderTable(); renderDetail()

  // 30 s safety net for backend-side health changes; host-tracked, so disable/hot-reload clears it too.
  function tick() {
    if (state.dead) return
    state.timer = ctx.setTimeout(() => { reload().then(tick, tick) }, REFRESH_MS)
  }
  tick()
  healthReload = reload
  const dispose = function () { state.dead = true; if (state.timer) state.timer(); state.timer = null; stopAgentPoll(); healthReload = null; live.forEach(close => close()); live.clear() }
  ctx.onDispose(dispose)
  return dispose
}

// The pop-out route (#/horos/console?machine=<id>): one full-height console for one machine. It applies the same
// checks as the inline Console button, then asks for its own Confirm (new nonce, new audited session).
function startConsole(root, g, ctx) {
  const f = g.fetch.bind(g)
  const m = /[?&]machine=([^&]*)/.exec(g.location.hash || '')
  const id = m ? decodeURIComponent(m[1]) : ''
  const live = new Set()
  const dispose = function () { live.forEach(close => close()); live.clear() }
  ctx.onDispose(dispose)
  root.textContent = ''
  root.setAttribute('style', S.single)
  const head = st('div', S.head)
  const heading = el('div')
  heading.appendChild(st('h2', S.title, 'Console'))
  heading.appendChild(st('p', S.lead, 'A console session opens only after you confirm.'))
  head.appendChild(heading)
  const msgBox = el('div'), slot = el('div'), area = st('div', S.area)
  ;[head, msgBox, slot, area].forEach(n => root.appendChild(n))
  const prompts = createPrompts()
  prompts.anchors.page = slot
  const say = text => { msgBox.textContent = ''; if (text) msgBox.appendChild(st('p', S.notice, text, { role: 'status', 'data-testid': 'horos-console-msg' })) }
  async function go() {
    let r
    try { r = await f(API + '/entities', { credentials: 'same-origin' }) } catch (e) { say('Horos inventory could not be loaded (network error)'); return }
    if (r.status === 404) { say(NO_BACKEND); return }
    if (!r.ok) { say('Horos inventory could not be loaded (status ' + r.status + ')'); return }
    const ent = ((await r.json()).entities || []).filter(e => e.id === id)[0]
    if (!ent) { say('No such machine: ' + id); return }
    const b = (ent.buttons || []).filter(x => x.kind === 'ssh')[0]
    if (!b) { say('No Console is available for ' + ent.machine); return }
    const why = consoleWhy(b, await probeSurface(f), null)
    if (why) { say('Console unavailable: ' + why); return }
    const res = await openSsh({
      entity: ent, prompts: prompts, anchor: 'page', consoles: createSingleConsole(area), fetch: f,
      mintTicket: () => mintPluginTicket(f),
      dial: t => dialPluginSocket(g.WebSocket, g.location, t),
      later: (fn, ms) => ctx.setTimeout(fn, ms),
      track: close => { live.add(close); return () => live.delete(close) },
      onFreed: () => say('This console is closed. Reload this tab to open another.')
    })
    if (res.ok) return
    say(res.reason === 'cancelled' ? 'Cancelled: nothing was opened. Reload this tab to try again.' : refusalText(res))
  }
  go().catch(() => say('Console could not open (unexpected error)'))
  return dispose
}

function ConsolePage({ ctx }) {
  const ref = useRef(null)
  useEffect(() => {
    const mount = ref.current
    if (!mount) return undefined
    const root = document.createElement('div')
    mount.appendChild(root)
    const stop = startConsole(root, window, ctx)
    return () => { stop(); mount.textContent = '' }
  }, [])
  return jsx('div', { className: 'horos-page h-full overflow-auto p-3 text-sm', ref: ref, children: null })
}

function HorosPage({ ctx }) {
  const ref = useRef(null)
  useEffect(() => {
    const mount = ref.current
    if (!mount) return undefined
    const layout = st('div', S.layout), list = document.createElement('div')
    layout.appendChild(list)
    const dock = createDock(layout, window, ctx)
    mount.appendChild(layout)
    let stop = null, gone = false
    start(list, dock, window, ctx).then(fn => { if (gone && fn) fn(); else stop = fn })
    return () => { gone = true; if (stop) stop(); dock.dispose(); mount.textContent = '' }
  }, [])
  return jsx('div', { className: 'horos-page h-full overflow-auto p-3 text-sm', ref: ref, children: null })
}

export default {
  id: PLUGIN, // must match the folder name
  name: 'Horos',
  defaultEnabled: false, // opt-in: inventories in Capabilities > Plugins until the user flips it on
  register(ctx) {
    // Backend health checker pushes plugin.horos.health.updated; reload the page on it (timer stays a fallback).
    ctx.onEvent('plugin.horos.health.updated', () => { if (healthReload) healthReload() })
    ctx.registerMany([
      { id: 'page', area: ROUTES_AREA, data: { path: PATH }, render: () => jsx(HorosPage, { ctx: ctx }) },
      { id: 'console', area: ROUTES_AREA, data: { path: CONSOLE_PATH }, render: () => jsx(ConsolePage, { ctx: ctx }) },
      { id: 'nav', area: SIDEBAR_NAV_AREA, data: { path: PATH, label: 'Horos', codicon: 'server' } },
      { id: 'open', area: PALETTE_AREA, data: { id: 'horos.open', label: 'Open Horos', keywords: ['machines', 'inventory'], run: () => host.navigate(PATH) } }
    ])
    takePopIn(window, ctx)
  }
}
