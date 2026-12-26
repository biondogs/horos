# Horos dashboard audit — deviations, missed SDK opportunities, optimizations

Scope audited: `dashboard/plugin_api.py`, `dashboard/manifest.json`, `dashboard/dist/index.js`
under the plugin directory (now `horos/`). Guidance = [guidance.md](guidance.md)
(line numbers cited as "guidance.md:N"). Cross-checked against
`~/.hermes/hermes-agent/apps/docs/content/en/developer-guide/plugins/public-api.md`.

## Findings

1. **Wrong import source for `load_config_readonly`** — `dashboard/plugin_api.py:80`
   (`from hermes_cli.plugins import load_config_readonly`).
   Guidance: "Path/YAML handling uses Hermes helpers: ... `load_config_readonly()` from
   `hermes_cli.config`" (guidance.md:69). The public-API table lists `hermes_cli.plugins` only for
   the name `PluginContext`; `load_config_readonly` is listed from `hermes_cli.config`.
   **Severity: med.** Fix: import from `hermes_cli.config` (`from hermes_cli.config import
   load_config_readonly`), matching the guidance and avoiding a private-import warning from
   `hermes plugins validate`.
   Status: fixed in 8512a (dashboard/plugin_api.py:86 — hermes_cli.config first, hermes_cli.plugins fallback).

2. **Private Hermes import: `hermes_cli.webapp_sign_in`** — `dashboard/plugin_api.py:177-178`
   (`from hermes_cli import webapp_sign_in; gateway = webapp_sign_in.cookie_gateway(request)`).
   `hermes_cli.webapp_sign_in` does not appear in the public-API table (public-api.md), so
   `hermes plugins validate` will warn on it (public-api.md: "validate warns ... on any other
   import of a Hermes module"; guidance.md:132-133 spirit: import public names only).
   **Severity: med.** Fix: resolve the cookie gateway through a listed public surface
   (`hermes_cli.dashboard_auth` is a whole-module public row) or ask for a hook/exported name
   instead of reaching into `webapp_sign_in`; until then, at least document the import as
   knowingly private.
   Status: fixed in 2.4.0 - the page recognizes the session cookie by its public name; Hermes verified the session, and
   `check_cookie_session` refuses every other way to one.

3. **`GET /entities` can raise a bare 500 instead of JSON error** —
   `dashboard/plugin_api.py:214-233` (route body has no try/except; any `Inventory`/health-store
   failure propagates to FastAPI).
   Guidance: "always return a JSON string (success and errors alike); never raise — catch all
   exceptions and return error JSON" (guidance.md:52). The route is the dashboard's only data
   source, so a corrupt inventory.yaml blanks the whole page (see finding 5).
   **Severity: med.** Fix: wrap the route body and return
   `JSONResponse(status_code=..., content={"detail": ...})` on `HorosError`/OSError, the same
   pattern `_guarded` already uses at plugin_api.py:281-288.
   Status: fixed in 8512a (dashboard/plugin_api.py:261-262 — `except Exception` returns JSONResponse 500 with detail).

4. **Client fetch has no error path; unhandled rejection blanks the page** —
   `dashboard/dist/index.js:146` (`fetch(API + "/entities", ...).then(r => r.json()).then(...)`
   with no `.catch`, no `res.ok` check).
   Guidance: same never-raise/JSON-errors rule applied to the surface that consumes it
   (guidance.md:52), and the 404-troubleshooting line showing the client must tolerate backend
   absence (guidance.md:117). A 500, non-JSON body, or gateway restart mid-session leaves an
   empty `horos-page` with no message.
   **Severity: med.** Fix: check `r.ok`, `.catch` into a visible error row with a Retry button.
   Status: fixed in 8512a (dashboard/dist/index.js:154 `r.ok` check, :170-176 error row with Retry).

5. **Open console WebSocket is never closed on unmount — PTY session leak** —
   `dashboard/dist/index.js:50` (`var ws = opts.dial(ticket)`) and `:160` (effect cleanup only
   does `mount.textContent = ""`).
   Guidance: "Use `ctx.setTimeout` / `ctx.setInterval` / `ctx.addEventListener` and `ctx.onDispose`
   for all cleanup — bare `window.*` timers/listeners/DOM survive disable and hot-reload"
   (guidance.md:96). The dashboard SDK has no onDispose, so the equivalent is: track the live ws
   in the effect and `ws.close()` it in the cleanup. Today, navigating away from the tab leaves
   the server-side ssh process and audit session running until the socket dies on its own.
   **Severity: high.** Fix: `openSsh` already returns `{ws, pane}`; store `ws` in a ref/closure
   and close it (and remove the pane) in the `useEffect` cleanup.
   Status: fixed in 8512a (dashboard/dist/index.js:183 — cleanup closes `liveWs` before clearing the mount).

6. **Mutation and health-check routes are dead surface from the dashboard's perspective** —
   `dashboard/plugin_api.py:295` (POST /machines), `:303` (PATCH), `:319` (retire), `:329`
   (/health/check) are never called by `dashboard/dist/index.js` (only `/entities`,
   `/console/{id}/nonce`, `/console/ws` are used — index.js:146, :44, :96). The module docstring
   (plugin_api.py:9) says the module "registers none" of the agent tools, so nothing else drives
   them from this surface.
   Guidance: dashboard routes exist to serve the dashboard (guidance.md:112-114); unused routes
   are either dead code or a missing UI. **Severity: med.** Fix: add Add/Edit/Retire/Check-now
   controls to `renderList` (the server side is complete and click-gated), or delete the routes
   if the agent half is meant to own them.
   Status: fixed in 9a366d8 - the routes are driven by the desktop half (desktop/plugin.js:4-5: machines, health/<id>/check; add/edit/lock/retire controls on the inventory page).

7. **Server-computed `health` per entity is fetched but never rendered** —
   `dashboard/plugin_api.py:230` (`"health": hs.view(...)`) vs `dashboard/dist/index.js:101-124`
   (`renderList` uses only `machine`, `board`, `contact`, `buttons`). The scheduled sweeper
   (plugin_api.py:126-146) and Check-now exist, but the operator sees no health state until a
   manual reload. Guidance: large/stateful data belongs in your own `plugin_api.py` route
   (guidance.md:118) — it is; the client just ignores it. **Severity: low.** Fix: render a health
   column/badge from `ent.health` in `renderList`.
   Status: fixed in 8512a - the health badge is rendered from `ent.health` (dashboard/dist/index.js; server side dashboard/plugin_api.py:256).

8. **`SDK.fetchJSON` is prepared then unused** — `dashboard/dist/index.js:143`
   (`var fetchJson = SDK.fetchJSON ? ... : null`) — the variable is never referenced; both
   requests use raw `window.fetch` (:44, :146).
   Missed SDK feature (dashboard SDK provides `fetchJSON`). **Severity: low.** Fix: use
   `fetchJson` where available (it presumably normalizes errors/credentials), or delete the dead
   line.
   Status: fixed in 8512a - the dead `fetchJson` line is gone (no `fetchJSON` reference in dashboard/dist/index.js).

9. **Unbounded terminal output accumulation** — `dashboard/dist/index.js:63`
   (`out.textContent += stripAnsi(dec.decode(ev.data))`).
   Every byte of a long ssh session is appended to a single `<pre>`; no ring buffer, no cap, no
   virtualization. A busy console grows the DOM without bound until the tab dies.
   Optimization (guidance.md:99-100 "don't poll / prefer bounded patterns" spirit).
   **Severity: low.** Fix: keep the last N KB in a rolling buffer and re-set `textContent`, or
   trim from the front when length exceeds a cap.
   Status: open - output is still unbounded `out.textContent +=` (dashboard/dist/index.js:63); no ring buffer or cap.

10. **`time.time` used for the health sweep clock** — `dashboard/plugin_api.py:140`
    (`h.sweep(..., self.health_interval(), time.time)`).
    Guidance: "Expiry deadlines that must survive sleep use `hermes_time.deadline_clock()`; never
    ... compare with `time.time()`/`time.monotonic()`" (guidance.md:66). The sweep interval is
    not a persisted deadline, so this is borderline, but the sweep thread also survives sleep on
    a laptop, where wall-clock jumps make interval checks fire late/burst. **Severity: low.**
    Fix: pass `hermes_time.deadline_clock` (a listed public name, public-api.md) or a monotonic
    clock explicitly instead of bare `time.time`.
    Status: open - the sweep still defaults to `clock=time.time` (dashboard/plugin_api.py:147; health.py:244).

11. **Nonce TTL is returned but never honored client-side** —
    `dashboard/plugin_api.py:373` (`"expires_in_s": con.NONCE_TTL_S`) vs
    `dashboard/dist/index.js:44-50` (client POSTs the nonce and dials immediately, ignoring the
    TTL). Harmless today; if a confirm dialog or ticket mint ever stalls past TTL the dial fails
    opaquely with `nonce_invalid`. **Severity: low.** Fix: have `openSsh` compare elapsed time
    against `expires_in_s` before dialing, or drop the field from the response.
    Status: open - the client still dials immediately, ignoring `expires_in_s` (dashboard/dist/index.js:44-49).

`manifest.json` itself is compliant: `name` matches the plugin id, `"api": "plugin_api.py"` is
present (guidance.md:113), `entry`/`css` point at existing files, and it counts as a valid
catalog entrypoint (guidance.md:116). No finding.

## SDK LEVERS

Features the hermes plugin SDKs offer that horos does not yet use that would optimize it:

- **`broadcast_plugin_event(plugin_id, event, payload)`** (guidance.md:104): the health sweeper
  already runs server-side; pushing `horos.health` events on each sweep/check would let the
  dashboard update badges live via `host.onEvent`/socket instead of only at page load (findings
  6-7). Currently zero push events are emitted.
- **`SDK.fetchJSON`** (dashboard SDK, dist/index.js:143): prepared but unused; would centralize
  error normalization for the entities/nonce calls (finding 8).
- **`config_schema` + automatic Settings → Plugins page** (guidance.md:63, :101): horos reads
  `plugins.entries.horos.settings` (plugin_api.py:78-82) but the manifest/package declares no
  `config_schema`, so operators edit config.yaml by hand instead of getting the generated settings
  form for `inventory_path`, `probe_runner`, `health_interval_s`, and console limits.
- **`ctx.storage` / namespaced plugin storage** (guidance.md:102): UI-local state (last-selected
  entity, pane layout, dismissed warnings) currently has no home; a reload resets everything.
- **`hermes_time.deadline_clock`** (guidance.md:66): listed public name, unused; would replace
  bare `time.time` in the sweep loop (finding 10).
- **`agent.redact` / `ctx.redact_text(..., force=True)`** (guidance.md:65): console PTY bytes and
  audit records leave the machine unredacted; the redaction helper is available and unused.
- **`hermes_cli.urllib_security.open_credentialed_url`** (guidance.md:60): the health
  `probe_runner` transport (loaded at plugin_api.py:113-121) should use it for any credentialed
  HTTP probe instead of plain urlopen.
