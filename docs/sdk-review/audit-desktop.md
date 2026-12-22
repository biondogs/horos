# Audit — horos desktop SDK surface vs hermes plugin guidance

Subject: `horos/desktop/plugin.js` (unified-package desktop half). Plugin paths below are relative to `horos/`.
Guidance: [guidance.md](guidance.md) (line refs below are to that file).
Cross-check doc: `~/.hermes/hermes-agent/apps/docs/content/en/developer-guide/desktop-plugin-sdk.md`.

Compliant baseline (noted so findings are unambiguous): the file imports only the three
allowed specifiers (plugin.js:16-18), uses `jsx()` with no JSX syntax, has no top-level
`await`, sizes the page root with `h-full` (plugin.js:533), never branches on shell, and
keeps ids unique under one file. The findings below are deviations, missed SDK
opportunities, and optimizations.

## Findings

### 1. Refresh loop uses a bare `setTimeout`, not `ctx.setTimeout` — med
- **Where:** plugin.js:514 (`state.timer = setTimeout(() => { reload().then(tick, tick) }, REFRESH_MS)`), cleanup at plugin.js:517-518.
- **Guidance violated:** "Use `ctx.setTimeout` / `ctx.setInterval` / `ctx.addEventListener` and `ctx.onDispose` for all cleanup — bare `window.*` timers/listeners/DOM survive disable and hot-reload." (guidance.md, "Disposal, timers, state" section).
- **Why it matters:** the timer is only cleared through the disposer returned by `start()` and wired in `HorosPage`'s `useEffect` cleanup (plugin.js:523-531). That covers unmount, but not every host-driven teardown path (disable during a pending tick, loader rollback); `ctx.setTimeout` is tracked by the host and cleared with the plugin unconditionally.
- **Recommended change:** replace with `const disposeTimer = ctx.setInterval(...)` (or chained `ctx.setTimeout`) inside `register(ctx)`, or register the existing cleanup with `ctx.onDispose(dispose)`.
Status: fixed in 49f8ce8 (desktop/plugin.js:653 `ctx.setTimeout`, :658 `ctx.onDispose(dispose)`).

### 2. Hand-rolled fetch instead of `ctx.rest` — low (justified deviation, but undocumented in guidance terms)
- **Where:** plugin.js:218 (`const f = g.fetch.bind(g)`), used at plugin.js:225, 489; header rationale at plugin.js:8-9.
- **Guidance/SDK feature underused:** "`ctx.rest(path)` is namespace-relative to `/api/plugins/<id>`, agent-aware, rejects `..` traversal" (guidance.md, "Host doors"). SDK doc: "ctx.rest is agent-aware and rejects path traversal".
- **Why it matters:** the stated reason (the webapp bridge adds `X-Hermes-Session-Token`, which the nonce route refuses) is real, but `ctx.rest` is also the agent-aware door: on a multi-agent window, raw same-origin fetch pins whatever origin the page is on, while `ctx.rest` follows the active agent's backend. The nonce/console path can stay raw fetch; the read/mutation paths (`/entities`, `/machines`, `/health/...`) do not carry the token-refusal problem.
- **Recommended change:** route `/entities`, `/machines*`, `/health/<id>/check` through `ctx.rest(...)` (keeping raw fetch only for the nonce + socket-ticket routes that refuse the bridge header), or record the deviation explicitly in the catalog PR description per rule 13.
Status: won't fix - deviation documented in the file header (desktop/plugin.js:7-8: plain same-origin fetch, never ctx.rest, because the nonce route refuses the bridge's session token).

### 3. Raw `WebSocket` instead of `ctx.socket`, with no reconnect — med
- **Where:** plugin.js:124-127 (`dialPluginSocket`), plugin.js:476.
- **Guidance/SDK feature underused:** "`ctx.socket(path, cb)` auto-reconnects but is a no-op on OAuth remotes — always keep a polling fallback." (guidance.md, "Host doors"). The console socket is the one long-lived connection in the plugin and it has no reconnect at all: `ws.onclose` only flips a status label (plugin.js:159).
- **Why it matters:** `ctx.socket('/console/ws', cb)` gives auto-reconnect with jittered backoff for free and is namespace-scoped. The ticket-subprotocol dial is a legitimate reason to hand-roll, but then the plugin owns reconnection too — it currently doesn't.
- **Recommended change:** keep the ticket dial, but add a bounded reconnect on `onclose` (max 3 retries, 2s/4s/8s) or move to `ctx.socket` if the backend can accept the native grant instead of the ticket subprotocol; the 30 s reload is a data fallback, not a socket fallback.
Status: fixed in 49f8ce8 (desktop/plugin.js:226 — bounded reconnect, max 3 retries at 2s/4s/8s, only while the pane is mounted).

### 4. 30 s poll instead of event push — med (optimization)
- **Where:** plugin.js:26 (`REFRESH_MS = 30000`), plugin.js:512-516 (`tick`).
- **Guidance violated:** "Don't poll `host.request` faster than a few seconds; prefer `host.onEvent`/`ctx.socket` + React Query dedupe." (guidance.md, "Styling and pitfalls"); SDK doc: "never hand-roll a fetch loop" (Data layer section) and the rss-reader migration ("drop the 3 s poll — the Python side calls `broadcast_plugin_event(...)`").
- **Why it matters:** every mutation and Check-now already does a full `reload()` (plugin.js:434, 470), so the timer exists only to catch backend-side health changes. A `broadcast_plugin_event('horos', 'health.updated', ...)` from the health checker plus `host.onEvent('plugin.horos.health.updated', ...)` would make updates instant and cut the poll to a slow safety net (or none).
- **Recommended change:** backend pushes `plugin.horos.health.updated`; desktop subscribes in `register(ctx)` via `host.onEvent` and invalidates a `useQuery(['horos','entities'])` instead of the timer.
Status: fixed in 49f8ce8 (desktop/plugin.js:683 `ctx.onEvent('plugin.horos.health.updated', ...)`; backend push at dashboard/plugin_api.py:170-176; 30 s timer kept as fallback).

### 5. No React Query — every read is a manual fetch + full DOM rebuild — med (optimization)
- **Where:** plugin.js:487-501 (`reload`), plugin.js:270-303 (`renderTable` rebuilds the whole table each tick).
- **SDK feature underused:** "Plugins share the app's single `QueryClient`, so plugin queries cache, dedupe, poll, and invalidate exactly like core screens" (SDK doc, Data layer); guidance.md cites "React Query dedupe" in the polling pitfall.
- **Why it matters:** the 30 s tick unconditionally re-renders the entire table even when nothing changed, and every mutation refetches. `useQuery` with the shared `queryClient` dedupes concurrent reads, keeps previous data on screen during refetch, and makes finding 4's event-driven invalidation one line.
- **Recommended change:** move the `/entities` read into `useQuery({ queryKey: ['horos','entities'] })`; mutations call `queryClient.invalidateQueries`.
Status: open - no React Query; `reload` is still a manual fetch and the table is still rebuilt in full each tick.

### 6. UI kit ignored — hand-rolled buttons, badges, dialog, empty states — med
- **Where:** plugin.js:61-101 (inline `S` style map), plugin.js:103-113 (`confirmDialog`), plugin.js:186-191 (`badge`), plugin.js:210-214 (`button`), plugin.js:274/278 (empty states).
- **SDK feature underused:** the SDK exports `Button`, `Badge`, `ConfirmDialog`, `EmptyState`, `ErrorState`, `SearchField`, `StatusDot`, `Tip/Tooltip*` — "the app's real components, theme variables, icons, and formatters, so your UI matches the app pixel-for-pixel" (SDK doc, Mental model / UI kit).
- **Why it matters:** every hand-rolled control re-implements focus, disabled, and a11y behavior the kit already ships, and none of it reskins with the app's themes because it reads `--color-*`, not `--ui-*` (see finding 7).
- **Recommended change:** replace `button`/`badge`/`confirmDialog`/empty-state divs with the SDK primitives (`Button`, `Badge`, `ConfirmDialog`, `EmptyState`, `ErrorState`, `SearchField`); keep the `data-testid` hooks.
Status: open - controls are still hand-rolled (inline `S` style map, `confirmDialog` at desktop/plugin.js:114).

### 7. Theme variables are `--color-*`/`--dt-*`, not the documented `--ui-*` — med
- **Where:** plugin.js:60-101 (entire `S` map, e.g. plugin.js:68-69, 71-73).
- **Guidance violated:** "Never hardcode colors; use `var(--ui-*)` theme variables and leave backgrounds alone." (guidance.md, "Styling and pitfalls"). SDK doc: "use vars for everything else: `var(--ui-text-secondary)`, … `var(--ui-accent)`".
- **Why it matters:** the comment at plugin.js:60-63 justifies `--color-*` for webapp compatibility, but the fallback chain (`var(--color-border, var(--dt-border))`) means on native Desktop neither name is guaranteed; the documented contract for desktop plugins is `--ui-*`. Colors that miss both fall back to nothing, not to a theme value.
- **Recommended change:** switch the map to `var(--ui-*)` tokens (with `--color-*` as a second fallback only if webapp parity is a hard requirement, documented as a deviation).
Status: open - only the console pane chrome migrated to `--ui-*` (bdcb632, desktop/plugin.js:105-108); the table `S` map still reads `--color-*`/`--dt-*` (desktop/plugin.js:71-100).

### 8. No palette command — the page is reachable only by sidebar click — low
- **Where:** plugin.js:540-543 (`register` registers only `ROUTES_AREA` + `SIDEBAR_NAV_AREA`).
- **Guidance/SDK feature underused:** "Pair it with a sidebar nav row (and/or a palette command) to make it reachable" (SDK doc, Pages and sidebar nav); `PALETTE_AREA` is a listed contribution area (guidance.md, "Contribution areas").
- **Recommended change:** add `{ id: 'open', area: PALETTE_AREA, data: { id: 'horos.open', label: 'Open Horos', keywords: ['machines','inventory'], run: () => host.navigate('/horos') } }`.
Status: fixed in 49f8ce8 (desktop/plugin.js:687 — PALETTE_AREA 'Open Horos' command).

### 9. No keybind, no status-bar health chip — low (missed levers, listed in SDK LEVERS)
- **Where:** plugin.js:540-543 (register block — no `KEYBINDS_AREA`, no `STATUSBAR_AREAS` contribution).
- **Guidance:** `KEYBINDS_AREA` and `STATUSBAR_AREAS` are first-class areas (guidance.md, "Contribution areas"); a "down machine" is exactly the kind of thing a status-bar chip or `ctx.os.notify` is for.
- **Recommended change:** optional: a `KEYBINDS_AREA` refresh binding and a `STATUSBAR_AREAS.right` chip showing down-count, driven by the event from finding 4.
Status: open - no `KEYBINDS_AREA` or `STATUSBAR_AREAS` contribution (desktop/plugin.js:685-687 registers only page, nav, palette).

### 10. Date formatting hand-rolled instead of SDK formatters — low
- **Where:** plugin.js:180-182 (`when()` using `toLocaleString`).
- **SDK feature underused:** SDK helpers `relativeTime` / `fmtDateTime` / `fmtDayTime` / `coarseElapsed` ("the time formatters", SDK doc, UI kit helpers).
- **Recommended change:** use `relativeTime(at)` for "Last check" / history rows; keeps the plugin consistent with core's time copy and locale handling.
Status: open - `when()` still uses `toLocaleString` (desktop/plugin.js:267).

### 11. Dead `unref()` call on a browser timer — low
- **Where:** plugin.js:515 (`if (state.timer && state.timer.unref) state.timer.unref()`).
- **Why it matters:** `unref` is a Node timer API; in the renderer it is always undefined, so the line is dead code that reads like it does something.
- **Recommended change:** delete it (or it becomes moot when finding 1 moves the timer to `ctx.setInterval`).
Status: fixed in 49f8ce8 - the `unref()` line is gone with the move to `ctx.setTimeout` (no `unref` in desktop/plugin.js).

### 12. `confirmDialog` promise leaks if the page unmounts mid-dialog — low
- **Where:** plugin.js:103-113; unmount clears the mount at plugin.js:530 (`mount.textContent = ''`) without resolving.
- **Why it matters:** if the user navigates away while the Confirm dialog is open, the promise never settles and `openSsh`'s continuation (ticket mint, nonce, dial) is dropped silently — acceptable, but the pending closure and listeners are retained until GC with no host-tracked cleanup, which is exactly what `ctx.onDispose`/`ctx.addEventListener` exist to prevent (guidance.md, "Disposal, timers, state").
- **Recommended change:** register the dialog's teardown with `ctx.onDispose` (resolve false), or adopt `ConfirmDialog` from the kit (finding 6), which is mount-scoped.
Status: open - `confirmDialog` (desktop/plugin.js:114) is still hand-rolled; its promise has no `ctx.onDispose` teardown.

## SDK LEVERS

SDK features horos's desktop half does not yet use that would optimize it:

1. **`broadcast_plugin_event` + `host.onEvent`** — push health/mutation updates from `plugin_api.py` instead of the 30 s poll (finding 4). Wire name `plugin.horos.<event>`.
2. **React Query (`useQuery`, shared `queryClient`)** — dedupe reads, keep stale data on refetch, one-line invalidation from socket/events (finding 5).
3. **`ctx.rest`** — agent-aware, traversal-safe namespace door for the non-nonce routes (finding 2).
4. **`ctx.socket`** — auto-reconnecting WebSocket with polling-fallback contract (finding 3).
5. **UI kit** — `Button`, `Badge`, `ConfirmDialog`, `EmptyState`, `ErrorState`, `SearchField`, `StatusDot`, `Tip` (finding 6).
6. **`PALETTE_AREA`** — ⌘K "Open Horos" command (finding 8).
7. **`KEYBINDS_AREA`** — user-rebindable Refresh / Console bindings (finding 9).
8. **`STATUSBAR_AREAS.right`** — persistent down-machine count chip; in the redesign it lands in the rail's System popover (finding 9).
9. **`ctx.os.notify`** — native OS notification when a watched machine goes down while the app is backgrounded; `ctx.os.notify({ activate: '/horos' })` deep-links back to the page.
10. **`relativeTime` / `fmtDateTime`** — SDK time formatters (finding 10).
11. **`ctx.storage`** — persist last filter/search/selected machine across reloads (`hermes.plugin.horos.*`).
12. **`ctx.registerSettingsPage`** — home for refresh interval, poll-on-focus, and console behavior prefs instead of constants at plugin.js:26.
13. **`ctx.setTimeout` / `ctx.setInterval` / `ctx.addEventListener` / `ctx.onDispose`** — host-tracked cleanup for all timers and DOM listeners (findings 1, 11, 12).
14. **`host.navigate`** — from palette commands and notification activation, instead of manual hash routing.

## Console dock: why not `PANES_AREA` (R2-03 C10)

The Console dock is built inside the Horos page (flex row: inventory left, resizable dock right, width kept with `ctx.storage`), not as a `PANES_AREA` contribution. What the host does with `PANES_AREA` (stock webapp bundle, `sdk-*.js` / `main-*.js`):

- The area id is the string `panes`. A pane is `{ id, title, render, data: { placement, width, dock: { pane, pos }, minWidth, collapsible, ... } }`; the host's pane tree (the desktop shell's dock manager) places it, and `host.openWorkspace(id, { render, dock, surface })` registers one under `plugin-workspace:<id>`.
- There is no plugin-callable open, focus or resize for a pane registered in `register(ctx)`; the host decides when it shows. `host.openWorkspace` gives `placement: 'right'` only for `surface: 'tool-panel'` in the advanced desktop layout; otherwise `placement: 'main'`, a tab in the workspace area, which hides the inventory instead of sitting beside it.
- A pane's `render` is a separate React tree from the route page, so the page's console state (sockets, nonces, tabs, Split view) would have to cross that boundary, and the audited rule that every socket closes on pane close, pop out and `ctx.onDispose` is simpler to keep in one place.

Revisit if the host adds a plugin-callable right-side pane that renders alongside a route page.
