# PC-013 stock-surface findings (t_0aa2c291, tip 1b56a5a + this note)

Historical record: R1 investigation of the stock plugin surface, resolved; body kept as found.

Stock Hermes v1.0.3 (commit 0d11464), isolated env, synthetic inventory, fresh headless Chrome profile per run. No HQ/twin touched.
Probe scripts and outputs: kept with the t_0aa2c291 card receipts (not part of the plugin tree).

## Where state lives
- Desktop-half opt-in: browser localStorage `hermes.desktop.pluginDecisions.v2` (per origin), apps/desktop/src/contrib/plugins-store.ts.
  A unified package's desktop half (marker `.hermes-package.json`) loads with defaultEnabled:false (runtime-loader.ts:685-686).
- Python half: config.yaml `plugins.enabled/disabled`, written by `dashboard_set_agent_plugin_enabled` -> `_activate_key` (plugins_cmd.py:1111). OFF and ON are symmetric (verified).
- One UI path only: Capabilities (= Hermes Market) > Plugins. "All" lists only catalog items; installed plugins show under the "Installed" filter. Row switch aria-label `Horos`; the detail panel adds `Desktop: Horos`.

## Observed on stock, tip 1b56a5a (CLI-enabled Python half, fresh browser)
| step | switch | localStorage | config | /api/plugins/horos/entities |
|---|---|---|---|---|
| start | off | none | enabled | 200 |
| click1 | on | horos:true | enabled | 200 (sidebar entry shows, `#/horos` renders table, survives reload) |
| click2 | off | horos:false | disabled | 404 |
| click3 | on | horos:true | enabled | 200; survives refresh |
So the requested outcome (plugins enable + one restart + ONE opt-in click that survives refresh) already holds on stock; no package change was needed. Not reproduced here: switch reading ON with no entry.

## Likely cause of the twin symptom (source evidence, not reproduced)
plugins-tab.tsx `packageSwitch.setEnabled` (~l.1087-1101) calls `toggleAgentPlugin(...)` then, regardless of its result, `setPluginEnabled(desktop.id, enable)`. If the agent write fails, the desktop half still flips (entry appears, backend routes absent = "page broken") and after refresh the switch follows config (disabled). A failing write fits the twin receipt: config.yaml 1000:1000 mode 0600 (gateway user differs from owner). Not proven: no twin access.
Observed (fresh-profile runs, dev-reviewer t_ebcf4f4d, rv_probe.out S1): with no desktop record the switch reads OFF (false), not ON. runtime-loader.ts gives marker'd halves `defaultEnabled:false`. Only an ABSENT desktop half (no marker'd desktop plugin at all) makes `on` follow the agent half (plugins-tab.tsx:1110). Untested alternative twin hypothesis: the twin's desktop half is absent/unregistered, so the switch shows the agent half (ON) while no sidebar entry exists. Ask: check on the twin whether the desktop half is registered.

## Smallest upstream-facing fix (no workaround shipped)
In packageSwitch.setEnabled, chain the desktop `setPluginEnabled` on `result.ok` (as the detail panel's onAgentToggle already does) and surface the toggle error.

## Ask of HQ/dev-ops
Check on the twin: gateway uid vs config.yaml owner/mode (expect writable by the gateway user), and the toast/`plugins.manage` error at the ON click.

## R1 (t_668b11a2): run_e19ddf54 item 2 — "Market switch sent no PATCH /api/ui-preferences" (verdict: stock, not ours)
Checked in the stock v1.0.3 source (/opt/hermes/apps/desktop/src), no workaround shipped:
- The missing PATCH is by design: `lib/ui-preferences/keys.ts` lists plugin decisions among the keys that "stay in this
  browser" and never go to the shared store. `hermes.desktop.pluginDecisions.v2` is written to localStorage only
  (`contrib/plugins-store.ts` saveDecisions). So an absent `PATCH /api/ui-preferences` after the switch is expected,
  not the fault; the decision lives per browser origin.
- What can leave the switch with no decision at all: `plugins-tab.tsx` packageSwitch.setEnabled (~l.1087-1101). (a) In the
  agent-scoped Plugins column (`perAgent = redesigned && agentControls`) only the agent half is toggled and the desktop
  decision is never written. (b) Otherwise the desktop half is flipped without waiting for the agent write to succeed.
- Smallest upstream-facing fix: `upstream/plugins-tab-chain-desktop-half.patch` (checked with `git apply --check` against
  a synthetic pre-image of the stock lines 1087-1102; not applied to any install). It chains the desktop half on the agent
  result and does not touch `perAgent`.
- Ours: nothing to change. The one-opt-in install path (agent half enabled + one restart, desktop half on with one click that
  survives refresh) holds on stock in the Capabilities/Plugins view; see the table above.
