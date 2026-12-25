# Horos packaging audit — deviations, missed SDK opportunities, optimizations

Sources: [guidance.md](guidance.md) (cited as "guidance L<line-section>"),
cross-checked against `~/.hermes/hermes-agent/apps/docs/content/en/developer-guide/plugins/catalog-submission.md`.
Audited v1.3.0. Plugin paths (including `README.md`) are relative to the plugin directory, now `horos/`.

## Findings

1. **Python dependencies are declared nowhere.** `plugin.yaml` (whole file, lines 1–36) has no
   `python_dependencies`, and there is no `pyproject.toml` beside it, yet the plugin needs PyYAML or
   ruamel.yaml, fastapi, starlette and httpx (`README.md:159`; direct imports at `store.py:17–29`).
   Guidance: "Declare deps in `python_dependencies` in `plugin.yaml` or, preferably, a
   `pyproject.toml` beside it" and "Pin upper bounds on every dependency (`>=floor,<next_major`)…
   bare `>=X.Y` floors are flagged by catalog review." `hermes plugins validate --install-deps`
   (the catalog CI check) has nothing to check. **Severity: high.** Fix: add a `pyproject.toml`
   beside `plugin.yaml` (or `python_dependencies` in the manifest) with bounded specs, e.g.
   `pyyaml>=6,<7`, `fastapi>=0.110,<1`, `starlette>=0.37,<1`, `httpx>=0.27,<1`, and drop the
   "the Hermes venv has them" assumption from README.
   Status: fixed in 08f340c (pyproject.toml — bounded specs for all five deps; README Dependencies section).

2. **`config_schema` omits the four console-limit keys the plugin actually reads.** `plugin.yaml:16–36`
   declares only `inventory_path`, `discovery`, `probe_runner`, `health_interval_s`, `notify_target`, but
   `README.md:119–120` documents `console.idle_timeout_s`, `console.max_session_s`,
   `console.max_sessions_per_user`, `console.max_sessions_global` as settings under
   `plugins.entries.horos.settings`, and `__init__.py:69–79` (`console_limits`) reads them.
   Guidance: "Manifest v2 … `config_schema`, `config_keys`" and the validate check on "config_schema
   and requires_env". Undeclared keys are invisible in the Settings → Plugins form and to catalog
   review. **Severity: med.** Fix: add the four `console.*` keys to `config_schema` with their
   defaults and "may only lower" semantics in the labels.
   Status: fixed in 08f340c (plugin.yaml — all four `console.*` keys in `config_schema` and `config_keys`).

3. **No public `https://` repo or monorepo `subdir` is declared anywhere.** The install kit pins to a
   local path (`install/INSTALL.md:6` "repo `<compound checkout>/repo`", also `:13`, `:32`) and README
   describes subtree consumption from an unnamed upstream (`README.md:196`). Catalog rule: "A public
   repository. The `repo` URL is an `https://` URL anyone can clone… If the plugin lives in a
   monorepo, point `subdir` at its directory." A catalog entry cannot be opened from what is in the
   audited tree. **Severity: med.** Fix: state the public repo URL and catalog subdirectory.
   Status: R2-05 documents `subdir: horos` and exports only that directory in `install/INSTALL.md`.
   The public repo URL remains open.

4. **No screenshots for a plugin that ships two UIs.** Catalog: "Add screenshots for anything with a
   UI." The plugin ships a dashboard page (`dashboard/manifest.json`), a desktop half
   (`desktop/plugin.js`) and a Console terminal panel, but `README.md` contains no image references
   at all. **Severity: med.** Fix: add light/dark screenshots of the inventory page, detail panel
   and Console session to README (and to the catalog PR's `screenshots:` field).
   Status: open - README.md still contains no image references.

5. **Desktop half polls with a bare `setTimeout` loop instead of the SDK's event/push surfaces.**
   `desktop/plugin.js:26` (`REFRESH_MS = 30000`) and `:514` (`state.timer = setTimeout(...)`)
   re-fetch `/entities` forever. Guidance pitfalls: "Use `ctx.setTimeout` … for all cleanup — bare
   `window.*` timers/listeners … survive disable and hot-reload" and "Don't poll `host.request`
   faster than a few seconds; prefer `host.onEvent`/`ctx.socket`". The dispose function clears the
   timer, but the plugin never uses `ctx.setTimeout`, and health changes are pulled, not pushed.
   **Severity: med.** Fix: switch to `ctx.setTimeout`, and have the backend push
   health/inventory changes via `broadcast_plugin_event('horos', ...)` consumed by
   `host.onEvent`, keeping the 30 s poll only as a fallback.
   Status: fixed in 49f8ce8 (desktop/plugin.js:653 `ctx.setTimeout`; :683 subscribes to `plugin.horos.health.updated`; 30 s poll kept as fallback).

6. **Optional manifest metadata absent: `author`, `tags`, `homepage`, `license`.** `plugin.yaml:1–36`
   declares only name/label/version/description/kind/requires_hermes/provides_tools/config_schema.
   Guidance lists these as available optional fields (guidance.md:L16). Catalog listings render
   these; their absence is a review friction point, not a failure. **Severity: low.** Fix: add
   `author`, `tags: [hardware, inventory, ssh, health]`, `homepage`, and `license` once chosen
   (see finding 9).
   Status: open - `tags` added in 08f340c, `license` with the MIT license; `author`, `homepage` still absent from plugin.yaml.

7. **`config_schema` is used without `manifest_version: 2`.** `plugin.yaml:16` starts `config_schema`
   but the manifest never sets `manifest_version: 2` or `api_version`. Unknown-field tolerance means
   this loads, but the v2 surface (and `config_keys`) is the documented home for exactly what this
   manifest uses. **Severity: low.** Fix: add `manifest_version: 2` and `api_version`, and
   `config_keys` listing the settings keys.
   Status: fixed in 08f340c (plugin.yaml:4 `manifest_version: 2` + `config_keys`; `api_version` not added).

8. **YAML is read/written through PyYAML/ruamel directly instead of Hermes's helper.** `store.py:17–29`
   imports `yaml` / `ruamel.yaml` with its own `safe_load`/`safe_dump` wrappers. Guidance: "Path/YAML
   handling uses Hermes helpers: … `hermes_yaml.safe_load/safe_dump` (PyYAML is not shipped) …
   import the names, not modules". The fallback chain works only where PyYAML happens to exist; the
   shipped-helper route is guaranteed. **Severity: low.** Fix: prefer
   `from hermes_yaml import safe_load, safe_dump` with the current chain as fallback, and record the
   preference in the dependency declaration from finding 1.
   Status: fixed in 9ca98a8 (store.py:19 — hermes_yaml first, PyYAML/ruamel fallback chain kept).

9. **No LICENSE file, and the manifest says so.** `README.md:198–199`: "No LICENSE file is included:
   the operator has not picked one yet." Catalog admission does not hard-require a license, but the
   scanner and reviewers read the tree, and `license` is a manifest field (finding 6).
   **Severity: low.** Fix: pick a license, add the file, and set `license:` in `plugin.yaml` before
   submitting.
   Status: fixed - MIT; LICENSE at the repo root and in `horos/`, `license:` in plugin.yaml.

10. **Desktop half never declares `defaultEnabled`.** `desktop/plugin.js:536–543` exports
    `{id, name, register}` only. README (`README.md:104` area) states the unified-package desktop
    half "loads disabled (stock default)" and must be enabled deliberately. Guidance:
    "`defaultEnabled` (default true; false = opt-in)". The behavior is right but implicit — it
    depends on stock defaulting, and the guidance's opt-in lever is the explicit field.
    **Severity: low.** Fix: add `defaultEnabled: false` to the export so the opt-in contract is
    declared, not inherited.
   Status: fixed in 49f8ce8 (desktop/plugin.js:680 `defaultEnabled: false`).

11. **Health deadlines use `time.time`, not `hermes_time.deadline_clock()`.** `health.py:211` and
    `:240` default `clock=time.time`; `RUNNER_TIMEOUT_S` (`health.py:36`) is compared against
    wall-clock. Guidance: "Expiry deadlines that must survive sleep use
    `hermes_time.deadline_clock()`; never persist its values or compare with `time.time()`/
    `time.monotonic()`." A laptop/gateway sleep shifts `time.time` and can fire or skip a sweep
    oddly. **Severity: low.** Fix: default the clock to `hermes_time.deadline_clock()` for
    scheduler deadlines (keep injectable clocks for tests).
   Status: open - health.py:215,244 still default `clock=time.time`.

12. **No evidence `hermes plugins validate` / `doctor` was ever run on this tree.** The Tests section
    (`README.md:157–166`) lists unittest runs and a live sshd check but never
    `hermes plugins validate /path --install-deps` or `hermes plugins doctor`. Guidance: "Run
    `hermes plugins validate /path --install-deps` (the catalog CI check) before submitting and read
    its warnings." Given findings 1–2, validate would fail or warn today. **Severity: low** (process
    gap, but it is the gate that catches findings 1, 2, 6). Fix: run both commands at the pinned
    commit and record the output in the install kit or CI.
   Status: fixed in 08f340c (README.md:249-255 — Validate section runs both commands as the submission gate).

13. **Desktop half bypasses `ctx.rest` by design — documented, but worth a catalog note.**
    `desktop/plugin.js:8–9` explains the nonce route refuses the bridge's session header, so the
    page uses same-origin `fetch`. Guidance: "`ctx.rest(path)` is namespace-relative … catalog review
    asks for `ctx.files`". This is a deliberate, documented deviation, not a bug, but a reviewer
    will flag raw fetch where `ctx.rest` is the blessed path. **Severity: low.** Fix: keep the
    fetch, but disclose it in the PR description under rule 13 (risky behaviour / surface
    deviations) so it is reviewed, not discovered.
   Status: won't fix - deviation documented in the file header (desktop/plugin.js:7-8); raw same-origin fetch is deliberate.

## SDK LEVERS

Features the hermes plugin SDKs offer that horos does not yet use that would optimize it:

- **`broadcast_plugin_event` + `host.onEvent`** (desktop SDK): push health-check results and
  inventory mutations to the open page instead of the 30 s `/entities` poll
  (`desktop/plugin.js:26,514`). Removes latency on "Check now" feedback and cuts background
  traffic to zero when idle.
- **`ctx.socket`** (desktop SDK): the Console already speaks WebSocket; `ctx.socket(path, cb)`
  gives auto-reconnect for the inventory/health channel (keep a polling fallback — it is a no-op
  on OAuth remotes).
- **`ctx.setTimeout` / `ctx.setInterval` / `ctx.onDispose`** (desktop SDK): replace the bare
  `setTimeout` loop and make cleanup loader-guaranteed across hot-reload.
- **`ctx.registerSettingsPage`** (desktop SDK): the console-limit and probe settings currently live
  only in config.yaml; a settings page built from settings primitives gives operators an in-app
  form and deep-links via `host.navigate(pluginSettingsHref(...))`.
- **`config_schema` + automatic Settings → Plugins page** (agent plugin): completing finding 2 makes
  the four console keys and probe_runner editable in the Desktop without touching config.yaml.
- **`ctx.storage`** (desktop SDK): persist UI preferences (last filter, search, detail-open state)
  under `hermes.plugin.horos.*` instead of losing them on reload.
- **`ctx.redact_text(text, force=True)`**: apply to health error strings and console-audit fields
  before they are stored in `health.json` / `console-audit.jsonl`, per the redaction guidance.
- **`plugins.plugin_storage.plugin_data_dir()` / `plugin_db()`**: `health.json` and the inventory
  already live under the data dir, but `plugin_db()` would replace hand-rolled JSON append/rewrite
  for the 20-entry history and audit log with a managed store.
- **`hermes_time.deadline_clock()`**: sleep-safe scheduler/runner deadlines (finding 11).
- **`hermes_yaml.safe_load/safe_dump`**: guaranteed YAML helpers, dropping the PyYAML/ruamel import
  chain (finding 8).
- **`ctx.register_skill()`**: bundle a `horos:hw` skill documenting the `hw` CLI and
  contact-policy rules, so the agent can drive the CLI correctly without reading the README;
  preferred over copying into `~/.hermes/skills/`.
- **`default_platforms=(...)` on `register_tool`**: if the `hw_*` tools should only surface on
  certain platforms (e.g. terminal), scope them at registration instead of everywhere.
- **`hermes plugins doctor --ci`**: wire into CI as the cheapest pre-validate gate (finding 12).
