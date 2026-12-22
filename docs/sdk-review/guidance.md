# Plugin-Compliance Checklist — hermes-agent Developer Docs

Applied to (plugin paths relative to `horos/`): `ctx.register_skill` (`__init__.py:309`),
`ctx.setTimeout`/`ctx.onDispose` (`desktop/plugin.js:653,658`), `broadcast_plugin_event`
(`dashboard/plugin_api.py:170-176`, pushed as `plugin.horos.health.updated`),
`load_config_readonly` from `hermes_cli.config` (`__init__.py:56`, `dashboard/plugin_api.py:86`),
`hermes_yaml.safe_load/safe_dump` (`store.py:19`), `open_credentialed_url` (`report.py:82`).

Every line is a requirement or recommendation extracted from the docs, cited by doc path.
Doc roots: `DG/` = `~/.hermes/hermes-agent/apps/docs/content/en/developer-guide/`, `UG/` = `~/.hermes/hermes-agent/apps/docs/content/en/user-guide/`.

## (a) Python agent plugins

### Directory, manifest, discovery
- [ ] Plugin lives at `~/.hermes/plugins/<name>/` (flat) or one category level; anything deeper is ignored. — DG/plugins/index.md (Step 6 / Debugging plugin discovery)
- [ ] Native package must contain both `plugin.yaml` and `__init__.py` with a `register(ctx)` function; `hermes plugins validate` rejects a `plugin.yaml` with no `__init__.py`, `desktop/plugin.js`, or `plugin.json` beside it. — DG/plugins/index.md (Debugging plugin discovery; Python dependencies)
- [ ] Manifest declares at minimum `name`, `version`, `description`; `provides_tools` and `provides_hooks` list everything `register()` registers. — DG/plugins/index.md (Step 2: Write the manifest)
- [ ] `provides_tools` must match registered tools exactly or `hermes plugins validate` fails the "declared tools" check, blocking catalog admission; declared/registered names colliding with core tools also fail. — DG/plugins/index.md (Step 2)
- [ ] Optional manifest fields available: `author`, `requires_env` (simple or rich format), `capabilities`, `requires_auth`, `oauth`, `license`, `homepage`, `tags`. — DG/plugins/index.md (Step 2; Manifest v2 reference)
- [ ] Manifest v2 (optional): `manifest_version: 2`, `api_version`, `requires_plugins` (advisory inter-plugin deps with `version_range`), `python_dependencies`, `python_runtime: external`, `config_schema`, `config_keys`, `provides_locales`; unknown fields are ignored with a warning, never break loading. — DG/plugins/index.md (Manifest v2 reference)
- [ ] Plugins are opt-in: a new install is disabled until `hermes plugins enable <name>`; `kind: platform` for gateway adapters, memory providers auto-detect as `kind: exclusive`. — DG/plugins/index.md (Debugging plugin discovery)
- [ ] `requires_hermes` is a SemVer floor (e.g. `">=0.21.5"`), never a CalVer date, never newer than the current release, and must also be declared in `plugin.yaml` (older Hermes enforces only that one). — DG/plugins/catalog-submission.md (rule 14)

### Capabilities and consent
- [ ] Privileged host surfaces declared under `capabilities:` (known ids: `tools.override`, `llm.provider_override`, `llm.model_override`, `llm.agent_id_override`, `llm.profile_override`, `llm.task_override`, `llm.side_question`, `llm.session_fork`, `gateway.platform_actions`); undeclared/unconsented capabilities are off (fail closed) — probe with `ctx.has_capability(...)` and degrade gracefully. — DG/plugins/index.md (Declaring capabilities)
- [ ] Pip-distributed plugins declare capabilities via the `hermes_agent.plugin_capabilities` entry-point group, named `<plugin-id>.<capability-id>`. — DG/plugins/index.md (Declaring capabilities)
- [ ] Declared capabilities must match what the plugin actually registers at the pinned commit; undeclared capability creep is a security issue that fails validation. — DG/plugins/catalog-submission.md (rule 6)

### Credentials and auth
- [ ] Codex/ChatGPT sign-in: declare `requires_auth: [openai-codex]` and call `credentialed_provider_request(...)`; never read, refresh, or rewrite `~/.codex/auth.json` or Hermes `auth.json` (single-use refresh tokens; self-refresh revokes the chain). — DG/plugins/index.md (Use the user's Codex sign-in)
- [ ] Own OAuth clients declared under `oauth:` in `plugin.yaml`; `authorize_url`, `token_url`, and every `hosts` entry must be `https`; bearer goes only to declared hosts (exact match, no subdomains); sign in via `hermes auth add <plugin>:<id>`. — DG/plugins/index.md (Use your own OAuth client); DG/plugins/catalog-submission.md (rule 11)
- [ ] Secrets read only through `agent.secret_scope.get_secret(NAME)`; never read `.env`, `auth.json`, another tool's credential store, or `os.environ` bare reads under multiplexing. — DG/plugins/catalog-submission.md (rule 11); DG/plugins/index.md (Settings form in the Desktop)
- [ ] Usage panels use `agent.account_usage.fetch_account_usage(..., read_only=True)`; sign-out points users at `hermes auth logout`, never deletes credential files. — DG/plugins/index.md (Use the user's Codex sign-in)
- [ ] Credentialed HTTP without redirect leaks: use `hermes_cli.urllib_security.open_credentialed_url(request, timeout=...)` instead of plain `urllib.request.urlopen`. — DG/plugins/index.md (Send a credentialed HTTP request without leaking it on redirect)

### Python dependencies
- [ ] Declare deps in `python_dependencies` in `plugin.yaml` or, preferably, a `pyproject.toml` beside it (`pyproject.toml` wins over `python_dependencies` and legacy `pip_dependencies`). — DG/plugins/index.md (Python dependencies)
- [ ] Pin upper bounds on every dependency (`>=floor,<next_major`; `>=0.29,<0.32` pre-1.0); bare `>=X.Y` floors are flagged by catalog review. — DG/plugins/index.md (Dependency security policy); DG/plugins/catalog-submission.md (rule 10)
- [ ] Floor on the oldest API-compatible version, not the newest release; adopt your own release-age quarantine (`uv --exclude-newer "3 days"` in CI); review dependency bumps as code changes. — DG/plugins/index.md (Dependency security policy)
- [ ] Direct-URL requirements are unmanaged — use a plugin-owned external runtime (`python_runtime: external`) for them; malformed PEP 508 requirements are refused. — DG/plugins/index.md (Python dependencies)

### Tools, handlers, register(ctx)
- [ ] Tool schema `description` is how the LLM decides when to call the tool — be specific about what it does and when to use it. — DG/plugins/index.md (Step 3: Write the tool schemas)
- [ ] Handler signature `def my_handler(args: dict, **kwargs) -> str`; always return a JSON string (success and errors alike); never raise — catch all exceptions and return error JSON. — DG/plugins/index.md (Step 4: Write the tool handlers)
- [ ] Accept `**kwargs` for forward compatibility (Hermes injects `task_id`, `session_id`, `conversation_id`, etc., forwarding only named ones). — DG/plugins/index.md (Step 4, rule 4)
- [ ] Key per-conversation state on `conversation_id`, not `session_id` (compression rotates session ids mid-conversation). — DG/plugins/index.md (Step 4, rule 5)
- [ ] `register(ctx)` is called exactly once at startup; a crash disables only the plugin, Hermes continues. — DG/plugins/index.md (Step 5: Write the registration)
- [ ] `ctx.register_tool(name, toolset, schema, handler)`; pass `default_platforms=(...)` for platform-scoped toolsets so they default on only there. — DG/plugins/index.md (Step 5)
- [ ] User-visible settings via `ctx.get_config`/`ctx.set_config` (plugin-relative keys under `plugins.entries.<id>.settings`); runtime bookkeeping via `ctx.state` (agent-scoped, 10 MiB cap), never in `config.yaml` or the plugin directory. — DG/plugins/index.md (Store settings and runtime state)
- [ ] Durable state via `plugin_data_dir()` / `plugin_db()` from `plugins.plugin_storage`; never write into the plugin directory (survives `plugins update`/`remove`). — DG/plugins/index.md (Store durable state)
- [ ] Redact text that leaves the machine with `ctx.redact_text(text, force=True)`. — DG/plugins/index.md (Redact secrets before storing or sending text)
- [ ] Expiry deadlines that must survive sleep use `hermes_time.deadline_clock()`; never persist its values or compare with `time.time()`/`time.monotonic()`. — DG/plugins/index.md (Process-local expiry deadlines)
- [ ] Path/YAML handling uses Hermes helpers: `agent.file_safety.get_read_block_error` etc., `hermes_yaml.safe_load/safe_dump` (PyYAML is not shipped), `load_config_readonly()` from `hermes_cli.config`; import the names, not modules (bare module imports are reported as private imports by validate). — DG/plugins/index.md (Check file paths and read YAML with Hermes's own helpers)

### Hooks
- [ ] Register hooks with `ctx.register_hook(name, cb)`; every callback accepts `**kwargs`; crashing hooks are logged and skipped. — DG/plugins/index.md (Step 5; Hook reference)
- [ ] Only `pre_llm_call` (context injection / block) and `pre_tool_call` (`{"action": "block"|"approve"}` directive) consume return values; all other hooks are fire-and-forget observers. — DG/plugins/index.md (Hook reference)
- [ ] `pre_llm_call` injection returns `{"context": ...}` (or plain string); returning None means no injection; a dict with a block message stops the turn before the model. — DG/plugins/index.md (`pre_llm_call` context injection)
- [ ] Hook names must be in `hermes_cli.plugins.VALID_HOOKS`; doctor reports invalid hook names and callbacks not accepting `**kwargs`. — DG/plugins/index.md (Validate with Plugin Doctor; Hook reference / Where each hook fires)

### CLI and slash commands
- [ ] CLI subcommands via `ctx.register_cli_command(name, help, setup_fn, handler_fn)` (argparse tree; terminal only). — DG/plugins/index.md (Register CLI commands)
- [ ] In-session slash commands via `ctx.register_command(name, handler, description=...)`; handler receives raw args string; conflicts with built-ins are silently rejected. — DG/plugins/index.md (Register slash commands)
- [ ] Slash handlers run in the gateway process: return text (no `print`), resolve cwd with `agent.runtime_cwd.resolve_agent_cwd()`, read identity via `gateway.session_context.get_session_env`, authorize from `source.user_id`/`chat_id` (never display names), fail closed on `source=None` for sensitive commands. — DG/plugins/index.md (Register slash commands — Where handlers run)
- [ ] `busy_policy: "dispatch"` handlers must return promptly and leave the running turn alone. — DG/plugins/index.md (Register slash commands, parameter table)

### Skills
- [ ] Ship skills under `skills/<name>/SKILL.md` and register with `ctx.register_skill(child.name, skill_md)`; they are read-only, namespaced `<plugin>:<skill>`, and not in the system-prompt skill index. — DG/plugins/index.md (Bundle skills)
- [ ] Prefer `ctx.register_skill()` over the legacy `shutil.copy2` into `~/.hermes/skills/` (collision risk). — DG/plugins/index.md (Bundle skills, Legacy pattern tip)
- [ ] Skill-catalog views call the public helpers (`tools.skills_tool.find_all_skills`, `sort_skills`, `locate_skill`, `skill_lookup_path_error`, ...), not directory walks. — DG/plugins/index.md (Read the skill catalog)

### Doctor / validate / testing
- [ ] Run `hermes plugins doctor [path-or-id]` (same discovery, manifest parse, `register(ctx)`, registries Hermes uses; temp `HERMES_HOME`; `--ci` exits non-zero on error). — DG/plugins/index.md (Validate with Plugin Doctor)
- [ ] Run `hermes plugins validate /path --install-deps` (the catalog CI check) before submitting and read its warnings. — DG/plugins/index.md (Already built in tip); DG/plugins/catalog-submission.md (Before you submit)
- [ ] Debug discovery with `HERMES_PLUGINS_DEBUG=1` or `hermes logs --level WARNING | grep -i plugin`. — DG/plugins/index.md (Debugging plugin discovery)
- [ ] Verify in a live session: tools appear in the banner, `/plugins` shows the plugin with tool/hook counts. — DG/plugins/index.md (Step 6: Test it)

### Catalog submission
- [ ] Public `https://` repo; loadable plugin at the pinned commit (`plugin.yaml` + one entrypoint: `__init__.py`, `desktop/plugin.js`, `plugin.json`, or `dashboard/manifest.json`); monorepos set `subdir`. — DG/plugins/catalog-submission.md (Before you submit)
- [ ] One PR adding `plugin-catalog/<name>.yaml` to NousResearch/hermes-agent; pin `sha` to a full 40-char commit; quote `version`; screenshots for UI. — DG/plugins/catalog-submission.md (Opening the PR)
- [ ] No self-updating code in a listed plugin (the SHA pin is the trust model); SHA bumps are new PRs re-reviewed over the commit range. — DG/plugins/catalog-submission.md (rules 3–4)
- [ ] Submissions by repo owner or major contributor only; drive-bys declined. — DG/plugins/catalog-submission.md (rule 5)
- [ ] Install security scan at admission: `dangerous` fails; `caution` findings are read by reviewers (maintainer `reviewed_scan_findings` records accepted ones). — DG/plugins/catalog-submission.md (rule 7)
- [ ] Desktop half stays inside the SDK surface: no prototype patching, no `eval`/`new Function`, no `import()` beyond `@hermes/plugin-sdk`/`react`, no script-tag injection, no reaching into app stores or core markup. — DG/plugins/catalog-submission.md (rule 8)
- [ ] No runtime overrides of core (no monkey-patching core functions/modules/private dicts); missing hook → open an issue instead of patching. — DG/plugins/catalog-submission.md (rule 9; Asking for a hook)
- [ ] Approvals respected: no auto-approve, no YOLO-inheriting children; human-waiting flows fail cleanly/timeout under unattended runs. — DG/plugins/catalog-submission.md (rule 12)
- [ ] Risky behaviour disclosed in PR description + README (network calls, reads outside own data, shell, background processes, stored credentials); telemetry opt-in. — DG/plugins/catalog-submission.md (rule 13)
- [ ] No compiled binaries / `.pyc` / unreviewable archives at the pin; native components need a repo-built binary with GitHub build attestation. — DG/plugins/catalog-submission.md (rule 17)
- [ ] Login backends (`ctx.register_login_backend`) listed only at `verified`/`official` tier from the vendor's own repo. — DG/plugins/catalog-submission.md (rule 18)
- [ ] No piracy-aggregator plugins (rule 19), no coin/token promotion (rule 20), no skins/forks of bundled plugins (rule 15), one listing per lineage (rule 16). — DG/plugins/catalog-submission.md (rules 15, 16, 19, 20)
- [ ] Third-party-product plugins ship as standalone repos, not merged into core; promote in Discord `#plugins-skills-and-skins`. — DG/plugins/index.md (caution box)

## (b) Desktop Plugin SDK

### Shape and delivery
- [ ] Desktop plugin is a single ESM file default-exporting a `HermesPlugin`: `id` (stable slug, must equal the folder name), optional `name`, `defaultEnabled` (default true; false = opt-in), `capabilities` (e.g. `'preview.executeJavaScript'`; undeclared door refuses), and `register(ctx)`. — DG/desktop-plugin-sdk.md (The plugin contract; Quick start)
- [ ] Disk mode: file at `$HERMES_HOME/desktop-plugins/<id>/plugin.js`, loaded uncompiled and hot-reloaded; unified package: `desktop/plugin.js` inside the agent plugin folder (root `plugin.js` wins; no symlinks; under 64 MB); bundled: `apps/desktop/src/plugins/<id>/plugin.tsx` (Vite build). — DG/desktop-plugin-sdk.md (Two delivery modes; One package, both SDKs)
- [ ] Disk plugin imports only `@hermes/plugin-sdk`, `react`, `react/jsx-runtime`; no JSX syntax (use `jsx()`/`jsxs()` from `react/jsx-runtime`); any other import fails the load. — DG/desktop-plugin-sdk.md (Quick start note; Pitfalls)
- [ ] Module evaluation has a 10 s deadline — no never-settling top-level `await`; do waiting inside `register()`. — DG/desktop-plugin-sdk.md (Pitfalls)
- [ ] One id, one file: duplicate ids across folders load first-wins in folder-name order; the loser shows `duplicate id`. — DG/desktop-plugin-sdk.md (Pitfalls)

### register(ctx) API and contributions
- [ ] All UI goes through `ctx.register(contribution)` / `ctx.registerMany` — contributions are `{id, area, title?, order?, when?, enabled?, render?, data?}`; ids are auto-namespaced `<id>:<localId>` and never collide. — DG/desktop-plugin-sdk.md (The plugin contract)
- [ ] Contribution areas: `PANES_AREA`, `ROUTES_AREA`, `SIDEBAR_NAV_AREA`, `STATUSBAR_AREAS`, `TITLEBAR_AREAS`, `WORKSPACE_PAGE_HEADER_AREA`, `PALETTE_AREA`, `KEYBINDS_AREA`, `THEMES_AREA`, `COMPOSER_AREAS`, `MODEL_MENU_ROW_AREA`, `KANBAN_CARD_AREAS`, `SESSION_ROW_AREAS`, `SIDEBAR_NAV_PREFS_AREA`, `APPEARANCE_AREAS`, `SETTINGS_PLUGINS_AREA`, `TOOL_MEDIA_RENDERER_AREA`. — DG/desktop-plugin-sdk.md (Contribution areas table; SDK exports)
- [ ] Pane contributions need `title` + `render` + `data: { placement, dock?, width?, height? }`; pages need `data: { path }` + `render`; sidebar nav needs `data: { path, label, codicon }`. — DG/desktop-plugin-sdk.md (Contribution areas table)
- [ ] Pages size their root with `h-full` (`flex-1 min-h-0` collapses in both shells). — DG/desktop-plugin-sdk.md (Two shells table)
- [ ] Plugin never branches on classic vs redesign shell — every area renders in both. — DG/desktop-plugin-sdk.md (Two shells)

### Host doors
- [ ] Live app state via `host.state.*` atoms (readonly); actions via curated `host.*` verbs; gateway RPC via `host.request`; event stream via `host.onEvent`. — DG/desktop-plugin-sdk.md (Mental model)
- [ ] `ctx.preview` requires declared capability `preview.executeJavaScript` plus per-origin user consent. — DG/desktop-plugin-sdk.md (Mental model; Security model)
- [ ] `ctx.rest(path)` is namespace-relative to `/api/plugins/<id>`, agent-aware, rejects `..` traversal; `ctx.socket(path, cb)` auto-reconnects but is a no-op on OAuth remotes — always keep a polling fallback. — DG/desktop-plugin-sdk.md (Calling it from the plugin; Pitfalls)
- [ ] File access through `ctx.files` (main-process-enforced, user-granted folders), not the raw `window.hermesDesktop` bridge; catalog review asks for `ctx.files`. — DG/desktop-plugin-sdk.md (Security model)
- [ ] `captureGatewayFileDownload()` only on an explicit user download gesture, with the backend's persisted path. — DG/desktop-plugin-sdk.md (Mental model)
- [ ] Python→desktop requests: Python calls `ctx.request_client(...)`; desktop answers via `ctx.onRequest(name, handler)`, declining when `windowServesProfile` is false, honoring `signal.aborted`, returning JSON-encodable values. — DG/desktop-plugin-sdk.md (Answering your Python half)
- [ ] Backend→desktop pushes use `broadcast_plugin_event(plugin_id, event, payload)` (wire name `plugin.<id>.<event>`; bare dotted event name, `[a-z0-9_-]{1,64}` plugin id); desktop subscribes with `host.onEvent`. — DG/desktop-plugin-sdk.md (Pushing events to your desktop half)

### Disposal, timers, state
- [ ] Use `ctx.setTimeout` / `ctx.setInterval` / `ctx.addEventListener` and `ctx.onDispose` for all cleanup — bare `window.*` timers/listeners/DOM survive disable and hot-reload. — DG/desktop-plugin-sdk.md (Pitfalls)
- [ ] `register`/`registerMany`/`socket`/`onEvent`/`registerSettingsPage` return disposers; a throwing `register()` is rolled back by the loader. — DG/desktop-plugin-sdk.md (The plugin contract; Security model)
- [ ] Read state imperatively (`$atom.get()`) in handlers, subscribe (`useValue`) only in the rendering leaf. — DG/desktop-plugin-sdk.md (Pitfalls)

### Settings pages and storage
- [ ] Preferences go in `ctx.registerSettingsPage({id, title, icon?, order?, render, children?})` — not a custom dialog/pane/sidebar row; build from settings primitives; deep-link via `host.navigate(pluginSettingsHref(...))`. — DG/desktop-plugin-sdk.md (Plugin settings pages)
- [ ] Agent plugins get a Settings → Plugins page automatically from `config_schema`; in a unified package it appears as the "Agent settings" sub-page. — DG/desktop-plugin-sdk.md (Plugin settings pages)
- [ ] Persist plugin state with `ctx.storage` (namespaced `hermes.plugin.<id>.*`); honor an explicit user disable (don't fight it); `defaultEnabled: false` for opt-in. — DG/desktop-plugin-sdk.md (Settings, enable state, and storage)

### Styling and pitfalls
- [ ] Never hardcode colors; use `var(--ui-*)` theme variables and leave backgrounds alone. — DG/desktop-plugin-sdk.md (Pitfalls)
- [ ] Don't poll `host.request` faster than a few seconds; prefer `host.onEvent`/`ctx.socket` + React Query dedupe. — DG/desktop-plugin-sdk.md (Pitfalls)
- [ ] Canvas panes track their container with a `ResizeObserver` and resize width/height attributes. — DG/desktop-plugin-sdk.md (Pitfalls)
- [ ] Agents writing desktop plugins should load the bundled `hermes-desktop-plugins` skill (the working checklist with templates). — DG/desktop-plugin-sdk.md (Agents: the hermes-desktop-plugins skill)

## (c) Dashboard plugins (web dashboard)

- [ ] The web dashboard (`hermes dashboard`) is a separate, unrelated plugin system on `window.__HERMES_PLUGIN_SDK__` with a `manifest.json`; it shares no code/APIs/delivery with the desktop SDK or Python plugins — only the backend `plugin_api.py` namespace (`/api/plugins/<id>`) is shared. — DG/desktop-plugin-sdk.md (warning box: This is not the web-dashboard plugin SDK)
- [ ] Dashboard backend lives at `~/.hermes/plugins/<id>/dashboard/` with `manifest.json` = `{ "name": "<id>", "api": "plugin_api.py" }` and a `plugin_api.py` exporting `router = APIRouter()` (FastAPI). — DG/desktop-plugin-sdk.md (The Python side)
- [ ] Routes mount under `/api/plugins/<id>/` and run inside the gateway process (may import hermes-agent code directly). — DG/desktop-plugin-sdk.md (The Python side)
- [ ] `plugin_api.py` is imported only when the plugin is in the `plugins.enabled` allow-list in `config.yaml` (and not in `plugins.disabled`) — the desktop Capabilities toggle does not import Python (security boundary GHSA-mcfc-hp25-cjv7); project plugins (`./.hermes/`) never auto-import Python. — DG/desktop-plugin-sdk.md (The Python backend is gated separately)
- [ ] A `dashboard/manifest.json` counts as a loadable catalog entrypoint alongside `__init__.py`, `desktop/plugin.js`, `plugin.json`. — DG/plugins/catalog-submission.md (Before you submit)
- [ ] 404 from `ctx.rest`: confirm `dashboard/manifest.json` has `"api": "plugin_api.py"`, the plugin is in `plugins.enabled`, and the gateway was restarted (routes mount at startup); check `~/.hermes/logs/errors.log`. — DG/desktop-plugin-sdk.md (Troubleshooting)
- [ ] Large/binary files are better served by your own `plugin_api.py` route called with `ctx.rest` than by the host file reader. — DG/desktop-plugin-sdk.md (Tool media renderers table, `file` row)
