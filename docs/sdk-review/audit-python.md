# Horos Python Plugin Surface — Audit against hermes plugin guidance

Scope: plugin directory `horos/` (`__init__.py`, `plugin.yaml`, `store.py`,
`console.py`, `health.py`, `probe.py`, `report.py`) vs [guidance.md](guidance.md)
(line refs "guidance.md:L<n>" are lines of that file; doc paths as cited there).

## Findings

1. **PyYAML/ruamel used directly instead of `hermes_yaml` — store.py:17–37**
   `store.py:18` imports `yaml` and `store.py:29` falls back to `ruamel.yaml`. Guidance:
   "Path/YAML handling uses Hermes helpers: ... `hermes_yaml.safe_load/safe_dump` (PyYAML is
   not shipped)" (guidance.md:L57). The plugin assumes a library Hermes does not ship and
   silently depends on whichever of two third-party parsers exists.
   **Severity: high.**
   **Fix:** replace `_load`/`_dump` with `from hermes_yaml import safe_load, safe_dump`
   (import the names, not the module, per the same guidance line); drop the ruamel fallback.
   Status: fixed in 9ca98a8 (store.py:19 — hermes_yaml first, PyYAML/ruamel as fallback).

2. **Undeclared Python dependencies — plugin.yaml (whole file) vs store.py:18,29 and console.py:278**
   `plugin.yaml` declares no `python_dependencies` and there is no `pyproject.toml`, yet the
   code imports `yaml`/`ruamel.yaml` (store.py:18,29) and `ptyprocess` (console.py:278).
   Guidance: "Declare deps in `python_dependencies` in `plugin.yaml` or, preferably, a
   `pyproject.toml` beside it" (guidance.md:L48) and "Pin upper bounds on every dependency"
   (guidance.md:L49). Undeclared deps break on a clean install and are flagged by catalog review.
   **Severity: high.**
   **Fix:** add a `pyproject.toml` beside `plugin.yaml` (or `python_dependencies`) with
   upper-bounded pins; after finding 1 removes the YAML deps, only `ptyprocess` remains
   (`ptyprocess>=0.7,<0.8`).
   Status: fixed in 08f340c (pyproject.toml — bounded pins for pyyaml, ptyprocess, fastapi, starlette, httpx).

3. **Hand-rolled data dir instead of `plugin_data_dir()` — store.py:52–55**
   `data_dir()` computes `$HERMES_HOME/plugin-data/<id>` from a bare `os.environ` read
   (store.py:54). Guidance: "Durable state via `plugin_data_dir()` / `plugin_db()` from
   `plugins.plugin_storage`; never write into the plugin directory" (guidance.md:L60). The
   hand-rolled path can diverge from Hermes's own resolution (HERMES_HOME precedence,
   per-profile homes) and is re-derived in three places (`store.py:54`, `console.py:100`,
   `health.py:181`).
   **Severity: med.**
   **Fix:** `from plugins.plugin_storage import plugin_data_dir` and build
   `plugin_data_dir() / "inventory.yaml"` (and `health.json`) there.
   Status: open - `data_dir()` still hand-rolls `$HERMES_HOME/plugin-data/<id>` from a bare `os.environ` read (store.py:78-80).

4. **Bare `urllib.request.urlopen` for the notify POST — report.py:70–74**
   `notify()` POSTs to the operator-configured `notify_target` with plain
   `urllib.request.urlopen` (report.py:74). Guidance: "Credentialed HTTP without redirect
   leaks: use `hermes_cli.urllib_security.open_credentialed_url(request, timeout=...)`
   instead of plain `urllib.request.urlopen`" (guidance.md:L41). Webhook targets routinely
   carry tokens in the URL/query; a redirect would leak them, and the report body (hostnames,
   ssh error strings) goes out unredacted (see finding 6).
   **Severity: med.**
   **Fix:** build the `Request` as today and send via
   `hermes_cli.urllib_security.open_credentialed_url(req, timeout=10)`.
   Status: fixed in 9ca98a8 (report.py:82 — open_credentialed_url with urlopen fallback).

5. **`load_config_readonly` imported from the wrong module — __init__.py:54**
   `from hermes_cli.plugins import load_config_readonly`. Guidance: "`load_config_readonly()`
   from `hermes_cli.config`" (guidance.md:L57). If the re-export moves or is removed, the
   legacy-key guard (`check_legacy_config`) silently degrades (its `except Exception` at
   __init__.py:57 swallows the ImportError path via `_read_plugin_entries`).
   **Severity: low.**
   **Fix:** import from `hermes_cli.config`; keep the lazy import.
   Status: fixed in 9ca98a8 (__init__.py:56 — hermes_cli.config first, hermes_cli.plugins fallback).

6. **Unredacted text leaves the machine — report.py:44–56, health.py:198–200**
   The report embeds raw ssh stderr (`health.py:199–200` stores the last stderr line as
   `error`) and hostnames/board names into `hw_report` output and the notify body, with no
   redaction. Guidance: "Redact text that leaves the machine with
   `ctx.redact_text(text, force=True)`" (guidance.md:L61). ssh error lines can carry user
   names, paths, or tokens from remote banners.
   **Severity: med.**
   **Fix:** pass `ctx` through (store it in `_state` at register) and run
   `ctx.redact_text(text, force=True)` on the rendered report in `hw_report` and on `text`
   in `report.notify` before sending.
   Status: open - no `redact` call anywhere in the tree; report/notify bodies still leave unredacted.

7. **Runtime bookkeeping in a module global instead of `ctx.state` — __init__.py:44, 291–302**
   `_state` (a module-level dict holding cfg and limits) is the plugin's runtime store.
   Guidance: "runtime bookkeeping via `ctx.state` (agent-scoped, 10 MiB cap)" (guidance.md:L59).
   A module global survives nothing Hermes tracks and is invisible to agent-scoped tooling.
   **Severity: low.**
   **Fix:** keep `_state` as a fallback but populate/read `ctx.state["horos"]` in
   `register()` when `ctx` exposes it.
   Status: open - `_state` is still the module-global runtime store (__init__.py:45); `register()` never touches `ctx.state`.

8. **`config_schema` used without Manifest v2 declaration — plugin.yaml:16–33**
   `config_schema` is a Manifest v2 field; the manifest never sets `manifest_version: 2`.
   Guidance: "Manifest v2 (optional): `manifest_version: 2`, ... `config_schema`,
   `config_keys` ..." (guidance.md:L17). Without v2 the schema is tolerated-but-unannounced
   and `config_keys`/`provides_locales` stay unavailable.
   **Severity: low.**
   **Fix:** add `manifest_version: 2` (and optionally `config_keys`) to `plugin.yaml`.
   Status: fixed in 08f340c (plugin.yaml:4 `manifest_version: 2`, plus a `config_keys` list).

9. **Bare `os.environ` reads under multiplexing — store.py:54, console.py:100, console.py:263, health.py:181**
   `HERMES_HOME` (store.py:54) and `HOME` (console.py:100, health.py:181) are read bare from
   `os.environ`; `spawn_env` copies bare environ keys (console.py:263). Guidance: "never ...
   `os.environ` bare reads under multiplexing" (guidance.md:L38). Under a multiplexed gateway
   the process env may not be the session's env.
   **Severity: low.**
   **Fix:** resolve HERMES_HOME/HOME through the Hermes-provided runtime helpers
   (`agent.runtime_cwd`/session env equivalents) with the current reads as fallback.
   Status: open - bare `os.environ` reads remain at store.py:79, console.py:100, health.py:183.

10. **Timed-out probe threads are leaked, not bounded — health.py:135–150**
    `_call_with_deadline` starts a daemon thread and `t.join(timeout)` (health.py:147); on
    timeout the thread keeps running (a hung `subprocess.run` with its own timeout is the
    only backstop) and `sweep` (health.py:240–248) can stack one live thread per watched
    machine per sweep. Guidance has no direct line, but this is the "hung transport" case
    the docstring at health.py:118 promises to contain; unbounded thread growth is the
    optimization miss.
    **Severity: low.**
    **Fix:** track in-flight checks in a module counter and skip a machine whose previous
    check thread is still alive, or move the ssh call to a bounded executor
    (`concurrent.futures.ThreadPoolExecutor(max_workers=N)`).
    Status: fixed in 9ca98a8 (health.py:39,147,249 — `_inflight` tracks the last check thread per machine; sweep skips a machine whose thread is still alive).

11. **Optional manifest metadata absent — plugin.yaml (whole file)**
    No `author`, `tags`, `homepage`, or `license`. Guidance lists these as available optional
    fields (guidance.md:L16). Not a load failure.
    **Severity: low.**
    **Fix:** add `author`, `license`, `tags: [hardware, inventory]`, `homepage` before any
    catalog PR.
    Status: open - `tags` added in 08f340c, `license` with the MIT license; `author`, `homepage` still absent from plugin.yaml.

## SDK LEVERS

Features of the Hermes SDK horos does not yet use that would optimize it:

- **`plugins.plugin_storage.plugin_data_dir()` / `plugin_db()`** (guidance.md:L60) — replaces
  the hand-rolled `data_dir()` (finding 3); `plugin_db()` would make `health.json` (and
  eventually the inventory) an indexed, lock-managed SQLite store instead of
  load-modify-fsync-save + `fcntl` locks (store.py:172–207, health.py:57–80).
- **`hermes_yaml.safe_load/safe_dump`** (guidance.md:L57) — removes the PyYAML/ruamel
  dependency pair entirely (findings 1–2).
- **`hermes_cli.urllib_security.open_credentialed_url`** (guidance.md:L41) — redirect-safe
  notify POST (finding 4).
- **`ctx.redact_text(text, force=True)`** (guidance.md:L61) — redact report/notify bodies and
  stored ssh error strings before they leave the machine (finding 6).
- **`ctx.state`** (guidance.md:L59) — agent-scoped runtime bookkeeping for cfg/limits (finding 7).
- **`hermes_time.deadline_clock()`** (guidance.md:L62) — the console nonce TTL
  (console.py:26, 243) and session watchdog (console.py:294) use `time.monotonic`; a
  deadline clock is the sanctioned surface for expiry that must survive sleep.
- **`ctx.register_command`** (guidance.md:L69) — an in-session `/hw` slash command mirroring
  the CLI (list/report/watch) would put the inventory in the chat surface without the LLM
  round-trip; handler rules: gateway process, return text, authorize from `source.user_id`.
- **`ctx.register_skill`** (guidance.md:L74–75) — ship a `horos` skill (contact-policy
  semantics, migrate-contact runbook) instead of relying on tool descriptions alone.
- **`broadcast_plugin_event(plugin_id, event, payload)`** (guidance.md:L128) — push
  health-transition events (`up`/`down`) from the scheduler sweep to the desktop half via
  `host.onEvent`, replacing any polling of `hw_report`.
- **`ctx.request_client` / `ctx.onRequest`** (guidance.md:L127) — typed Python→desktop
  requests for the console button flow, instead of the desktop half re-deriving state.
- **`agent.file_safety.get_read_block_error`** (guidance.md:L57) — guard `import_seed`
  (store.py:263–286) and `--notify` target reads against blocked paths.
- **Manifest v2 `config_keys` / `provides_locales`** (guidance.md:L17) — declare the settings
  keys explicitly alongside `config_schema` for catalog and Settings-page tooling.
- **`ctx.set_config`** (guidance.md:L59) — `hw` CLI could persist limit changes
  (`console.*`) through it instead of requiring manual config edits.
