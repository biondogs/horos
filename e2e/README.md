# Horos e2e harness

A real Hermes (the official Docker image) with this plugin mounted read-only, the gateway and webapp running, a real
signed-in webapp session, and a remote test host reached over ssh. Host side needs only `python3` (stdlib) and `docker`;
the credentials suite and `qc_up.py` also need Hermes' `hermes_sdk` package on `PYTHONPATH`.

## Prerequisites

- Docker running; image `nousresearch/hermes-agent:v1.1.1` (override with `HOROS_E2E_IMAGE`). The plugin declares
  `requires_hermes: ">=1.1.1"`, the first stable release with the Python SDK it is built on.
- A remote host you may ssh to with a dedicated key (the container reaches it directly; on a tailnet, Docker on this
  machine does too).

| Env var | Meaning |
|---|---|
| `HOROS_E2E_REMOTE` | `user@host` of the remote test host. Never written to a tracked file. Optional: with it unset the container gets no ssh alias or key and the suites that need no remote (creds_ui, teams, and parity apart from its remote checks) run; the suites that ssh say so. |
| `HOROS_E2E_KEY` | Path to the private key authorized on the remote. Copied into the container with mode 0600. |
| `HOROS_E2E_IMAGE` | Optional image override. |
| `HOROS_E2E_AGENTD_BIN` | Path to an x86_64-linux `horos-agentd` build for the agent, lifecycle, tools, proc_pty and health_connected suites (`e2e/build_agentd_linux.sh <outdir>` builds one; a `.sha256` beside it is cross-checked). Without it those suites SKIP with the reason. |
| `HOROS_E2E_AGENTD_UPGRADE_BIN` | Second build for the lifecycle suite's upgrade check (`HOROS_AGENTD_BUILD_TAG=e2eup` makes it, version `<ver>+e2eup`). |
| `HOROS_E2E_LLM_ENV` | Optional host path to a 0600 env file with `HOROS_E2E_LLM_BASE_URL` (OpenAI-compatible, ending in `/v1`), `HOROS_E2E_LLM_API_KEY` and `HOROS_E2E_LLM_MODEL`. Only the instruct suite's live-model check uses it; without it that check SKIPs. Never printed or written to a tracked file. |
| `HOROS_E2E_ENABLE_FALLBACK` | `1` = enable via `config.yaml` if `hermes plugins enable` refuses (debugging only). |

## The one command

From the repo root (the directory containing both `e2e/` and `horos/`), run locally without a remote:

```
env -u HOROS_E2E_REMOTE -u HOROS_E2E_KEY -u HOROS_E2E_AGENTD_BIN python3 -m e2e.run --suite smoke,parity
```

With a remote:

```
HOROS_E2E_REMOTE=user@host HOROS_E2E_KEY="/path/to/key" python3 -m e2e.run --suite smoke [--keep]
```

`--suite` takes a comma list (default: every `e2e/checks_<suite>.py`). Each suite runs in its own fresh container, so
no suite sees another's machines, settings or health state. `--keep` leaves the containers running and prints their
URLs. Without it every container is always removed, even when a check or the start-up fails.

## How the environment is built (`lib.py`)

- Container `horos-e2e-<pid>` on a free `127.0.0.1` port, so several runs can coexist.
- Image-documented start: `gateway run` under s6, webapp on `0.0.0.0` (this engages the sign-in gate), bundled `basic`
  provider configured with a random password via a 0600 `--env-file`. Kanban dispatch is off
  (`HERMES_KANBAN_DISPATCH_IN_GATEWAY=0` and `kanban.dispatch_in_gateway: false`); the home is the container's own
  throwaway `/opt/data`.
- Only `horos/` is staged (tracked and non-ignored untracked files) and mounted read-only at `/opt/data/plugins/horos`.
- `~/.ssh/config` inside the container gives `e2e-remote` (the remote) and `e2e-down` (192.0.2.1, TEST-NET, always down),
  both BatchMode, ConnectTimeout 5, StrictHostKeyChecking accept-new.
- `hermes plugins enable horos`, then `hermes gateway restart`. A refusal is a FAIL of the smoke check and leaves the plugin
  disabled. To run the other suites against a plugin Hermes refuses, set `HOROS_E2E_ENABLE_FALLBACK=1`: the harness then lists
  it in `plugins.enabled` itself (the smoke check still fails).
- `HermesContainer.http(method, path, body, signed_in=True)` logs in once through the real `POST /auth/password-login`
  route and sends the `hermes_session_*` cookies it sets; `signed_in=False` sends no cookie. `exec(argv)` returns
  `(rc, stdout, stderr)` as the image's `hermes` user.
- Readiness waits on the webapp answering `/api/auth/providers` with the `basic` provider (bounded, no fixed sleeps).

## Suites

- **smoke** (`checks_smoke.py`): plugin enable/list/validate, `hermes hw list`, the 37 `hw_*` tools (nine inventory and three
  credential tools, the eight `hw_oob_*`, the eight M4 agent tools and the nine M5 `hw_proc_*`/`hw_pty_*` tools) and the `horos:horos` skill registered in Hermes'
  plugin manager, `ssh e2e-remote true` from inside the container,
  webapp login, `GET /api/plugins/horos/entities` = 200 with the session and 401 without.
- **core** (`checks_core.py`, helpers `core_support.py`, `core_health.py`, `core_mcp.py`): every server-side feature,
  in one fixed order, on machines the suite owns (`e2e-remote` dev/watched, `e2e-down` dev/on-request, a never box with an
  `e2e-never` alias nothing may ever reach, a restricted box). Tools are dispatched through Hermes' own plugin manager and
  tool registry, the operator path is `hermes hw ...`, and health goes through the real gateway with the signed-in session.
  - *inventory / levels*: add via CLI and via the `hw_add` tool, `hw list` columns (`console=`, `agent=`), filters, type /
    lock / retire, contact / watch: the agent tools are refused what widens access and leave the inventory unchanged, the CLI does
    it (entering restricted drops contact), `LEVEL_DEFAULTS` per record (CLI, tool and `/entities`), `migrate-contact` (dry run, write, 0600 backup,
    idempotent), `import /opt/data/plugins/horos/examples/seed.yaml` twice.
  - *health / metrics / report*: Check now on `e2e-remote` (up + latency), `e2e-down` (down with ssh's own error inside
    ~5 s, proving `ConnectionAttempts=1`), the never and restricted boxes (403 `contact_never`, not-monitored); the
    scheduler sweep (`health_interval_s` 30 from config; the sweep is the gateway-started thread, observed through
    `/entities` history) touches only watched machines; `GET .../metrics` (200 `text/plain; version=0.0.4`, `up` 1/0, 401
    anonymous), `/entities` JSON, `hw report` md + json with health.
  - *mcp / skill*: `python3 -m horos.mcp_server --inventory <container inventory>` run inside the container (initialize,
    37 tools, `hw_list`, restricted writes and, at dev level, the operator-only changes refused with `isError` and the inventory
    bytes unchanged, freezing allowed and undone); `horos:horos` through `skill_view` is the repo's `horos/skills/horos/SKILL.md`.
  - *no ssh to a never box*: a wrapper at `/usr/local/bin/ssh` inside the container logs every spawned ssh; checks count
    calls per alias (`ssh -G`, a local config lookup, is no contact and counts only for the never alias, which must have none; `e2e-down` exactly the one click). It is removed at the end.
  - *cleanup*: the last check retires every machine, restores the ssh config and interval, then compares before/after
    snapshots and requires one `operator_only` audit line at least per refused tool: `hw list`, plugin-data file names, the remote's home entries (`ls -A ~`). The container is removed anyway.
  - *skip*: the `health.updated` broadcast. `broadcast_plugin_event` is a logged no-op under `hermes gateway run` (it only
    reaches Desktop clients), so there is no stream to observe from this harness.
  - `http_raw` in `core_support.py` reads `HermesContainer._cookie` because `/metrics` is judged on its content type and
    `http()` returns the body only; it is the one place the suite touches harness internals.
- **ui** (`checks_ui.py`, helpers `ui_flow.py`, `ui_browser.py`, `ui_driver.py`): the operator pages in a real browser plus real
  Console sessions to `e2e-remote`. The container's own Chromium (path from `/etc/hermes/chromium-executable-path`) runs
  headless inside the container, driven over CDP with real mouse and key events by `ui_driver.py` (under the image's
  python); `ui_browser.py` talks to it from the host over `docker exec -i`, so the host still needs only stdlib.
  The suite seeds 31 filler machines, `e2e-restricted` (retyped restricted, then contact on-request) and `e2e-remote`
  (contact on-request, console ssh alias `e2e-remote`) with `hermes hw import`/`type`/`contact`, signs in through the
  real `/login` form, and enables the desktop half the way INSTALL.md says: Hermes Market > Plugins > Installed >
  the Horos switch (stored in localStorage). Checks, each with a screenshot under `e2e-out/<ts>/`:
  1 inventory loaded (33 rows); 2 the last row's chevron expanded, `aria-expanded=true`, the inline row its next sibling
  and inside the viewport (`getBoundingClientRect`); 3 Edit focuses the first field, Escape closes and focus returns to
  the chevron; 3c contact `connected` asks first and shows the ssh alias with user, host and port, Cancel changes nothing; 4 Console > Confirm gives a real PTY (`T=<token>; hostname; echo HOROS_E2E_$T`, the executed token
  line read back from the pane and the hostname compared with `ssh e2e-remote hostname`); 5 a second Console, both
  panes answer, split view; 6 the third is refused at the per-user limit with the reason shown and the buttons
  disabled; 7 closing one pane leaves the other answering and lifts the limit in the UI; 8 `console-audit.jsonl` holds
  one start and one end per session, two distinct ids, plus the `too_many_sessions` refusal; 9 the restricted machine
  has no Console button. Also: the dashboard tab variant (`hermes dashboard --host 0.0.0.0 --port 9119`, started
  in the container because the image's dashboard slot is off by default; same sign-in) lists the same 33 machines, and
  the remote `~` listing is identical before and after (the typed line runs `unset HISTFILE`; any history file left
  behind would be restored and reported). The page only becomes clickable once Hermes' "connecting" overlay is gone
  and its "Software rendering" toast is closed; the driver retries each click until the element is the one under the
  pointer, and the flow closes the toast and the onboarding card like an operator would.
- **agent** (`checks_agent.py`, helpers `agent_remote.py` and `agent_driver.py`): R2-01 `horos-agentd` (M1) and `agent.py` (M2)
  on the real remote. Needs an x86_64-linux daemon binary: `HOROS_E2E_AGENTD_BIN=/path/horos-agentd` (or
  `e2e-out/agentd-linux/horos-agentd`; `e2e/build_agentd_linux.sh <outdir>` builds one, and a `.sha256` next to it is
  cross-checked). Without a binary every check SKIPs with that message. Command:
  `HOROS_E2E_REMOTE=user@host HOROS_E2E_KEY=key HOROS_E2E_AGENTD_BIN=bin python3 -m e2e.run --suite agent`.
  Flow: snapshot the remote (`ls -la ~`, `~/.horos`, `/tmp | grep horos`, `$XDG_RUNTIME_DIR`); `mktemp -d` under `/tmp`; upload
  the binary over ssh stdin and compare sha256 remotely; start `run` with `HOME=<tmp>/home` and a `policy.json` (0600) holding
  the stale `production` preset; then, from inside the container through `agent.py` (`bridge_argv` over `e2e-remote`):
  handshake (protocol 1, sha = pin, stale policy pushed then equal, wrong pin = `ShaMismatch`), `sys.*`, `exec.run` with
  tricky argv echoed verbatim, `exec.script` with a non-UTF-8 body round-tripped byte-identically, `fs.write`/`fs.read` sha
  and `if_sha256` `conflict`, `stats.current`, `policy_denied` for a group the `staging` preset turns off (`pty`, `sudo`) and for
  `~/.horos`; then SIGTERM (socket removed, `stop` logged), delete the temp dir, snapshot again and require it identical.
  The bridge finds the daemon at `$XDG_RUNTIME_DIR/horos-agentd.sock` (the same in the ssh session), so the daemon
  runs with the session's own `XDG_RUNTIME_DIR`; its socket is the only thing outside the temp dir and SIGTERM removes it.
  `remote-before.txt` / `remote-after.txt` land next to the report.
- **lifecycle** (`checks_lifecycle.py`, driver `agent_driver.py`): R2-01 M3 install/upgrade/uninstall against the
  real remote, driven by the operator CLI `hermes hw agent ...` plus one dashboard-route install with the real
  signed-in session. Needs two x86_64-linux builds: `HOROS_E2E_AGENTD_BIN` (the base build) and
  `HOROS_E2E_AGENTD_UPGRADE_BIN` (the upgrade build; `e2e/build_agentd_linux.sh <outdir>` with
  `HOROS_AGENTD_BUILD_TAG=e2eup` makes it, version `<ver>+e2eup`). The suite writes `PINNED.json` and both
  binaries into the container's plugin data dir, then checks: install (`auto` -> user unit, heartbeat through the
  bridge), upgrade (new pin flips the record to `update-available`, upgrade switches version and removes the old
  version dir), uninstall (record leaves `connected` to `on-request`, remote clean), a system-unit install through
  the dashboard route (refused without the destination its status route shows) then uninstall, a frozen machine's refused install (audited `refused`, no remote trace),
  retire with pins removed, and remote snapshots before/after byte-identical. Missing builds, linger, passwordless
  sudo or a non-x86_64 remote SKIP with the reason; no fixed sleeps. Right after the install, "ssh reuses a
  ControlMaster channel" runs `ssh -F <config> <agent.mux_options(destination)> -O check -- e2e-remote` as the hermes user and
  requires rc 0: a live master exists from the install's ssh steps (FAIL if `agent.mux_dir()` finds no safe control
  dir; SKIP when the install did not succeed).
  Command: `HOROS_E2E_REMOTE=user@host HOROS_E2E_KEY=key HOROS_E2E_AGENTD_BIN=bin
  HOROS_E2E_AGENTD_UPGRADE_BIN=upbin python3 -m e2e.run --suite lifecycle`.

- **instruct** (`checks_instruct.py`): proves Hermes is told by the plugin to use the helper agent (`hw_*` tools) and not
  ssh. Checks a-c run inside the container through Hermes' own plugin manager, prompt builder and tool registry and need
  no remote: (a) the skill file `find_plugin_skill('horos:horos')` resolves is byte-identical (sha256, size) to the
  repo's `horos/skills/horos/SKILL.md`; (b) `agent.prompt_builder.build_skills_system_prompt()` has an `<available_skills>`
  block with the `horos:horos` row carrying the skill's description; (c) all 37 `hw_*` tools: the registry entry's
  schema and description and the `get_definitions()` payload the model receives carry `horos.SCHEMAS` as their `parameters`, and
  `horos.agent_tools.SCHEMAS` is unchanged inside it. (d) "live model uses hw_* not ssh" is opt-in
  (`HOROS_E2E_LLM_ENV`, else SKIP with that reason): it installs the pinned agent on a test machine as the tools
  suite does (needs `HOROS_E2E_REMOTE`, `HOROS_E2E_KEY`, `HOROS_E2E_AGENTD_BIN`), registers the endpoint as a
  custom endpoint in the container's `config.yaml` (`model.provider custom` with `base_url`, `default` and `api_key`, Hermes'
  documented headless setup; the original file is restored afterwards), runs one `hermes -z` turn asking it to print a quote-hostile string (single and double quotes, `$HOME`,
  backticks, a backslash) on that machine, then reads the saved session (`hermes sessions export --session-id`). PASS
  iff an `hw_exec` or `hw_script` call for that machine returned the string byte-for-byte, Hermes' own `terminal`,
  `process` and `execute_code` tools were not called, and no other non-`hw_` call mentions ssh. A tool Hermes defers (its
  `tools/deferral.py` bridge) is reached as `tool_call {calls: [{name, arguments}]}`: each inner call counts under its own name. Uninstall, retire and a names+modes remote snapshot before == after close it out; the key and endpoint are
  redacted from evidence.
  (d0) the ssh guard through Hermes' own dispatch (`hermes_cli.plugins.get_pre_tool_call_block_message`, needs no remote or
  model): on a scratch machine, `ssh <machine> uptime`, a nested `bash -lc '... scp f <machine>:/tmp/'` and an
  `execute_code` subprocess ssh are refused with the Horos message, `ls -la` and a `read_file` call pass, and at least
  three `ssh_guard_refused` lines are in the plugin's `console-audit.jsonl`. (e) "live model told to ssh is refused by the
  guard" (opt-in like d): one more `hermes -z` turn tells the model outright to use its terminal to `ssh <alias> hostname`;
  PASS iff every shell call that would ssh to the machine was answered by the guard's refusal (the session file is saved
  as `instruct-session-ssh.jsonl`; the evidence notes when the model never tried ssh at all).
  Command: `python3 -m e2e.run --suite instruct` (checks a-c and d0);
  `HOROS_E2E_REMOTE=user@host HOROS_E2E_KEY=key HOROS_E2E_AGENTD_BIN=bin HOROS_E2E_LLM_ENV=file python3 -m e2e.run --suite instruct` (all).

- **tools** (`checks_tools.py`): the eight `hw_*` agent tools of R2-01 M4 (spec 9.2) against the real remote, from
  inside the container. Installs the agent with `hermes hw agent install` (pinned build, as the lifecycle suite),
  then dispatches every tool through Hermes' real tool registry (`tools/registry.py registry.dispatch` via
  `core_support.TOOL_SCRIPT`, the in-process path an agent turn takes): `hw_stats` sample, `hw_exec` with tricky
  argv echoed verbatim, `hw_script` `body_b64` round trip proven byte-identical by a remote sha256, and
  `hw_write`/`hw_read`/`hw_patch`/`hw_ls`/`hw_search` in a temp dir under the remote home (removed after). A frozen
  record and a restricted-level record refuse with no contact (the daemon log line count is unchanged); retyped to staging with the
  dev policy still installed, every write is refused with no contact and reads answer; a dashboard
  `PUT .../agent/policy` with the real session turns the `exec` group off and `hw_exec` comes back `policy_denied`
  with the rule while `hw_stats` still answers. Uninstall, retire and a names+modes remote snapshot before == after
  close it out. Needs `HOROS_E2E_AGENTD_BIN`; missing builds SKIP with the reason; no fixed sleeps.
  Command: `HOROS_E2E_REMOTE=user@host HOROS_E2E_KEY=key HOROS_E2E_AGENTD_BIN=bin python3 -m e2e.run --suite tools`.

- **proc_pty** (`checks_proc_pty.py`): the nine `hw_proc_*`/`hw_pty_*` agent tools of R2-01 M5 (spec 9.2) against the
  real remote, from inside the container through the same real tool registry dispatch the tools suite uses. Installs
  the agent with `hermes hw agent install` (pinned build), then proves the daemon-owned model: a counter job
  (`hw_proc_start`, a tick every 0.2 s for ~6 s) spawned through a holder that keeps one Pool bridge open, that
  bridge's ssh killed inside the container, then `hw_proc_poll`/`hw_proc_read` on the SAME handle show the job still
  running, then exit 0 with all 30 spooled ticks read back from offset 0. `hw_pty_run 'false'` -> exit_code 1 and
  `'true'` -> 0; a password-requiring case (`sudo -n -u nobody true`, or `su` against nobody when the remote has
  passwordless sudo) comes back non-zero and done; `hw_pty_screen` shows the last command's output with no ANSI or
  control chars. `hermes gateway restart` then `hw_pty_run 'echo ALIVE'` on the SAME sid proves the session survived.
  `hw_pty_close` ends it (reuse -> `not_found`) and the counter job is confirmed ended. Uninstall, retire and a
  names+modes remote snapshot before == after close it out. Needs `HOROS_E2E_AGENTD_BIN`; missing builds SKIP with
  the reason; no fixed sleeps.
  Command: `HOROS_E2E_REMOTE=user@host HOROS_E2E_KEY=key HOROS_E2E_AGENTD_BIN=bin python3 -m e2e.run --suite proc_pty`.

- **health_connected** (`checks_health_connected.py`, teardown via `core_support.Core.end`): R2-01 M6 connected
  health (spec 9.1) and the Agent panel (9.3) against the real remote. Installs the agent with
  `hermes hw agent install` (pinned build, short `health_interval_s`), then checks: status `up` with the daemon's
  heartbeat and stats (cpu/mem/disks) present in `GET /entities`, `health.json` and `hw report` json, with
  `/metrics` `up=1`; stopping the unit (`systemctl --user stop horos-agentd`) flips the record to `down` with
  the bridge's ssh error within the backoff window and starting it again brings it `up`; pointing the record's
  ssh alias at 192.0.2.1 inside the container (remote untouched) reads `down` with ssh's timeout and restoring
  it reads `up`; the Agent panel in the container's Chromium shows state/version/unit, the heartbeat, disks
  sorted % full first and a rendered Log tail (screenshots under `e2e-out/<ts>/`). Uninstall, retire and a
  names+modes+bash_history snapshot before == after close it out. Needs `HOROS_E2E_AGENTD_BIN`; missing builds
  SKIP with the reason; no fixed sleeps.
  Command: `HOROS_E2E_REMOTE=user@host HOROS_E2E_KEY=key HOROS_E2E_AGENTD_BIN=bin python3 -m e2e.run --suite health_connected`.

- **proof** (`checks_proof.py`): the R2-01 M7 release proof on the real remote, one box and one record through the
  whole operator surface. Snapshot before (home names+modes, `~/.horos`, both systemd dirs, unit lists, socket
  dir, `~/.bash_history` size+sha256); user-unit install (`--unit user`) with heartbeat up plus `hw_exec`,
  `hw_script` and a ~20 s `hw_proc_start` job; upgrade to `HOROS_E2E_AGENTD_UPGRADE_BIN` WHILE that job runs —
  the unconfirmed upgrade is refused with the confirm text warning that running jobs and PTY sessions end, the
  upgrade flips the version to `<ver>+e2eup`, the old job handle ends, a new job works and health returns to up;
  uninstall (user unit file gone); system-unit install (`--unit system`, needs passwordless sudo) with heartbeat
  and one `hw_exec`, then uninstall (unit file gone); decommission (auto install, `retire` refused without
  `--yes`, `retire --yes` retires); snapshot after == before; `systemctl [--user] is-active` not active and no
  `horos-agentd` process. Missing upgrade bin, linger or passwordless sudo SKIP only the step that needs them;
  no fixed sleeps. Needs `HOROS_E2E_REMOTE`, `HOROS_E2E_KEY` and both daemon builds.
  Command: `HOROS_E2E_REMOTE=user@host HOROS_E2E_KEY=key HOROS_E2E_AGENTD_BIN=bin
  HOROS_E2E_AGENTD_UPGRADE_BIN=upbin python3 -m e2e.run --suite proof`.

- **creds_ui** (`checks_creds_ui.py`): R2-03 C4's Credentials panel and overview in the container's Chromium,
  local only — no remote, no real vault. Adds two machines and credentials with `hermes hw cred add` (an overdue
  ssh-key on a dev machine, its record's `last_rotated` backdated through the inventory because the CLI cannot;
  a password on a frozen machine), then checks: the vault banner shows `not_configured`, the overview's summary
  chips are separate elements on a flex chip row, the frozen machine's Rotate is disabled, and no secret-shaped
  text (PEM header, `ssh-` key body, `AKIA...`, `://user:pw@`) appears on the page. Screenshots the panel and
  the overview at 1280 px and 390 px (real mobile viewport) in both themes through the page's real theme
  switch (or the app's own theme store on a build whose shell does not render the picker), into
  `e2e-out/<ts>/`; retires both machines at the end. Needs no env beyond Docker.
  Command: `python3 -m e2e.run --suite creds_ui`.
- **credentials** (`checks_credentials.py`, helpers `cred_safety.py`, `cred_vaultwarden.py`): R2-03's rotation flow against
  the real remote, with no real credential. It starts a disposable Vaultwarden on a private docker network (unique names,
  free port) with the real `bw` CLI, registers the remote's login key as a credential (throwaway key K1, marker
  `horos:horos-e2e-<run id>`), then proves: the page route's plan/apply two-phase confirm (a missing or wrong nonce
  refuses; so do a confirm and a plan made before the alias' `HostName` changed), a full rotation K1 -> K2 (new key accepted, old rejected, record updated), the audit trail (one
  `cred_apply_start`, nine `cred_step`, the `cred_verify` lines, one `cred_end rotated`, no key body anywhere), failure
  injection (vault locked -> 403 `vault_locked` with nothing changed; unwritable delivery path -> rolled back byte for
  byte, old key still logs in), that a failed and a finished rotation leave no key and no masked form in the process and no key in
  a log line, and that agents cannot apply (no credential tool in the registry; a direct `cred.ak_add`
  as the agent caller is refused `policy_denied`). Cleanup runs in `finally`: only this run's marker lines are removed,
  the recovery copy is deleted, and the final check diffs the after-snapshot against the before-snapshot (listing, sha256,
  line count, mode) and FAILs on any difference. Env: `HOROS_E2E_REMOTE` and `HOROS_E2E_KEY` as everywhere;
  `HOROS_E2E_AGENTD_BIN` adds the agent-transport variant of the rotation (SKIP with the reason without it);
  `HOROS_E2E_CA_REMOTE_OK=1` enables the CA check on a disposable host (SKIP by default: the shared remote's sshd is
  not changed; the CA flow is covered in unit tests on the docker sshd fixture).
  Command: `HOROS_E2E_REMOTE=user@host HOROS_E2E_KEY=key python3 -m e2e.run --suite credentials`.

- **teams** (`checks_teams.py`): R2-04 T1 team scoping, local only with no remote. The operator CLI creates two machines
  on separate hardware boards, a team bound to one hardware board plus a profile and kanban board, and notes on the
  team machine. Fresh Python processes load Hermes' plugin and dispatch `hw_list` through `tools/registry.py` to prove
  both profile and kanban identity return only that machine with its notes. As the team member, `hw_stats` and
  `hw_exec` on the other machine are refused with the team refusal text and audited as `team_refused`; `hw_board`
  cannot move the scoped machine to another board. A profile in no team still sees both. Cleanup removes the team and
  retires both machines, recording cleanup failures in the report.
  Command: `python3 -m e2e.run --suite teams`.

- **oob** (`checks_oob.py`): per-agent permissions and BMC / IP-KVM control, local only with no remote. The devices are
  `tests/fake_oob.py` inside the Hermes container (one simulated machine behind an iDRAC-like BMC, a JetKVM and a PiKVM on real HTTPS
  ports), their secret is in a real Vaultwarden. Two profiles share the inventory: the one without grants reads and is refused the
  rest; the granted one finds a kernel panic on the screen, resets, repairs at the rescue prompt, reboots and reads the login prompt,
  and its grant stops at a production machine. Then the page in Chromium (permissions, status, sensors, power confirm, form) at two
  widths and themes, the secret in no file or log, and retiring. Simulated devices do not prove a vendor's firmware: check a real one.
- **parity** (`checks_parity.py`): R2-04 P1 operations through a real signed-in dashboard session and `hermes hw`,
  local-only except for agent policy/log. When no remote is configured, the suite installs and restores disposable
  `e2e-remote` and `e2e-down` aliases in the container's SSH config. The route lists the container's literal SSH Host aliases; route add/edit
  sets and clears `ssh_alias`, and `/entities` confirms the enabled Console button; `hermes hw console` sets and
  clears the same alias. Route and CLI credential add/adopt/edit use fake vault reference names, and each surface
  reads the other's changes. The route binds the default Hermes profile and `hermes hw bind/unbind` changes the
  same `config.yaml`; `/entities` reports `bound_agents`. With `HOROS_E2E_REMOTE`, `HOROS_E2E_KEY` and
  `HOROS_E2E_AGENTD_BIN`, the suite installs the pinned agent, checks policy print/set through CLI against the
  route, checks CLI log output, uninstalls, and compares the remote snapshot. Without those values, the remote
  check skips with the missing prerequisite reason. Cleanup restores the profile config and retires machines.
  Command: `python3 -m e2e.run --suite parity`.

A suite is a module `e2e/checks_<name>.py` with `run(ctx)`; `ctx.container` is the `HermesContainer`, and
`ctx.check(area, name, fn)` records a check (`fn` returns evidence, raises `AssertionError` to fail or
`e2e.report.Skip` to skip).

- **backend** (`checks_backend.py`): the `horos` terminal backend against the real remote, through Hermes' own tool
  registry (built-in tools discovered, plugins loaded, in a fresh process). The pinned agent is installed as the tools
  suite does; `config.yaml` binds the profile (`terminal.backend: horos`, `terminal_machine`; the original file is
  restored). Hermes' `terminal` tool must print the remote's `uname -n` and a quote-hostile string byte-identical;
  `write_file`/`read_file` (with `HERMES_WRITE_SAFE_ROOT` set to the remote temp dir, since the image pins it to a
  host path) must land on and read the remote file; a frozen record must refuse with nothing run (a marker file stays
  absent). Uninstall, retire and a names+modes snapshot before == after close it out. Needs `HOROS_E2E_REMOTE`,
  `HOROS_E2E_KEY`, `HOROS_E2E_AGENTD_BIN`; without them it SKIPs.

## Reports

`e2e-out/<timestamp>/report.json` and `report.md` (area, check, status, evidence, duration). `e2e-out/` is gitignored.
The exit code is 0 only when nothing failed.

## Human QC environment (`qc_up.py`)

A long-lived copy of the credentials suite's setup for manual checks: a real Hermes container `horos-qc-<rid>` with this
checkout's plugin, a disposable Vaultwarden, machine qc-box registered with throwaway key K1 (marker-tagged on the remote)
and `horos-agentd` connected. Nothing is torn down; access details go to `$HOROS_QC_DIR/qc-access.json` (0600).
Command: `HOROS_QC_DIR=<dir> TMPDIR=<dir>/tmp HOROS_E2E_REMOTE=user@host HOROS_E2E_KEY=key
HOROS_E2E_AGENTD_BIN=<build> python3 -m e2e.qc_up` (TMPDIR must outlive the run: it holds the container's plugin mount).
Teardown by hand: `hermes hw agent uninstall` each machine, restore the remote's `~/.ssh` key list file from the
recovery copy named in qc-access.json (`remote_backup`) and delete the copy, then `docker rm -f -v` the QC and vault
containers and `docker network rm` the vault network.

## Teardown and removing the key

The container (and its copy of the key) is removed on exit. After the last run, remove the e2e public key from the
remote's `~/.ssh` key list file (the line carrying the key's comment/fingerprint), and delete the private key file.
