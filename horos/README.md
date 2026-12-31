<p align="center"><img src="../docs/media/banner.jpg" alt="Horos: hardware inventory plugin for Hermes Agent" width="100%"></p>

# Horos for Hermes Agent

Community plugin by biondogs; catalog entry at `tier: community`. This is the full plugin guide;
the short front page is the [repo README](../README.md).

One YAML file lists your machines: `machine, board, access (ssh|tailscale|none),
type (restricted|production|staging|test|dev|prototype), lock (none|frozen), contact
(never|on-request|watched|connected), watched, agent_ssh (blocked|allowed), vault refs, proposed_type`. Tools
`hw_list hw_add hw_retire hw_type hw_board hw_lock hw_watch hw_contact hw_report` and an `hw` CLI
(`list add retire type board lock watch contact ssh notes report import migrate-contact console discover probe`) change that file only;
`agent`, `cred`, `team`, `perm`, `oob` and `bind` are described below.
The plugin id is `horos`; the `hw` command name is unchanged.

**Needs Hermes 1.1.1 or newer.** Install and upgrade: [install/INSTALL.md](install/INSTALL.md).

An install contains the `horos/` directory of the repository. Plugin paths here are relative to that
directory. `agentd/`, `tests/`, `e2e/`, `docs/` and `upstream/` are paths in the
source repository root, not part of the install.

## What Horos touches (read before installing)
- **Network.** Only ssh from the Hermes gateway to machines in your inventory, and only as each machine's `contact`
  allows: `never` (the default) is never contacted; `on-request` only when you click Check now; `watched` on the health
  schedule; `connected` keeps one ssh bridge open to the machine's agent. The Console opens ssh only when you click it
  and confirm. A BMC or IP-KVM you record (`hw oob set`) is contacted over HTTPS, IPMI or its own ssh only for a click, a command or an
  agent's `hw_oob_*` call, never on a schedule. With a vault configured, the `bw` CLI talks to your Bitwarden/Vaultwarden server. `hw report --notify`
  POSTs the report to `notify_target` only when that is set and you pass `--notify`. No telemetry, no other calls.
- **On your machines.** `hw agent install` (and setting contact to connected on the page; you confirm first) copies the
  `horos-agentd` binary you pinned to `~/.horos/agentd/` on the machine and starts it: as a systemd unit where the login
  may set one up (it may turn linger on for that login, and says so), otherwise in the background, started again whenever
  Horos connects and it is not running. Neither sudo nor linger is required, and sudo is used only for the optional
  system-wide service. Uninstall removes all of it, except empty `~/.config/systemd/user` folders it had to create, linger it
  turned on and, on a shared home, the files other machines still need. Credential rotation (you confirm each plan) changes
  the login user's SSH key list and installs issued certificates on the machine, through that agent.
- **On the gateway.** It reads the gateway's ssh config (Host aliases) and the keys ssh uses; it writes its own data
  dir (inventory, health, audit log, plans, certificates), one per Hermes profile unless you share it (see *Profiles*).
  Binding a profile edits that profile's `config.yaml` through `hermes config set`, which gets none of the gateway's secrets. Background work: the health scheduler, one bridge per connected machine, ssh-cert auto-renewal.
- **Secrets.** Horos stores vault reference names only, never values. The vault session (`BW_SESSION`) is its
  `bw_session` secret setting, read through Hermes' secret route.
- **In your chats.** When a command that an agent started on a machine outlasts the call, Horos posts one message to that session
  when it ends: machine, exit code, duration and handle, never output. Only if you set `allow_gateway_injection` (see *Long commands*).
- **Agents.** Hermes agents act on machines only through the `hw_*` tools or a bound terminal, within the machine's level and
  policy. They cannot widen their own access: unfreezing, raising contact, changing type or board and retiring are yours; the ssh guard refuses an agent's own ssh to an inventory machine unless you allow it for that machine
  (`hw ssh <machine> allow`, default blocked). Every refusal is audited, and so is every call that setting lets through.

## What is in it
Release 1 (v1.3.0, shipped):
- Inventory page (webapp `#/horos`, dashboard tab), with inline details/edit rows.
- Per-machine health (up / down / unknown / not monitored), scheduler, Check now, report.
- Operator-initiated Console (ssh in the browser, or a link), audited.

Release 2 (v2.0.0):

| item | status |
|---|---|
| 1. Remote agent (`agentd/` Rust daemon + `agent.py` client) | M1 (daemon), M2 (client, `connected` contact), M3 (install/upgrade/uninstall lifecycle, `hw agent` CLI, agent routes), M4 (eight `hw_*` agent tools, policy editor on the page, GET/PUT agent policy routes), M5 (daemon-owned `proc.*`/`pty.*` jobs and PTY sessions, nine `hw_proc_*`/`hw_pty_*` agent tools), M6 (connected-machine health `up`/`degraded`/`down` with reconnect backoff, stats in the report and `/metrics`, Agent panel with `GET .../agent/stats` and `GET .../agent/log` routes) and M7 (release docs, RA54 hung-mount and RA55 GPU fixture tests) done. |
| 2. Levels incl. `restricted` driving policy defaults | done |
| 3. Credentials management and rotation | done (R2-03 chain on main: spec, C1 model, C2 resolver, C3 plan engine, C4 page, C2b bw backend, C5+C6 rotation, C7 SSH CA, C8 agent-surface). Bitwarden Secrets Manager (`bws`) is out of scope |
| 4. Skill + MCP server with level-aware guardrails | done |
| 5. `/metrics` export + optional Prometheus/Grafana compose | done |
| 6. Multi-terminal Console | done |
| Plugin-SDK pass (tools, CLI, hook, skill and terminal backend declared with `hermes_sdk`, Console panes on SDK timers/dispose) | done |

## Rules built in
- **Contact policy, per machine, default `never`.** `never`: never contacted. `on-request`:
  contacted only by an explicit `hw probe <machine>` or a Check now click. `watched`: also included in the
  scheduled health sweep and `hw discover`. `connected`: the machine runs the Horos agent; operator-only
  (see *Remote agent*). Only the operator raises contact; an agent's tool can lower it.
- **Operator-only changes.** The shared tool handlers, and so Hermes and the MCP server alike, refuse an agent that wants to
  unfreeze a machine, raise its contact, leave `connected`, change its type or board, or retire it. The refusal names the
  `hermes hw` command to ask the operator for and is audited as `operator_only`. Agents may still freeze a machine, lower
  its contact, and add one at contact `never`; a type they give is stored as `proposed_type`.
- **Precedence** (one function, `store.effective_contact`): an explicit `contact` field wins; an
  invalid value means `never`; with no `contact` the effective contact is the level default (`never` at every
  level) whatever a leftover `watched` flag says (the loader never guesses). Writes keep `contact` and the `watched`
  mirror consistent (`watched` is true for `watched` and `connected`); the mirror never grants contact.
- **Migrating old files.** `hw migrate-contact` maps `watched: true` -> `contact: watched` and
  `watched: false`/absent -> `contact: never`, only for records with no explicit `contact`. It is a
  dry run by default and prints the plan; `--write` first copies the file to
  `<inventory>.bak-<timestamp>-<pid>` (mode `0600`), then rewrites atomically, all under the same
  `flock`. Frozen records are skipped and listed (same lock rule as `hw contact`); unlock, then re-run.
- **Levels drive policy defaults** (one table, `store.LEVEL_DEFAULTS`; the `type` is the level). A default
  applies only where the record has no explicit value; an explicit per-record `contact` always wins.

  | level | contact | console | agent_actions |
  |---|---|---|---|
  | `restricted` | never | disabled | none |
  | `production` (and untagged) | never | confirm | observe |
  | `staging` | never | confirm | observe |
  | `test` | never | confirm | propose |
  | `dev` | never | confirm | propose |
  | `prototype` | never | confirm | propose |

  `console: disabled` means no Console or URL buttons and a refused nonce (`console_disabled`); `confirm` is
  the normal nonce-confirmed, audited session. `agent_actions` (`none`; `observe` = read; `propose` = may write)
  is reported on each record, in `hw list` (`console=... agent=... ssh=... policy=...`), `hw report` and the dashboard `/entities`
  JSON. It is a ceiling: at `observe` agents only read, whatever policy is installed on the machine, through the `hw_*`
  tools, the MCP server and a bound terminal. `policy=` is what is installed (its preset, `+edited` when it was changed); it
  can narrow the level, never widen it. To let agents act on a machine, change its type to `test` or `dev`. An unknown
  `type` is treated as `restricted`.

  Entering `restricted` resets contact to `never` (watched off); the operator (`hw` CLI, dashboard click) may raise it again.
- There are no built-in host names, exclusions or seeds. Who may be contacted comes only from
  each record's contact policy.
- Untagged records (no `type`) report `production` and are capped `L0`. Discovery only writes
  `proposed_type`; the operator sets `type` (`hw type` or the page).
- `lock: frozen` refuses type, watch, contact, agent ssh and retire changes (unlock first).
- Vault entries are reference names, never values. The plugin stores no credentials.
- No tool opens a session. The dashboard's health check runs `ssh` to a machine's recorded console alias, but only
  as that machine's `contact` policy allows (default `never` = nothing); see *What the default contacts*.
  `hw discover` / `hw probe` (the CLI) have no transport: `probe.default_runner` raises until a runner is injected.
- The inventory file is written atomically with mode `0600`, under an exclusive `flock` on
  `<inventory_path>.lock`.

## Tools and CLI
Agent tools (declared in `sdk_tools.py`; each reads or edits the inventory file only):

| tool | arguments | does |
|---|---|---|
| `hw_list` | `board`, `type`, `watched`, `contact` (all optional) | list machines |
| `hw_add` | `machine`, `board`, `access`; optional `type`, `contact`, `vault` | add a machine at contact `never`; the type is stored as a proposal |
| `hw_retire` | `machine` | operator-only: answers with the command to ask for |
| `hw_type` | `machine`, `type` | operator-only, as above |
| `hw_board` | `machine`, `board` | operator-only, as above |
| `hw_lock` | `machine`, `lock` (`none`/`frozen`) | freeze; unfreezing is operator-only |
| `hw_watch` | `machine`, `state` (`on`/`off`) | off lowers contact; on is operator-only |
| `hw_contact` | `machine`, `contact` (`never`/`on-request`/`watched`) | lower contact; raising it is operator-only |
| `hw_report` | `format` (`md`/`json`) | render the report, with health |

On a connected machine, seventeen agent tools (`agent_tools.py`, spec 9.2) act through the agent daemon; each takes
`machine` first and refuses without agent access or policy, and refuses to write at a level that only observes:

| tool | arguments | does |
|---|---|---|
| `hw_stats` | `machine`; optional `since` | latest stats sample, or samples since a timestamp (read-only) |
| `hw_exec` | `machine`, `argv`; optional `cwd`, `env`, `stdin`, `timeout_s` | run one command as an argv array, nothing shell-parsed; after 20 s a handle, see *Long commands* |
| `hw_script` | `machine`, `body` (or `body_b64`); optional `interpreter`, `args`, `cwd`, `env`, `stdin`, `timeout_s` | run a script passed as data (default `bash -l`); after 20 s a handle, see *Long commands* |
| `hw_read` | `machine`, `path`; optional `offset`, `length` | read a file (sha256 + bytes or base64) |
| `hw_write` | `machine`, `path`, `content` (or `content_b64`); optional `mode`, `create_dirs`, `atomic`, `if_sha256` | write a file, atomic by default |
| `hw_patch` | `machine`, `path`, `edits`; optional `if_sha256` | exact-match edits to a file (the edit tool) |
| `hw_ls` | `machine`, `path`; optional `depth`, `glob` | list a directory |
| `hw_search` | `machine`, `path`, `regex`; optional `glob`, `max_results` | ripgrep-style search on the node |
| `hw_proc_start` | `machine`, `argv` or `script` (`{body, interpreter}`); optional `cwd`, `env`, `name` | start a background job (proc.spawn); daemon-owned, survives disconnects, output spooled for `hw_proc_read` |
| `hw_proc_poll` | `machine`, `handle` | running state and exit code of a background job (proc.poll) |
| `hw_proc_read` | `machine`, `handle`; optional `stream`, `offset` | spooled job output since a byte offset on stdout/stderr; pass the returned `next_offset` as `offset` for the next chunk (proc.read) |
| `hw_proc_kill` | `machine`, `handle` | kill a background job's whole process group (proc.kill) |
| `hw_pty_open` | `machine`; optional `argv`, `cols`, `rows`, `env`, `name`, `shell_integration` | open a PTY session (pty.open); default is the login shell with shell integration |
| `hw_pty_run` | `machine`, `sid`, `command`; optional `timeout_s` | run one command in a PTY session and wait for it (pty.run); needs shell integration |
| `hw_pty_send` | `machine`, `sid`, `data` | send raw input to a PTY session (pty.write) |
| `hw_pty_screen` | `machine`, `sid` | rendered screen without ANSI, cursor, title and last command (pty.snapshot); read-only |
| `hw_pty_close` | `machine`, `sid` | close a PTY session (pty.close) |

**At the same time.** Calls to one machine run side by side, whichever agents make them, and a machine that does not answer
holds up no other. Two things take turns: `hw_write` and `hw_patch` on one machine, and `hw_pty_run` in one terminal. A file
change that takes longer than 15 s is no longer waited for; `if_sha256` guards an edit that must not meet another. A
command that changes a file (`sed -i` through `hw_exec`) does not wait for `hw_patch`, and nothing caps how many commands run
at once: `limits.max_procs` counts `hw_proc_start` jobs only.

**Long commands.** `hw_exec` and `hw_script` wait 20 s. A command that still runs then goes on in the background and the call
returns `running: true`, its output so far and a `handle` for `hw_proc_poll`, `hw_proc_read` and `hw_proc_kill`. Its time limit
(`timeout_s`, at most the policy's `exec_timeout_s`) still applies. When it ends, Horos posts one message to the session that
started it: machine, exit code, duration and handle, never output. Hermes lets a plugin post to gateway sessions (chats, TUI,
desktop) only when the operator allows it, once per profile, in that profile's `config.yaml`:
```yaml
plugins:
  entries:
    horos:
      allow_gateway_injection: true
```
Without it the handle works all the same and the agent has to poll. No message comes when the agent itself saw the end with
`hw_proc_poll`, when the machine's policy has no `proc` group (the call then waits, as nobody could use the
handle), or after a gateway restart or an update of Horos in a running gateway (the job and its handle remain).
When Hermes reloads its plugins while the command runs, the message comes with the next tool call of any chat in that profile. Machines
need `horos-agentd` 0.3.0; on an older daemon the call waits until the command ends.

CLI (`hw <command>`): `list` (`--board --type --watched yes|no --contact`), `add <machine> <board> <access>`
(`--id --type --vault --contact`), `retire`, `type`, `lock`, `watch <machine> on|off`, `contact`, `report`
(`--format md|json`, `--notify`), `ssh <machine> [allow|block]` (no value prints the current one; no tool), `import <file>`, `migrate-contact` (`--write`), `console <machine>`
(`--kind ssh|url --ssh-alias --url`; no tool), `agent <install|upgrade|uninstall|status|jobs|policy|log> <machine>`
(`--yes`, `--unit auto|user|system|background`, `--force-forget` on uninstall; `--preset observe|operate|full` or `--file PATH`
on policy; `--lines N` on log; CLI and dashboard routes only, no tool), `bindings`, `bind <profile> <machine>`,
`unbind <profile>` (see *Bound agents*), `board <machine> <board>`, `team` and `notes` (see *Teams and machine notes*), `cred` (see
*Credentials* in `install/INSTALL.md`), `discover`, `probe <machine>`. The CLI is the operator
path: it may set `restricted`, raise contact on restricted machines and set `connected` (only once an agent is
installed on the record).

## Optional seed import
`hw import <file.yaml>` loads records from a file you provide (same fields as the inventory).
The whole file is validated first; any invalid record means nothing is written and the exit code
is 1. It is idempotent by `machine`: an existing machine is left unchanged and reported as
skipped. `examples/seed.yaml` is a synthetic example with fake hosts.

## Config (`plugins.entries.horos.settings.<key>`)
Hermes reads plugin config only from `plugins.entries.<id>.settings.<key>` in config.yaml:
```yaml
plugins:
  entries:
    horos:
      settings:
        inventory_path: ""
        discovery: false
        notify_target: ""
        ssh_guard: true
        probe_runner: ""
        health_interval_s: 300
        console.max_sessions_per_user: 2
```
| key | default |
|---|---|
| `inventory_path` | empty = `plugin-data/horos/inventory.yaml` in the home of the profile that is served |
| `shared_with` | `[]` — names of the profiles that use the default profile's Horos data; read from the default profile's `config.yaml` only (see *Profiles*) |
| `discovery` | `false` — `hw discover` does nothing until true |
| `probe_runner` | empty = the shipped `SshRunner` (one `ssh` to the machine's console alias, see below). `none` = no transport (checks answer `unknown`, the scheduler stays off). Operator-set `module:function`: a `(machine, access)` callable (or `wants_record = True` and `(record)`), raising on failure |
| `health_interval_s` | `300`; `0` turns the scheduler off; values below `30` are raised to `30` |
| `notify_target` | empty — nothing is ever sent; when set, `hw report --notify` POSTs the report to this URL |
| `ssh_guard` | `true` — Hermes' `terminal` and `execute_code` calls that would ssh, scp, sftp or rsync to an inventory machine are refused, unless the machine's `agent_ssh` is `allowed` (see *SSH guard* below); `false` turns the whole guard off |
| `system_service` | `false` — an agent install never uses sudo by itself. `true` lets it set up a system-wide service where a login has passwordless sudo and cannot run its own service. For one machine only: `hw agent install <machine> --unit system` |
| `terminal_machine` | empty — with `terminal.backend: horos` in this profile's config, the inventory machine its terminal lives on (see *Terminal backend* below) |
| `console.idle_timeout_s` | `900`; config may only lower it |
| `console.max_session_s` | `14400`; config may only lower it |
| `console.max_sessions_per_user` | `2`; config may only lower it |
| `console.max_sessions_global` | `4`; config may only lower it |

A value of the wrong type falls back to its default. A pre-rename `plugins.entries` key without `horos`
makes the plugin refuse to load; rename the key.

## Profiles
Each Hermes profile has its own Horos data: inventory, teams, health, audit log, plans and certificates, in
`plugin-data/horos` of that profile's home. This also holds when one gateway serves several profiles. To let named profiles use the
default profile's data, list them in the default profile's `config.yaml`:
```
hermes -p default config set plugins.entries.horos.settings.shared_with '["coder", "ops"]'
```
Only that file decides, so a profile cannot add itself, and a list Horos cannot read shares nothing. It counts from the next call. A
profile without an inventory of its own is told where the default profile's is and which setting shares it.

## Inventory page and health (R1)
The Horos page (webapp `#/horos`) shows every record in a table (machine, board, type, access, lock,
contact, watched, health, last check), with a search box, board/type filters and an empty state. **Details**
and edit open inline under their machine row (chevron; one at a time; Escape/Cancel return focus to the chevron).
Details shows all fields, vault entries as reference names only, the Console options and the recent health history.
Add, edit (type, contact), lock/unlock and retire are the operator's own clicks and call the same `Inventory`
methods the `hw_*` tools wrap, so `lock: frozen` refuses type/contact/retire; retire asks for a confirm first.
These routes accept a signed-in browser session only (the Console's cookie rule: no token, no header, no loopback).

Health reuses the contact policy; it adds no way to reach a machine:

| contact | page shows | checked by |
|---|---|---|
| `never` | not monitored | nothing, ever (no button, the route refuses with 403) |
| `on-request` | unknown / up / down | only the **Check now** click |
| `watched` | unknown / up / down | the scheduler, and Check now |

Each result (status, time, latency, last error) plus the last 20 checks is stored in `health.json` beside the
inventory (default: the plugin data dir; mode `0600`, atomic). `hw report` (md and json) includes the same
health. Opening or refreshing the page only reads files. With `probe_runner: none` there is no transport: a
check records `unknown` with the reason, never `down`.

### What the default contacts
With `probe_runner` empty (the default) and `health_interval_s` 300 (the default), the dashboard process starts a
scheduler thread on first use: open the page once after each gateway restart, or nothing is checked or renewed. Nothing is contacted unless a record qualifies:
- **Who:** only records whose `contact` is `watched` (scheduler, every `health_interval_s`, and Check now) or
  `on-request` (Check now click only). `never` (the default for every record) is never contacted.
- **How:** exactly one `ssh -F <config> -o BatchMode=yes -o ConnectTimeout=5 -o ConnectionAttempts=1 -- <alias> true`
  per check, with the record's `console.ssh_alias`. A record without an alias, or whose alias is not a literal
  `Host` in the checked config, runs nothing and reads `unknown`. ssh exit 0 = `up`; any other exit or the
  deadline = `down`. The remote command is `true`: nothing is read from or changed on the machine. A local `ssh -G <alias>` runs
  first; it reads the config and logs in nowhere.
- **Which ssh config:** one file, `<home>/.ssh/config` where home is `$HOME` of the Hermes process (passwd home if
  `$HOME` is unset). It is both the file the alias is checked in and the file ssh reads (`-F`). ssh itself
  resolves a *relative* `Include` against the passwd home's `~/.ssh`; the check looks there too. Keys and
  `known_hosts` come from that config as ssh resolves them.
- **Not contacted by default:** the Console (operator click + confirm only), `notify_target` (empty), any URL.

## Monitoring (optional)
`GET /api/plugins/horos/metrics` exports the stored health data in Prometheus text format 0.0.4
(same gating as the other dashboard read routes). It reads `health.json` only: it never triggers a
check and never contacts a machine. Per machine (labels `machine`, `id`, `level`): `horos_machine_up`
(1 up / 0 down or degraded; **no sample** when unknown or not-monitored, so alert on the absent series),
`horos_machine_latency_seconds`, `horos_machine_last_check_timestamp_seconds`,
`horos_machine_contact_info{machine,contact} 1`, plus `horos_inventory_machines`.

For a self-hosted Prometheus + Grafana: `docker compose -f deploy/monitoring/docker-compose.yml up -d`
(pinned image tags; ports bound to `127.0.0.1` only: Prometheus 9090, Grafana 3000). Edit
`deploy/monitoring/prometheus.yml` first: the target is a placeholder gateway host, and the gated route needs the
session cookie (or a bearer where the gateway allows it). Change the Grafana admin password
(`GF_SECURITY_ADMIN_PASSWORD` in the compose file) before use.

## Console button (operator-initiated only)
A dashboard page (`dashboard/`, mounted at `/api/plugins/horos/`) lists the inventory. A machine
shows a Console button only when all of these hold: its `console.kinds` lists the kind, the matching
field is valid, `contact` is not `never`, `lock` is not `frozen`, its level's `console` is not `disabled`, and
(ssh) the dashboard runs in gated sign-in mode. Per-record fields: `id` (`^[a-z0-9][a-z0-9-]{0,62}$`, defaults to
`machine`), `console.kinds` (`ssh`, `url`), `console.ssh_alias`, `console.url` (plain `https`, no userinfo).
Set them in the file, in a seed, with `hw console <machine> --kind ssh --ssh-alias <alias> --kind url --url <https-url>`
(no tool), or from the page: `POST /machines` and `PATCH /machines/<id>` take `ssh_alias` (R2-04 P1). A
non-empty alias puts `ssh` in the console kinds; `""` drops ssh and keeps the url. The routes refuse (409) an alias
that isn't a literal `Host`, and `GET /ssh-hosts` returns `{"hosts": [...]}`, the literal aliases the page offers.
- **ssh**: click -> confirm dialog naming entity id and alias -> `POST .../console/<id>/nonce` with
  `{"confirm": true}` -> WebSocket `.../console/ws`, first frame `{"nonce": ...}`. The server spawns exactly
  `["ssh","-F",<config>,"-o","ControlPath=none","--",<alias>]` on a PTY (env allow-list, `PATH=/usr/bin:/bin`); the alias must
  be a literal `Host` token in the server user's `~/.ssh/config` (that is `<config>`) or an `Include` of it. The client never
  sends an alias, argv, command, env or path. The nonce is good for the ssh destination it was made for: when the alias or
  what `ssh -G` resolves for it has changed since the confirm, the server refuses with `destination_changed`.
- **url**: a plain `<a target=_blank rel="noopener noreferrer">`; the server never fetches it.
- **Multi-terminal (R2 item 6).** Several sessions can be open at once (`console.max_sessions_per_user` default 2,
  `console.max_sessions_global` default 4). Every session is its own confirm, nonce, WebSocket and audit pair; each
  nonce response returns a session id. The webapp page shows a Consoles area: one pane per session, as tabs or in a
  grid (**Split view**), each with its own Close. Past a limit the nonce route answers 429 `too_many_sessions`; the
  page shows the refusal and disables the Console button with the reason.
- **Limits** (`console.DEFAULT_LIMITS`): idle 900 s, max session 14400 s (4 h), 2 sessions per user, 4 total.
  Config may only lower them (keys `console.idle_timeout_s`, `console.max_session_s`,
  `console.max_sessions_per_user`, `console.max_sessions_global`; an invalid value falls back to the default).
- **Cookie-only rule** (the middleware does not record which auth leg set `request.state.session`):
  the nonce route refuses with 403 `console_requires_cookie_session` unless `app.state.auth_required` is
  true, a session cookie is present, and there is no `Authorization`, `X-Hermes-Session-Token` or gateway
  header, no `?token=`/`?ticket=` query, and no token or native principal on the request.
- **Audit**: `<plugin data dir>/console-audit.jsonl` (0600, append only): `start` (fsynced before spawn; no
  record -> no spawn), `end`, `refused`, with who/entity/alias/session id. No keystrokes, output, nonces or cookies.
- No agent tool opens a session; the dashboard module registers no tool.
- `watched` is allowed only as a derived write mirror of the scheduled contacts; it never grants contact. A
  legacy `watched`-only, invalid or absent contact is `never`.
- Console rules and limits are covered by `tests/test_console.py`. Not verified here: a load inside a real Hermes
  dashboard (stock host not touched). The browser client opens the socket with the host SDK's `buildWsUrl` when
  present; on the Webapp surface the plugin ticket travels as the `hermes-plugin-ticket.<t>` subprotocol.

## Stock webapp page (desktop-plugin half, PC-013)
`desktop/plugin.js` is the plugin's desktop half (unified package, documented *Desktop Plugin SDK*). The stock
Hermes **webapp** serves it through `/api/desktop-plugins/*` (`SurfacePolicy.desktop_plugins`; the dashboard
surface does not: it never mounts it). It adds a **Horos** route and sidebar entry that talk to the same
`/api/plugins/horos/` backend as the dashboard page, with the same rules: the page uses same-origin cookie
`fetch` only (not `ctx.rest`, whose bridge adds a session header the nonce route refuses); render and Cancel
make no contact; only Confirm mints a plugin ticket, asks for a nonce and dials, sending `{"confirm": true}`.
Reconnect timers use `ctx.setTimeout`, and every pane socket is closed in `ctx.onDispose` and on pane close.
- **Unsupported surface:** on load the page probes `POST /api/webapp/socket-ticket?socket=plugin` (no plugin
  id, so it can never mint). 404 / pre-plugin-socket gateway / signed out / network error disable every ssh
  Console button with the reason beside it and a banner (`data-testid="horos-unsupported"`). A missing backend
  shows `horos-error` and no button.
- **Opt-in:** a unified-package desktop half loads disabled (stock default); enable it deliberately in
  Hermes Market -> Installed (the Horos switch) before the sidebar entry and `/horos` route appear. The decision is
  stored per browser origin (localStorage), by Hermes design; see `PC-013-stock-surface-findings.md` and
  `upstream/plugins-tab-chain-desktop-half.patch` (the stock fix, not ours to ship). Steps: `install/INSTALL.md`.
- Tests: `tests/test_desktop.py` (+ `tests/harness/desktop_probe.js`). Real-webapp proof is a separate step.

## Agents: skill and MCP server (R2)
`skills/horos/SKILL.md` teaches an agent when to use the inventory, the contact policy (default never;
only the operator raises it), when an agent may ssh itself (`agent_ssh`), the level table, and the rules that on a `connected` machine it uses the `hw_*` agent
tools for every command, file, process and terminal (its own ssh only as a backup where `agent_ssh` allows it), that
it builds no ssh string to a Horos machine itself unless `agent_ssh` is `allowed` there, that Horos owns machine access (the agent uses no keys of
its own and asks for no password, key or passphrase), that it calls `hw_stats` before heavy work, and that a refused
`hw_*` call is final (no terminal or ssh fallback). The plugin declares it with `plugin.skill`, so an enabled
Horos serves it read-only as
`skill_view("horos:horos")`; nothing is copied into `$HERMES_HOME/skills/`.

### SSH guard (R2-04 G1)
The skill only *tells* the model not to ssh. The guard enforces it: the plugin handles Hermes' `tool.before_call` event (`pre_tool_call`)
in `ssh_guard.py` and refuses a `terminal` command or an `execute_code` body which would open ssh to an inventory
machine. The command is parsed as shell: `ssh`, `slogin`, `mosh`, `autossh`, `ssh-copy-id`, `sftp`, `scp`, `rsync` and
`sshfs`, behind `sudo`, `env`, `timeout`, `xargs` or `sshpass`, inside `sh -c`/`bash -lc`/`eval` and `$( )`, plus
`user@host:` and `ssh://` remotes (git), jump hosts (`-J`, `ProxyJump`, `ProxyCommand`, also in `scp` options and rsync's
`-e`), each line of a multi-line command, and the bodies of `if`, `for` and `while`. So a script or heredoc whose line
starts with `ssh <machine>` is refused as well. The command an ssh call runs on the far side is parsed the same way, so
`ssh box-a 'ssh box-b id'` reaches both. A machine is matched by its name, its console ssh alias, the `HostName` either
resolves to in the gateway's ssh config (`ssh -G`), any other literal `Host` alias with that `HostName`, and any alias
whose `ProxyJump` or `ProxyCommand` goes through it. The config is resolved once per change of the inventory or the config file, for at
most about 5 seconds; past that a warning is logged and what was resolved is used. Code is checked by word match: an
ssh program or library name together with a machine name. The refusal tells the model to use `hw_exec`/`hw_script` on a
connected machine or to ask the operator otherwise, and is audited as `ssh_guard_refused` in `console-audit.jsonl`
(command sha256 and length only, never the command). It is best effort against a model, not a sandbox: an obfuscated command can slip
past. A guard error fails open (logged), so a broken inventory cannot take the terminal down. Setting: `ssh_guard`.

**The operator's CLI.** `hermes hw` acts as the operator, so the same hook refuses an agent's `terminal` or `execute_code` call that
runs a `hermes hw` command which changes something (audited as `operator_cli_refused`); reading ones such as `hw list` pass. This
does not depend on `ssh_guard`. It is a guardrail too: whoever has a shell under the gateway's own account can also edit the
inventory file itself.

**Agent ssh, per machine.** The helper runs on Linux only, so on a macOS or Windows machine an agent has no way in when
that machine's own agent is down. The record field `agent_ssh` lets agents ssh to that one machine: `allowed`, or
`blocked` (the default; an absent or mistyped value is `blocked`). It is independent of `contact`.
- **Who sets it:** the operator, with `hw ssh <machine> allow` / `block` or **Agent ssh** in the page's Edit form
  (`PATCH /machines/<id>`, `agent_ssh`). No agent tool can; `hw_list` rows, `hw report` and `/entities` show it. Each
  change is audited as `agent_ssh_set` (machine, old, new, who) and takes effect on the next call. If that audit line
  cannot be written, the change is not made.
- **When a call passes:** only if every inventory machine it reaches is allowed. A machine is not while it is `frozen`,
  invalid, `restricted`, or outside the calling agent's team; an unreadable teams file blocks too. A call that reaches an
  allowed and a blocked machine is refused and names the blocked one. A call let through is audited as
  `ssh_guard_allowed`, with the same fields as a refusal.
- **Restricted and frozen:** a `restricted` machine refuses `allowed`, and retyping a machine to `restricted` removes the
  field. A frozen machine refuses the change.

### Terminal backend (R2-04 B1)
A Hermes agent profile can live on one inventory machine. Set in that profile's `config.yaml`:
```yaml
terminal:
  backend: horos
plugins:
  entries:
    horos:
      settings:
        terminal_machine: <machine>
```
The plugin registers a `horos` terminal backend (`plugin.provider`, `terminal_backend.py`).
That profile's `terminal` tool, the file tools (which run through the backend's `execute()`), `execute_code` and
background commands then run on the machine through its `horos-agentd`, over the gateway's pooled bridge, as
`exec.script` with the command as the script body (no ssh string, no quoting). Every command passes the same checks
as `hw_exec`/`hw_script`: the record's agent access (connected, live agent, not frozen), its level (a terminal counts as a
write, so only test, dev and prototype machines take one) and the machine's agent policy; a refused command runs nothing and returns exit code 126 with Horos's reason.
Commands start in the machine's home; Hermes' dangerous-command approval stays on (`skip_container_guards` is false).
Hermes chooses the backend per profile, never per session, so a machine is bound to an agent profile (for example a
dedicated kanban worker), not switched mid-chat. The file tools judge paths lexically against
`HERMES_WRITE_SAFE_ROOT` when it is set (the official Hermes image sets `/opt/data`, a host path): on a bound profile
set it to the machine's directory, or unset it. Under `plugins.isolation: host` Hermes refuses plugin terminal
backends; keep the default in-process isolation.

### Bound agents (R2-04 P1)
Binding a profile writes the two keys above into that profile's `config.yaml` through Hermes' own CLI, run as argv
(no shell): `hermes -p <profile> config set terminal.backend horos`, then `hermes -p <profile> config set
plugins.entries.horos.settings.terminal_machine <machine>`. Even `default` is explicit so a different active profile
is never selected by mistake. The command starts with a short allow-list of environment variables (path, home, locale): no token,
no vault session and no profile of the gateway. A profile that cannot see the machine, because it has its own inventory or its
team has other boards, is refused before anything runs. Unbinding runs `config unset` on both keys and refuses non-Horos backends.
The machine must be in the inventory and the profile one Hermes knows. Each successful change is audited
as `agent_bound` or `agent_unbound` (profile, machine, who). The `HERMES_WRITE_SAFE_ROOT` note above still applies to a
bound profile.
A profile is in one of two modes. **Bound**: its terminal, file tools and `execute_code` run on its machine, and its
`hw_*` machine tools are refused (`hw_stats` excepted), so it never reaches another machine. **Unbound**: it works on the
machines its team's boards allow through the `hw_*` tools. Bind and unbind reach a running gateway at once (the backend
reads the binding on every use).
- CLI: `hw bindings` (JSON, every profile with `backend`, `machine`, `bound`), `hw bind <profile> <machine>`,
  `hw unbind <profile>`.
- Page: Bind profiles on a machine's details is a checklist of every profile Hermes lists (those bound here are ticked
  and fixed), plus a field for other names; several bind in one save.
- Routes: `GET /bindings`, `PUT /machines/<id>/bindings/<profile>`, `DELETE /machines/<id>/bindings/<profile>`
  (refused unless the profile is bound to that machine). `/entities` rows carry `bound_agents`.

`python3 -m horos.mcp_server --inventory <path>` serves the same `hw_*` tools (the plugin's own schemas and
handlers) over stdio MCP (JSON-RPC 2.0, newline-delimited, protocol 2025-06-18; it needs `hermes_sdk`, so run it with
Hermes' own Python; empty
`--inventory` = the plugin data dir default). Run it from the directory that contains the `horos` package.
Wire it into Hermes `config.yaml`:

```yaml
mcp_servers:
  horos:
    command: /path/to/hermes/venv/bin/python3
    args: ["-m", "horos.mcp_server", "--inventory", "/path/to/inventory.yaml"]
    cwd: /path/containing/horos   # parent of the package dir; omit if it is on PYTHONPATH
```

Guardrails, checked before any handler runs: `hw_list` and `hw_report` are reads and always allowed, as are the
agent tools that only observe daemon state (`hw_proc_poll`, `hw_proc_read`, `hw_pty_screen`). Every other tool is a
write, allowed only where the machine's level has `agent_actions: propose` (test, dev, prototype).
At `none` (restricted) and `observe` (production, staging, untagged) the call returns an MCP tool error
(`isError: true`) naming the level and the rule, and the inventory file is not touched. `hw_add` is judged by
the type it is given. The operator-only changes (see *Rules built in*) are refused at every level. The server works on the
inventory file you give it, whatever profile that belongs to. Tests: `tests/test_mcp.py`.

## Teams and machine notes (R2-04 T1)
A team ties Horos hardware boards to Hermes kanban boards and agent profiles, all on the one Hermes hub. Members of a
team reach only the machines on their team's hardware boards. Teams live in `teams.yaml` in the Horos data dir
(`teams.py`), written atomically with mode 0600. Profiles that are to work in one team must share the default profile's data
(`shared_with`, see *Profiles*): a profile with data of its own has its own teams and machines.

**Who is scoped.** The agent paths are: all seventeen agent tools and the `horos` terminal backend (both go through
`agent_tools._entity`, where the team check runs first, before the level and policy checks), and the inventory tool
handlers. `hw_list`, `hw_report`, `hw_cred_list` and `hw_cred_due` show only in-scope machines. `hw_retire`, `hw_type`,
`hw_board`, `hw_lock`, `hw_watch`, `hw_contact` and `hw_cred_plan` refuse an out-of-scope machine, and `hw_add` and
`hw_board` refuse an out-of-scope target board. The operator paths aren't scoped: the `hermes hw` CLI, the inventory
page and the MCP server (`mcp_server.py`, which runs outside Hermes). A caller in no team keeps today's access,
unrestricted by teams. No agent tool can edit a team.

The calling profile is the one that owns the serving Hermes home (`hermes -p <profile>`), by Hermes' own rule for paths.
`HERMES_PROFILE` and `HERMES_PROFILE_NAME` count only in a kanban worker, where Hermes' dispatcher sets them; set by hand
in another process, they neither add nor lift a limit.

**Identity.** The caller is its Hermes profile plus `HERMES_KANBAN_BOARD` from its environment. A caller is in a team
when the team lists its profile or its kanban board (an empty value matches nothing). Its scope is the union of the
hardware boards of every team it's in. Each call re-reads `teams.yaml`, so edits apply at once. A malformed file makes
the scoped tools return an error, so enforcement fails closed.

**Refusals.** A refusal names the machine, its board and the caller's allowed boards, for example
`team scope: 'm' is on board 'b', outside your team's boards (b1, b2)`. An agent-tool refusal is audited as
`team_refused` in `console-audit.jsonl` with the machine, board, profile and kanban board.

**CLI** (operator):
```
hermes hw team list
hermes hw team add <name> --board B [--board ...] [--kanban K ...] [--agent P ...]
hermes hw team set <name> [--board ...] [--kanban ...] [--agent ...]
hermes hw team rm <name>
hermes hw notes <machine> [text]
hermes hw notes <machine> --clear
```
`--board`, `--kanban` and `--agent` (an agent profile name; `--profile` is Hermes' own top-level flag) repeat. On `set`, each flag you give replaces that whole list, and a flag you
leave out keeps it. A team name is lowercase letters, digits and `-` (up to 63 characters, starting with a letter or
digit). List items can't hold whitespace or control characters. A team needs at least one hardware board and at least
one kanban board or profile. `hw team list` prints JSON.

**Machine notes.** Each record has a `notes` field: what the machine is for, what not to touch, who owns it. `hw notes
<machine>` prints it, `hw notes <machine> "text"` sets it, and `--clear` empties it. Notes hold at most 4096 characters,
with no control characters except newline and tab. A frozen machine refuses the change. `hw_list` rows carry the
notes, so agents read them. Notes are model-visible, so keep secrets out of them.

The page has a Teams panel and a Notes field in Edit. The terminal backend includes the first 300 characters
of the machine's notes in `env_description`.

## Agent permissions
Each agent (a Hermes profile) can have its own permissions, for every machine and with exceptions per machine. They only
narrow: a machine's type and policy stay the limit, and allowing a right never goes past them. A machine's exception wins over
the agent's own setting, which wins over the default.

| right | default | what it covers |
|---|---|---|
| `stats`, `fs_read`, `fs_write`, `exec`, `script`, `proc`, `pty`, `sudo` | allowed | the policy groups of the machine's agent, also through a bound terminal |
| `oob_read` | allowed | power state, sensors, hardware log and screen through a BMC or IP-KVM |
| `oob_power` | denied | switching the power and choosing the next boot through them |
| `oob_console` | denied | typing on the machine's keyboard or serial console through them |

```
hermes hw perm list
hermes hw perm set <agent> [--machine M] [--allow RIGHT ...] [--deny RIGHT ...] [--clear RIGHT ...]
hermes hw perm rm <agent> [--machine M]
```
The page has the same under **Agent permissions**. Changes apply on the next call. A refusal names the right and is audited as
`permission_refused`; a change is audited as `permissions_changed`. The gateway enforces them (`permissions.py`, the file is
`permissions.yaml` in the data directory, mode 0600); a file that cannot be read refuses every agent call instead of lifting the
limits. An agent that is denied any right on a machine may not ssh to it either, even where agent ssh is allowed. Retiring a
machine drops its exceptions. No agent tool can change permissions.

## BMC and IP-KVM
A machine's BMC or IP-KVM answers while its own system is down or hung. Record one of each and the operator (CLI, page) and
agents (`hw_oob_*`) can see the power state and the screen, read the hardware log, restart the machine, enter its firmware setup
and work at its console, without the Horos agent on the machine.

| kind | devices | status | sensors, log | power | next boot | screen | keyboard | serial console |
|---|---|---|---|---|---|---|---|---|
| `redfish` | iDRAC, iLO, Supermicro and other Redfish BMCs | yes | yes | yes | yes | iDRAC only | - | through the BMC's ssh, see below |
| `ipmi` | older boards; needs `ipmitool` on the gateway | yes | yes | yes | yes | - | - | yes (serial-over-LAN) |
| `jetkvm` | JetKVM, firmware 0.5.12 or later | yes | - | with its ATX or DC extension | - | yes | yes | with its serial extension |
| `pikvm` | PiKVM | yes | - | with ATX wired | - | yes, also as text | yes | - |

**Set one up.** The password or API token stays in your vault (see *Credentials*): Horos stores the item's name and reads the value
for each use.
```
hermes hw oob set <machine> bmc --kind redfish --url https://bmc.example.test --user horos --ref my-bmc#password
hermes hw oob set <machine> kvm --kind jetkvm --url https://kvm.example.test --ref my-jetkvm#password
hermes hw oob status <machine>
```
- The machine's contact must be `on-request` or higher: `never` covers its BMC and IP-KVM too. A frozen machine refuses.
- **Certificate:** most of these devices sign their own. The first `status` then sends nothing and prints the certificate's sha256.
  Compare it on the device and record it with `--cert-sha256`; from then on only that certificate is accepted.
- **Vault, per profile:** the secret is read by the profile whose agent asks. A profile that shares this inventory (`shared_with`)
  still needs the `vault` settings in its own `config.yaml` and `BW_SESSION` in its own `.env`; without them its `hw_oob_*` calls say
  that the vault is not configured or locked.
- **BMC account:** give Horos its own, with the operator role (sensors, power, virtual console), not administrator.
- **Dell:** use `redfish`, not `ipmi`: an iDRAC can have IPMI over LAN turned off, and `ipmi` then gets no answer. While a server
  starts, its iDRAC may answer HTTP 503 for up to a minute; ask again.
- **JetKVM:** turn on Settings > Access > Agents and API and create a token with the **Control** role. Not Admin: that role gives a
  root shell on the JetKVM. Over `http://` the token crosses the network unencrypted.
- **Serial console of a Redfish BMC:** add an ssh config `Host` on the gateway that logs in to the BMC with a key, then
  `--serial idrac|ilo|supermicro --serial-alias <Host>`. Console redirection must be on in the machine's firmware setup. For a login
  prompt there the system needs a console on that port too, on Linux `console=ttyS0,115200` on the kernel command line (the port
  can differ). Horos types nothing until the BMC says that the console is connected; if it does not, the call fails with what it said.

**Agents.** Reading is open to every agent the machine's level lets read. Power and console input need the `oob_power` and
`oob_console` rights above, and a level whose agent actions are `propose` (test, dev, prototype): a grant does not reach a production
machine. Every power, boot and console input is audited before it is sent, without what was typed. A screenshot is saved in the
agent's Hermes media cache and opened with Hermes' `vision_analyze`. `hw_list` shows agents the kind of controller, not its
address. Console input reaches past the machine's policy: whoever may type at a boot menu can become root.

**Tried on real devices.** One Dell PowerEdge R760xa (iDRAC firmware 7.30, administrator account): status, sensors, log, screenshots
during the boot, next boot, clean shutdown, power on, reset, and the serial console over the iDRAC's ssh. Of `ipmi`, only reading a real
server's sensors and log; its power, next boot and serial-over-LAN ran against a simulated BMC. iLO, Supermicro, JetKVM and PiKVM
follow their makers' documentation and ran against simulated devices only, and the operator role on an iDRAC was not tried: check
`hw oob status` and a screenshot on yours before you rely on it.

**Limits.** A screenshot needs a video signal: an iDRAC refuses it while the machine is off. One system per BMC (no blade chassis). Horos does not mount disk images and does not poll these devices. The serial
console returns plain text, so a full-screen firmware menu is easier through an IP-KVM or iDRAC screenshot.

## Managing Horos from the CLI or the page (R2-04 P1)
Expand a machine on the inventory page to find its actions. Routes are under `/api/plugins/horos/`;
use a signed-in browser session for operator actions. The CLI examples omit the `hermes` prefix.

| task | CLI | page (route) |
|---|---|---|
| inventory | `hw list` | Inventory table (`GET /entities`) |
| add a machine | `hw add <machine> <board> <access>` | Add machine (`POST /machines`) |
| edit type, contact, watch | `hw type`, `hw contact`, `hw watch` | Edit (`PATCH /machines/<id>`) |
| move board | `hw board <machine> <board>` | Edit (`PATCH /machines/<id>`) |
| agent ssh | `hw ssh <machine> [allow\|block]` | Agent ssh in Edit (`PATCH /machines/<id>`) |
| notes | `hw notes <machine> [text]`, `--clear` | Notes in Edit (`PATCH /machines/<id>`) |
| ssh alias | `hw console <machine> --kind ssh --ssh-alias <alias>` (replaces all console settings) | SSH alias in Add and Edit (`ssh_alias`, `GET /ssh-hosts`); keeps the web link |
| lock or unlock | `hw lock <machine> none`/`frozen` | Lock (freeze) / Unlock (`PATCH /machines/<id>`) |
| retire | `hw retire <machine>` | Retire (`POST /machines/<id>/retire`) |
| teams | `hw team list`/`add`/`set`/`rm` | Teams panel (`GET /teams`, `PUT`/`DELETE /teams/<name>`) |
| agent permissions | `hw perm list`/`set`/`rm` | Agent permissions panel (`GET /permissions`, `PUT`/`DELETE /permissions/<agent>`) |
| BMC and IP-KVM setup | `hw oob show`/`set`/`rm` | BMC and IP-KVM in the details (`PUT`/`DELETE /machines/<id>/oob/<slot>`) |
| BMC and IP-KVM use | `hw oob status`/`sensors`/`log`/`screen`/`power`/`boot` | the buttons there (`POST /machines/<id>/oob`) |
| credential overview | `hw cred list`, `hw cred due` | Credentials overview and status filters (`GET /credentials`) |
| credential add | `hw cred add <machine> <id> --kind <kind> --ref <name>` | Add credential (`POST /machines/<id>/credentials`) |
| credential adopt | `hw cred adopt <machine> <name> --kind <kind>` | Adopt vault ref (`POST /machines/<id>/credentials/adopt`) |
| credential edit | `hw cred edit <machine> <id> --purpose <text>` | Edit credential (`PUT /machines/<id>/credentials/<cid>`) |
| credential plan | `hw cred plan <machine> <id>` | Plan (`POST .../credentials/<cid>/plan`) |
| credential rotate | `hw cred rotate <machine> <id>` | Rotate (`POST .../nonce`, then `.../apply`) |
| credential issue | `hw cred issue <machine> <id>` | Issue (`POST .../credentials/<cid>/issue`) |
| credential mark rotated | `hw cred mark-rotated <machine> <id>` | Mark rotated (`POST .../credentials/<cid>/mark-rotated`) |
| credential retire | `hw cred retire <machine> <id>` | Retire (`DELETE /machines/<id>/credentials/<cid>`) |
| agent install, upgrade, uninstall | `hw agent install`/`upgrade`/`uninstall <machine>` | Install, Upgrade, Uninstall (`POST .../agent/<action>`) |
| agent status | `hw agent status <machine>` | Agent panel |
| agent jobs | `hw agent jobs <machine>` | named in the Upgrade confirm (`GET .../agent/jobs`) |
| agent policy | `hw agent policy <machine>`; add `--preset <name>` or `--file <path>` to save | Agent policy (`GET`/`PUT .../agent/policy`) |
| agent log | `hw agent log <machine> [--lines N]` | Log tail (`GET .../agent/log`) |
| health | `hw report` reads saved health; `--notify` is CLI-only | Health indicators; Check now triggers a fresh check (`POST /health/<id>/check`) |
| console | `hw console <machine> --kind url --url <https-url>` configures a link; it does not open a session | Console opens a session (`POST /console/<id>/nonce`, `/console/ws`); web link configuration is CLI-only |
| bound agents | `hw bindings`, `hw bind <profile> <machine>`, `hw unbind <profile>` | Bind a profile; Unbind beside each bound name (`GET /bindings`, `PUT`/`DELETE .../bindings/<profile>`) |
| plugin settings | `hermes config set plugins.entries.horos.settings.<key> ...` | Hermes Desktop Settings -> Plugins |
| interrupted rotation | `hw cred resume <machine> <id>`, `hw cred rollback <machine> <id>` | CLI-only |
| ssh certificates (optional) | `hw cred ca <machine> <id> ...`, `hw cred ca-check <machine>` | CLI-only |
| seed import | `hw import <file>` | CLI-only |
| contact migration | `hw migrate-contact [--write]` | CLI-only |
| discovery | `hw discover` | CLI-only |
| probe | `hw probe <machine>` | CLI-only |

## Remote agent (R2 item 1)
`agentd/` holds `horos-agentd`, a Rust daemon that runs on a managed machine (framing, handshake, stats, exec,
fs, policy, JSONL log, self-test, ssh bridge); build with `cargo build --release` there. Choices are recorded in
`agentd/DECISIONS.md`. `agent.py` and `agent_policy.py` are the gateway-side client: frame codec, handshake with
sha pinning, bridge argv, access checks, connection pool, policy presets per level and a client-side policy
pre-check. Both are stdlib only.

How it runs on the machine (`--unit auto`, the first that really starts): a systemd **user** unit when linger is on or the
login may turn it on, else in the **background** without systemd. A **system** unit, which needs passwordless sudo, is
optional: the setting `system_service`, or `--unit system` for one machine. An upgrade keeps the way a machine runs now. In
background mode:
- after a reboot or a crash the daemon starts at the next Horos connection, not at boot;
- there are no stats for the time it was not running;
- on a machine with `KillUserProcesses=yes` in `logind.conf` it is stopped at logout, along with any background jobs it
  runs, and starts again at the next connection.

Status: M1 (daemon core), M2 (client, `connected` contact, record `agent` block, tests RA13-RA22), M3
(lifecycle) and M4 (agent tools + policy editor) are done. M3 ships the install/upgrade/uninstall lifecycle in
`agent_lifecycle.py` (pinned artifacts from `<plugin data dir>/agentd/PINNED.json` + binaries, upload over ssh,
`self-test --expect-sha256`, then the daemon's own `install`/`uninstall`), the operator CLI
`hw agent <install|upgrade|uninstall|status|jobs> <machine>` and the dashboard routes
`POST /api/plugins/horos/machines/<id>/agent/install|upgrade|uninstall` (body `{"confirm": true, "destination": <as GET .../agent/status shows it>}`, optional
`unit`, `force_forget`) plus `GET .../agent/status` (signed-in session only), and the page's install and
decommission confirms. M4 ships the eight `hw_*` agent tools of spec 9.2 (`agent_tools.py`, see *Tools and CLI*;
refuse without agent access or policy, structured JSON results, the client policy pre-check surfaces the refusing
rule), the caller profile via `agent.caller_from_kwargs` (spec 13.1: the profile is read from the calling task's
Hermes context, `""` outside Hermes), and the policy editor of spec 9.3 on the page — an *Agent policy* section on
a connected machine's details row with the preset select (observe/operate/full), group toggles, path lists and
limits, Reset to preset and Save — backed by `GET`/`PUT /api/plugins/horos/machines/<id>/agent/policy` (signed-in
session only; PUT body `{policy | preset, confirm: true}`, validated by `agent_policy.validate_policy`, stored on
the record and pushed to a connected daemon). M5 ships the daemon-owned `proc.*` background jobs (spooled output
readable by offset through `proc.read`, retention sweep) and `pty.*` sessions (OSC 133 bash/zsh shims, vt100
snapshots, idle timeout), both surviving bridge drops and gateway restarts, plus the nine `hw_proc_*`/`hw_pty_*`
agent tools of spec 9.2. M6 ships connected-machine health (spec 9.1): `health.py`'s `ConnectedMonitor` keeps one bridge per `connected` machine, subscribes to `stats.subscribe` and stores the daemon's heartbeat samples in `health.json` as the machine's `stats`/`stats_at`; the status is `up` while a heartbeat lands within 3 x the health interval, else `degraded` with the reason, and a dead bridge maps to `down` with ssh's last error; reconnects follow a `Backoff` (5 s doubling to 5 min) and `stats.since` fills the outage gap from the daemon's ring. The stats ride along in `hw report` (md note and json `stats`/`stats_at`) and `/metrics` (`degraded` renders `horos_machine_up 0`). The Agent panel (spec 9.3) on a connected machine's details row shows state, version, unit, run-as, last heartbeat and live stats (disks sorted % full first) with a Log tail button, plus the existing Upgrade and Uninstall confirms; its routes are `GET /api/plugins/horos/machines/<id>/agent/stats` (pure file reads, answers disconnected machines too) and `GET .../agent/log?lines=N` (the daemon log tail via `sys.log_tail`, operator caller only; 1..500, 409 when not connected).

`connected` is operator-only: `hw_contact` and `hw_watch` refuse to enter or leave it, and a record can read
`connected` only once it carries an installed agent block (written by `hw agent install` or the dashboard
install route). Leaving `connected` or retiring such a record needs the agent uninstalled first. Health checks for `watched` and `on-request` machines use the ssh runner; a `connected` machine is checked by
the `ConnectedMonitor` instead (see *Remote agent*).

## Tests
From the repository root (use a short temporary path for the SSH agent socket):
`TMPDIR=$(mktemp -d /tmp/horos.XXXXXX) python3 -m unittest discover -s tests -t .` (add `-v` for names). Console tests run a gated fixture
dashboard in-process with fake PTYs; synthetic hosts and a temp inventory only. Needs PyYAML, fastapi, starlette,
httpx and `hermes_sdk` (the Hermes venv has them; they are Hermes's own, not plugin dependencies; pytest is not installed). One test fails if any file in the repository
contains a site-specific string: keep examples and docs generic.

Live check (C14): `tests/fixtures/sshd/run.sh "<dir>"` builds a disposable sshd container (debian pinned by digest).
In Bash, `source "<dir>/env.sh"` then `python3 -m unittest tests.test_console.C14Live`; tear down with
`docker rm -f "$HOROS_SSHD_NAME"`. The argv is the one in *Console button* (C1).
Browser check: `tests/harness/serve.py` + `tests/harness/browser_session.py` (headless Chromium over CDP).
Daemon tests: `cargo test` in `agentd/`. With `HOROS_E2E_AGENTD_BIN=<x86_64-linux build>`, `tests/test_agent_lifecycle.py` also
runs the real daemon in background mode over ssh, on a fixture login with no systemd, sudo or linger.

End-to-end verification: see e2e/README.md

### Proof gateways (scrubbed env)
Every test/proof gateway starts through `tests/harness/proof_gateway.py` (`start(home, port)`), never with a
hand-written launcher: a proof gateway once inherited `HERMES_KANBAN_DB` and its dispatcher tried writes on real
board cards. The child env is built from an allow-list, not inherited then trimmed.
- **Copied from the parent if set:** `PATH` (default `/usr/bin:/bin`), `LANG`, `LC_ALL`, `LC_CTYPE`, `TZ`, `TERM`.
- **Pinned to the proof's own temp home:** `HOME`, `HERMES_HOME`, `HERMES_KANBAN_HOME`, `TMPDIR` (`<home>/tmp`), and
  `HERMES_KANBAN_DISPATCH_IN_GATEWAY=0`.
- **Everything else is dropped:** all other `HERMES_*`, API keys, `DOCKER_*`, `SSH_*`, `PYTHONPATH`.
- `prepare_home` writes `kanban.dispatch_in_gateway: false` into the proof home's `config.yaml`; launch argv is
  `hermes gateway run --no-supervise`; `assert_isolated` runs before every start.
- Check: `python3 -m unittest tests.test_proof_gateway -v` (repository root); `HOROS_LIVE_GW=1` also starts a real gateway.

## Dependencies
Declared in `pyproject.toml` beside `plugin.yaml`, bounded `>=floor,<next-major`: `pyyaml>=6,<7`,
`ptyprocess>=0.7,<1`, `fastapi>=0.110,<1`, `pydantic>=2,<3` (Python >= 3.11). `hermes_sdk` comes with Hermes (1.1.1 or later). Only what the plugin imports is declared, and
all four admit the pins of Hermes 1.1.1 (`hermes-agent[all]`). starlette and httpx are Hermes's own pins and are not
declared: a plugin bound on them (the old `starlette<1`) makes `hermes plugins enable` fail as unsatisfiable. `agent.py`, `agent_policy.py`,
`metrics.py` and `mcp_server.py` add none. `agentd/` has its own Cargo dependencies.
Validate from the repository root after any manifest or dependency change:
```
hermes plugins manifest ./horos --check
hermes plugins validate ./horos --require-sdk --install-deps
hermes plugins doctor ./horos
```
Read the warnings; a clean run is the gate for catalog submission.

## Install
See [install/INSTALL.md](install/INSTALL.md) (staged install with a backup outside the plugins dir, readback, enable, config,
optional monitoring and MCP wiring, upgrade, rollback). `install/seed-real-targets.yaml` and
`install/ssh-config.example` are fill-in examples for a real-gateway proof.

## License
MIT, see [LICENSE](LICENSE).

## Docs in this repo
`ROADMAP.md`, `RELEASE-2-REQUESTS.md` (operator requests), `PC-013-stock-surface-findings.md`,
`docs/sdk-review/` (plugin-SDK audits), `agentd/DECISIONS.md`.
