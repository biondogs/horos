# Horos roadmap candidates

These are proposals, not commitments. Nothing on this page is built unless it says so. Each item records what it is,
why it fits Horos, the Hermes surface it would use, where the idea came from, and the open questions to answer before
building it. Sizes are rough: **S** is a day or two, **M** is about a week, **L** is a milestone.

The Hermes references point at the Hermes source this release was checked against (Hermes Agent v1.0.8,
`~/.hermes/hermes-agent/`). Re-check them before building, because they are internal paths, not a public API.

The goal that ranks these: **one Hermes install, where each agent may reach a given piece of hardware only if its
profile, kanban board or team allows it, every machine carries notes for the agents that touch it, and Horos is a
full hardware and health monitor.**

## 1. Controlling how Hermes reaches hardware

### 1.1 A Horos terminal backend (L) — profile binding built in R2-04 B1 (`terminal_backend.py`); per-session switching is not possible for a plugin (Hermes honours a per-task backend override only for its own `device` backend, `_BOUND_ENV_TYPES`)
**Built (R2-04 P1).** Bound agents are listed and bindable from the page and the CLI (`hw bindings`, `hw bind`,
`hw unbind`; `GET /bindings`, `PUT`/`DELETE /machines/<id>/bindings/<profile>`).

**What.** Register `horos` as a Hermes terminal backend. An agent whose profile sets `terminal.backend: horos`
then runs its `terminal` tool, and the tools that follow the terminal, on a remote machine. The commands go through that
machine's `horos-agentd`, over the bridge Horos already keeps open. Hermes "lands" on the machine the way it does
with its own `ssh` backend, and no new transport is needed.

**Hermes surface.**
- `ctx.register_terminal_environment_provider(provider)` (`hermes_cli/plugins_context.py`).
- The provider subclasses `TerminalEnvironmentProvider` (`agent/terminal_env_provider.py`).
- Plugin backends `singularity` and `sprites` already work this way.
- Hermes looks up any `terminal.backend` value that is not built in in the plugin registry
  (`terminal_backends/backends.py` `_create_environment`).
- `create_environment()` returns a `BaseEnvironment` duck type: `execute()`, `cleanup()`, and the long-lived process
  methods for background jobs.
- The provider declares `is_remote` (Hermes stops telling the model about the host OS, home and cwd) and
  `is_container` (file tools use the backend's path resolution).
- With `supports_streams` and `exec_prefix()`, Bot Desktop, `computer_use` and the browser follow the terminal into
  the backend too.

**Design sketch.**
- `execute()` maps to `exec.script`. The command goes as the script body, so there is no quoting.
- Background processes map to `proc.spawn`, `proc.poll` and `proc.read`.
- `fetch_file` maps to `fs.read`.
- Everything runs through `agent.Pool`, with the same access and policy checks as the `hw_*` tools, and is audited.
- `exec_prefix()` can return the existing `ssh -F <cfg> <mux> -- <alias>` argv, so streams reuse the ControlMaster
  connection.

**Why.** The agent uses its ordinary tools, so there is nothing new for the model to learn. Everything it runs lands
on the machine Horos chose and passes through Horos's policy, audit and connection.

**Open questions.**
- **Binding an agent to a machine.** The backend is chosen per profile: Hermes reads `TERMINAL_*` through a per-turn
  profile scope (`terminal_backends/terminal_scope.py`). It is not chosen per tool call, and the `terminal` tool has
  no machine argument. One machine per agent profile is the natural fit, for example a profile setting such as
  `terminal.horos_machine` or a plugin setting.
  - Check how a plugin backend receives per-profile config. `_create_environment` passes it `container_config`, and
    the provider's `check_requirements(config)` gets the merged terminal config.
- **An agent that must touch several machines.** It keeps using `hw_*`. The alternative is a backend that switches
  machines on a cwd convention, which needs care to stay unambiguous.
- **Hosted scopes.** `serves_hosted_scopes` puts every tool of a hosted tenant in the backend. That is a later step,
  because it needs the full hosted-operation interface (`terminal_backends/hosted_scope.py`).
- **Isolation.** Under `plugins.isolation: host`, a plugin environment reaches Hermes as an opaque placeholder, so
  `exec_prefix` and `default_cwd` home resolution are unavailable.
- **Approvals.** Keep `skip_container_guards` at False, so Hermes' dangerous-command approval still applies on real
  hardware.

**Source.** Hermes source (above); Hermes docs `apps/docs/content/en/user-guide/features/tools.md` (terminal backends:
local, docker, ssh, modal, daytona, vercel_sandbox, plugin backends).

### 1.2 Refuse raw SSH to inventory machines (`pre_tool_call` guard) (S) — built in R2-04 G1 (`ssh_guard.py`)
**What.** A `pre_tool_call` hook that inspects `terminal` and code-execution calls. It refuses any call that runs
`ssh`, `scp`, `sftp` or `rsync` against an inventory alias, hostname or address, and answers "use `hw_exec` or
`hw_script` on `<machine>`". Today the skill only *instructs* the model; this enforces it.

**Hermes surface.**
- `ctx.register_hook("pre_tool_call", fn)` (`hermes_cli/plugins_context.py`).
- Returning `{"action": "block", "message": ...}` vetoes the call, and the message becomes the tool result. A block
  wins over every other plugin's approve (`hermes_cli/plugins.py` `_get_pre_tool_call_directive_details`).
- The hook receives `tool_name`, `args`, `session_id`, `task_id` and `tool_call_id`.

**Details.**
- Match on the parsed argv where possible, not on substrings.
- Build the alias, hostname and address list from the inventory and the gateway ssh config (`console.ssh_config_aliases`).
- Audit every refusal.
- e2e: a live-model turn that is told to use ssh must be refused and redirected (extend the `instruct` suite).

**Limit.** This is a best effort against a model, not a sandbox: an obfuscated command can still slip past a pattern.
The terminal backend (1.1) is the structural answer.

### 1.3 Access by agent profile, kanban board or team (M) — built in R2-04 T1 as teams (`teams.py`: hardware boards bound to kanban boards and profiles, `hw team` CLI, enforced in the agent tools and terminal backend, `team_refused` audit), with the page's Teams panel; the SSH guard (1.2) refuses ssh to every inventory machine, so it needs no team scope
**What.** Each machine record lists who may use it: Hermes profiles, kanban boards, or a Horos-defined team that
names profiles. Every agent-facing path checks the caller's identity before anything runs: the `hw_*` tools, the
terminal backend (1.1) and the SSH guard (1.2).

**Hermes surface.**
- Tool handlers already receive Hermes' tool context; Horos reads it in `agent.caller_from_kwargs`, the caller
  profile of spec 13.1.
- Kanban workers are pinned to one board (`HERMES_KANBAN_BOARD`; `hermes_cli/kanban_db.py`: "a worker on one board
  never sees another").
- Boards are shared across the profiles of one install.

**Details.**
- A new record field, for example `access: {profiles: [...], boards: [...], teams: [...]}`, empty meaning "no
  agent".
- Refusals are named in the error and audited, like the existing level and policy refusals.
- The page gets an access editor, and `hw_list` shows each agent only the machines it may use.
- Hermes has no team or group concept that we found, so Horos would own the team definition.

**Open questions.** Which identity Hermes guarantees per call (profile vs. session vs. kanban task), and whether a
board pin can be forged from inside a tool call. Read `hermes_cli/kanban_worker_env.py` and the multiplexing gateway's
per-turn scope before designing.

### 1.4 Per-machine notes for agents (S) — built in R2-04 T1 (`notes` record field, `hw notes` CLI, carried in `hw_list` rows), the page's Notes field and the terminal backend's `env_description`; remains: notes in `hw_stats` and the secret-pattern check
**What.** A notes field on each record, covering what the machine is for, what not to touch, how to restart its
services and who owns it. The notes reach the agent whenever it works on that machine.

**Details.**
- The notes appear in the `hw_list` and `hw_stats` results and in the first `hw_*` result of a session for that
  machine.
- With the terminal backend (1.1), the notes go in the backend's `env_description` / prompt hint.
- The page can edit them.
- Keep secrets out of them: notes are model-visible. Add a check that refuses anything that looks like a key or
  password, using Hermes' redaction patterns (see 1.6).

### 1.5 Human approval for risky operations (S)
**What.** On production-level machines, or for chosen policy groups (`fs_write`, `sudo`, `proc`), escalate a `hw_*`
call to Hermes' human-approval gate instead of refusing it outright.

**Hermes surface.** The `pre_tool_call` hook returns `{"action": "approve", "message", "rule_key"}`. Hermes then asks
the user and offers an "always" allowlist at `rule_key` granularity (`hermes_cli/plugins.py`).

**Source.** Teleport access requests: https://goteleport.com/compare/tailscale-alternative/

### 1.6 Redact Horos secrets everywhere (S)
**What.** Register patterns for anything Horos handles that must never reach a model or a log. That covers
Bitwarden session tokens, vault item ids, private key blocks and certificate material.

**Hermes surface.** `ctx.register_redaction_patterns(patterns)` adds patterns and can never weaken the built-in ones
(`hermes_cli/plugins_context.py`).

### 1.7 Per-machine command allow and deny lists (M)
**What.** Extend the agent policy (groups, paths, limits) with command patterns, for example "never delete outside these paths",
"`systemctl` only for these units" or "only `apt` read commands".

**Where.** The policy is enforced twice: client-side in `agent_policy.check_policy` and again in the daemon.

**Source.** ssh-mcp guardrails (per-host allow/deny, command blocking): https://github.com/dylanturn/ssh-mcp,
https://mcpmarket.com/server/ssh-15

### 1.8 Session recording (M)
**What.** Record the web console and `hw_pty_*` sessions as asciicast files. The page then has a player, and the audit
log links to the recording.

**Details.**
- The agent daemon already owns PTY sessions and renders vt100 snapshots, so it can write the asciicast stream on the
  machine.
- The gateway could also tee the console socket.
- Needs retention and size limits, plus the same redaction as 1.6.

**Source.** asciicast v2 format: https://docs.asciinema.org/manual/asciicast/v2/ ; Teleport and Tailscale SSH session
recording: https://goteleport.com/compare/tailscale-alternative/ ,
https://digitalbydefault.ai/vs/tailscale/teleport

### 1.9 Run one command across a board (S)
**What.** A fan-out tool, `hw_exec_many(board | machines, argv)`, that returns a result per machine and the list of
machines it skipped and why: access, level, or down.

## 2. Transport for installs without Tailscale

Horos only needs the gateway to reach each machine's SSH. Today that is plain `ssh` with the operator's config,
which works on Tailscale or any other network. These items widen the choice.

### 2.1 Document and test bastion hosts (`ProxyJump`) (S)
**What.** Prove that a machine reached through a jump host works end to end: health, the agent bridge, the console and
rotation. Then document the setup in `horos/install/INSTALL.md`.

**Details.**
- The ControlMaster socket name is per alias, so two aliases behind one bastion stay separate.
- Credential key checks copy `proxyjump` from `ssh -G`. The e2e suite needs a jump-host fixture.

**Source.** https://www.redhat.com/en/blog/ssh-proxy-bastion-proxyjump

### 2.2 Self-hosted overlay networks (S, docs)
**What.** An install guide for Headscale (a self-hosted Tailscale control server) and NetBird (an open-source WireGuard
overlay). Neither needs code changes, because Horos sees ordinary SSH.

**Source.** https://headscale.net/ , https://github.com/juanfont/headscale , https://netbird.io/ ,
https://github.com/netbirdio/netbird

### 2.3 Outbound-only agents (L)
**What.** The agent daemon dials *out* to the gateway, so a machine needs no inbound port and no SSH access at all.
This serves machines behind NAT or strict firewalls.

**Options.**
- A reverse tunnel over SSH (`ssh -R`).
- A relay that forwards only ciphertext, end-to-end encrypted with Noise.
- A Cloudflare Tunnel connector.

**Open questions.**
- How install and upgrade work without SSH. Today they are SSH steps.
- How the daemon authenticates to the gateway. It could pin the gateway key at install.
- How the existing `agent.Pool` and handshake carry over unchanged.

**Source.**
- Cloudflare Tunnel for SSH: https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/use-cases/ssh/

### 2.4 SSH host certificates from the Horos CA (M)
**What.** Sign each machine's host key with the existing SSH CA (R2-03 C7 already issues user certificates). The
gateway then trusts `@cert-authority` instead of learning host keys on first use (`StrictHostKeyChecking
accept-new`).

**Source.** https://jadaptive.com/guides/ssh-certificate-authority/ , https://goteleport.com/blog/ssh-certificates/ ,
https://www.systemshardening.com/articles/linux/ssh-certificate-authority/

## 3. Hardware and health monitoring

### 3.1 SMART disk health and temperatures (M)
**What.** The agent daemon reads `smartctl --json` (smartmontools 7+) for each disk. It reports overall health, the
attributes that predict failure (reallocated, pending and offline-uncorrectable sectors; NVMe percentage used and media
errors) and temperature. Disk bars in the Agent panel get a health badge, and `health` turns `degraded` on a failing
disk.

**Details.**
- `smartctl` needs root or the disk group, so it runs through the daemon's `sudo` policy group or a narrow sudoers
  rule. Without either, the stats report "SMART unavailable: <reason>", never a silent omission.
- Sample SMART every few hours rather than on every stats tick, because spinning disks wake up.
- CPU, GPU and board temperatures come from `/sys/class/hwmon` with no extra tools.

**Source.** https://manpages.debian.org/unstable/smartmontools/smartctl.8.en.html ,
https://www.smartmontools.org/ticket/766 (JSON output), https://docs.influxdata.com/telegraf/v1/input-plugins/smartctl/ ,
Netdata S.M.A.R.T. monitoring: https://www.netdata.cloud/monitoring-101/smartctl-monitoring/

### 3.2 Alerts and scheduled fleet reports (M)
**What.** Rules such as disk over 90 %, a machine down for N minutes, SMART failing, or a credential overdue, with
alerts delivered to the operator's chat. Plus a scheduled "fleet health" report.

**Hermes surface.** `ctx.register_automation_blueprint(key, title, description, schedule_template, prompt_template,
...)` (`hermes_cli/plugins_content.py`). It adds a schedulable blueprint to the Hermes gallery, so Horos ships the
rules and Hermes does the scheduling and delivery. `/metrics` already exports the data for Prometheus Alertmanager
users.

**Source.** Netdata preconfigured alerts: https://www.netdata.cloud/features/

### 3.3 Hardware and software discovery (M)
**What.** The agent fills the record from the machine: CPU model and cores, RAM, disks with serial numbers, NICs,
GPUs, OS and kernel, board vendor and serial (DMI), and optionally the package list. The operator confirms changes
before they are saved, the way `proposed_type` works.

**Source.** OCS Inventory and GLPI agents: https://ocsinventory-ng.org/?lang=en ,
https://www.glpi-project.org/en/cmdb-software/ , https://www.openmsp.ai/blog/it-inventory-management-open-source ;
osquery/Fleet saved queries: https://www.redhat.com/en/blog/run-fleetdm-queries

### 3.4 Longer history (S)
**What.** The CPU and memory series keep one hour today (`SERIES_MAX`). Add downsampled day and week series, plus disk
growth over time for "this disk is full in N days".

## 4. Inventory model

### 4.1 Asset lifecycle fields (S)
**What.** Location and rack, owner, purchase date, warranty end, vendor, serial, and the cabling or power path. The
warranty end and "retire by" dates show as due, like credential dates.

**Source.** NetBox Asset Lifecycle: https://netboxlabs.com/docs/asset-lifecycle/features/ ; homelab-inventory
(hardware, cabling and power paths): https://github.com/mriverodorta/homelab-inventory ; Snipe-IT (via
https://www.openmsp.ai/blog/it-inventory-management-open-source)

## 5. Known gaps before 2.0.0 final

- **Narrow screens.** At phone width the expanded details span the sideways-scrolling table, so the charts, disk
  labels and policy text are cut off. Pin the details row to the visible width.
- **Unreadable disks.** A disk the agent cannot read (`{error: true}`, for example a container volume) shows "—".
  Label it "unreadable".
- **Audit coverage.** Confirm every `hw_*` call is in an audit log, not only console sessions.
- **Release notes and upgrade.** Write 1.3.0 → 2.0.0 release notes. Check that a 1.3.0 inventory and `health.json`
  load unchanged, and follow `horos/install/INSTALL.md` word for word on a fresh Hermes.
- **Wider live-model coverage.** Run the `instruct` e2e check against more than one model.
