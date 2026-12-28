# feat(plugin-catalog): add horos plugin

Adds `plugin-catalog/horos.yaml`: Horos 2.5.1, pinned to the commit in the entry, `subdir: horos` (46 files, MIT; the
repo root holds tests, the e2e harness and the Rust daemon sources, none installed).

## What it does

A hardware inventory for agents: one YAML register of machines (board, type, lock, contact policy, health, vault
references), an inventory page (Webapp `#/horos` and dashboard tab), an operator-confirmed ssh Console, 37 `hw_*`
tools, an `hw` CLI and a skill. Agents act on machines only through the `hw_*` tools or a bound terminal, within the
machine's level and policy: on staging, production and untagged machines they only read. Unfreezing, raising contact, changing
type or board and retiring are operator-only, for Hermes and MCP alike; a `pre_tool_call` guard refuses an agent's own ssh/scp/rsync to an inventory machine unless
the operator allows it for that machine (off by default; no agent tool can change it).

## Disclosure (rule 13)

- **Network:** ssh from the gateway to inventory machines only, and only as each machine's `contact` allows (`never` is
  the default; `on-request` = operator clicks Check now; `watched` = health schedule; `connected` = one ssh bridge to the
  machine's agent). HTTPS, IPMI (`ipmitool`) or ssh to a machine's BMC or IP-KVM
  only when the operator recorded one and the operator or a permitted agent asks. Optional `bw` CLI calls to the operator's Bitwarden/Vaultwarden server. `hw report --notify` POSTs to
  `notify_target` only when that setting is set and the flag is passed. No telemetry, no other outbound calls.
- **Shell / processes:** all subprocesses are fixed argv, never a shell: `ssh`, `scp`, `bw`, `ssh-keygen`, `ssh-agent`, `ssh-add`,
  `ipmitool`, `hermes config set`. Background: the health scheduler, one bridge per connected machine, ssh-certificate renewal.
- **On remote machines (operator-confirmed):** `hw agent install` copies the pinned `horos-agentd` binary to
  `~/.horos/agentd/` and starts it: as the login's own systemd service where it may have one (it may turn linger on for that login, and
  says so), otherwise as a background process that the next connection starts again. A system-wide service through sudo is
  optional and off by default. Uninstall removes the binary, its
  state and the unit; linger stays on. A confirmed credential-rotation plan changes the login user's SSH key list and
  installs issued certificates there.
- **Reads outside its data dir:** the gateway's ssh config (Host aliases) and the keys ssh uses.
- **Writes outside its data dir:** binding a profile to a machine edits that profile's `config.yaml` through
  `hermes config set` (terminal backend and machine), run with an allow-listed environment.
- **Profiles:** each served profile has its own data dir; only the default profile's config can share it (`shared_with`).
- **Messages to a session:** when a command an agent started on a machine outlasts the call, one message (through the Hermes SDK's session service:
  machine, exit code, duration, handle; never output) goes to the session that started it. Only with the operator's
  `allow_gateway_injection`.
- **Credentials:** stores vault reference names only, never values; no route, tool or flag reveals a secret. A key is held only
  while its rotation or issue runs. A rotation replaces the vault item in place; a rollback does not restore the vault. The vault
  session is the `bw_session` secret setting (`BW_SESSION`), read through the Hermes SDK's secrets service.

## Review notes

- `hermes plugins validate --require-sdk --install-deps` at the pinned sha (stock `nousresearch/hermes-agent:v1.1.1`):
  Validation passed. Dependencies pinned with upper bounds; no committed binaries: the daemon is
  Rust source in the repo. The plugin neither ships nor downloads a binary (rule 17): the operator builds the daemon with
  `e2e/build_agentd_linux.sh` and pins it by sha256; no self-update; the Desktop page stays inside the plugin SDK.
- Security scan cautions (rule 7), all intentional:
  - `agent_policy.py:33` (`ssh_dir_access`, `gpg_dir_access`): a **deny list** — the default policy refuses agent
    reads/writes of `~/.ssh` and `~/.gnupg` on managed machines.
  - `console.py:100` (`ssh_dir_access`): reads the gateway's ssh config to list Host aliases for the Console.
  - `skills/.../SKILL.md:75` (`ssh_dir_access`): the skill tells the agent those paths are refused.
  - `cli.py:223`, `plugin.yaml:71` (`sudo_usage`): a hint and a setting's label that name the optional system-wide service. The
    plugin itself runs no sudo; the daemon's installer does, only when the operator chose that service.
- Private core imports (rule 9): none. Everything comes from `hermes_sdk` or from modules listed in `plugin_api.json`.
- Tests: unit tests, an upgrade from 2.4.1 with data in it, 15 end-to-end suites on a real Hermes 1.1.1, and the tools, upgrades
  and credential rotation against two real Linux servers. The pull request names the results for the pinned commit.

## Screenshots

The inventory, one machine's live helper with its policy, and the edit form: stock Webapp 1.1.1, demo
machines only.

## Listing artwork

`docs/media/banner.jpg` (2400x1200, the 2:1 catalog banner): HERMES PLUGIN / HOROS / biondogs, no Nous branding.
`docs/media/icon.jpg` (1200x1200 square, cropped from the banner's left half: statue, sun disc and title) for the
project icon.
