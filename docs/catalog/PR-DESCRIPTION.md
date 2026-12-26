# plugin-catalog: add horos (community, tools)

Adds `plugin-catalog/horos.yaml`: Horos 2.3.0, pinned to the commit in the entry, `subdir: horos` (39 files, MIT; the
repo root holds tests, the e2e harness and the Rust daemon sources, none installed).

## What it does

A hardware inventory for agents: one YAML register of machines (board, type, lock, contact policy, health, vault
references), an inventory page (Webapp `#/horos` and dashboard tab), an operator-confirmed ssh Console, 29 `hw_*`
tools, an `hw` CLI and a skill. Agents act on machines only through the `hw_*` tools under a per-level policy, or a
bound terminal environment; a `pre_tool_call` guard refuses an agent's own ssh/scp/rsync to an inventory machine unless
the operator allows it for that machine (off by default; no agent tool can change it).

## Disclosure (rule 13)

- **Network:** ssh from the gateway to inventory machines only, and only as each machine's `contact` allows (`never` is
  the default; `on-request` = operator clicks Check now; `watched` = health schedule; `connected` = one ssh bridge to the
  machine's agent). Optional `bw` CLI calls to the operator's Bitwarden/Vaultwarden server. `hw report --notify` POSTs to
  `notify_target` only when that setting is set and the flag is passed. No telemetry, no other outbound calls.
- **Shell / processes:** all subprocesses are fixed argv, never a shell: `ssh`, `scp`, `bw`, `ssh-keygen`, `ssh-agent`, `ssh-add`,
  `hermes config set`. Background: the health scheduler, one bridge per connected machine, ssh-certificate renewal.
- **On remote machines (operator-confirmed):** `hw agent install` copies the pinned `horos-agentd` binary to
  `~/.horos/agentd/` and starts it: under systemd where the login may do that (it may turn linger on for that login, and
  says so), otherwise as a background process that the next connection starts again. Uninstall removes the binary, its
  state and the unit; linger stays on. A confirmed credential-rotation plan changes the login user's SSH key list and
  installs issued certificates there.
- **Reads outside its data dir:** the gateway's ssh config (Host aliases) and the keys ssh uses.
- **Writes outside its data dir:** binding a profile to a machine edits that profile's `config.yaml` through
  `hermes config set` (terminal backend and machine).
- **Messages to a session:** when a command an agent started on a machine outlasts the call, one message (`ctx.inject_message`:
  machine, exit code, duration, handle; never output) goes to the session that started it. Only with the operator's
  `allow_gateway_injection`.
- **Credentials:** stores vault reference names only, never values; no route, tool or flag reveals a secret. The vault
  session is the `bw_session` secret setting (`BW_SESSION`), read with `agent.secret_scope.get_secret`.

## Review notes

- `hermes plugins validate --install-deps` at the pinned sha (stock `nousresearch/hermes-agent:latest`, 1.0.8):
  Validation passed. Dependencies pinned with upper bounds; no committed binaries: the daemon is
  Rust source in the repo. The plugin neither ships nor downloads a binary (rule 17): the operator builds the daemon with
  `e2e/build_agentd_linux.sh` and pins it by sha256; no self-update; the Desktop page stays inside the plugin SDK.
- Security scan cautions (rule 7), all intentional:
  - `agent_policy.py:25` (`ssh_dir_access`, `gpg_dir_access`): a **deny list** — the default policy refuses agent
    reads/writes of `~/.ssh` and `~/.gnupg` on managed machines.
  - `console.py:100` (`ssh_dir_access`): reads the gateway's ssh config to list Host aliases for the Console.
  - `skills/.../SKILL.md:76` (`ssh_dir_access`): the skill tells the agent those paths are refused.
- Private core imports (rule 9), each with no public equivalent we could find; we would gladly
  switch to a public seam:
  - `terminal_backend.py`: `tools.environments.base.FileFetchError` (raised from the provider's `fetch_file`).
  - `dashboard/plugin_api.py`: `hermes_cli.webapp_sign_in.cookie_gateway` (operator routes require the signed-in cookie
    leg; without it only the standalone dashboard's cookie names are read).
- Tests: 883 unit tests run, 11 skipped, none fails. 98 daemon tests pass on Linux. Real-Hermes e2e (smoke, parity),
  run on 2.2.0: 24 pass, 0 fail, 1 skipped.

## Screenshots

The inventory, one machine's live helper with its policy, and the edit form: stock Webapp 1.0.8 with Horos 2.2.0, demo
machines only.

## Listing artwork

`docs/media/banner.jpg` (2400x1200, the 2:1 catalog banner): HERMES PLUGIN / HOROS / biondogs, no Nous branding.
`docs/media/icon.jpg` (1200x1200 square, cropped from the banner's left half: statue, sun disc and title) for the
project icon.
