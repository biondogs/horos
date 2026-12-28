<p align="center"><img src="docs/media/banner.jpg" alt="Horos: hardware inventory plugin for Hermes Agent" width="100%"></p>

# Horos for Hermes Agent

Community plugin for [Hermes Agent](https://github.com/NousResearch/hermes-agent), by biondogs. Not an
official plugin: no Nous branding, catalog entry at `tier: community`.

Horos is a hardware inventory and a measured, policed way for agents to work on your machines. It
keeps one YAML register of every machine (board, type, lock, contact policy, health, vault
references), watches their health, and gives Hermes agents `hw_*` tools that run commands, files,
processes and terminals on a machine through a small agent daemon — instead of free-hand ssh. A
`pre_tool_call` guard refuses an agent's own ssh/scp/rsync to an inventory machine unless you allow it for that machine. It provides:

1. **Inventory page and Console:** a webapp page (`#/horos`) with the machine table, inline
   details/edit, health, and an operator-confirmed, audited ssh Console (single or multi-terminal).
2. **37 `hw_*` tools and an `hw` CLI:** nine inventory tools, three read-only credential tools,
   seventeen agent tools for `connected` machines and eight for a machine's BMC (iDRAC, iLO, IPMI) and IP-KVM
   (JetKVM, PiKVM), plus the operator `hw` CLI.
3. **Remote agent (`agentd`):** an opt-in Rust daemon per machine (stats, exec, fs, proc, pty),
   built from the source in `agentd/` and pinned by sha256.
4. **Skill, MCP server and guardrails:** a registered `horos:horos` skill, a stdio MCP server with
   level-aware write gates, and the ssh guard. Agents only read on staging and production machines, and what widens their
   access (unfreezing, raising contact, changing type or board, retiring) is yours alone. You can also limit
   [what each agent may do](horos/README.md#agent-permissions), on every machine or on one.

## Install

Needs **Hermes 1.1.1 or newer**. As the user that runs your gateway, from the Hermes plugin catalog:

```bash
hermes plugins install horos
```

If Hermes answers that it is not in the catalog, install it from this repository:

```bash
hermes plugins install --force --enable biondogs/horos/horos
```

Answer `y` when it asks to enable Horos or to prepare the Python dependencies, and Enter when it offers to edit the settings: the
defaults are fine. Then restart the gateway. To get one exact release, add `--ref <commit>`; each
[release](https://github.com/biondogs/horos/releases) names its commit.

Outside the catalog `--force` is needed, because Hermes scans such a plugin and blocks it when the scan has cautions. The scan
flags, for example, that Horos reads the gateway's ssh config; *What it touches* below lists what it does. Leave `--force` out
to read the findings first: nothing is installed then.

Next: [connect your first machine](horos/install/INSTALL.md#quick-start-your-first-machine).

Inventory page · operator Console · 37 `hw_*` tools · `hw` CLI · skill + MCP server · Linux agents

## What it touches

- **Network:** ssh from the gateway to inventory machines only, and only as each machine's
  `contact` allows (`never` is the default). HTTPS (or IPMI) to a machine's BMC or IP-KVM
  only if you record one, and only when you or an agent asks for something. Optional `bw` calls to your Bitwarden/Vaultwarden
  server. `hw report --notify` POSTs to `notify_target` only when set and passed. No telemetry.
- **On your machines:** `hw agent install` copies the pinned `horos-agentd` binary and starts it (you
  confirm), as the login's own systemd service or, where it cannot have one, in the background. It uses sudo only if you
  choose the optional system-wide service. Credential rotation changes the login user's SSH key list.
- **On the gateway:** reads the ssh config and the keys ssh uses; writes its own data dir, one per Hermes profile unless you share it;
  binding a profile edits that profile's `config.yaml` through `hermes config set`.
- **In your chats:** when a command an agent started outlasts its call, one message goes to that chat when it ends: machine, exit
  code, duration and handle, never output. Off until you set `allow_gateway_injection` for Horos.
- **In the background:** scheduled health checks of watched machines, one ssh connection per connected machine, and renewal of
  ssh certificates if you turned that on.
- **Secrets:** vault reference names only, never values; the `bw` session is the `bw_session`
  secret setting, read through Hermes' secret route.

## Documentation

- [Plugin guide](horos/README.md) — tools, CLI, levels, contact policy, Console, agent, teams.
- [Install, upgrade, rollback](horos/install/INSTALL.md) — staged install, monitoring, MCP wiring. Coming from 2.4? Read
  [what changes in 2.5](horos/install/INSTALL.md#upgrade) first.
- [Roadmap](ROADMAP.md) and [roadmap candidates](docs/ROADMAP-CANDIDATES.md).
- [Catalog submission](docs/catalog/PR-DESCRIPTION.md), [e2e harness](e2e/README.md),
  [daemon decisions](agentd/DECISIONS.md).

## Development

How to set the test environment up and reset it: [AGENTS.md](AGENTS.md).

Run from the repository root. The short temporary path leaves room for the SSH agent socket.
The last command runs smoke and parity locally without remote credentials.

```sh
TMPDIR=$(mktemp -d /tmp/horos.XXXXXX) python3 -m unittest discover -s tests -t .
hermes plugins validate ./horos --require-sdk --install-deps
env -u HOROS_E2E_REMOTE -u HOROS_E2E_KEY -u HOROS_E2E_AGENTD_BIN python3 -m e2e.run --suite smoke,parity
```

The daemon is tested and built locally too (Docker needed). This lints and tests it on Linux, then writes both Linux
binaries and their `PINNED.json`:

```sh
e2e/build_agentd_linux.sh --test <outdir>
```

## License

[MIT](LICENSE)
