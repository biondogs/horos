# Horos: install, upgrade, rollback

Plugin id `horos`, version from `plugin.yaml`. Placeholders: `GW` = the gateway host or container, `HH` = its
`HERMES_HOME`, `<src>` = the Git checkout root, `<tag>` = a label of your choice for the backup.
Plugin paths are relative to `horos/` in the checkout or `HH/plugins/horos/` after installation.
Nothing here is required beyond step 1-3; steps 4-6 are optional.

**Needs Hermes 1.1.1 or newer** (`hermes --version`): Horos is built on the Python SDK that comes with it. Coming from an older
Horos? Read *Upgrade* below first: 2.5 changes what agents may do on staging machines and which profile sees which machines.

## Quick start: your first machine
Everything here runs as the user that runs the gateway. `web-01` stands for your machine, `ops` for the login on it.
1. **Install Horos** and restart the gateway: `hermes plugins install horos` (not in your catalog? See step 1 below).
2. **Let the gateway reach the machine.** Add it to `~/.ssh/config` (more in `ssh-config.example`):
   ```
   Host web-01
     HostName <address of the machine>
     User ops
     IdentityFile <absolute path of the key>
   ```
   Then run `ssh web-01 hostname` once and accept the machine's key. It must work without a password.
3. **Build the helper** that runs on the machines, on any computer with Docker, and copy its three files to the gateway:
   ```
   git clone https://github.com/biondogs/horos && cd horos
   e2e/build_agentd_linux.sh --test /tmp/horos-agentd
   mkdir -p <HERMES_HOME>/plugin-data/horos/agentd
   cp /tmp/horos-agentd/PINNED.json /tmp/horos-agentd/horos-agentd-*-musl <HERMES_HOME>/plugin-data/horos/agentd/
   ```
   The sha256 values in `PINNED.json` must be the ones the release names.
4. **Add the machine and connect it.** The type decides what agents may do there: `dev` allows commands and changes,
   `staging` and `production` only reading.
   ```
   hermes hw add web-01 lab ssh --type dev
   hermes hw console web-01 --kind ssh --ssh-alias web-01
   hermes hw agent install web-01
   hermes hw list
   ```
   `hw list` now shows `connected`. Ask an agent in a new chat: "Run hostname on web-01 with Horos."
5. **Turn the page on** (optional): Hermes Market -> Installed -> the Horos switch, then **Horos** in the sidebar.

`hermes hw agent uninstall web-01` takes the helper off the machine again.

## 0. Before you start
Record the gateway's home split (the health check reads `$HOME/.ssh/config` of the gateway process, not the passwd home):
```
docker exec GW sh -c 'echo HOME=$HOME; echo HERMES_HOME=$HERMES_HOME; id -u; getent passwd $(id -u)'
```
(Without a container, run the same commands as the gateway user.)

## 1. Install the plugin files
**With Hermes.** As the gateway user, from the Hermes plugin catalog: `hermes plugins install horos`. Later versions come with
`hermes plugins update horos`. Outside the catalog, or for one exact release, with its full commit (each
[release](https://github.com/biondogs/horos/releases) names it):
```
hermes plugins install --force --ref <commit> --enable biondogs/horos/horos
```
It installs into `HH/plugins/horos`, enables the plugin and asks two things: whether to prepare the Python dependencies (`y`;
`--yes-deps` answers it) and whether to edit the settings now (Enter; nothing has to be set). Go on with the gateway restart in step 2. `--force` is needed because Hermes scans a plugin that is not in its
catalog and blocks it when the scan has cautions; run the command without it to read them first. `--force` also replaces a
copy that is already there.

**Staged, from a checkout.** When you want to compare every byte, or the gateway cannot reach GitHub.
Export only the catalog subdirectory (`subdir: horos`) from git into a fresh staging directory:
```
stage=$(mktemp -d /tmp/horos-install.XXXXXX) &&
git -C "<src>" archive "<ref>" horos/ | tar -x -C "$stage"
```
Check that `"$stage/horos/plugin.yaml"` exists before continuing.

Install it STAGED. A plain `docker cp` onto an existing `HH/plugins/horos` nests the new copy
(`plugins/horos/horos`) and the old code keeps loading. A backup left under `plugins/` is also discovered as a
plugin named `horos`, so the backup goes OUTSIDE `plugins/`:
```
# 1a. move any installed copy out of plugins/ (kept for rollback)
docker exec GW sh -c "mkdir -p HH/plugin-backups && if test -e HH/plugins/horos; then mv HH/plugins/horos HH/plugin-backups/horos.bak-<tag> && echo BACKED-UP; else echo NOTHING-TO-BACK; fi"
# 1b. copy the new plugin (the target no longer exists, so it cannot nest)
docker cp "$stage/horos" GW:HH/plugins/horos
# 1c. byte-identical readback into a new directory
docker cp GW:HH/plugins/horos "$stage/check" && diff -r "$stage/horos" "$stage/check" && echo IDENTICAL
```
Proceed only if `IDENTICAL` printed. Without a container, the same flow is `mv` + `cp -R` + `diff -r` on `HH/plugins/`.

Dependencies come from `pyproject.toml` (`pyyaml, ptyprocess, fastapi, pydantic`, all bounded and compatible with Hermes's own pins). Check them once:
```
hermes plugins validate HH/plugins/horos --require-sdk --install-deps
hermes plugins doctor HH/plugins/horos
```

## 2. Enable
`hermes plugins enable horos`, then one gateway restart. The dashboard half (inventory page, Console, `/metrics`)
and the `hw_*` tools, `hw` CLI and bundled skill load from this.

**Desktop half (opt-in).** On the stock webapp the plugin's `desktop/` half is copied to
`HH/desktop-plugins/horos/` and loads disabled (stock default). Enable it with ONE deliberate switch in
Hermes Market -> Installed (the Horos switch), then reload desktop plugins. Until then the sidebar entry and
`/horos` route do not appear. The decision is stored per browser origin (localStorage), by Hermes design. No
standalone copy of `desktop/plugin.js` is needed or supported.

## 3. Config (optional)
Nothing is required. Defaults: `probe_runner` empty (the shipped ssh runner), `health_interval_s` 300, discovery
off, nothing notified, inventory at `HH/plugin-data/horos/inventory.yaml`, one per Hermes profile. Anything you set goes only under
`plugins.entries.horos.settings` in `HH/config.yaml`; keys are listed in `README.md`.

**Several profiles.** Each profile has its own machines. To let others use the default profile's, name them in its config:
`hermes -p default config set plugins.entries.horos.settings.shared_with '["coder", "ops"]'`. Teams, and binding a profile to a
machine of the default profile, need this. See *Profiles* in `README.md`.

**What each agent may do** (optional): `hermes hw perm set <agent> --deny exec`, or the page's *Agent permissions*. Nothing set means
the defaults: all but power and console input through a BMC or IP-KVM. See *Agent permissions* in `README.md`.

**BMC and IP-KVM** (optional): `hermes hw oob set <machine> bmc|kvm ...` records one, `hermes hw oob status <machine>` tries it. Its
password or token is read from your vault, so set that up first (*Credentials* below). A `redfish` BMC, a JetKVM and a PiKVM need nothing
more on the gateway; `ipmi` needs `ipmitool` there, which the Hermes image does not have. See *BMC and IP-KVM* in `README.md`.

Seed records (optional): fill in `seed-real-targets.yaml`, then `hermes hw import <file>`. It validates the whole
file first and is idempotent by machine. Contact is `never` unless a record says otherwise; set it with
`hermes hw contact <machine> on-request|watched`.

ssh config the health check and the Console read: `$HOME/.ssh/config` of the gateway process. Take the aliases from
`ssh-config.example` here, with absolute paths for `IdentityFile`, `UserKnownHostsFile` and `Include` (ssh resolves
`~` and relative Includes against the passwd home). Each record needs `console.ssh_alias` equal to a literal `Host`
there: `hermes hw console <machine> --kind ssh --ssh-alias <alias>`.

Agents may not ssh to an inventory machine themselves. For one the helper cannot run on (macOS, Windows), allow it with
`hermes hw ssh <machine> allow` (`block` takes it back). It sets the record's `agent_ssh` field (`blocked`, the default, or
`allowed`), whatever its `contact`; see *SSH guard* in `README.md`. An older inventory needs no
edit: every machine starts blocked. The guard also refuses the other `Host` aliases of an inventory machine, aliases
that jump through one, an ssh run on the far side of another, and ssh on a later line or inside `if`/`for`/`while`, so check any alias your agents rely on.

Existing files from before the `contact` field: `hermes hw migrate-contact` (dry run), then `--write`.

## 4. Monitoring (optional)
Self-hosted Prometheus + Grafana, loopback-only:
1. Edit `deploy/monitoring/prometheus.yml`: set the target to your gateway host and give it a credential the gated
   `/api/plugins/horos/metrics` route accepts (session cookie, or a bearer where the gateway allows it).
2. Change `GF_SECURITY_ADMIN_PASSWORD` in `deploy/monitoring/docker-compose.yml`.
3. `docker compose -f deploy/monitoring/docker-compose.yml up -d` (Prometheus `127.0.0.1:9090`, Grafana `127.0.0.1:3000`).
Alert on an absent `horos_machine_up` series (unknown / not monitored) as well as on `0`.

## 5. MCP server for agents (optional)
The bundled skill is already available as `skill_view("horos:horos")` once the plugin is enabled. To give an
MCP client the same `hw_*` tools, add to `HH/config.yaml`:
```yaml
mcp_servers:
  horos:
    command: python3   # must be Hermes' own Python, which has hermes_sdk; in the official image python3 is
    args: ["-m", "horos.mcp_server", "--inventory", "HH/plugin-data/horos/inventory.yaml"]
    cwd: HH/plugins   # the directory that contains the `horos` package
```
Writes are refused unless the machine's level has `agent_actions: propose` (test, dev, prototype). What only the operator may
change (see *Rules built in* in `README.md`) is refused at every level.

## 6. Remote agent (R2-01)
Opt-in: a machine runs `horos-agentd` only when its contact is `connected`, which only the operator sets (the
page's contact drop-down with its install confirm, or the CLI below). The daemon runs as the ssh login user, opens
no TCP port, and agent tool calls reach it as argv arrays and raw bytes, never a shell string.

**Prerequisites, per machine.**
- Linux: v1 supports `x86_64` and `aarch64` (static musl builds); any other `uname -sm` fails before upload.
- ssh from the gateway as the login user, with the record's `console.ssh_alias` a literal `Host` in the ssh config
  the gateway reads (step 3).
- Nothing else: neither sudo nor linger nor systemd is required. Where the login may have its own systemd service, the daemon
  runs always-on in it; otherwise it runs in the background. A system-wide service through sudo is optional (see *How it runs* below).

**Pinned artifacts.** The plugin ships no binary: whoever runs the gateway builds the daemon from its source. In a checkout of the repository
(Docker needed), `e2e/build_agentd_linux.sh --test <outdir>` tests it and writes both Linux builds with their `PINNED.json`;
setting `HOROS_AGENTD_BUILD_TAG=<tag>` appends `+<tag>` to the version. Place the three files in the gateway's plugin data dir:
- `<HH>/plugin-data/horos/agentd/PINNED.json`:
  `{"version": "<version>", "targets": {"x86_64-unknown-linux-musl": {"sha256": "<sha256>", "file": "<binary name>"}}}`
- each release on GitHub (tag `v<plugin version>`) names the daemon version and the sha256 values its own build gave; the same
  source, script and pinned compiler image give the same bytes, so compare them with your `PINNED.json`.
- the binaries beside it, named exactly as in `file`. A file whose bytes do not hash to its pin is refused before
  anything is uploaded; the pin is re-checked in every handshake.

**Install, upgrade, uninstall and status**, per machine, from the gateway host:
```
hermes hw agent install <machine> [--unit auto|user|system|background] [--yes]
hermes hw agent upgrade <machine> [--unit auto|user|system|background] [--yes]
hermes hw agent uninstall <machine> [--force-forget] [--yes]
hermes hw agent status <machine>
hermes hw agent jobs <machine>
```
An upgrade, an uninstall and a retire end the background jobs and terminals on the machine. They name them first, also with
`--yes`; `jobs` lists them without changing anything.
The same three actions are dashboard routes (`POST /api/plugins/horos/machines/<id>/agent/install|upgrade|
uninstall` with `{"confirm": true, "destination": ...}`, optional `unit` and `force_forget`, plus `GET .../agent/status`, which
shows the destination; another one, or none, answers 409 `destination_changed`), and the
Horos page installs the agent when you set a machine's contact to `connected` and uninstalls it when you
leave `connected` or retire the machine (each behind a confirm). The confirm shows the ssh alias with user, host and port. If the
alias leads elsewhere by the time you answer, nothing is installed there. A frozen machine refuses the install.

**Agent policy.** Each level installs with a preset: `observe` (restricted, production, untagged, staging) or `full` (test, dev,
prototype); `operate`, which is `full` without `pty` and `sudo`, is there to choose. The level is a ceiling: on production,
staging and untagged machines agents only read, whatever policy you install. On a connected machine the Horos
page's details row has an **Agent policy** section: the preset select, one toggle per group, read/write/deny path
lists and the limits, plus **Reset to preset** and **Save** (each behind a confirm). Saving stores the policy on
the record and pushes it to the running daemon; a frozen or no-access machine stores without pushing. The same
actions are routes: `GET /api/plugins/horos/machines/<id>/agent/policy` (current policy, the level's default and
whether they differ) and `PUT .../agent/policy` with `{policy | preset, confirm: true}`, signed-in session only.

**How it runs.** `--unit auto` tries these ways in this order and keeps the first that really starts:
1. `user`: a systemd user unit, when linger is on for the ssh user (`loginctl show-user <user> -p Linger` reads
   `Linger=yes`) or the login may turn it on itself. If the install turned it on, it says so.
2. `background`: no unit. The install starts the daemon, and after that each Horos connection starts it if it is not running.

**Optional: a system-wide service.** It starts at boot without linger, as the unit `horos-agentd-<user>.service` with
`User=<user>`, but it needs passwordless sudo for that user and writes to `/etc/systemd/system`. Horos never sets one up by
itself unless you say so:
- for one machine: `hermes hw agent install <machine> --unit system` (or `upgrade`, when it already has an agent);
- for every machine whose login has passwordless sudo and cannot run its own service: turn the setting on with
  `hermes config set plugins.entries.horos.settings.system_service true`. `auto` then tries it before `background`.

To check whether a login has passwordless sudo: `ssh <host> sudo -n true`. To go back:
`hermes hw agent upgrade <machine> --unit user` (or `background`) removes the system unit. Not tried with SELinux enforcing:
there systemd may refuse a program that lies in a home folder, and the install then says that it did not start. A machine that runs as a system
service keeps doing so when it is upgraded, whatever the setting says.

`--unit user|system|background` forces one: it does not fall back, and fails with its own error. An upgrade with `auto`
keeps the way the machine runs now. To change it, name the new one: `hermes hw agent upgrade <machine> --unit background`.

If an upgrade fails, the old daemon stays or is put back in its old way, and the error says so. When it cannot be put back
(ssh was lost, say), the machine's agent state is `failed`: `hermes hw agent install <machine>` repairs it. To go back to an
older daemon later, pin that build again in `PINNED.json` and upgrade. For 0.1.0, name the way the machine runs now
(`--unit user` or `--unit system`), because its `auto` chooses anew. It has no `background`: from there, uninstall first and
then install.

In `background` mode:
- After a reboot or a crash the daemon starts at the next Horos connection, not at boot. Horos keeps a connection to every
  connected machine, so that is normally within its reconnect delay (up to 5 minutes).
- There are no stats for the time it was not running.
- On a machine with `KillUserProcesses=yes` in `logind.conf` it is stopped at logout, along with any background jobs it
  runs. It starts again at the next connection.
- If it does not start, the bridge names `~/.horos/agentd/hosts/<hostname>/log/background.log` and quotes its last line.

After an uninstall the record's contact
drops to `on-request`; `--force-forget` drops the agent block even when the box cannot be reached. That includes a machine whose
entry is gone from the ssh config: nothing is contacted then, and a helper left on it goes on running. `hw retire <machine>
--force-forget` does the same and removes the machine too. A frozen machine must be unlocked first.

**What the operator sees on a connected machine.** The page's health column reads `up` while the daemon's
heartbeat arrives (within 3 x the health interval), `degraded` when heartbeats go stale or the daemon is not
running (handshake fails, bridge cannot reach the socket), and `down` with ssh's last error when ssh itself
fails; recovery follows a reconnect backoff (5 s doubling to 5 min). The details row
carries an **Agent panel**: state, version, run-as, unit, last heartbeat and live stats (disks sorted % full
first, CPU, memory, GPUs when present), a **Log tail** button (50 lines of the daemon log; operator-only — the
route `GET .../agent/log` opens a bridge as the operator caller, and a machine that is not connected answers
409), and the Upgrade / Uninstall confirms. The same stats appear in `hw report` and in `/metrics` (a
degraded machine exports `horos_machine_up 0`).

**Production guidance.**
- The agent is opt-in and never default. On production and restricted machines keep the `observe` preset
  (stats + reads) and `sudo: false`: policy is a guardrail for well-behaved agents, the boundary is the Unix
  login user and its sudoers.
- Give each box a dedicated login user with scoped sudoers. The daemon is persistent remote execution as that
  user for anything holding the gateway's ssh key for the alias.
- `lock: frozen` refuses install, upgrade, uninstall and every agent tool (stats and heartbeat continue).
- The binary is pinned by sha256 in `PINNED.json` and checked in every handshake; a replaced binary disables
  agent tools and the page shows the mismatch.
- Shared homes (HPC): the binary directory is refcounted by per-host state dirs, so uninstalling one node keeps
  the binary while another host still references it; each node keeps its own state under
  `~/.horos/agentd/hosts/<hostname>/` and a node-local socket.
- A hung network mount shows as a `stale` disk; the stats sampler keeps its interval.
- Logs: the daemon writes `~/.horos/agentd/hosts/<hostname>/log/agentd.jsonl` on the node (0600, rotated
  10 MiB x 5; no command bodies, file contents or env values); operator lifecycle clicks and refusals land in
  `<HH>/plugin-data/horos/console-audit.jsonl` on the gateway.
- Decommission: leave `connected` on the page, retire the machine, or `hermes hw agent uninstall <machine> --yes`.
  Then verify nothing is left on the node: the unit file is gone (`~/.config/systemd/user/horos-agentd.service`
  for a user unit, `/etc/systemd/system/horos-agentd-<user>.service` for a system unit), `~/.horos` is gone,
  the socket is gone (`$XDG_RUNTIME_DIR/horos-agentd.sock`, else `/tmp/horos-agentd-<uid>/agentd.sock`; in background mode
  the whole directory `/tmp/horos-agentd-<uid>`) and
  no `horos-agentd` process runs. On a shared home the user unit file and the binaries other hosts run stay, with a
  `horos-agentd.service.d/not-on-<hostname>.conf` that makes systemd skip the unit on this machine; the last host removes
  them. Linger that the install turned on stays on (`loginctl disable-linger <user>` turns it off).

## Credentials (R2-03)
Opt-in per machine: Horos tracks the credentials that open it (ssh keys, ssh certificates, passwords, API tokens) as
metadata plus a Vaultwarden reference. **Horos stores references, never values**: a credential record holds an id,
kind (`ssh-key` | `ssh-cert` | `password` | `token`), purpose, the vault reference **name** (`horos/login-key`,
optionally `#field`), login user, `also_on` machines, a public fingerprint, dates, state and a rotation policy. No
reveal path exists: no route, tool or flag prints, accepts or logs a secret value.

**Vault backend.** The gateway needs the Bitwarden CLI `bw` and an unlocked session: `BW_SESSION`, declared as the
plugin's `bw_session` secret setting (Hermes Desktop Settings -> Plugins -> Horos, or the profile's `.env`) and read
through Hermes' secret route, so each profile gets its own (passed to the `bw` child as an env var, never argv). Settings under `plugins.entries.horos.settings`
(flat `vault.<key>` also read):
```yaml
vault:
  backend: vaultwarden      # or bitwarden
  server: https://vault.example    # required for vaultwarden (your self-hosted URL)
  region: com                # bitwarden only: com (bitwarden.com) or eu (bitwarden.eu); default com
```
Absent or malformed config fails closed: every operation refuses with `vault_not_configured` until a backend is set.
A locked vault is `vault_locked`, an unreachable one (or a missing `bw`) `vault_unreachable`, a server that does not
match the profile `vault_server_mismatch`; each stops before any remote change. The page banner and
`GET /api/plugins/horos/vault/status` show `ready` / `locked` / `unreachable` / `not_configured` / `server_mismatch`.

**Commands** (`hermes hw cred ...`; exit codes 0 ok, 2 usage, 3 refused by a gate, 4 failed and rolled back,
5 failed and not rolled back):
```
hw cred list [machine] [--status S] [--kind K]      due/overdue view: names, dates, status, ref name
hw cred due [--within DAYS]                        only due/overdue/expiring/expired rows
hw cred add <machine> <id> --kind K --ref NAME [--purpose T] [--interval-days N] [--expires D]
        [--login-user U] [--also-on M ...]         register a credential (ref is a name, never a value)
hw cred adopt <machine> <vault-name> --kind K [--id ID]   promote an R1 vault name to a credential
hw cred edit <machine> <id> [--purpose T] [--ref NAME] [--expires D] [--interval-days N] [--warn-days N]
hw cred retire <machine> <id>
hw cred mark-rotated <machine> <id> [--date D]     password/token: record that you rotated it elsewhere
hw cred plan <machine> <id> [--offline]            print the rotation plan
hw cred rotate <machine> <id> [--yes] [--confirm-id MACHINE] [--dry-run]
hw cred resume|rollback <machine> <id> [--yes] [--confirm-id MACHINE]
hw cred ca <machine> <id> [--signer vault|command] [--pubkey FILE] [--principal NAME ...] [--validity 8h]
        [--auto-renew on|off] [--sign-with "ARGV"] [--ca-public-key FILE] [--host-certs on|off]
        [--host-principal NAME ...]                how it is signed; --host-principal names the host in host certificates
hw cred issue <machine> <id> [--yes] [--host]      issue a short-lived ssh certificate (ssh-cert)
hw cred ca-check <machine> [--id ID]               print the operator CA checklist (read-only)
```

**Rotation** is two-phase: plan, then the operator's explicit yes, then apply. A plan is offline by default (a pure
function of the inventory and the gateway's ssh config, always allowed); when the machine has a connected agent the online form adds a read-only
preflight through the agent's key-list read. Apply needs the machine's **agent** (contact `connected`): a machine
without one refuses with `needs_agent` (there is no ssh fallback). Gates, refused with their token: `frozen` on any
touched machine; `contact_never`; `restricted` unless the credential carries `rotation.allow_restricted: true`;
production (and untagged) needs `--yes --confirm-id <machine>` (page: the typed machine id); a stale plan, a bad nonce,
a locked vault or a concurrent apply refuse too. A plan and its confirm hold for the exact ssh destination of every machine they
touch: after a change of the alias or of what ssh resolves for it, make a new plan. Apply stores the new key in the vault, adds it to the
machine, proves it logs in on a fresh connection, then revokes the old one. A failure before the revoke rolls back: the machine's
key list and the old private key at the delivery path are as before, and the old key keeps working. Once the revoke has begun there
is no way back: the state is `failed:revoke` or `failed:finish`, and `resume` finishes the rotation. An interrupted rotation leaves
state `rotating`; `resume` continues it and `rollback` undoes it, both confirm-gated. If the machine's ssh destination changes
during a rotation, Horos stops and does not touch the new host.

**The vault is not rolled back.** The new key replaces the value of the vault item in place, and Horos keeps no older one. After a
rollback the item therefore holds the new key, which no machine accepts; the key in use is the one at the delivery path. The result
says so, and the next rotation replaces the item. There is no grace period in which both keys stay valid: `rotation.grace_days` in
an older record is accepted and has no effect. Horos holds a key, and the forms of it that it masks in logs, only while the
operation runs.

Where the new key goes: the private key **replaces the file at `delivery.path` in place** (atomic, 0600); the previous file
is kept beside it as `<path>.horos-prev`, and overwritten and deleted only after the old key's revoke is verified.

**SSH CA** (short-lived certificates instead of long-lived keys): the CA key lives in the vault (a secure note named
by the credential's ref) or behind an operator signer command; Horos never writes it to disk and never creates it.
`hw cred issue` is additive (nothing is revoked; production's extra gates do not apply). The machine-side trust is the
operator's: `hw cred ca-check <machine>` prints the checklist — the CA public key line for the sshd `TrustedUserCAKeys`
file, an `AuthorizedPrincipalsFile` example and the ssh-config `CertificateFile` line for the gateway identity. Horos
changes nothing on the machine.

**Optional: set up SSH certificates.** Skip this unless you want them; ssh keys work without it. You need root on each machine
once, to make its sshd trust your CA. Keep a root session open on the machine until step 6 has shown its line. Before you start:
the vault is configured and unlocked (see *Vault* above), and the machine's contact is not `never` (`hermes hw contact <machine>
on-request`).

Whoever holds the CA key can log in as any user on every machine that trusts it. Treat it like a root password.

1. Make a CA key, on a trusted computer: `ssh-keygen -t ed25519 -N '' -C horos-ca -f horos_ca`. Store the whole text of
   `horos_ca` in the notes of a secure note in your vault, named for example `horos/ssh-ca`, then delete that file.
2. Register it for a machine (`<user>` is the login the gateway uses there), and say how to sign. `--pubkey` is the public
   half of the key the gateway logs in with:
   ```
   hermes hw cred add <machine> login-cert --kind ssh-cert --ref horos/ssh-ca --login-user <user>
   hermes hw cred ca <machine> login-cert --signer vault --pubkey ~/.ssh/id_ed25519.pub
   hermes hw cred ca-check <machine>
   ```
3. On the machine, as root: put the CA public key line that `ca-check` printed into `/etc/ssh/horos_ca.pub`, and add the file
   `/etc/ssh/sshd_config.d/60-horos-ca.conf` with the one line `TrustedUserCAKeys /etc/ssh/horos_ca.pub`. If
   `sshd -T | grep -i trustedusercakeys` already names another file, add the key line to that file instead: sshd reads only one.
4. Check and reload: `sshd -t && systemctl reload ssh` (the service is `sshd` on Fedora, RHEL and Arch). Then
   `sshd -T | grep -i trustedusercakeys` must name the file. If it says `none`, this sshd does not read `sshd_config.d` (RHEL 8,
   for one): put the line into `/etc/ssh/sshd_config` itself, above any `Match` block, and repeat this step.
5. On the gateway, issue one: `hermes hw cred issue <machine> login-cert`. Add the `CertificateFile` line that `ca-check` printed
   to the machine's `Host` block in the gateway's ssh config, below its `IdentityFile`.
6. Prove that the machine accepts it, on the gateway:
   `ssh -v -o ControlPath=none <host> true 2>&1 | grep 'Server accepts key.*CERT'`. It must print a line. If it prints nothing,
   the login still uses the plain key: the certificate is not accepted, so do not go on.

If the machine's sshd has an `AuthorizedPrincipalsFile` (`sshd -T | grep -i authorizedprincipalsfile` names one), the login name
must also be listed there; otherwise ignore the example that `ca-check` prints for it.

A certificate is good for its login name only, and for 8 hours by default (24 at most). `hermes hw cred ca <machine> login-cert
--auto-renew on` renews it before it expires, while the vault is unlocked, except on production and restricted machines and when
`health_interval_s` is `0` (the scheduler that renews is off then). The
machine's `authorized_keys` is not changed, so the plain key keeps working too. If you want certificates only, remove it there
yourself, but only after step 6 has printed its line, and with a second way in: without a valid certificate you are locked out.

With your own signer instead of the vault: `--signer command --sign-with "<command>" --ca-public-key <file>`. The command is stored
in the inventory as plain text, so it must not contain a password or token. It gets the request as JSON on stdin and prints
the certificate.

To turn it off, in this order, again with a root session open on the machine:
1. Put the plain key back into the machine's `authorized_keys` if you had removed it.
2. Remove the `CertificateFile` line from the gateway's ssh config, and check that `ssh -o ControlPath=none <host> true` works. If it
   does not, the plain key is not back: do not go on. (The line has to go first: ssh offers the certificate as long as it is there.)
3. Run `hermes hw cred retire <machine> login-cert`, and on the machine delete `/etc/ssh/horos_ca.pub` and what step 3 or 4 of the
   setup added, and reload sshd.

**Due and overdue** are computed on read: `expired`, `expiring`, `overdue`, `due`, `ok`, `unscheduled` (retired hidden).
`/metrics` exports `horos_credential_days_remaining{machine,credential,kind}` (names only, negative when past);
`hw report` gains a Credentials section. Every plan, refusal, step, verify, rollback and issue appends an audit line
(`cred_plan`, `cred_denied`, `cred_apply_start`, `cred_step`, `cred_verify`, `cred_rollback`, `cred_end`, `cred_issue`,
`cred_mark`, `cred_ca`) to `console-audit.jsonl`; lines carry names, dates and public fingerprints, never values.

**What agents can and cannot do.** Agents get three read-only tools: `hw_cred_list`, `hw_cred_due` and `hw_cred_plan`
(offline, `bindable: false` — an agent plan can never be applied); the MCP server exposes the same three and refuses
every other `hw_cred_*` name. There is no apply, issue, mark or reveal tool, and the agent daemon refuses `cred.*`
methods for agent callers. Rotation, issue and mark-rotated exist only on the dashboard routes (signed-in session plus
single-use nonce) and the CLI above.

## 7. Check it worked
- `hermes hw list` prints your machines with `console=`, `agent=`, `ssh=` and `policy=` columns.
- The Horos page loads; a `never` machine reads *not monitored* and its Check now answers 403.
- A `watched` or `on-request` machine reads up/down after a check (`HH/plugin-data/horos/health.json` holds the result).
- Process evidence the shipped runner was used: `ps -eo args | grep "[s]sh -F"` while a check runs.

## Upgrade
Repeat step 1, then restart the gateway. From the catalog that is `hermes plugins update horos`. Outside it, the same
`hermes plugins install --force --ref` command with the new commit replaces the copy and leaves it enabled. Staged, 1a moves the running copy to `HH/plugin-backups/` and 1b-1c install and
verify the new one. Inventory, `health.json` and `console-audit.jsonl` live in the plugin data dir
and are untouched. The desktop-half switch persists in the browser; reload desktop plugins after the restart.

**From 2.4.x to 2.5:**
- **Update every profile.** `hermes profile create <name> --clone` gave a profile its own copy of Horos. List the copies:
  `grep -H '^version' HH/plugins/horos/plugin.yaml HH/profiles/*/plugins/horos/plugin.yaml`. Repeat step 1 for each profile that has
  one, with `hermes -p <name> ...`, and then restart the gateway. A copy that stays on 2.4 goes on reading and changing the inventory
  that all profiles used to share.
- **Machines are per profile now.** Nothing is moved or deleted. The default profile keeps the inventory; other profiles start
  empty and are told so. To go on as before, name them:
  `hermes -p default config set plugins.entries.horos.settings.shared_with '["coder", "ops"]'`. Do this for every profile that is in
  a team or bound to a machine.
- If the gateway itself ran as a named profile, the shared inventory is in that profile's `plugin-data/horos/`. Copy that folder to
  `HH/plugin-data/horos/` of the default profile and set `shared_with`, or set `inventory_path` where you need it.
- **Agents only read on staging, production and untagged machines**, also in a bound terminal and also where a wider policy is
  installed. For a machine where agents must act, change its type: `hermes hw type <machine> dev` (or `test`). The installed policy
  stays; `hermes hw agent policy <machine> --preset full` replaces it if it is narrower than you want.
- **Agents can no longer** unfreeze a machine, raise its contact, change its type or board, or retire it. They name the command and
  you run it. An agent that runs a changing `hermes hw` command in its own terminal is refused too.
- The Console reads only the gateway user's `~/.ssh/config`, as the health checks and the helper already did. If it relied on
  something in `/etc/ssh/ssh_config`, add these two lines at the end of that file: `Host *` and, below it,
  `Include /etc/ssh/ssh_config`. Without the `Host *` it would count for the last host only.
- Scripts that call the dashboard's install, upgrade, uninstall or retire routes must send the `destination` that
  `GET .../agent/status` shows (step 6).
- Machines on `horos-agentd` 0.3.0 need no update. Finish or roll back an interrupted key rotation before you upgrade.

**From 2.3.0 or older to 2.4:**
- Update Hermes to 1.1.1 or newer first; Horos 2.4 does not load on an older one.
- Machines on `horos-agentd` 0.3.0 need no update. `hermes hw agent status <machine>` shows the version.
- Restart at a quiet moment: the finish message of a long command that still runs is lost (the command and its handle stay).
- `hw agent` takes its options after the action: `hw agent status box-a --yes`, not `hw agent --yes status box-a`.
- An install no longer turns to sudo by itself. A machine that runs as a system-wide service keeps doing so.
- A `HERMES_PROFILE` set by hand no longer affects team limits, and `hw report --notify` refuses redirects.
- An MCP client must start the server with Hermes' own Python (step 5).
- Issued SSH certificates have a new file name, `<machine>.<credential>.cert`: issue again and update the `CertificateFile` line
  (`hermes hw cred ca-check <machine>` prints it).

## Rollback
Installed with Hermes: run the install command again with the commit of the old release, then restart the gateway.
Staged:
```
hermes plugins disable horos
docker exec GW sh -c "rm -rf HH/plugins/horos && mv HH/plugin-backups/horos.bak-<tag> HH/plugins/horos"
```
then restart the gateway. If 1a printed `NOTHING-TO-BACK` there is no backup: just remove `HH/plugins/horos`.
To drop only the desktop half, switch it off in Hermes Market -> Installed; the dashboard page and inventory are untouched.
If you ran step 4, `docker compose -f deploy/monitoring/docker-compose.yml down` removes it (add `-v` to drop the data volumes).
