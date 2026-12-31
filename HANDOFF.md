# Handoff

State on 2026-12-31, for whoever works on Horos next. How to build, test and reset: [AGENTS.md](AGENTS.md). The release and
real-machine tests: [e2e/release/README.md](e2e/release/README.md). What is built and what is open: [ROADMAP.md](ROADMAP.md).

This repository is public. Real machine names, addresses, logins and test results are not in it; the owner keeps them in private notes.

## Where things stand

| What | State |
|---|---|
| `main` | `c9f1e95`, released as v2.5.1 |
| `agent-permissions-oob` | permissions per agent, BMC and IP-KVM, this handoff. Not merged, not released |
| `fix-console-paste` | paste into the Console, by keyboard and right click (`83e8b1d`). Not merged, not released |
| Hermes catalog | [NousResearch/hermes-agent#177168](https://github.com/NousResearch/hermes-agent/pull/177168) pins `c9f1e95`; open, a maintainer's second review is awaited |

Both branches start at `c9f1e95`. They change four files in common (`e2e/README.md`, `horos/README.md`, `horos/desktop/plugin.js`,
`tests/test_console.py`) and merged without a conflict when tried. The merged result has not been tested.

## What to do next

1. **Settle the open tests** of `agent-permissions-oob`, or accept them as untested: a real AI model using the `hw_oob_*` tools (suite `instruct`
   with `HOROS_E2E_LLM_ENV`), and upgrade, uninstall and key rotation on a real machine (`e2e/release/machine/login_suites.sh`).
2. **Start the scheduler with the gateway.** Health checks and certificate renewal start only when someone opens the page, so a gateway
   restart silently ends monitoring. In 2.5.1 as well. `Runtime.ensure_scheduler` in `horos/dashboard/plugin_api.py` is called by
   `GET /entities` only. Until it is fixed, open the page once after each gateway restart.
3. **Finish the paste fix.** Not tested: Safari, Cmd+V on a physical Mac keyboard, a real machine.
4. **Merge both branches, then test the merged commit** in full, as below. Then version, tag and release.
5. **Move the catalog pin** to the new release and say so in the pull request.
6. **Try what needs a device:** a JetKVM (firmware 0.5.12 or later, a Control token), IPMI over the network, an iDRAC account with the operator role.

## The owner's rules

- Commits, files, releases and pull requests credit no tool: no co-author lines, no "generated with".
- Do not rewrite `main`. Tag every release. A release and any change to the catalog pull request need the owner's word.
- Build and test on the development computer. Nothing waits for GitHub Actions.
- Real machines are equipment to test Horos on. Nothing is developed, built or run in containers there. Which machine may be used for what, and
  whether it may be restarted, is asked each time.
- "Tested" means installed and used for real on the exact commit. Say what was not tested.
- Real machines are called `box-a` and `box-b` here.

## Making a release

1. Clean tree, all tests of `e2e/release` on the exact commit, then the real machines. Any code change starts this again.
2. Version in `horos/plugin.yaml`, `horos/dashboard/manifest.json` and `docs/catalog/horos.yaml`, docs, then fast-forward `main`, tag `vX.Y.Z`, publish the GitHub release.
3. Catalog: `docs/catalog/horos.yaml` is the entry and keeps zeros instead of the pin. In a fork of `hermes-agent`, put the release's commit, version and
   image links in `plugin-catalog/horos.yaml`. Check it in the Hermes image: `scripts/validate_plugin_catalog.py` and
   `scripts/ci/catalog_validate_pinned_entries.py --require-sdk-for-added`. The text of the pull request is `docs/catalog/PR-DESCRIPTION.md`.
4. A maintainer has to approve the pull request's workflow runs, and only a maintainer can merge. Requests left without an update for about two weeks get closed.
5. Install the release from GitHub in a container (`hermes plugins install --ref <commit> biondogs/horos/horos`) and compare it with the tested files.

## Rules in the code that must hold

Each was learned from a real failure.

- **Never write back a copy of a record read earlier.** Merge the fields you own under the inventory's lock, or check and set. Otherwise an edit made meanwhile is lost.
- **Every bridge opens through `agent.Pool.open`.** It reads the record again. Opening one puts the record's policy in force, so an old record would bring back an old policy.
- **One bridge per call**, and the monitor has its own. File changes take turns per machine, because only the helper knows when two paths are one file; a terminal's commands take turns per terminal.
- **Confirmations are bound to the exact ssh destination** the operator saw. A changed ssh config ends them.
- **Permissions only narrow.** They are checked in `agent.Session.call`, after the machine's level and before its policy. An unreadable permissions file refuses every agent call.
- **On a BMC's serial console nothing is typed before the BMC says it is connected.** Before that, text is a command to the BMC.
- **Hermes names the profile.** Use `host.profile()`; an environment variable can disagree with the profile Hermes serves.
- **The terminal backend encodes its command.** A plain port of Hermes' script backend sends the gateway's sudo password to the machine.
- **A safety feature needs a test through the product.** Masking of secrets in logs once ran only because the tests had switched it on.

## Things that cost time

- Run every test file and the `core` suite after a change to `agent.py` or `health.py`. A change that passed every unit test had taken the gateway's `PATH` away from the health check.
- **Two gateways on one helper overwrite each other's policy.** After a test restarts a machine's helper, a gateway that monitors it reconnects
  within seconds and puts its own policy in force: 18 false failures once. A gateway that only used it for a tool call reconnects with its next call, which can take days.
- `hermes profile create --clone` copies the plugin. Each profile runs its own copy, and an upgrade has to replace all of them.
- An uninstall leaves an empty `~/.config/systemd/user` on a login that had none.
- A new login needs linger (`loginctl enable-linger`) for user services; without it the lifecycle suite skips checks.
- `pkill -f X` inside `sh -c` kills itself; write the pattern as `[X]`. A script named `tools.py` can hide Hermes' own `tools` package when it is run from the same directory.
- On Ubuntu, `lxc` and `lxd` are stubs that install software when run. Look at `snap list` instead.
- To look at the page without Hermes: serve `tests/gated_app.py` with `horos/dashboard/plugin_api.py`, stand-ins for `@hermes/plugin-sdk` and `react`, and
  `Cache-Control: no-store`. It shows layout and behavior, not Hermes' colors.

## The helper

`horos-agentd` 0.3.0 is unchanged since v2.3.0. `e2e/build_agentd_linux.sh` rebuilds it byte for byte: x86_64 has the sha256 `ce572575...`, aarch64
`ca2a4618...`. Each gateway pins these in its `PINNED.json`, so a changed helper needs new builds, new pins and an upgrade on every machine.

## Known and left

- No limit on `hw_exec` calls running at once.
- After two lost connections in a row during an upgrade, a healthy helper can be marked failed or, rarely, removed. `hw agent install` repairs it.
- Two certificates issued at once can leave the older one on disk.
- A policy or team form opened before another edit overwrites that edit when saved.
- `grace_days` of a rotation policy is validated and never used.
