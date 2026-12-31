# Release and real-machine tests

What a release needs beyond the unit tests and the suites in [../README.md](../README.md). Settings are environment variables, listed at the
top of `lib.sh`; each script's first lines say how to call it. Results go to `e2e-out/release`, which git ignores: they can name real machines.

Needs Docker, `hermes_sdk` in `/tmp/sdk` (see [AGENTS.md](../../AGENTS.md)) and `python3` with PyYAML.

## On this computer

Run `rig.sh` once, then the rest in any order. One heavy script at a time: `suites.sh` alone runs eight containers at once.

| Script | What it does |
|---|---|
| `rig.sh` | image and key of the throwaway remote machine, the helper, and a second helper build for upgrades |
| `unit.sh` | every unit-test file, each in its own process, six at a time |
| `suites.sh <name> [suite ...]` | all e2e suites, or the named ones, on a frozen copy of the working tree |
| `upgrade.sh <name>` | 2.5.1 with data to the working tree and back. Calls `profiles.sh` (from 2.4.1, profiles kept apart) and `launcher.sh` (a gateway of a named profile, and the official validation) |
| `extra.sh <commit>` | `--force-forget`, three users who only follow the docs, the certificate guide, a Console confirm whose destination changed |
| `machine/rehearse.sh <commit>` | the real-machine scripts on two throwaway machines |

Clean up: `docker rmi horos-rig-box; rm -rf /tmp/horos-rig`.

## On real machines

Ask the owner first, each time. Rehearse first. Only push the helper build the machine's own gateway pins. `rig.sh` builds that one as long as
`agentd/` is unchanged; otherwise put its `PINNED.json` and binaries in a directory and set `HOROS_AGENTD_DIR` to it.

| Script | What it does to the machine |
|---|---|
| `machine/helper.sh <commit>` | restarts its helper once, runs every `hw_*` tool and a bound terminal, puts the policy back and compares |
| `machine/login_suites.sh` | creates a login `horos-test` without admin rights with `login.sh`, runs install, upgrade, uninstall, health and key rotation there, removes it and compares the account files |
| `machine/bmc_hermes.py` | reads its BMC through Hermes with the password in a vault; sets the next boot and puts it back |
| `machine/bmc_serial.py` | types and reads a line on its serial port through an iDRAC's ssh |
| `machine/bmc_power.py <dir>` | **restarts it twice**: clean shutdown and power on, then a forced reset |

Before a restart, record the running services, open ports and mounts, and compare afterwards.
