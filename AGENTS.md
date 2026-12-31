# Working on Horos

Where the project stands, the owner's rules and what to do next: [HANDOFF.md](HANDOFF.md). Scripts for a whole release test and for real
machines: [e2e/release/README.md](e2e/release/README.md). What each e2e suite does and which variables it needs: [e2e/README.md](e2e/README.md). This file has the rest: how to set the test
environment up, install into it and reset it. Build and test locally; nothing waits for a hosted runner.

## Unit tests

They need Hermes' `hermes_sdk` package, taken from the image the plugin is tested against:

```
c=$(docker create nousresearch/hermes-agent:v1.1.1) && mkdir -p /tmp/sdk && docker cp $c:/opt/hermes/hermes_sdk /tmp/sdk/ && docker rm $c
T=$(mktemp -d /tmp/horos.XXXXXX); TMPDIR=$T PYTHONPATH=/tmp/sdk python3 -m unittest tests.test_<module>; rm -rf $T
```

- `TMPDIR` must be short: unix socket paths have a limit.
- Run every file in `tests/` before a commit, each in its own process, about six at a time. Files share helpers, so a change can break
  a file that looks unrelated.
- Some health tests print `FAIL:` lines on purpose. The last line (`OK` or `FAILED`) counts.

## A throwaway remote machine

The e2e suites and the agent helper need a Linux machine with systemd and sshd. A container does:

- Debian with `systemd systemd-sysv dbus-user-session libpam-systemd openssh-server sudo procps ripgrep python3 git`, a login user with your
  test key in `authorized_keys`, a file with that user's name in `/var/lib/systemd/linger`, and `CMD ["/sbin/init"]`.
- Mask `systemd-binfmt.service` and `proc-sys-fs-binfmt_misc.automount` and `.mount` in it. A privileged systemd container otherwise clears
  Docker's own emulation settings.
- Start: `docker run -d --platform linux/amd64 --privileged --cgroupns=private --tmpfs /run --tmpfs /run/lock -v /home/<user> <image>`. It is
  ready when `systemctl is-system-running` says `running` or `degraded`.
- One machine per suite. Up to four suites ran at once on a 14-core laptop; on a busy one they time out without a defect.

If `hermes plugins enable` hangs in every container, a released version included, look for a dead network mount in Docker's VM
(`dmesg` says `nfs: server ... not responding`): Hermes ends an install with a system-wide `sync`, which such a mount blocks.

## Installing the current build

- Take it from a commit, not from the working tree: `git archive <commit> horos | tar -x -C <dir>`, then copy `horos` to
  `/opt/data/plugins/horos` in the Hermes container and give it to the `hermes` user.
- `hermes profile create <name> --clone` copies the plugin into the profile. An upgrade test has to replace every copy.
- Official check, inside the container on a copy: `hermes plugins validate <dir>/horos --require-sdk --install-deps`.
- Do not start the `hermes` launcher outside a container with a throwaway `HERMES_HOME`: it still writes to the real `~/.hermes/tools`.

## Which suites a change needs

- `agent.py`, `health.py`, `console.py`: always `core`, plus `health_connected` and `lifecycle`. `core` caught a health check that had lost
  the gateway's `PATH` while every unit test passed.
- `oob.py`, `oob_tools.py`, `permissions.py`: `oob` (needs no remote). Every agent call passes `permissions.py`, so also `core` and `tools`.
- Credentials: `credentials`, which runs a real vault. Page: `ui` and `creds_ui`. Profiles and teams: `teams`, `parity`, `backend`.
- Before a release: all suites on the exact commit, an upgrade from the last release with data in it, and the tools, terminal, upgrade and
  key rotation against real machines. Run the scripts against throwaway machines first.

## Real machines

- They are equipment added to a test inventory, nothing more: build and run containers elsewhere.
- Push only the helper build their own gateway pins, and check first that no job or terminal runs. Save the policy before a test and put it back.
- A gateway that monitors them reconnects after a helper restart and puts its stored policy in force. Wait for that (`policy_change` in the
  helper's `agentd.jsonl`) before a check that needs another policy. One that is not monitoring comes back with its next tool call only.
- Test install, uninstall and key rotation under a temporary login without admin rights. Compare the account files before and after.
- A real BMC: the simulated shell in `tests/test_oob.py` had missed that an iDRAC's shell needs seconds to connect the serial console, so
  repeat a change to `oob.py` on a real one. `ipmitool lan print 1` on the machine gives its address. Ask before a restart, record the running
  services, open ports and mounts, and compare afterwards: a service that was started by hand does not come back.
- For the serial console without a login prompt, write to and read from the machine's `/dev/ttyS0` over ssh while Horos holds the console.
- Name them `box-a` and `box-b` in this public repo, and keep their result files out of it.

## Reset

Remove what carries your run's name: containers `horos-e2e-*` and your remote machines, `git worktree prune`, the test key, `/tmp/horos*`.
