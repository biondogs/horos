# horos-agentd: M1 implementation decisions

Spec: `R2-01-REMOTE-AGENT.md` (PROPOSED, accepted for implementation 2026-12-21). Plan: `R2-01-PLAN.md`.
Where the spec left a choice open, M1 takes the conservative default below. Each entry says what Horos's
client (M2) must match.

## Runtime and dependencies
- **std threads, not tokio.** One thread per connection; requests on one connection run in order. A client wanting
  concurrency opens more connections (the gateway pool of 9.1 does this anyway). Background work (sampler,
  heartbeat forwarders, output pumps) uses plain threads and channels.
- **Dependencies kept:** clap, serde, serde_json, sha2, nix, sysinfo (`system` feature only), ignore, globset, regex.
  **Dropped from the plan list:** tokio (above); tracing + tracing-appender
  (the JSONL log is a fixed `Entry` struct with its own 10 MiB x 5 rotation, which makes "no bodies, contents, output or
  env values" structural); grep-regex + grep-searcher (`regex` over files walked by `ignore` is enough for `fs.search`).
- Release profile: `opt-level = "s"`, LTO, one codegen unit, stripped. Panics unwind so one bad connection cannot take
  the daemon down.

## Protocol (8.1, 8.2)
- **Frame limit:** a payload may be at most 1 MiB (declared length <= 1 MiB + 5). Larger, shorter than 5, or an unknown
  kind closes the connection.
- **Client -> daemon bytes:** a request names its stream in a param (`fs.write.stream`, `exec.script.body_stream`,
  `exec.*.stdin_stream`, all non-zero). The data and end frames may come before or after the request. Requests that
  arrive while the daemon waits for a stream are queued in order. Inbound buffering is capped at 256 MiB per connection.
- **Daemon -> client bytes:** data frames, then the end frame, then the JSON response carrying `stream`. Stream ids
  are numbered per direction, so the two sides never collide.
- **Handshake gate:** `sys.hello` must be the first call; anything else gets `invalid_params`. A protocol other than 1
  gets `unsupported` (`data.protocol: 1`) and the connection is closed. The daemon only *reports* `sha256` and
  `policy_sha256`; comparing them with `want_sha256` / the local policy hash is the client's job (8.2).
- **Error codes:** the spec list plus **`invalid_params`** (malformed params, a relative path, a bad regex). Spec codes
  keep their meanings: `conflict` covers an `if_sha256` mismatch and zero/ambiguous `fs.patch` matches (`data.found`).
- `ctx.caller.kind` defaults to `agent`, the least privileged kind.

## Policy (6)
- **No valid `policy.json` -> stats only.** A missing file, or one that is not owned by the daemon's uid, not mode 0600,
  not parseable, or has an unknown field, leaves only the `stats` group on. `policy_sha256` is then null, and an invalid
  file logs a `policy_fallback` line. Fields missing from a valid file default to **off/empty, never to a preset**.
  Horos always writes the full policy.
- **`policy_sha256`** = sha256 of the compact JSON with object keys sorted (serde_json's canonical `Value` output). The
  Python equivalent is `json.dumps(p, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`. Keep numbers as
  integers, because floats may format differently. `sys.set_policy` stores exactly those bytes and returns the hash.
- **Always reachable:** `sys.hello`, and `sys.set_policy` for caller kind `operator` or `gateway` only (an agent gets
  `policy_denied`, rule `caller:sys.set_policy`). `sys.ping`, `sys.env_refresh`, `sys.log_tail` and `stats.*` need
  `stats`. `sys.log_tail` also needs caller `operator`/`gateway`.
- **`sudo`:** blocks `exec.run` when the basename of `argv[0]` is `sudo`, and `exec.script` when `interpreter[0]` is.
- **`profiles`:** the daemon applies per-profile *group* narrowing only (narrow-only); path and limit overrides are not
  offered (13.1, resolved below). `tools` is client-side only.
- **13.1 resolved (caller profile):** Hermes passes plugin tool handlers no profile kwarg. `tools/calls.py:330-331`
  builds `{task_id, session_id, conversation_id}` plus `user_task` (or `turn_id`/`enabled_tools` for `execute_code`,
  and `turn_origin` inside a plugin fork); `tools/registry.py:1017-1040` (`dispatch`) and `:1187-1197`
  (`_kwargs_accepted_by`) forward only what the handler signature declares. The profile is still available in
  process: handlers run in the calling task's context, and `hermes_cli/profiles.py:1990` `current_profile_name()`
  returns the context-bound profile (`HERMES_HOME` override, then `HERMES_PROFILE_NAME`/`HERMES_PROFILE`, then the
  process home). The client therefore ships `profiles`: `agent.caller_from_kwargs(kwargs, tool)` builds
  `{kind: agent, profile: current_profile_name(), session: session_id or task_id, tool}`. Outside Hermes (the MCP
  server) the profile is `""`, which matches no `profiles` entry, so only the global groups apply. Group narrowing
  stays the only per-profile override: path and limit overrides are declined, because the daemon enforces groups
  only and the client pre-check must not promise more than the daemon checks.
- `limits.max_procs`, `max_pty_sessions` and `pty_idle_timeout_s` are enforced by proc/pty (M5, below).

## Path rules (6, `fs.*` only)
- Paths must be absolute or start with `~`/`~/`; relative paths are refused.
- **Resolution:** the longest existing prefix is canonicalized by the OS (symlinks, `..`). The missing tail is resolved
  lexically, and a dangling symlink right after the prefix is followed by hand (because `open(O_CREAT)` would follow it).
  The operation then acts on the resolved real path.
- **Deny wins** against both the real path and the lexical path. Allow roots must contain the real path. Rule roots
  are canonicalized too (on macOS, `/tmp` is `/private/tmp`).
- **`~/.horos` is always denied** (built in, whatever the file says). The policy, log, spool and script temp
  files live there, so an agent cannot rewrite its own policy through `fs.write`.
- `read` and `write` are separate lists: write does not imply read, and `fs.patch` needs both.
- `fs.remove` and `fs.move` check the link itself, not its target. A recursive remove, or a move of a directory that
  contains a deny root, is refused. `fs.list` and `fs.search` never descend into a denied subtree.

## exec (8.3)
- **`exec.run`:** argv goes to `execvp` as is, with no shell. Each child is the leader of its own process group.
  `timeout_s` defaults to and is capped at `limits.exec_timeout_s`. On timeout the whole group gets **SIGKILL (no TERM
  grace)**, and the reply is error `timeout` with the partial result in `data`. After a normal exit, output pipes still
  held by leftover group members get a 2 s drain, then the group is killed. Long-lived children belong to `proc.*` (M5).
- **Output:** `stdout`/`stderr` are lossy UTF-8 heads of at most `max_output_bytes` each. The reply also carries one
  `is_text` bool for both streams and `truncated`. When a stream overflows, or is not text, its complete bytes are in
  `spool.{stdout,stderr}.path`, under `hosts/<h>/spool/exec-<token>/` (0600 files). Since M5 the reply's
  `spool.handle` (`exec-<token>`) is readable through `proc.read`, and the spool is swept after 24 h (M5, below).
- **`background_after_s` (0.3.0, cap `exec.background`):** when the command still runs after that many seconds, the reply is
  `{running: true, handle: exec-<token>, pid, exit_code: null, stdout, stderr, is_text, truncated, duration_ms}` with the output so far,
  and the command goes on as a job of the `proc.*` table. The child is the same one, with its pipes, stdin, time limit and
  drain: only the waiting moves to a thread, and from then on its output is also in the spool files, so `proc.read` follows
  it live. `max_procs` does not refuse it, because the command already runs and has a time limit, but it counts there.
  A caller whose policy has no `proc` group is answered at the end, as without the field. The script file goes when the job ends.
- **`exec.script`:** the body (`body` string, or `body_stream` bytes for non-UTF-8) is written 0600 to
  `hosts/<h>/tmp/script-<random>`, run as `interpreter + [file] + args`, and removed afterwards, including on error or
  timeout. Leftovers from a crash are deleted at start.
- **`login_env`:** captured at start, synchronously, under a deadline (default 10 s, `run --login-env-deadline-s`).
  The capture runs `$SHELL -lc` with `env -0` between random markers, so profile output is ignored. `_`, `SHLVL`, `PWD`
  and `OLDPWD` are dropped. If the capture fails, `exec` uses the daemon's own environment, and `sys.hello.login_env`
  and `sys.env_refresh` report the failure. csh/tcsh (which reject `-lc`) fall back the same way.

## fs (8.3)
- `fs.read` returns `sha256` of the **whole file**, plus the requested `offset`/`length` range as a data stream (at most
  256 MiB per call; otherwise `too_large`, so page with offset/length).
- `fs.write`: `atomic=true` writes a sibling temp file, fsyncs it, sets the mode and renames it over the target. A new
  file gets mode 0644 unless `mode` is given; an existing file keeps its mode. `if_sha256` against a missing file is a
  `conflict`.
- `fs.search`: `regex` crate syntax. It uses the `ignore` crate's standard filters (hidden files skipped, `.gitignore`
  honoured inside git repos, as ripgrep does). It skips files whose first 8 KiB contain NUL, reads at most 16 MiB per
  file, and shows at most 500 chars per line.

## Stats (8.4)
- The first sample is taken before the socket opens, so `stats.current` always has one. The ring holds 24 h at the
  interval (`run --stats-interval-s`, clamped to 5-300, default 15). That is open item 13.4's default.
- **Disks:** the mount table comes from `/proc/self/mounts` on Linux and BSD `mount` output elsewhere; pseudo
  filesystems are skipped. Every `statvfs` runs on its own thread under one shared 2 s deadline. A mount whose previous
  probe is still hung reports `stale: true` without spawning another thread.
- **GPUs:** `nvidia-smi` CSV only, at most every 30 s; memory in MiB, and `[N/A]` becomes null. **`rocm-smi` is
  not supported in v1** (the RA55 GPU fixture test, done in M7, covers `nvidia-smi` only).
- `status.failed_units` = `systemctl --failed` system + `--user` (Linux only; null elsewhere). **`slurmd` is null in
  v1** (open item 13.3: it waits for R2 item 5). Under `agentd`, `procs` counts running jobs and `sessions` live PTY shells (M5).

## Process and files
- Socket: `$XDG_RUNTIME_DIR/horos-agentd.sock`, else `/tmp/horos-agentd-<uid>/agentd.sock`. **In background mode always
  the `/tmp` path**, even when `XDG_RUNTIME_DIR` is set: without linger systemd may remove that directory at logout while
  the helper still runs, which would then be unreachable, and the next connection would start a second one. It is not in
  the home, which can be shared between machines over NFS. `host::socket_path(mode, uid)` is the only place that decides,
  for daemon, bridge, install, uninstall and self-test. The socket dir must
  be owned by the daemon's uid and is forced to 0700; the socket itself is 0600. A path over `sun_path` (107 bytes on
  Linux, 103 elsewhere) fails start and self-test. A stale socket is replaced; a live one makes `run` refuse to start.
- SIGTERM/SIGINT are blocked in every thread and taken by one waiter, which logs `stop` and removes the socket.
- Log: `hosts/<h>/log/agentd.jsonl`, 0600, rotated at 10 MiB, keeping 5. Every request's line is written **before**
  the reply is sent. `argv` and paths are logged as the spec says, so secrets must not travel in argv.
- `self-test` has no side effects: it creates no state dir and no socket. A non-Linux OS or arch is a warning; a sha
  mismatch, an over-long socket path or a missing home is a failure.
- `install` / `uninstall` arrived in M3 (see "Lifecycle (M3)" below).
- `PINNED.json` is not created by the daemon: the CI release job publishes the per-target sha256 files that it is built
  from, and the plugin (M3, client side) consumes it.

## Lifecycle (M3: install, uninstall, self-test --expect-sha256)
- **Version:** `version` = `CARGO_PKG_VERSION`, plus `+<tag>` when `HOROS_AGENTD_BUILD_TAG` is set at compile time.
  `build.rs` does the concatenation (a `const` cannot join an optional env var) and `state::VERSION` reads its output,
  so `sys.hello`, `self-test`, the log and `install` all report the same string. A tagged build's version contains `+`;
  the plugin must keep it out of the version directory name (`bin` matches `^/[A-Za-z0-9._/-]+$`).
- **self-test** needed no change: `--expect-sha256` (mismatch = one failure, exit 1) and every contract field were in
  M1. M3 only adds the tests.
- **install** runs from `<home>/.horos/agentd/<version dir>/horos-agentd.part` (or an already renamed
  `horos-agentd`, so a re-run is idempotent). Anything outside `<home>/.horos/agentd/<dir>/` is refused before
  anything is touched. Order: rename `.part` (mode 0755), write the host state dir and its `version` ref (the version
  dir's name), then for each candidate way: write `mode`, take the old way down if it was another, write and activate the
  unit or start the background helper, wait up to 30 s for the socket. `linger_enabled` in the output says whether this
  install turned linger on; `unit_name` and `unit_path` are null in background mode. When nothing starts, the state files,
  the unit file and the old daemon are put back, and a fresh install leaves the home as it was, so that a later `auto` is
  not mistaken for an upgrade. Exit 0, or exit 1 with `{ok:false, error}`; `--json` is accepted and the output is always JSON.
- **Unit choice (`auto`):** user unit when `/var/lib/systemd/linger/<user>` exists or `loginctl enable-linger <user>`
  succeeds; system unit when `sudo -n true` works; background. The first that really **starts** is kept: a login can have
  linger and no user bus. A unit that did not start is stopped and its file removed, or restored when there was one.
  `--unit user|system|background` forces one and never falls back. On a host that already has an install, `auto` means the
  way it runs now: `mode`, or for a 0.1.0 install the unit file on the machine (the system unit first, because a user
  unit file on a shared home may be another host's). User unit: `~/.config/systemd/user/horos-agentd.service`, `WantedBy=default.target`. System unit:
  `/etc/systemd/system/horos-agentd-<user>.service` with `User=<user>`, `WantedBy=multi-user.target`, written by
  `sudo -n tee <path>` with the bytes on stdin. Both have `ExecStart=<bin> run`, `Restart=on-failure`, `RestartSec=5`.
  Commands are fixed argv through `runner` (30 s deadline, no shell); user-manager commands get `XDG_RUNTIME_DIR`
  (default `/run/user/<uid>`).
- **Activate = daemon-reload, `enable`, `restart`** (not `enable --now`): on an upgrade the unit is already running
  and `enable --now` would leave the old binary up. The end state for a fresh install is the same.
- **System unit and the socket path:** a system unit has no login session, so the daemon would pick
  `/tmp/horos-agentd-<uid>/` while an ssh `bridge` picks `$XDG_RUNTIME_DIR`. When install itself sees an existing
  `XDG_RUNTIME_DIR` (it runs over ssh, like the bridge), the system unit gets
  `Environment=XDG_RUNTIME_DIR=<that dir>` so both agree. Install reports the socket it will use; if a login has no
  runtime dir the two sides already agree on the `/tmp` path. Socket rules are otherwise unchanged from M1.
- **Upgrade (7.2):** the same `install` run from the new version dir rewrites the ref and the unit, restarts, then
  removes the previous version dir when no other host's ref names it.
- **One at a time:** install and uninstall hold the lock of background mode (below) from before they read any state to the
  end, in every mode. A login whose socket directory cannot be used gets no lock: no bridge starts a helper there either,
  so only background mode is refused. After 90 s of waiting they give up and change nothing.
- **uninstall** runs from the installed binary: stop (and disable), remove the unit file, `daemon-reload`, remove this
  host's state dir, remove the binary's version dir when no *other* host's ref names it (`refs_left` counts those that
  do), then remove `hosts/`, `agentd/` and `.horos/` only when empty so a home that had nothing is left as it was.
  Output `{ok, removed[], binary_removed, refs_left}`. Missing pieces are skipped, so a half-installed host can be
  cleaned up.
- **Shared homes:** a *user* unit on a shared home is one file for every node, so while another host still has a
  ref, uninstall only stops this node's service and leaves the unit file and enable link; the last host removes
  them. System units are node-local and always go. A host that left user mode, or was uninstalled, must not get a second
  daemon from that unit at its next login. `run` without `--socket` therefore exits 0 at once in background mode
  (`Restart=on-failure` then leaves the unit stopped). A 0.1.0 binary named by the unit does not know that rule, and an
  uninstalled host has no `mode`, so such a host also gets `horos-agentd.service.d/not-on-<hostname>.conf` with
  `ConditionHost=!<hostname>`: systemd itself skips the unit there. When the version the shared unit starts is removed with
  its host, the unit is pointed at the version of a host that stays: one in user mode if there is one, else a 0.1.0 host.
  One file still means one version for all hosts in user mode, as in 0.1.0. A 0.1.0 daemon that is the last to be removed
  leaves `horos-agentd.service.d/` behind, because it does not know it.
- **A unit that cannot be stopped** (no user bus) counts as stopped only when neither a `<bin> run` process of this home nor
  a user manager of this login is left on the machine. Otherwise the change fails and the old way stays: a socket path worked
  out here may not be the daemon's, and a manager that was not told would still start the unit.
- **Hostnames:** `HOROS_AGENTD_HOSTNAME` overrides the hostname (still reduced to a safe path component). It is the
  test seam that lets two fake nodes share one HOME.
- **Stub service manager:** `HOROS_AGENTD_SERVICE_MANAGER=stub:<absolute dir>` writes units to
  `<dir>/{user,system}/<unit name>`, starts `<bin> run` as a detached child (own process group, output in
  `<dir>/<hostname>.log`, pid in `<dir>/<hostname>.pid`) and stops it with SIGTERM (up to 10 s). `auto` picks the user
  unit unless files in `<dir>` say otherwise: `no-user` / `no-system` (that way is unavailable), `fail-user` /
  `fail-system` (its unit does not start), `fail-stop` (it cannot be stopped), `linger-off` (linger had to be turned on). Nothing calls systemctl, loginctl
  or sudo.

## Background mode (0.2.0, `background.rs`)
The VS Code remote server's way: no unit, no sudo, no linger. The helper is started when Horos connects and it is not
running, and it stays when the connection ends.
- **Only `mode` = `background` starts anything.** Without a `mode` file, or with `user` or `system`, `bridge` behaves as in
  0.1.0. `bridge --socket` never starts a helper.
- **Start:** the bridge's own binary with `run --socket <path>`, its own session (`setsid`), umask 077, the home as working
  directory, stdin and stdout on `/dev/null`, stderr in `log/background.log` (0600, emptied at a start when over 1 MiB). An
  inherited stream would keep the ssh channel open and hang the client. Other inherited descriptors are marked
  close-on-exec in the parent; closing them in the child would also close the pipe through which std reports a failed exec.
- **The socket directory** must be a real directory of this uid with no access for others, checked without following
  symlinks before every connect, also while a helper starts. `/tmp` is shared, so anything else is refused.
- **One helper:** whoever starts or stops it holds an exclusive `flock` on `start.lock` in the socket directory until the
  new socket answers or the start has failed. The lock is node-local, as the socket is. Uninstall removes the file with
  its directory, so after getting the lock a bridge checks that it is still the file at that path and that the mode is
  still `background`. Not covered: a cleaner that deletes `start.lock` during the seconds it is held.
- **`background.pid`** holds the pid and the start time from `/proc/<pid>/stat`. The helper writes it itself between fork and
  exec, while it still shares the bridge's lock: a bridge killed at any moment leaves no helper that the next lock holder
  cannot find. The file is always created new, so a pipe or a link in its place can neither block the start nor be written
  through. A process is signalled only while pid, start time, uid and program name match, the file it runs is
  itself called `horos-agentd` (a link of that name to another program is not) and its command line ends in `run --socket <this socket>`; pids are reused. A zombie counts as gone once its last thread has exited:
  the main thread turns zombie first, while the others still hold the listening socket.
- **A live helper whose socket does not answer** may still be starting under a bridge that was killed, so it is given until
  30 s after its own start, then TERM, then KILL after 10 s. A helper that lost its socket long ago is replaced at once.
- **Connecting never blocks:** a helper that hangs with a full queue would hold a plain `connect` for ever. It gets the same
  30 s as a start, and is then replaced.
- **30 s to start**, because the login environment is captured before the socket opens and may take 10 s. A child that ends
  earlier ends the wait. The bridge then exits 2 with one line naming the log and quoting its last line.
- **Uninstall:** lock, remove `mode`, stop the helper, remove everything else, and the socket directory with the lock last. A health check that
  connects meanwhile finds no mode and starts nothing.
- **Test seam:** `HOROS_AGENTD_SOCKET_ROOT` replaces `/tmp` in debug builds only.

## Background jobs and PTYs (M5: proc.*, pty.*)
- **Dependencies:** `portable-pty` 0.9 and `vt100` 0.18, as the plan names. Both build for
  both Linux musl targets (`e2e/build_agentd_linux.sh`) and for `aarch64-apple-darwin`, so
  there is no hand-written forkpty. The runtime stays std threads: each job has one waiter thread, and each
  session has a reader thread and a waiter thread.
- **Ownership:** jobs and sessions live in daemon-wide tables, not on a connection, so a bridge drop or a gateway
  restart changes nothing. They end on exit, `proc.kill` / `pty.close`, the idle timeout, or daemon stop. On
  SIGTERM (upgrade, uninstall) every job group gets TERM and then KILL after 2 s, and every session group gets
  HUP and then KILL after 2 s.
- **Children start with no blocked signals.** The daemon blocks SIGTERM/SIGINT in every thread, and std passed that
  mask on to children on macOS (posix_spawn), so a child's own `kill -TERM` or `timeout` silently did nothing. This
  M1 latent defect is fixed in `runner` (`unblock_signals`, used by `runner::run` and `proc.spawn`).
  portable-pty already resets the mask itself.
- **proc.spawn** `{argv | script:{body, interpreter=["bash","-l"]}, cwd?, env?, login_env=true, name?}` ->
  `{handle, pid}`. The environment and cwd follow `exec.run`, and `sudo` checks `argv[0]` / `interpreter[0]` the same
  way. Stdin is /dev/null. stdout and stderr go **straight from the child into 0600 files** under
  `<spool>/proc-<token>/`, so output never depends on a daemon thread. The handle is the directory name. A script
  body is written 0600 into that directory and removed when the job ends. The job leads its own process group.
- **Limits:** `max_procs` counts **running** jobs, and the next spawn gets `busy`. `max_pty_sessions` counts
  **live** shells. Both are checked and inserted under the table lock, so two connections cannot overshoot.
- **proc.read** `{handle, stream=stdout|stderr, offset=0, length?}` returns the bytes as a data stream (`data`),
  at most `max_output_bytes` per call, plus `{offset, length, next_offset, size, running, eof}`. `eof` = ended
  and nothing past `next_offset`. It also reads `exec-<token>` spools (spec 6: "the rest is spooled and readable
  via proc.read"). Handles must be `proc-<hex>` / `exec-<hex>` (`invalid_params` otherwise).
- **proc.poll / list** report `{handle, name, argv, pid, running, exit_code, signal, timed_out, started_at, ended_at, duration_ms,
  stdout_bytes, stderr_bytes}`. **proc.kill** `{handle, signal=TERM}` signals the whole group (`TERM`, `SIGKILL`,
  ... any name). An ended job is not signalled (`sent: false`).
- **Spool location (7.4):** `spool_local: true`, a new **top-level policy field** (default false), puts new
  proc/exec spools under node-local `/var/tmp/horos-agentd-<uid>/` (0700) instead of `hosts/<h>/spool/`.
  Uninstall removes that directory too. *Horos's policy editor does not offer the field yet; a follow-up on the
  client side.*
- **Retention:** a janitor thread ticks every second (the PTY idle check) and sweeps every 60 s. It removes ended
  jobs older than 24 h together with their spool, and `exec-*` spools whose directory mtime is older than 24 h.
  At start, `proc-*` spools left by the previous run are removed, because their jobs ended with that daemon.
- **pty.open** `{argv?, cols=200, rows=50, env?, name?, shell_integration=true}` -> `{sid, pid,
  shell_integration: bash|zsh|none}`. No argv = the login shell (`$SHELL`). The environment follows the login env,
  then `TERM=xterm-256color` unless `env` sets TERM, then `env`. The cwd is home. Integration applies to the login
  shell, or to an argv that is exactly `[<path to bash|zsh>]`. Anything else, or `shell_integration: false`, is a
  raw PTY: the login shell gets `-l`, an explicit argv runs as given.
- **bash shim** `<state>/bashrc` (0600, rewritten only when it differs, by atomic rename) runs as
  `bash --rcfile <it> -i`. A login session (no argv) gets `HOROS_PTY_LOGIN=1`, and the shim then reads
  /etc/profile plus the first of ~/.bash_profile, ~/.bash_login, ~/.profile, the way a login shell would (`--login`
  would skip `--rcfile`). Otherwise the shim reads ~/.bashrc. The hooks then work like this:
  - `PROMPT_COMMAND` takes `$?` first and hands it on to the user's own PROMPT_COMMAND.
  - It then emits `D;<exit>` (not before the first prompt) and wraps PS1 in A ... B (re-wrapping whenever the user
    changes PS1).
  - C comes from `PS0` on bash >= 4.4, and from a one-shot DEBUG trap on older bash (macOS /bin/bash 3.2). Both
    paths are tested.
- **zsh shim** `ZDOTDIR=<state>/zsh` holds .zshenv/.zprofile/.zshrc/.zlogin. Each sources the user's file of the same
  name from the original ZDOTDIR, or `$HOME` (passed as `HOROS_USER_ZDOTDIR` when the env had one), at top level,
  then points ZDOTDIR back at the shim. .zshrc adds precmd (first: `D;$?`; last: wrap PS1 in A ... B) and preexec
  (C). The last startup file restores the user's ZDOTDIR, or unsets it.
- **pty.run** `{sid, command, timeout_s}`:
  - It needs integration (`unsupported` on a raw PTY) and one line (CR/LF -> `invalid_params`). `timeout_s`
    defaults to, and is capped at, `exec_timeout_s`.
  - It waits for a prompt (the last mark is B): a running command after the deadline is `busy`, and a dead shell is
    `not_found`. Then it types `command\r` and waits for the first D after that point.
  - `output` is the bytes between that command's C and D, as plain text: escapes removed, CR/BS overwrite within the
    line like a terminal, and a trailing blank partial line dropped (so zsh's PROMPT_SP marker is not output).
  - On timeout it returns `{done: false, exit_code: null}` with the output so far, and the command keeps running.
    `truncated` is set when the start fell out of the 1 MiB ring.
- **pty.read** `{sid, seq=0, wait_ms=0 (<= 30000)}` returns the raw bytes from `seq` as a data stream with `{seq,
  next_seq, dropped, alive}`. seq is the absolute byte offset, and the ring keeps the last 1-2 MiB. **pty.write**
  `{sid, data | data_stream}` sends raw bytes. **pty.snapshot** returns `{rows[], cursor{row,col}, alt_screen,
  title, last_command{command, exit_code}, size, alive}` from the vt100 screen. `last_command.command` is the
  typed line between B and C. **pty.resize** `{sid, cols, rows}` resizes the PTY and the screen. **pty.close**
  HUPs, then KILLs, and removes. **pty.list** lists the sessions.
- **Idle timeout:** `pty_idle_timeout_s` counts from the last client call naming the session (`write`, `read`,
  `run`, `snapshot`, `resize`; `pty.list` does not count). `0` = never. A session closed this way logs
  `pty_close` with `reason: idle_timeout`. A shell that exits stays listed (`alive: false`) until closed or idle.
- **Logging (9.4):** `proc.spawn` logs argv (a script as `interpreter + <script>` with `script_sha256`/`script_len`),
  cwd, env keys and `handle`. `pty.open` logs argv (with the shim path), cwd, env keys and `handle`. `pty.run`
  logs the command **as sha256 + length only** (a command line can carry secrets, like a script body) and its exit
  code. `pty.write` / `pty.read` log only `bytes_in` / `bytes_out`. Lifecycle lines: `proc_exit` and `pty_exit`
  (handle, exit_code, signal) and `pty_close` (reason). `Entry` gained `handle` and `reason`, and still has no field
  for input or output.
- `sys.hello.caps` now lists `proc.*` and `pty.*`.

## M7 fixture seams (RA54, RA55)
- **GPU (RA55):** no code seam. The test (`tests/ra_stats.rs`) puts a fake `nvidia-smi` script that prints
  real CSV fixture output on the daemon's PATH; `GpuProbe` finds it through the normal `which` lookup, and
  `stats.current` carries the parsed gpus. A PATH without the script gives `gpus: []`.
- **Hung mount (RA54):** `HOROS_AGENTD_STATVFS_DELAY_PATH=<path>:<ms>`, read by `probe::statvfs_delay`
  behind `cfg(debug_assertions)` only, so release binaries never read it. A matching mount's statvfs thread
  sleeps first, standing in for a dead NFS server: the disk reports `stale` past the 2 s deadline, and the
  sampler keeps its interval (the test proves the gap between two samples is the interval, not the hang).

## cred.* (R2-03 8.2, C5+C6)
- **Scope.** `cred.ak_list|ak_add|ak_remove|ak_restore` act only on the login user's SSH key list file, resolved from
  the daemon's home (`~/.ssh`); no method takes a path, and `ak_list {user}` must name the login user
  (`invalid_params` otherwise). A symlinked file is refused (`unsupported`), never replaced. Callers: `operator` and
  `gateway`; an agent gets `policy_denied` with rule `caller:<method>`, logged like any deny. The methods sit outside
  the policy groups, so the agent `deny ~/.ssh` rule and `fs.*` are untouched (regression test CR60). `sys.hello.caps`
  gains the capability `cred` besides the method names.
- **Key material.** Public keys are parsed (type in a fixed list, blob decodes and names the same type) and written
  as `<type> <blob> <marker>`: the caller's comment is dropped and options are impossible, so nothing is interpolated.
  Replies carry fingerprints (`SHA256:<b64>`, as ssh-keygen prints them) and comments only. `Entry` still has no field
  for a key body; cred lines log `path` (the resolved file), ctx and decision.
- **Write protocol.** Everything runs under one process-wide lock. `if_sha256` is the sha256 of the current bytes (a
  missing file counts as empty); a mismatch is `conflict` with `data.sha256` = the current hash. A change first
  writes the previous bytes to the backup file beside the original (0600), then replaces the original through the same
  temp-file-and-rename path as `fs.write`, keeping its mode (0600 and a 0700 `~/.ssh` when created from nothing).
  The backup is one slot: the latest change.
- **ak_remove.** A line matches on fingerprint; it is removed only when it also carries a whitespace-separated
  comment token starting with `marker_prefix` (which must itself start with `horos:`). A fingerprint match without
  it refuses the whole call with the new code `unmarked_line` (`data.lines` = line numbers) and removes nothing. No
  match is `removed: 0` with no write. All other lines are kept byte for byte.
- **ak_restore.** `{expect_sha256_after, backup}`: the file must currently hash to `expect_sha256_after` (else
  `conflict`), and `backup` is the sha256 the daemon-held snapshot must have (the `if_sha256` used for the change;
  else `conflict` with `data.backup_sha256`, `not_found` when there is no backup). The snapshot bytes then replace the
  file exactly. A snapshot of a file that did not exist is empty, so restore leaves an empty file.
- **Error codes** are the protocol's, plus `unmarked_line`: `policy_denied`, `invalid_params`, `conflict`,
  `unmarked_line`, `not_found`, `unsupported`.

## Open items
- Resolved: **13.1** caller profile (Policy section above); **13.2** pinned binaries (`agent_pins.py` reads
  `<plugin data dir>/agentd/PINNED.json` + the binaries beside it; the CI job publishes the per-target sha256
  files it is built from).
- **13.3** `slurmd` in stats (null in v1; the R2 item 5 tie-in it waited for is done, so this stays an open feature).
- **13.4** stats sampling interval default (M1 took 15 s, clamped 5-300).
