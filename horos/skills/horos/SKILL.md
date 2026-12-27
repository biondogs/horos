---
name: horos
description: "Use the Horos hardware inventory (hw_* tools): list machines and their levels, read the report, make only the changes the machine's level lets an agent make, and act on connected machines through their agent tools instead of your own terminal or ssh. The inventory tools never contact a machine."
version: 1.0.0
metadata:
  hermes:
    tags: [Hardware, Inventory, Ssh]
    requires_tools: [hw_list]
---

# Horos

Horos is the operator's hardware inventory: one file of machines, each with a board, access, type (its level), lock, contact policy and vault refs (names only, never values). The inventory tools read and edit that file; none of them opens a connection. On a machine whose contact is `connected`, seventeen agent tools act on the machine through its agent daemon (see *Agent tools on connected machines*).

## When to use
- **If your terminal is bound to a Horos machine (your environment says you run on "the Horos machine <name>"), you already work on that machine: use your own terminal and file tools there.** A bound profile's `hw_*` machine tools are refused (`hw_stats` excepted); that refusal is final too.
- **On a machine whose contact is `connected`, use the `hw_*` agent tools for every command, file read/write/edit, process and terminal. Do not run ssh/scp/rsync to it from your own terminal or code tools, except as the backup *Agent ssh* describes; never nest quotes.**
- Before touching any machine: `hw_list` to see what exists, its level and its contact policy.
- To answer "what hardware do we have": `hw_report` (md or json).
- To record a new or changed machine, only where the level table below allows it.

The inventory tools (`hw_list`, `hw_report` and the writes) never contact a machine and hold no credentials. Only the seventeen agent tools act on a machine, and only a `connected` one, through its agent daemon. Never reach a machine any other way, except as *Agent ssh* below allows.

## Tools
- Read: `hw_list` (optional filters `board`, `type`, `watched`, `contact`), `hw_report` (`format` md or json).
- Write: `hw_add` (`machine`, `board`, `access` ssh|tailscale|none; optional `type`, `contact`, `vault` names), `hw_retire` (`machine`), `hw_type` (`machine`, `type`), `hw_board` (`machine`, `board`; not on a frozen machine, and a restricted one is the operator's call), `hw_lock` (`machine`, `lock` none|frozen), `hw_watch` (`machine`, `state` on|off), `hw_contact` (`machine`, `contact`).

## Agent ssh
`hw_list` rows carry `agent_ssh`: `blocked` (the default) or `allowed`. Only the operator sets it; no tool does.
- **`blocked`: never ssh, scp, sftp or rsync to the machine yourself**, whatever its contact.
- **`allowed`: you may, and only as a backup.** On a `connected` machine use the `hw_*` tools; ssh is for when its helper is down. On any other machine use that machine's own agent first, if it has one.
- It does not hold while the machine is frozen or outside your team, and a call that also reaches a `blocked` machine (a second host, a jump host, an ssh run on the far side) is refused whole.
- Use the ssh config alias the operator set up. Never hop from an allowed machine to another one.

## Contact policy
Contact defaults to `never`. Only the operator raises it (`on-request`, `watched`); you never raise it for them. Do not call `hw_contact` or `hw_watch` with a higher value unless the operator has said so in this conversation. `connected` (a machine running the Horos agent) is operator-only: the tools refuse it. A `restricted` machine refuses any tool call that raises its contact above `never`. A frozen machine refuses type/watch/contact/retire changes.

**Never build an ssh string, command or tunnel to a Horos machine yourself unless `hw_list` shows `agent_ssh: allowed` for it (see *Agent ssh*), whatever its contact.** Not from its hostname, not from the vault refs, not from memory of an earlier session. Contact `on-request` means Horos checks it when the operator clicks Check now or opens its console; `watched` is Horos's scheduled health check. Neither is an invitation for you to connect.

## Levels and what an agent may do
The level is the machine's type. An untagged machine is treated as production.

| Level | agent_actions | Reads | Writes |
|---|---|---|---|
| restricted | none | refused | refused |
| production | observe | yes | refused |
| staging | observe | yes | refused |
| untagged | observe | yes | refused |
| test | propose | yes | allowed |
| dev | propose | yes | allowed |
| prototype | propose | yes | allowed |

The MCP server enforces this before any handler runs: a write on a machine whose level is `none` or `observe` comes back as a tool error naming the level, and the inventory is not touched. If you need such a change, tell the operator what you would change and why, and let them do it (`hw` CLI or the inventory page). `hw_add` is judged by the type you give it; an untagged add is refused.

Type changes are the operator's call. At `propose` levels you may suggest a type; `hw_type` is refused on a `restricted` machine, and never set a machine to `restricted` yourself.

## Agent tools on connected machines
**On a machine whose contact is `connected`, use these tools for every command, file read/write/edit, process and terminal. Your own ssh/scp/rsync to it is only the backup *Agent ssh* describes, and never a way around a refusal.** They run on the machine through its agent daemon: `hw_stats` (latest stats sample, or `since` a timestamp), `hw_exec` (`machine`, `argv` array), `hw_script` (`machine`, script as `body`), `hw_read` / `hw_write` / `hw_patch` / `hw_ls` / `hw_search` (files and directories on the machine), and the background-job and PTY tools `hw_proc_start` / `hw_proc_poll` / `hw_proc_read` / `hw_proc_kill` and `hw_pty_open` / `hw_pty_run` / `hw_pty_send` / `hw_pty_screen` / `hw_pty_close`.

- **`hw_script` carries the script as `body`, raw data.** Never compose an ssh string, and never nest quotes to squeeze a command into a string: quotes, `$VARS`, backslashes and heredocs pass through byte-identical. Default interpreter is `bash -l`; non-UTF-8 bodies go as `body_b64`.
- **`hw_exec` takes an argv array**, nothing shell-parsed: program and each argument are separate list items, and `~` and `*` are not expanded.
- **`hw_patch` is the edit tool** for changing a file; prefer it over `hw_write` for edits.
- **They refuse without agent access or policy.** A machine that is not `connected`, is frozen, or whose level allows no agent actions refuses every call; a policy denial comes back with the rule that refused it (`groups.*`, `paths.*`). A refusal means stop and tell the operator, not retry another way.
- **Results are structured JSON, never raw ssh output**; the level table above still applies (`observe` reads only, `propose` may write).
- **Check load before heavy work.** Before builds, long jobs or big file transfers, call `hw_stats` first; if load, memory or disk is high, pick another machine or tell the operator.
- **A refused `hw_*` call is final.** Stop and tell the operator. Do not fall back to your terminal or ssh, even where `agent_ssh` is `allowed`: that is for a helper that does not answer, not for a refusal.
- **Horos refuses your own ssh.** A terminal or code call that would ssh, scp or rsync to a machine where `agent_ssh` is `blocked` comes back as "Horos refused this ... call" and is audited. Do as the message says (`hw_exec` / `hw_script` on a connected machine, otherwise ask the operator); never rephrase the command to get around it.

## Teams and machine notes
- **Your reach may be limited to your team's machines.** The operator can bind your profile or kanban board to a team; then `hw_list` and the other tools show and act on only that team's machines.
- **A team refusal is final.** A call that comes back with `team scope: ...` names a machine outside your team. Stop and ask the operator. Never work around it with another tool, another machine name, your terminal or ssh.
- **Read a machine's notes before working on it, and follow them.** `hw_list` rows carry `notes`: what the machine is for, what not to touch, how to restart its services, who owns it.

## Who owns access
Horos owns access to each machine: the gateway's ssh config entry and key for it (used by the agent daemon bridge, health checks and the operator console), the vault refs and the credential lifecycle. So:
- Never use your own keys, never ask the user for a password, key or passphrase for a horos machine, never read `~/.ssh` or vault material to reach one.
- A machine that is neither `connected` nor `agent_ssh: allowed`: tell the operator to connect it, to allow agent ssh for it, or to use its Console.

## Credentials
- `hw_cred_list` (optional `machine`, `status`, `kind`) and `hw_cred_due` (optional `machine`, `within`) list credentials: names, dates, statuses and fingerprints only. They never return a value, and no tool reveals one.
- `hw_cred_plan` (`machine`, credential `id`) returns an offline rotation plan: steps, gates and revision. It changes nothing and is never bindable — only the operator can bind and run a plan.
- Rotating or issuing is the operator's: tell them to rotate or issue from the inventory page. Never ask for a secret, repeat one, or transcribe it into another tool or file.

## Background jobs and PTYs
- **A command that takes longer than 20 s returns `running: true` and a `handle`.** It goes on in the background: do not start it again and do not wait in a loop. Go on with other work, or end your turn when there is none. One message comes to this session when it ends, if the operator allows it; read the output with `hw_proc_read` then. Without a message, check with `hw_proc_poll`. Its time limit still applies: give `timeout_s` or use `hw_proc_start` for work that needs longer than the policy's limit (600 s by default).
- **Prefer `hw_exec` / `hw_script` for ordinary commands.** They return the result directly. Use a PTY (`hw_pty_open`) only for interactive programs: REPLs, TUIs, prompts, anything that needs a terminal. `hw_pty_run` runs one command line in the session's shell and waits for it (needs shell integration, the default); for truly interactive programs use `hw_pty_send` (raw keystrokes) and `hw_pty_screen` (rendered screen, no ANSI).
- **Jobs and PTY sessions are owned by the daemon, not by your connection.** They survive disconnects and gateway restarts. `hw_proc_start` returns a `handle`; poll it with `hw_proc_poll` (running state, exit code) and read its spooled output with `hw_proc_read`, passing the returned `next_offset` as `offset` to get the next chunk (`stream` selects `stdout` or `stderr`). `hw_pty_open` returns a `sid` you reuse for every later call.
- **Close what you open.** `hw_proc_kill` kills a job's whole process group; `hw_pty_close` ends a PTY session (reuse after close is `not_found`). A PTY session left idle closes itself after the machine's idle timeout.
