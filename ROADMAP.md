# Horos roadmap

## Release 1: SHIPPED 2026-12-17 (v1.3.0)
- **Inventory page:** a table of all machines with filters and search, a detail view, and add / edit / retire / lock.
- **Health and monitoring:** up / down / unknown / not monitored, last check, latency, last error and a short history. Watched machines are checked on a schedule (every 300 s), on-request machines only on a user's Check now, and never-contact machines are never touched. Health also appears in the report. Checks use the real SSH runner with one ssh-config source (`ssh -F`, BatchMode, 5 s connect, hard deadline).
- **Console:** Console → Confirm → an audited session.
- **Styled to match Hermes** (light and dark), with one opt-in that survives refresh.
- **Proof:**
  - Dev review SHIP (final recheck at compound 03b6e370).
  - Real-gateway proof on the twin HQ: UP, DOWN on the same stopped box, Check now, the scheduler, and ps/sshd/health.json evidence.
  - The operator passed it end to end on the twin on 2026-12-17.
  - Installed on live HQ the same day; no restart needed.
- **Source:** compound repo `plugins/horos` at 9473c66 (R1 commits 3996fa2, 23a0e52, 03b6e37, 9473c66). The install kit is now in `horos/install/`.

## Release 2: on branch r2-features (PR #4)
- **Item 1 — remote agent environment (R2-01 agentd):** M1 done (daemon core: framing, handshake, sys/stats/exec/fs, policy, JSONL log, self-test, bridge; RA1-RA12 integration tests; musl CI workflow), M2 done (agent.py / agent_policy.py client, `connected` contact) M3 done (install/upgrade/uninstall lifecycle: pinned artifacts in the plugin data dir, `hw agent` CLI, dashboard agent routes, page install/decommission confirms, lifecycle e2e suite) and M4 done (the eight `hw_*` agent tools of spec 9.2 with access and policy refusals, caller profile via `agent.caller_from_kwargs` (13.1), the page's Agent policy editor with GET/PUT agent policy routes, tools e2e suite), M5 done (daemon-owned `proc.*` background jobs with spooled output and retention, `pty.*` sessions
with OSC 133 bash/zsh shims and vt100 snapshots, both surviving bridge drops and gateway restarts; the nine
`hw_proc_*`/`hw_pty_*` agent tools; proc_pty e2e suite), M6 done (connected-machine health per spec 9.1: `ConnectedMonitor` with `stats.subscribe` heartbeats, `up`/`degraded`/`down` with ssh's last error, reconnect backoff 5 s-5 min, `stats.since` gap fill; stats in `hw report` and `/metrics`; the spec 9.3 Agent panel with `GET .../agent/stats` and operator-only `GET .../agent/log` routes; health_connected e2e suite), M7 done (release docs: the full Remote agent section and production guidance in
horos/install/INSTALL.md, the suite list in e2e/README.md, the RA54 statvfs seam and open items in agentd/DECISIONS.md;
RA54 hung-mount and RA55 GPU fixture tests). Open: the CI musl release workflow has not run on GitHub yet; the
operator end-to-end pass and live rollout remain.
- **Item 2 — device levels:** done. `restricted` level and the `store.LEVEL_DEFAULTS` policy table (contact, console, agent actions); restricted refuses raised contact off the operator path; retype to restricted is operator-only.
- **Item 3 — credentials and rotation:** done on the stacked R2-03 branches (PRs #11-#16 open: spec, C1 model,
  C2 resolver, C3 plan engine, C4 page, C2b bw backend; the C5+C6 rotation, C7 SSH CA and C8 agent-surface commits are
  stacked on the same chain, PRs pending). Open: the operator end-to-end pass and live rollout. Bitwarden Secrets
  Manager (`bws`) is out of scope.
- **Item 4 — skill, plugin and MCP:** done. `horos/skills/horos/SKILL.md` registered via `ctx.register_skill`, plus `horos/mcp_server.py` (stdio, hw_* tools, level-aware write guardrails).
- **Item 5 — monitoring tie-in:** done. `/metrics` Prometheus text export of stored health, plus an optional self-hosted Prometheus/Grafana compose in `horos/deploy/monitoring` (loopback-only, pinned tags).
- **Item 6 — multi-terminal Console:** done. Tabs + split panes, one pane/socket/Close per session, per-click session id returned with the nonce, limit refusal shown, Console disabled with the reason.
- **R1 follow-ups:** both done — the health ssh runner passes `-o ConnectionAttempts=1`, and `proof_real.py` takes the suffixed session cookie from env or `--cookie-stdin`.
- **Issue #1:** fixed (PR #3) — details and edit open inline under their machine row.

## Candidates for later releases
Proposed, not built: [docs/ROADMAP-CANDIDATES.md](docs/ROADMAP-CANDIDATES.md) lists each candidate with its source, the Hermes surface it would use and its open questions.
