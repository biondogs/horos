# Horos release 2: operator requests (recorded 2026-12-16)

R1 shipped 2026-12-17; the six items below are worked on branch r2-features (PR #4). Status per item is noted under each request.

1. **Remote agent environment per machine.** Hermes can use it as its local connection to the machine, which removes the complex quoting and output parsing that SSH needs today.
   HNIC notes: check first what stock Hermes already offers (Machines connections: ssh/remote host agents, terminal backends, peer gateways) before building anything new.
   Status: done through M2 — agentd daemon core (M1) and the Python client with `connected` contact (M2) on r2-features; M3-M7 open.
2. **Device type categories / system level**, e.g. dev, test, prod, restricted.
   HNIC notes: R1 already has `type` (production|staging|test|dev|prototype), and untagged machines are treated as production and capped at L0. R2 adds `restricted` and lets the level drive policy defaults (contact, console, agent actions).
   Status: done — `restricted` level and `store.LEVEL_DEFAULTS` on r2-features.
3. **Credentials management and rotation,** including SSH key and certificate options.
   HNIC notes: secrets stay in Vaultwarden; Horos holds vault refs only (R1 rule). Consider SSH CA / short-lived certs and rotation schedules. Rotating a live credential needs the operator's yes.
   Status: done on the stacked R2-03 branches (PRs #11-#16 open: spec, C1-C4, C2b; the C5+C6, C7 and C8 commits are
   stacked on the same chain, PRs pending). Open: the operator end-to-end pass and live rollout. Bitwarden Secrets
   Manager (`bws`) is out of scope.
4. **Skill, plugin and MCP instructions for Hermes,** so agents can use the configured devices directly.
   HNIC notes: R1 ships hw_* tools and the `hw` CLI. R2 adds a skill, an MCP server, and level-aware guardrails.
   Status: done — skill registered via `ctx.register_skill` and `mcp_server.py` on r2-features.
5. **Monitoring stub and tie-in,** perhaps Prometheus / Grafana.
   HNIC notes: self-hosted (operator rule). Possibly a /metrics export from R1's health data, plus an optional Prometheus/Grafana compose service on <monitoring host>.
   Status: done — `/metrics` export and the `horos/deploy/monitoring` compose on r2-features.
6. **Multi-terminal view / parallel sessions.**
   HNIC notes: extends the R1 Console. Each session is still confirmed and audited separately.
   Status: done — multi-terminal Console (tabs + split panes) on r2-features.

Not yet decided: order and splitting within R2. Ask the operator when R2 is issued.

## Follow-ups carried over from Release 1 (2026-12-17)
- **Down-error text:** the health runner should pass `-o ConnectionAttempts=1` itself. A gateway ssh config with `Host *` and `ConnectionAttempts 2` makes ssh outlast the 8 s deadline, so a down box shows "timeout" instead of ssh's own error (seen in the twin real-gateway proof, step 8 vs 8b).
  Status: done on r2-features.
- **Proof tooling:** the R1 proof needed a wrapper to pass the webapp's suffixed session cookie (`hermes_session_*_<suffix>`) without putting it in argv. Build that into `proof_real.py`.
  Status: done on r2-features (cookie from env or `--cookie-stdin`).
