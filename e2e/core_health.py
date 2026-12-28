"""Core, health half: Check now through the real gateway, the scheduler sweep, /metrics, /entities and the report.

Every statement about "ssh was or was not spawned" is read from the call log the wrapper in core_support writes.
"""
import json
import re
import time

from e2e.core_support import BOARD, DOWN, NEVER, NEVER_ALIAS, REMOTE, RESTRICTED, SENTINEL, ev, http_raw, wait_for
from e2e.report import Skip

API = "/api/plugins/horos"


def click(k, machine):
    t0 = time.monotonic()
    status, body = k.c.http("POST", "%s/health/%s/check" % (API, machine))
    return status, body, time.monotonic() - t0


def check_up(k):
    status, body, took = click(k, REMOTE)
    h = body["health"]
    assert status == 200 and h["status"] == "up" and h["error"] is None, (status, body)
    assert isinstance(h["latency_ms"], int) and h["latency_ms"] >= 0, h
    ent = k.entities()[REMOTE]["health"]
    assert ent["status"] == "up" and ent["history"][-1]["trigger"] in ("manual", "scheduled"), ent
    calls = k.ssh_calls("e2e-remote")
    assert calls and "ConnectionAttempts=1" in calls[-1], "no ssh call logged for the check: %s" % calls[-2:]
    return ev("POST health/e2e-remote/check ->", status, h, "| ssh argv:", calls[-1].split(" ", 2)[2])


def check_down(k):
    status, body, took = click(k, DOWN)
    h = body["health"]
    assert status == 200 and h["status"] == "down", (status, body)
    assert h["error"].startswith("ssh:") and "192.0.2.1" in h["error"], "not ssh's own error text: %r" % h["error"]
    assert took < 8, "ConnectionAttempts=1 + ConnectTimeout 5 must answer in about 5 s, took %.1f s" % took
    calls = k.ssh_calls("e2e-down")
    assert len(calls) == 1 and "ConnectionAttempts=1" in calls[0], calls
    k.base["down_calls"] = len(calls)
    return ev("POST health/e2e-down/check ->", status, "down, error=%r, latency_ms=%s, wall %.1f s (< 15 s deadline)" % (
        h["error"], h["latency_ms"], took), "| ssh calls for e2e-down:", len(calls))


def check_never(k):
    results = {m: click(k, m)[:2] for m in (NEVER, RESTRICTED)}
    for m, (status, body) in results.items():
        assert (status, body) == (403, {"detail": "contact_never"}), (m, status, body)
    h = k.entities()[NEVER]["health"]
    assert h["status"] == "not-monitored" and h["at"] is None and h["history"] == [], h
    spawned = k.ssh_calls(NEVER_ALIAS, lookups=True)
    assert not spawned, "ssh was spawned for the never box: %s" % spawned
    return ev("Check now on never + restricted boxes ->", results, "| entity health", h,
              "| ssh log lines for alias %s: 0 of %d total" % (NEVER_ALIAS, len(k.ssh_calls())))


def scheduler_sweep(k):
    k.cli("add", SENTINEL, BOARD, "none", "--type", "dev", "--contact", "watched")
    rc, out, err = k.c.exec(["hermes", "config", "set", "plugins.entries.horos.settings.health_interval_s", "30"])
    assert rc == 0, err or out

    def hist(m):
        return [e["trigger"] for e in k.entities()[m]["health"]["history"]]

    wait_for(lambda: hist(REMOTE).count("scheduled") >= 2 and "scheduled" in hist(SENTINEL),
             "two scheduled checks of the watched machine and one of the sentinel behind it", 150)
    ents = k.entities()
    assert set(hist(DOWN)) == {"manual"}, "on-request box was swept: %s" % hist(DOWN)
    assert hist(NEVER) == [] and ents[NEVER]["health"]["status"] == "not-monitored", ents[NEVER]["health"]
    assert hist(RESTRICTED) == [], hist(RESTRICTED)
    assert len(k.ssh_calls("e2e-down")) == k.base["down_calls"], "a sweep ssh'd to the on-request box"
    assert not k.ssh_calls(NEVER_ALIAS, lookups=True)
    sent = ents[SENTINEL]["health"]
    assert sent["status"] == "unknown" and "alias" in sent["error"], sent
    return ev("health_interval_s=30 (config; the sweep itself is the scheduler thread started by the gateway route): "
              "watched e2e-remote triggers", hist(REMOTE), "| on-request e2e-down", hist(DOWN), "| never/restricted: none",
              "| sentinel (watched, no alias) ->", sent["status"], "| ssh calls to down/never unchanged")


def event_broadcast(k):
    raise Skip("health.updated goes through hermes_cli.plugin_events.broadcast_plugin_event, which per its docstring is a "
               "logged no-op under `hermes gateway run` (no Desktop client connects to the webapp harness), so there is "
               "no stream to observe; unit tests cover the payload")


def metrics(k):
    status, ctype, text = http_raw(k.c, "GET", API + "/metrics")
    assert status == 200 and ctype.startswith("text/plain; version=0.0.4"), (status, ctype)
    up = {m.group(1): m.group(2) for m in re.finditer(r'^horos_machine_up\{machine="([^"]+)"[^}]*\} (\d)$', text, re.M)}
    assert up.get(REMOTE) == "1" and up.get(DOWN) == "0", up
    assert NEVER not in up and RESTRICTED not in up, "never boxes must have no up sample: %s" % up
    assert 'horos_machine_contact_info{machine="%s",contact="never"} 1' % NEVER in text
    assert re.search(r'^horos_machine_latency_seconds\{machine="e2e-remote"', text, re.M)
    anon = http_raw(k.c, "GET", API + "/metrics", signed_in=False)
    assert anon[0] == 401, anon
    return ev("GET /metrics 200", ctype, "| up samples", up, "| without session ->", anon[0], anon[2][:80])


def entities_json(k):
    status, body = k.c.http("GET", API + "/entities")
    assert status == 200 and body["gated"] is True, (status, str(body)[:200])
    assert body["types"] == ["restricted", "production", "staging", "test", "dev", "prototype"], body["types"]
    e = {x["id"]: x for x in body["entities"]}
    assert (e[REMOTE]["health"]["status"], e[DOWN]["health"]["status"], e[NEVER]["health"]["status"]) == ("up", "down", "not-monitored")
    assert e[RESTRICTED]["console_mode"] == "disabled" and e[RESTRICTED]["agent_actions"] == "none"
    assert e[NEVER]["tagged"] is False and e[REMOTE]["watched"] is True and e[DOWN]["watched"] is False
    assert all(isinstance(x["vault"], list) and "buttons" in x for x in e.values())
    return ev("GET /entities 200:", {i: (x["type"], x["contact"], x["health"]["status"]) for i, x in e.items()})


def report(k):
    data = json.loads(k.cli("report", "--format", "json"))
    rows = {r["machine"]: r for rs in data["boards"].values() for r in rs}
    h = {m: rows[m]["health"] for m in (REMOTE, DOWN, NEVER)}
    assert h[REMOTE]["status"] == "up" and isinstance(h[REMOTE]["latency_ms"], int), h
    assert h[DOWN]["status"] == "down" and h[DOWN]["last_error"].startswith("ssh:"), h
    assert h[NEVER]["status"] == "not-monitored", h
    assert (rows[RESTRICTED]["console_mode"], rows[RESTRICTED]["agent_actions"]) == ("disabled", "none")
    tool = k.tool("hw_report", format="json")
    assert tool["format"] == "json" and {r["machine"] for rs in tool["report"]["boards"].values() for r in rs} == set(rows)
    md = k.cli("report")
    line = {m: next(ln for ln in md.splitlines() if ln.startswith("| %s |" % m)) for m in (REMOTE, DOWN, NEVER)}
    assert md.startswith("# Horos hardware report") and "| up (" in line[REMOTE] and "| down" in line[DOWN] \
        and "not-monitored" in line[NEVER], line
    assert "## Counts by type" in md and "## Unwatched" in md
    assert k.tool("hw_report")["format"] == "md"
    return ev("hw report json health:", h, "| md rows:", list(line.values()))


def steps(k):
    return [("health", "Check now on e2e-remote -> up with latency (real gateway, real session)", check_up),
            ("health", "Check now on e2e-down -> down with ssh's own error, inside the deadline", check_down),
            ("health", "never box -> not-monitored, 403 contact_never, no ssh spawned", check_never),
            ("health", "scheduler sweep checks only watched machines", scheduler_sweep),
            ("health", "health.updated event broadcast observed", event_broadcast),
            ("metrics", "GET /metrics: 200 text/plain 0.0.4, up 1 / 0, 401 without session", metrics),
            ("metrics", "GET /entities JSON carries health, levels and buttons", entities_json),
            ("report", "hw report md + json (CLI and tool) include health and levels", report)]
