"""Core: every server-side feature of horos inside the real Hermes container.

Inventory, levels, restricted rules, migrate-contact and import run here; health/metrics/report are in core_health.py
and MCP/skill in core_mcp.py. The suite owns its machines (e2e-* names), runs them in one order, and the last check
retires them and proves the inventory, plugin-data files, ssh config and remote home are back to the start.
"""
import json

from e2e import core_health, core_mcp
from e2e.core_support import BOARD, DATA_DIR, DOWN, INVENTORY, NEVER, NEVER_ALIAS, REMOTE, RESTRICTED, SENTINEL, Core, ev
from e2e.lib import HOME, PLUGIN_DIR, PYTHON

# Spec R2 item 2: level -> (contact, console, agent_actions), the LEVEL_DEFAULTS every record shows.
LEVELS = {"restricted": ("never", "disabled", "none"), "production": ("never", "confirm", "observe"),
          "staging": ("never", "confirm", "observe"), "test": ("never", "confirm", "propose"),
          "dev": ("never", "confirm", "propose"), "prototype": ("never", "confirm", "propose")}
SEED = PLUGIN_DIR + "/examples/seed.yaml"
LEGACY = ("import yaml,pathlib;p=pathlib.Path('%s');d=yaml.safe_load(p.read_text()) or {};"
          "d.setdefault('records',[]).extend([{'machine':'legacy-w','board':'%s','access':'none','watched':True},"
          "{'machine':'legacy-n','board':'%s','access':'none'}]);p.write_text(yaml.safe_dump(d,sort_keys=False))"
          % (INVENTORY, BOARD, BOARD))


def fixture(k):
    k.install_ssh_logger()
    k.base = k.snapshot()
    probe = k.c.exec(["/usr/bin/ssh", "-F", HOME + "/.ssh/config", "e2e-remote", "true"], timeout=30)
    assert probe[0] == 0, "remote unreachable: %s" % probe[2][-200:]
    return ev("ssh logger at /usr/local/bin/ssh, e2e-never alias added; baseline: %d inventory rows, %d data files, "
              "%d remote home entries" % (len(k.base["inventory"].splitlines()), len(k.base["data_files"]),
                                           len(k.base["remote_home"])))


def add_via_cli(k):
    k.cli("add", REMOTE, BOARD, "ssh", "--type", "dev", "--contact", "watched")
    k.cli("console", REMOTE, "--kind", "ssh", "--ssh-alias", "e2e-remote")
    k.cli("add", DOWN, BOARD, "ssh", "--type", "dev", "--contact", "on-request")
    k.cli("console", DOWN, "--kind", "ssh", "--ssh-alias", "e2e-down")
    k.cli("add", RESTRICTED, BOARD, "none", "--type", "restricted")
    got = {m["machine"]: m for m in k.tool("hw_list")["machines"]}
    assert (got[REMOTE]["contact"], got[REMOTE]["watched"], got[REMOTE]["type"]) == ("watched", True, "dev"), got[REMOTE]
    assert (got[DOWN]["contact"], got[DOWN]["watched"]) == ("on-request", False), got[DOWN]
    assert got[RESTRICTED]["contact"] == "never" and got[RESTRICTED]["level"] == "restricted", got[RESTRICTED]
    return ev("hw add via operator CLI; hw_list tool sees", {m: (got[m]["type"], got[m]["contact"]) for m in (REMOTE, DOWN, RESTRICTED)})


def add_via_tool(k):
    res = k.tool("hw_add", machine=NEVER, board=BOARD, access="ssh")
    assert (res["contact"], res["tagged"], res["level"], res["cap"]) == ("never", False, "production", "L0"), res
    k.cli("console", NEVER, "--kind", "ssh", "--ssh-alias", NEVER_ALIAS)
    dup = k.refused("hw_add", "already exists", machine=NEVER, board=BOARD, access="ssh")
    raised = k.refused("hw_add", "hermes hw", machine="e2e-raise", board=BOARD, access="none", contact="watched")
    conn = k.refused("hw_add", "connected", machine="e2e-conn", board=BOARD, access="none", contact="connected")
    assert "e2e-raise" not in k.rows() and "e2e-conn" not in k.rows(), "a refused add left a record"
    return ev("hw_add never box: contact never, untagged=production cap L0; refusals:", dup, "|", raised, "|", conn)


def list_columns(k):
    want = {REMOTE: ("dev", "none", "watched", "confirm", "propose"), DOWN: ("dev", "none", "on-request", "confirm", "propose"),
            NEVER: ("production", "none", "never", "confirm", "observe"),
            RESTRICTED: ("restricted", "none", "never", "disabled", "none")}
    rows = k.rows()
    for m, (typ, lock, contact, console, agent) in want.items():
        r = rows[m]
        assert (r["board"], r["type"], r["lock"], r["contact"], r["console"], r["agent"]) == (BOARD, typ, lock, contact, console, agent), (m, r)
    only = k.cli("list", "--contact", "watched")
    assert REMOTE in only and DOWN not in only, only
    raw = next(ln for ln in k.cli("list").splitlines() if ln.startswith(REMOTE))
    return ev("`hw list` row:", repr(raw), "| --contact watched ->", only.splitlines())


def level_defaults(k):
    for t in LEVELS:
        k.cli("add", "lvl-" + t, BOARD, "none", "--type", t)
    rows, tool = k.rows(), {m["machine"]: m for m in k.tool("hw_list")["machines"]}
    ents = k.entities()
    seen = {}
    for t, (contact, console, agent) in LEVELS.items():
        m = "lvl-" + t
        assert (rows[m]["contact"], rows[m]["console"], rows[m]["agent"]) == (contact, console, agent), (m, rows[m])
        assert (tool[m]["console_mode"], tool[m]["agent_actions"], tool[m]["level"]) == (console, agent, t), tool[m]
        assert (ents[m]["console_mode"], ents[m]["agent_actions"]) == (console, agent), ents[m]
        seen[t] = "console=%s agent=%s" % (console, agent)
    k.retire(*("lvl-" + t for t in LEVELS))
    assert not [m for m in k.rows() if m.startswith("lvl-")], "level fixtures not retired"
    return ev("CLI columns, hw_list tool and /entities JSON agree per level:", seen)


def type_lock_retire(k):
    k.cli("add", "tlr-box", BOARD, "none")
    k.cli("type", "tlr-box", "prototype")
    assert k.rows()["tlr-box"]["type"] == "prototype"
    assert k.tool("hw_lock", machine="tlr-box", lock="frozen")["lock"] == "frozen"
    before = k.root("sha256sum", INVENTORY)
    unlock = k.refused("hw_lock", "hermes hw", machine="tlr-box", lock="none")
    frozen = k.cli_refused("retire", "tlr-box")
    assert k.root("sha256sum", INVENTORY) == before, "a refused unlock or retire changed the inventory"
    k.cli("lock", "tlr-box", "none")
    before = k.root("sha256sum", INVENTORY)
    refusals = [k.refused("hw_type", "hermes hw", machine="tlr-box", type="dev"),
                k.refused("hw_board", "hermes hw", machine="tlr-box", board=BOARD + "-2"),
                k.refused("hw_retire", "hermes hw", machine="tlr-box")]
    assert k.root("sha256sum", INVENTORY) == before, "a refused change by an agent changed the inventory"
    k.cli("retire", "tlr-box")
    assert "tlr-box" not in k.rows()
    k.refused("hw_lock", "unknown machine", machine="tlr-box", lock="frozen")
    return ev("an agent may freeze, not unfreeze:", unlock, "| nor retype, move or retire:", refusals,
              "| CLI: frozen blocks retire:", frozen, "| unlock, then retire ok")


def contact_watch(k):
    k.cli("add", "cw-box", BOARD, "none", "--type", "dev")
    before = k.root("sha256sum", INVENTORY)
    raised = [k.refused("hw_contact", "hermes hw", machine="cw-box", contact="on-request"),
              k.refused("hw_watch", "hermes hw", machine="cw-box", state="on"),
              k.refused("hw_contact", "connected", machine="cw-box", contact="connected")]
    assert k.root("sha256sum", INVENTORY) == before, "a refused raise changed the inventory"
    k.cli("contact", "cw-box", "watched")
    assert k.rows()["cw-box"]["contact"] == "watched"
    assert k.tool("hw_contact", machine="cw-box", contact="on-request")["contact"] == "on-request"
    assert k.tool("hw_watch", machine="cw-box", state="off")["contact"] == "on-request"
    k.cli("watch", "cw-box", "on")
    off = k.tool("hw_watch", machine="cw-box", state="off")
    assert (off["contact"], off["watched"]) == ("never", False), off
    k.cli("retire", "cw-box")
    return ev("an agent may lower contact (watched->on-request, watch off->never), never raise it:", raised)


def restricted_rules(k):
    refusals = [k.refused("hw_contact", "hermes hw", machine=RESTRICTED, contact="watched"),
                k.refused("hw_watch", "hermes hw", machine=RESTRICTED, state="on"),
                k.refused("hw_type", "hermes hw", machine=RESTRICTED, type="dev")]
    assert k.rows()[RESTRICTED] == {"board": BOARD, "type": "restricted", "lock": "none", "contact": "never",
                                    "console": "disabled", "agent": "none", "ssh": "blocked"}, k.rows()[RESTRICTED]
    k.cli("contact", RESTRICTED, "watched")
    assert k.rows()[RESTRICTED]["contact"] == "watched", "operator CLI must be allowed to raise a restricted box"
    k.cli("type", RESTRICTED, "dev")
    assert k.rows()[RESTRICTED]["type"] == "dev"
    k.cli("contact", RESTRICTED, "watched")
    k.cli("type", RESTRICTED, "restricted")
    after = {m["machine"]: m for m in k.tool("hw_list")["machines"]}[RESTRICTED]
    assert (after["contact"], after["watched"], after["type"]) == ("never", False, "restricted"), after
    return ev("agent tools refused:", refusals, "| operator CLI raised+retyped, re-entering restricted dropped contact to never")


def migrate_contact(k):
    rc, out, err = k.c.exec([PYTHON, "-c", LEGACY])
    assert rc == 0, "cannot write the legacy fixture: %s" % err[-300:]
    assert k.rows()["legacy-w"]["contact"] == "never", "a legacy watched flag must grant nothing"
    before = k.root("sha256sum", INVENTORY)
    dry = k.cli("migrate-contact")
    assert "would set legacy-w: contact watched" in dry and "would set legacy-n: contact never" in dry and "dry run" in dry, dry
    assert k.root("sha256sum", INVENTORY) == before, "dry run changed the inventory"
    done = k.cli("migrate-contact", "--write")
    assert "migrated legacy-w: contact watched" in done and "backup: " in done, done
    backup = done.rsplit("backup: ", 1)[1].strip()
    mode = k.root("stat", "-c", "%a", backup).strip()
    assert mode == "600", "backup mode %s" % mode
    assert (k.rows()["legacy-w"]["contact"], k.rows()["legacy-n"]["contact"]) == ("watched", "never")
    again = k.cli("migrate-contact", "--write")
    assert "nothing to migrate" in again, again
    k.retire("legacy-w", "legacy-n")
    k.root("rm", "-f", backup)
    return ev("legacy watched:true record read as never; dry run:", dry.splitlines()[0], "| write:", done.splitlines()[0],
              "| backup mode 600 | second run:", again)


def import_seed(k):
    before = k.cli("list")
    first = k.cli("import", SEED)
    assert first == "imported: example-a, example-b; skipped: none", first
    rows = k.rows()
    assert (rows["example-a"]["type"], rows["example-a"]["contact"], rows["example-a"]["agent"]) == ("test", "never", "propose"), rows["example-a"]
    assert (rows["example-b"]["type"], rows["example-b"]["contact"]) == ("production", "on-request"), rows["example-b"]
    listing = k.cli("list")
    second = k.cli("import", SEED)
    assert second == "imported: nothing; skipped: example-a, example-b", second
    assert k.cli("list") == listing, "second import changed the inventory"
    k.retire("example-a", "example-b")
    assert k.cli("list") == before, "seed fixtures not retired"
    return ev("examples/seed.yaml first run:", first, "| second run:", second)


def cleanup(k):
    k.retire(*(m for m in (SENTINEL, REMOTE, DOWN, NEVER, RESTRICTED) if m in k.rows()))
    k.c.exec(["hermes", "config", "set", "plugins.entries.horos.settings.health_interval_s", "300"])
    k.remove_ssh_logger()
    now = k.snapshot()
    assert now["inventory"] == k.base["inventory"], "inventory differs:\n%s\nvs\n%s" % (now["inventory"], k.base["inventory"])
    assert now["remote_home"] == k.base["remote_home"], "remote home changed: %s -> %s" % (k.base["remote_home"], now["remote_home"])
    created = {"inventory.yaml", "inventory.yaml.lock", "health.json", "health.json.lock",  # the plugin's own first-write files
               "console-audit.jsonl"}
    assert not set(now["data_files"]) - set(k.base["data_files"]) - created, now["data_files"]
    audited = [json.loads(line) for line in k.root("cat", DATA_DIR + "/console-audit.jsonl").splitlines()]
    refused = {line["tool"] for line in audited}
    assert {line["event"] for line in audited} == {"operator_only"}, audited
    assert refused == {"hw_add", "hw_lock", "hw_type", "hw_board", "hw_retire", "hw_contact", "hw_watch"}, refused
    health = k.root("sh", "-c", "cat %s/health.json 2>/dev/null || echo {}" % DATA_DIR)
    assert not [m for m in (SENTINEL, REMOTE, DOWN, NEVER, RESTRICTED) if '"%s"' % m in health], "health.json keeps %s" % health[:200]
    assert k.c.exec(["test", "!", "-e", "/usr/local/bin/ssh"])[0] == 0, "ssh wrapper left behind"
    return ev("before/after identical: inventory (%d rows), remote home (%d entries), data files %s; wrapper and ssh config "
              "restored; health.json holds none of the suite's machines" % (
                  len(now["inventory"].splitlines()), len(now["remote_home"]), now["data_files"]))


def run(ctx):
    k = Core(ctx.container)
    steps = [("inventory", "fixture: ssh call logger, e2e-never alias, baseline snapshot", fixture),
             ("inventory", "add e2e-remote (dev/watched), e2e-down (dev/on-request), restricted box via operator CLI", add_via_cli),
             ("inventory", "hw_add tool adds the never box; bad adds refused", add_via_tool),
             ("inventory", "hw list columns incl. console=/agent= and filters", list_columns),
             ("levels", "LEVEL_DEFAULTS visible per record (CLI, tool, /entities)", level_defaults),
             ("inventory", "type / lock / retire through tools and CLI", type_lock_retire),
             ("inventory", "contact / watch through tools and CLI", contact_watch),
             ("levels", "restricted: agent tools refused, operator CLI allowed, entering drops contact", restricted_rules),
             ("inventory", "migrate-contact dry run, write, backup, idempotent", migrate_contact),
             ("inventory", "import examples/seed.yaml, second run idempotent", import_seed)]
    steps += core_health.steps(k) + core_mcp.steps(k)
    steps.append(("cleanup", "every change undone: before/after snapshot identical", cleanup))
    for area, name, fn in steps:
        ctx.check(area, name, lambda fn=fn: fn(k))
