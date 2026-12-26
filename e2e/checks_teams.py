"""R2-04 T1: team scoping through Hermes' real tool registry, without a remote."""
import json

from e2e.core_support import ev
from e2e.lib import HOME, PYTHON
from e2e.report import Skip

AREA = "teams"
MACHINE_A = "e2e-team-a-box"
MACHINE_B = "e2e-team-b-box"
BOARD_A = "e2e-team-a-hw"
BOARD_B = "e2e-team-b-hw"
TEAM = "e2e-team-a"
PROFILE = "e2e-agent-a"
PROFILE_HOME = HOME + "/profiles/" + PROFILE
KANBAN = "e2e-board-a"
NOTES = "team-a notes reach the agent"

# Dispatch after Hermes loads the plugin, in a fresh process for each caller identity.
DISPATCH = (
    "import json,sys;from hermes_cli.plugins import get_plugin_manager;"
    "from tools.registry import registry;get_plugin_manager().discover_and_load();"
    "r=registry.dispatch('hw_list',{});"
    "print('RESULT'+json.dumps(json.loads(r) if isinstance(r,str) else r))")


def run(ctx):
    c, st = ctx.container, {}

    def require_setup():
        if not st.get("ready"):
            raise Skip("team setup did not establish the requested profile binding")

    def env(profile="", board="", worker=False):
        return ["env", "HERMES_PROFILE=" + profile, "HERMES_KANBAN_BOARD=" + board,
                "HERMES_KANBAN_TASK=" + ("e2e-task" if worker else ""),
                "HERMES_HOME=" + PROFILE_HOME]

    def operator(*args):
        rc, out, err = c.exec(env(PROFILE) + ["hermes", "hw", *args])
        assert rc == 0, "hermes hw %s -> rc=%d %s" % (" ".join(args), rc, (err or out).strip()[-300:])
        return out.strip()

    def caller(profile=None, board=None, worker=False):
        rc, out, err = c.exec(env(profile or "", board or "", worker) + [PYTHON, "-c", DISPATCH])
        line = next((ln for ln in reversed(out.splitlines()) if ln.startswith("RESULT")), None)
        assert line, "real registry dispatch printed no result (rc=%d): %s" % (rc, (err or out)[-1000:])
        return json.loads(line[len("RESULT"):])

    def tool_as(profile, kanban_board, name, **args):
        script = (
            "import json,sys;from hermes_cli.plugins import get_plugin_manager;"
            "from tools.registry import registry;get_plugin_manager().discover_and_load();"
            "r=registry.dispatch(sys.argv[1],json.loads(sys.argv[2]));"
            "print('RESULT'+json.dumps(json.loads(r) if isinstance(r,str) else r))")
        rc, out, err = c.exec(env(profile, kanban_board) + [PYTHON, "-c", script, name, json.dumps(args)])
        line = next((ln for ln in reversed(out.splitlines()) if ln.startswith("RESULT")), None)
        assert line, "%s dispatch printed no result (rc=%d): %s" % (name, rc, (err or out)[-400:])
        return json.loads(line[len("RESULT"):])

    def listed(result):
        rows = result.get("machines")
        assert isinstance(rows, list), "hw_list did not return machines: %s" % result
        return {row["machine"]: row for row in rows}

    def operator_rows():
        return {
            line.split("\t")[0]: {"board": line.split("\t")[1]}
            for line in operator("list").splitlines()
        }

    def setup():
        rc, out, err = c.exec(["hermes", "profile", "create", PROFILE, "--clone", "--no-alias"])
        assert rc == 0, "hermes profile create %s -> rc=%d %s" % (PROFILE, rc, (err or out).strip()[-300:])
        operator("add", MACHINE_A, BOARD_A, "none", "--type", "dev")
        st["machine_a"] = True
        operator("add", MACHINE_B, BOARD_B, "none", "--type", "dev")
        st["machine_b"] = True
        operator("notes", MACHINE_A, NOTES)
        operator("team", "add", TEAM, "--board", BOARD_A, "--kanban", KANBAN, "--agent", PROFILE)
        st["team"] = True
        teams = json.loads(operator("team", "list"))
        team = next((item for item in teams if item["name"] == TEAM), None)
        assert team and team["profiles"] == [PROFILE], "operator CLI saved unexpected team: %s" % teams
        st["ready"] = True
        return ev("operator CLI created two machines on %s/%s, team %s, and notes on %s" %
                  (BOARD_A, BOARD_B, TEAM, MACHINE_A))

    def profile_scope():
        require_setup()
        got = caller(profile=PROFILE)
        rows = listed(got)
        assert set(rows) == {MACHINE_A}, "profile-scoped hw_list returned %s" % sorted(rows)
        assert rows[MACHINE_A].get("notes") == NOTES, "team machine notes missing: %s" % rows[MACHINE_A]
        return ev("fresh Hermes registry process with HERMES_PROFILE=%s lists only %s and its notes" %
                  (PROFILE, MACHINE_A))

    def board_scope():
        require_setup()
        rows = listed(caller(board=KANBAN))
        assert set(rows) == {MACHINE_A}, "kanban-scoped hw_list returned %s" % sorted(rows)
        assert rows[MACHINE_A].get("notes") == NOTES, "team machine notes missing: %s" % rows[MACHINE_A]
        return ev("fresh Hermes registry process with only HERMES_KANBAN_BOARD=%s lists only %s and its notes" %
                  (KANBAN, MACHINE_A))

    def refuse_out_of_scope():
        require_setup()
        expected = "team scope: '%s' is on board '%s'" % (MACHINE_B, BOARD_B)
        audit_path = PROFILE_HOME + "/plugin-data/horos/console-audit.jsonl"
        before_rc, before, _ = c.exec(["sh", "-c", "test -f %s && cat %s || true" % (audit_path, audit_path)])
        got = [tool_as(PROFILE, "", name, **args) for name, args in (
            ("hw_stats", {"machine": MACHINE_B}), ("hw_exec", {"machine": MACHINE_B, "argv": ["true"]}))]
        assert all(expected in r.get("error", "") for r in got), "out-of-scope calls not refused: %s" % got
        after_rc, after, err = c.exec(["cat", audit_path])
        assert after_rc == 0, "cannot read plugin audit log: %s" % err
        lines = after.splitlines()[len(before.splitlines()):]
        records = [json.loads(line) for line in lines if line.strip()]
        refused = [r for r in records if r.get("event") == "team_refused" and r.get("machine") == MACHINE_B]
        assert refused, "no team_refused audit line for %s; new lines=%s" % (MACHINE_B, lines)
        return ev("hw_stats and hw_exec return the team refusal before connection; console-audit.jsonl records team_refused")

    def refuse_board_move():
        require_setup()
        res = tool_as(PROFILE, "", "hw_board", machine=MACHINE_A, board=BOARD_B)
        expected = "team scope:"
        assert expected in res.get("error", "") and BOARD_B in res["error"], res
        rows = operator_rows()
        assert rows[MACHINE_A]["board"] == BOARD_A, "refused move changed board: %s" % rows[MACHINE_A]
        return ev("hw_board refuses moving %s to %s; operator listing confirms it remains on %s" %
                  (MACHINE_A, BOARD_B, BOARD_A))

    def unscoped():
        require_setup()
        rows = listed(caller(profile="e2e-nobody", worker=True))
        assert set(rows) == {MACHINE_A, MACHINE_B}, "caller in no team did not retain unrestricted listing: %s" % rows
        left = listed(caller(profile="e2e-nobody"))
        assert set(left) == {MACHINE_A}, "a leftover HERMES_PROFILE outside a worker lifted the team limit: %s" % sorted(left)
        return ev("a kanban worker pinned to e2e-nobody is in no team and lists both machines; the same name left over in "
                  "another process lifts nothing")

    def cleanup():
        """R2-04 T1: teardown records failures instead of raising."""
        failures = []

        def step(label, fn, key=None):
            try:
                fn()
                if key:
                    st[key] = False
            except Exception as exc:
                failures.append("%s: %s: %s" % (label, type(exc).__name__, exc))

        if st.get("team"):
            step("remove team", lambda: operator("team", "rm", TEAM), "team")
        for machine in (MACHINE_A, MACHINE_B):
            key = "machine_a" if machine == MACHINE_A else "machine_b"
            if st.get(key):
                step("unlock " + machine, lambda m=machine: operator("lock", m, "none"))
                step("retire " + machine, lambda m=machine: operator("retire", m), key)
        if failures:
            ctx.report.fail(AREA, "cleanup", "; ".join(failures))
            return ev("cleanup recorded failures: " + "; ".join(failures))
        return ev("team removed and both machines retired")

    try:
        for name, fn in (
            ("operator CLI creates machines, team and notes", setup),
            ("profile scope lists only team machine with notes", profile_scope),
            ("kanban scope lists only team machine with notes", board_scope),
            ("out-of-scope hw_stats and hw_exec refuse and audit", refuse_out_of_scope),
            ("out-of-scope hw_board destination is refused", refuse_board_move),
            ("caller in no team remains unrestricted", unscoped),
            ("team removed and machines retired", cleanup),
        ):
            ctx.check(AREA, name, fn)
    finally:
        if st.get("team") or st.get("machine_a") or st.get("machine_b"):
            cleanup()
