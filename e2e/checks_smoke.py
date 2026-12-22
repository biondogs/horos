"""Smoke: the plugin is installed, enabled and registered in a real Hermes; the remote and the signed-in webapp work."""
import json
import time

from e2e.lib import PLUGIN_DIR, PYTHON

INTROSPECT = (
    "import json;from hermes_cli.plugins import get_plugin_manager;from tools.registry import registry;"
    "pm=get_plugin_manager();pm.discover_and_load();"
    "print(json.dumps({'tools':[n for n in registry.get_all_tool_names() if n.startswith('hw_')],"
    "'skills':pm.list_plugin_skills('horos'),'skill_path':str(pm.find_plugin_skill('horos:horos'))}))")
HW_TOOLS = ["hw_add", "hw_board", "hw_contact", "hw_cred_due", "hw_cred_list", "hw_cred_plan", "hw_exec", "hw_list", "hw_lock", "hw_ls", "hw_patch", "hw_proc_kill",
            "hw_proc_poll", "hw_proc_read", "hw_proc_start", "hw_pty_close", "hw_pty_open", "hw_pty_run",
            "hw_pty_screen", "hw_pty_send", "hw_read", "hw_report", "hw_retire", "hw_script", "hw_search",
            "hw_stats", "hw_type", "hw_watch", "hw_write"]


def run(ctx):
    c = ctx.container

    def ok(argv):
        rc, out, err = c.exec(argv)
        assert rc == 0, "%s -> rc=%d\n%s" % (" ".join(argv), rc, (err or out)[-600:])
        return out

    def enable_via_cli():
        assert c.enable_via == "cli", "`hermes plugins enable horos` refused (enable_via=%s): %s" % (
            c.enable_via, c.enable_error.strip()[-600:])
        return "hermes plugins enable horos admitted the plugin"

    def no_dependency_warnings():
        outputs = {}
        for label, argv in (("plugins list", ["hermes", "plugins", "list"]),
                            ("plugins validate", ["hermes", "plugins", "validate", PLUGIN_DIR]),
                            ("discovery", [PYTHON, "-c", INTROSPECT])):
            rc, out, err = c.exec(argv)
            outputs[label] = out + err
        bad = ["%s: %s" % (label, ln.strip()) for label, text in outputs.items() for ln in text.splitlines()
               if "out of sync" in ln or "dependency not installed" in ln.lower()]
        assert not bad, "dependency warnings: %s" % bad
        return "no 'install out of sync' / 'dependency not installed' in %s" % ", ".join(outputs)

    def plugin_enabled():
        out = ok(["hermes", "plugins", "list", "--plain"])
        row = next((ln for ln in out.splitlines() if ln.split() and ln.split()[-1] == "horos"), None)
        assert row and row.split()[0] == "enabled", "horos not enabled: %r" % row
        return " ".join(row.split())

    def manifest_loads_clean():
        rc, out, err = c.exec(["hermes", "plugins", "list"])
        text = out + err + c.logs()
        bad = [ln.strip() for ln in text.splitlines() if "config_keys" in ln or "horos" in ln and "skipping" in ln]
        assert not bad, "manifest entries skipped: %s" % bad
        return "no skipped plugin.yaml entries in plugins list or gateway logs"

    def validate():
        return ok(["hermes", "plugins", "validate", PLUGIN_DIR]).strip().splitlines()[-1]

    def hw_cli():
        out = ok(["hermes", "hw", "list"])
        return out.strip()[:200] or "(empty inventory)"

    def registered():
        info = json.loads(ok([PYTHON, "-c", INTROSPECT]).strip().splitlines()[-1])
        assert sorted(info["tools"]) == HW_TOOLS, "tools: %s" % info["tools"]
        assert info["skills"] == ["horos"], "skills: %s" % info["skills"]
        assert info["skill_path"].endswith("horos/SKILL.md"), info["skill_path"]
        return "tools=%s skill=horos:horos (%s)" % (info["tools"], info["skill_path"])

    def remote_reachable():
        if not c.remote_configured:
            # local mode (no HOROS_E2E_REMOTE): nothing may fabricate a remote, so the alias must not exist
            rc, out, err = c.exec(["ssh", "e2e-remote", "true"], timeout=30)
            assert rc != 0 and "e2e-remote" in err, "local mode fabricated a remote: rc=%d %s" % (rc, err.strip()[-300:])
            return "local mode (no HOROS_E2E_REMOTE): no e2e-remote alias; ssh fails on the unknown host"
        rc, out, err = c.exec(["ssh", "e2e-remote", "true"], timeout=30)
        assert rc == 0, "ssh e2e-remote true -> rc=%d %s" % (rc, err.strip()[-300:])
        return "ssh e2e-remote true -> rc=0"

    def down_unreachable():
        rc, _, err = c.exec(["ssh", "e2e-down", "true"], timeout=30)
        assert rc != 0, "e2e-down must never connect"
        return "ssh e2e-down true -> rc=%d (%s)" % (rc, err.strip()[-120:])

    def login():
        c.login()
        status, body = c.http("GET", "/api/auth/me")
        assert status == 200, "GET /api/auth/me -> %s %s" % (status, body)
        return "signed in via POST /auth/password-login; /api/auth/me -> 200"

    def entities_signed_in():
        status, body = c.http("GET", "/api/plugins/horos/entities")
        assert status == 200, "-> %s %s" % (status, str(body)[:200])
        return "200 %s" % str(body)[:120]

    def entities_anonymous():
        status, body = c.http("GET", "/api/plugins/horos/entities", signed_in=False)
        assert status == 401, "-> %s %s" % (status, str(body)[:200])
        return "401 without a session"

    def entity_health_at(machine):
        status, body = c.http("GET", "/api/plugins/horos/entities")
        assert status == 200, "-> %s %s" % (status, str(body)[:200])
        return next(e["health"]["at"] for e in body["entities"] if e["machine"] == machine)

    def wait_for(predicate, what, timeout_s):
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            value = predicate()
            if value:
                return value
            time.sleep(1)
        raise AssertionError("%s not observed within %ds" % (what, timeout_s))

    def health_interval_honored():
        ok(["hermes", "hw", "add", "sched-m1", "e2e-board", "ssh", "--contact", "watched"])
        ok(["hermes", "hw", "console", "sched-m1", "--kind", "ssh", "--ssh-alias", "e2e-remote"])
        ok(["hermes", "config", "set", "plugins.entries.horos.settings.health_interval_s", "30"])
        first = wait_for(lambda: entity_health_at("sched-m1"), "first scheduled check", 60)
        second = wait_for(lambda: (entity_health_at("sched-m1") or 0) > first and entity_health_at("sched-m1"),
                          "second scheduled check (the 300 s default would not repeat in this window)", 120)
        return "health_interval_s=30 from config.yaml: scheduled check repeated after %.0f s" % (second - first)

    for name, fn in (("hermes plugins enable horos admits the plugin", enable_via_cli),
                     ("plugin listed and enabled", plugin_enabled),
                     ("no dependency warnings (list, validate, discovery)", no_dependency_warnings), ("plugin.yaml loads without skipped entries", manifest_loads_clean),
                     ("plugins validate passes", validate),
                     ("hw CLI works (hermes hw list)", hw_cli),
                     ("29 hw_* tools and horos:horos skill registered", registered),
                     ("remote reachable (ssh e2e-remote true)", remote_reachable),
                     ("e2e-down alias is unreachable", down_unreachable),
                     ("webapp login works", login),
                     ("GET entities with session = 200", entities_signed_in),
                     ("GET entities without session = 401", entities_anonymous),
                     ("health_interval_s from config.yaml is honored by the scheduler", health_interval_honored)):
        ctx.check("smoke", name, fn)
