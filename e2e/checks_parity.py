"""R2-04 P1: operator operations through the signed-in page routes and Hermes' hw CLI."""
import json
import os
import tempfile
from pathlib import Path

import yaml

from e2e.checks_lifecycle import BIN_ENV, PINS, artifact, base_version, pin
from e2e.core_support import BOARD, Core, ev
from e2e.lib import HOME, docker
from e2e.agent_remote import Remote
from e2e.report import Skip

AREA = "parity"
MACHINE = "e2e-parity-box"
SSH_MACHINE = "e2e-parity-ssh"
CLI_MACHINE = "e2e-parity-cli"
ALIAS = "e2e-remote"
MISSING_ALIAS = "e2e-parity-missing"
PROFILE_HOME = HOME + "/config.yaml"
SSH_CONFIG = HOME + "/.ssh/config"
REMOTE_KEYS = ("HOROS_E2E_REMOTE", "HOROS_E2E_KEY", BIN_ENV)
SNAPSHOT = (
    'echo "--- home top"; find ~ -mindepth 1 -maxdepth 1 -printf "%m %f\\n" 2>&1 | sort; '
    'echo "--- ~/.horos"; find ~/.horos -printf "%m %p\\n" 2>&1 | sort; '
    'echo "--- systemd user dir"; find ~/.config/systemd -name "*horos*" -printf "%m %p\\n" 2>&1 | sort; '
    'echo "--- user units"; systemctl --user list-units --all --no-legend "horos*" 2>&1; '
    'systemctl --user list-unit-files --no-legend "horos*" 2>&1; '
    'echo "--- socket dir"; ls -1A "$XDG_RUNTIME_DIR" | grep -i horos; true')


def run(ctx):
    c, k, remote, st = ctx.container, Core(ctx.container), Remote(ctx.container), {}
    entity_path = "/api/plugins/horos/entities"

    def entities():
        status, body = c.http("GET", entity_path)
        assert status == 200, "GET entities -> %s %s" % (status, str(body)[:300])
        return {row["machine"]: row for row in body["entities"]}

    def entity_id(machine):
        row = entities().get(machine)
        assert row, "machine %s missing from /entities" % machine
        return row["id"]

    def require(key):
        if key not in st:
            raise Skip("prerequisite check did not pass (no %s)" % key)
        return st[key]

    def prepare_ssh_config():
        if c.remote_configured:
            return ev("using the harness-provided SSH Host aliases")
        rc, out, _ = c.exec(["test", "-f", SSH_CONFIG])
        st["ssh_config_exists"] = rc == 0
        if st["ssh_config_exists"]:
            saved = c.exec(["cat", SSH_CONFIG])
            assert saved[0] == 0, "cannot save container ssh config: %s" % saved[2]
            st["ssh_config"] = saved[1]
        else:
            st["ssh_config"] = ""
        config = ("Host e2e-remote\n  HostName 192.0.2.1\n  User e2e\n"
                  "Host e2e-down\n  HostName 192.0.2.1\n  User e2e\n")
        with tempfile.NamedTemporaryFile("w", delete=False) as f:
            f.write(config)
            path = f.name
        try:
            docker("cp", path, "%s:%s" % (c.name, SSH_CONFIG))
        finally:
            Path(path).unlink(missing_ok=True)
        rc, out, err = c.exec(["chown", "hermes:hermes", SSH_CONFIG], user="root")
        assert rc == 0, err or out
        return ev("installed disposable e2e-remote/e2e-down Host aliases for local checks")

    def ssh_hosts():
        status, body = c.http("GET", "/api/plugins/horos/ssh-hosts")
        assert status == 200, "GET /ssh-hosts -> %s %s" % (status, body)
        hosts = body.get("hosts")
        expected = {"e2e-remote", "e2e-down"}
        assert isinstance(hosts, list) and expected <= set(hosts), (
            "container literal Host aliases missing %s: %s" % (sorted(expected), hosts))
        st["hosts"] = hosts
        return ev("signed-in GET /ssh-hosts lists container Host aliases %s" % hosts)

    def add_main_machine():
        status, body = c.http("POST", "/api/plugins/horos/machines",
                              {"machine": MACHINE, "board": BOARD, "access": "ssh", "type": "dev",
                               "contact": "on-request", "vault": ["e2e/adopt-key", "e2e/cli-adopt"]})
        assert status == 200, "POST base machine -> %s %s" % (status, body)
        st["main_machine"] = True
        return ev("signed-in route created %s for credential and binding checks" % MACHINE)

    def add_ssh_machine():
        status, body = c.http("POST", "/api/plugins/horos/machines",
                              {"machine": SSH_MACHINE, "board": BOARD, "access": "ssh", "type": "dev",
                               "contact": "on-request", "ssh_alias": ALIAS})
        assert status == 200, "POST machine with ssh_alias -> %s %s" % (status, body)
        st["ssh_machine"] = True
        row = entities()[SSH_MACHINE]
        buttons = row.get("buttons", [])
        assert any(b.get("kind") == "ssh" and b.get("alias") == ALIAS and b.get("enabled") is True
                   for b in buttons), "added row has no enabled SSH Console button: %s" % row
        return ev("route added %s with %s; /entities exposes enabled SSH Console button" % (SSH_MACHINE, ALIAS))

    def patch_clear():
        require("ssh_machine")
        eid = entity_id(SSH_MACHINE)
        status, body = c.http("PATCH", "/api/plugins/horos/machines/" + eid, {"ssh_alias": ""})
        assert status == 200, "PATCH clear ssh_alias -> %s %s" % (status, body)
        row = entities()[SSH_MACHINE]
        buttons = row.get("buttons", [])
        assert not any(b.get("kind") == "ssh" for b in buttons), "SSH button remains after clear: %s" % row
        status, body = c.http("PATCH", "/api/plugins/horos/machines/" + eid,
                              {"ssh_alias": MISSING_ALIAS})
        assert status == 409, "non-Host alias refusal: %s %s" % (status, body)
        return ev("route clears SSH button and refuses non-Host alias (%d)" % status)

    def cli_console():
        k.cli("add", CLI_MACHINE, BOARD, "ssh", "--type", "dev", "--contact", "on-request")
        st["cli_machine"] = True
        k.cli("console", CLI_MACHINE, "--kind", "ssh", "--ssh-alias", ALIAS)
        row = entities()[CLI_MACHINE]
        buttons = row.get("buttons", [])
        assert any(b.get("kind") == "ssh" and b.get("alias") == ALIAS and b.get("enabled") is True
                   for b in buttons), "hw console alias has no enabled button: %s" % row
        k.cli("console", CLI_MACHINE)
        row = entities()[CLI_MACHINE]
        buttons = row.get("buttons", [])
        assert not any(b.get("kind") == "ssh" for b in buttons), "hw console clear retained SSH button: %s" % row
        return ev("hermes hw console sets %s and clears it; /entities confirms both states" % ALIAS)

    def credentials_route():
        require("main_machine")
        eid = entity_id(MACHINE)
        base = "/api/plugins/horos/machines/" + eid + "/credentials"
        status, body = c.http("POST", base, {"id": "route-key", "kind": "ssh-key",
                                             "vault_ref": "e2e/route-key", "purpose": "route created"})
        assert status == 200, "route credential add -> %s %s" % (status, body)
        status, body = c.http("POST", base + "/adopt", {"name": "e2e/adopt-key", "kind": "ssh-key"})
        assert status == 200, "route credential adopt -> %s %s" % (status, body)
        adopted = body["credential"]["id"]
        status, body = c.http("PUT", base + "/" + adopted, {"purpose": "route edited"})
        assert status == 200 and body["credential"]["purpose"] == "route edited", (
            "route credential edit -> %s %s" % (status, body))
        rows = c.http("GET", base)[1]["credentials"]
        assert any(x["id"] == "route-key" for x in rows) and any(x["id"] == adopted for x in rows), rows
        listed = k.cli("cred", "list", MACHINE)
        assert "e2e/route-key" in listed and "e2e/adopt-key" in listed, listed
        st["route_creds"] = True
        return ev("signed-in route add/adopt/edit preserved fake refs; ids route-key/%s" % adopted)

    def credentials_cli():
        require("main_machine")
        k.cli("cred", "add", MACHINE, "cli-key", "--kind", "ssh-key", "--ref", "e2e/cli-key",
              "--purpose", "CLI created")
        k.cli("cred", "adopt", MACHINE, "e2e/cli-adopt", "--kind", "ssh-key")
        k.cli("cred", "edit", MACHINE, "cli-key", "--purpose", "CLI edited", "--ref", "e2e/cli-key-edited")
        rows = c.http("GET", "/api/plugins/horos/machines/" + entity_id(MACHINE) + "/credentials")[1]["credentials"]
        cli = next((x for x in rows if x["id"] == "cli-key"), None)
        adopted = next((x for x in rows if x.get("vault_ref") == "e2e/cli-adopt"), None)
        assert cli and cli["purpose"] == "CLI edited" and cli["vault_ref"] == "e2e/cli-key-edited", rows
        assert adopted, "CLI-adopted credential missing from route: %s" % rows
        return ev("hermes hw cred add/adopt/edit reflected by route; all refs are fake names")

    def check_binding(bound):
        rc, text, err = c.exec(["cat", PROFILE_HOME])
        assert rc == 0, err
        config = yaml.safe_load(text)
        terminal = config.get("terminal") or {}
        backend = terminal.get("backend")
        entries = (config.get("plugins") or {}).get("entries") or {}
        settings = (entries.get("horos") or {}).get("settings") or {}
        target = settings.get("terminal_machine")
        if not bound:
            assert "backend" not in terminal and "terminal_machine" not in settings
        expected = ("horos", MACHINE) if bound else (None, None)
        assert (backend, target) == expected, (backend, target)
        status, body = c.http("GET", "/api/plugins/horos/bindings")
        assert status == 200, status
        for result in (body, json.loads(k.cli("bindings"))):
            row = next(b for b in result["bindings"] if b["profile"] == "default")
            assert (row["backend"], row["machine"]) == expected and row["bound"] is bound, row
        assert ("default" in entities()[MACHINE]["bound_agents"]) == bound

    def binding_route():
        require("main_machine")
        if st.get("config") is None:
            original = c.exec(["cat", PROFILE_HOME])
            assert original[0] == 0, "cannot read Hermes config.yaml: %s" % original[2]
            st["config"] = original[1]
        eid = entity_id(MACHINE)
        status, body = c.http("PUT", "/api/plugins/horos/machines/%s/bindings/default" % eid)
        assert status == 200, "route bind default -> %s %s" % (status, body)
        st["bound"] = True
        check_binding(True)
        return ev("route bound default; config.yaml names horos/%s; /entities bound_agents includes default" % MACHINE)

    def binding_cli():
        require("bound")
        k.cli("unbind", "default")
        check_binding(False)
        k.cli("bind", "default", MACHINE)
        check_binding(True)
        status, body = c.http("DELETE", "/api/plugins/horos/machines/%s/bindings/default" % entity_id(MACHINE))
        assert status == 200, (status, body)
        check_binding(False)
        return ev("CLI unbind/bind and route unbind agree with config.yaml, both binding lists and /entities")

    def policy_log():
        if any(not os.environ.get(name) for name in REMOTE_KEYS):
            missing = [name for name in REMOTE_KEYS if not os.environ.get(name)]
            raise Skip("remote checks require " + ", ".join(missing))
        remote.ok("true")
        if remote.ok("uname -sm").strip() != "Linux x86_64":
            raise Skip("pinned agentd build requires Linux x86_64 remote")
        st["bin"] = artifact(BIN_ENV)
        st["before"] = remote.ok(SNAPSHOT)
        assert "horos-agentd" not in st["before"], "remote already has a Horos agent unit or socket"
        k.cli("add", MACHINE + "-remote", BOARD, "ssh", "--type", "dev", "--contact", "on-request")
        st["remote_machine"] = True
        k.cli("console", MACHINE + "-remote", "--kind", "ssh", "--ssh-alias", ALIAS)
        version = base_version()
        sha = pin(k, c, version, st["bin"], "agentd-parity")
        k.cli("agent", "install", MACHINE + "-remote", "--yes")
        st["installed"] = True
        policy_json = k.cli("agent", "policy", MACHINE + "-remote")
        policy = json.loads(policy_json)
        assert isinstance(policy, dict), policy
        saved = json.loads(k.cli("agent", "policy", MACHINE + "-remote", "--preset", "observe"))
        status, route_policy = c.http("GET", "/api/plugins/horos/machines/%s/agent/policy" %
                                      entity_id(MACHINE + "-remote"))
        assert status == 200 and route_policy.get("policy"), (status, route_policy)
        assert route_policy["policy"] == saved["policy"], (saved, route_policy)
        log = k.cli("agent", "log", MACHINE + "-remote", "--lines", "10")
        assert log.strip(), "hw agent log printed no lines"
        return ev("hw agent policy print/set observe and log --lines 10 work; route reads the saved policy; pin sha %s" %
                  sha[:16])

    def cleanup():
        """R2-04 P1: cleanup records each failure as a FAIL row and never raises."""
        if st.get("cleanup_done"):
            return ev("cleanup already completed")
        failures = []

        def step(label, fn):
            try:
                fn()
            except Exception as exc:
                failures.append("%s: %s: %s" % (label, type(exc).__name__, exc))

        if st.get("installed") and st.get("remote_machine"):
            step("uninstall remote agent", lambda: k.cli("agent", "uninstall", MACHINE + "-remote", "--yes"))
            st["installed"] = False
        if st.get("before") is not None:
            def snapshot_after():
                after = remote.ok(SNAPSHOT)
                assert after == st["before"], "remote snapshot changed:\n--- before\n%s\n--- after\n%s" % (
                    st["before"], after)
            step("remote snapshot before == after", snapshot_after)
        if st.get("config") is not None:
            def restore_config():
                ctx.report.dir.mkdir(parents=True, exist_ok=True)
                path = ctx.report.dir / "parity-config-original.yaml"
                path.write_text(st["config"])
                docker("cp", str(path), "%s:%s" % (c.name, PROFILE_HOME))
                rc, out, err = c.exec(["chown", "hermes:hermes", PROFILE_HOME], user="root")
                assert rc == 0, err or out
            step("restore config.yaml", restore_config)
        if st.get("ssh_config") is not None:
            def restore_ssh_config():
                if st["ssh_config_exists"]:
                    ctx.report.dir.mkdir(parents=True, exist_ok=True)
                    path = ctx.report.dir / "parity-ssh-config-original"
                    path.write_text(st["ssh_config"])
                    docker("cp", str(path), "%s:%s" % (c.name, SSH_CONFIG))
                    rc, out, err = c.exec(["chown", "hermes:hermes", SSH_CONFIG], user="root")
                    assert rc == 0, err or out
                else:
                    rc, out, err = c.exec(["rm", "-f", SSH_CONFIG], user="root")
                    assert rc == 0, err or out
            step("restore ssh config", restore_ssh_config)
        for machine in (MACHINE + "-remote", CLI_MACHINE, SSH_MACHINE, MACHINE):
            if machine == MACHINE + "-remote" and not st.get("remote_machine"):
                continue
            key = {"e2e-parity-ssh": "ssh_machine", "e2e-parity-cli": "cli_machine"}.get(machine)
            if key and not st.get(key):
                continue
            if machine == MACHINE and not st.get("main_machine"):
                continue
            step("retire " + machine, lambda m=machine: k.end(m))
        if st.get("bin") is not None:
            step("remove agent pins", lambda: k.root("rm", "-rf", PINS))
        if failures:
            ctx.report.fail(AREA, "cleanup", "; ".join(failures))
            return ev("cleanup recorded failures: " + "; ".join(failures))
        st["cleanup_done"] = True
        return ev("profile config restored; created machines retired; agent pins removed")

    try:
        for name, fn in (
            ("prepare disposable ssh Host aliases", prepare_ssh_config),
            ("signed-in route lists literal ssh Host aliases", ssh_hosts),
            ("route creates base machine for credentials and binding", lambda: add_main_machine()),
            ("route machine ssh_alias adds enabled Console button", add_ssh_machine),
            ("route clears ssh_alias and refuses non-Host alias", patch_clear),
            ("hermes hw console sets and clears ssh alias", cli_console),
            ("route credential add/adopt/edit", credentials_route),
            ("hermes hw cred add/adopt/edit", credentials_cli),
            ("route bind and config.yaml plus bound_agents", binding_route),
            ("hermes hw bind/unbind and bound_agents", binding_cli),
            ("remote policy/log CLI and route parity; uninstall snapshot", policy_log),
            ("restore profile config and retire machines", cleanup),
        ):
            ctx.check(AREA, name, fn)
    finally:
        cleanup()
