"""R2-04 P1: the page's routes for what was CLI-only (and the CLI for what was page-only).

GET /ssh-hosts, ssh_alias on POST/PATCH /machines, POST /machines/{id}/credentials/adopt, GET /bindings,
PUT/DELETE /machines/{id}/bindings/{profile} and bound_agents on /entities are operator clicks on the other machine
routes' rule: a signed-in browser cookie session only. hw agent policy / hw agent log run the code the policy and log
routes run. Synthetic machines, fake vaults (names only) and the fake daemon; no real hermes is run.
"""

import dataclasses
import json
import shutil
import socket
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import gated_app  # noqa: E402
import test_bindings  # noqa: E402
import test_console  # noqa: E402
from tests.test_sdk_cli import terminal  # noqa: E402
from horos import agent, agent_lifecycle as lc, agent_policy as ap  # noqa: E402
from horos.console import Audit  # noqa: E402
from horos.store import Inventory  # noqa: E402
from tests.fake_agentd import FakeDaemon  # noqa: E402
from starlette.testclient import TestClient  # noqa: E402

API = "/api/plugins/horos"
TOKENS = ({"Authorization": "Bearer tok-alice"}, {"X-Hermes-Session-Token": gated_app.LEGACY_TOKEN})
SHA = "b" * 64


class Base(test_console.Env):
    def setUp(self):
        super().setUp()
        self.c = self.client()
        self.hroot = self.tmp / "hermes root"  # a space in the path on purpose
        test_bindings.write_profile(self.hroot, "default", test_bindings.BOUND)
        test_bindings.write_profile(self.hroot, "coder", {"terminal": {"backend": "local"}, "plugins": {
            "entries": {"horos": {"settings": {"inventory_path": str(self.inv.path)}}}}})
        self.hermes = test_bindings.FakeHermes(self.hroot)
        self.rt.hermes_root, self.rt.hermes_runner = self.hroot, self.hermes

    def refused(self, r, status=409):
        self.assertEqual(r.status_code, status, r.text)
        self.assertIsInstance(r.json()["detail"], str)
        return r.json()["detail"]

    def console_of(self, machine):
        return self.inv.get(machine).get("console")

    def entity(self, entity_id):
        return next(e for e in self.c.get(API + "/entities").json()["entities"] if e["id"] == entity_id)


class Auth(Base):
    def test_every_new_route_needs_a_signed_in_browser_session(self):
        self.inv.add("box-v", "board-x", "ssh", vault=["ref-v"])
        calls = (("GET", "/ssh-hosts", None), ("GET", "/bindings", None),
                 ("PUT", "/machines/box-a/bindings/coder", None), ("DELETE", "/machines/box-a/bindings/default", None),
                 ("POST", "/machines/box-v/credentials/adopt", {"name": "ref-v", "kind": "token"}),
                 ("POST", "/machines", {"machine": "box-z", "board": "b", "access": "ssh", "ssh_alias": "box-a"}),
                 ("PATCH", "/machines/box-a", {"ssh_alias": ""}), ("PATCH", "/machines/box-a", {"agent_ssh": "allowed"}))
        anon = self.client(user=None)
        for method, path, body in calls:
            with self.subTest(method=method, path=path):
                self.assertEqual(anon.request(method, API + path, json=body).status_code, 401)
                for headers in TOKENS:
                    for c in (anon, self.c):
                        r = c.request(method, API + path, json=body, headers=headers)
                        self.assertEqual(self.refused(r, 403), "console_requires_cookie_session")
        self.assertEqual(self.hermes.calls, [])
        self.assertEqual(self.console_of("box-a")["ssh_alias"], "box-a")
        self.assertEqual(self.inv.get("box-a")["agent_ssh"], "blocked")
        self.assertEqual(self.inv.get("box-v")["credentials"], [])
        self.assertEqual([r["machine"] for r in self.inv.list() if r["machine"] == "box-z"], [])


class SshAlias(Base):
    def test_alias_is_visible_for_edit_even_when_console_is_hidden(self):
        self.inv.add("quiet", "board-x", "ssh", contact="never",
                     console={"kinds": ["ssh"], "ssh_alias": "box-b"})
        row = self.entity("quiet")
        self.assertEqual(row["buttons"], [])
        self.assertEqual(row["ssh_alias"], "box-b")

    def test_ssh_hosts_lists_the_literal_hosts_of_the_gateway_ssh_config(self):
        r = self.c.get(API + "/ssh-hosts")
        self.assertEqual((r.status_code, r.json()), (200, {"hosts": ["box-a", "box-b", "box-c", "box-d"]}))  # not "Host *"

    def test_add_with_an_alias_gives_an_enabled_console_button(self):
        r = self.c.post(API + "/machines", json={"machine": "box-n2", "board": "board-x", "access": "ssh",
                                                 "contact": "on-request", "ssh_alias": "box-b"})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(self.console_of("box-n2"), {"kinds": ["ssh"], "ssh_alias": "box-b"})
        self.assertEqual(self.entity(r.json()["id"])["buttons"], [{"kind": "ssh", "alias": "box-b", "enabled": True}])

    def test_add_without_an_alias_has_no_console(self):
        r = self.c.post(API + "/machines", json={"machine": "box-n3", "board": "board-x", "access": "ssh"})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertFalse(self.console_of("box-n3"))
        r = self.c.post(API + "/machines", json={"machine": "box-n4", "board": "board-x", "access": "ssh", "ssh_alias": ""})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertFalse(self.console_of("box-n4"))

    def test_add_with_an_alias_that_is_not_a_host_is_refused_and_adds_nothing(self):
        r = self.c.post(API + "/machines", json={"machine": "box-n5", "board": "board-x", "access": "ssh",
                                                 "ssh_alias": "not-a-host"})
        self.assertIn("not a Host", self.refused(r))
        self.assertNotIn("box-n5", [x["machine"] for x in self.inv.list()])

    def test_edit_sets_the_alias_and_keeps_the_url_console(self):
        r = self.c.patch(API + "/machines/box-u", json={"ssh_alias": "box-c"})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(self.console_of("box-u"), {"kinds": ["ssh", "url"], "ssh_alias": "box-c",
                                                    "url": "https://u.example.invalid/"})
        self.assertEqual([b["kind"] for b in self.entity("box-u")["buttons"]], ["ssh", "url"])

    def test_edit_with_an_empty_alias_clears_the_ssh_console_only(self):
        r = self.c.patch(API + "/machines/box-w", json={"ssh_alias": ""})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(self.console_of("box-w"), {"kinds": ["url"], "url": "https://console.example.invalid/x"})
        r = self.c.patch(API + "/machines/box-a", json={"ssh_alias": ""})
        self.assertEqual(self.console_of("box-a"), {"kinds": []})
        self.assertEqual(self.entity("box-a")["buttons"], [])

    def test_edit_with_an_alias_that_is_not_a_host_changes_nothing(self):
        r = self.c.patch(API + "/machines/box-a", json={"ssh_alias": "not-a-host", "notes": "changed"})
        self.assertIn("not a Host", self.refused(r))
        self.assertEqual((self.console_of("box-a")["ssh_alias"], self.inv.get("box-a")["notes"]), ("box-a", ""))

    def test_a_frozen_machine_refuses_an_alias_edit(self):
        self.refused(self.c.patch(API + "/machines/box-f", json={"ssh_alias": "box-a"}))
        self.assertEqual(self.console_of("box-f")["ssh_alias"], "box-d")


class CredAdopt(Base):
    def test_partial_rotation_edit_preserves_schedule_and_can_clear_expiry(self):
        base = API + "/machines/box-v/credentials"
        added = self.c.post(base, json={"kind": "token", "id": "ci", "vault_ref": "deploy-token",
                                        "interval_days": 90, "warn_days": 10, "expires": "2027-03-01"})
        self.assertEqual(added.status_code, 200, added.text)
        edited = self.c.put(base + "/ci", json={"warn_days": 5})
        self.assertEqual(edited.status_code, 200, edited.text)
        self.assertEqual(self.inv.get("box-v")["credentials"][0]["rotation"], {"interval_days": 90, "warn_days": 5})
        self.refused(self.c.put(base + "/ci", json={"interval_days": 5}))
        cleared = self.c.put(base + "/ci", json={"expires": ""})
        self.assertEqual(cleared.status_code, 200, cleared.text)
        row = self.c.get(base).json()["credentials"][0]
        self.assertEqual((row["expires"], row["interval_days"], row["warn_days"]), (None, 90, 5))

    def setUp(self):
        super().setUp()
        self.inv.add("box-v", "board-x", "ssh", vault=["deploy-token", "login-key"])

    def adopt(self, **body):
        return self.c.post(API + "/machines/box-v/credentials/adopt", json=body)

    def test_adopt_promotes_a_vault_name_to_a_credential(self):
        r = self.adopt(name="login-key", kind="ssh-key")
        self.assertEqual(r.status_code, 200, r.text)
        cred = r.json()["credential"]
        self.assertEqual((cred["id"], cred["kind"], cred["vault_ref"], cred["machine"]),
                         ("login-key", "ssh-key", "login-key", "box-v"))
        self.assertEqual([c["id"] for c in self.c.get(API + "/machines/box-v/credentials").json()["credentials"]], ["login-key"])
        self.assertEqual(self.inv.get("box-v")["vault"], ["deploy-token", "login-key"])  # the name stays in the vault list

    def test_adopt_with_an_id(self):
        r = self.adopt(name="deploy-token", kind="token", id="ci")
        self.assertEqual((r.status_code, r.json()["credential"]["id"]), (200, "ci"))

    def test_adopt_refusals_are_conflicts(self):
        self.assertIn("vault refs", self.refused(self.adopt(name="not-a-ref", kind="token")))
        self.assertEqual(self.adopt(name="login-key", kind="ssh-key").status_code, 200)
        self.assertIn("already exists", self.refused(self.adopt(name="login-key", kind="ssh-key")))
        self.refused(self.c.post(API + "/machines/nope/credentials/adopt", json={"name": "x", "kind": "token"}))
        self.assertEqual(self.c.post(API + "/machines/box-v/credentials/adopt", json={"name": "x"}).status_code, 422)


class AgentSsh(Base):
    """PATCH agent_ssh: the operator lets agents ssh to one machine."""

    def patch(self, machine="box-a", **body):
        return self.c.patch(API + "/machines/" + machine, json=body)

    def test_patch_sets_it_the_rows_show_it_and_the_change_is_audited(self):
        self.assertEqual(self.entity("box-a")["agent_ssh"], "blocked")
        r = self.patch(agent_ssh="allowed")
        self.assertEqual((r.status_code, r.json()["agent_ssh"], self.entity("box-a")["agent_ssh"]), (200, "allowed", "allowed"), r.text)
        (line,) = self.audit_lines()
        self.assertEqual((line["event"], line["machine"], line["old"], line["new"], line["who"]["user_id"]),
                         ("agent_ssh_set", "box-a", "blocked", "allowed", "alice"))

    def test_it_applies_after_lock_and_type_of_the_same_edit(self):
        self.assertEqual(self.patch("box-f", lock="none", agent_ssh="allowed").json()["agent_ssh"], "allowed")
        self.inv.add("box-r", "board-x", "ssh", type="restricted")
        self.assertEqual(self.patch("box-r", type="dev", agent_ssh="allowed").json()["agent_ssh"], "allowed")

    def test_a_frozen_or_restricted_machine_and_a_bad_value_are_refused(self):
        self.assertIn("frozen", self.refused(self.patch("box-f", agent_ssh="allowed")))
        self.assertIn("restricted", self.refused(self.patch(type="restricted", contact="never", agent_ssh="allowed")))
        self.refused(self.patch("box-w", agent_ssh="allowed", notes="x" * 4097))  # a refused edit opens nothing
        for bad in ("yes", "Allowed", True, ""):
            self.assertEqual(self.patch(agent_ssh=bad).status_code, 422)
        self.assertEqual({r["agent_ssh"] for r in self.inv.list()}, {"blocked"})
        self.assertEqual(self.audit_lines(), [])


class Bindings(Base):
    def test_old_binding_can_be_removed_without_sharing_the_inventory(self):
        test_bindings.write_profile(self.hroot, "coder", test_bindings.BOUND)
        r = self.c.delete(API + "/machines/box-a/bindings/coder")
        self.assertEqual((r.status_code, r.json()["bound"]), (200, False))
        self.assertEqual(self.entity("box-a")["bound_agents"], ["default"])

    def test_profile_cannot_share_itself_for_a_bind_click(self):
        test_bindings.write_profile(self.hroot, "coder", {"plugins": {"entries": {"horos": {
            "settings": {"shared_with": ["coder"]}}}}})
        detail = self.refused(self.c.put(API + "/machines/box-a/bindings/coder"))
        self.assertIn("plugins.entries.horos.settings.shared_with", detail)
        self.assertEqual(self.hermes.calls, [])

    def test_get_lists_every_profile_and_entities_carry_bound_agents(self):
        r = self.c.get(API + "/bindings")
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["bindings"], [
            {"profile": "default", "backend": "horos", "machine": "box-a", "bound": True},
            {"profile": "coder", "backend": "local", "machine": None, "bound": False}])
        self.assertEqual(self.entity("box-a")["bound_agents"], ["default"])
        self.assertEqual(self.entity("box-w")["bound_agents"], [])

    def test_put_binds_through_hermes_and_audits(self):
        r = self.c.put(API + "/machines/box-w/bindings/coder")
        self.assertEqual((r.status_code, r.json()),
                         (200, {"profile": "coder", "machine": "box-w", "backend": "horos", "bound": True}))
        self.assertEqual(self.hermes.calls[0], ["hermes", "-p", "coder", "config", "set", "terminal.backend", "horos"])
        self.assertEqual(self.entity("box-w")["bound_agents"], ["coder"])
        line = json.loads(self.rt.audit().path.read_text().splitlines()[-1])
        self.assertEqual((line["event"], line["profile"], line["machine"], line["who"]["user_id"]),
                         ("agent_bound", "coder", "box-w", "alice"))

    def test_delete_unbinds_and_audits(self):
        r = self.c.delete(API + "/machines/box-a/bindings/default")
        self.assertEqual((r.status_code, r.json()["bound"]), (200, False))
        self.assertEqual(self.hermes.calls[0], ["hermes", "-p", "default", "config", "unset", "terminal.backend"])
        self.assertEqual(self.entity("box-a")["bound_agents"], [])
        line = json.loads(self.rt.audit().path.read_text().splitlines()[-1])
        self.assertEqual((line["event"], line["profile"], line["machine"]), ("agent_unbound", "default", "box-a"))

    def test_unknown_profile_or_machine_and_a_wrong_machine_are_refused_without_running_hermes(self):
        for method, path in (("PUT", "/machines/box-a/bindings/nope"), ("PUT", "/machines/nope/bindings/coder"),
                             ("DELETE", "/machines/box-w/bindings/default"), ("DELETE", "/machines/box-a/bindings/coder"),
                             ("DELETE", "/machines/box-a/bindings/nope")):
            with self.subTest(method=method, path=path):
                self.refused(self.c.request(method, API + path))
        self.assertEqual(self.hermes.calls, [])

    def test_a_hermes_failure_is_a_conflict_with_its_text(self):
        self.rt.hermes_runner = test_bindings.FakeHermes(self.hroot, fail_on=1)
        self.assertIn("boom", self.refused(self.c.put(API + "/machines/box-w/bindings/coder")))


class AgentCli(unittest.TestCase):
    """hw agent policy / hw agent log against the same fake daemon the routes use; one inventory, one env."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="horos p1 "))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.inv = Inventory(self.tmp / "inventory.yaml")
        self.daemons, self.spawned = [], []

        def spawn(argv):  # a fresh fake daemon per bridge: one fake serves one connection
            self.spawned.append(argv)
            daemon = FakeDaemon(SHA)
            daemon.start()
            self.daemons.append(daemon)
            r, w, closer = daemon.client_files()
            return agent.Connection(r, w, closer)

        (self.tmp / "ssh_config").write_text("Host box-a\n")
        self.ssh = mock.Mock(side_effect=AssertionError("unexpected remote command"))
        self.env = lc.LifecycleEnv(str(self.tmp / "ssh_config"), frozenset({"box-a"}), self.tmp / "agentd",
                                   Audit(self.tmp / "console-audit.jsonl"), {"user_id": "op", "provider": "test"},
                                   ssh=self.ssh, spawn=spawn, heartbeat_s=1)
        api = gated_app.load_plugin_api()
        rt = api.reset_runtime()
        rt.inventory_path, rt.data_dir = self.inv.path, self.tmp
        rt.agent_env = lambda who: self.env
        self.asgi, _app, _t = gated_app.make_app(api)
        self.web = TestClient(self.asgi, base_url="http://testserver")
        self.web.cookies.set(gated_app.COOKIE, "tok-alice")
        self.base = "/api/plugins/horos/machines/box-a/agent"
        self.inv.add("box-a", "board-x", "ssh", type="staging", console={"kinds": ["ssh"], "ssh_alias": "box-a"})
        self.inv.set_agent("box-a", {"state": "installed", "version": "0.1.0", "sha256": SHA,
                                     "target": "x86_64-unknown-linux-musl",
                                     "bin": f"/home/u/.horos/agentd/0.1.0-{SHA[:8]}/horos-agentd",
                                     "unit": "user", "run_as": "u", "policy": ap.preset_policy("staging")})
        self.inv.set_contact("box-a", "connected", operator=True)
        self.cli = test_bindings.hw_cli(self, self.inv.path)
        patcher = mock.patch.object(lc, "make_env", return_value=self.env)
        patcher.start()
        self.addCleanup(patcher.stop)

    def requests(self, method):
        return [x for d in self.daemons for x in d.requests if x["method"] == method]

    def test_cli_lists_jobs_and_names_what_an_upgrade_ends_before_it_does(self):
        self.inv.set_agent("box-a", {"policy": ap.preset_policy("dev")})
        real, job = FakeDaemon._job, {"handle": "exec-1", "name": None, "argv": ["make", "all"], "pid": 7, "running": True,
                                      "exit_code": None, "signal": None, "duration_ms": 61_000}
        done = {**job, "handle": "proc-2", "argv": None, "running": False, "exit_code": 3}
        jobs = {"exec-1": job, "proc-2": done}

        def handle(daemon, req, inner=FakeDaemon.handle):
            daemon.procs, daemon.ptys = dict.fromkeys(jobs), {"pty-1": {"params": {"name": "shell"}, "closed": False,
                                                                        "seq": 0, "pid": 9}}
            return inner(daemon, req)

        upgraded = []

        def upgrade(life, machine, unit="auto"):
            upgraded.append(machine)
            return {"version": "0.3.0", "unit": "user", "run_as": "u"}

        with mock.patch.object(FakeDaemon, "handle", handle), mock.patch.object(lc.Lifecycle, "upgrade", upgrade), \
                mock.patch.object(FakeDaemon, "_job", lambda _s, _p, h: jobs[h]):
            rc, out = self.cli("agent", "jobs", "box-a")
            self.assertEqual((rc, out.splitlines()), (0, ["exec-1\tjob\trunning\t61 s\tmake all", "proc-2\tjob\texit 3\t61 s\tpid 7",
                                                          "pty-1\tterminal\topen\tidle 0 s\tshell"]))
            rc, out = self.cli("agent", "upgrade", "box-a", "--yes")
            self.assertEqual((rc, out.splitlines()), (0, ["ends on box-a:", "  job exec-1: make all, running 61 s",
                                                          "  terminal pty-1: shell", "upgraded box-a: 0.3.0 (user unit, run as u)"]))
            rc, out = self.cli("agent", "upgrade", "box-a", ui=terminal("n"))
            self.assertEqual((rc, "job exec-1" in out, upgraded), (1, True, ["box-a"]))
        self.assertIs(FakeDaemon._job, real)
        with mock.patch.object(lc.Lifecycle, "upgrade", upgrade), \
                mock.patch.object(agent, "open_session", side_effect=agent.BridgeDown("ssh is down")):
            rc, out = self.cli("agent", "upgrade", "box-a", "--yes")  # a job list that cannot be had stops nothing
        self.assertEqual((rc, out.splitlines()[0]), (0, "could not list what runs on box-a: ssh is down"))

    def test_a_daemon_that_never_answers_or_an_ssh_that_fails_does_not_stop_an_upgrade(self):
        a, b = socket.socketpair()
        self.addCleanup(b.close)
        silent = agent.Connection(a.makefile("rb"), a.makefile("wb"), lambda: a.shutdown(socket.SHUT_RDWR))
        for spawn, why in ((lambda argv: silent, "no answer within 0.2 s"), (mock.Mock(side_effect=OSError("no ssh")), "no ssh")):
            env = dataclasses.replace(self.env, spawn=spawn)
            with self.subTest(why), mock.patch.object(lc, "make_env", return_value=env), mock.patch.object(agent, "ANSWER_S", 0.2), \
                    mock.patch.object(lc.Lifecycle, "upgrade", return_value={"version": "0.3.0", "unit": "user", "run_as": "u"}):
                rc, out = self.cli("agent", "upgrade", "box-a", "--yes")
                self.assertEqual((rc, out.splitlines()), (0, [f"could not list what runs on box-a: {why}",
                                                              "upgraded box-a: 0.3.0 (user unit, run as u)"]))
        self.assertTrue(silent.broken)

    def test_install_rechecks_the_destination_after_the_prompt(self):
        self.inv.set_agent("box-a", {"state": "failed"})
        Path(self.env.cfg).write_text("Host box-a\n  User operator\n  HostName 192.0.2.1\n  Port 2201\n")
        target = agent.destination(self.env.cfg, "box-a")

        def confirm(prompt):
            self.assertIn("via box-a (operator@192.0.2.1:2201)", prompt)
            self.assertNotIn(target, prompt)
            Path(self.env.cfg).write_text("Host box-a\n  User other\n")
            return "y"

        rc, out = self.cli("agent", "install", "box-a", ui=mock.Mock(ask=confirm))
        self.assertEqual((rc, out), (1, "hw: destination_changed\n"))
        self.ssh.assert_not_called()

    def test_preview_resolves_address_and_digest_in_one_pass(self):
        Path(self.env.cfg).write_text("Host box-a\n  User operator\n  HostName 192.0.2.1\n  Port 2201\n")
        target = agent.destination(self.env.cfg, "box-a")
        with mock.patch.object(agent.subprocess, "run", wraps=agent.subprocess.run) as run:
            preview = self.web.get(self.base + "/status").json()
        self.assertEqual((preview["address"], preview["destination"]), ("operator@192.0.2.1:2201", target))
        self.assertEqual(run.call_count, 1)

    def test_missing_and_unlisted_aliases_keep_setup_advice_on_both_surfaces(self):
        self.inv.set_agent("box-a", {"state": "failed"})
        for alias in (None, "box-b"):
            self.inv.set_console("box-a", ["ssh"] if alias else [], alias)
            rc, out = self.cli("agent", "install", "box-a", "--yes")
            self.assertEqual(rc, 1)
            self.assertIn("hw console <machine> --kind ssh", out)
            for r in (self.web.get(self.base + "/status"), self.web.post(self.base + "/install", json={"confirm": True})):
                self.assertEqual(r.status_code, 409)
                self.assertIn("hw console <machine> --kind ssh", r.json()["detail"])
        self.ssh.assert_not_called()

    def test_unresolved_cli_explains_the_config_but_routes_keep_the_token(self):
        Path(self.env.cfg).write_text("Host box-a\n  Port invalid\n")
        rc, out = self.cli("agent", "install", "box-a", "--yes")
        self.assertEqual(rc, 1)
        self.assertIn("ssh could not resolve", out)
        self.assertIn("check", out)
        self.assertIn("config", out)
        r = self.web.get(self.base + "/status")
        self.assertEqual((r.status_code, r.json()), (409, {"detail": "destination_unresolved"}))
        self.ssh.assert_not_called()

    def test_unresolvable_offline_credential_plan_is_a_cli_error_not_a_traceback(self):
        self.inv.cred_add("box-a", {"id": "login", "kind": "ssh-key", "vault_ref": "horos/login"})
        with mock.patch.object(lc.SshRunner, "config_file", return_value=self.tmp / "missing"):
            rc, out = self.cli("cred", "plan", "box-a", "login", "--offline")
        self.assertEqual(rc, 1)
        self.assertIn("ssh could not resolve", out)
        self.assertNotIn("Traceback", out)

    def test_policy_settlement_does_not_follow_a_redirect_after_install(self):
        life = lc.Lifecycle(self.inv, self.env, confirmed=agent.destination(self.env.cfg, "box-a"))
        Path(self.env.cfg).write_text("Host box-a\n  User other\n")
        with self.assertLogs("horos.agent", "WARNING") as warnings:
            life._settle("box-a")
        self.assertIn("destination_changed", warnings.output[0])
        self.assertEqual(self.spawned, [])

    def test_page_refuses_missing_or_redirected_destinations_before_any_change(self):
        preview = self.web.get(self.base + "/status").json()
        self.assertEqual(preview["ssh_alias"], "box-a")
        self.assertRegex(preview["destination"], "^[0-9a-f]{64}$")
        Path(self.env.cfg).write_text("Host box-a\n  Port 2222\n")
        for action in ("install", "upgrade", "uninstall", "../retire"):
            for fields in ({}, {"destination": preview["destination"]}):
                with self.subTest(action=action, fields=fields):
                    r = self.web.post(f"{self.base}/{action}", json={"confirm": True, **fields})
                    self.assertEqual((r.status_code, r.json()), (409, {"detail": "destination_changed"}))
        self.ssh.assert_not_called()
        self.assertEqual(self.inv.get("box-a")["agent"]["state"], "installed")

    def test_cli_and_route_install_with_the_unit_asked_for_and_refuse_an_unknown_one(self):
        asked = []

        def install(life, machine, unit="auto"):
            asked.append(unit)
            return {"version": "0.2.0", "unit": unit, "run_as": "u", "linger_enabled": unit == "user"}

        self.inv.set_agent("box-a", {"state": "failed"})
        self.web.get(self.base + "/policy")  # the routes load their own copy of the package on first use
        route = sys.modules["horos_dash_pkg.agent_lifecycle"].Lifecycle
        with mock.patch.object(lc.Lifecycle, "install", install), mock.patch.object(route, "install", install):
            rc, out = self.cli("agent", "install", "box-a", "--yes", "--unit", "background")
            self.assertEqual((rc, out), (0, "installed box-a: 0.2.0 (background, run as u)\n"))
            rc, out = self.cli("agent", "install", "box-a", "--yes", "--unit", "user")
            self.assertEqual((rc, out.splitlines()[0]), (0, "installed box-a: 0.2.0 (user unit, run as u)"))
            self.assertIn("linger", out.splitlines()[1])
            with self.assertRaises(SystemExit):
                self.cli("agent", "install", "box-a", "--yes", "--unit", "cron")
            target = self.web.get(self.base + "/status").json()["destination"]
            r = self.web.post(self.base + "/install", json={"confirm": True, "unit": "background", "destination": target})
            self.assertEqual((r.status_code, r.json()["unit"]), (200, "background"))
            self.assertEqual(self.web.post(self.base + "/install", json={"confirm": True, "unit": "cron"}).status_code, 422)
        self.assertEqual(asked, ["background", "user", "background"])

    def test_policy_without_a_flag_prints_what_the_get_route_returns(self):
        rc, out = self.cli("agent", "policy", "box-a")
        self.assertEqual(rc, 0, out)
        self.assertEqual(json.loads(out), self.web.get(self.base + "/policy").json())
        self.assertEqual(json.loads(out)["preset"], "observe")

    def test_policy_preset_stores_and_pushes_like_the_put_route(self):
        rc, out = self.cli("agent", "policy", "box-a", "--preset", "full")
        self.assertEqual(rc, 0, out)
        cli_out = json.loads(out)
        self.assertEqual((cli_out["saved"], cli_out["pushed"], cli_out["preset"]), (True, True, "full"))
        self.assertEqual(self.inv.get("box-a")["agent"]["policy"], ap.preset_policy("test"))
        self.assertEqual(self.requests("sys.set_policy")[0]["params"]["policy"], ap.preset_policy("test"))
        self.assertEqual(self.web.put(self.base + "/policy", json={"preset": "full", "confirm": True}).json(), cli_out)

    def test_policy_file_validates_and_stores(self):
        edited = {**ap.preset_policy("staging"), "groups": {**ap.preset_policy("staging")["groups"], "pty": True}}
        good = self.tmp / "my policy.json"  # a space in the path on purpose
        good.write_text(json.dumps(edited))
        rc, out = self.cli("agent", "policy", "box-a", "--file", str(good))
        self.assertEqual((rc, json.loads(out)["policy"]), (0, edited), out)
        self.assertEqual(self.inv.get("box-a")["agent"]["policy"], edited)

    def test_policy_refusals_exit_1_and_store_nothing(self):
        before = self.inv.get("box-a")["agent"]["policy"]
        bad = self.tmp / "bad.json"
        bad.write_text(json.dumps({"preset": "bogus"}))
        for argv in (("--file", str(bad)), ("--file", str(self.tmp / "missing.json")),
                     ("--file", str(bad), "--preset", "full")):
            with self.subTest(argv=argv):
                rc, out = self.cli("agent", "policy", "box-a", *argv)
                self.assertEqual(rc, 1, out)
                self.assertIn("hw:", out)
        self.assertEqual(self.inv.get("box-a")["agent"]["policy"], before)
        self.assertEqual(self.cli("agent", "policy", "nope")[0], 1)

    def test_log_prints_the_daemon_tail_the_get_route_returns(self):
        rc, out = self.cli("agent", "log", "box-a", "--lines", "7")
        self.assertEqual(rc, 0, out)
        routed = self.web.get(self.base + "/log?lines=7").json()["lines"]
        self.assertEqual(out.splitlines(), [e if isinstance(e, str) else json.dumps(e, sort_keys=True) for e in routed])
        self.assertEqual(len(routed), 7)
        tail = self.requests("sys.log_tail")
        self.assertEqual(tail[0]["params"], {"lines": 7})
        self.assertEqual(tail[0]["ctx"]["caller"]["kind"], "operator")

    def test_log_lines_out_of_range_and_a_machine_not_connected_exit_1_without_a_daemon_call(self):
        spawned = len(self.spawned)
        for n in ("0", "501"):
            self.assertEqual(self.cli("agent", "log", "box-a", "--lines", n)[0], 1)
        self.inv.add("box-b", "board-x", "ssh", type="staging", contact="on-request")
        self.inv.set_agent("box-b", {"state": "installed", "version": "0.1.0", "sha256": SHA})
        rc, out = self.cli("agent", "log", "box-b")
        self.assertEqual(rc, 1)
        self.assertIn("connected", out)
        self.assertEqual(len(self.spawned), spawned)


if __name__ == "__main__":
    unittest.main()
