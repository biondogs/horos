"""Per-agent permissions: the file, its enforcement on every agent path, and the page's routes."""

import json
import stat
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import horos  # noqa: E402
import test_console  # noqa: E402
from horos import agent_tools, permissions, ssh_guard, terminal_backend  # noqa: E402
from horos.agent import RpcFailure  # noqa: E402
from horos.agent_policy import GROUPS, preset_named  # noqa: E402
from horos.store import HorosError  # noqa: E402
from tests import test_teams  # noqa: E402
from tests.test_agent_tools import ALIAS, Rig, agent_block  # noqa: E402

API = "/api/plugins/horos"


class Base(test_teams.Base):
    def setUp(self):
        super().setUp()
        self.rig = Rig()
        agent_tools.configure(inventory=self.inv, env=self.rig.env())
        self.perms = permissions.Permissions()
        for name in ("m1", "m2"):
            self.inv.add(name, "b", "ssh", "dev", console={"kinds": ["ssh"], "ssh_alias": ALIAS})
            self.inv.set_agent(name, agent_block("dev"))
            self.inv.set_contact(name, "connected", operator=True)

    def call(self, name, **args):
        return json.loads(agent_tools.HANDLERS[name](args))

    def sent(self):
        return [r["method"] for d in self.rig.daemons for r in d.requests if not r["method"].startswith("sys.")]


class FileTests(Base):
    def test_a_machine_entry_wins_over_the_agents_own_which_wins_over_the_defaults(self):
        self.perms.change("pa", {"exec": False, "oob_power": True})
        self.perms.change("pa", {"exec": True, "oob_power": False}, "m1")
        agents = self.perms.load()
        for machine, exec_, power in (("m1", True, False), ("m2", False, True)):
            got = permissions.effective(agents, "pa", machine)
            self.assertEqual((got["exec"], got["oob_power"]), (exec_, power))
        self.assertEqual(permissions.effective(agents, "other", "m1"), permissions.DEFAULTS)
        self.assertEqual({r for r, on in permissions.DEFAULTS.items() if not on}, {"oob_power", "oob_console"})

    def test_clearing_the_last_right_of_a_machine_drops_its_entry(self):
        self.perms.change("pa", {"exec": False}, "m1")
        self.assertEqual(self.perms.change("pa", {"exec": None}, "m1"), {"rights": {}, "machines": {}})

    def test_the_file_is_0600_and_a_malformed_one_refuses_every_call(self):
        self.perms.change("pa", {"exec": False})
        self.assertEqual(stat.S_IMODE(self.perms.path.stat().st_mode), 0o600)
        self.caller("pa")
        for text in ("agents: [pa]\n", "agents: {pa: {rights: {exec: 'no'}}}\n", "agents: {pa: {rights: {exce: false}}}\n",
                     "agent: {pa: {rights: {exec: false}}}\n", "agents: {pa: {right: {exec: false}}}\n", "agents: ["):
            with self.subTest(text=text):
                self.perms.path.write_text(text)
                out = self.call("hw_exec", machine="m1", argv=["ls"])
                self.assertEqual((out["code"], out["rule"]), ("policy_denied", "agent"))
                self.assertIn("permissions.yaml", out["error"])
        self.assertEqual(self.sent(), [])

    def test_a_retired_machine_takes_its_grants_along(self):
        self.perms.change("pa", {"oob_power": True}, "m1")
        self.perms.forget("m1")
        self.assertFalse(permissions.effective(self.perms.load(), "pa", "m1")["oob_power"])

    def test_retiring_leaves_no_file_where_no_permission_was_ever_set(self):
        self.perms.forget("m1")
        self.assertEqual(list(self.perms.path.parent.glob("permissions*")), [])


class EnforcementTests(Base):
    def test_a_denied_group_refuses_that_agent_there_only_before_anything_is_sent(self):
        self.perms.change("pa", {"exec": False}, "m1")
        self.caller("pa")
        out = self.call("hw_exec", machine="m1", argv=["ls"])
        self.assertEqual((out["code"], out["rule"]), ("policy_denied", "agent.exec"))
        self.assertEqual(self.sent(), [])
        (line,) = self.audit_lines()
        self.assertEqual([line[k] for k in ("event", "machine", "profile", "right", "tool")],
                         ["permission_refused", "m1", "pa", "exec", "hw_exec"])
        self.assertNotIn("error", self.call("hw_stats", machine="m1"))
        self.assertNotIn("error", self.call("hw_exec", machine="m2", argv=["ls"]))
        self.caller("pb")
        self.assertNotIn("error", self.call("hw_exec", machine="m1", argv=["ls"]))

    def test_sudo_is_its_own_right(self):
        self.perms.change("pa", {"sudo": False})
        self.caller("pa")
        self.assertEqual(self.call("hw_exec", machine="m1", argv=["/usr/bin/sudo", "ls"])["rule"], "agent.sudo")
        self.assertEqual(self.call("hw_script", machine="m1", body="ls", interpreter=["sudo", "bash"])["rule"], "agent.sudo")
        self.assertNotIn("error", self.call("hw_exec", machine="m1", argv=["ls"]))

    def test_allowing_a_right_does_not_widen_the_policy_or_the_level(self):
        self.inv.set_agent("m1", agent_block("dev", policy=preset_named("observe")))
        self.inv.set_type("m2", "production", operator=True)
        self.perms.change("pa", dict.fromkeys(GROUPS, True))
        self.caller("pa")
        self.assertEqual(self.call("hw_exec", machine="m1", argv=["ls"])["rule"], "groups.exec")
        self.assertIn("level production", self.call("hw_exec", machine="m2", argv=["ls"])["error"])
        self.assertEqual(self.sent(), [])

    def test_a_bound_terminal_is_held_to_them(self):
        self.perms.change("pa", {"script": False})
        self.caller("pa")
        _rec, session = terminal_backend._session("m1")
        with self.assertRaises(RpcFailure) as cm:
            session.call("exec.script", {"body": "ls"}, caller=horos.agent.caller("agent", "pa", "", "terminal"))
        self.assertEqual(cm.exception.data["rule"], "agent.script")

    def test_an_agent_denied_anything_has_no_ssh_login_of_its_own(self):
        rec = {**self.inv.get("m1"), "agent_ssh": "allowed"}
        self.caller("pa")
        self.assertEqual(ssh_guard._blocked([rec]), [])
        self.perms.change("pa", {"fs_write": False}, "m1")
        self.assertEqual(ssh_guard._blocked([rec]), [rec])
        self.perms.path.write_text("agents: [")
        self.assertEqual(ssh_guard._blocked([rec]), [rec])


class CliTests(Base):
    run_cli = test_teams.CliTests.run_cli

    def test_set_list_and_rm(self):
        self.assertEqual(self.run_cli("perm", "set", "default", "--deny", "exec", "--allow", "oob_power")[0], 0)
        self.assertEqual(self.run_cli("perm", "set", "default", "--machine", "m1", "--allow", "exec")[0], 0)
        shown = json.loads(self.run_cli("perm", "list")[1])
        self.assertEqual(shown["agents"], {"default": {"rights": {"exec": False, "oob_power": True},
                                                       "machines": {"m1": {"exec": True}}}})
        self.assertEqual({x["event"] for x in self.audit_lines()}, {"permissions_changed"})
        self.assertEqual(self.run_cli("perm", "rm", "default", "--machine", "m1")[0], 0)
        self.assertEqual(self.run_cli("perm", "rm", "default")[0], 0)
        self.assertEqual(self.run_cli("perm", "rm", "default")[0], 1)
        self.assertEqual(self.perms.load(), {})

    def test_a_name_that_does_not_exist_is_refused_rather_than_stored(self):
        for argv, said in ((("nobody", "--deny", "exec"), "unknown hermes profile"),
                           (("default", "--machine", "nope", "--deny", "exec"), "unknown machine"),
                           (("default",), "--allow"), (("default", "--deny", "exec", "--allow", "exec"), "once")):
            with self.subTest(argv=argv):
                code, _, err = self.run_cli("perm", "set", *argv)
                self.assertEqual(code, 1)
                self.assertIn(said, err)
        self.assertEqual(self.perms.load(), {})


class RouteTests(test_console.Env):
    def setUp(self):
        super().setUp()
        self.c = self.client()
        self.perms = permissions.Permissions(self.rt.data_dir / "permissions.yaml")

    def test_put_get_and_delete(self):
        body = {"rights": {"exec": False}, "machines": {"box-a": {"exec": True}, "box-b": {}}}
        entry = {"rights": {"exec": False}, "machines": {"box-a": {"exec": True}}}
        r = self.c.put(API + "/permissions/default", json=body)
        self.assertEqual((r.status_code, r.json()), (200, {"agent": "default", **entry}))
        got = self.c.get(API + "/permissions").json()
        self.assertEqual((got["agents"], got["rights"]), ({"default": entry}, list(permissions.RIGHTS)))
        self.assertIn("default", got["profiles"])
        self.assertEqual(self.perms.load(), {"default": entry})
        self.assertEqual(self.c.delete(API + "/permissions/default").status_code, 200)
        self.assertEqual(self.c.delete(API + "/permissions/default").status_code, 409)

    def test_bad_rights_write_nothing_and_no_session_no_change(self):
        self.assertEqual(self.c.put(API + "/permissions/default", json={"rights": {"root": True}}).status_code, 409)
        self.assertEqual(self.c.put(API + "/permissions/default", json={"rights": {"exec": 1}}).status_code, 409)
        anon = self.client(user=None)
        for method in ("GET", "PUT", "DELETE"):
            path = API + "/permissions" + ("" if method == "GET" else "/default")
            self.assertEqual(anon.request(method, path, json={"rights": {}}).status_code, 401)
        with self.assertRaises(HorosError):
            self.perms.remove("default")


if __name__ == "__main__":
    unittest.main()
