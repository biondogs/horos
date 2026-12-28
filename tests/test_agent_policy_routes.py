"""R2-01 M4: the policy editor's two routes (spec 9.3): GET/PUT /machines/{id}/agent/policy.

Gating is the other agent routes' (cookie session only); PUT validates with agent_policy, stores on the
record's agent block, and pushes sys.set_policy over a bridge only when the machine is connected (fake daemon).
"""

import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from horos import agent, agent_lifecycle as lc, agent_policy as ap  # noqa: E402
from horos.console import Audit  # noqa: E402
from horos.store import Inventory  # noqa: E402
from tests import gated_app  # noqa: E402
from tests.fake_agentd import FakeDaemon  # noqa: E402
from starlette.testclient import TestClient  # noqa: E402

SHA = "b" * 64


class PolicyRoutes(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="horos-m4-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.inv = Inventory(self.tmp / "inventory.yaml")
        self.daemon = FakeDaemon(SHA)
        self.daemon.start()
        self.spawned = []

        def spawn(argv):
            self.spawned.append(argv)
            r, w, closer = self.daemon.client_files()
            return agent.Connection(r, w, closer)

        (self.tmp / "ssh_config").write_text("Host box-a\n")
        self.env = lc.LifecycleEnv(str(self.tmp / "ssh_config"), frozenset({"box-a"}), self.tmp / "agentd",
                                   Audit(self.tmp / "console-audit.jsonl"), {"user_id": "op", "provider": "test"},
                                   spawn=spawn, heartbeat_s=1)
        api = gated_app.load_plugin_api()
        rt = api.reset_runtime()
        rt.inventory_path, rt.data_dir = self.inv.path, self.tmp
        rt.agent_env = lambda who: self.env
        self.asgi, _app, _t = gated_app.make_app(api)
        self.base = "/api/plugins/horos/machines"

    def client(self, cookie="tok-alice"):
        c = TestClient(self.asgi, base_url="http://testserver")
        if cookie:
            c.cookies.set(gated_app.COOKIE, cookie)
        return c

    def add(self, machine="box-a", connected=True, type="staging"):
        self.inv.add(machine, "board-x", "ssh", type=type, console={"kinds": ["ssh"], "ssh_alias": machine})
        self.inv.set_agent(machine, {"state": "installed", "version": "0.1.0", "sha256": SHA,
                                     "target": "x86_64-unknown-linux-musl",
                                     "bin": f"/home/u/.horos/agentd/0.1.0-{SHA[:8]}/horos-agentd",
                                     "unit": "user", "run_as": "u", "policy": ap.preset_policy(type)})
        if connected:
            self.inv.set_contact(machine, "connected", operator=True)

    # -- gating ----------------------------------------------------------------
    def test_get_and_put_need_a_signed_in_browser_session(self):
        self.add()
        self.assertEqual(self.client(None).get(f"{self.base}/box-a/agent/policy").status_code, 401)
        denied = self.client().put(f"{self.base}/box-a/agent/policy", json={"preset": "full", "confirm": True},
                                   headers={"Authorization": "Bearer tok-bob"})
        self.assertIn(denied.status_code, (401, 403))

    def test_unknown_machine_is_a_conflict(self):
        self.assertEqual(self.client().get(f"{self.base}/nope/agent/policy").status_code, 409)

    # -- GET -------------------------------------------------------------------
    def test_get_returns_policy_default_and_the_differs_flag(self):
        self.add()
        got = self.client().get(f"{self.base}/box-a/agent/policy").json()
        self.assertEqual(got["preset"], "observe")
        self.assertEqual(got["policy"], ap.preset_policy("staging"))
        self.assertEqual(got["default_policy"], ap.preset_policy("staging"))
        self.assertFalse(got["differs"])
        self.inv.set_agent("box-a", {"policy": {**ap.preset_policy("staging"), "groups": {**ap.preset_policy("staging")["groups"], "pty": True}}})
        self.assertTrue(self.client().get(f"{self.base}/box-a/agent/policy").json()["differs"])

    # -- PUT -------------------------------------------------------------------
    def test_put_stores_the_policy_and_pushes_it_when_connected(self):
        self.add()
        edited = {**ap.preset_policy("staging"), "groups": {**ap.preset_policy("staging")["groups"], "pty": True}}
        r = self.client().put(f"{self.base}/box-a/agent/policy", json={"policy": edited, "confirm": True})
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.json()["saved"])
        self.assertTrue(r.json()["pushed"])
        self.assertEqual(self.inv.get("box-a")["agent"]["policy"], edited)
        pushed = [x["params"]["policy"] for x in self.daemon.requests if x["method"] == "sys.set_policy"]
        self.assertTrue(pushed)
        self.assertEqual(pushed[-1], edited)

    def test_put_preset_seeds_the_full_preset(self):
        self.add()
        r = self.client().put(f"{self.base}/box-a/agent/policy", json={"preset": "full", "confirm": True})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(self.inv.get("box-a")["agent"]["policy"], ap.preset_policy("test"))
        self.assertTrue(r.json()["differs"])  # a staging machine's default is observe, not full
        self.assertEqual(r.json()["note"], "level staging limits agents to reading")

    def test_validation_errors_are_422(self):
        self.add()
        bad = [{"policy": {"preset": "bogus"}, "confirm": True},
               {"policy": {**ap.preset_policy("staging"), "groups": {"stats": "yes"}}, "confirm": True},
               {"policy": {**ap.preset_policy("staging"), "limits": {"max_procs": 0}}, "confirm": True},
               {"confirm": True},
               {"policy": ap.preset_policy("staging"), "preset": "full", "confirm": True}]
        for body in bad:
            with self.subTest(body=sorted(body)):
                self.assertEqual(self.client().put(f"{self.base}/box-a/agent/policy", json=body).status_code, 422)
        self.assertEqual(self.daemon.requests, [])

    def test_not_connected_stores_without_pushing(self):
        self.add(connected=False)
        edited = {**ap.preset_policy("staging"), "groups": {**ap.preset_policy("staging")["groups"], "sudo": True}}
        r = self.client().put(f"{self.base}/box-a/agent/policy", json={"policy": edited, "confirm": True})
        self.assertEqual(r.status_code, 200)
        self.assertFalse(r.json()["pushed"])
        self.assertEqual(self.inv.get("box-a")["agent"]["policy"], edited)
        self.assertEqual(self.spawned, [])
        self.assertEqual(self.daemon.requests, [])


if __name__ == "__main__":
    unittest.main()
