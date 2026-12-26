"""R2-01 M6: the Agent panel's two read routes (spec 9.3, RA57).

GET /machines/{id}/agent/stats reads the record's agent block and health.json's stored stats (9.1: ``stats``
/ ``stats_at``) only: no contact, no bridge, whatever the connection state. GET /machines/{id}/agent/log is
the daemon log tail (sys.log_tail, operator caller) over a bridge: refused when the machine is not connected,
lines capped at 500. Gating is the other agent routes' (cookie session only).
"""

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from horos import agent, agent_lifecycle as lc, agent_policy as ap  # noqa: E402
from horos import health as health_mod  # noqa: E402
from horos.console import Audit  # noqa: E402
from horos.store import Inventory  # noqa: E402
from tests import gated_app  # noqa: E402
from tests.fake_agentd import FakeDaemon  # noqa: E402
from starlette.testclient import TestClient  # noqa: E402

SHA = "b" * 64


class PanelRoutes(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="horos-m6-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.inv = Inventory(self.tmp / "inventory.yaml")
        self.daemon = FakeDaemon(SHA)
        self.daemon.start()
        self.spawned = []

        def spawn(argv):
            self.spawned.append(argv)
            r, w, closer = self.daemon.client_files()
            return agent.Connection(r, w, closer)

        self.env = lc.LifecycleEnv(str(self.tmp / "ssh_config"), frozenset({"box-a"}), self.tmp / "agentd",
                                   Audit(self.tmp / "console-audit.jsonl"), {"user_id": "op", "provider": "test"},
                                   spawn=spawn, heartbeat_s=1)
        api = gated_app.load_plugin_api()
        api.has_session_cookie = lambda request: gated_app.COOKIE in request.cookies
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

    def add(self, machine="box-a", connected=True):
        self.inv.add(machine, "board-x", "ssh", type="staging", console={"kinds": ["ssh"], "ssh_alias": machine})
        self.inv.set_agent(machine, {"state": "installed", "version": "0.1.0", "sha256": SHA,
                                     "target": "x86_64-unknown-linux-musl",
                                     "bin": f"/home/u/.horos/agentd/0.1.0-{SHA[:8]}/horos-agentd",
                                     "unit": "user", "run_as": "u", "policy": ap.preset_policy("staging")})
        if connected:
            self.inv.set_contact(machine, "connected", operator=True)

    def seed_health(self, machine="box-a", heartbeat=1700000000.0, sample=None):
        # the shape the 9.1 writer (HealthStore) stores: stats/stats_at at the entry top level
        blk = {"stats_at": heartbeat}
        if sample is not None:
            blk["stats"] = sample
        (self.tmp / "health.json").write_text(json.dumps({machine: blk}))

    def test_edit_route_moves_a_machine_to_another_board(self):
        self.add(connected=False)
        r = self.client().patch(self.base + "/box-a", json={"board": "board-y"})
        self.assertEqual((r.status_code, r.json()["board"]), (200, "board-y"))
        self.assertEqual(self.inv.get("box-a")["board"], "board-y")
        self.inv.set_lock("box-a", "frozen")
        self.assertEqual(self.client().patch(self.base + "/box-a", json={"board": "board-z"}).status_code, 409)

    # -- gating ----------------------------------------------------------------
    def test_both_routes_need_a_signed_in_browser_session(self):
        self.add()
        self.assertEqual(self.client(None).get(f"{self.base}/box-a/agent/stats").status_code, 401)
        self.assertEqual(self.client(None).get(f"{self.base}/box-a/agent/log").status_code, 401)

    def test_unknown_machine_is_a_conflict(self):
        self.assertEqual(self.client().get(f"{self.base}/nope/agent/stats").status_code, 409)
        self.assertEqual(self.client().get(f"{self.base}/nope/agent/log").status_code, 409)

    # -- stats -------------------------------------------------------------------
    def test_stats_returns_the_record_and_stored_stats_without_contact(self):
        self.add()
        sample = {"cpu": {"total_pct": 1.0}, "disks": []}
        self.seed_health(sample=sample)
        got = self.client().get(f"{self.base}/box-a/agent/stats").json()
        self.assertEqual(got, {"state": "installed", "version": "0.1.0", "unit": "user", "run_as": "u",
                               "last_heartbeat": 1700000000.0, "sample": sample, "series": []})
        self.assertEqual(self.spawned, [])           # no bridge: the route never contacts the machine
        self.assertEqual(self.daemon.requests, [])

    def test_stats_reads_what_the_health_writer_actually_stores(self):
        """The 9.1 writer is HealthStore.record_stats/set_connected: pin the route to its real field names."""
        self.add()
        sample = {"cpu": {"total_pct": 2.0}, "disks": []}
        health_mod.HealthStore(self.tmp / "health.json").record_stats("box-a", sample, 1700000000.0)
        got = self.client().get(f"{self.base}/box-a/agent/stats").json()
        self.assertEqual(got["last_heartbeat"], 1700000000.0)
        self.assertEqual(got["sample"], sample)
        self.assertEqual(self.spawned, [])

    def test_stats_serves_the_series_without_contact(self):
        """R2-03 C11: the capped {t, cpu, mem} chart series, oldest first, read from health.json only."""
        self.add()
        samples = [{"ts": 10.0, "cpu": {"total_pct": 3.0}, "mem": {"used": 1, "total": 4}},
                   {"ts": 25.0, "cpu": {"total_pct": 4.5}, "mem": {"used": 2, "total": 4}}]
        health_mod.HealthStore(self.tmp / "health.json").record_samples("box-a", samples, 1700000000.0)
        got = self.client().get(f"{self.base}/box-a/agent/stats").json()
        self.assertEqual(got["series"], [{"t": 10.0, "cpu": 3.0, "mem": 25.0}, {"t": 25.0, "cpu": 4.5, "mem": 50.0}])
        self.assertEqual(got["sample"], samples[-1])
        self.assertEqual(self.spawned, [])
        self.assertEqual(self.daemon.requests, [])

    def test_stats_without_a_stored_agent_block_reads_the_record_only(self):
        self.add()
        got = self.client().get(f"{self.base}/box-a/agent/stats").json()
        self.assertEqual(got["state"], "installed")
        self.assertIsNone(got["last_heartbeat"])
        self.assertIsNone(got["sample"])
        self.assertEqual(self.spawned, [])

    def test_stats_answers_a_disconnected_machine_too(self):
        self.add(connected=False)
        self.assertEqual(self.client().get(f"{self.base}/box-a/agent/stats").status_code, 200)
        self.assertEqual(self.spawned, [])

    # -- log ---------------------------------------------------------------------
    def test_log_is_refused_when_not_connected_and_spawns_nothing(self):
        self.add(connected=False)
        r = self.client().get(f"{self.base}/box-a/agent/log")
        self.assertEqual(r.status_code, 409)
        self.assertIn("connected", r.json()["detail"])
        self.assertEqual(self.spawned, [])

    def test_log_returns_the_daemon_tail_with_an_operator_caller(self):
        self.add()
        r = self.client().get(f"{self.base}/box-a/agent/log?lines=7")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(len(r.json()["lines"]), 7)
        tail = [x for x in self.daemon.requests if x["method"] == "sys.log_tail"]
        self.assertEqual(len(tail), 1)
        self.assertEqual(tail[0]["params"], {"lines": 7})
        self.assertEqual(tail[0]["ctx"]["caller"]["kind"], "operator")

    def test_log_lines_outside_one_to_five_hundred_are_a_validation_error(self):
        self.add()
        for q in ("?lines=0", "?lines=501"):
            with self.subTest(q=q):
                self.assertEqual(self.client().get(f"{self.base}/box-a/agent/log" + q).status_code, 422)
        self.assertEqual(self.spawned, [])

    def test_jobs_names_what_runs_and_says_what_the_policy_hides(self):
        self.add()
        self.daemon.procs = {"proc-1": {"params": {"name": "build"}, "exit_code": None, "killed": False, "pid": 1},
                             "proc-2": {"params": {}, "exit_code": 0, "killed": False, "pid": 2}}
        self.daemon.ptys = {"pty-1": {"params": {}, "closed": False, "seq": 0, "pid": 9}}
        self.assertEqual(self.client(None).get(f"{self.base}/box-a/agent/jobs").status_code, 401)
        r = self.client().get(f"{self.base}/box-a/agent/jobs")
        self.assertEqual(r.status_code, 200)
        policy = self.inv.get("box-a")["agent"]["policy"]["groups"]
        self.assertTrue(policy["proc"] and not policy["pty"])
        self.assertEqual(r.json(), {"running": ["build"], "terminals": [], "hidden": ["terminals"]})


if __name__ == "__main__":
    unittest.main()
