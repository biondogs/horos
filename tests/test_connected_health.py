"""R2-01 M6 tests RA53, RA55, RA56, RA58: connected-machine health (spec 9.1) and stats in health.json / hw report.

Fake daemon + fake clock only: no sleeps, no sockets beyond the in-process socketpair, no real hosts.
"""

import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
import unittest.mock
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from horos import agent, health, report  # noqa: E402
from horos.agent_policy import preset_named  # noqa: E402
from horos.store import HorosError, Inventory  # noqa: E402
from fake_agentd import FakeDaemon  # noqa: E402

SHA = "ab" * 32
BIN = "/home/u/.horos/agentd/0.1.0-9f2c1a7e/horos-agentd"
ALIAS = "m6-host"
SAMPLE = {"ts": 100.0, "load": [0.5, 0.4, 0.3], "mem": {"total": 100, "used": 40},
          "disks": [{"mount": "/", "pct_used": 61}], "gpus": []}


class Clock:
    def __init__(self, t=1000.0):
        self.t = t

    def __call__(self):
        return self.t


def entity(machine="m6", **over):
    rec = {"id": machine, "machine": machine, "board": "b1", "type": "staging", "lock": "unlocked",
           "watched": True, "contact": "connected", "console_mode": "ssh", "agent_actions": "all", "cap": None,
           "valid": True, "access": "ssh", "level": "staging",
           "console": {"ssh_alias": ALIAS},
           "agent": {"state": "installed", "version": "0.1.0", "sha256": SHA, "bin": BIN, "unit": "user",
                     "run_as": "u", "policy": preset_named("operate")}}
    rec.update(over)
    return rec


def wait_for(cond, timeout=5.0, step=0.01):
    """Bounded wait on a condition: no fixed sleeps (repo rule)."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if cond():
            return True
        time.sleep(step)
    return cond()


class MonitorCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = health.HealthStore(Path(self.tmp.name) / "health.json")
        self.clock = Clock()
        self.spawns = []

    def tearDown(self):
        self.tmp.cleanup()

    def monitor(self, spawn=None):
        env = agent.BridgeEnv("/dev/null", frozenset({ALIAS}), spawn=spawn or self.spawn)
        return health.ConnectedMonitor(self.store, agent.Pool(env), clock=self.clock)

    def spawn(self, argv):
        daemon = FakeDaemon(SHA)
        daemon.start()
        self.spawns.append(daemon)
        return agent.Connection(*daemon.client_files(), sock=daemon.client_sock)

    def status(self, machine="m6"):
        return self.store.get(machine)


class TestRA53MappingAndBackoff(MonitorCase):
    def test_withdrawn_record_closes_the_subscription_without_redialling(self):
        mon = self.monitor()
        current = [entity()]
        mon.pool = agent.Pool(mon.pool.env, lambda machine: current[0])
        mon.update(entity())
        current[0] = entity(contact="never")
        with self.assertRaises(agent.AgentRefused):
            mon.check_now(entity())
        self.assertTrue(self.spawns[0].gone.wait(5))
        self.assertEqual(len(self.spawns), 1)

    def test_check_now_and_pump_replace_a_redirected_subscription(self):
        cfg = Path(self.tmp.name) / "config"
        mon = self.monitor()
        mon.pool = agent.Pool(agent.BridgeEnv(str(cfg), frozenset({ALIAS}), self.spawn))
        for port, action in enumerate((mon.update, mon.check_now, mon.update), 22):
            cfg.write_text(f"Host {ALIAS}\n  Port {port}\n")
            self.assertEqual(action(entity())["status"], "up")
        self.assertEqual(len(self.spawns), 3)
        for daemon in self.spawns[:-1]:
            self.assertTrue(daemon.gone.wait(5))
        self.assertNotIn("sys.ping", [r["method"] for r in self.spawns[0].requests])
        mon._state["m6"]["session"].close()

    def test_a_policy_edited_while_the_monitor_connects_is_the_one_left_in_force(self):
        new = entity()
        new["agent"]["policy"] = {**new["agent"]["policy"], "tools": {"hw_exec": False}}
        mon = self.monitor()
        mon.pool = agent.Pool(mon.pool.env, lambda machine: new)
        self.assertEqual(mon.update(entity())["status"], "up")
        self.assertEqual(self.spawns[-1].machine["pushed"], [new["agent"]["policy"]])
        self.assertTrue(self.spawns[0].gone.wait(5))

    def test_a_machine_removed_while_the_monitor_connects_ends_no_pass(self):
        def gone(machine):
            raise HorosError(f"unknown machine: {machine!r}")
        mon = self.monitor()
        mon.pool = agent.Pool(mon.pool.env, gone)
        mon.update(entity())
        self.assertNotIn("m6", self.store.load())

    def test_a_daemon_that_stops_answering_does_not_hold_the_monitor(self):
        go_on = threading.Event()
        self.addCleanup(go_on.set)

        def spawn(argv):
            conn = self.spawn(argv)
            self.spawns[-1].on_call = lambda method: method == "stats.subscribe" and go_on.wait(20)
            return conn
        with unittest.mock.patch.object(agent, "ANSWER_S", 0.3):
            view = self.monitor(spawn).update(entity())
        self.assertEqual((view["status"], "no answer" in self.status()["error"]), ("degraded", True))

    def test_check_now_as_the_first_contact_leaves_a_subscribed_bridge(self):
        mon = self.monitor()
        mon.check_now(entity())
        self.assertIn("stats.subscribe", [r["method"] for r in self.spawns[0].requests])

    def test_check_now_while_the_monitor_connects_waits_for_that_bridge(self):
        dialing, answer = threading.Event(), threading.Event()
        self.addCleanup(answer.set)

        def spawn(argv):
            dialing.set()
            answer.wait(10)
            return self.spawn(argv)
        mon = self.monitor(spawn)
        with ThreadPoolExecutor(2) as two:
            pump = two.submit(mon.update, entity())
            self.assertTrue(dialing.wait(5))
            click = two.submit(mon.check_now, entity())
            answer.set()
            self.assertEqual((pump.result(5)["status"], click.result(5)["status"]), ("up", "up"))
        self.assertEqual(len(self.spawns), 1)

    def test_the_monitor_shares_its_bridge_with_no_command(self):
        mon = self.monitor()
        self.addCleanup(mon.pool.close)
        mon.update(entity())
        reply = mon.pool.session(entity()).call("proc.list")
        self.assertEqual(reply.result, {"procs": []})
        self.assertNotIn("proc.list", [r["method"] for r in self.spawns[0].requests])

    def test_a_lost_bridge_is_closed_before_the_next_one_opens(self):
        mon = self.monitor()
        mon.update(entity())
        mon._state["m6"]["session"].conn.broken = True
        mon.update(entity())
        self.assertEqual((len(self.spawns), self.spawns[0].gone.wait(5)), (2, True))

    def test_up_with_heartbeat_and_stats(self):
        mon = self.monitor()
        v = mon.update(entity())
        self.assertEqual(v["status"], "up")
        daemon = self.spawns[0]
        daemon.publish(dict(SAMPLE, ts=101.0))
        self.assertTrue(wait_for(lambda: len(mon._state["m6"]["session"].conn.events) > 0))
        mon.update(entity())
        stored = self.status()
        self.assertEqual(stored["status"], "up")
        self.assertEqual(stored["stats"], dict(SAMPLE, ts=101.0))  # 9.1: last sample per machine

    def test_frozen_machine_keeps_its_stats_bridge(self):
        """5.2: frozen refuses all but stats, so a frozen machine opens its health bridge (after a restart too);
        a tool session through the same pool is still refused."""
        mon = self.monitor()
        frozen = entity(lock="frozen")
        v = mon.update(frozen)
        self.assertEqual(v["status"], "up", self.status().get("error"))
        with self.assertRaises(agent.AgentRefused) as cm:
            mon.pool.session(frozen)
        self.assertIn("frozen", str(cm.exception))

    def test_no_heartbeat_is_degraded(self):
        mon = self.monitor()
        mon.update(entity())
        self.clock.t += health.HEARTBEAT_FACTOR * 15 + 1  # past 3 x interval
        v = mon.update(entity())
        self.assertEqual(v["status"], "degraded")
        self.assertIn("no heartbeat", self.status()["error"])

    def test_handshake_failure_is_degraded(self):
        def bad_spawn(argv):
            daemon = FakeDaemon("cd" * 32)  # not the pinned sha
            daemon.start()
            self.spawns.append(daemon)
            return agent.Connection(*daemon.client_files())

        v = self.monitor(bad_spawn).update(entity())
        self.assertEqual(v["status"], "degraded")
        self.assertIn("pinned", self.status()["error"])

    def test_ssh_cannot_connect_is_down_with_ssh_error(self):
        r_eof, w_eof = os.pipe()
        os.close(w_eof)  # stdout at EOF: ssh died before replying
        conn = agent.Connection(os.fdopen(r_eof, "rb"), os.fdopen(os.open(os.devnull, os.O_WRONLY), "wb"),
                                lambda: None)
        conn.stderr_tail = lambda: "ssh: Could not connect to host m6-host: Connection refused\n"

        v = self.monitor(lambda argv: conn).update(entity())
        self.assertEqual(v["status"], "down")
        self.assertIn("Connection refused", self.status()["error"])  # ssh's last error, not discarded

    def test_bridge_exit_255_is_down_with_ssh_error(self):
        def ssh_down(argv):
            raise agent.BridgeDown("bridge produced no reply",
                                   "ssh: connect to host m6-host port 22: Connection timed out\n", 255)

        v = self.monitor(ssh_down).update(entity())
        self.assertEqual(v["status"], "down")  # 9.1: ssh's own exit 255 = connection/auth error
        self.assertIn("Connection timed out", self.status()["error"])

    def test_bridge_exit_non255_is_degraded_with_bridge_error(self):
        fails = {"n": 0}

        def daemon_stopped(argv):
            fails["n"] += 1
            if fails["n"] == 1:  # unit stopped: ssh fine, bridge dies on the socket
                raise agent.BridgeDown("bridge produced no reply",
                                       "horos-agentd bridge: cannot connect to /run/user/1000/horos-agentd.sock\n", 1)
            daemon = FakeDaemon(SHA)  # unit restarted
            daemon.start()
            self.spawns.append(daemon)
            return agent.Connection(*daemon.client_files())

        mon = self.monitor(daemon_stopped)
        v = mon.update(entity())
        self.assertEqual(v["status"], "degraded")  # 9.1: unit stopped -> degraded, not down
        self.assertIn("horos-agentd.sock", self.status()["error"])
        st = mon._state["m6"]
        self.assertEqual(st["backoff"].delay_s, 10.0)
        mon.update(entity())  # still in the backoff window: no reconnect yet
        self.clock.t += 5
        v = mon.update(entity())  # backoff due: reconnect through the pool -> up
        self.assertEqual(v["status"], "up")
        self.assertEqual(st["backoff"].attempts, 0)

    def test_backoff_5s_to_5min_and_recovery(self):
        fails = {"n": 0}

        def flaky(argv):
            fails["n"] += 1
            if fails["n"] == 1:
                raise OSError("ssh: connect failed")
            daemon = FakeDaemon(SHA)
            daemon.start()
            self.spawns.append(daemon)
            return agent.Connection(*daemon.client_files())

        mon = self.monitor(flaky)
        mon.update(entity())
        self.assertEqual(self.status()["status"], "down")
        st = mon._state["m6"]
        self.assertEqual(st["backoff"].delay_s, 10.0)  # next delay after the first failure
        mon.update(entity())
        self.assertEqual(fails["n"], 1)
        self.clock.t += 5
        mon.update(entity())
        self.assertEqual(self.status()["status"], "up")
        self.assertEqual(st["backoff"].delay_s, 5.0)
        self.assertEqual(st["backoff"].attempts, 0)
        for expect in (10.0, 20.0, 40.0, 80.0, 160.0, 300.0, 300.0):
            st["backoff"].fail()
            self.assertEqual(st["backoff"].delay_s, expect)


class TestRA55GpuRendering(MonitorCase):
    GPU_SAMPLE = dict(SAMPLE, gpus=[{"index": 0, "name": "NVIDIA L4", "util_pct": 42, "mem_used": 1024,
                                     "mem_total": 24576, "temp_c": 55, "power_w": 60.0}])

    def inv(self):
        inv = Inventory(Path(self.tmp.name) / "inventory.yaml")
        inv.save([entity()])
        return inv

    def test_report_shows_gpu_fields(self):
        self.store.set_connected("m6", "up", 100.0, None, self.GPU_SAMPLE)
        data = report.build(self.inv(), self.store)
        row = data["boards"]["b1"][0]
        self.assertEqual(row["health"]["stats"]["gpus"][0]["name"], "NVIDIA L4")
        md = report.render(self.inv(), "md", self.store)
        self.assertIn("gpu NVIDIA L4 42%", md)

    def test_absent_gpus_render_empty(self):
        self.store.set_connected("m6", "up", 100.0, None, SAMPLE)
        data = report.build(self.inv(), self.store)
        self.assertEqual(data["boards"]["b1"][0]["health"]["stats"]["gpus"], [])
        md = report.render(self.inv(), "md", self.store)
        self.assertNotIn("gpu ", md)


class TestRA56RingSurvivesOutage(MonitorCase):
    def test_stats_since_fills_the_gap(self):
        ring = __import__("collections").deque(maxlen=1000)
        d1 = FakeDaemon(SHA, ring=ring)
        d1.start()
        for ts in (10.0, 20.0, 30.0):
            d1.publish({"ts": ts, "load": [ts]})
        spawns = []

        def spawn(argv):
            d = FakeDaemon(SHA, ring=ring)  # the daemon's ring kept the samples through the outage
            d.start()
            spawns.append(d)
            return agent.Connection(*d.client_files(), sock=d.client_sock)

        mon = self.monitor(spawn)
        mon.update(entity())
        spawns[0].publish({"ts": 40.0, "load": [40.0]})
        self.assertTrue(wait_for(lambda: len(mon._state["m6"]["session"].conn.events) > 0))
        mon.update(entity())
        self.assertEqual(self.status()["stats"]["ts"], 40.0)
        mon._state["m6"]["session"].conn.broken = True
        d1.publish({"ts": 50.0, "load": [50.0]})
        d1.publish({"ts": 60.0, "load": [60.0]})
        mon.update(entity())  # reconnect; stats.since fills the gap from the ring
        self.assertEqual(len(spawns), 2)
        self.assertEqual(self.status()["stats"]["ts"], 60.0)


def pt(ts, cpu=10.0, used=50, total=200):
    return {"ts": ts, "load": [0.1], "cpu": {"total_pct": cpu}, "mem": {"used": used, "total": total}, "disks": []}


class SavesCounted(health.HealthStore):
    saves = 0

    def _save(self, data):
        self.saves += 1
        super()._save(data)


class TestSeries(MonitorCase):
    """R2-03 C11: the capped {t, cpu, mem} series per connected machine (9.3 charts)."""

    def ts(self):
        return [p["t"] for p in self.status().get("series", [])]

    def test_series_appends_per_heartbeat(self):
        mon = self.monitor()
        mon.update(entity())
        daemon = self.spawns[0]
        daemon.publish(pt(101.0))
        daemon.publish(pt(116.0, cpu=30.0))
        self.assertTrue(wait_for(lambda: len(mon._state["m6"]["session"].conn.events) >= 2))
        mon.update(entity())
        mon.update(entity())  # the pump re-sends the same last sample: no duplicate point
        self.assertEqual(self.status()["series"], [{"t": 101.0, "cpu": 10.0, "mem": 25.0},
                                                   {"t": 116.0, "cpu": 30.0, "mem": 25.0}])

    def test_duplicate_or_older_ts_not_appended(self):
        for ts in (20.0, 20.0, 10.0, 30.0):
            self.store.record_stats("m6", pt(ts), 1000.0)
        self.assertEqual(self.ts(), [20.0, 30.0])
        self.assertEqual(self.status()["stats"]["ts"], 30.0)

    def test_cap_keeps_the_newest(self):
        self.store.record_samples("m6", [pt(float(i)) for i in range(health.SERIES_MAX + 5)], 1000.0)
        self.assertEqual(health.SERIES_MAX, 240)
        self.assertEqual(self.ts(), [float(i) for i in range(5, health.SERIES_MAX + 5)])

    def test_probe_record_keeps_series(self):
        self.store.record_stats("m6", pt(10.0), 1000.0)
        before = self.status()["series"]
        self.store.record("m6", "up", 1001.0, 5, None, "manual")
        self.assertEqual(self.status()["series"], before)

    def test_mem_pct_and_nulls(self):
        e = {}
        health.add_point(e, {"ts": 1.0, "mem": {"used": 1, "total": 3}}, 9.0)
        health.add_point(e, {"ts": 2.0, "cpu": {"total_pct": 5.5}, "mem": {"used": 1, "total": 0}}, 9.0)
        health.add_point(e, {"ts": 3.0, "load": [1.0], "mem": {"used": 1}}, 9.0)  # neither cpu nor mem
        health.add_point(e, {"cpu": {"total_pct": 7.0}}, 9.0)  # no ts: the write time
        self.assertEqual(e["series"], [{"t": 1.0, "cpu": None, "mem": 33.3}, {"t": 2.0, "cpu": 5.5, "mem": None},
                                       {"t": 9.0, "cpu": 7.0, "mem": None}])

    def test_gap_fill_adds_every_gap_sample_in_one_write(self):
        ring = __import__("collections").deque(maxlen=1000)
        spawns = []

        def spawn(argv):
            d = FakeDaemon(SHA, ring=ring)
            d.start()
            spawns.append(d)
            return agent.Connection(*d.client_files(), sock=d.client_sock)

        self.store = SavesCounted(self.store.path)
        mon = self.monitor(spawn)
        mon.update(entity())
        spawns[0].publish(pt(40.0))
        self.assertTrue(wait_for(lambda: len(mon._state["m6"]["session"].conn.events) > 0))
        mon.update(entity())
        mon._state["m6"]["session"].conn.broken = True
        for ts in (50.0, 60.0, 70.0):
            spawns[0].publish(pt(ts))
        self.store.saves = 0
        mon.update(entity())  # reconnect: stats.since -> 50, 60, 70
        self.assertEqual(len(spawns), 2)
        self.assertEqual(self.ts(), [40.0, 50.0, 60.0, 70.0])
        self.assertEqual(self.status()["stats"]["ts"], 70.0)
        self.assertEqual(self.store.saves, 2)  # one gap write + the pump's status write, not one per sample

    def test_entities_view_carries_no_series(self):
        self.store.record_stats("m6", pt(10.0), 1000.0)
        self.assertIn("series", self.status())
        self.assertNotIn("series", health.view(entity(), self.status()))


class TestRA58ReportIncludesStats(MonitorCase):
    def inv(self):
        inv = Inventory(Path(self.tmp.name) / "inventory.yaml")
        inv.save([entity()])
        return inv

    def test_json_and_md_include_stats_for_connected(self):
        self.store.set_connected("m6", "up", 100.0, None, SAMPLE)
        data = report.build(self.inv(), self.store)
        self.assertEqual(data["boards"]["b1"][0]["health"]["stats"], SAMPLE)
        md = report.render(self.inv(), "md", self.store)
        self.assertIn("load 0.5", md)
        self.assertIn("disk / 61%", md)
        self.assertIn("mem 40%", md)

    def test_no_stats_no_note(self):
        md = report.render(self.inv(), "md", self.store)
        self.assertNotIn("load", md)


if __name__ == "__main__":
    unittest.main()


class TestConnectedLatency(MonitorCase):
    """9.1: a connected machine shows Check now's bridge round trip, never a stale ssh probe's."""

    def test_a_slow_check_allows_the_pump_to_replace_it_and_discards_its_late_sample(self):
        cfg = Path(self.tmp.name) / "config"
        cfg.write_text(f"Host {ALIAS}\n  Port 22\n")
        mon = self.monitor()
        mon.pool = agent.Pool(agent.BridgeEnv(str(cfg), frozenset({ALIAS}), self.spawn))
        mon.update(entity())
        session = mon._state["m6"]["session"]
        asked, release = threading.Event(), threading.Event()
        original = session.ask

        def ask(method, **kw):
            if method == "stats.current":
                asked.set()
                self.assertTrue(release.wait(10))
                return agent.Reply(SAMPLE, {})
            return original(method, **kw)

        def pump():
            mon.update(entity())
            return mon.update(entity("box-b"))

        with unittest.mock.patch.object(session, "ask", ask), ThreadPoolExecutor(2) as two:
            check = two.submit(mon.check_now, entity())
            try:
                self.assertTrue(asked.wait(5))
                cfg.write_text(f"Host {ALIAS}\n  Port 23\n")
                self.assertEqual(two.submit(pump).result(5)["status"], "up")
            finally:
                release.set()
            check.result(5)
        self.assertIsNot(mon._state["m6"]["session"], session)
        self.assertIsNone(mon._state["m6"]["sample"])
        self.assertNotEqual(self.status().get("stats"), SAMPLE)
        self.assertEqual([row["trigger"] for row in self.status()["history"]], ["connected"])

    def test_switching_to_connected_drops_the_probe_latency(self):
        self.store.record("m6", "up", 50.0, 351, None, "manual")      # on-request Check now: the ssh probe
        self.store.set_connected("m6", "up", 60.0, None, SAMPLE)
        self.assertIsNone(self.status()["latency_ms"])

    def test_check_now_records_the_ping_and_a_pump_keeps_it(self):
        mon = self.monitor()
        mon.update(entity())
        mon.check_now(entity())
        ms = self.status()["latency_ms"]
        self.assertIsInstance(ms, int)
        self.clock.t += 1
        mon.update(entity())                                          # a heartbeat pump measures nothing
        self.assertEqual(self.status()["latency_ms"], ms)

    def test_a_steady_connected_machine_logs_one_row_per_health_interval_so_old_rows_roll_off(self):
        for t in (100.0, 130.0, 161.0, 190.0, 222.0):
            self.store.set_connected("m6", "up", t, None, SAMPLE, every=60)
        hist = self.store.get("m6")["history"]
        self.assertEqual([(x["at"], x["trigger"]) for x in hist], [(100.0, "connected"), (161.0, "scheduled"), (222.0, "scheduled")])
        for i in range(health.HISTORY_MAX + 5):
            self.store.set_connected("m6", "up", 300.0 + 60 * i, None, SAMPLE, every=60)
        hist = self.store.get("m6")["history"]
        self.assertEqual((len(hist), hist[0]["at"]), (health.HISTORY_MAX, 300.0 + 60 * 5))   # yesterday's rows are gone

    def test_each_check_now_adds_a_recent_checks_row_and_a_steady_pump_does_not(self):
        mon = self.monitor()
        mon.update(entity())                                          # up: the status change is one row
        for _ in range(2):
            self.clock.t += 1
            mon.check_now(entity())
        self.clock.t += 1
        mon.update(entity())
        hist = self.store.get("m6")["history"]
        self.assertEqual([x["trigger"] for x in hist], ["connected", "manual", "manual"])
        self.assertIsInstance(hist[-1]["latency_ms"], int)
