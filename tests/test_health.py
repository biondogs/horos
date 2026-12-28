"""Health (R1): policy gate, scheduling, storage, report, and the page's API routes.

Synthetic hosts only; sockets and subprocesses are blocked; the transport is always a fake callable.
"""

import contextvars
import hashlib
import json
import os
import pwd
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from starlette.testclient import TestClient  # noqa: E402

import horos  # noqa: E402
import gated_app  # noqa: E402
import test_console  # noqa: E402
from horos import agent, health, report  # noqa: E402
from horos.console import ssh_config_aliases  # noqa: E402

_REAL_RUN, _REAL_POPEN = subprocess.run, subprocess.Popen  # captured before Base blocks them; only `ssh -G` (no network)
from horos.store import HorosError, Inventory  # noqa: E402
from tests.test_sdk_cli import hw  # noqa: E402


def _boom(*a, **k):
    raise AssertionError("network/subprocess contact attempted")


class Clock:
    def __init__(self, t=1000.0):
        self.t = t

    def __call__(self):
        return self.t


class Runner:
    """Records every contact; `down` machines fail, others succeed after `cost` seconds of fake time."""

    def __init__(self, clock=None, down=(), cost=0.25):
        self.calls, self.down, self.clock, self.cost = [], set(down), clock, cost

    def __call__(self, machine, access):
        self.calls.append(machine)
        if self.clock:
            self.clock.t += self.cost
        if machine in self.down:
            raise ConnectionError("connection refused")
        return {}


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.inv = Inventory(self.tmp / "inventory.yaml")
        self.store = health.HealthStore(self.tmp / "health.json")
        self.clock = Clock()
        for t in (mock.patch.object(socket.socket, "connect", _boom),
                  mock.patch.object(subprocess, "run", _boom),
                  mock.patch.object(subprocess, "Popen", _boom),
                  mock.patch.dict(os.environ, {"HERMES_HOME": str(self.tmp / "home")})):
            t.start()
            self.addCleanup(t.stop)
        self.inv.add("m-never", "b1", "ssh")
        self.inv.add("m-req", "b1", "ssh", contact="on-request")
        self.inv.add("m-up", "b1", "ssh", contact="watched")
        self.inv.add("m-down", "b2", "ssh", contact="watched")

    def rec(self, name):
        return self.inv.get(name)


class PolicyGate(Base):
    def test_never_is_never_contacted_by_any_trigger(self):
        r = Runner()
        for trig in ("scheduled", "manual"):
            with self.assertRaises(HorosError):
                health.check(self.rec("m-never"), self.store, r, trig, self.clock)
        self.assertEqual(r.calls, [])
        self.assertEqual(self.store.load(), {})

    def test_on_request_only_by_manual_click(self):
        r = Runner()
        with self.assertRaises(HorosError):
            health.check(self.rec("m-req"), self.store, r, "scheduled", self.clock)
        self.assertEqual(r.calls, [])
        out = health.check(self.rec("m-req"), self.store, r, "manual", self.clock)
        self.assertEqual((r.calls, out["status"]), (["m-req"], "up"))

    def test_watched_by_both(self):
        r = Runner()
        health.check(self.rec("m-up"), self.store, r, "scheduled", self.clock)
        health.check(self.rec("m-up"), self.store, r, "manual", self.clock)
        self.assertEqual(r.calls, ["m-up", "m-up"])

    def test_unknown_trigger_refused(self):
        with self.assertRaises(HorosError):
            health.check(self.rec("m-up"), self.store, Runner(), "whenever", self.clock)

    def test_legacy_watched_flag_without_contact_grants_nothing(self):
        records = self.inv.load()
        records.append({"id": "legacy", "machine": "legacy", "board": "b1", "access": "ssh", "watched": True})
        self.inv.save(records)
        self.assertEqual(self.rec("legacy")["contact"], "never")
        r = Runner()
        health.sweep(self.inv, self.store, r, 60, self.clock)
        self.assertNotIn("legacy", r.calls)
        self.assertEqual(health.view(self.rec("legacy"), {})["status"], "not-monitored")


class Results(Base):
    def test_up_records_latency_and_last_check(self):
        r = Runner(self.clock, cost=0.25)
        out = health.check(self.rec("m-up"), self.store, r, "scheduled", self.clock)
        self.assertEqual((out["status"], out["latency_ms"], out["error"], out["at"]), ("up", 250, None, 1000.25))

    def test_down_records_error(self):
        out = health.check(self.rec("m-down"), self.store, Runner(self.clock, down=["m-down"]), "scheduled", self.clock)
        self.assertEqual((out["status"], out["error"]), ("down", "connection refused"))

    def test_no_transport_is_unknown_not_down(self):
        out = health.check(self.rec("m-up"), self.store, None, "scheduled", self.clock)
        self.assertEqual(out["status"], "unknown")
        self.assertIn("no probe transport", out["error"])
        self.assertIsNone(out["latency_ms"])

    def test_error_is_bounded(self):
        def r(m, a):
            raise RuntimeError("x" * 5000)
        out = health.check(self.rec("m-up"), self.store, r, "manual", self.clock)
        self.assertEqual(len(out["error"]), health.ERR_MAX)

    def test_history_is_capped_and_ordered(self):
        r = Runner(self.clock)
        for i in range(health.HISTORY_MAX + 5):
            self.clock.t = 2000.0 + i * 10
            health.check(self.rec("m-up"), self.store, r, "manual", self.clock)
        hist = self.store.get("m-up")["history"]
        self.assertEqual(len(hist), health.HISTORY_MAX)
        self.assertEqual([h["at"] for h in hist], sorted(h["at"] for h in hist))
        self.assertGreater(hist[0]["at"], 2000.0 + 4 * 10)

    def test_never_shows_not_monitored_even_if_a_stale_result_exists(self):
        self.store.record("m-never", "up", 1.0, 5, None, "manual")
        self.assertEqual(health.view(self.rec("m-never"), self.store.get("m-never"))["status"], "not-monitored")

    def test_unchecked_is_unknown(self):
        self.assertEqual(health.view(self.rec("m-up"), {})["status"], "unknown")

    def test_file_is_private_and_atomic(self):
        health.check(self.rec("m-up"), self.store, Runner(), "manual", self.clock)
        self.assertEqual(oct(self.store.path.stat().st_mode & 0o777), "0o600")
        self.assertEqual([p.name for p in self.tmp.glob(".health-*")], [])

    def test_corrupt_file_reads_as_empty(self):
        self.store.path.write_text("{not json")
        self.assertEqual(self.store.load(), {})

    def test_forget_removes_result(self):
        health.check(self.rec("m-up"), self.store, Runner(), "manual", self.clock)
        self.store.forget("m-up")
        self.assertEqual(self.store.get("m-up"), {})


class Scheduling(Base):
    def test_sweep_checks_only_watched(self):
        r = Runner(self.clock, down=["m-down"])
        done = health.sweep(self.inv, self.store, r, 300, self.clock)
        self.assertEqual(sorted(done), ["m-down", "m-up"])
        self.assertEqual(sorted(r.calls), ["m-down", "m-up"])  # never / on-request untouched
        self.assertEqual(self.store.get("m-down")["status"], "down")
        self.assertEqual(self.store.get("m-up")["status"], "up")

    def test_not_due_until_interval_elapsed(self):
        r = Runner()
        health.sweep(self.inv, self.store, r, 300, self.clock)
        r.calls.clear()
        self.clock.t += 299
        self.assertEqual(health.sweep(self.inv, self.store, r, 300, self.clock), [])
        self.clock.t += 1
        self.assertEqual(sorted(health.sweep(self.inv, self.store, r, 300, self.clock)), ["m-down", "m-up"])

    def test_interval_zero_turns_scheduler_off(self):
        r = Runner()
        self.assertEqual(health.sweep(self.inv, self.store, r, 0, self.clock), [])
        self.assertEqual(r.calls, [])

    def test_one_dead_machine_does_not_stop_the_sweep(self):
        r = Runner(self.clock, down=["m-down"])
        health.sweep(self.inv, self.store, r, 300, self.clock)
        self.assertEqual(self.store.get("m-up")["status"], "up")

    def test_demoted_machine_is_no_longer_swept(self):
        self.inv.set_contact("m-up", "on-request")
        r = Runner()
        health.sweep(self.inv, self.store, r, 300, self.clock)
        self.assertNotIn("m-up", r.calls)

    def test_clamp_interval(self):
        self.assertEqual(health.clamp_interval(0), 0)
        self.assertEqual(health.clamp_interval(5), health.MIN_INTERVAL_S)
        self.assertEqual(health.clamp_interval("x"), health.DEFAULT_INTERVAL_S)
        self.assertEqual(health.clamp_interval(True), health.DEFAULT_INTERVAL_S)
        self.assertEqual(health.clamp_interval(600), 600)

    def test_load_runner(self):
        self.assertIsInstance(health.load_runner(""), health.SshRunner)  # the shipped default is a real check
        self.assertIs(health.load_runner("none"), health.no_transport_runner)
        with self.assertRaises(HorosError):
            health.load_runner("nocolon")


class Deadline(Base):
    def test_deadline_worker_uses_the_calling_profile(self):
        from tests.activated import activate

        home = self.tmp / "home/profiles/coder"
        activate(self, profile_home=home)
        caller = contextvars.copy_context()
        activate(self, profile_home=self.tmp / "home/profiles/ops")
        seen = []
        caller.run(health.check, self.rec("m-up"), self.store, lambda *_: seen.append(horos.host.profile_home()))
        self.assertEqual(seen, [home])

    def test_hung_runner_is_down_timeout_and_the_sweep_goes_on(self):
        import threading
        gate = threading.Event()
        self.addCleanup(gate.set)

        def hang(machine, access):
            gate.wait(30)

        out = health.check(self.rec("m-up"), self.store, hang, "scheduled", time.time, timeout=0.05)
        self.assertEqual((out["status"], out["error"]), ("down", "timeout"))
        other = health.HealthStore(self.tmp / "other/health.json")
        self.assertIn("m-up", health.sweep(self.inv, other, Runner(), 60, self.clock))
        self.assertNotIn("m-up", health.sweep(self.inv, self.store, Runner(), 60, lambda: out["at"] + 61))

    def test_record_runner_gets_the_whole_record(self):
        seen = []

        def r(rec):
            seen.append(rec["machine"])

        r.wants_record = True
        health.check(self.rec("m-up"), self.store, r, "scheduled", self.clock)
        self.assertEqual(seen, ["m-up"])


class Ssh(Base):
    """The shipped transport, with a fake ``subprocess.run`` (the real one is blocked in Base)."""

    def setUp(self):
        super().setUp()
        def resolve(argv, **kw):
            self.assertEqual(argv[:3], ["ssh", "-G", "-F"])
            with mock.patch.object(subprocess, "Popen", _REAL_POPEN):
                return _REAL_RUN(argv, **kw)
        patch = mock.patch.object(subprocess, "run", resolve)
        patch.start()
        self.addCleanup(patch.stop)
        self.home = test_console.ssh_home(self.tmp, "Host box-ok box-bad\n  HostName 192.0.2.1\n")
        self.inv.add("box-ok", "b1", "ssh", contact="watched", console={"kinds": ["ssh"], "ssh_alias": "box-ok"})
        self.inv.add("box-noalias", "b1", "ssh", contact="watched")
        self.inv.add("box-unlisted", "b1", "ssh", contact="watched", console={"kinds": ["ssh"], "ssh_alias": "nope"})
        self.calls = []

    def fake(self, rc=0, err="", raises=None):
        def run(argv, **kw):
            self.calls.append((argv, kw))
            if raises:
                raise raises
            return subprocess.CompletedProcess(argv, rc, "", err)
        return health.SshRunner(self.home, run=run)

    def chk(self, name, runner):
        return health.check(self.rec(name), self.store, runner, "manual", self.clock)

    def test_up_runs_exactly_one_batchmode_ssh_to_the_alias(self):
        target = agent.destination(self.home / ".ssh" / "config", "box-ok")
        key = hashlib.sha256(os.fsencode(health.data_dir().resolve()) + b"\0" + target.encode()).hexdigest()[:12]
        mux = ["-o", "ControlMaster=auto", "-o", f"ControlPath=/m/{key}-%C", "-o", "ControlPersist=60s"]
        with mock.patch.object(agent, "mux_dir", return_value=Path("/m")):  # 9.1 mux: a fixed control dir
            out = self.chk("box-ok", self.fake(0))
            bare = health.SshRunner(self.home).argv("box-ok")
        self.assertEqual(out["status"], "up")
        argv, kw = self.calls[0]
        self.assertEqual(argv, ["ssh", "-F", str(self.home / ".ssh" / "config"), "-o", "BatchMode=yes", "-o",
                                "ConnectTimeout=5", "-o", "ConnectionAttempts=1", *mux, "--", "box-ok", "true"])
        self.assertEqual(bare, argv)
        with mock.patch.object(agent, "mux_dir", return_value=None):
            self.assertNotIn("ControlMaster=auto", health.SshRunner(self.home).argv("box-ok"))
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(kw["stdin"], subprocess.DEVNULL)
        self.assertLessEqual(kw["timeout"], 10)  # a hard bound on the subprocess

    def test_default_home_split_still_passes_the_checked_file_with_dash_F(self):
        """The gateway case: $HOME holds the config, the passwd home does not. No explicit home must still -F."""
        r = self.fake(0)
        r.home = None
        with mock.patch.dict(os.environ, {"HOME": str(self.home)}):
            self.assertEqual(self.chk("box-ok", r)["status"], "up")
        self.assertEqual(self.calls[0][0][:3], ["ssh", "-F", str(self.home / ".ssh" / "config")])

    def test_relative_include_is_checked_where_ssh_resolves_it_the_passwd_home(self):
        home = test_console.ssh_home(self.tmp / "h2", "Include extra.conf\n", {"extra.conf": "Host only-in-home\n"})
        pw = test_console.ssh_home(self.tmp / "pw", "", {"extra.conf": "Host only-in-pw\n"})
        for a in ("only-in-home", "only-in-pw"):
            self.inv.add(a, "b1", "ssh", contact="watched", console={"kinds": ["ssh"], "ssh_alias": a})
        r = self.fake(0)
        r.home = None
        with mock.patch.dict(os.environ, {"HOME": str(home)}), \
                mock.patch.object(health, "_passwd_home", return_value=str(pw)):
            self.assertEqual(self.chk("only-in-pw", r)["status"], "up")
            self.assertEqual(self.chk("only-in-home", r)["status"], "unknown")

    @unittest.skipUnless(shutil.which("ssh"), "needs the ssh client")
    def test_real_ssh_split_home_resolves_alias_only_with_the_runner_argv(self):
        """Real ``ssh -G`` under a HOME/passwd split: the runner's argv resolves the alias; the old argv does not."""
        pw = Path(pwd.getpwuid(os.getuid()).pw_dir)
        if "box-ok" in ssh_config_aliases(pw):
            self.skipTest("passwd home already defines box-ok")
        r = health.SshRunner(None)
        with mock.patch.dict(os.environ, {"HOME": str(self.home)}), mock.patch.object(subprocess, "Popen", _REAL_POPEN):
            argv = r.argv("box-ok", config=r.config_file())
            old = ["ssh", "-o", "BatchMode=yes", "--", "box-ok", "true"]
            good = _REAL_RUN(["ssh", "-G", *argv[1:-1]], text=True, capture_output=True)
            bad = _REAL_RUN(["ssh", "-G", *old[1:-1]], text=True, capture_output=True)
        self.assertIn("hostname 192.0.2.1", good.stdout)
        self.assertNotIn("hostname 192.0.2.1", bad.stdout)  # the old argv: ssh read the passwd home

    def test_unreachable_is_down_with_the_last_stderr_line(self):
        out = self.chk("box-ok", self.fake(255, "warn\nssh: connect to host x port 22: Connection refused\n"))
        self.assertEqual(out["status"], "down")
        self.assertIn("Connection refused", out["error"])

    def test_ssh_timeout_is_down(self):
        out = self.chk("box-ok", self.fake(raises=subprocess.TimeoutExpired("ssh", 8)))
        self.assertEqual((out["status"], out["error"]), ("down", "timeout"))

    def test_no_alias_or_alias_not_in_ssh_config_is_unknown_and_runs_nothing(self):
        r = self.fake(0)
        for name in ("box-noalias", "box-unlisted"):
            self.assertEqual(self.chk(name, r)["status"], "unknown")
        self.assertEqual(self.calls, [])

    def test_missing_ssh_client_is_unknown_not_down(self):
        self.assertEqual(self.chk("box-ok", self.fake(raises=FileNotFoundError()))["status"], "unknown")

    def test_policy_still_gates_the_shipped_transport(self):
        self.inv.add("box-never", "b1", "ssh", console={"kinds": ["ssh"], "ssh_alias": "box-ok"})  # contact never
        r = self.fake(0)
        with self.assertRaises(HorosError):
            self.chk("box-never", r)
        self.assertEqual(self.calls, [])


class Report(Base):
    def test_report_includes_health_in_json_and_md(self):
        health.check(self.rec("m-down"), self.store, Runner(self.clock, down=["m-down"]), "scheduled", self.clock)
        health.check(self.rec("m-up"), self.store, Runner(self.clock, cost=0.1), "scheduled", self.clock)
        data = json.loads(report.render(self.inv, "json", self.store))
        by = {r["machine"]: r["health"] for rs in data["boards"].values() for r in rs}
        self.assertEqual(by["m-never"]["status"], "not-monitored")
        self.assertEqual(by["m-req"]["status"], "unknown")
        self.assertEqual(by["m-up"]["status"], "up")
        self.assertEqual(by["m-down"]["status"], "down")
        self.assertEqual(by["m-down"]["last_error"], "connection refused")
        md = report.render(self.inv, "md", self.store)
        self.assertIn("| health |", md)
        self.assertIn("down (250 ms): connection refused", md)
        self.assertIn("not-monitored", md)

    def test_notify_target_default_is_empty_and_report_sends_nothing(self):
        self.assertEqual(horos.configure()["notify_target"], "")
        sent = []
        self.assertFalse(report.notify("x", "", sender=lambda *a: sent.append(a)))
        self.assertEqual(sent, [])

    def test_hw_report_tool_and_retire_forget_health(self):
        horos._state["cfg"] = horos.configure(None, inventory_path=str(self.inv.path))
        self.addCleanup(lambda: horos._state.update(cfg=dict(horos._CFG)))
        health.check(self.rec("m-up"), horos._health(), Runner(), "manual", self.clock)
        rep = json.loads(horos.hw_report({"format": "json"}))["report"]
        self.assertEqual(rep["boards"]["b1"][2]["health"]["status"], "up")
        horos.hw_retire({"machine": "m-up"})  # refused: only the operator retires
        self.assertEqual(horos._health().get("m-up")["status"], "up")
        self.assertEqual(hw("retire", "m-up"), 0)
        self.assertEqual(horos._health().get("m-up"), {})


class Api(test_console.Env):
    """The page's routes: signed-in browser click only; policy and lock rules come from the store."""

    def setUp(self):
        super().setUp()
        self.clock = Clock()
        self.runner = Runner(self.clock, down=["box-w"])
        self.rt.runner = self.runner
        self.rt.interval = 0  # no background thread in tests; sweeps are driven directly above
        self.addCleanup(self.rt.stop_scheduler)

    def check(self, c, ent, **kw):
        return c.post(f"/api/plugins/horos/health/{ent}/check", **kw)

    def test_entities_carry_health_and_full_fields_refs_only(self):
        self.inv.add("box-v", "board-y", "ssh", vault=["ref-one"])
        c = self.client()
        ents = {e["id"]: e for e in c.get("/api/plugins/horos/entities").json()["entities"]}
        self.assertEqual(ents["box-n"]["health"]["status"], "not-monitored")
        self.assertEqual(ents["box-a"]["health"]["status"], "unknown")
        self.assertEqual(ents["box-v"]["vault"], ["ref-one"])
        for k in ("access", "watched", "type", "lock", "contact", "board"):
            self.assertIn(k, ents["box-a"])
        self.assertEqual(self.runner.calls, [])  # reading the list contacts nothing

    def test_check_now_on_request_by_click(self):
        c = self.client()
        r = self.check(c, "box-a")
        self.assertEqual((r.status_code, r.json()["health"]["status"]), (200, "up"))
        self.assertEqual(self.runner.calls, ["box-a"])
        listed = {e["id"]: e for e in c.get("/api/plugins/horos/entities").json()["entities"]}
        self.assertEqual(listed["box-a"]["health"]["status"], "up")
        self.assertEqual(len(listed["box-a"]["health"]["history"]), 1)

    def test_check_now_down_shows_error(self):
        r = self.check(self.client(), "box-w")
        self.assertEqual((r.json()["health"]["status"], r.json()["health"]["error"]), ("down", "connection refused"))

    def test_check_now_never_refused_and_not_contacted(self):
        r = self.check(self.client(), "box-n")
        self.assertEqual((r.status_code, r.json()["detail"]), (403, "contact_never"))
        self.assertEqual(self.runner.calls, [])

    def test_check_now_unknown_machine(self):
        self.assertEqual(self.check(self.client(), "nope").status_code, 409)

    def test_check_now_refuses_tokens_headers_and_anonymous(self):
        c = self.client()
        for kw in ({"headers": {"X-Hermes-Session-Token": gated_app.LEGACY_TOKEN}},
                   {"headers": {"Authorization": "Bearer tok-alice"}}):
            self.assertGreaterEqual(self.check(c, "box-a", **kw).status_code, 400)
        self.assertEqual(self.check(self.client(user=None), "box-a").status_code, 401)
        self.assertEqual(self.runner.calls, [])

    def test_mutations_refuse_tokens_and_anonymous(self):
        c = self.client()
        hdr = {"headers": {"X-Hermes-Session-Token": gated_app.LEGACY_TOKEN}}
        self.assertGreaterEqual(c.post("/api/plugins/horos/machines", json={"machine": "z", "board": "b", "access": "ssh"}, **hdr).status_code, 400)
        self.assertGreaterEqual(c.post("/api/plugins/horos/machines/box-a/retire", json={"confirm": True}, **hdr).status_code, 400)
        anon = self.client(user=None)
        self.assertEqual(anon.post("/api/plugins/horos/machines", json={"machine": "z", "board": "b", "access": "ssh"}).status_code, 401)
        self.assertNotIn("z", [r["machine"] for r in self.inv.list()])
        self.assertIn("box-a", [r["machine"] for r in self.inv.list()])

    def test_add_defaults_to_contact_never_and_is_file_only(self):
        c = self.client()
        r = c.post("/api/plugins/horos/machines", json={"machine": "new-box", "board": "b9", "access": "ssh", "vault": ["ref-x"]})
        self.assertEqual((r.status_code, r.json()["contact"]), (200, "never"))
        self.assertEqual(self.inv.get("new-box")["vault"], ["ref-x"])
        self.assertEqual(self.runner.calls, [])

    def test_add_rejects_bad_input_and_vault_values(self):
        c = self.client()
        base = {"machine": "n2", "board": "b", "access": "ssh"}
        self.assertEqual(c.post("/api/plugins/horos/machines", json={**base, "access": "rdp"}).status_code, 409)
        self.assertEqual(c.post("/api/plugins/horos/machines", json={**base, "vault": ["hunter2 is the password"]}).status_code, 409)
        self.assertEqual(c.post("/api/plugins/horos/machines", json={**base, "password": "x"}).status_code, 422)
        self.assertEqual(c.post("/api/plugins/horos/machines", json={**base, "machine": "box-a"}).status_code, 409)

    def test_edit_type_contact_lock(self):
        c = self.client()
        r = c.patch("/api/plugins/horos/machines/box-a", json={"type": "dev", "contact": "watched"})
        self.assertEqual((r.status_code, r.json()["type"], r.json()["contact"], r.json()["watched"]), (200, "dev", "watched", True))
        r = c.patch("/api/plugins/horos/machines/box-a", json={"lock": "frozen"})
        self.assertEqual(r.json()["lock"], "frozen")

    def test_frozen_refuses_edit_and_retire(self):
        c = self.client()
        r = c.patch("/api/plugins/horos/machines/box-f", json={"type": "dev"})
        self.assertEqual(r.status_code, 409)
        self.assertIn("frozen", r.json()["detail"])
        self.assertEqual(c.patch("/api/plugins/horos/machines/box-f", json={"contact": "watched"}).status_code, 409)
        r = c.post("/api/plugins/horos/machines/box-f/retire", json={"confirm": True})
        self.assertEqual(r.status_code, 409)
        self.assertIn("box-f", [x["machine"] for x in self.inv.list()])
        # unlock is the way out
        self.assertEqual(c.patch("/api/plugins/horos/machines/box-f", json={"lock": "none"}).status_code, 200)
        self.assertEqual(c.post("/api/plugins/horos/machines/box-f/retire", json={"confirm": True}).status_code, 200)

    def test_retire_needs_explicit_confirm_and_drops_health(self):
        c = self.client()
        self.check(c, "box-a")
        self.assertEqual(c.post("/api/plugins/horos/machines/box-a/retire", json={}).status_code, 422)
        self.assertEqual(c.post("/api/plugins/horos/machines/box-a/retire", json={"confirm": False}).status_code, 422)
        self.assertIn("box-a", [x["machine"] for x in self.inv.list()])
        self.assertEqual(c.post("/api/plugins/horos/machines/box-a/retire", json={"confirm": True}).json(), {"retired": "box-a"})
        self.assertEqual(self.rt.health_store().get("box-a"), {})

    def test_scheduler_thread_starts_once_and_touches_only_watched(self):
        import time
        self.rt.interval, self.rt.tick = 60, 0.01
        c = self.client()
        c.get("/api/plugins/horos/entities")
        first = self.rt._sched
        c.get("/api/plugins/horos/entities")
        self.assertIs(self.rt._sched, first)
        for _ in range(200):
            if self.rt.health_store().get("box-w"):
                break
            time.sleep(0.02)
        self.rt.stop_scheduler()
        self.assertEqual(self.rt.health_store().get("box-w")["status"], "down")
        self.assertEqual(set(self.runner.calls), {"box-w"})  # box-a on-request, box-n never, box-u on-request, box-f frozen+on-request

    def test_default_runner_is_the_ssh_check_and_the_scheduler_starts_without_a_setting(self):
        self.rt.runner = None
        self.rt.interval, self.rt.tick = 60, 0.01
        fake = mock.Mock(side_effect=lambda argv, **kw: _REAL_RUN(argv, **kw) if argv[1] == "-G" else
                         subprocess.CompletedProcess(argv, 0, "", ""))
        with mock.patch.object(subprocess, "run", fake):
            c = self.client()
            c.get("/api/plugins/horos/entities")
            self.assertIsNotNone(self.rt._sched)
            ent = next(e for e in c.get("/api/plugins/horos/entities").json()["entities"] if e["machine"] == "box-a")
            r = self.check(c, ent["id"])
            self.rt.stop_scheduler()
        self.assertEqual(r.json()["health"]["status"], "up")
        self.assertTrue(all(a[0][0][:1] == ["ssh"] for a in fake.call_args_list))
        self.assertTrue(any(a[0][0][-2] == "box-a" for a in fake.call_args_list))

    def test_probe_runner_none_switches_checks_off(self):
        self.rt.runner = None
        self.rt.interval = 60
        self.rt.settings = lambda: {"probe_runner": "none"}
        c = self.client()
        c.get("/api/plugins/horos/entities")
        self.assertIsNone(self.rt._sched)
        ent = next(e for e in c.get("/api/plugins/horos/entities").json()["entities"] if e["machine"] == "box-a")
        self.assertEqual(self.check(c, ent["id"]).json()["health"]["status"], "unknown")


if __name__ == "__main__":
    unittest.main()


@unittest.skipUnless(shutil.which("ssh"), "needs the ssh client")
class ApiRealRunner(test_console.Env):
    """Check now through the page's route with NO runner injected: the shipped SshRunner and the real ``ssh``.

    The target is a ProxyCommand that records a marker and fails, so nothing leaves the machine. $HOME holds the
    config and differs from the passwd home (the real gateway's split).
    """

    def setUp(self):
        super().setUp()
        self.addCleanup(self.rt.stop_scheduler)
        self.rt.runner, self.rt.interval, self.rt.home = None, 0, None
        self.marker = self.tmp / "marker"
        self.home = test_console.ssh_home(
            self.tmp / "gw", "Host split-box\n  HostName 192.0.2.1\n  ProxyCommand sh -c 'echo hit >> \"%s\"; exit 1'\n" % self.marker)
        self.inv.add("split-box", "board-x", "ssh", contact="on-request", console={"kinds": ["ssh"], "ssh_alias": "split-box"})
        patcher = mock.patch.dict(os.environ, {"HOME": str(self.home)})
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_check_now_reads_the_checked_config_not_the_passwd_home(self):
        self.assertNotEqual(str(self.home), pwd.getpwuid(os.getuid()).pw_dir)  # ssh reads the passwd home
        r = self.client().post("/api/plugins/horos/health/split-box/check")
        h = r.json()["health"]
        self.assertEqual((r.status_code, h["status"]), (200, "down"))  # the ProxyCommand fails: a real down
        self.assertTrue(self.marker.exists(), "ssh did not read the config that was checked")
        self.assertNotIn("resolve hostname", h["error"].lower())

    def test_check_now_finds_a_proxy_command_on_the_gateways_own_path(self):
        tools = self.tmp / "tools"
        tools.mkdir()
        (tools / "site-proxy").write_text('#!/bin/sh\necho hit >> "%s"\nexit 1\n' % self.marker)
        (tools / "site-proxy").chmod(0o755)
        (self.home / ".ssh" / "config").write_text("Host split-box\n  HostName 192.0.2.1\n  ProxyCommand site-proxy\n")
        with mock.patch.dict(os.environ, {"PATH": f"{tools}:{os.environ['PATH']}"}):
            self.client().post("/api/plugins/horos/health/split-box/check")
        self.assertTrue(self.marker.exists(), "the check ran ssh without the gateway's PATH")

    def test_proof_driver_passes_on_real_runner_and_refuses_a_stand_in(self):
        sys.path.insert(0, str(Path(__file__).resolve().parent / "harness"))
        import proof_real
        c = self.client()
        hh = self.tmp / "gwhome"
        (hh / "plugins" / "horos").mkdir(parents=True)
        (hh / "config.yaml").write_text("plugins:\n  entries:\n    horos:\n      settings:\n        health_interval_s: 300\n")

        def via(base, cookie, method, path):
            r = c.request(method, "/api/plugins/horos" + path)
            return r.status_code, r.json()
        args = ["--base", "http://x", "--hermes-home", str(hh), "--expect", "split-box=down", "box-n=not-monitored"]
        env = mock.patch.dict(os.environ, {proof_real.COOKIE_ENV: "hermes_session_at_x1=v"})
        with env, mock.patch.object(proof_real, "call", via):
            self.assertEqual(proof_real.main(args), 0)
            self.assertEqual(proof_real.main(args[:-2] + ["split-box=up", "box-n=not-monitored"]), 1)
            (hh / "plugins" / "horos" / "r1synth.py").write_text("")
            self.assertEqual(proof_real.main(args), 1)  # a stand-in file in the plugin dir fails the proof
            (hh / "plugins" / "horos" / "r1synth.py").unlink()
            (hh / "config.yaml").write_text("plugins:\n  entries:\n    horos:\n      settings:\n        probe_runner: x:y\n")
            self.assertEqual(proof_real.main(args), 1)


class ProofCookie(unittest.TestCase):
    """proof_real.py takes the suffixed session cookie from the environment or stdin, never from argv."""

    COOKIE = "hermes_session_at_x1=sekret-token"

    def run_proof(self, extra, env=None, stdin=""):
        sys.path.insert(0, str(Path(__file__).resolve().parent / "harness"))
        import io
        import proof_real
        seen = []

        class Resp(io.BytesIO):
            status = 200

        def urlopen(req, timeout=None):
            seen.append(req.get_header("Cookie"))
            return Resp(b'{"entities": []}')
        argv = ["--base", "http://x", "--hermes-home", str(Path(tempfile.gettempdir()) / "nope"), "--expect", "m=up", *extra]
        with mock.patch.dict(os.environ, env or {}, clear=True), mock.patch("sys.stdin", io.StringIO(stdin)), \
                mock.patch("urllib.request.urlopen", urlopen):
            rc = proof_real.main(argv)
        return rc, seen, argv

    def test_env_cookie_is_found_by_prefix_and_sent_but_never_in_argv(self):
        env = {"HOROS_PROOF_COOKIE": f"theme=dark; {self.COOKIE}; other=1"}
        rc, seen, argv = self.run_proof([], env)
        self.assertEqual(seen, [self.COOKIE])
        self.assertFalse(any("sekret" in a or "hermes_session_" in a for a in argv))
        self.assertEqual(rc, 1)  # the machine is absent from the stubbed inventory: the driver still fails closed

    def test_cookie_stdin_flag_reads_stdin_and_ignores_the_environment(self):
        rc, seen, argv = self.run_proof(["--cookie-stdin"], {"HOROS_PROOF_COOKIE": "hermes_session_at_x1=env"},
                                        stdin=self.COOKIE + "\n")
        self.assertEqual(seen, [self.COOKIE])
        self.assertFalse(any("sekret" in a for a in argv))

    def test_no_hermes_session_cookie_is_a_usage_error_and_sends_nothing(self):
        for env in ({}, {"HOROS_PROOF_COOKIE": "theme=dark"}):
            seen = []
            with self.assertRaises(SystemExit) as cm:
                seen = self.run_proof([], env)[1]
            self.assertEqual((cm.exception.code, seen), (2, []))
