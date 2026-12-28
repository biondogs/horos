"""R2-01 M2 tests RA13-RA22: the connected model and the agent client, against an in-process fake daemon.

One extra test runs the real agentd/target/release/horos-agentd on a temp socket (skipped if it is not built).
"""

import contextvars
import dataclasses
import hashlib
import itertools
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from horos import agent, host, store  # noqa: E402
from horos.agent_policy import PolicyDenied, check_policy, policy_sha256, preset_for, preset_named, preset_policy  # noqa: E402
from horos.store import HorosError, Inventory  # noqa: E402
from tests.activated import activate  # noqa: E402
from tests.fake_agentd import FakeDaemon  # noqa: E402

SHA = "ab" * 32
BIN = "/home/u/.horos/agentd/0.1.0-9f2c1a7e/horos-agentd"
ALIAS = "m1-ssh"


def mux(d="/m"):
    target = agent.destination("/dev/null", ALIAS)
    key = hashlib.sha256(os.fsencode(store.data_dir().resolve()) + b"\0" + target.encode()).hexdigest()[:12]
    return ["-o", "ControlMaster=auto", "-o", f"ControlPath={d}/{key}-%C", "-o", "ControlPersist=60s"]


REAL_BIN = Path(os.environ.get("HOROS_AGENTD_BIN")
                or Path(__file__).resolve().parents[1] / "agentd" / "target" / "release" / "horos-agentd")


def agent_block(level="dev", **over):
    return {"state": "installed", "version": "0.1.0", "sha256": SHA, "target": "x86_64-unknown-linux-musl",
            "bin": BIN, "unit": "user", "run_as": "u", "installed_at": "2026-12-20T17:00:00Z",
            "policy": preset_policy(level), **over}


class Rig:
    """Spawns a fresh fake daemon per bridge and records the argv, the daemons and the failure reports."""

    def __init__(self, **daemon_kw):
        self.daemon_kw, self.daemons, self.argvs, self.reports = daemon_kw, [], [], []
        self.machine = {"policy_sha": daemon_kw.pop("policy_sha", None), "pushed": []}

    def spawn(self, argv):
        self.argvs.append(argv)
        daemon = FakeDaemon(**{"sha": SHA, "machine": self.machine, **self.daemon_kw})
        daemon.start()
        self.daemons.append(daemon)
        return agent.Connection(*daemon.client_files())

    def env(self):
        return agent.BridgeEnv("/dev/null", frozenset({ALIAS}), self.spawn, lambda s, e: self.reports.append((s, e)))

    def methods(self, i=0):
        return [r["method"] for r in self.daemons[i].requests]


class ModelCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.inv = Inventory(Path(tmp.name) / "inventory.yaml")
        env = mock.patch.dict(os.environ, {"HERMES_HOME": tmp.name})  # a refused tool call writes an audit line there
        env.start()
        self.addCleanup(env.stop)

    def make(self, name="m1", type="dev", lock=None):
        """A connected record: the install's agent block first, then the operator's contact write."""
        self.inv.add(name, "b", "ssh", type, console={"kinds": ["ssh"], "ssh_alias": ALIAS})
        self.inv.set_agent(name, agent_block(type or "production"))
        out = self.inv.set_contact(name, "connected", operator=True)
        return self.inv.set_lock(name, lock) if lock else out

    def tools(self):
        host = activate(self, {"inventory_path": str(self.inv.path)})
        return lambda n, a: json.loads(host.call_tool(n, a))

    def test_ra13_connected_only_via_operator_path(self):
        inv, call = self.inv, self.tools()
        inv.add("m", "b", "ssh", "dev")
        self.assertIn("error", call("hw_add", {"machine": "n", "board": "b", "access": "ssh", "contact": "connected"}))
        self.assertIn("error", call("hw_contact", {"machine": "m", "contact": "connected"}))
        with self.assertRaises(HorosError):  # the operator path still needs an installed agent
            inv.set_contact("m", "connected", operator=True)
        inv.set_agent("m", agent_block())
        with self.assertRaises(HorosError):  # ...and without the operator flag nothing connects
            inv.set_contact("m", "connected")
        self.assertEqual(inv.set_contact("m", "connected", operator=True)["contact"], "connected")
        for tool, args in (("hw_contact", {"contact": "watched"}), ("hw_contact", {"contact": "never"}),
                           ("hw_watch", {"state": "off"}), ("hw_watch", {"state": "on"})):
            self.assertIn("error", call(tool, {"machine": "m", **args}), (tool, args))
        self.assertEqual(inv.get("m")["contact"], "connected")
        inv.add("r", "b", "ssh", "restricted")
        inv.set_agent("r", agent_block("restricted"))
        with self.assertRaises(HorosError):
            inv.set_contact("r", "connected")
        self.assertEqual(inv.set_contact("r", "connected", operator=True)["contact"], "connected")
        with self.assertRaises(HorosError):  # restricted never silently drops a connected record to never
            self.make("c2").get("type") and inv.set_type("c2", "restricted", operator=True)
        with self.assertRaises(HorosError):  # leaving or retiring is a decommission: uninstall first
            inv.set_contact("m", "watched", operator=True)
        with self.assertRaises(HorosError):
            inv.retire("m")
        inv.set_agent("m", {"state": "none"})
        self.assertEqual(inv.set_contact("m", "watched", operator=True)["contact"], "watched")
        self.assertNotIn("agent", next(r for r in inv.load() if r["machine"] == "m"))
        inv.retire("r", force_forget=True)

    def test_ra14_watched_mirror_erratum(self):
        self.inv.save([
            {"machine": "w", "board": "b", "contact": "watched", "watched": False},
            {"machine": "c", "board": "b", "contact": "connected"},
            {"machine": "o", "board": "b", "contact": "on-request", "watched": True},
            {"machine": "n", "board": "b", "contact": "never", "watched": True},
            {"machine": "l", "board": "b", "watched": True},
        ])
        got = {r["machine"]: (r["contact"], r["watched"]) for r in self.inv.list()}
        self.assertEqual(got, {"w": ("watched", True), "c": ("connected", True), "o": ("on-request", False),
                               "n": ("never", False), "l": ("never", False)})
        self.assertEqual({r["machine"] for r in self.inv.list(watched=True)}, {"w", "c"})
        self.assertEqual(store.effective_contact({"watched": True}), "never")
        self.make()
        raw = next(r for r in self.inv.load() if r["machine"] == "m1")
        self.assertEqual((raw["contact"], raw["watched"]), ("connected", True))

    def test_ra15_agent_access_truth_table(self):
        aliases = {"good"}
        for contact, state, lock, access, alias in itertools.product(
                store.CONTACTS, store.AGENT_STATES, store.LOCKS, store.ACCESS, ("good", "unlisted", "bad alias", None)):
            rec = {"machine": "m", "board": "b", "access": access, "lock": lock, "contact": contact,
                   "agent": {"state": state}, "console": {"kinds": ["ssh"], "ssh_alias": alias} if alias else None}
            want = (contact == "connected" and state in ("installed", "update-available") and lock == "none"
                    and access == "ssh" and alias == "good")
            self.assertEqual(agent.access_refusal(store.effective(rec), aliases) is None, want, rec)
        self.assertIsNotNone(agent.access_refusal(store.effective({"machine": "m", "board": "b", "access": "ssh",
                                                                    "id": "BAD ID", "contact": "connected"}), aliases))

    def test_ra16_frozen_refuses_everything_but_stats(self):
        rig = Rig()
        self.make("f")
        frozen = self.inv.set_lock("f", "frozen")
        for purpose in ("tool", "install", "upgrade", "uninstall"):
            self.assertEqual(agent.access_refusal(frozen, {ALIAS}, purpose), "machine is frozen")
            with self.assertRaises(agent.AgentRefused):
                agent.open_session(frozen, rig.env(), purpose)
        self.assertEqual(rig.argvs, [])
        with self.assertRaises(HorosError):
            self.inv.set_contact("f", "watched", operator=True)
        with agent.open_session(frozen, rig.env(), "stats") as s:
            self.assertEqual(s.call("stats.current").result, {"echo": "stats.current"})
        pool = agent.Pool(rig.env())
        self.make("g")
        pool.session(self.inv.get("g"))
        self.inv.set_lock("g", "frozen")
        with self.assertRaises(agent.AgentRefused):
            pool.session(self.inv.get("g"))
        pool.close()

    def test_pool_rereads_a_callable_env_so_a_new_ssh_host_needs_no_restart(self):
        rig, entity = Rig(), self.make()
        current = [dataclasses.replace(rig.env(), aliases=frozenset())]
        pool = agent.Pool(lambda: current[0])
        with self.assertRaises(agent.AgentRefused):
            pool.session(entity)       # the alias is not a Host yet
        current[0] = rig.env()         # the operator adds it to the ssh config
        pool.session(entity)
        self.assertEqual(len(rig.argvs), 1)
        pool.close()

    def test_bridge_worker_uses_the_served_home_after_another_activation(self):
        rig, entity = Rig(), self.make()
        home = self.inv.path.parent / "profiles/coder"
        activate(self, profile_home=home)
        caller = contextvars.copy_context()
        activate(self, profile_home=self.inv.path.parent / "profiles/ops")
        seen = []

        def spawn(argv):
            seen.append((host.profile_home(), agent._mux_candidates()[0]))
            return rig.spawn(argv)

        pool = agent.Pool(dataclasses.replace(rig.env(), spawn=spawn))
        with mock.patch.object(agent, "mux_dir", return_value=Path("/m")):
            caller.run(pool.open, entity, "tool").close()
        self.assertIn(caller.run(mux)[3], rig.argvs[0])
        self.assertEqual(seen, [(home, home / "plugin-data/horos/mux")])

    def test_ra17_bridge_argv_is_exactly_9_1(self):
        rig, entity = Rig(), self.make()
        want = ["ssh", "-F", "/dev/null", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "-o", "ConnectionAttempts=1",
                "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=3", *mux(), "--", ALIAS, BIN, "bridge"]
        with mock.patch.object(agent, "mux_dir", return_value=Path("/m")):  # 9.1 mux: a fixed control dir
            self.assertEqual(agent.bridge_argv("/dev/null", ALIAS, BIN), want)
            agent.open_session(entity, rig.env()).close()
        self.assertEqual(rig.argvs, [want])
        for bad in ("relative/bin", "", "/a b", "/a;id", "/a$(id)", "/a'b", "/a\n", "/a|b", None):
            with self.assertRaises(agent.AgentError, msg=repr(bad)):
                agent.open_session({**entity, "agent": {**entity["agent"], "bin": bad}}, rig.env())
            with self.assertRaises(HorosError):
                self.inv.set_agent("m1", {"bin": bad}) if bad is not None else self.inv.set_agent("m1", {"bin": 7})
        with self.assertRaises(agent.AgentError):
            agent.bridge_argv("/c/cfg", "a b", BIN)
        self.assertEqual(len(rig.argvs), 1, "a failing bin spawned nothing")
        self.assertEqual(agent.encode_frame(agent.JSON, 0, b"{}"), bytes.fromhex("00000007" "00" "00000000" "7b7d"))
        for bad_frame in (b"\x00\x00\x00\x04\x00\x00\x00\x00", b"\x00\x10\x00\x06\x00\x00\x00\x00\x00",
                          b"\x00\x00\x00\x05\x09\x00\x00\x00\x00"):
            with self.assertRaises(agent.FrameError):
                agent.read_frame(__import__("io").BytesIO(bad_frame))
        with self.assertRaisesRegex(agent.RpcFailure, "nothing was sent"):  # not a lost connection
            agent.encode_frame(agent.DATA, 1, bytes(agent.MAX_PAYLOAD + 1))

    def test_ra18_sha_mismatch_refuses_tools(self):
        for pin, answers in ((SHA, "cd" * 32), (None, SHA)):
            rig = Rig(sha=answers)
            entity = self.make("x") if pin else {**self.inv.get("x"), "agent": {**self.inv.get("x")["agent"], "sha256": None}}
            with self.assertRaises(agent.ShaMismatch):
                agent.open_session(entity, rig.env())
            self.assertEqual(rig.methods(), ["sys.hello"], "no tool call after a mismatch")
            self.assertEqual(rig.reports[0][0], "failed")
        self.inv.set_agent("x", {"state": "failed", "last_error": rig.reports[0][1]})
        self.assertIn("failed", agent.access_refusal(self.inv.get("x"), {ALIAS}))
        with self.assertRaises(agent.HandshakeError):
            agent.open_session(self.make("y"), Rig(protocol=2).env())

    def test_ra19_policy_hash_mismatch_pushes_before_first_call(self):
        rig, entity = Rig(), self.make()
        with agent.open_session(entity, rig.env()) as s:
            s.call("sys.ping")
        self.assertEqual(rig.methods(), ["sys.hello", "sys.set_policy", "sys.ping"])
        self.assertEqual(rig.daemons[0].policy, entity["agent"]["policy"])
        self.assertEqual(rig.daemons[0].requests[0]["params"]["policy_sha256"], policy_sha256(entity["agent"]["policy"]))
        match = Rig(policy_sha=policy_sha256(entity["agent"]["policy"]))
        with agent.open_session(entity, match.env()) as s:
            s.call("sys.ping")
        self.assertEqual(match.methods(), ["sys.hello", "sys.ping"])
        pool = agent.Pool(rig.env())
        pool.session(entity)
        pool.session(entity).call("sys.ping")
        self.assertEqual(rig.methods(-1), ["sys.hello", "sys.ping"], "the open bridge serves the next call")
        edited = self.inv.set_agent("m1", {"policy": {**entity["agent"]["policy"], "tools": {"hw_exec": False}}})
        pool.session(edited)
        self.assertEqual(rig.daemons[-1].policy["tools"], {"hw_exec": False})
        pool.close()

    def test_calls_to_one_machine_run_at_the_same_time(self):
        together = threading.Barrier(6)
        rig = Rig(on_call=lambda method: method == "exec.run" and together.wait(10))  # broken unless all six are in at once
        pool = agent.Pool(rig.env())
        self.addCleanup(pool.close)
        session = pool.session(self.make())
        with ThreadPoolExecutor(6) as six:
            got = [f.result() for f in [six.submit(session.call, "exec.run", {"argv": ["x"]}) for _ in range(6)]]
        self.assertEqual([r.result for r in got], [{"echo": "exec.run"}] * 6)
        self.assertEqual(len(pool._idle["m1"][1]), agent.IDLE_MAX, "only a few stay open")
        opened = len(rig.daemons)
        for _ in range(3):
            session.call("sys.ping")
        self.assertEqual(len(rig.daemons), opened, "and they are used again")

    def test_a_machine_that_does_not_answer_keeps_no_other_waiting(self):
        rig, dialing, answer = Rig(), threading.Event(), threading.Event()
        self.addCleanup(answer.set)

        def spawn(argv):
            if "stuck-ssh" in argv:
                dialing.set()
                answer.wait(20)
                raise OSError("no route")
            return rig.spawn(argv)
        env = dataclasses.replace(rig.env(), spawn=spawn, aliases=frozenset({ALIAS, "stuck-ssh"}))
        pool, fine = agent.Pool(env), self.make()
        self.addCleanup(pool.close)
        stuck = {**fine, "id": "m2", "machine": "m2", "console": {"kinds": ["ssh"], "ssh_alias": "stuck-ssh"}}
        with ThreadPoolExecutor(2) as two:
            other = two.submit(pool.session, stuck)
            self.assertTrue(dialing.wait(5))
            reply = two.submit(lambda: pool.session(fine).call("sys.ping")).result(5)
            answer.set()
            self.assertIsInstance(other.exception(5), agent.BridgeDown)
        self.assertEqual(reply.result, {"echo": "sys.ping"})

    def together(self, method, one, two):
        """Whether the second call reaches the daemon while the first is still there; if not, it is seen waiting its turn."""
        inside, met, leave = threading.Condition(), [], threading.Event()
        self.addCleanup(leave.set)

        def on_call(name):
            if name == method:
                with inside:
                    met.append(name)
                    inside.notify_all()
                leave.wait(20)
        pool = agent.Pool(Rig(on_call=on_call).env())
        self.addCleanup(pool.close)
        session = pool.session(self.inv.get("m1") if self.inv.list() else self.make())

        def waiting():
            return any(turn.wanted == 2 for turn in list(pool._turns.values()))
        with ThreadPoolExecutor(2) as both:
            calls = [both.submit(session.call, method, one)]
            try:
                with inside:
                    self.assertTrue(inside.wait_for(lambda: met, 10))
                calls.append(both.submit(session.call, method, two))
                with inside:  # one of the two must come true; the limit only ends a broken run
                    self.assertTrue(any(inside.wait_for(lambda: len(met) == 2 or waiting(), 0.05) for _ in range(100)))
                    got = len(met) == 2
            finally:
                leave.set()
            for f in calls:
                f.exception(10)  # each fake daemon knows only its own terminals: being asked is what counts
        self.assertEqual((len(met), pool._turns), (2, {}))
        return got

    def test_only_file_changes_and_one_terminal_are_taken_in_turns(self):
        edit = {"edits": [{"old": "a", "new": "b"}]}
        # only the daemon knows that a link and its target are one file
        self.assertFalse(self.together("fs.patch", {"path": "~/link", **edit}, {"path": "/srv/target", **edit}))
        self.assertTrue(self.together("fs.read", {"path": "~/f"}, {"path": "~/f"}))
        self.assertFalse(self.together("pty.run", {"sid": "pty-1", "command": "a"}, {"sid": "pty-1", "command": "b"}))
        self.assertTrue(self.together("pty.run", {"sid": "pty-1", "command": "a"}, {"sid": "pty-2", "command": "b"}))

    def recorded(self, **rig):
        """A pool that reads the machine's record as it is now, as the plugin's does."""
        rig, entity = Rig(**rig), self.make()
        pool = agent.Pool(rig.env(), lambda machine: self.inv.get(machine))
        self.addCleanup(pool.close)
        return rig, pool, entity

    def narrowed(self, entity):
        return self.inv.set_agent("m1", {"policy": {**entity["agent"]["policy"], "tools": {"hw_exec": False}}})

    def test_alias_edit_while_a_call_runs_retires_only_the_old_bridge(self):
        entered, release = threading.Event(), threading.Event()
        rig, pool, entity = self.recorded(on_call=lambda m: m == "exec.run" and (entered.set(), release.wait(10)))
        pool._env = dataclasses.replace(rig.env(), aliases=frozenset({ALIAS, "box-b"}))
        session = pool.session(entity)
        with ThreadPoolExecutor(1) as one:
            running = one.submit(session.call, "exec.run", {"argv": ["id"]})
            try:
                self.assertTrue(entered.wait(5))
                self.inv.set_console("m1", ["ssh"], "box-b")
                session.call("sys.ping")
            finally:
                release.set()
            self.assertEqual(running.result(5).result, {"echo": "exec.run"})
        session.call("sys.ping")
        self.assertEqual([a[a.index("--") + 1] for a in rig.argvs], [ALIAS, "box-b"])
        self.assertTrue(rig.daemons[0].gone.wait(5))
        self.assertNotIn("sys.ping", rig.methods())

    def test_include_edit_during_hello_reopens_before_the_call(self):
        cfg = self.inv.path.parent / "config"
        inc = cfg.with_name("hosts")
        cfg.write_text(f'Include "{inc}"\n')
        inc.write_text(f"Host {ALIAS}\n  HostName 192.0.2.1\n")
        changes = [f"Host {ALIAS}\n  HostName 192.0.2.2\n"]
        rig, pool, entity = self.recorded(on_call=lambda m: m == "sys.hello" and changes and inc.write_text(changes.pop()))
        pool._env = dataclasses.replace(rig.env(), cfg=str(cfg))
        with mock.patch.object(agent, "mux_dir", return_value=Path("/m")):
            session = pool.session(entity)
            session.call("sys.ping")
            for option in ("Port 23", "User other", "ProxyJump box-b", "IdentityFile /tmp/box-b"):
                inc.write_text(inc.read_text() + f"  {option}\n")
                session.call("sys.ping")
        paths = [arg for argv in rig.argvs for arg in argv if arg.startswith("ControlPath=")]
        self.assertEqual(len(set(paths)), 6)
        self.assertNotIn("sys.ping", rig.methods())
        for daemon in rig.daemons[:-1]:
            self.assertTrue(daemon.gone.wait(5))

    def test_unresolvable_destination_retires_idle_bridge_without_dialling(self):
        rig, pool, entity = self.recorded()
        session = pool.session(entity)
        pool._env = dataclasses.replace(rig.env(), cfg=str(self.inv.path.parent / "missing"))
        with self.assertRaisesRegex(agent.AgentRefused, "destination_unresolved"):
            session.call("sys.ping")
        self.assertTrue(rig.daemons[0].gone.wait(5))
        self.assertEqual(len(rig.argvs), 1)

    def test_pinned_session_never_takes_an_idle_bridge_to_the_new_destination(self):
        rig, pool, rec = self.recorded()
        pool._env = dataclasses.replace(rig.env(), aliases=frozenset({ALIAS, "box-b"}))
        pinned = pool.pinned(rec)
        self.inv.set_console("m1", ["ssh"], "box-b")
        pool.session(self.inv.get("m1")).call("sys.ping")
        with self.assertRaisesRegex(agent.AgentRefused, "destination_changed"):
            pinned.call("stats.current")
        self.assertNotIn("stats.current", rig.methods(-1))
        self.assertEqual(len(rig.argvs), 2)

    def test_pinned_open_cannot_retry_on_the_new_destination(self):
        edits = [lambda: self.inv.set_console("m1", ["ssh"], "box-b")]
        rig, pool, rec = self.recorded(on_call=lambda m: m == "sys.hello" and edits and edits.pop()())
        pool._env = dataclasses.replace(rig.env(), aliases=frozenset({ALIAS, "box-b"}))
        with self.assertRaisesRegex(agent.AgentRefused, "destination_changed"):
            pool.pinned(rec)
        self.assertEqual(len(rig.argvs), 1)
        self.assertTrue(rig.daemons[0].gone.wait(5))

    def test_a_session_older_than_a_policy_change_does_not_bring_the_old_policy_back(self):
        rig, pool, entity = self.recorded()
        kept = pool.session(entity)
        new = self.narrowed(entity)
        pool.session(new).call("sys.ping")
        kept.call("sys.ping")
        late = pool.session(entity)  # read before the edit, used after it
        late.call("sys.ping")
        self.assertEqual(rig.machine["pushed"], [entity["agent"]["policy"], new["agent"]["policy"]])
        self.assertEqual((kept.policy, late.policy), (new["agent"]["policy"],) * 2)
        self.assertEqual(len(rig.daemons), 2, "and they use the open bridge")

    def test_a_policy_changed_while_a_bridge_opens_is_the_one_left_in_force(self):
        changes = []
        rig, pool, entity = self.recorded(on_call=lambda method: method == "sys.hello" and changes and changes.pop()())
        changes.append(lambda: self.narrowed(entity))
        session = pool.session(entity)
        self.assertEqual(rig.machine["pushed"][-1], self.inv.get("m1")["agent"]["policy"])
        self.assertEqual(session.policy, self.inv.get("m1")["agent"]["policy"])

    def test_a_slow_opening_does_not_leave_the_old_policy_in_force(self):
        slow, go_on, first = threading.Event(), threading.Event(), [1]
        self.addCleanup(go_on.set)

        def on_call(method):
            if method == "sys.hello" and first:
                first.pop()
                slow.set()
                go_on.wait(10)
        rig, pool, entity = self.recorded(on_call=on_call)
        with ThreadPoolExecutor(1) as one:
            late = one.submit(pool.session, entity)
            self.assertTrue(slow.wait(5))
            new = self.narrowed(entity)
            pool.session(new).call("sys.ping")  # puts the new policy in force and leaves an open bridge
            go_on.set()
            session = late.result(10)
        self.assertEqual(rig.machine["pushed"][-1], new["agent"]["policy"])
        self.assertEqual(session.policy, new["agent"]["policy"])

    def test_a_policy_repair_that_fails_is_made_by_the_next_call(self):
        rig, pool, entity = self.recorded(on_call=lambda method: method == "sys.hello" and changes and changes.pop()())
        spawn, fails, changes = rig.spawn, [], []

        def edited():
            pool.session(self.narrowed(entity)).call("sys.ping")  # in force, with an open bridge
            fails.append(1)

        def flaky(argv):
            if fails and fails.pop():
                raise OSError("no route")
            return spawn(argv)
        pool._env = dataclasses.replace(rig.env(), spawn=flaky)
        changes.append(edited)
        with self.assertRaises(agent.BridgeDown):
            pool.session(entity)
        new = self.inv.get("m1")
        self.assertEqual(rig.machine["pushed"][-1], entity["agent"]["policy"], "the old policy went out last")
        pool.session(new).call("sys.ping")
        self.assertEqual(rig.machine["pushed"][-1], new["agent"]["policy"])

    def test_a_turn_taken_from_its_holder_is_not_handed_on(self):
        pool, what = agent.Pool(Rig().env()), ("m1", "files")
        first, second, third = (threading.Event() for _ in range(3))
        held, came = threading.Event(), threading.Event()

        def hold(mine, leave):
            with pool._turn(what, hangs=True):
                mine.set()
                leave.wait(10)
        for e in (first, second, third):
            self.addCleanup(e.set)
        with ThreadPoolExecutor(3) as three:
            three.submit(hold, held, first)
            self.assertTrue(held.wait(5))
            three.submit(hold, came, third)
            old = pool._turns[what]
            while old.wanted < 2:
                time.sleep(0.001)
            with pool._lock:
                del pool._turns[what]  # what a waiter does once the holder is taken for stuck
            now = threading.Event()
            three.submit(hold, now, second)
            self.assertTrue(now.wait(5))
            first.set()  # the first holder comes back, and its lock goes to the one still waiting there
            while pool._turns[what].wanted < 2 and not came.is_set():
                time.sleep(0.001)
            self.assertFalse(came.is_set(), "two hold the turn")
            second.set()
            self.assertTrue(came.wait(5))
            third.set()
        self.assertEqual(pool._turns, {})

    def test_a_bridge_opened_for_a_machine_removed_meanwhile_is_closed(self):
        rig, entity = Rig(), self.make()
        for record, error in ((mock.Mock(side_effect=HorosError("unknown machine")), HorosError),
                              (lambda machine: {**entity, "agent": {"state": "none"}}, agent.AgentRefused)):
            with self.assertRaises(error):
                agent.Pool(rig.env(), record).open(entity, "tool")
            self.assertTrue(rig.daemons[-1].gone.wait(5))

    def test_a_bridge_that_comes_after_the_limit_is_ended(self):
        rig, go_on, came = Rig(), threading.Event(), []
        self.addCleanup(go_on.set)

        def spawn(argv):
            go_on.wait(10)
            came.append(rig.spawn(argv))
            came[0].abort = ended.set
            return came[0]
        ended = threading.Event()
        pool = agent.Pool(dataclasses.replace(rig.env(), spawn=spawn))
        with mock.patch.object(agent, "ANSWER_S", 0.1), self.assertRaises(agent.BridgeDown):
            pool.open(self.make(), "tool")
        go_on.set()
        self.assertTrue(ended.wait(5))
        came[0].close()

    def test_a_file_change_that_hangs_does_not_stop_the_others(self):
        stuck, go_on, first = threading.Event(), threading.Event(), [1]
        self.addCleanup(go_on.set)

        def on_call(method):
            if method == "fs.patch" and first:
                first.pop()
                stuck.set()
                go_on.wait(20)
        pool = agent.Pool(Rig(on_call=on_call).env())
        self.addCleanup(pool.close)
        session, edit = pool.session(self.make()), {"path": "/tmp/f", "edits": [{"old": "a", "new": "b"}]}
        with mock.patch.object(agent, "ANSWER_S", 0.2), ThreadPoolExecutor(4) as four:
            hangs = four.submit(session.call, "fs.patch", edit)
            self.assertTrue(stuck.wait(5))
            for f in [four.submit(session.call, "fs.patch", edit) for _ in range(3)]:
                self.assertEqual(f.result(10).result, {"echo": "fs.patch"})
            self.assertFalse(hangs.done())
            go_on.set()
        self.assertEqual(pool._turns, {})

    def test_a_kept_session_opens_no_bridge_to_a_machine_withdrawn_meanwhile(self):
        rig, pool, entity = self.recorded()
        kept = pool.session(entity)
        self.inv.set_lock("m1", "frozen")
        pool._idle["m1"][1][0].conn.returncode = lambda: 255
        with self.assertRaises(agent.AgentRefused):
            kept.call("sys.ping")
        with self.assertRaises(agent.AgentRefused):
            pool.session(self.inv.get("m1"))
        self.assertEqual((len(rig.daemons), pool._idle["m1"]), (1, (None, [])))

    def test_a_kept_session_takes_no_open_bridge_to_a_machine_withdrawn_meanwhile(self):
        rig, pool, entity = self.recorded()
        kept = pool.session(entity)
        self.narrowed(entity)
        pool.session(self.inv.set_lock("m1", "frozen"), "stats").call("stats.current")  # a frozen machine still reports
        with self.assertRaises(agent.AgentRefused):
            kept.call("sys.ping")
        self.assertNotIn("sys.ping", [m for i in range(len(rig.daemons)) for m in rig.methods(i)])

    def test_a_bridge_keeps_the_policy_it_was_opened_under(self):
        started, go_on = threading.Event(), threading.Event()
        self.addCleanup(go_on.set)
        rig, pool, entity = self.recorded(on_call=lambda method: method == "exec.run" and (started.set(), go_on.wait(10)))
        kept = pool.session(entity)
        with ThreadPoolExecutor(1) as one:
            running = one.submit(kept.call, "exec.run", {"argv": ["x"]})
            self.assertTrue(started.wait(5))
            self.narrowed(entity)
            pool.session(self.inv.get("m1"))
            kept.call("sys.ping")  # the session takes on the new policy while its first call still runs
            go_on.set()
            running.result(5)
        self.assertTrue(rig.daemons[0].gone.wait(5))

    def test_a_machine_that_never_answers_is_given_up(self):
        go_on = threading.Event()
        self.addCleanup(go_on.set)
        pool = agent.Pool(Rig(on_call=lambda method: go_on.wait(20)).env())
        with mock.patch.object(agent, "ANSWER_S", 0.2), self.assertRaisesRegex(agent.BridgeDown, "no answer"):
            pool.session(self.make())
        self.assertTrue(all(pool._opening["m1"].acquire(blocking=False) for _ in range(agent.OPENING_MAX)))

    def test_a_dead_or_interrupted_bridge_serves_no_other_call(self):
        rig = Rig()
        pool = agent.Pool(rig.env())
        self.addCleanup(pool.close)
        session = pool.session(self.make())
        held = pool._idle["m1"][1][0]
        held.conn.returncode = lambda: 255  # ssh ended while nobody used it
        session.call("sys.ping")
        self.assertEqual((len(rig.daemons), rig.daemons[0].gone.wait(5)), (2, True))
        with mock.patch.object(agent.Connection, "_call", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            session.call("sys.ping")  # its answer may still arrive on that bridge
        self.assertEqual(session.call("stats.since").result, {"samples": []})
        self.assertEqual((len(rig.daemons), rig.daemons[1].gone.wait(5)), (3, True))

    def test_a_new_policy_does_not_cut_off_a_running_call(self):
        started, go_on = threading.Event(), threading.Event()
        self.addCleanup(go_on.set)
        rig = Rig(on_call=lambda method: method == "exec.run" and (started.set(), go_on.wait(10)))
        pool, entity = agent.Pool(rig.env()), self.make()
        self.addCleanup(pool.close)
        with ThreadPoolExecutor(1) as one:
            running = one.submit(pool.session(entity).call, "exec.run", {"argv": ["x"]})
            self.assertTrue(started.wait(5))
            edited = self.inv.set_agent("m1", {"policy": {**entity["agent"]["policy"], "tools": {"hw_exec": False}}})
            pool.session(edited).call("sys.ping")
            go_on.set()
            self.assertEqual(running.result(5).result, {"echo": "exec.run"})
        self.assertTrue(rig.daemons[0].gone.wait(5), "the bridge with the old policy is not kept")

    def test_a_stream_number_is_never_given_twice(self):
        pool = agent.Pool(Rig().env())
        self.addCleanup(pool.close)
        one, two = pool.session(self.make()), pool.session(self.inv.get("m1"))
        self.assertEqual(len({one.new_stream(), two.new_stream(), one.new_stream()}), 3)

    def test_ra20_client_precheck_follows_the_presets(self):
        calls = {"stats": ("sys.ping", {}), "fs_read": ("fs.read", {"path": "/etc/hostname"}),
                 "fs_write": ("fs.write", {"path": "/tmp/x", "stream": 1}), "exec": ("exec.run", {"argv": ["ls"]}),
                 "script": ("exec.script", {"body": "true"}), "proc": ("proc.spawn", {"argv": ["ls"]}),
                 "pty": ("pty.open", {}), "sudo": ("exec.run", {"argv": ["sudo", "true"]})}
        groups = {"observe": {"stats", "fs_read"}}
        groups["operate"] = groups["observe"] | {"fs_write", "exec", "script", "proc"}
        groups["full"] = groups["operate"] | {"pty", "sudo"}
        for level, preset in (("production", "observe"), ("staging", "observe"), ("test", "full"),
                              ("dev", "full"), ("prototype", "full"), ("restricted", "observe"), (None, "operate")):
            pol = preset_policy(level) if level else preset_named(preset)  # operate is no level's default
            self.assertEqual(pol["preset"], preset)
            for group, (method, params) in calls.items():
                want = group in groups[preset] and not (level == "restricted" and group == "fs_read")
                try:
                    check_policy(pol, method, params, home="/home/u")
                    got = True
                except PolicyDenied:
                    got = False
                self.assertEqual(got, want, (level, group))
        self.assertEqual((preset_for({})["preset"], preset_for({"type": "bogus"})["paths"]["read"]), ("observe", []))
        full = preset_policy("dev")

        def rule(method, params, **kw):
            with self.assertRaises(PolicyDenied) as cm:
                check_policy(full, method, params, home="/home/u", **kw)
            return cm.exception.rule

        self.assertEqual(rule("fs.read", {"path": "~/.ssh/id_ed25519"}), "paths.deny:~/.ssh")
        self.assertEqual(rule("fs.read", {"path": "/tmp/../home/u/.horos/policy.json"}), "paths.deny:~/.horos")
        # Only the machine knows where its links lead: a home that is a link has a second name. The daemon decides.
        check_policy(full, "fs.write", {"path": "/data/user/u/f"}, home="/home/u")
        self.assertEqual(rule("sys.set_policy", {}), "caller:sys.set_policy")
        narrowed = {**full, "profiles": {"w": {"groups": {"exec": False, "pty": True}}}}
        with self.assertRaises(PolicyDenied):
            check_policy(narrowed, "exec.run", {"argv": ["ls"]}, {"kind": "agent", "profile": "w"})
        check_policy(narrowed, "exec.run", {"argv": ["ls"]}, {"kind": "agent", "profile": "other"})
        with self.assertRaises(PolicyDenied):
            check_policy({**preset_named("operate"), "profiles": {"w": {"groups": {"pty": True}}}}, "pty.open",
                         {}, {"kind": "agent", "profile": "w"})

    def test_ra21_migrate_contact_never_yields_connected(self):
        self.inv.save([
            {"machine": "a", "board": "b", "access": "ssh", "watched": True, "agent": agent_block()},
            {"machine": "b", "board": "b", "access": "ssh", "watched": False},
            {"machine": "c", "board": "b", "access": "ssh", "contact": "connected", "agent": agent_block()},
        ])
        plan = self.inv.migrate_contact()
        self.assertEqual(plan["changes"], [{"machine": "a", "contact": "watched"}, {"machine": "b", "contact": "never"}])
        self.inv.migrate_contact(write=True)
        self.assertEqual({r["machine"]: r["contact"] for r in self.inv.load()},
                         {"a": "watched", "b": "never", "c": "connected"})

    def test_ra22_seed_with_connected_is_refused(self):
        seed = Path(self.inv.path).with_name("seed.yaml")
        seed.write_text("records:\n  - {machine: ok, board: b, access: ssh}\n"
                        "  - {machine: bad, board: b, access: ssh, contact: connected}\n")
        with self.assertRaises(HorosError) as cm:
            self.inv.import_seed(seed)
        self.assertIn("connected", str(cm.exception))
        self.assertEqual(self.inv.list(), [], "all or nothing: the valid record was not written either")
        seed.write_text("records:\n  - {machine: ok, board: b, access: ssh, contact: never, agent: {state: installed}}\n")
        self.inv.import_seed(seed)
        self.assertNotIn("agent", self.inv.load()[0])


class MuxOptions(unittest.TestCase):
    """9.1 mux: ssh reuses one master per machine through a private control dir, or does not multiplex at all."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(dir="/tmp"))  # short: <dir>/%C plus ssh's suffix must fit sun_path
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_ssh_and_bridge_argv_carry_the_mux_options_before_the_alias(self):
        with mock.patch.object(agent, "mux_dir", return_value=Path("/m")):
            for argv in (agent.ssh_argv("/dev/null", ALIAS, "true"), agent.bridge_argv("/dev/null", ALIAS, BIN)):
                i = argv.index("--")
                self.assertEqual(argv[i - 6:i], mux())
        with mock.patch.object(agent, "mux_dir", return_value=None):
            self.assertNotIn("ControlMaster=auto", agent.ssh_argv("/dev/null", ALIAS))

    def test_same_destination_in_private_profiles_has_distinct_fallback_sockets(self):
        cfg = self.tmp / "config"
        cfg.write_text("Host box-a\n  HostName 192.0.2.1\n")
        paths = []
        with mock.patch.dict(os.environ, {"HERMES_HOME": str(self.tmp)}):
            for name in ("coder", "ops", "coder"):
                activate(self, profile_home=self.tmp / "profiles" / name)
                path = agent.mux_options(agent.destination(cfg, "box-a"), [self.tmp])[3]
                self.assertRegex(path, rf"^ControlPath={self.tmp}/[0-9a-f]{{12}}-%C$")
                paths.append(path)
        self.assertNotEqual(paths[0], paths[1])
        self.assertEqual(paths[0], paths[2])

    def test_two_aliases_for_one_host_get_their_own_master(self):
        # %C alone hashes host, port and user: an alias with another IdentityFile/SetEnv would ride the first master
        d = self.tmp / "mux"
        cfg = self.tmp / "config"
        cfg.write_text("Host *\n  HostName 192.0.2.1\n")
        paths = {a: agent.mux_options(agent.destination(cfg, a), [d])[3] for a in ("m1-ssh", "m1-admin")}
        self.assertEqual(len(set(paths.values())), 2, paths)
        self.assertTrue(all(p.endswith("-%C") and p.startswith(f"ControlPath={d}/") for p in paths.values()), paths)

    def test_a_fresh_dir_is_created_0700_and_reused(self):
        d = self.tmp / "data" / "mux"
        self.assertEqual(agent.mux_dir([d]), d)
        st = os.lstat(d)
        self.assertEqual((stat.S_IMODE(st.st_mode), st.st_uid), (0o700, os.getuid()))
        self.assertEqual(agent.mux_options(agent.destination("/dev/null", ALIAS), [d]), mux(d))
        self.assertEqual(agent.mux_dir([d]), d, "an existing 0700 dir of ours is reused")

    def test_a_pre_existing_unsafe_dir_is_skipped_never_repaired(self):
        loose = self.tmp / "loose"
        loose.mkdir()
        os.chmod(loose, 0o755)
        real = self.tmp / "real"
        real.mkdir(mode=0o700)
        link = self.tmp / "link"
        link.symlink_to(real)
        for bad in (loose, link):
            self.assertIsNone(agent.mux_dir([bad]), bad)
            self.assertEqual(agent.mux_options(agent.destination("/dev/null", ALIAS), [bad]), ["-o", "ControlPath=none"])
        self.assertEqual(stat.S_IMODE(os.lstat(loose).st_mode), 0o755, "not chmod-ed")
        self.assertTrue(link.is_symlink())
        with mock.patch.object(os, "getuid", return_value=os.getuid() + 1):
            self.assertIsNone(agent.mux_dir([real]), "owner is not this uid")
        self.assertEqual(agent.mux_dir([loose, link, real]), real, "the next safe candidate wins")

    def test_an_overlong_data_dir_falls_back_to_the_short_dir(self):
        long, short = self.tmp / ("x" * 60) / "mux", self.tmp / "short"
        with mock.patch.object(agent, "_mux_candidates", return_value=(long, short)):
            self.assertEqual(agent.mux_dir(), short)
        self.assertFalse(long.parent.exists(), "an unusable candidate is not even created")
        with mock.patch.dict(os.environ, {"HERMES_HOME": str(self.tmp / "h")}):
            self.assertEqual(agent._mux_candidates(),
                             (store.data_dir() / "mux", Path(f"/tmp/horos-mux-{os.getuid()}")))

    def test_every_candidate_failing_means_no_mux(self):
        f = self.tmp / "file"
        f.write_text("")
        bad = (f, self.tmp / "a b", self.tmp / "p%h", f / "under-a-file")
        with mock.patch.object(agent, "_mux_candidates", return_value=bad):
            self.assertIsNone(agent.mux_dir())
            self.assertEqual(agent.mux_options(agent.destination("/dev/null", ALIAS)), ["-o", "ControlPath=none"])
            self.assertNotIn("ControlMaster=auto", agent.ssh_argv("/dev/null", ALIAS))
        self.assertEqual(sorted(p.name for p in self.tmp.iterdir()), ["file"])


@unittest.skipUnless(REAL_BIN.exists(), "agentd/target/release/horos-agentd is not built (cargo build --release)")
class RealDaemonTest(unittest.TestCase):
    def test_handshake_sys_call_and_policy_agreement_against_the_real_binary(self):
        root = Path(tempfile.mkdtemp(dir="/tmp", prefix="ra-"))
        self.addCleanup(shutil.rmtree, root, True)
        (root / "home").mkdir()
        sock = root / "d.sock"
        env = {"HOME": str(root / "home"), "XDG_RUNTIME_DIR": str(root), "PATH": "/usr/bin:/bin", "SHELL": "/bin/bash"}
        proc = subprocess.Popen([str(REAL_BIN), "run", "--socket", str(sock)], env=env, stderr=subprocess.DEVNULL)
        self.addCleanup(proc.wait)
        self.addCleanup(proc.terminate)
        for _ in range(100):
            try:
                conn = agent.Connection.from_socket(sock)
                break
            except OSError:
                time.sleep(0.05)
        else:
            self.fail("daemon socket never appeared")
        self.addCleanup(conn.close)
        pin = hashlib.sha256(REAL_BIN.read_bytes()).hexdigest()
        policy = preset_policy("dev")
        hello = agent.handshake(conn, pin, policy)
        self.assertEqual((hello["protocol"], hello["sha256"], hello["policy_sha256"]), (1, pin, None))
        again = conn.call("sys.hello", {"protocol": 1}, caller=agent.GATEWAY).result
        self.assertEqual(again["policy_sha256"], policy_sha256(policy), "the pushed policy hashes the same on both sides")
        session = agent.Session(conn, policy, hello)
        self.assertIn("now", session.call("sys.ping").result)
        self.assertEqual(session.call("exec.run", {"argv": ["/bin/echo", "a  $HOME *"]}).result["stdout"], "a  $HOME *\n")
        def calls(sid):
            return {"stats": ("sys.ping", {}, {}), "fs_read": ("fs.read", {"path": "/etc/hosts"}, {}),
                    "fs_write": ("fs.write", {"path": "~/w.txt", "stream": sid}, {sid: b"x"}),
                    "exec": ("exec.run", {"argv": ["/bin/echo", "x"]}, {}),
                    "script": ("exec.script", {"body": "true", "interpreter": ["/bin/sh"]}, {}),
                    "proc": ("proc.spawn", {"argv": ["/bin/echo"]}, {}), "pty": ("pty.open", {}, {}),
                    "sudo": ("exec.run", {"argv": ["/usr/bin/sudo", "--version"]}, {}),
                    "deny": ("fs.read", {"path": "~/.ssh/id_ed25519"}, {})}

        for level in ("production", "staging", "dev", "restricted"):
            pol = preset_policy(level)
            conn.call("sys.set_policy", {"policy": pol}, caller=agent.GATEWAY)
            for name, (method, params, streams) in calls(conn.new_stream()).items():
                try:
                    check_policy(pol, method, params, home=hello["home"])
                    local = None
                except PolicyDenied as exc:
                    local = exc.rule
                try:
                    conn.call(method, params, streams=streams)
                    remote = None
                except agent.RpcFailure as exc:
                    remote = exc.data["rule"] if exc.code == "policy_denied" else None
                self.assertEqual(local, remote, (level, name))
        conn.call("sys.set_policy", {"policy": policy}, caller=agent.GATEWAY)
        with self.assertRaises(agent.RpcFailure) as cm:  # not refused here: only the daemon knows the real path
            session.call("fs.write", {"path": "/etc/horos-test", "stream": 99}, streams={99: b"x"})
        self.assertEqual((cm.exception.code, cm.exception.data["rule"]), ("policy_denied", "paths.write"))


if __name__ == "__main__":
    unittest.main()
