"""R2-01 M3 tests RA23-RA32: agent install / upgrade / uninstall, live against the sshd fixture (needs docker).

The remote side runs fixtures/sshd/fake-agentd (the M3 daemon contract) under a stub service manager, as a container
has no systemd. Real systemd is M7.
"""

import dataclasses
import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from horos import agent, agent_lifecycle as lc, cli  # noqa: E402
from horos.agent_policy import policy_sha256, preset_policy  # noqa: E402
from horos.console import Audit  # noqa: E402
from horos.store import HorosError, Inventory  # noqa: E402
from tests import gated_app  # noqa: E402

FIX = Path(__file__).resolve().parent / "fixtures" / "sshd"


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return str(s.getsockname()[1])


# Per process, so parallel test runs (other checkouts, CI shards) never share or remove each other's fixture.
NAME, PORT = "dev-horos-sshd-lc-%d" % os.getpid(), _free_port()
FAKE = (FIX / "fake-agentd").read_bytes()
SILENT = FAKE.replace(b'if os.path.exists(os.path.join(HOME, ".horos-fake-nohb")):', b"if True:")  # never answers
OUT = None
REAL_BIN = os.environ.get("HOROS_E2E_AGENTD_BIN", "")  # an x86_64-linux build (e2e/build_agentd_linux.sh)
ALIASES = {"horos-tester": ("tester", ""), "horos-sudoer": ("sudoer", ""), "horos-plain": ("plain", ""),
           "horos-node2": ("tester", "HOROS_FAKE_HOSTNAME=node2"),
           "horos-darwin": ("tester", 'HOROS_FAKE_UNAME="Darwin arm64"')}


def remote(user, script):
    return subprocess.run(["docker", "exec", "-u", user, NAME, "sh", "-c", script], capture_output=True, text=True)


def reset_remote():
    remote("root", "pkill -f '[h]oros-agentd run'; rm -rf /home/*/.horos /home/*/.horos-fake-* "
                   "/tmp/horos-stub-* /tmp/horos-agentd-*; true")


def setUpModule():
    global OUT
    if not shutil.which("docker") or subprocess.run(["docker", "info"], capture_output=True).returncode != 0:
        raise unittest.SkipTest("docker is not available: RA23-RA32 need the sshd fixture")
    OUT = Path(tempfile.mkdtemp(prefix="horos-m3-"))
    unittest.addModuleCleanup(shutil.rmtree, OUT, True)
    unittest.addModuleCleanup(subprocess.run, ["docker", "rm", "-f", NAME], capture_output=True)
    env = {**os.environ, "HOROS_SSHD_NAME": NAME, "HOROS_SSHD_PORT": PORT}
    subprocess.run(["bash", str(FIX / "run.sh"), str(OUT)], check=True, env=env, capture_output=True)


def write_config(path):
    blocks = []
    for alias, (user, setenv) in ALIASES.items():
        blocks.append(f"Host {alias}\n  HostName 127.0.0.1\n  Port {PORT}\n  User {user}\n  IdentitiesOnly yes\n"
                      f"  ProxyCommand docker exec -i {NAME} /usr/sbin/sshd -i -e\n"
                      f'  IdentityFile "{OUT}/home/.ssh/id_test"\n'
                      f'  UserKnownHostsFile "{OUT}/home/.ssh/known_hosts"\n  StrictHostKeyChecking yes\n'
                      + (f"  SetEnv {setenv}\n" if setenv else ""))
    path.write_text("\n".join(blocks))
    path.chmod(0o600)


def spawn(argv):
    proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, env=os.environ.copy())

    def reap():
        proc.terminate()
        proc.wait()

    return agent.Connection(proc.stdout, proc.stdin, reap)


class Live(unittest.TestCase):
    def setUp(self):
        reset_remote()
        self.addCleanup(reset_remote)
        self.tmp = Path(tempfile.mkdtemp(prefix="horos-m3t-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.calls = []
        write_config(self.tmp / "ssh_config")
        self.inv = Inventory(self.tmp / "inventory.yaml")
        self.sha = self.pin(FAKE, "0.1.0")
        self.audit = self.tmp / "console-audit.jsonl"
        self.env = lc.LifecycleEnv(str(self.tmp / "ssh_config"), frozenset(ALIASES), self.tmp / "agentd", Audit(self.audit),
                                   {"user_id": "op", "provider": "test"}, ssh=self.ssh, spawn=spawn, heartbeat_s=20)
        self.life = lc.Lifecycle(self.inv, self.env)

    def pin(self, payload, version):
        d = self.tmp / "agentd"
        d.mkdir(exist_ok=True)
        (d / "horos-agentd-fake").write_bytes(payload)
        sha = hashlib.sha256(payload).hexdigest()
        entry = {"sha256": sha, "file": "horos-agentd-fake"}
        (d / "PINNED.json").write_text(json.dumps({"version": version, "targets": {
            "x86_64-unknown-linux-musl": entry, "aarch64-unknown-linux-musl": entry}}))
        return sha

    def ssh(self, argv, data=None, timeout=60):
        self.calls.append((argv, data))
        return subprocess.run(argv, input=data, capture_output=True, env=os.environ.copy(), timeout=timeout)

    def machine(self, name="box", alias="horos-tester"):
        self.inv.add(name, "board-x", "ssh", type="staging", console={"kinds": ["ssh"], "ssh_alias": alias})

    def linger(self, user="tester"):
        self.assertEqual(remote(user, f"mkdir -p /tmp/horos-stub-{user} && touch /tmp/horos-stub-{user}/linger").returncode, 0)

    def flag(self, name):
        self.assertEqual(remote("tester", f"touch ~/.horos-fake-{name}").returncode, 0)

    def listing(self, user="tester"):
        return remote("root", f"find /home/{user} /tmp/horos-stub-{user} /tmp/horos-agentd-$(id -u {user}) 2>/dev/null | sort").stdout

    def session(self, name="box"):
        return agent.open_session(self.inv.get(name), agent.BridgeEnv(self.env.cfg, self.env.aliases, spawn=spawn))

    def audit_lines(self):
        return [json.loads(x) for x in self.audit.read_text().splitlines()] if self.audit.exists() else []

    def uploads(self):
        return [c for c in self.calls if c[1] is not None]

    def assertCleanFailure(self, machine, before, contact="never"):
        rec = self.inv.get(machine)
        self.assertEqual((rec["contact"], rec["agent"]["state"]), (contact, "failed"))
        self.assertTrue(rec["agent"]["last_error"])
        self.assertEqual(self.listing(), before)


class RA23InstallUserUnit(Live):
    def test_install_with_linger_runs_the_fixed_argv_and_connects(self):
        self.machine()
        self.linger()
        got = self.life.install("box")
        rec = self.inv.get("box")
        d = f"0.1.0-{self.sha[:8]}"
        part = f"~/.horos/agentd/{d}/horos-agentd.part"
        prefix = agent.ssh_argv(self.env.cfg, "horos-tester")
        self.assertEqual([c[0][len(prefix):] for c in self.calls], [
            ["uname", "-sm"],
            ["sh", "-c", f"'umask 077; mkdir -p ~/.horos/agentd/{d} && cat > ~/.horos/agentd/{d}/horos-agentd.part"
                         f" && chmod 700 ~/.horos/agentd/{d}/horos-agentd.part'"],
            [part, "self-test", "--expect-sha256", self.sha],
            ["cat", f"/home/tester/.horos/agentd/hosts/{remote('tester', 'hostname').stdout.strip()}/mode"],
            [part, "install", "--json", "--unit", "user"]])
        self.assertEqual((rec["contact"], got["state"], got["unit"], got["run_as"], got["sha256"]),
                         ("connected", "installed", "user", "tester", self.sha))
        self.assertEqual(got["bin"], f"/home/tester/.horos/agentd/{d}/horos-agentd")
        self.assertEqual(got["policy"]["preset"], "observe")
        self.assertIn("horos-agentd.service", remote("tester", "ls /tmp/horos-stub-tester/user").stdout)
        with self.session() as s:
            self.assertIn("ts", s.call("stats.current").result)


class RA24SystemUnitFallback(Live):
    def test_sudo_is_not_used_unless_the_operator_allows_it(self):
        self.machine(alias="horos-sudoer")
        got = self.life.install("box")
        self.assertEqual((got["unit"], got["could_be_system"]), ("background", True))
        self.assertEqual([c[0][-1] for c in self.calls if "install" in c[0]], ["background"])
        self.assertEqual(remote("sudoer", "ls /tmp/horos-stub-sudoer/system 2>/dev/null").stdout, "")
        self.assertEqual(self.life.upgrade("box", "system")["unit"], "system", "asked for on this one machine")
        self.pin(FAKE + b"# v2\n", "0.2.0")
        self.assertEqual(self.life.upgrade("box")["unit"], "system", "and it stays that way")
        self.inv.set_agent("box", {"state": "failed"})
        self.assertEqual(self.life.install("box")["unit"], "system", "a repair keeps it too")

    def test_a_login_with_sudo_and_linger_gets_its_own_service(self):
        self.machine(alias="horos-sudoer")
        self.linger("sudoer")
        got = self.life.install("box")
        self.assertEqual((got["unit"], got["could_be_system"]), ("user", False))

    def test_when_its_own_service_does_not_start_it_runs_in_the_background(self):
        self.machine(alias="horos-sudoer")
        self.linger("sudoer")

        def ssh(argv, data=None, timeout=60):
            if argv[-2:] == ["--unit", "user"]:
                self.assertEqual(self.ssh([*argv[:-5], "rm", argv[-5]]).returncode, 0)  # an installer renames its own file first
                return subprocess.CompletedProcess(argv, 0, b'{"ok": false, "error": "it did not start"}', b"")
            return self.ssh(argv, data, timeout)
        got = lc.Lifecycle(self.inv, dataclasses.replace(self.env, ssh=ssh)).install("box")
        self.assertEqual(got["unit"], "background")
        self.assertIn("user: install failed: it did not start", got["not_as"])

    def test_the_installer_is_never_left_to_ask_sudo_by_itself(self):
        self.machine(alias="horos-sudoer")

        def ssh(argv, data=None, timeout=60):  # the self-test's own question came too late
            out = self.ssh(argv, data, timeout)
            return subprocess.CompletedProcess(argv, 0, out.stdout.replace(b'"sudo_n": true', b'"sudo_n": false'), b"") if "self-test" in argv else out
        got = lc.Lifecycle(self.inv, dataclasses.replace(self.env, ssh=ssh)).install("box")
        self.assertEqual(got["unit"], "background")
        self.assertNotIn("auto", [a for argv, _ in self.calls for a in argv])

    def test_linger_is_turned_on_where_the_login_may_and_a_hanging_loginctl_stops_no_install(self):
        def life(answer):
            def ssh(argv, data=None, timeout=60):
                if "loginctl" in argv:
                    return answer(argv)
                return self.ssh(argv, data, timeout)
            return lc.Lifecycle(self.inv, dataclasses.replace(self.env, ssh=ssh))

        def turned_on(argv):
            self.linger("sudoer")
            return subprocess.CompletedProcess(argv, 0, b"", b"")

        def hangs(argv):
            raise subprocess.TimeoutExpired(argv, 60)
        self.machine(alias="horos-sudoer")
        with self.assertLogs("horos.agent", "WARNING"):
            got = life(hangs).install("box")
        self.assertEqual((got["unit"], got["linger_enabled"]), ("background", False))
        self.life.uninstall("box")
        got = life(turned_on).install("box")
        self.assertEqual((got["unit"], got["linger_enabled"]), ("user", True))

    def test_a_reinstall_keeps_the_way_the_machine_says_it_runs(self):
        self.machine(alias="horos-sudoer")
        self.life.install("box", "system")
        self.inv.set_contact("box", "never", operator=True, force_forget=True)  # the record knows nothing any more
        self.assertEqual(self.life.install("box")["unit"], "system")
        self.life.uninstall("box")
        self.life.install("box", "background")
        self.linger("sudoer")
        self.inv.set_agent("box", {"state": "failed"})
        self.assertEqual(self.life.install("box")["unit"], "background")

    def test_a_second_upload_that_is_lost_takes_no_helper_down(self):
        self.machine(alias="horos-sudoer")
        self.linger("sudoer")
        self.life.install("box")
        self.inv.set_agent("box", {"state": "failed"})
        pid, uploads = remote("root", "pgrep -f '[h]oros-agentd run'").stdout, []

        def ssh(argv, data=None, timeout=60):
            if data:
                uploads.append(1)
                if len(uploads) > 1:
                    raise OSError("connection lost")
            if argv[-2:] == ["--unit", "user"]:
                self.ssh([*argv[:-5], "rm", argv[-5]])
                return subprocess.CompletedProcess(argv, 0, b'{"ok": false, "error": "it did not start"}', b"")
            return self.ssh(argv, data, timeout)
        with self.assertRaisesRegex(lc.LifecycleError, "connection lost"):
            lc.Lifecycle(self.inv, dataclasses.replace(self.env, ssh=ssh)).install("box")
        self.assertEqual(remote("root", "pgrep -f '[h]oros-agentd run'").stdout, pid)

    def test_with_the_setting_a_sudo_n_user_gets_a_system_unit(self):
        self.machine(alias="horos-sudoer")
        got = lc.Lifecycle(self.inv, dataclasses.replace(self.env, system_service=True)).install("box")
        self.assertEqual(got["unit"], "system")
        self.assertIn("horos-agentd-sudoer.service", remote("sudoer", "ls /tmp/horos-stub-sudoer/system").stdout)

    def test_neither_linger_nor_sudo_runs_in_background_and_reconnects_after_the_helper_dies(self):
        self.machine()
        before = self.listing()
        got = self.life.install("box")
        self.assertEqual((got["unit"], got["state"], self.inv.get("box")["contact"]), ("background", "installed", "connected"))
        self.assertEqual(remote("tester", "ls /tmp/horos-stub-tester").returncode, 2)  # no unit was written anywhere
        for _ in range(2):
            with self.session() as s:
                self.assertIn("ts", s.call("stats.current").result)
            self.assertEqual(remote("root", "pkill -9 -f '[h]oros-agentd run'").returncode, 0)
        self.life.uninstall("box")
        self.assertEqual(self.listing(), before)


class InstallStep(Live):
    def test_the_install_step_may_outlast_three_starts_and_linger_is_reported_once(self):
        self.machine()
        self.linger()
        limits = {}
        real = self.env.ssh

        def ssh(argv, data=None, timeout=None):
            limits[next((a for a in ("uname", "self-test", "install", "cat") if a in " ".join(argv)), "?")] = timeout
            out = real(argv, data, timeout)
            if " install " in " ".join(argv):
                out.stdout = json.dumps({**json.loads(out.stdout), "linger_enabled": True}).encode()
            return out

        self.env = dataclasses.replace(self.env, ssh=ssh)
        got = lc.Lifecycle(self.inv, self.env).install("box")
        self.assertEqual((limits["install"], limits["self-test"]), (180, 60))
        self.assertIs(got["linger_enabled"], True)
        self.assertNotIn("linger_enabled", self.inv.get("box")["agent"])  # news of this install, not a field of the machine
        self.life.uninstall("box")

        self.inv.set_contact("box", "never", operator=True)
        self.flag("nohb")
        with self.assertRaisesRegex(lc.LifecycleError, "no heartbeat.*linger was turned on"):
            lc.Lifecycle(self.inv, dataclasses.replace(self.env, heartbeat_s=1)).install("box")


@unittest.skipUnless(REAL_BIN, "HOROS_E2E_AGENTD_BIN is not set: the real daemon over ssh needs an x86_64-linux build")
class RealDaemonInBackground(Live):
    """The real binary as a login with no systemd, no linger, no sudo and no stub: what a plain ssh account has."""

    def read(self, path):
        with self.session() as s:
            return b"".join(s.call("fs.read", {"path": path}).streams.values())

    def helpers(self):
        return remote("root", "pgrep -x horos-agentd").stdout.split()

    def test_install_read_kill_read_again_uninstall(self):
        self.pin(Path(REAL_BIN).read_bytes(), "0.2.0")
        self.machine(alias="horos-plain")
        before = self.listing("plain")
        self.assertEqual(remote("plain", "sudo -n true").returncode, 1)
        got = self.life.install("box")
        self.assertEqual((got["unit"], got["run_as"]), ("background", "plain"))
        remote("plain", "printf 'one\\n' > ~/probe.txt")
        self.assertEqual(self.read("/home/plain/probe.txt"), b"one\n")
        old = self.helpers()
        self.assertEqual(len(old), 1)
        self.assertEqual(remote("root", "pkill -9 -x horos-agentd").returncode, 0)
        self.assertEqual(self.read("/home/plain/probe.txt"), b"one\n")  # no step in between: the connection started it
        self.assertEqual(len(self.helpers()), 1)
        self.assertNotEqual(self.helpers(), old)
        remote("plain", "rm ~/probe.txt")
        self.life.uninstall("box")
        self.assertEqual((self.helpers(), self.listing("plain")), ([], before))


class RA25UploadAndHash(Live):
    def test_upload_is_stdin_only(self):
        self.machine()
        self.linger()
        self.life.install("box")
        up = self.uploads()
        self.assertEqual([c[1] for c in up], [FAKE])
        self.assertTrue(all(len(a) < 300 for argv, _ in self.calls for a in argv))

    def test_remote_hash_mismatch_removes_the_part_and_keeps_the_contact(self):
        self.machine()
        self.flag("lie")
        before = self.listing()
        with self.assertRaisesRegex(lc.LifecycleError, "self-test failed"):
            self.life.install("box")
        self.assertCleanFailure("box", before)

    def test_local_file_that_misses_its_pin_is_never_uploaded(self):
        self.machine()
        (self.tmp / "agentd" / "horos-agentd-fake").write_bytes(FAKE + b"tampered")
        with self.assertRaisesRegex(lc.LifecycleError, "does not match its pinned sha256"):
            self.life.install("box")
        self.assertEqual(self.uploads(), [])
        self.assertEqual(self.inv.get("box")["contact"], "never")


class RA26UnsupportedPlatform(Live):
    def test_fails_before_upload(self):
        self.machine(alias="horos-darwin")
        before = self.listing()
        with self.assertRaisesRegex(lc.LifecycleError, "unsupported platform 'Darwin arm64'"):
            self.life.install("box")
        self.assertEqual(self.uploads(), [])
        self.assertCleanFailure("box", before)


class RA27HeartbeatDeadline(Live):
    def test_missed_deadline_fails_and_uninstalls(self):
        self.machine()
        self.linger()
        self.flag("nohb")
        before = self.listing()
        self.env = dataclasses.replace(self.env, heartbeat_s=2)
        with self.assertRaisesRegex(lc.LifecycleError, "no heartbeat within 2 s"):
            lc.Lifecycle(self.inv, self.env).install("box")
        self.assertCleanFailure("box", before)
        self.assertEqual(remote("root", "pgrep -f '[h]oros-agentd run'").returncode, 1)


class RA28Uninstall(Live):
    def test_removes_unit_state_and_unreferenced_binary_leaving_the_home_as_it_was(self):
        self.machine()
        self.linger()
        before = self.listing()
        self.life.install("box")
        self.assertNotEqual(self.listing(), before)
        out = self.life.uninstall("box")
        self.assertEqual((out["binary_removed"], out["refs_left"]), (True, 0))
        self.assertEqual(self.listing(), before)
        rec = self.inv.get("box")
        self.assertEqual(rec["contact"], lc.LEFT_CONNECTED)
        self.assertNotIn("agent", rec)
        self.assertEqual(remote("root", "pgrep -f '[h]oros-agentd run'").returncode, 1)


class RA29SharedHome(Live):
    def test_second_host_keeps_running_and_the_binary_stays(self):
        self.machine("n1")
        self.machine("n2", "horos-node2")
        self.linger()
        before = self.listing()
        self.life.install("n1")
        self.life.install("n2")
        binary = self.inv.get("n2")["agent"]["bin"]
        self.assertEqual(self.inv.get("n1")["agent"]["bin"], binary)
        out = self.life.uninstall("n1")
        self.assertEqual((out["binary_removed"], out["refs_left"]), (False, 1))
        with self.session("n2") as s:
            self.assertEqual(s.hello["host"], "node2")
        self.assertEqual(remote("tester", f"test -x {binary}").returncode, 0)
        self.assertTrue(self.life.uninstall("n2")["binary_removed"])
        self.assertEqual(self.listing(), before)


class RA30FailedUninstall(Live):
    def test_leaving_connected_is_refused_until_force_forget(self):
        self.machine()
        self.linger()
        self.life.install("box")
        remote("tester", f"rm {self.inv.get('box')['agent']['bin']}")
        with self.assertRaisesRegex(lc.LifecycleError, "the record stays connected"):
            self.life.uninstall("box")
        rec = self.inv.get("box")
        self.assertEqual((rec["contact"], rec["agent"]["state"]), ("connected", "failed"))
        with self.assertRaises(HorosError):
            self.inv.set_contact("box", "never", operator=True)
        out = self.life.uninstall("box", force_forget=True)
        self.assertTrue(out["forgotten"])
        self.assertIn("may still run", out["warning"])
        rec = self.inv.get("box")
        self.assertEqual(rec["contact"], lc.LEFT_CONNECTED)
        self.assertNotIn("agent", rec)


class ForgetWithoutAnSshEntry(Live):
    """The operator took the machine out of the ssh config, so no ssh command to it can be made."""

    def setUp(self):
        super().setUp()
        self.machine()
        self.inv.set_agent("box", {"state": "installed", "bin": "/home/tester/.horos/agentd/0.1.0-aa/horos-agentd"})
        self.inv.set_contact("box", "connected", operator=True)

    def life_without(self, confirmed=None):
        return lc.Lifecycle(self.inv, dataclasses.replace(self.env, aliases=frozenset()), confirmed=confirmed)

    def test_only_force_forget_drops_the_agent_and_nothing_is_contacted(self):
        life = self.life_without("")
        for op in (life.uninstall, life.retire):
            with self.assertRaisesRegex(lc.LifecycleError, "no ssh alias"):
                op("box")
        self.assertEqual(self.inv.get("box")["contact"], "connected")
        out = life.uninstall("box", force_forget=True)
        self.assertTrue(out["forgotten"])
        self.assertIn("may still run", out["warning"])
        rec = self.inv.get("box")
        self.assertEqual((rec["contact"], "agent" in rec), (lc.LEFT_CONNECTED, False))
        self.assertEqual(self.calls, [])

    def test_retire_removes_the_machine(self):
        self.assertTrue(self.life_without("").retire("box", force_forget=True)["uninstall"]["forgotten"])
        with self.assertRaises(HorosError):
            self.inv.get("box")
        self.assertEqual(self.calls, [])

    def test_an_alias_ssh_cannot_resolve_counts_too(self):
        env = dataclasses.replace(self.env, cfg=str(self.tmp / "gone"))
        self.assertTrue(lc.Lifecycle(self.inv, env, confirmed="").uninstall("box", force_forget=True)["forgotten"])
        self.assertEqual(self.calls, [])

    def test_a_frozen_machine_and_one_that_leads_elsewhere_are_still_refused(self):
        with self.assertRaisesRegex(lc.AgentError, "destination_changed"):
            lc.Lifecycle(self.inv, self.env, confirmed="another").uninstall("box", force_forget=True)
        self.inv.set_lock("box", "frozen")
        with self.assertRaisesRegex(lc.LifecycleError, "frozen"):
            self.life_without("").retire("box", force_forget=True)
        self.assertEqual(self.inv.get("box")["agent"]["state"], "installed")


class RA31Retire(Live):
    def test_retire_is_uninstall_plus_retire(self):
        self.machine()
        self.linger()
        before = self.listing()
        self.life.install("box")
        out = self.life.retire("box")
        self.assertTrue(out["uninstall"]["binary_removed"])
        with self.assertRaises(HorosError):
            self.inv.get("box")
        self.assertEqual(self.listing(), before)


class RA32Audit(Live):
    def test_clicks_and_refusals_land_in_the_console_audit_and_nothing_else_does(self):
        from starlette.testclient import TestClient
        api = gated_app.load_plugin_api()
        rt = api.reset_runtime()
        rt.inventory_path, rt.data_dir = self.inv.path, self.tmp
        rt.agent_env = lambda who: dataclasses.replace(self.env, who=who)
        asgi, _app, _t = gated_app.make_app(api)
        self.machine()
        self.machine("frost")
        self.inv.set_lock("frost", "frozen")
        self.linger()
        base = "/api/plugins/horos/machines"
        click = TestClient(asgi, base_url="http://testserver")
        click.cookies.set(gated_app.COOKIE, "tok-alice")
        bearer = TestClient(asgi, base_url="http://testserver")
        preview = click.get(f"{base}/box/agent/status").json()
        body = {"confirm": True, "destination": preview["destination"]}
        self.assertEqual(click.post(f"{base}/box/agent/install", json=body).status_code, 200)
        self.assertEqual(click.post(f"{base}/frost/agent/install", json=body).status_code, 409)
        denied = bearer.post(f"{base}/box/agent/uninstall", json=body, headers={"Authorization": "Bearer tok-bob"})
        self.assertIn(denied.status_code, (401, 403))
        self.assertEqual(click.get(f"{base}/box/agent/status").json()["agent"]["state"], "installed")
        with self.session() as s:
            s.call("stats.current")
        self.assertEqual(click.post(f"{base}/box/agent/uninstall", json=body).status_code, 200)
        lines = self.audit_lines()
        self.assertEqual([x["event"] for x in lines], ["agent_install", "refused", "refused", "agent_uninstall"])
        self.assertEqual((lines[0]["who"]["user_id"], lines[0]["machine"], lines[0]["ok"]), ("alice", "box", True))
        self.assertEqual((lines[1]["refusal_reason"], lines[1]["machine"]), ("machine is frozen", "frost"))
        self.assertEqual((lines[2]["operation"], lines[2]["who"]["user_id"]), ("uninstall", "bob"))
        self.assertTrue(lines[3]["ok"])


class UpgradeFlow(Live):
    def test_pinned_newer_build_marks_update_available_and_upgrade_replaces_it(self):
        self.machine()
        self.linger()
        self.life.install("box")
        old = self.inv.get("box")["agent"]["bin"]
        sha2 = self.pin(FAKE + b"# v2\n", "0.2.0")
        self.assertEqual(self.life.status("box")["agent"]["state"], "update-available")
        got = self.life.upgrade("box")
        self.assertEqual((got["state"], got["sha256"]), ("installed", sha2))
        self.assertNotEqual(got["bin"], old)
        self.assertEqual([argv[-2:] for argv, _ in self.calls if "install" in argv],
                         [["--unit", "user"], ["--unit", "user"]], "an upgrade keeps the way the machine runs")
        self.assertEqual(remote("tester", f"test -e {old}").returncode, 1)
        with self.session() as s:
            self.assertEqual(s.hello["sha256"], sha2)
        self.assertIn("agent_upgrade", [x["event"] for x in self.audit_lines()])


class LateUpgradeFailure(Live):
    """The new helper starts, but never answers the gateway."""

    def setUp(self):
        super().setUp()
        self.machine()
        self.linger()
        self.life.install("box")
        self.old = self.inv.get("box")["agent"]
        self.before = self.listing()
        self.assertNotEqual(SILENT, FAKE)
        self.pin(SILENT, "0.2.0")
        self.env = dataclasses.replace(self.env, heartbeat_s=2)
        self.life = lc.Lifecycle(self.inv, self.env)

    def assertOldHelperBack(self):
        agent_block = self.inv.get("box")["agent"]
        self.assertEqual({k: agent_block[k] for k in ("state", "bin", "sha256", "unit")},
                         {k: self.old[k] for k in ("state", "bin", "sha256", "unit")})
        self.assertIn("previous helper is back", agent_block["last_error"])
        self.assertEqual(self.listing(), self.before)
        with self.session() as s:
            self.assertEqual(s.hello["sha256"], self.old["sha256"])

    def test_the_previous_helper_is_put_back(self):
        with self.assertRaisesRegex(lc.LifecycleError, "no heartbeat.*previous helper is back"):
            self.life.upgrade("box")
        self.assertOldHelperBack()

    def test_a_change_of_mode_is_taken_back_too(self):
        with self.assertRaisesRegex(lc.LifecycleError, "no heartbeat.*previous helper is back"):
            self.life.upgrade("box", "background")
        self.assertOldHelperBack()

    def test_when_it_cannot_be_put_back_the_record_says_so_and_install_repairs_it(self):
        def ssh(argv, data=None, timeout=60):
            if " mv " in argv[-1]:
                raise OSError("connection lost")
            return self.ssh(argv, data, timeout)

        with self.assertRaisesRegex(lc.LifecycleError, "putting the previous helper back failed.*connection lost"):
            lc.Lifecycle(self.inv, dataclasses.replace(self.env, ssh=ssh)).upgrade("box")
        self.assertEqual(self.inv.get("box")["agent"]["state"], "failed")
        self.pin(FAKE, "0.1.0")
        self.life.install("box")
        self.assertEqual(self.listing(), self.before)


class ConnectionLostDuringTheSwap(Live):
    """The installer's answer never came; it may have done its work."""

    def life_losing(self, down=False, ran=True):
        lost = []

        def ssh(argv, data=None, timeout=60):
            if lost and down:
                raise OSError("no route to host")
            out = self.ssh(argv, data, timeout) if ran or "install" not in argv else None
            if "install" in argv and not lost:
                lost.append(1)
                raise OSError("connection lost")
            return out
        return lc.Lifecycle(self.inv, dataclasses.replace(self.env, ssh=ssh))

    def setUp(self):
        super().setUp()
        self.machine()
        self.linger()

    def test_an_upgrade_goes_back_to_the_previous_helper(self):
        self.life.install("box")
        old, before = self.inv.get("box")["agent"], self.listing()
        self.pin(FAKE + b"# v2\n", "0.2.0")
        with self.assertRaisesRegex(lc.LifecycleError, "connection lost.*previous helper is back"):
            self.life_losing().upgrade("box")
        now = self.inv.get("box")["agent"]
        self.assertEqual([now[k] for k in ("state", "bin", "sha256")], [old[k] for k in ("state", "bin", "sha256")])
        self.assertEqual(self.listing(), before)
        with self.session() as s:
            self.assertEqual(s.hello["sha256"], old["sha256"])

    def test_when_the_machine_stays_away_the_record_says_so_and_install_repairs_it(self):
        self.life.install("box")
        sha2 = self.pin(FAKE + b"# v2\n", "0.2.0")
        with self.assertRaisesRegex(lc.LifecycleError, "Run `hw agent install`"):
            self.life_losing(down=True).upgrade("box")
        self.assertEqual(self.inv.get("box")["agent"]["state"], "failed", "not a helper that is gone")
        self.life.install("box")
        with self.session() as s:
            self.assertEqual(s.hello["sha256"], sha2)
        self.assertNotIn("previous-", self.listing())
        self.life.uninstall("box")

    def test_a_first_install_says_what_is_missing(self):
        def ssh(argv, data=None, timeout=60):
            return subprocess.CompletedProcess(argv, 255, b"", b"Host key verification failed.\r\n")
        with self.assertRaisesRegex(lc.LifecycleError, "run once: ssh .*accept its key"):
            lc.Lifecycle(self.inv, dataclasses.replace(self.env, ssh=ssh)).install("box")
        with tempfile.TemporaryDirectory() as empty, self.assertRaisesRegex(agent.AgentError, "no helper to install yet.*Quick start"):
            lc.Lifecycle(self.inv, dataclasses.replace(self.env, pins_dir=Path(empty))).install("box")
        self.inv.update_console("box", {"kinds": ["ssh"], "ssh_alias": "not-there"}) if hasattr(self.inv, "update_console") else self.inv.set_console("box", kinds=["ssh"], ssh_alias="not-there")
        with self.assertRaisesRegex(agent.AgentError, "hw console <machine> --kind ssh"):
            self.life.install("box")

    def test_a_helper_the_installer_never_touched_goes_on(self):
        self.life.install("box")
        old, before = self.inv.get("box")["agent"], self.listing()
        pid = remote("root", "pgrep -f '[h]oros-agentd run'").stdout
        self.pin(FAKE + b"# v2\n", "0.2.0")
        for unit in ("auto", "background"):
            with self.subTest(unit=unit), self.assertRaisesRegex(lc.LifecycleError, "connection lost$"):
                self.life_losing(ran=False).upgrade("box", unit)
            self.assertEqual({**self.inv.get("box")["agent"], "last_error": ""}, old)
            self.assertEqual(self.listing(), before)
            self.assertEqual(remote("root", "pgrep -f '[h]oros-agentd run'").stdout, pid, "its jobs would have ended")

    def test_a_first_install_leaves_nothing_behind(self):
        before = self.listing()
        for ran in (True, False):
            with self.subTest(ran=ran), self.assertRaisesRegex(lc.LifecycleError, "connection lost"):
                self.life_losing(ran=ran).install("box")
            self.assertCleanFailure("box", before)


class PolicyEditedMeanwhile(Live):
    """The operator saves another policy while a helper is installed or upgraded: that one is kept, and is in force."""

    def setUp(self):
        super().setUp()
        self.machine()
        self.linger()
        self.edits, self.sent_since = [], []

    def edit(self):
        if not self.edits:
            self.edits.append(cli.agent_policy_set(self.inv, "box", self.env, preset="observe")["policy"])

    def life_edited_after(self, step):
        """Edited right after the first ssh step whose argv has ``step``, or after the new helper's first answer."""
        def ssh(argv, data=None, timeout=60):
            out = self.ssh(argv, data, timeout)
            if step in argv:
                self.edit()
            return out

        def answered(argv):
            conn = spawn(argv)
            call = conn.call

            def edited(method, *args, **kw):
                if method == "sys.hello" and self.edits:
                    self.sent_since.append(args[0]["policy_sha256"])
                reply = call(method, *args, **kw)
                if method == step:
                    self.edit()
                return reply
            conn.call = edited
            return conn
        return lc.Lifecycle(self.inv, dataclasses.replace(self.env, ssh=ssh, spawn=answered))

    def assertInForce(self):
        block = self.inv.get("box")["agent"]
        self.assertEqual(block["policy"]["preset"], "observe")
        self.assertEqual(set(self.sent_since), {policy_sha256(self.edits[0])}, "the old policy was sent once more")
        conn = spawn(agent.bridge_argv(self.env.cfg, "horos-tester", block["bin"]))
        self.addCleanup(conn.close)
        hello = {"protocol": agent.PROTOCOL, "client": "test", "want_sha256": block["sha256"], "policy_sha256": ""}
        self.assertEqual(conn.call("sys.hello", hello, caller=agent.GATEWAY).result["policy_sha256"],
                         policy_sha256(self.edits[0]), "the machine enforces another policy")

    def test_one_stored_but_never_sent_is_sent_after_a_failed_upgrade(self):
        self.life.install("box")
        self.edits.append(preset_policy("restricted"))
        self.sent_since.append(policy_sha256(self.edits[0]))
        self.inv.set_agent("box", {"policy": self.edits[0]})  # its push did not reach the machine
        self.pin(FAKE + b"# v2\n", "0.2.0")
        ssh = self.env.ssh
        env = dataclasses.replace(self.env, ssh=lambda argv, data=None, timeout=60: subprocess.CompletedProcess(
            argv, 1, b"", b"disk full") if data else ssh(argv, data, timeout))
        with self.assertRaisesRegex(lc.LifecycleError, "upload failed"):
            lc.Lifecycle(self.inv, env).upgrade("box")
        self.assertInForce()

    def test_what_settles_the_policy_takes_nothing_else_down(self):
        self.life.install("box")
        self.pin(FAKE + b"# v2\n", "0.2.0")
        with mock.patch.object(lc.Lifecycle, "_settle", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.life.upgrade("box")
        self.assertEqual([x["ok"] for x in self.audit_lines() if x["event"] == "agent_upgrade"], [True])

        def away(argv):
            raise OSError("no route to host")
        life = lc.Lifecycle(self.inv, dataclasses.replace(self.env, spawn=away))
        with self.assertLogs("horos.agent", "WARNING"):
            life._settle("box")
        self.inv.set_contact("box", "never", operator=True, force_forget=True)  # uninstalled meanwhile
        with self.assertLogs("horos.agent", "WARNING"):
            self.life._settle("box")

    def test_a_status_check_does_not_overwrite_an_upgrade_that_began(self):
        self.life.install("box")
        self.pin(FAKE + b"# v2\n", "0.2.0")
        pinned = lc.agent_pins.pinned_sha256

        def meanwhile(*a):
            self.inv.set_agent("box", {"state": "installing"})
            return pinned(*a)
        with mock.patch.object(lc.agent_pins, "pinned_sha256", meanwhile):
            self.assertEqual(self.life.status("box")["agent"]["state"], "installing")
        self.assertEqual(self.inv.get("box")["agent"]["state"], "installing")

    def test_during_an_upgrade(self):
        for n, step in enumerate(("self-test", "install", "stats.current")):
            with self.subTest(after=step):
                self.edits.clear()
                self.sent_since.clear()
                reset_remote()
                self.linger()
                self.pin(FAKE, "0.1.0")
                self.inv.set_agent("box", None) if n else None
                self.life.install("box")
                self.pin(FAKE + b"# v2\n", "0.2.0")
                self.life_edited_after(step).upgrade("box")
                self.assertInForce()

    def test_during_the_first_install(self):
        for step in ("uname", "stats.current"):
            with self.subTest(after=step):
                self.edits.clear()
                self.sent_since.clear()
                reset_remote()
                self.linger()
                self.inv.set_agent("box", None)
                self.life_edited_after(step).install("box")
                self.assertInForce()

    def test_during_an_upgrade_that_fails(self):
        for payload, step, said in ((FAKE + b"# v2\n", "uname", "upload failed"), (SILENT, "install", "previous helper is back")):
            with self.subTest(said=said):
                self.edits.clear()
                self.sent_since.clear()
                reset_remote()
                self.linger()
                self.pin(FAKE, "0.1.0")
                self.inv.set_agent("box", None)
                self.life.install("box")
                self.pin(payload, "0.2.0")
                life = self.life_edited_after(step)
                if said == "upload failed":
                    ssh = life.env.ssh
                    life.env = dataclasses.replace(life.env, ssh=lambda argv, data=None, timeout=60: subprocess.CompletedProcess(
                        argv, 1, b"", b"disk full") if data else ssh(argv, data, timeout))
                else:
                    life.env = dataclasses.replace(life.env, heartbeat_s=2)
                with self.assertRaisesRegex(lc.LifecycleError, said):
                    life.upgrade("box")
                self.assertInForce()


if __name__ == "__main__":
    unittest.main()
