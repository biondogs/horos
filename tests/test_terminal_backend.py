"""R2-04 B1 tests: the horos terminal backend (profile binding) through Hermes' real BaseEnvironment.

The behaviour classes run tests/harness/backend_probe.py under Hermes' own Python (the source dir from HERMES_AGENT_SRC,
else ~/.hermes/hermes-agent, with its venv), because Hermes' dependencies are not in a plain python3; without a Hermes
install they SKIP with that reason. Registration is tested here with a stand-in provider.
Run: TMPDIR=$(mktemp -d /tmp/horos.XXXXXX) python3 -m unittest discover -s tests -t . -p 'test_terminal_backend.py'
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

import horos  # noqa: E402
from horos import agent_tools, terminal_backend  # noqa: E402
from horos.agent import AgentRefused, BridgeEnv, FrameError, Reply, RpcFailure  # noqa: E402
from horos.agent_policy import preset_named  # noqa: E402
from horos.store import Inventory  # noqa: E402
from tests.activated import activate  # noqa: E402

HERMES = Path(os.environ.get("HERMES_AGENT_SRC") or Path.home() / ".hermes" / "hermes-agent")
HERMES_PY = HERMES / "venv" / "bin" / "python"
if not HERMES_PY.exists():
    HERMES_PY = HERMES / ".venv" / "bin" / "python"
PROBE = Path(__file__).resolve().parent / "harness" / "backend_probe.py"
HOSTILE = "it's \"q\" $HOME `id` back\\slash \\n"


def probe():
    if not HERMES_PY.exists():
        raise unittest.SkipTest(f"no Hermes install at {HERMES} (set HERMES_AGENT_SRC): its BaseEnvironment is needed")
    scratch = tempfile.mkdtemp(prefix="horos backend ")  # a space on purpose
    try:
        r = subprocess.run([str(HERMES_PY), str(PROBE), str(HERMES), str(REPO_ROOT), scratch],
                           capture_output=True, text=True, timeout=300)
    finally:
        shutil.rmtree(scratch, True)
    line = next((ln for ln in r.stdout.splitlines() if ln.startswith("RESULT")), None)
    if line is None:
        raise AssertionError("backend probe printed no result (rc=%d): %s" % (r.returncode, (r.stderr or r.stdout)[-1500:]))
    return json.loads(line[len("RESULT"):])


class ThroughHermesBaseEnvironment(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.out = probe()

    def test_the_provider_is_remote_and_keeps_hermes_approvals_on(self):
        f = self.out["flags"]
        self.assertEqual((f["name"], f["is_remote"], f["is_container"], f["skip_container_guards"], f["default_cwd"]),
                         ("horos", True, True, False, "~"))
        self.assertEqual((f["available"], f["probe"]), (True, "ready"))
        self.assertIn("box-a", f["env"])
        self.assertTrue(f["env"].endswith("Operator notes: restart nginx with systemctl, never reboot"), f["env"])
        self.assertNotIn("Operator notes", f["env_plain"])  # a machine without notes adds none

    def test_an_unbound_profile_is_not_available_and_refuses_to_build(self):
        u = self.out["unbound"]
        self.assertEqual((u["available"], u["probe"]), (False, "needs_setup"))
        self.assertIn("terminal_machine", u["create"])

    def test_commands_start_in_the_machines_home_and_keep_cwd_and_exports(self):
        self.assertTrue(self.out["cwd_start"].endswith("/machine home"), self.out["cwd_start"])
        self.assertTrue(self.out["cwd_kept"].endswith("/machine home/sub"), self.out["cwd_kept"])
        self.assertEqual(self.out["env_kept"], "kept")

    def test_output_and_exit_code_come_back_with_stderr_merged(self):
        self.assertEqual(self.out["echo"], {"output": "hello\noops\n", "returncode": 3})

    def test_a_quote_hostile_command_runs_byte_identical(self):
        self.assertEqual(self.out["hostile"], HOSTILE)

    def test_every_command_is_an_exec_script_and_files_come_through_fs_read(self):
        self.assertEqual(self.out["methods"], ["exec.script", "fs.read"])
        self.assertEqual(self.out["callers"], ["fetch_file", "terminal"])
        self.assertTrue(self.out["fetched"])
        self.assertEqual(self.out["fetch_limit"], "FileFetchError")
        self.assertTrue(self.out["timeouts_bounded"])

    def test_a_machine_horos_refuses_runs_nothing(self):
        self.assertEqual(self.out["refused"]["returncode"], terminal_backend.NOT_RUN_EXIT)
        self.assertIn("Horos refused this command on refused-box: machine is frozen", self.out["refused"]["output"])
        self.assertNotIn("should-not-run", self.out["refused"]["output"].replace("echo should-not-run", ""))
        self.assertEqual(self.out["refused_create"], "machine is frozen")


class TerminalBoundary(unittest.TestCase):
    def test_existing_binding_gets_upgrade_guidance_on_startup_and_in_the_worker(self):
        class Backend:
            def open(self, **kwargs):
                return self

        sdk = SimpleNamespace(ScriptBackend=Backend, TerminalEnvironmentProvider=object)
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {"HERMES_HOME": tmp}), \
                mock.patch.dict(sys.modules, {"hermes_sdk.terminal": sdk}):
            root = Inventory()
            root.add("box-b", "lab")
            served = activate(self, {"terminal_machine": "box-a"}, profile="coder", profile_home=Path(tmp) / "profiles/coder")
            provider = horos._terminal(served.services.to_services())
            with self.assertRaises(horos.store.HorosError) as error:
                provider.create_environment(cwd="~", timeout=5)
            env = provider.create_environment(cwd="/tmp", timeout=5)
            proc = env.start(SimpleNamespace(script="id", login=False, timeout=5, stdin=None))
            with proc.stdout:
                self.assertEqual(proc.wait(5), terminal_backend.NOT_RUN_EXIT)
                output = proc.stdout.read()
            for text in (str(error.exception), output):
                self.assertIn(str(root.path), text)
                self.assertIn("plugins.entries.horos.settings.shared_with", text)
                self.assertNotIn("box-b", text)

    def test_redirect_after_job_start_never_polls_the_replacement(self):
        from tests.test_long_calls import LongDaemon
        from tests.test_agent_client import agent_block, SHA
        from horos import agent

        class Backend:
            def open(self, **kwargs):
                return self

        class Redirect(LongDaemon):
            def handle(self, req):
                if req["method"] == "exec.script":
                    inv.set_console("box-a", ["ssh"], "box-b")
                if req["method"] == "proc.poll":
                    return {"error": {"code": "not_found", "message": "gone"}}, False
                return super().handle(req)

        daemons = []

        def spawn(argv):
            daemon = Redirect(SHA)
            daemon.start()
            daemons.append(daemon)
            return agent.Connection(*daemon.client_files())

        sdk = SimpleNamespace(ScriptBackend=Backend, TerminalEnvironmentProvider=object)
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(sys.modules, {"hermes_sdk.terminal": sdk}):
            inv = Inventory(Path(tmp) / "inventory.yaml")
            inv.add("box-a", "b", "ssh", "dev", console={"kinds": ["ssh"], "ssh_alias": "box-a"})
            inv.set_agent("box-a", agent_block())
            inv.set_contact("box-a", "connected", operator=True)
            agent_tools.configure(inventory=inv, env=BridgeEnv("/dev/null", frozenset({"box-a", "box-b"}), spawn))
            self.addCleanup(agent_tools.configure)
            env = terminal_backend.provider(lambda: "box-a").create_environment(cwd="/tmp", timeout=5)
            proc = env.start(SimpleNamespace(script="id", login=False, timeout=5, stdin=None))
            with proc.stdout:
                self.assertEqual(proc.wait(5), terminal_backend.UNKNOWN_EXIT)
                self.assertIn("it may run on until its time limit", proc.stdout.read())
            self.assertEqual(len(daemons), 1)

    def test_sudo_is_opaque_to_hermes_and_caller_stdin_is_unchanged(self):
        received = []

        class Backend:
            def open(self, **kwargs):
                return self

            def execute(self, cmd, cwd, *, stdin_data):
                received.append(cmd)
                return subprocess.run(["bash", "-c", self.prepare(cmd, cwd) + '\necho "${PIPESTATUS[@]}"'],
                                      input=stdin_data, capture_output=True, text=True, timeout=5)

        sdk = SimpleNamespace(ScriptBackend=Backend, TerminalEnvironmentProvider=object)
        with mock.patch.dict(sys.modules, {"hermes_sdk.terminal": sdk}):
            env = terminal_backend.provider(lambda: "box-a").create_environment(cwd="/tmp", timeout=5)
        result = env.execute("sudo() { cat; }; sudo a && sudo b; false | true", stdin_data="caller\n")
        self.assertNotIn("sudo", received[0])
        self.assertEqual(result.stdout, "caller\n1 0\n")
        self.assertEqual(result.returncode, 0)

    def test_a_command_that_is_not_text_is_refused_like_any_other(self):
        shell = mock.Mock()
        out = terminal_backend._Environment(shell, "box-a", "t").execute("echo \ud800")
        self.assertEqual(out["returncode"], terminal_backend.NOT_RUN_EXIT)
        self.assertIn("Horos refused this command on box-a", out["output"])
        shell.execute.assert_not_called()

    def test_a_machine_whose_level_only_observes_refuses_the_terminal_before_a_bridge(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {"HERMES_HOME": tmp}):
            inv, spawn = Inventory(Path(tmp) / "inventory.yaml"), mock.Mock()
            inv.add("box-a", "b", "ssh", "staging", console={"kinds": ["ssh"], "ssh_alias": "box-a"})
            inv.set_agent("box-a", {"state": "installed", "policy": preset_named("operate")})
            inv.set_contact("box-a", "connected", operator=True)
            agent_tools.configure(inventory=inv, env=BridgeEnv("/c/cfg", frozenset({"box-a"}), spawn))
            self.addCleanup(agent_tools.configure)
            with self.assertRaisesRegex(AgentRefused, "terminal is a write and level staging has agent_actions=observe"):
                terminal_backend._session("box-a")
            spawn.assert_not_called()

    def test_denied_fetch_does_not_fall_back_to_a_shell_or_overwrite_destination(self):
        shell, session = mock.Mock(), mock.Mock()
        session.call.side_effect = AgentRefused("denied by policy")
        env = terminal_backend._Environment(shell, "box-a", "t1")
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(terminal_backend, "_session",
                                                                     return_value=({}, session)):
            dest = Path(tmp) / "dest"
            dest.write_bytes(b"keep")
            with self.assertRaisesRegex(RuntimeError, "could not read '~/.ssh/key' on box-a: denied by policy"):
                env.fetch_file("~/.ssh/key", dest, max_bytes=10)
            self.assertEqual(session.call.call_args.args, ("fs.read", {"path": "~/.ssh/key", "length": 11}))
            self.assertEqual(dest.read_bytes(), b"keep")
            shell.execute.assert_not_called()

    def test_a_running_command_horos_loses_sight_of_is_not_reported_as_never_run(self):
        class Backend:
            def open(self, **kwargs):
                return self

        def call(method, params, **kwargs):
            if method == "exec.script" and not at_once:
                return Reply({"running": True, "handle": "exec-abc"}, {})
            raise ended

        lost = terminal_backend.UNKNOWN_EXIT
        limit = terminal_backend.TIMED_OUT_EXIT
        for ended, at_once, code, words in (
                (AgentRefused("machine is frozen"), False, lost, "may run on until its time limit"),
                (RpcFailure("not_found", "no such proc"), False, lost, "restart or upgrade of the helper"),
                (KeyError("running"), False, lost, "It was started"),
                (FrameError("connection closed before the reply"), True, lost, "It was started"),
                (RpcFailure("timeout", "killed"), False, limit, "at its time limit"),
                (RpcFailure("timeout", "killed"), True, limit, "at its time limit")):
            sdk = SimpleNamespace(ScriptBackend=Backend, TerminalEnvironmentProvider=object)
            with self.subTest(ended=ended), mock.patch.dict(sys.modules, {"hermes_sdk.terminal": sdk}):
                session = mock.Mock(hello={"caps": ["exec.background"]})
                session.call.side_effect = call
                env = terminal_backend.provider(lambda: "box-a").create_environment(cwd="/tmp", timeout=5)
                with mock.patch.object(terminal_backend, "_session", return_value=({}, session)):
                    proc = env.start(SimpleNamespace(script="sleep 5", login=False, timeout=5, stdin=None))
                    with proc.stdout:
                        self.assertEqual(proc.wait(5), code)
                        said = proc.stdout.read()
                    self.assertIn(words, said)
                    self.assertNotIn("refused", said)

    def test_kill_before_handle_arrives_and_legacy_no_op(self):
        class Backend:
            def open(self, **kwargs):
                return self

        sdk = SimpleNamespace(ScriptBackend=Backend, TerminalEnvironmentProvider=object)
        for capable in (True, False):
            with self.subTest(capable=capable), mock.patch.dict(sys.modules, {"hermes_sdk.terminal": sdk}):
                session = mock.Mock(hello={"caps": ["exec.background"] if capable else []})
                started, release = threading.Event(), threading.Event()

                def call(method, params, **kwargs):
                    if method == "exec.script":
                        started.set()
                        if not release.wait(5):
                            raise TimeoutError
                        if "background_after_s" not in params:
                            return Reply({"exit_code": 7, "stdout": "done"}, {})
                        return Reply({"running": True, "handle": "exec-abc", "stdout": "part"}, {})
                    if method == "proc.kill":
                        return Reply({"sent": True}, {})
                    if method == "proc.poll":
                        return Reply({"running": False, "signal": "SIGKILL", "stdout_bytes": 7, "stderr_bytes": 0}, {})
                    if method == "proc.read":
                        return Reply({"data": 1, "size": 7}, {1: b"partial"})
                    raise AssertionError(method)

                session.call.side_effect = call
                env = terminal_backend.provider(lambda: "box-a").create_environment(cwd="/tmp", timeout=5)
                with mock.patch.object(terminal_backend, "_session", return_value=({}, session)):
                    proc = env.start(SimpleNamespace(script="sleep 5", login=False, timeout=5, stdin=None))
                    self.assertTrue(started.wait(5))
                    proc.kill()
                    release.set()
                    with proc.stdout:
                        self.assertEqual(proc.wait(5), 129 if capable else 7)
                        self.assertEqual(proc.stdout.read(), "partial" if capable else "done")
                kills = [c.args[1] for c in session.call.call_args_list if c.args[0] == "proc.kill"]
                self.assertEqual(kills, [{"handle": "exec-abc", "signal": "SIGKILL"}] if capable else [])


class Registration(unittest.TestCase):
    def test_the_provider_reads_the_profiles_terminal_machine_live(self):
        made = []
        host = activate(self, {"terminal_machine": " box-a "})
        with mock.patch.object(terminal_backend, "provider", side_effect=lambda m: made.append(m) or ("provider", m)):
            for factory in horos.plugin.provider_factories:
                self.assertEqual(factory(host.services.to_services()), ("provider", made[0]))
        self.assertEqual(made[0](), "box-a")
        host.services.settings.set("terminal_machine", "box-b")  # hw bind after the gateway loaded the plugin: no restart
        self.assertEqual(made[0](), "box-b")
        host.services.settings.set("terminal_machine", 7)  # a wrong type reads as unbound
        self.assertEqual(made[0](), "")


if __name__ == "__main__":
    unittest.main()
