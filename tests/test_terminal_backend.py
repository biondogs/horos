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
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

import horos  # noqa: E402
from horos import terminal_backend  # noqa: E402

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


class Registration(unittest.TestCase):
    def ctx(self, cfg, registered):
        class Ctx:
            def get_config(self, k, d=None):
                return cfg.get(k, d)

            def register_tool(self, **kw):
                pass

            def register_cli_command(self, *a, **kw):
                pass

            def register_skill(self, *a, **kw):
                pass

            def register_hook(self, *a, **kw):
                pass

            def register_terminal_environment_provider(self, provider):
                registered.append(provider)

        return Ctx()

    def test_the_provider_reads_the_profiles_terminal_machine_live(self):
        registered, made, cfg = [], [], {"terminal_machine": " box-a "}
        with mock.patch.object(terminal_backend, "provider", side_effect=lambda m: made.append(m) or ("provider", m)):
            horos.register(self.ctx(cfg, registered), entries={})
        self.assertEqual(registered, [("provider", made[0])])
        self.assertEqual(made[0](), "box-a")
        cfg["terminal_machine"] = "box-b"  # hw bind after the gateway loaded the plugin: no restart
        self.assertEqual(made[0](), "box-b")
        cfg["terminal_machine"] = 7          # a wrong type reads as unbound
        self.assertEqual(made[0](), "")

    def test_outside_hermes_nothing_is_registered(self):
        registered = []
        with mock.patch.object(terminal_backend, "provider", side_effect=ImportError("no hermes")):
            horos.register(self.ctx({}, registered), entries={})
        self.assertEqual(registered, [])


if __name__ == "__main__":
    unittest.main()
