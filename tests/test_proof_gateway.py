"""PC-013 must-fix (t_e16a650e): a proof gateway must not see the real board DB or dispatch."""
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "harness"))
import proof_gateway as pg  # noqa: E402

REAL_DB = "/real/board/kanban.db"
HOSTILE = {"HERMES_KANBAN_DB": REAL_DB, "HERMES_KANBAN_HOME": "/real/home", "HERMES_HOME": "/real/home",
           "HERMES_KANBAN_BOARD": "dev", "HERMES_KANBAN_TASK": "t_real", "HERMES_KANBAN_WORKSPACE": "/real/ws",
           "HERMES_PROFILE": "dev-builder-1", "HERMES_TENANT": "x", "HERMES_FUTURE_LEAK": "1",
           "ANTHROPIC_API_KEY": "sk-fake-not-real", "HOME": "/real/home"}


class ProofGatewayEnv(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.mkdtemp(prefix="horos-proof-")
        self.saved = dict(os.environ)
        os.environ.update(HOSTILE)
        pg.prepare_home(self.home, 20999)

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self.saved)

    def test_env_has_no_real_board_or_home(self):
        env = pg.scrubbed_env(self.home)
        self.assertNotIn("HERMES_KANBAN_DB", env)
        for k, v in env.items():
            self.assertNotIn("/real/", v, k)
        self.assertEqual(sorted(k for k in env if k.startswith("HERMES_")), sorted(["HERMES_HOME", "HERMES_KANBAN_HOME", "HERMES_KANBAN_DISPATCH_IN_GATEWAY"]))
        self.assertEqual(env["HERMES_KANBAN_DISPATCH_IN_GATEWAY"], "0")
        self.assertNotIn("ANTHROPIC_API_KEY", env)
        self.assertEqual(env["HERMES_HOME"], os.path.abspath(self.home))
        pg.assert_isolated(env, self.home, real_roots=["/real/home"])

    def test_child_process_sees_scrubbed_env(self):
        env = pg.scrubbed_env(self.home)
        out = subprocess.run([sys.executable, os.path.join(HERE, "harness", "proof_gateway.py"), self.home, "--print-env"],
                             env=env, capture_output=True, text=True, timeout=30, check=True).stdout
        seen = json.loads(out)
        self.assertEqual(seen, env)
        self.assertNotIn(REAL_DB, out)

    @unittest.skipUnless(os.path.isdir(pg.HERMES_ROOT),
                         "stock Hermes install is absent at %s" % pg.HERMES_ROOT)
    def test_stock_kanban_resolves_into_proof_home(self):
        code = ("import sys;sys.path.insert(0,%r);from hermes_cli import kanban_db as k;"
                "print(k.kanban_db_path())" % pg.HERMES_ROOT)
        out = subprocess.run([sys.executable, "-I", "-c", code], env=pg.scrubbed_env(self.home),
                             capture_output=True, text=True, timeout=60, cwd=pg.HERMES_ROOT)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertTrue(out.stdout.strip().startswith(os.path.realpath(self.home)) or
                        out.stdout.strip().startswith(self.home), out.stdout)
        self.assertNotIn("/real/", out.stdout)

    def test_dispatch_off_in_config(self):
        cfg = os.path.join(self.home, "config.yaml")
        with open(cfg) as f:
            self.assertIn("dispatch_in_gateway: false", f.read())
        # leaves an operator-edited config alone only if it still has dispatch off
        with open(cfg, "w") as f:
            f.write("kanban:\n  dispatch_in_gateway: true\n")
        with self.assertRaises(RuntimeError):
            pg.assert_isolated(pg.scrubbed_env(self.home), self.home)

    @unittest.skipUnless(os.environ.get("HOROS_LIVE_GW") == "1" and os.path.isdir(pg.HERMES_ROOT),
                         "requires stock Hermes at %s and HOROS_LIVE_GW=1" % pg.HERMES_ROOT)
    def test_live_gateway_process_env(self):
        """Poll <=60 s: child cmdline is the gateway (not `sleep infinity`), port answers, dispatcher disabled."""
        import socket
        import time
        port = 20999  # must match prepare_home(self.home, 20999) in setUp
        proc = pg.start(self.home, port=port)
        log_path = os.path.join(self.home, "gateway.out")
        seen_cmd, port_ok, disabled = "", False, ""
        try:
            deadline = time.time() + 60
            while time.time() < deadline and not (port_ok and disabled):
                time.sleep(1)
                self.assertIsNone(proc.poll(), "gateway exited rc=%s" % proc.returncode)
                with open("/proc/%d/cmdline" % proc.pid, "rb") as f:
                    seen_cmd = f.read().replace(b"\0", b" ").decode()
                s_ = socket.socket()
                s_.settimeout(1)
                port_ok = s_.connect_ex(("127.0.0.1", port)) == 0
                s_.close()
                disabled = self._disabled_line()
            with open("/proc/%d/environ" % proc.pid, "rb") as f:
                seen = dict(x.split(b"=", 1) for x in f.read().split(b"\0") if b"=" in x)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=30)
            except Exception:
                proc.kill()
        print("\nLIVE child cmdline: %s\nLIVE port %d open: %s\nLIVE dispatcher line: %s"
              % (seen_cmd, port, port_ok, disabled))
        self.assertIn("gateway", seen_cmd)
        self.assertIn("--no-supervise", seen_cmd)
        self.assertNotIn("sleep", seen_cmd)
        self.assertTrue(port_ok, "webapp port %d never answered" % port)
        self.assertTrue(disabled, "no 'kanban dispatcher: disabled via ...' line in the gateway log")
        self.assertNotIn(b"HERMES_KANBAN_DB", seen)
        self.assertEqual(seen[b"HERMES_HOME"].decode(), os.path.abspath(self.home))
        with open(log_path, "rb") as f:
            self.assertNotIn("/real/", f.read().decode(errors="replace"))

    def _disabled_line(self):
        pat = re.compile(r"kanban dispatcher: disabled via (config kanban\.dispatch_in_gateway=false"
                         r"|HERMES_KANBAN_DISPATCH_IN_GATEWAY env)")
        for root, _, files in os.walk(self.home):
            for fn in files:
                if fn.endswith(".log") or fn == "gateway.out":
                    with open(os.path.join(root, fn), errors="replace") as f:
                        for line in f:
                            if pat.search(line):
                                return line.strip()
        return ""

    def test_old_inherit_launcher_shape_is_caught(self):
        """Negative control: the pre-fix launcher passed os.environ through. That must fail the guard."""
        env = dict(os.environ)
        env.update(HOME=self.home, HERMES_HOME=self.home, HERMES_KANBAN_HOME=self.home)
        self.assertIn("HERMES_KANBAN_DB", env)
        with self.assertRaises(RuntimeError):
            pg.assert_isolated(env, self.home)

    def test_guard_rejects_leaky_env(self):
        for leak in ({"HERMES_KANBAN_DB": REAL_DB}, {"HERMES_FUTURE_LEAK": "1"}, {"HERMES_HOME": "/real/home"}):
            env = {**pg.scrubbed_env(self.home), **leak}
            with self.assertRaises(RuntimeError, msg=str(leak)):
                pg.assert_isolated(env, self.home)


class StartAndGuard(unittest.TestCase):
    """Default-suite (non-live) coverage of start() and the parsed dispatch guard."""

    def setUp(self):
        self.home = tempfile.mkdtemp(prefix="horos-proof-")
        self.saved = dict(os.environ)
        os.environ.update(HOSTILE)

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self.saved)

    def test_start_uses_scrubbed_env_and_no_supervise(self):
        with mock.patch.object(pg, "Popen") as popen:
            pg.start(self.home, port=20997)
        self.assertEqual(popen.call_count, 1)
        args, kw = popen.call_args
        self.assertEqual(args[0], ["hermes", "gateway", "run", "--no-supervise"])
        self.assertEqual(kw["env"], pg.scrubbed_env(self.home))
        self.assertNotIn("HERMES_KANBAN_DB", kw["env"])

    def test_start_raises_before_popen_on_leaky_config(self):
        pg.prepare_home(self.home, 20997)
        with open(os.path.join(self.home, "config.yaml"), "w") as f:
            f.write("kanban:\n  dispatch_in_gateway: true\n")
        with mock.patch.object(pg, "Popen") as popen:
            with self.assertRaises(RuntimeError):
                pg.start(self.home, port=20997)
        popen.assert_not_called()

    def test_start_raises_before_popen_on_leaky_env(self):
        leaky = {**pg.scrubbed_env(self.home), "HERMES_KANBAN_DB": REAL_DB}
        with mock.patch.object(pg, "scrubbed_env", return_value=leaky), \
                mock.patch.object(pg, "Popen") as popen:
            with self.assertRaises(RuntimeError):
                pg.start(self.home, port=20997)
        popen.assert_not_called()

    @unittest.skipUnless(os.path.isdir(pg.HERMES_ROOT),
                         "stock Hermes install is absent at %s" % pg.HERMES_ROOT)
    def test_guard_rejects_configs_stock_reads_as_dispatch_on(self):
        cases = {
            "commented-false next to real true":
                "kanban:\n  dispatch_in_gateway: true\n# dispatch_in_gateway: false\n",
            "false under another key":
                "other:\n  dispatch_in_gateway: false\nkanban:\n  dispatch_in_gateway: true\n",
            "value false_not": "kanban:\n  dispatch_in_gateway: false_not\n",
        }
        for name, body in cases.items():
            home = tempfile.mkdtemp(prefix="horos-guard-")
            os.makedirs(os.path.join(home, "tmp"))
            with open(os.path.join(home, "config.yaml"), "w") as f:
                f.write(body)
            with self.assertRaises(RuntimeError, msg=name):
                pg.assert_isolated(pg.scrubbed_env(home), home)

    @unittest.skipUnless(os.path.isdir(pg.HERMES_ROOT),
                         "stock Hermes install is absent at %s" % pg.HERMES_ROOT)
    def test_guard_accepts_plain_false(self):
        home = tempfile.mkdtemp(prefix="horos-guard-")
        pg.prepare_home(home)
        pg.assert_isolated(pg.scrubbed_env(home), home)


if __name__ == "__main__":
    unittest.main()
