"""host.py: the profile rule (access control), homes, settings and secrets, bound to Services and not; and the report POST."""

import contextlib
import contextvars
import http.server
import importlib.util
import io
import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.error
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from hermes_sdk.testing import FakeServices  # noqa: E402
from horos import host, report, settings, store, teams, tools  # noqa: E402
from tests.activated import activate  # noqa: E402
from tests.test_sdk_cli import hw  # noqa: E402

CONFIG = """
terminal: {backend: horos}
plugins: {entries: {horos: {settings: {terminal_machine: box-a, console: {idle_timeout_s: 60}}}}}
"""


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve() / "hermes"
        self.root.mkdir()
        self.env(HERMES_HOME=str(self.root), HERMES_PROFILE_NAME="", HERMES_PROFILE="", HERMES_KANBAN_TASK="")
        self.addCleanup(host.bind, None)

    def env(self, **values):
        patch = mock.patch.dict(os.environ, values)
        patch.start()
        self.addCleanup(patch.stop)

    def home(self, profile):
        return self.root if profile == "default" else self.root / "profiles" / profile

    def serve(self, profile, home=None, **kw):
        services = FakeServices(profile=profile, profile_home=home or self.home(profile), **kw)
        self.addCleanup(services.dispose)
        host.bind(services.to_services())


class Profile(Base):
    def test_plain_process_is_the_default_profile(self):
        self.serve("default")
        self.assertEqual(host.profile(), "default")

    def test_named_profile(self):
        self.env(HERMES_HOME=str(self.home("coder")))
        self.serve("coder")
        self.assertEqual(host.profile(), "coder")

    def test_a_pinned_worker_is_the_pin(self):
        self.env(HERMES_KANBAN_TASK="t1")
        for process in ("default", "coder"):
            for pins, want in (({"HERMES_PROFILE_NAME": "worker"}, "worker"), ({"HERMES_PROFILE": " worker "}, "worker"),
                               ({"HERMES_PROFILE_NAME": "first", "HERMES_PROFILE": "second"}, "first")):
                with self.subTest(process=process, pins=pins), \
                        mock.patch.dict(os.environ, {"HERMES_HOME": str(self.home(process)), **pins}):
                    self.serve(process)
                    self.assertEqual(host.profile(), want)

    def test_a_pin_does_not_rename_a_call_served_for_another_profile(self):
        self.env(HERMES_PROFILE_NAME="worker", HERMES_PROFILE="worker", HERMES_KANBAN_TASK="t1")
        self.serve("coder")
        self.assertEqual(host.profile(), "coder")
        self.env(HERMES_HOME=str(self.home("coder")))
        self.serve("default")
        self.assertEqual(host.profile(), "default")

    def test_a_process_home_behind_a_symlink_is_the_same_profile(self):
        self.home("coder").mkdir(parents=True)
        link = self.root.parent / "link"
        link.symlink_to(self.root)
        self.env(HERMES_HOME=str(link / "profiles" / "coder"), HERMES_PROFILE="worker", HERMES_KANBAN_TASK="t1")
        self.serve("coder")
        self.assertEqual(host.profile(), "worker")

    def test_a_home_that_is_no_profile_has_no_name_but_a_profile_may_be_called_custom(self):
        self.env(HOME=str(self.root.parent), HERMES_HOME=str(self.root.parent / ".hermes" / "elsewhere"))
        self.serve("custom", home=self.root.parent / ".hermes" / "elsewhere")
        self.assertEqual(host.profile(), "")
        self.env(HERMES_HOME=str(self.home("custom")))
        self.serve("custom")
        self.assertEqual(host.profile(), "custom")

    def test_a_linked_or_oddly_named_profile_keeps_its_name(self):
        """Hermes calls these homes "custom"; an agent with that name would be in no team and so have no team limit."""
        disk = self.root.parent / "disk" / "ops"
        disk.mkdir(parents=True)
        (self.root / "profiles").mkdir()
        self.home("ops").symlink_to(disk)
        for name in ("ops", "Ops2", "ops.team"):
            for process in (self.root, self.home(name)):
                with self.subTest(name=name, process=process.name), mock.patch.dict(os.environ, {"HERMES_HOME": str(process)}):
                    self.serve("custom", home=self.home(name))
                    self.assertEqual(host.profile(), name)

    def test_a_home_below_a_profile_belongs_to_it(self):
        for name in ("ops", "dev"):
            (self.home(name) / "sub" / "deep").mkdir(parents=True)
        (self.home("ops") / "profiles" / "inner").mkdir(parents=True)
        for home, want in (("ops/sub", "ops"), ("ops/sub/deep", "ops"), ("ops/profiles/inner", "ops"), ("ops/../dev", "dev"),
                           ("dev/sub/..", "dev")):
            with self.subTest(home=home):
                self.serve("custom", home=self.home(home))
                self.assertEqual(host.profile(), want)

    def test_a_path_is_read_as_the_os_and_hermes_read_it(self):
        far = self.root.parent / "far" / "profiles" / "other"
        far.mkdir(parents=True)
        (self.root / "profiles").mkdir()
        self.home("link").symlink_to(far)
        (far.parent.parent / "config.yaml").touch()
        self.serve("custom", home=self.home("link") / ".." / "..")  # ".." after a link leaves from its target: far, not the root
        self.assertEqual(host.profile(), "")
        native = far / ".hermes"  # below a folder that looks like another Hermes home's profile
        self.env(HOME=str(self.root.parent), HERMES_HOME=str(self.root))
        self.serve("custom", home=native / "elsewhere")
        self.assertEqual(host.profile(), "")

    def test_hermes_default_home_is_known_with_a_suffix_and_through_variables(self):
        user = self.root.parent
        for suffix in ("", "-beta"):
            home = user / (".hermes" + suffix)
            for given in ("", f"~/{home.name}", f"$HOME/{home.name}", f"{home} "):
                with self.subTest(suffix=suffix, given=given):
                    self.env(HOME=str(user), HERMES_HOME=given, HERMES_DATA_DIR_SUFFIX=suffix)
                    self.serve("default", home=home)
                    self.assertEqual((host.hermes_root(), host.profile()), (home, "default"))
                    self.serve("ops", home=home / "profiles" / "ops")
                    self.assertEqual(host.profile(), "ops")

    def test_a_leftover_pin_names_nobody_outside_a_worker(self):
        self.env(HERMES_PROFILE_NAME="wide", HERMES_PROFILE="wide")
        for role in ("cli", "tui", "gateway", "serve"):
            with self.subTest(role=role):
                self.serve("default", process_role=role)
                self.assertEqual(host.profile(), "default")

    def test_a_renamed_profile_is_known_by_its_new_name_and_one_that_moved_away_is_refused(self):
        class Services:
            process_role, home = "gateway", self.home("ops")

            @property
            def profile_home(self):
                if self.home is None:
                    raise RuntimeError("no profile name leads here any more")
                return self.home
        services = Services()
        host.bind(services)
        self.assertEqual(host.profile(), "ops")
        services.home = self.home("newops")
        self.assertEqual(host.profile(), "newops")
        services.home = None
        with self.assertRaises(RuntimeError):
            host.profile()

    def test_the_profile_is_still_known_after_the_plugin_was_reloaded(self):
        self.env(HERMES_HOME=str(self.home("coder")))
        services = FakeServices(profile="coder", profile_home=self.home("coder"))
        host.bind(services.to_services())
        services.dispose()  # what Hermes does to the old activation; its open terminals go on
        self.assertEqual((host.profile(), host.profile_home()), ("coder", self.home("coder")))

    def test_without_services_there_is_no_profile_even_when_pinned(self):
        self.env(HERMES_PROFILE_NAME="worker", HERMES_PROFILE="worker")
        self.assertEqual(host.profile(), "")


class Homes(Base):
    def test_upgrade_hint_on_both_lists_without_creating_a_private_inventory(self):
        root = store.Inventory()
        root.add("box-a", "lab")
        before = root.path.read_bytes()
        self.serve("coder")
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(hw("list"), 0)
        result = json.loads(tools.hw_list({}))
        self.assertEqual(result["machines"], [])
        for text in (err.getvalue(), result["hint"]):
            self.assertIn("2.5.0", text)
            self.assertIn("plugins.entries.horos.settings.shared_with", text)
            self.assertIn("coder", text)
            self.assertIn(str(root.path), text)
            self.assertNotIn("box-a", text)
        self.assertEqual(root.path.read_bytes(), before)
        self.assertFalse(store.default_path().exists())
        store.Inventory().save([])
        self.assertNotIn("hint", json.loads(tools.hw_list({})))

    def test_named_gateway_upgrade_points_default_and_other_profiles_to_the_old_file(self):
        self.env(HERMES_HOME=str(self.home("work")))
        old = store.Inventory()
        old.add("box-a", "lab")
        before = old.path.read_bytes()
        target = self.root / "plugin-data/horos/inventory.yaml"
        for name in ("default", "coder"):
            with self.subTest(name=name):
                self.serve(name)
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    self.assertEqual(hw("list"), 0)
                result = json.loads(tools.hw_list({}))
                self.assertEqual(result["machines"], [])
                for text in (result["hint"], err.getvalue()):
                    self.assertIn(str(old.path), text)
                    self.assertIn(str(target), text)
                    self.assertIn("copy", text)
                    self.assertIn("plugins.entries.horos.settings.inventory_path", text)
                    self.assertNotIn("box-a", text)
                self.assertFalse(store.default_path().exists())
        self.assertEqual(old.path.read_bytes(), before)
        self.assertFalse(target.exists())

    def test_first_machine_call_gets_the_upgrade_hint_without_reading_the_old_inventory(self):
        old = store.default_path()
        old.parent.mkdir(parents=True)
        old.write_text("records: [")  # only the path should matter
        served = activate(self, profile="coder", profile_home=self.home("coder"))
        error = json.loads(served.call_tool("hw_exec", {"machine": "box-a", "argv": ["id"]}))["error"]
        self.assertIn("unknown machine 'box-a'", error)
        self.assertIn(str(old), error)
        self.assertIn("plugins.entries.horos.settings.shared_with", error)
        self.assertFalse(store.default_path().exists())

    def test_copied_worker_keeps_its_profile_and_explicit_inventory(self):
        path = self.root / "custom.yaml"
        self.serve("coder", settings={"inventory_path": str(path)})
        worker = contextvars.copy_context()
        self.serve("ops")
        worker.run(settings._inv).add("box-a", "lab")
        self.assertEqual(store.Inventory(path).get("box-a")["board"], "lab")
        self.assertEqual(settings._inv().list(), [])
        self.assertEqual(worker.run(host.profile), "coder")

    def test_dashboard_monitor_and_nonce_do_not_follow_a_sharing_change(self):
        from horos.dashboard.plugin_api import Runtime

        self.env(HERMES_HOME=str(self.home("coder")))
        runtime = Runtime()
        first = runtime.connected_monitor()
        nonce = runtime.registry().issue(user_id="op", provider="test", entity_id="box-a", destination="same")
        (self.root / "config.yaml").write_text("plugins: {entries: {horos: {settings: {shared_with: [coder]}}}}")
        second = runtime.connected_monitor()
        self.assertEqual(first.store.path, self.home("coder") / "plugin-data/horos/health.json")
        self.assertEqual(second.store.path, self.root / "plugin-data/horos/health.json")
        self.assertIsNot(first.pool, second.pool)
        self.assertIsNone(runtime.registry().claim(nonce, user_id="op", provider="test"))

    def test_root_strips_the_profile_and_keeps_the_native_home(self):
        self.assertEqual(host.hermes_root(), self.root)
        self.env(HERMES_HOME=str(self.home("coder")))
        self.assertEqual(host.hermes_root(), self.root)
        native = self.root.parent / ".hermes"
        self.env(HOME=str(self.root.parent), HERMES_HOME=str(native / "profiles" / "coder"))
        self.assertEqual(host.hermes_root(), native)
        self.env(HERMES_HOME="")
        self.assertEqual((host.hermes_root(), host.profile_home()), (native, native))

    def test_served_profiles_keep_separate_files_in_one_gateway(self):
        self.serve("coder")
        self.assertEqual(host.profile_home(), self.home("coder"))
        self.assertEqual(store.data_dir(), self.home("coder") / "plugin-data" / "horos")
        store.Inventory().add("box-a", "lab")
        self.serve("ops")
        self.assertEqual(store.Inventory().list(), [])
        self.serve("coder")
        self.assertEqual(store.Inventory().get("box-a")["board"], "lab")

    def test_only_a_valid_root_list_can_share_state(self):
        home = self.home("coder")
        home.mkdir(parents=True)
        cfg = "plugins: {entries: {horos: {settings: {shared_with: %s}}}}"
        (home / "config.yaml").write_text(cfg % "[coder]")
        self.serve("coder", settings={"shared_with": ["coder"]})
        private = home / "plugin-data/horos"
        self.assertEqual(store.data_dir(), private)
        for bad in ("coder", "[coder, 1]", "[coder, '']", "[coder, ../ops]", "[coder", "[coder], shared_with: [coder]"):
            with self.subTest(bad=bad):
                (self.root / "config.yaml").write_text(cfg % bad)
                self.assertEqual(store.data_dir(), private)
        (self.root / "config.yaml").write_text(cfg % "[coder]")
        self.assertEqual(store.data_dir(), self.root / "plugin-data/horos")
        self.serve("ops")
        self.assertEqual(store.data_dir(), self.home("ops") / "plugin-data/horos")

    def test_dashboard_and_cli_follow_the_same_root_list(self):
        self.env(HERMES_HOME=str(self.home("coder")))
        for names, home in (("[]", self.home("coder")), ("[coder]", self.root)):
            (self.root / "config.yaml").write_text("plugins: {entries: {horos: {settings: {shared_with: %s}}}}" % names)
            host.bind(None)
            dashboard = store.data_dir()
            self.serve("coder", process_role="cli")
            self.assertEqual((dashboard, store.data_dir()), (home / "plugin-data/horos",) * 2)


class Values(Base):
    def test_unbound_values_come_from_config_yaml_and_the_environment(self):
        self.assertEqual((host.setting("terminal_machine", ""), host.terminal_backend_name()), ("", ""))
        (self.root / "config.yaml").write_text(CONFIG)
        self.env(HOROS_TEST_SECRET="from-environ")
        self.assertEqual(host.setting("terminal_machine"), "box-a")
        self.assertEqual(host.setting("console.idle_timeout_s"), 60)
        self.assertEqual(host.setting("console.missing", 5), 5)
        self.assertEqual(host.terminal_backend_name(), "horos")
        self.assertEqual(host.secret("HOROS_TEST_SECRET"), "from-environ")
        (self.root / "config.yaml").write_text("terminal: [")
        self.assertEqual((host.setting("terminal_machine", ""), host.terminal_backend_name()), ("", ""))

    def test_bound_values_come_from_services_only(self):
        (self.root / "config.yaml").write_text(CONFIG)
        self.env(HOROS_TEST_SECRET="from-environ")
        self.serve("default", settings={"terminal_machine": "box-b"}, secrets={},
                   host_settings=SimpleNamespace(get={"terminal.backend": "docker"}.get))
        self.assertEqual(host.setting("terminal_machine"), "box-b")
        self.assertIsNone(host.setting("console.idle_timeout_s"))
        self.assertEqual(host.terminal_backend_name(), "docker")
        self.assertIsNone(host.secret("HOROS_TEST_SECRET"))

    def test_the_terminal_binding_needs_both_the_backend_and_a_machine(self):
        for backend, machine, want in (("horos", "box-a", "box-a"), ("local", "box-a", ""), ("horos", "", ""), (None, "box-a", "")):
            with self.subTest(backend=backend, machine=machine):
                self.serve("default", settings={"terminal_machine": machine},
                           host_settings=SimpleNamespace(get={"terminal.backend": backend}.get))
                self.assertEqual(settings._terminal_binding(host.setting), want)

    def test_the_legacy_key_is_read_from_the_serving_profile(self):
        self.home("coder").mkdir(parents=True)
        (self.home("coder") / "config.yaml").write_text("plugins: {entries: {%s: {}}}" % settings.LEGACY_ID)
        settings.check_legacy_config()
        self.serve("coder")
        with self.assertRaises(settings.LegacyConfigError):
            settings.check_legacy_config()


    def test_the_dashboards_copy_reads_secrets_through_hermes(self):
        self.addCleanup(host.read_secrets_with, os.environ.get)
        self.env(HOROS_TEST_SECRET="another profile's")
        host.read_secrets_with({"HOROS_TEST_SECRET": "this profile's"}.get)
        self.assertEqual(host.secret("HOROS_TEST_SECRET"), "this profile's")

    def test_the_dashboard_page_hands_its_copy_hermes_lookup(self):
        scope = SimpleNamespace(get_secret={"HOROS_TEST_SECRET": "this profile's"}.get)
        with mock.patch.dict(sys.modules, {"agent": SimpleNamespace(secret_scope=scope), "agent.secret_scope": scope}):
            for name in [n for n in sys.modules if n.split(".")[0] == "horos_dash_pkg"]:
                del sys.modules[name]
            path = Path(host.__file__).with_name("dashboard") / "plugin_api.py"
            spec = importlib.util.spec_from_file_location("page_under_test", path)
            page = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(page)
            self.assertEqual(page._pkg().host.secret("HOROS_TEST_SECRET"), "this profile's")

    def test_keys_are_compared_by_value(self):
        self.assertEqual(store._load("{1: a, '1': b}"), {1: "a", "1": "b"})
        with self.assertRaises(yaml.YAMLError):
            store._load("!!map text")
        for text in ("{true: a, True: b}", "{~: a, null: b}", "a: &a {x: 1}\nb: {<<: *a, <<: *a}"):
            with self.subTest(text), self.assertRaises(store.HorosError):
                store._load(text)

    def test_a_key_given_twice_is_refused_not_half_read(self):
        path = self.root / "teams.yaml"
        path.write_text("teams:\n- name: core\n  hardware_boards: [lab]\n  profiles: [ops]\n  profiles: [dev]\n")
        with self.assertRaisesRegex(store.HorosError, "'profiles' is given twice"):
            teams.Teams(path).load()


class ReportPost(unittest.TestCase):
    def test_the_report_is_posted_and_a_redirect_is_never_followed(self):
        seen = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def answer(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                seen.append((self.command, self.path, body))
                code = int(self.path.split("/")[1].split("?")[0])
                self.send_response(code)
                if code >= 300:
                    self.send_header("Location", "/200?moved")
                self.send_header("Content-Length", "0")
                self.end_headers()

            do_GET = do_POST = answer

            def log_message(self, *args):
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        self.addCleanup(server.server_close)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(server.shutdown)
        base = f"http://127.0.0.1:{server.server_port}"
        self.assertTrue(report.notify("text", base + "/200?token=t"))
        self.assertEqual(seen, [("POST", "/200?token=t", b"text")])
        for code in (301, 302, 303, 307, 308):
            seen.clear()
            with self.subTest(code=code), self.assertRaises(urllib.error.HTTPError) as caught:
                report.notify("text", f"{base}/{code}?token=t")
            caught.exception.close()
            self.assertEqual(caught.exception.code, code)
            self.assertEqual(seen, [("POST", f"/{code}?token=t", b"text")])


if __name__ == "__main__":
    unittest.main()
