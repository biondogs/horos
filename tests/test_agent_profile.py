"""R2-01 M4 (13.1): the caller profile reaches policy.profiles narrowing through agent.caller_from_kwargs."""

import contextlib
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from hermes_sdk.testing import FakeServices  # noqa: E402
from horos import agent, host  # noqa: E402
from horos.agent_policy import PolicyDenied, check_policy, preset_policy  # noqa: E402


@contextlib.contextmanager
def hermes_with_profile(name, process=None, pinned=None, worker=True):
    """Hermes serving profile ``name`` (None: a home that is no profile) from a process started for ``process``."""
    def home(profile):
        return "/h/profiles/" + profile if profile else str(Path.home() / ".hermes" / "elsewhere")
    env = {"HERMES_HOME": home(process or name), "HERMES_PROFILE_NAME": pinned or "", "HERMES_PROFILE": "",
           "HERMES_KANBAN_TASK": "t1" if worker else ""}
    with FakeServices(profile=name or "custom", profile_home=home(name)) as services, mock.patch.dict(os.environ, env):
        host.bind(services.to_services())
        try:
            yield
        finally:
            host.bind(None)


class CallerFromKwargs(unittest.TestCase):
    KWARGS = {"task_id": "t1", "session_id": "s1", "conversation_id": "c1", "user_task": "x"}

    def test_profile_and_session_from_hermes_context(self):
        with hermes_with_profile("writer"):
            got = agent.caller_from_kwargs(self.KWARGS, "hw_exec")
        self.assertEqual(got, {"kind": "agent", "profile": "writer", "session": "s1", "tool": "hw_exec"})

    def test_session_falls_back_to_task_id(self):
        with hermes_with_profile("writer"):
            self.assertEqual(agent.caller_from_kwargs({"task_id": "t1"})["session"], "t1")
            self.assertEqual(agent.caller_from_kwargs({})["session"], "")

    def test_a_launcher_pin_names_the_profile_unless_another_profile_is_served(self):
        with hermes_with_profile("home-owner", pinned="kanban-worker"):
            self.assertEqual(agent.hermes_profile(), "kanban-worker")
        with hermes_with_profile("home-owner", pinned="kanban-worker", worker=False):
            self.assertEqual(agent.hermes_profile(), "home-owner")   # a leftover, not a dispatcher's pin
        with hermes_with_profile("home-owner", process="launcher", pinned="kanban-worker"):
            self.assertEqual(agent.hermes_profile(), "home-owner")   # the served profile, not the launcher's pin

    def test_no_hermes_means_empty_profile(self):
        self.assertEqual(agent.caller_from_kwargs(self.KWARGS)["profile"], "")

    def test_unnamed_profile_is_empty(self):
        with hermes_with_profile(None):
            self.assertEqual(agent.caller_from_kwargs(self.KWARGS)["profile"], "")


class ProfileNarrowing(unittest.TestCase):
    def setUp(self):
        self.policy = {**preset_policy("staging"), "profiles": {"writer": {"groups": {"exec": False}}}}

    def check(self, profile):
        with hermes_with_profile(profile):
            check_policy(self.policy, "exec.run", {"argv": ["ls"]}, agent.caller_from_kwargs(self.KWARGS))

    KWARGS = {"session_id": "s1"}

    def test_narrowed_profile_is_denied(self):
        with self.assertRaises(PolicyDenied) as cm:
            self.check("writer")
        self.assertIn("groups.exec", str(cm.exception))

    def test_other_profile_is_allowed(self):
        self.check("reader")

    def test_unnamed_profile_gets_only_global_groups(self):
        self.check(None)

    def test_profile_cannot_widen(self):
        policy = {**preset_policy("restricted"), "profiles": {"writer": {"groups": {"exec": True}}}}
        with hermes_with_profile("writer"), self.assertRaises(PolicyDenied):
            check_policy(policy, "exec.run", {"argv": ["ls"]}, agent.caller_from_kwargs(self.KWARGS))


if __name__ == "__main__":
    unittest.main()
