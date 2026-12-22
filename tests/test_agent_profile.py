"""R2-01 M4 (13.1): the caller profile reaches policy.profiles narrowing through agent.caller_from_kwargs."""

import os
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from horos import agent  # noqa: E402
from horos.agent_policy import PolicyDenied, check_policy, preset_policy  # noqa: E402


def hermes_with_profile(name, override=None, pinned=None):
    """A stand-in public hermes_constants: the active home is owned by profile ``name`` (None: no profile)."""
    hc = types.ModuleType("hermes_constants")
    hc.get_hermes_home = lambda: Path("/h/profiles") / (name or "x")
    hc.get_hermes_home_override = lambda: override
    hc.profile_name_for_home = lambda path: name
    env = {"HERMES_PROFILE_NAME": pinned or "", "HERMES_PROFILE": ""}
    patches = [mock.patch.dict(sys.modules, {"hermes_constants": hc}), mock.patch.dict(os.environ, env)]

    class Both:
        def __enter__(self):
            [p.__enter__() for p in patches]

        def __exit__(self, *exc):
            [p.__exit__(*exc) for p in reversed(patches)]
    return Both()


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

    def test_a_launcher_pin_names_the_profile_unless_a_home_override_is_bound(self):
        with hermes_with_profile("home-owner", pinned="kanban-worker"):
            self.assertEqual(agent.hermes_profile(), "kanban-worker")
        with hermes_with_profile("home-owner", override="/h/profiles/home-owner", pinned="kanban-worker"):
            self.assertEqual(agent.hermes_profile(), "home-owner")   # the override's profile, not the launcher's pin

    def test_no_hermes_means_empty_profile(self):
        with mock.patch.dict(sys.modules, {"hermes_constants": None}):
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
