"""R2-03 C5 tests CR23b: the online plan preflight is wired through the agent transport's read-only
``cred.ak_list`` (python3 unittest). A fake daemon (in-memory Remote) stands in for the agent; the CLI and the
page route share one callable. Nothing is written remotely, and locally only the plan file and its audit line.
Run: TMPDIR=$(mktemp -d /tmp/horos.XXXXXX) python3 -m unittest discover -s tests -t .
"""

import hashlib
import json
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from horos import cred_remote, credentials  # noqa: E402
from tests import test_cred_apply as applied  # noqa: E402  (a module: its cases are not re-collected here)
from tests import test_cred_plan as plans  # noqa: E402
from tests import test_cred_routes as routes  # noqa: E402
from tests.fake_vault import FakeVault  # noqa: E402

REF = "horos/login-key"
FP = "SHA256:" + "B" * 43
OTHER = "SHA256:" + "C" * 43
SEED = "horos:login-key:seed"


def remote_with(log, *fingerprints):
    return applied.FakeRemote("m1", [(fp, SEED, "b") for fp in fingerprints], log)


class Wiring:
    """The three outcomes, asserted once per surface; ``plan()`` returns the plan dict, ``remote`` the fake daemon."""

    def use(self, *fingerprints):
        self.log = []
        self.remote = remote_with(self.log, *fingerprints)
        self.remote_before = (self.remote.sha(), list(self.remote.lines))

    def test_the_key_present_exactly_once_is_a_clean_online_plan(self):
        self.use(FP, OTHER)
        p = self.plan(self.remote_for)
        self.assertEqual((p["online"], p["verified"], p["findings"], p["ak_lines"]), (True, True, [], 2))
        self.assertEqual(p["ak_sha256"], self.remote.sha())
        self.assertEqual(self.log, [("list", "m1")])
        self.assertNotIn("AAAA", json.dumps(p))

    def test_a_missing_key_is_a_finding(self):
        self.use(OTHER)
        self.assertEqual(self.plan(self.remote_for)["findings"], ["old_key_missing"])

    def test_a_duplicated_key_is_a_finding(self):
        self.use(FP, FP)
        self.assertEqual(self.plan(self.remote_for)["findings"], ["old_key_duplicate"])

    def test_no_agent_records_needs_agent_and_the_plan_still_issues(self):
        self.use(FP)
        p = self.plan(None)
        self.assertEqual((p["online"], p["findings"], p["bindable"]), (True, ["needs_agent"], True))
        self.assertEqual(self.log, [])

    def test_nothing_is_written_remotely_or_locally_beyond_the_plan_file(self):
        self.use(FP)
        self.plan(self.remote_for)
        self.assertEqual((self.remote.sha(), self.remote.lines), self.remote_before)
        self.assertEqual({entry[0] for entry in self.log}, {"list"})
        self.assertEqual(self.written(), self.inventory_before)


class CR23bCliPreflight(Wiring, plans.Base):
    def setUp(self):
        super().setUp()
        self.setup_cred(type="staging", contact="on-request", cred=self.cred(fingerprint=FP))
        self.remote_for = lambda m, user, plan_id: self.remote
        self.inventory_before = hashlib.sha256(self.path.read_bytes()).hexdigest()

    def written(self):
        return hashlib.sha256(self.path.read_bytes()).hexdigest()

    def plan(self, remote_for):
        remote_for = remote_for or self.no_agent
        state = {"cred_vault": FakeVault({REF: b"x"}), "cred_remote_for": remote_for}
        with mock.patch.dict(plans.horos_state(), state):
            rc, out = self.cli("cred", "plan", "m1", "login-key")
        self.assertEqual(rc, 0, out)
        files = list(self.plans.iterdir())
        self.assertEqual(len(files), 1, "the plan file is the only local artefact besides the audit line")
        self.assertEqual([x["event"] for x in self.audit_lines()], ["cred_plan"])
        return json.loads(files[0].read_text())

    def no_agent(self, machine, user, plan_id):
        raise cred_remote.NeedsAgent("agent state is none")

    def test_offline_flag_never_reaches_the_agent(self):
        self.use(FP)
        state = {"cred_vault": FakeVault({REF: b"x"}), "cred_remote_for": self.no_agent}
        with mock.patch.dict(plans.horos_state(), state):
            rc, out = self.cli("cred", "plan", "m1", "login-key", "--offline")
        self.assertEqual(rc, 0)
        self.assertIn("online=false verified=false", out)
        self.assertEqual(self.log, [])


class CR23bPagePreflight(Wiring, routes.CredEnv):
    URL = "/api/plugins/horos/machines/box-a/credentials/login-key/plan"

    def setUp(self):
        super().setUp()
        self.inv.set_agent("box-a", applied.agent_block("ab" * 32, "production"))
        self.inv.set_contact("box-a", "connected", operator=True)
        self.inv.cred_edit("box-a", "login-key", {"fingerprint": FP})
        self.remote_for = lambda m, user, plan_id: self.remote
        self.inventory_before = self.written()

    def written(self):
        return hashlib.sha256(Path(self.inv.path).read_bytes()).hexdigest()

    def plan(self, remote_for):
        if remote_for is None:
            self.inv.set_contact("box-a", "on-request", operator=True, force_forget=True)
        self.rt.cred_remote_for = remote_for
        r = self.client().post(self.URL)
        self.assertEqual(r.status_code, 200, r.text)
        self.scan(r)
        return r.json()


if __name__ == "__main__":
    unittest.main()
