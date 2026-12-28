"""R2-03 C4 tests: the Credentials panel and overview on both shipped pages (CR33-CR35, CR38).

The shipped desktop/plugin.js and dashboard/dist/index.js run unmodified in the fake-DOM probes
(tests/harness/desktop_probe.js, page_probe.js), in the R1 manner. The screenshots at 1280/390 px in
both themes are the C4 exit artefact and live in the proof note, not here.
Run: TMPDIR=$(mktemp -d /tmp/horos.XXXXXX) python3 -m unittest discover -s tests -t .
"""

import json
import subprocess
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
PLUGIN_DIR = REPO_ROOT / "horos"
PLUGIN_JS = PLUGIN_DIR / "desktop" / "plugin.js"
OLD_JS = PLUGIN_DIR / "dashboard" / "dist" / "index.js"
DESKTOP_PROBE = REPO_ROOT / "tests" / "harness" / "desktop_probe.js"
PAGE_PROBE = REPO_ROOT / "tests" / "harness" / "page_probe.js"
REF_NOTE = "references only; values are never stored or shown here"


def probe(js, probe_js, mode, step):
    r = subprocess.run(["node", str(probe_js), str(js), mode, step], capture_output=True, text=True, timeout=90)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


class DesktopCreds(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.o = probe(PLUGIN_JS, DESKTOP_PROBE, "creds", "creds")["creds"]

    def test_cr33_panel_renders_rows_chips_vault_and_interrupted_banners(self):
        self.assertTrue(self.o["panel"])
        self.assertEqual(self.o["vault"], "vault: ready")
        self.assertIn("login-key", self.o["panel_text"])
        self.assertTrue(self.o["interrupted"])  # the rotating credential shows the interrupted banner

    def test_cr33_plan_view_and_rotate_confirm_with_typed_id(self):
        self.assertIn("step one", self.o["plan"])
        self.assertIn("gates: allowed (confirm: typed_id)", self.o["plan"])
        self.assertTrue(self.o["rotate_id_field"])
        apply_bodies = [json.loads(b) for b in self.o["bodies"] if b and "plan_id" in b]
        self.assertEqual(len(apply_bodies), 1)
        self.assertEqual(apply_bodies[0]["confirm_id"], "box-a")
        self.assertRegex(self.o["msg"], r"(?i)not.?implemented")  # the apply route is C5

    def test_cr32_frozen_machine_disables_rotate(self):
        self.assertTrue(self.o["frozen_rotate_disabled"])

    def test_cr34_overview_chips_filters_and_worst_first(self):
        self.assertIn("1 overdue", self.o["overview"])
        self.assertIn("pw", self.o["filter_expiring"])
        self.assertNotIn("login-key", self.o["filter_expiring"])  # the expiring filter hides the overdue row
        # the summary chips are separate elements, each carrying its own text, on a flex+gap chip row
        chips = self.o["chips"]
        self.assertEqual([c["text"] for c in chips], ["1 overdue", "1 expiring"])
        self.assertTrue(all("flex" in c["row"] and "gap" in c["row"] for c in chips), chips)


class DistCreds(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.o = probe(OLD_JS, PAGE_PROBE, "ok", "creds")

    def test_cr33_panel_renders_rows_chips_vault_and_interrupted_banners(self):
        self.assertIn("vault: ready", self.o["panel_text"])
        self.assertIn("login-key", self.o["panel_text"])
        self.assertIn("overdue", self.o["panel_text"])
        self.assertTrue(self.o["interrupted"])

    def test_cr33_plan_view_and_rotate_confirm_with_typed_id(self):
        self.assertIn("step one", self.o["plan_text"])
        self.assertTrue(self.o["rotate_id_field"])
        self.assertRegex(self.o["msg"], r"(?i)not.?implemented")

    def test_cr32_frozen_machine_disables_rotate(self):
        self.assertTrue(self.o["frozen_rotate_disabled"])

    def test_cr34_overview_chips_filters_and_worst_first(self):
        self.assertIn("1 overdue", self.o["overview_text"])
        self.assertIn("1 expiring", self.o["overview_text"])
        self.assertLess(self.o["overview_text"].index("login-key"), self.o["overview_text"].index("pw"))
        self.assertIn("pw", self.o["filter_expiring"])
        self.assertNotIn("login-key", self.o["filter_expiring"])
        # the summary chips are separate elements, each carrying its own text, on a flex+gap chip row
        chips = self.o["chips"]
        self.assertEqual([c["text"] for c in chips], ["1 overdue", "1 expiring"])
        self.assertTrue(all("flex" in c["row"] and "gap" in c["row"] for c in chips), chips)


class Cr35RefNoteAndNoSecretInput(unittest.TestCase):
    def test_the_ref_note_stays_and_no_input_accepts_a_secret(self):
        for path in (PLUGIN_JS, OLD_JS):
            src = path.read_text()
            self.assertIn(REF_NOTE, src)
            self.assertNotIn('type: "password"', src)
            self.assertNotIn("type: 'password'", src)
            self.assertNotIn('type="password"', src)


class Cr38Parity(unittest.TestCase):
    """Both shipped pages share the panel behaviour: same banner, note, plan view, typed-id confirm,
    501 message and frozen disable."""

    @classmethod
    def setUpClass(cls):
        cls.d = probe(PLUGIN_JS, DESKTOP_PROBE, "creds", "creds")["creds"]
        cls.w = probe(OLD_JS, PAGE_PROBE, "ok", "creds")

    def test_shared_panel_behaviour(self):
        self.assertEqual(self.d["vault"], self.w["vault"])
        self.assertEqual(self.d["frozen_rotate_disabled"], self.w["frozen_rotate_disabled"])
        self.assertEqual(self.d["rotate_id_field"], self.w["rotate_id_field"])
        self.assertEqual(self.d["interrupted"], self.w["interrupted"])
        self.assertRegex(self.d["msg"], r"(?i)not.?implemented")
        self.assertRegex(self.w["msg"], r"(?i)not.?implemented")
        for frag in ("step one", "gates: allowed"):
            self.assertIn(frag, self.d["plan"])
            self.assertIn(frag, self.w["plan_text"])
        for src in (PLUGIN_JS.read_text(), OLD_JS.read_text()):
            self.assertIn(REF_NOTE, src)


class RotationRefusals(unittest.TestCase):
    """2.5.0: what both shipped pages say when a confirmed rotation did not rotate. The probes' apply route answers as the
    real one does: a rolled-back rotation with the route's note on the vault item, or destination_changed."""

    def pages(self, desktop_mode, dist_mode):
        return probe(PLUGIN_JS, DESKTOP_PROBE, desktop_mode, "creds")["creds"], probe(OLD_JS, PAGE_PROBE, dist_mode, "creds")

    def test_a_rolled_back_rotation_shows_what_the_route_says_the_vault_item_holds(self):
        for page in self.pages("creds-rolled-back", "rolled-back"):
            self.assertIn(page["vault_note"], page["msg"])

    def test_a_destination_that_changed_midway_is_told_as_a_rotation_that_ran(self):
        refused = probe(PLUGIN_JS, DESKTOP_PROBE, "creds-changed", "creds")["creds"]["msg"]
        midway = probe(PLUGIN_JS, DESKTOP_PROBE, "creds-midway", "creds")["creds"]
        for part in ("rolled back", midway["state"], midway["vault_note"]):
            self.assertIn(part, midway["msg"])
        self.assertNotIn(refused, midway["msg"])

    def test_a_changed_destination_is_one_sentence_on_both_pages_and_not_the_routes_token(self):
        desktop, dist = self.pages("creds-changed", "changed")
        self.assertEqual(desktop["msg"], dist["msg"])
        self.assertNotEqual(desktop["msg"], "destination changed")   # a sentence of its own, not the token spaced out


if __name__ == "__main__":
    unittest.main()
