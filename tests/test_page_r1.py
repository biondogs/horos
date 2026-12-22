"""R1 page: inventory table, filter/search/empty state, detail (vault refs only), add/edit/lock/retire with
confirm, Check now, and the refresh that never contacts anything. The shipped desktop/plugin.js runs in a
fake DOM against an in-memory backend (tests/harness/r1_probe.js)."""

import json
import re
import subprocess
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
PLUGIN_DIR = REPO_ROOT / "horos"
PLUGIN_JS = PLUGIN_DIR / "desktop" / "plugin.js"
PROBE = REPO_ROOT / "tests" / "harness" / "r1_probe.js"


def run_probe():
    r = subprocess.run(["node", str(PROBE), str(PLUGIN_JS)], capture_output=True, text=True, timeout=90)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


class PageR1(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.o = run_probe()

    def test_load_reads_only(self):
        self.assertEqual(self.o["calls_on_load"][0], "GET /api/plugins/horos/entities")
        self.assertTrue(all(c.startswith(("GET ", "POST /api/webapp/socket-ticket?socket=plugin")) and "check" not in c
                            for c in self.o["calls_on_load"]))

    def test_table_headers_cover_the_inventory_and_health(self):
        self.assertEqual(self.o["headers"], ["Machine", "Board", "Type", "Access", "Lock", "Contact", "Watched",
                                             "Health", "Resources", "Last check", "Actions"])

    def test_health_badges_show_each_state_in_words(self):
        self.assertEqual(self.o["badges"], {"m-up": "up", "m-down": "down", "m-req": "unknown",
                                            "m-never": "not-monitored", "m-frozen": "unknown"})
        self.assertIn("Up", self.o["row_up"])
        self.assertIn("42 ms", self.o["row_up"])

    def test_check_now_button_absent_for_never(self):
        self.assertEqual(self.o["check_buttons"], 4)  # 5 machines, one is never

    def test_search_and_filters(self):
        self.assertEqual(self.o["search_down"], ["m-down"])
        self.assertEqual(self.o["search_none"], [])
        self.assertIn("No machines match", self.o["nomatch"])
        self.assertEqual(self.o["filter_beta"], ["m-req", "m-never"])
        self.assertEqual(self.o["filter_beta_dev"], ["m-req"])
        self.assertEqual(self.o["boards_opts"], ["", "alpha", "beta", "gamma"])

    def test_filtering_and_searching_send_nothing(self):
        # the only non-GET so far is the surface probe (names no plugin, mints nothing)
        self.assertEqual(self.o["calls_after_filters"], 1)

    def test_detail_shows_vault_refs_as_names_and_history(self):
        d = self.o["detail_text"]
        self.assertIn("ref-one, ref-two", d)
        self.assertIn("references only", d)
        self.assertIn("timeout", d)
        self.assertEqual(self.o["history_rows"], 20)  # the newest 5 of the 7 stored checks x 4 columns
        self.assertNotIn("oldest-check", d)

    def test_check_now_is_one_click_one_post(self):
        self.assertEqual(self.o["check_calls"][0], "POST /api/plugins/horos/health/m-req/check")
        self.assertEqual(sum("/check" in c for c in self.o["check_calls"]), 1)
        self.assertEqual(self.o["req_badge"], "up")

    def test_add_machine_sends_only_fields_and_default_contact_never(self):
        b = self.o["add_call"]
        self.assertEqual(sorted(b), ["access", "board", "contact", "machine", "type", "vault"])
        self.assertEqual((b["contact"], b["vault"]), ("never", ["ref-x", "ref-y"]))
        self.assertIn("m-new", self.o["after_add"])
        self.assertIn("already exists", self.o["dup_msg"])

    def test_frozen_disables_edit_and_retire_with_unlock_path(self):
        self.assertTrue(self.o["frozen_edit_disabled"])
        self.assertTrue(self.o["frozen_retire_disabled"])
        self.assertEqual(self.o["frozen_lock_label"], "Unlock")
        self.assertFalse(self.o["unlocked_retire_disabled"])

    def test_retire_needs_confirm_and_cancel_sends_nothing(self):
        self.assertTrue(self.o["confirm_shown"])
        self.assertEqual(self.o["retire_calls_before_confirm"], 0)
        self.assertEqual(self.o["retire_calls_after_cancel"], 0)
        self.assertTrue(self.o["confirm_gone"])
        self.assertEqual(self.o["retire_call"], [{"confirm": True}])
        self.assertNotIn("m-frozen", self.o["after_retire"])

    def test_empty_state_keeps_add(self):
        self.assertIn("No machines", self.o["empty"])
        self.assertTrue(self.o["add_visible_when_empty"])

    def test_only_expected_mutations_and_all_cookie_credentialed(self):
        self.assertTrue(self.o["all_credentialed"])
        self.assertEqual(self.o["non_get"], [
            "POST /api/webapp/socket-ticket?socket=plugin",
            "POST /health/m-req/check", "POST /machines", "POST /machines", "PATCH /machines/m-frozen",
            "POST /machines/m-frozen/retire"])

    def test_no_raw_html_injection_or_stored_values(self):
        src = "\n".join(l for l in PLUGIN_JS.read_text().splitlines() if not l.lstrip().startswith("//"))
        for bad in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "password", "secret"):
            self.assertNotIn(bad, src)
        self.assertEqual(re.findall(r"#[0-9a-fA-F]{3,8}\b|rgba?\(", src), [])
        for tok in ("--color-card", "--color-border", "--color-muted", "--color-primary", "--color-foreground"):
            self.assertIn(tok, src)


if __name__ == "__main__":
    unittest.main()
