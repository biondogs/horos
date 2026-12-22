"""Metrics export (R2 item 5): render() on fixture records, and the /metrics route end to end.

Synthetic hosts only; sockets and subprocesses are blocked by the neighbours' Base; the route test
asserts the export makes no check/contact call with the same runner spy the health tests use.
"""

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from horos import metrics  # noqa: E402
from horos.store import Inventory  # noqa: E402
import test_console  # noqa: E402


class Render(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        inv = Inventory(Path(tmp.name) / "inventory.yaml")
        inv.add("m-up", "b1", "ssh", contact="watched")
        inv.add("m-down", "b1", "ssh", contact="watched")
        inv.add("m-unk", "b1", "ssh", contact="watched")  # watched but nothing stored: unknown
        inv.add("m-never", "b1", "ssh")  # contact never: not-monitored
        inv.add('we"ird\\box\nx', "b1", "ssh", contact="on-request", id="weird")
        self.records = inv.list()
        self.health = {"m-up": {"status": "up", "at": 1000.25, "latency_ms": 250, "error": None},
                       "m-down": {"status": "down", "at": 1001.0, "latency_ms": None, "error": "refused"},
                       "m-never": {"status": "up", "at": 999.0, "latency_ms": 5, "error": None}}  # stale: ignored

    def test_up_down_samples_and_no_sample_for_unknown_or_not_monitored(self):
        out = metrics.render(self.records, self.health)
        self.assertIn('horos_machine_up{machine="m-up",id="m-up",level="production"} 1', out)
        self.assertIn('horos_machine_up{machine="m-down",id="m-down",level="production"} 0', out)
        self.assertNotIn('machine="m-unk"', out.split("horos_machine_contact_info")[0])
        self.assertNotIn('machine="m-never"', out.split("horos_machine_contact_info")[0])

    def test_latency_and_timestamp_samples_only_when_stored(self):
        out = metrics.render(self.records, self.health)
        self.assertIn('horos_machine_latency_seconds{machine="m-up",id="m-up",level="production"} 0.25', out)
        self.assertIn("horos_machine_last_check_timestamp_seconds{machine=\"m-up\",id=\"m-up\",level=\"production\"} 1000.25", out)
        self.assertNotIn('latency_seconds{machine="m-down"', out)  # down with no latency recorded

    def test_contact_info_and_inventory_count(self):
        out = metrics.render(self.records, self.health)
        self.assertIn('horos_machine_contact_info{machine="m-never",contact="never"} 1', out)
        self.assertIn('horos_machine_contact_info{machine="m-up",contact="watched"} 1', out)
        self.assertIn("horos_inventory_machines 5", out)

    def test_help_and_type_lines_for_every_metric(self):
        out = metrics.render(self.records, self.health)
        for name in ("horos_machine_up", "horos_machine_latency_seconds",
                     "horos_machine_last_check_timestamp_seconds", "horos_machine_contact_info",
                     "horos_inventory_machines"):
            self.assertIn(f"# HELP {name} ", out)
            self.assertIn(f"# TYPE {name} gauge", out)

    def test_label_values_are_escaped(self):
        out = metrics.render(self.records, self.health)
        self.assertIn('machine="we\\"ird\\\\box\\nx"', out)  # quote, backslash and newline per the spec


class Route(test_console.Env):
    """The route through the gated fixture app: 200, exposition media type, and no contact."""

    def setUp(self):
        super().setUp()
        self.calls = []

        def runner(machine, access):
            self.calls.append(machine)
            return {}

        self.rt.runner = runner
        self.rt.interval = 0  # no background thread; the export must not need one

    def test_metrics_route_returns_exposition_text_without_contacting_anything(self):
        self.rt.health_store().record("box-a", "up", 1000.0, 250, None, "manual")
        r = self.client().get("/api/plugins/horos/metrics")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.headers["content-type"], "text/plain; version=0.0.4; charset=utf-8")
        self.assertIn('horos_machine_up{machine="box-a",id="box-a",level="production"} 1', r.text)
        self.assertIn("horos_inventory_machines 5", r.text)
        self.assertEqual(self.calls, [])  # the export reads stored health only


if __name__ == "__main__":
    unittest.main()
