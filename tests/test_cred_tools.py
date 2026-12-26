"""R2-03 C8 tests: the agent-facing credential surface (CR75-CR80, stdlib unittest).

Spec 13: hw_cred_list/hw_cred_due return names, dates, statuses and fingerprints only; hw_cred_plan is an
offline plan with bindable false, audited as cred_plan with actor.kind agent; the MCP guard classes the trio as
reads and refuses every other hw_cred_*; no apply/issue/mark/reveal/edit/rotate tool exists; SKILL.md names only
commands that exist. Every tool output is canary-scanned.
Run: TMPDIR=$(mktemp -d /tmp/horos.XXXXXX) python3 -m unittest discover -s tests -t .
"""

import datetime
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import horos  # noqa: E402
from horos import mcp_server  # noqa: E402
from horos.store import Inventory  # noqa: E402
from tests.fake_vault import canary  # noqa: E402

# The C4 exit scan, reused: no secret-shaped string may appear in any tool output.
SECRET_SHAPES = (re.compile(r"-----BEGIN"), re.compile(r"ssh-[a-z0-9-]+ [A-Za-z0-9+/=]{16,}"),
                 re.compile(r"AKIA[0-9A-Z]{8}"), re.compile(r"://[^/\s\"]*:[^/\s\"]*@"))
FORBIDDEN_NAME_PARTS = ("apply", "issue", "mark", "reveal", "edit", "rotate")  # spec 13: none exists as a tool
SKILL = Path(__file__).resolve().parents[1] / "horos" / "skills" / "horos" / "SKILL.md"
AK_NAME = "authorized_keys"


class CredToolsTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.data = Path(tmp.name) / "data"
        self.inv = Inventory(Path(tmp.name) / "inventory.yaml")
        self.inv.add("box-a", "rpi", "ssh")
        self.c = canary()
        self.inv.cred_add("box-a", {"id": "login-key", "kind": "ssh-key", "vault_ref": "horos/login-key",
                                    "login_user": "u", "purpose": self.c, "created": "2026-01-01",
                                    "fingerprint": "SHA256:old", "rotation": {"interval_days": 180}})
        self._saved = (horos.tools.data_dir, horos._state["cfg"]["inventory_path"])
        horos.tools.data_dir = lambda: self.data
        horos._state["cfg"]["inventory_path"] = str(self.inv.path)
        self.addCleanup(self._restore)

    def _restore(self):
        horos.tools.data_dir, horos._state["cfg"]["inventory_path"] = self._saved

    def scan(self, text):
        for shape in SECRET_SHAPES:
            self.assertIsNone(shape.search(text), shape.pattern)
        self.assertNotIn(self.c, text)

    # CR75: the reads carry names, dates, statuses and fingerprints only.
    def test_list_and_due_carry_only_names_dates_statuses_fingerprints(self):
        out = json.loads(horos.HANDLERS["hw_cred_list"]({}))
        self.assertEqual(len(out["credentials"]), 1)
        for row in out["credentials"]:
            self.assertEqual(set(row), {"machine", "id", "kind", "status", "expires", "last_rotated", "fingerprint"})
        due = json.loads(horos.HANDLERS["hw_cred_due"]({}))
        for row in due["credentials"]:
            self.assertEqual(set(row), {"machine", "id", "kind", "status", "expires", "last_rotated",
                                        "fingerprint", "days_remaining"})

    # CR76: the plan is offline, never bindable, and audited as cred_plan with actor.kind agent.
    def test_plan_is_offline_unbindable_and_audited_as_agent(self):
        out = json.loads(horos.HANDLERS["hw_cred_plan"]({"machine": "box-a", "id": "login-key"}))
        self.assertFalse(out["online"])
        self.assertFalse(out["verified"])
        self.assertFalse(out["bindable"])
        self.assertEqual(out["actor"]["kind"], "agent")
        lines = [json.loads(ln) for ln in (self.data / "console-audit.jsonl").read_text().splitlines()]
        plan = next(ln for ln in lines if ln["event"] == "cred_plan")
        self.assertEqual(plan["actor"]["kind"], "agent")
        self.assertFalse(plan["bindable"])

    # CR77: enumerating registered tools and MCP tools shows no apply/issue/mark/reveal/edit/rotate name.
    def test_no_write_path_among_registered_or_mcp_tool_names(self):
        names = set(horos.SCHEMAS) | set(horos.HANDLERS)
        names |= {t["name"] for t in mcp_server._tools()}
        self.assertTrue({"hw_cred_list", "hw_cred_due", "hw_cred_plan"} <= names)
        for name in names:
            for bad in FORBIDDEN_NAME_PARTS:
                self.assertNotIn(bad, name, name)

    # CR78: the guard classes the trio as reads and still refuses unknown hw_cred_* names.
    def test_guard_classes_trio_as_reads_and_refuses_other_cred_names(self):
        for name in ("hw_cred_list", "hw_cred_due", "hw_cred_plan"):
            self.assertIn(name, mcp_server.READ_TOOLS)
            self.assertIsNone(mcp_server.guard(name, {}, self.inv))
        for name in ("hw_cred_apply", "hw_cred_rotate", "hw_cred_bogus"):
            refusal = mcp_server.guard(name, {}, self.inv)
            self.assertIsNotNone(refusal)
            self.assertIn("refused", refusal)

    # CR79: the SKILL.md credentials section names only tools that exist (grep test, not prose pinning).
    def test_skill_credentials_section_names_only_real_tools(self):
        text = SKILL.read_text()
        self.assertIn("## Credentials", text)
        section = text.split("## Credentials", 1)[1].split("\n## ", 1)[0]
        tokens = set(re.findall(r"hw_[a-z_]+", section))
        self.assertTrue({"hw_cred_list", "hw_cred_due", "hw_cred_plan"} <= tokens)
        for token in tokens:
            self.assertIn(token, horos.SCHEMAS, token)
        self.assertNotIn(AK_NAME, text)  # the install scanner rates that file name critical in skill text

    # CR80: tool output canary scan across the whole surface.
    def test_tool_outputs_carry_no_secret(self):
        for args in ({}, {"machine": "box-a"}, {"within": 400}):
            text = horos.HANDLERS["hw_cred_due"](args)
            self.scan(text)
        self.scan(horos.HANDLERS["hw_cred_list"]({}))
        self.scan(horos.HANDLERS["hw_cred_list"]({"status": "unscheduled"}))
        self.scan(horos.HANDLERS["hw_cred_plan"]({"machine": "box-a", "id": "login-key"}))


if __name__ == "__main__":
    unittest.main()
