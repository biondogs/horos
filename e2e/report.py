"""Check registry for the e2e harness: collects results and writes e2e-out/<ts>/report.{json,md}."""
import json
import time
from dataclasses import asdict, dataclass
from pathlib import Path

PASS, FAIL, SKIP = "pass", "fail", "skip"


class Skip(Exception):
    """Raised by a check body to record a skip; the message is the evidence."""


@dataclass(frozen=True)
class Check:
    area: str
    name: str
    status: str
    evidence: str
    duration_s: float


class Report:
    def __init__(self, out_root):
        self.started = time.strftime("%Y%m%dT%H%M%S")
        self.dir = Path(out_root) / self.started
        self.checks = []

    def check(self, area, name, fn):
        """Run ``fn()``; its return value is the evidence. AssertionError fails, Skip skips; any other
        exception also fails (a crashing check is a failed check, with the exception as evidence)."""
        t0 = time.monotonic()
        try:
            status, evidence = PASS, str(fn() or "")
        except Skip as exc:
            status, evidence = SKIP, str(exc)
        except AssertionError as exc:
            status, evidence = FAIL, str(exc)
        except Exception as exc:  # a harness/runtime error is a failure with its type recorded
            status, evidence = FAIL, "%s: %s" % (type(exc).__name__, exc)
        self.checks.append(Check(area, name, status, evidence, round(time.monotonic() - t0, 2)))
        return status

    def fail(self, area, name, reason):
        """Record a FAIL row directly: for a cleanup step that failed without raising (cleanup never raises)."""
        self.checks.append(Check(area, name, FAIL, reason, 0.0))

    @property
    def ok(self):
        return all(c.status != FAIL for c in self.checks)

    def write(self):
        self.dir.mkdir(parents=True, exist_ok=True)
        counts = {s: sum(c.status == s for c in self.checks) for s in (PASS, FAIL, SKIP)}
        (self.dir / "report.json").write_text(
            json.dumps({"started": self.started, "counts": counts, "checks": [asdict(c) for c in self.checks]}, indent=2) + "\n")
        lines = ["# Horos e2e report", "", "Started %s: %d pass, %d fail, %d skip" % (
            self.started, counts[PASS], counts[FAIL], counts[SKIP]), "",
            "| Area | Check | Status | Time (s) | Evidence |", "|---|---|---|---|---|"]
        for c in self.checks:
            ev = c.evidence.replace("|", "\\|").replace("\n", " ")[:300]
            lines.append("| %s | %s | %s | %s | %s |" % (c.area, c.name, c.status.upper(), c.duration_s, ev))
        (self.dir / "report.md").write_text("\n".join(lines) + "\n")
        return self.dir
