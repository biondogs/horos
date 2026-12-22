"""CLI: `python3 -m e2e.run [--suite smoke,core,ui,agent] [--keep]`, run from the repo root (the dir holding e2e/).

Each suite is a module e2e/checks_<suite>.py exposing run(ctx). Every suite gets its own fresh container, so no suite
can see another's machines, settings or health state; each container is removed unless --keep.
"""
import argparse
import importlib
import os
import sys
from dataclasses import dataclass
from pathlib import Path

from e2e.lib import REPO, HermesContainer
from e2e.report import Report

OUT_ROOT = REPO / "e2e-out"


@dataclass(frozen=True)
class Ctx:
    container: HermesContainer
    report: Report

    def check(self, area, name, fn):
        return self.report.check(area, name, fn)


def discover():
    return sorted(p.stem[len("checks_"):] for p in (REPO / "e2e").glob("checks_*.py"))


def main(argv=None):
    available = discover()
    ap = argparse.ArgumentParser(prog="python3 -m e2e.run")
    ap.add_argument("--suite", default=",".join(available), help="comma list of: " + ", ".join(available))
    ap.add_argument("--keep", action="store_true", help="leave the container running afterwards")
    a = ap.parse_args(argv)
    suites = [s for s in a.suite.split(",") if s]
    unknown = [s for s in suites if s not in available]
    if unknown:
        ap.error("unknown suite(s) %s; available: %s" % (unknown, available))
    report = Report(OUT_ROOT)
    try:
        for suite in suites:
            container = HermesContainer("horos-e2e-%d-%s" % (os.getpid(), suite))
            try:
                container.start()
                importlib.import_module("e2e.checks_" + suite).run(Ctx(container, report))
            except Exception as exc:
                # one broken suite must not hide the others: record it as a FAIL check and carry on
                def crashed(_exc=exc):
                    raise AssertionError("suite crashed: %s: %s" % (type(_exc).__name__, _exc))
                report.check(suite, "suite", crashed)
            finally:
                if a.keep:
                    print("kept container %s on %s" % (container.name, container.base))
                else:
                    container.stop()
    finally:
        out = report.write()
    print((out / "report.md").read_text())
    print("report: %s" % out)
    return 0 if report.ok and report.checks else 1


if __name__ == "__main__":
    sys.exit(main())
