"""Mutation controls (run from anywhere): break one guard at a time in a TMPDIR copy; the named test must fail.
  python3 mutate.py "<checkout>" """
import shutil, subprocess, sys, tempfile
from pathlib import Path

SRC = Path(sys.argv[1])
MUTANTS = [
    ("cookie rule ignores Authorization/token headers", "console.py",
     "    if any(name in h for name in _REFUSE_HEADERS):\n        raise no\n", "", "test_console.C2Auth"),
    ("query token not refused", "console.py",
     "    if any(q in query for q in _REFUSE_QUERY):\n        raise no\n", "", "test_console.C2Auth"),
    ("loopback mode allowed", "console.py", "    if not gated or session is None or not cookie_present:", "    if session is None or not cookie_present:", "test_console.C2Loopback"),
    ("nonce not single use", "console.py", "rec = self._nonces.pop(nonce, None)", "rec = self._nonces.get(nonce)", "test_console.C3Nonce"),
    ("nonce not session bound", "console.py", ' or rec["user"] != (provider, user_id)', "", "test_console.C3Nonce"),
    ("contact never gets buttons", "console.py", 'if entity.get("contact") == "never" or ', "if ", "test_console.C8Contact"),
    ("frozen gets buttons", "console.py", ' or entity.get("lock") == "frozen"', "", "test_console.C8Contact"),
    ("argv without --", "console.py", 'return ["ssh", "--", alias]', 'return ["ssh", alias]', "test_console.C1Argv"),
    ("alias regex loosened", "console.py", "[A-Za-z0-9][A-Za-z0-9._-]{0,62}", "[A-Za-z0-9-][A-Za-z0-9._@:/ -]{0,62}", "test_console.C4C5C6C7Validation"),
    ("http urls allowed", "console.py", 'parts.scheme != "https"', 'parts.scheme not in ("https", "http")', "test_console.C4C5C6C7Validation"),
    ("wildcard Host counts", "console.py", 'if not any(c in tok for c in "*?!"):', "if True:", "test_console.C4C5C6C7Validation"),
    ("audit start not fail-closed", "dashboard/plugin_api.py", "        return await refuse(1011, \"audit_unavailable\", audit=False)\n", "        pass\n", "test_console.C11Audit"),
    ("limits can be raised", "console.py", "1 <= v <= default", "1 <= v", "test_console.C10Limits"),
    ("legacy key accepted silently", "__init__.py", "LEGACY_ID in entries and PLUGIN_ID not in entries", "False", "test_console.C15Defaults"),
    ("seed import not idempotent by id", "store.py", 'added = [r["id"] for r in new if r["id"] not in have and r["machine"] not in have]', 'added = [r["id"] for r in new]', "test_console.C16Seed"),
    # -- R1 health: the contact-policy gate and the user-click rule -------------------------------------
    ("scheduler also contacts on-request", "health.py", '"scheduled": ("watched",)', '"scheduled": ("watched", "on-request")', "test_health.PolicyGate"),
    ("manual check contacts never", "health.py", '"manual": ("watched", "on-request")', '"manual": ("watched", "on-request", "never")', "test_health.PolicyGate"),
    ("trigger name unchecked", "health.py", 'if trigger not in TRIGGERS:\n        raise HorosError("trigger must be scheduled or manual")\n', "", "test_health.PolicyGate"),
    ("never shows stale result", "health.py", 'if rec["contact"] == "never":\n        return {"status": "not-monitored"', 'if False:\n        return {"status": "not-monitored"', "test_health.Results"),
    ("no transport reads as down", "health.py", 'status, error = "unknown", str(exc)[:ERR_MAX]', 'status, error = "down", str(exc)[:ERR_MAX]', "test_health.Results"),
    ("history not capped", "health.py", '"history": hist[-HISTORY_MAX:]}', '"history": hist}', "test_health.Results"),
    # (sweep's own `due` contact test is a second layer over check()'s TRIGGERS gate; mutating only one layer is an
    # equivalent mutant, so each layer is mutated together with the other below.)
    ("interval 0 does not stop scheduler", "health.py", "if interval <= 0 or ", "if ", "test_health.Scheduling"),
    ("sweep ignores interval", "health.py", "return last is None or now - last >= interval", "return True", "test_health.Scheduling"),
    ("report drops health", "report.py", '"health": _health_of(r, health)}', "}", "test_health.Report"),
    ("check-now skips the click rule", "dashboard/plugin_api.py", "        _user_click(request)\n        return fn()", "        return fn()", "test_health.Api"),
    ("retire needs no confirm", "dashboard/plugin_api.py", "class RetireBody(BaseModel):\n    model_config = ConfigDict(extra=\"forbid\")\n    confirm: Literal[True]", "class RetireBody(BaseModel):\n    model_config = ConfigDict(extra=\"forbid\")\n    confirm: bool = True", "test_health.Api"),
    ("retire keeps health", "dashboard/plugin_api.py", "        RT.health_store().forget(name)\n", "", "test_health.Api"),
    ("both layers let the sweep reach on-request", "health.py", 'rec["contact"] != "watched" or not rec.get("valid", True)', 'rec["contact"] == "never" or not rec.get("valid", True)', "test_health.Scheduling", ('"scheduled": ("watched",)', '"scheduled": ("watched", "on-request")')),
    ("both layers let the sweep reach never", "health.py", 'rec["contact"] != "watched" or not rec.get("valid", True)', 'not rec.get("valid", True)', "test_health.Scheduling", ('"scheduled": ("watched",)', '"scheduled": ("watched", "on-request", "never")')),
    # -- R1 real health transport + deadline + stock tokens ---------------------------------------------
    ("ssh check not BatchMode", "health.py", '"-o", "BatchMode=yes", ', '', "test_health.Ssh"),
    ("ssh check skips the ssh-config alias test", "health.py", "if alias not in ssh_config_aliases(cfg.parent.parent, inc):", "if False:", "test_health.Ssh"),
    ("ssh run drops -F when no explicit home (the gateway split)", "health.py", "cfg = self.config_file()\n", "cfg = self.config_file()\n        cfg_run = (Path(self.home) / \".ssh\" / \"config\") if self.home else None\n", "test_health.Ssh", ("self.argv(alias, self.connect_timeout, cfg)", "self.argv(alias, self.connect_timeout, cfg_run)")),
    ("config_file ignores $HOME (passwd home only)", "health.py", 'self.home or os.environ.get("HOME") or _passwd_home()', 'self.home or _passwd_home()', "test_health.Ssh"),
    ("Check-now route (real runner, split home) loses -F", "health.py", "cfg = self.config_file()\n", "cfg = self.config_file()\n        cfg_run = (Path(self.home) / \".ssh\" / \"config\") if self.home else None\n", "test_health.ApiRealRunner", ("self.argv(alias, self.connect_timeout, cfg)", "self.argv(alias, self.connect_timeout, cfg_run)")),
    ("relative Include checked against $HOME's .ssh, not where ssh resolves it", "health.py", "ssh_config_aliases(cfg.parent.parent, inc)", "ssh_config_aliases(cfg.parent.parent)", "test_health.Ssh"),
    ("ssh check without -- before the alias", "health.py", '"--", alias, "true"]', 'alias, "true"]', "test_health.Ssh"),
    ("nonzero ssh exit reads as up", "health.py", "if p.returncode != 0:", "if False:", "test_health.Ssh"),
    ("runner has no deadline", "health.py", "    if t.is_alive():\n        raise TimeoutError", "    if False:\n        raise TimeoutError", "test_health.Deadline"),
    ("page token without a stock fallback", "desktop/plugin.js", "var(--color-border, var(--dt-border))", "var(--color-border)", "test_desktop.StockBundleTokens"),
]
bad = 0
ONLY = sys.argv[2] if len(sys.argv) > 2 else ""
for name, rel, a, b, mod, *extra in MUTANTS:
    if ONLY and ONLY not in mod:
        continue
    d = Path(tempfile.mkdtemp(prefix="mut-", dir=None))
    dst = d / "horos"
    shutil.copytree(SRC / "horos", dst, ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copytree(SRC / "tests", d / "tests", ignore=shutil.ignore_patterns("__pycache__"))
    f = dst / rel
    s = f.read_text()
    if a not in s:
        print(f"SKIP  {name}: pattern not found"); bad += 1; continue
    s = s.replace(a, b, 1)
    for a2, b2 in extra:  # a second edit in the same file (layered guards)
        if a2 not in s:
            print(f"SKIP  {name}: second pattern not found"); bad += 1; break
        s = s.replace(a2, b2, 1)
    f.write_text(s)
    try:
        r = subprocess.run([sys.executable, "-m", "unittest", "tests." + mod], cwd=d, capture_output=True, text=True, timeout=60)
        killed = r.returncode != 0
    except subprocess.TimeoutExpired:
        killed = True  # a hang under the mutant is a detection too
    print(("KILLED " if killed else "SURVIVED ") + name + f"  [{mod}]")
    bad += 0 if killed else 1
print("survivors/skips:", bad)
