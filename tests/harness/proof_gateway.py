"""Scrubbed launcher for every test/proof gateway the harness starts (PC-013 must-fix t_e16a650e).

Why: an earlier proof gateway inherited HERMES_KANBAN_DB; its embedded dispatcher tried writes on
REAL board cards (only the delegated-child guard stopped it). Rule here: the gateway env is BUILT
from an allow-list (never "inherit then pop"), so a new leaky variable is dropped by default.

Gateway argv is `hermes gateway run --no-supervise`: without --no-supervise, inside an s6 container stock
redirects the call to `s6-svc -u gateway-default` (the REAL default slot) and execs `sleep infinity`.

Public: ENV_ALLOW, ENV_PINNED, scrubbed_env(home), prepare_home(home, port), start(home, port),
        assert_isolated(env, home, real_roots).
CLI:    python3 proof_gateway.py <home> --print-env   (print the child env)
"""
import json
import os
import re
import subprocess
from subprocess import Popen  # start() uses this name so tests can patch it without breaking subprocess.run
import sys

# Copied from the parent env when present. Nothing else is.
ENV_ALLOW = ("PATH", "LANG", "LC_ALL", "LC_CTYPE", "TZ", "TERM")
# Set by the harness; every value derives from the throwaway home.
# HERMES_KANBAN_DISPATCH_IN_GATEWAY=0 is stock's escape hatch, checked before config (gateway/kanban_watchers.py).
ENV_PINNED = ("HOME", "HERMES_HOME", "HERMES_KANBAN_HOME", "HERMES_KANBAN_DISPATCH_IN_GATEWAY", "TMPDIR")
GATEWAY_ARGV = ["hermes", "gateway", "run", "--no-supervise"]
HERMES_ROOT = os.environ.get("HOROS_PROOF_HERMES_ROOT", "/opt/hermes")

CONFIG_FLOOR = """kanban:
  dispatch_in_gateway: false
"""


def scrubbed_env(home):
    """Child env: allow-listed parent vars + pins into ``home``. No HERMES_KANBAN_DB, no other HERMES_*."""
    home = os.path.abspath(home)
    env = {k: os.environ[k] for k in ENV_ALLOW if k in os.environ}
    env.setdefault("PATH", "/usr/bin:/bin")
    tmp = os.path.join(home, "tmp")
    env.update({"HOME": home, "HERMES_HOME": home, "HERMES_KANBAN_HOME": home,
                "HERMES_KANBAN_DISPATCH_IN_GATEWAY": "0", "TMPDIR": tmp})
    return env


def prepare_home(home, port=None):
    """Create the own temp home; write kanban.dispatch_in_gateway=false (+loopback webapp when port)."""
    os.makedirs(os.path.join(home, "tmp"), exist_ok=True)
    cfg = os.path.join(home, "config.yaml")
    if not os.path.exists(cfg):
        body = CONFIG_FLOOR
        if port:
            body += ("webapp:\n  enabled: true\n  host: 127.0.0.1\n  port: %d\n"
                     '  public_url: "http://127.0.0.1:%d/"\n' % (port, port))
        with open(cfg, "w") as f:
            f.write(body)
    return cfg


def assert_isolated(env, home, real_roots=()):
    """Raise if ``env`` could reach a real board/home. Used by start() and the tests."""
    bad = [k for k in env if k.startswith("HERMES_") and k not in ENV_PINNED]
    if bad:
        raise RuntimeError("proof gateway env has unexpected HERMES_ vars: %s" % sorted(bad))
    home = os.path.realpath(home)
    for k in ("HOME", "HERMES_HOME", "HERMES_KANBAN_HOME"):
        if os.path.realpath(env.get(k, "")) != home:
            raise RuntimeError("%s is not the proof home" % k)
    for r in real_roots:
        r = os.path.realpath(r)
        if r and any(os.path.realpath(v) == r or os.path.realpath(v).startswith(r + os.sep)
                     for k, v in env.items() if k in ENV_PINNED and k != "TMPDIR"):
            raise RuntimeError("proof env points into real root %s" % r)
    cfg = os.path.join(home, "config.yaml")
    if os.path.isdir(HERMES_ROOT):
        dispatch = stock_dispatch_setting(env, home)
    else:
        try:
            with open(cfg) as f:
                config = f.read()
        except OSError as exc:
            raise RuntimeError("cannot read proof config %s: %s" % (cfg, exc))
        settings = re.findall(r"(?m)^  dispatch_in_gateway: (true|false)\s*(?:#.*)?$", config)
        dispatch = settings[0] == "true" if len(settings) == 1 else None
    if dispatch is not False:
        raise RuntimeError("kanban dispatch is not off (stock load_config) in %s" % cfg)


_PROBE = ("import json,sys;sys.path.insert(0,%r);from hermes_cli.config import load_config;"
          "k=load_config().get('kanban',{});print(json.dumps(k.get('dispatch_in_gateway','<unset>')))")


def stock_dispatch_setting(env, home):
    """What STOCK load_config() reads for kanban.dispatch_in_gateway, run in the scrubbed ``env``."""
    py = os.path.join(HERMES_ROOT, ".venv", "bin", "python")
    py = py if os.path.exists(py) else sys.executable
    r = subprocess.run([py, "-I", "-c", _PROBE % HERMES_ROOT], env=env, cwd=HERMES_ROOT,
                       capture_output=True, text=True, timeout=120)
    if r.returncode != 0 or not r.stdout.strip():
        raise RuntimeError("cannot read stock config: %s" % r.stderr.strip()[-300:])
    return json.loads(r.stdout.strip().splitlines()[-1])


def start(home, port=None, log=None, real_roots=()):
    """Start ``hermes gateway run`` with the scrubbed env. Returns the Popen."""
    prepare_home(home, port)
    env = scrubbed_env(home)
    assert_isolated(env, home, real_roots)
    out = open(log or os.path.join(home, "gateway.out"), "ab")
    return Popen(list(GATEWAY_ARGV), env=env, stdout=out, stderr=subprocess.STDOUT,
                            cwd=HERMES_ROOT)


def _main(argv):
    home = argv[1]
    if "--print-env" in argv:
        import json
        print(json.dumps(scrubbed_env(home), sort_keys=True))
        return 0
    raise SystemExit("use start(home, port); only --print-env is supported here")


if __name__ == "__main__":
    sys.exit(_main(sys.argv))
