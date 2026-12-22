"""Real-runner proof driver (R1 final fix, finding 2). Drives the page's own routes on a REAL Hermes gateway.

Run it where it can reach the gateway's webapp. It sends the page's requests (list, Check now) with a signed-in
session cookie and asserts the answers come from the shipped SshRunner against real targets:

  HOROS_PROOF_COOKIE='hermes_session_at_<suffix>=<value>' python3 proof_real.py --base http://HOST:PORT \
      --hermes-home <gateway HERMES_HOME> --expect twin-up=up twin-down=down twin-unmon=not-monitored

The session cookie never rides in argv (visible in ps): it comes from $HOROS_PROOF_COOKIE, or from stdin with
--cookie-stdin. Either takes `name=value` or a whole `Cookie:` header value; the session cookie is the pair whose name
starts with hermes_session_ (the webapp suffixes it: hermes_session_*_<suffix>).

Preconditions it checks (it refuses to pass otherwise, so a stand-in cannot be passed off as the real runner):
  * <hermes-home>/config.yaml sets no plugins.entries.horos.settings.probe_runner (empty = the shipped SshRunner);
  * no *synth* file anywhere under <hermes-home>/plugins/horos.
Output: one JSON line per machine and a final PASS/FAIL line; exit 1 on any mismatch. Nothing is written.
"""
import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path


def call(base, cookie, method, path):
    req = urllib.request.Request(base.rstrip("/") + "/api/plugins/horos" + path, method=method,
                                 data=b"" if method == "POST" else None, headers={"Cookie": cookie})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


COOKIE_ENV = "HOROS_PROOF_COOKIE"
COOKIE_PREFIX = "hermes_session_"


def session_cookie(raw):
    """The `name=value` pair whose name starts with hermes_session_, from a cookie or a whole Cookie header; else None."""
    for part in (raw or "").split(";"):
        name, eq, val = part.strip().partition("=")
        if eq and val and name.startswith(COOKIE_PREFIX):
            return f"{name}={val}"
    return None


def preconditions(home):
    home, bad = Path(home), []
    cfg = home / "config.yaml"
    try:
        text = cfg.read_text()
    except OSError as exc:
        return [f"cannot read {cfg}: {exc}"]
    for line in text.splitlines():  # no YAML dependency: any non-empty probe_runner value fails the proof
        key, _, val = line.split("#", 1)[0].partition(":")
        if key.strip() == "probe_runner" and val.strip().strip("'\"") != "":
            bad.append(f"probe_runner is set ({val.strip()}): not the shipped runner")
    for p in (home / "plugins" / "horos").rglob("*"):
        if "synth" in p.name.lower():
            bad.append(f"stand-in file present: {p}")
    return bad


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", required=True)
    ap.add_argument("--cookie-stdin", action="store_true", help=f"read the session cookie from stdin, not ${COOKIE_ENV}")
    ap.add_argument("--hermes-home", required=True)
    ap.add_argument("--expect", nargs="+", required=True, metavar="MACHINE=STATUS")
    a = ap.parse_args(argv)
    cookie = session_cookie(sys.stdin.read() if a.cookie_stdin else os.environ.get(COOKIE_ENV))
    if cookie is None:
        ap.error(f"no {COOKIE_PREFIX}* session cookie in {'stdin' if a.cookie_stdin else '$' + COOKIE_ENV}")
    want = dict(x.split("=", 1) for x in a.expect)
    bad = preconditions(a.hermes_home)
    code, body = call(a.base, cookie, "GET", "/entities")
    if code != 200:
        bad.append(f"GET /entities -> {code}")
    ents = {e["machine"]: e for e in body.get("entities", [])}
    for machine, status in want.items():
        e = ents.get(machine)
        if e is None:
            bad.append(f"{machine}: not in the inventory")
            continue
        code, res = call(a.base, cookie, "POST", f"/health/{e['id']}/check")
        if status == "not-monitored":
            got = "not-monitored" if (code, res.get("detail")) == (403, "contact_never") else f"check->{code}"
            err = None
        else:
            h = res.get("health", {})
            got, err = h.get("status"), h.get("error")
            if status == "down" and err and "resolve hostname" in err.lower():
                bad.append(f"{machine}: down is the false 'Could not resolve hostname' ({err!r})")
        print(json.dumps({"machine": machine, "expected": status, "got": got, "error": err}))
        if got != status:
            bad.append(f"{machine}: expected {status}, got {got}")
    print("PASS" if not bad else "FAIL: " + "; ".join(bad))
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main())
