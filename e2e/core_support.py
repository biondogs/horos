"""Shared plumbing for the core suite: operator CLI, the real hw_* tool handlers, the ssh call logger, raw HTTP.

Tools are dispatched through Hermes' own plugin manager and tool registry (the path an agent turn takes), never by
importing the plugin by file path. The ssh wrapper counts every `ssh` the gateway spawns, so "never spawned" is proven
from the call log, not from the plugin's own say-so.
"""
import json
import os
import re
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

from e2e.lib import HOME, PYTHON, docker

# An uninstall failure whose text says the box itself is gone (ssh-level), vs a remote-side script failure.
UNREACHABLE = re.compile(r"ssh: connect|Connection (refused|timed out|reset|closed)|Could not resolve|"
                         r"No route to host|rc=255")
SSH_LOG = "/tmp/horos-e2e-ssh.log"
SSH_WRAPPER = "/usr/local/bin/ssh"
SSH_CONFIG = HOME + "/.ssh/config"
SSH_CONFIG_ORIG = "/tmp/horos-e2e-ssh-config.orig"
DATA_DIR = HOME + "/plugin-data/horos"
INVENTORY = DATA_DIR + "/inventory.yaml"
BOARD = "e2e-board"
REMOTE, DOWN, NEVER, RESTRICTED, SENTINEL = ("e2e-remote", "e2e-down", "e2e-never-box", "e2e-restricted-box",
                                              "e2e-sweep-last")
NEVER_ALIAS = "e2e-never"  # a real, valid alias nothing may ever ssh to
WRAPPER_BODY = '#!/bin/sh\necho "$(date +%s) $$ $*" >> ' + SSH_LOG + '\nexec /usr/bin/ssh "$@"\n'
TOOL_SCRIPT = (
    "import json,sys;from hermes_cli.plugins import get_plugin_manager;from tools.registry import registry;"
    "get_plugin_manager().discover_and_load();out=[]\n"
    "for n,a in json.loads(sys.argv[1]):\n"
    "    r=registry.dispatch(n,a);out.append(json.loads(r) if isinstance(r,str) else r)\n"
    "print('RESULT'+json.dumps(out))")
SKILL_SCRIPT = (
    "import json;from hermes_cli.plugins import get_plugin_manager;from tools.skills_tool import skill_view;"
    "pm=get_plugin_manager();pm.discover_and_load();r=json.loads(skill_view('horos:horos'))\n"
    "print('RESULT'+json.dumps({'path':str(pm.find_plugin_skill('horos:horos')),"
    "'listed':pm.list_plugin_skills('horos'),'ok':r.get('success'),'content':r.get('content',''),'raw':str(r)[:300]}))")


def scrub(text):
    """Evidence never carries the remote's host name (it lives only in the environment)."""
    host = os.environ.get("HOROS_E2E_REMOTE", "").partition("@")[2]
    return text.replace(host, "<remote>") if host else text


def ev(*parts, limit=700):
    return scrub(" ".join(str(p).strip() for p in parts))[:limit]


def wait_for(predicate, what, timeout_s):
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(1)
    raise AssertionError("%s not observed within %ds" % (what, timeout_s))


def http_raw(c, method, path, signed_in=True):
    """(status, content-type, text): the harness' http() drops headers and /metrics is judged on its content type."""
    if signed_in and c._cookie is None:  # harness hook: lib.py exposes the cookie only through http()
        c.login()
    headers = {"Cookie": c._cookie} if signed_in else {}
    req = urllib.request.Request(c.base + path, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.status, r.headers.get("Content-Type", ""), r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.headers.get("Content-Type", ""), e.read().decode("utf-8", "replace")


class Core:
    def __init__(self, c):
        self.c, self.base = c, {}

    def root(self, *argv):
        rc, out, err = self.c.exec(list(argv), user="root")
        assert rc == 0, "%s -> rc=%d %s" % (" ".join(argv), rc, (err or out).strip()[-300:])
        return out

    def cli_rc(self, *args):
        return self.c.exec(["hermes", "hw", *args])

    def cli(self, *args):
        rc, out, err = self.cli_rc(*args)
        assert rc == 0, "hermes hw %s -> rc=%d %s" % (" ".join(args), rc, (err or out).strip()[-300:])
        return out.strip()

    def cli_refused(self, *args):
        rc, out, err = self.cli_rc(*args)
        assert rc != 0 and "hw:" in err, "hermes hw %s should be refused, got rc=%d %s" % (" ".join(args), rc, out + err)
        return err.strip()

    def tools(self, *calls):
        rc, out, err = self.c.exec([PYTHON, "-c", TOOL_SCRIPT, json.dumps(calls)])
        line = next((ln for ln in reversed(out.splitlines()) if ln.startswith("RESULT")), None)
        assert line, "tool dispatch printed no result (rc=%d): %s" % (rc, (err or out)[-400:])
        return json.loads(line[len("RESULT"):])

    def tool(self, name, **args):
        return self.tools((name, args))[0]

    def refused(self, name, needle, **args):
        res = self.tool(name, **args)
        assert needle in res.get("error", ""), "%s %s should be refused with %r, got %s" % (name, args, needle, res)
        return res["error"]

    def rows(self):
        """`hw list` -> {machine: {board,type,lock,contact,console,agent,ssh}} from the real column output."""
        out = {}
        for ln in self.cli("list").splitlines():
            m, board, typ, lock, contact, console, agent, ssh, policy = ln.split("\t")
            out[m] = {"board": board, "type": typ, "lock": lock, "contact": contact,
                      "console": console.partition("=")[2], "agent": agent.partition("=")[2], "ssh": ssh.partition("=")[2]}
        return out

    def entities(self):
        status, body = self.c.http("GET", "/api/plugins/horos/entities")
        assert status == 200, "GET entities -> %s %s" % (status, str(body)[:200])
        return {e["id"]: e for e in body["entities"]}

    def ssh_calls(self, alias=None, lookups=False):
        """The logged ssh calls that connect; with lookups also ssh -G, which reads the config and contacts nothing."""
        rc, out, _ = self.c.exec(["cat", SSH_LOG])
        lines = [ln for ln in (out.splitlines() if rc == 0 else []) if lookups or ln.split()[2] != "-G"]
        return [ln for ln in lines if alias is None or (" -- %s " % alias) in ln + " "]

    def retire(self, *machines):
        for m in machines:
            self.cli_rc("lock", m, "none")  # a frozen record cannot be retired
            self.cli("retire", m)

    def agent_state(self, machine):
        """Agent state from `hw agent status`; "none" when the record is gone or has no agent block."""
        rc, out, _ = self.cli_rc("agent", "status", machine)
        try:
            return json.loads(out)["agent"]["state"]
        except ValueError:
            return "none" if rc != 0 else "unknown"

    def end(self, machine):
        """Idempotent, order-safe teardown of one machine: while the record is still connected run the
        confirmed uninstall (--force-forget only when the box is gone), then retire --yes. Retire of a
        connected record without --yes is refused ("hw: not confirmed"), so cleanup must end in this
        order. Raises on a real failure; the suites' cleanup() records that as a FAIL row."""
        if machine not in self.rows():
            return
        if self.agent_state(machine) != "none":
            rc, out, err = self.cli_rc("agent", "uninstall", machine, "--yes")
            if rc != 0:
                if not UNREACHABLE.search(err or out):
                    raise AssertionError("hermes hw agent uninstall %s -> rc=%d %s" % (
                        machine, rc, (err or out).strip()[-300:]))
                self.cli_rc("agent", "uninstall", machine, "--yes", "--force-forget")
        self.cli("lock", machine, "none")
        self.cli("retire", machine, "--yes")

    def snapshot(self):
        """What `undone` means: the inventory listing, the plugin-data file names, the remote's home entries."""
        rc, out, _ = self.c.exec(["sh", "-c", "ls -A %s | grep -v '^inventory.yaml.bak-' | sort" % DATA_DIR])
        rc2, home, err = self.c.exec(["/usr/bin/ssh", "e2e-remote", "ls -A ~ | sort"], timeout=30)
        assert rc2 == 0, "cannot list the remote home: %s" % err.strip()[-200:]
        return {"inventory": self.cli("list"), "data_files": out.split(), "remote_home": home.split()}

    def install_ssh_logger(self):
        self.root("sh", "-c", ": > %s && chmod 666 %s && cp -p %s %s" % (SSH_LOG, SSH_LOG, SSH_CONFIG, SSH_CONFIG_ORIG))
        with tempfile.NamedTemporaryFile("w", suffix=".sh", delete=False) as fh:
            fh.write(WRAPPER_BODY)
        try:
            docker("cp", fh.name, "%s:%s" % (self.c.name, SSH_WRAPPER))
        finally:
            Path(fh.name).unlink()
        self.root("chmod", "755", SSH_WRAPPER)
        self.root("sh", "-c", "printf '\\nHost %s\\n  HostName 192.0.2.2\\n  User x\\n  IdentityFile %s/.ssh/e2e_key\\n"
                  "  BatchMode yes\\n  ConnectTimeout 5\\n' >> %s" % (NEVER_ALIAS, HOME, SSH_CONFIG))

    def remove_ssh_logger(self):
        self.root("sh", "-c", "rm -f %s %s && cp -p %s %s && rm -f %s" % (
            SSH_WRAPPER, SSH_LOG, SSH_CONFIG_ORIG, SSH_CONFIG, SSH_CONFIG_ORIG))
