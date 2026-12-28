"""Credential rotation end to end (R2-03 C5/C6, e2e plan "E2E plan"): the real Hermes, a real vault, the real remote.

Rotation goes only through the agent daemon (cred.ak_*), so the agent install is part of the suite: installed with the
lifecycle helpers, used by the page route's apply, uninstalled at the end (R2-01 diff-clean rule). The vault is a
disposable Vaultwarden with the real bw CLI (cred_vaultwarden). Every key is a throwaway generated in the container
and every remote line carries `horos:horos-e2e-<run id>:...`; cred_safety snapshots the shared remote first and
the last check proves it is back to exactly that state. The checks share state: a failed prerequisite SKIPs the rest.
"""
import json
import os
import signal
import subprocess
import uuid

from e2e.agent_remote import Remote
from e2e.checks_health_connected import SNAPSHOT as AGENT_SNAPSHOT
from e2e.checks_lifecycle import PINS, artifact, base_version, pin
from e2e.core_support import BOARD, DATA_DIR, INVENTORY, Core, ev
from e2e.cred_safety import Safety
from e2e.cred_vaultwarden import Vaultwarden
from e2e.lib import HOME, PYTHON
from e2e.report import Skip

AREA = "credentials"
MACHINE, FROZEN, NEVER, NOAGENT = "e2e-remote", "e2e-frozen", "e2e-never-box", "e2e-noagent"
ALIAS, CID = "e2e-remote", "e2e-key"
DIR = HOME + "/e2e-cred"
K1, DELIVERY = DIR + "/k1", DIR + "/id_cred"
AUDIT, PLANS = DATA_DIR + "/console-audit.jsonl", DATA_DIR + "/cred-plans"
API = "/api/plugins/horos/machines/%s/credentials/" + CID
PRE = "import sys,json,hashlib\nsys.path.insert(0,'/opt/data/plugins')\n"
EDIT = ("from horos.store import Inventory\n"
        "Inventory(sys.argv[1]).cred_edit(sys.argv[2],sys.argv[3],{'delivery':{'path':sys.argv[4]},'fingerprint':sys.argv[5]})\n"
        "print('RESULT'+json.dumps('ok'))")
SEED = ("from horos.cred_vault import BwResolver,SecretBytes\nr=BwResolver('vaultwarden',server=sys.argv[1])\n"
        "print('RESULT'+json.dumps(sorted(r.put_new_version(sys.argv[2],SecretBytes(open(sys.argv[3]).read())))))")
VAULT_SHA = ("from horos.cred_vault import BwResolver\nr=BwResolver('vaultwarden',server=sys.argv[1])\n"
             "with r.get(sys.argv[2]) as s:\n    v=hashlib.sha256(s.reveal()).hexdigest()\n"
             "print('RESULT'+json.dumps({'vault':v,'file':hashlib.sha256(open(sys.argv[3],'rb').read()).hexdigest()}))")
REGISTRY = ("from hermes_cli.plugins import get_plugin_manager;from tools.registry import registry\n"
            "get_plugin_manager().discover_and_load()\n"
            "print('RESULT'+json.dumps(sorted(n for n in registry.get_all_tool_names() if n.startswith('hw_'))))")
DIRECT = ("from horos import agent,agent_tools\ns=agent.open_session(agent_tools._entity({'machine':sys.argv[1]}),agent_tools._bridge_env())\n"
          "out={}\nfor label,fn in (('client',s.call),('daemon',s.conn.call)):\n    try:\n"
          "        fn('cred.ak_add',{'pubkey':sys.argv[2],'marker':'horos:e2e-direct','if_sha256':'0'*64},caller=agent.AGENT)\n"
          "        out[label]='ACCEPTED'\n    except Exception as e:\n        out[label]=getattr(e,'code',type(e).__name__)\n"
          "print('RESULT'+json.dumps(out))")
KEYS_GONE = """
import base64, gc, io, logging
from horos import cli, cred_vault as v, credentials as cm
from horos.settings import _inv

inv, out, log = _inv(), {}, io.StringIO()
logging.getLogger().addHandler(logging.StreamHandler(log))


def held():
    return {"forms": len(v.REDACTOR._forms),
            "open": sum(not o.closed for o in gc.get_objects() if type(o) is v.SecretBytes)}


def rotate(fail_at):
    rec = inv.get(sys.argv[1])
    cred = next(c for c in rec["credentials"] if c["id"] == sys.argv[2])
    actor, env, keys, during = {"kind": "operator", "user_id": "e2e", "provider": "cli"}, cli._cred_env(inv), [], {}
    keygen = env.keygen

    def generate(marker):
        key = keygen(marker)
        keys.append(key.private.reveal())
        return key

    def hook(step, machine):
        if step == 6:
            during.update(held())
            logging.getLogger("horos.e2e").warning("in use: %s", base64.b64encode(keys[0]).decode())
        if step == fail_at:
            raise RuntimeError("injected")

    env.keygen, env.hook = generate, hook
    plan = cm.issue_plan(rec, cred, actor, audit=env.audit, plans_dir=env.locks_dir.with_name("cred-plans"))
    res = cm.apply(rec, cred, actor, plan, env, confirm="cli")
    with env.vault.get(cred["vault_ref"]) as s:
        in_vault = s.reveal() == keys[0]
    gc.collect()
    text = log.getvalue()
    clear = [f for f in (keys[0].decode(), base64.b64encode(keys[0]).decode(), keys[0].hex()) if f in text]
    return {"outcome": res["outcome"], "note": bool(res["vault_note"]), "during": during, "after": held(),
            "new_key_in_vault": in_vault, "masked": v.MASK in text, "clear": len(clear)}


out["failed"] = rotate(6)
out["rotated"] = rotate(None)
print("RESULT" + json.dumps(out))
"""
SCAN = ("import os,sys,json\nc=json.load(sys.stdin);out={}\nfor root in c['roots']:\n for d,_,fs in os.walk(root):\n"
        "  for f in fs:\n   p=os.path.join(d,f)\n   try:\n    b=open(p,'rb').read()\n   except OSError:\n    continue\n"
        "   n=sum(b.count(x.encode()) for x in c['canaries'])\n   if n:\n    out[p]=n\nprint('RESULT'+json.dumps(out))")


def _interrupt(*_):
    raise KeyboardInterrupt


def run(ctx):
    suite, old = Suite(ctx), signal.signal(signal.SIGTERM, _interrupt)
    try:
        suite.checks()
    finally:
        signal.signal(signal.SIGTERM, old)
        suite.finish()


class Suite:
    def __init__(self, ctx):
        self.ctx, self.c, self.k, self.st = ctx, ctx.container, Core(ctx.container), {}
        self.rid = uuid.uuid4().hex[:10]
        self.remote = Remote(self.c)
        self.safe = Safety(self.remote, self.rid, ctx.report.dir)
        self.vault = Vaultwarden(self.rid)
        self.ref = "horos-e2e-" + self.rid
        self.blobs, self.machines, self.session_cleared, self.cleaned = [], [], False, False

    def need(self, key):
        if key not in self.st:
            raise Skip("prerequisite check did not pass (no %s)" % key)
        return self.st[key]

    def sh(self, script):
        return self.c.exec(["sh", "-c", script])

    def must(self, script):
        rc, out, err = self.sh(script)
        assert rc == 0, "%s -> rc=%d %s" % (script[:120], rc, (err or out).strip()[-300:])
        return out.strip()

    def py(self, code, *args, session=False):
        argv = ["docker", "exec", "-u", "hermes"] + (["-e", "BW_SESSION"] if session else []) + [
            self.c.name, PYTHON, "-c", PRE + code, *args]
        env = {**os.environ, "BW_SESSION": self.vault.session} if session else None
        r = subprocess.run(argv, capture_output=True, text=True, env=env, timeout=120)
        line = next((ln for ln in reversed(r.stdout.splitlines()) if ln.startswith("RESULT")), None)
        assert line, "python step printed no result (rc=%d): %s" % (r.returncode, (r.stderr or r.stdout)[-400:])
        return json.loads(line[len("RESULT"):])

    def target(self):
        return os.environ["HOROS_E2E_REMOTE"]

    def ssh_with(self, key):
        """(rc, stdout, stderr) of a login offering only ``key`` (a file in the container)."""
        rc, out, err = self.c.exec(["ssh", "-F", "/dev/null", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
                                    "-o", "ConnectTimeout=8", "-o", "StrictHostKeyChecking=accept-new", "-i", key,
                                    self.target(), "id -un"])
        return rc, out.strip(), err

    def fp(self, key_file):
        return self.must("ssh-keygen -lf %s" % key_file).split()[1]

    def blob(self, key_file):
        return self.must("ssh-keygen -y -f %s" % key_file).split()[1]

    def add_machine(self, machine, contact="on-request"):
        self.k.cli("add", machine, BOARD, "ssh", "--type", "dev", "--contact", contact)
        self.machines.append(machine)
        self.k.cli("console", machine, "--kind", "ssh", "--ssh-alias", ALIAS)
        self.k.cli("cred", "add", machine, CID, "--kind", "ssh-key", "--ref", self.ref, "--purpose", "e2e throwaway")

    def deliver(self, machine, fingerprint):
        """hw cred add has no delivery/fingerprint flags: the plugin's own store API sets them (operator edit)."""
        self.py(EDIT, INVENTORY, machine, CID, DELIVERY, fingerprint)

    def page(self, machine, wrong_nonce=None, no_nonce=False):
        """plan, nonce, apply through the signed-in page routes -> (plan, (status, body))."""
        base = API % machine
        status, plan = self.c.http("POST", base + "/plan")
        assert status == 200 and plan["bindable"], "plan -> %s %s" % (status, str(plan)[:200])
        body = {"plan_id": plan["plan_id"]}
        if wrong_nonce:
            body["nonce"] = wrong_nonce
        elif not no_nonce:
            status, n = self.c.http("POST", base + "/nonce", {"confirm": True})
            assert status == 200, "nonce -> %s %s" % (status, n)
            body["nonce"] = n["nonce"]
        return plan, self.c.http("POST", base + "/apply", body)

    def audit(self, plan_id):
        rc, out, _ = self.c.exec(["cat", AUDIT])
        lines = [json.loads(ln) for ln in out.splitlines() if ln.startswith("{")]
        return [x for x in lines if x.get("plan_id") == plan_id]

    def cred_row(self, machine):
        status, body = self.c.http("GET", "/api/plugins/horos/machines/%s/credentials" % machine)
        assert status == 200, body
        return next(r for r in body["credentials"] if r["id"] == CID)

    def refused(self, machine, status, detail, **kw):
        sha = self.safe.sha()
        _plan, (code, body) = self.page(machine, **kw)
        assert (code, body.get("detail") if isinstance(body, dict) else body) == (status, detail), "%s -> %s %s" % (
            machine, code, str(body)[:200])
        assert self.safe.sha() == sha, "the remote changed on a refused apply"
        return "%s apply -> %d %s" % (machine, code, detail)

    def checks(self):
        for name, fn in (
                ("CE1 remote snapshot + recovery copy before anything", self.ce1),
                ("CE2 throwaway key K1 appended with the run marker; ssh -i K1 works", self.ce2)):
            self.ctx.check(AREA, name, fn)
            if "before" not in self.st:
                return
        for name, fn in (
                ("vault: disposable Vaultwarden + bw in the container, unlocked, gateway sees it ready", self.vault_up),
                ("CE3 machine e2e-remote + credential e2e-key (ssh-key, delivery file, vault ref) registered", self.ce3),
                ("CE9 agent installed through the lifecycle path (connected, user unit)", self.agent_install),
                ("CE4 plans: offline, nothing remote changed, K1 present exactly once", self.ce4),
                ("CE4 online plan preflight finds K1 once", self.ce4_online),
                ("CE4 the alias leads elsewhere after the confirm: nonce and plan are refused", self.ce4_moved),
                ("CE5 apply refused: no nonce, wrong nonce, frozen, contact never", self.ce5),
                ("needs_agent: a record without a connected agent refuses apply", self.needs_agent),
                ("CE6 page apply rotates K1 -> K2 through the agent daemon", self.ce6),
                ("CE7 audit trail of the rotation + canary scan finds no key body", self.ce7),
                ("CE8 failure injection: vault locked -> refused, nothing changes", self.ce8_locked),
                ("CE8 failure injection: delivery path unwritable -> rolled back, old key works", self.ce8_rollback),
                ("CE8 poisoned new key (verify fails)", self.ce8_poison),
                ("CE8 a failed and a finished rotation leave no key material in the process", self.ce8_keys_gone),
                ("CE10 agent tool registry has no credential tool", self.ce10_registry),
                ("CE10 hw_cred_plan returns bindable false", self.ce10_tool),
                ("CE10 a direct cred.ak_add as the agent caller is refused", self.ce10_direct),
                ("CE9 agent uninstalled: remote snapshot after == before", self.agent_uninstall),
                ("CE11 CA path on the real remote", self.ce11),
                ("CE12 cleanup; remote after-snapshot equals before-snapshot exactly", self.ce12)):
            self.ctx.check(AREA, name, fn)

    def ce1(self):
        if not os.environ.get("HOROS_E2E_REMOTE"):
            raise Skip("no HOROS_E2E_REMOTE / HOROS_E2E_KEY: this suite needs the real remote")
        self.remote.ok("true")
        before = self.safe.begin()
        self.st["before"] = before
        return ev("sha256=%s mode=%s lines=%d; listing %d lines saved to remote-credentials-before-%s.txt; recovery copy %s "
                  "written" % (before.sha, before.mode, before.lines, before.listing.count("\n"), self.rid,
                               self.safe.backup.rsplit("/", 1)[1]))

    def ce2(self):
        self.must("mkdir -m 700 %s && ssh-keygen -q -t ed25519 -N '' -C horos-e2e-%s -f %s && cp %s %s && chmod 600 %s"
                  % (DIR, self.rid, K1, K1, DELIVERY, DELIVERY))
        blob, fp = self.blob(K1), self.fp(K1)
        self.blobs.append(blob)
        self.safe.append("ssh-ed25519 %s %s:k1" % (blob, self.safe.marker))
        assert self.safe.count(blob) == 1, "K1 not in the remote file exactly once"
        rc, out, err = self.ssh_with(K1)
        assert rc == 0 and out, "ssh -i K1 -> rc=%d %s" % (rc, err[-200:])
        self.st.update(k1_fp=fp, k1_sha=self.safe.sha())
        return ev("K1 %s appended with marker %s:k1 over the harness key; ssh -i K1 -> exit 0, login user %s" % (
            fp, self.safe.marker, out))

    def vault_up(self):
        self.vault.start()
        self.vault.install_cli(self.c)
        self.vault.login(self.c)
        for key, value in (("backend", "vaultwarden"), ("server", self.vault.url)):
            rc, out, err = self.c.exec(["hermes", "config", "set", "plugins.entries.horos.settings.vault." + key, value])
            assert rc == 0, err or out
        self.c.restart_gateway()
        status, body = self.c.http("GET", "/api/plugins/horos/vault/status")
        assert (status, body) == (200, {"vault": "ready"}), "vault status -> %s %s" % (status, body)
        self.st["vault"] = True
        return ev("vaultwarden %s on private network %s; bw logged in inside the container, BW_SESSION in the home .env, "
                  "gateway restarted; GET /vault/status -> %s" % (self.vault.name, self.vault.net, body))

    def ce3(self):
        self.need("vault")
        self.add_machine(MACHINE)
        self.deliver(MACHINE, self.need("k1_fp"))
        meta = self.py(SEED, self.vault.url, self.ref, K1, session=True)
        assert meta == ["id", "name", "revisionDate"], meta
        row = self.k.cli("cred", "list", MACHINE)
        assert CID in row and "ssh-key" in row, row
        self.st["registered"] = True
        return ev("hw cred list -> %r; delivery %s, fingerprint %s set through the store API; vault item %s holds K1 (id/name/"
                  "revisionDate only)" % (row, DELIVERY, self.st["k1_fp"], self.ref))

    def agent_install(self):
        self.need("registered")
        binary = artifact("HOROS_E2E_AGENTD_BIN")
        arch = self.remote.ok("uname -sm").strip()
        if arch != "Linux x86_64":
            raise Skip("remote is %r; the pinned build is x86_64-linux" % arch)
        self.st["agent_before"] = self.remote.ok(AGENT_SNAPSHOT)
        assert "horos-agentd" not in self.st["agent_before"], "an agent already exists:\n" + self.st["agent_before"]
        version = base_version()
        pin(self.k, self.c, version, binary, "agentd-base")
        out = self.k.cli("agent", "install", MACHINE, "--yes")
        status = json.loads(self.k.cli("agent", "status", MACHINE))
        assert (status["contact"], status["agent"]["state"], status["agent"]["unit"]) == ("connected", "installed", "user"), status
        self.st["agent"] = True
        return ev("hw agent install -> %r; contact=connected unit=user version=%s" % (out, version))

    def ce4(self):
        self.need("registered")
        sha = self.safe.sha()
        text = self.k.cli("cred", "plan", MACHINE, CID, "--offline")
        assert "online=false verified=false bindable=true" in text and "findings: none" in text, text
        assert self.safe.sha() == sha == self.st["k1_sha"] and self.safe.count(self.blobs[0]) == 1
        return ev("CLI --offline plans offline (%s); the remote sha256 is unchanged %s; K1 appears exactly once"
                  % (text.splitlines()[1], sha))

    def ce4_online(self):
        self.need("registered")
        sha = self.safe.sha()
        text = self.k.cli("cred", "plan", MACHINE, CID)
        assert "online=true verified=true bindable=true" in text and "findings: none" in text, text
        status, plan = self.c.http("POST", API % MACHINE + "/plan")
        assert status == 200 and plan["online"] is True and plan["verified"] is True and plan["bindable"] is True \
            and plan["findings"] == [], plan
        lines = self.st["before"].lines + 1  # K1 on top of what the machine had
        assert plan["ak_sha256"] == sha and plan["ak_lines"] == lines, (plan.get("ak_sha256"), plan.get("ak_lines"), lines, sha)
        assert self.safe.sha() == sha == self.st["k1_sha"] and self.safe.count(self.blobs[0]) == 1
        return ev("CLI default and the page route plan online through the agent's read-only key list (%s): findings none, "
                  "K1 found exactly once, ak_sha256 equals the remote sha256 %s with %d lines; the remote is unchanged"
                  % (text.splitlines()[1], sha, lines))

    def ce4_moved(self):
        self.need("registered")
        base, config, sha = API % MACHINE, HOME + "/.ssh/config", self.safe.sha()
        nonce = lambda: self.c.http("POST", base + "/nonce", {"confirm": True})[1]["nonce"]  # noqa: E731
        plan = self.c.http("POST", base + "/plan")[1]["plan_id"]
        confirmed = nonce()
        self.must("cp -p %s %s.e2e" % (config, config))
        try:
            self.must("sed -i '/^Host %s$/,/^Host /s/HostName .*/HostName 192.0.2.1/' %s" % (ALIAS, config))
            assert "hostname 192.0.2.1" in self.must("ssh -G -F %s %s" % (config, ALIAS)), "the alias was not moved"
            old_nonce = self.c.http("POST", base + "/apply", {"plan_id": plan, "nonce": confirmed})
            old_plan = self.c.http("POST", base + "/apply", {"plan_id": plan, "nonce": nonce()})
        finally:
            self.must("mv %s.e2e %s" % (config, config))
        assert old_nonce == (409, {"detail": "destination_changed"}), "apply with the old confirm -> %s %s" % old_nonce
        assert old_plan == (403, {"detail": "plan_stale"}), "apply with the old plan -> %s %s" % old_plan
        assert self.safe.sha() == sha, "the remote changed on a refused apply"
        return ev("HostName of %s changed after plan and confirm: that confirm -> 409 destination_changed; a new confirm with the "
                  "old plan -> 403 plan_stale; config restored, remote sha256 unchanged %s" % (ALIAS, sha))

    def ce5(self):
        self.need("registered")
        sha = self.safe.sha()
        plan, (code, body) = self.page(MACHINE, no_nonce=True)
        assert code == 422, "apply without a nonce -> %s %s" % (code, str(body)[:200])
        out = ["no nonce -> 422"]
        out.append(self.refused(MACHINE, 403, "nonce_invalid", wrong_nonce="0" * 32))
        for machine, contact, token in ((FROZEN, "on-request", "frozen"), (NEVER, "never", "contact_never")):
            self.add_machine(machine, contact)
            if machine == FROZEN:
                self.k.cli("lock", FROZEN, "frozen")
            out.append(self.refused(machine, 403, token))
        assert self.safe.sha() == sha
        return ev("; ".join(out), "; remote sha256 unchanged", sha)

    def needs_agent(self):
        self.need("registered")
        self.add_machine(NOAGENT)
        self.deliver(NOAGENT, self.need("k1_fp"))
        return ev(self.refused(NOAGENT, 409, "needs_agent"))

    def ce6(self):
        self.need("agent")
        k1 = self.blobs[0]
        assert self.safe.count(k1) == 1
        before = self.safe.marked()
        plan, (code, body) = self.page(MACHINE)
        assert (code, body.get("outcome")) == (200, "rotated"), "apply -> %s %s" % (code, str(body)[:300])
        k2 = self.blob(DELIVERY)
        self.blobs.append(k2)
        assert self.safe.count(k1) == 0 and self.safe.count(k2) == 1, "remote lines wrong after the rotation"
        after = self.safe.marked()
        marker = "horos:%s:%s" % (CID, plan["plan_id"])
        assert any(k2[:12] in ln and marker in ln for ln in after), after
        rc2, out2, _ = self.ssh_with(DELIVERY)
        rc1, _out1, err1 = self.ssh_with(K1)
        assert rc2 == 0 and out2 and rc1 == 255 and "Permission denied" in err1, (rc2, rc1, err1[-120:])
        row, fp2 = self.cred_row(MACHINE), self.fp(DELIVERY)
        assert row["fingerprint"] == fp2 != self.st["k1_fp"] and row["last_rotated"], row
        same = self.py(VAULT_SHA, self.vault.url, self.ref, DELIVERY, session=True)
        assert same["vault"] == same["file"], "the vault item is not the delivered key"
        self.st.update(plan_id=plan["plan_id"], k2_fp=fp2, k2_sha=self.safe.sha(), result=body)
        return ev("rotated %s -> %s plan %s; remote lines before %s, after %s; ssh -i K2 exit 0, ssh -i K1 exit 255 Permission "
                  "denied; record fingerprint %s last_rotated %s; vault item sha256 == delivery file sha256" % (
                      self.st["k1_fp"], fp2, plan["plan_id"], before, after, row["fingerprint"], row["last_rotated"]), limit=900)

    def ce7(self):
        pid = self.need("plan_id")
        lines = self.audit(pid)
        count = lambda e: [x for x in lines if x["event"] == e]  # noqa: E731
        steps, verifies, end = count("cred_step"), count("cred_verify"), count("cred_end")
        assert len(count("cred_plan")) == 1 and len(count("cred_apply_start")) == 1, [x["event"] for x in lines]
        assert sorted(x["step"] for x in steps) == list(range(1, 10)) and all(x["ok"] for x in steps), steps
        assert [x["which"] for x in verifies] == ["new", "new-via-alias", "old-rejected", "new"] and all(x["ok"] for x in verifies)
        assert len(end) == 1 and end[0]["outcome"] == "rotated", end
        keys = [self.c.exec(["cat", f])[1] for f in (K1, DELIVERY)]
        canaries = sorted({ln for key in keys for ln in key.splitlines() if len(ln) >= 20 and "-----" not in ln})
        assert canaries, "no key body to scan for"
        r = subprocess.run(["docker", "exec", "-i", "-u", "hermes", self.c.name, PYTHON, "-c", SCAN], capture_output=True,
                           text=True, input=json.dumps({"canaries": canaries, "roots": [DATA_DIR, HOME + "/logs", "/tmp", "/dev/shm"]}))
        files = json.loads(next(ln for ln in r.stdout.splitlines() if ln.startswith("RESULT"))[6:])
        _s, entities = self.c.http("GET", "/api/plugins/horos/entities")
        texts = {"gateway log": self.c.logs(), "/entities": json.dumps(entities), "apply response": json.dumps(self.st["result"])}
        leaks = {k: sum(t.count(c) for c in canaries) for k, t in texts.items() if any(c in t for c in canaries)}
        assert not files and not leaks, "key body found: files=%s texts=%s" % (list(files), leaks)
        return ev("audit for plan %s: cred_plan 1, cred_apply_start 1, cred_step %d (steps 1-9, all ok), cred_verify %d %s all ok, "
                  "cred_end 1 rotated; canary scan of %d key-body lines over %s, the audit, the plan files, /entities, the apply "
                  "response and the gateway log: 0 hits" % (pid, len(steps), len(verifies), [x["which"] for x in verifies],
                                                              len(canaries), DATA_DIR))

    def ce8_locked(self):
        self.need("plan_id")
        self.vault.set_session(self.c, None)
        self.session_cleared = True
        status, body = self.c.http("GET", "/api/plugins/horos/vault/status")
        assert body == {"vault": "locked"}, body
        detail = self.refused(MACHINE, 403, "vault_locked")
        self.vault.set_session(self.c, self.vault.session)
        self.session_cleared = False
        assert self.c.http("GET", "/api/plugins/horos/vault/status")[1] == {"vault": "ready"}
        return ev("BW_SESSION removed and the gateway restarted: /vault/status locked; ", detail, "; session restored: ready")

    def ce8_rollback(self):
        self.need("plan_id")
        before_sha, before = self.safe.sha(), self.safe.marked()
        self.must("chmod 555 " + DIR)
        try:
            plan, (code, body) = self.page(MACHINE)
        finally:
            self.must("chmod 700 " + DIR)
        assert code == 409 and body["outcome"] == "rolled_back", "apply -> %s %s" % (code, str(body)[:300])
        assert self.safe.sha() == before_sha and self.safe.marked() == before, "the remote file changed"
        rc, out, _ = self.ssh_with(DELIVERY)
        assert rc == 0 and out and self.fp(DELIVERY) == self.st["k2_fp"] == self.cred_row(MACHINE)["fingerprint"]
        lines = self.audit(plan["plan_id"])
        rollbacks = [x for x in lines if x["event"] == "cred_rollback"]
        end = [x for x in lines if x["event"] == "cred_end"]
        assert rollbacks and all(x["ok"] for x in rollbacks) and len(end) == 1 and end[0]["outcome"] == "rolled_back", lines
        return ev("delivery directory read-only -> apply 409 %s (failed step %s); cred_rollback ok with the remote sha256 %s "
                  "restored byte for byte, the old key still logs in, record fingerprint unchanged; cred_end rolled_back" % (
                      body["detail"], body["failed_step"], before_sha))

    def ce8_poison(self):
        raise Skip("a poisoned new key cannot be driven from a real surface: the ed25519 key is generated inside the plugin "
                   "(cred_keys.generate) and the remote accepts what the daemon adds. The step 4-7 rollback is exercised by "
                   "the unwritable delivery path above.")

    def ce8_keys_gone(self):
        self.need("plan_id")
        got = self.py(KEYS_GONE, MACHINE, CID, session=True)
        k3 = self.blob(DELIVERY)
        self.blobs.append(k3)
        self.st.update(k2_fp=self.fp(DELIVERY), k2_sha=self.safe.sha())
        failed, rotated = got["failed"], got["rotated"]
        assert (failed["outcome"], rotated["outcome"]) == ("rolled_back", "rotated"), got
        for run in (failed, rotated):
            assert run["during"]["forms"] and run["during"]["open"], "the check saw no key in use: %s" % got
            assert run["after"] == {"forms": 0, "open": 0}, "key material left after the rotation: %s" % got
            assert run["masked"] and not run["clear"], "a log line showed the key: %s" % got
            assert run["new_key_in_vault"], "the vault item is not what the docs say: %s" % got
        assert failed["note"] and not rotated["note"], "the vault note is wrong: %s" % got
        rc, out, _ = self.ssh_with(DELIVERY)
        assert rc == 0 and out and self.safe.count(k3) == 1
        return ev("real vault and helper, one rotation failed at step 6 and one finished: a log line with the key was masked in "
                  "both, no masked form and no open key was left, and after the rollback the vault held the new, unused key "
                  "and the result said so:", got, limit=900)

    def ce10_registry(self):
        names = self.py(REGISTRY)
        cred = sorted(n for n in names if "cred" in n)
        assert cred == ["hw_cred_due", "hw_cred_list", "hw_cred_plan"], cred  # spec 13: the three reads, nothing else
        bad = [n for n in names if any(w in n for w in ("rotate", "apply", "issue", "mark", "reveal", "edit"))]
        assert not bad, bad
        return ev("%d hw_* tools registered: %s; the credential tools are exactly %s, and none mentions rotate, apply, "
                  "issue, mark, reveal or edit" % (len(names), ", ".join(names), ", ".join(cred)), limit=900)

    def ce10_tool(self):
        before = self.safe.sha()
        res = self.k.tool("hw_cred_plan", machine=MACHINE, id=CID)  # the real Hermes registry dispatch, as an agent
        assert "error" not in res, res
        assert res.get("bindable") is False and res.get("plan_id"), res
        assert self.safe.sha() == before, "an agent plan changed the remote"
        return ev("hw_cred_plan through the tool registry -> plan %s bindable=false; remote sha256 unchanged %s" % (
            res["plan_id"], before))

    def ce10_direct(self):
        self.need("agent")
        res = self.py(DIRECT, MACHINE, "ssh-ed25519 " + self.blobs[0], session=False)
        assert res["daemon"] not in ("ACCEPTED", "conflict") and res["client"] != "ACCEPTED", res
        assert self.safe.sha() == self.st["k2_sha"], "the remote changed"
        return ev("cred.ak_add as the agent caller: via the plugin session -> %s, straight at the daemon -> %s; the remote "
                  "sha256 is unchanged" % (res["client"], res["daemon"]))

    def agent_uninstall(self):
        self.need("agent")
        out = self.k.cli("agent", "uninstall", MACHINE, "--yes")
        self.st["agent"] = False
        after = self.remote.ok(AGENT_SNAPSHOT)
        assert after == self.st["agent_before"], "remote not clean after uninstall:\n--- before\n%s\n--- after\n%s" % (
            self.st["agent_before"], after)
        stray = self.safe.stray()
        assert not stray, "the agent left %s in ~/.ssh after uninstall (R2-01 diff-clean rule)" % stray
        return ev("hw agent uninstall -> %r; the agent names+modes snapshot after == before (%d lines); ~/.ssh gained no file" % (
            out, after.count("\n")))

    def ce11(self):
        if os.environ.get("HOROS_E2E_CA_REMOTE_OK") != "1":
            raise Skip("the real remote's sshd cannot be changed: the CA flow is covered in C7 on the docker sshd fixture "
                       "(set HOROS_E2E_CA_REMOTE_OK=1 only on a disposable host)")
        raise Skip("HOROS_E2E_CA_REMOTE_OK=1 is set, but this suite carries no CA flow (covered in C7)")

    def cleanup(self):
        """Every step runs even when an earlier one failed; -> the failures. Idempotent."""
        errors = []

        def step(label, fn):
            try:
                fn()
            except BaseException as exc:  # noqa: BLE001 - cleanup must reach every step, then report
                errors.append("%s: %s: %s" % (label, type(exc).__name__, exc))
        if self.session_cleared:
            step("restore the vault session", lambda: self.vault.set_session(self.c, self.vault.session))
        step("make the delivery dir writable", lambda: self.sh("chmod 700 %s 2>/dev/null; true" % DIR))
        for machine in reversed(self.machines):
            step("end %s" % machine, lambda m=machine: self.k.end(m))
        self.machines.clear()
        step("remove the agent pins", lambda: self.k.root("rm", "-rf", PINS, DIR))
        step("stop the vault", lambda: self.vault.stop(self.c))
        step("restore the remote", lambda: self.st.setdefault("actions", self.safe.cleanup(self.blobs)))
        self.cleaned = True
        return errors

    def ce12(self):
        self.need("before")
        errors = self.cleanup()
        equal, after = self.safe.final()
        before = self.st["before"]
        left = self.vault.leftovers()
        assert not errors, "cleanup failed: %s" % errors
        assert equal, "the remote differs after cleanup (actions: %s)\n--- before\n%s\n--- after\n%s" % (
            self.st.get("actions"), before.listing, after.listing)
        assert not left, "docker leftovers: %s" % left
        assert after.sha == before.sha and after.lines == before.lines
        self.ctx.report.dir.mkdir(parents=True, exist_ok=True)
        (self.ctx.report.dir / ("remote-credentials-after-%s.txt" % self.rid)).write_text(after.text)
        return ev("after-listing == before-listing (%d lines), sha256 %s, %d key lines, mode %s; actions: %s; no vault container or "
                  "network left" % (before.listing.count("\n"), after.sha, after.lines, after.mode, "; ".join(self.st["actions"])), limit=900)

    def finish(self):
        """The `finally` of the run: cleanup when CE12 did not get to it, recording what it found as a FAIL."""
        if self.cleaned:
            return
        errors = self.cleanup()
        if errors:
            self.ctx.report.fail(AREA, "cleanup after an aborted run", "; ".join(errors))
