"""The credentials suite with one more check: a credential retired while its rotation is interrupted, on the real remote."""
import runpy, sys
import os; sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parents[3]))
from e2e import checks_credentials as c
from e2e.core_support import ev

STEP = ("from horos import credentials as cr, agent_tools, cred_remote\nfrom horos.console import Audit\nfrom horos.store import Inventory, data_dir\n"
        "from horos.cred_vault import BwResolver\ninv=Inventory(sys.argv[1]); m,cid,url,at=sys.argv[2],sys.argv[3],sys.argv[4],int(sys.argv[5]); d=data_dir()\n"
        "def hook(n,_m):\n    if n==at: raise KeyboardInterrupt\n"
        "env=cr.ApplyEnv(inventory=inv,audit=Audit(d/'console-audit.jsonl'),vault=BwResolver('vaultwarden',server=url),"
        "remote_for=lambda r,user,plan_id,confirmed=None: cred_remote.for_machine(r,agent_tools._pool,user=user,plan_id=plan_id,confirmed=confirmed),"
        "verifier=cred_remote.SshVerifier(lambda: agent_tools._bridge_env().cfg),locks_dir=d/'cred-locks',hook=hook)\n"
        "op={'kind':'operator','user_id':'op','provider':'cli'}; rec=inv.get(m); cred=next(x for x in rec['credentials'] if x['id']==cid)\n"
        "p=cr.issue_plan(rec,cred,op,audit=env.audit,plans_dir=d/'cred-plans',others=[])\n"
        "try: cr.apply(rec,cred,op,p,env,others=[]); out='finished'\n"
        "except KeyboardInterrupt: out='interrupted'\n"
        "state=lambda: next(x for x in inv.get(m)['credentials'] if x['id']==cid)['state']\n"
        "a=state(); inv.cred_retire(m,cid); print('RESULT'+json.dumps([out,a,state()]))")
EDIT_STATE = ("from horos.store import Inventory\nInventory(sys.argv[1]).cred_edit(sys.argv[2],sys.argv[3],{'state':'active'})\nprint('RESULT'+json.dumps('ok'))")
NEW = ("from horos.store import Inventory\nc=next(x for x in Inventory(sys.argv[1]).get(sys.argv[2])['credentials'] if x['id']==sys.argv[3])\nprint('RESULT'+json.dumps([c['state'],c['fingerprint']]))")

def hw(self, *a):
    rc, out, err = self.c.exec(["hermes", "hw", "cred", *a])
    return rc, (out + err).strip()

def retired(self):
    self.need("plan_id"); old = self.blobs[-1]; keep = c.DIR + "/old"; said = []
    self.must("cp %s %s && chmod 600 %s" % (c.DELIVERY, keep, keep))
    count = lambda: len([ln for ln in self.safe.marked()])
    n0 = count()
    r = self.py(STEP, c.INVENTORY, c.MACHINE, c.CID, self.vault.url, "8", session=True); assert r == ["interrupted", "rotating", "retired"], r
    assert count() == n0 + 1 and self.safe.count(old) == 1, "both keys should be on the machine now: %s" % self.safe.marked()
    rc, out = hw(self, "rotate", c.MACHINE, c.CID, "--yes"); assert rc == 3 and "retired" in out, (rc, out[-300:])
    rc, out = hw(self, "resume", c.MACHINE, c.CID, "--yes"); assert rc == 0 and "rotated" in out, (rc, out[-300:])
    new = self.blob(c.DELIVERY); self.blobs.append(new)
    assert self.safe.count(old) == 0 and self.safe.count(new) == 1 and count() == n0, self.safe.marked()
    a, b = self.ssh_with(c.DELIVERY)[0], self.ssh_with(keep); assert a == 0 and b[0] == 255 and "Permission denied" in b[2], (a, b[0], b[2][-100:])
    st = self.py(NEW, c.INVENTORY, c.MACHINE, c.CID); assert st == ["retired", self.fp(c.DELIVERY)], st
    said.append("interrupted at the revoke step and retired: both keys on the machine; rotate refused 'retired'; resume removed the old key (its login is refused), new key works, still retired")
    sha = self.safe.sha(); self.py(EDIT_STATE, c.INVENTORY, c.MACHINE, c.CID); self.must("cp %s %s" % (c.DELIVERY, keep))
    r = self.py(STEP, c.INVENTORY, c.MACHINE, c.CID, self.vault.url, "5", session=True); assert r == ["interrupted", "rotating", "retired"], r
    assert count() == n0 + 1, self.safe.marked()
    rc, out = hw(self, "rollback", c.MACHINE, c.CID, "--yes"); assert rc == 0 or "rolled_back" in out, (rc, out[-300:])
    assert self.safe.sha() == sha and self.ssh_with(c.DELIVERY)[0] == 0, "not as before the rotation"
    st = self.py(NEW, c.INVENTORY, c.MACHINE, c.CID); assert st == ["retired", self.fp(c.DELIVERY)], st
    said.append("interrupted at step 5 and retired: rollback removed the new key, the key file on the machine is byte for byte as before, still retired")
    self.py(EDIT_STATE, c.INVENTORY, c.MACHINE, c.CID); self.st["k2_sha"] = self.safe.sha(); self.st["k2_fp"] = self.fp(c.DELIVERY); self.must("rm -f " + keep)
    return ev("; ".join(said), limit=900)

c.Suite.ce8_poison = retired
sys.argv = ["e2e.run", "--suite", "credentials"]
runpy.run_module("e2e.run", run_name="__main__")
