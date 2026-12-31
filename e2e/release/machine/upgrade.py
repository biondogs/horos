"""Helper upgrades with an edit or a lost connection in the middle: upgrade.py <machine>. Restarts the helper: throwaway machines or a
temporary login only."""
import copy,dataclasses,json,logging,subprocess,sys,time
sys.path.insert(0,"/opt/data/plugins"); logging.disable(logging.CRITICAL)
from horos import agent, cli, agent_policy as ap, agent_lifecycle as lc
from horos.store import Inventory, default_path
box=sys.argv[1]; inv=Inventory(default_path()); env=lambda: lc.make_env({"user_id":"op","provider":"test"}); e=env(); bad=0
def ok(n,c,g=""):
    global bad; bad+=not c; print("PASS" if c else "FAIL",box,n,"" if c else str(g)[:400],flush=True)
def sh(c): return subprocess.run(["ssh","-F",e.cfg,box,c],capture_output=True,text=True).stdout.strip()
pid=lambda: sh("systemctl --user show -p MainPID --value horos-agentd")
def enforced():
    with agent.open_session(inv.get(box),agent.BridgeEnv(e.cfg,e.aliases)) as s: return s.hello["policy_sha256"]
def limit(n):
    p=copy.deepcopy(inv.get(box)["agent"]["policy"]); p["limits"]["exec_timeout_s"]=n; return cli.agent_policy_set(inv,box,env(),policy=p)
def life(hook): 
    def ssh(argv,data=None,timeout=60): return hook(argv,lambda: e.ssh(argv,data,timeout))
    return lc.Lifecycle(inv,dataclasses.replace(e,ssh=ssh))
def good(n,secs):
    return enforced()==ap.policy_sha256(inv.get(box)["agent"]["policy"]) and inv.get(box)["agent"]["policy"]["limits"]["exec_timeout_s"]==secs
a=pid()
def edit(argv,go):
    r=go()
    if "install" in argv: limit(444)
    return r
g=life(edit).upgrade(box); ok("upgrade: new helper process, installed",g["state"]=="installed" and pid()!=a,g); ok("policy changed during the upgrade is kept and in force",good(0,444),enforced())
b=pid(); lost=[]
def before(argv,go):
    if "install" in argv and not lost: lost.append(1); raise OSError("connection lost")
    return go()
try: life(before).upgrade(box); m="no error"
except lc.LifecycleError as x: m=str(x)
ok("connection lost before the swap: helper untouched",m.endswith("connection lost") and pid()==b and inv.get(box)["agent"]["state"]=="installed",(m,pid(),b))
lost=[]
def after(argv,go):
    r=go()
    if "install" in argv and not lost: lost.append(1); raise OSError("connection lost")
    return r
try: life(after).upgrade(box); m="no error"
except lc.LifecycleError as x: m=str(x)
ok("connection lost after the swap: previous helper back and answering","previous helper is back" in m and good(0,444) and inv.get(box)["agent"]["state"]=="installed",(m,inv.get(box)["agent"]["state"]))
ok("nothing left behind",not sh("ls -d ~/.horos/agentd/previous-* ~/.horos/agentd/*/*.part 2>/dev/null"),sh("ls -R ~/.horos/agentd | head -20")); print("RESULT upgrade",box,"failed",bad)
