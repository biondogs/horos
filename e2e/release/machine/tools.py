"""Every hw_* tool (hw_oob_* apart) through Hermes' registry on a real machine: tools.py <machine> <its hostname>. Run by helper.sh."""

import base64,copy,json,logging,sys,threading,time
logging.disable(logging.CRITICAL)
from hermes_cli.plugins import get_plugin_manager
from tools.registry import registry
get_plugin_manager().discover_and_load(); import tools.terminal_tool
mod=lambda n:[v for k,v in sys.modules.items() if k.endswith("horos."+n)][-1]
box,host=sys.argv[1:3]; D="~/horos-full-test"; used=set(); bad=0
def raw(n,**a):
    used.add(n); r=registry.dispatch(n,a); return json.loads(r) if isinstance(r,str) else r
def call(n,**a): return raw(n,machine=box,**a)
def ok(name,cond,got=""):
    global bad; bad+=not cond; print("PASS" if cond else "FAIL",box,name,"" if cond else str(got)[:400],flush=True)
def J(x): return json.dumps(x)
def par(fs):
    out=[None]*len(fs); go=threading.Barrier(len(fs))
    def w(i): go.wait(); t=time.time(); out[i]=(fs[i](),time.time()-t)
    T=[threading.Thread(target=w,args=(i,)) for i in range(len(fs))]; [t.start() for t in T]; [t.join() for t in T]; return out
# commands
r=call("hw_exec",argv=["sh","-c",'hostname; printf "[%s]" "$1" "$K"; cat; pwd; exit 3',"x","a 'b' $HOME"],env={"K":"v w"},stdin="in\n",cwd="/tmp"); ok("hw_exec: right machine, exact arguments, exit code",r.get("exit_code")==3 and r["stdout"]==host+"\n[a 'b' $HOME][v w]in\n/tmp\n",r)
r=call("hw_script",body="echo out $1; echo err >&2; exit 4",args=["one"]); ok("hw_script",(r.get("stdout"),r.get("stderr"),r.get("exit_code"))==("out one\n","err\n",4),r)
r=call("hw_exec",argv=["sleep","30"],timeout_s=2); ok("hw_exec: time limit","error" in r and "timeout" in J(r),r)
# files
r=call("hw_write",path=D+"/f.txt",content="one\ntwo\n",create_dirs=True,mode=384); ok("hw_write","sha256" in r,r); sha=r.get("sha256")
r=call("hw_read",path=D+"/f.txt"); ok("hw_read",r.get("text")=="one\ntwo\n",r)
r=call("hw_patch",path=D+"/f.txt",edits=[{"old":"two","new":"TWO"}],if_sha256=sha); ok("hw_patch",r.get("applied")==1,r)
r=call("hw_patch",path=D+"/f.txt",edits=[{"old":"one","new":"x"}],if_sha256=sha); ok("hw_patch: refuses a file changed meanwhile",r.get("code")=="conflict",r)
r=call("hw_ls",path=D); ok("hw_ls","f.txt" in J(r),r)
r=call("hw_search",path=D,regex="TW."); ok("hw_search","f.txt" in J(r) and "TWO" in J(r),r)
blob=bytes(range(256))*2000; r=call("hw_write",path=D+"/b.bin",content_b64=base64.b64encode(blob).decode()); q=call("hw_exec",argv=["sh","-c","sha256sum ~/horos-full-test/b.bin"]); import hashlib; ok("binary file arrives exactly",hashlib.sha256(blob).hexdigest() in q.get("stdout",""),(r,q))
r=call("hw_read",path="~/.ssh/authorized_keys"); ok("policy: keys stay unreadable","error" in r and "text" not in r,r)
r=call("hw_write",path="/etc/horos-full-test",content="x"); ok("policy: no write outside the allowed folders","error" in r,r)
# jobs
r=call("hw_proc_start",argv=["sh","-c","echo hi; echo oops >&2; sleep 60"],name="full-test"); h=r.get("handle"); ok("hw_proc_start",bool(h),r); time.sleep(1)
r=call("hw_proc_poll",handle=h); ok("hw_proc_poll",r.get("running") is True,r)
r=call("hw_proc_read",handle=h); e=call("hw_proc_read",handle=h,stream="stderr"); ok("hw_proc_read",r.get("text")=="hi\n" and e.get("text")=="oops\n",(r,e))
r=call("hw_proc_kill",handle=h); time.sleep(1.5); q=call("hw_proc_poll",handle=h); ok("hw_proc_kill",q.get("running") is False,(r,q))
# terminal
r=call("hw_pty_open",cols=100,rows=30,name="full-test"); s=r.get("sid"); ok("hw_pty_open",bool(s),r)
r=call("hw_pty_run",sid=s,command="cd /tmp && export Q=kept"); r=call("hw_pty_run",sid=s,command="pwd; echo $Q; false"); ok("hw_pty_run: keeps folder and variables",r.get("exit_code")==1 and "/tmp" in r["output"] and "kept" in r["output"],r)
r=call("hw_pty_send",sid=s,data="echo typed-$((40+2))\r"); time.sleep(1); q=call("hw_pty_screen",sid=s); ok("hw_pty_send and hw_pty_screen","typed-42" in J(q),(r,q))
r=call("hw_pty_close",sid=s); ok("hw_pty_close",r.get("closed") is True,r)
r=call("hw_stats"); ok("hw_stats","load" in J(r) and "mem" in J(r),r)
# at the same time
r=par([lambda i=i: call("hw_exec",argv=["sh","-c",f"sleep 2; echo {i}"]) for i in range(10)]); m=max(x[1] for x in r); ok(f"10 commands of 2 s at once, slowest {m:.1f} s",m<5 and all(x[0].get("stdout")==f"{i}\n" for i,x in enumerate(r)),r)
call("hw_script",body="cd ~/horos-full-test; seq 1 12 | sed 's/^/line/;s/$/;/' > e.txt; ln -sfn e.txt link")
par([lambda i=i: call("hw_patch",path=D+["/e.txt","/link"][i%2],edits=[{"old":f"line{i+1};","new":f"done{i+1};"}]) for i in range(12)]); r=call("hw_read",path=D+"/e.txt"); ok("12 edits of one file at once, under two names: all kept",r.get("text","").count("done")==12,r)
def long(i): return call("hw_exec",argv=["sh","-c",f"echo a{i}; sleep 26; echo z{i}; exit {5+i}"])
cli=mod("cli"); store=mod("store"); inv=store.Inventory(store.default_path()); lc=mod("agent_lifecycle"); env=lambda: lc.make_env({"user_id":"op","provider":"test"})
def edit():
    time.sleep(6); p=copy.deepcopy(inv.get(box)["agent"]["policy"]); p["limits"]["exec_timeout_s"]=555; return cli.agent_policy_set(inv,box,env(),policy=p)
r=par([lambda: long(0),lambda: long(1),edit]); ok(f"two 26 s commands at once: handles after {r[0][1]:.1f} s and {r[1][1]:.1f} s",all(x[0].get("running") and x[1]<23 for x in r[:2]),r[:2]); ok("policy changed meanwhile: pushed",r[2][0].get("pushed") is True,r[2])
time.sleep(8); q=[call("hw_proc_poll",handle=x[0].get("handle","x")) for x in r[:2]]; o=[call("hw_proc_read",handle=x[0].get("handle","x")).get("text") for x in r[:2]]; ok("their exit codes and full output",[x.get("exit_code") for x in q]==[5,6] and o==["a0\nz0\n","a1\nz1\n"],(q,o))
def enforced(): 
    with mod("agent").open_session(inv.get(box),mod("agent").BridgeEnv(env().cfg,env().aliases)) as x: return x.hello.get("policy_sha256")
want=lambda: mod("agent_policy").policy_sha256(inv.get(box)["agent"]["policy"])
ok("the machine enforces the changed policy",enforced()==want() and inv.get(box)["agent"]["policy"]["limits"]["exec_timeout_s"]==555,enforced())
# inventory tools, on a second record that reaches nothing
T=box+"-paper"; names=lambda: [m["machine"] for m in raw("hw_list")["machines"]]
r=raw("hw_add",machine=T,board="lab",access="ssh",type="dev"); ok("hw_add",T in names(),r)
rec=lambda m: inv.get(m)
def refused(label,n,keep,**a):
    was=inv.path.read_bytes(); r=raw(n,**a); ok(label+": operator only, nothing changed","hermes hw" in r.get("error","") and inv.path.read_bytes()==was,r)
refused("hw_type","hw_type",T,machine=T,type="test"); refused("hw_board","hw_board",T,machine=T,board="shelf")
refused("hw_contact raise","hw_contact",T,machine=T,contact="on-request"); refused("hw_watch on","hw_watch",T,machine=T,state="on")
inv.set_contact(T,"watched",operator=True); r=raw("hw_contact",machine=T,contact="on-request"); ok("hw_contact lowers",rec(T)["contact"]=="on-request",r)
inv.set_contact(T,"watched",operator=True); r=raw("hw_watch",machine=T,state="off"); ok("hw_watch off lowers",rec(T)["contact"]=="never",r)
r=raw("hw_lock",machine=T,lock="frozen"); ok("hw_lock freezes",rec(T)["lock"]=="frozen",r); refused("hw_lock none","hw_lock",T,machine=T,lock="none")
inv.set_lock(T,"none",operator=True)
inv.set_type(box,"staging",operator=True)
try:
    for n,a in (("hw_exec",{"argv":["id"]}),("hw_script",{"body":"id"}),("hw_write",{"path":D+"/no","content":"x"}),("hw_proc_start",{"argv":["id"]}),("hw_pty_open",{})):
        r=call(n,**a); ok(f"staging with the full policy still installed: {n} refused","error" in r,r)
    r=call("hw_stats"); ok("staging: hw_stats still answers","load" in J(r),r); r=call("hw_read",path=D+"/f.txt"); ok("staging: hw_read still answers","text" in r,r)
finally: inv.set_type(box,"dev",operator=True)
r=call("hw_exec",argv=["true"]); ok("back at dev: hw_exec works again",r.get("exit_code")==0,r)
r=raw("hw_cred_list",machine=T); ok("hw_cred_list","error" not in r,r); r=raw("hw_cred_due"); ok("hw_cred_due","error" not in r,r); r=raw("hw_cred_plan",machine=T,id="none"); ok("hw_cred_plan: names an unknown credential","error" in r,r)
r=raw("hw_report"); ok("hw_report",box in J(r),r); refused("hw_retire","hw_retire",T,machine=T); inv.retire(T); ok("operator retires",T not in names())
r=raw("hw_add",machine=box+"-paper2",board="lab",access="ssh",type="dev"); r=raw("hw_lock",machine=box+"-paper2",lock="frozen"); ok("hw_lock","frozen" in J(r),r)
call("hw_script",body="rm -rf ~/horos-full-test"); r=call("hw_ls",path=D); ok("test files removed","error" in r,r)
allt={x for x in registry.get_all_tool_names() if x.startswith("hw_") and not x.startswith("hw_oob_")}; ok(f"all {len(allt)} tools used",allt==used,allt-used); print("RESULT",box,"failed",bad)
