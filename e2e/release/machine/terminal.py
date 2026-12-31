"""A profile whose terminal is bound to a real machine: terminal.py <machine> <its hostname> <login>. Run by helper.sh."""

import json,logging,sys,time
logging.disable(logging.CRITICAL)
from hermes_cli.plugins import get_plugin_manager
from tools.registry import registry
get_plugin_manager().discover_and_load(); import tools.terminal_tool
try: import model_tools
except Exception as x: print('note',x)
box,host,login=sys.argv[1:4]; bad=0
def t(c,**k): r=registry.dispatch("terminal",{"command":c,**k}); return json.loads(r) if isinstance(r,str) else r
def ok(n,c,g=""):
    global bad; bad+=not c; print("PASS" if c else "FAIL",box,n,"" if c else str(g)[:400],flush=True)
r=t("hostname; id -un"); ok("Hermes' terminal runs on the machine",r.get("output","").split()[:2]==[host,login],r)
t("cd /tmp && export HT=kept"); r=t("pwd; echo $HT"); ok("terminal keeps folder and variables",r.get("output","").split()==["/tmp","kept"],r)
r=t("sleep 5; echo late; exit 7"); ok("terminal: longer command, output, exit code",r.get("exit_code")==7 and "late" in r.get("output",""),r)
w=registry.dispatch("write_file",{"path":"/tmp/horos-ft.txt","content":"from hermes\n"}); r=t("cat /tmp/horos-ft.txt; rm /tmp/horos-ft.txt"); ok("Hermes' file tool writes on the machine","from hermes" in r.get("output",""),(w,r))
import subprocess
def level(x): subprocess.run(["hermes","hw","type",box,x],check=True,capture_output=True,timeout=120)
level("staging")
try: r=t("touch /tmp/horos-ft-level; hostname"); ok("terminal: refused while the machine is staging",r.get("exit_code")==126 and "level staging" in r.get("output",""),r)
finally: level("dev")
r=t("ls /tmp/horos-ft-level; hostname"); ok("terminal: works again on dev, and nothing was written meanwhile",host in r.get("output","") and "No such file" in r.get("output",""),r)
r=registry.dispatch("hw_exec",{"machine":box,"argv":["true"]}); ok("hw_exec is refused for a profile bound to the machine","bound to" in str(r),r); print("RESULT terminal",box,"failed",bad)
