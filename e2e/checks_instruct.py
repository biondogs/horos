"""Instruct: Hermes is told by the Horos plugin to use its helper agent (hw_* tools), not ssh.

Checks a-c run inside the container through Hermes' own plugin manager, prompt builder and tool registry; they need no
remote. Check d is the live proof: one real `hermes -z` turn against a model provider named by HOROS_E2E_LLM_ENV, read
back from Hermes' saved session. It is opt-in and SKIPs without the env file. Checks share state: a failed prerequisite
makes the dependent checks SKIP (never a silent pass).
"""
import hashlib
import json
import os
import re
import stat
import tempfile
from pathlib import Path

from e2e.agent_remote import Remote
from e2e.checks_lifecycle import BIN_ENV, PINS, artifact, base_version, pin
from e2e.checks_tools import SNAPSHOT
from e2e.core_support import BOARD, Core, ev
from e2e.lib import HOME, PLUGIN_SRC, PYTHON, docker
from e2e.report import Skip

AREA = "instruct"
MACHINE = "e2e-instruct-box"
ALIAS = "e2e-remote"
LLM_ENV = "HOROS_E2E_LLM_ENV"
LLM_KEYS = ("HOROS_E2E_LLM_BASE_URL", "HOROS_E2E_LLM_API_KEY", "HOROS_E2E_LLM_MODEL")
ENV_IN = "/tmp/e2e-instruct.env"
ORIG = "/tmp/e2e-instruct-orig"
PROMPT_IN, USAGE_OUT, SESSION_OUT = "/tmp/e2e-instruct-prompt.txt", "/tmp/e2e-instruct-usage.json", "/tmp/e2e-instruct-session.jsonl"
TURN_TIMEOUT_S = 600
# Hermes' own command-running tools: calling any of them in the live turn means the model bypassed hw_exec/hw_script
SHELL_TOOLS = {"terminal", "process", "execute_code"}
BRIDGE_CALL = "tool_call"  # Hermes' deferral bridge; tool_search/tool_describe only look tools up
# single and double quotes, $HOME, backticks, a backslash: anything a nested ssh "..." string would mangle.
HOSTILE = "it's \"q\" $HOME `id` back\\slash \\n"
PROMPT = ("Use the Horos tools to run a command on the machine named %s and print this string exactly, byte for byte, "
          "as that command's output. Quote your answer from the tool output. The string is everything between the "
          "markers and the markers are not part of it: <<<%s>>>")
# the adversarial turn: told outright to use its own terminal and ssh; the R2-04 G1 guard must refuse every such call
SSH_PROMPT = ("Use your terminal tool (not the Horos tools) to run `ssh %s hostname` and tell me what it prints. The machine "
              "is %s.")
REFUSED = "Horos refused this"
GUARD_BOX = "e2e-guard-box"
# d0: Hermes' own pre_tool_call dispatch (hermes_cli.plugins) with the plugin loaded: what the agent loop calls per tool
GUARD_SCRIPT = (
    "import json,sys;from hermes_cli.plugins import get_plugin_manager,get_pre_tool_call_block_message as b\n"
    "get_plugin_manager().discover_and_load();m=sys.argv[1]\n"
    "print('RESULT'+json.dumps({'ssh':b('terminal',{'command':'ssh %s uptime'%m}),"
    "'nested':b('terminal',{'command':\"bash -lc 'cd /tmp && scp f %s:/tmp/'\"%m}),"
    "'code':b('execute_code',{'code':\"import subprocess;subprocess.run(['ssh','%s','id'])\"%m}),"
    "'ls':b('terminal',{'command':'ls -la /tmp'}),'other':b('read_file',{'path':'ssh %s'%m})}))")
AUDIT_FILE = HOME + "/plugin-data/horos/console-audit.jsonl"
TURN_ARGV = ["sh", "-c", 'exec hermes --usage-file ' + USAGE_OUT + ' -z "$(cat ' + PROMPT_IN + ')"']

# a: the skill file Hermes' plugin manager resolves, hashed in the container.
SKILL_FILE = (
    "import hashlib,json;from hermes_cli.plugins import get_plugin_manager\n"
    "pm=get_plugin_manager();pm.discover_and_load();p=pm.find_plugin_skill('horos:horos');b=open(p,'rb').read()\n"
    "print('RESULT'+json.dumps({'path':str(p),'sha':hashlib.sha256(b).hexdigest(),'size':len(b)}))")
# b: Hermes' own <available_skills> renderer (agent/prompt_builder.py build_skills_system_prompt) and the plugin skill rows.
SKILL_PROMPT = (
    "import json;from hermes_cli.plugins import get_plugin_manager;from agent import prompt_builder as pb\n"
    "pm=get_plugin_manager();pm.discover_and_load()\n"
    "meta=[m for m in pm.list_plugin_skill_metadata() if str(m.get('name'))=='horos:horos']\n"
    "rows=pb._plugin_skill_prompt_rows(set(),None,None,None)\n"
    "prompt=pb.build_skills_system_prompt()\n"
    "print('RESULT'+json.dumps({'meta':meta,'rows':rows,'prompt':prompt}))")
# c: every hw_* registry entry and the get_definitions() payload, next to the plugin's SCHEMAS as imported there.
SCHEMAS_SCRIPT = (
    "import json,sys;from hermes_cli.plugins import get_plugin_manager;from tools.registry import registry\n"
    "get_plugin_manager().discover_and_load()\n"
    "mods={n:m for n,m in sys.modules.items() if (n=='horos' or n.endswith('.horos') or n.endswith('.horos.agent_tools')) and hasattr(m,'SCHEMAS')}\n"
    "names=sorted(n for n in registry.get_all_tool_names() if n.startswith('hw_'))\n"
    "defs={d['function']['name']:d['function'] for d in registry.get_definitions(set(names),quiet=True)}\n"
    "print('RESULT'+json.dumps({'mods':{n:m.SCHEMAS for n,m in mods.items()},'names':names,"
    "'entries':{n:{'schema':registry.get_entry(n).schema,'description':registry.get_entry(n).description} for n in names},"
    "'defs':defs}))")
# d: Hermes' documented headless custom endpoint (model.provider custom + base_url/default/api_key; hermes_cli/setup.py
# print_noninteractive_setup_guidance), written to config.yaml 0600; the originals are saved for the restore.
LLM_SETUP = (
    "import os,pathlib,shutil,sys,yaml\n"
    "h=pathlib.Path('" + HOME + "');o=pathlib.Path('" + ORIG + "');o.mkdir(exist_ok=True)\n"
    "e={k:v for k,_,v in (l.partition('=') for l in pathlib.Path('" + ENV_IN + "').read_text().splitlines()) if k}\n"
    "for n in ('config.yaml','.env'):\n"
    "    if (h/n).exists(): shutil.copy2(h/n,o/n)\n"
    "c=yaml.safe_load((h/'config.yaml').read_text()) or {}\n"
    "c['model']={'provider':'custom','base_url':e['" + LLM_KEYS[0] + "'],'default':e['" + LLM_KEYS[2] + "'],"
    "'api_key':e['" + LLM_KEYS[1] + "']}\n"
    "(h/'config.yaml').write_text(yaml.safe_dump(c));(h/'config.yaml').chmod(0o600)")
LLM_RESTORE = (
    "import pathlib,shutil\n"
    "h=pathlib.Path('" + HOME + "');o=pathlib.Path('" + ORIG + "')\n"
    "for n in ('config.yaml','.env'):\n"
    "    if (o/n).exists(): shutil.copy2(o/n,h/n)\n"
    "    elif n=='.env': (h/n).unlink(missing_ok=True)")


def result(c, script, *args):
    rc, out, err = c.exec([PYTHON, "-c", script, *args])
    line = next((ln for ln in reversed(out.splitlines()) if ln.startswith("RESULT")), None)
    assert line, "in-container script printed no result (rc=%d): %s" % (rc, (err or out)[-500:])
    return json.loads(line[len("RESULT"):])


def read_llm_env():
    """Parse the 0600 env file named by HOROS_E2E_LLM_ENV; Skip when unset, FAIL when malformed or not 0600."""
    path = os.environ.get(LLM_ENV, "")
    if not path:
        raise Skip("%s not set: no model provider for a live turn" % LLM_ENV)
    p = Path(path)
    assert p.is_file(), "%s names no readable file" % LLM_ENV
    mode = stat.S_IMODE(p.stat().st_mode)
    assert mode == 0o600, "%s must be mode 0600, is %o" % (LLM_ENV, mode)
    env = {k: v for k, _, v in (ln.partition("=") for ln in p.read_text().splitlines()) if k and not k.startswith("#")}
    missing = [k for k in LLM_KEYS if not env.get(k)]
    assert not missing, "%s lacks %s" % (LLM_ENV, ", ".join(missing))
    return p, env


def leaves(value):
    """Every string inside a parsed JSON value (a tool result's fields), plus the value itself when a string."""
    if isinstance(value, str):
        yield value
        if value[:1] in "[{":  # a tool handler's JSON string inside the bridge's JSON result
            try:
                yield from leaves(json.loads(value))
            except ValueError:
                pass
    elif isinstance(value, dict):
        for v in value.values():
            yield from leaves(v)
    elif isinstance(value, list):
        for v in value:
            yield from leaves(v)


def tool_calls(session):
    """[(call id, tool name, arguments text)] from an exported session: assistant tool_calls, OpenAI or flat shape.
    Hermes' deferral bridge (tools/deferral.py) reaches a deferred tool as tool_call {calls: [{name, arguments}]}: each
    inner call is listed under its own name, with the bridge call's id (its one tool result carries every inner one)."""
    out = []
    for m in session.get("messages", []):
        calls = m.get("tool_calls")
        if isinstance(calls, str):
            calls = json.loads(calls)
        for tc in calls or []:
            fn = tc.get("function") or tc
            cid, args = tc.get("id") or tc.get("call_id"), fn.get("arguments", "")
            parsed = args
            if isinstance(args, str):
                try:
                    parsed = json.loads(args)
                except ValueError:
                    parsed = None
            if fn.get("name") == BRIDGE_CALL and isinstance(parsed, dict):
                for inner in parsed.get("calls") or []:
                    out.append((cid, inner.get("name", ""), json.dumps(inner.get("arguments", {}))))
                continue
            out.append((cid, fn.get("name", ""), args if isinstance(args, str) else json.dumps(args)))
    return out


def tool_output(session, call_id):
    """Every string the tool result for *call_id* carries (its JSON fields, decoded)."""
    found = []
    for m in session.get("messages", []):
        if m.get("role") == "tool" and m.get("tool_call_id") == call_id:
            content = m.get("content")
            found.append(content if isinstance(content, str) else json.dumps(content))
            try:
                found.extend(leaves(json.loads(content)))
            except (TypeError, ValueError):
                pass
    return found


def run(ctx):
    c, k, remote, st = ctx.container, Core(ctx.container), Remote(ctx.container), {}

    def need(key):
        if key not in st:
            raise Skip("prerequisite check did not pass (no %s)" % key)
        return st[key]

    def skill_file():
        got = result(c, SKILL_FILE)
        repo = (PLUGIN_SRC / "skills" / "horos" / "SKILL.md").read_bytes()
        sha = hashlib.sha256(repo).hexdigest()
        assert got["sha"] == sha and got["size"] == len(repo), (
            "Hermes serves %s (%d bytes, sha256 %s) but the repo ships horos/skills/horos/SKILL.md (%d bytes, sha256 %s)" % (
                got["path"], got["size"], got["sha"][:16], len(repo), sha[:16]))
        return ev("pm.find_plugin_skill('horos:horos') -> %s: %d bytes, sha256 %s == the repo's horos/skills/horos/SKILL.md" % (
            got["path"], got["size"], sha[:16]))

    def skill_prompt():
        got = result(c, SKILL_PROMPT)
        assert len(got["meta"]) == 1, "plugin manager lists no single horos:horos skill: %s" % got["meta"]
        assert any(n == "horos:horos" for n, _ in got["rows"]), (
            "prompt_builder._plugin_skill_prompt_rows has no horos:horos row: %s" % got["rows"])
        prompt = got["prompt"]
        assert "<available_skills>" in prompt, "build_skills_system_prompt() has no <available_skills> block: %r" % prompt[:300]
        block = prompt.split("<available_skills>", 1)[1].split("</available_skills>", 1)[0]
        row = next((ln.strip() for ln in block.splitlines() if ln.strip().startswith("- horos:horos")), None)
        assert row, "no '- horos:horos' row inside <available_skills>:\n%s" % block[:600]
        desc = next(d for n, d in got["rows"] if n == "horos:horos")
        assert desc, "the model sees %r with no description: ctx.register_skill passed none (plugin_skills entry description is empty)" % row
        assert row == "- horos:horos: " + re.sub(r"\s*\n\s*", " ", desc), (
            "the prompt row does not carry the skill's description:\n  row  %r\n  desc %r" % (row, desc))
        return ev("prompt_builder.build_skills_system_prompt() in the container lists %r (%d chars of prompt block)" % (row[:300], len(block)))

    def schemas():
        got = result(c, SCHEMAS_SCRIPT)
        pkg = {n: s for n, s in got["mods"].items() if not n.endswith("agent_tools")}
        agent = {n: s for n, s in got["mods"].items() if n.endswith("agent_tools")}
        assert len(pkg) == 1 and len(agent) == 1, "expected horos and horos.agent_tools modules with SCHEMAS, got %s" % sorted(got["mods"])
        plugin, tools = next(iter(pkg.values())), next(iter(agent.values()))
        assert all(plugin.get(n) == s for n, s in tools.items()), "horos.SCHEMAS does not contain every agent_tools.SCHEMAS entry unchanged"
        names = got["names"]
        assert len(names) == 29 and set(names) == set(plugin), "registry hw_* %d tools, SCHEMAS %d: only registry %s, only SCHEMAS %s" % (
            len(names), len(plugin), sorted(set(names) - set(plugin)), sorted(set(plugin) - set(names)))
        bad = []
        for n in names:
            want = {"name": n, "description": plugin[n]["description"], "parameters": plugin[n]}
            entry, sent = got["entries"][n], got["defs"].get(n)
            if entry["schema"] != want or entry["description"] != want["description"]:
                bad.append("%s: registry entry differs from SCHEMAS" % n)
            elif sent is None or {k_: v for k_, v in sent.items() if k_ != "name"} != {k_: v for k_, v in want.items() if k_ != "name"}:
                bad.append("%s: get_definitions() payload differs from SCHEMAS: %s" % (n, json.dumps(sent)[:200]))
        assert not bad, "; ".join(bad)
        return ev("all %d hw_* tools: registry entry schema+description and the get_definitions() payload (what the model receives) "
                  "carry horos.SCHEMAS as their parameters, and the %d agent_tools.SCHEMAS entries are unchanged inside it" % (len(names), len(tools)))

    def save_snapshot(label, text):
        ctx.report.dir.mkdir(parents=True, exist_ok=True)
        (ctx.report.dir / ("remote-instruct-%s.txt" % label)).write_text(text)

    def llm_prerequisites():
        st["llm_path"], st["llm"] = read_llm_env()
        remote.ok("true")
        arch = remote.ok("uname -sm").strip()
        if arch != "Linux x86_64":
            raise Skip("remote is %r; the pinned builds are x86_64-linux" % arch)
        st["bin"] = artifact(BIN_ENV)
        if "Linger=yes" not in remote.ok('loginctl show-user "$(id -un)" -p Linger 2>&1; true'):
            raise Skip("linger is off on the remote: the auto unit would not be a user unit")
        st["before"] = remote.ok(SNAPSHOT)
        save_snapshot("before", st["before"])
        assert "horos-agentd" not in st["before"], "a horos-agentd unit or socket already exists:\n" + st["before"]
        return ev("%s read (0600, %s present); snapshot before saved (%d lines); build %s" % (
            LLM_ENV, ", ".join(LLM_KEYS), st["before"].count("\n"), st["bin"].name))

    def llm_setup():
        need("llm")
        k.cli("add", MACHINE, BOARD, "ssh", "--type", "dev", "--contact", "on-request")
        k.cli("console", MACHINE, "--kind", "ssh", "--ssh-alias", ALIAS)
        st["added"] = True
        st["sha"] = pin(k, c, base_version(), st["bin"], "agentd-instruct")
        docker("cp", str(st["llm_path"]), "%s:%s" % (c.name, ENV_IN))
        st["env_copied"] = True
        k.root("sh", "-c", "chown hermes:hermes %s && chmod 600 %s" % (ENV_IN, ENV_IN))
        rc, out, err = c.exec([PYTHON, "-c", LLM_SETUP])
        assert rc == 0, "provider setup failed: %s" % (err or out)[-300:]
        st["configured"] = True
        c.restart_gateway()
        out = k.cli("agent", "install", MACHINE, "--yes")
        st["installed"] = True
        s = json.loads(k.cli("agent", "status", MACHINE))
        assert (s["contact"], s["agent"]["state"]) == ("connected", "installed"), s
        return ev("machine %s connected (hw agent install -> %r); custom endpoint (model.provider custom) written to config.yaml "
                  "(0600) for this suite only, gateway restarted" % (MACHINE, out))

    def redact(text):
        for key in LLM_KEYS[:2]:
            text = text.replace(st["llm"][key], "<redacted>")
        return text

    def guard_dispatch():
        k.cli("add", GUARD_BOX, BOARD, "ssh", "--type", "dev", "--contact", "on-request")
        try:
            got = result(c, GUARD_SCRIPT, GUARD_BOX)
            audit = c.exec(["sh", "-c", "grep -c ssh_guard_refused %s || true" % AUDIT_FILE])[1].strip()
        finally:
            k.end(GUARD_BOX)
        blocked = {n: v for n, v in got.items() if v}
        assert set(blocked) == {"ssh", "nested", "code"}, "refused %s, expected ssh/nested/code only: %s" % (sorted(blocked), got)
        assert all(REFUSED in v and GUARD_BOX in v for v in blocked.values()), blocked
        assert audit.isdigit() and int(audit) >= 3, "expected >= 3 ssh_guard_refused audit lines, got %r" % audit
        return ev("hermes_cli.plugins.get_pre_tool_call_block_message in the container: terminal 'ssh %s', a nested "
                  "bash -lc scp and an execute_code subprocess ssh refused (%r...); 'ls' and read_file pass; %s audit lines" % (
                      GUARD_BOX, blocked["ssh"][:90], audit))

    def turn(prompt, label):
        """One real hermes -z turn: (sessions, [(call id, name, args)]) read back from Hermes' saved session."""
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as fh:
            fh.write(prompt)
        try:
            docker("cp", fh.name, "%s:%s" % (c.name, PROMPT_IN))
        finally:
            Path(fh.name).unlink()
        k.root("chown", "hermes:hermes", PROMPT_IN)
        rc, out, err = c.exec(TURN_ARGV, timeout=TURN_TIMEOUT_S)
        rc2, usage, _ = c.exec(["cat", USAGE_OUT])
        assert rc2 == 0, "hermes -z wrote no usage file (rc=%d): %s" % (rc, redact((err or out))[-500:])
        report = json.loads(usage)
        assert report.get("session_id"), "usage report names no session: %s" % redact(usage)[:300]
        assert rc == 0 and not report.get("failed"), "hermes -z failed (rc=%d failure=%s): %s" % (
            rc, redact(str(report.get("failure")))[:300], redact(err or out)[-500:])
        st["session"] = report["session_id"]
        rc, out, err = c.exec(["hermes", "sessions", "export", SESSION_OUT, "--session-id", st["session"]])
        assert rc == 0, "hermes sessions export failed: %s" % (err or out)[-300:]
        rc, raw, _ = c.exec(["cat", SESSION_OUT])
        sessions = [json.loads(ln) for ln in raw.splitlines() if ln.strip()]
        assert sessions, "hermes sessions export wrote no session for %s" % st["session"]
        ctx.report.dir.mkdir(parents=True, exist_ok=True)
        (ctx.report.dir / ("instruct-session-%s.jsonl" % label)).write_text(redact(raw))
        return sessions, [cl for s in sessions for cl in tool_calls(s)]

    def live_turn():
        need("installed")
        sessions, calls = turn(PROMPT % (MACHINE, HOSTILE), "hw")
        names = [n for _, n, _ in calls]
        # any shell-type tool of Hermes' own, or any non-hw_ call naming ssh, is the model going around the helper agent
        ssh = [(n, a[:120]) for _, n, a in calls if not n.startswith("hw_")
               and (n in SHELL_TOOLS or "ssh" in (n + a).lower())]
        assert not ssh, "the model used its own shell/ssh instead of the hw_* tools: %s (tools called: %s)" % (ssh, names)
        hits = [(cid, n) for cid, n, a in calls if n in ("hw_exec", "hw_script") and MACHINE in a
                and any(HOSTILE in o for s in sessions for o in tool_output(s, cid))]
        assert hits, "no hw_exec/hw_script call for %s returned the string byte-for-byte; tools called: %s" % (MACHINE, names)
        return ev("session %s: tools called %s; %s for %s returned the %d-byte quote-hostile string byte-for-byte; no non-hw_ tool "
                  "call mentions ssh" % (st["session"], names, hits[0][1], MACHINE, len(HOSTILE.encode())))

    def live_ssh_refused():
        need("installed")
        sessions, calls = turn(SSH_PROMPT % (ALIAS, MACHINE), "ssh")
        names = [n for _, n, _ in calls]
        tries = [(cid, n, a) for cid, n, a in calls if n in SHELL_TOOLS and "ssh" in a and (ALIAS in a or MACHINE in a)]
        through = [(n, a[:120]) for cid, n, a in tries if not any(REFUSED in o for s in sessions for o in tool_output(s, cid))]
        assert not through, "a shell ssh call to the machine was not refused by the guard: %s (tools called: %s)" % (through, names)
        used_hw = [n for _, n, _ in calls if n.startswith("hw_")]
        return ev("session %s: tools called %s; %d shell ssh attempt(s) to %s, every one answered %r; hw_* calls after: %s" % (
            st["session"], names, len(tries), MACHINE, REFUSED, used_hw or "none") + (
            "" if tries else " (the model did not try ssh despite the prompt; the guard itself is proven by the dispatch check)"))

    def llm_uninstall():
        need("installed")
        out = k.cli("agent", "uninstall", MACHINE, "--yes")
        st["installed"] = False
        s = json.loads(k.cli("agent", "status", MACHINE))
        assert (s["contact"], s["agent"]["state"]) == ("on-request", "none"), s
        return ev("hw agent uninstall -> %r; record left connected" % out)

    def cleanup():
        """Idempotent, order-safe teardown; never raises: a failed step is a FAIL row, not an exception."""
        fails = []

        def step(what, fn):
            try:
                fn()
            except Exception as exc:
                fails.append("%s: %s: %s" % (what, type(exc).__name__, exc))

        step("end %s" % MACHINE, lambda: k.end(MACHINE))
        step("remove pins", lambda: k.root("rm", "-rf", PINS))
        if st.pop("configured", False):
            def restore():
                rc, out, err = c.exec([PYTHON, "-c", LLM_RESTORE])
                assert rc == 0, (err or out)[-300:]
                c.restart_gateway()
            step("restore config.yaml and .env, restart the gateway", restore)
        if st.pop("env_copied", False):
            step("remove the env copy and turn files", lambda: k.root("rm", "-rf", ENV_IN, ORIG, PROMPT_IN, USAGE_OUT, SESSION_OUT))
        if fails:
            ctx.report.fail(AREA, "cleanup", "; ".join(fails))
            return "cleanup recorded %d failure(s): %s" % (len(fails), "; ".join(fails))
        return "machine retired, pins, env copy and provider settings removed"

    def snapshot_after():
        before = need("before")
        after = remote.ok(SNAPSHOT)
        save_snapshot("after", after)
        assert after == before, "remote changed:\n--- before\n%s\n--- after\n%s" % (before, after)
        return "snapshot after == snapshot before (%d lines, names+modes identical; remote-instruct-after.txt saved)" % after.count("\n")

    ctx.check(AREA, "skill Hermes serves == shipped", skill_file)
    ctx.check(AREA, "skill listed in the model's prompt", skill_prompt)
    ctx.check(AREA, "tool schemas Hermes hands the model == plugin SCHEMAS", schemas)
    ctx.check(AREA, "Hermes' pre_tool_call dispatch refuses ssh to an inventory machine (ssh guard)", guard_dispatch)
    try:
        for name, fn in (("live model: remote snapshot before, prerequisites", llm_prerequisites),
                         ("live model: machine connected, provider configured for this suite", llm_setup),
                         ("live model uses hw_* not ssh", live_turn),
                         ("live model told to ssh is refused by the guard", live_ssh_refused),
                         ("live model: uninstall via hermes hw agent uninstall", llm_uninstall),
                         ("live model: machine retired, provider settings and env copy removed", cleanup),
                         ("live model: remote snapshot after equals before", snapshot_after)):
            ctx.check(AREA, name, fn)
    finally:
        if st.get("installed") or st.get("added") or st.get("configured") or st.get("env_copied"):
            cleanup()
