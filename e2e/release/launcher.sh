#!/bin/bash
# Upgrade of a gateway that 2.4.1 ran as the named profile "work", then the official validation. Usage: launcher.sh <commit> <output file>
set -eu
to=$1; out=$2; . "$(dirname "$0")/lib.sh"; c=horos-rv-launcher-$$; t=$(mktemp -d /tmp/hrv.XXXXXX)
mkdir -p "$(dirname "$out")"
trap 'docker rm -f -v "$c" >/dev/null 2>&1 || true; rm -rf "$t"' EXIT
h() { home=$1; shift; docker exec -u hermes -w /opt/hermes -e HERMES_HOME="$home" -e HOME=/opt/data/uh -e PYTHONPATH=/opt/hermes "$c" "$@"; }
put() {
  rm -rf "$t/horos"; git -C "$repo" archive "$1" horos | tar -x -C "$t"
  for d in /opt/data /opt/data/profiles/work; do
    docker exec "$c" sh -c "mkdir -p $d/plugins && rm -rf $d/plugins/horos"; docker cp -q "$t/horos" "$c:$d/plugins/horos"
  done
  docker exec "$c" chown -R hermes:hermes /opt/data
}
cat > "$t/probe.py" <<'E'
import hashlib, json, logging, sys
from pathlib import Path
logging.disable(logging.CRITICAL)
from gateway.run import _profile_runtime_scope
from hermes_cli.plugins import get_plugin_manager
from tools.registry import registry
root, work = Path("/opt/data"), Path("/opt/data/profiles/work")
old = work / "plugin-data" / "horos" / "inventory.yaml"
before = hashlib.sha256(old.read_bytes()).hexdigest()
def tool(home, name, **args):
    with _profile_runtime_scope(home):
        get_plugin_manager().discover_and_load()
        res = registry.dispatch(name, args)
    return res if isinstance(res, str) else json.dumps(res)
def ok(name, cond, got): print("PASS" if cond else "FAIL", name, "" if cond else got[:500])
own, listed, called = tool(work, "hw_list"), tool(root, "hw_list"), tool(root, "hw_stats", machine="work-box")
ok("the profile that started the gateway keeps its machine", "work-box" in own, own)
ok("the default profile is told where the old inventory is", str(old) in listed, listed)
ok("so is an agent that calls a machine directly", str(old) in called, called)
ok("the hint names no machine of the other profile", "work-box" not in listed, listed)
ok("the old inventory is unchanged", hashlib.sha256(old.read_bytes()).hexdigest() == before, "")
print("MESSAGE", listed)
E
docker run -d --init --name "$c" --entrypoint sleep $IMAGE infinity >/dev/null
docker exec "$c" mkdir -p /opt/data/plugins /opt/data/uh
printf 'plugins:\n  enabled: [horos]\n' > "$t/config.yaml"; docker cp -q "$t/config.yaml" "$c:/opt/data/config.yaml"
docker exec "$c" chown -R hermes:hermes /opt/data
h /opt/data hermes profile create work --clone --no-alias >/dev/null
put v2.4.1
h /opt/data/profiles/work hermes hw add work-box lab none --type dev >/dev/null
put "$to"
docker cp -q "$t/probe.py" "$c:/tmp/probe.py"
{
  h /opt/data/profiles/work /opt/hermes/.venv/bin/python3 /tmp/probe.py || echo "FAIL probe ended with an error"
  docker exec "$c" sh -c 'mkdir -p /tmp/v && rm -rf /tmp/v/horos && cp -r /opt/data/plugins/horos /tmp/v/horos && chown -R hermes:hermes /tmp/v'
  if h /opt/data hermes plugins validate /tmp/v/horos --require-sdk --install-deps > "$t/validate.txt" 2>&1; then echo "PASS official validation"; else echo "FAIL official validation"; fi
  cat "$t/validate.txt"
} > "$out" 2>&1
echo "LAUNCHER $to pass $(grep -c '^PASS' "$out") fail $(grep -c '^FAIL' "$out")"
