#!/bin/bash
# The hw_* tools and a bound terminal through Hermes on one real machine, with the plugin of one commit. Usage: helper.sh <commit>
# HW_HOST: a Host of this computer's ssh config with a literal key file. HOROS_AGENTD_DIR: the helper build that machine runs already;
# another one is refused. The machine must be idle; its policy is put back whatever happens. Restarts its helper once.
set -u
. "$(dirname "$0")/../lib.sh"; K="$here/machine"; : "${HW_HOST:?an ssh config Host}"
D="$HOROS_OUT/helper-$1"; T=$(mktemp -d /tmp/horos-helper.XXXXXX); c=horos-hw-$$; mkdir -p "$D"
opt() { ssh -G "$HW_HOST" | awk -v k="$1" '$1==k{print $2; exit}'; }
addr=$(opt hostname); port=$(opt port); login=$(opt user); key=${HW_KEY:-$(opt identityfile)}; key=${key/#\~/$HOME}
S() { ssh -o BatchMode=yes -o ConnectTimeout=8 "$HW_HOST" "$@"; }
STATE='cd ~/.horos/agentd; sha256sum */horos-agentd hosts/*/policy.json hosts/*/version hosts/*/mode ~/.config/systemd/user/horos-agentd.service; ls -A . hosts; systemctl --user is-active horos-agentd; systemctl --user is-enabled horos-agentd'
g() { docker exec -u hermes -w /opt/hermes -e HERMES_HOME=/opt/data -e HOME=/opt/data/uh -e PYTHONPATH=/opt/hermes "$c" "$@"; }
P=/opt/hermes/.venv/bin/python3; pushed=no

finish() {
  if [ $pushed = yes ]; then
    g $P /tmp/policy_back.py box-a /tmp/policy.json > "$D/back.txt" 2>&1; echo "HELPER $(cat "$D/back.txt" | tail -1 | cut -c1-200)"
    S "$STATE" > "$D/after.txt"
    if cmp -s "$D/before.txt" "$D/after.txt"; then echo "HELPER PASS the machine is as before"; else echo "HELPER FAIL the machine differs: $(diff "$D/before.txt" "$D/after.txt" | tr '\n' ';' | cut -c1-500)"; fi
    left=$(S 'ls -d ~/horos-* /tmp/horos-ft* 2>/dev/null'); [ -z "$left" ] || echo "HELPER FAIL leftover: $left"
  fi
  docker rm -f -v "$c" >/dev/null 2>&1; rm -rf "$T"
}
trap finish EXIT

S "$STATE" > "$D/before.txt" || { echo "HELPER FAIL $HW_HOST not reachable"; exit 1; }
S 'cat ~/.horos/agentd/hosts/*/policy.json' > "$D/policy-original.json"
jobs=$(S 'p=$(systemctl --user show -p MainPID --value horos-agentd); ps --ppid $p -o pid= | wc -l')
[ "$jobs" -eq 0 ] || { echo "HELPER FAIL $HW_HOST has $jobs running jobs: not touched"; exit 1; }
own=$(shasum -a 256 "$HOROS_E2E_AGENTD_BIN" | cut -c1-64)
grep -q "^$own " "$D/before.txt" || { echo "HELPER FAIL $HW_HOST runs another helper build: not touched"; exit 1; }

git -C "$repo" archive "$1" horos | tar -x -C "$T"
docker run -d --init --name "$c" --entrypoint sleep $IMAGE infinity >/dev/null || exit 1
docker exec "$c" mkdir -p /opt/data/plugins /opt/data/uh/.ssh /opt/data/plugin-data/horos
docker cp -q "$T/horos" "$c:/opt/data/plugins/horos"; docker cp -q "$HOROS_AGENTD_DIR" "$c:/opt/data/plugin-data/horos/agentd"
docker cp -q "$key" "$c:/opt/data/uh/.ssh/key"
known=$addr; [ "$port" = 22 ] || known="[$addr]:$port"
ssh-keygen -F "$known" | grep -v '^#' > "$T/kh"; docker cp -q "$T/kh" "$c:/opt/data/uh/.ssh/known_hosts"
printf 'Host box-a\n  HostName %s\n  Port %s\n  User %s\n  IdentityFile /opt/data/uh/.ssh/key\n  IdentitiesOnly yes\n  UserKnownHostsFile /opt/data/uh/.ssh/known_hosts\n' "$addr" "$port" "$login" > "$T/cfg"; docker cp -q "$T/cfg" "$c:/opt/data/uh/.ssh/config"
printf 'plugins:\n  enabled: [horos]\n  entries:\n    horos:\n      allow_gateway_injection: true\n' > "$T/c.yaml"; docker cp -q "$T/c.yaml" "$c:/opt/data/config.yaml"
for f in tools.py terminal.py policy_back.py; do docker cp -q "$K/$f" "$c:/tmp/$f"; done; docker cp -q "$D/policy-original.json" "$c:/tmp/policy.json"
docker exec "$c" sh -c 'chown -R hermes:hermes /opt/data; chmod 700 /opt/data/uh/.ssh; chmod 600 /opt/data/uh/.ssh/*; chmod a+r /tmp/*.py /tmp/policy.json'

hostn=$(S hostname); since=$(S "date '+%F %T'")
{ g hermes hw add box-a lab ssh --type dev; g hermes hw console box-a --kind ssh --ssh-alias box-a; g hermes hw contact box-a on-request; } > "$D/push.txt" 2>&1
pushed=yes; g hermes hw agent install box-a --yes >> "$D/push.txt" 2>&1
grep -q '^installed.*user unit' "$D/push.txt" && echo "HELPER PASS installed as the login's own service" || { echo "HELPER FAIL install: $(tail -2 "$D/push.txt" | cut -c1-400)"; exit 1; }

# The restart cut the machine's own gateway off. One that monitors the machine is back within seconds and puts its own policy in
# force: test only after that. One that only used it for a tool call comes back with its next call.
want=$(python3 -I -c 'import json,sys; sys.path[:0]=sys.argv[2:4]; from horos.agent_policy import policy_sha256; print(policy_sha256(json.load(open(sys.argv[1]))))' "$D/policy-original.json" "$T" "$HOROS_SDK")
back=no
for _ in $(seq 24); do
  S 'tail -n 600 ~/.horos/agentd/hosts/*/log/agentd.jsonl' | awk -v w="$want" '/"event":"start"/{s=0} /"event":"policy_change"/&&index($0,w){s=1} END{exit !s}' && { back=yes; break; }
  sleep 5
done
echo "HELPER the machine's own gateway reconnected by itself: $back"

g $P /tmp/tools.py box-a "$hostn" > "$D/tools.txt" 2>&1
echo "HELPER tools: $(grep -c '^PASS' "$D/tools.txt") pass, $(grep -E '^(RESULT|FAIL|Traceback)' "$D/tools.txt" | cut -c1-300 | tr '\n' ';')"
g hermes hw bind default box-a >/dev/null 2>&1; g env -u HERMES_WRITE_SAFE_ROOT $P /tmp/terminal.py box-a "$hostn" "$login" > "$D/terminal.txt" 2>&1; g hermes hw unbind default >/dev/null 2>&1
echo "HELPER terminal: $(grep -c '^PASS' "$D/terminal.txt") pass, $(grep -E '^(RESULT|FAIL|Traceback)' "$D/terminal.txt" | cut -c1-300 | tr '\n' ';')"

g hermes hw perm set default --machine box-a --deny exec >/dev/null 2>&1
call='import json,logging,sys;logging.disable(logging.CRITICAL)
from hermes_cli.plugins import get_plugin_manager
from tools.registry import registry
get_plugin_manager().discover_and_load();print(registry.dispatch(sys.argv[1],json.loads(sys.argv[2])))'
no=$(g $P -c "$call" hw_exec '{"machine":"box-a","argv":["hostname"]}' 2>&1 | tail -1); yes=$(g $P -c "$call" hw_stats '{"machine":"box-a"}' 2>&1 | tail -1)
g hermes hw perm rm default >/dev/null 2>&1; again=$(g $P -c "$call" hw_exec '{"machine":"box-a","argv":["hostname"]}' 2>&1 | tail -1)
case "$no" in *"does not have the exec permission"*) echo "HELPER PASS exec denied by the agent's permission" ;; *) echo "HELPER FAIL exec not denied: ${no:0:300}" ;; esac
case "$yes" in *load*) echo "HELPER PASS stats still allowed" ;; *) echo "HELPER FAIL stats: ${yes:0:300}" ;; esac
case "$again" in *"$hostn"*) echo "HELPER PASS exec works again once the permission is removed" ;; *) echo "HELPER FAIL exec after removal: ${again:0:300}" ;; esac
n=$(S "sudo -n journalctl _COMM=sudo --since '$since' --no-pager -o cat | grep -o 'COMMAND=.*' | grep -vE 'journalctl|/true\$' | wc -l; ls /etc/systemd/system | grep -ci horos" | tr '\n' ' ')
echo "HELPER sudo uses and system units since the start: $n"
