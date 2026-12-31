#!/bin/bash
# The real-machine scripts against two throwaway machines on this computer: run it before helper.sh. Usage: rehearse.sh <commit>
# Needs rig.sh first. Also the only place where upgrade.py and access.py run.
set -u
. "$(dirname "$0")/../lib.sh"
sha=$(git -C "$repo" rev-parse --short "$1^{commit}") || exit 2; D="$HOROS_OUT/rehearse-$sha"; n=$$; a=horos-rig-a-$n; b=horos-rig-b-$n
gw=horos-rv-gw-$n; t=$(mktemp -d /tmp/hrv.XXXXXX); mkdir -p "$D"; rm -f "$D"/*.txt
trap 'docker rm -f -v $gw $a $b >/dev/null 2>&1; rm -rf "$t"' EXIT
g() { docker exec -u hermes -w /opt/hermes -e HERMES_HOME=/opt/data -e HOME=/opt/data/uh -e PYTHONPATH=/opt/hermes "$gw" "$@"; }
P=/opt/hermes/.venv/bin/python3
for m in $a $b; do box $m || { echo "REHEARSE no test machine"; exit 1; }; docker exec $m rm -f /home/tester/.bash_logout; done
git -C "$repo" archive "$sha" horos | tar -x -C "$t"
docker run -d --init --name $gw --entrypoint sleep $IMAGE infinity >/dev/null
docker exec $gw mkdir -p /opt/data/plugins /opt/data/uh/.ssh /opt/data/plugin-data/horos
docker cp -q "$t/horos" $gw:/opt/data/plugins/horos
docker cp -q "$HOROS_AGENTD_DIR" $gw:/opt/data/plugin-data/horos/agentd
docker cp -q "$HOROS_E2E_KEY" $gw:/opt/data/uh/.ssh/key
host() { printf 'Host %s\n  HostName %s\n  User tester\n  IdentityFile /opt/data/uh/.ssh/key\n  IdentitiesOnly yes\n  StrictHostKeyChecking accept-new\n  UserKnownHostsFile /opt/data/uh/.ssh/known_hosts\n' "$1" "$2"; }
{ host box-a "$(box_ip $a)"; host box-b "$(box_ip $b)"; } > "$t/config"; docker cp -q "$t/config" $gw:/opt/data/uh/.ssh/config
printf 'plugins:\n  enabled: [horos]\n  entries:\n    horos:\n      allow_gateway_injection: true\n' > "$t/c.yaml"; docker cp -q "$t/c.yaml" $gw:/opt/data/config.yaml
for f in tools upgrade access terminal; do docker cp -q "$here/machine/$f.py" "$gw:/tmp/$f.py"; done
docker exec $gw sh -c 'chown -R hermes:hermes /opt/data; chmod 700 /opt/data/uh/.ssh; chmod 600 /opt/data/uh/.ssh/*; chmod a+r /tmp/*.py'
for m in box-a box-b; do
  g hermes hw add $m lab ssh --type dev; g hermes hw console $m --kind ssh --ssh-alias $m; g hermes hw contact $m on-request; g hermes hw agent install $m --yes
done > "$D/push.txt" 2>&1
echo "REHEARSE push $(grep -c '^installed' "$D/push.txt")/2"
g $P /tmp/tools.py box-a $a > "$D/tools.txt" 2>&1 & g $P /tmp/upgrade.py box-b > "$D/upgrade.txt" 2>&1 & wait
g hermes hw bind default box-a > "$D/bind.txt" 2>&1
g env -u HERMES_WRITE_SAFE_ROOT $P /tmp/terminal.py box-a $a tester > "$D/terminal.txt" 2>&1; g hermes hw unbind default >> "$D/bind.txt" 2>&1
g env -u HERMES_WRITE_SAFE_ROOT $P /tmp/access.py box-a $a box-b $b > "$D/access.txt" 2>&1
for f in tools upgrade terminal access; do
  echo "REHEARSE $f pass $(grep -c '^PASS' "$D/$f.txt") fail $(grep -c '^FAIL' "$D/$f.txt") finished $(grep -c '^RESULT' "$D/$f.txt")"
  grep -hE '^(FAIL|Traceback|[A-Za-z]*Error)' "$D/$f.txt" | cut -c1-330
done
echo "REHEARSE done $sha"
