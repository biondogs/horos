#!/bin/bash
# 2.5.1 with data -> the working tree -> back to 2.5.1, plus profiles.sh, launcher.sh and the official validation.
# Everything runs from a throwaway clone; the repository gets no commit. Usage: upgrade.sh <name>
set -u
. "$(dirname "$0")/lib.sh"; D="$HOROS_OUT/$1"; mkdir -p "$D"
t=$(mktemp -d /tmp/hup.XXXXXX); snap=$t/snap; c=horos-up-$$
trap 'docker rm -f -v "$c" >/dev/null 2>&1; rm -rf "$t"' EXIT
git clone -q "$repo" "$snap" || exit 2
(cd "$repo" && git ls-files -co --exclude-standard -z | while IFS= read -r -d '' f; do [ -f "$f" ] && printf '%s\0' "$f"; done | tar --null -cf - -T -) | tar -xf - -C "$snap"
git -C "$snap" add -A && git -C "$snap" -c user.name=t -c user.email=t@example.invalid commit -q -m snapshot || exit 2
new=$(git -C "$snap" rev-parse HEAD)
(cd "$snap" && find horos -type f -print0 | sort -z | xargs -0 shasum -a 256 | shasum -a 256 | cut -c1-16)
HOROS_REPO="$snap" bash "$here/profiles.sh" "$new" "$D/profiles.txt" & HOROS_REPO="$snap" bash "$here/launcher.sh" "$new" "$D/launcher.txt" &

h() { docker exec -u hermes -w /opt/hermes -e HERMES_HOME=/opt/data -e HOME=/opt/data/uh -e PYTHONPATH=/opt/hermes "$c" "$@"; }
hw() { h hermes hw "$@"; }
put() { rm -rf "$t/horos"; git -C "$snap" archive "$1" horos | tar -x -C "$t"; docker exec "$c" rm -rf /opt/data/plugins/horos
  docker cp -q "$t/horos" "$c:/opt/data/plugins/horos"; docker exec "$c" chown -R hermes:hermes /opt/data; }
ok() { if [ "$2" = "$3" ]; then echo "PASS $1"; else echo "FAIL $1: got [$2] wanted [$3]"; fi; }
has() { case "$2" in *"$3"*) echo "PASS $1" ;; *) echo "FAIL $1: [$2] lacks [$3]" ;; esac; }
inv() { docker exec "$c" sha256sum /opt/data/plugin-data/horos/inventory.yaml | cut -c1-64; }
{
  docker run -d --init --name "$c" --entrypoint sleep $IMAGE infinity >/dev/null
  docker exec "$c" mkdir -p /opt/data/plugins /opt/data/uh
  printf 'plugins:\n  enabled: [horos]\n' > "$t/config.yaml"; docker cp -q "$t/config.yaml" "$c:/opt/data/config.yaml"
  put v2.5.1
  hw add box-a lab ssh --type dev; hw notes box-a "keep me"; hw add box-b lab none --type production; hw lock box-b frozen
  hw team add ops --board lab --agent coder; hw contact box-a on-request
  list=$(hw list); teams=$(hw team list); sum=$(inv)
  put "$new"
  ok "the list is the same after the upgrade" "$(hw list)" "$list"
  ok "the teams are the same" "$(hw team list)" "$teams"
  ok "the upgrade changed no inventory byte" "$(inv)" "$sum"
  has "no agent has settings of its own yet" "$(hw perm list)" '"agents": {}'
  hw perm set default --deny exec --machine box-a
  hw oob set box-a bmc --kind redfish --url https://bmc.example.test --user horos --ref my-bmc#password
  has "a BMC is recorded" "$(hw oob show box-a)" bmc.example.test
  has "a frozen machine takes no BMC" "$(hw oob set box-b bmc --kind redfish --url https://b.example.test --user u --ref r 2>&1)" frozen
  put v2.5.1
  ok "rolled back, 2.5.1 lists the same machines" "$(hw list)" "$list"
  hw notes box-a "edited by 2.5.1"
  put "$new"
  has "the BMC outlives a rollback and an edit by 2.5.1" "$(hw oob show box-a)" bmc.example.test
  has "so do the permissions" "$(hw perm list)" '"exec": false'
} > "$D/upgrade.txt" 2>&1
wait
echo "UPGRADE pass $(grep -c '^PASS' "$D/upgrade.txt") fail $(grep -c '^FAIL' "$D/upgrade.txt") of 9"
[ -s "$D/launcher.txt" ] || echo "FAIL launcher.sh ended before its checks"
grep -hE '^(FAIL|Traceback)' "$D/upgrade.txt" "$D/profiles.txt" "$D/launcher.txt" | cut -c1-600
