#!/bin/bash
# Upgrade from 2.4.1 with data, then profile isolation. Usage: profiles.sh <commit or 'none' to stay on 2.4.1> <output file>
set -eu
to=$1; out=$2; . "$(dirname "$0")/lib.sh"
c=horos-rv-profiles-$$; t=$(mktemp -d /tmp/hrv.XXXXXX); mkdir -p "$(dirname "$out")"
trap 'docker rm -f -v "$c" >/dev/null 2>&1 || true; rm -rf "$t"' EXIT
h() { docker exec -u hermes -w /opt/hermes -e HERMES_HOME=/opt/data -e HOME=/opt/data/uh -e PYTHONPATH=/opt/hermes "$c" "$@"; }
put() {
  rm -rf "$t/horos"; git -C "$repo" archive "$1" horos | tar -x -C "$t"
  for d in $(docker exec "$c" sh -c 'echo /opt/data; ls -d /opt/data/profiles/* 2>/dev/null'); do
    docker exec "$c" rm -rf "$d/plugins/horos"; docker cp -q "$t/horos" "$c:$d/plugins/horos"
  done
  docker exec "$c" chown -R hermes:hermes /opt/data
}
docker run -d --init --name "$c" --entrypoint sleep $IMAGE infinity >/dev/null
docker exec "$c" mkdir -p /opt/data/plugins /opt/data/uh
printf 'plugins:\n  enabled: [horos]\n' > "$t/config.yaml"; docker cp -q "$t/config.yaml" "$c:/opt/data/config.yaml"
put v2.4.1
h hermes hw add old-box lab none --type dev >/dev/null
for p in rv-a rv-b; do h hermes profile create "$p" --clone --no-alias >/dev/null; done
docker cp -q "$here/profiles_probe.py" "$c:/tmp/profiles_probe.py"
{
  echo "FROM 2.4.1 TO $to"
  [ "$to" = none ] || put "$to"
  h /opt/hermes/.venv/bin/python3 /tmp/profiles_probe.py isolated
  h hermes hw list
  [ "$to" = none ] || h /opt/hermes/.venv/bin/python3 /tmp/profiles_probe.py shared
} > "$out" 2>&1 || echo "PROFILES script error" >> "$out"
echo "PROFILES $to pass $(grep -c '^PASS' "$out") fail $(grep -c '^FAIL' "$out") results $(grep -c '^RESULT' "$out") $(grep -c 'script error' "$out") errors"
