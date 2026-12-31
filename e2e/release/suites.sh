#!/bin/bash
# The e2e suites on a frozen copy of the working tree, four at a time, one throwaway machine each.
# Usage: suites.sh <name> [suite ...]   Needs rig.sh first. Results: $HOROS_OUT/<name>/
set -u
. "$(dirname "$0")/lib.sh"
name=$1; shift
[ $# -gt 0 ] || set -- oob lifecycle credentials core proof health_connected tools proc_pty backend agent parity teams smoke ui creds_ui
export W=/tmp/horos-e2e-$name E="$HOROS_OUT/$name" SDK="$HOROS_SDK"
for f in "$HOROS_E2E_KEY" "$HOROS_E2E_AGENTD_BIN" "$HOROS_E2E_AGENTD_UPGRADE_BIN" "$SDK"; do [ -e "$f" ] || { echo "E2E missing $f"; exit 2; }; done
rm -rf "$W"; mkdir -p "$W" "$E"; trap 'rm -rf "$W"' EXIT
(cd "$repo" && git ls-files -co --exclude-standard -z | while IFS= read -r -d '' f; do [ -f "$f" ] && printf '%s\0' "$f"; done | tar --null -cf - -T -) | tar -xf - -C "$W"
git -C "$W" init -q   # the harness lists the plugin's files with git
(cd "$W" && find horos -type f -print0 | sort -z | xargs -0 shasum -a 256 | shasum -a 256 | cut -c1-16) | tee "$E/tree.sha"
one() {
  s=$1; b=horos-rig-$s
  if box "$b"; then
    ip=$(box_ip "$b")
    cd "$W" && PYTHONPATH="$SDK" HOROS_E2E_REMOTE=tester@$ip python3 -m e2e.run --suite "$s" > "$E/$s.txt" 2>&1
    echo "E2E $s rc=$? $(grep -hE 'pass, ' "$E/$s.txt" | tail -1 | sed 's/.*: //')"
    r=$(grep -h '^report: ' "$E/$s.txt" | tail -1 | cut -d' ' -f2-); [ -d "$r" ] && cp -R "$r" "$E/$s.report"
  else
    echo "E2E $s rc=box-not-up"
  fi | tee "$E/$s.rc"
  docker rm -f -v "$b" >/dev/null 2>&1
}
export -f one
rm -rf "$E"/*.rc "$E"/*.report
printf '%s\n' "$@" | xargs -n1 -P4 bash -c 'one "$0"'
echo "E2E ALL $name $(cat "$E"/*.rc | grep -c 'rc=0 ')/$# passed"
