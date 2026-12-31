#!/bin/bash
# What the suites leave out, against throwaway machines: --force-forget, users who only follow the docs, the certificate guide of
# INSTALL.md, and a Console confirm whose destination changed. Usage: extra.sh <commit>   Needs rig.sh first; the last two test the checkout.
set -u
. "$(dirname "$0")/lib.sh"
sha=$(git -C "$repo" rev-parse --short "$1^{commit}") || exit 2; D="$HOROS_OUT/extra-$sha"; mkdir -p "$D"
boxes="horos-rig-forget horos-rig-w1 horos-rig-w2 horos-rig-guide horos-rig-console"
trap 'docker rm -f -v $boxes >/dev/null 2>&1' EXIT
for b in $boxes; do box $b || { echo "EXTRA FAIL $b did not start"; exit 1; }; done
suite() { cd "$repo" && HOROS_E2E_REMOTE=tester@$(box_ip "$2") PYTHONPATH="$HOROS_SDK" python3 "$here/$1.py" > "$D/$1.txt" 2>&1
  echo "EXTRA $1 rc=$? $(grep -hE 'pass, ' "$D/$1.txt" | tail -1 | sed 's/.*: //')"; }
probe() { n=$1; shift; python3 "$here/$n.py" "$sha" "$@" > "$D/$n.txt" 2>&1
  echo "EXTRA $n rc=$? pass $(grep -c '^PASS' "$D/$n.txt") fail $(grep -c '^FAIL' "$D/$n.txt") finished $(grep -c '^RESULT' "$D/$n.txt")"; }
probe forget horos-rig-forget & probe walk horos-rig-w1 horos-rig-w2 & suite certificate_guide horos-rig-guide & suite console_moved horos-rig-console &
wait
