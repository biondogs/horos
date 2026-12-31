#!/bin/bash
# Install, upgrade, uninstall, health and key rotation on real machines under a temporary login (login.sh), which is removed at the end.
# Usage: HW_HOSTS="host ..." login_suites.sh   Needs rig.sh first. Tests the working tree.
set -u
. "$(dirname "$0")/../lib.sh"; : "${HW_HOSTS:?ssh config Hosts}"
D="$HOROS_OUT/login"; export D here repo PYTHONPATH="$HOROS_SDK" HOROS_E2E_KEY=$RIG/login-key; mkdir -p "$D"
trap 'bash "$here/machine/login.sh" remove "$D"' EXIT
bash "$here/machine/login.sh" create "$D" || exit 1
one() {
  cd "$repo" || exit 2; h=$1
  export HOROS_E2E_REMOTE=horos-test@$(ssh -G "$h" | awk '$1=="hostname"{print $2; exit}')
  for s in lifecycle health_connected credentials retired; do
    if [ $s = retired ]; then set -- "$here/machine/retired_mid_rotation.py"; else set -- -m e2e.run --suite $s; fi
    python3 "$@" > "$D/$h-$s.txt" 2>&1
    echo "LOGIN $h $s rc=$? $(grep -hE 'pass, ' "$D/$h-$s.txt" | tail -1 | sed 's/.*: //')" | tee -a "$D/rc"
  done
}
export -f one; rm -f "$D/rc"
for h in $HW_HOSTS; do one "$h" & done; wait
echo "LOGIN ALL $(grep -c 'rc=0 ' "$D/rc")/$(($(wc -w <<< "$HW_HOSTS") * 4)) passed"
