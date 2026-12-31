# Shared by the scripts here; source it. Settings, all optional:
#   HOROS_REPO        the checkout to test (default: the one these scripts are in)
#   HOROS_SDK         a directory with Hermes' hermes_sdk package (default /tmp/sdk, see AGENTS.md)
#   HOROS_AGENTD_DIR  PINNED.json and both helper binaries (default: built by rig.sh)
#   HOROS_OUT         results (default e2e-out/release, which git ignores)
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo=${HOROS_REPO:-$(cd "$here/../.." && pwd)}
export RIG=/tmp/horos-rig IMAGE=nousresearch/hermes-agent:v1.1.1
export HOROS_SDK=${HOROS_SDK:-/tmp/sdk} HOROS_AGENTD_DIR=${HOROS_AGENTD_DIR:-$RIG/agentd} HOROS_OUT=${HOROS_OUT:-$here/../../e2e-out/release}
export HOROS_E2E_KEY=${HOROS_E2E_KEY:-$RIG/key} HOROS_E2E_AGENTD_BIN="$HOROS_AGENTD_DIR/horos-agentd-x86_64-unknown-linux-musl"
export HOROS_E2E_AGENTD_UPGRADE_BIN=$RIG/up/horos-agentd-x86_64-unknown-linux-musl
mkdir -p "$HOROS_OUT"

# A throwaway remote machine from the image of rig.sh; returns when its systemd is up.
box() {
  docker rm -f -v "$1" >/dev/null 2>&1
  docker run -d --platform linux/amd64 --name "$1" --hostname "$1" --privileged --cgroupns=private --tmpfs /run --tmpfs /run/lock \
    -v /home/tester horos-rig-box >/dev/null || return 1
  for _ in $(seq 60); do
    docker exec "$1" systemctl is-system-running 2>/dev/null | grep -qE '^(running|degraded)$' && return 0
    sleep 1
  done
  return 1
}
box_ip() { docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$1"; }
export -f box box_ip
