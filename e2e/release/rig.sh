#!/bin/bash
# What the other scripts need: the throwaway machine's image and key, the helper, and a second helper build for upgrades. Usage: rig.sh
set -eu
. "$(dirname "$0")/lib.sh"
mkdir -p /tmp/horos-rig/box /tmp/horos-rig/up
[ -f /tmp/horos-rig/key ] || ssh-keygen -q -t ed25519 -N '' -C horos-rig -f /tmp/horos-rig/key
cp /tmp/horos-rig/key.pub /tmp/horos-rig/box/
cat > /tmp/horos-rig/box/Dockerfile <<'E'
FROM debian:bookworm-slim
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update -qq && apt-get install -y -qq systemd systemd-sysv dbus dbus-user-session libpam-systemd openssh-server sudo procps ripgrep python3 curl git >/dev/null \
 && useradd -m -s /bin/bash tester && echo 'tester ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/tester \
 && mkdir -p /home/tester/.ssh /home/tester/.config/systemd/user /var/lib/systemd/linger && touch /var/lib/systemd/linger/tester \
 && systemctl mask systemd-binfmt.service proc-sys-fs-binfmt_misc.automount proc-sys-fs-binfmt_misc.mount
COPY key.pub /home/tester/.ssh/authorized_keys
RUN chown -R tester:tester /home/tester && chmod 700 /home/tester/.ssh && chmod 600 /home/tester/.ssh/authorized_keys
CMD ["/sbin/init"]
E
docker build -q --platform linux/amd64 -t horos-rig-box /tmp/horos-rig/box >/dev/null & box=$!
[ -f /tmp/horos-rig/up/horos-agentd-x86_64-unknown-linux-musl ] || HOROS_AGENTD_BUILD_TAG=e2eup bash "$repo/e2e/build_agentd_linux.sh" /tmp/horos-rig/up > /tmp/horos-rig/build.txt 2>&1 || { echo "RIG FAIL helper build: $(tail -2 /tmp/horos-rig/build.txt)"; exit 1; }
[ -f "$HOROS_E2E_AGENTD_BIN" ] || bash "$repo/e2e/build_agentd_linux.sh" "$HOROS_AGENTD_DIR" >> /tmp/horos-rig/build.txt 2>&1 || { echo "RIG FAIL helper build: $(tail -2 /tmp/horos-rig/build.txt)"; exit 1; }
wait $box || { echo "RIG FAIL image"; exit 1; }
echo "RIG ready: $(ls /tmp/horos-rig/up | tr '\n' ' ')"
