#!/usr/bin/env bash
# Start the sshd fixture listening on the docker host's loopback only, with a throwaway key and a test HOME.
# Usage: run.sh [outdir]   (default: a fresh mktemp dir). Writes <outdir>/env.sh with HOROS_TEST_HOME,
# HOROS_SSHD_NAME and HOROS_SSHD_PORT. Defaults are unique per invocation (name dev-horos-sshd-<pid>,
# a free port bound at runtime), so parallel fixtures never collide.
# Tear down: docker rm -f $HOROS_SSHD_NAME
# HOROS_SSHD_NAME / HOROS_SSHD_PORT override the container name and port (parallel suites).
# HOROS_SSHD_MOUNT=<dir> mounts a host dir read-only at /horos-mount (R2-03 C5: a key list file kept by a
# local agentd, read by `sshd -i -o AuthorizedKeysFile=...` in the test's own ProxyCommand).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
out="${1:-$(mktemp -d "${TMPDIR:-/tmp}/horos-sshd.XXXXXX")}"
name="${HOROS_SSHD_NAME:-dev-horos-sshd-$$}"
port="${HOROS_SSHD_PORT:-$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')}"
mkdir -p "$out/home/.ssh/conf.d"
chmod 700 "$out/home/.ssh"
rm -f "$out/home/.ssh/id_test" "$out/home/.ssh/id_test.pub"
ssh-keygen -q -t ed25519 -N '' -C horos-test -f "$out/home/.ssh/id_test"
chmod 600 "$out/home/.ssh/id_test"  # a default ACL on the work dir can leave the key world-readable

docker rm -f "$name" >/dev/null 2>&1 || true
docker build -q -t "$name:test" "$here" >/dev/null
# Published on the docker host's loopback only (127.0.0.1:${port}->22).
mount=()
[ -n "${HOROS_SSHD_MOUNT:-}" ] && mount=(-v "${HOROS_SSHD_MOUNT}:/horos-mount:ro")
docker run -d --name "$name" -p "127.0.0.1:${port}:22" ${mount[@]+"${mount[@]}"} "$name:test" >/dev/null
for user in tester sudoer plain; do
  docker exec "$name" sh -c "mkdir -p /home/$user/.ssh && chmod 700 /home/$user/.ssh"
  docker cp "$out/home/.ssh/id_test.pub" "$name:/home/$user/.ssh/authorized_keys"
  docker exec "$name" sh -c "chown -R $user:$user /home/$user/.ssh && chmod 600 /home/$user/.ssh/authorized_keys"
done

for _ in $(seq 1 50); do
  docker logs "$name" 2>&1 | grep -q 'Server listening' && break
  sleep 0.3
done
hostkey="$(docker exec "$name" cat /etc/ssh/ssh_host_ed25519_key.pub | cut -d' ' -f1,2)"
printf '[127.0.0.1]:%s %s\n' "$port" "$hostkey" > "$out/home/.ssh/known_hosts"

# Relative Include (spec N6): the Host block lives in conf.d, pulled in by the main config.
printf 'Include conf.d/*.conf\n' > "$out/home/.ssh/config"
cat > "$out/home/.ssh/conf.d/sshd.conf" <<EOF
Host dev-horos-sshd
  HostName 127.0.0.1
  Port ${port}
  ProxyCommand docker exec -i ${name} /usr/sbin/sshd -i -e
  User tester
  IdentityFile "${out}/home/.ssh/id_test"
  IdentitiesOnly yes
  UserKnownHostsFile "${out}/home/.ssh/known_hosts"
  StrictHostKeyChecking yes
EOF
# The docker daemon's loopback is not this seat's loopback, so the live test reaches sshd through
# `docker exec ... sshd -i` (a ProxyCommand in the test config only): no TCP leaves this host.
# OpenSSH takes the home dir from the passwd entry, not $HOME, so the live test runs ssh with
# -F <config.live> (the same Host block, flattened: -F does not resolve Include against this dir).
cp "$out/home/.ssh/conf.d/sshd.conf" "$out/home/.ssh/config.live"
chmod 600 "$out/home/.ssh/config" "$out/home/.ssh/conf.d/sshd.conf" "$out/home/.ssh/config.live"
printf 'export HOROS_TEST_HOME=%q\n' "$out/home" > "$out/env.sh"
printf 'export HOROS_SSHD_NAME=%q\n' "$name" >> "$out/env.sh"
printf 'export HOROS_SSHD_PORT=%q\n' "$port" >> "$out/env.sh"
echo "$name up on 127.0.0.1:${port}; test HOME=$out/home; source $out/env.sh"
