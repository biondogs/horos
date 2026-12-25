# Synthetic ssh test host for the Horos console tests. Never a real machine.
# Base image pinned by digest (debian bookworm-slim, amd64).
# R2-01 M3: login users (tester: no sudo; sudoer: passwordless sudo; plain: no sudo and no stub service manager), python3 for the stand-in daemon, a stub
# service manager dir per user (no systemd in a container), and a `uname` shim the client can steer through SetEnv.
# R2-03 C7: sshd trusts the user CA in /etc/ssh/ca_user.pub, empty here; a test copies its per-run CA public key in.
FROM debian@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends openssh-server sudo python3 \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /run/sshd \
 && useradd -m -s /bin/bash -p '*' tester \
 && useradd -m -s /bin/bash -p '*' sudoer \
 && useradd -m -s /bin/bash -p '*' plain \
 && printf 'sudoer ALL=(ALL) NOPASSWD: ALL\n' > /etc/sudoers.d/sudoer && chmod 440 /etc/sudoers.d/sudoer \
 && printf 'PasswordAuthentication no\nKbdInteractiveAuthentication no\nPubkeyAuthentication yes\nPermitRootLogin no\nAllowUsers tester sudoer plain\nAcceptEnv HOROS_FAKE_*\nHostKey /etc/ssh/ssh_host_ed25519_key\nTrustedUserCAKeys /etc/ssh/ca_user.pub\n' > /etc/ssh/sshd_config.d/horos.conf \
 && : > /etc/ssh/ca_user.pub \
 && printf '\nMatch User tester\n  SetEnv HOROS_AGENTD_SERVICE_MANAGER=stub:/tmp/horos-stub-tester\nMatch User sudoer\n  SetEnv HOROS_AGENTD_SERVICE_MANAGER=stub:/tmp/horos-stub-sudoer\n' >> /etc/ssh/sshd_config
COPY --chmod=755 uname-shim /usr/local/bin/uname
EXPOSE 22
CMD ["/usr/sbin/sshd", "-D", "-e"]
