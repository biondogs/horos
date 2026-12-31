#!/bin/bash
# A temporary login without admin rights on the machines of HW_HOSTS (ssh config Hosts whose login may use sudo without a password).
# Usage: login.sh create|remove <dir>   Ask the machines' owner first. `remove` compares the account files with those before.
set -u
. "$(dirname "$0")/../lib.sh"; : "${HW_HOSTS:?ssh config Hosts}"
D=$2; K=$RIG/login-key; mkdir -p "$D" "$RIG"
addr() { ssh -G "$1" | awk '$1=="hostname"{print $2; exit}'; }
STATE='sudo -n sh -c "sha256sum /etc/passwd /etc/shadow /etc/group /etc/gshadow /etc/subuid /etc/subgid; ls -A /home /var/lib/systemd/linger; ls -A /etc/sudoers.d"'
case $1 in
create)
  [ -f $K ] || ssh-keygen -q -t ed25519 -N '' -C horos-test -f $K
  for h in $HW_HOSTS; do
    ssh -o BatchMode=yes $h 'sudo -n true' || { echo "LOGIN $h FAIL no sudo: nothing created"; exit 1; }
    ssh $h 'getent passwd horos-test || test -e /home/horos-test' >/dev/null && { echo "LOGIN $h FAIL horos-test exists already: not touched"; exit 1; }
    ssh $h "$STATE" > "$D/$h-accounts-before.txt" || { echo "LOGIN $h FAIL no state"; exit 1; }
  done
  for h in $HW_HOSTS; do
    ssh $h "sudo -n sh -c 'useradd -m -s /bin/bash -c horos-temporary-test horos-test && install -d -m 700 -o horos-test -g horos-test /home/horos-test/.ssh && install -d -o horos-test -g horos-test /home/horos-test/.config /home/horos-test/.config/systemd /home/horos-test/.config/systemd/user && cat > /home/horos-test/.ssh/authorized_keys && chown horos-test: /home/horos-test/.ssh/authorized_keys && chmod 600 /home/horos-test/.ssh/authorized_keys && loginctl enable-linger horos-test'" < $K.pub
    who=$(ssh -i $K -o IdentitiesOnly=yes -o BatchMode=yes "horos-test@$(addr "$h")" 'id -un; sudo -n true 2>/dev/null && echo HAS-SUDO' | tr '\n' ' ')
    lg=$(ssh $h 'loginctl show-user horos-test -p Linger --value')
    [ "$who" = "horos-test " ] && [ "$lg" = yes ] && echo "LOGIN $h ok, no admin rights, linger on" || echo "LOGIN $h FAIL: $who linger=$lg"
  done ;;
remove)
  for h in $HW_HOSTS; do
    ssh $h "sudo -n sh -c '
      [ \"\$(getent passwd horos-test | cut -d: -f5)\" = horos-temporary-test ] || { echo not-ours; exit 1; }
      loginctl disable-linger horos-test; loginctl terminate-user horos-test
      for i in 1 2 3 4 5 6 7 8 9 10; do pgrep -u horos-test >/dev/null || break; sleep 1; done
      pkill -KILL -u horos-test; userdel -r horos-test'" > "$D/$h-remove.txt" 2>&1
    ssh $h "$STATE" > "$D/$h-accounts-after.txt"
    if cmp -s "$D/$h-accounts-before.txt" "$D/$h-accounts-after.txt"; then echo "LOGIN $h removed, account files as before"; else
      echo "LOGIN $h FAIL accounts differ: $(diff "$D/$h-accounts-before.txt" "$D/$h-accounts-after.txt" | tr '\n' ';' | cut -c1-400)"; fi
    ssh $h 'for i in $(seq 30); do getent passwd horos-test >/dev/null || break; sleep 2; done; getent passwd horos-test && echo still-known; ls -d /home/horos-test 2>/dev/null'
    ssh $h 'ls -d /tmp/*horos* 2>/dev/null; pgrep -f /home/horos-test' | sed "s/^/LOGIN $h leftover: /"
  done
  rm -f $K $K.pub ;;
*) echo "usage: login.sh create|remove <evidence dir>"; exit 2 ;;
esac
