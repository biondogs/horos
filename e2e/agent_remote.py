"""Remote-side steps of the agent suite: every command goes `docker exec -i <container> ssh e2e-remote <script>`.

The daemon runs with HOME inside a mktemp dir, so ~/.horos never touches the real home. Its socket is the bridge's
default ($XDG_RUNTIME_DIR/horos-agentd.sock, which the ssh session inherits too) and is removed by SIGTERM.
"""
import hashlib
import re
import subprocess

SNAPSHOT = ('ls -la ~ ; echo "--- ~/.horos"; ls -la ~/.horos 2>&1; echo "--- /tmp | grep horos"; '
            'ls /tmp | grep horos; echo "--- $XDG_RUNTIME_DIR"; ls -1A "$XDG_RUNTIME_DIR"')
TMP_RE = re.compile(r"^/tmp/horos-e2e-agent\.[A-Za-z0-9]+$")
SOCKET = '"$XDG_RUNTIME_DIR/horos-agentd.sock"'
HOST_DIR = "$(hostname | tr -c 'A-Za-z0-9._\\n-' _ | sed 's/^\\.*//')"  # agentd host.rs hostname_component
WAIT_LOOP = "for i in $(seq 100); do %s && break; sleep 0.1; done"


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


class Remote:
    def __init__(self, container):
        self.c = container

    def sh(self, script, stdin=b"", timeout=60):
        """(rc, stdout, stderr) of `ssh e2e-remote <script>` run inside the container; stdin goes over ssh STDIN."""
        r = subprocess.run(["docker", "exec", "-i", "-u", "hermes", self.c.name, "ssh", "e2e-remote", script],
                           input=stdin, capture_output=True, timeout=timeout)
        return r.returncode, r.stdout.decode("utf-8", "replace"), r.stderr.decode("utf-8", "replace")

    def ok(self, script, stdin=b"", timeout=60):
        rc, out, err = self.sh(script, stdin, timeout)
        assert rc == 0, "ssh e2e-remote %r -> rc=%d\n%s" % (script[:200], rc, (err or out)[-600:])
        return out

    def snapshot(self):
        return self.ok(SNAPSHOT)

    def make_workdir(self):
        d = self.ok("mktemp -d /tmp/horos-e2e-agent.XXXXXX").strip()
        assert TMP_RE.fullmatch(d), "unexpected temp dir %r" % d
        self.ok('mkdir -m 700 "%s/home"' % d)
        return d

    def upload(self, local_path, d):
        """The binary goes over ssh STDIN into <d>/horos-agentd (no scp); the remote sha256 is returned."""
        with open(local_path, "rb") as f:
            data = f.read()
        self.ok('umask 077; cat > "%s/horos-agentd"; chmod 700 "%s/horos-agentd"' % (d, d), stdin=data, timeout=120)
        return self.ok('sha256sum "%s/horos-agentd"' % d).split()[0]

    def start_daemon(self, d, policy_json):
        """Write policy.json (0600, over stdin) under the temp home and start `run`; returns 'pid=<n>' evidence."""
        script = (
            'set -e; D="%(d)s"; S="$D/home/.horos/agentd/hosts/%(host)s"; umask 077; mkdir -p "$S"; '
            'cat > "$S/policy.json"; chmod 600 "$S/policy.json"; test ! -e %(sock)s; cd "$D"; '
            'HOME="$D/home" nohup setsid ./horos-agentd run --stats-interval-s 5 >"$D/daemon.log" 2>&1 </dev/null & '
            'echo $! > "$D/daemon.pid"; %(wait)s; test -S %(sock)s; '
            'echo "pid=$(cat "$D/daemon.pid") exe=$(readlink /proc/$(cat "$D/daemon.pid")/exe)"; ls -l %(sock)s'
            % {"d": d, "host": HOST_DIR, "sock": SOCKET, "wait": WAIT_LOOP % ("test -S " + SOCKET)})
        return self.ok(script, stdin=policy_json.encode()).strip()

    def stop_daemon(self, d):
        """SIGTERM, wait (bounded) for the process to exit, report the socket and the daemon's own `stop` log line."""
        script = (
            'D="%(d)s"; P=$(cat "$D/daemon.pid"); kill -TERM "$P"; %(wait)s; '
            'if kill -0 "$P" 2>/dev/null; then echo "STILL_RUNNING"; else echo "EXITED"; fi; '
            'if test -e %(sock)s; then echo "SOCKET_PRESENT"; else echo "SOCKET_GONE"; fi; '
            'grep -h \'"event":"stop"\' "$D"/home/.horos/agentd/hosts/*/log/agentd.jsonl | tail -n 1'
            % {"d": d, "sock": SOCKET, "wait": WAIT_LOOP % '! kill -0 "$P" 2>/dev/null'})
        return self.ok(script).strip()

    def delete_workdir(self, d):
        assert TMP_RE.fullmatch(d), "refusing to rm -rf %r" % d
        return self.ok('rm -rf "%s"; if test -e "%s"; then echo PRESENT; else echo GONE; fi' % (d, d)).strip()

    def force_cleanup(self, d):
        """Last resort after an aborted run: kill a daemon still alive from <d> and remove it. Idempotent."""
        if d and TMP_RE.fullmatch(d):
            self.sh('P=$(cat "%s/daemon.pid" 2>/dev/null); test -n "$P" && kill -TERM "$P" 2>/dev/null; %s; rm -rf "%s"'
                    % (d, WAIT_LOOP % '! kill -0 "$P" 2>/dev/null', d))
