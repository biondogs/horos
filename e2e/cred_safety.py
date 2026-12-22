"""Remote safety net of the credentials suite (R2-03 e2e plan, "Safety design"): the shared remote's key list file.

Before any step the suite snapshots the remote ssh state (listing, sha256, line count, mode, find) and writes a recovery
copy named after the run id. Every line the suite adds carries `horos:horos-e2e-<run id>:...`. Cleanup removes
this run's lines (by marker and by the two throwaway public keys), restores the file from the recovery copy when the
sha256 still differs, deletes the copy and puts the directory and file times back; the final diff must be empty.
"""
import re

AK_NAME = "authorized_keys"
DAEMON_BACKUP = AK_NAME + ".horos-bak"
LISTING = (
    'echo "--- ls -la ~/.ssh"; ls -la --time-style=full-iso ~/.ssh; '
    'echo "--- sha256"; sha256sum ~/.ssh/%(ak)s; echo "--- lines"; wc -l < ~/.ssh/%(ak)s; '
    'echo "--- mode"; stat -c %%a ~/.ssh/%(ak)s; '
    'echo "--- find"; find ~/.ssh ~/.horos -maxdepth 2 -printf "%%m %%p\\n" 2>&1 | sort; '
    'echo "--- times"; stat -c "%%.9Y %%n" ~ ~/.ssh ~/.ssh/%(ak)s') % {"ak": AK_NAME}
HEX64 = re.compile(r"^([0-9a-f]{64})\s", re.M)


class Snapshot:
    def __init__(self, text):
        self.text = text
        self.listing, _, times = text.partition("--- times\n")
        self.times = [ln.split(" ", 1) for ln in times.strip().splitlines()]
        self.sha = HEX64.search(self.listing.partition("--- sha256")[2]).group(1)
        self.lines = int(self.listing.partition("--- lines\n")[2].split()[0])
        self.mode = self.listing.partition("--- mode\n")[2].split()[0]


class Safety:
    def __init__(self, remote, run_id, out_dir):
        self.remote, self.run_id, self.out = remote, run_id, out_dir
        self.marker = "horos:horos-e2e-%s" % run_id
        self.path = "~/.ssh/" + AK_NAME
        self.backup = "%s.e2e-bak-%s" % (self.path, run_id)
        self.before, self.names = None, []
        self.done = False

    def snapshot(self):
        return Snapshot(self.remote.ok(LISTING))

    def begin(self):
        """Snapshot first (an unreadable remote aborts the run), then the recovery copy, byte-identical and listed."""
        self.before = self.snapshot()
        self.names = self.remote.ok("ls -A ~/.ssh").split()
        self.remote.ok('cp -p %s %s && test "$(sha256sum < %s)" = "$(sha256sum < %s)"' % (
            self.path, self.backup, self.path, self.backup))
        self.out.mkdir(parents=True, exist_ok=True)
        (self.out / ("remote-credentials-before-%s.txt" % self.run_id)).write_text(self.before.text)
        return self.before

    def append(self, line):
        self.remote.ok("cat >> %s" % self.path, stdin=(line + "\n").encode())

    def count(self, needle):
        """How many lines of the remote key list file contain ``needle`` (a fixed string)."""
        return int(self.remote.ok("grep -c -F -e '%s' %s; true" % (needle, self.path)).split()[0])

    def stray(self):
        """Names now in ~/.ssh that were not there before the run (the recovery copy is ours and not counted)."""
        now = self.remote.ok("ls -A ~/.ssh").split()
        return sorted(set(now) - set(self.names) - {self.backup.rsplit("/", 1)[1]})

    def sha(self):
        return self.remote.ok("sha256sum %s" % self.path).split()[0]

    def marked(self):
        """The remote's lines as type, first 12 blob chars and the marker; a comment without one is not shown."""
        out = []
        for ln in self.remote.ok("cat %s" % self.path).splitlines():
            parts = ln.split(None, 2)
            comment = parts[2] if len(parts) > 2 and parts[2].startswith("horos:") else "(unmarked)"
            out.append("%s %s.. %s" % (parts[0], parts[1][:12], comment))
        return out

    def cleanup(self, blobs):
        """Idempotent; -> the actions taken. Only a line carrying this run's marker or one of ``blobs`` is removed."""
        if self.done or self.before is None:
            return []
        acts, tmp = [], "%s.e2e-tmp-%s" % (self.path, self.run_id)
        keep = " ".join("-e '%s'" % b for b in [self.marker, *blobs])
        self.remote.ok("if grep -q -F %s %s; then grep -v -F %s %s > %s && test -s %s && cat %s > %s; fi; rm -f %s" % (
            keep, self.path, keep, self.path, tmp, tmp, tmp, self.path, tmp))
        acts.append("removed this run's lines (marker %s, throwaway public keys)" % self.marker)
        if self.snapshot().sha != self.before.sha:
            self.remote.ok("cat %s > %s" % (self.backup, self.path))
            acts.append("sha256 still differed: restored the file from the recovery copy")
        self.remote.ok("rm -f %s; test ! -e %s" % (self.backup, self.backup))
        acts.append("deleted the recovery copy")
        if DAEMON_BACKUP in self.stray():
            self.remote.ok("rm -f ~/.ssh/%s" % DAEMON_BACKUP)
            acts.append("removed the agent daemon's own backup file %s (absent before the run)" % DAEMON_BACKUP)
        self.remote.ok("; ".join("touch -d @%s '%s'" % (ts, name) for ts, name in self.before.times))
        acts.append("restored the modification times of the home, ~/.ssh and the key list file")
        self.done = True
        return acts

    def final(self):
        """(equal, after snapshot): the after-listing against the before-listing, byte for byte."""
        after = self.snapshot()
        return after.listing == self.before.listing, after
