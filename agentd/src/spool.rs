//! Output spools (spec 7.4): under the host state dir, or node-local `/var/tmp/horos-agentd-<uid>/` with
//! `spool_local`. Each entry is a 0700 directory `<kind>-<token>`; that name is the handle `proc.read` takes, so
//! an `exec.*` spool is readable the same way (spec 6, `max_output_bytes`).

use crate::digest;
use crate::host;
use crate::policy::Policy;
use crate::proto::{ErrorCode, RpcError};
use crate::state::Daemon;
use std::fs::{self, DirBuilder};
use std::io;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// Finished output is kept this long, then swept.
pub const RETENTION: Duration = Duration::from_secs(24 * 3600);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Exec,
    Proc,
}

impl Kind {
    fn prefix(self) -> &'static str {
        match self {
            Kind::Exec => "exec-",
            Kind::Proc => "proc-",
        }
    }
}

pub fn local_root(uid: u32) -> PathBuf {
    PathBuf::from(format!("/var/tmp/horos-agentd-{uid}"))
}

fn roots(daemon: &Daemon) -> [PathBuf; 2] {
    [daemon.state_dir.join("spool"), local_root(daemon.host.uid)]
}

/// Where new output goes under the policy in force; created private on first use.
pub fn root(daemon: &Daemon, policy: &Policy) -> io::Result<PathBuf> {
    let [state, local] = roots(daemon);
    let dir = if policy.spool_local { local } else { state };
    host::private_dir(&dir, daemon.host.uid)?;
    Ok(dir)
}

pub fn create(root: &Path, kind: Kind) -> io::Result<(String, PathBuf)> {
    let handle = format!("{}{}", kind.prefix(), digest::random_token()?);
    let dir = root.join(&handle);
    DirBuilder::new().mode(0o700).create(&dir)?;
    Ok((handle, dir))
}

/// The directory of a handle in either root; anything but `exec-<hex>` / `proc-<hex>` is refused.
pub fn find(daemon: &Daemon, handle: &str) -> Result<PathBuf, RpcError> {
    let token = handle.strip_prefix(Kind::Exec.prefix()).or_else(|| handle.strip_prefix(Kind::Proc.prefix()));
    if !token.is_some_and(|t| !t.is_empty() && t.bytes().all(|b| b.is_ascii_hexdigit())) {
        return Err(RpcError::invalid(format!("not a proc handle: {handle:?}")));
    }
    roots(daemon)
        .into_iter()
        .map(|r| r.join(handle))
        .find(|d| d.is_dir())
        .ok_or_else(|| RpcError::new(ErrorCode::NotFound, format!("no such handle: {handle}")))
}

/// Exec spools older than [`RETENTION`] (by directory mtime). The spool of a job goes with it (`proc::Table::sweep`).
pub fn sweep_exec(daemon: &Daemon, now: SystemTime) {
    for root in roots(daemon) {
        sweep_root(&root, Kind::Exec, now, |name| daemon.procs.holds(name));
    }
}

/// At start: every proc spool belongs to a job of the previous daemon run, which ended with it.
pub fn clear_procs(daemon: &Daemon) {
    for root in roots(daemon) {
        sweep_root(&root, Kind::Proc, SystemTime::now() + RETENTION, |_| false);
    }
}

fn sweep_root(root: &Path, kind: Kind, now: SystemTime, in_use: impl Fn(&str) -> bool) -> usize {
    let Ok(entries) = fs::read_dir(root) else { return 0 };
    let mut removed = 0;
    for entry in entries.flatten() {
        let named = entry.file_name().to_str().is_some_and(|n| n.starts_with(kind.prefix()) && !in_use(n));
        let changed = entry.metadata().and_then(|m| m.modified()).unwrap_or(SystemTime::UNIX_EPOCH);
        if named && changed + RETENTION < now {
            match fs::remove_dir_all(entry.path()) {
                Ok(()) => removed += 1,
                Err(e) => eprintln!("horos-agentd: cannot sweep {}: {e}", entry.path().display()),
            }
        }
    }
    removed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sweep_removes_only_expired_entries_of_its_kind() {
        let root = std::env::temp_dir().join(format!("agentd-spool-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        for name in ["exec-ab", "proc-cd", "other"] {
            fs::create_dir_all(root.join(name)).unwrap();
        }
        let mtime = fs::metadata(root.join("exec-ab")).unwrap().modified().unwrap();
        let second = Duration::from_secs(1);
        assert_eq!(sweep_root(&root, Kind::Exec, mtime + RETENTION - second, |_| false), 0, "still retained");
        assert_eq!(sweep_root(&root, Kind::Exec, mtime + RETENTION + second, |n| n == "exec-ab"), 0, "a job's own");
        assert_eq!(sweep_root(&root, Kind::Exec, mtime + RETENTION + second, |_| false), 1);
        assert!(!root.join("exec-ab").exists());
        assert!(root.join("proc-cd").exists() && root.join("other").exists(), "other kinds untouched");
        fs::remove_dir_all(&root).unwrap();
    }
}
