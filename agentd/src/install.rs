//! `install` / `uninstall` (spec 7.1 step 5, 7.2, 7.3, 7.4): the binary does the whole job, so no install shell script
//! exists. Layout: `<home>/.horos/agentd/<ver>-<sha8>/horos-agentd` (shared, refcounted) and
//! `<home>/.horos/agentd/hosts/<hostname>/` with a `version` ref naming the version dir this host runs.

use crate::host::{self, Host};
use crate::service::{self, Manager, UnitChoice, UnitKind};
use serde_json::{json, Value};
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const BIN_NAME: &str = "horos-agentd";
const PART_SUFFIX: &str = ".part";
const REF_FILE: &str = "version";
const SOCKET_DEADLINE: Duration = Duration::from_secs(30);

struct Layout {
    agentd: PathBuf,
    hosts: PathBuf,
    version_dir: PathBuf,
    version_name: String,
}

impl Layout {
    /// The running binary must sit in `<home>/.horos/agentd/<version dir>/`; anything else is refused.
    fn of(host: &Host) -> Result<Layout, String> {
        let agentd = host.home.join(".horos/agentd");
        let version_dir = host.exe.parent().ok_or("the binary has no parent directory")?;
        let under_agentd = |a: &Path, v: &Path| Some(a) == v.parent();
        let canon = |p: &Path| p.canonicalize().map_err(|e| format!("{}: {e}", p.display()));
        if !under_agentd(&canon(&agentd)?, &canon(version_dir)?) {
            return Err(format!("{} is not inside {}", host.exe.display(), agentd.display()));
        }
        let name = version_dir.file_name().and_then(|n| n.to_str()).ok_or("version directory name is not UTF-8")?;
        Ok(Layout { hosts: agentd.join("hosts"), version_dir: agentd.join(name), version_name: name.to_string(), agentd })
    }

    fn bin(&self) -> PathBuf {
        self.version_dir.join(BIN_NAME)
    }
}

fn io_err(path: &Path) -> impl FnOnce(std::io::Error) -> String + '_ {
    move |e| format!("{}: {e}", path.display())
}

/// A ref names one directory under `agentd/`; anything path-like is not ours and is ignored.
fn read_ref(host_dir: &Path) -> Option<String> {
    let text = fs::read_to_string(host_dir.join(REF_FILE)).ok()?;
    let name = text.trim();
    (!name.is_empty() && !name.starts_with('.') && !name.contains('/')).then(|| name.to_string())
}

/// The version each *other* host's ref names.
fn other_refs(hosts: &Path, me: &str) -> Vec<String> {
    let Ok(entries) = fs::read_dir(hosts) else { return Vec::new() };
    entries
        .flatten()
        .filter(|e| e.file_name() != me)
        .filter_map(|e| read_ref(&e.path()))
        .collect()
}

fn wait_for_socket(socket: &Path) -> Result<(), String> {
    let deadline = Instant::now() + SOCKET_DEADLINE;
    while UnixStream::connect(socket).is_err() {
        if Instant::now() > deadline {
            return Err(format!("the daemon socket {} did not appear within {}s", socket.display(), SOCKET_DEADLINE.as_secs()));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok(())
}

/// Valid unit `ExecStart` paths only: the systemd unit is rendered from it without quoting.
fn check_bin_path(bin: &Path) -> Result<(), String> {
    let ok = bin.to_str().is_some_and(|s| s.starts_with('/') && s.chars().all(|c| c.is_ascii_alphanumeric() || "._/-".contains(c)));
    ok.then_some(()).ok_or_else(|| format!("{} must match ^/[A-Za-z0-9._/-]+$", bin.display()))
}

pub fn install(choice: UnitChoice) -> Result<Value, String> {
    let host = Host::detect().map_err(|e| format!("cannot identify host: {e}"))?;
    let manager = Manager::from_env()?;
    let layout = Layout::of(&host)?;
    let bin = layout.bin();
    check_bin_path(&bin)?;
    let file_name = host.exe.file_name().and_then(|n| n.to_str()).unwrap_or_default();
    if file_name != format!("{BIN_NAME}{PART_SUFFIX}") && file_name != BIN_NAME {
        return Err(format!("install runs from {BIN_NAME}{PART_SUFFIX} (or {BIN_NAME}), not {file_name}"));
    }
    let kind = manager.choose(choice, &host)?;
    let unit = manager.unit(kind, &host);

    if file_name != BIN_NAME {
        fs::rename(&host.exe, &bin).map_err(io_err(&bin))?;
    }
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).map_err(io_err(&bin))?;
    let state_dir = host.state_dir();
    for sub in ["", "log", "spool", "tmp"] {
        host::private_dir(&state_dir.join(sub), host.uid).map_err(io_err(&state_dir))?;
    }
    let previous = read_ref(&state_dir);
    fs::write(state_dir.join(REF_FILE), format!("{}\n", layout.version_name)).map_err(io_err(&state_dir))?;

    let runtime = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from).filter(|d| d.is_dir());
    manager.write_unit(&unit, &service::render(kind, &bin, &host, runtime.as_deref()))?;
    manager.activate(&unit, &host, &bin)?;
    let socket = host.default_socket();
    wait_for_socket(&socket)?;

    // Upgrade (7.2): the old version directory goes once no host state names it.
    if let Some(old) = previous.filter(|old| *old != layout.version_name) {
        if !other_refs(&layout.hosts, &host.hostname).contains(&old) {
            let _ = fs::remove_dir_all(layout.agentd.join(old));
        }
    }
    Ok(json!({
        "ok": true,
        "unit_kind": kind.as_str(),
        "unit_name": unit.name,
        "unit_path": unit.path,
        "bin": bin,
        "version": crate::state::VERSION,
        "sha256": host.exe_sha256,
        "state_dir": state_dir,
        "socket": socket,
    }))
}

fn remove_tree(path: &Path, removed: &mut Vec<PathBuf>) -> Result<(), String> {
    match fs::remove_dir_all(path) {
        Ok(()) => removed.push(path.to_path_buf()),
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(format!("{}: {e}", path.display())),
    }
    Ok(())
}

/// Removes `dir` only when it is empty, so a home that had nothing before install is left as it was.
fn prune_empty(dir: &Path, removed: &mut Vec<PathBuf>) -> Result<(), String> {
    match fs::remove_dir(dir) {
        Ok(()) => removed.push(dir.to_path_buf()),
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::DirectoryNotEmpty) => {}
        Err(e) => return Err(format!("{}: {e}", dir.display())),
    }
    Ok(())
}

pub fn uninstall() -> Result<Value, String> {
    let host = Host::detect().map_err(|e| format!("cannot identify host: {e}"))?;
    let manager = Manager::from_env()?;
    let layout = Layout::of(&host)?;
    let others = other_refs(&layout.hosts, &host.hostname);
    let mut removed = Vec::new();

    for kind in [UnitKind::User, UnitKind::System] {
        let unit = manager.unit(kind, &host);
        if !unit.path.exists() {
            continue;
        }
        // A user unit on a shared home is one file for every node: it goes with the last host (7.4).
        let last = others.is_empty() || kind == UnitKind::System;
        manager.deactivate(&unit, &host, last)?;
        if last {
            manager.remove_unit(&unit, &host)?;
            removed.push(unit.path);
        }
    }
    remove_tree(&host.state_dir(), &mut removed)?;
    if let Some(backup) = crate::cred::remove_backup(&host.home).map_err(|e| format!("key list backup: {e}"))? {
        eprintln!("horos-agentd: removed key list backup {}", backup.display());
        removed.push(backup);
    }
    remove_tree(&crate::spool::local_root(host.uid), &mut removed)?;
    let refs_left = others.iter().filter(|v| **v == layout.version_name).count();
    if refs_left == 0 {
        remove_tree(&layout.version_dir, &mut removed)?;
    }
    for dir in [&layout.hosts, &layout.agentd, &host.home.join(".horos")] {
        prune_empty(dir, &mut removed)?;
    }
    Ok(json!({"ok": true, "removed": removed, "binary_removed": refs_left == 0, "refs_left": refs_left}))
}
