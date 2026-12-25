//! `install` / `uninstall` (spec 7.1 step 5, 7.2, 7.3, 7.4): the binary does the whole job, so no install shell script
//! exists. Layout: `<home>/.horos/agentd/<ver>-<sha8>/horos-agentd` (shared, refcounted) and
//! `<home>/.horos/agentd/hosts/<hostname>/` with a `version` ref naming the version dir this host runs.

use crate::background::{self, Lock, NoLock, Site, START_DEADLINE};
use crate::host::{self, Host};
use crate::service::{self, Manager, Unit, UnitChoice, UnitKind};
use serde_json::{json, Value};
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const BIN_NAME: &str = "horos-agentd";
const PART_SUFFIX: &str = ".part";
const REF_FILE: &str = "version";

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
    let deadline = Instant::now() + START_DEADLINE;
    while background::dial(socket).is_err() {
        if Instant::now() > deadline {
            return Err(format!("the daemon socket {} did not appear within {}s", socket.display(), START_DEADLINE.as_secs()));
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

/// Stops a unit. A user manager that is gone took its services with it, so failing to reach it matters only while it or
/// the daemon still runs.
fn stop_unit(manager: &Manager, unit: &Unit, host: &Host, disable: bool) -> Result<(), String> {
    manager.deactivate(unit, host, disable).or_else(|e| {
        if background::unit_daemon_runs(host) || (unit.kind == UnitKind::User && manager.user_manager_runs(host)) {
            return Err(e);
        }
        eprintln!("horos-agentd: {e}");
        Ok(())
    })
}

/// The lock that bridges, installs and uninstalls share, taken before any state is read. A login whose socket directory
/// cannot be used gets none: background mode is out then, and the ways that need no such directory still work.
fn lock_host(site: &Site) -> Result<Option<Lock>, String> {
    match site.lock() {
        Ok(lock) => Ok(Some(lock)),
        Err(NoLock::Busy(why)) => Err(why),
        Err(NoLock::Unusable(why)) => {
            eprintln!("horos-agentd: {why}");
            Ok(None)
        }
    }
}

/// On a shared home the user unit file stays for the other hosts. When the version it starts was removed, it gets the
/// version of a host that still has one: best of a host in user mode, then of a 0.1.0 host, which does not say.
fn point_unit_at_a_kept_version(manager: &Manager, host: &Host, layout: &Layout) -> Result<(), String> {
    let unit = manager.unit(UnitKind::User, host).expect("a user unit has a file");
    let Some(text) = manager.read_unit(&unit)? else { return Ok(()) };
    let text = String::from_utf8_lossy(&text).into_owned();
    let bin = text.lines().find_map(|l| l.strip_prefix("ExecStart=")?.strip_suffix(" run")).map(Path::new);
    if !bin.is_some_and(|b| b.starts_with(&layout.agentd) && !b.exists()) {
        return Ok(());
    }
    let rank = |host_dir: &Path| match host::read_mode(host_dir) {
        Some(UnitKind::User) => 0,
        None => 1,
        Some(UnitKind::System | UnitKind::Background) => 2,
    };
    let mut kept: Vec<(u8, PathBuf)> = fs::read_dir(&layout.hosts)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_name() != host.hostname.as_str())
        .filter_map(|e| Some((rank(&e.path()), layout.agentd.join(read_ref(&e.path())?).join(BIN_NAME))))
        .filter(|(_, bin)| bin.exists())
        .collect();
    kept.sort();
    match kept.first() {
        Some((_, bin)) => manager.write_unit(&unit, service::render(UnitKind::User, bin, host, None).as_bytes()),
        None => Ok(()),
    }
}

/// One run of `install`: what goes in place, and what it replaces.
struct Install {
    host: Host,
    site: Site,
    manager: Manager,
    layout: Layout,
    /// How this host ran the daemon until now, and the unit file it had if that way has already been taken down.
    was: Option<UnitKind>,
    taken_down: Option<Vec<u8>>,
    /// Held to the end, so no bridge starts a helper meanwhile and no other install or uninstall runs.
    lock: Option<Lock>,
}

impl Install {
    fn hold_lock(&mut self) -> Result<(), String> {
        if self.lock.is_none() {
            self.lock = Some(self.site.lock().map_err(NoLock::why)?);
        }
        Ok(())
    }

    /// A user unit file that is there belongs to other hosts on this home unless this one runs in that way. Its daemon must
    /// not run here beside ours, now or after the next login.
    fn keep_user_unit_out(&self, out: bool) -> Result<(), String> {
        let unit = self.manager.unit(UnitKind::User, &self.host).expect("a user unit has a file");
        if out && self.was != Some(UnitKind::System) && background::unit_daemon_runs(&self.host) {
            stop_unit(&self.manager, &unit, &self.host, false)?;
        }
        self.manager.skip_here(&unit, &self.host, out && unit.path.exists())
    }

    fn set_mode(&self, mode: Option<UnitKind>) -> Result<(), String> {
        let dir = self.host.state_dir();
        host::write_mode(&dir, mode).map_err(io_err(&dir))
    }

    /// Runs the daemon in one way, after taking the old way down when it was another. The mode is written first: a unit's
    /// `run` leaves at once in background mode, and a bridge starts a helper only in background mode.
    fn put(&mut self, kind: UnitKind) -> Result<(), String> {
        if kind == UnitKind::Background || self.was == Some(UnitKind::Background) {
            self.hold_lock()?;
        }
        self.set_mode(Some(kind))?;
        if let Some(was) = self.was.filter(|was| *was != kind) {
            self.take_down(was)?;
        }
        self.keep_user_unit_out(kind != UnitKind::User)?;
        self.start(kind, &self.layout.bin())
    }

    fn start(&mut self, kind: UnitKind, bin: &Path) -> Result<(), String> {
        let Some(unit) = self.manager.unit(kind, &self.host) else {
            self.hold_lock()?;
            let lock = self.lock.as_ref().expect("held since the line above");
            self.site.stop_helper(Some(lock))?;
            return self.site.start(bin, lock).map(drop);
        };
        let before = self.manager.read_unit(&unit)?;
        let runtime = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from).filter(|d| d.is_dir());
        let started = self
            .manager
            .write_unit(&unit, service::render(kind, bin, &self.host, runtime.as_deref()).as_bytes())
            .and_then(|()| self.manager.activate(&unit, &self.host, bin))
            .and_then(|()| wait_for_socket(&host::socket_path(Some(kind), self.host.uid)));
        if started.is_err() && unit.path.exists() {
            report(self.manager.deactivate(&unit, &self.host, before.is_none()));
            report(match &before {
                Some(text) => self.manager.write_unit(&unit, text),
                None => self.manager.remove_unit(&unit, &self.host),
            });
        }
        started
    }

    fn take_down(&mut self, was: UnitKind) -> Result<(), String> {
        let Some(unit) = self.manager.unit(was, &self.host) else {
            return self.site.stop_helper(self.lock.as_ref());
        };
        let Some(text) = self.manager.read_unit(&unit)? else { return Ok(()) };
        // A user unit on a shared home is one file for every node: it stays while another host has a ref (7.4).
        let last = was == UnitKind::System || other_refs(&self.layout.hosts, &self.host.hostname).is_empty();
        stop_unit(&self.manager, &unit, &self.host, last)?;
        self.taken_down = Some(text);
        if last {
            self.manager.remove_unit(&unit, &self.host)?;
        }
        Ok(())
    }

    /// After a failed install: the state files as they were, and the old way running again. Errors are only reported,
    /// because the one that made the install fail is the one to return.
    fn undo(&mut self, version: Option<&str>, mode: Option<UnitKind>, state_dir_is_new: bool, was_skipped: bool) {
        let state_dir = self.host.state_dir();
        report(self.set_mode(mode));
        if let Some(unit) = self.manager.unit(UnitKind::User, &self.host) {
            report(self.manager.skip_here(&unit, &self.host, was_skipped));
        }
        if let Some(version) = version {
            report(write_ref(&state_dir, version));
            if let Some(was) = self.was {
                let old_bin = self.layout.agentd.join(version).join(BIN_NAME);
                let unit = self.manager.unit(was, &self.host);
                report(match (unit, self.taken_down.take()) {
                    (Some(_), None) if background::unit_daemon_runs(&self.host) => Ok(()), // it was never stopped
                    (Some(unit), text) => text
                        .map_or(Ok(()), |text| self.manager.write_unit(&unit, &text))
                        .and_then(|()| self.manager.activate(&unit, &self.host, &old_bin))
                        .and_then(|()| wait_for_socket(&host::socket_path(Some(was), self.host.uid))),
                    (None, _) => self.start(was, &old_bin),
                });
            }
        } else {
            let _ = fs::remove_file(state_dir.join(REF_FILE));
        }
        let mut removed = Vec::new();
        if state_dir_is_new {
            report(remove_tree(&state_dir, &mut removed));
        }
        if version != Some(self.layout.version_name.as_str()) {
            report(self.drop_version(&self.layout.version_name));
        }
        for dir in [&self.layout.hosts, &self.layout.agentd, &self.host.home.join(".horos")] {
            report(prune_empty(dir, &mut removed));
        }
        self.unlock(self.was);
    }

    /// Lets the next one in. Without background mode nothing stays in the socket directory.
    fn unlock(&mut self, kind: Option<UnitKind>) {
        if let Some(lock) = self.lock.take().filter(|_| kind != Some(UnitKind::Background)) {
            self.site.leave(&lock);
        }
    }

    /// Removes a version directory that no other host's ref names.
    fn drop_version(&self, version: &str) -> Result<(), String> {
        if other_refs(&self.layout.hosts, &self.host.hostname).iter().any(|v| v == version) {
            return Ok(());
        }
        remove_tree(&self.layout.agentd.join(version), &mut Vec::new())
    }
}

fn report(result: Result<(), String>) {
    if let Err(e) = result {
        eprintln!("horos-agentd: {e}");
    }
}

fn write_ref(state_dir: &Path, version: &str) -> Result<(), String> {
    host::replace_file(&state_dir.join(REF_FILE), &format!("{version}\n")).map_err(io_err(state_dir))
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
    let state_dir = host.state_dir();
    let site = Site::of(&host);
    let lock = lock_host(&site)?;
    let state_dir_is_new = !state_dir.exists();
    let was_skipped = manager.unit(UnitKind::User, &host).is_some_and(|u| manager.is_skipped_here(&u, &host));
    let (previous, mode) = (read_ref(&state_dir), site.mode());
    let was = previous.as_ref().and_then(|_| mode.or_else(|| manager.installed(&host)));

    if file_name != BIN_NAME {
        fs::rename(&host.exe, &bin).map_err(io_err(&bin))?;
    }
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).map_err(io_err(&bin))?;
    for sub in ["", "log", "spool", "tmp"] {
        host::private_dir(&state_dir.join(sub), host.uid).map_err(io_err(&state_dir))?;
    }
    write_ref(&state_dir, &layout.version_name)?;

    let mut run = Install { host, site, manager, layout, was, taken_down: None, lock };
    // An upgrade never moves a machine to another way by itself.
    let candidates = match (choice, was) {
        (UnitChoice::User, _) => vec![UnitKind::User],
        (UnitChoice::System, _) => vec![UnitKind::System],
        (UnitChoice::Background, _) => vec![UnitKind::Background],
        (UnitChoice::Auto, Some(was)) => vec![was],
        (UnitChoice::Auto, None) => vec![UnitKind::User, UnitKind::System, UnitKind::Background],
    };
    let several = candidates.len() > 1;
    let (mut linger_enabled, mut errors, mut running) = (false, Vec::new(), None);
    for kind in candidates {
        let ready = if choice == UnitChoice::Auto { run.manager.prepare(kind, &run.host) } else { Ok(false) };
        linger_enabled |= ready == Ok(true);
        let started = match ready {
            Err(why) if several => Err(why),
            _ => run.put(kind),
        };
        match started {
            Ok(()) => {
                running = Some(kind);
                break;
            }
            Err(why) if several => {
                errors.push(format!("{}: {why}", kind.as_str()));
                if background::unit_daemon_runs(&run.host) {
                    errors.push("its daemon still runs, so no other way was tried".into());
                    break;
                }
            }
            Err(why) => errors.push(why),
        }
    }
    let Some(kind) = running else {
        run.undo(previous.as_deref(), mode, state_dir_is_new, was_skipped);
        if linger_enabled {
            errors.push(format!("linger was turned on for {} and is still on", run.host.user));
        }
        return Ok(json!({"ok": false, "error": errors.join("; "), "linger_enabled": linger_enabled}));
    };

    // Upgrade (7.2): the old version directory goes once no host state names it.
    if let Some(old) = previous.filter(|old| *old != run.layout.version_name) {
        report(run.drop_version(&old));
    }
    if kind != UnitKind::User {
        report(point_unit_at_a_kept_version(&run.manager, &run.host, &run.layout));
    }
    run.unlock(Some(kind));
    let unit = run.manager.unit(kind, &run.host);
    Ok(json!({
        "ok": true,
        "unit_kind": kind.as_str(),
        "unit_name": unit.as_ref().map(|u| &u.name),
        "unit_path": unit.as_ref().map(|u| &u.path),
        "linger_enabled": linger_enabled,
        "bin": bin,
        "version": crate::state::VERSION,
        "sha256": run.host.exe_sha256,
        "state_dir": state_dir,
        "socket": host::socket_path(Some(kind), run.host.uid),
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

/// In background mode the order matters, because Horos's health monitor may be connecting at this moment: with the lock
/// held, the mode goes first so that no bridge can start the helper again, then the helper. The socket directory goes at
/// the very end, because the lock is in it.
fn end_background(site: &Site, lock: Option<&Lock>, state_dir: &Path) -> Result<(), String> {
    host::write_mode(state_dir, None).map_err(io_err(state_dir))?;
    site.stop_helper(lock)
}

pub fn uninstall() -> Result<Value, String> {
    let host = Host::detect().map_err(|e| format!("cannot identify host: {e}"))?;
    let manager = Manager::from_env()?;
    let layout = Layout::of(&host)?;
    let site = Site::of(&host);
    let lock = lock_host(&site)?;
    let others = other_refs(&layout.hosts, &host.hostname);
    let current = read_ref(&host.state_dir()).filter(|v| *v != layout.version_name);
    let mut removed = Vec::new();

    let mode = site.mode();
    let had_helper = mode == Some(UnitKind::Background) || site.has_record();
    if had_helper {
        end_background(&site, lock.as_ref(), &host.state_dir())?;
    }
    for unit in [UnitKind::User, UnitKind::System].into_iter().filter_map(|k| manager.unit(k, &host)) {
        if !unit.path.exists() {
            continue;
        }
        // A user unit on a shared home is one file for every node: it goes with the last host (7.4).
        let last = others.is_empty() || unit.kind == UnitKind::System;
        // In background mode a user unit is another host's, and this login may have no user manager to ask.
        if mode != Some(UnitKind::Background) || unit.kind == UnitKind::System || background::unit_daemon_runs(&host) {
            stop_unit(&manager, &unit, &host, last)?;
        }
        if last {
            manager.remove_unit(&unit, &host)?;
            removed.push(unit.path);
        } else {
            manager.skip_here(&unit, &host, true)?;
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
    // An upgrade may have come between: this binary is then not the version the host ran.
    if let Some(current) = current.filter(|v| !others.contains(v)) {
        remove_tree(&layout.agentd.join(current), &mut removed)?;
    }
    if !others.is_empty() {
        point_unit_at_a_kept_version(&manager, &host, &layout)?;
    }
    for dir in [&layout.hosts, &layout.agentd, &host.home.join(".horos")] {
        prune_empty(dir, &mut removed)?;
    }
    if let Some(lock) = lock {
        if had_helper {
            site.clear(&lock).map_err(io_err(&site.socket_dir()))?;
            removed.push(site.socket_dir());
        } else {
            site.leave(&lock);
        }
    }
    Ok(json!({"ok": true, "removed": removed, "binary_removed": refs_left == 0, "refs_left": refs_left}))
}
