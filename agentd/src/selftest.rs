//! `self-test` (spec 7.1 step 4): hash self, report the account and service-manager facts install needs.
//! Side-effect free: it creates no state directory and no socket.

use crate::host::{self, Host};
use crate::probe;
use crate::runner;
use crate::state::VERSION;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

const SHARED_FS: &[&str] = &["nfs", "nfs4", "gpfs", "lustre", "wekafs", "cifs", "smb3", "beegfs", "ceph", "glusterfs"];

/// `sudo -n true`: `None` when there is no sudo, else whether it works without a password.
pub fn sudo_n() -> Option<bool> {
    let sudo = probe::which("sudo")?;
    let mut cmd = Command::new(sudo);
    cmd.args(["-n", "true"]);
    let limits = runner::Limits { timeout: Duration::from_secs(5), max_output: 4096, spool: None };
    Some(runner::run(cmd, None, &limits).ok()?.exit_code() == Some(0))
}

fn home_fstype(home: &Path) -> Option<String> {
    probe::mounts()
        .into_iter()
        .filter(|m| home.starts_with(&m.mount))
        .max_by_key(|m| m.mount.as_os_str().len())
        .map(|m| m.fstype)
}

#[cfg(target_os = "linux")]
fn systemd_facts(host: &Host) -> Value {
    let runtime = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from).unwrap_or_else(|| format!("/run/user/{}", host.uid).into());
    json!({
        "user_manager": runtime.join("systemd/private").exists(),
        "linger": Path::new("/var/lib/systemd/linger").join(&host.user).exists(),
    })
}

#[cfg(not(target_os = "linux"))]
fn systemd_facts(_host: &Host) -> Value {
    json!({"user_manager": false, "linger": false, "note": "not a Linux host"})
}

pub fn run(expect_sha256: Option<&str>) -> i32 {
    let host = match Host::detect() {
        Ok(h) => h,
        Err(e) => {
            println!("{}", json!({"ok": false, "failures": [format!("cannot identify host: {e}")]}));
            return 1;
        }
    };
    let mut failures: Vec<String> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    if let Some(want) = expect_sha256.filter(|w| *w != host.exe_sha256) {
        failures.push(format!("sha256 mismatch: binary is {}, expected {want}", host.exe_sha256));
    }
    let socket = host.default_socket();
    if let Err(e) = host::check_socket_len(&socket) {
        failures.push(e);
    }
    if !host.home.is_dir() {
        failures.push(format!("home {} is not a directory", host.home.display()));
    }
    let (os, arch) = (std::env::consts::OS, std::env::consts::ARCH);
    if os != "linux" || !matches!(arch, "x86_64" | "aarch64") {
        warnings.push(format!("{os}/{arch} is not a v1 install target (x86_64/aarch64 Linux)"));
    }
    let fstype = home_fstype(&host.home);
    let uname = nix::sys::utsname::uname().ok();
    let report = json!({
        "ok": failures.is_empty(),
        "version": VERSION,
        "sha256": host.exe_sha256,
        "exe": host.exe,
        "os": os,
        "arch": arch,
        "kernel": uname.as_ref().map(|u| u.release().to_string_lossy().into_owned()),
        "user": host.user,
        "uid": host.uid,
        "home": host.home,
        "shell": host.shell,
        "hostname": host.hostname,
        "state_dir": host.state_dir(),
        "socket": socket,
        "xdg_runtime_dir": std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from),
        "systemd": systemd_facts(&host),
        "sudo_n": sudo_n(),
        "home_fstype": fstype,
        "shared_home_hint": fstype.as_deref().is_some_and(|f| SHARED_FS.contains(&f) || f.starts_with("fuse.")),
        "failures": failures,
        "warnings": warnings,
    });
    println!("{}", serde_json::to_string_pretty(&report).unwrap_or_default());
    i32::from(!failures.is_empty())
}
