//! Host identity and the on-disk layout of spec 7.4 (per-host state dir, node-local socket).

use crate::digest;
use nix::unistd::{getuid, User};
use std::env;
use std::fs::{self, DirBuilder};
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

#[cfg(target_os = "linux")]
pub const SUN_PATH_MAX: usize = 107;
#[cfg(not(target_os = "linux"))]
pub const SUN_PATH_MAX: usize = 103;

#[derive(Debug, Clone)]
pub struct Host {
    pub hostname: String,
    pub user: String,
    pub uid: u32,
    pub home: PathBuf,
    pub shell: String,
    pub exe: PathBuf,
    pub exe_sha256: String,
}

impl Host {
    pub fn detect() -> io::Result<Host> {
        let uid = getuid();
        let account = User::from_uid(uid).map_err(io::Error::other)?;
        let user = account.as_ref().map(|u| u.name.clone()).or_else(|| env::var("USER").ok()).unwrap_or_default();
        let home = env::var_os("HOME")
            .map(PathBuf::from)
            .or_else(|| account.as_ref().map(|u| u.dir.clone()))
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no HOME and no passwd entry"))?;
        let shell = env::var("SHELL")
            .ok()
            .filter(|s| !s.is_empty())
            .or_else(|| account.as_ref().map(|u| u.shell.to_string_lossy().into_owned()))
            .unwrap_or_else(|| "/bin/sh".into());
        let exe = env::current_exe()?;
        let exe_sha256 = digest::sha256_file(&exe)?;
        Ok(Host { hostname: hostname_component(), user, uid: uid.as_raw(), home, shell, exe, exe_sha256 })
    }

    pub fn state_dir(&self) -> PathBuf {
        self.home.join(".horos/agentd/hosts").join(&self.hostname)
    }

    pub fn default_socket(&self) -> PathBuf {
        default_socket(self.uid)
    }
}

pub fn default_socket(uid: u32) -> PathBuf {
    match env::var_os("XDG_RUNTIME_DIR").filter(|v| !v.is_empty()) {
        Some(dir) => PathBuf::from(dir).join("horos-agentd.sock"),
        None => PathBuf::from(format!("/tmp/horos-agentd-{uid}")).join("agentd.sock"),
    }
}

/// The hostname as a single safe path component (state dirs are keyed by it on shared homes).
/// `HOROS_AGENTD_HOSTNAME` overrides it: the test seam that lets two fake nodes share one HOME.
pub fn hostname_component() -> String {
    let raw = env::var("HOROS_AGENTD_HOSTNAME")
        .ok()
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| nix::unistd::gethostname().map(|h| h.to_string_lossy().into_owned()).unwrap_or_default());
    let clean: String =
        raw.chars().map(|c| if c.is_ascii_alphanumeric() || "._-".contains(c) { c } else { '_' }).collect();
    let clean = clean.trim_start_matches('.').to_string();
    if clean.is_empty() {
        "unknown-host".into()
    } else {
        clean
    }
}

pub fn check_socket_len(socket: &Path) -> Result<(), String> {
    let len = socket.as_os_str().len();
    if len > SUN_PATH_MAX {
        return Err(format!("socket path is {len} bytes, over the {SUN_PATH_MAX}-byte sun_path limit"));
    }
    Ok(())
}

/// Creates `dir` (and parents) and requires it to be owned by `uid` with no group/other access.
pub fn private_dir(dir: &Path, uid: u32) -> io::Result<()> {
    DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    let meta = fs::metadata(dir)?;
    if meta.uid() != uid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} is owned by uid {}, not {uid}", dir.display(), meta.uid()),
        ));
    }
    if meta.mode() & 0o077 != 0 {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}
