//! Agent policy (spec 6): the daemon's defence-in-depth copy of what Horos allows.

use crate::digest;
use crate::proto::RpcError;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Group {
    Stats,
    FsRead,
    FsWrite,
    Exec,
    Script,
    Proc,
    Pty,
    Sudo,
}

impl Group {
    pub fn name(self) -> &'static str {
        match self {
            Group::Stats => "stats",
            Group::FsRead => "fs_read",
            Group::FsWrite => "fs_write",
            Group::Exec => "exec",
            Group::Script => "script",
            Group::Proc => "proc",
            Group::Pty => "pty",
            Group::Sudo => "sudo",
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Preset {
    Observe,
    Operate,
    Full,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Groups {
    pub stats: bool,
    pub fs_read: bool,
    pub fs_write: bool,
    pub exec: bool,
    pub script: bool,
    pub proc: bool,
    pub pty: bool,
    pub sudo: bool,
}

impl Groups {
    fn get(&self, g: Group) -> bool {
        match g {
            Group::Stats => self.stats,
            Group::FsRead => self.fs_read,
            Group::FsWrite => self.fs_write,
            Group::Exec => self.exec,
            Group::Script => self.script,
            Group::Proc => self.proc,
            Group::Pty => self.pty,
            Group::Sudo => self.sudo,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GroupOverrides {
    pub stats: Option<bool>,
    pub fs_read: Option<bool>,
    pub fs_write: Option<bool>,
    pub exec: Option<bool>,
    pub script: Option<bool>,
    pub proc: Option<bool>,
    pub pty: Option<bool>,
    pub sudo: Option<bool>,
}

impl GroupOverrides {
    fn get(&self, g: Group) -> Option<bool> {
        match g {
            Group::Stats => self.stats,
            Group::FsRead => self.fs_read,
            Group::FsWrite => self.fs_write,
            Group::Exec => self.exec,
            Group::Script => self.script,
            Group::Proc => self.proc,
            Group::Pty => self.pty,
            Group::Sudo => self.sudo,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProfileOverride {
    pub groups: GroupOverrides,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Paths {
    pub read: Vec<String>,
    pub write: Vec<String>,
    pub deny: Vec<String>,
}

impl Default for Paths {
    fn default() -> Self {
        Paths { read: vec![], write: vec![], deny: vec!["~/.ssh".into(), "~/.horos".into(), "~/.gnupg".into()] }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    pub exec_timeout_s: u64,
    pub max_output_bytes: usize,
    pub max_procs: u32,
    pub max_pty_sessions: u32,
    pub pty_idle_timeout_s: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            exec_timeout_s: 600,
            max_output_bytes: 1024 * 1024,
            max_procs: 8,
            max_pty_sessions: 4,
            pty_idle_timeout_s: 14_400,
        }
    }
}

/// Fields missing from `policy.json` default to off / empty, never to a preset.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Policy {
    pub preset: Option<Preset>,
    pub groups: Groups,
    pub paths: Paths,
    pub limits: Limits,
    /// proc output spools under node-local `/var/tmp/horos-agentd-<uid>/` instead of the host state dir (7.4).
    pub spool_local: bool,
    pub tools: BTreeMap<String, bool>,
    pub profiles: BTreeMap<String, ProfileOverride>,
}

impl Policy {
    /// What the daemon enforces with no valid `policy.json`: stats only, until Horos pushes a policy.
    pub fn stats_only() -> Policy {
        Policy { groups: Groups { stats: true, ..Groups::default() }, ..Policy::default() }
    }

    /// Profile overrides can only narrow: a group is on only if the base and the caller's profile both allow it.
    pub fn check_group(&self, group: Group, profile: &str) -> Result<(), RpcError> {
        let narrowed = self.profiles.get(profile).and_then(|p| p.groups.get(group));
        if self.groups.get(group) && narrowed != Some(false) {
            Ok(())
        } else {
            Err(RpcError::denied(format!("groups.{}", group.name())))
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    File,
    Missing,
    Invalid(String),
}

#[derive(Clone, Debug)]
pub struct Loaded {
    pub policy: Policy,
    /// sha256 of the canonical JSON (keys sorted, no whitespace); `None` when no valid file is in force.
    pub sha256: Option<String>,
    pub source: Source,
}

/// Canonical policy bytes: compact JSON with object keys sorted (serde_json's map is ordered).
pub fn canonical(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).expect("a serde_json::Value always serializes")
}

pub fn parse(value: &Value) -> Result<(Policy, Vec<u8>), String> {
    let policy: Policy = serde_json::from_value(value.clone()).map_err(|e| format!("invalid policy: {e}"))?;
    Ok((policy, canonical(value)))
}

pub fn load(path: &Path, uid: u32) -> Loaded {
    let fallback = |source| Loaded { policy: Policy::stats_only(), sha256: None, source };
    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return fallback(Source::Missing),
        Err(e) => return fallback(Source::Invalid(e.to_string())),
    };
    if meta.uid() != uid || meta.mode() & 0o077 != 0 {
        return fallback(Source::Invalid(format!("{} must be owned by uid {uid} and mode 0600", path.display())));
    }
    let parsed = fs::read(path)
        .map_err(|e| e.to_string())
        .and_then(|b| serde_json::from_slice::<Value>(&b).map_err(|e| e.to_string()))
        .and_then(|v| parse(&v));
    match parsed {
        Ok((policy, bytes)) => Loaded { policy, sha256: Some(digest::sha256_hex(&bytes)), source: Source::File },
        Err(e) => fallback(Source::Invalid(e)),
    }
}

/// Validates and atomically stores a pushed policy as 0600 canonical JSON.
pub fn store(path: &Path, value: &Value) -> Result<Loaded, RpcError> {
    let (policy, bytes) = parse(value).map_err(RpcError::invalid)?;
    let tmp = path.with_extension(format!("json.{}.tmp", digest::random_token()?));
    let written = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .and_then(|mut f| f.write_all(&bytes).and_then(|_| f.sync_all()))
        .and_then(|_| fs::rename(&tmp, path));
    if let Err(e) = written {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(Loaded { policy, sha256: Some(digest::sha256_hex(&bytes)), source: Source::File })
}
