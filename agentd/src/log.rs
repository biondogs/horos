//! Daemon JSONL log (spec 9.4). [`Entry`] has no field for script bodies, file contents, output or env values,
//! so none of them can be written by construction.

use crate::clock;
use crate::proto::Caller;
use serde::Serialize;
use serde_json::Value;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const ROTATE_BYTES: u64 = 10 * 1024 * 1024;
const KEEP_ROTATED: u32 = 5;
pub const MAX_TAIL_LINES: usize = 500;

#[derive(Debug, Default, Serialize)]
pub struct Entry {
    pub ts: String,
    pub event: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub caller: Option<Caller>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub argv: Option<Vec<String>>,
    /// proc handle or pty sid.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub handle: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub script_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub script_len: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub env_keys: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signal: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes_in: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes_out: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<crate::proto::ErrorCode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<&'static str>,
}

impl Entry {
    pub fn lifecycle(event: &'static str) -> Self {
        Entry { ts: clock::now_rfc3339(), event, ..Entry::default() }
    }
}

pub struct Log {
    path: PathBuf,
    file: Mutex<File>,
}

fn open_append(path: &Path) -> io::Result<File> {
    OpenOptions::new().create(true).append(true).mode(0o600).open(path)
}

impl Log {
    pub fn open(path: PathBuf) -> io::Result<Log> {
        let file = open_append(&path)?;
        Ok(Log { path, file: Mutex::new(file) })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Appends one line. A log failure is reported on stderr and never fails the request it describes.
    pub fn write(&self, entry: &Entry) {
        if let Err(e) = self.try_write(entry) {
            eprintln!("horos-agentd: log write failed: {e}");
        }
    }

    fn try_write(&self, entry: &Entry) -> io::Result<()> {
        let mut line = serde_json::to_vec(entry).map_err(io::Error::other)?;
        line.push(b'\n');
        let mut file = self.file.lock().unwrap_or_else(|p| p.into_inner());
        if file.metadata()?.len() + line.len() as u64 > ROTATE_BYTES {
            self.rotate()?;
            *file = open_append(&self.path)?;
        }
        file.write_all(&line)
    }

    fn rotate(&self) -> io::Result<()> {
        let numbered = |n: u32| PathBuf::from(format!("{}.{n}", self.path.display()));
        for n in (1..KEEP_ROTATED).rev() {
            match fs::rename(numbered(n), numbered(n + 1)) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                _ => {}
            }
        }
        fs::rename(&self.path, numbered(1))
    }

    pub fn tail(&self, lines: usize) -> io::Result<Vec<Value>> {
        let text = fs::read_to_string(&self.path)?;
        let all: Vec<&str> = text.lines().collect();
        let start = all.len().saturating_sub(lines.min(MAX_TAIL_LINES));
        Ok(all[start..].iter().filter_map(|l| serde_json::from_str(l).ok()).collect())
    }
}
