//! File contents: `fs.read`, `fs.write` (atomic by default, `if_sha256` guard) and `fs.patch`.

use super::yes;
use crate::digest;
use crate::dispatch::Call;
use crate::paths::{Access, Follow, Rules};
use crate::proto::{parse_params, ErrorCode, RpcError, RpcResult};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

pub const MAX_READ: u64 = 256 * 1024 * 1024;
const DEFAULT_MODE: u32 = 0o644;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadParams {
    path: String,
    #[serde(default)]
    offset: u64,
    length: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WriteParams {
    path: String,
    mode: Option<u32>,
    #[serde(default)]
    create_dirs: bool,
    #[serde(default = "yes")]
    atomic: bool,
    if_sha256: Option<String>,
    stream: u32,
}

fn one() -> usize {
    1
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Edit {
    old: String,
    new: String,
    #[serde(default = "one")]
    count: usize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PatchParams {
    path: String,
    edits: Vec<Edit>,
    if_sha256: Option<String>,
}

fn is_text(bytes: &[u8]) -> bool {
    !bytes.contains(&0) && std::str::from_utf8(bytes).is_ok()
}

pub fn read(call: &mut Call, rules: &Rules, params: Value) -> RpcResult {
    let p: ReadParams = parse_params(params)?;
    call.entry.path = Some(p.path.clone());
    let path = rules.check(&p.path, Access::Read, Follow::All)?;
    let mut file = File::open(&path)?;
    let meta = file.metadata()?;
    if meta.is_dir() {
        return Err(RpcError::invalid(format!("{} is a directory; use fs.list", path.display())));
    }
    let size = meta.len();
    let start = p.offset.min(size);
    let want = p.length.unwrap_or(size - start).min(size - start);
    if want > MAX_READ {
        return Err(RpcError::new(ErrorCode::TooLarge, "read range over 256 MiB; pass offset/length")
            .with_data(json!({"size": size})));
    }
    let (mut hasher, mut picked, mut pos) = (Sha256::new(), Vec::with_capacity(want as usize), 0u64);
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        let (lo, hi) = (start.max(pos), (start + want).min(pos + n as u64));
        if lo < hi {
            picked.extend_from_slice(&buf[(lo - pos) as usize..(hi - pos) as usize]);
        }
        pos += n as u64;
    }
    let stream = call.conn.send_stream(&picked)?;
    Ok(json!({
        "size": size,
        "sha256": digest::hex(&hasher.finalize()),
        "mode": meta.mode() & 0o7777,
        "mtime": meta.modified().map(crate::clock::unix_secs).unwrap_or(0.0),
        "is_text": is_text(&picked),
        "offset": start,
        "length": picked.len(),
        "stream": stream,
    }))
}

fn check_expected(path: &Path, expected: Option<&str>) -> Result<(), RpcError> {
    let Some(want) = expected else { return Ok(()) };
    let current = match digest::sha256_file(path) {
        Ok(sha) => Some(sha),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.into()),
    };
    match current.as_deref() == Some(want) {
        true => Ok(()),
        false => Err(RpcError::new(ErrorCode::Conflict, "file does not match if_sha256")
            .with_data(json!({"sha256": current}))),
    }
}

/// Write to a sibling temp file, fsync, then rename over the target: readers see the old or the new file, never a mix.
pub(crate) fn replace(path: &Path, data: &[u8], mode: u32) -> Result<(), RpcError> {
    let name = path.file_name().ok_or_else(|| RpcError::invalid("path has no file name"))?;
    let tmp = path.with_file_name(format!(".{}.agentd-{}.tmp", name.to_string_lossy(), digest::random_token()?));
    let written = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .and_then(|mut f| {
            f.write_all(data)?;
            f.set_permissions(Permissions::from_mode(mode))?;
            f.sync_all()
        })
        .and_then(|_| fs::rename(&tmp, path));
    if written.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    written.map_err(Into::into)
}

pub fn write(call: &mut Call, rules: &Rules, params: Value) -> RpcResult {
    let p: WriteParams = parse_params(params)?;
    call.entry.path = Some(p.path.clone());
    let data = call.conn.take_stream(p.stream)?;
    if p.mode.is_some_and(|m| m > 0o7777) {
        return Err(RpcError::invalid("mode must be at most 0o7777"));
    }
    let path = rules.check(&p.path, Access::Write, Follow::All)?;
    check_expected(&path, p.if_sha256.as_deref())?;
    let existing = fs::metadata(&path).ok().map(|m| m.mode() & 0o7777);
    if p.create_dirs {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
    }
    let mode = p.mode.or(existing).unwrap_or(DEFAULT_MODE);
    if p.atomic {
        replace(&path, &data, mode)?;
    } else {
        let mut file = OpenOptions::new().write(true).create(true).truncate(true).mode(mode).open(&path)?;
        file.write_all(&data)?;
        if p.mode.is_some() {
            file.set_permissions(Permissions::from_mode(mode))?;
        }
    }
    Ok(json!({"sha256": digest::sha256_hex(&data), "size": data.len()}))
}

pub fn patch(call: &mut Call, rules: &Rules, params: Value) -> RpcResult {
    let p: PatchParams = parse_params(params)?;
    call.entry.path = Some(p.path.clone());
    rules.check(&p.path, Access::Read, Follow::All)?;
    let path = rules.check(&p.path, Access::Write, Follow::All)?;
    if p.edits.is_empty() {
        return Err(RpcError::invalid("edits must not be empty"));
    }
    let bytes = fs::read(&path)?;
    let sha = digest::sha256_hex(&bytes);
    if p.if_sha256.as_deref().is_some_and(|want| want != sha) {
        return Err(RpcError::new(ErrorCode::Conflict, "file does not match if_sha256").with_data(json!({"sha256": sha})));
    }
    let mut text = String::from_utf8(bytes).map_err(|_| RpcError::new(ErrorCode::Unsupported, "file is not UTF-8 text"))?;
    for (i, edit) in p.edits.iter().enumerate() {
        if edit.old.is_empty() || edit.count == 0 {
            return Err(RpcError::invalid(format!("edit {i}: old must be non-empty and count at least 1")));
        }
        let found = text.matches(edit.old.as_str()).count();
        if found != edit.count {
            return Err(RpcError::new(
                ErrorCode::Conflict,
                format!("edit {i}: old matches {found} times, expected {}", edit.count),
            )
            .with_data(json!({"edit": i, "found": found, "expected": edit.count})));
        }
        text = text.replacen(edit.old.as_str(), &edit.new, edit.count);
    }
    let mode = fs::metadata(&path)?.mode() & 0o7777;
    replace(&path, text.as_bytes(), mode)?;
    Ok(json!({"sha256": digest::sha256_hex(text.as_bytes()), "applied": p.edits.len(), "size": text.len()}))
}
