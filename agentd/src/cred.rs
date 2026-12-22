//! `cred.*` methods (R2-03 8.2): the login user's SSH key list file, edited only through these four calls.
//! The path is resolved here, never supplied; key bodies are parsed and never logged or returned (fingerprints only).

use crate::digest;
use crate::dispatch::{require_operator, Call};
use crate::fs::content::replace;
use crate::proto::{parse_params, ErrorCode, RpcError, RpcResult};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const AK_NAME: &str = "authorized_keys";
const MARKER_ROOT: &str = "horos:";
const KEY_TYPES: &[&str] = &[
    "ssh-ed25519",
    "ssh-rsa",
    "ssh-dss",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
];
const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const MAX_TOKEN: usize = 200;

/// Serializes the read-check-write sequences: `if_sha256` guards other writers, this guards our own connections.
static LOCK: Mutex<()> = Mutex::new(());

pub fn handle(call: &mut Call, method: &str, params: Value) -> RpcResult {
    require_operator(call, method)?;
    let _guard = LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let file = AkFile::resolve(call);
    call.entry.path = Some(file.path.display().to_string());
    match method {
        "cred.ak_list" => list(call, &file, params),
        "cred.ak_add" => add(&file, params),
        "cred.ak_remove" => remove(&file, params),
        "cred.ak_restore" => restore(&file, params),
        other => Err(RpcError::new(ErrorCode::Unsupported, format!("unknown method {other}"))),
    }
}

struct AkFile {
    dir: PathBuf,
    path: PathBuf,
    backup: PathBuf,
}

fn backup_path(dir: &Path) -> PathBuf {
    dir.join(format!("{AK_NAME}.horos-bak"))
}

/// Uninstall (R2-01 7.3): removes this module's backup file, exactly that name in `<home>/.ssh`, nothing else.
pub fn remove_backup(home: &Path) -> io::Result<Option<PathBuf>> {
    let path = backup_path(&home.join(".ssh"));
    match fs::remove_file(&path) {
        Ok(()) => Ok(Some(path)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

impl AkFile {
    fn resolve(call: &Call) -> AkFile {
        let dir = call.daemon.host.home.join(".ssh");
        AkFile { path: dir.join(AK_NAME), backup: backup_path(&dir), dir }
    }

    /// The current bytes (empty when the file does not exist yet); a symlink is refused rather than replaced.
    fn read(&self) -> Result<Vec<u8>, RpcError> {
        match fs::symlink_metadata(&self.path) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(RpcError::new(ErrorCode::Unsupported, "the SSH key list file is a symlink"))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e.into()),
            Ok(_) => {}
        }
        Ok(fs::read(&self.path)?)
    }

    fn mode(&self) -> u32 {
        fs::metadata(&self.path).map_or(0o600, |m| m.mode() & 0o7777)
    }

    /// Snapshot to the 0600 backup file, then atomic replace keeping the mode (the spec 8.4 rollback relies on both).
    fn store(&self, old: &[u8], new: &[u8]) -> Result<String, RpcError> {
        if !self.dir.exists() {
            fs::DirBuilder::new().mode(0o700).create(&self.dir)?;
        }
        replace(&self.backup, old, 0o600)?;
        replace(&self.path, new, self.mode())?;
        Ok(digest::sha256_hex(new))
    }
}

fn expect_sha(current: &[u8], want: &str) -> Result<(), RpcError> {
    let have = digest::sha256_hex(current);
    match have == want {
        true => Ok(()),
        false => Err(RpcError::new(ErrorCode::Conflict, "the SSH key list file changed (sha256 mismatch)")
            .with_data(json!({"sha256": have}))),
    }
}

fn b64_decode(s: &str) -> Option<Vec<u8>> {
    let (mut out, mut acc, mut bits) = (Vec::new(), 0u32, 0u32);
    for c in s.trim_end_matches('=').bytes() {
        acc = acc << 6 | B64.iter().position(|&b| b == c)? as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

fn b64_encode_nopad(bytes: &[u8]) -> String {
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk.iter().enumerate().fold(0u32, |n, (i, b)| n | (*b as u32) << (16 - 8 * i));
        for i in 0..=chunk.len() {
            out.push(B64[(n >> (18 - 6 * i) & 63) as usize] as char);
        }
    }
    out
}

/// `SHA256:<b64>` of the key blob, only when the blob decodes and names the same key type.
fn fingerprint(key_type: &str, blob_b64: &str) -> Option<String> {
    let blob = b64_decode(blob_b64)?;
    let len = u32::from_be_bytes(blob.get(..4)?.try_into().ok()?) as usize;
    (blob.get(4..4 + len)? == key_type.as_bytes()).then(|| format!("SHA256:{}", b64_encode_nopad(&Sha256::digest(&blob))))
}

/// Whitespace-separated fields as byte ranges; double quotes (option values) keep spaces inside one field.
fn fields(line: &str) -> Vec<(usize, usize)> {
    let (mut out, mut start, mut quoted, mut skip) = (Vec::new(), None, false, false);
    for (i, c) in line.char_indices() {
        if std::mem::take(&mut skip) {
            continue;
        }
        match (start, c) {
            (None, ' ' | '\t') => {}
            (None, _) => (start, quoted) = (Some(i), c == '"'),
            (Some(s), ' ' | '\t') if !quoted => {
                out.push((s, i));
                start = None;
            }
            (Some(_), '"') => quoted = !quoted,
            (Some(_), '\\') if quoted => skip = true,
            _ => {}
        }
    }
    out.extend(start.map(|s| (s, line.len())));
    out
}

struct KeyLine<'a> {
    fingerprint: String,
    comment: &'a str,
}

impl KeyLine<'_> {
    fn marker(&self) -> Option<&str> {
        self.comment.split_whitespace().find(|t| t.starts_with(MARKER_ROOT))
    }
}

fn parse_line(line: &str) -> Option<KeyLine<'_>> {
    let f = fields(line);
    let k = f.iter().position(|&(s, e)| KEY_TYPES.contains(&&line[s..e]))?;
    let (ts, te) = f[k];
    let (bs, be) = *f.get(k + 1)?;
    Some(KeyLine { fingerprint: fingerprint(&line[ts..te], &line[bs..be])?, comment: line[be..].trim() })
}

fn token_ok(s: &str, root: &str) -> bool {
    s.starts_with(root)
        && s.len() <= MAX_TOKEN
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._:@/+=-".contains(&b))
}

fn marker_param(s: &str, what: &str) -> Result<(), RpcError> {
    token_ok(s, MARKER_ROOT).then_some(()).ok_or_else(|| RpcError::invalid(format!("{what} must be a horos: token of [A-Za-z0-9._:@/+=-]")))
}

fn list(call: &Call, file: &AkFile, params: Value) -> RpcResult {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct P {
        user: Option<String>,
    }
    let p: P = parse_params(params)?;
    if p.user.is_some_and(|u| u != call.daemon.host.user) {
        return Err(RpcError::invalid("user must be the login user"));
    }
    let bytes = file.read()?;
    let text = String::from_utf8_lossy(&bytes);
    let lines: Vec<Value> = text
        .lines()
        .enumerate()
        .filter_map(|(i, l)| {
            let k = parse_line(l)?;
            let mut v = json!({"n": i + 1, "fingerprint": k.fingerprint, "comment": k.comment});
            if let Some(m) = k.marker() {
                v["marker"] = json!(m);
            }
            Some(v)
        })
        .collect();
    Ok(json!({"path": file.path, "sha256": digest::sha256_hex(&bytes), "lines": lines}))
}

fn add(file: &AkFile, params: Value) -> RpcResult {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct P {
        pubkey: String,
        marker: String,
        if_sha256: String,
    }
    let p: P = parse_params(params)?;
    marker_param(&p.marker, "marker")?;
    let bad = || RpcError::invalid("pubkey is not a single valid public key line");
    let f: Vec<&str> = p.pubkey.split_whitespace().collect();
    if p.pubkey.chars().any(char::is_control) || f.len() < 2 || !KEY_TYPES.contains(&f[0]) || fingerprint(f[0], f[1]).is_none() {
        return Err(bad());
    }
    let old = file.read()?;
    expect_sha(&old, &p.if_sha256)?;
    let mut new = old.clone();
    if new.last().is_some_and(|&b| b != b'\n') {
        new.push(b'\n');
    }
    new.extend_from_slice(format!("{} {} {}\n", f[0], f[1], p.marker).as_bytes());
    Ok(json!({"sha256": file.store(&old, &new)?}))
}

fn remove(file: &AkFile, params: Value) -> RpcResult {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct P {
        fingerprint: String,
        marker_prefix: String,
        if_sha256: String,
    }
    let p: P = parse_params(params)?;
    marker_param(&p.marker_prefix, "marker_prefix")?;
    if !p.fingerprint.strip_prefix("SHA256:").is_some_and(|b| !b.is_empty() && b.bytes().all(|c| B64.contains(&c))) {
        return Err(RpcError::invalid("fingerprint must be SHA256:<base64>"));
    }
    let old = file.read()?;
    expect_sha(&old, &p.if_sha256)?;
    let (mut kept, mut removed, mut unmarked) = (Vec::new(), 0, Vec::new());
    for (i, raw) in old.split_inclusive(|&b| b == b'\n').enumerate() {
        let text = String::from_utf8_lossy(raw);
        match parse_line(&text).filter(|k| k.fingerprint == p.fingerprint) {
            Some(k) if k.marker().is_some_and(|m| m.starts_with(&p.marker_prefix)) => removed += 1,
            Some(_) => unmarked.push(i + 1),
            None => kept.extend_from_slice(raw),
        }
    }
    if !unmarked.is_empty() {
        return Err(RpcError::new(ErrorCode::UnmarkedLine, "fingerprint matches a line without the horos marker; nothing removed")
            .with_data(json!({"lines": unmarked})));
    }
    let sha = match removed {
        0 => digest::sha256_hex(&old),
        _ => file.store(&old, &kept)?,
    };
    Ok(json!({"sha256": sha, "removed": removed}))
}

/// `backup` is the sha256 of the snapshot the daemon holds (the `if_sha256` the caller used for the change).
fn restore(file: &AkFile, params: Value) -> RpcResult {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct P {
        expect_sha256_after: String,
        backup: String,
    }
    let p: P = parse_params(params)?;
    let current = file.read()?;
    expect_sha(&current, &p.expect_sha256_after)?;
    let snapshot = fs::read(&file.backup)?;
    let have = digest::sha256_hex(&snapshot);
    if have != p.backup {
        return Err(RpcError::new(ErrorCode::Conflict, "the daemon's backup is not the requested snapshot")
            .with_data(json!({"backup_sha256": have})));
    }
    replace(&file.path, &snapshot, file.mode())?;
    Ok(json!({"sha256": have}))
}
