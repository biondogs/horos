//! `fs.*` methods (spec 8.3). Every path goes through [`Rules::check`] and the call acts on the real path returned.

pub(crate) mod content;
mod tree;

use crate::clock;
use crate::dispatch::Call;
use crate::paths::Rules;
use crate::proto::{ErrorCode, RpcError, RpcResult};
use serde_json::{json, Value};
use std::fs::Metadata;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

pub fn handle(call: &mut Call, method: &str, params: Value) -> RpcResult {
    let rules = Rules::new(&call.policy.paths, &call.daemon.host.home);
    match method {
        "fs.read" => content::read(call, &rules, params),
        "fs.write" => content::write(call, &rules, params),
        "fs.patch" => content::patch(call, &rules, params),
        "fs.stat" => tree::stat(call, &rules, params),
        "fs.list" => tree::list(call, rules, params),
        "fs.search" => tree::search(call, rules, params),
        "fs.mkdir" => tree::mkdir(call, &rules, params),
        "fs.move" => tree::rename(call, &rules, params),
        "fs.remove" => tree::remove(call, &rules, params),
        other => Err(RpcError::new(ErrorCode::Unsupported, format!("unknown method {other}"))),
    }
}

fn kind(meta: &Metadata) -> &'static str {
    let t = meta.file_type();
    if t.is_symlink() {
        "symlink"
    } else if t.is_dir() {
        "dir"
    } else if t.is_file() {
        "file"
    } else {
        "other"
    }
}

fn entry_json(path: &Path, meta: &Metadata) -> Value {
    json!({
        "path": path,
        "type": kind(meta),
        "size": meta.len(),
        "mode": meta.mode() & 0o7777,
        "mtime": meta.modified().map(clock::unix_secs).unwrap_or(0.0),
    })
}

fn yes() -> bool {
    true
}
