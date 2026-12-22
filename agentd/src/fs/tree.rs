//! Directory-level `fs.*`: stat, list, search, mkdir, move, remove. Walks never enter a denied subtree.

use super::{entry_json, yes};
use crate::dispatch::Call;
use crate::paths::{Access, Follow, Rules};
use crate::proto::{parse_params, ErrorCode, RpcError, RpcResult};
use globset::{GlobBuilder, GlobMatcher};
use ignore::{WalkBuilder, Walk};
use regex::Regex;
use serde::Deserialize;
use serde_json::{json, Value};
use std::fs::{self, Permissions};
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;

const MAX_DEPTH: usize = 32;
const MAX_LIST: usize = 100_000;
const MAX_MATCHES: usize = 10_000;
const MAX_SEARCH_FILE: u64 = 16 * 1024 * 1024;
const MAX_LINE_CHARS: usize = 500;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PathParams {
    path: String,
}

fn default_depth() -> usize {
    1
}
fn default_list_max() -> usize {
    10_000
}
fn default_matches() -> usize {
    200
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListParams {
    path: String,
    #[serde(default = "default_depth")]
    depth: usize,
    glob: Option<String>,
    #[serde(default = "default_list_max")]
    max_entries: usize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SearchParams {
    path: String,
    regex: String,
    glob: Option<String>,
    #[serde(default = "default_matches")]
    max_results: usize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MkdirParams {
    path: String,
    #[serde(default = "yes")]
    parents: bool,
    mode: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MoveParams {
    from: String,
    to: String,
    #[serde(default)]
    overwrite: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RemoveParams {
    path: String,
    #[serde(default)]
    recursive: bool,
}

fn matcher(glob: Option<&str>) -> Result<Option<GlobMatcher>, RpcError> {
    glob.map(|g| {
        GlobBuilder::new(g)
            .literal_separator(false)
            .build()
            .map(|g| g.compile_matcher())
            .map_err(|e| RpcError::invalid(format!("bad glob: {e}")))
    })
    .transpose()
}

fn walker(root: &Path, rules: Rules, standard_filters: bool, depth: Option<usize>) -> Walk {
    let rules = Arc::new(rules);
    WalkBuilder::new(root)
        .standard_filters(standard_filters)
        .follow_links(false)
        .max_depth(depth)
        .filter_entry(move |e| rules.denied(e.path()).is_none())
        .build()
}

pub fn stat(call: &mut Call, rules: &Rules, params: Value) -> RpcResult {
    let p: PathParams = parse_params(params)?;
    call.entry.path = Some(p.path.clone());
    let path = rules.check(&p.path, Access::Read, Follow::All)?;
    Ok(entry_json(&path, &fs::metadata(&path)?))
}

pub fn list(call: &mut Call, rules: Rules, params: Value) -> RpcResult {
    let p: ListParams = parse_params(params)?;
    call.entry.path = Some(p.path.clone());
    let root = rules.check(&p.path, Access::Read, Follow::All)?;
    if !fs::metadata(&root)?.is_dir() {
        return Err(RpcError::invalid(format!("{} is not a directory", root.display())));
    }
    let glob = matcher(p.glob.as_deref())?;
    let max = p.max_entries.min(MAX_LIST);
    let (mut entries, mut truncated) = (Vec::new(), false);
    for item in walker(&root, rules, false, Some(p.depth.clamp(1, MAX_DEPTH))) {
        let Ok(item) = item else { continue };
        let rel = item.path().strip_prefix(&root).unwrap_or(item.path());
        if item.depth() == 0 || glob.as_ref().is_some_and(|g| !g.is_match(rel)) {
            continue;
        }
        let Ok(meta) = item.path().symlink_metadata() else { continue };
        if entries.len() == max {
            truncated = true;
            break;
        }
        entries.push(entry_json(rel, &meta));
    }
    Ok(json!({"path": root, "entries": entries, "truncated": truncated}))
}

fn searchable(path: &Path) -> Option<String> {
    let mut bytes = Vec::new();
    fs::File::open(path).ok()?.take(MAX_SEARCH_FILE).read_to_end(&mut bytes).ok()?;
    let probe = &bytes[..bytes.len().min(8192)];
    (!probe.contains(&0)).then(|| String::from_utf8_lossy(&bytes).into_owned())
}

pub fn search(call: &mut Call, rules: Rules, params: Value) -> RpcResult {
    let p: SearchParams = parse_params(params)?;
    call.entry.path = Some(p.path.clone());
    let root = rules.check(&p.path, Access::Read, Follow::All)?;
    let re = Regex::new(&p.regex).map_err(|e| RpcError::invalid(format!("bad regex: {e}")))?;
    let glob = matcher(p.glob.as_deref())?;
    let max = p.max_results.min(MAX_MATCHES);
    let (mut matches, mut truncated) = (Vec::new(), false);
    'files: for item in walker(&root, rules, true, None) {
        let Ok(item) = item else { continue };
        let rel = item.path().strip_prefix(&root).unwrap_or(item.path());
        let is_file = item.file_type().is_some_and(|t| t.is_file());
        if !is_file || glob.as_ref().is_some_and(|g| !g.is_match(rel)) {
            continue;
        }
        let Some(text) = searchable(item.path()) else { continue };
        for (n, line) in text.lines().enumerate().filter(|(_, l)| re.is_match(l)) {
            if matches.len() == max {
                truncated = true;
                break 'files;
            }
            let shown: String = line.chars().take(MAX_LINE_CHARS).collect();
            matches.push(json!({"path": item.path(), "line": n + 1, "text": shown}));
        }
    }
    Ok(json!({"matches": matches, "truncated": truncated}))
}

pub fn mkdir(call: &mut Call, rules: &Rules, params: Value) -> RpcResult {
    let p: MkdirParams = parse_params(params)?;
    call.entry.path = Some(p.path.clone());
    let path = rules.check(&p.path, Access::Write, Follow::All)?;
    match p.parents {
        true => fs::create_dir_all(&path)?,
        false => fs::create_dir(&path)?,
    }
    if let Some(mode) = p.mode {
        fs::set_permissions(&path, Permissions::from_mode(mode & 0o7777))?;
    }
    Ok(json!({"path": path}))
}

pub fn rename(call: &mut Call, rules: &Rules, params: Value) -> RpcResult {
    let p: MoveParams = parse_params(params)?;
    call.entry.path = Some(p.from.clone());
    call.entry.to = Some(p.to.clone());
    let from = rules.check(&p.from, Access::Write, Follow::NoFollowLast)?;
    rules.check_subtree(&from)?;
    let to = rules.check(&p.to, Access::Write, Follow::NoFollowLast)?;
    if !p.overwrite && to.symlink_metadata().is_ok() {
        return Err(RpcError::new(ErrorCode::Conflict, format!("{} exists; pass overwrite: true", to.display())));
    }
    fs::rename(&from, &to)?;
    Ok(json!({"from": from, "to": to}))
}

pub fn remove(call: &mut Call, rules: &Rules, params: Value) -> RpcResult {
    let p: RemoveParams = parse_params(params)?;
    call.entry.path = Some(p.path.clone());
    let path = rules.check(&p.path, Access::Write, Follow::NoFollowLast)?;
    if path.symlink_metadata()?.is_dir() {
        if !p.recursive {
            return Err(RpcError::invalid(format!("{} is a directory; pass recursive: true", path.display())));
        }
        rules.check_subtree(&path)?;
        fs::remove_dir_all(&path)?;
    } else {
        fs::remove_file(&path)?;
    }
    Ok(json!({"removed": path}))
}
