//! Path rules for `fs.*` (spec 6): `~` expansion, real-path resolution, deny wins.
//!
//! A path is checked on its resolved real path (symlinks and `..` resolved by the OS for the existing prefix,
//! lexically for a not-yet-existing tail, which cannot contain symlinks). Deny rules match the real path and the
//! lexical path; allow rules must match the real path.

use crate::policy::Paths;
use crate::proto::RpcError;
use std::fs;
use std::path::{Component, Path, PathBuf};

/// Always denied, whatever `policy.json` says: the daemon's own state (policy, log, spool) lives there.
const BUILTIN_DENY: &str = "~/.horos";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Read,
    Write,
}

/// `NoFollowLast` checks the link itself (remove, move) rather than what it points at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Follow {
    All,
    NoFollowLast,
}

struct DenyRule {
    rule: String,
    real: PathBuf,
    lexical: PathBuf,
}

pub struct Rules {
    deny: Vec<DenyRule>,
    read: Vec<PathBuf>,
    write: Vec<PathBuf>,
    home: PathBuf,
}

pub fn expand(raw: &str, home: &Path) -> Result<PathBuf, RpcError> {
    let path = if raw == "~" {
        home.to_path_buf()
    } else if let Some(rest) = raw.strip_prefix("~/") {
        home.join(rest)
    } else if raw.starts_with('/') {
        PathBuf::from(raw)
    } else {
        return Err(RpcError::invalid(format!("path must be absolute or start with ~/: {raw:?}")));
    };
    Ok(path)
}

fn lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::from("/");
    for c in path.components() {
        match c {
            Component::Normal(part) => out.push(part),
            Component::ParentDir => {
                out.pop();
            }
            Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
        }
    }
    out
}

const MAX_LINK_HOPS: u32 = 40;

fn real(path: &Path) -> PathBuf {
    real_hops(path, 0)
}

/// Canonicalizes the longest existing prefix of an absolute path, then appends the rest lexically. A dangling
/// symlink right after that prefix is followed by hand: `open(O_CREAT)` would follow it, so the check must too.
fn real_hops(path: &Path, hops: u32) -> PathBuf {
    let parts: Vec<Component> = path.components().collect();
    for split in (1..=parts.len()).rev() {
        let head: PathBuf = parts[..split].iter().collect();
        let Ok(resolved) = head.canonicalize() else { continue };
        let rest = &parts[split..];
        if let (Some(next), true) = (rest.first(), hops < MAX_LINK_HOPS) {
            if let Ok(target) = fs::read_link(resolved.join(next)) {
                let tail: PathBuf = rest[1..].iter().collect();
                return real_hops(&resolved.join(target).join(tail), hops + 1);
            }
        }
        let tail: PathBuf = rest.iter().collect();
        return lexical(&resolved.join(tail));
    }
    lexical(path)
}

fn resolve(path: &Path, follow: Follow) -> Result<PathBuf, RpcError> {
    match follow {
        Follow::All => Ok(real(path)),
        Follow::NoFollowLast => {
            let lex = lexical(path);
            let name = lex.file_name().ok_or_else(|| RpcError::invalid("path has no final component"))?;
            Ok(real(lex.parent().unwrap_or(Path::new("/"))).join(name))
        }
    }
}

impl Rules {
    pub fn new(paths: &Paths, home: &Path) -> Rules {
        let roots = |list: &[String]| -> Vec<PathBuf> {
            list.iter().filter_map(|r| expand(r, home).ok()).map(|p| real(&p)).collect()
        };
        let deny = paths
            .deny
            .iter()
            .map(String::as_str)
            .chain([BUILTIN_DENY])
            .filter_map(|rule| {
                let abs = expand(rule, home).ok()?;
                Some(DenyRule { rule: rule.to_string(), real: real(&abs), lexical: lexical(&abs) })
            })
            .collect();
        Rules { deny, read: roots(&paths.read), write: roots(&paths.write), home: home.to_path_buf() }
    }

    /// The deny rule covering `path`, if any (for filtering walks under an allowed root).
    pub fn denied(&self, path: &Path) -> Option<&str> {
        self.deny
            .iter()
            .find(|d| path.starts_with(&d.real) || path.starts_with(&d.lexical))
            .map(|d| d.rule.as_str())
    }

    /// Resolves `raw` and checks it; returns the real path the operation must act on.
    pub fn check(&self, raw: &str, access: Access, follow: Follow) -> Result<PathBuf, RpcError> {
        let abs = expand(raw, &self.home)?;
        let resolved = resolve(&abs, follow)?;
        if let Some(rule) = self.denied(&resolved).or_else(|| self.denied(&lexical(&abs))) {
            return Err(RpcError::denied(format!("paths.deny:{rule}")));
        }
        let (allowed, rule) = match access {
            Access::Read => (&self.read, "paths.read"),
            Access::Write => (&self.write, "paths.write"),
        };
        if allowed.iter().any(|root| resolved.starts_with(root)) {
            Ok(resolved)
        } else {
            Err(RpcError::denied(rule))
        }
    }

    /// For recursive remove and move: refuses when a deny rule lies inside the subtree being changed.
    pub fn check_subtree(&self, resolved: &Path) -> Result<(), RpcError> {
        match self.deny.iter().find(|d| d.real.starts_with(resolved) || d.lexical.starts_with(resolved)) {
            Some(d) => Err(RpcError::denied(format!("paths.deny:{}", d.rule))),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lexical_drops_dot_and_resolves_parent() {
        assert_eq!(lexical(Path::new("/a/./b/../c")), PathBuf::from("/a/c"));
        assert_eq!(lexical(Path::new("/../..")), PathBuf::from("/"));
    }

    #[test]
    fn expand_refuses_relative() {
        assert!(expand("rel/path", Path::new("/h")).is_err());
        assert_eq!(expand("~/x", Path::new("/h")).unwrap(), PathBuf::from("/h/x"));
    }
}
