//! Login-shell environment capture (spec 8.3 `login_env`), the way VS Code resolves the shell environment.

use crate::digest;
use crate::runner;
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

pub type Vars = Vec<(OsString, OsString)>;

const MAX_ENV_BYTES: usize = 4 * 1024 * 1024;
const DROPPED: [&str; 4] = ["_", "SHLVL", "PWD", "OLDPWD"];

/// Runs `$SHELL -lc` printing `env -0` between random markers, so profile chatter on stdout is ignored.
pub fn capture(shell: &str, home: &Path, deadline: Duration) -> Result<Vars, String> {
    let marker = format!("__HOROS_ENV_{}__", digest::random_token().map_err(|e| e.to_string())?);
    let mut cmd = Command::new(shell);
    cmd.arg("-lc").arg(format!("printf '%s' {marker}; env -0; printf '%s' {marker}")).current_dir(home);
    let limits = runner::Limits { timeout: deadline, max_output: MAX_ENV_BYTES, spool: None };
    let outcome = runner::run(cmd, None, &limits).map_err(|e| format!("cannot start {shell}: {e}"))?;
    if outcome.timed_out {
        return Err(format!("login shell did not finish within {}s", deadline.as_secs_f64()));
    }
    let out = &outcome.stdout.head;
    let marker = marker.as_bytes();
    let start = find(out, marker).map(|i| i + marker.len());
    let end = start.and_then(|s| find(&out[s..], marker).map(|i| s + i));
    let (Some(start), Some(end)) = (start, end) else {
        return Err(format!("login shell printed no environment (exit {:?})", outcome.exit_code()));
    };
    Ok(parse(&out[start..end]))
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn parse(block: &[u8]) -> Vars {
    block
        .split(|b| *b == 0)
        .filter_map(|item| {
            let eq = item.iter().position(|b| *b == b'=')?;
            let key = OsStr::from_bytes(&item[..eq]);
            (eq > 0 && !DROPPED.iter().any(|d| OsStr::new(d) == key))
                .then(|| (key.to_os_string(), OsStr::from_bytes(&item[eq + 1..]).to_os_string()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_keeps_values_with_equals_and_newlines() {
        let vars = parse(b"A=1\0B=x=y\nz\0_=/bin/env\0\0");
        assert_eq!(vars, vec![("A".into(), "1".into()), ("B".into(), "x=y\nz".into())]);
    }
}
