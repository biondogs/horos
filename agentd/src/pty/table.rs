//! The daemon's PTY session table: lookup, the idle sweep and stop-time teardown.

use super::session::Session;
use crate::log::Entry;
use crate::proto::{ErrorCode, RpcError};
use crate::state::Daemon;
use nix::sys::signal::Signal;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// After SIGHUP to its group, a session gets this long to exit before SIGKILL.
const CLOSE_GRACE: Duration = Duration::from_secs(2);
#[derive(Default)]
pub struct Table {
    sessions: Mutex<BTreeMap<String, Arc<Session>>>,
}

impl Table {
    pub(super) fn lock(&self) -> MutexGuard<'_, BTreeMap<String, Arc<Session>>> {
        self.sessions.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub(super) fn get(&self, sid: &str) -> Result<Arc<Session>, RpcError> {
        self.lock().get(sid).cloned().ok_or_else(|| RpcError::new(ErrorCode::NotFound, format!("no such pty: {sid}")))
    }

    /// Janitor tick: closes sessions idle past the policy's `pty_idle_timeout_s`.
    pub fn sweep_idle(&self, daemon: &Daemon) {
        let timeout = daemon.policy().policy.limits.pty_idle_timeout_s;
        if timeout == 0 {
            return;
        }
        let limit = Duration::from_secs(timeout);
        let idle: Vec<Arc<Session>> = {
            let mut sessions = self.lock();
            let sids: Vec<String> = sessions.iter().filter(|(_, s)| s.idle() >= limit).map(|(k, _)| k.clone()).collect();
            sids.iter().filter_map(|sid| sessions.remove(sid)).collect()
        };
        for s in idle {
            end(std::slice::from_ref(&s));
            daemon.log.write(&Entry { handle: Some(s.sid.clone()), reason: Some("idle_timeout"), ..Entry::lifecycle("pty_close") });
        }
    }

    /// Daemon stop (upgrade, uninstall): sessions end with the daemon (spec 7.2).
    pub fn close_all(&self) {
        let all: Vec<Arc<Session>> = std::mem::take(&mut *self.lock()).into_values().collect();
        end(&all);
    }
}

/// SIGHUP every session's group, then SIGKILL whatever is still running after `CLOSE_GRACE`.
pub(super) fn end(sessions: &[Arc<Session>]) {
    for s in sessions {
        s.signal(Signal::SIGHUP);
    }
    let deadline = Instant::now() + CLOSE_GRACE;
    for s in sessions {
        drop(s.wait_until(deadline, |o| o.exit.is_some()));
    }
    for s in sessions {
        s.signal(Signal::SIGKILL);
    }
}
