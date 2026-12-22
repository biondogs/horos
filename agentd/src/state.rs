//! Daemon-wide state shared by every connection: identity, log, policy in force, login env, stats.

use crate::clock;
use crate::host::{self, Host};
use crate::log::{Entry, Log};
use crate::login_env::{self, Vars};
use crate::policy::{self, Loaded, Source};
use crate::stats::Stats;
use crate::{proc, pty, spool};
use serde_json::{json, Value};
use std::fs;
use std::io;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;

/// CARGO_PKG_VERSION, plus "+<tag>" when HOROS_AGENTD_BUILD_TAG was set at compile time (build.rs).
pub const VERSION: &str = env!("HOROS_AGENTD_VERSION");

pub struct Options {
    pub socket: Option<PathBuf>,
    pub stats_interval_s: u64,
    pub login_env_deadline: Duration,
}

enum EnvState {
    Captured(Arc<Vars>),
    Failed(String),
}

pub struct Daemon {
    pub host: Host,
    pub state_dir: PathBuf,
    pub socket: PathBuf,
    pub log: Arc<Log>,
    pub stats: Arc<Stats>,
    pub started_at: String,
    pub procs: proc::Table,
    pub ptys: pty::Table,
    policy: RwLock<Loaded>,
    login_env: RwLock<EnvState>,
    login_env_deadline: Duration,
}

impl Daemon {
    pub fn start(opts: Options) -> io::Result<Daemon> {
        let host = Host::detect()?;
        let state_dir = host.state_dir();
        for sub in ["", "log", "spool", "tmp"] {
            host::private_dir(&state_dir.join(sub), host.uid)?;
        }
        // Scripts left by a crashed run; the directory is private to this daemon.
        for leftover in fs::read_dir(state_dir.join("tmp"))?.flatten() {
            let _ = fs::remove_file(leftover.path());
        }
        let log = Log::open(state_dir.join("log/agentd.jsonl"))?;
        let socket = opts.socket.unwrap_or_else(|| host.default_socket());
        host::check_socket_len(&socket).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let loaded = policy::load(&state_dir.join("policy.json"), host.uid);
        if let Source::Invalid(why) = &loaded.source {
            eprintln!("horos-agentd: policy.json rejected, enforcing stats-only: {why}");
            log.write(&Entry { decision: Some("policy_invalid".into()), ..Entry::lifecycle("policy_fallback") });
        }
        let daemon = Daemon {
            login_env: RwLock::new(EnvState::Failed("not captured yet".into())),
            policy: RwLock::new(loaded),
            stats: Stats::start(opts.stats_interval_s)?,
            started_at: clock::now_rfc3339(),
            login_env_deadline: opts.login_env_deadline,
            procs: proc::Table::default(),
            ptys: pty::Table::default(),
            host,
            state_dir,
            socket,
            log: Arc::new(log),
        };
        spool::clear_procs(&daemon);
        daemon.refresh_env();
        Ok(daemon)
    }

    pub fn policy(&self) -> Loaded {
        self.policy.read().unwrap_or_else(|p| p.into_inner()).clone()
    }

    pub fn set_policy(&self, loaded: Loaded) {
        *self.policy.write().unwrap_or_else(|p| p.into_inner()) = loaded;
    }

    pub fn login_vars(&self) -> Option<Arc<Vars>> {
        match &*self.login_env.read().unwrap_or_else(|p| p.into_inner()) {
            EnvState::Captured(vars) => Some(vars.clone()),
            EnvState::Failed(_) => None,
        }
    }

    pub fn login_env_status(&self) -> Value {
        match &*self.login_env.read().unwrap_or_else(|p| p.into_inner()) {
            EnvState::Captured(vars) => json!({"ok": true, "vars": vars.len()}),
            EnvState::Failed(why) => json!({"ok": false, "error": why}),
        }
    }

    /// Re-captures the login environment. On failure exec falls back to the daemon's own environment.
    pub fn refresh_env(&self) -> Value {
        let state = match login_env::capture(&self.host.shell, &self.host.home, self.login_env_deadline) {
            Ok(vars) => EnvState::Captured(Arc::new(vars)),
            Err(why) => {
                eprintln!("horos-agentd: login env capture failed: {why}");
                EnvState::Failed(why)
            }
        };
        *self.login_env.write().unwrap_or_else(|p| p.into_inner()) = state;
        self.login_env_status()
    }
}
