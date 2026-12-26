//! The daemon's job table: each job's pid, spool dir and end state, the waiter that records the end, retention
//! sweep and stop-time teardown.

use crate::clock;
use crate::log::{Entry, Log};
use crate::proto::{ErrorCode, RpcError};
use crate::runner;
use crate::spool;
use crate::stats::Stats;
use nix::sys::signal::{killpg, Signal};
use nix::unistd::Pid;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::ExitStatus;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

/// At daemon stop, running groups get TERM, then KILL after this.
const STOP_GRACE: Duration = Duration::from_secs(2);

pub(super) struct End {
    exit_code: Option<i32>,
    signal: Option<String>,
    timed_out: bool,
    at: SystemTime,
    duration: Duration,
}

pub(super) struct Job {
    pub(super) handle: String,
    pub(super) name: Option<String>,
    /// As logged: a script's body is only `<script>`.
    pub(super) argv: Vec<String>,
    pub(super) pid: u32,
    pub(super) dir: PathBuf,
    pub(super) script: Option<PathBuf>,
    pub(super) started_at: String,
    pub(super) started: Instant,
    pub(super) end: Mutex<Option<End>>,
}

impl Job {
    fn end(&self) -> MutexGuard<'_, Option<End>> {
        self.end.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub(super) fn running(&self) -> bool {
        self.end().is_none()
    }

    /// Signals the job's whole process group; false when it already ended.
    pub(super) fn signal(&self, sig: Signal) -> bool {
        self.running() && killpg(Pid::from_raw(self.pid as i32), sig).is_ok()
    }

    pub(super) fn json(&self) -> Value {
        let size = |s: &str| fs::metadata(self.dir.join(s)).map_or(0, |m| m.len());
        let end = self.end();
        json!({
            "handle": self.handle,
            "name": self.name,
            "argv": self.argv,
            "pid": self.pid,
            "running": end.is_none(),
            "exit_code": end.as_ref().and_then(|e| e.exit_code),
            "signal": end.as_ref().and_then(|e| e.signal.clone()),
            "timed_out": end.as_ref().is_some_and(|e| e.timed_out),
            "started_at": self.started_at,
            "ended_at": end.as_ref().map(|e| clock::rfc3339(e.at)),
            "duration_ms": end.as_ref().map_or(self.started.elapsed(), |e| e.duration).as_millis() as u64,
            "stdout_bytes": size("stdout"),
            "stderr_bytes": size("stderr"),
        })
    }
}

#[derive(Default)]
pub struct Table {
    jobs: Mutex<BTreeMap<String, Arc<Job>>>,
}

impl Table {
    pub(super) fn lock(&self) -> MutexGuard<'_, BTreeMap<String, Arc<Job>>> {
        self.jobs.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub(super) fn get(&self, handle: &str) -> Result<Arc<Job>, RpcError> {
        self.lock().get(handle).cloned().ok_or_else(|| RpcError::new(ErrorCode::NotFound, format!("no such proc: {handle}")))
    }

    pub fn holds(&self, handle: &str) -> bool {
        self.lock().contains_key(handle)
    }

    /// Drops jobs that ended more than `spool::RETENTION` before `now`, with their spools.
    pub fn sweep(&self, now: SystemTime) {
        self.lock().retain(|_, job| {
            let expired = job.end().as_ref().is_some_and(|e| e.at + spool::RETENTION < now);
            if expired {
                if let Err(e) = fs::remove_dir_all(&job.dir) {
                    eprintln!("horos-agentd: cannot sweep {}: {e}", job.dir.display());
                }
            }
            !expired
        });
    }

    /// Daemon stop (upgrade, uninstall): jobs end with the daemon (spec 7.2).
    pub fn end_all(&self) {
        let jobs: Vec<Arc<Job>> = self.lock().values().cloned().collect();
        for job in &jobs {
            job.signal(Signal::SIGTERM);
        }
        let deadline = Instant::now() + STOP_GRACE;
        while jobs.iter().any(|j| j.running()) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(20));
        }
        for job in &jobs {
            job.signal(Signal::SIGKILL);
        }
    }
}

/// Records the job's end once `wait` returns its status and whether its time limit ended it.
pub(super) fn watch(
    job: Arc<Job>,
    wait: impl FnOnce() -> (Option<ExitStatus>, bool) + Send + 'static,
    stats: Arc<Stats>,
    log: Arc<Log>,
) {
    thread::spawn(move || {
        let (status, timed_out) = wait();
        if let Some(script) = &job.script {
            if let Err(e) = fs::remove_file(script) {
                eprintln!("horos-agentd: cannot remove script file {}: {e}", script.display());
            }
        }
        let end = End {
            exit_code: status.and_then(|s| s.code()),
            signal: status.and_then(runner::signal_name),
            timed_out,
            at: SystemTime::now(),
            duration: job.started.elapsed(),
        };
        log.write(&Entry {
            handle: Some(job.handle.clone()),
            exit_code: end.exit_code,
            signal: end.signal.clone(),
            duration_ms: Some(end.duration.as_millis() as u64),
            ..Entry::lifecycle("proc_exit")
        });
        *job.end() = Some(end);
        stats.procs.fetch_sub(1, Ordering::Relaxed);
    });
}
