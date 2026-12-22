//! Runs one child in its own process group with a deadline, capped capture and an optional full-output spool.
//! On timeout the whole group gets SIGKILL; after a normal exit, pipes still held by leftover group members get
//! a short drain window before the group is killed too.

use nix::sys::signal::{killpg, sigprocmask, SigSet, SigmaskHow, Signal};
use nix::unistd::Pid;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::PathBuf;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const DRAIN: Duration = Duration::from_secs(2);
const REAP_AFTER_KILL: Duration = Duration::from_secs(5);

pub struct Limits {
    pub timeout: Duration,
    pub max_output: usize,
    /// Directory receiving `stdout` / `stderr` with the complete bytes when a stream overflows `max_output`.
    pub spool: Option<PathBuf>,
}

#[derive(Debug, Default)]
pub struct Capture {
    pub head: Vec<u8>,
    pub total: u64,
    pub spool: Option<PathBuf>,
}

impl Capture {
    pub fn truncated(&self) -> bool {
        self.total > self.head.len() as u64
    }
}

#[derive(Debug)]
pub struct Outcome {
    pub status: Option<ExitStatus>,
    pub timed_out: bool,
    pub stdout: Capture,
    pub stderr: Capture,
    pub duration: Duration,
}

impl Outcome {
    pub fn exit_code(&self) -> Option<i32> {
        self.status.and_then(|s| s.code())
    }

    pub fn signal(&self) -> Option<String> {
        signal_name(self.status?)
    }
}

/// `SIGKILL` style name of the signal that ended `status`, if one did.
pub fn signal_name(status: ExitStatus) -> Option<String> {
    let sig = status.signal()?;
    Some(Signal::try_from(sig).map(|s| s.as_str().to_string()).unwrap_or_else(|_| sig.to_string()))
}

enum Event {
    Exit(io::Result<ExitStatus>),
    Closed,
}

struct Sink {
    capture: Capture,
    cap: usize,
    spool_path: Option<PathBuf>,
    file: Option<File>,
}

impl Sink {
    fn push(&mut self, chunk: &[u8]) -> io::Result<()> {
        self.capture.total += chunk.len() as u64;
        let room = self.cap.saturating_sub(self.capture.head.len());
        let fits = room.min(chunk.len());
        if self.file.is_none() && fits < chunk.len() {
            if let Some(path) = &self.spool_path {
                let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
                file.write_all(&self.capture.head)?;
                self.file = Some(file);
                self.capture.spool = Some(path.clone());
            }
        }
        if let Some(file) = &mut self.file {
            file.write_all(chunk)?;
        }
        self.capture.head.extend_from_slice(&chunk[..fits]);
        Ok(())
    }
}

fn pump(mut src: impl Read + Send + 'static, sink: Arc<Mutex<Sink>>, tx: mpsc::Sender<Event>) {
    thread::spawn(move || {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match src.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    let mut s = sink.lock().unwrap_or_else(|p| p.into_inner());
                    if let Err(e) = s.push(&buf[..n]) {
                        eprintln!("horos-agentd: spool write failed: {e}");
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        let _ = tx.send(Event::Closed);
    });
}

fn sink(limits: &Limits, name: &str) -> Arc<Mutex<Sink>> {
    let spool_path = limits.spool.as_ref().map(|d| d.join(name));
    Arc::new(Mutex::new(Sink { capture: Capture::default(), cap: limits.max_output, spool_path, file: None }))
}

fn kill_group(pgid: Pid) {
    // ESRCH means the group is already gone, which is the goal.
    let _ = killpg(pgid, Signal::SIGKILL);
}

/// Children start with no blocked signals. The daemon blocks SIGTERM/SIGINT in every thread
/// (`server::block_signals`), and std hands that mask on to the child on some platforms (macOS posix_spawn).
pub fn unblock_signals(cmd: &mut Command) -> &mut Command {
    // SAFETY: sigprocmask is async-signal-safe, so it may run between fork and exec.
    unsafe { cmd.pre_exec(|| sigprocmask(SigmaskHow::SIG_SETMASK, Some(&SigSet::empty()), None).map_err(io::Error::from)) }
}

pub fn run(mut cmd: Command, stdin: Option<Vec<u8>>, limits: &Limits) -> io::Result<Outcome> {
    unblock_signals(&mut cmd)
        .process_group(0)
        .stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let start = Instant::now();
    let mut child = cmd.spawn()?;
    let pgid = Pid::from_raw(child.id() as i32);
    if let (Some(bytes), Some(mut pipe)) = (stdin, child.stdin.take()) {
        // A child that exits without reading stdin breaks the pipe; that is its choice, not an error.
        thread::spawn(move || drop(pipe.write_all(&bytes)));
    }
    let (tx, rx) = mpsc::channel();
    let (out, err) = (sink(limits, "stdout"), sink(limits, "stderr"));
    pump(child.stdout.take().expect("stdout is piped"), out.clone(), tx.clone());
    pump(child.stderr.take().expect("stderr is piped"), err.clone(), tx.clone());
    thread::spawn(move || drop(tx.send(Event::Exit(child.wait()))));

    let deadline = start + limits.timeout;
    let (mut status, mut closed, mut timed_out) = (None, 0, false);
    let mut drain_until = None;
    while status.is_none() || closed < 2 {
        let until = drain_until.unwrap_or(deadline);
        match rx.recv_timeout(until.saturating_duration_since(Instant::now())) {
            Ok(Event::Exit(s)) => {
                status = Some(s?);
                drain_until.get_or_insert(Instant::now() + DRAIN);
            }
            Ok(Event::Closed) => closed += 1,
            Err(RecvTimeoutError::Timeout) if status.is_none() && drain_until.is_none() => {
                timed_out = true;
                kill_group(pgid);
                drain_until = Some(Instant::now() + REAP_AFTER_KILL);
            }
            Err(_) => {
                kill_group(pgid);
                break;
            }
        }
    }
    if status.is_some() && closed < 2 {
        kill_group(pgid);
    }
    let take = |s: Arc<Mutex<Sink>>| std::mem::take(&mut s.lock().unwrap_or_else(|p| p.into_inner()).capture);
    Ok(Outcome { status, timed_out, stdout: take(out), stderr: take(err), duration: start.elapsed() })
}
