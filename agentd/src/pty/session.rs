//! One PTY session: the shell on a portable-pty pair and a reader thread feeding the output ring (for `pty.read` by
//! seq, the absolute byte offset), the vt100 screen (for `pty.snapshot`) and the OSC 133 marks (for `pty.run`).

use super::output::{Exit, Output};
use super::shell::Integration;
use nix::sys::signal::{killpg, Signal};
use nix::unistd::Pid;
use portable_pty::{native_pty_system, Child, CommandBuilder, MasterPty, PtySize};
use serde_json::{json, Value};
use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::num::NonZeroU16;
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

pub struct Spec {
    pub sid: String,
    pub name: Option<String>,
    pub argv: Vec<String>,
    pub env: Vec<(OsString, OsString)>,
    pub cwd: PathBuf,
    pub rows: NonZeroU16,
    pub cols: NonZeroU16,
    pub integration: Integration,
}

pub struct Session {
    pub sid: String,
    pub name: Option<String>,
    pub pid: u32,
    pub integration: Integration,
    pub created_at: String,
    master: Mutex<Box<dyn MasterPty + Send>>,
    writer: Mutex<Box<dyn Write + Send>>,
    out: Mutex<Output>,
    changed: Condvar,
    active: Mutex<Instant>,
}

/// portable-pty reports anyhow errors; an underlying io error (e.g. a missing program) keeps its kind.
fn pty_error(e: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    match e.into().downcast::<io::Error>() {
        Ok(io) => *io,
        Err(other) => io::Error::other(other),
    }
}

fn size(rows: NonZeroU16, cols: NonZeroU16) -> PtySize {
    PtySize { rows: rows.get(), cols: cols.get(), pixel_width: 0, pixel_height: 0 }
}

impl Session {
    /// Starts the shell as the leader of a new session on the PTY; the caller waits on the returned child.
    pub fn spawn(spec: Spec) -> io::Result<(Arc<Session>, Box<dyn Child + Send + Sync>)> {
        let pair = native_pty_system().openpty(size(spec.rows, spec.cols)).map_err(pty_error)?;
        let mut cmd = CommandBuilder::from_argv(spec.argv.iter().map(OsString::from).collect());
        cmd.env_clear();
        for (k, v) in &spec.env {
            cmd.env(k, v);
        }
        cmd.cwd(&spec.cwd);
        let child = pair.slave.spawn_command(cmd).map_err(pty_error)?;
        drop(pair.slave);
        let reader = pair.master.try_clone_reader().map_err(pty_error)?;
        let writer = pair.master.take_writer().map_err(pty_error)?;
        let pid = child.process_id().ok_or_else(|| io::Error::other("pty child has no pid"))?;
        let session = Arc::new(Session {
            sid: spec.sid,
            name: spec.name,
            pid,
            integration: spec.integration,
            created_at: crate::clock::now_rfc3339(),
            master: Mutex::new(pair.master),
            writer: Mutex::new(writer),
            out: Mutex::new(Output::new(spec.rows, spec.cols)),
            changed: Condvar::new(),
            active: Mutex::new(Instant::now()),
        });
        let pump = session.clone();
        thread::spawn(move || pump.pump(reader));
        Ok((session, child))
    }

    fn pump(&self, mut reader: Box<dyn Read + Send>) {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    self.output().push(&buf[..n]);
                    self.changed.notify_all();
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                // EIO once every holder of the slave side is gone.
                Err(_) => break,
            }
        }
        self.output().eof = true;
        self.changed.notify_all();
    }

    pub fn output(&self) -> MutexGuard<'_, Output> {
        self.out.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Waits until `done` holds or `deadline` passes; returns the output locked either way.
    pub fn wait_until(&self, deadline: Instant, done: impl Fn(&Output) -> bool) -> MutexGuard<'_, Output> {
        let mut out = self.output();
        while !done(&out) {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            out = self.changed.wait_timeout(out, left).unwrap_or_else(|p| p.into_inner()).0;
        }
        out
    }

    pub fn exited(&self, exit: Exit) {
        self.output().exit = Some(exit);
        self.changed.notify_all();
    }

    /// A client call; `limits.pty_idle_timeout_s` counts from the last one.
    pub fn touch(&self) {
        *self.active.lock().unwrap_or_else(|p| p.into_inner()) = Instant::now();
    }

    pub fn idle(&self) -> Duration {
        self.active.lock().unwrap_or_else(|p| p.into_inner()).elapsed()
    }

    pub fn write(&self, bytes: &[u8]) -> io::Result<()> {
        let mut w = self.writer.lock().unwrap_or_else(|p| p.into_inner());
        w.write_all(bytes)?;
        w.flush()
    }

    pub fn resize(&self, rows: NonZeroU16, cols: NonZeroU16) -> io::Result<()> {
        self.master.lock().unwrap_or_else(|p| p.into_inner()).resize(size(rows, cols)).map_err(pty_error)?;
        self.output().screen.set_size(rows, cols);
        Ok(())
    }

    /// Signals the session's process group (the shell is its leader); false once the shell has exited.
    pub fn signal(&self, sig: Signal) -> bool {
        self.output().exit.is_none() && killpg(Pid::from_raw(self.pid as i32), sig).is_ok()
    }

    pub fn json(&self) -> Value {
        let out = self.output();
        let (rows, cols) = out.screen.screen().size();
        json!({
            "sid": self.sid,
            "name": self.name,
            "pid": self.pid,
            "alive": out.alive(),
            "exit_code": out.exit.as_ref().and_then(|e| e.code),
            "signal": out.exit.as_ref().and_then(|e| e.signal.clone()),
            "rows": rows.get(),
            "cols": cols.get(),
            "shell_integration": self.integration.name(),
            "created_at": self.created_at,
            "idle_s": self.idle().as_secs(),
        })
    }

    pub fn snapshot(&self) -> Value {
        let out = self.output();
        let screen = out.screen.screen();
        let (rows, cols) = screen.size();
        let (row, col) = screen.cursor_position();
        json!({
            "sid": self.sid,
            "rows": screen.rows(0, cols.get()).collect::<Vec<String>>(),
            "cursor": {"row": row, "col": col},
            "alt_screen": screen.alternate_screen(),
            "title": out.screen.callbacks().0,
            "last_command": out.last_command(),
            "size": {"rows": rows.get(), "cols": cols.get()},
            "alive": out.alive(),
        })
    }
}
