//! Unix socket listener (0700 dir, 0600 socket, no network listener) and the per-connection frame loop.

use crate::background;
use crate::dispatch::{self, Flow};
use crate::host;
use crate::janitor;
use crate::log::Entry;
use crate::proto::{self, ErrorCode, FrameError, Kind, RpcError};
use crate::state::{Daemon, VERSION};
use nix::sys::signal::{SigSet, Signal};
use std::collections::{HashMap, VecDeque};
use std::fs::{self, Permissions};
use std::io::{self, BufReader};
use std::net::Shutdown;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::thread;

const MAX_INBOUND: usize = 256 * 1024 * 1024;

#[derive(Default)]
struct Inbound {
    bytes: Vec<u8>,
    ended: bool,
}

pub enum Next {
    Json(Vec<u8>),
    Closed,
    Broken(String),
}

pub struct Conn {
    reader: BufReader<UnixStream>,
    writer: Arc<Mutex<UnixStream>>,
    inbound: HashMap<u32, Inbound>,
    buffered: usize,
    queued: VecDeque<Vec<u8>>,
    next_stream: u32,
    pub hello: bool,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

impl Conn {
    fn new(stream: UnixStream) -> io::Result<Conn> {
        Ok(Conn {
            reader: BufReader::new(stream.try_clone()?),
            writer: Arc::new(Mutex::new(stream)),
            inbound: HashMap::new(),
            buffered: 0,
            queued: VecDeque::new(),
            next_stream: 0,
            hello: false,
            bytes_in: 0,
            bytes_out: 0,
        })
    }

    /// Reads one frame. A data or end frame is buffered under its stream and yields `None`.
    fn pump(&mut self) -> Option<Next> {
        let frame = match proto::read_frame(&mut self.reader) {
            Ok(Some(f)) => f,
            Ok(None) => return Some(Next::Closed),
            Err(FrameError::Io(e)) if e.kind() == io::ErrorKind::UnexpectedEof => return Some(Next::Closed),
            Err(e) => return Some(Next::Broken(e.to_string())),
        };
        if frame.kind == Kind::Json {
            return Some(Next::Json(frame.payload));
        }
        if frame.stream == 0 {
            return Some(Next::Broken("data on stream 0".into()));
        }
        let slot = self.inbound.entry(frame.stream).or_default();
        if slot.ended {
            return Some(Next::Broken(format!("data after end of stream {}", frame.stream)));
        }
        self.buffered += frame.payload.len();
        if self.buffered > MAX_INBOUND {
            return Some(Next::Broken("inbound streams over 256 MiB".into()));
        }
        slot.bytes.extend_from_slice(&frame.payload);
        slot.ended = frame.kind == Kind::End;
        self.bytes_in += frame.payload.len() as u64;
        None
    }

    fn next_message(&mut self) -> Next {
        if let Some(msg) = self.queued.pop_front() {
            return Next::Json(msg);
        }
        loop {
            if let Some(next) = self.pump() {
                return next;
            }
        }
    }

    /// The complete bytes of client stream `id`, whether its frames came before or after the request.
    /// Requests arriving meanwhile are queued in order.
    pub fn take_stream(&mut self, id: u32) -> Result<Vec<u8>, RpcError> {
        loop {
            if self.inbound.get(&id).is_some_and(|s| s.ended) {
                let slot = self.inbound.remove(&id).unwrap_or_default();
                self.buffered -= slot.bytes.len();
                return Ok(slot.bytes);
            }
            match self.pump() {
                None => {}
                Some(Next::Json(msg)) => self.queued.push_back(msg),
                Some(Next::Closed | Next::Broken(_)) => {
                    return Err(RpcError::new(ErrorCode::Internal, format!("connection ended before stream {id}")))
                }
            }
        }
    }

    pub fn send_json(&mut self, msg: &serde_json::Value) -> io::Result<()> {
        let mut w = self.writer.lock().unwrap_or_else(|p| p.into_inner());
        proto::write_json(&mut *w, msg)
    }

    pub fn send_stream(&mut self, bytes: &[u8]) -> io::Result<u32> {
        self.next_stream += 1;
        let id = self.next_stream;
        let mut w = self.writer.lock().unwrap_or_else(|p| p.into_inner());
        proto::write_stream(&mut *w, id, bytes)?;
        self.bytes_out += bytes.len() as u64;
        Ok(id)
    }

    pub fn writer(&self) -> Arc<Mutex<UnixStream>> {
        self.writer.clone()
    }
}

fn serve(daemon: &Daemon, stream: UnixStream) {
    let mut conn = match Conn::new(stream) {
        Ok(c) => c,
        Err(e) => return eprintln!("horos-agentd: connection setup failed: {e}"),
    };
    loop {
        match conn.next_message() {
            Next::Json(msg) => {
                if let Flow::Close = dispatch::handle(daemon, &mut conn, &msg) {
                    break;
                }
            }
            Next::Closed => break,
            Next::Broken(why) => {
                eprintln!("horos-agentd: closing connection: {why}");
                break;
            }
        }
    }
    let _ = conn.writer.lock().unwrap_or_else(|p| p.into_inner()).shutdown(Shutdown::Both);
}

fn bind(daemon: &Daemon) -> io::Result<UnixListener> {
    let socket = &daemon.socket;
    let dir = socket.parent().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "socket has no parent"))?;
    host::private_dir(dir, daemon.host.uid)?;
    if socket.exists() {
        // A full queue has a listener behind it too.
        if background::dial(socket).map_or_else(|e| e.kind() == io::ErrorKind::WouldBlock, |_| true) {
            return Err(io::Error::new(io::ErrorKind::AddrInUse, format!("a daemon already serves {}", socket.display())));
        }
        fs::remove_file(socket)?;
    }
    let listener = UnixListener::bind(socket)?;
    fs::set_permissions(socket, Permissions::from_mode(0o600))?;
    Ok(listener)
}

/// Blocks SIGTERM/SIGINT; must run before any thread is spawned so every thread inherits the mask and only the
/// waiter started by [`run`] takes them (it logs `stop` and removes the socket).
pub fn block_signals() -> io::Result<SigSet> {
    let mut set = SigSet::empty();
    set.add(Signal::SIGTERM);
    set.add(Signal::SIGINT);
    set.thread_block().map_err(io::Error::other)?;
    Ok(set)
}

fn handle_signals(daemon: Arc<Daemon>, set: SigSet) {
    thread::spawn(move || {
        let signal = set.wait().map(|s| s.as_str()).unwrap_or("unknown");
        daemon.log.write(&Entry { signal: Some(signal.into()), ..Entry::lifecycle("stop") });
        let _ = fs::remove_file(&daemon.socket);
        daemon.procs.end_all();
        daemon.ptys.close_all();
        std::process::exit(0);
    });
}

pub fn run(daemon: Daemon, signals: SigSet) -> io::Result<()> {
    let daemon = Arc::new(daemon);
    handle_signals(daemon.clone(), signals);
    let listener = bind(&daemon)?;
    janitor::start(daemon.clone());
    let policy = daemon.policy();
    daemon.log.write(&Entry { version: Some(VERSION), policy_sha256: policy.sha256, ..Entry::lifecycle("start") });
    eprintln!("horos-agentd {VERSION} listening on {}", daemon.socket.display());
    for stream in listener.incoming() {
        let stream = match stream {
            Ok(s) => s,
            Err(e) => {
                eprintln!("horos-agentd: accept failed: {e}");
                continue;
            }
        };
        let daemon = daemon.clone();
        thread::spawn(move || {
            daemon.stats.connections.fetch_add(1, Ordering::Relaxed);
            serve(&daemon, stream);
            daemon.stats.connections.fetch_sub(1, Ordering::Relaxed);
        });
    }
    Ok(())
}
