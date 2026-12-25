#![allow(dead_code)]
//! Test harness: spawns `horos-agentd run` in a temp HOME and speaks protocol v1 to it over the socket.

use horos_agentd::proto::{self, Kind, MAX_PAYLOAD};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

pub mod bridge;
pub mod lab;

pub const BIN: &str = env!("CARGO_BIN_EXE_horos-agentd");
const START_DEADLINE: Duration = Duration::from_secs(30);
const IO_TIMEOUT: Duration = Duration::from_secs(60);
const STOP_DEADLINE: Duration = Duration::from_secs(15);
static SEQ: AtomicU32 = AtomicU32::new(0);

pub struct Daemon {
    child: Child,
    pub root: PathBuf,
    pub home: PathBuf,
    pub socket: PathBuf,
}

impl Daemon {
    pub fn start() -> Daemon {
        Daemon::start_with(|_| {}, &[])
    }

    pub fn start_with(setup_home: impl FnOnce(&Path), args: &[&str]) -> Daemon {
        Daemon::start_env(setup_home, args, &[])
    }

    /// `envs` override the daemon's environment (e.g. `SHELL`).
    pub fn start_env(setup_home: impl FnOnce(&Path), args: &[&str], envs: &[(&str, &str)]) -> Daemon {
        let root = PathBuf::from(format!("/tmp/agentd-t-{}-{}", std::process::id(), SEQ.fetch_add(1, Ordering::SeqCst)));
        let _ = fs::remove_dir_all(&root);
        let (home, run) = (root.join("home"), root.join("run"));
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&run).unwrap();
        fs::set_permissions(&run, fs::Permissions::from_mode(0o700)).unwrap();
        setup_home(&home);
        let stderr = fs::File::create(root.join("daemon.stderr")).unwrap();
        let child = Command::new(BIN)
            .arg("run")
            .args(args)
            .env_clear()
            .env("HOME", &home)
            .env("XDG_RUNTIME_DIR", &run)
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            .env("SHELL", "/bin/bash")
            .envs(envs.iter().copied())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(stderr)
            .spawn()
            .unwrap();
        let mut d = Daemon { child, socket: run.join("horos-agentd.sock"), root, home };
        d.wait_ready();
        d
    }

    fn wait_ready(&mut self) {
        let started = Instant::now();
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                panic!("daemon exited early ({status}): {}", self.stderr());
            }
            if UnixStream::connect(&self.socket).is_ok() {
                return;
            }
            assert!(started.elapsed() < START_DEADLINE, "socket never appeared: {}", self.stderr());
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    pub fn stderr(&self) -> String {
        fs::read_to_string(self.root.join("daemon.stderr")).unwrap_or_default()
    }

    pub fn state_dir(&self) -> PathBuf {
        self.home.join(".horos/agentd/hosts").join(horos_agentd::host::hostname_component())
    }

    pub fn raw(&self) -> Client {
        Client::connect(&self.socket, "agent")
    }

    pub fn agent(&self) -> Client {
        let mut c = self.raw();
        c.ok("sys.hello", json!({"protocol": 1, "client": "horos/test"}));
        c
    }

    pub fn operator(&self) -> Client {
        let mut c = Client::connect(&self.socket, "operator");
        c.ok("sys.hello", json!({"protocol": 1, "client": "horos/test"}));
        c
    }

    pub fn set_policy(&self, policy: Value) -> String {
        let r = self.operator().ok("sys.set_policy", json!({"policy": policy}));
        r["sha256"].as_str().unwrap().to_string()
    }

    pub fn log_text(&self) -> String {
        fs::read_to_string(self.state_dir().join("log/agentd.jsonl")).unwrap()
    }

    pub fn log_lines(&self) -> Vec<Value> {
        self.log_text().lines().map(|l| serde_json::from_str(l).unwrap()).collect()
    }
}

impl Drop for Daemon {
    /// SIGTERM first, so the daemon's stop path ends its procs and PTY shells; SIGKILL if it does not exit.
    fn drop(&mut self) {
        let _ = nix::sys::signal::kill(nix::unistd::Pid::from_raw(self.child.id() as i32), nix::sys::signal::Signal::SIGTERM);
        let started = Instant::now();
        while matches!(self.child.try_wait(), Ok(None)) && started.elapsed() < STOP_DEADLINE {
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// Polls `cond` until it holds; panics naming `what` once `deadline` has passed.
pub fn wait_for(what: &str, deadline: Duration, mut cond: impl FnMut() -> bool) {
    let started = Instant::now();
    while !cond() {
        assert!(started.elapsed() < deadline, "timed out after {deadline:?} waiting for {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Every group on except sudo; read anywhere, write under `~` and `/tmp`.
pub fn open_policy() -> Value {
    json!({
        "preset": "full",
        "groups": {"stats": true, "fs_read": true, "fs_write": true, "exec": true, "script": true,
                   "proc": true, "pty": true, "sudo": false},
        "paths": {"read": ["/"], "write": ["~", "/tmp"], "deny": ["~/.ssh", "~/.gnupg"]},
        "limits": {"exec_timeout_s": 60, "max_output_bytes": 1048576},
    })
}

/// [`open_policy`] with `limits` fields replaced.
pub fn policy_with(limits: Value) -> Value {
    let mut policy = open_policy();
    for (k, v) in limits.as_object().unwrap() {
        policy["limits"][k] = v.clone();
    }
    policy
}

pub struct Reply {
    pub result: Option<Value>,
    pub error: Option<Value>,
    pub data: HashMap<u32, Vec<u8>>,
    pub frames: HashMap<u32, usize>,
}

impl Reply {
    pub fn stream_bytes(&self, key: &str) -> &[u8] {
        let id = self.result.as_ref().unwrap()[key].as_u64().unwrap() as u32;
        &self.data[&id]
    }
}

pub struct Client {
    pub stream: UnixStream,
    kind: &'static str,
    tag: u32,
    next_id: u64,
    next_stream: u32,
}

impl Client {
    pub fn connect(socket: &Path, kind: &'static str) -> Client {
        let stream = UnixStream::connect(socket).unwrap();
        stream.set_read_timeout(Some(IO_TIMEOUT)).unwrap();
        Client { stream, kind, tag: SEQ.fetch_add(1, Ordering::SeqCst), next_id: 0, next_stream: 0 }
    }

    pub fn request_id(&self, id: u64) -> String {
        format!("req-{}-{id}", self.tag)
    }

    pub fn ctx(&self, id: u64) -> Value {
        json!({"request_id": self.request_id(id), "caller": {"kind": self.kind, "profile": "", "session": "s1", "tool": "test"}})
    }

    pub fn send(&mut self, method: &str, params: Value) -> u64 {
        self.next_id += 1;
        let id = self.next_id;
        let msg = json!({"id": id, "method": method, "params": params, "ctx": self.ctx(id)});
        proto::write_json(&mut self.stream, &msg).unwrap();
        id
    }

    /// Sends `bytes` as one data frame per 1 MiB (one empty frame for 0 bytes), then end; returns the stream id.
    pub fn send_stream(&mut self, bytes: &[u8]) -> u32 {
        self.next_stream += 1;
        let id = self.next_stream;
        if bytes.is_empty() {
            proto::write_frame(&mut self.stream, Kind::Data, id, &[]).unwrap();
        }
        for chunk in bytes.chunks(MAX_PAYLOAD) {
            proto::write_frame(&mut self.stream, Kind::Data, id, chunk).unwrap();
        }
        proto::write_frame(&mut self.stream, Kind::End, id, &[]).unwrap();
        id
    }

    pub fn read_reply(&mut self, id: u64) -> Reply {
        let (mut data, mut frames) = (HashMap::new(), HashMap::new());
        loop {
            let frame = proto::read_frame(&mut self.stream).unwrap().expect("connection closed before the reply");
            match frame.kind {
                Kind::Data => {
                    data.entry(frame.stream).or_insert_with(Vec::new).extend_from_slice(&frame.payload);
                    *frames.entry(frame.stream).or_insert(0) += 1;
                }
                Kind::End => {
                    data.entry(frame.stream).or_insert_with(Vec::new);
                }
                Kind::Json => {
                    let msg: Value = serde_json::from_slice(&frame.payload).unwrap();
                    if msg["id"] == json!(id) {
                        return Reply { result: msg.get("result").cloned(), error: msg.get("error").cloned(), data, frames };
                    }
                }
            }
        }
    }

    pub fn call(&mut self, method: &str, params: Value) -> Reply {
        let id = self.send(method, params);
        self.read_reply(id)
    }

    pub fn ok(&mut self, method: &str, params: Value) -> Value {
        let r = self.call(method, params);
        r.result.unwrap_or_else(|| panic!("{method} failed: {:?}", r.error))
    }

    pub fn err(&mut self, method: &str, params: Value) -> Value {
        let r = self.call(method, params);
        r.error.unwrap_or_else(|| panic!("{method} unexpectedly succeeded: {:?}", r.result))
    }

    /// True when the daemon closed the connection (EOF or reset) within the read timeout.
    pub fn closed(&mut self) -> bool {
        match proto::read_frame(&mut self.stream) {
            Ok(None) => true,
            Err(proto::FrameError::Io(e)) => e.kind() == std::io::ErrorKind::ConnectionReset,
            _ => false,
        }
    }
}

pub fn write_file(c: &mut Client, path: &Path, bytes: &[u8], extra: Value) -> Reply {
    let stream = c.send_stream(bytes);
    let mut params = json!({"path": path, "stream": stream});
    params.as_object_mut().unwrap().extend(extra.as_object().cloned().unwrap_or_default());
    c.call("fs.write", params)
}
