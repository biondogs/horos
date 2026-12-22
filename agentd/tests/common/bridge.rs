//! A test client that talks through a real `horos-agentd bridge` child, the way ssh runs it.

use super::{Daemon, BIN};
use horos_agentd::proto::{self, Kind};
use serde_json::{json, Value};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

/// A client speaking through a real `horos-agentd bridge` child, as ssh runs it; `kill` drops it hard.
pub struct Bridge {
    child: Child,
    stdin: ChildStdin,
    stdout: ChildStdout,
    next_id: u64,
}

impl Bridge {
    pub fn open(d: &Daemon) -> Bridge {
        let mut child = Command::new(BIN)
            .args(["bridge", "--socket"])
            .arg(&d.socket)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let (stdin, stdout) = (child.stdin.take().unwrap(), child.stdout.take().unwrap());
        let mut b = Bridge { child, stdin, stdout, next_id: 0 };
        b.ok("sys.hello", json!({"protocol": 1, "client": "horos/test-bridge"}));
        b
    }

    pub fn ok(&mut self, method: &str, params: Value) -> Value {
        self.next_id += 1;
        let id = self.next_id;
        let ctx = json!({"request_id": format!("bridge-{id}"), "caller": {"kind": "agent", "profile": "", "session": "b", "tool": "test"}});
        proto::write_json(&mut self.stdin, &json!({"id": id, "method": method, "params": params, "ctx": ctx})).unwrap();
        loop {
            let frame = proto::read_frame(&mut self.stdout).unwrap().expect("bridge closed before the reply");
            if frame.kind != Kind::Json {
                continue;
            }
            let msg: Value = serde_json::from_slice(&frame.payload).unwrap();
            if msg["id"] == json!(id) {
                return msg.get("result").cloned().unwrap_or_else(|| panic!("{method} failed: {msg}"));
            }
        }
    }

    /// SIGKILL, the way a dropped ssh connection ends it.
    pub fn kill(mut self) {
        self.child.kill().unwrap();
        self.child.wait().unwrap();
    }
}
