//! A temp HOME for `install` / `uninstall` / `bridge` tests, with the stub service manager.

use super::BIN;
use nix::sys::signal::{kill, Signal};
use nix::unistd::Pid;
use serde_json::Value;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

static SEQ: AtomicU32 = AtomicU32::new(0);
pub const VER: &str = "0.1.0-aabbccdd";

/// `cp` writes the copy, not this process: a write handle here would leak into whatever another test thread forks at that
/// moment, and running the copy would then fail with "Text file busy".
pub fn copy_binary(to: &Path) {
    assert!(Command::new("cp").arg(BIN).arg(to).status().unwrap().success());
}

/// A temp HOME shared by fake nodes; each node has its own runtime dir (sockets are node-local), the stub
/// service manager's directory is shared like the home's `~/.config/systemd/user` would be.
pub struct Lab {
    pub root: PathBuf,
    pub home: PathBuf,
    pub stub: PathBuf,
}

impl Lab {
    pub fn new() -> Lab {
        let root = PathBuf::from(format!("/tmp/agentd-i-{}-{}", std::process::id(), SEQ.fetch_add(1, Ordering::SeqCst)));
        let _ = fs::remove_dir_all(&root);
        let lab = Lab { home: root.join("home"), stub: root.join("stub"), root };
        fs::create_dir_all(&lab.home).unwrap();
        lab
    }

    pub fn runtime(&self, node: &str) -> PathBuf {
        let dir = self.root.join(format!("run-{node}"));
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    pub fn socket(&self, node: &str) -> PathBuf {
        self.runtime(node).join("horos-agentd.sock")
    }

    pub fn version_dir(&self, version: &str) -> PathBuf {
        self.home.join(".horos/agentd").join(version)
    }

    pub fn state_dir(&self, node: &str) -> PathBuf {
        self.home.join(".horos/agentd/hosts").join(node)
    }

    pub fn upload(&self, version: &str) -> PathBuf {
        let dir = self.version_dir(version);
        fs::create_dir_all(&dir).unwrap();
        let part = dir.join("horos-agentd.part");
        copy_binary(&part);
        part
    }

    /// Where this node's background socket directory lives (`/tmp` on a real machine).
    pub fn socket_root(&self, node: &str) -> PathBuf {
        let dir = self.root.join(format!("tmp-{node}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    pub fn background_dir(&self, node: &str) -> PathBuf {
        self.socket_root(node).join(format!("horos-agentd-{}", nix::unistd::getuid()))
    }

    /// Tells the stub service manager something about this machine (`no-user`, `fail-system`, ...).
    pub fn stub_flag(&self, name: &str) {
        fs::create_dir_all(&self.stub).unwrap();
        fs::write(self.stub.join(name), "").unwrap();
    }

    pub fn command(&self, exe: &Path, node: &str, args: &[&str]) -> Command {
        let mut cmd = Command::new(exe);
        cmd.args(args)
            .env_clear()
            .env("HOME", &self.home)
            .env("XDG_RUNTIME_DIR", self.runtime(node))
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            .env("SHELL", "/bin/bash")
            .env("HOROS_AGENTD_SERVICE_MANAGER", format!("stub:{}", self.stub.display()))
            .env("HOROS_AGENTD_HOSTNAME", node)
            .env("HOROS_AGENTD_SOCKET_ROOT", self.socket_root(node));
        cmd
    }

    pub fn run(&self, exe: &Path, node: &str, args: &[&str]) -> Output {
        self.command(exe, node, args).output().unwrap()
    }

    pub fn json(&self, exe: &Path, node: &str, args: &[&str]) -> (bool, Value) {
        let out = self.run(exe, node, args);
        let report = serde_json::from_slice(&out.stdout)
            .unwrap_or_else(|e| panic!("not JSON ({e}): {} / {}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)));
        (out.status.success(), report)
    }

    pub fn installed(&self, exe: &Path, node: &str, extra: &[&str]) -> Value {
        let args: Vec<&str> = ["install", "--json"].iter().chain(extra).copied().collect();
        let (ok, report) = self.json(exe, node, &args);
        assert!(ok && report["ok"] == true, "install failed: {report}");
        report
    }

    pub fn connects(&self, node: &str) -> bool {
        UnixStream::connect(self.socket(node)).is_ok()
    }
}

impl Lab {
    /// The daemons running from this lab's home: (pid, arguments). A zombie has no command line, so it does not count.
    pub fn helpers(&self) -> Vec<(i32, String)> {
        let mut out = Vec::new();
        for entry in fs::read_dir("/proc").into_iter().flatten().flatten() {
            let Some(pid) = entry.file_name().to_str().and_then(|n| n.parse::<i32>().ok()) else { continue };
            let line = fs::read(entry.path().join("cmdline")).unwrap_or_default();
            let args: Vec<String> = line.split(|b| *b == 0).map(|a| String::from_utf8_lossy(a).into_owned()).collect();
            if Path::new(&args[0]).starts_with(&self.home) && args.get(1).is_some_and(|a| a == "run") {
                out.push((pid, args[1..].join(" ").trim().to_string()));
            }
        }
        out
    }

    pub fn only_helper(&self) -> i32 {
        let all = self.helpers();
        assert_eq!(all.len(), 1, "expected one helper: {all:?}");
        all[0].0
    }

    pub fn mode(&self, node: &str) -> Option<String> {
        fs::read_to_string(self.state_dir(node).join("mode")).ok().map(|m| m.trim().to_string())
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        for (pid, _) in self.helpers() {
            let _ = kill(Pid::from_raw(pid), Signal::SIGKILL);
        }
        for pid_file in fs::read_dir(&self.stub).into_iter().flatten().flatten().filter(|e| e.path().extension().is_some_and(|x| x == "pid")) {
            if let Ok(pid) = fs::read_to_string(pid_file.path()).unwrap_or_default().trim().parse::<i32>() {
                let _ = kill(Pid::from_raw(pid), Signal::SIGKILL);
            }
        }
        let _ = fs::remove_dir_all(&self.root);
    }
}

pub fn listing(root: &Path) -> Vec<String> {
    pub fn walk(dir: &Path, base: &Path, out: &mut Vec<String>) {
        for entry in fs::read_dir(dir).unwrap().flatten() {
            let path = entry.path();
            let rel = path.strip_prefix(base).unwrap().display().to_string();
            if entry.file_type().unwrap().is_dir() {
                out.push(format!("{rel}/"));
                walk(&path, base, out);
            } else {
                out.push(rel);
            }
        }
    }
    let mut out = Vec::new();
    if root.exists() {
        walk(root, root, &mut out);
    }
    out.sort();
    out
}

pub fn files(root: &Path) -> Vec<String> {
    listing(root).into_iter().filter(|p| !p.ends_with('/')).collect()
}

pub fn wait_until(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(15);
    while !cond() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}
