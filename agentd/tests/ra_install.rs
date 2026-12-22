mod common;

use horos_agentd::digest;
use common::{Client, BIN};
use nix::sys::signal::{kill, Signal};
use nix::unistd::Pid;
use serde_json::{json, Value};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

static SEQ: AtomicU32 = AtomicU32::new(0);
const VER: &str = "0.1.0-aabbccdd";
const AK_NAME: &str =
    "authorized_keys";

/// A temp HOME shared by fake nodes; each node has its own runtime dir (sockets are node-local), the stub
/// service manager's directory is shared like the home's `~/.config/systemd/user` would be.
struct Lab {
    root: PathBuf,
    home: PathBuf,
    stub: PathBuf,
}

impl Lab {
    fn new() -> Lab {
        let root = PathBuf::from(format!("/tmp/agentd-i-{}-{}", std::process::id(), SEQ.fetch_add(1, Ordering::SeqCst)));
        let _ = fs::remove_dir_all(&root);
        let lab = Lab { home: root.join("home"), stub: root.join("stub"), root };
        fs::create_dir_all(&lab.home).unwrap();
        lab
    }

    fn runtime(&self, node: &str) -> PathBuf {
        let dir = self.root.join(format!("run-{node}"));
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    fn socket(&self, node: &str) -> PathBuf {
        self.runtime(node).join("horos-agentd.sock")
    }

    fn version_dir(&self, version: &str) -> PathBuf {
        self.home.join(".horos/agentd").join(version)
    }

    fn state_dir(&self, node: &str) -> PathBuf {
        self.home.join(".horos/agentd/hosts").join(node)
    }

    fn upload(&self, version: &str) -> PathBuf {
        let dir = self.version_dir(version);
        fs::create_dir_all(&dir).unwrap();
        let part = dir.join("horos-agentd.part");
        fs::copy(BIN, &part).unwrap();
        part
    }

    fn run(&self, exe: &Path, node: &str, args: &[&str]) -> Output {
        Command::new(exe)
            .args(args)
            .env_clear()
            .env("HOME", &self.home)
            .env("XDG_RUNTIME_DIR", self.runtime(node))
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            .env("SHELL", "/bin/bash")
            .env("HOROS_AGENTD_SERVICE_MANAGER", format!("stub:{}", self.stub.display()))
            .env("HOROS_AGENTD_HOSTNAME", node)
            .output()
            .unwrap()
    }

    fn json(&self, exe: &Path, node: &str, args: &[&str]) -> (bool, Value) {
        let out = self.run(exe, node, args);
        let report = serde_json::from_slice(&out.stdout)
            .unwrap_or_else(|e| panic!("not JSON ({e}): {} / {}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)));
        (out.status.success(), report)
    }

    fn installed(&self, exe: &Path, node: &str, extra: &[&str]) -> Value {
        let args: Vec<&str> = ["install", "--json"].iter().chain(extra).copied().collect();
        let (ok, report) = self.json(exe, node, &args);
        assert!(ok && report["ok"] == true, "install failed: {report}");
        report
    }

    fn connects(&self, node: &str) -> bool {
        UnixStream::connect(self.socket(node)).is_ok()
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        for pid_file in fs::read_dir(&self.stub).into_iter().flatten().flatten().filter(|e| e.path().extension().is_some_and(|x| x == "pid")) {
            if let Ok(pid) = fs::read_to_string(pid_file.path()).unwrap_or_default().trim().parse::<i32>() {
                let _ = kill(Pid::from_raw(pid), Signal::SIGKILL);
            }
        }
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn listing(root: &Path) -> Vec<String> {
    fn walk(dir: &Path, base: &Path, out: &mut Vec<String>) {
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

fn files(root: &Path) -> Vec<String> {
    listing(root).into_iter().filter(|p| !p.ends_with('/')).collect()
}

fn wait_until(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(15);
    while !cond() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn user_unit(bin: &Path) -> String {
    format!(
        "[Unit]\nDescription=Horos remote agent daemon (R2-01)\n\n[Service]\nExecStart={} run\nRestart=on-failure\nRestartSec=5\n\n[Install]\nWantedBy=default.target\n",
        bin.display()
    )
}

#[test]
fn ra23_install_renames_part_writes_state_and_unit_and_starts_the_daemon() {
    let lab = Lab::new();
    let part = lab.upload(VER);
    let report = lab.installed(&part, "alpha", &["--unit", "auto"]);

    let bin = lab.version_dir(VER).join("horos-agentd");
    assert!(!part.exists() && bin.is_file());
    assert_eq!(report["unit_kind"], "user");
    assert_eq!(report["unit_name"], "horos-agentd.service");
    assert_eq!(report["bin"], bin.to_str().unwrap());
    assert_eq!(report["sha256"], digest::sha256_file(Path::new(BIN)).unwrap());
    assert_eq!(report["state_dir"], lab.state_dir("alpha").to_str().unwrap());
    assert_eq!(report["socket"], lab.socket("alpha").to_str().unwrap());
    assert_eq!(fs::read_to_string(lab.state_dir("alpha").join("version")).unwrap(), format!("{VER}\n"));
    assert_eq!(fs::read_to_string(lab.stub.join("user/horos-agentd.service")).unwrap(), user_unit(&bin));
    assert!(lab.connects("alpha"));
}

#[test]
fn ra24_system_unit_is_named_for_the_user_and_runs_as_it() {
    let lab = Lab::new();
    let part = lab.upload(VER);
    let (_, facts) = lab.json(&part, "alpha", &["self-test"]);
    let user = facts["user"].as_str().unwrap();
    let report = lab.installed(&part, "alpha", &["--unit", "system"]);

    let name = format!("horos-agentd-{user}.service");
    assert_eq!((report["unit_kind"].as_str(), report["unit_name"].as_str()), (Some("system"), Some(name.as_str())));
    let unit = fs::read_to_string(lab.stub.join("system").join(&name)).unwrap();
    assert!(unit.contains(&format!("User={user}\n")) && unit.contains("WantedBy=multi-user.target\n"), "{unit}");
    assert!(unit.contains(&format!("Environment=XDG_RUNTIME_DIR={}\n", lab.runtime("alpha").display())), "{unit}");
    assert!(lab.connects("alpha"));
}

#[test]
fn ra28_uninstall_removes_unit_state_and_binary_and_leaves_home_as_before() {
    let lab = Lab::new();
    let (home_before, stub_before) = (listing(&lab.home), files(&lab.stub));
    let part = lab.upload(VER);
    let bin = lab.installed(&part, "alpha", &[])["bin"].as_str().unwrap().to_string();

    let (ok, report) = lab.json(Path::new(&bin), "alpha", &["uninstall", "--json"]);
    assert!(ok && report["ok"] == true, "{report}");
    assert_eq!((&report["binary_removed"], &report["refs_left"]), (&Value::Bool(true), &Value::from(0)));
    let removed: Vec<&str> = report["removed"].as_array().unwrap().iter().map(|p| p.as_str().unwrap()).collect();
    for expected in [lab.stub.join("user/horos-agentd.service"), lab.state_dir("alpha"), lab.version_dir(VER)] {
        assert!(removed.contains(&expected.to_str().unwrap()), "{expected:?} not in {removed:?}");
    }
    wait_until("the daemon socket to go", || !lab.socket("alpha").exists());
    assert_eq!(listing(&lab.home), home_before);
    assert_eq!(files(&lab.stub), stub_before);
}

#[test]
fn ra28_uninstall_after_a_key_list_edit_removes_the_daemons_backup_and_leaves_the_key_list_alone() {
    const KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOurRDHERuOkalNHxep8imFBtVrA9gxbnEYC0/rHOlt0";
    let lab = Lab::new();
    let ssh = lab.home.join(".ssh");
    fs::create_dir_all(&ssh).unwrap();
    let list = ssh.join(AK_NAME);
    fs::write(&list, b"# operator keys\n").unwrap();
    let bin = lab.installed(&lab.upload(VER), "alpha", &[])["bin"].as_str().unwrap().to_string();

    let mut c = Client::connect(&lab.socket("alpha"), "operator");
    c.ok("sys.hello", json!({"protocol": 1, "client": "horos/test"}));
    let sha = digest::sha256_file(&list).unwrap();
    c.ok("cred.ak_add", json!({"pubkey": KEY, "marker": "horos:rot-1:new", "if_sha256": sha}));
    let after_add = fs::read(&list).unwrap();
    assert_eq!(files(&ssh).len(), 2, "the add left a backup beside the key list");

    let (ok, report) = lab.json(Path::new(&bin), "alpha", &["uninstall", "--json"]);
    assert!(ok && report["ok"] == true, "{report}");
    wait_until("the daemon socket to go", || !lab.socket("alpha").exists());
    assert_eq!(files(&ssh), [AK_NAME]);
    assert_eq!(fs::read(&list).unwrap(), after_add);
    assert!(!lab.home.join(".horos").exists());
}

#[test]
fn ra29_shared_home_uninstall_keeps_the_binary_and_the_other_host_until_the_last_one_goes() {
    let lab = Lab::new();
    let home_before = listing(&lab.home);
    let bin = lab.installed(&lab.upload(VER), "alpha", &[])["bin"].as_str().unwrap().to_string();
    lab.installed(&lab.upload(VER), "beta", &[]);
    assert!(lab.connects("alpha") && lab.connects("beta"));

    let (ok, first) = lab.json(Path::new(&bin), "alpha", &["uninstall", "--json"]);
    assert!(ok, "{first}");
    assert_eq!((&first["binary_removed"], &first["refs_left"]), (&Value::Bool(false), &Value::from(1)));
    wait_until("alpha's socket to go", || !lab.socket("alpha").exists());
    assert!(!lab.state_dir("alpha").exists() && lab.state_dir("beta").is_dir());
    assert!(Path::new(&bin).is_file() && lab.stub.join("user/horos-agentd.service").is_file());
    assert!(lab.connects("beta"));

    let (ok, last) = lab.json(Path::new(&bin), "beta", &["uninstall", "--json"]);
    assert!(ok, "{last}");
    assert_eq!((&last["binary_removed"], &last["refs_left"]), (&Value::Bool(true), &Value::from(0)));
    wait_until("beta's socket to go", || !lab.socket("beta").exists());
    assert_eq!(listing(&lab.home), home_before);
    assert!(files(&lab.stub).is_empty());
}

#[test]
fn ra23_upgrade_restarts_on_the_new_binary_and_drops_the_unreferenced_old_version() {
    let lab = Lab::new();
    lab.installed(&lab.upload(VER), "alpha", &[]);
    let pid_file = lab.stub.join("alpha.pid");
    let first_pid = fs::read_to_string(&pid_file).unwrap();

    let newer = "0.1.0-11223344";
    let report = lab.installed(&lab.upload(newer), "alpha", &[]);
    let bin = lab.version_dir(newer).join("horos-agentd");
    assert_eq!(report["bin"], bin.to_str().unwrap());
    assert!(!lab.version_dir(VER).exists() && bin.is_file());
    assert_eq!(fs::read_to_string(lab.state_dir("alpha").join("version")).unwrap(), format!("{newer}\n"));
    assert_ne!(fs::read_to_string(&pid_file).unwrap(), first_pid);
    assert_eq!(fs::read_to_string(lab.stub.join("user/horos-agentd.service")).unwrap(), user_unit(&bin));
    assert!(lab.connects("alpha"));
}

#[test]
fn ra23_shared_home_upgrade_keeps_the_old_version_until_the_last_host_leaves_it() {
    let lab = Lab::new();
    lab.installed(&lab.upload(VER), "alpha", &[]);
    lab.installed(&lab.upload(VER), "beta", &[]);

    let newer = "0.1.0-11223344";
    lab.installed(&lab.upload(newer), "alpha", &[]);
    assert!(lab.version_dir(VER).join("horos-agentd").is_file(), "beta still runs the old version");
    assert_eq!(fs::read_to_string(lab.state_dir("beta").join("version")).unwrap(), format!("{VER}\n"));
    assert!(lab.connects("beta"));

    lab.installed(&lab.upload(newer), "beta", &[]);
    assert!(!lab.version_dir(VER).exists() && lab.version_dir(newer).join("horos-agentd").is_file());
}

#[test]
fn install_outside_the_agentd_tree_fails_and_creates_nothing() {
    let lab = Lab::new();
    fs::create_dir_all(lab.home.join(".horos/agentd")).unwrap();
    let elsewhere = lab.root.join("elsewhere");
    fs::create_dir_all(&elsewhere).unwrap();
    let part = elsewhere.join("horos-agentd.part");
    fs::copy(BIN, &part).unwrap();
    let before = listing(&lab.home);

    let (ok, report) = lab.json(&part, "alpha", &["install", "--json"]);
    assert!(!ok && report["ok"] == false, "{report}");
    assert!(report["error"].as_str().unwrap().contains("is not inside"), "{report}");
    assert_eq!(listing(&lab.home), before);
    assert!(part.is_file() && !lab.stub.exists());
}

#[test]
fn self_test_expect_sha256_passes_on_a_match_and_fails_on_a_mismatch() {
    let lab = Lab::new();
    let sha = digest::sha256_file(Path::new(BIN)).unwrap();

    let (ok, report) = lab.json(Path::new(BIN), "alpha", &["self-test", "--expect-sha256", &sha]);
    assert!(ok && report["ok"] == true && report["sha256"] == sha.as_str(), "{report}");
    assert_eq!(report["failures"], serde_json::json!([]));
    for key in ["version", "user", "uid", "home", "hostname", "xdg_runtime_dir", "systemd", "sudo_n", "shared_home_hint", "socket", "state_dir", "warnings"] {
        assert!(report.get(key).is_some(), "self-test report lacks {key}: {report}");
    }

    let wrong = "0".repeat(64);
    let (ok, report) = lab.json(Path::new(BIN), "alpha", &["self-test", "--expect-sha256", &wrong]);
    assert!(!ok && report["ok"] == false, "{report}");
    assert!(report["failures"][0].as_str().unwrap().contains("sha256 mismatch"), "{report}");
    assert_eq!(report["sha256"], sha.as_str());
}
