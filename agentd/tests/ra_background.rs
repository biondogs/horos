//! `background` mode: no systemd, no sudo, no linger. The bridge starts the helper, and there is only ever one.

mod common;

use common::bridge::Bridge;
use common::lab::{files, listing, wait_until, Lab, VER};
use nix::errno::Errno;
use nix::sys::signal::{kill, Signal};
use nix::sys::socket::{connect, socket, AddressFamily, SockFlag, SockType, UnixAddr};
use nix::sys::stat::Mode;
use nix::unistd::{getsid, mkfifo, Pid};
use serde_json::{json, Value};
use std::fs;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

const NEWER: &str = "0.2.0-11223344";

/// A machine whose login has no linger and no sudo, with the helper installed.
fn background_lab(node: &str) -> (Lab, PathBuf) {
    let lab = Lab::new();
    lab.stub_flag("no-user");
    lab.stub_flag("no-system");
    let bin = install(&lab, node, VER, "auto");
    (lab, bin)
}

fn install(lab: &Lab, node: &str, version: &str, unit: &str) -> PathBuf {
    let report = lab.installed(&lab.upload(version), node, &["--unit", unit]);
    report["bin"].as_str().unwrap().into()
}

fn bridge(lab: &Lab, bin: &Path, node: &str) -> Bridge {
    Bridge::over(lab.command(bin, node, &["bridge"]))
}

fn crash(lab: &Lab) {
    let pid = lab.only_helper();
    kill(Pid::from_raw(pid), Signal::SIGKILL).unwrap();
    // The command line goes first, then the main thread turns zombie; the socket closes with the last thread.
    wait_until("the killed helper to go", || {
        let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) else { return true };
        let fields: Vec<&str> = stat.rsplit(')').next().unwrap().split_whitespace().collect();
        fields[0] == "Z" && fields[17] == "1"
    });
}

/// Runs `cmd` with no stdin and its output captured. Fails when it does not return: a helper that kept one of its
/// streams would hold the pipe open.
fn returns(mut cmd: Command, within: Duration) -> Output {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || tx.send(cmd.stdin(Stdio::null()).output().unwrap()));
    rx.recv_timeout(within).expect("the command did not return: something still holds its output")
}

fn stderr(out: &Output) -> String {
    String::from_utf8(out.stderr.clone()).unwrap()
}

#[test]
fn auto_without_linger_or_sudo_installs_in_background_and_the_bridge_connects() {
    let lab = Lab::new();
    lab.stub_flag("no-user");
    lab.stub_flag("no-system");
    let flags = files(&lab.stub);
    let report = lab.installed(&lab.upload(VER), "alpha", &["--unit", "auto"]);

    assert_eq!((&report["unit_kind"], &report["unit_name"], &report["unit_path"]), (&json!("background"), &Value::Null, &Value::Null));
    assert_eq!(report["socket"], lab.background_dir("alpha").join("agentd.sock").to_str().unwrap(), "not XDG_RUNTIME_DIR");
    assert_eq!(lab.mode("alpha").as_deref(), Some("background"));
    assert_eq!(files(&lab.stub), flags, "no unit file is written");
    let mut b = bridge(&lab, Path::new(report["bin"].as_str().unwrap()), "alpha");
    b.ok("sys.hello", json!({"protocol": 1, "client": "horos/test"}));
    lab.only_helper();
}

#[test]
fn auto_moves_on_when_a_unit_does_not_start_and_leaves_no_unit_file() {
    let lab = Lab::new();
    lab.stub_flag("fail-user");
    let report = lab.installed(&lab.upload(VER), "alpha", &[]);
    assert_eq!(report["unit_kind"], "system");
    assert!(!lab.stub.join("user/horos-agentd.service").exists());

    let lab = Lab::new();
    lab.stub_flag("fail-user");
    lab.stub_flag("fail-system");
    let other_hosts_unit = lab.stub.join("user/horos-agentd.service");
    fs::create_dir_all(other_hosts_unit.parent().unwrap()).unwrap();
    fs::write(&other_hosts_unit, "another host's unit\n").unwrap();
    let report = lab.installed(&lab.upload(VER), "alpha", &[]);
    assert_eq!((report["unit_kind"].as_str(), lab.mode("alpha").as_deref()), (Some("background"), Some("background")));
    assert_eq!(fs::read_to_string(&other_hosts_unit).unwrap(), "another host's unit\n", "a unit that was there is restored");
    assert_eq!(files(&lab.stub.join("system")), Vec::<String>::new());
    lab.only_helper();
}

#[test]
fn a_forced_unit_that_fails_does_not_fall_back_and_leaves_nothing() {
    for unit in ["user", "system"] {
        let lab = Lab::new();
        lab.stub_flag(&format!("fail-{unit}"));
        let (home, stub) = (listing(&lab.home), files(&lab.stub));
        let (ok, report) = lab.json(&lab.upload(VER), "alpha", &["install", "--json", "--unit", unit]);
        assert!(!ok && report["error"].as_str().unwrap().contains(&format!("fail-{unit}")), "{report}");
        assert!(lab.helpers().is_empty());
        assert_eq!((listing(&lab.home), files(&lab.stub)), (home, stub), "a later auto install starts afresh");
    }
}

#[test]
fn linger_that_install_turned_on_is_reported() {
    let lab = Lab::new();
    assert_eq!(lab.installed(&lab.upload(VER), "alpha", &[])["linger_enabled"], false);
    let lab = Lab::new();
    lab.stub_flag("linger-off");
    assert_eq!(lab.installed(&lab.upload(VER), "alpha", &[])["linger_enabled"], true);
}

#[test]
fn a_failed_install_still_says_that_it_turned_linger_on() {
    let lab = Lab::new();
    for flag in ["linger-off", "fail-user", "no-system"] {
        lab.stub_flag(flag);
    }
    let dir = lab.background_dir("alpha");
    symlink(&lab.root, &dir).unwrap(); // background mode refuses this directory
    let (ok, report) = lab.json(&lab.upload(VER), "alpha", &["install", "--json"]);
    assert!(!ok && report["error"].as_str().unwrap().contains("linger was turned on"), "{report}");
    assert_eq!(report["linger_enabled"], true, "{report}");
}

#[test]
fn the_bridge_starts_a_stopped_helper_and_its_first_request_succeeds() {
    let (lab, bin) = background_lab("alpha");
    let first = lab.only_helper();
    crash(&lab);
    let mut b = bridge(&lab, &bin, "alpha"); // its hello is the first request
    b.ok("sys.hello", json!({"protocol": 1, "client": "horos/test"}));
    assert_ne!(lab.only_helper(), first);
}

#[test]
fn the_helper_is_detached_from_the_bridge_that_started_it() {
    let (lab, bin) = background_lab("alpha");
    crash(&lab);
    let mut sh = lab.command(Path::new("/bin/bash"), "alpha", &["-c", "exec 9</etc/passwd; umask 000; exec \"$0\" bridge"]);
    sh.arg(&bin);
    let b = Bridge::over(sh);
    let pid = lab.only_helper();
    assert_eq!(getsid(Some(Pid::from_raw(pid))).unwrap().as_raw(), pid);
    assert_ne!(getsid(Some(Pid::from_raw(b.pid()))).unwrap().as_raw(), pid);

    let proc = PathBuf::from(format!("/proc/{pid}"));
    let link = |name: &str| fs::read_link(proc.join(name)).unwrap();
    let log = lab.state_dir("alpha").join("log/background.log");
    assert_eq!((link("fd/0"), link("fd/1"), link("fd/2")), ("/dev/null".into(), "/dev/null".into(), log.clone()));
    let open: Vec<PathBuf> = fs::read_dir(proc.join("fd")).unwrap().flatten().filter_map(|e| fs::read_link(e.path()).ok()).collect();
    assert!(!open.iter().any(|p| p.ends_with("passwd") || p.ends_with("start.lock")), "{open:?}");
    assert_eq!(link("cwd"), lab.home);
    assert!(fs::read_to_string(proc.join("status")).unwrap().contains("Umask:\t0077\n"));
    assert_eq!(fs::metadata(log).unwrap().permissions().mode() & 0o777, 0o600);

    b.kill();
    bridge(&lab, &bin, "alpha");
    assert_eq!(lab.only_helper(), pid, "it survives the bridge");
}

#[test]
fn a_command_that_starts_the_helper_returns_with_its_output() {
    let lab = Lab::new();
    let out = returns(lab.command(&lab.upload(VER), "alpha", &["install", "--unit", "background"]), Duration::from_secs(40));
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    crash(&lab);
    let out = returns(lab.command(Path::new(report["bin"].as_str().unwrap()), "alpha", &["bridge"]), Duration::from_secs(40));
    assert_eq!((out.status.code(), out.stdout.len()), (Some(0), 0), "stdout carries relayed bytes only: {}", stderr(&out));
    lab.only_helper();
}

#[test]
fn twenty_bridges_at_once_leave_one_helper_and_all_connect() {
    let (lab, bin) = background_lab("alpha");
    crash(&lab);
    std::thread::scope(|s| {
        let all: Vec<_> = (0..20).map(|_| s.spawn(|| bridge(&lab, &bin, "alpha"))).collect();
        let open: Vec<Bridge> = all.into_iter().map(|t| t.join().unwrap()).collect();
        assert_eq!(open.len(), 20);
        lab.only_helper();
    });
}

#[test]
fn a_runtime_dir_removed_at_logout_does_not_lose_the_helper() {
    let (lab, bin) = background_lab("alpha");
    let pid = lab.only_helper();
    fs::remove_dir_all(lab.runtime("alpha")).unwrap();
    let mut cmd = lab.command(&bin, "alpha", &["bridge"]);
    fs::remove_dir_all(lab.root.join("run-alpha")).unwrap();
    cmd.env("XDG_RUNTIME_DIR", lab.root.join("run-alpha"));
    Bridge::over(cmd);
    assert_eq!(lab.only_helper(), pid);
}

#[test]
fn a_deleted_socket_file_ends_with_one_helper_not_two() {
    let (lab, bin) = background_lab("alpha");
    let pid = lab.only_helper();
    fs::remove_file(lab.background_dir("alpha").join("agentd.sock")).unwrap();
    bridge(&lab, &bin, "alpha");
    assert_ne!(lab.only_helper(), pid);
}

#[test]
fn a_stale_pid_file_never_gets_another_process_killed() {
    let (lab, bin) = background_lab("alpha");
    let pid_file = lab.state_dir("alpha").join("background.pid");
    let recorded = fs::read_to_string(&pid_file).unwrap();
    let start = |pid: u32| {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
        stat.rsplit(')').next().unwrap().split_whitespace().nth(19).unwrap().to_string()
    };
    assert_eq!(recorded.trim(), format!("{} {}", lab.only_helper(), start(lab.only_helper() as u32)));

    let mut unrelated = Command::new("sleep").arg("600").spawn().unwrap(); // right pid and start time, another program
    let (other, _) = background_lab("beta"); // the right program, another start time
    for record in [format!("{} {}\n", unrelated.id(), start(unrelated.id())), format!("{} 1\n", other.only_helper())] {
        crash(&lab);
        fs::write(&pid_file, record).unwrap();
        bridge(&lab, &bin, "alpha");
        lab.only_helper();
    }
    assert!(unrelated.try_wait().unwrap().is_none(), "the unrelated process was killed");
    other.only_helper();
    unrelated.kill().unwrap();
    unrelated.wait().unwrap();
}

#[test]
fn a_socket_directory_that_is_not_private_is_refused() {
    let (lab, bin) = background_lab("alpha");
    crash(&lab);
    let dir = lab.background_dir("alpha");
    let refused = |what: &str| {
        let out = lab.run(&bin, "alpha", &["bridge"]);
        assert_eq!((out.status.code(), out.stdout.len(), stderr(&out).lines().count()), (Some(2), 0, 1), "{what}: {}", stderr(&out));
        assert!(stderr(&out).contains(dir.to_str().unwrap()), "{what}: {}", stderr(&out));
        assert!(lab.helpers().is_empty(), "{what}");
    };
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o750)).unwrap();
    refused("group access");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let real = dir.with_extension("real");
    fs::rename(&dir, &real).unwrap();
    symlink(&real, &dir).unwrap();
    refused("a symlink to a private directory");
    fs::remove_file(&dir).unwrap();
    if nix::unistd::getuid().is_root() {
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        std::os::unix::fs::chown(&dir, Some(12345), None).unwrap();
        refused("another owner");
    }
}

#[test]
fn a_slow_login_shell_still_connects() {
    let (lab, bin) = background_lab("alpha");
    crash(&lab);
    let shell = lab.root.join("slow-shell");
    fs::write(&shell, "#!/bin/bash\nsleep 8\nexec /bin/bash \"$@\"\n").unwrap();
    fs::set_permissions(&shell, fs::Permissions::from_mode(0o755)).unwrap();
    let mut cmd = lab.command(&bin, "alpha", &["bridge"]);
    cmd.env("SHELL", &shell);
    let started = Instant::now();
    Bridge::over(cmd);
    assert!(started.elapsed() >= Duration::from_secs(8));
}

#[test]
fn a_helper_that_exits_at_once_fails_fast_with_its_log_line() {
    let (lab, bin) = background_lab("alpha");
    crash(&lab);
    let tmp = lab.state_dir("alpha").join("tmp");
    fs::remove_dir_all(&tmp).unwrap();
    fs::write(&tmp, "").unwrap(); // the daemon needs a directory here
    let started = Instant::now();
    let out = lab.run(&bin, "alpha", &["bridge"]);
    assert!(started.elapsed() < Duration::from_secs(10), "it waited for the deadline");
    let log = lab.state_dir("alpha").join("log/background.log");
    let last = fs::read_to_string(&log).unwrap().lines().last().unwrap().to_string();
    assert_eq!((out.status.code(), stderr(&out).lines().count()), (Some(2), 1), "{}", stderr(&out));
    assert!(!last.is_empty() && stderr(&out).contains(&last) && stderr(&out).contains(log.to_str().unwrap()), "{}", stderr(&out));
}

#[test]
fn without_background_mode_a_dead_socket_is_an_error_and_starts_nothing() {
    let lab = Lab::new();
    let bin = install(&lab, "alpha", VER, "user");
    crash(&lab);
    let mode = lab.state_dir("alpha").join("mode");
    let bridge_error = || {
        let out = lab.run(&bin, "alpha", &["bridge"]);
        assert_eq!((out.status.code(), out.stdout.len()), (Some(2), 0));
        assert!(lab.helpers().is_empty());
        stderr(&out)
    };
    let before = format!("horos-agentd bridge: cannot connect to {}: ", lab.socket("alpha").display());
    for text in [Some("user\n"), Some("system\n"), Some("nonsense\n"), None] {
        match text {
            Some(t) => fs::write(&mode, t).unwrap(),
            None => fs::remove_file(&mode).unwrap(),
        }
        let err = bridge_error();
        assert!(err.starts_with(&before) && err.lines().count() == 1, "{text:?}: {err}");
    }
    let out = lab.run(&bin, "alpha", &["bridge", "--socket", "/nonexistent/agentd.sock"]);
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn an_explicit_socket_starts_nothing_in_background_mode() {
    let (lab, bin) = background_lab("alpha");
    crash(&lab);
    let sock = lab.background_dir("alpha").join("agentd.sock");
    let out = lab.run(&bin, "alpha", &["bridge", "--socket", sock.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(2));
    assert!(lab.helpers().is_empty());
}

#[test]
fn an_upgrade_replaces_the_helper_and_keeps_background_mode() {
    let (lab, old) = background_lab("alpha");
    let first = lab.only_helper();
    fs::remove_file(lab.stub.join("no-user")).unwrap(); // a user unit would work now: an upgrade still does not move
    let bin = install(&lab, "alpha", NEWER, "auto");
    assert_ne!(lab.only_helper(), first);
    assert!(!old.exists() && bin.is_file());
    assert_eq!(lab.mode("alpha").as_deref(), Some("background"));
    assert!(!lab.stub.join("user/horos-agentd.service").exists());
    let mut b = bridge(&lab, &bin, "alpha");
    b.ok("sys.hello", json!({"protocol": 1, "client": "horos/test"}));
}

#[test]
fn an_upgrade_of_0_1_0_takes_its_mode_from_the_unit_on_the_machine() {
    for (unit, trap) in [("system", "fail-user"), ("user", "no-user")] {
        let lab = Lab::new();
        install(&lab, "alpha", VER, unit);
        fs::remove_file(lab.state_dir("alpha").join("mode")).unwrap(); // 0.1.0 wrote none
        lab.stub_flag(trap);
        install(&lab, "alpha", NEWER, "auto");
        assert_eq!(lab.mode("alpha").as_deref(), Some(unit));
        lab.only_helper();
    }
}

#[test]
fn every_change_of_mode_ends_with_one_helper_and_only_the_new_way() {
    let units = |lab: &Lab| files(&lab.stub).into_iter().filter(|f| f.ends_with(".service")).collect::<Vec<_>>();
    for from in ["user", "system", "background"] {
        for to in ["user", "system", "background"].into_iter().filter(|to| *to != from) {
            let lab = Lab::new();
            install(&lab, "alpha", VER, from);
            let first = lab.only_helper();
            let report = lab.installed(&lab.upload(NEWER), "alpha", &["--unit", to]);
            assert_ne!(lab.only_helper(), first, "{from} -> {to}");
            assert_eq!(lab.mode("alpha").as_deref(), Some(to));
            assert_eq!(units(&lab).len(), usize::from(to != "background"), "{from} -> {to}: {:?}", units(&lab));
            assert!(units(&lab).iter().all(|u| u.starts_with(to)), "{from} -> {to}: {:?}", units(&lab));
            assert!(UnixStream::connect(report["socket"].as_str().unwrap()).is_ok(), "{from} -> {to}");
            assert_eq!(lab.background_dir("alpha").exists(), to == "background", "{from} -> {to}");
            assert!(!lab.version_dir(VER).exists());
        }
    }
}

#[test]
fn a_change_of_mode_that_fails_leaves_the_old_way_working() {
    for from in ["user", "background"] {
        let lab = Lab::new();
        let bin = install(&lab, "alpha", VER, from);
        lab.stub_flag("fail-system");
        let (ok, _) = lab.json(&lab.upload(NEWER), "alpha", &["install", "--unit", "system"]);
        assert!(!ok);
        assert_eq!(lab.mode("alpha").as_deref(), Some(from));
        assert_eq!(fs::read_to_string(lab.state_dir("alpha").join("version")).unwrap(), format!("{VER}\n"));
        bridge(&lab, &bin, "alpha");
        lab.only_helper();
        assert!(files(&lab.stub.join("system")).is_empty());
    }
}

#[test]
fn uninstall_leaves_no_process_and_no_file() {
    let lab = Lab::new();
    let home = listing(&lab.home);
    let bin = install(&lab, "alpha", VER, "background");
    let (ok, report) = lab.json(&bin, "alpha", &["uninstall", "--json"]);
    assert!(ok, "{report}");
    assert!(lab.helpers().is_empty());
    assert_eq!(listing(&lab.home), home);
    assert!(!lab.background_dir("alpha").exists());
}

#[test]
fn uninstall_while_bridges_keep_connecting_ends_with_no_helper() {
    let (lab, bin) = background_lab("alpha");
    let keep = lab.root.join("horos-agentd"); // the installed binary goes; the gateway's bridges keep coming
    common::lab::copy_binary(&keep);
    let done = AtomicBool::new(false);
    std::thread::scope(|s| {
        let _stop = SetOnDrop(&done);
        for _ in 0..6 {
            s.spawn(|| {
                while !done.load(Ordering::SeqCst) {
                    lab.command(&keep, "alpha", &["bridge"]).stdin(Stdio::null()).output().unwrap();
                }
            });
        }
        crash(&lab);
        wait_until("a bridge to start the helper", || !lab.helpers().is_empty() || !any_helper(&keep).is_empty());
        let (ok, report) = lab.json(&bin, "alpha", &["uninstall", "--json"]);
        for _ in 0..5 {
            assert_eq!(lab.run(&keep, "alpha", &["bridge"]).status.code(), Some(2));
        }
        assert!(ok, "{report}");
    });
    assert!(lab.helpers().is_empty() && any_helper(&keep).is_empty());
    assert!(!lab.state_dir("alpha").exists());
    assert!(!lab.background_dir("alpha").exists());
}

/// Ends the looping threads of a scope even when an assertion fails in it.
struct SetOnDrop<'a>(&'a AtomicBool);

impl Drop for SetOnDrop<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// Helpers running from `exe`, which is outside the lab's home.
fn any_helper(exe: &Path) -> Vec<i32> {
    let want = [exe.as_os_str().as_encoded_bytes(), b"\0run\0"].concat();
    fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| fs::read(e.path().join("cmdline")).is_ok_and(|c| c.starts_with(&want)))
        .filter_map(|e| e.file_name().to_str()?.parse().ok())
        .collect()
}

#[test]
fn two_hosts_on_one_home_each_have_their_own_helper() {
    let (lab, bin) = background_lab("alpha");
    install(&lab, "beta", VER, "auto");
    assert_eq!(lab.helpers().len(), 2);
    assert_eq!((lab.mode("alpha").as_deref(), lab.mode("beta").as_deref()), (Some("background"), Some("background")));
    let (ok, report) = lab.json(&bin, "alpha", &["uninstall", "--json"]);
    assert!(ok && report["binary_removed"] == false, "{report}");
    lab.only_helper();
    bridge(&lab, &bin, "beta");
    assert!(!lab.background_dir("alpha").exists());
}

#[test]
fn a_user_unit_another_host_still_needs_stays_and_cannot_start_a_second_helper_here() {
    let lab = Lab::new();
    install(&lab, "alpha", VER, "user");
    install(&lab, "beta", VER, "user");
    let unit = lab.stub.join("user/horos-agentd.service");
    let bin = install(&lab, "alpha", VER, "background");
    assert!(unit.is_file(), "beta still needs it");
    assert_eq!(lab.helpers().len(), 2);

    let out = returns(lab.command(&bin, "alpha", &["run"]), Duration::from_secs(10)); // what the leftover unit runs
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(lab.helpers().len(), 2);

    assert!(lab.json(&bin, "beta", &["uninstall"]).0);
    assert!(unit.is_file(), "alpha's ref keeps the shared unit file");
    assert!(lab.json(&bin, "alpha", &["uninstall"]).0);
    assert!(!unit.exists(), "the last host removes it");
    assert!(lab.helpers().is_empty());
}

#[test]
fn a_bridge_killed_right_after_the_start_leaves_a_helper_that_uninstall_finds() {
    let (lab, bin) = background_lab("alpha");
    for _ in 0..15 {
        crash(&lab);
        let mut b = lab.command(&bin, "alpha", &["bridge"]).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while lab.helpers().is_empty() {
            assert!(Instant::now() < deadline, "no helper was started");
        }
        b.kill().unwrap();
        b.wait().unwrap();
        let pid = lab.only_helper();
        let record = fs::read_to_string(lab.state_dir("alpha").join("background.pid")).unwrap_or_default();
        assert_eq!(record.split(' ').next(), Some(pid.to_string().as_str()), "background.pid names it");
    }
    let (ok, report) = lab.json(&bin, "alpha", &["uninstall", "--json"]);
    assert!(ok, "{report}");
    assert!(lab.helpers().is_empty());
}

#[test]
fn a_shared_unit_skips_a_host_that_left_it_and_never_names_a_deleted_binary() {
    let lab = Lab::new();
    let unit = lab.stub.join("user/horos-agentd.service");
    let skips_beta = lab.stub.join("user/horos-agentd.service.d/not-on-beta.conf");
    let old = install(&lab, "alpha", VER, "user");
    install(&lab, "beta", VER, "user");
    install(&lab, "beta", NEWER, "background");
    assert_eq!(fs::read_to_string(&skips_beta).unwrap(), "[Unit]\nConditionHost=!beta\n");
    let new = install(&lab, "beta", NEWER, "user"); // the shared file names beta's version now
    assert!(!skips_beta.exists() && fs::read_to_string(&unit).unwrap().contains(new.to_str().unwrap()));

    assert!(lab.json(&new, "beta", &["uninstall", "--json"]).0);
    assert!(skips_beta.exists() && !new.exists());
    assert!(fs::read_to_string(&unit).unwrap().contains(old.to_str().unwrap()), "back to a binary that is there");
    assert!(lab.connects("alpha"));
    assert!(lab.json(&old, "alpha", &["uninstall"]).0);
    assert_eq!((listing(&lab.home), files(&lab.stub)), (Vec::<String>::new(), Vec::<String>::new()));
}

#[test]
fn another_hosts_unit_that_runs_here_is_stopped_before_the_helper_starts() {
    let lab = Lab::new();
    let bin = install(&lab, "alpha", VER, "user");
    let start = |exe: &Path| lab.command(exe, "beta", &["run"]).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    let mut left = start(&bin); // what beta's user manager does at login
    fs::write(lab.stub.join("beta.pid"), left.id().to_string()).unwrap();
    wait_until("the unit's daemon", || lab.connects("beta"));
    let reaper = std::thread::spawn(move || left.wait());
    install(&lab, "beta", VER, "background");
    reaper.join().unwrap().unwrap();
    let running: Vec<String> = lab.helpers().into_iter().map(|(_, args)| args).collect();
    assert_eq!(running.iter().filter(|a| a.contains("--socket")).count(), 1, "{running:?}");
    assert_eq!(running.len(), 2, "alpha's unit and beta's helper: {running:?}");
}

#[test]
fn a_process_with_the_helpers_name_but_another_command_is_never_signalled() {
    not_signalled("/bin/sleep", |_| vec!["600".into()]);
    let like_the_helper = |socket: &str| ["-c", "sleep 600; :", "run", "--socket", socket].map(String::from).to_vec();
    not_signalled("/bin/bash", like_the_helper);
}

fn not_signalled(program: &str, args: impl Fn(&str) -> Vec<String>) {
    let (lab, bin) = background_lab("alpha");
    let fake = lab.root.join("horos-agentd");
    symlink(program, &fake).unwrap(); // the process then has the link's name
    let socket = lab.background_dir("alpha").join("agentd.sock");
    let mut other = Command::new(&fake).args(args(socket.to_str().unwrap())).spawn().unwrap();
    crash(&lab);
    let stat = fs::read_to_string(format!("/proc/{}/stat", other.id())).unwrap();
    let start = stat.rsplit(')').next().unwrap().split_whitespace().nth(19).unwrap().to_string();
    fs::write(lab.state_dir("alpha").join("background.pid"), format!("{} {start}\n", other.id())).unwrap();
    bridge(&lab, &bin, "alpha");
    assert!(lab.json(&bin, "alpha", &["uninstall"]).0);
    assert!(other.try_wait().unwrap().is_none(), "it still runs");
    other.kill().unwrap();
    other.wait().unwrap();
}

#[test]
fn an_install_during_an_uninstall_waits_and_ends_with_one_known_helper() {
    let (lab, bin) = background_lab("alpha");
    let old = Pid::from_raw(lab.only_helper());
    kill(old, Signal::SIGSTOP).unwrap(); // it cannot stop yet, so the uninstall is held in the middle
    let part = lab.upload(NEWER);
    let mut gone = lab.command(&bin, "alpha", &["uninstall", "--json"]).stdout(Stdio::null()).spawn().unwrap();
    wait_until("the uninstall to take the mode away", || lab.mode("alpha").is_none());
    let new = lab.command(&part, "alpha", &["install", "--json"]).stdout(Stdio::piped()).spawn().unwrap();
    std::thread::sleep(Duration::from_millis(500)); // long enough for an install that does not wait
    kill(old, Signal::SIGCONT).unwrap();
    assert!(gone.wait().unwrap().success());
    let out = new.wait_with_output().unwrap();
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["unit_kind"], "background", "{report}");
    assert_eq!(lab.mode("alpha").as_deref(), Some("background"));
    let record = fs::read_to_string(lab.state_dir("alpha").join("background.pid")).unwrap();
    assert_eq!(record.split(' ').next(), Some(lab.only_helper().to_string().as_str()));
}

#[test]
fn a_unit_that_cannot_be_stopped_and_still_runs_keeps_the_old_way() {
    let lab = Lab::new();
    install(&lab, "alpha", VER, "user");
    let old = lab.only_helper();
    lab.stub_flag("fail-stop");
    let mut cmd = lab.command(&lab.upload(NEWER), "alpha", &["install", "--json", "--unit", "background"]);
    cmd.env_remove("XDG_RUNTIME_DIR");
    let out = returns(cmd, Duration::from_secs(60));
    assert!(!out.status.success(), "{}", String::from_utf8_lossy(&out.stdout));
    assert_eq!((lab.only_helper(), lab.mode("alpha").as_deref()), (old, Some("user")));
    fs::remove_file(lab.stub.join("fail-stop")).unwrap();
}

#[test]
fn a_socket_directory_swapped_during_the_start_is_refused() {
    let (lab, bin) = background_lab("alpha");
    crash(&lab);
    fs::write(lab.home.join(".bash_profile"), "sleep 3\n").unwrap();
    let (dir, moved) = (lab.background_dir("alpha"), lab.socket_root("alpha").join("moved"));
    let child = lab.command(&bin, "alpha", &["bridge"]).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    wait_until("the helper to start", || !lab.helpers().is_empty());
    fs::rename(&dir, &moved).unwrap();
    symlink(&moved, &dir).unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(stderr(&out).contains("refusing the socket directory"), "{}", stderr(&out));
    assert!(lab.helpers().is_empty());
}

#[test]
fn a_unit_file_that_is_not_text_is_restored_too() {
    let lab = Lab::new();
    lab.stub_flag("fail-user");
    let unit = lab.stub.join("user/horos-agentd.service");
    fs::create_dir_all(unit.parent().unwrap()).unwrap();
    fs::write(&unit, b"another host's unit \xff\n").unwrap();
    assert_eq!(lab.installed(&lab.upload(VER), "alpha", &[])["unit_kind"], "system");
    assert_eq!(fs::read(&unit).unwrap(), b"another host's unit \xff\n");
}

#[test]
fn a_hung_helper_with_a_full_queue_is_replaced_in_time() {
    let (lab, bin) = background_lab("alpha");
    let hung = Pid::from_raw(lab.only_helper());
    kill(hung, Signal::SIGSTOP).unwrap();
    let socket = lab.background_dir("alpha").join("agentd.sock");
    let _waiting = fill_queue(&socket);
    let out = returns(lab.command(&bin, "alpha", &["bridge"]), Duration::from_secs(55));
    assert!(out.status.success(), "{}", stderr(&out));
    assert_ne!(lab.only_helper(), hung.as_raw());
}

/// Connections nobody accepts, until the kernel says that the queue is full.
fn fill_queue(path: &Path) -> Vec<UnixStream> {
    let mut held = Vec::new();
    loop {
        let stream = UnixStream::from(socket(AddressFamily::Unix, SockType::Stream, SockFlag::empty(), None).unwrap());
        stream.set_nonblocking(true).unwrap();
        match connect(stream.as_raw_fd(), &UnixAddr::new(path).unwrap()) {
            Ok(()) => held.push(stream),
            Err(Errno::EAGAIN) => return held,
            Err(e) => panic!("{} connections, then {e}", held.len()),
        }
    }
}

#[test]
fn a_shared_unit_is_pointed_at_a_host_that_uses_it() {
    let lab = Lab::new();
    install(&lab, "gamma", VER, "user");
    fs::remove_file(lab.state_dir("gamma").join("mode")).unwrap(); // a 0.1.0 host: it does not say how it runs
    let used = install(&lab, "beta", NEWER, "user");
    let bin = install(&lab, "alpha", "0.2.0-99887766", "user");
    assert!(lab.json(&bin, "alpha", &["uninstall"]).0);
    let unit = fs::read_to_string(lab.stub.join("user/horos-agentd.service")).unwrap();
    assert!(unit.contains(used.to_str().unwrap()), "{unit}");
}

#[test]
fn a_live_user_manager_that_cannot_be_reached_stops_the_change() {
    let lab = Lab::new();
    install(&lab, "alpha", VER, "user");
    fs::create_dir_all(lab.state_dir("beta")).unwrap();
    fs::write(lab.state_dir("beta").join("version"), VER).unwrap(); // so the unit file has to stay
    crash(&lab);
    lab.stub_flag("no-bus");
    let (ok, report) = lab.json(&lab.upload(NEWER), "alpha", &["install", "--json", "--unit", "background"]);
    assert!(!ok, "it could still start the unit: {report}");
    assert_eq!(lab.mode("alpha").as_deref(), Some("user"));
    assert!(lab.helpers().iter().all(|(_, args)| !args.contains("--socket")));
}

#[test]
fn uninstall_keeps_its_lock_until_everything_else_is_gone() {
    let (lab, bin) = background_lab("alpha");
    fs::create_dir_all(lab.stub.join("user/horos-agentd.service")).unwrap(); // not a file, so removing it fails
    assert!(!lab.json(&bin, "alpha", &["uninstall", "--json"]).0);
    assert!(lab.helpers().is_empty() && lab.background_dir("alpha").join("start.lock").exists());
}

#[test]
fn a_record_that_is_not_a_plain_file_neither_blocks_the_start_nor_is_written_through() {
    let (lab, bin) = background_lab("alpha");
    let (record, target) = (lab.state_dir("alpha").join("background.pid"), lab.root.join("target"));
    fs::write(&target, "original").unwrap();
    for kind in ["a pipe", "a link"] {
        crash(&lab);
        fs::remove_file(&record).unwrap();
        if kind == "a pipe" {
            mkfifo(&record, Mode::S_IRWXU).unwrap();
        } else {
            symlink(&target, &record).unwrap();
        }
        let out = returns(lab.command(&bin, "alpha", &["bridge"]), Duration::from_secs(20));
        assert!(out.status.success(), "{kind}: {}", stderr(&out));
        assert!(fs::symlink_metadata(&record).unwrap().is_file(), "{kind}");
    }
    assert_eq!(fs::read_to_string(&target).unwrap(), "original");
}
