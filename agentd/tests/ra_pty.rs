mod common;

use common::bridge::Bridge;
use common::{policy_with, wait_for, Client, Daemon};
use nix::errno::Errno;
use nix::sys::signal::kill;
use nix::unistd::Pid;
use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

const DONE: Duration = Duration::from_secs(30);

fn daemon(limits: Value) -> Daemon {
    let d = Daemon::start();
    d.set_policy(policy_with(limits));
    d
}

fn open(c: &mut Client, params: Value) -> (String, i32) {
    let r = c.ok("pty.open", params);
    (r["sid"].as_str().unwrap().to_string(), r["pid"].as_i64().unwrap() as i32)
}

fn run(c: &mut Client, sid: &str, command: &str) -> Value {
    c.ok("pty.run", json!({"sid": sid, "command": command, "timeout_s": 20}))
}

/// `pty.run` that must finish; returns (output, exit_code).
fn done(c: &mut Client, sid: &str, command: &str) -> (String, i64) {
    let r = run(c, sid, command);
    assert_eq!(r["done"], true, "{command}: {r}");
    (r["output"].as_str().unwrap().to_string(), r["exit_code"].as_i64().unwrap())
}

/// Raw output from seq 0 until it contains `needle`.
fn raw_until(c: &mut Client, sid: &str, needle: &str) -> String {
    let mut text = String::new();
    wait_for(needle, DONE, || {
        let r = c.call("pty.read", json!({"sid": sid, "seq": 0, "wait_ms": 500}));
        text = String::from_utf8_lossy(r.stream_bytes("data")).into_owned();
        text.contains(needle)
    });
    text
}

fn alive(pid: i32) -> bool {
    kill(Pid::from_raw(pid), None) != Err(Errno::ESRCH)
}

fn sessions(c: &mut Client) -> Vec<Value> {
    c.ok("pty.list", json!({}))["sessions"].as_array().unwrap().clone()
}

/// Exit code of `sudo -k; sudo -n true` outside any PTY, or None when sudo is absent.
fn sudo_expectation() -> Option<i32> {
    let found = Command::new("/bin/sh").args(["-c", "command -v sudo"]).stdout(Stdio::null()).status().unwrap();
    if !found.success() {
        return None;
    }
    let status = Command::new("/bin/sh").args(["-c", "sudo -k; sudo -n true"]).stdin(Stdio::null()).stderr(Stdio::null()).status();
    status.unwrap().code()
}

/// The exit-code cases every integrated shell must pass (M5 exit criterion).
fn exit_code_cases(c: &mut Client, sid: &str, shell: &str) {
    assert_eq!(done(c, sid, "false"), (String::new(), 1), "{shell}: false");
    assert_eq!(done(c, sid, "true"), (String::new(), 0), "{shell}: true");
    assert_eq!(done(c, sid, "(exit 7)").1, 7, "{shell}");
    assert_eq!(done(c, sid, "printf '%s\\n' \"a'b\" x"), ("a'b\nx\n".to_string(), 0), "{shell}: output");
    match sudo_expectation() {
        None => eprintln!("SKIP {shell} sudo sub-case: sudo is not installed"),
        Some(expected) => {
            let (_, code) = done(c, sid, "sudo -k; sudo -n true");
            if expected == 0 {
                eprintln!("NOTE {shell}: this user has passwordless sudo, so `sudo -n true` succeeds");
                assert_eq!(code, 0, "{shell}: matches sudo outside the PTY");
            } else {
                assert_ne!(code, 0, "{shell}: sudo -n refuses when a password is needed");
            }
        }
    }
    let r = c.ok("pty.run", json!({"sid": sid, "command": "sleep 30", "timeout_s": 0.3}));
    assert_eq!((r["done"].as_bool(), r["exit_code"].as_i64()), (Some(false), None), "{shell}: timeout leaves it running");
    let e = c.err("pty.run", json!({"sid": sid, "command": "true", "timeout_s": 0.3}));
    assert_eq!(e["code"], "busy", "{shell}: not at a prompt while sleep runs");
    c.ok("pty.write", json!({"sid": sid, "data": "\u{3}"}));
    assert_eq!(done(c, sid, "true").1, 0, "{shell}: back at a prompt after ^C");
}

/// Bash binaries with their version, at most one below 4.4 (DEBUG-trap path) and one at 4.4+ (PS0 path).
fn bashes() -> Vec<(String, bool)> {
    let mut picked: Vec<(String, bool)> = Vec::new();
    for path in ["/bin/bash", "/usr/bin/bash", "/opt/homebrew/bin/bash", "/usr/local/bin/bash"] {
        let Ok(out) = Command::new(path).args(["-c", "echo ${BASH_VERSINFO[0]} ${BASH_VERSINFO[1]}"]).output() else {
            continue;
        };
        let v: Vec<u32> = String::from_utf8_lossy(&out.stdout).split_whitespace().filter_map(|n| n.parse().ok()).collect();
        let ps0 = v.len() == 2 && (v[0], v[1]) >= (4, 4);
        if !picked.iter().any(|(_, p)| *p == ps0) {
            picked.push((path.to_string(), ps0));
        }
    }
    for ps0 in [false, true] {
        if !picked.iter().any(|(_, p)| *p == ps0) {
            eprintln!("SKIP bash {} path: no such bash installed", if ps0 { ">= 4.4 (PS0)" } else { "< 4.4 (DEBUG trap)" });
        }
    }
    picked
}

fn zsh() -> Option<&'static str> {
    let found = ["/bin/zsh", "/usr/bin/zsh", "/opt/homebrew/bin/zsh"].into_iter().find(|p| Path::new(p).exists());
    if found.is_none() {
        eprintln!("SKIP zsh shim: zsh is not installed");
    }
    found
}

#[test]
fn ra48_pty_open_write_read_list_close_and_session_limit() {
    let d = daemon(json!({"max_pty_sessions": 2}));
    let mut c = d.agent();
    let r = c.ok("pty.open", json!({"name": "t48"}));
    let sid = r["sid"].as_str().unwrap().to_string();
    assert_eq!(r["shell_integration"], "bash", "the login shell ($SHELL=/bin/bash) is integrated");
    let listed = sessions(&mut c);
    assert_eq!(listed.len(), 1);
    assert_eq!((listed[0]["sid"].as_str(), listed[0]["name"].as_str()), (Some(sid.as_str()), Some("t48")));
    assert_eq!((listed[0]["cols"].as_u64(), listed[0]["rows"].as_u64(), listed[0]["alive"].as_bool()), (Some(200), Some(50), Some(true)));

    c.ok("pty.write", json!({"sid": sid, "data": "echo PTY_IN_$((6*7))\r"}));
    raw_until(&mut c, &sid, "PTY_IN_42");
    let r = c.call("pty.read", json!({"sid": sid, "seq": 0}));
    let next = r.result.as_ref().unwrap()["next_seq"].as_u64().unwrap();
    assert_eq!(next, r.stream_bytes("data").len() as u64);
    let r = c.call("pty.read", json!({"sid": sid, "seq": next}));
    assert!(r.stream_bytes("data").is_empty() && r.result.unwrap()["seq"] == next, "nothing new past next_seq");

    let (raw, _) = open(&mut c, json!({"argv": ["/bin/sh"]}));
    assert_eq!(sessions(&mut c).iter().find(|s| s["sid"] == raw.as_str()).unwrap()["shell_integration"], "none");
    let e = c.err("pty.open", json!({}));
    assert_eq!(e["code"], "busy", "{e}");
    assert!(e["message"].as_str().unwrap().contains("max_pty_sessions"));
    assert_eq!(c.err("pty.run", json!({"sid": raw, "command": "true"}))["code"], "unsupported", "raw PTY: no pty.run");
    assert_eq!(c.err("pty.run", json!({"sid": sid, "command": "true\necho"}))["code"], "invalid_params");

    assert_eq!(c.ok("pty.close", json!({"sid": raw}))["closed"], true);
    assert_eq!(c.err("pty.read", json!({"sid": raw}))["code"], "not_found");
    let r = c.ok("pty.open", json!({"shell_integration": false}));
    assert_eq!(r["shell_integration"], "none", "integration can be turned off");

    let text = d.log_text();
    assert!(!text.contains("PTY_IN_"), "pty input and output are never logged");
    let lines = d.log_lines();
    let opened = lines.iter().find(|l| l["method"] == "pty.open" && l["handle"] == sid.as_str()).unwrap();
    assert!(opened["argv"].as_array().unwrap().iter().any(|a| a == "--rcfile"), "{opened}");
    assert!(lines.iter().any(|l| l["method"] == "pty.write" && l["handle"] == sid.as_str() && l["bytes_in"].as_u64() > Some(0)));
}

#[test]
fn ra49_pty_run_exit_codes_bash_shim() {
    let d = Daemon::start_with(
        |home| {
            fs::write(home.join(".bashrc"), "ra_rc() { echo from-bashrc; }\n").unwrap();
            fs::write(home.join(".bash_profile"), "ra_profile=from-profile\n. ~/.bashrc\n").unwrap();
        },
        &[],
    );
    d.set_policy(policy_with(json!({})));
    let mut c = d.agent();

    let (login, _) = open(&mut c, json!({}));
    assert_eq!(done(&mut c, &login, "echo $ra_profile; ra_rc").0, "from-profile\nfrom-bashrc\n", "login: profile files");
    exit_code_cases(&mut c, &login, "bash (login)");
    for (bash, ps0) in bashes() {
        let r = c.ok("pty.open", json!({"argv": [bash]}));
        assert_eq!(r["shell_integration"], "bash");
        let sid = r["sid"].as_str().unwrap().to_string();
        let label = format!("{bash} ({})", if ps0 { "PS0" } else { "DEBUG trap" });
        assert_eq!(done(&mut c, &sid, "ra_rc; echo ${ra_profile-unset}").0, "from-bashrc\nunset\n", "{label}: ~/.bashrc only");
        exit_code_cases(&mut c, &sid, &label);
        c.ok("pty.close", json!({"sid": sid}));
    }
    let rc = d.state_dir().join("bashrc");
    assert_eq!(fs::read_to_string(&rc).unwrap(), include_str!("../src/pty/shims/bashrc"));
    let lines = d.log_lines();
    let ran = lines.iter().find(|l| l["method"] == "pty.run" && l["exit_code"] == 1).unwrap();
    assert_eq!(ran["script_len"], "false".len(), "the command is logged as sha256 + length");
    assert!(!d.log_text().contains("from-bashrc"));
}

#[test]
fn ra49_pty_run_exit_codes_zsh_shim() {
    let Some(zsh) = zsh() else { return };
    let setup = |home: &Path| {
        fs::write(home.join(".zshenv"), "export RA_ZENV=from-zshenv\n").unwrap();
        fs::write(home.join(".zprofile"), "export RA_ZPROFILE=from-zprofile\n").unwrap();
        fs::write(home.join(".zshrc"), "ra_rc() { echo from-zshrc }\n").unwrap();
        fs::write(home.join(".zlogin"), "ra_login=from-zlogin\n").unwrap();
    };
    let d = Daemon::start_env(setup, &[], &[("SHELL", zsh)]);
    d.set_policy(policy_with(json!({})));
    let mut c = d.agent();

    let r = c.ok("pty.open", json!({}));
    assert_eq!(r["shell_integration"], "zsh");
    let login = r["sid"].as_str().unwrap().to_string();
    let (out, _) = done(&mut c, &login, "echo $RA_ZENV $RA_ZPROFILE $ra_login ${ZDOTDIR-unset}; ra_rc");
    assert_eq!(out, "from-zshenv from-zprofile from-zlogin unset\nfrom-zshrc\n", "login: every user file, ZDOTDIR handed back");
    exit_code_cases(&mut c, &login, "zsh (login)");

    let (sid, _) = open(&mut c, json!({"argv": [zsh]}));
    let (out, _) = done(&mut c, &sid, "echo $RA_ZENV ${ra_login-none} ${ZDOTDIR-unset}; ra_rc");
    assert_eq!(out, "from-zshenv none unset\nfrom-zshrc\n", "interactive: .zshenv and .zshrc only");
    exit_code_cases(&mut c, &sid, "zsh (interactive)");
}

#[test]
fn ra50_pty_snapshot_is_rendered_text_without_ansi() {
    let d = daemon(json!({}));
    let mut c = d.agent();
    let (sid, _) = open(&mut c, json!({"argv": ["/bin/bash"], "cols": 80, "rows": 24}));
    done(&mut c, &sid, "printf '\\033]0;title-50\\007\\033[1;31mRED\\033[0m plain\\n'");
    let s = c.ok("pty.snapshot", json!({"sid": sid}));
    let rows: Vec<&str> = s["rows"].as_array().unwrap().iter().map(|r| r.as_str().unwrap()).collect();
    assert_eq!(rows.len(), 24);
    assert!(rows.iter().all(|r| r.chars().count() <= 80 && !r.chars().any(|ch| ch.is_control())), "{rows:?}");
    assert!(rows.iter().any(|r| r.contains("RED plain")), "{rows:?}");
    assert_eq!((s["title"].as_str(), s["alt_screen"].as_bool()), (Some("title-50"), Some(false)));
    assert!(s["last_command"]["command"].as_str().unwrap().starts_with("printf"), "{s}");
    assert_eq!(s["last_command"]["exit_code"], 0);
    assert!(s["cursor"]["row"].as_u64().unwrap() < 24);

    done(&mut c, &sid, "false");
    let s = c.ok("pty.snapshot", json!({"sid": sid}));
    assert_eq!(s["last_command"], json!({"command": "false", "exit_code": 1}));

    c.ok("pty.resize", json!({"sid": sid, "cols": 100, "rows": 30}));
    assert_eq!(done(&mut c, &sid, "stty size").0, "30 100\n", "the shell sees the new size");
    let s = c.ok("pty.snapshot", json!({"sid": sid}));
    assert_eq!(s["size"], json!({"rows": 30, "cols": 100}));
    assert_eq!(s["rows"].as_array().unwrap().len(), 30);

    done(&mut c, &sid, "printf '\\033[?1049hALT-50\\n'");
    let s = c.ok("pty.snapshot", json!({"sid": sid}));
    assert_eq!(s["alt_screen"], true);
    assert!(s["rows"].as_array().unwrap().iter().any(|r| r.as_str().unwrap().contains("ALT-50")));
    done(&mut c, &sid, "printf '\\033[?1049l'");
    assert_eq!(c.ok("pty.snapshot", json!({"sid": sid}))["alt_screen"], false);
}

#[test]
fn ra51_pty_session_survives_a_killed_bridge_and_a_new_gateway_connection() {
    let d = daemon(json!({}));
    let mut b = Bridge::open(&d);
    let r = b.ok("pty.open", json!({"argv": ["/bin/bash"]}));
    let (sid, pid) = (r["sid"].as_str().unwrap().to_string(), r["pid"].as_i64().unwrap() as i32);
    let r = b.ok("pty.run", json!({"sid": sid, "command": "export RA51=kept; echo before", "timeout_s": 20}));
    assert_eq!(r["output"], "before\n");
    b.kill();

    let mut g = Client::connect(&d.socket, "gateway");
    g.ok("sys.hello", json!({"protocol": 1, "client": "horos/gateway-restarted"}));
    let listed = sessions(&mut g);
    assert!(listed.iter().any(|s| s["sid"] == sid.as_str() && s["alive"] == true), "{listed:?}");
    assert!(alive(pid), "the shell outlived the bridge");
    assert_eq!(done(&mut g, &sid, "echo $RA51"), ("kept\n".to_string(), 0), "same shell, same state");
    assert!(raw_until(&mut g, &sid, "kept").contains("before"), "output from before the drop is still readable");
}

#[test]
fn ra52_pty_idle_timeout_closes_the_session_and_ends_the_shell() {
    let d = daemon(json!({"pty_idle_timeout_s": 1}));
    let mut c = d.agent();
    let (sid, pid) = open(&mut c, json!({"argv": ["/bin/bash"]}));
    wait_for("the idle sweep to close the session", DONE, || sessions(&mut c).is_empty());
    wait_for("the shell to end", DONE, || !alive(pid));
    assert_eq!(c.err("pty.read", json!({"sid": sid}))["code"], "not_found");
    let lines = d.log_lines();
    assert!(
        lines.iter().any(|l| l["event"] == "pty_close" && l["handle"] == sid.as_str() && l["reason"] == "idle_timeout"),
        "idle close is logged"
    );
}
