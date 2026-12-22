mod common;

use common::{open_policy, Daemon};
use nix::errno::Errno;
use nix::sys::signal::kill;
use nix::unistd::Pid;
use serde_json::{json, Value};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::{Duration, Instant};

fn daemon() -> Daemon {
    let d = Daemon::start();
    d.set_policy(open_policy());
    d
}

#[test]
fn ra03_exec_run_passes_argv_verbatim_without_a_shell() {
    let d = daemon();
    let mut c = d.agent();
    let args = ["it's", "\"dq\"", "$HOME", "*", "line1\nline2", "", "-n", "--flag=x y", "`id`", "a\\b"];
    let mut argv = vec!["/bin/sh", "-c", "for a in \"$@\"; do printf '<%s>\\n' \"$a\"; done", "sh"];
    argv.extend(args);
    let r = c.ok("exec.run", json!({"argv": argv}));
    let expected: String = args.iter().map(|a| format!("<{a}>\n")).collect();
    assert_eq!(r["stdout"], expected);
    assert_eq!(r["exit_code"], 0);

    let r = c.ok("exec.run", json!({"argv": ["/bin/echo", "$HOME", "*", "$(id)", ";", "|"]}));
    assert_eq!(r["stdout"], "$HOME * $(id) ; |\n", "no shell expanded anything");

    let e = c.err("exec.run", json!({"argv": ["echo hi; true"]}));
    assert_eq!(e["code"], "not_found", "argv[0] is one program name, never split: {e}");
    assert_eq!(c.err("exec.run", json!({"argv": []}))["code"], "invalid_params");
}

#[test]
fn ra04_exec_script_body_is_byte_identical_and_temp_file_is_0600_and_removed() {
    let d = daemon();
    let mut c = d.agent();
    let mut body = b"#!/bin/sh\r\necho 'single' \"double\" `tick` $HOME \\back\r\ncat <<'EOF'\nEOF\n<<EOF\n".to_vec();
    body.extend_from_slice(&[0xff, 0xfe, 0x80, 0x00, b'\n']);
    let stream = c.send_stream(&body);
    let r = c.ok("exec.script", json!({"body_stream": stream, "interpreter": ["/bin/cat"]}));
    assert_eq!(r["is_text"], false);
    let spooled = fs::read(r["spool"]["stdout"]["path"].as_str().unwrap()).unwrap();
    assert_eq!(spooled, body, "cat of the script file returns the body byte for byte");

    let script = "cat <<'EOF'\nit's \"quoted\" $HOME `x` \\back\nEOF\n";
    let r = c.ok("exec.script", json!({"body": script, "interpreter": ["/bin/sh"]}));
    assert_eq!(r["stdout"], "it's \"quoted\" $HOME `x` \\back\n");

    let probe = "ls -l \"$0\" | cut -c1-10; printf '%s\\n' \"$0\"";
    let r = c.ok("exec.script", json!({"body": "unused", "interpreter": ["/bin/sh", "-c", probe]}));
    let out = r["stdout"].as_str().unwrap();
    let (mode, path) = out.trim_end().split_once('\n').unwrap();
    assert_eq!(mode, "-rw-------");
    assert!(Path::new(path).starts_with(d.state_dir().join("tmp")), "{path}");
    assert!(!Path::new(path).exists(), "script file removed after the run");
    assert_eq!(fs::read_dir(d.state_dir().join("tmp")).unwrap().count(), 0);
}

#[test]
fn ra05_login_env_reads_bash_profile_and_capture_deadline_holds() {
    let d = Daemon::start_with(
        |home| {
            fs::write(home.join(".bash_profile"), "export PATH=\"$HOME/onlyprofile:$PATH\"\n").unwrap();
            fs::create_dir(home.join("onlyprofile")).unwrap();
            let tool = home.join("onlyprofile/ra05-tool");
            fs::write(&tool, "#!/bin/sh\necho from-profile\n").unwrap();
            fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).unwrap();
        },
        &[],
    );
    d.set_policy(open_policy());
    let mut c = d.agent();
    assert_eq!(c.ok("exec.run", json!({"argv": ["ra05-tool"]}))["stdout"], "from-profile\n");
    assert_eq!(c.err("exec.run", json!({"argv": ["ra05-tool"], "login_env": false}))["code"], "not_found");

    let started = Instant::now();
    let hung = Daemon::start_with(
        |home| fs::write(home.join(".bash_profile"), "sleep 300\n").unwrap(),
        &["--login-env-deadline-s", "1"],
    );
    assert!(started.elapsed() < Duration::from_secs(15), "startup waited {:?}", started.elapsed());
    hung.set_policy(open_policy());
    let mut c = hung.raw();
    let hello = c.ok("sys.hello", json!({"protocol": 1}));
    assert_eq!(hello["login_env"]["ok"], false, "{hello}");
    assert!(hello["login_env"]["error"].as_str().unwrap().contains("did not finish"));
    assert_eq!(c.ok("exec.run", json!({"argv": ["/bin/echo", "fallback"]}))["stdout"], "fallback\n");
    let t = Instant::now();
    assert_eq!(c.ok("sys.env_refresh", json!({}))["ok"], false);
    assert!(t.elapsed() < Duration::from_secs(5), "env_refresh took {:?}", t.elapsed());
}

#[test]
fn ra06_output_over_max_is_truncated_in_reply_and_complete_in_spool() {
    let d = Daemon::start();
    let mut policy = open_policy();
    policy["limits"]["max_output_bytes"] = json!(1000);
    d.set_policy(policy);
    let mut c = d.agent();
    let loop_ = "i=0; while [ $i -lt 500 ]; do printf '0123456789'; i=$((i+1)); done";
    let r = c.ok("exec.run", json!({"argv": ["/bin/sh", "-c", loop_]}));
    assert_eq!(r["truncated"], true);
    assert_eq!(r["stdout"].as_str().unwrap(), "0123456789".repeat(100));
    assert_eq!(r["spool"]["stdout"]["bytes"], 5000);
    assert!(r["spool"]["stderr"].is_null());
    let full = fs::read_to_string(r["spool"]["stdout"]["path"].as_str().unwrap()).unwrap();
    assert_eq!(full, "0123456789".repeat(500));
}

fn gone(pid: i32) -> bool {
    kill(Pid::from_raw(pid), None) == Err(Errno::ESRCH)
}

#[test]
fn ra07_timeout_kills_the_whole_process_group() {
    let d = daemon();
    let mut c = d.agent();
    let (bg, sh) = (d.root.join("bg.pid"), d.root.join("sh.pid"));
    let script = format!("sleep 300 & echo $! > {}; echo $$ > {}; wait", bg.display(), sh.display());
    let started = Instant::now();
    let e = c.err("exec.run", json!({"argv": ["/bin/sh", "-c", script], "timeout_s": 1}));
    assert_eq!(e["code"], "timeout");
    assert_eq!(e["data"]["signal"], "SIGKILL");
    assert!(started.elapsed() < Duration::from_secs(10));
    let pid = |p: &Path| -> i32 { fs::read_to_string(p).unwrap().trim().parse().unwrap() };
    let (bg, sh) = (pid(&bg), pid(&sh));
    let deadline = Instant::now() + Duration::from_secs(10);
    while !(gone(bg) && gone(sh)) {
        assert!(Instant::now() < deadline, "background child {bg} or shell {sh} survived the timeout");
        std::thread::sleep(Duration::from_millis(20));
    }
    let r: Value = c.ok("exec.run", json!({"argv": ["/bin/echo", "still serving"]}));
    assert_eq!(r["stdout"], "still serving\n");
}
