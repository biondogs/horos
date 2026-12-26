mod common;

use common::{open_policy, wait_for, Client, Daemon};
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

const DONE: Duration = Duration::from_secs(30);

/// A command that prints `early`, waits for the test to write to a fifo, prints `late` and exits 5.
fn held(d: &Daemon) -> (std::path::PathBuf, String) {
    let gate = d.root.join("gate");
    nix::unistd::mkfifo(&gate, nix::sys::stat::Mode::S_IRWXU).unwrap();
    let script = format!("echo early; read x < '{}'; echo late $x; exit 5", gate.display());
    (gate, script)
}

fn ended(c: &mut Client, handle: &Value) -> Value {
    let mut last = Value::Null;
    wait_for("the job to end", DONE, || {
        last = c.ok("proc.poll", json!({"handle": handle}));
        last["running"] == false
    });
    last
}

fn output(c: &mut Client, handle: &Value) -> Vec<u8> {
    let r = c.call("proc.read", json!({"handle": handle}));
    r.stream_bytes("data").to_vec()
}

#[test]
fn a_command_that_outlasts_background_after_s_goes_on_as_a_job() {
    let d = daemon();
    let mut c = d.agent();
    assert!(c.ok("sys.hello", json!({"protocol": 1}))["caps"].as_array().unwrap().contains(&json!("exec.background")));
    let (gate, script) = held(&d);
    let r = c.ok("exec.run", json!({"argv": ["/bin/sh", "-c", script], "background_after_s": 0.2}));
    assert_eq!((&r["running"], &r["exit_code"]), (&json!(true), &Value::Null), "{r}");
    assert!("early\n".starts_with(r["stdout"].as_str().unwrap()), "{r}");
    let handle = &r["handle"];
    assert!(handle.as_str().unwrap().starts_with("exec-"), "{r}");

    wait_for("the output so far", DONE, || output(&mut c, handle) == b"early\n");
    let jobs = c.ok("proc.list", json!({}));
    let job = jobs["procs"].as_array().unwrap().iter().find(|j| j["handle"] == *handle).expect("listed");
    assert_eq!((&job["running"], &job["argv"][0], &job["pid"]), (&json!(true), &json!("/bin/sh"), &r["pid"]));

    fs::write(&gate, "go\n").unwrap();
    let end = ended(&mut c, handle);
    assert_eq!((&end["exit_code"], &end["timed_out"]), (&json!(5), &json!(false)));
    assert_eq!(output(&mut c, handle), b"early\nlate go\n");
    let lines = d.log_lines();
    assert!(lines.iter().any(|l| l["method"] == "exec.run" && l["handle"] == *handle), "the request line names the handle");
    assert!(lines.iter().any(|l| l["event"] == "proc_exit" && l["handle"] == *handle && l["exit_code"] == 5));
}

#[test]
fn a_command_that_ends_in_time_is_answered_as_before_and_leaves_no_job() {
    let d = daemon();
    let mut c = d.agent();
    let plain = c.ok("exec.run", json!({"argv": ["/bin/sh", "-c", "echo hi; exit 3"]}));
    let mut timed = c.ok("exec.run", json!({"argv": ["/bin/sh", "-c", "echo hi; exit 3"], "background_after_s": 1e300}));
    timed["duration_ms"] = plain["duration_ms"].clone();
    assert_eq!(timed, plain);
    assert_eq!(c.ok("proc.list", json!({}))["procs"], json!([]));
    assert_eq!(fs::read_dir(d.state_dir().join("spool")).unwrap().count(), 0, "no spool is left");
    for bad in [json!(0), json!(-1), json!("20")] {
        let e = c.err("exec.run", json!({"argv": ["/bin/true"], "background_after_s": bad}));
        assert_eq!(e["code"], "invalid_params");
    }
}

#[test]
fn a_script_that_goes_on_keeps_its_stdin_args_and_file_until_it_ends() {
    let d = daemon();
    let mut c = d.agent();
    let (gate, _) = held(&d);
    let body = format!("cat; echo \"arg $1\"; read x < '{}'; test -e \"$0\" && echo here", gate.display());
    let r = c.ok("exec.script", json!({"body": body, "interpreter": ["/bin/sh"], "args": ["a b"], "stdin": "in\n",
                                       "background_after_s": 0.2}));
    let files = || fs::read_dir(d.state_dir().join("tmp")).unwrap().count();
    assert_eq!((&r["running"], files()), (&json!(true), 1));
    fs::write(&gate, "go\n").unwrap();
    assert_eq!(ended(&mut c, &r["handle"])["exit_code"], 0);
    assert_eq!(output(&mut c, &r["handle"]), b"in\narg a b\nhere\n");
    assert_eq!(files(), 0, "the script file goes with the job");
}

#[test]
fn a_job_from_exec_keeps_its_time_limit_and_can_be_killed() {
    let d = daemon();
    let mut c = d.agent();
    let sleep = json!(["/bin/sh", "-c", "sleep 300 & echo $!; wait"]);
    let r = c.ok("exec.run", json!({"argv": sleep, "background_after_s": 0.2, "timeout_s": 1}));
    let end = ended(&mut c, &r["handle"]);
    assert_eq!((&end["signal"], &end["timed_out"]), (&json!("SIGKILL"), &json!(true)));
    let child: i32 = String::from_utf8(output(&mut c, &r["handle"])).unwrap().trim().parse().unwrap();
    wait_for("the whole group to end", DONE, || gone(child));

    let r = c.ok("exec.run", json!({"argv": sleep, "background_after_s": 0.2}));
    assert_eq!(c.ok("proc.kill", json!({"handle": r["handle"]}))["sent"], true);
    let end = ended(&mut c, &r["handle"]);
    assert_eq!((&end["signal"], &end["timed_out"]), (&json!("SIGTERM"), &json!(false)));
}

#[test]
fn without_the_proc_group_a_command_is_waited_for() {
    let d = daemon();
    let mut policy = open_policy();
    policy["groups"]["proc"] = json!(false);
    d.set_policy(policy);
    let r = d.agent().ok("exec.run", json!({"argv": ["/bin/sh", "-c", "sleep 1; echo done"], "background_after_s": 0.1}));
    assert_eq!((&r["stdout"], &r["running"]), (&json!("done\n"), &Value::Null), "a handle nobody may poll is no use");
}
