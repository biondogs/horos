mod common;

use common::bridge::Bridge;
use common::{policy_with, wait_for, Client, Daemon};
use nix::errno::Errno;
use nix::sys::signal::kill;
use nix::unistd::Pid;
use serde_json::{json, Value};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::time::Duration;

const DONE: Duration = Duration::from_secs(30);
const COUNT_300: &str = "i=0; while [ $i -lt 300 ]; do printf '%09d\\n' $i; i=$((i+1)); done";

fn daemon(limits: Value) -> Daemon {
    let d = Daemon::start();
    d.set_policy(policy_with(limits));
    d
}

fn spawn(c: &mut Client, params: Value) -> String {
    c.ok("proc.spawn", params)["handle"].as_str().unwrap().to_string()
}

fn finished(c: &mut Client, handle: &str) -> Value {
    let mut last = Value::Null;
    wait_for("the proc to end", DONE, || {
        last = c.ok("proc.poll", json!({"handle": handle}));
        last["running"] == false
    });
    last
}

fn read(c: &mut Client, params: Value) -> (Value, Vec<u8>) {
    let r = c.call("proc.read", params);
    let bytes = r.stream_bytes("data").to_vec();
    (r.result.unwrap(), bytes)
}

fn alive(pid: i32) -> bool {
    kill(Pid::from_raw(pid), None) != Err(Errno::ESRCH)
}

fn counted() -> Vec<u8> {
    (0..300).flat_map(|i| format!("{i:09}\n").into_bytes()).collect()
}

#[test]
fn ra43_proc_spawn_and_poll_for_argv_and_script_jobs() {
    let d = daemon(json!({}));
    let mut c = d.agent();
    let h = spawn(&mut c, json!({"argv": ["/bin/sh", "-c", "printf 'out-%s' 43; printf 'err-%s' 43 >&2; exit 3"], "name": "job43"}));
    assert!(h.starts_with("proc-"), "{h}");
    let p = finished(&mut c, &h);
    assert_eq!(p["exit_code"], 3);
    assert_eq!((p["stdout_bytes"].as_u64(), p["stderr_bytes"].as_u64()), (Some(6), Some(6)));
    assert_eq!(p["name"], "job43");
    assert!(p["signal"].is_null() && p["ended_at"].is_string() && p["duration_ms"].is_u64());
    let list = c.ok("proc.list", json!({}));
    assert!(list["procs"].as_array().unwrap().iter().any(|j| j["handle"] == h.as_str()));

    let body = "printf '%s|%s' \"it's\" \"$P43\"\n";
    let hs = spawn(&mut c, json!({"script": {"body": body, "interpreter": ["/bin/sh"]}, "env": {"P43": "env-ok"}}));
    assert_eq!(finished(&mut c, &hs)["exit_code"], 0);
    assert_eq!(read(&mut c, json!({"handle": hs})).1, b"it's|env-ok");
    let dir = d.state_dir().join("spool").join(&hs);
    assert!(!dir.join("script").exists(), "script file removed when the job ended");
    assert_eq!(fs::metadata(dir.join("stdout")).unwrap().permissions().mode() & 0o777, 0o600);

    let text = d.log_text();
    for secret in ["out-43", "err-43", "env-ok", "it's"] {
        assert!(!text.contains(secret), "log leaked {secret}");
    }
    let lines = d.log_lines();
    let spawned = lines.iter().find(|l| l["method"] == "proc.spawn" && l["handle"] == hs.as_str()).unwrap();
    assert_eq!(spawned["argv"], json!(["/bin/sh", "<script>"]));
    assert_eq!(spawned["script_len"], body.len());
    assert_eq!(spawned["env_keys"], json!(["P43"]));
    let exit = lines.iter().find(|l| l["event"] == "proc_exit" && l["handle"] == h.as_str()).expect("proc_exit line");
    assert_eq!(exit["exit_code"], 3);
}

#[test]
fn ra44_proc_read_pages_by_offset_and_reads_exec_spools() {
    let d = daemon(json!({"max_output_bytes": 1000}));
    let mut c = d.agent();
    let expected = counted();
    let h = spawn(&mut c, json!({"argv": ["/bin/sh", "-c", COUNT_300]}));
    finished(&mut c, &h);

    let (r, b) = read(&mut c, json!({"handle": h, "offset": 0, "length": 400}));
    assert_eq!(b, &expected[..400]);
    assert_eq!((r["next_offset"].as_u64(), r["size"].as_u64(), r["eof"].as_bool()), (Some(400), Some(3000), Some(false)));
    let (r, b) = read(&mut c, json!({"handle": h, "offset": 400}));
    assert_eq!(b, &expected[400..1400], "one read is capped at max_output_bytes");
    assert_eq!(r["next_offset"], 1400);

    let (mut all, mut offset) = (Vec::new(), 0);
    loop {
        let (r, b) = read(&mut c, json!({"handle": h, "offset": offset}));
        all.extend(b);
        offset = r["next_offset"].as_u64().unwrap();
        if r["eof"] == true {
            break;
        }
    }
    assert_eq!(all, expected, "paged reads reassemble the whole stream");
    let (r, b) = read(&mut c, json!({"handle": h, "offset": 5000}));
    assert!(b.is_empty() && r["offset"] == 3000 && r["eof"] == true);
    let (r, b) = read(&mut c, json!({"handle": h, "stream": "stderr"}));
    assert!(b.is_empty() && r["eof"] == true);

    assert_eq!(c.err("proc.read", json!({"handle": h, "stream": "both"}))["code"], "invalid_params");
    assert_eq!(c.err("proc.read", json!({"handle": "proc-../../x"}))["code"], "invalid_params");
    assert_eq!(c.err("proc.read", json!({"handle": "proc-abcd"}))["code"], "not_found");

    let r = c.ok("exec.run", json!({"argv": ["/bin/sh", "-c", COUNT_300]}));
    assert_eq!(r["truncated"], true);
    let spool = r["spool"]["handle"].as_str().unwrap();
    assert!(spool.starts_with("exec-"), "{spool}");
    let (r, b) = read(&mut c, json!({"handle": spool, "offset": 1000}));
    assert_eq!(b, &expected[1000..2000], "an exec spool is readable through proc.read");
    assert_eq!((r["running"].as_bool(), r["size"].as_u64()), (Some(false), Some(3000)));
}

#[test]
fn ra45_proc_kill_signals_the_whole_process_group() {
    let d = daemon(json!({}));
    let mut c = d.agent();
    let h = spawn(&mut c, json!({"argv": ["/bin/sh", "-c", "sleep 300 & echo $!; wait"]}));
    let mut grandchild = 0;
    wait_for("the background pid", DONE, || {
        let (_, b) = read(&mut c, json!({"handle": h}));
        grandchild = String::from_utf8_lossy(&b).trim().parse().unwrap_or(0);
        b.ends_with(b"\n")
    });
    assert!(alive(grandchild));

    let r = c.ok("proc.kill", json!({"handle": h}));
    assert_eq!((r["sent"].as_bool(), r["signal"].as_str()), (Some(true), Some("SIGTERM")));
    let p = finished(&mut c, &h);
    assert_eq!((p["signal"].as_str(), p["exit_code"].as_i64()), (Some("SIGTERM"), None));
    wait_for("the grandchild in the same group to die", DONE, || !alive(grandchild));

    let r = c.ok("proc.kill", json!({"handle": h, "signal": "KILL"}));
    assert_eq!((r["sent"].as_bool(), r["running"].as_bool()), (Some(false), Some(false)), "an ended job is not signalled");
    assert_eq!(c.err("proc.kill", json!({"handle": h, "signal": "NOPE"}))["code"], "invalid_params");
    assert_eq!(c.err("proc.kill", json!({"handle": "proc-00"}))["code"], "not_found");

    let r = c.ok("exec.run", json!({"argv": ["/bin/sh", "-c", "kill -TERM $$; echo survived"]}));
    assert_eq!(r["signal"], "SIGTERM", "children do not inherit the daemon's blocked SIGTERM: {r}");
}

#[test]
fn ra46_proc_survives_a_killed_bridge_same_handle_output_continues() {
    let d = daemon(json!({}));
    let stop = d.root.join("stop46");
    let mut b = Bridge::open(&d);
    let ticker = "i=0; while [ ! -e \"$1\" ]; do echo tick$i; i=$((i+1)); sleep 0.05; done; echo done";
    let r = b.ok("proc.spawn", json!({"argv": ["/bin/sh", "-c", ticker, "sh", stop]}));
    let (h, pid) = (r["handle"].as_str().unwrap().to_string(), r["pid"].as_i64().unwrap() as i32);
    b.kill();

    let mut c = d.agent();
    let at_drop = c.ok("proc.poll", json!({"handle": h}));
    assert_eq!(at_drop["running"], true, "the job outlived its connection");
    assert!(alive(pid));
    let seen = at_drop["stdout_bytes"].as_u64().unwrap();
    wait_for("output to keep growing after the bridge died", DONE, || {
        c.ok("proc.poll", json!({"handle": h}))["stdout_bytes"].as_u64().unwrap() > seen + 20
    });
    fs::write(&stop, "").unwrap();
    assert_eq!(finished(&mut c, &h)["exit_code"], 0);
    let out = String::from_utf8(read(&mut c, json!({"handle": h})).1).unwrap();
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.last(), Some(&"done"));
    for (i, line) in lines[..lines.len() - 1].iter().enumerate() {
        assert_eq!(*line, format!("tick{i}"), "no output lost across the drop");
    }
}

#[test]
fn ra47_proc_limits_busy_at_max_procs_and_sudo_needs_its_group() {
    let d = daemon(json!({"max_procs": 2}));
    let mut c = d.agent();
    let sleeper = json!({"argv": ["/bin/sleep", "300"]});
    let a = spawn(&mut c, sleeper.clone());
    let b = spawn(&mut c, sleeper.clone());
    let e = c.err("proc.spawn", sleeper.clone());
    assert_eq!(e["code"], "busy", "{e}");
    assert!(e["message"].as_str().unwrap().contains("max_procs"));
    assert!(d.log_lines().iter().any(|l| l["method"] == "proc.spawn" && l["error"] == "busy"));

    c.ok("proc.kill", json!({"handle": a, "signal": "KILL"}));
    finished(&mut c, &a);
    let third = spawn(&mut c, sleeper);
    for h in [&b, &third] {
        c.ok("proc.kill", json!({"handle": h, "signal": "KILL"}));
    }

    let e = c.err("proc.spawn", json!({"argv": ["sudo", "-n", "true"]}));
    assert_eq!((e["code"].as_str(), e["data"]["rule"].as_str()), (Some("policy_denied"), Some("groups.sudo")));
    let e = c.err("proc.spawn", json!({"script": {"body": "true", "interpreter": ["/usr/bin/sudo", "sh"]}}));
    assert_eq!(e["data"]["rule"], "groups.sudo");
    assert_eq!(c.err("proc.spawn", json!({"argv": ["/bin/true"], "script": {"body": "x"}}))["code"], "invalid_params");
}
