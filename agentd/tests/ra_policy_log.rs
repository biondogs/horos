mod common;

use horos_agentd::digest;
use common::{open_policy, write_file, Daemon};
use serde_json::{json, Value};
use std::os::unix::fs::PermissionsExt;

#[test]
fn ra11_each_policy_group_off_is_policy_denied_with_its_rule_and_logged() {
    let d = Daemon::start();
    let probe = d.root.join("probe");
    let cases: [(&str, &str, Value); 8] = [
        ("stats", "stats.current", json!({})),
        ("fs_read", "fs.stat", json!({"path": "/tmp"})),
        ("fs_write", "fs.mkdir", json!({"path": probe})),
        ("exec", "exec.run", json!({"argv": ["/bin/echo", "x"]})),
        ("script", "exec.script", json!({"body": "echo x"})),
        ("proc", "proc.spawn", json!({"argv": ["/bin/echo", "x"]})),
        ("pty", "pty.open", json!({})),
        ("sudo", "exec.run", json!({"argv": ["sudo", "-n", "true"]})),
    ];
    for (group, method, params) in &cases {
        let mut policy = open_policy();
        policy["groups"][group] = json!(false);
        d.set_policy(policy);
        let e = d.agent().err(method, params.clone());
        assert_eq!(e["code"], "policy_denied", "{group}: {e}");
        assert_eq!(e["data"]["rule"], format!("groups.{group}"));
    }
    assert!(!probe.exists(), "a denied fs.mkdir did nothing");

    let e = d.agent().err("sys.set_policy", json!({"policy": open_policy()}));
    assert_eq!(e["data"]["rule"], "caller:sys.set_policy", "agents cannot push policy");
    d.set_policy(open_policy());
    assert_eq!(d.agent().err("proc.spawn", json!({}))["code"], "invalid_params", "allowed: past the group check");

    let lines = d.log_lines();
    for (group, method, _) in &cases {
        let decision = format!("deny:groups.{group}");
        assert!(
            lines.iter().any(|l| l["method"] == *method && l["decision"] == decision.as_str()),
            "no log line for {method} with {decision}"
        );
    }
}

#[test]
fn ra12_log_lines_carry_ctx_and_never_script_bodies_file_contents_output_or_env_values() {
    let d = Daemon::start();
    d.set_policy(open_policy());
    let mut c = d.agent();
    let body = "# BODY_SECRET_7f3a\nprintf '%s%s\\n' OUT_SECRET_ 5d1e\nprintf '%s' \"$RA12_ENV\"\n";
    let id = c.send("exec.script", json!({"body": body, "interpreter": ["/bin/sh"], "env": {"RA12_ENV": "ENV_SECRET_91c2"}}));
    let r = c.read_reply(id).result.unwrap();
    assert_eq!(r["stdout"], "OUT_SECRET_5d1e\nENV_SECRET_91c2");
    let f = d.root.join("secret.txt");
    write_file(&mut c, &f, b"FILE_SECRET_aa01", json!({})).result.unwrap();
    assert_eq!(c.call("fs.read", json!({"path": f})).stream_bytes("stream"), b"FILE_SECRET_aa01");
    c.ok("exec.run", json!({"argv": ["/bin/cat", f]}));

    let text = d.log_text();
    for secret in ["BODY_SECRET_7f3a", "OUT_SECRET_5d1e", "ENV_SECRET_91c2", "FILE_SECRET_aa01"] {
        assert!(!text.contains(secret), "log leaked {secret}");
    }
    let lines = d.log_lines();
    let line = lines.iter().find(|l| l["request_id"] == c.request_id(id).as_str()).expect("exec.script logged");
    assert_eq!(line["method"], "exec.script");
    assert_eq!(line["caller"], json!({"kind": "agent", "profile": "", "session": "s1", "tool": "test"}));
    assert_eq!(line["script_sha256"], digest::sha256_hex(body.as_bytes()));
    assert_eq!(line["script_len"], body.len());
    assert_eq!(line["env_keys"], json!(["RA12_ENV"]));
    assert_eq!(line["argv"], json!(["/bin/sh", "<script>"]));
    assert_eq!((line["exit_code"].as_i64(), line["decision"].as_str()), (Some(0), Some("allow")));
    assert!(line["duration_ms"].is_u64() && line["bytes_out"].as_u64().unwrap() > 0);
    assert!(lines.iter().all(|l| l["ts"].is_string() && l["event"].is_string()));
    assert!(lines.iter().filter(|l| l["event"] == "request").all(|l| l["request_id"].is_string() && l["caller"].is_object()));
    let mode = std::fs::metadata(d.state_dir().join("log/agentd.jsonl")).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}
