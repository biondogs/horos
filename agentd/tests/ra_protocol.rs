mod common;

use horos_agentd::digest;
use horos_agentd::proto::{self, Frame, Kind, MAX_PAYLOAD};
use common::{open_policy, write_file, Daemon, BIN};
use serde_json::json;
use std::io::Write;
use std::process::{Command, Stdio};

#[test]
fn ra01_frames_round_trip_at_0_1_and_1mib_and_oversize_closes() {
    for size in [0usize, 1, MAX_PAYLOAD] {
        let payload: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
        let mut wire = Vec::new();
        proto::write_frame(&mut wire, Kind::Data, 7, &payload).unwrap();
        let back = proto::read_frame(&mut &wire[..]).unwrap().unwrap();
        assert_eq!(back, Frame { kind: Kind::Data, stream: 7, payload });
    }
    assert!(proto::write_frame(&mut Vec::new(), Kind::Data, 1, &vec![0; MAX_PAYLOAD + 1]).is_err());

    let d = Daemon::start();
    d.set_policy(open_policy());
    let mut c = d.agent();
    for size in [0usize, 1, MAX_PAYLOAD] {
        let bytes: Vec<u8> = (0..size).map(|i| (i * 7 % 256) as u8).collect();
        let path = d.root.join(format!("frame-{size}.bin"));
        let w = write_file(&mut c, &path, &bytes, json!({}));
        assert_eq!(w.result.unwrap()["size"], size, "write {size}: {:?}", w.error);
        let r = c.call("fs.read", json!({"path": path}));
        assert_eq!(r.stream_bytes("stream"), &bytes[..], "read back {size}");
        let stream = r.result.as_ref().unwrap()["stream"].as_u64().unwrap() as u32;
        assert_eq!(r.frames.get(&stream).copied().unwrap_or(0), usize::from(size > 0), "one data frame for {size} B");
    }

    let mut raw = d.agent();
    let oversize = (MAX_PAYLOAD + 5 + 1) as u32;
    raw.stream.write_all(&oversize.to_be_bytes()).unwrap();
    raw.stream.write_all(&[1, 0, 0, 0, 1]).unwrap();
    assert!(raw.closed(), "an oversize frame must close the connection");
    d.agent().ok("sys.ping", json!({}));
}

#[test]
fn ra02_handshake_protocol_mismatch_closes_and_reports_sha_and_policy_hash() {
    let d = Daemon::start();
    let mut early = d.raw();
    let e = early.err("sys.ping", json!({}));
    assert_eq!(e["code"], "invalid_params");

    let mut wrong = d.raw();
    let e = wrong.err("sys.hello", json!({"protocol": 2, "client": "horos/test"}));
    assert_eq!(e["code"], "unsupported");
    assert_eq!(e["data"]["protocol"], 1);
    assert!(wrong.closed(), "protocol mismatch must close the connection");

    let before = d.raw().ok("sys.hello", json!({"protocol": 1}));
    assert!(before["policy_sha256"].is_null(), "no policy.json yet: {before}");

    let sha = d.set_policy(open_policy());
    let file = std::fs::read(d.state_dir().join("policy.json")).unwrap();
    assert_eq!(digest::sha256_hex(&file), sha);
    let hello = d.raw().ok("sys.hello", json!({"protocol": 1, "want_sha256": "x", "policy_sha256": "y"}));
    assert_eq!(hello["protocol"], 1);
    assert_eq!(hello["sha256"], digest::sha256_file(std::path::Path::new(BIN)).unwrap());
    assert_eq!(hello["policy_sha256"], sha);
    assert!(hello["caps"].as_array().unwrap().iter().any(|m| m == "exec.script"));

    let mut bridge = Command::new(BIN)
        .args(["bridge", "--socket"])
        .arg(&d.socket)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = bridge.stdin.take().unwrap();
    proto::write_json(&mut stdin, &json!({"id": 1, "method": "sys.hello", "params": {"protocol": 1}})).unwrap();
    let mut stdout = bridge.stdout.take().unwrap();
    let frame = proto::read_frame(&mut stdout).unwrap().unwrap();
    let reply: serde_json::Value = serde_json::from_slice(&frame.payload).unwrap();
    assert_eq!(reply["result"]["policy_sha256"], sha);
    drop(stdin);
    assert!(bridge.wait().unwrap().success(), "bridge exits 0 when stdin closes");
}
