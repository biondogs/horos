mod common;

use horos_agentd::digest;
use common::{open_policy, Client, Daemon};
use serde_json::{json, Value};
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

const AK_NAME: &str = "authorized_keys";
const K1: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINfVhdu7th7DmsYSbkfuAuT8eziWCwVh4ZeR5rIQIDCe";
const K1_FP: &str = "SHA256:BS2wzroyF+VdM+yjy6Udw0J2w7PT0WzLypvhjWjUvG0";
const K2: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOurRDHERuOkalNHxep8imFBtVrA9gxbnEYC0/rHOlt0";
const K2_FP: &str = "SHA256:LoA/D7K1INsNbCRhkMv+Mfzqrya5knkurB4POhslBl4";
const K3: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPp78g1F5YqXdWU/msWuppSblHHs0WPM58rn/2xa4aVA";
const K3_FP: &str = "SHA256:qrOoC/5lBIejPlxClLWAC64A5d9iIJ8YTc0E6SPAF8Y";
const RSA: &str = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQCezi/TOl2FgFutIYJ+5ke7De7MJ+JlHNZCjjvFqJeswX0L8WFeOar8D5lVdUaABUxd/Y08Mpx/un/A6f4sipdkILncIbKUvBvkC4nbA84DJXNTqI1ahFbNRw48b2PQu09Y6zKraBNHF4MgJM2PCYAwx3LJI18JXUWdWQy2ZTy9VD4YViNQ6oypivyeGO1rA5R0urpa3lyRWf88EVMUnWtHEa6T+24O05R481MCLqDxzoQ4ex8/ixgKHX6r57vt0b5obZM36a8fUGq4RZK2eZ+2b2AuA7CHWY6WQ9IXCLVFNMu5/5uMGB+hdRXbdieeLtEixXYg3cNbPpgN+jUvxn/B";
const RSA_FP: &str = "SHA256:7zJxoHd9sov3MtknUFg+TX0gYxxLizi2PzjBr3QQVTw";
const M2: &str = "horos:rot-1:new";

fn ak(home: &Path) -> PathBuf {
    home.join(".ssh").join(AK_NAME)
}

fn backup(home: &Path) -> PathBuf {
    home.join(".ssh").join(format!("{AK_NAME}.horos-bak"))
}

fn body(key: &str) -> &str {
    key.split(' ').nth(1).unwrap()
}

/// An operator's own list: a comment, an unmarked K1, and an RSA key with options and a quoted space.
fn seed() -> Vec<u8> {
    format!("# operator keys\n{K1} operator@laptop\ncommand=\"echo a b\",no-pty {RSA} deploy\n").into_bytes()
}

fn start_with(content: Vec<u8>) -> Daemon {
    Daemon::start_with(
        move |home| {
            fs::create_dir_all(home.join(".ssh")).unwrap();
            let path = ak(home);
            fs::write(&path, &content).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        },
        &[],
    )
}

fn gateway(d: &Daemon) -> Client {
    let mut c = Client::connect(&d.socket, "gateway");
    c.ok("sys.hello", json!({"protocol": 1, "client": "horos/test"}));
    c
}

fn sha_of(path: &Path) -> String {
    digest::sha256_hex(&fs::read(path).unwrap())
}

fn add(c: &mut Client, key: &str, marker: &str, if_sha256: &str) -> Value {
    c.ok("cred.ak_add", json!({"pubkey": key, "marker": marker, "if_sha256": if_sha256}))
}

#[test]
fn cr55_ak_list_returns_fingerprints_and_sha_never_key_bodies_for_the_login_users_own_file() {
    let d = start_with(seed());
    let hello = d.operator().ok("sys.hello", json!({"protocol": 1}));
    assert!(hello["caps"].as_array().unwrap().iter().any(|m| m == "cred"), "handshake advertises cred");

    let r = d.operator().ok("cred.ak_list", json!({}));
    assert_eq!(r["path"], json!(ak(&d.home)), "the daemon resolves the path itself");
    assert_eq!(r["sha256"], sha_of(&ak(&d.home)));
    assert_eq!(
        r["lines"],
        json!([
            {"n": 2, "fingerprint": K1_FP, "comment": "operator@laptop"},
            {"n": 3, "fingerprint": RSA_FP, "comment": "deploy"},
        ])
    );
    let text = r.to_string();
    assert!(!text.contains(body(K1)) && !text.contains(body(RSA)), "no key body in the reply");

    let user = hello["user"].as_str().unwrap();
    assert_eq!(gateway(&d).ok("cred.ak_list", json!({"user": user}))["sha256"], r["sha256"], "gateway may list");
    assert_eq!(d.operator().err("cred.ak_list", json!({"user": "someone-else"}))["code"], "invalid_params");
    assert_eq!(d.operator().err("cred.ak_list", json!({"path": "/etc/passwd"}))["code"], "invalid_params", "no caller path");

    fs::remove_file(ak(&d.home)).unwrap();
    let empty = d.operator().ok("cred.ak_list", json!({}));
    assert_eq!((empty["sha256"].as_str(), empty["lines"].clone()), (Some(digest::sha256_hex(b"").as_str()), json!([])));
}

#[test]
fn cr56_ak_add_is_atomic_keeps_the_mode_backs_up_at_0600_and_refuses_a_stale_if_sha256() {
    let d = start_with(seed());
    let (path, old) = (ak(&d.home), seed());
    let inode = fs::metadata(&path).unwrap().ino();
    let mut c = d.operator();

    let r = add(&mut c, &format!("{K2} ignored-comment"), M2, &digest::sha256_hex(&old));
    let now = fs::read(&path).unwrap();
    assert_eq!(now, [old.clone(), format!("{K2} {M2}\n").into_bytes()].concat(), "appended, comment replaced by the marker");
    assert_eq!(r["sha256"], digest::sha256_hex(&now));
    let meta = fs::metadata(&path).unwrap();
    assert_eq!(meta.mode() & 0o777, 0o640, "mode preserved");
    assert_ne!(meta.ino(), inode, "replaced by rename");
    assert_eq!(fs::read(backup(&d.home)).unwrap(), old, "backup holds the previous bytes");
    assert_eq!(fs::metadata(backup(&d.home)).unwrap().mode() & 0o777, 0o600);
    let names: Vec<_> = fs::read_dir(d.home.join(".ssh")).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    assert_eq!(names.len(), 2, "no temp file left: {names:?}");

    let e = c.err("cred.ak_add", json!({"pubkey": K3, "marker": "horos:x", "if_sha256": digest::sha256_hex(&old)}));
    assert_eq!(e["code"], "conflict");
    assert_eq!(e["data"]["sha256"], digest::sha256_hex(&now));
    assert_eq!(fs::read(&path).unwrap(), now, "a conflict changes nothing");

    let sha = digest::sha256_hex(&now);
    let bad = [
        (format!("{K3}\n{K2}"), M2),
        (format!("command=\"x\" {K3}"), M2),
        ("ssh-ed25519 AAAAnotakey".to_string(), M2),
        ("ssh-rsa AAAAC3NzaC1lZDI1NTE5AAAAINfVhdu7th7DmsYSbkfuAuT8eziWCwVh4ZeR5rIQIDCe".to_string(), M2),
        (K3.to_string(), "operator"),
        (K3.to_string(), "horos:a b"),
        (K3.to_string(), "horos:a\nssh-rsa x"),
    ];
    for (key, marker) in &bad {
        let e = c.err("cred.ak_add", json!({"pubkey": key, "marker": marker, "if_sha256": sha}));
        assert_eq!(e["code"], "invalid_params", "{key:?} / {marker:?}: {e}");
    }
    assert_eq!(fs::read(&path).unwrap(), now);

    fs::write(&path, b"no-trailing-newline").unwrap();
    add(&mut c, K3, M2, &digest::sha256_hex(b"no-trailing-newline"));
    assert_eq!(fs::read(&path).unwrap(), format!("no-trailing-newline\n{K3} {M2}\n").into_bytes());

    fs::remove_file(&path).unwrap();
    fs::remove_dir_all(d.home.join(".ssh")).unwrap();
    add(&mut c, K3, M2, &digest::sha256_hex(b""));
    assert_eq!(fs::read(&path).unwrap(), format!("{K3} {M2}\n").into_bytes(), "created from nothing");
    assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
    assert_eq!(fs::metadata(d.home.join(".ssh")).unwrap().mode() & 0o777, 0o700);
}

#[test]
fn cr57_ak_remove_takes_only_marked_matches_and_refuses_an_unmarked_one() {
    let d = start_with(seed());
    let (path, old) = (ak(&d.home), seed());
    let mut c = d.operator();
    let added = add(&mut c, K2, M2, &digest::sha256_hex(&old))["sha256"].as_str().unwrap().to_string();

    let r = c.ok("cred.ak_remove", json!({"fingerprint": K2_FP, "marker_prefix": "horos:rot-1", "if_sha256": added}));
    assert_eq!((r["removed"].as_u64(), r["sha256"].as_str()), (Some(1), Some(digest::sha256_hex(&old).as_str())));
    assert_eq!(fs::read(&path).unwrap(), old, "everything else byte for byte");

    let e = c.err("cred.ak_remove", json!({"fingerprint": K1_FP, "marker_prefix": "horos:", "if_sha256": digest::sha256_hex(&old)}));
    assert_eq!((e["code"].as_str(), e["data"]["lines"].clone()), (Some("unmarked_line"), json!([2])));
    assert_eq!(fs::read(&path).unwrap(), old, "an unmarked match is never removed");

    let added = add(&mut c, K2, M2, &digest::sha256_hex(&old))["sha256"].as_str().unwrap().to_string();
    let e = c.err("cred.ak_remove", json!({"fingerprint": K2_FP, "marker_prefix": "horos:other", "if_sha256": added}));
    assert_eq!(e["code"], "unmarked_line", "a different marker is not ours");

    let miss = c.ok("cred.ak_remove", json!({"fingerprint": K3_FP, "marker_prefix": "horos:", "if_sha256": added}));
    assert_eq!((miss["removed"].as_u64(), miss["sha256"].as_str()), (Some(0), Some(added.as_str())));

    let e = c.err("cred.ak_remove", json!({"fingerprint": K2_FP, "marker_prefix": "horos:", "if_sha256": digest::sha256_hex(&old)}));
    assert_eq!(e["code"], "conflict");
    for (fp, prefix) in [("nope", "horos:"), (K2_FP, "ops:"), (K2_FP, "")] {
        let e = c.err("cred.ak_remove", json!({"fingerprint": fp, "marker_prefix": prefix, "if_sha256": added}));
        assert_eq!(e["code"], "invalid_params", "{fp} / {prefix}");
    }
}

#[test]
fn cr58_ak_restore_returns_the_exact_snapshot_bytes() {
    let mut odd = seed();
    odd.extend_from_slice(b"\xff\xfe binary \x00 junk\r\nlast-line-without-newline");
    let d = start_with(odd.clone());
    let (path, mut c) = (ak(&d.home), d.operator());
    let before = digest::sha256_hex(&odd);
    let after = add(&mut c, K2, M2, &before)["sha256"].as_str().unwrap().to_string();
    assert_ne!(sha_of(&path), before);

    let e = c.err("cred.ak_restore", json!({"expect_sha256_after": before, "backup": before}));
    assert_eq!(e["code"], "conflict", "the file is not at the expected post-change hash");
    let e = c.err("cred.ak_restore", json!({"expect_sha256_after": after, "backup": after}));
    assert_eq!((e["code"].as_str(), e["data"]["backup_sha256"].as_str()), (Some("conflict"), Some(before.as_str())));
    assert_eq!(sha_of(&path), after, "refusals change nothing");

    let r = c.ok("cred.ak_restore", json!({"expect_sha256_after": after, "backup": before}));
    assert_eq!(r["sha256"], before);
    assert_eq!(fs::read(&path).unwrap(), odd, "exact snapshot bytes");
    assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o640);

    fs::remove_file(backup(&d.home)).unwrap();
    assert_eq!(c.err("cred.ak_restore", json!({"expect_sha256_after": before, "backup": before}))["code"], "not_found");
}

#[test]
fn cr59_an_agent_caller_gets_policy_denied_for_every_cred_method_and_it_is_logged_without_key_bodies() {
    let d = start_with(seed());
    d.set_policy(open_policy());
    let sha = sha_of(&ak(&d.home));
    let calls = [
        ("cred.ak_list", json!({})),
        ("cred.ak_add", json!({"pubkey": K2, "marker": M2, "if_sha256": sha})),
        ("cred.ak_remove", json!({"fingerprint": K1_FP, "marker_prefix": "horos:", "if_sha256": sha})),
        ("cred.ak_restore", json!({"expect_sha256_after": sha, "backup": sha})),
    ];
    for (method, params) in &calls {
        let e = d.agent().err(method, params.clone());
        assert_eq!(e["code"], "policy_denied", "{method}");
        assert_eq!(e["data"]["rule"], format!("caller:{method}"));
    }
    assert_eq!(sha_of(&ak(&d.home)), sha, "nothing changed");
    let lines = d.log_lines();
    for (method, _) in &calls {
        let decision = format!("deny:caller:{method}");
        assert!(lines.iter().any(|l| l["method"] == *method && l["decision"] == decision.as_str()), "no deny line for {method}");
    }
    assert!(!d.log_text().contains(body(K2)), "the denied key body is not logged");
}

#[test]
fn cr60_agent_policy_still_denies_the_ssh_dir_for_fs_read_and_write() {
    let d = start_with(seed());
    d.set_policy(open_policy());
    let path = ak(&d.home);
    let mut c = d.agent();
    let e = c.err("fs.read", json!({"path": path}));
    assert_eq!((e["code"].as_str(), e["data"]["rule"].as_str()), (Some("policy_denied"), Some("paths.deny:~/.ssh")));
    let w = c.send_stream(b"evil");
    let e = c.err("fs.write", json!({"path": path, "stream": w}));
    assert_eq!(e["data"]["rule"], "paths.deny:~/.ssh");
    assert_eq!(fs::read(&path).unwrap(), seed(), "the deny held; cred.* did not open a side door");
}

#[test]
fn cr62_cred_log_lines_carry_ctx_and_never_key_bodies() {
    let d = start_with(seed());
    let mut c = d.operator();
    let sha = sha_of(&ak(&d.home));
    let id = c.send("cred.ak_add", json!({"pubkey": K2, "marker": M2, "if_sha256": sha}));
    let after = c.read_reply(id).result.unwrap()["sha256"].as_str().unwrap().to_string();
    c.ok("cred.ak_list", json!({}));
    c.ok("cred.ak_remove", json!({"fingerprint": K2_FP, "marker_prefix": "horos:", "if_sha256": after}));
    c.err("cred.ak_add", json!({"pubkey": K3, "marker": M2, "if_sha256": "stale"}));

    let text = d.log_text();
    for key in [K1, K2, K3, RSA] {
        assert!(!text.contains(body(key)), "log leaked a key body");
    }
    let lines = d.log_lines();
    let line = lines.iter().find(|l| l["request_id"] == c.request_id(id).as_str()).expect("cred.ak_add logged");
    assert_eq!(line["method"], "cred.ak_add");
    assert_eq!(line["caller"], json!({"kind": "operator", "profile": "", "session": "s1", "tool": "test"}));
    assert_eq!(line["path"], json!(ak(&d.home)));
    assert_eq!(line["decision"], "allow");
    let methods: Vec<_> = lines.iter().filter_map(|l| l["method"].as_str()).filter(|m| m.starts_with("cred.")).collect();
    assert_eq!(methods, ["cred.ak_add", "cred.ak_list", "cred.ak_remove", "cred.ak_add"]);
    assert!(lines.iter().any(|l| l["method"] == "cred.ak_add" && l["error"] == "conflict"));
}
