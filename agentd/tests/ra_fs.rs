mod common;

use horos_agentd::digest;
use common::{open_policy, write_file, Daemon};
use serde_json::json;
use std::fs;
use std::io::Read;
use std::os::unix::fs::{symlink, MetadataExt};

#[test]
fn ra08_fs_write_is_atomic_honours_if_sha256_and_mode() {
    let d = Daemon::start();
    d.set_policy(open_policy());
    let mut c = d.agent();
    let dir = d.root.join("w");
    let f = dir.join("file.txt");
    assert!(write_file(&mut c, &f, b"one", json!({})).error.is_some(), "missing parent without create_dirs");
    write_file(&mut c, &f, b"one", json!({"create_dirs": true})).result.unwrap();

    let mut old_handle = fs::File::open(&f).unwrap();
    let old_inode = fs::metadata(&f).unwrap().ino();
    let r = write_file(&mut c, &f, b"two", json!({"mode": 0o640})).result.unwrap();
    assert_eq!(r["sha256"], digest::sha256_hex(b"two"));
    let meta = fs::metadata(&f).unwrap();
    assert_ne!(meta.ino(), old_inode, "atomic write replaces the file by rename");
    assert_eq!(meta.mode() & 0o777, 0o640);
    let mut seen = String::new();
    old_handle.read_to_string(&mut seen).unwrap();
    assert_eq!(seen, "one", "an open reader keeps the complete old file");
    assert_eq!(fs::read(&f).unwrap(), b"two");
    let names: Vec<_> = fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name()).collect();
    assert_eq!(names, vec![std::ffi::OsString::from("file.txt")], "no temp file left behind");

    let e = write_file(&mut c, &f, b"three", json!({"if_sha256": digest::sha256_hex(b"one")})).error.unwrap();
    assert_eq!(e["code"], "conflict");
    assert_eq!(e["data"]["sha256"], digest::sha256_hex(b"two"));
    assert_eq!(fs::read(&f).unwrap(), b"two");
    write_file(&mut c, &f, b"three", json!({"if_sha256": digest::sha256_hex(b"two")})).result.unwrap();
    assert_eq!(fs::read(&f).unwrap(), b"three");
    assert_eq!(fs::metadata(&f).unwrap().mode() & 0o777, 0o640, "mode kept across rewrites");

    let inode = fs::metadata(&f).unwrap().ino();
    write_file(&mut c, &f, b"four", json!({"atomic": false})).result.unwrap();
    assert_eq!(fs::metadata(&f).unwrap().ino(), inode, "atomic: false writes in place");
}

#[test]
fn ra09_fs_patch_refuses_zero_or_ambiguous_matches_and_applies_in_order() {
    let d = Daemon::start();
    d.set_policy(open_policy());
    let mut c = d.agent();
    let f = d.root.join("p.txt");
    fs::write(&f, "a b a c\n").unwrap();

    let e = c.err("fs.patch", json!({"path": f, "edits": [{"old": "zzz", "new": "y"}]}));
    assert_eq!((e["code"].as_str(), e["data"]["found"].as_u64()), (Some("conflict"), Some(0)));
    let e = c.err("fs.patch", json!({"path": f, "edits": [{"old": "a", "new": "y"}]}));
    assert_eq!((e["code"].as_str(), e["data"]["found"].as_u64()), (Some("conflict"), Some(2)));
    let e = c.err("fs.patch", json!({"path": f, "edits": [{"old": "b", "new": "B"}, {"old": "q", "new": "Q"}]}));
    assert_eq!(e["data"]["edit"], 1);
    assert_eq!(fs::read_to_string(&f).unwrap(), "a b a c\n", "a refused patch changes nothing");

    let edits = json!([{"old": "a", "new": "A", "count": 2}, {"old": "A b", "new": "X"}]);
    let r = c.ok("fs.patch", json!({"path": f, "edits": edits}));
    assert_eq!(r["applied"], 2);
    assert_eq!(fs::read_to_string(&f).unwrap(), "X A c\n", "second edit sees the first one's result");
    assert_eq!(r["sha256"], digest::sha256_hex(b"X A c\n"));
}

#[test]
fn ra10_path_rules_deny_wins_and_symlink_and_dotdot_escapes_are_resolved() {
    let d = Daemon::start();
    let (allowed, outside) = (d.root.join("allowed"), d.root.join("outside"));
    let secret = allowed.join("secret");
    fs::create_dir_all(&secret).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::create_dir_all(d.home.join(".ssh")).unwrap();
    fs::write(allowed.join("ok.txt"), "ok").unwrap();
    fs::write(secret.join("s.txt"), "s").unwrap();
    fs::write(outside.join("o.txt"), "o").unwrap();
    fs::write(d.home.join(".ssh/id"), "key").unwrap();
    symlink(secret.join("s.txt"), allowed.join("to_secret")).unwrap();
    symlink(outside.join("o.txt"), allowed.join("to_outside")).unwrap();
    symlink(secret.join("new.txt"), allowed.join("dangling")).unwrap();
    symlink(d.home.join(".ssh"), d.home.join("sshlink")).unwrap();
    let secret_rule = secret.to_str().unwrap().to_string();
    d.set_policy(json!({
        "groups": {"fs_read": true, "fs_write": true},
        "paths": {"read": [allowed, "~"], "write": [allowed], "deny": [secret_rule, "~/.ssh"]},
    }));
    let mut c = d.agent();
    let rule = |e: serde_json::Value| e["data"]["rule"].as_str().unwrap().to_string();

    assert_eq!(c.call("fs.read", json!({"path": allowed.join("ok.txt")})).stream_bytes("stream"), b"ok");
    let deny_secret = format!("paths.deny:{secret_rule}");
    assert_eq!(rule(c.err("fs.read", json!({"path": secret.join("s.txt")}))), deny_secret);
    assert_eq!(rule(c.err("fs.read", json!({"path": allowed.join("to_secret")}))), deny_secret);
    assert_eq!(rule(c.err("fs.read", json!({"path": format!("{}/../outside/o.txt", allowed.display())}))), "paths.read");
    assert_eq!(rule(c.err("fs.read", json!({"path": allowed.join("to_outside")}))), "paths.read");
    assert_eq!(rule(c.err("fs.read", json!({"path": "~/.ssh/id"}))), "paths.deny:~/.ssh");
    assert_eq!(rule(c.err("fs.read", json!({"path": "~/sshlink/id"}))), "paths.deny:~/.ssh");
    assert_eq!(rule(c.err("fs.read", json!({"path": "~/.horos/agentd"}))), "paths.deny:~/.horos");

    let e = write_file(&mut c, &allowed.join("dangling"), b"x", json!({})).error.unwrap();
    assert_eq!(rule(e), deny_secret);
    assert!(!secret.join("new.txt").exists(), "a dangling link is resolved before the check");
    let e = write_file(&mut c, &allowed.join("sub/../../outside/new.txt"), b"x", json!({})).error.unwrap();
    assert_eq!(rule(e), "paths.write");
    write_file(&mut c, &allowed.join("fresh/dir/new.txt"), b"x", json!({"create_dirs": true})).result.unwrap();

    let listed = c.ok("fs.list", json!({"path": allowed, "depth": 3}));
    let names: Vec<&str> = listed["entries"].as_array().unwrap().iter().map(|e| e["path"].as_str().unwrap()).collect();
    assert!(names.contains(&"ok.txt") && !names.iter().any(|n| n.starts_with("secret")), "{names:?}");
    assert_eq!(rule(c.err("fs.remove", json!({"path": allowed, "recursive": true}))), deny_secret);
    assert!(secret.join("s.txt").exists());
    c.ok("fs.remove", json!({"path": allowed.join("to_secret")}));
    assert!(secret.join("s.txt").exists(), "removing a link removes the link, not its target");
}
