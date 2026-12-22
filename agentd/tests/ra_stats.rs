//! M7 fixture coverage for the stats sampler: the GPU path (RA55) and a hung mount (RA54).

mod common;

use common::Daemon;
use serde_json::json;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::{Duration, Instant};

/// Real `nvidia-smi --format=csv,noheader,nounits` output: two GPUs, the second with `[N/A]` fields.
const NVIDIA_CSV: &str =
    "0, NVIDIA A100-SXM4-80GB, 37, 1024, 81920, 41, 88.50\n1, Tesla T4, [N/A], 0, 15360, 30, [N/A]\n";

fn temp_bin_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("agentd-m7-{tag}-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn fake_nvidia_smi(dir: &std::path::Path) {
    let bin = dir.join("nvidia-smi");
    fs::write(&bin, format!("#!/bin/sh\ncat <<'EOF'\n{NVIDIA_CSV}EOF\n")).unwrap();
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn ra55_gpu_fixture_flows_through_sampler() {
    let dir = temp_bin_dir("gpu");
    fake_nvidia_smi(&dir);
    let path = format!("{}:/usr/bin:/bin", dir.display());
    let d = Daemon::start_env(|_: &std::path::Path| {}, &[], &[("PATH", &path)]);
    let cur = d.agent().ok("stats.current", json!({}));
    let gpus = cur["gpus"].as_array().unwrap();
    assert_eq!(gpus.len(), 2, "both fixture GPUs must appear: {gpus:?}");
    assert_eq!(gpus[0]["name"], "NVIDIA A100-SXM4-80GB");
    assert_eq!(gpus[0]["util_pct"], 37.0);
    assert_eq!(gpus[0]["mem_total"], 81920.0);
    assert_eq!(gpus[0]["power_w"], 88.50);
    assert!(gpus[1]["util_pct"].is_null(), "[N/A] util must be null");
    assert!(gpus[1]["power_w"].is_null(), "[N/A] power must be null");
    assert_eq!(gpus[1]["mem_total"], 15360.0);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn ra55_without_nvidia_smi_gpus_empty() {
    let dir = temp_bin_dir("nogpu");
    let path = dir.display().to_string();
    let d = Daemon::start_env(|_: &std::path::Path| {}, &[], &[("PATH", &path)]);
    let cur = d.agent().ok("stats.current", json!({}));
    assert_eq!(cur["gpus"], json!([]), "no nvidia-smi on PATH must give an empty gpus list");
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn ra54_hung_mount_reports_stale_and_sampler_keeps_interval() {
    let mounts = horos_agentd::probe::mounts();
    assert!(!mounts.is_empty(), "host has no mounts to hang");
    let hung = mounts[0].mount.to_string_lossy().into_owned();
    // 10 s hang: longer than the 2 s statvfs deadline, and longer than the 5 s sample interval,
    // so an interval-driven sampler is distinguishable from a hang-driven one.
    let d = Daemon::start_env(
        |_: &std::path::Path| {},
        &["--stats-interval-s", "5"],
        &[("HOROS_AGENTD_STATVFS_DELAY_PATH", &format!("{hung}:10000"))],
    );
    let cur = d.agent().ok("stats.current", json!({}));
    let disk = cur["disks"].as_array().unwrap().iter().find(|x| x["mount"] == hung).unwrap();
    assert_eq!(disk["stale"], json!(true), "hung mount must report stale past the 2 s deadline");
    let ts1 = cur["ts"].as_f64().unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    let ts2 = loop {
        let cur = d.agent().ok("stats.current", json!({}));
        let ts = cur["ts"].as_f64().unwrap();
        if ts > ts1 {
            break ts;
        }
        assert!(Instant::now() < deadline, "no second sample within 20 s");
        std::thread::sleep(Duration::from_millis(50));
    };
    let gap = ts2 - ts1;
    assert!((5.0..9.0).contains(&gap), "sample gap {gap}s is not the 5 s interval (hang-driven?)");
    let cur = d.agent().ok("stats.current", json!({}));
    let disk = cur["disks"].as_array().unwrap().iter().find(|x| x["mount"] == hung).unwrap();
    assert_eq!(disk["stale"], json!(true), "the hung probe must still be in flight, not re-spawned");
}