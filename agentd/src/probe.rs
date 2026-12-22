//! Stats probes that touch the outside world: mount table, statvfs with a deadline, GPUs, failed systemd units.

use crate::runner;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashSet};
use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const STATVFS_DEADLINE: Duration = Duration::from_secs(2);
const GPU_EVERY: Duration = Duration::from_secs(30);
const TOOL_DEADLINE: Duration = Duration::from_secs(5);
const SKIP_FS: &[&str] = &[
    "proc", "sysfs", "tmpfs", "devtmpfs", "overlay", "cgroup", "cgroup2", "devpts", "mqueue", "debugfs", "tracefs",
    "securityfs", "pstore", "bpf", "autofs", "fusectl", "configfs", "hugetlbfs", "squashfs", "nsfs", "binfmt_misc",
    "ramfs", "rpc_pipefs", "efivarfs", "devfs", "selinuxfs",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mount {
    pub mount: PathBuf,
    pub fstype: String,
}

fn keep(mounts: Vec<Mount>) -> Vec<Mount> {
    let by_point: BTreeMap<PathBuf, Mount> = mounts
        .into_iter()
        .filter(|m| !SKIP_FS.contains(&m.fstype.as_str()))
        .map(|m| (m.mount.clone(), m))
        .collect();
    by_point.into_values().collect()
}

fn unescape_octal(field: &str) -> String {
    let b = field.as_bytes();
    let (mut out, mut i) = (Vec::with_capacity(b.len()), 0);
    while i < b.len() {
        let octal = b.get(i + 1..i + 4).and_then(|d| std::str::from_utf8(d).ok()).and_then(|d| u8::from_str_radix(d, 8).ok());
        match (b[i], octal) {
            (b'\\', Some(byte)) => {
                out.push(byte);
                i += 4;
            }
            (c, _) => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `/proc/self/mounts`: `source mountpoint fstype options 0 0`, spaces in paths octal-escaped.
pub fn parse_proc_mounts(text: &str) -> Vec<Mount> {
    let rows = text.lines().filter_map(|line| {
        let mut f = line.split_whitespace();
        let (_, point, fstype) = (f.next()?, f.next()?, f.next()?);
        Some(Mount { mount: PathBuf::from(unescape_octal(point)), fstype: fstype.to_string() })
    });
    keep(rows.collect())
}

/// BSD `mount` output: `source on /mount/point (fstype, options...)`.
pub fn parse_bsd_mount(text: &str) -> Vec<Mount> {
    let rows = text.lines().filter_map(|line| {
        let (_, rest) = line.split_once(" on ")?;
        let (point, opts) = rest.rsplit_once(" (")?;
        let fstype = opts.split([',', ')']).next()?.trim();
        Some(Mount { mount: PathBuf::from(point), fstype: fstype.to_string() })
    });
    keep(rows.collect())
}

#[cfg(target_os = "linux")]
pub fn mounts() -> Vec<Mount> {
    std::fs::read_to_string("/proc/self/mounts").map(|t| parse_proc_mounts(&t)).unwrap_or_default()
}

#[cfg(not(target_os = "linux"))]
pub fn mounts() -> Vec<Mount> {
    match tool_output(Command::new("mount")) {
        Some(text) => parse_bsd_mount(&text),
        None => vec![],
    }
}

fn tool_output(cmd: Command) -> Option<String> {
    let limits = runner::Limits { timeout: TOOL_DEADLINE, max_output: 1024 * 1024, spool: None };
    let out = runner::run(cmd, None, &limits).ok()?;
    (out.exit_code() == Some(0)).then(|| String::from_utf8_lossy(&out.stdout.head).into_owned())
}

/// statvfs field widths differ per target (u32 or u64); this widens losslessly on all of them.
fn wide<T: Into<u64>>(v: T) -> u64 {
    v.into()
}

fn disk_json(m: &Mount, s: &nix::sys::statvfs::Statvfs) -> Value {
    let frsize = wide(s.fragment_size());
    let total = wide(s.blocks()) * frsize;
    let avail = wide(s.blocks_available()) * frsize;
    let used = total.saturating_sub(wide(s.blocks_free()) * frsize);
    let pct = |num: u64, den: u64| if den == 0 { 0.0 } else { (num as f64 * 1000.0 / den as f64).round() / 10.0 };
    let files = wide(s.files());
    json!({
        "mount": m.mount, "fstype": m.fstype, "total": total, "used": used, "avail": avail,
        "pct_used": pct(used, used + avail),
        "inodes_pct": pct(files.saturating_sub(wide(s.files_free())), files),
        "stale": false,
    })
}

/// statvfs on worker threads under one shared deadline. A mount whose previous probe is still hung reports
/// `stale` without spawning another thread, so a dead NFS server costs one stuck thread, not one per sample.
#[derive(Default)]
pub struct DiskProbe {
    inflight: Arc<Mutex<HashSet<PathBuf>>>,
}

impl DiskProbe {
    pub fn sample(&self, mounts: &[Mount]) -> Vec<Value> {
        let (tx, rx) = mpsc::channel();
        let mut results: Vec<Option<Value>> = vec![None; mounts.len()];
        let mut waiting = 0;
        for (i, m) in mounts.iter().enumerate() {
            if !self.inflight.lock().unwrap_or_else(|p| p.into_inner()).insert(m.mount.clone()) {
                continue;
            }
            waiting += 1;
            let (tx, inflight, m) = (tx.clone(), self.inflight.clone(), m.clone());
            thread::spawn(move || {
                statvfs_delay(&m.mount);
                let stat = nix::sys::statvfs::statvfs(&m.mount);
                inflight.lock().unwrap_or_else(|p| p.into_inner()).remove(&m.mount);
                let _ = tx.send((i, stat.ok().map(|s| disk_json(&m, &s))));
            });
        }
        let deadline = Instant::now() + STATVFS_DEADLINE;
        while waiting > 0 {
            match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok((i, value)) => {
                    results[i] = value.or_else(|| Some(json!({"mount": mounts[i].mount, "fstype": mounts[i].fstype, "error": true})));
                    waiting -= 1;
                }
                Err(_) => break,
            }
        }
        let stale = |m: &Mount| json!({"mount": m.mount, "fstype": m.fstype, "stale": true});
        results.into_iter().zip(mounts).map(|(r, m)| r.unwrap_or_else(|| stale(m))).collect()
    }
}

/// Test seam (debug builds only, so release behaviour never reads it): `HOROS_AGENTD_STATVFS_DELAY_PATH=<path>:<ms>`
/// makes statvfs on that mount sleep first, standing in for a hung mount without a real dead NFS server.
#[cfg(debug_assertions)]
fn statvfs_delay(mount: &Path) {
    let Ok(spec) = env::var("HOROS_AGENTD_STATVFS_DELAY_PATH") else { return };
    let Some((path, ms)) = spec.rsplit_once(':') else { return };
    if Path::new(path) == mount {
        if let Ok(ms) = ms.parse::<u64>() {
            thread::sleep(Duration::from_millis(ms));
        }
    }
}

#[cfg(not(debug_assertions))]
fn statvfs_delay(_mount: &Path) {}
pub fn which(program: &str) -> Option<PathBuf> {
    env::split_paths(&env::var_os("PATH")?).map(|d| d.join(program)).find(|p| is_executable(p))
}

fn is_executable(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    p.metadata().is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

fn num(field: &str) -> Value {
    field.trim().parse::<f64>().map_or(Value::Null, Value::from)
}

/// `nvidia-smi --query-gpu=index,name,utilization.gpu,memory.used,memory.total,temperature.gpu,power.draw
/// --format=csv,noheader,nounits`; memory in MiB, `[N/A]` fields become null.
pub fn parse_nvidia(csv: &str) -> Vec<Value> {
    csv.lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.split(',').map(str::trim).collect();
            let [index, name, util, used, total, temp, power] = f.as_slice() else { return None };
            Some(json!({
                "index": index.parse::<u32>().ok()?, "name": name, "util_pct": num(util),
                "mem_used": num(used), "mem_total": num(total), "temp_c": num(temp), "power_w": num(power),
            }))
        })
        .collect()
}

#[derive(Default)]
pub struct GpuProbe {
    last: Mutex<Option<(Instant, Vec<Value>)>>,
}

impl GpuProbe {
    pub fn sample(&self) -> Vec<Value> {
        let mut last = self.last.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((_, gpus)) = last.as_ref().filter(|(at, _)| at.elapsed() < GPU_EVERY) {
            return gpus.clone();
        }
        let gpus = which("nvidia-smi")
            .and_then(|bin| {
                let mut cmd = Command::new(bin);
                cmd.args([
                    "--query-gpu=index,name,utilization.gpu,memory.used,memory.total,temperature.gpu,power.draw",
                    "--format=csv,noheader,nounits",
                ]);
                tool_output(cmd)
            })
            .map(|text| parse_nvidia(&text))
            .unwrap_or_default();
        *last = Some((Instant::now(), gpus.clone()));
        gpus
    }
}

#[cfg(target_os = "linux")]
pub fn failed_units() -> Option<u64> {
    let count = |user: bool| {
        let mut cmd = Command::new("systemctl");
        if user {
            cmd.arg("--user");
        }
        cmd.args(["--failed", "--no-legend", "--plain"]);
        tool_output(cmd).map(|t| t.lines().filter(|l| !l.trim().is_empty()).count() as u64)
    };
    match (count(false), count(true)) {
        (None, None) => None,
        (a, b) => Some(a.unwrap_or(0) + b.unwrap_or(0)),
    }
}

#[cfg(not(target_os = "linux"))]
pub fn failed_units() -> Option<u64> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proc_mounts_skip_pseudo_and_unescape() {
        let text = "proc /proc proc rw 0 0\n/dev/sda1 / ext4 rw 0 0\nsrv:/x /mnt/my\\040data nfs4 rw 0 0\n";
        let m = parse_proc_mounts(text);
        assert_eq!(m.iter().map(|m| m.mount.to_str().unwrap()).collect::<Vec<_>>(), ["/", "/mnt/my data"]);
    }

    #[test]
    fn bsd_mount_lines() {
        let m = parse_bsd_mount("/dev/disk3s1 on / (apfs, local, journaled)\ndevfs on /dev (devfs, local)\n");
        assert_eq!(m, vec![Mount { mount: "/".into(), fstype: "apfs".into() }]);
    }

    #[test]
    fn nvidia_csv_with_missing_fields() {
        let g = parse_nvidia("0, NVIDIA A100-SXM4-80GB, 37, 1024, 81920, 41, 88.50\n1, Tesla T4, [N/A], 0, 15360, 30, [N/A]\n");
        assert_eq!(g.len(), 2);
        assert_eq!(g[0]["mem_total"], 81920.0);
        assert!(g[1]["util_pct"].is_null() && g[1]["power_w"].is_null());
        assert!(parse_nvidia("").is_empty());
    }
}
