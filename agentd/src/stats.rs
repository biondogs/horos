//! Stats sampler and ring buffer (spec 8.4). The sampler runs whether or not any client is connected.

use crate::clock;
use crate::dispatch::Call;
use crate::probe::{self, DiskProbe, GpuProbe};
use crate::proto::{self, parse_params, ErrorCode, RpcError, RpcResult};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use sysinfo::{Pid, ProcessesToUpdate, System};

pub const MIN_INTERVAL_S: u64 = 5;
pub const MAX_INTERVAL_S: u64 = 300;
const RING_SPAN_S: u64 = 24 * 3600;

pub struct Stats {
    interval_s: u64,
    ring: Mutex<VecDeque<Value>>,
    capacity: usize,
    subscribers: Mutex<Vec<Sender<Value>>>,
    pub connections: AtomicUsize,
    /// Running `proc.*` jobs and live `pty.*` shells.
    pub procs: AtomicUsize,
    pub sessions: AtomicUsize,
}

struct Sampler {
    sys: System,
    disks: DiskProbe,
    gpus: GpuProbe,
    pid: Pid,
}

impl Sampler {
    fn sample(&mut self, stats: &Stats) -> Value {
        self.sys.refresh_cpu_usage();
        self.sys.refresh_memory();
        self.sys.refresh_processes(ProcessesToUpdate::Some(&[self.pid]), true);
        let load = System::load_average().map(|l| [l.one, l.five, l.fifteen]).ok();
        let s = &self.sys;
        json!({
            "ts": clock::now_secs(),
            "uptime_s": System::uptime().ok(),
            "load": load,
            "cpu": {
                "total_pct": s.global_cpu_usage(),
                "per_core_pct": s.cpus().iter().map(|c| c.usage()).collect::<Vec<_>>(),
            },
            "mem": {
                "total": s.total_memory(), "used": s.used_memory(), "available": s.available_memory(),
                "swap_total": s.total_swap(), "swap_used": s.used_swap(),
            },
            "disks": self.disks.sample(&probe::mounts()),
            "gpus": self.gpus.sample(),
            "status": {"failed_units": probe::failed_units(), "slurmd": Value::Null},
            "agentd": {
                "rss_bytes": s.process(self.pid).map(|p| p.memory()),
                "connections": stats.connections.load(Ordering::Relaxed),
                "sessions": stats.sessions.load(Ordering::Relaxed),
                "procs": stats.procs.load(Ordering::Relaxed),
            },
        })
    }
}

impl Stats {
    /// Takes the first sample before returning, so `stats.current` always has one.
    pub fn start(interval_s: u64) -> io::Result<Arc<Stats>> {
        let sys = System::new().map_err(|e| io::Error::other(format!("sysinfo: {e:?}")))?;
        let interval_s = interval_s.clamp(MIN_INTERVAL_S, MAX_INTERVAL_S);
        let capacity = (RING_SPAN_S / interval_s) as usize;
        let stats = Arc::new(Stats {
            interval_s,
            ring: Mutex::new(VecDeque::with_capacity(capacity)),
            capacity,
            subscribers: Mutex::new(Vec::new()),
            connections: AtomicUsize::new(0),
            procs: AtomicUsize::new(0),
            sessions: AtomicUsize::new(0),
        });
        let mut sampler = Sampler {
            sys,
            disks: DiskProbe::default(),
            gpus: GpuProbe::default(),
            pid: Pid::from_u32(std::process::id()),
        };
        stats.publish(sampler.sample(&stats));
        let worker = stats.clone();
        thread::spawn(move || loop {
            thread::sleep(Duration::from_secs(worker.interval_s));
            let sample = sampler.sample(&worker);
            worker.publish(sample);
        });
        Ok(stats)
    }

    fn publish(&self, sample: Value) {
        {
            let mut ring = self.ring.lock().unwrap_or_else(|p| p.into_inner());
            if ring.len() == self.capacity {
                ring.pop_front();
            }
            ring.push_back(sample.clone());
        }
        self.subscribers.lock().unwrap_or_else(|p| p.into_inner()).retain(|tx| tx.send(sample.clone()).is_ok());
    }

    pub fn interval_s(&self) -> u64 {
        self.interval_s
    }

    pub fn current(&self) -> Option<Value> {
        self.ring.lock().unwrap_or_else(|p| p.into_inner()).back().cloned()
    }

    fn since(&self, ts: f64) -> Vec<Value> {
        let ring = self.ring.lock().unwrap_or_else(|p| p.into_inner());
        ring.iter().filter(|s| s["ts"].as_f64().is_some_and(|t| t > ts)).cloned().collect()
    }

    fn subscribe(&self) -> Receiver<Value> {
        let (tx, rx) = mpsc::channel();
        self.subscribers.lock().unwrap_or_else(|p| p.into_inner()).push(tx);
        rx
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SinceParams {
    ts: f64,
}

pub fn handle(call: &mut Call, method: &str, params: Value) -> RpcResult {
    let stats = &call.daemon.stats;
    match method {
        "stats.current" => stats.current().ok_or_else(|| RpcError::new(ErrorCode::Internal, "no sample yet")),
        "stats.since" => {
            let p: SinceParams = parse_params(params)?;
            Ok(json!({"samples": stats.since(p.ts)}))
        }
        "stats.subscribe" => {
            let rx = stats.subscribe();
            let writer = call.conn.writer();
            thread::spawn(move || {
                for sample in rx {
                    let mut w = writer.lock().unwrap_or_else(|p| p.into_inner());
                    if proto::write_json(&mut *w, &proto::event("heartbeat", json!({"sample": sample}))).is_err() {
                        break;
                    }
                }
            });
            Ok(json!({"interval_s": stats.interval_s()}))
        }
        other => Err(RpcError::new(ErrorCode::Unsupported, format!("unknown method {other}"))),
    }
}
