//! `proc.*` (spec 8.3): background jobs owned by the daemon, not the connection, so they survive bridge drops.
//! The child writes straight into 0600 spool files and `proc.read` pages them by offset. `limits.max_procs` caps
//! running jobs (`busy`); finished jobs and their spools are swept after `spool::RETENTION`.

mod table;

use crate::clock;
use crate::digest;
use crate::dispatch::Call;
use crate::exec;
use crate::proto::{parse_params, ErrorCode, RpcError, RpcResult};
use crate::runner;
use crate::spool::{self, Kind};
pub use table::Table;
use table::Job;
use nix::sys::signal::Signal;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::str::FromStr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Script {
    body: String,
    #[serde(default = "exec::default_interpreter")]
    interpreter: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SpawnParams {
    argv: Option<Vec<String>>,
    script: Option<Script>,
    cwd: Option<String>,
    #[serde(default)]
    env: BTreeMap<String, String>,
    #[serde(default = "exec::yes")]
    login_env: bool,
    name: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HandleParams {
    handle: String,
}

fn stdout() -> String {
    "stdout".into()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadParams {
    handle: String,
    #[serde(default = "stdout")]
    stream: String,
    #[serde(default)]
    offset: u64,
    length: Option<u64>,
}

fn term() -> String {
    "TERM".into()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KillParams {
    handle: String,
    #[serde(default = "term")]
    signal: String,
}

pub fn handle(call: &mut Call, method: &str, params: Value) -> RpcResult {
    match method {
        "proc.spawn" => spawn(call, parse_params(params)?),
        "proc.poll" => {
            let p: HandleParams = parse_params(params)?;
            call.entry.handle = Some(p.handle.clone());
            Ok(call.daemon.procs.get(&p.handle)?.json())
        }
        "proc.read" => read(call, parse_params(params)?),
        "proc.kill" => kill(call, parse_params(params)?),
        "proc.list" => {
            let mut procs: Vec<Value> = call.daemon.procs.lock().values().map(|j| j.json()).collect();
            procs.sort_by(|a, b| a["started_at"].as_str().cmp(&b["started_at"].as_str()));
            Ok(json!({"procs": procs}))
        }
        other => Err(RpcError::new(ErrorCode::Unsupported, format!("unknown method {other}"))),
    }
}

struct Launch {
    argv: Vec<String>,
    body: Option<String>,
    cwd: PathBuf,
    vars: Vec<(OsString, OsString)>,
}

fn private_file(path: &Path) -> io::Result<File> {
    OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)
}

fn spawn(call: &mut Call, p: SpawnParams) -> RpcResult {
    let (argv, body) = match (p.argv, p.script) {
        (Some(argv), None) => (argv, None),
        (None, Some(s)) => (s.interpreter, Some(s.body)),
        _ => return Err(RpcError::invalid("give argv or script, not both")),
    };
    let program = argv.first().ok_or_else(|| RpcError::invalid("argv must not be empty"))?;
    exec::check_sudo(call, program)?;
    let shown: Vec<String> = match &body {
        Some(b) => {
            call.entry.script_sha256 = Some(digest::sha256_hex(b.as_bytes()));
            call.entry.script_len = Some(b.len());
            argv.iter().cloned().chain(["<script>".into()]).collect()
        }
        None => argv.clone(),
    };
    call.entry.argv = Some(shown.clone());
    let cwd = exec::workdir(call, p.cwd.as_deref())?;
    let launch = Launch { vars: exec::environment(call, &p.env, p.login_env), argv, body, cwd };

    let limit = call.policy.limits.max_procs as usize;
    let mut jobs = call.daemon.procs.lock();
    let running = jobs.values().filter(|j| j.running()).count();
    if running >= limit {
        return Err(RpcError::new(ErrorCode::Busy, format!("{running} procs running, limits.max_procs is {limit}")));
    }
    let (handle, dir) = spool::create(&spool::root(call.daemon, call.policy)?, Kind::Proc)?;
    call.entry.handle = Some(handle.clone());
    let script = launch.body.is_some().then(|| dir.join("script"));
    let mut child = match start(&dir, launch) {
        Ok(child) => child,
        Err(e) => {
            let _ = fs::remove_dir_all(&dir);
            return Err(e);
        }
    };
    let pid = child.id();
    let job = Arc::new(Job {
        handle: handle.clone(),
        name: p.name,
        argv: shown,
        pid,
        dir,
        script,
        started_at: clock::now_rfc3339(),
        started: Instant::now(),
        end: Mutex::new(None),
    });
    jobs.insert(handle.clone(), job.clone());
    drop(jobs);
    call.daemon.stats.procs.fetch_add(1, Ordering::Relaxed);
    table::watch(job, move || (child.wait().ok(), false), call.daemon.stats.clone(), call.daemon.log.clone());
    Ok(json!({"handle": handle, "pid": pid}))
}

/// Takes over a command `exec.*` no longer waits for. It keeps its own time limit, so `max_procs` does not refuse it.
pub fn adopt(call: &mut Call, handle: &str, dir: &Path, script: Option<PathBuf>, mut running: runner::Running) {
    call.entry.handle = Some(handle.to_string());
    let job = Arc::new(Job {
        handle: handle.to_string(),
        name: None,
        argv: call.entry.argv.clone().unwrap_or_default(),
        pid: running.pid(),
        dir: dir.to_path_buf(),
        script,
        started_at: clock::rfc3339(SystemTime::now() - running.start.elapsed()),
        started: running.start,
        end: Mutex::new(None),
    });
    call.daemon.procs.lock().insert(handle.to_string(), job.clone());
    call.daemon.stats.procs.fetch_add(1, Ordering::Relaxed);
    let wait = move || {
        if let Err(e) = running.wait(None) {
            eprintln!("horos-agentd: cannot wait for {}: {e}", running.pid());
        }
        let outcome = running.finish();
        (outcome.status, outcome.timed_out)
    };
    table::watch(job, wait, call.daemon.stats.clone(), call.daemon.log.clone());
}

/// Stdin is /dev/null; stdout and stderr go straight to the spool; the job leads its own process group.
fn start(dir: &Path, launch: Launch) -> Result<Child, RpcError> {
    let mut argv = launch.argv;
    if let Some(body) = &launch.body {
        let script = dir.join("script");
        private_file(&script)?.write_all(body.as_bytes())?;
        argv.push(script.to_string_lossy().into_owned());
    }
    let mut cmd = Command::new(&argv[0]);
    runner::unblock_signals(&mut cmd)
        .args(&argv[1..])
        .current_dir(&launch.cwd)
        .env_clear()
        .envs(launch.vars)
        .stdin(Stdio::null())
        .stdout(private_file(&dir.join("stdout"))?)
        .stderr(private_file(&dir.join("stderr"))?)
        .process_group(0);
    cmd.spawn().map_err(|e| exec::spawn_error(e, &argv[0]))
}

/// Reads `[offset, offset + length)` of a spooled stream (at most `max_output_bytes`) as a data stream.
fn read(call: &mut Call, p: ReadParams) -> RpcResult {
    call.entry.handle = Some(p.handle.clone());
    if p.stream != "stdout" && p.stream != "stderr" {
        return Err(RpcError::invalid(format!("stream must be stdout or stderr, not {:?}", p.stream)));
    }
    // Read before the size: once a job is seen ended, its files are final.
    let running = call.daemon.procs.lock().get(&p.handle).is_some_and(|j| j.running());
    let dir = spool::find(call.daemon, &p.handle)?;
    let mut file = File::open(dir.join(&p.stream)).map_err(|e| match e.kind() {
        io::ErrorKind::NotFound => RpcError::new(ErrorCode::NotFound, format!("no spooled {} for {}", p.stream, p.handle)),
        _ => e.into(),
    })?;
    let size = file.metadata()?.len();
    let cap = call.policy.limits.max_output_bytes as u64;
    let offset = p.offset.min(size);
    file.seek(SeekFrom::Start(offset))?;
    let mut bytes = Vec::new();
    file.take(p.length.unwrap_or(cap).min(cap)).read_to_end(&mut bytes)?;
    let next = offset + bytes.len() as u64;
    let id = call.conn.send_stream(&bytes)?;
    Ok(json!({
        "handle": p.handle,
        "stream": p.stream,
        "data": id,
        "offset": offset,
        "length": bytes.len(),
        "next_offset": next,
        "size": size.max(next),
        "running": running,
        "eof": !running && next >= size,
    }))
}

fn kill(call: &mut Call, p: KillParams) -> RpcResult {
    call.entry.handle = Some(p.handle.clone());
    let upper = p.signal.to_ascii_uppercase();
    let name = if upper.starts_with("SIG") { upper } else { format!("SIG{upper}") };
    let sig = Signal::from_str(&name).map_err(|_| RpcError::invalid(format!("unknown signal {:?}", p.signal)))?;
    let job = call.daemon.procs.get(&p.handle)?;
    let sent = job.signal(sig);
    Ok(json!({"handle": p.handle, "signal": name, "sent": sent, "running": job.running()}))
}
