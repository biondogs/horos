//! `pty.*` (spec 8.3): PTY sessions owned by the daemon, so they survive bridge drops. A session ends on
//! `pty.close`, after `limits.pty_idle_timeout_s` without a client call (0: never), or at daemon stop.
//! Input and output are never logged; `pty.run` logs its command as sha256 + length, like a script body.

mod marks;
mod output;
mod session;
mod shell;
mod table;

use crate::digest;
use crate::dispatch::Call;
use crate::exec;
use crate::log::{Entry, Log};
use crate::proto::{parse_params, ErrorCode, RpcError, RpcResult};
use crate::stats::Stats;
use portable_pty::Child;
use serde::Deserialize;
use serde_json::{json, Value};
use output::Exit;
use session::{Session, Spec};
use shell::Integration;
pub use table::Table;
use table::end;
use std::collections::BTreeMap;
use std::num::NonZeroU16;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

const MAX_READ_WAIT: Duration = Duration::from_secs(30);

fn default_cols() -> NonZeroU16 {
    NonZeroU16::new(200).expect("non-zero")
}

fn default_rows() -> NonZeroU16 {
    NonZeroU16::new(50).expect("non-zero")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OpenParams {
    argv: Option<Vec<String>>,
    #[serde(default = "default_cols")]
    cols: NonZeroU16,
    #[serde(default = "default_rows")]
    rows: NonZeroU16,
    #[serde(default)]
    env: BTreeMap<String, String>,
    name: Option<String>,
    #[serde(default = "exec::yes")]
    shell_integration: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SidParams {
    sid: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RunParams {
    sid: String,
    command: String,
    timeout_s: Option<f64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WriteParams {
    sid: String,
    data: Option<String>,
    data_stream: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadParams {
    sid: String,
    #[serde(default)]
    seq: u64,
    #[serde(default)]
    wait_ms: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResizeParams {
    sid: String,
    cols: NonZeroU16,
    rows: NonZeroU16,
}

pub fn handle(call: &mut Call, method: &str, params: Value) -> RpcResult {
    match method {
        "pty.open" => open(call, parse_params(params)?),
        "pty.run" => run(call, parse_params(params)?),
        "pty.write" => {
            let p: WriteParams = parse_params(params)?;
            let s = session(call, &p.sid)?;
            let bytes = exec::bytes_param(call, p.data, p.data_stream, "data")?
                .ok_or_else(|| RpcError::invalid("data or data_stream is required"))?;
            s.write(&bytes)?;
            Ok(json!({"sid": p.sid, "written": bytes.len()}))
        }
        "pty.read" => read(call, parse_params(params)?),
        "pty.snapshot" => Ok(session(call, &parse_params::<SidParams>(params)?.sid)?.snapshot()),
        "pty.resize" => {
            let p: ResizeParams = parse_params(params)?;
            session(call, &p.sid)?.resize(p.rows, p.cols)?;
            Ok(json!({"sid": p.sid, "rows": p.rows, "cols": p.cols}))
        }
        "pty.close" => {
            let p: SidParams = parse_params(params)?;
            call.entry.handle = Some(p.sid.clone());
            let s = call.daemon.ptys.lock().remove(&p.sid);
            let s = s.ok_or_else(|| RpcError::new(ErrorCode::NotFound, format!("no such pty: {}", p.sid)))?;
            end(std::slice::from_ref(&s));
            let exit_code = s.output().exit.as_ref().and_then(|e| e.code);
            call.entry.exit_code = exit_code;
            Ok(json!({"sid": p.sid, "closed": true, "exit_code": exit_code}))
        }
        "pty.list" => {
            let mut sessions: Vec<Value> = call.daemon.ptys.lock().values().map(|s| s.json()).collect();
            sessions.sort_by(|a, b| a["created_at"].as_str().cmp(&b["created_at"].as_str()));
            Ok(json!({"sessions": sessions}))
        }
        other => Err(RpcError::new(ErrorCode::Unsupported, format!("unknown method {other}"))),
    }
}

/// Looks a session up for a client call, which resets its idle clock.
fn session(call: &mut Call, sid: &str) -> Result<Arc<Session>, RpcError> {
    call.entry.handle = Some(sid.to_string());
    let s = call.daemon.ptys.get(sid)?;
    s.touch();
    Ok(s)
}

fn open(call: &mut Call, p: OpenParams) -> RpcResult {
    let launch = shell::launch(p.argv, p.shell_integration, call.daemon)?;
    call.entry.argv = Some(launch.argv.clone());
    let cwd = exec::workdir(call, None)?;
    let mut env = exec::environment(call, &p.env, true);
    if !p.env.contains_key("TERM") {
        env.push(("TERM".into(), "xterm-256color".into()));
    }
    if launch.integration == Integration::Zsh {
        if let Some((_, dir)) = env.iter().rev().find(|(k, _)| k == "ZDOTDIR") {
            env.push(("HOROS_USER_ZDOTDIR".into(), dir.clone()));
        }
    }
    env.extend(launch.env.into_iter().map(|(k, v)| (k.into(), v.into())));

    let limit = call.policy.limits.max_pty_sessions as usize;
    let mut sessions = call.daemon.ptys.lock();
    let alive = sessions.values().filter(|s| s.output().alive()).count();
    if alive >= limit {
        return Err(RpcError::new(ErrorCode::Busy, format!("{alive} pty sessions open, limits.max_pty_sessions is {limit}")));
    }
    let sid = format!("pty-{}", digest::random_token()?);
    call.entry.handle = Some(sid.clone());
    let program = launch.argv[0].clone();
    let spec = Spec {
        sid: sid.clone(),
        name: p.name,
        argv: launch.argv,
        env,
        cwd,
        rows: p.rows,
        cols: p.cols,
        integration: launch.integration,
    };
    let (s, child) = Session::spawn(spec).map_err(|e| exec::spawn_error(e, &program))?;
    sessions.insert(sid.clone(), s.clone());
    drop(sessions);
    call.daemon.stats.sessions.fetch_add(1, Ordering::Relaxed);
    watch(s.clone(), child, call.daemon.stats.clone(), call.daemon.log.clone());
    Ok(json!({"sid": sid, "pid": s.pid, "shell_integration": s.integration.name()}))
}

fn watch(s: Arc<Session>, mut child: Box<dyn Child + Send + Sync>, stats: Arc<Stats>, log: Arc<Log>) {
    thread::spawn(move || {
        let exit = match child.wait() {
            Ok(st) => Exit {
                code: st.signal().is_none().then(|| st.exit_code() as i32),
                signal: st.signal().map(str::to_string),
            },
            Err(_) => Exit { code: None, signal: None },
        };
        log.write(&Entry {
            handle: Some(s.sid.clone()),
            exit_code: exit.code,
            signal: exit.signal.clone(),
            ..Entry::lifecycle("pty_exit")
        });
        s.exited(exit);
        stats.sessions.fetch_sub(1, Ordering::Relaxed);
    });
}

/// Types one command line at the prompt and waits for its D mark: `{output, exit_code, done}`. On timeout the
/// command keeps running and `done` is false.
fn run(call: &mut Call, p: RunParams) -> RpcResult {
    let s = session(call, &p.sid)?;
    if s.integration == Integration::Raw {
        return Err(RpcError::new(ErrorCode::Unsupported, "pty.run needs shell integration (bash or zsh)"));
    }
    if p.command.contains(['\n', '\r']) {
        return Err(RpcError::invalid("command must be one line (no CR or LF)"));
    }
    call.entry.script_sha256 = Some(digest::sha256_hex(p.command.as_bytes()));
    call.entry.script_len = Some(p.command.len());
    let limit = call.policy.limits.exec_timeout_s as f64;
    let timeout = p.timeout_s.unwrap_or(limit);
    if !(timeout > 0.0 && timeout.is_finite()) {
        return Err(RpcError::invalid("timeout_s must be a positive number"));
    }
    let deadline = Instant::now() + Duration::from_secs_f64(timeout.min(limit));

    let from = {
        let out = s.wait_until(deadline, |o| o.at_prompt() || !o.alive());
        if !out.alive() {
            return Err(RpcError::new(ErrorCode::NotFound, format!("the shell of {} has exited", p.sid)));
        }
        if !out.at_prompt() {
            return Err(RpcError::new(ErrorCode::Busy, "the shell is not at a prompt (a command is running)"));
        }
        out.end()
    };
    s.write(format!("{}\r", p.command).as_bytes())?;
    let out = s.wait_until(deadline, |o| o.finished_since(from).is_some() || !o.alive());
    let (start, to, exit_code, done) = match out.finished_since(from) {
        Some(f) => (f.from, f.to, f.exit_code, true),
        None => (from, out.end(), None, false),
    };
    let (held, bytes) = out.slice(start, to);
    let output = marks::plain(bytes);
    let truncated = held > start;
    drop(out);
    s.touch();
    call.entry.exit_code = exit_code;
    Ok(json!({"sid": p.sid, "output": output, "exit_code": exit_code, "done": done, "truncated": truncated}))
}

/// Raw output bytes from `seq` as a data stream, waiting up to `wait_ms` (at most 30 s) for some to arrive.
fn read(call: &mut Call, p: ReadParams) -> RpcResult {
    let s = session(call, &p.sid)?;
    let wait = Duration::from_millis(p.wait_ms).min(MAX_READ_WAIT);
    let out = s.wait_until(Instant::now() + wait, |o| o.end() > p.seq || !o.alive());
    let (from, bytes) = out.slice(p.seq, out.end());
    let (bytes, alive) = (bytes.to_vec(), out.alive());
    drop(out);
    let id = call.conn.send_stream(&bytes)?;
    Ok(json!({
        "sid": p.sid,
        "data": id,
        "seq": from,
        "next_seq": from + bytes.len() as u64,
        "dropped": from.saturating_sub(p.seq),
        "alive": alive,
    }))
}
