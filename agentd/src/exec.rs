//! `exec.run` (argv verbatim, never a shell) and `exec.script` (body as data in a 0600 temp file).

use crate::digest;
use crate::dispatch::Call;
use crate::paths;
use crate::policy::Group;
use crate::proto::{parse_params, ErrorCode, RpcError, RpcResult};
use crate::runner::{self, Capture, Outcome};
use crate::spool;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

pub fn yes() -> bool {
    true
}

pub fn default_interpreter() -> Vec<String> {
    vec!["bash".into(), "-l".into()]
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RunParams {
    argv: Vec<String>,
    cwd: Option<String>,
    #[serde(default)]
    env: BTreeMap<String, String>,
    stdin: Option<String>,
    stdin_stream: Option<u32>,
    #[serde(default = "yes")]
    login_env: bool,
    timeout_s: Option<f64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScriptParams {
    body: Option<String>,
    body_stream: Option<u32>,
    #[serde(default = "default_interpreter")]
    interpreter: Vec<String>,
    #[serde(default)]
    args: Vec<String>,
    cwd: Option<String>,
    #[serde(default)]
    env: BTreeMap<String, String>,
    stdin: Option<String>,
    stdin_stream: Option<u32>,
    #[serde(default = "yes")]
    login_env: bool,
    timeout_s: Option<f64>,
}

struct Launch {
    cwd: Option<String>,
    env: BTreeMap<String, String>,
    stdin: Option<String>,
    stdin_stream: Option<u32>,
    login_env: bool,
    timeout_s: Option<f64>,
}

pub fn check_sudo(call: &Call, program: &str) -> Result<(), RpcError> {
    match Path::new(program).file_name().and_then(|n| n.to_str()) {
        Some("sudo") => call.policy.check_group(Group::Sudo, &call.ctx.caller.profile),
        _ => Ok(()),
    }
}

pub fn bytes_param(call: &mut Call, text: Option<String>, stream: Option<u32>, what: &str) -> Result<Option<Vec<u8>>, RpcError> {
    match (text, stream) {
        (Some(t), None) => Ok(Some(t.into_bytes())),
        (None, Some(n)) => call.conn.take_stream(n).map(Some),
        (None, None) => Ok(None),
        (Some(_), Some(_)) => Err(RpcError::invalid(format!("give {what} or {what}_stream, not both"))),
    }
}

pub fn run(call: &mut Call, params: Value) -> RpcResult {
    let p: RunParams = parse_params(params)?;
    let program = p.argv.first().ok_or_else(|| RpcError::invalid("argv must not be empty"))?;
    check_sudo(call, program)?;
    call.entry.argv = Some(p.argv.clone());
    let launch = Launch {
        cwd: p.cwd,
        env: p.env,
        stdin: p.stdin,
        stdin_stream: p.stdin_stream,
        login_env: p.login_env,
        timeout_s: p.timeout_s,
    };
    execute(call, &p.argv, launch)
}

pub fn script(call: &mut Call, params: Value) -> RpcResult {
    let p: ScriptParams = parse_params(params)?;
    let program = p.interpreter.first().ok_or_else(|| RpcError::invalid("interpreter must not be empty"))?;
    check_sudo(call, program)?;
    let body = bytes_param(call, p.body, p.body_stream, "body")?.ok_or_else(|| RpcError::invalid("body is required"))?;
    call.entry.script_sha256 = Some(digest::sha256_hex(&body));
    call.entry.script_len = Some(body.len());
    let logged: Vec<String> = p.interpreter.iter().cloned().chain(["<script>".into()]).chain(p.args.clone()).collect();
    call.entry.argv = Some(logged);

    let file = call.daemon.state_dir.join("tmp").join(format!("script-{}", digest::random_token()?));
    OpenOptions::new().write(true).create_new(true).mode(0o600).open(&file)?.write_all(&body)?;
    let mut argv = p.interpreter.clone();
    argv.push(file.to_string_lossy().into_owned());
    argv.extend(p.args);
    let launch = Launch {
        cwd: p.cwd,
        env: p.env,
        stdin: p.stdin,
        stdin_stream: p.stdin_stream,
        login_env: p.login_env,
        timeout_s: p.timeout_s,
    };
    let result = execute(call, &argv, launch);
    if let Err(e) = fs::remove_file(&file) {
        eprintln!("horos-agentd: cannot remove script file {}: {e}", file.display());
    }
    result
}

fn execute(call: &mut Call, argv: &[String], launch: Launch) -> RpcResult {
    let limit = call.policy.limits.exec_timeout_s as f64;
    let timeout = launch.timeout_s.unwrap_or(limit);
    if !(timeout > 0.0 && timeout.is_finite()) {
        return Err(RpcError::invalid("timeout_s must be a positive number"));
    }
    let cwd = workdir(call, launch.cwd.as_deref())?;
    let vars = environment(call, &launch.env, launch.login_env);
    let stdin = bytes_param(call, launch.stdin, launch.stdin_stream, "stdin")?;

    let mut cmd = Command::new(&argv[0]);
    cmd.args(&argv[1..]).current_dir(&cwd).env_clear().envs(vars);

    let (handle, spool) = spool::create(&spool::root(call.daemon, call.policy)?, spool::Kind::Exec)?;
    let limits = runner::Limits {
        timeout: Duration::from_secs_f64(timeout.min(limit)),
        max_output: call.policy.limits.max_output_bytes,
        spool: Some(spool.clone()),
    };
    let outcome = runner::run(cmd, stdin, &limits).map_err(|e| spawn_error(e, &argv[0]));
    let result = outcome.and_then(|o| report(call, o, &spool, &handle));
    // Only succeeds when nothing was spooled.
    let _ = fs::remove_dir(&spool);
    result
}

/// The working directory (default: home), which must exist; logged.
pub fn workdir(call: &mut Call, cwd: Option<&str>) -> Result<PathBuf, RpcError> {
    let home = &call.daemon.host.home;
    let cwd = match cwd {
        Some(c) => paths::expand(c, home)?,
        None => home.clone(),
    };
    if !cwd.is_dir() {
        return Err(RpcError::new(ErrorCode::NotFound, format!("cwd is not a directory: {}", cwd.display())));
    }
    call.entry.cwd = Some(cwd.to_string_lossy().into_owned());
    Ok(cwd)
}

/// The child environment: the login env (or the daemon's own when off or not captured), then `env` on top.
/// Only the keys of `env` are logged.
pub fn environment(call: &mut Call, env: &BTreeMap<String, String>, login_env: bool) -> Vec<(OsString, OsString)> {
    call.entry.env_keys = Some(env.keys().cloned().collect());
    let mut vars: Vec<(OsString, OsString)> = match call.daemon.login_vars().filter(|_| login_env) {
        Some(vars) => vars.as_ref().clone(),
        None => std::env::vars_os().collect(),
    };
    vars.extend(env.iter().map(|(k, v)| (k.into(), v.into())));
    vars
}

pub fn spawn_error(e: io::Error, program: &str) -> RpcError {
    match e.kind() {
        io::ErrorKind::NotFound => RpcError::new(ErrorCode::NotFound, format!("program not found: {program}")),
        _ => RpcError::new(ErrorCode::Internal, format!("cannot start {program}: {e}")),
    }
}

fn text_ok(bytes: &[u8], truncated: bool) -> bool {
    !bytes.contains(&0)
        && match std::str::from_utf8(bytes) {
            Ok(_) => true,
            Err(e) => truncated && e.error_len().is_none(),
        }
}

/// Non-text output is spooled whole even when it fits, so the exact bytes stay readable.
fn spool_binary(capture: &mut Capture, dir: &Path, name: &str) -> Result<bool, RpcError> {
    let text = text_ok(&capture.head, capture.truncated());
    if !text && capture.spool.is_none() {
        let path: PathBuf = dir.join(name);
        OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path)?.write_all(&capture.head)?;
        capture.spool = Some(path);
    }
    Ok(text)
}

fn spool_json(c: &Capture) -> Value {
    c.spool.as_ref().map_or(Value::Null, |p| json!({"path": p, "bytes": c.total}))
}

fn report(call: &mut Call, mut o: Outcome, dir: &Path, handle: &str) -> RpcResult {
    let is_text = spool_binary(&mut o.stdout, dir, "stdout")? & spool_binary(&mut o.stderr, dir, "stderr")?;
    call.entry.exit_code = o.exit_code();
    call.entry.signal = o.signal();
    call.entry.duration_ms = Some(o.duration.as_millis() as u64);
    let spooled = o.stdout.spool.is_some() || o.stderr.spool.is_some();
    let result = json!({
        "exit_code": o.exit_code(),
        "signal": o.signal(),
        "stdout": String::from_utf8_lossy(&o.stdout.head),
        "stderr": String::from_utf8_lossy(&o.stderr.head),
        "is_text": is_text,
        "truncated": o.stdout.truncated() || o.stderr.truncated(),
        "spool": if spooled {
            json!({"handle": handle, "dir": dir, "stdout": spool_json(&o.stdout), "stderr": spool_json(&o.stderr)})
        } else {
            Value::Null
        },
        "duration_ms": o.duration.as_millis() as u64,
    });
    if o.timed_out {
        let secs = o.duration.as_secs_f64();
        return Err(RpcError::new(ErrorCode::Timeout, format!("killed the process group after {secs:.1}s"))
            .with_data(result));
    }
    Ok(result)
}
