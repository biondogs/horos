//! Request routing: handshake gate, method -> policy group, handler, one log line per request.

use crate::clock;
use crate::cred;
use crate::exec;
use crate::fs;
use crate::log::{Entry, MAX_TAIL_LINES};
use crate::policy::{self, Group, Policy};
use crate::{proc, pty};
use crate::proto::{self, parse_params, CallerKind, Ctx, ErrorCode, Request, RpcError, RpcResult, PROTOCOL};
use crate::server::Conn;
use crate::state::{Daemon, VERSION};
use crate::stats;
use serde::Deserialize;
use serde_json::{json, Value};
use std::time::Instant;

pub enum Flow {
    Continue,
    Close,
}

pub struct Call<'a> {
    pub daemon: &'a Daemon,
    pub conn: &'a mut Conn,
    pub ctx: &'a Ctx,
    pub entry: &'a mut Entry,
    pub policy: &'a Policy,
}

/// Every method the daemon knows, with the policy group gating it (`None`: always reachable).
const METHODS: &[(&str, Option<Group>)] = &[
    ("sys.hello", None),
    ("sys.set_policy", None),
    ("sys.ping", Some(Group::Stats)),
    ("sys.env_refresh", Some(Group::Stats)),
    ("sys.log_tail", Some(Group::Stats)),
    ("stats.current", Some(Group::Stats)),
    ("stats.since", Some(Group::Stats)),
    ("stats.subscribe", Some(Group::Stats)),
    ("exec.run", Some(Group::Exec)),
    ("exec.script", Some(Group::Script)),
    ("fs.read", Some(Group::FsRead)),
    ("fs.stat", Some(Group::FsRead)),
    ("fs.list", Some(Group::FsRead)),
    ("fs.search", Some(Group::FsRead)),
    ("fs.write", Some(Group::FsWrite)),
    ("fs.patch", Some(Group::FsWrite)),
    ("fs.mkdir", Some(Group::FsWrite)),
    ("fs.move", Some(Group::FsWrite)),
    ("fs.remove", Some(Group::FsWrite)),
    ("proc.spawn", Some(Group::Proc)),
    ("proc.poll", Some(Group::Proc)),
    ("proc.read", Some(Group::Proc)),
    ("proc.kill", Some(Group::Proc)),
    ("proc.list", Some(Group::Proc)),
    ("pty.open", Some(Group::Pty)),
    ("pty.run", Some(Group::Pty)),
    ("pty.write", Some(Group::Pty)),
    ("pty.read", Some(Group::Pty)),
    ("pty.snapshot", Some(Group::Pty)),
    ("pty.resize", Some(Group::Pty)),
    ("pty.close", Some(Group::Pty)),
    ("pty.list", Some(Group::Pty)),
    ("cred.ak_list", None),
    ("cred.ak_add", None),
    ("cred.ak_remove", None),
    ("cred.ak_restore", None),
];

/// Method names plus the `cred` capability (R2-03 8.2) and `background_after_s` on `exec.*`.
pub fn caps() -> Vec<&'static str> {
    METHODS.iter().map(|(m, _)| *m).chain(["cred", "exec.background"]).collect()
}

pub fn handle(daemon: &Daemon, conn: &mut Conn, bytes: &[u8]) -> Flow {
    let started = Instant::now();
    conn.bytes_in = bytes.len() as u64;
    conn.bytes_out = 0;
    let req: Request = match serde_json::from_slice(bytes) {
        Ok(r) => r,
        Err(e) => {
            let err: RpcResult = Err(RpcError::invalid(format!("bad request: {e}")));
            return match conn.send_json(&proto::response(&Value::Null, &err)) {
                Ok(()) => Flow::Continue,
                Err(_) => Flow::Close,
            };
        }
    };
    let mut entry = Entry {
        ts: clock::now_rfc3339(),
        event: "request",
        request_id: Some(req.ctx.request_id.clone()),
        caller: Some(req.ctx.caller.clone()),
        method: Some(req.method.clone()),
        ..Entry::default()
    };
    let loaded = daemon.policy();
    let mut call = Call { daemon, conn, ctx: &req.ctx, entry: &mut entry, policy: &loaded.policy };
    let (outcome, mut flow) = match (call.conn.hello, req.method.as_str()) {
        (_, "sys.hello") => hello(&mut call, req.params),
        (false, _) => (Err(RpcError::invalid("sys.hello must be the first call")), Flow::Continue),
        (true, method) => (route(&mut call, method, req.params), Flow::Continue),
    };
    let reply = proto::response(&req.id, &outcome);
    entry.decision = Some(match outcome.as_ref().err().and_then(RpcError::denied_rule) {
        Some(rule) => format!("deny:{rule}"),
        None => "allow".into(),
    });
    entry.error = outcome.as_ref().err().map(|e| e.code);
    entry.duration_ms.get_or_insert(started.elapsed().as_millis() as u64);
    entry.bytes_in = Some(conn.bytes_in);
    entry.bytes_out = Some(conn.bytes_out + serde_json::to_vec(&reply).map_or(0, |v| v.len() as u64));
    // Logged before replying, so a caller that has its answer can rely on the line being there.
    daemon.log.write(&entry);
    if conn.send_json(&reply).is_err() {
        flow = Flow::Close;
    }
    flow
}

#[derive(Deserialize)]
struct HelloParams {
    protocol: u32,
}

fn hello(call: &mut Call, params: Value) -> (RpcResult, Flow) {
    let p: HelloParams = match parse_params(params) {
        Ok(p) => p,
        Err(e) => return (Err(e), Flow::Close),
    };
    if p.protocol != PROTOCOL {
        let err = RpcError::new(ErrorCode::Unsupported, format!("protocol {} not supported", p.protocol))
            .with_data(json!({"protocol": PROTOCOL}));
        return (Err(err), Flow::Close);
    }
    call.conn.hello = true;
    let (d, host) = (call.daemon, &call.daemon.host);
    let result = json!({
        "protocol": PROTOCOL,
        "build": format!("horos-agentd/{VERSION}"),
        "sha256": host.exe_sha256,
        "host": host.hostname,
        "user": host.user,
        "uid": host.uid,
        "home": host.home,
        "caps": caps(),
        "policy_sha256": d.policy().sha256,
        "started_at": d.started_at,
        "login_env": d.login_env_status(),
    });
    (Ok(result), Flow::Continue)
}

pub(crate) fn require_operator(call: &Call, method: &str) -> Result<(), RpcError> {
    match call.ctx.caller.kind {
        CallerKind::Operator | CallerKind::Gateway => Ok(()),
        CallerKind::Agent => Err(RpcError::denied(format!("caller:{method}"))),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetPolicyParams {
    policy: Value,
}

fn default_tail() -> usize {
    100
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TailParams {
    #[serde(default = "default_tail")]
    lines: usize,
}

fn route(call: &mut Call, method: &str, params: Value) -> RpcResult {
    let group = METHODS
        .iter()
        .find(|(m, _)| *m == method)
        .map(|(_, g)| *g)
        .ok_or_else(|| RpcError::new(ErrorCode::Unsupported, format!("unknown method {method}")))?;
    if let Some(group) = group {
        call.policy.check_group(group, &call.ctx.caller.profile)?;
    }
    match method {
        "sys.ping" => Ok(json!({"now": clock::now_rfc3339()})),
        "sys.set_policy" => {
            require_operator(call, method)?;
            let p: SetPolicyParams = parse_params(params)?;
            let loaded = policy::store(&call.daemon.state_dir.join("policy.json"), &p.policy)?;
            let sha = loaded.sha256.clone();
            call.daemon.set_policy(loaded);
            call.entry.policy_sha256 = sha.clone();
            call.daemon.log.write(&Entry { policy_sha256: sha.clone(), ..Entry::lifecycle("policy_change") });
            Ok(json!({"sha256": sha}))
        }
        "sys.env_refresh" => Ok(call.daemon.refresh_env()),
        "sys.log_tail" => {
            require_operator(call, method)?;
            let p: TailParams = parse_params(params)?;
            Ok(json!({"entries": call.daemon.log.tail(p.lines.min(MAX_TAIL_LINES))?}))
        }
        "exec.run" => exec::run(call, params),
        "exec.script" => exec::script(call, params),
        m if m.starts_with("stats.") => stats::handle(call, m, params),
        m if m.starts_with("fs.") => fs::handle(call, m, params),
        m if m.starts_with("proc.") => proc::handle(call, m, params),
        m if m.starts_with("pty.") => pty::handle(call, m, params),
        m if m.starts_with("cred.") => cred::handle(call, m, params),
        m => Err(RpcError::new(ErrorCode::Unsupported, format!("unknown method {m}"))),
    }
}
