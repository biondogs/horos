//! Protocol v1 (spec 8.1): framing, message envelopes, error codes.
//!
//! Frame: `u32 BE length | u8 kind | u32 BE stream | payload`, where length covers kind + stream + payload.
//! The payload of one frame is at most [`MAX_PAYLOAD`] bytes; a larger declared length closes the connection.

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fmt;
use std::io::{self, Read, Write};

pub const PROTOCOL: u32 = 1;
/// Largest payload a single frame may carry (1 MiB).
pub const MAX_PAYLOAD: usize = 1 << 20;
const KIND_AND_STREAM: usize = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Json,
    Data,
    End,
}

impl Kind {
    fn code(self) -> u8 {
        match self {
            Kind::Json => 0,
            Kind::Data => 1,
            Kind::End => 2,
        }
    }

    fn parse(code: u8) -> Option<Kind> {
        match code {
            0 => Some(Kind::Json),
            1 => Some(Kind::Data),
            2 => Some(Kind::End),
            _ => None,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Frame {
    pub kind: Kind,
    pub stream: u32,
    pub payload: Vec<u8>,
}

#[derive(Debug)]
pub enum FrameError {
    Io(io::Error),
    /// Declared length exceeds the frame limit; the payload was not read.
    TooLarge(u32),
    /// Declared length is shorter than the kind + stream header.
    Short(u32),
    BadKind(u8),
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FrameError::Io(e) => write!(f, "io: {e}"),
            FrameError::TooLarge(n) => write!(f, "frame length {n} exceeds the 1 MiB payload limit"),
            FrameError::Short(n) => write!(f, "frame length {n} is shorter than its header"),
            FrameError::BadKind(k) => write!(f, "unknown frame kind {k}"),
        }
    }
}

impl std::error::Error for FrameError {}

impl From<io::Error> for FrameError {
    fn from(e: io::Error) -> Self {
        FrameError::Io(e)
    }
}

/// Reads one frame. `Ok(None)` is a clean end of input before any byte of a new frame.
pub fn read_frame(r: &mut impl Read) -> Result<Option<Frame>, FrameError> {
    let mut len = [0u8; 4];
    let first = loop {
        match r.read(&mut len) {
            Ok(n) => break n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
    };
    if first == 0 {
        return Ok(None);
    }
    r.read_exact(&mut len[first..])?;
    let length = u32::from_be_bytes(len);
    if (length as usize) < KIND_AND_STREAM {
        return Err(FrameError::Short(length));
    }
    if length as usize > MAX_PAYLOAD + KIND_AND_STREAM {
        return Err(FrameError::TooLarge(length));
    }
    let mut head = [0u8; KIND_AND_STREAM];
    r.read_exact(&mut head)?;
    let kind = Kind::parse(head[0]).ok_or(FrameError::BadKind(head[0]))?;
    let stream = u32::from_be_bytes([head[1], head[2], head[3], head[4]]);
    let mut payload = vec![0u8; length as usize - KIND_AND_STREAM];
    r.read_exact(&mut payload)?;
    Ok(Some(Frame { kind, stream, payload }))
}

/// Writes one frame with a single `write_all`, so writers sharing a stream under a lock never interleave.
pub fn write_frame(w: &mut impl Write, kind: Kind, stream: u32, payload: &[u8]) -> io::Result<()> {
    if payload.len() > MAX_PAYLOAD {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "frame payload over 1 MiB"));
    }
    let length = (payload.len() + KIND_AND_STREAM) as u32;
    let mut buf = Vec::with_capacity(4 + length as usize);
    buf.extend_from_slice(&length.to_be_bytes());
    buf.push(kind.code());
    buf.extend_from_slice(&stream.to_be_bytes());
    buf.extend_from_slice(payload);
    w.write_all(&buf)?;
    w.flush()
}

pub fn write_json(w: &mut impl Write, msg: &Value) -> io::Result<()> {
    write_frame(w, Kind::Json, 0, &serde_json::to_vec(msg).map_err(io::Error::other)?)
}

/// Sends `bytes` as data frames on `stream` (1 MiB chunks), then the end-of-stream frame.
pub fn write_stream(w: &mut impl Write, stream: u32, bytes: &[u8]) -> io::Result<()> {
    for chunk in bytes.chunks(MAX_PAYLOAD) {
        write_frame(w, Kind::Data, stream, chunk)?;
    }
    write_frame(w, Kind::End, stream, &[])
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CallerKind {
    /// The least privileged kind; a request without a caller is treated as an agent.
    #[default]
    Agent,
    Operator,
    Gateway,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Caller {
    pub kind: CallerKind,
    pub profile: String,
    pub session: String,
    pub tool: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Ctx {
    pub request_id: String,
    pub caller: Caller,
}

#[derive(Debug, Deserialize)]
pub struct Request {
    pub id: Value,
    pub method: String,
    #[serde(default)]
    pub params: Value,
    #[serde(default)]
    pub ctx: Ctx,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    PolicyDenied,
    NotFound,
    Timeout,
    TooLarge,
    Conflict,
    UnmarkedLine,
    Unsupported,
    Busy,
    Internal,
    InvalidParams,
}

#[derive(Debug, Serialize)]
pub struct RpcError {
    pub code: ErrorCode,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

impl RpcError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        RpcError { code, message: message.into(), data: None }
    }

    pub fn with_data(mut self, data: Value) -> Self {
        self.data = Some(data);
        self
    }

    /// `policy_denied` carrying the rule that refused the call.
    pub fn denied(rule: impl Into<String>) -> Self {
        let rule = rule.into();
        RpcError::new(ErrorCode::PolicyDenied, format!("denied by policy rule {rule}")).with_data(json!({"rule": rule}))
    }

    pub fn invalid(message: impl Into<String>) -> Self {
        RpcError::new(ErrorCode::InvalidParams, message)
    }

    /// The policy rule of a `policy_denied` error, for the log's `decision` field.
    pub fn denied_rule(&self) -> Option<&str> {
        match self.code {
            ErrorCode::PolicyDenied => self.data.as_ref()?.get("rule")?.as_str(),
            _ => None,
        }
    }
}

impl From<io::Error> for RpcError {
    fn from(e: io::Error) -> Self {
        let code = match e.kind() {
            io::ErrorKind::NotFound => ErrorCode::NotFound,
            io::ErrorKind::AlreadyExists => ErrorCode::Conflict,
            _ => ErrorCode::Internal,
        };
        RpcError::new(code, e.to_string())
    }
}

pub type RpcResult = Result<Value, RpcError>;

/// Parses method params into their typed form; a missing `params` reads as `{}`.
pub fn parse_params<T: DeserializeOwned>(params: Value) -> Result<T, RpcError> {
    let params = if params.is_null() { json!({}) } else { params };
    serde_json::from_value(params).map_err(|e| RpcError::invalid(format!("bad params: {e}")))
}

pub fn response(id: &Value, outcome: &RpcResult) -> Value {
    match outcome {
        Ok(result) => json!({"id": id, "result": result}),
        Err(error) => json!({"id": id, "error": error}),
    }
}

pub fn event(name: &str, params: Value) -> Value {
    json!({"event": name, "params": params})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_length_is_rejected() {
        let bytes = [0u8, 0, 0, 2, 0, 0];
        assert!(matches!(read_frame(&mut &bytes[..]), Err(FrameError::Short(2))));
    }

    #[test]
    fn unknown_kind_is_rejected() {
        let bytes = [0u8, 0, 0, 5, 9, 0, 0, 0, 0];
        assert!(matches!(read_frame(&mut &bytes[..]), Err(FrameError::BadKind(9))));
    }
}
