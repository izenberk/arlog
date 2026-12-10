use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::core::domain::{
    MAX_RELAY_HTTP_HEADER_BYTES, MAX_RELAY_HTTP_HEADERS, MAX_RELAY_META_JSON_BYTES,
    MAX_RELAY_METHOD_BYTES, MAX_RELAY_PATH_BYTES, MAX_RELAY_SNAPSHOT_BYTES,
    RELAY_PROTOCOL_VERSION_V1, RelayActorKind, RelayAuthEnvelope, validate_machine_id,
    validate_workspace_id,
};
use crate::error::ArlogError;

pub const HEADER_PROTOCOL: &str = "X-Arlog-Protocol";
pub const HEADER_ACTOR: &str = "X-Arlog-Actor";
pub const HEADER_WORKSPACE: &str = "X-Arlog-Workspace";
pub const HEADER_MACHINE: &str = "X-Arlog-Machine";
pub const HEADER_KEY_ID: &str = "X-Arlog-Key-Id";
pub const HEADER_TIMESTAMP: &str = "X-Arlog-Timestamp";
pub const HEADER_SEQ: &str = "X-Arlog-Seq";
pub const HEADER_BODY_SHA: &str = "X-Arlog-Body-Sha";
pub const HEADER_SIGNATURE: &str = "X-Arlog-Signature";
pub const HEADER_SNAPSHOT_SEQ: &str = "X-Arlog-Snapshot-Seq";
pub const HEADER_BUNDLE_ID: &str = "X-Arlog-Bundle-Id";

const MAX_INITIAL_BODY_ALLOC: usize = 64 * 1024;
const BODY_IO_CHUNK_BYTES: usize = 16 * 1024;
const HEADER_READ_CHUNK_BYTES: usize = 2_048;
const IO_POLL_SLICE: Duration = Duration::from_millis(200);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayRoute {
    Health,
    Admin {
        workspace_id: String,
    },
    PushSnapshot {
        workspace_id: String,
        machine_id: String,
    },
    Slots {
        workspace_id: String,
    },
    PullSnapshot {
        workspace_id: String,
        machine_id: String,
    },
    Events {
        workspace_id: String,
    },
}

impl RelayRoute {
    pub fn workspace_id(&self) -> Option<&str> {
        match self {
            Self::Health => None,
            Self::Admin { workspace_id }
            | Self::PushSnapshot { workspace_id, .. }
            | Self::Slots { workspace_id }
            | Self::PullSnapshot { workspace_id, .. }
            | Self::Events { workspace_id } => Some(workspace_id),
        }
    }

    pub fn requires_seq(&self) -> bool {
        matches!(self, Self::Admin { .. } | Self::PushSnapshot { .. })
    }
}

#[derive(Debug, Clone)]
pub struct ParsedHead {
    pub route: RelayRoute,
    pub path: String,
    pub auth: Option<RelayAuthEnvelope>,
    pub content_length: usize,
    pub leftover: Vec<u8>,
}

#[derive(Debug)]
pub enum HttpReadError {
    Http(RelayHttpError),
    Shutdown,
}

impl From<RelayHttpError> for HttpReadError {
    fn from(value: RelayHttpError) -> Self {
        Self::Http(value)
    }
}

#[derive(Debug, Clone)]
pub struct RelayHttpError {
    pub status: u16,
    pub reason: &'static str,
    pub code: &'static str,
    pub message: String,
}

impl RelayHttpError {
    pub fn new(
        status: u16,
        reason: &'static str,
        code: &'static str,
        message: impl Into<String>,
    ) -> Self {
        Self {
            status,
            reason,
            code,
            message: message.into(),
        }
    }

    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(400, "Bad Request", "INVALID_REQUEST", message)
    }

    pub fn unauthorized(message: impl Into<String>) -> Self {
        Self::new(401, "Unauthorized", "UNAUTHORIZED", message)
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(403, "Forbidden", "FORBIDDEN", message)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(404, "Not Found", "NOT_FOUND", message)
    }

    pub fn method_not_allowed(message: impl Into<String>) -> Self {
        Self::new(405, "Method Not Allowed", "METHOD_NOT_ALLOWED", message)
    }

    pub fn timeout(message: impl Into<String>) -> Self {
        Self::new(408, "Request Timeout", "REQUEST_TIMEOUT", message)
    }

    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new(409, "Conflict", "CONFLICT", message)
    }

    pub fn length_required(message: impl Into<String>) -> Self {
        Self::new(411, "Length Required", "LENGTH_REQUIRED", message)
    }

    pub fn payload_too_large(message: impl Into<String>) -> Self {
        Self::new(413, "Payload Too Large", "PAYLOAD_TOO_LARGE", message)
    }

    pub fn expectation_failed(message: impl Into<String>) -> Self {
        Self::new(417, "Expectation Failed", "EXPECTATION_FAILED", message)
    }

    pub fn unprocessable(message: impl Into<String>) -> Self {
        Self::new(422, "Unprocessable Entity", "LIMIT_EXCEEDED", message)
    }

    pub fn headers_too_large(message: impl Into<String>) -> Self {
        Self::new(
            431,
            "Request Header Fields Too Large",
            "HEADERS_TOO_LARGE",
            message,
        )
    }

    pub fn not_implemented(message: impl Into<String>) -> Self {
        Self::new(501, "Not Implemented", "NOT_IMPLEMENTED", message)
    }

    pub fn service_unavailable(message: impl Into<String>) -> Self {
        Self::new(503, "Service Unavailable", "CAPACITY_EXCEEDED", message)
    }

    pub fn insufficient_storage(message: impl Into<String>) -> Self {
        Self::new(507, "Insufficient Storage", "QUOTA_EXCEEDED", message)
    }

    pub fn internal_error() -> Self {
        Self::new(
            500,
            "Internal Server Error",
            "INTERNAL_ERROR",
            "internal relay server error",
        )
    }

    pub fn from_arlog_error(err: &ArlogError) -> Self {
        match err {
            ArlogError::InvalidInput { field, reason } => {
                Self::bad_request(format!("invalid `{field}`: {reason}"))
            }
            ArlogError::Serialization { context, .. } => {
                if context.starts_with("read relay") {
                    Self::internal_error()
                } else {
                    Self::bad_request(format!("malformed JSON in {context}"))
                }
            }
            ArlogError::SyncBundleInvalid { reason } => {
                Self::bad_request(format!("invalid sync bundle: {reason}"))
            }
            ArlogError::UnsupportedSchemaVersion { found, expected } => Self::bad_request(format!(
                "unsupported schema version {found} (expected {expected})"
            )),
            ArlogError::RelayUnauthorized { reason } => Self::unauthorized(reason.clone()),
            ArlogError::SignatureVerificationFailed { reason, .. } => {
                Self::unauthorized(format!("signature verification failed: {reason}"))
            }
            ArlogError::RelayReplayRejected { reason } => {
                Self::new(401, "Unauthorized", "REPLAY_REJECTED", reason.clone())
            }
            ArlogError::RelayForbidden { reason } => Self::forbidden(reason.clone()),
            ArlogError::RelayNotFound { resource } => {
                // Defense-in-depth: never leak host filesystem paths in 404 responses.
                if is_safe_logical_resource(resource) {
                    Self::not_found(format!("{resource} not found"))
                } else {
                    Self::not_found("requested relay resource not found")
                }
            }
            ArlogError::MachineNotFound { machine_id } => {
                Self::not_found(format!("machine `{machine_id}` not found"))
            }
            ArlogError::RelayConflict { reason } => Self::conflict(reason.clone()),
            ArlogError::MachineAlreadyRevoked { machine_id } => {
                Self::conflict(format!("machine `{machine_id}` is already revoked"))
            }
            ArlogError::PayloadLimitExceeded {
                size_bytes,
                max_bytes,
            } => Self::payload_too_large(format!(
                "payload size {size_bytes} exceeds maximum of {max_bytes} bytes"
            )),
            ArlogError::MachineLimitExceeded { max } => {
                Self::unprocessable(format!("enrolled machine limit of {max} exceeded"))
            }
            ArlogError::RelayWorkspaceLimitExceeded { max } => {
                Self::unprocessable(format!("workspace limit of {max} exceeded"))
            }
            ArlogError::RelayQuotaExceeded {
                used_bytes,
                incoming_bytes,
                quota_bytes,
            } => Self::insufficient_storage(format!(
                "relay quota exceeded ({used_bytes} + {incoming_bytes} > {quota_bytes} bytes)"
            )),
            ArlogError::CorruptLedger { .. } | ArlogError::Io { .. } => Self::internal_error(),
            _ => Self::internal_error(),
        }
    }
}

fn is_safe_logical_resource(resource: &str) -> bool {
    !resource.contains('\\')
        && !resource.contains("..")
        && (resource.starts_with("workspace `") || resource.starts_with("snapshot slot `"))
}

#[derive(Serialize)]
struct ErrorBody<'a> {
    code: &'a str,
    message: &'a str,
}

/// Format flat `X-Arlog-*` HTTP headers for a signed `RelayAuthEnvelope`.
pub fn format_auth_headers(auth: &RelayAuthEnvelope) -> Vec<(&'static str, String)> {
    let mut headers = Vec::with_capacity(9);
    headers.push((HEADER_PROTOCOL, auth.protocol_version.to_string()));
    headers.push((HEADER_ACTOR, auth.actor_kind.as_str().to_owned()));
    headers.push((HEADER_WORKSPACE, auth.workspace_id.clone()));
    if let Some(mid) = &auth.machine_id {
        headers.push((HEADER_MACHINE, mid.clone()));
    }
    headers.push((HEADER_KEY_ID, auth.key_id.clone()));
    headers.push((HEADER_TIMESTAMP, auth.timestamp_unix.to_string()));
    if let Some(seq) = auth.seq {
        headers.push((HEADER_SEQ, seq.to_string()));
    }
    headers.push((HEADER_BODY_SHA, auth.body_blake3_hex.clone()));
    headers.push((HEADER_SIGNATURE, auth.signature_b64.clone()));
    headers
}

/// Read and strictly parse the HTTP/1.1 request line, headers, route, and auth envelope
/// before allocating or reading the request body, polling `stop` cooperatively.
pub fn read_and_parse_head(
    stream: &mut TcpStream,
    deadline: Option<Instant>,
    stop: &AtomicBool,
) -> Result<ParsedHead, HttpReadError> {
    let mut buf = Vec::with_capacity(1_024);
    let mut chunk = [0u8; HEADER_READ_CHUNK_BYTES];
    let max_scan = MAX_RELAY_HTTP_HEADER_BYTES.saturating_add(1);

    let header_end = loop {
        if stop.load(Ordering::Acquire) {
            return Err(HttpReadError::Shutdown);
        }
        if let Some(end) = find_header_end(&buf) {
            if end > MAX_RELAY_HTTP_HEADER_BYTES {
                return Err(RelayHttpError::headers_too_large(
                    "HTTP header section exceeds 8192 bytes",
                )
                .into());
            }
            break end;
        }
        if buf.len() >= MAX_RELAY_HTTP_HEADER_BYTES {
            return Err(RelayHttpError::headers_too_large(
                "HTTP header section exceeds 8192 bytes",
            )
            .into());
        }
        let slice_timeout = next_poll_slice(deadline)?;
        stream
            .set_read_timeout(Some(slice_timeout))
            .map_err(|_| RelayHttpError::internal_error())?;

        let read_cap = max_scan.saturating_sub(buf.len()).min(chunk.len());
        let Some(slice) = chunk.get_mut(..read_cap) else {
            return Err(RelayHttpError::internal_error().into());
        };
        match stream.read(slice) {
            Ok(0) => {
                return Err(RelayHttpError::bad_request(
                    "connection closed before complete HTTP headers",
                )
                .into());
            }
            Ok(n) => {
                if let Some(read_bytes) = slice.get(..n) {
                    buf.extend_from_slice(read_bytes);
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err)
                if err.kind() == io::ErrorKind::TimedOut
                    || err.kind() == io::ErrorKind::WouldBlock =>
            {
                if stop.load(Ordering::Acquire) {
                    return Err(HttpReadError::Shutdown);
                }
                if deadline_expired(deadline) {
                    return Err(
                        RelayHttpError::timeout("timed out reading HTTP request headers").into(),
                    );
                }
                continue;
            }
            Err(_) => {
                return Err(
                    RelayHttpError::bad_request("failed to read HTTP request headers").into(),
                );
            }
        }
    };

    let header_bytes = buf
        .get(..header_end.saturating_sub(4))
        .ok_or_else(|| RelayHttpError::bad_request("malformed HTTP header framing"))?;
    let leftover = buf.get(header_end..).unwrap_or(&[]).to_vec();

    let header_str = std::str::from_utf8(header_bytes)
        .map_err(|_| RelayHttpError::bad_request("HTTP headers must be valid ASCII/UTF-8"))?;

    let mut lines = header_str.split("\r\n");
    let req_line = lines
        .next()
        .ok_or_else(|| RelayHttpError::bad_request("missing HTTP request line"))?;
    let (method, path) = parse_request_line(req_line)?;
    let headers = parse_headers(lines)?;

    let route = parse_route(&method, &path)?;
    let content_length = validate_content_length(&route, headers.get("content-length"))?;

    if leftover.len() > content_length {
        return Err(
            RelayHttpError::bad_request("unexpected trailing bytes beyond Content-Length").into(),
        );
    }

    let auth = match &route {
        RelayRoute::Health => None,
        _ => Some(parse_auth_headers(&method, &path, &route, &headers)?),
    };

    Ok(ParsedHead {
        route,
        path,
        auth,
        content_length,
        leftover,
    })
}

/// Progressively read exactly `content_length` bytes with bounded initial capacity,
/// overall deadline enforcement, and cooperative `stop` polling.
pub fn read_bounded_body(
    stream: &mut TcpStream,
    content_length: usize,
    leftover: Vec<u8>,
    deadline: Option<Instant>,
    stop: &AtomicBool,
) -> Result<Vec<u8>, HttpReadError> {
    if leftover.len() > content_length {
        return Err(RelayHttpError::bad_request("trailing bytes exceed Content-Length").into());
    }
    if content_length == 0 {
        return Ok(Vec::new());
    }
    let mut body = Vec::with_capacity(content_length.min(MAX_INITIAL_BODY_ALLOC));
    body.extend_from_slice(&leftover);

    let mut chunk = [0u8; BODY_IO_CHUNK_BYTES];
    while body.len() < content_length {
        if stop.load(Ordering::Acquire) {
            return Err(HttpReadError::Shutdown);
        }
        let slice_timeout = next_poll_slice(deadline)?;
        stream
            .set_read_timeout(Some(slice_timeout))
            .map_err(|_| RelayHttpError::internal_error())?;

        let need = content_length.saturating_sub(body.len()).min(chunk.len());
        let Some(slice) = chunk.get_mut(..need) else {
            return Err(RelayHttpError::internal_error().into());
        };
        match stream.read(slice) {
            Ok(0) => {
                return Err(RelayHttpError::bad_request(
                    "unexpected EOF before Content-Length bytes received",
                )
                .into());
            }
            Ok(n) => {
                if let Some(read_bytes) = slice.get(..n) {
                    body.extend_from_slice(read_bytes);
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err)
                if err.kind() == io::ErrorKind::TimedOut
                    || err.kind() == io::ErrorKind::WouldBlock =>
            {
                if stop.load(Ordering::Acquire) {
                    return Err(HttpReadError::Shutdown);
                }
                if deadline_expired(deadline) {
                    return Err(
                        RelayHttpError::timeout("timed out reading HTTP request body").into(),
                    );
                }
                continue;
            }
            Err(_) => {
                return Err(RelayHttpError::bad_request("failed to read HTTP request body").into());
            }
        }
    }
    Ok(body)
}

/// Chunked writer enforcing an overall transfer deadline and cooperative `stop` abort
/// so slow-reading clients can never reset `SO_SNDTIMEO` indefinitely.
pub fn write_all_bounded(
    stream: &mut TcpStream,
    bytes: &[u8],
    deadline: Option<Instant>,
    stop: &AtomicBool,
) -> io::Result<()> {
    let mut offset = 0usize;
    while offset < bytes.len() {
        if stop.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "relay server shutting down",
            ));
        }
        let slice_timeout = match deadline {
            Some(dl) => match dl.checked_duration_since(Instant::now()) {
                Some(rem) if !rem.is_zero() => rem.min(IO_POLL_SLICE),
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "HTTP response write deadline exceeded",
                    ));
                }
            },
            None => IO_POLL_SLICE,
        };
        stream.set_write_timeout(Some(slice_timeout))?;

        let end = offset.saturating_add(BODY_IO_CHUNK_BYTES).min(bytes.len());
        let Some(chunk) = bytes.get(offset..end) else {
            return Err(io::Error::other("write slice out of bounds"));
        };
        match stream.write(chunk) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write response bytes",
                ));
            }
            Ok(n) => {
                offset = offset.saturating_add(n);
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err)
                if err.kind() == io::ErrorKind::TimedOut
                    || err.kind() == io::ErrorKind::WouldBlock =>
            {
                if stop.load(Ordering::Acquire) {
                    return Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "relay server shutting down",
                    ));
                }
                if deadline_expired(deadline) {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "HTTP response write deadline exceeded",
                    ));
                }
                continue;
            }
            Err(err) => return Err(err),
        }
    }
    stream.flush()
}

pub fn write_json_response<T: Serialize>(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    payload: &T,
    deadline: Option<Instant>,
    stop: &AtomicBool,
) -> io::Result<()> {
    let body = serde_json::to_vec(payload)
        .unwrap_or_else(|_| b"{\"code\":\"INTERNAL_ERROR\",\"message\":\"encode error\"}".to_vec());
    write_raw_response(
        stream,
        status,
        reason,
        "application/json",
        &[],
        &body,
        deadline,
        stop,
    )
}

pub fn write_error_response(
    stream: &mut TcpStream,
    err: &RelayHttpError,
    deadline: Option<Instant>,
    stop: &AtomicBool,
) -> io::Result<()> {
    let body = ErrorBody {
        code: err.code,
        message: &err.message,
    };
    write_json_response(stream, err.status, err.reason, &body, deadline, stop)
}

#[allow(clippy::too_many_arguments)]
pub fn write_raw_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
    deadline: Option<Instant>,
    stop: &AtomicBool,
) -> io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         Cache-Control: no-store\r\n\
         X-Arlog-Protocol: {RELAY_PROTOCOL_VERSION_V1}\r\n",
        body.len()
    );
    for (name, val) in extra_headers {
        head.push_str(name);
        head.push_str(": ");
        head.push_str(val);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    write_all_bounded(stream, head.as_bytes(), deadline, stop)?;
    if !body.is_empty() {
        write_all_bounded(stream, body, deadline, stop)?;
    }
    Ok(())
}

pub fn write_sse_headers(
    stream: &mut TcpStream,
    deadline: Option<Instant>,
    stop: &AtomicBool,
) -> io::Result<()> {
    let head = format!(
        "HTTP/1.1 200 OK\r\n\
         Content-Type: text/event-stream\r\n\
         Cache-Control: no-cache\r\n\
         Connection: close\r\n\
         X-Arlog-Protocol: {RELAY_PROTOCOL_VERSION_V1}\r\n\r\n\
         : connected\n\n"
    );
    write_all_bounded(stream, head.as_bytes(), deadline, stop)
}

pub const STATIC_503_BODY: &str =
    "{\"code\":\"CAPACITY_EXCEEDED\",\"message\":\"relay connection limit reached\"}";

pub const STATIC_503_RESPONSE: &[u8] = concat!(
    "HTTP/1.1 503 Service Unavailable\r\n",
    "Content-Type: application/json\r\n",
    "Content-Length: 71\r\n",
    "Connection: close\r\n",
    "Cache-Control: no-store\r\n",
    "X-Arlog-Protocol: 1\r\n\r\n",
    "{\"code\":\"CAPACITY_EXCEEDED\",\"message\":\"relay connection limit reached\"}"
)
.as_bytes();

fn deadline_expired(deadline: Option<Instant>) -> bool {
    deadline.is_some_and(|dl| Instant::now() >= dl)
}

fn next_poll_slice(deadline: Option<Instant>) -> Result<Duration, RelayHttpError> {
    match deadline {
        Some(dl) => match dl.checked_duration_since(Instant::now()) {
            Some(rem) if !rem.is_zero() => Ok(rem.min(IO_POLL_SLICE)),
            _ => Err(RelayHttpError::timeout("HTTP request deadline exceeded")),
        },
        None => Ok(IO_POLL_SLICE),
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| pos.saturating_add(4))
}

fn parse_request_line(line: &str) -> Result<(String, String), RelayHttpError> {
    if line.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return Err(RelayHttpError::bad_request(
            "bare control character in HTTP request line",
        ));
    }
    let mut parts = line.split(' ');
    let method = parts
        .next()
        .ok_or_else(|| RelayHttpError::bad_request("missing HTTP method"))?;
    let path = parts
        .next()
        .ok_or_else(|| RelayHttpError::bad_request("missing HTTP request target"))?;
    let version = parts
        .next()
        .ok_or_else(|| RelayHttpError::bad_request("missing HTTP version"))?;
    if parts.next().is_some() {
        return Err(RelayHttpError::bad_request(
            "unexpected extra tokens in HTTP request line",
        ));
    }
    if version != "HTTP/1.1" {
        return Err(RelayHttpError::bad_request("only HTTP/1.1 is supported"));
    }
    if method.is_empty()
        || method.len() > MAX_RELAY_METHOD_BYTES
        || !method.bytes().all(|b| b.is_ascii_uppercase())
    {
        return Err(RelayHttpError::bad_request("invalid HTTP method"));
    }
    if path.is_empty()
        || path.len() > MAX_RELAY_PATH_BYTES
        || !path.starts_with('/')
        || path
            .bytes()
            .any(|b| !b.is_ascii_graphic() || b == b'?' || b == b'#')
        || path.contains("//")
        || path.contains("..")
    {
        return Err(RelayHttpError::bad_request("invalid HTTP request path"));
    }
    Ok((method.to_owned(), path.to_owned()))
}

fn parse_headers<'a>(
    lines: impl Iterator<Item = &'a str>,
) -> Result<BTreeMap<String, String>, RelayHttpError> {
    let mut headers = BTreeMap::new();
    let mut count = 0usize;
    let mut seen_transfer_encoding = 0usize;
    let mut seen_expect = 0usize;

    for line in lines {
        count = count.saturating_add(1);
        if count > MAX_RELAY_HTTP_HEADERS {
            return Err(RelayHttpError::headers_too_large(
                "HTTP header count exceeds limit of 32",
            ));
        }
        if line.is_empty()
            || line.starts_with(' ')
            || line.starts_with('\t')
            || line.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
        {
            return Err(RelayHttpError::bad_request("malformed HTTP header line"));
        }
        let Some((raw_name, raw_val)) = line.split_once(':') else {
            return Err(RelayHttpError::bad_request(
                "HTTP header missing `:` separator",
            ));
        };
        if raw_name.is_empty() || !raw_name.bytes().all(is_http_token_byte) {
            return Err(RelayHttpError::bad_request("invalid HTTP header name"));
        }
        let val = raw_val.trim_matches(|c| c == ' ' || c == '\t');
        if val
            .bytes()
            .any(|b| !(b == b'\t' || (0x20..=0x7E).contains(&b)))
        {
            return Err(RelayHttpError::bad_request(
                "HTTP header value contains invalid control characters",
            ));
        }
        let name = raw_name.to_ascii_lowercase();
        if name == "transfer-encoding" {
            seen_transfer_encoding = seen_transfer_encoding.saturating_add(1);
            if seen_transfer_encoding > 1 {
                return Err(RelayHttpError::bad_request(
                    "duplicate critical HTTP header `transfer-encoding`",
                ));
            }
            continue;
        }
        if name == "expect" {
            seen_expect = seen_expect.saturating_add(1);
            if seen_expect > 1 {
                return Err(RelayHttpError::bad_request(
                    "duplicate critical HTTP header `expect`",
                ));
            }
            continue;
        }
        let is_critical =
            matches!(name.as_str(), "host" | "content-length") || name.starts_with("x-arlog-");
        if is_critical && headers.contains_key(&name) {
            return Err(RelayHttpError::bad_request(format!(
                "duplicate critical HTTP header `{name}`"
            )));
        }
        headers.entry(name).or_insert_with(|| val.to_owned());
    }

    if seen_transfer_encoding > 0 {
        return Err(RelayHttpError::not_implemented(
            "Transfer-Encoding is not supported",
        ));
    }
    if seen_expect > 0 {
        return Err(RelayHttpError::expectation_failed(
            "Expect header is not supported",
        ));
    }

    match headers.get("host") {
        Some(h) if !h.is_empty() => {}
        _ => {
            return Err(RelayHttpError::bad_request(
                "missing or empty HTTP/1.1 Host header",
            ));
        }
    }

    Ok(headers)
}

fn is_http_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn parse_route(method: &str, path: &str) -> Result<RelayRoute, RelayHttpError> {
    if path == "/v1/health" {
        return if method == "GET" {
            Ok(RelayRoute::Health)
        } else {
            Err(RelayHttpError::method_not_allowed(
                "`/v1/health` supports GET only",
            ))
        };
    }

    let Some(rest) = path.strip_prefix("/v1/workspaces/") else {
        return Err(RelayHttpError::not_found("unknown relay route"));
    };
    let mut segs = rest.split('/');
    let Some(ws) = segs.next() else {
        return Err(RelayHttpError::not_found("unknown relay route"));
    };
    let Some(resource) = segs.next() else {
        return Err(RelayHttpError::not_found("unknown relay route"));
    };

    match (resource, segs.next(), segs.next()) {
        ("admin", None, None) => {
            validate_workspace_id(ws).map_err(|e| RelayHttpError::from_arlog_error(&e))?;
            if method == "POST" {
                Ok(RelayRoute::Admin {
                    workspace_id: ws.to_owned(),
                })
            } else {
                Err(RelayHttpError::method_not_allowed(
                    "admin endpoint supports POST only",
                ))
            }
        }
        ("slots", None, None) => {
            validate_workspace_id(ws).map_err(|e| RelayHttpError::from_arlog_error(&e))?;
            if method == "GET" {
                Ok(RelayRoute::Slots {
                    workspace_id: ws.to_owned(),
                })
            } else {
                Err(RelayHttpError::method_not_allowed(
                    "slots endpoint supports GET only",
                ))
            }
        }
        ("events", None, None) => {
            validate_workspace_id(ws).map_err(|e| RelayHttpError::from_arlog_error(&e))?;
            if method == "GET" {
                Ok(RelayRoute::Events {
                    workspace_id: ws.to_owned(),
                })
            } else {
                Err(RelayHttpError::method_not_allowed(
                    "events endpoint supports GET only",
                ))
            }
        }
        ("snapshots", Some(mid), None) => {
            validate_workspace_id(ws).map_err(|e| RelayHttpError::from_arlog_error(&e))?;
            validate_machine_id(mid).map_err(|e| RelayHttpError::from_arlog_error(&e))?;
            match method {
                "PUT" => Ok(RelayRoute::PushSnapshot {
                    workspace_id: ws.to_owned(),
                    machine_id: mid.to_owned(),
                }),
                "GET" => Ok(RelayRoute::PullSnapshot {
                    workspace_id: ws.to_owned(),
                    machine_id: mid.to_owned(),
                }),
                _ => Err(RelayHttpError::method_not_allowed(
                    "snapshot endpoint supports GET and PUT only",
                )),
            }
        }
        _ => Err(RelayHttpError::not_found("unknown relay route")),
    }
}

fn validate_content_length(
    route: &RelayRoute,
    raw: Option<&String>,
) -> Result<usize, RelayHttpError> {
    let parsed = match raw {
        None => None,
        Some(s) => {
            if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
                return Err(RelayHttpError::bad_request(
                    "Content-Length must be a non-negative integer",
                ));
            }
            match s.parse::<usize>() {
                Ok(n) => Some(n),
                Err(_) => {
                    return Err(RelayHttpError::payload_too_large(
                        "Content-Length exceeds maximum supported payload size",
                    ));
                }
            }
        }
    };

    match route {
        RelayRoute::Health
        | RelayRoute::Slots { .. }
        | RelayRoute::PullSnapshot { .. }
        | RelayRoute::Events { .. } => match parsed {
            None | Some(0) => Ok(0),
            Some(_) => Err(RelayHttpError::bad_request(
                "GET requests must not include a request body",
            )),
        },
        RelayRoute::Admin { .. } => {
            let max_admin = usize::try_from(MAX_RELAY_META_JSON_BYTES).unwrap_or(usize::MAX);
            match parsed {
                None => Err(RelayHttpError::length_required(
                    "Content-Length is required for admin POST",
                )),
                Some(0) => Err(RelayHttpError::bad_request(
                    "admin POST body must not be empty",
                )),
                Some(n) if n > max_admin => Err(RelayHttpError::payload_too_large(format!(
                    "admin body size {n} exceeds limit of {max_admin} bytes"
                ))),
                Some(n) => Ok(n),
            }
        }
        RelayRoute::PushSnapshot { .. } => match parsed {
            None => Err(RelayHttpError::length_required(
                "Content-Length is required for snapshot PUT",
            )),
            Some(0) => Err(RelayHttpError::bad_request(
                "snapshot PUT body must not be empty",
            )),
            Some(n) if n > MAX_RELAY_SNAPSHOT_BYTES => Err(RelayHttpError::payload_too_large(
                format!("snapshot size {n} exceeds limit of {MAX_RELAY_SNAPSHOT_BYTES} bytes"),
            )),
            Some(n) => Ok(n),
        },
    }
}

fn parse_auth_headers(
    method: &str,
    path: &str,
    route: &RelayRoute,
    headers: &BTreeMap<String, String>,
) -> Result<RelayAuthEnvelope, RelayHttpError> {
    let route_ws = route
        .workspace_id()
        .ok_or_else(RelayHttpError::internal_error)?;

    let protocol_raw = req_header(headers, "x-arlog-protocol")?;
    let protocol_version = parse_strict_u16(protocol_raw, "X-Arlog-Protocol")?;

    let actor_raw = req_header(headers, "x-arlog-actor")?;
    let actor_kind = RelayActorKind::parse(actor_raw)
        .map_err(|_| RelayHttpError::unauthorized("invalid X-Arlog-Actor header"))?;

    let workspace_id = req_header(headers, "x-arlog-workspace")?;
    if workspace_id != route_ws {
        return Err(RelayHttpError::unauthorized(
            "X-Arlog-Workspace does not match request path workspace",
        ));
    }

    let machine_id = headers.get("x-arlog-machine").cloned();
    let key_id = req_header(headers, "x-arlog-key-id")?;
    let ts_raw = req_header(headers, "x-arlog-timestamp")?;
    let timestamp_unix = parse_strict_u64(ts_raw, "X-Arlog-Timestamp")?;

    let seq = match (route.requires_seq(), headers.get("x-arlog-seq")) {
        (true, Some(raw)) => Some(parse_strict_u64(raw, "X-Arlog-Seq")?),
        (true, None) => {
            return Err(RelayHttpError::unauthorized(
                "missing required X-Arlog-Seq header",
            ));
        }
        (false, None) => None,
        (false, Some(_)) => {
            return Err(RelayHttpError::unauthorized(
                "X-Arlog-Seq must be omitted on GET requests",
            ));
        }
    };

    let body_blake3_hex = req_header(headers, "x-arlog-body-sha")?;
    let signature_b64 = req_header(headers, "x-arlog-signature")?;

    let env = RelayAuthEnvelope {
        protocol_version,
        method: method.to_owned(),
        path: path.to_owned(),
        actor_kind,
        workspace_id: workspace_id.to_owned(),
        machine_id,
        key_id: key_id.to_owned(),
        timestamp_unix,
        seq,
        body_blake3_hex: body_blake3_hex.to_owned(),
        signature_b64: signature_b64.to_owned(),
    };
    env.validate()
        .map_err(|err| RelayHttpError::unauthorized(format!("invalid auth headers: {err}")))?;
    Ok(env)
}

fn req_header<'a>(
    headers: &'a BTreeMap<String, String>,
    name: &'static str,
) -> Result<&'a str, RelayHttpError> {
    headers
        .get(name)
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| RelayHttpError::unauthorized(format!("missing required header `{name}`")))
}

fn parse_strict_u16(raw: &str, name: &'static str) -> Result<u16, RelayHttpError> {
    if raw.is_empty()
        || !raw.bytes().all(|b| b.is_ascii_digit())
        || (raw.len() > 1 && raw.starts_with('0'))
    {
        return Err(RelayHttpError::unauthorized(format!(
            "invalid integer in `{name}` header"
        )));
    }
    raw.parse::<u16>()
        .map_err(|_| RelayHttpError::unauthorized(format!("overflow in `{name}` header")))
}

fn parse_strict_u64(raw: &str, name: &'static str) -> Result<u64, RelayHttpError> {
    if raw.is_empty()
        || !raw.bytes().all(|b| b.is_ascii_digit())
        || (raw.len() > 1 && raw.starts_with('0'))
    {
        return Err(RelayHttpError::unauthorized(format!(
            "invalid integer in `{name}` header"
        )));
    }
    raw.parse::<u64>()
        .map_err(|_| RelayHttpError::unauthorized(format!("overflow in `{name}` header")))
}
