use std::fmt;
use std::io::{self, Read};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::core::domain::{
    MAX_RELAY_SNAPSHOT_BYTES, MAX_RELAY_SSE_EVENT_BYTES, RELAY_CLIENT_IO_POLL_MS,
    RelayNotification, RelayResyncEvent, contains_bidi_char, validate_blake3_hex,
    validate_identifier, validate_machine_id, validate_workspace_id,
};
use crate::error::ArlogError;

use super::http_client::sanitize_server_text;

const SSE_READ_CHUNK_BYTES: usize = 2_048;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelaySseEvent {
    Snapshot {
        id: Option<u64>,
        notification: RelayNotification,
    },
    Resync {
        workspace_id: String,
    },
    Keepalive,
    Timeout,
    Closed,
}

/// Synchronous pull-based SSE stream reader with strict per-frame memory bounds (`<= 16 KiB`),
/// subscribed `workspace_id` binding, and cooperative `AtomicBool` shutdown polling.
pub struct RelaySseStream {
    stream: TcpStream,
    remote: String,
    expected_workspace_id: String,
    pending: Vec<u8>,
    closed: bool,
}

impl fmt::Debug for RelaySseStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelaySseStream")
            .field("remote", &self.remote)
            .field("workspace_id", &self.expected_workspace_id)
            .field("pending_bytes", &self.pending.len())
            .field("closed", &self.closed)
            .finish()
    }
}

impl RelaySseStream {
    pub(crate) fn new(
        stream: TcpStream,
        remote: String,
        expected_workspace_id: String,
        leftover: Vec<u8>,
    ) -> Result<Self, ArlogError> {
        if leftover.len() > MAX_RELAY_SSE_EVENT_BYTES && find_sse_frame_end(&leftover).is_none() {
            return Err(ArlogError::PayloadLimitExceeded {
                size_bytes: leftover.len(),
                max_bytes: MAX_RELAY_SSE_EVENT_BYTES,
            });
        }
        Ok(Self {
            stream,
            remote,
            expected_workspace_id,
            pending: leftover,
            closed: false,
        })
    }

    pub fn remote_label(&self) -> &str {
        &self.remote
    }

    /// Pull the next SSE frame, returning `Timeout` if `poll_timeout` elapses without a complete
    /// frame, or `Closed` on EOF or cooperative `stop`.
    pub fn next_event(
        &mut self,
        poll_timeout: Duration,
        stop: &AtomicBool,
    ) -> Result<RelaySseEvent, ArlogError> {
        if self.closed || stop.load(Ordering::Acquire) {
            self.closed = true;
            return Ok(RelaySseEvent::Closed);
        }

        let deadline = Instant::now().checked_add(poll_timeout);
        let poll_slice = Duration::from_millis(RELAY_CLIENT_IO_POLL_MS);
        let mut chunk = [0u8; SSE_READ_CHUNK_BYTES];

        loop {
            if let Some((frame_len, delim_len)) = find_sse_frame_end(&self.pending) {
                let raw_frame = self.pending.get(..frame_len).unwrap_or(&[]).to_vec();
                self.pending.drain(..frame_len.saturating_add(delim_len));
                match parse_sse_frame(&raw_frame, &self.remote, &self.expected_workspace_id) {
                    Ok(Some(ev)) => return Ok(ev),
                    Ok(None) => continue,
                    Err(err) => {
                        self.closed = true;
                        return Err(err);
                    }
                }
            }

            if self.pending.len() >= MAX_RELAY_SSE_EVENT_BYTES {
                self.closed = true;
                return Err(ArlogError::PayloadLimitExceeded {
                    size_bytes: self.pending.len().saturating_add(1),
                    max_bytes: MAX_RELAY_SSE_EVENT_BYTES,
                });
            }

            if stop.load(Ordering::Acquire) {
                self.closed = true;
                return Ok(RelaySseEvent::Closed);
            }

            let slice_timeout = match deadline {
                Some(dl) => match dl.checked_duration_since(Instant::now()) {
                    Some(rem) if !rem.is_zero() => rem.min(poll_slice),
                    _ => return Ok(RelaySseEvent::Timeout),
                },
                None => poll_slice,
            };

            self.stream
                .set_read_timeout(Some(slice_timeout))
                .map_err(|source| ArlogError::Io {
                    context: "set relay SSE socket read timeout",
                    source,
                })?;

            let max_read = MAX_RELAY_SSE_EVENT_BYTES
                .saturating_add(1)
                .saturating_sub(self.pending.len())
                .min(chunk.len());
            let Some(buf) = chunk.get_mut(..max_read) else {
                self.closed = true;
                return Err(ArlogError::PayloadLimitExceeded {
                    size_bytes: self.pending.len().saturating_add(1),
                    max_bytes: MAX_RELAY_SSE_EVENT_BYTES,
                });
            };

            match self.stream.read(buf) {
                Ok(0) => {
                    self.closed = true;
                    return Ok(RelaySseEvent::Closed);
                }
                Ok(n) => {
                    if let Some(read_bytes) = buf.get(..n) {
                        self.pending.extend_from_slice(read_bytes);
                    }
                    if self.pending.len() > MAX_RELAY_SSE_EVENT_BYTES
                        && find_sse_frame_end(&self.pending).is_none()
                    {
                        self.closed = true;
                        return Err(ArlogError::PayloadLimitExceeded {
                            size_bytes: self.pending.len(),
                            max_bytes: MAX_RELAY_SSE_EVENT_BYTES,
                        });
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err)
                    if err.kind() == io::ErrorKind::TimedOut
                        || err.kind() == io::ErrorKind::WouldBlock =>
                {
                    if stop.load(Ordering::Acquire) {
                        self.closed = true;
                        return Ok(RelaySseEvent::Closed);
                    }
                    if deadline.is_some_and(|dl| Instant::now() >= dl) {
                        return Ok(RelaySseEvent::Timeout);
                    }
                    continue;
                }
                Err(err) => {
                    self.closed = true;
                    return Err(ArlogError::SyncTransportFailed {
                        remote: self.remote.clone(),
                        reason: format!(
                            "relay SSE stream read failed: {}",
                            sanitize_server_text(&err.to_string())
                        ),
                    });
                }
            }
        }
    }
}

/// Finds the earliest SSE blank-line frame delimiter (`\n\n`, `\r\n\r\n`, `\r\n\n`, or `\n\r\n`),
/// returning `(content_len, delimiter_len)`.
fn find_sse_frame_end(buf: &[u8]) -> Option<(usize, usize)> {
    let mut i = 0usize;
    while i < buf.len() {
        if buf.get(i..i.saturating_add(2)) == Some(b"\n\n") {
            return Some((i, 2));
        }
        if buf.get(i..i.saturating_add(4)) == Some(b"\r\n\r\n") {
            return Some((i, 4));
        }
        if buf.get(i..i.saturating_add(3)) == Some(b"\r\n\n")
            || buf.get(i..i.saturating_add(3)) == Some(b"\n\r\n")
        {
            return Some((i, 3));
        }
        i = i.saturating_add(1);
    }
    None
}

fn parse_sse_frame(
    raw: &[u8],
    remote: &str,
    expected_workspace_id: &str,
) -> Result<Option<RelaySseEvent>, ArlogError> {
    if raw.len() > MAX_RELAY_SSE_EVENT_BYTES {
        return Err(ArlogError::PayloadLimitExceeded {
            size_bytes: raw.len(),
            max_bytes: MAX_RELAY_SSE_EVENT_BYTES,
        });
    }
    let text = std::str::from_utf8(raw).map_err(|_| ArlogError::SyncTransportFailed {
        remote: remote.to_owned(),
        reason: "relay SSE frame is not valid UTF-8".to_owned(),
    })?;

    let mut id: Option<u64> = None;
    let mut event_name: Option<String> = None;
    let mut data_lines: Vec<&str> = Vec::new();
    let mut saw_comment = false;

    for raw_line in text.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.is_empty() {
            continue;
        }
        if line.starts_with(':') {
            saw_comment = true;
            continue;
        }
        let (field, val) = match line.split_once(':') {
            Some((k, v)) => (k, v.strip_prefix(' ').unwrap_or(v)),
            None => (line, ""),
        };
        match field {
            "id" => {
                if !val.is_empty() {
                    let parsed =
                        val.parse::<u64>()
                            .map_err(|_| ArlogError::SyncTransportFailed {
                                remote: remote.to_owned(),
                                reason: "relay SSE event `id` is not a valid u64".to_owned(),
                            })?;
                    id = Some(parsed);
                }
            }
            "event" => {
                event_name = Some(val.to_owned());
            }
            "data" => {
                data_lines.push(val);
            }
            "retry" => {
                // Ignored by client; reconnect backoff is controlled locally in Slice 29.
            }
            _ => {}
        }
    }

    if data_lines.is_empty() {
        return Ok(if saw_comment {
            Some(RelaySseEvent::Keepalive)
        } else {
            None
        });
    }

    let data = data_lines.join("\n");
    match event_name.as_deref() {
        Some("snapshot") => {
            let notif: RelayNotification =
                serde_json::from_str(&data).map_err(|err| ArlogError::SyncTransportFailed {
                    remote: remote.to_owned(),
                    reason: format!(
                        "malformed relay SSE `snapshot` JSON: {}",
                        sanitize_server_text(&err.to_string())
                    ),
                })?;
            validate_notification(&notif, remote, expected_workspace_id)?;
            Ok(Some(RelaySseEvent::Snapshot {
                id,
                notification: notif,
            }))
        }
        Some("resync") => {
            let resync: RelayResyncEvent =
                serde_json::from_str(&data).map_err(|err| ArlogError::SyncTransportFailed {
                    remote: remote.to_owned(),
                    reason: format!(
                        "malformed relay SSE `resync` JSON: {}",
                        sanitize_server_text(&err.to_string())
                    ),
                })?;
            validate_workspace_id(&resync.workspace_id).map_err(|_| {
                ArlogError::SyncTransportFailed {
                    remote: remote.to_owned(),
                    reason: "relay SSE `resync` event contained invalid workspace_id".to_owned(),
                }
            })?;
            if resync.workspace_id != expected_workspace_id {
                return Err(ArlogError::SyncTransportFailed {
                    remote: remote.to_owned(),
                    reason:
                        "relay SSE `resync` event workspace_id does not match subscribed workspace"
                            .to_owned(),
                });
            }
            Ok(Some(RelaySseEvent::Resync {
                workspace_id: resync.workspace_id,
            }))
        }
        other => Err(ArlogError::SyncTransportFailed {
            remote: remote.to_owned(),
            reason: format!(
                "unsupported relay SSE event type `{}`",
                sanitize_server_text(other.unwrap_or("<none>"))
            ),
        }),
    }
}

fn validate_notification(
    notif: &RelayNotification,
    remote: &str,
    expected_workspace_id: &str,
) -> Result<(), ArlogError> {
    let map_err = |msg: &str| ArlogError::SyncTransportFailed {
        remote: remote.to_owned(),
        reason: msg.to_owned(),
    };
    validate_workspace_id(&notif.workspace_id)
        .map_err(|_| map_err("relay SSE `snapshot` event has invalid workspace_id"))?;
    if notif.workspace_id != expected_workspace_id {
        return Err(map_err(
            "relay SSE `snapshot` event workspace_id does not match subscribed workspace",
        ));
    }
    validate_machine_id(&notif.machine_id)
        .map_err(|_| map_err("relay SSE `snapshot` event has invalid machine_id"))?;
    if notif.snapshot_seq == 0 {
        return Err(map_err(
            "relay SSE `snapshot` event has invalid snapshot_seq 0",
        ));
    }
    if notif.size_bytes == 0 || notif.size_bytes > MAX_RELAY_SNAPSHOT_BYTES as u64 {
        return Err(map_err(
            "relay SSE `snapshot` event size_bytes outside 1..=64 MiB",
        ));
    }
    if contains_bidi_char(&notif.bundle_id)
        || validate_identifier("bundle_id", &notif.bundle_id).is_err()
    {
        return Err(map_err("relay SSE `snapshot` event has invalid bundle_id"));
    }
    validate_blake3_hex("blake3_hex", &notif.blake3_hex)
        .map_err(|_| map_err("relay SSE `snapshot` event has invalid blake3_hex"))?;
    if contains_bidi_char(&notif.updated_at)
        || validate_identifier("updated_at", &notif.updated_at).is_err()
    {
        return Err(map_err("relay SSE `snapshot` event has invalid updated_at"));
    }
    Ok(())
}
