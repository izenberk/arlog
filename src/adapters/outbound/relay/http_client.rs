use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use serde::Deserialize;

use crate::adapters::outbound::crypto::{
    Ed25519EventSigner, Ed25519RootSigner, sign_relay_request_machine, sign_relay_request_root,
};
use crate::adapters::outbound::git::redact_credentials_in_text;
use crate::core::domain::{
    DEFAULT_RELAY_CONNECT_TIMEOUT_SECS, MAX_RELAY_CONNECT_ADDRS, MAX_RELAY_HTTP_HEADER_BYTES,
    MAX_RELAY_HTTP_HEADERS, MAX_RELAY_MACHINES_PER_WORKSPACE, MAX_RELAY_META_JSON_BYTES,
    MAX_RELAY_RPC_JSON_RESPONSE_BYTES, MAX_RELAY_SNAPSHOT_BYTES, RELAY_CLIENT_IO_POLL_MS,
    RELAY_HEADER_BODY_SHA, RELAY_HEADER_BUNDLE_ID, RELAY_HEADER_SNAPSHOT_SEQ,
    RELAY_PROTOCOL_VERSION_V1, ROOT_TOKEN_PREFIX_PASSPHRASE, ROOT_TOKEN_PREFIX_RAW,
    RelayAdminMutation, RelayAdminResponse, RelayAuthEnvelope, RelayHealthResponse,
    RelayNotification, RelaySlotsResponse, RelaySnapshotSlot, contains_bidi_char,
    format_relay_auth_headers, is_bidi_char, truncate_utf8_summary, validate_blake3_hex,
    validate_identifier, validate_machine_id, validate_relay_timeout_secs, validate_workspace_id,
};
use crate::core::ports::Clock;
use crate::core::services::{
    relay_admin_path, relay_events_path, relay_slots_path, relay_snapshot_path,
};
use crate::error::ArlogError;

use super::sse::RelaySseStream;
use super::state::RelayClientStateStore;
use super::url::RelayEndpoint;

const MAX_INITIAL_BODY_ALLOC: usize = 64 * 1024;
const BODY_IO_CHUNK_BYTES: usize = 16 * 1024;
const HEADER_READ_CHUNK_BYTES: usize = 2_048;
const MAX_SANITIZED_ERROR_MSG_BYTES: usize = 256;
const ERROR_BODY_READ_TIMEOUT_CAP: Duration = Duration::from_secs(2);
const STOPPABLE_CONNECT_TIMEOUT_MS: u64 = 400;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelaySnapshotHeaderMeta {
    pub snapshot_seq: u64,
    pub bundle_id: String,
    pub blake3_hex: String,
}

#[derive(Deserialize)]
struct ServerErrorBody {
    #[serde(default)]
    code: String,
    #[serde(default)]
    message: String,
}

struct ParsedResponseHead {
    status: u16,
    headers: BTreeMap<String, String>,
    leftover: Vec<u8>,
}

/// Zero-new-crate synchronous HTTP/1.1 client for the `arlog serve` zero-knowledge relay.
#[derive(Clone)]
pub struct RelayHttpClient<C> {
    endpoint: RelayEndpoint,
    timeout_secs: u64,
    clock: C,
}

impl<C> fmt::Debug for RelayHttpClient<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayHttpClient")
            .field("endpoint", &self.endpoint.normalized_url)
            .field("timeout_secs", &self.timeout_secs)
            .finish()
    }
}

impl<C: Clock> RelayHttpClient<C> {
    pub fn new(endpoint: RelayEndpoint, timeout_secs: u64, clock: C) -> Result<Self, ArlogError> {
        validate_relay_timeout_secs(timeout_secs)?;
        Ok(Self {
            endpoint,
            timeout_secs,
            clock,
        })
    }

    pub fn endpoint(&self) -> &RelayEndpoint {
        &self.endpoint
    }

    pub fn timeout_secs(&self) -> u64 {
        self.timeout_secs
    }

    pub fn health(&self) -> Result<RelayHealthResponse, ArlogError> {
        let (_, body) = self.execute_rpc(
            "GET",
            "/v1/health",
            None,
            None,
            &[],
            MAX_RELAY_RPC_JSON_RESPONSE_BYTES,
        )?;
        let resp: RelayHealthResponse =
            serde_json::from_slice(&body).map_err(|source| ArlogError::Serialization {
                context: "parse relay health response",
                source,
            })?;
        if resp.protocol_version != RELAY_PROTOCOL_VERSION_V1 {
            return Err(ArlogError::UnsupportedSchemaVersion {
                found: resp.protocol_version,
                expected: RELAY_PROTOCOL_VERSION_V1,
            });
        }
        Ok(resp)
    }

    pub fn submit_admin_mutation(
        &self,
        root_signer: &Ed25519RootSigner,
        state_store: &RelayClientStateStore,
        mutation: &RelayAdminMutation,
        explicit_admin_seq: Option<u64>,
    ) -> Result<RelayAdminResponse, ArlogError> {
        mutation.validate()?;
        let workspace_id = root_signer.workspace_id();
        validate_workspace_id(workspace_id)?;

        let stored_seq = state_store.admin_seq(&self.endpoint.normalized_url, workspace_id)?;
        let target_seq = match explicit_admin_seq {
            Some(0) => {
                return Err(ArlogError::InvalidInput {
                    field: "admin_seq",
                    reason: "`--admin-seq` must be >= 1",
                });
            }
            Some(n) => n,
            None => stored_seq.checked_add(1).ok_or(ArlogError::InvalidInput {
                field: "admin_seq",
                reason: "local admin_seq counter overflow",
            })?,
        };

        let body = serde_json::to_vec(mutation).map_err(|source| ArlogError::Serialization {
            context: "serialize relay admin mutation",
            source,
        })?;
        let max_admin_bytes = usize::try_from(MAX_RELAY_META_JSON_BYTES).unwrap_or(usize::MAX);
        if body.len() > max_admin_bytes {
            return Err(ArlogError::PayloadLimitExceeded {
                size_bytes: body.len(),
                max_bytes: max_admin_bytes,
            });
        }

        let path = relay_admin_path(workspace_id);
        let auth = sign_relay_request_root(
            root_signer,
            "POST",
            &path,
            self.clock.unix_secs(),
            Some(target_seq),
            &body,
        )?;

        let (_, resp_body) = self.execute_rpc(
            "POST",
            &path,
            Some(&auth),
            Some("application/json"),
            &body,
            MAX_RELAY_RPC_JSON_RESPONSE_BYTES,
        )?;
        let resp: RelayAdminResponse =
            serde_json::from_slice(&resp_body).map_err(|source| ArlogError::Serialization {
                context: "parse relay admin response",
                source,
            })?;
        if resp.workspace_id != workspace_id || resp.admin_seq != target_seq {
            return Err(ArlogError::SyncTransportFailed {
                remote: self.endpoint.normalized_url.clone(),
                reason: "relay admin response workspace_id or admin_seq mismatch".to_owned(),
            });
        }
        state_store.record_admin_seq(
            &self.endpoint.normalized_url,
            workspace_id,
            resp.admin_seq,
        )?;
        Ok(resp)
    }

    pub fn list_slots_as_machine(
        &self,
        signer: &Ed25519EventSigner,
        workspace_id: &str,
    ) -> Result<Vec<RelaySnapshotSlot>, ArlogError> {
        self.list_slots_as_machine_cancellable(signer, workspace_id, None)
    }

    pub fn list_slots_as_machine_cancellable(
        &self,
        signer: &Ed25519EventSigner,
        workspace_id: &str,
        stop: Option<&AtomicBool>,
    ) -> Result<Vec<RelaySnapshotSlot>, ArlogError> {
        validate_workspace_id(workspace_id)?;
        let path = relay_slots_path(workspace_id);
        let auth = sign_relay_request_machine(
            signer,
            workspace_id,
            "GET",
            &path,
            self.clock.unix_secs(),
            None,
            &[],
        )?;
        let (_, resp_body) = self.execute_rpc_with_stop(
            "GET",
            &path,
            Some(&auth),
            None,
            &[],
            MAX_RELAY_RPC_JSON_RESPONSE_BYTES,
            stop,
        )?;
        let resp: RelaySlotsResponse =
            serde_json::from_slice(&resp_body).map_err(|source| ArlogError::Serialization {
                context: "parse relay slots response",
                source,
            })?;
        if resp.workspace_id != workspace_id {
            return Err(ArlogError::SyncTransportFailed {
                remote: self.endpoint.normalized_url.clone(),
                reason: "relay slots response workspace_id mismatch".to_owned(),
            });
        }
        if resp.slots.len() > MAX_RELAY_MACHINES_PER_WORKSPACE {
            return Err(ArlogError::SyncTransportFailed {
                remote: self.endpoint.normalized_url.clone(),
                reason: format!(
                    "relay returned {} slots exceeding workspace limit of {MAX_RELAY_MACHINES_PER_WORKSPACE}",
                    resp.slots.len()
                ),
            });
        }
        let mut seen_machines = BTreeSet::new();
        for slot in &resp.slots {
            if slot.validate().is_err()
                || contains_bidi_char(&slot.bundle_id)
                || contains_bidi_char(&slot.created_at)
                || contains_bidi_char(&slot.updated_at)
            {
                return Err(ArlogError::SyncTransportFailed {
                    remote: self.endpoint.normalized_url.clone(),
                    reason: "relay returned an invalid snapshot slot record".to_owned(),
                });
            }
            if !seen_machines.insert(slot.machine_id.as_str()) {
                return Err(ArlogError::SyncTransportFailed {
                    remote: self.endpoint.normalized_url.clone(),
                    reason: "relay slots response contained duplicate machine_id entries"
                        .to_owned(),
                });
            }
        }
        Ok(resp.slots)
    }

    pub fn push_snapshot_as_machine(
        &self,
        signer: &Ed25519EventSigner,
        workspace_id: &str,
        machine_id: &str,
        snapshot_seq: u64,
        wire: &[u8],
    ) -> Result<RelayNotification, ArlogError> {
        self.push_snapshot_as_machine_cancellable(
            signer,
            workspace_id,
            machine_id,
            snapshot_seq,
            wire,
            None,
        )
    }

    pub fn push_snapshot_as_machine_cancellable(
        &self,
        signer: &Ed25519EventSigner,
        workspace_id: &str,
        machine_id: &str,
        snapshot_seq: u64,
        wire: &[u8],
        stop: Option<&AtomicBool>,
    ) -> Result<RelayNotification, ArlogError> {
        validate_workspace_id(workspace_id)?;
        validate_machine_id(machine_id)?;
        if snapshot_seq == 0 {
            return Err(ArlogError::InvalidInput {
                field: "snapshot_seq",
                reason: "snapshot_seq must be >= 1",
            });
        }
        if wire.is_empty() {
            return Err(ArlogError::SyncBundleInvalid {
                reason: "cannot push empty sync snapshot".to_owned(),
            });
        }
        if wire.len() > MAX_RELAY_SNAPSHOT_BYTES {
            return Err(ArlogError::PayloadLimitExceeded {
                size_bytes: wire.len(),
                max_bytes: MAX_RELAY_SNAPSHOT_BYTES,
            });
        }

        let path = relay_snapshot_path(workspace_id, machine_id);
        let auth = sign_relay_request_machine(
            signer,
            workspace_id,
            "PUT",
            &path,
            self.clock.unix_secs(),
            Some(snapshot_seq),
            wire,
        )?;
        let expected_sha = auth.body_blake3_hex.clone();

        let (_, resp_body) = self.execute_rpc_with_stop(
            "PUT",
            &path,
            Some(&auth),
            Some("application/octet-stream"),
            wire,
            MAX_RELAY_RPC_JSON_RESPONSE_BYTES,
            stop,
        )?;
        let notif: RelayNotification =
            serde_json::from_slice(&resp_body).map_err(|source| ArlogError::Serialization {
                context: "parse relay push response",
                source,
            })?;
        if notif.workspace_id != workspace_id
            || notif.machine_id != machine_id
            || notif.snapshot_seq != snapshot_seq
            || notif.size_bytes != wire.len() as u64
            || notif.blake3_hex != expected_sha
            || contains_bidi_char(&notif.bundle_id)
            || validate_identifier("bundle_id", &notif.bundle_id).is_err()
            || contains_bidi_char(&notif.updated_at)
            || validate_identifier("updated_at", &notif.updated_at).is_err()
        {
            return Err(ArlogError::SyncTransportFailed {
                remote: self.endpoint.normalized_url.clone(),
                reason: "relay push confirmation metadata mismatch".to_owned(),
            });
        }
        Ok(notif)
    }

    pub fn pull_snapshot_as_machine(
        &self,
        signer: &Ed25519EventSigner,
        workspace_id: &str,
        target_machine_id: &str,
    ) -> Result<(RelaySnapshotHeaderMeta, Vec<u8>), ArlogError> {
        self.pull_snapshot_as_machine_cancellable(signer, workspace_id, target_machine_id, None)
    }

    pub fn pull_snapshot_as_machine_cancellable(
        &self,
        signer: &Ed25519EventSigner,
        workspace_id: &str,
        target_machine_id: &str,
        stop: Option<&AtomicBool>,
    ) -> Result<(RelaySnapshotHeaderMeta, Vec<u8>), ArlogError> {
        validate_workspace_id(workspace_id)?;
        validate_machine_id(target_machine_id)?;
        let path = relay_snapshot_path(workspace_id, target_machine_id);
        let auth = sign_relay_request_machine(
            signer,
            workspace_id,
            "GET",
            &path,
            self.clock.unix_secs(),
            None,
            &[],
        )?;
        let (headers, body) = self.execute_rpc_with_stop(
            "GET",
            &path,
            Some(&auth),
            None,
            &[],
            MAX_RELAY_SNAPSHOT_BYTES,
            stop,
        )?;
        if body.is_empty() {
            return Err(ArlogError::SyncBundleInvalid {
                reason: "relay returned an empty snapshot body".to_owned(),
            });
        }

        let seq_raw = headers
            .get(&RELAY_HEADER_SNAPSHOT_SEQ.to_ascii_lowercase())
            .ok_or_else(|| ArlogError::SyncTransportFailed {
                remote: self.endpoint.normalized_url.clone(),
                reason: "relay snapshot response missing X-Arlog-Snapshot-Seq header".to_owned(),
            })?;
        let snapshot_seq = parse_strict_positive_u64(seq_raw, &self.endpoint.normalized_url)?;

        let bundle_id = headers
            .get(&RELAY_HEADER_BUNDLE_ID.to_ascii_lowercase())
            .cloned()
            .ok_or_else(|| ArlogError::SyncTransportFailed {
                remote: self.endpoint.normalized_url.clone(),
                reason: "relay snapshot response missing X-Arlog-Bundle-Id header".to_owned(),
            })?;
        if contains_bidi_char(&bundle_id) || validate_identifier("bundle_id", &bundle_id).is_err() {
            return Err(ArlogError::SyncTransportFailed {
                remote: self.endpoint.normalized_url.clone(),
                reason: "relay snapshot response contained invalid X-Arlog-Bundle-Id header"
                    .to_owned(),
            });
        }

        let expected_sha = headers
            .get(&RELAY_HEADER_BODY_SHA.to_ascii_lowercase())
            .cloned()
            .ok_or_else(|| ArlogError::SyncTransportFailed {
                remote: self.endpoint.normalized_url.clone(),
                reason: "relay snapshot response missing X-Arlog-Body-Sha header".to_owned(),
            })?;
        if validate_blake3_hex("body_blake3_hex", &expected_sha).is_err() {
            return Err(ArlogError::SyncTransportFailed {
                remote: self.endpoint.normalized_url.clone(),
                reason: "relay snapshot response contained invalid X-Arlog-Body-Sha header"
                    .to_owned(),
            });
        }

        let actual_sha = blake3::hash(&body).to_hex().to_string();
        if actual_sha != expected_sha {
            return Err(ArlogError::SyncBundleInvalid {
                reason: "relay snapshot body BLAKE3 digest does not match X-Arlog-Body-Sha header"
                    .to_owned(),
            });
        }

        Ok((
            RelaySnapshotHeaderMeta {
                snapshot_seq,
                bundle_id,
                blake3_hex: expected_sha,
            },
            body,
        ))
    }

    pub fn open_event_stream_as_machine(
        &self,
        signer: &Ed25519EventSigner,
        workspace_id: &str,
        stop: &AtomicBool,
    ) -> Result<RelaySseStream, ArlogError> {
        validate_workspace_id(workspace_id)?;
        let path = relay_events_path(workspace_id);
        let auth = sign_relay_request_machine(
            signer,
            workspace_id,
            "GET",
            &path,
            self.clock.unix_secs(),
            None,
            &[],
        )?;

        let deadline = Instant::now() + Duration::from_secs(self.timeout_secs);
        let mut stream = self.connect_bounded(deadline, Some(stop))?;
        self.write_request(
            &mut stream,
            "GET",
            &path,
            Some(&auth),
            None,
            &[],
            deadline,
            Some(stop),
        )?;

        let head = self.read_response_head(&mut stream, deadline, Some(stop))?;
        if (300..=399).contains(&head.status) {
            return Err(ArlogError::SyncTransportFailed {
                remote: self.endpoint.normalized_url.clone(),
                reason: format!(
                    "relay returned HTTP {} redirect on SSE stream; redirects are forbidden",
                    head.status
                ),
            });
        }
        if head.headers.contains_key("transfer-encoding") {
            return Err(ArlogError::SyncTransportFailed {
                remote: self.endpoint.normalized_url.clone(),
                reason: "relay SSE response used unsupported Transfer-Encoding".to_owned(),
            });
        }
        if head.status != 200 {
            let err_body = self.read_optional_error_body(
                &mut stream,
                &head.headers,
                head.leftover,
                deadline,
                Some(stop),
            )?;
            return Err(self.map_http_error(head.status, &err_body, 0));
        }

        validate_protocol_header(&head.headers, &self.endpoint.normalized_url)?;
        let ct = head
            .headers
            .get("content-type")
            .map(String::as_str)
            .unwrap_or("");
        let media = ct.split(';').next().unwrap_or("").trim();
        if !media.eq_ignore_ascii_case("text/event-stream") {
            return Err(ArlogError::SyncTransportFailed {
                remote: self.endpoint.normalized_url.clone(),
                reason: format!(
                    "relay SSE endpoint returned unexpected Content-Type `{}`",
                    sanitize_server_text(ct)
                ),
            });
        }

        RelaySseStream::new(
            stream,
            self.endpoint.normalized_url.clone(),
            workspace_id.to_owned(),
            head.leftover,
        )
    }

    fn execute_rpc(
        &self,
        method: &str,
        path: &str,
        auth: Option<&RelayAuthEnvelope>,
        content_type: Option<&str>,
        body: &[u8],
        max_response_bytes: usize,
    ) -> Result<(BTreeMap<String, String>, Vec<u8>), ArlogError> {
        self.execute_rpc_with_stop(
            method,
            path,
            auth,
            content_type,
            body,
            max_response_bytes,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_rpc_with_stop(
        &self,
        method: &str,
        path: &str,
        auth: Option<&RelayAuthEnvelope>,
        content_type: Option<&str>,
        body: &[u8],
        max_response_bytes: usize,
        stop: Option<&AtomicBool>,
    ) -> Result<(BTreeMap<String, String>, Vec<u8>), ArlogError> {
        let deadline = Instant::now() + Duration::from_secs(self.timeout_secs);
        let mut stream = self.connect_bounded(deadline, stop)?;
        self.write_request(
            &mut stream,
            method,
            path,
            auth,
            content_type,
            body,
            deadline,
            stop,
        )?;

        let head = self.read_response_head(&mut stream, deadline, stop)?;
        if (300..=399).contains(&head.status) {
            return Err(ArlogError::SyncTransportFailed {
                remote: self.endpoint.normalized_url.clone(),
                reason: format!(
                    "relay returned HTTP {} redirect; redirects are forbidden",
                    head.status
                ),
            });
        }
        if head.headers.contains_key("transfer-encoding") {
            return Err(ArlogError::SyncTransportFailed {
                remote: self.endpoint.normalized_url.clone(),
                reason: "relay response used unsupported Transfer-Encoding".to_owned(),
            });
        }

        if head.status != 200 {
            let err_body = self.read_optional_error_body(
                &mut stream,
                &head.headers,
                head.leftover,
                deadline,
                stop,
            )?;
            return Err(self.map_http_error(head.status, &err_body, body.len()));
        }

        // Enforce Content-Length bound BEFORE protocol check so oversized payloads always fail
        // with PayloadLimitExceeded prior to any body allocation.
        let content_length = parse_required_content_length(
            head.headers.get("content-length"),
            max_response_bytes,
            &self.endpoint.normalized_url,
        )?;
        validate_protocol_header(&head.headers, &self.endpoint.normalized_url)?;

        let resp_body =
            self.read_body_bounded(&mut stream, content_length, head.leftover, deadline, stop)?;
        Ok((head.headers, resp_body))
    }

    fn connect_bounded(
        &self,
        deadline: Instant,
        stop: Option<&AtomicBool>,
    ) -> Result<TcpStream, ArlogError> {
        if stop.is_some_and(|s| s.load(Ordering::Acquire)) {
            return Err(ArlogError::SyncTransportFailed {
                remote: self.endpoint.normalized_url.clone(),
                reason: "relay connection cancelled by shutdown signal".to_owned(),
            });
        }
        let addrs: Vec<_> = self
            .endpoint
            .socket_target()
            .to_socket_addrs()
            .map_err(|err| ArlogError::SyncTransportFailed {
                remote: self.endpoint.normalized_url.clone(),
                reason: format!(
                    "failed to resolve relay address: {}",
                    sanitize_server_text(&err.to_string())
                ),
            })?
            .take(MAX_RELAY_CONNECT_ADDRS)
            .collect();
        if addrs.is_empty() {
            return Err(ArlogError::SyncTransportFailed {
                remote: self.endpoint.normalized_url.clone(),
                reason: "relay hostname resolved to zero socket addresses".to_owned(),
            });
        }

        let per_attempt_cap = if stop.is_some() {
            Duration::from_millis(STOPPABLE_CONNECT_TIMEOUT_MS)
        } else {
            Duration::from_secs(DEFAULT_RELAY_CONNECT_TIMEOUT_SECS)
        };
        let mut last_err: Option<io::Error> = None;
        for addr in addrs {
            if stop.is_some_and(|s| s.load(Ordering::Acquire)) {
                return Err(ArlogError::SyncTransportFailed {
                    remote: self.endpoint.normalized_url.clone(),
                    reason: "relay connection cancelled by shutdown signal".to_owned(),
                });
            }
            let remaining = self.remaining_budget(deadline)?;
            let attempt_timeout = remaining.min(per_attempt_cap);
            match TcpStream::connect_timeout(&addr, attempt_timeout) {
                Ok(stream) => {
                    let _ = stream.set_nodelay(true);
                    return Ok(stream);
                }
                Err(err) => {
                    last_err = Some(err);
                    if Instant::now() >= deadline {
                        return Err(ArlogError::SyncTimeout {
                            remote: self.endpoint.normalized_url.clone(),
                            timeout_secs: self.timeout_secs,
                        });
                    }
                }
            }
        }

        let err = last_err.unwrap_or_else(|| io::Error::other("connection failed"));
        if err.kind() == io::ErrorKind::TimedOut {
            return Err(ArlogError::SyncTimeout {
                remote: self.endpoint.normalized_url.clone(),
                timeout_secs: self.timeout_secs,
            });
        }
        Err(ArlogError::SyncTransportFailed {
            remote: self.endpoint.normalized_url.clone(),
            reason: format!(
                "failed to connect to relay: {}",
                sanitize_server_text(&err.to_string())
            ),
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn write_request(
        &self,
        stream: &mut TcpStream,
        method: &str,
        path: &str,
        auth: Option<&RelayAuthEnvelope>,
        content_type: Option<&str>,
        body: &[u8],
        deadline: Instant,
        stop: Option<&AtomicBool>,
    ) -> Result<(), ArlogError> {
        let mut head = format!(
            "{method} {path} HTTP/1.1\r\n\
             Host: {}\r\n\
             Connection: close\r\n\
             User-Agent: arlog/{}\r\n",
            self.endpoint.host_header,
            env!("CARGO_PKG_VERSION")
        );
        if let Some(ct) = content_type {
            head.push_str("Content-Type: ");
            head.push_str(ct);
            head.push_str("\r\n");
        }
        if !body.is_empty() {
            head.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        if let Some(env) = auth {
            for (name, val) in format_relay_auth_headers(env) {
                head.push_str(name);
                head.push_str(": ");
                head.push_str(&val);
                head.push_str("\r\n");
            }
        }
        head.push_str("\r\n");

        self.write_all_bounded(stream, head.as_bytes(), deadline, stop)?;
        if !body.is_empty() {
            self.write_all_bounded(stream, body, deadline, stop)?;
        }
        Ok(())
    }

    fn write_all_bounded(
        &self,
        stream: &mut TcpStream,
        bytes: &[u8],
        deadline: Instant,
        stop: Option<&AtomicBool>,
    ) -> Result<(), ArlogError> {
        let poll_slice = Duration::from_millis(RELAY_CLIENT_IO_POLL_MS);
        let mut offset = 0usize;
        while offset < bytes.len() {
            if stop.is_some_and(|s| s.load(Ordering::Acquire)) {
                return Err(ArlogError::SyncTransportFailed {
                    remote: self.endpoint.normalized_url.clone(),
                    reason: "relay request cancelled by shutdown signal".to_owned(),
                });
            }
            let remaining = self.remaining_budget(deadline)?;
            let slice_timeout = if stop.is_some() {
                remaining.min(poll_slice)
            } else {
                remaining
            };
            stream
                .set_write_timeout(Some(slice_timeout))
                .map_err(|source| ArlogError::Io {
                    context: "set relay socket write timeout",
                    source,
                })?;

            let end = offset.saturating_add(BODY_IO_CHUNK_BYTES).min(bytes.len());
            let Some(chunk) = bytes.get(offset..end) else {
                return Err(ArlogError::SyncTransportFailed {
                    remote: self.endpoint.normalized_url.clone(),
                    reason: "internal write slice out of bounds".to_owned(),
                });
            };
            match stream.write(chunk) {
                Ok(0) => {
                    return Err(ArlogError::SyncTransportFailed {
                        remote: self.endpoint.normalized_url.clone(),
                        reason: "relay closed connection while sending request".to_owned(),
                    });
                }
                Ok(n) => {
                    offset = offset.saturating_add(n);
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err)
                    if err.kind() == io::ErrorKind::TimedOut
                        || err.kind() == io::ErrorKind::WouldBlock =>
                {
                    if Instant::now() >= deadline {
                        return Err(ArlogError::SyncTimeout {
                            remote: self.endpoint.normalized_url.clone(),
                            timeout_secs: self.timeout_secs,
                        });
                    }
                    continue;
                }
                Err(err) => {
                    return Err(ArlogError::SyncTransportFailed {
                        remote: self.endpoint.normalized_url.clone(),
                        reason: format!(
                            "failed writing relay HTTP request: {}",
                            sanitize_server_text(&err.to_string())
                        ),
                    });
                }
            }
        }
        let _ = stream.flush();
        Ok(())
    }

    fn read_response_head(
        &self,
        stream: &mut TcpStream,
        deadline: Instant,
        stop: Option<&AtomicBool>,
    ) -> Result<ParsedResponseHead, ArlogError> {
        let poll_slice = Duration::from_millis(RELAY_CLIENT_IO_POLL_MS);
        let mut buf = Vec::with_capacity(1_024);
        let mut chunk = [0u8; HEADER_READ_CHUNK_BYTES];
        let max_scan = MAX_RELAY_HTTP_HEADER_BYTES.saturating_add(1);

        let header_end = loop {
            if stop.is_some_and(|s| s.load(Ordering::Acquire)) {
                return Err(ArlogError::SyncTransportFailed {
                    remote: self.endpoint.normalized_url.clone(),
                    reason: "relay response read cancelled by shutdown signal".to_owned(),
                });
            }
            if let Some(end) = find_header_end(&buf) {
                if end > MAX_RELAY_HTTP_HEADER_BYTES {
                    return Err(ArlogError::PayloadLimitExceeded {
                        size_bytes: end,
                        max_bytes: MAX_RELAY_HTTP_HEADER_BYTES,
                    });
                }
                break end;
            }
            if buf.len() >= MAX_RELAY_HTTP_HEADER_BYTES {
                return Err(ArlogError::PayloadLimitExceeded {
                    size_bytes: buf.len().saturating_add(1),
                    max_bytes: MAX_RELAY_HTTP_HEADER_BYTES,
                });
            }

            let remaining = self.remaining_budget(deadline)?;
            let slice_timeout = if stop.is_some() {
                remaining.min(poll_slice)
            } else {
                remaining
            };
            stream
                .set_read_timeout(Some(slice_timeout))
                .map_err(|source| ArlogError::Io {
                    context: "set relay socket read timeout",
                    source,
                })?;

            let read_cap = max_scan.saturating_sub(buf.len()).min(chunk.len());
            let Some(slice) = chunk.get_mut(..read_cap) else {
                return Err(ArlogError::PayloadLimitExceeded {
                    size_bytes: buf.len().saturating_add(1),
                    max_bytes: MAX_RELAY_HTTP_HEADER_BYTES,
                });
            };
            match stream.read(slice) {
                Ok(0) => {
                    return Err(ArlogError::SyncTransportFailed {
                        remote: self.endpoint.normalized_url.clone(),
                        reason: "relay closed connection before sending HTTP response headers"
                            .to_owned(),
                    });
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
                    if Instant::now() >= deadline {
                        return Err(ArlogError::SyncTimeout {
                            remote: self.endpoint.normalized_url.clone(),
                            timeout_secs: self.timeout_secs,
                        });
                    }
                    continue;
                }
                Err(err) => {
                    return Err(ArlogError::SyncTransportFailed {
                        remote: self.endpoint.normalized_url.clone(),
                        reason: format!(
                            "failed reading relay response headers: {}",
                            sanitize_server_text(&err.to_string())
                        ),
                    });
                }
            }
        };

        let header_bytes = buf.get(..header_end.saturating_sub(4)).ok_or_else(|| {
            ArlogError::SyncTransportFailed {
                remote: self.endpoint.normalized_url.clone(),
                reason: "malformed relay HTTP response header framing".to_owned(),
            }
        })?;
        let leftover = buf.get(header_end..).unwrap_or(&[]).to_vec();
        let header_str =
            std::str::from_utf8(header_bytes).map_err(|_| ArlogError::SyncTransportFailed {
                remote: self.endpoint.normalized_url.clone(),
                reason: "relay HTTP response headers are not valid UTF-8".to_owned(),
            })?;

        let mut lines = header_str.split("\r\n");
        let status_line = lines
            .next()
            .ok_or_else(|| ArlogError::SyncTransportFailed {
                remote: self.endpoint.normalized_url.clone(),
                reason: "relay HTTP response missing status line".to_owned(),
            })?;
        let status = parse_status_line(status_line, &self.endpoint.normalized_url)?;
        let headers = parse_response_headers(lines, &self.endpoint.normalized_url)?;

        Ok(ParsedResponseHead {
            status,
            headers,
            leftover,
        })
    }

    fn read_body_bounded(
        &self,
        stream: &mut TcpStream,
        content_length: usize,
        leftover: Vec<u8>,
        deadline: Instant,
        stop: Option<&AtomicBool>,
    ) -> Result<Vec<u8>, ArlogError> {
        if leftover.len() > content_length {
            return Err(ArlogError::SyncTransportFailed {
                remote: self.endpoint.normalized_url.clone(),
                reason: "relay response contained trailing bytes beyond Content-Length".to_owned(),
            });
        }
        if content_length == 0 {
            return Ok(Vec::new());
        }

        let poll_slice = Duration::from_millis(RELAY_CLIENT_IO_POLL_MS);
        let mut body = Vec::with_capacity(content_length.min(MAX_INITIAL_BODY_ALLOC));
        body.extend_from_slice(&leftover);
        let mut chunk = [0u8; BODY_IO_CHUNK_BYTES];

        while body.len() < content_length {
            if stop.is_some_and(|s| s.load(Ordering::Acquire)) {
                return Err(ArlogError::SyncTransportFailed {
                    remote: self.endpoint.normalized_url.clone(),
                    reason: "relay response body read cancelled by shutdown signal".to_owned(),
                });
            }
            let remaining = self.remaining_budget(deadline)?;
            let slice_timeout = if stop.is_some() {
                remaining.min(poll_slice)
            } else {
                remaining
            };
            stream
                .set_read_timeout(Some(slice_timeout))
                .map_err(|source| ArlogError::Io {
                    context: "set relay socket read timeout",
                    source,
                })?;

            let need = content_length.saturating_sub(body.len()).min(chunk.len());
            let Some(slice) = chunk.get_mut(..need) else {
                return Err(ArlogError::SyncTransportFailed {
                    remote: self.endpoint.normalized_url.clone(),
                    reason: "internal read slice out of bounds".to_owned(),
                });
            };
            match stream.read(slice) {
                Ok(0) => {
                    return Err(ArlogError::SyncTransportFailed {
                        remote: self.endpoint.normalized_url.clone(),
                        reason: "relay closed connection before Content-Length bytes received"
                            .to_owned(),
                    });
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
                    if Instant::now() >= deadline {
                        return Err(ArlogError::SyncTimeout {
                            remote: self.endpoint.normalized_url.clone(),
                            timeout_secs: self.timeout_secs,
                        });
                    }
                    continue;
                }
                Err(err) => {
                    return Err(ArlogError::SyncTransportFailed {
                        remote: self.endpoint.normalized_url.clone(),
                        reason: format!(
                            "failed reading relay response body: {}",
                            sanitize_server_text(&err.to_string())
                        ),
                    });
                }
            }
        }
        Ok(body)
    }

    fn read_optional_error_body(
        &self,
        stream: &mut TcpStream,
        headers: &BTreeMap<String, String>,
        leftover: Vec<u8>,
        overall_deadline: Instant,
        stop: Option<&AtomicBool>,
    ) -> Result<Vec<u8>, ArlogError> {
        let Some(raw_len) = headers.get("content-length") else {
            return Ok(Vec::new());
        };
        let Ok(len) = parse_strict_usize(raw_len) else {
            return Ok(Vec::new());
        };
        if len == 0 || len > MAX_RELAY_RPC_JSON_RESPONSE_BYTES {
            return Ok(Vec::new());
        }
        let err_deadline = Instant::now()
            .checked_add(ERROR_BODY_READ_TIMEOUT_CAP)
            .map_or(overall_deadline, |cap| cap.min(overall_deadline));
        match self.read_body_bounded(stream, len, leftover, err_deadline, stop) {
            Ok(bytes) => Ok(bytes),
            Err(err) => {
                if stop.is_some_and(|s| s.load(Ordering::Acquire)) {
                    return Err(err);
                }
                if matches!(err, ArlogError::SyncTimeout { .. })
                    && Instant::now() >= overall_deadline
                {
                    return Err(err);
                }
                Ok(Vec::new())
            }
        }
    }

    fn remaining_budget(&self, deadline: Instant) -> Result<Duration, ArlogError> {
        match deadline.checked_duration_since(Instant::now()) {
            Some(rem) if !rem.is_zero() => Ok(rem),
            _ => Err(ArlogError::SyncTimeout {
                remote: self.endpoint.normalized_url.clone(),
                timeout_secs: self.timeout_secs,
            }),
        }
    }

    fn map_http_error(&self, status: u16, body: &[u8], request_payload_len: usize) -> ArlogError {
        let parsed = serde_json::from_slice::<ServerErrorBody>(body).ok();
        let code = parsed
            .as_ref()
            .map(|e| sanitize_server_text(&e.code))
            .unwrap_or_default();
        let raw_msg = parsed
            .as_ref()
            .map(|e| sanitize_server_text(&e.message))
            .filter(|m| !m.is_empty())
            .unwrap_or_else(|| format!("relay rejected request with HTTP {status}"));
        let msg = truncate_utf8_summary(&raw_msg, MAX_SANITIZED_ERROR_MSG_BYTES)
            .unwrap_or_else(|| format!("relay rejected request with HTTP {status}"));

        match status {
            401 if code == "REPLAY_REJECTED" => ArlogError::RelayReplayRejected { reason: msg },
            401 => ArlogError::RelayUnauthorized { reason: msg },
            403 => ArlogError::RelayForbidden { reason: msg },
            404 => ArlogError::RelayNotFound { resource: msg },
            408 => ArlogError::SyncTimeout {
                remote: self.endpoint.normalized_url.clone(),
                timeout_secs: self.timeout_secs,
            },
            409 => ArlogError::RelayConflict { reason: msg },
            413 => ArlogError::PayloadLimitExceeded {
                size_bytes: request_payload_len.max(MAX_RELAY_SNAPSHOT_BYTES.saturating_add(1)),
                max_bytes: MAX_RELAY_SNAPSHOT_BYTES,
            },
            _ => {
                let reason = if code.is_empty() {
                    format!("HTTP {status}: {msg}")
                } else {
                    format!("HTTP {status} {code}: {msg}")
                };
                ArlogError::SyncTransportFailed {
                    remote: self.endpoint.normalized_url.clone(),
                    reason,
                }
            }
        }
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| pos.saturating_add(4))
}

fn parse_status_line(line: &str, remote: &str) -> Result<u16, ArlogError> {
    if line.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return Err(ArlogError::SyncTransportFailed {
            remote: remote.to_owned(),
            reason: "control character in relay HTTP status line".to_owned(),
        });
    }
    let Some((version, rest)) = line.split_once(' ') else {
        return Err(ArlogError::SyncTransportFailed {
            remote: remote.to_owned(),
            reason: "malformed relay HTTP status line".to_owned(),
        });
    };
    if version != "HTTP/1.1" {
        return Err(ArlogError::SyncTransportFailed {
            remote: remote.to_owned(),
            reason: format!(
                "unsupported relay HTTP version `{}`",
                sanitize_server_text(version)
            ),
        });
    }
    let code_str = rest.split(' ').next().unwrap_or("");
    if code_str.len() != 3 || !code_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ArlogError::SyncTransportFailed {
            remote: remote.to_owned(),
            reason: "invalid HTTP status code in relay response".to_owned(),
        });
    }
    let status = code_str
        .parse::<u16>()
        .map_err(|_| ArlogError::SyncTransportFailed {
            remote: remote.to_owned(),
            reason: "invalid HTTP status code in relay response".to_owned(),
        })?;
    if !(100..=599).contains(&status) {
        return Err(ArlogError::SyncTransportFailed {
            remote: remote.to_owned(),
            reason: "HTTP status code outside valid 100..=599 range".to_owned(),
        });
    }
    Ok(status)
}

fn parse_response_headers<'a>(
    lines: impl Iterator<Item = &'a str>,
    remote: &str,
) -> Result<BTreeMap<String, String>, ArlogError> {
    let mut headers = BTreeMap::new();
    let mut count = 0usize;
    for line in lines {
        count = count.saturating_add(1);
        if count > MAX_RELAY_HTTP_HEADERS {
            return Err(ArlogError::PayloadLimitExceeded {
                size_bytes: count,
                max_bytes: MAX_RELAY_HTTP_HEADERS,
            });
        }
        if line.is_empty()
            || line.starts_with(' ')
            || line.starts_with('\t')
            || line.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
        {
            return Err(ArlogError::SyncTransportFailed {
                remote: remote.to_owned(),
                reason: "malformed HTTP response header line".to_owned(),
            });
        }
        let Some((raw_name, raw_val)) = line.split_once(':') else {
            return Err(ArlogError::SyncTransportFailed {
                remote: remote.to_owned(),
                reason: "HTTP response header missing `:` separator".to_owned(),
            });
        };
        if raw_name.is_empty() || !raw_name.bytes().all(is_http_token_byte) {
            return Err(ArlogError::SyncTransportFailed {
                remote: remote.to_owned(),
                reason: "invalid HTTP response header name".to_owned(),
            });
        }
        let val = raw_val.trim_matches(|c| c == ' ' || c == '\t');
        if val
            .bytes()
            .any(|b| !(b == b'\t' || (0x20..=0x7E).contains(&b)))
        {
            return Err(ArlogError::SyncTransportFailed {
                remote: remote.to_owned(),
                reason: "HTTP response header value contains control characters".to_owned(),
            });
        }
        let name = raw_name.to_ascii_lowercase();
        let is_critical = matches!(
            name.as_str(),
            "content-length" | "content-type" | "transfer-encoding" | "location"
        ) || name.starts_with("x-arlog-");
        if is_critical && headers.contains_key(&name) {
            return Err(ArlogError::SyncTransportFailed {
                remote: remote.to_owned(),
                reason: format!("duplicate critical HTTP response header `{name}`"),
            });
        }
        headers.entry(name).or_insert_with(|| val.to_owned());
    }
    Ok(headers)
}

fn validate_protocol_header(
    headers: &BTreeMap<String, String>,
    remote: &str,
) -> Result<(), ArlogError> {
    let Some(proto) = headers.get("x-arlog-protocol") else {
        return Err(ArlogError::SyncTransportFailed {
            remote: remote.to_owned(),
            reason: "relay response missing required X-Arlog-Protocol header".to_owned(),
        });
    };
    if proto.is_empty()
        || !proto.bytes().all(|b| b.is_ascii_digit())
        || (proto.len() > 1 && proto.starts_with('0'))
    {
        return Err(ArlogError::SyncTransportFailed {
            remote: remote.to_owned(),
            reason: "relay response contained non-canonical X-Arlog-Protocol header".to_owned(),
        });
    }
    let parsed = proto
        .parse::<u16>()
        .map_err(|_| ArlogError::SyncTransportFailed {
            remote: remote.to_owned(),
            reason: "relay response contained invalid X-Arlog-Protocol header".to_owned(),
        })?;
    if parsed != RELAY_PROTOCOL_VERSION_V1 {
        return Err(ArlogError::UnsupportedSchemaVersion {
            found: parsed,
            expected: RELAY_PROTOCOL_VERSION_V1,
        });
    }
    Ok(())
}

fn parse_required_content_length(
    raw: Option<&String>,
    max_bytes: usize,
    remote: &str,
) -> Result<usize, ArlogError> {
    let Some(s) = raw else {
        return Err(ArlogError::SyncTransportFailed {
            remote: remote.to_owned(),
            reason: "relay HTTP response missing required Content-Length header".to_owned(),
        });
    };
    let len = parse_strict_usize(s).map_err(|_| ArlogError::SyncTransportFailed {
        remote: remote.to_owned(),
        reason: "relay HTTP response contained invalid Content-Length header".to_owned(),
    })?;
    if len > max_bytes {
        return Err(ArlogError::PayloadLimitExceeded {
            size_bytes: len,
            max_bytes,
        });
    }
    Ok(len)
}

fn parse_strict_usize(raw: &str) -> Result<usize, ()> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(());
    }
    raw.parse::<usize>().map_err(|_| ())
}

fn parse_strict_positive_u64(raw: &str, remote: &str) -> Result<u64, ArlogError> {
    if raw.is_empty()
        || !raw.bytes().all(|b| b.is_ascii_digit())
        || (raw.len() > 1 && raw.starts_with('0'))
    {
        return Err(ArlogError::SyncTransportFailed {
            remote: remote.to_owned(),
            reason: "invalid integer in X-Arlog-Snapshot-Seq header".to_owned(),
        });
    }
    let val = raw
        .parse::<u64>()
        .map_err(|_| ArlogError::SyncTransportFailed {
            remote: remote.to_owned(),
            reason: "overflow in X-Arlog-Snapshot-Seq header".to_owned(),
        })?;
    if val == 0 {
        return Err(ArlogError::SyncTransportFailed {
            remote: remote.to_owned(),
            reason: "X-Arlog-Snapshot-Seq header must be >= 1".to_owned(),
        });
    }
    Ok(val)
}

/// Sanitize untrusted server-provided text: strips control chars & Unicode BiDi overrides,
/// redacts credentials and arlog recovery/root tokens, and bounds length to 256 UTF-8 bytes.
pub(crate) fn sanitize_server_text(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|&c| !is_bidi_char(c))
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let redacted = redact_credentials_in_text(cleaned.trim());
    let token_safe = redact_arlog_tokens(&redacted);
    truncate_utf8_summary(&token_safe, MAX_SANITIZED_ERROR_MSG_BYTES).unwrap_or_default()
}

fn redact_arlog_tokens(text: &str) -> String {
    let prefixes = [
        "arlog-rec-v2p:",
        "arlog-rec-v2:",
        ROOT_TOKEN_PREFIX_PASSPHRASE,
        ROOT_TOKEN_PREFIX_RAW,
    ];
    let mut out = text.to_owned();
    for prefix in prefixes {
        while let Some(pos) = out.find(prefix) {
            let after = pos.saturating_add(prefix.len());
            let tail = out.get(after..).unwrap_or("");
            let tok_len = tail
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
                .count();
            let end = after.saturating_add(tok_len);
            out.replace_range(pos..end, "[REDACTED_TOKEN]");
        }
    }
    out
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
