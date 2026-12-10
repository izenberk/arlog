use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use parking_lot::{Condvar, Mutex};
use serde::Serialize;

use crate::core::domain::{
    DEFAULT_RELAY_SSE_HEARTBEAT_SECS, DEFAULT_RELAY_TIMEOUT_SECS, MAX_RELAY_CONNS,
    MAX_RELAY_SSE_CONNS, MAX_RELAY_TIMEOUT_SECS, RELAY_ACCEPT_POLL_MS, RELAY_PROTOCOL_VERSION_V1,
    RelayAdminMutation, RelayAuthEnvelope, RelaySnapshotSlot,
};
use crate::core::ports::{Clock, RelayAuthVerifier, RelayStore};
use crate::core::services::RelayService;
use crate::error::ArlogError;

use super::http::{
    HEADER_BODY_SHA, HEADER_BUNDLE_ID, HEADER_SNAPSHOT_SEQ, HttpReadError, RelayHttpError,
    RelayRoute, STATIC_503_RESPONSE, read_and_parse_head, read_bounded_body, write_all_bounded,
    write_error_response, write_json_response, write_raw_response, write_sse_headers,
};
use super::hub::{HubWaitOutcome, RelayEventHub};

const MIN_SSE_HEARTBEAT_MS: u64 = 100;
const MAX_SSE_WRITE_TIMEOUT_SECS: u64 = 15;
const SSE_PEER_CHECK_INTERVAL: Duration = Duration::from_millis(250);
const ERROR_WRITE_TIMEOUT_CAP: Duration = Duration::from_secs(1);
const SHUTDOWN_DRAIN_TIMEOUT_SECS: u64 = 2;
const FAST_503_DRAIN_BYTES: usize = 1_024;

#[derive(Debug, Clone)]
pub struct RelayServerConfig {
    pub bind_addr: SocketAddr,
    pub request_timeout: Duration,
    pub sse_heartbeat: Duration,
    pub max_conns: usize,
    pub max_sse_conns: usize,
}

impl RelayServerConfig {
    pub fn new(bind_addr: SocketAddr, request_timeout: Duration) -> Self {
        Self {
            bind_addr,
            request_timeout,
            sse_heartbeat: Duration::from_secs(DEFAULT_RELAY_SSE_HEARTBEAT_SECS),
            max_conns: MAX_RELAY_CONNS,
            max_sse_conns: MAX_RELAY_SSE_CONNS,
        }
    }

    pub fn default_for_addr(bind_addr: SocketAddr) -> Self {
        Self::new(bind_addr, Duration::from_secs(DEFAULT_RELAY_TIMEOUT_SECS))
    }

    pub fn validate(&self) -> Result<(), ArlogError> {
        if self.max_conns == 0 || self.max_conns > MAX_RELAY_CONNS {
            return Err(ArlogError::InvalidInput {
                field: "max_conns",
                reason: "max_conns must be between 1 and 32",
            });
        }
        let max_allowed_sse = self.max_conns.min(MAX_RELAY_SSE_CONNS);
        if self.max_sse_conns > max_allowed_sse {
            return Err(ArlogError::InvalidInput {
                field: "max_sse_conns",
                reason: "max_sse_conns must not exceed min(max_conns, 24)",
            });
        }
        if self.request_timeout < Duration::from_secs(1)
            || self.request_timeout > Duration::from_secs(MAX_RELAY_TIMEOUT_SECS)
        {
            return Err(ArlogError::InvalidInput {
                field: "request_timeout",
                reason: "request_timeout must be between 1s and 60s",
            });
        }
        if self.sse_heartbeat < Duration::from_millis(MIN_SSE_HEARTBEAT_MS)
            || self.sse_heartbeat > Duration::from_secs(MAX_RELAY_TIMEOUT_SECS)
        {
            return Err(ArlogError::InvalidInput {
                field: "sse_heartbeat",
                reason: "sse_heartbeat must be between 100ms and 60s",
            });
        }
        Ok(())
    }
}

struct ConnectionPermits {
    active_total: AtomicUsize,
    active_sse: AtomicUsize,
    max_total: usize,
    max_sse: usize,
    drain_mu: Mutex<()>,
    drain_cv: Condvar,
}

impl ConnectionPermits {
    fn new(max_total: usize, max_sse: usize) -> Self {
        Self {
            active_total: AtomicUsize::new(0),
            active_sse: AtomicUsize::new(0),
            max_total,
            max_sse,
            drain_mu: Mutex::new(()),
            drain_cv: Condvar::new(),
        }
    }

    fn try_acquire_conn(self: &Arc<Self>) -> Option<ConnGuard> {
        self.active_total
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                if cur < self.max_total {
                    Some(cur + 1)
                } else {
                    None
                }
            })
            .ok()
            .map(|_| ConnGuard {
                permits: Arc::clone(self),
            })
    }

    fn try_acquire_sse(self: &Arc<Self>) -> Option<SseGuard> {
        self.active_sse
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                if cur < self.max_sse {
                    Some(cur + 1)
                } else {
                    None
                }
            })
            .ok()
            .map(|_| SseGuard {
                permits: Arc::clone(self),
            })
    }

    fn wait_all_drained(&self, timeout: Duration) {
        let deadline = Instant::now().checked_add(timeout);
        let mut guard = self.drain_mu.lock();
        while self.active_total.load(Ordering::Acquire) > 0 {
            match deadline {
                Some(dl) => {
                    let Some(rem) = dl.checked_duration_since(Instant::now()) else {
                        break;
                    };
                    if rem.is_zero() {
                        break;
                    }
                    let _ = self.drain_cv.wait_for(&mut guard, rem);
                }
                None => {
                    let _ = self.drain_cv.wait_for(&mut guard, Duration::from_secs(1));
                }
            }
        }
    }
}

struct ConnGuard {
    permits: Arc<ConnectionPermits>,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        let prev = self.permits.active_total.fetch_sub(1, Ordering::AcqRel);
        if prev == 1 {
            let _guard = self.permits.drain_mu.lock();
            self.permits.drain_cv.notify_all();
        }
    }
}

struct SseGuard {
    permits: Arc<ConnectionPermits>,
}

impl Drop for SseGuard {
    fn drop(&mut self) {
        self.permits.active_sse.fetch_sub(1, Ordering::AcqRel);
    }
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    protocol_version: u16,
}

#[derive(Serialize)]
struct AdminResponse {
    workspace_id: String,
    admin_seq: u64,
    enrolled_machines: usize,
    revoked_machines: usize,
}

#[derive(Serialize)]
struct SlotsResponse {
    workspace_id: String,
    slots: Vec<RelaySnapshotSlot>,
}

#[derive(Serialize)]
struct ResyncEventPayload<'a> {
    workspace_id: &'a str,
}

/// Zero-new-crate HTTP/1.1 + SSE zero-knowledge relay server adapter.
pub struct RelayServer<S, V, C> {
    listener: TcpListener,
    local_addr: SocketAddr,
    service: Arc<RelayService<S, V, C>>,
    hub: Arc<RelayEventHub>,
    permits: Arc<ConnectionPermits>,
    config: RelayServerConfig,
}

impl<S, V, C> RelayServer<S, V, C>
where
    S: RelayStore + Send + Sync + 'static,
    V: RelayAuthVerifier + Send + Sync + 'static,
    C: Clock + Send + Sync + 'static,
{
    pub fn bind(
        service: RelayService<S, V, C>,
        config: RelayServerConfig,
    ) -> Result<Self, ArlogError> {
        config.validate()?;
        let listener = TcpListener::bind(config.bind_addr).map_err(|source| ArlogError::Io {
            context: "bind relay TCP listener",
            source,
        })?;
        let local_addr = listener.local_addr().map_err(|source| ArlogError::Io {
            context: "read relay listener local_addr",
            source,
        })?;
        listener
            .set_nonblocking(true)
            .map_err(|source| ArlogError::Io {
                context: "set relay listener nonblocking",
                source,
            })?;
        let permits = Arc::new(ConnectionPermits::new(
            config.max_conns,
            config.max_sse_conns,
        ));
        Ok(Self {
            listener,
            local_addr,
            service: Arc::new(service),
            hub: Arc::new(RelayEventHub::new()),
            permits,
            config,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn hub(&self) -> Arc<RelayEventHub> {
        Arc::clone(&self.hub)
    }

    /// Serve incoming HTTP/1.1 & SSE connections until `stop` becomes `true`, then drain workers.
    pub fn run(self, stop: Arc<AtomicBool>) -> Result<(), ArlogError> {
        let poll_sleep = Duration::from_millis(RELAY_ACCEPT_POLL_MS);
        let Self {
            listener,
            service,
            hub,
            permits,
            config,
            ..
        } = self;

        while !stop.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((stream, _peer)) => {
                    let Some(conn_guard) = permits.try_acquire_conn() else {
                        send_fast_503(stream);
                        continue;
                    };
                    let svc = Arc::clone(&service);
                    let hub_clone = Arc::clone(&hub);
                    let permits_clone = Arc::clone(&permits);
                    let stop_clone = Arc::clone(&stop);
                    let cfg = config.clone();

                    let spawn_res = thread::Builder::new()
                        .name("arlog-relay-conn".to_owned())
                        .spawn(move || {
                            // Keep `conn_guard` outermost so `svc` drops before `wait_all_drained` wakes.
                            let _guard = conn_guard;
                            handle_connection(
                                stream,
                                svc,
                                hub_clone,
                                permits_clone,
                                stop_clone,
                                cfg,
                            );
                        });
                    if spawn_res.is_err() {
                        // `conn_guard` was moved into closure (dropped on error); nothing leaks.
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(poll_sleep);
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    thread::sleep(poll_sleep);
                }
            }
        }

        hub.shutdown();
        drop(listener);
        drop(service);
        permits.wait_all_drained(Duration::from_secs(SHUTDOWN_DRAIN_TIMEOUT_SECS));
        Ok(())
    }
}

fn send_fast_503(mut stream: TcpStream) {
    let _ = stream.set_nonblocking(true);
    // Drain a small bounded prefix of any queued request bytes to reduce peer TCP RST races.
    let mut scratch = [0u8; FAST_503_DRAIN_BYTES];
    let _ = stream.read(&mut scratch);
    let _ = stream.write(STATIC_503_RESPONSE);
    let _ = stream.shutdown(Shutdown::Write);
}

fn error_write_deadline(
    request_timeout: Duration,
    request_deadline: Option<Instant>,
) -> Option<Instant> {
    let short_dl = Instant::now().checked_add(request_timeout.min(ERROR_WRITE_TIMEOUT_CAP));
    match (request_deadline, short_dl) {
        (Some(req_dl), Some(err_dl)) => Some(if req_dl > Instant::now() {
            req_dl.min(err_dl)
        } else {
            err_dl
        }),
        (None, dl) | (dl, None) => dl,
    }
}

fn handle_connection<S, V, C>(
    mut stream: TcpStream,
    service: Arc<RelayService<S, V, C>>,
    hub: Arc<RelayEventHub>,
    permits: Arc<ConnectionPermits>,
    stop: Arc<AtomicBool>,
    config: RelayServerConfig,
) where
    S: RelayStore + Send + Sync + 'static,
    V: RelayAuthVerifier + Send + Sync + 'static,
    C: Clock + Send + Sync + 'static,
{
    if stream.set_nonblocking(false).is_err() {
        return;
    }
    let _ = stream.set_nodelay(true);

    let deadline = Instant::now().checked_add(config.request_timeout);
    let head = match read_and_parse_head(&mut stream, deadline, &stop) {
        Ok(head) => head,
        Err(HttpReadError::Shutdown) => return,
        Err(HttpReadError::Http(err)) => {
            let err_dl = error_write_deadline(config.request_timeout, deadline);
            let _ = write_error_response(&mut stream, &err, err_dl, &stop);
            return;
        }
    };

    match head.route {
        RelayRoute::Health => {
            let resp = HealthResponse {
                status: "ok",
                protocol_version: RELAY_PROTOCOL_VERSION_V1,
            };
            let _ = write_json_response(&mut stream, 200, "OK", &resp, deadline, &stop);
        }
        RelayRoute::Admin { workspace_id } => {
            let Some(auth) = head.auth else {
                let err_dl = error_write_deadline(config.request_timeout, deadline);
                let _ = write_error_response(
                    &mut stream,
                    &RelayHttpError::internal_error(),
                    err_dl,
                    &stop,
                );
                return;
            };
            // Pre-authenticate root signature, replay window, and admin_seq BEFORE reading body bytes.
            if let Err(err) = service.preverify_authenticated_head(
                &auth,
                "POST",
                &head.path,
                None,
                head.content_length,
            ) {
                let err_dl = error_write_deadline(config.request_timeout, deadline);
                let _ = write_error_response(
                    &mut stream,
                    &RelayHttpError::from_arlog_error(&err),
                    err_dl,
                    &stop,
                );
                return;
            }
            let body = match read_bounded_body(
                &mut stream,
                head.content_length,
                head.leftover,
                deadline,
                &stop,
            ) {
                Ok(b) => b,
                Err(HttpReadError::Shutdown) => return,
                Err(HttpReadError::Http(err)) => {
                    let err_dl = error_write_deadline(config.request_timeout, deadline);
                    let _ = write_error_response(&mut stream, &err, err_dl, &stop);
                    return;
                }
            };
            match service.apply_admin_mutation_json(&auth, &body) {
                Ok((meta, mutation)) => {
                    if let RelayAdminMutation::RevokeMachine { machine_id, .. } = mutation {
                        hub.publish_revocation(&workspace_id, &machine_id);
                    }
                    let revoked_count = meta.machines.values().filter(|m| m.is_revoked()).count();
                    let resp = AdminResponse {
                        workspace_id: meta.workspace_id,
                        admin_seq: meta.admin_seq,
                        enrolled_machines: meta.machines.len(),
                        revoked_machines: revoked_count,
                    };
                    let _ = write_json_response(&mut stream, 200, "OK", &resp, deadline, &stop);
                }
                Err(err) => {
                    let err_dl = error_write_deadline(config.request_timeout, deadline);
                    let _ = write_error_response(
                        &mut stream,
                        &RelayHttpError::from_arlog_error(&err),
                        err_dl,
                        &stop,
                    );
                }
            }
        }
        RelayRoute::PushSnapshot { machine_id, .. } => {
            let Some(auth) = head.auth else {
                let err_dl = error_write_deadline(config.request_timeout, deadline);
                let _ = write_error_response(
                    &mut stream,
                    &RelayHttpError::internal_error(),
                    err_dl,
                    &stop,
                );
                return;
            };
            // Pre-authenticate signature, replay window, slot ownership, monotonic seq, and quota
            // BEFORE buffering up to 64 MiB of request body bytes.
            if let Err(err) = service.preverify_authenticated_head(
                &auth,
                "PUT",
                &head.path,
                Some(&machine_id),
                head.content_length,
            ) {
                let err_dl = error_write_deadline(config.request_timeout, deadline);
                let _ = write_error_response(
                    &mut stream,
                    &RelayHttpError::from_arlog_error(&err),
                    err_dl,
                    &stop,
                );
                return;
            }
            let body = match read_bounded_body(
                &mut stream,
                head.content_length,
                head.leftover,
                deadline,
                &stop,
            ) {
                Ok(b) => b,
                Err(HttpReadError::Shutdown) => return,
                Err(HttpReadError::Http(err)) => {
                    let err_dl = error_write_deadline(config.request_timeout, deadline);
                    let _ = write_error_response(&mut stream, &err, err_dl, &stop);
                    return;
                }
            };
            match service.push_snapshot(&auth, &machine_id, &body) {
                Ok(notif) => {
                    hub.publish_snapshot(notif.clone());
                    let _ = write_json_response(&mut stream, 200, "OK", &notif, deadline, &stop);
                }
                Err(err) => {
                    let err_dl = error_write_deadline(config.request_timeout, deadline);
                    let _ = write_error_response(
                        &mut stream,
                        &RelayHttpError::from_arlog_error(&err),
                        err_dl,
                        &stop,
                    );
                }
            }
        }
        RelayRoute::Slots { workspace_id } => {
            let Some(auth) = head.auth else {
                let err_dl = error_write_deadline(config.request_timeout, deadline);
                let _ = write_error_response(
                    &mut stream,
                    &RelayHttpError::internal_error(),
                    err_dl,
                    &stop,
                );
                return;
            };
            match service.list_slots(&auth) {
                Ok(slots) => {
                    let resp = SlotsResponse {
                        workspace_id,
                        slots,
                    };
                    let _ = write_json_response(&mut stream, 200, "OK", &resp, deadline, &stop);
                }
                Err(err) => {
                    let err_dl = error_write_deadline(config.request_timeout, deadline);
                    let _ = write_error_response(
                        &mut stream,
                        &RelayHttpError::from_arlog_error(&err),
                        err_dl,
                        &stop,
                    );
                }
            }
        }
        RelayRoute::PullSnapshot { machine_id, .. } => {
            let Some(auth) = head.auth else {
                let err_dl = error_write_deadline(config.request_timeout, deadline);
                let _ = write_error_response(
                    &mut stream,
                    &RelayHttpError::internal_error(),
                    err_dl,
                    &stop,
                );
                return;
            };
            match service.pull_snapshot(&auth, &machine_id) {
                Ok((slot, bytes)) => {
                    let seq_str = slot.snapshot_seq.to_string();
                    let extra = [
                        (HEADER_SNAPSHOT_SEQ, seq_str.as_str()),
                        (HEADER_BUNDLE_ID, slot.bundle_id.as_str()),
                        (HEADER_BODY_SHA, slot.blake3_hex.as_str()),
                    ];
                    let _ = write_raw_response(
                        &mut stream,
                        200,
                        "OK",
                        "application/octet-stream",
                        &extra,
                        &bytes,
                        deadline,
                        &stop,
                    );
                }
                Err(err) => {
                    let err_dl = error_write_deadline(config.request_timeout, deadline);
                    let _ = write_error_response(
                        &mut stream,
                        &RelayHttpError::from_arlog_error(&err),
                        err_dl,
                        &stop,
                    );
                }
            }
        }
        RelayRoute::Events { workspace_id } => {
            let Some(auth) = head.auth else {
                let err_dl = error_write_deadline(config.request_timeout, deadline);
                let _ = write_error_response(
                    &mut stream,
                    &RelayHttpError::internal_error(),
                    err_dl,
                    &stop,
                );
                return;
            };
            handle_sse_stream(
                stream,
                workspace_id,
                auth,
                service,
                hub,
                permits,
                stop,
                config,
                deadline,
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_sse_stream<S, V, C>(
    mut stream: TcpStream,
    workspace_id: String,
    auth: RelayAuthEnvelope,
    service: Arc<RelayService<S, V, C>>,
    hub: Arc<RelayEventHub>,
    permits: Arc<ConnectionPermits>,
    stop: Arc<AtomicBool>,
    config: RelayServerConfig,
    handshake_deadline: Option<Instant>,
) where
    S: RelayStore + Send + Sync + 'static,
    V: RelayAuthVerifier + Send + Sync + 'static,
    C: Clock + Send + Sync + 'static,
{
    let Some(_sse_guard) = permits.try_acquire_sse() else {
        let err_dl = error_write_deadline(config.request_timeout, handshake_deadline);
        let _ = write_error_response(
            &mut stream,
            &RelayHttpError::service_unavailable("SSE subscriber limit reached"),
            err_dl,
            &stop,
        );
        return;
    };

    // Snapshot cursor before authz so any concurrent RevokeMachine after authz is guaranteed visible.
    let mut cursor = hub.current_cursor(&workspace_id);
    if let Err(err) = service.authorize_event_stream(&auth) {
        let err_dl = error_write_deadline(config.request_timeout, handshake_deadline);
        let _ = write_error_response(
            &mut stream,
            &RelayHttpError::from_arlog_error(&err),
            err_dl,
            &stop,
        );
        return;
    }

    let write_timeout = config
        .request_timeout
        .min(Duration::from_secs(MAX_SSE_WRITE_TIMEOUT_SECS));
    let init_dl = Instant::now().checked_add(write_timeout);
    if write_sse_headers(&mut stream, init_dl, &stop).is_err() {
        return;
    }

    let self_machine_id = auth.machine_id.as_deref();
    let mut next_heartbeat = Instant::now().checked_add(config.sse_heartbeat);

    loop {
        if stop.load(Ordering::Acquire) || is_peer_disconnected(&stream) {
            return;
        }
        let wait_dur = match next_heartbeat {
            Some(hb) => hb
                .checked_duration_since(Instant::now())
                .unwrap_or(Duration::ZERO)
                .min(SSE_PEER_CHECK_INTERVAL),
            None => SSE_PEER_CHECK_INTERVAL,
        };
        if wait_dur.is_zero() && next_heartbeat.is_some_and(|hb| Instant::now() >= hb) {
            let write_dl = Instant::now().checked_add(write_timeout);
            if write_all_bounded(&mut stream, b": keepalive\n\n", write_dl, &stop).is_err() {
                return;
            }
            next_heartbeat = Instant::now().checked_add(config.sse_heartbeat);
            continue;
        }

        match hub.wait_next(&workspace_id, self_machine_id, &mut cursor, wait_dur, &stop) {
            HubWaitOutcome::Events(batch) => {
                let write_dl = Instant::now().checked_add(write_timeout);
                for (seq, notif) in batch {
                    if stop.load(Ordering::Acquire) {
                        return;
                    }
                    let Ok(json) = serde_json::to_string(&notif) else {
                        return;
                    };
                    let frame = format!("id: {seq}\nevent: snapshot\ndata: {json}\n\n");
                    if write_all_bounded(&mut stream, frame.as_bytes(), write_dl, &stop).is_err() {
                        return;
                    }
                }
                next_heartbeat = Instant::now().checked_add(config.sse_heartbeat);
            }
            HubWaitOutcome::Lagged => {
                let payload = ResyncEventPayload {
                    workspace_id: &workspace_id,
                };
                let Ok(json) = serde_json::to_string(&payload) else {
                    return;
                };
                let frame = format!("event: resync\ndata: {json}\n\n");
                let write_dl = Instant::now().checked_add(write_timeout);
                if write_all_bounded(&mut stream, frame.as_bytes(), write_dl, &stop).is_err() {
                    return;
                }
                next_heartbeat = Instant::now().checked_add(config.sse_heartbeat);
            }
            HubWaitOutcome::Heartbeat => {
                if next_heartbeat.is_some_and(|hb| Instant::now() >= hb) {
                    let write_dl = Instant::now().checked_add(write_timeout);
                    if write_all_bounded(&mut stream, b": keepalive\n\n", write_dl, &stop).is_err()
                    {
                        return;
                    }
                    next_heartbeat = Instant::now().checked_add(config.sse_heartbeat);
                }
            }
            HubWaitOutcome::Revoked | HubWaitOutcome::Shutdown => return,
        }
    }
}

fn is_peer_disconnected(stream: &TcpStream) -> bool {
    let mut byte = [0u8; 1];
    if stream.set_nonblocking(true).is_err() {
        return true;
    }
    let disconnected = match stream.peek(&mut byte) {
        Ok(0) => true,
        Ok(_) => false,
        Err(err)
            if err.kind() == io::ErrorKind::WouldBlock
                || err.kind() == io::ErrorKind::Interrupted =>
        {
            false
        }
        Err(_) => true,
    };
    let _ = stream.set_nonblocking(false);
    disconnected
}
