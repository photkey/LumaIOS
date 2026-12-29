use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use iroh::EndpointId;
use iroh::endpoint::{Connection, SendStream};
use iroh::protocol::{AcceptError, ProtocolHandler};
use serde::{Deserialize, Serialize};
use tokio::sync::{Semaphore, oneshot};
use tokio::task::JoinHandle;
use tracing::{debug, warn};

use crate::crypto::{jitter_duration, write_file_atomic, write_secret_file_atomic};
use crate::protocol::{
    ALPN_LTP_V2, BIND_CONFIRM_TIMEOUT_SECS, ClientMsg, CtrlStreamStatus, HostMsg,
    LTP_PROTOCOL_VERSION, LinkPathKind, LumaRoutingMode, MobileConnState, MobileEvent,
    TransportPolicy, accept_ctrl_uni, encode_endpoint_id, format_protocol_version_mismatch,
    next_conn_gen, normalize_device_code, open_ctrl_uni, parse_endpoint_id, read_ctrl_msg_bounded,
    reject_ctrl_uni, write_ctrl_msg,
};
use crate::registry::acquire_device_code_udp;
use crate::transport_iroh::{collect_conn_ip_addrs, resolve_socket_addr_async};

use super::session::{MobileTestOptions, SessionShared, select_udp_relay_config};
use super::supervisor::spawn_reconnect_supervisor;

const MAX_PREAUTH_CTRL_FRAME_LEN: usize = 64 * 1024;
const MAX_CONCURRENT_BIND_ACCEPTS: usize = 4;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavedPairingRecord {
    pub device_code: String,
    pub host_name: String,
    pub host_endpoint_id: EndpointId,
    pub host_addrs: Vec<SocketAddr>,
    pub policy: TransportPolicy,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CachedDeviceCode {
    endpoint_id: String,
    device_code: String,
}

pub(super) struct PendingBindPrompt {
    pub(super) prompt_id: u64,
    pub(super) request_id: u64,
    pub(super) tx: oneshot::Sender<bool>,
}

struct PendingBindGuard<'a> {
    shared: &'a SessionShared,
    prompt_id: u64,
}

impl Drop for PendingBindGuard<'_> {
    fn drop(&mut self) {
        let mut guard = self
            .shared
            .pending_bind
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if guard
            .as_ref()
            .is_some_and(|p| p.prompt_id == self.prompt_id)
        {
            *guard = None;
        }
    }
}

impl SessionShared {
    #[inline]
    pub(super) fn paired_host_path(&self) -> PathBuf {
        self.storage_dir.join("paired_host.json")
    }

    #[inline]
    pub(super) fn device_code_path(&self) -> PathBuf {
        self.storage_dir.join("device_code.json")
    }

    pub(super) fn current_device_code(&self) -> String {
        self.device_code
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub(super) fn set_device_code_and_emit(&self, code: String, confirmed: bool) {
        let prev = {
            let mut g = self.device_code.write().unwrap_or_else(|e| e.into_inner());
            let old = g.clone();
            *g = code.clone();
            old
        };
        if confirmed {
            self.device_code_confirmed.store(true, Ordering::Release);
        }
        if prev != code {
            self.listener.on_event(MobileEvent::DeviceCodeUpdated {
                device_code: code,
            });
            self.lan_notify.notify_waiters();
        }
    }

    pub(super) fn stop_unpaired_presence_supervisor(&self) {
        if let Some(task) = self
            .presence_task
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            task.abort();
        }
    }

    pub(super) fn stop_device_code_acquire_supervisor(&self) {
        if let Some(task) = self
            .acquire_task
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            task.abort();
        }
    }

    fn unpaired_presence_targets(&self) -> Vec<(EndpointId, Vec<SocketAddr>)> {
        let guard = self.lan_addrs.lock().unwrap_or_else(|e| e.into_inner());
        let mut by_host: HashMap<EndpointId, Vec<SocketAddr>> = HashMap::new();
        for (key, addrs) in guard.iter() {
            let base_key = key.split([' ', '-']).next().unwrap_or(key);
            let Ok(host_id) = parse_endpoint_id(base_key) else {
                continue;
            };
            let entry = by_host.entry(host_id).or_default();
            for &sa in addrs {
                if !entry.contains(&sa) {
                    entry.push(sa);
                }
            }
        }
        by_host.into_iter().collect()
    }

    pub(super) async fn persist_pairing_record_async(
        self: &Arc<Self>,
        rec: SavedPairingRecord,
        require_existing_same_host: bool,
    ) -> Result<bool, String> {
        let shared = Arc::clone(self);
        tokio::task::spawn_blocking(move || {
            let _io_guard = shared
                .pairing_io_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if shared.manual_disconnect.load(Ordering::Acquire) {
                return Ok(false);
            }
            let start_epoch = {
                let current = shared
                    .saved_record
                    .read()
                    .unwrap_or_else(|e| e.into_inner());
                let allowed = if require_existing_same_host {
                    current
                        .as_ref()
                        .is_some_and(|s| s.host_endpoint_id == rec.host_endpoint_id)
                } else {
                    current
                        .as_ref()
                        .is_none_or(|s| s.host_endpoint_id == rec.host_endpoint_id)
                };
                if !allowed {
                    return Ok(false);
                }
                shared.pairing_epoch.load(Ordering::Acquire)
            };
            let paired_path = shared.paired_host_path();
            save_pairing(&paired_path, &rec).map_err(|e| e.to_string())?;
            let mut saved_guard = shared
                .saved_record
                .write()
                .unwrap_or_else(|e| e.into_inner());
            let still_allowed = !shared.manual_disconnect.load(Ordering::Acquire)
                && shared.pairing_epoch.load(Ordering::Acquire) == start_epoch
                && if require_existing_same_host {
                    saved_guard
                        .as_ref()
                        .is_some_and(|s| s.host_endpoint_id == rec.host_endpoint_id)
                } else {
                    saved_guard
                        .as_ref()
                        .is_none_or(|s| s.host_endpoint_id == rec.host_endpoint_id)
                };
            if !still_allowed {
                if saved_guard.is_none() {
                    let _ = std::fs::remove_file(&paired_path);
                }
                return Ok(false);
            }
            *saved_guard = Some(rec);
            shared.pairing_epoch.fetch_add(1, Ordering::AcqRel);
            Ok(true)
        })
        .await
        .map_err(|e| format!("spawn_blocking persist_pairing_record: {e}"))?
    }

    pub(super) async fn rollback_pairing_record_async(self: &Arc<Self>, host_id: EndpointId) {
        let shared = Arc::clone(self);
        let _ = tokio::task::spawn_blocking(move || {
            let _io_guard = shared
                .pairing_io_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let mut saved_guard = shared
                .saved_record
                .write()
                .unwrap_or_else(|e| e.into_inner());
            if saved_guard
                .as_ref()
                .is_some_and(|s| s.host_endpoint_id == host_id)
            {
                *saved_guard = None;
                shared.pairing_epoch.fetch_add(1, Ordering::AcqRel);
                let _ = std::fs::remove_file(shared.paired_host_path());
            }
        })
        .await;
    }

    pub(super) async fn reconcile_and_save_pairing(
        self: &Arc<Self>,
        mut saved: SavedPairingRecord,
        policy: TransportPolicy,
        conn: &Connection,
    ) -> Option<SavedPairingRecord> {
        let mut changed = false;
        let current_code = self.current_device_code();
        if !current_code.is_empty() && saved.device_code != current_code {
            saved.device_code = current_code;
            changed = true;
        }
        if saved.policy != policy {
            saved.policy = policy;
            changed = true;
        }
        let live_addrs = collect_conn_ip_addrs(conn);
        if self.record_verified_host_addrs(
            saved.host_endpoint_id,
            &live_addrs,
            &mut saved.host_addrs,
        ) {
            changed = true;
        }
        if changed {
            match self.persist_pairing_record_async(saved.clone(), true).await {
                Ok(true) => {
                    self.sync_endpoint_relay_policy().await;
                    Some(saved)
                }
                Ok(false) => None,
                Err(err) => {
                    warn!("failed persisting updated pairing record: {err}");
                    Some(saved)
                }
            }
        } else {
            let still_paired = !self.manual_disconnect.load(Ordering::Acquire)
                && self
                    .saved_record
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .as_ref()
                    .is_some_and(|s| s.host_endpoint_id == saved.host_endpoint_id);
            still_paired.then_some(saved)
        }
    }
}

#[derive(Clone)]
pub(super) struct MobileBindAcceptor {
    shared: Arc<SessionShared>,
    accept_permits: Arc<Semaphore>,
}

impl MobileBindAcceptor {
    pub(super) fn new(shared: Arc<SessionShared>) -> Self {
        Self {
            shared,
            accept_permits: Arc::new(Semaphore::new(MAX_CONCURRENT_BIND_ACCEPTS)),
        }
    }
}

impl std::fmt::Debug for MobileBindAcceptor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MobileBindAcceptor").finish_non_exhaustive()
    }
}

impl ProtocolHandler for MobileBindAcceptor {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        let Ok(_permit) = Arc::clone(&self.accept_permits).try_acquire_owned() else {
            connection.close(1u32.into(), b"bind_busy");
            return Ok(());
        };
        let shared = Arc::clone(&self.shared);
        if let Err(err) = handle_incoming_ltp_v2(shared, connection).await {
            debug!("mobile incoming ALPN_LTP_V2 ended: {err}");
        }
        Ok(())
    }
}

async fn finish_and_drain_ctrl(
    mut send: SendStream,
    conn: &Connection,
    code: u32,
    reason: &[u8],
) {
    let _ = send.finish();
    let _ = tokio::time::timeout(Duration::from_millis(1500), send.stopped()).await;
    conn.close(code.into(), reason);
}

async fn handle_incoming_ltp_v2(
    shared: Arc<SessionShared>,
    conn: Connection,
) -> Result<(), String> {
    if shared.manual_disconnect.load(Ordering::Acquire) {
        conn.close(0u32.into(), b"manual_disconnect");
        return Ok(());
    }
    let remote_id = conn.remote_id();

    let (mut ctrl_recv, status, host_ver) = accept_ctrl_uni(&conn, Duration::from_secs(6)).await?;

    if status != CtrlStreamStatus::Ok {
        conn.close(1u32.into(), b"unexpected_ctrl_status");
        return Ok(());
    }
    let saved_host_id = shared
        .saved_record
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .map(|r| r.host_endpoint_id);
    if host_ver != LTP_PROTOCOL_VERSION {
        if saved_host_id.is_none_or(|id| id == remote_id) {
            let reason =
                format_protocol_version_mismatch("手机", LTP_PROTOCOL_VERSION, "电脑", host_ver);
            shared
                .listener
                .on_event(MobileEvent::ProtocolVersionMismatch { reason });
        } else {
            debug!(
                remote = %remote_id,
                host_ver,
                "suppressing ProtocolVersionMismatch event from non-paired peer"
            );
        }
        reject_ctrl_uni(
            &conn,
            CtrlStreamStatus::VersionMismatch,
            1,
            b"protocol_version_mismatch",
        )
        .await;
        return Ok(());
    }

    let first_msg = match tokio::time::timeout(
        Duration::from_secs(6),
        read_ctrl_msg_bounded::<_, HostMsg>(&mut ctrl_recv, MAX_PREAUTH_CTRL_FRAME_LEN),
    )
    .await
    {
        Ok(Ok(Some(msg))) => msg,
        Ok(Ok(None)) => {
            conn.close(0u32.into(), b"preauth_eof");
            return Ok(());
        }
        Ok(Err(e)) => {
            conn.close(1u32.into(), b"invalid_preauth_ctrl");
            return Err(e.to_string());
        }
        Err(_) => {
            conn.close(1u32.into(), b"preauth_timeout");
            return Err("incoming first HostMsg timeout".to_string());
        }
    };

    let mut ctrl_send = open_ctrl_uni(&conn, CtrlStreamStatus::Ok).await?;

    match first_msg {
        HostMsg::BindRequest {
            request_id,
            host_name,
            device_code,
            policy,
        } => {
            let already_paired = shared
                .saved_record
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .is_some();
            if already_paired {
                let _ = write_ctrl_msg(
                    &mut ctrl_send,
                    &ClientMsg::BindResponse {
                        request_id,
                        accepted: false,
                        reason: "该手机已绑定其他电脑，请先在原电脑点击「解绑」".to_string(),
                    },
                )
                .await;
                finish_and_drain_ctrl(ctrl_send, &conn, 1, b"already_paired").await;
                return Ok(());
            }

            let (tx, rx) = oneshot::channel::<bool>();
            let prompt_id = next_conn_gen();
            let bind_busy = {
                let mut guard = shared
                    .pending_bind
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if guard.is_some() {
                    true
                } else {
                    *guard = Some(PendingBindPrompt {
                        prompt_id,
                        request_id,
                        tx,
                    });
                    false
                }
            };
            if bind_busy {
                let _ = write_ctrl_msg(
                    &mut ctrl_send,
                    &ClientMsg::BindResponse {
                        request_id,
                        accepted: false,
                        reason: "手机正在处理另一个绑定确认".to_string(),
                    },
                )
                .await;
                finish_and_drain_ctrl(ctrl_send, &conn, 1, b"bind_busy").await;
                return Ok(());
            }
            let _guard = PendingBindGuard {
                shared: &shared,
                prompt_id,
            };

            shared.listener.on_event(MobileEvent::BindRequestReceived {
                request_id,
                host_name: host_name.clone(),
                timeout_sec: BIND_CONFIRM_TIMEOUT_SECS,
            });

            let decision = tokio::select! {
                res = tokio::time::timeout(
                    Duration::from_secs(u64::from(BIND_CONFIRM_TIMEOUT_SECS)),
                    rx,
                ) => match res {
                    Ok(Ok(acc)) => Ok(acc),
                    Ok(Err(_)) => Err("cancelled"),
                    Err(_) => Err("timeout"),
                },
                _ = conn.closed() => Err("host_cancelled"),
            };

            let accepted = match decision {
                Ok(true) => true,
                Ok(false) => {
                    let _ = write_ctrl_msg(
                        &mut ctrl_send,
                        &ClientMsg::BindResponse {
                            request_id,
                            accepted: false,
                            reason: "用户在手机端拒绝了绑定请求".to_string(),
                        },
                    )
                    .await;
                    finish_and_drain_ctrl(ctrl_send, &conn, 0, b"bind_rejected").await;
                    return Ok(());
                }
                Err(_) => {
                    shared
                        .listener
                        .on_event(MobileEvent::BindRequestCancelled { request_id });
                    conn.close(0u32.into(), b"bind_cancelled");
                    return Ok(());
                }
            };

            let effective_device_code = normalize_device_code(&device_code)
                .ok()
                .unwrap_or_else(|| shared.current_device_code());
            if !effective_device_code.is_empty() && shared.current_device_code().is_empty() {
                shared.set_device_code_and_emit(effective_device_code.clone(), false);
            }
            let host_addrs = if policy.routing_mode == LumaRoutingMode::ForceRelay {
                Vec::new()
            } else {
                collect_conn_ip_addrs(&conn)
            };
            let force_relay_bind = policy.routing_mode == LumaRoutingMode::ForceRelay;
            let rec = SavedPairingRecord {
                device_code: effective_device_code,
                host_name,
                host_endpoint_id: remote_id,
                host_addrs,
                policy,
            };
            if !shared
                .persist_pairing_record_async(rec.clone(), false)
                .await?
            {
                let _ = write_ctrl_msg(
                    &mut ctrl_send,
                    &ClientMsg::BindResponse {
                        request_id,
                        accepted: false,
                        reason: "绑定被并发取消或已配对其他主机".to_string(),
                    },
                )
                .await;
                finish_and_drain_ctrl(ctrl_send, &conn, 0, b"bind_superseded").await;
                return Ok(());
            }

            shared
                .version_mismatch_paused
                .store(false, Ordering::Release);
            shared.stop_unpaired_presence_supervisor();

            // Write BindResponse BEFORE mutating the live endpoint's RelayMap so changing
            // relay URLs/mode never drops the relay leg carrying BindResponse itself.
            if let Err(err) = write_ctrl_msg(
                &mut ctrl_send,
                &ClientMsg::BindResponse {
                    request_id,
                    accepted,
                    reason: String::new(),
                },
            )
            .await
            {
                shared.rollback_pairing_record_async(remote_id).await;
                shared.emit_connection_changed(MobileConnState::Unpaired, "");
                if !shared.manual_disconnect.load(Ordering::Acquire) {
                    spawn_unpaired_presence_supervisor(Arc::clone(&shared));
                }
                return Err(err);
            }

            shared.sync_endpoint_relay_policy().await;
            shared.emit_connection_changed(
                MobileConnState::Connecting,
                &encode_endpoint_id(&remote_id),
            );

            let caps_opt = shared
                .last_capabilities
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            if let Some(caps) = caps_opt {
                let _ = write_ctrl_msg(&mut ctrl_send, &ClientMsg::Capabilities(caps)).await;
            }
            finish_and_drain_ctrl(ctrl_send, &conn, 0, b"bind_complete").await;
            if force_relay_bind {
                let s = Arc::clone(&shared);
                shared.rt_handle.spawn(async move {
                    s.prepare_clean_force_relay_endpoint().await;
                    spawn_reconnect_supervisor(s);
                });
            } else {
                spawn_reconnect_supervisor(Arc::clone(&shared));
            }
            Ok(())
        }
        other => {
            warn!("unexpected first HostMsg on incoming mobile LTP v2: {other:?}");
            conn.close(1u32.into(), b"mobile_dials_only");
            Ok(())
        }
    }
}

async fn resolve_registry_udp_target_async(
    test_opts: &MobileTestOptions,
    saved_opt: Option<&SavedPairingRecord>,
) -> Option<(Option<SocketAddr>, String)> {
    let (addr_str, token) = select_udp_relay_config(test_opts, saved_opt);
    let chosen = addr_str?;
    let sa = resolve_socket_addr_async(&chosen).await;
    Some((sa, token))
}

pub(super) fn spawn_device_code_acquire_supervisor(shared: Arc<SessionShared>) {
    if shared.device_code_confirmed.load(Ordering::Acquire)
        || shared.manual_disconnect.load(Ordering::Acquire)
    {
        return;
    }
    if shared
        .test_opts
        .udp_relay_addr
        .trim()
        .eq_ignore_ascii_case("disabled")
    {
        return;
    }
    let mut guard = shared
        .acquire_task
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if guard.as_ref().is_some_and(|t| !t.is_finished()) {
        return;
    }
    let s = Arc::clone(&shared);
    *guard = Some(shared.rt_handle.spawn(async move {
        let mut backoff = Duration::from_secs(1);
        loop {
            if s.manual_disconnect.load(Ordering::Acquire)
                || s.device_code_confirmed.load(Ordering::Acquire)
            {
                break;
            }
            let saved_opt = s
                .saved_record
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            let Some((sa_opt, token)) =
                resolve_registry_udp_target_async(&s.test_opts, saved_opt.as_ref()).await
            else {
                break;
            };
            if let Some(relay_sa) = sa_opt {
                let loopback_only = relay_sa.ip().is_loopback();
                match acquire_device_code_udp(&s.secret_key, relay_sa, &token, loopback_only).await
                {
                    Ok(code) => {
                        let ep_id = encode_endpoint_id(&s.secret_key.public());
                        let cache_path = s.device_code_path();
                        let code_for_save = code.clone();
                        let _ = tokio::task::spawn_blocking(move || {
                            if let Err(err) =
                                save_cached_device_code(&cache_path, &ep_id, &code_for_save)
                            {
                                warn!("failed persisting cached device code: {err}");
                            }
                        })
                        .await;
                        s.set_device_code_and_emit(code, true);
                        break;
                    }
                    Err(err) => {
                        debug!(%relay_sa, "acquire 12-digit device code failed, will retry: {err}");
                    }
                }
            } else {
                debug!("registry UDP host resolution pending, will retry");
            }
            let wait = jitter_duration(backoff);
            backoff = (backoff * 2).min(Duration::from_secs(15));
            tokio::select! {
                _ = s.lan_notify.notified() => {
                    backoff = Duration::from_secs(1);
                }
                _ = tokio::time::sleep(wait) => {}
            }
        }
    }));
}

pub(super) fn spawn_unpaired_presence_supervisor(shared: Arc<SessionShared>) {
    let mut guard = shared
        .presence_task
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if guard.as_ref().is_some_and(|t| !t.is_finished()) {
        return;
    }
    let s = Arc::clone(&shared);
    *guard = Some(shared.rt_handle.spawn(async move {
        loop {
            if s.manual_disconnect.load(Ordering::Acquire)
                || s.saved_record
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .is_some()
            {
                break;
            }
            let targets = s.unpaired_presence_targets();
            if !targets.is_empty()
                && let Ok(ep) = s.ensure_persistent_endpoint().await
            {
                let advertised_code = s.current_device_code();
                for (host_id, addrs) in targets {
                    let dial_addr = s.build_dial_addr(host_id, &addrs);
                    let ep_c = ep.clone();
                    let code_c = advertised_code.clone();
                    let _ = tokio::time::timeout(Duration::from_secs(3), async move {
                        if let Ok(conn) = ep_c.connect(dial_addr, ALPN_LTP_V2).await {
                            if let Ok(mut send) = open_ctrl_uni(&conn, CtrlStreamStatus::Ok).await {
                                let _ = write_ctrl_msg(
                                    &mut send,
                                    &ClientMsg::LanPresence {
                                        device_code: code_c,
                                    },
                                )
                                .await;
                                let _ = send.finish();
                                let _ = tokio::time::timeout(
                                    Duration::from_millis(500),
                                    send.stopped(),
                                )
                                .await;
                            }
                            conn.close(0u32.into(), b"lan_presence");
                        }
                    })
                    .await;
                }
            }
            tokio::select! {
                _ = s.lan_notify.notified() => {}
                _ = tokio::time::sleep(Duration::from_secs(4)) => {}
            }
        }
    }));
}

/// Clears in-memory pairing & detaches spool handles immediately without blocking Tokio workers,
/// offloading `pairing_io_lock`, file unlink, and orphan cleanup onto `spawn_blocking`.
fn begin_remote_unpair(shared: &Arc<SessionShared>) -> (u64, JoinHandle<()>) {
    shared
        .version_mismatch_paused
        .store(false, Ordering::Release);
    shared.stop_reconnect_supervisor();
    let unpair_epoch = {
        let mut saved_guard = shared
            .saved_record
            .write()
            .unwrap_or_else(|e| e.into_inner());
        *saved_guard = None;
        shared.pairing_epoch.fetch_add(1, Ordering::AcqRel) + 1
    };
    shared.teardown_session_only_sync(b"unpaired");
    shared.ingest.reset_to_standby();
    let detached_spools = shared.spool.detach_all();
    shared.ingest.sync_backfill_drain_state();
    if let Some(ref mut caps) = *shared
        .last_capabilities
        .lock()
        .unwrap_or_else(|e| e.into_inner())
    {
        caps.local_selection_override = false;
    }
    shared.relay_policy_gen.fetch_add(1, Ordering::AcqRel);
    shared.path_selector.set_routing_mode(LumaRoutingMode::Auto);
    {
        let s = Arc::clone(shared);
        shared.rt_handle.spawn(async move {
            s.sync_endpoint_relay_policy().await;
        });
    }
    shared
        .path_kind
        .store(LinkPathKind::Disconnected.to_u8(), Ordering::Release);
    shared.srtt_us.store(0, Ordering::Release);
    shared.clock.reset_filter();

    let s_io = Arc::clone(shared);
    let io_task = shared.rt_handle.spawn_blocking(move || {
        {
            let _io_guard = s_io
                .pairing_io_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let should_remove = {
                let saved_guard = s_io
                    .saved_record
                    .read()
                    .unwrap_or_else(|e| e.into_inner());
                saved_guard.is_none()
                    && s_io.pairing_epoch.load(Ordering::Acquire) == unpair_epoch
            };
            if should_remove {
                let _ = std::fs::remove_file(s_io.paired_host_path());
            }
        }
        drop(detached_spools);
        s_io.spool.cleanup_orphan_files();
    });
    (unpair_epoch, io_task)
}

pub(super) async fn apply_remote_unpair(shared: &Arc<SessionShared>, emit_unpaired_ev: bool) {
    let (unpair_epoch, io_task) = begin_remote_unpair(shared);
    // Run post-I/O UI notification & supervisor startup on a detached runtime task so aborting
    // the caller (e.g. superseded reader_task / reconnect_task) cannot wedge the client unpaired.
    let s = Arc::clone(shared);
    let finish_task = shared.rt_handle.spawn(async move {
        let _ = io_task.await;
        if s.pairing_epoch.load(Ordering::Acquire) != unpair_epoch {
            return;
        }
        s.emit_connection_changed(MobileConnState::Unpaired, "");
        if emit_unpaired_ev {
            s.listener.on_event(MobileEvent::Unpaired);
        }
        if !s.manual_disconnect.load(Ordering::Acquire) {
            spawn_device_code_acquire_supervisor(Arc::clone(&s));
            spawn_unpaired_presence_supervisor(Arc::clone(&s));
        }
    });
    let _ = finish_task.await;
}

pub(super) fn load_pairing(path: &Path) -> Option<SavedPairingRecord> {
    let data = std::fs::read(path).ok()?;
    serde_json::from_slice::<SavedPairingRecord>(&data).ok()
}

fn save_pairing(path: &Path, rec: &SavedPairingRecord) -> Result<(), String> {
    let json = serde_json::to_vec_pretty(rec).map_err(|e| format!("encode pairing json: {e}"))?;
    write_secret_file_atomic(path, &json)
}

pub(super) fn load_cached_device_code(path: &Path, expected_endpoint_id: &str) -> Option<String> {
    let data = std::fs::read(path).ok()?;
    let cached = serde_json::from_slice::<CachedDeviceCode>(&data).ok()?;
    if cached.endpoint_id != expected_endpoint_id {
        return None;
    }
    normalize_device_code(&cached.device_code).ok()
}

fn save_cached_device_code(
    path: &Path,
    endpoint_id: &str,
    device_code: &str,
) -> Result<(), String> {
    let payload = CachedDeviceCode {
        endpoint_id: endpoint_id.to_string(),
        device_code: device_code.to_string(),
    };
    let json = serde_json::to_vec_pretty(&payload)
        .map_err(|e| format!("encode cached device code json: {e}"))?;
    write_file_atomic(path, &json)
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::sync::atomic::AtomicU32;

    use bytes::Bytes;
    use iroh::endpoint::{ConnectionError, presets};
    use iroh::protocol::Router;
    use iroh::{Endpoint, RelayMode, SecretKey};

    use super::*;
    use crate::mobile_client::session::LumaMobileClient;
    use crate::protocol::{
        ClientConfig, LtpFrameHeader, MobileEventListener, encode_ctrl_stream_header,
    };

    #[tokio::test]
    async fn mobile_bind_acceptor_caps_concurrency_and_preauth_frame_size() {
        struct NoopListener;
        impl MobileEventListener for NoopListener {
            fn on_event(&self, _event: MobileEvent) {}
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let client = LumaMobileClient::new_with_test_opts(
            ClientConfig {
                device_seed: String::new(),
                storage_dir: dir.path().to_string_lossy().into_owned(),
            },
            MobileTestOptions::loopback(),
            Box::new(NoopListener),
        )
        .expect("mobile client");

        let acceptor = MobileBindAcceptor::new(Arc::clone(&client.shared));
        let permits = Arc::clone(&acceptor.accept_permits);
        let srv_ep = Endpoint::builder(presets::N0)
            .relay_mode(RelayMode::Disabled)
            .clear_address_lookup()
            .alpns(vec![ALPN_LTP_V2.to_vec()])
            .bind_addr(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .unwrap()
            .bind()
            .await
            .unwrap();
        let srv_addr = srv_ep.addr();
        let router = Router::builder(srv_ep.clone())
            .accept(ALPN_LTP_V2, acceptor)
            .spawn();

        let peer_ep = Endpoint::builder(presets::N0)
            .relay_mode(RelayMode::Disabled)
            .clear_address_lookup()
            .alpns(vec![ALPN_LTP_V2.to_vec()])
            .bind_addr(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .unwrap()
            .bind()
            .await
            .unwrap();

        // 1. Saturate all MAX_CONCURRENT_BIND_ACCEPTS permits with idle incoming connections.
        let mut held = Vec::with_capacity(MAX_CONCURRENT_BIND_ACCEPTS);
        for _ in 0..MAX_CONCURRENT_BIND_ACCEPTS {
            let conn = peer_ep
                .connect(srv_addr.clone(), ALPN_LTP_V2)
                .await
                .expect("dial held conn");
            held.push(conn);
        }
        tokio::time::timeout(Duration::from_secs(2), async {
            while permits.available_permits() > 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("all 4 bind accept permits must be acquired");

        // 2. Excess 5th connection must be rejected immediately with `bind_busy`.
        let excess = peer_ep
            .connect(srv_addr.clone(), ALPN_LTP_V2)
            .await
            .expect("dial excess conn");
        let close_err = tokio::time::timeout(Duration::from_secs(2), excess.closed())
            .await
            .expect("excess conn must close promptly");
        assert!(
            matches!(
                close_err,
                ConnectionError::ApplicationClosed(ref c) if c.reason.as_ref() == b"bind_busy"
            ),
            "expected ApplicationClosed(bind_busy), got {close_err:?}"
        );

        // 3. Closing held connections releases all permits back to MAX_CONCURRENT_BIND_ACCEPTS.
        for conn in held {
            conn.close(0u32.into(), b"done");
        }
        tokio::time::timeout(Duration::from_secs(2), async {
            while permits.available_permits() < MAX_CONCURRENT_BIND_ACCEPTS {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("all permits must be released after connections close");

        // 4. Oversize pre-auth frame length (> 64 KiB) must be rejected immediately.
        let oversize_conn = peer_ep
            .connect(srv_addr, ALPN_LTP_V2)
            .await
            .expect("dial oversize conn");
        let mut tx = oversize_conn.open_uni().await.unwrap();
        tx.write_all(&encode_ctrl_stream_header(
            CtrlStreamStatus::Ok,
            LTP_PROTOCOL_VERSION,
        ))
        .await
        .unwrap();
        let bad_len = (MAX_PREAUTH_CTRL_FRAME_LEN as u32) + 1;
        tx.write_all(&bad_len.to_le_bytes()).await.unwrap();
        tx.write_all(&[0xAB; 16]).await.unwrap();
        let _ = tx.finish();
        let oversize_close = tokio::time::timeout(Duration::from_secs(2), oversize_conn.closed())
            .await
            .expect("oversize pre-auth conn must close promptly");
        assert!(
            matches!(
                oversize_close,
                ConnectionError::ApplicationClosed(ref c)
                    if c.reason.as_ref() == b"invalid_preauth_ctrl"
            ),
            "expected ApplicationClosed(invalid_preauth_ctrl), got {oversize_close:?}"
        );

        peer_ep.close().await;
        let _ = router.shutdown().await;
        tokio::task::spawn_blocking(move || {
            client.disconnect();
            drop(client);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn remote_unpair_clears_memory_immediately_and_protects_rapid_repair() {
        struct CountingListener {
            unpaired_events: Arc<AtomicU32>,
        }
        impl MobileEventListener for CountingListener {
            fn on_event(&self, event: MobileEvent) {
                if matches!(event, MobileEvent::Unpaired) {
                    self.unpaired_events.fetch_add(1, Ordering::AcqRel);
                }
            }
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let unpaired_events = Arc::new(AtomicU32::new(0));
        let client = LumaMobileClient::new_with_test_opts(
            ClientConfig {
                device_seed: String::new(),
                storage_dir: dir.path().to_string_lossy().into_owned(),
            },
            MobileTestOptions::loopback(),
            Box::new(CountingListener {
                unpaired_events: Arc::clone(&unpaired_events),
            }),
        )
        .expect("mobile client");

        let host_a = SecretKey::from_bytes(&[0x11; 32]).public();
        let host_b = SecretKey::from_bytes(&[0x22; 32]).public();
        let rec_a = SavedPairingRecord {
            device_code: "111111111111".into(),
            host_name: "HostA".into(),
            host_endpoint_id: host_a,
            host_addrs: Vec::new(),
            policy: TransportPolicy::default(),
        };
        assert!(
            client
                .shared
                .persist_pairing_record_async(rec_a.clone(), false)
                .await
                .unwrap()
        );
        assert!(client.is_paired());
        assert!(client.shared.paired_host_path().exists());

        // Seed a spooled frame so detach_all() is exercised too.
        client.shared.spool.begin_epoch(4).unwrap();
        let hdr = LtpFrameHeader {
            epoch: 4,
            frame_id: 0,
            gop_idr_frame_id: 0,
            base_seq: 0,
            capture_utc_us: 0,
            width: 1280,
            height: 720,
            nominal_fps: 60,
            flags: 0,
            color_spec: 0,
            reserved: 0,
        };
        client
            .shared
            .spool
            .append_frame(4, hdr, Bytes::from_static(&[1, 2, 3]))
            .unwrap();
        assert_eq!(client.shared.spool.unacked_frames(), 1);

        // 1. Abort-safety + non-blocking memory clear: hold `pairing_io_lock` on a helper thread,
        //    call `apply_remote_unpair` from a task, abort that caller once memory clears, then
        //    release `pairing_io_lock` and verify file unlink + `MobileEvent::Unpaired` still finish.
        {
            let (hold_ready_tx, hold_ready_rx) = std::sync::mpsc::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            let s_hold = Arc::clone(&client.shared);
            let hold_thread = std::thread::spawn(move || {
                let _hold = s_hold.pairing_io_lock.lock().unwrap();
                let _ = hold_ready_tx.send(());
                let _ = release_rx.recv();
            });
            hold_ready_rx.recv().unwrap();

            let s_caller = Arc::clone(&client.shared);
            let caller = tokio::spawn(async move {
                apply_remote_unpair(&s_caller, true).await;
            });
            tokio::time::timeout(Duration::from_secs(2), async {
                while client.is_paired() {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            })
            .await
            .expect("saved_record must clear immediately before pairing_io_lock releases");
            assert_eq!(
                client.shared.spool.unacked_frames(),
                0,
                "spool handles must detach immediately"
            );
            // Yield once so `apply_remote_unpair` spawns `finish_task` and suspends at `.await`.
            tokio::task::yield_now().await;
            caller.abort();
            let _ = caller.await;

            let _ = release_tx.send(());
            hold_thread.join().unwrap();
        }
        tokio::time::timeout(Duration::from_secs(2), async {
            while unpaired_events.load(Ordering::Acquire) == 0
                || client.shared.paired_host_path().exists()
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect(
            "detached unpair completion must unlink file and emit Unpaired even if caller aborts",
        );
        assert_eq!(unpaired_events.load(Ordering::Acquire), 1);

        // 2. Rapid re-pair race: pair to host A, hold `pairing_io_lock`, trigger remote unpair,
        //    then commit host B while the unpair's blocking task is still queued on `pairing_io_lock`.
        assert!(
            client
                .shared
                .persist_pairing_record_async(rec_a, false)
                .await
                .unwrap()
        );
        let rec_b = SavedPairingRecord {
            device_code: "222222222222".into(),
            host_name: "HostB".into(),
            host_endpoint_id: host_b,
            host_addrs: Vec::new(),
            policy: TransportPolicy::default(),
        };
        let io_task = {
            let _hold = client.shared.pairing_io_lock.lock().unwrap();
            let (_unpair_ep, io_task) = begin_remote_unpair(&client.shared);
            // Simulate rapid re-pair winning `pairing_io_lock` ahead of the queued unpair unlink.
            save_pairing(&client.shared.paired_host_path(), &rec_b).unwrap();
            {
                let mut saved_guard = client.shared.saved_record.write().unwrap();
                *saved_guard = Some(rec_b.clone());
                client.shared.pairing_epoch.fetch_add(1, Ordering::AcqRel);
            }
            io_task
        };
        io_task.await.expect("stale unpair blocking io");
        assert!(client.is_paired());
        let on_disk = load_pairing(&client.shared.paired_host_path())
            .expect("rapid re-pair paired_host.json must survive stale unpair unlink");
        assert_eq!(on_disk.host_endpoint_id, host_b);
        assert_eq!(on_disk.host_name, "HostB");

        tokio::task::spawn_blocking(move || {
            client.disconnect();
            drop(client);
        })
        .await
        .unwrap();
    }
}
