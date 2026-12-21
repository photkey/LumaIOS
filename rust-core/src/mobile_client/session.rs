#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use bytes::Bytes;
use iroh::endpoint::Connection;
use iroh::protocol::{AcceptError, ProtocolHandler, Router};
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMap, RelayMode, SecretKey, TransportAddr};
use moq_net::origin;
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::clock::{CLOCK_PONG_LEN, ClockPing, ClockPong, MasterClock, clock_mono_us};
use crate::crypto::{
    default_iroh_relay_url, default_moq_relay_url, default_relay_token, jitter_duration,
    load_or_create_secret_key, write_file_atomic,
};
use crate::mobile_client::ingest::{MediaIngestEngine, MobileRamPool};
use crate::protocol::{
    ALPN_CTRL, ALPN_MOQ, BIND_CONFIRM_TIMEOUT_SECS, ClientConfig, ClientError, ClientMsg,
    ColorSpec, DeviceCapabilities, HostMsg, IrohRelayMode, LinkPathKind, MIN_LIVE_ABR_BITRATE_BPS,
    MODE_LIVE, MODE_RECORD, MODE_STANDBY, MOQ_HANDSHAKE_TIMEOUT, MobileConnState, MobileEvent,
    MobileEventListener, MobileIdentity, MobileNetworkKind, MoqRouting, TelemetrySnapshot,
    ThermalState, TrackBeginParams, encode_device_code, format_device_code_short, moq_namespace_prefix,
    moq_versions, next_conn_gen, parse_device_code, peer_node_id, read_ctrl_msg, write_ctrl_msg,
};
use crate::relay_link::{RelayLinkConfig, RelayLinkHandle, spawn_relay_link};
use crate::transport_iroh::{
    IrohSession, RateController, RateSample, apply_endpoint_relay_map,
    bind_client_endpoint_on_port, inspect_connection_path, resolve_relay_map,
};

/// Inbound control silence timeout before tearing down a black-hole cellular connection.
const INBOUND_SILENCE_WATCHDOG: Duration = Duration::from_secs(12);
/// Delay before dialing fallback `luma-relay` (`39411`) in `MoqRouting::Auto` when direct UDP `ALPN_MOQ` is not yet ready.
const AUTO_RELAY_ARM_DELAY: Duration = Duration::from_millis(600);
/// Duration direct UDP `ALPN_MOQ` (`!is_relay()`) must stay healthy before parking idle `luma-relay` (`39411`).
const AUTO_RELAY_PARK_DELAY: Duration = Duration::from_secs(3);
/// Maximum time `ALPN_MOQ` may remain on `iroh-relay` TCP `:3340` before yielding media to pure-UDP `luma-relay` (`39411`).
const DIRECT_MOQ_RELAY_DEGRADE_LIMIT: Duration = Duration::from_millis(1200);
/// Maximum duration without incoming QUIC/UDP ACK packets while actively encoding frames before switching to `luma-relay`.
const DIRECT_MOQ_BLACKHOLE_TIMEOUT: Duration = Duration::from_millis(3500);
/// Safety fallback timeout for releasing `retired_record_track` if host disconnects before `ArchiveDrained`.
const RETIRED_RECORD_FALLBACK_RELEASE: Duration = Duration::from_secs(90);

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavedPairingRecord {
    pub assigned_device_id: String,
    pub alias: String,
    pub host_endpoint_id: EndpointId,
    pub host_addrs: Vec<SocketAddr>,
    pub iroh_relay_mode: IrohRelayMode,
    pub custom_iroh_relay_urls: Vec<String>,
    pub iroh_relay_token: String,
    pub moq_relay_url: String,
    pub moq_relay_token: String,
    pub moq_routing: MoqRouting,
}

#[derive(Clone, PartialEq, Eq)]
struct HealthState {
    battery_percent: u8,
    thermal_state: ThermalState,
    bluetooth_audio: bool,
    camera_health_code: String,
}

impl Default for HealthState {
    fn default() -> Self {
        Self {
            battery_percent: 100,
            thermal_state: ThermalState::Nominal,
            bluetooth_audio: false,
            camera_health_code: "ok".to_string(),
        }
    }
}

struct PersistentNode {
    endpoint: Endpoint,
    router: Router,
}

struct PersistentOrigin {
    host_id: EndpointId,
    device_id: String,
    origin: origin::Producer,
    driver_task: JoinHandle<()>,
}

struct PendingBindPrompt {
    prompt_id: u64,
    request_id: u64,
    tx: oneshot::Sender<bool>,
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

struct MediaTransportHandles {
    direct_moq_shutdown: Option<CancellationToken>,
    direct_moq_task: Option<JoinHandle<()>>,
    relay_link: Option<RelayLinkHandle>,
}

impl MediaTransportHandles {
    async fn shutdown(&mut self) {
        if let Some(tok) = self.direct_moq_shutdown.take() {
            tok.cancel();
        }
        if let Some(task) = self.direct_moq_task.take() {
            task.abort();
        }
        if let Some(link) = self.relay_link.take() {
            link.shutdown().await;
        }
    }
}

impl Drop for MediaTransportHandles {
    fn drop(&mut self) {
        if let Some(tok) = self.direct_moq_shutdown.take() {
            tok.cancel();
        }
        if let Some(task) = self.direct_moq_task.take() {
            task.abort();
        }
    }
}

struct ActiveConnectionHandles {
    conn_gen: u64,
    is_outbound: bool,
    alive: Arc<AtomicBool>,
    ctrl_conn: Connection,
    ctrl_tx: mpsc::UnboundedSender<ClientMsg>,
    shutdown: CancellationToken,
    tasks: Vec<JoinHandle<()>>,
}

struct SessionShared {
    config: ClientConfig,
    secret_key: SecretKey,
    device_code: String,
    listener: Arc<Box<dyn MobileEventListener>>,
    ram_pool: Arc<MobileRamPool>,
    rate_ctrl: Arc<RateController>,
    clock: Arc<MasterClock>,
    ingest: Arc<MediaIngestEngine>,
    active_moq_conns: Mutex<HashMap<u64, Connection>>,
    relay_rtt_us: Mutex<Option<Arc<AtomicU64>>>,
    health: Mutex<HealthState>,
    lan_addrs: Mutex<HashMap<String, Vec<SocketAddr>>>,
    lan_notify: Arc<Notify>,
    connected_notify: Notify,
    last_capabilities: Mutex<Option<DeviceCapabilities>>,
    pending_bind: Mutex<Option<PendingBindPrompt>>,
    srtt_us: AtomicU64,
    path_kind: AtomicU8,
    network_kind: AtomicU8,
    connected: AtomicBool,
    manual_disconnect: AtomicBool,
    reconnect_seq: AtomicU64,
    ping_seq: AtomicU64,
    next_session_gen: AtomicU64,
    active_session_gen: AtomicU64,
    saved_record: RwLock<Option<SavedPairingRecord>>,
    pairing_io_lock: Mutex<()>,
    node: tokio::sync::Mutex<Option<PersistentNode>>,
    endpoint_relay_map: Mutex<RelayMap>,
    persistent_origin: Mutex<Option<PersistentOrigin>>,
    active_conn: Mutex<Option<ActiveConnectionHandles>>,
    reconnect_task: Mutex<Option<(u64, JoinHandle<()>)>>,
    presence_task: Mutex<Option<JoinHandle<()>>>,
    rt_handle: tokio::runtime::Handle,
}

impl SessionShared {
    /// Atomically verifies that pairing still trusts `expected_host` and `manual_disconnect` is not
    /// set before registering `conn`; otherwise closes `conn` immediately (closing the TOCTOU window
    /// with concurrent `unpair`/`apply_remote_unpair`/`disconnect` and tracking overlapping MoQ links).
    fn try_register_active_moq_conn(
        &self,
        conn_gen: u64,
        conn: Connection,
        expected_host: EndpointId,
    ) -> bool {
        let saved = self.saved_record.read().unwrap_or_else(|e| e.into_inner());
        let mut conns = self
            .active_moq_conns
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let trusted = !self.manual_disconnect.load(Ordering::Acquire)
            && saved
                .as_ref()
                .is_some_and(|s| s.host_endpoint_id == expected_host);
        if !trusted {
            drop(conns);
            drop(saved);
            conn.close(401u32.into(), b"unpaired_or_disconnected");
            return false;
        }
        conns.insert(conn_gen, conn);
        true
    }

    fn close_all_active_moq_conns(&self, reason: &[u8]) {
        let conns: Vec<Connection> = {
            let mut guard = self
                .active_moq_conns
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.drain().map(|(_, c)| c).collect()
        };
        for conn in conns {
            conn.close(0u32.into(), reason);
        }
    }

    fn clear_active_moq_conn(&self, conn_gen: u64) {
        self.active_moq_conns
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&conn_gen);
    }

    fn set_relay_rtt_handle(&self, handle: Option<Arc<AtomicU64>>) {
        *self.relay_rtt_us.lock().unwrap_or_else(|e| e.into_inner()) = handle;
    }

    fn inspect_media_path(&self, ctrl_conn: &Connection, ep: &Endpoint) -> (LinkPathKind, u64) {
        let force_relay = self
            .saved_record
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .is_some_and(|r| r.moq_routing == MoqRouting::ForceRelay);
        let (ctrl_pk, ctrl_srtt) = inspect_connection_path(ctrl_conn, Some(ep));
        if force_relay && ctrl_pk != LinkPathKind::Disconnected {
            let relay_srtt = self
                .relay_rtt_us
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
                .map(|a| a.load(Ordering::Acquire))
                .filter(|&us| us > 0)
                .unwrap_or(ctrl_srtt);
            return (LinkPathKind::MoqRelay, relay_srtt);
        }
        let moq_opt = self
            .active_moq_conns
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|(_, c)| c.close_reason().is_none())
            .max_by_key(|(g, _)| **g)
            .map(|(_, c)| c.clone());
        if let Some(ref mc) = moq_opt {
            let (pk, srtt) = inspect_connection_path(mc, Some(ep));
            if pk != LinkPathKind::Disconnected && pk != LinkPathKind::IrohRelay {
                return (pk, srtt);
            }
        }
        if let Some(relay_srtt) = self
            .relay_rtt_us
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|a| a.load(Ordering::Acquire))
            .filter(|&us| us > 0)
        {
            return (LinkPathKind::MoqRelay, relay_srtt);
        }
        (ctrl_pk, ctrl_srtt)
    }

    fn identity(&self) -> MobileIdentity {
        MobileIdentity {
            device_model: self.config.device_model.clone(),
            os: self.config.os.clone(),
            os_version: self.config.os_version.clone(),
        }
    }

    fn effective_moq_relay(&self, rec_url: &str, rec_tok: &str) -> (String, String) {
        let cfg_url = self.config.moq_relay_url.trim();
        if cfg_url.eq_ignore_ascii_case("disabled")
            || rec_url.trim().eq_ignore_ascii_case("disabled")
        {
            return (String::new(), String::new());
        }
        let url = if !rec_url.trim().is_empty() {
            rec_url.trim().to_string()
        } else if !cfg_url.is_empty() {
            cfg_url.to_string()
        } else {
            default_moq_relay_url()
        };
        if url.is_empty() {
            return (String::new(), String::new());
        }
        let tok = if !rec_tok.trim().is_empty() {
            rec_tok.trim().to_string()
        } else if !self.config.moq_relay_token.trim().is_empty() {
            self.config.moq_relay_token.trim().to_string()
        } else {
            default_relay_token()
        };
        (url, tok)
    }

    fn resolve_unpaired_relay_map(&self) -> Result<RelayMap, ClientError> {
        let raw = self.config.iroh_relay_url.trim();
        if raw.eq_ignore_ascii_case("disabled") {
            return Ok(RelayMap::empty());
        }
        let url = if raw.is_empty() {
            default_iroh_relay_url()
        } else {
            raw.to_string()
        };
        if url.is_empty() {
            return Ok(RelayMap::empty());
        }
        let tok = if self.config.iroh_relay_token.trim().is_empty() {
            default_relay_token()
        } else {
            self.config.iroh_relay_token.trim().to_string()
        };
        resolve_relay_map(
            IrohRelayMode::Custom,
            &[url],
            (!tok.is_empty()).then_some(tok.as_str()),
        )
        .map_err(ClientError::InvalidConfig)
    }

    fn resolve_effective_relay_map(&self) -> Result<(RelayMap, bool), ClientError> {
        let is_loopback_sentinel = self
            .config
            .iroh_relay_url
            .trim()
            .eq_ignore_ascii_case("disabled");
        let saved_opt = self
            .saved_record
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(rec) = saved_opt {
            let map = resolve_relay_map(
                rec.iroh_relay_mode,
                &rec.custom_iroh_relay_urls,
                Some(&rec.iroh_relay_token),
            )
            .map_err(ClientError::InvalidConfig)?;
            return Ok((map, is_loopback_sentinel));
        }
        Ok((self.resolve_unpaired_relay_map()?, is_loopback_sentinel))
    }

    fn resolve_node_relay_mode(&self) -> Result<(RelayMode, bool), ClientError> {
        let (map, loopback_only) = self.resolve_effective_relay_map()?;
        *self
            .endpoint_relay_map
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = map.clone();
        Ok((RelayMode::Custom(map), loopback_only))
    }

    async fn sync_endpoint_relay_policy(&self) {
        let target_map = match self.resolve_effective_relay_map() {
            Ok((m, _)) => m,
            Err(err) => {
                warn!("failed resolving mobile endpoint relay map: {err}");
                return;
            }
        };
        let ep_opt = {
            let guard = self.node.lock().await;
            guard.as_ref().map(|n| n.endpoint.clone())
        };
        if let Some(ep) = ep_opt {
            let prev_map = self
                .endpoint_relay_map
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            apply_endpoint_relay_map(&ep, &prev_map, &target_map).await;
            *self
                .endpoint_relay_map
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = target_map;
        }
    }

    async fn ensure_persistent_endpoint(self: &Arc<Self>) -> Result<Endpoint, ClientError> {
        let mut guard = self.node.lock().await;
        if self.manual_disconnect.load(Ordering::Acquire) {
            return Err(ClientError::InvalidState("client disconnected".into()));
        }
        if let Some(ref existing) = *guard {
            return Ok(existing.endpoint.clone());
        }
        let (relay_mode, loopback_only) = self.resolve_node_relay_mode()?;
        let endpoint = bind_client_endpoint_on_port(
            Some(self.secret_key.clone()),
            vec![ALPN_CTRL.to_vec(), ALPN_MOQ.to_vec()],
            relay_mode,
            None,
            loopback_only,
        )
        .await
        .map_err(ClientError::Transport)?;

        if self.manual_disconnect.load(Ordering::Acquire) {
            endpoint.close().await;
            return Err(ClientError::InvalidState("client disconnected".into()));
        }

        let router = Router::builder(endpoint.clone())
            .accept(
                ALPN_CTRL,
                MobileCtrlAcceptor {
                    shared: Arc::clone(self),
                },
            )
            .accept(
                ALPN_MOQ,
                MobileMoqAcceptor {
                    shared: Arc::clone(self),
                },
            )
            .spawn();

        info!(
            device_code = %self.device_code,
            endpoint_id = %endpoint.id(),
            "mobile persistent dual-stack endpoint & router active"
        );
        let ep_clone = endpoint.clone();
        *guard = Some(PersistentNode { endpoint, router });
        Ok(ep_clone)
    }

    /// Updates persisted `host_addrs` and evicts any stale pre-restart port for the same IP
    /// from cached `lan_addrs` so `build_dial_addr` never shadows a live host port with a dead one.
    fn record_verified_host_addrs(
        &self,
        host_id: EndpointId,
        live_addrs: &[SocketAddr],
        saved_addrs: &mut Vec<SocketAddr>,
    ) -> bool {
        if live_addrs.is_empty() {
            return false;
        }
        let mut changed = false;
        for &sa in live_addrs {
            let before_len = saved_addrs.len();
            saved_addrs.retain(|old| old.ip() != sa.ip() || *old == sa);
            if saved_addrs.len() != before_len {
                changed = true;
            }
            if !saved_addrs.contains(&sa) {
                saved_addrs.push(sa);
                changed = true;
            }
        }
        let host_hex = host_id.to_string();
        let host_code = encode_device_code(&host_id);
        let mut lan_guard = self.lan_addrs.lock().unwrap_or_else(|e| e.into_inner());
        for (key, list) in lan_guard.iter_mut() {
            if lan_key_matches_host(key, &host_hex, &host_code) {
                for &sa in live_addrs {
                    list.retain(|old| old.ip() != sa.ip() || *old == sa);
                }
            }
        }
        changed
    }

    /// Merges freshly discovered mDNS LAN addresses onto `host_id` + persisted `host_addrs`.
    fn build_dial_addr(&self, host_id: EndpointId, base_addrs: &[SocketAddr]) -> EndpointAddr {
        let mut merged = EndpointAddr::new(host_id);
        let lan_guard = self.lan_addrs.lock().unwrap_or_else(|e| e.into_inner());
        let mut fresh_addrs: Vec<SocketAddr> = Vec::new();
        let mut fresh_ips: Vec<IpAddr> = Vec::new();

        let host_hex = host_id.to_string();
        let host_code = encode_device_code(&host_id);
        for (key, list) in lan_guard.iter() {
            if lan_key_matches_host(key, &host_hex, &host_code) {
                for &sa in list {
                    if !fresh_addrs.contains(&sa) {
                        fresh_addrs.push(sa);
                    }
                    if !fresh_ips.contains(&sa.ip()) {
                        fresh_ips.push(sa.ip());
                    }
                }
            }
        }
        drop(lan_guard);

        for &sa in base_addrs {
            if !fresh_ips.contains(&sa.ip()) {
                merged.addrs.insert(TransportAddr::Ip(sa));
            }
        }
        for sa in fresh_addrs {
            merged.addrs.insert(TransportAddr::Ip(sa));
        }
        let saved_relay = self
            .saved_record
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|r| (r.iroh_relay_mode, r.custom_iroh_relay_urls.clone()));
        match saved_relay {
            Some((IrohRelayMode::Disabled, _)) => {}
            Some((IrohRelayMode::Default, _)) => {
                let url = default_iroh_relay_url();
                if !url.is_empty()
                    && let Ok(rurl) = url.parse()
                {
                    merged.addrs.insert(TransportAddr::Relay(rurl));
                }
            }
            Some((IrohRelayMode::Custom, urls)) => {
                for raw in urls {
                    if let Ok(rurl) = raw.trim().parse() {
                        merged.addrs.insert(TransportAddr::Relay(rurl));
                    }
                }
            }
            None => {
                if !self
                    .config
                    .iroh_relay_url
                    .trim()
                    .eq_ignore_ascii_case("disabled")
                {
                    let rurl_str = if self.config.iroh_relay_url.trim().is_empty() {
                        default_iroh_relay_url()
                    } else {
                        self.config.iroh_relay_url.trim().to_string()
                    };
                    if !rurl_str.is_empty()
                        && let Ok(rurl) = rurl_str.parse()
                    {
                        merged.addrs.insert(TransportAddr::Relay(rurl));
                    }
                }
            }
        }
        merged
    }

    fn get_or_create_origin(&self, host_id: EndpointId, device_id: &str) -> origin::Producer {
        let mut guard = self
            .persistent_origin
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(ref existing) = *guard
            && existing.host_id == host_id
            && existing.device_id == device_id
        {
            return existing.origin.clone();
        }
        if let Some(old) = guard.take() {
            old.driver_task.abort();
        }
        let mut origin_cfg = origin::Config::default();
        origin_cfg.pool = self.ram_pool.pool().clone();
        let (origin, origin_driver) = origin::Producer::new(origin_cfg);
        let driver_task = self.rt_handle.spawn(async move {
            let _ = moq_net::clock::run(origin_driver).await;
        });
        let ret = origin.clone();
        *guard = Some(PersistentOrigin {
            host_id,
            device_id: device_id.to_string(),
            origin,
            driver_task,
        });
        ret
    }

    fn clear_persistent_origin(&self) {
        if let Some(old) = self
            .persistent_origin
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            old.driver_task.abort();
        }
    }

    fn stop_reconnect_supervisor(&self) {
        if let Some((_, task)) = self
            .reconnect_task
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            task.abort();
        }
    }

    fn stop_unpaired_presence_supervisor(&self) {
        if let Some(task) = self
            .presence_task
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
            let Ok(host_id) = parse_device_code(base_key) else {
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

    /// Clears `active_conn` if it still matches `conn_gen`, cancelling and aborting sibling tasks
    /// without touching a newer replacement connection.
    fn clear_active_conn_if_gen(&self, conn_gen: u64) {
        let cleared = {
            let mut active_guard = self.active_conn.lock().unwrap_or_else(|e| e.into_inner());
            if active_guard
                .as_ref()
                .is_some_and(|a| a.conn_gen == conn_gen)
            {
                active_guard.take()
            } else {
                None
            }
        };
        if let Some(mut old) = cleared {
            old.alive.store(false, Ordering::Release);
            old.shutdown.cancel();
            let my_id = tokio::task::try_id();
            for t in old.tasks.drain(..) {
                if my_id != Some(t.id()) {
                    t.abort();
                }
            }
        }
    }

    /// Closes active session tasks WITHOUT tearing down the persistent `Endpoint` + `Router`,
    /// `ingest.active_track`, `MobileRamPool`, or `persistent_origin`.
    async fn teardown_session_only_async(&self, close_reason: &[u8]) {
        let prev = self
            .active_conn
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        self.connected.store(false, Ordering::Release);
        self.active_session_gen.store(0, Ordering::Release);
        if let Some(handles) = prev {
            close_connection_handles_async(handles, close_reason).await;
        }
    }

    async fn persist_pairing_record_async(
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
            {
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
            }
            save_pairing(&shared.config.paired_host_path, &rec).map_err(|e| e.to_string())?;
            let mut saved_guard = shared
                .saved_record
                .write()
                .unwrap_or_else(|e| e.into_inner());
            let still_allowed = !shared.manual_disconnect.load(Ordering::Acquire)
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
                    let _ = std::fs::remove_file(&shared.config.paired_host_path);
                }
                return Ok(false);
            }
            *saved_guard = Some(rec);
            Ok(true)
        })
        .await
        .map_err(|e| format!("spawn_blocking persist_pairing_record: {e}"))?
    }

    #[allow(clippy::too_many_arguments)]
    async fn reconcile_and_save_pairing(
        self: &Arc<Self>,
        mut saved: SavedPairingRecord,
        alias: String,
        iroh_relay_mode: IrohRelayMode,
        custom_iroh_relay_urls: Vec<String>,
        iroh_relay_token: String,
        moq_relay_url: String,
        moq_relay_token: String,
        moq_routing: MoqRouting,
        conn: &Connection,
    ) -> Option<SavedPairingRecord> {
        let mut changed = false;
        if !alias.is_empty() && saved.alias != alias {
            saved.alias = alias;
            changed = true;
        }
        if saved.iroh_relay_mode != iroh_relay_mode
            || saved.custom_iroh_relay_urls != custom_iroh_relay_urls
            || saved.iroh_relay_token != iroh_relay_token
            || saved.moq_relay_url != moq_relay_url
            || saved.moq_relay_token != moq_relay_token
            || saved.moq_routing != moq_routing
        {
            saved.iroh_relay_mode = iroh_relay_mode;
            saved.custom_iroh_relay_urls = custom_iroh_relay_urls;
            saved.iroh_relay_token = iroh_relay_token;
            saved.moq_relay_url = moq_relay_url;
            saved.moq_relay_token = moq_relay_token;
            saved.moq_routing = moq_routing;
            changed = true;
        }
        let live_addrs = extract_remote_ip_addrs(conn);
        if self.record_verified_host_addrs(
            saved.host_endpoint_id,
            &live_addrs,
            &mut saved.host_addrs,
        ) {
            changed = true;
        }
        if changed {
            match self.persist_pairing_record_async(saved.clone(), true).await {
                Ok(true) => return Some(saved),
                Ok(false) => return None,
                Err(err) => {
                    warn!("reconcile pairing persist failed: {err}");
                }
            }
        }
        let still_valid = !self.manual_disconnect.load(Ordering::Acquire)
            && self
                .saved_record
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
                .is_some_and(|s| s.host_endpoint_id == saved.host_endpoint_id);
        still_valid.then_some(saved)
    }

    fn apply_remote_unpair(self: &Arc<Self>, reason: String) {
        self.stop_reconnect_supervisor();
        {
            let _io_guard = self
                .pairing_io_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *self.saved_record.write().unwrap_or_else(|e| e.into_inner()) = None;
            let path = Path::new(&self.config.paired_host_path);
            if path.exists() {
                let _ = std::fs::remove_file(path);
            }
        }
        self.close_all_active_moq_conns(b"remote_unpair");
        self.set_relay_rtt_handle(None);
        self.ingest.reset_session();
        self.clear_persistent_origin();
        self.connected.store(false, Ordering::Release);
        self.active_session_gen.store(0, Ordering::Release);
        self.path_kind
            .store(LinkPathKind::Disconnected.to_u8(), Ordering::Release);
        self.srtt_us.store(0, Ordering::Release);
        self.listener.on_event(MobileEvent::Unpaired { reason });
        self.listener.on_event(MobileEvent::ConnectionChanged {
            state: MobileConnState::Unpaired,
            assigned_device_id: String::new(),
            alias: String::new(),
            path_kind: LinkPathKind::Disconnected,
            srtt_us: 0,
        });
        let sh = Arc::clone(self);
        self.rt_handle.spawn(async move {
            sh.sync_endpoint_relay_policy().await;
        });
        spawn_unpaired_presence_supervisor(Arc::clone(self));
    }
}

#[derive(Clone)]
struct MobileCtrlAcceptor {
    shared: Arc<SessionShared>,
}

impl std::fmt::Debug for MobileCtrlAcceptor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MobileCtrlAcceptor").finish_non_exhaustive()
    }
}

impl ProtocolHandler for MobileCtrlAcceptor {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        if let Err(err) = handle_incoming_ctrl(Arc::clone(&self.shared), connection).await {
            debug!("mobile incoming ALPN_CTRL ended: {err}");
        }
        Ok(())
    }
}

#[derive(Clone)]
struct MobileMoqAcceptor {
    shared: Arc<SessionShared>,
}

impl std::fmt::Debug for MobileMoqAcceptor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MobileMoqAcceptor").finish_non_exhaustive()
    }
}

impl ProtocolHandler for MobileMoqAcceptor {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        let remote_id = connection.remote_id();
        if self.shared.manual_disconnect.load(Ordering::Acquire) {
            connection.close(401u32.into(), b"disconnected");
            return Ok(());
        }
        let saved_opt = self
            .shared
            .saved_record
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let Some(saved) = saved_opt.filter(|s| s.host_endpoint_id == remote_id) else {
            warn!(%remote_id, "rejecting incoming ALPN_MOQ from untrusted peer");
            connection.close(401u32.into(), b"untrusted");
            return Ok(());
        };
        let origin = self
            .shared
            .get_or_create_origin(saved.host_endpoint_id, &saved.assigned_device_id);
        let shared = Arc::clone(&self.shared);
        let conn_track = connection.clone();
        let conn_gen = next_conn_gen();
        let iroh_sess = IrohSession::new(connection);
        let _rate_reg = shared.rate_ctrl.register(iroh_sess.rate());
        let server = moq_net::Server::new()
            .with_allocator(shared.rate_ctrl.allocator())
            .with_publisher(origin.consume());
        if let Ok(Ok(hs)) = tokio::time::timeout(
            MOQ_HANDSHAKE_TIMEOUT,
            server.handshake(moq_net::clock::Instant::now(), iroh_sess),
        )
        .await
            && let Ok(Ok((session, driver))) = tokio::time::timeout(
                MOQ_HANDSHAKE_TIMEOUT,
                hs.with_peer_node(peer_node_id(&remote_id)).ok(),
            )
            .await
        {
            if !shared.try_register_active_moq_conn(conn_gen, conn_track, remote_id) {
                return Ok(());
            }
            let _ = moq_net::clock::run(driver).await;
            let _ = session;
            shared.clear_active_moq_conn(conn_gen);
        }
        Ok(())
    }
}

pub struct MobileSessionRunner {
    shared: Arc<SessionShared>,
    runtime: Option<tokio::runtime::Runtime>,
}

impl MobileSessionRunner {
    #[inline]
    fn rt(&self) -> &tokio::runtime::Runtime {
        self.runtime.as_ref().expect("mobile runtime active")
    }

    pub fn new(
        config: ClientConfig,
        listener: Box<dyn MobileEventListener>,
    ) -> Result<Self, ClientError> {
        let ram_pool = Arc::new(MobileRamPool::new(config.ram_budget_bytes));
        let rate_ctrl = Arc::new(RateController::new());
        let clock = Arc::new(MasterClock::new());
        let ingest = Arc::new(MediaIngestEngine::new(
            Arc::clone(&clock),
            Arc::clone(&ram_pool),
        ));
        #[cfg(target_os = "android")]
        crate::mobile_client::register_active_ingest(&ingest);
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .thread_name("luma-mobile-net")
            .build()
            .map_err(|e| ClientError::Io(format!("tokio runtime: {e}")))?;

        let saved_record = load_saved_pairing(&config.paired_host_path);
        let secret_key = if config.secret_path.trim().is_empty() {
            SecretKey::generate()
        } else {
            load_or_create_secret_key(Path::new(&config.secret_path)).map_err(ClientError::Io)?
        };
        let local_id = secret_key.public();
        let device_code = encode_device_code(&local_id);
        let rt_handle = runtime.handle().clone();

        let shared = Arc::new(SessionShared {
            config,
            secret_key,
            device_code,
            listener: Arc::new(listener),
            ram_pool,
            rate_ctrl,
            clock,
            ingest,
            active_moq_conns: Mutex::new(HashMap::new()),
            relay_rtt_us: Mutex::new(None),
            health: Mutex::new(HealthState::default()),
            lan_addrs: Mutex::new(HashMap::new()),
            lan_notify: Arc::new(Notify::new()),
            connected_notify: Notify::new(),
            last_capabilities: Mutex::new(None),
            pending_bind: Mutex::new(None),
            srtt_us: AtomicU64::new(0),
            path_kind: AtomicU8::new(LinkPathKind::Disconnected.to_u8()),
            network_kind: AtomicU8::new(MobileNetworkKind::Unknown.to_u8()),
            connected: AtomicBool::new(false),
            manual_disconnect: AtomicBool::new(false),
            reconnect_seq: AtomicU64::new(0),
            ping_seq: AtomicU64::new(0),
            next_session_gen: AtomicU64::new(1),
            active_session_gen: AtomicU64::new(0),
            saved_record: RwLock::new(saved_record),
            pairing_io_lock: Mutex::new(()),
            node: tokio::sync::Mutex::new(None),
            endpoint_relay_map: Mutex::new(RelayMap::empty()),
            persistent_origin: Mutex::new(None),
            active_conn: Mutex::new(None),
            reconnect_task: Mutex::new(None),
            presence_task: Mutex::new(None),
            rt_handle,
        });

        Ok(Self {
            shared,
            runtime: Some(runtime),
        })
    }

    pub fn device_code(&self) -> String {
        self.shared.device_code.clone()
    }

    pub fn device_code_short(&self) -> String {
        format_device_code_short(self.shared.device_code.clone())
    }

    pub fn endpoint_addr(&self) -> Option<EndpointAddr> {
        self.rt().block_on(async {
            let guard = self.shared.node.lock().await;
            guard.as_ref().map(|n| n.endpoint.addr())
        })
    }

    pub fn is_paired(&self) -> bool {
        self.shared
            .saved_record
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
    }

    pub fn start(&self, capabilities: DeviceCapabilities) -> Result<(), ClientError> {
        #[cfg(target_os = "android")]
        crate::mobile_client::register_active_ingest(&self.shared.ingest);
        *self
            .shared
            .last_capabilities
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(capabilities);
        self.shared
            .manual_disconnect
            .store(false, Ordering::Release);

        let shared = Arc::clone(&self.shared);
        self.rt().block_on(async move {
            let _ = shared.ensure_persistent_endpoint().await?;
            Ok::<_, ClientError>(())
        })?;

        if self.is_paired() {
            if !self.shared.connected.load(Ordering::Acquire) {
                self.shared
                    .listener
                    .on_event(MobileEvent::ConnectionChanged {
                        state: MobileConnState::Connecting,
                        assigned_device_id: String::new(),
                        alias: String::new(),
                        path_kind: LinkPathKind::Disconnected,
                        srtt_us: 0,
                    });
                spawn_reconnect_supervisor(Arc::clone(&self.shared));
            }
        } else {
            self.shared
                .listener
                .on_event(MobileEvent::ConnectionChanged {
                    state: MobileConnState::Unpaired,
                    assigned_device_id: String::new(),
                    alias: String::new(),
                    path_kind: LinkPathKind::Disconnected,
                    srtt_us: 0,
                });
            spawn_unpaired_presence_supervisor(Arc::clone(&self.shared));
        }
        Ok(())
    }

    pub fn respond_bind_request(&self, request_id: u64, accept: bool) -> Result<(), ClientError> {
        let mut guard = self
            .shared
            .pending_bind
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let Some(pending) = guard.take() else {
            return Err(ClientError::InvalidState(
                "no pending bind request (expired or cancelled)".into(),
            ));
        };
        if pending.request_id != request_id {
            *guard = Some(pending);
            return Err(ClientError::InvalidState(
                "mismatched bind request_id".into(),
            ));
        }
        let _ = pending.tx.send(accept);
        Ok(())
    }

    pub fn unpair(&self) -> Result<(), ClientError> {
        self.shared.stop_reconnect_supervisor();
        // Clear saved_record BEFORE closing active MoQ connections so no in-flight
        // MobileMoqAcceptor handshake can register after the drain sweep.
        *self
            .shared
            .saved_record
            .write()
            .unwrap_or_else(|e| e.into_inner()) = None;
        // Synchronously detach the current session handles so a delayed teardown cannot
        // race with a rapid subsequent re-bind, and skip the 60ms drain if already disconnected.
        let prev_conn = self
            .shared
            .active_conn
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        self.shared.connected.store(false, Ordering::Release);
        self.shared.active_session_gen.store(0, Ordering::Release);
        self.shared.close_all_active_moq_conns(b"local_unpair");
        self.shared.set_relay_rtt_handle(None);
        if let Some(handles) = prev_conn {
            // Best-effort notify paired host before closing the captured session handles.
            let _ = handles.ctrl_tx.send(ClientMsg::Unpair {
                reason: "采集端已主动解除绑定".to_string(),
            });
            let teardown_fut = async move {
                tokio::time::sleep(Duration::from_millis(60)).await;
                close_connection_handles_async(handles, b"local_unpair").await;
            };
            if tokio::runtime::Handle::try_current().is_ok() {
                self.rt().spawn(teardown_fut);
            } else {
                self.rt().block_on(teardown_fut);
            }
        }

        self.shared.ingest.reset_session();
        self.shared.clear_persistent_origin();
        self.shared
            .path_kind
            .store(LinkPathKind::Disconnected.to_u8(), Ordering::Release);
        self.shared.srtt_us.store(0, Ordering::Release);
        {
            let _io_guard = self
                .shared
                .pairing_io_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let still_unpaired = self
                .shared
                .saved_record
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .is_none();
            let path = Path::new(&self.shared.config.paired_host_path);
            if still_unpaired && path.exists() {
                std::fs::remove_file(path)
                    .map_err(|e| ClientError::Io(format!("remove paired_host: {e}")))?;
            }
        }
        self.shared.listener.on_event(MobileEvent::Unpaired {
            reason: "local_unpair".to_string(),
        });
        self.shared
            .listener
            .on_event(MobileEvent::ConnectionChanged {
                state: MobileConnState::Unpaired,
                assigned_device_id: String::new(),
                alias: String::new(),
                path_kind: LinkPathKind::Disconnected,
                srtt_us: 0,
            });
        let sh = Arc::clone(&self.shared);
        self.rt().spawn(async move {
            sh.sync_endpoint_relay_policy().await;
        });
        spawn_unpaired_presence_supervisor(Arc::clone(&self.shared));
        Ok(())
    }

    pub fn begin_track(&self, params: TrackBeginParams) -> Result<(), ClientError> {
        let _rt_guard = self.rt().enter();
        let retired_record = self.shared.ingest.begin_track(params)?;
        if let Some(ref conn) = *self
            .shared
            .active_conn
            .lock()
            .unwrap_or_else(|e| e.into_inner())
        {
            if let Some((retired_epoch, total_groups)) = retired_record {
                let _ = conn.ctrl_tx.send(ClientMsg::TrackFinish {
                    epoch: retired_epoch,
                    total_groups,
                });
            }
            if let Some((epoch, spec)) = self.shared.ingest.active_track_spec() {
                let _ = conn.ctrl_tx.send(ClientMsg::TrackStarted { epoch, spec });
            }
        }
        Ok(())
    }

    pub fn update_track_color_spec(&self, color_spec: ColorSpec) {
        if let Some((epoch, spec)) = self.shared.ingest.update_track_color_spec(color_spec)
            && let Some(ref conn) = *self
                .shared
                .active_conn
                .lock()
                .unwrap_or_else(|e| e.into_inner())
        {
            let _ = conn.ctrl_tx.send(ClientMsg::TrackStarted { epoch, spec });
        }
    }

    pub fn push_annexb_frame(
        &self,
        nal_data: &[u8],
        csd_annexb: &[u8],
        capture_mono_us: i64,
        is_keyframe: bool,
    ) -> Result<(), ClientError> {
        self.shared
            .ingest
            .push_annexb(nal_data, csd_annexb, capture_mono_us, is_keyframe)
    }

    pub fn push_hvcc_frame(
        &self,
        hvcc_data: &[u8],
        csd_annexb: &[u8],
        nal_len_size: u8,
        capture_mono_us: i64,
        is_keyframe: bool,
    ) -> Result<(), ClientError> {
        self.shared.ingest.push_hvcc(
            hvcc_data,
            csd_annexb,
            nal_len_size,
            capture_mono_us,
            is_keyframe,
        )
    }

    pub fn end_track(&self) -> Result<(), ClientError> {
        if let Some((epoch, total_groups)) = self.shared.ingest.end_track()
            && let Some(ref conn) = *self
                .shared
                .active_conn
                .lock()
                .unwrap_or_else(|e| e.into_inner())
        {
            let _ = conn.ctrl_tx.send(ClientMsg::TrackFinish {
                epoch,
                total_groups,
            });
        }
        Ok(())
    }

    pub fn update_capabilities(&self, caps: DeviceCapabilities) {
        *self
            .shared
            .last_capabilities
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(caps.clone());
        if let Some(ref conn) = *self
            .shared
            .active_conn
            .lock()
            .unwrap_or_else(|e| e.into_inner())
        {
            let _ = conn.ctrl_tx.send(ClientMsg::Capabilities(caps));
        }
    }

    pub fn update_health(
        &self,
        battery_percent: u8,
        thermal_state: ThermalState,
        bluetooth_audio: bool,
        camera_health_code: String,
    ) {
        let next = HealthState {
            battery_percent,
            thermal_state,
            bluetooth_audio,
            camera_health_code,
        };
        let mut guard = self.shared.health.lock().unwrap_or_else(|e| e.into_inner());
        if *guard == next {
            return;
        }
        *guard = next;
        drop(guard);

        let snap = self.get_telemetry();
        if let Some(ref conn) = *self
            .shared
            .active_conn
            .lock()
            .unwrap_or_else(|e| e.into_inner())
        {
            let _ = conn.ctrl_tx.send(ClientMsg::Telemetry(snap));
        }
    }

    pub fn set_memory_pressure(&self, under_pressure: bool) {
        self.shared.ram_pool.set_memory_pressure(under_pressure);
    }

    pub fn set_network_kind(&self, network_kind: MobileNetworkKind) {
        let prev = self
            .shared
            .network_kind
            .swap(network_kind.to_u8(), Ordering::AcqRel);
        if prev == network_kind.to_u8() {
            return;
        }
        let snap = self.get_telemetry();
        if let Some(ref conn) = *self
            .shared
            .active_conn
            .lock()
            .unwrap_or_else(|e| e.into_inner())
        {
            let _ = conn.ctrl_tx.send(ClientMsg::Telemetry(snap));
        }
    }

    pub fn add_lan_addr(&self, host_endpoint_id: String, socket_addrs_csv: String) {
        let mut parsed = Vec::new();
        for part in socket_addrs_csv.split(',') {
            let s = part.trim();
            if let Ok(sa) = s.parse::<SocketAddr>()
                && !parsed.contains(&sa)
            {
                parsed.push(sa);
            }
        }
        if !parsed.is_empty() {
            let key = if host_endpoint_id.trim().is_empty() {
                "_default".to_string()
            } else {
                host_endpoint_id
            };
            let mut guard = self
                .shared
                .lan_addrs
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if guard.get(&key) != Some(&parsed) {
                guard.insert(key, parsed);
            }
            drop(guard);
            self.shared.lan_notify.notify_waiters();
            if !self.shared.manual_disconnect.load(Ordering::Acquire)
                && self
                    .shared
                    .saved_record
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .is_none()
            {
                spawn_unpaired_presence_supervisor(Arc::clone(&self.shared));
            }
        }
    }

    pub fn notify_network_change(&self, clear_lan_addrs: bool) {
        if clear_lan_addrs {
            self.shared
                .lan_addrs
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
        }
        let shared = Arc::clone(&self.shared);
        self.rt().spawn(async move {
            let ep_opt = shared
                .node
                .lock()
                .await
                .as_ref()
                .map(|n| n.endpoint.clone());
            if let Some(ep) = ep_opt {
                ep.network_change().await;
            }
            shared.lan_notify.notify_waiters();
            if !shared.manual_disconnect.load(Ordering::Acquire)
                && shared
                    .saved_record
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .is_some()
                && !shared.connected.load(Ordering::Acquire)
            {
                spawn_reconnect_supervisor(shared);
            }
        });
    }

    pub fn get_telemetry(&self) -> TelemetrySnapshot {
        let (mode, epoch, actual_fps_x10, encoded_frames, bitrate_bps, cached_groups) =
            self.shared.ingest.stats_snapshot();
        let health = self
            .shared
            .health
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let srtt_us = self.shared.srtt_us.load(Ordering::Acquire);
        let path_kind = LinkPathKind::from_u8(self.shared.path_kind.load(Ordering::Acquire));
        let network_kind =
            MobileNetworkKind::from_u8(self.shared.network_kind.load(Ordering::Acquire));

        TelemetrySnapshot {
            mode,
            epoch,
            actual_fps_x10,
            encoded_frames,
            bitrate_bps,
            ram_buffer_bytes: self.shared.ram_pool.ram_used_bytes(),
            unacked_groups: cached_groups,
            srtt_us,
            path_kind,
            network_kind,
            battery_percent: health.battery_percent,
            bluetooth_audio: health.bluetooth_audio,
            thermal_state: health.thermal_state,
            camera_health_code: health.camera_health_code,
        }
    }

    pub fn disconnect(&self) {
        #[cfg(target_os = "android")]
        crate::mobile_client::unregister_active_ingest(&self.shared.ingest);
        self.shared.manual_disconnect.store(true, Ordering::Release);
        self.shared.stop_reconnect_supervisor();
        self.shared.stop_unpaired_presence_supervisor();
        self.shared.close_all_active_moq_conns(b"disconnect");
        self.shared.set_relay_rtt_handle(None);
        if let Some(pending) = self
            .shared
            .pending_bind
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            let _ = pending.tx.send(false);
        }
        self.shared.ingest.reset_session();
        self.shared.clear_persistent_origin();
        self.shared
            .path_kind
            .store(LinkPathKind::Disconnected.to_u8(), Ordering::Release);
        self.shared.srtt_us.store(0, Ordering::Release);

        let shared = Arc::clone(&self.shared);
        let shutdown_fut = async move {
            shared.teardown_session_only_async(b"disconnect").await;
            if let Some(node) = shared.node.lock().await.take() {
                let _ = node.router.shutdown().await;
                node.endpoint.close().await;
            }
        };
        if tokio::runtime::Handle::try_current().is_ok() {
            self.rt().spawn(shutdown_fut);
        } else {
            self.rt().block_on(shutdown_fut);
        }
    }
}

impl Drop for MobileSessionRunner {
    fn drop(&mut self) {
        self.disconnect();
        if let Some(rt) = self.runtime.take() {
            if tokio::runtime::Handle::try_current().is_ok() {
                rt.shutdown_background();
            } else {
                drop(rt);
            }
        }
    }
}

async fn close_connection_handles_async(mut handles: ActiveConnectionHandles, close_reason: &[u8]) {
    handles.alive.store(false, Ordering::Release);
    handles.shutdown.cancel();
    handles.ctrl_conn.close(0u32.into(), close_reason);
    for mut task in handles.tasks.drain(..) {
        if tokio::time::timeout(Duration::from_millis(300), &mut task)
            .await
            .is_err()
        {
            task.abort();
        }
    }
}

async fn write_final_ctrl_msg<T: serde::Serialize>(
    conn: &Connection,
    send: &mut iroh::endpoint::SendStream,
    msg: &T,
) {
    if write_ctrl_msg(send, msg).await.is_ok() {
        let _ = send.finish();
        let _ = tokio::time::timeout(Duration::from_millis(500), async {
            tokio::select! {
                _ = send.stopped() => {}
                _ = conn.closed() => {}
            }
        })
        .await;
    }
}

async fn handle_incoming_ctrl(shared: Arc<SessionShared>, conn: Connection) -> Result<(), String> {
    if shared.manual_disconnect.load(Ordering::Acquire) {
        conn.close(401u32.into(), b"disconnected");
        return Ok(());
    }
    let remote_id = conn.remote_id();
    let (mut send, mut recv) = tokio::time::timeout(Duration::from_secs(8), conn.accept_bi())
        .await
        .map_err(|_| "accept_bi timed out".to_string())?
        .map_err(|e| format!("accept_bi ctrl: {e}"))?;

    let Some(first_msg) = tokio::time::timeout(
        Duration::from_secs(8),
        read_ctrl_msg::<_, HostMsg>(&mut recv),
    )
    .await
    .map_err(|_| "read first HostMsg timed out".to_string())??
    else {
        return Err("ctrl closed before first HostMsg".to_string());
    };

    let identity = shared.identity();
    match first_msg {
        HostMsg::BindRequest {
            request_id,
            host_name,
            assigned_device_id,
            alias,
            host_utc_us,
            iroh_relay_mode,
            custom_iroh_relay_urls,
            iroh_relay_token,
            moq_relay_url,
            moq_relay_token,
            moq_routing,
        } => {
            let current_saved = shared
                .saved_record
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone();

            // Strict single-host lock: if already bound to a DIFFERENT host, reject silently at protocol level.
            if let Some(ref saved) = current_saved
                && saved.host_endpoint_id != remote_id
            {
                let resp = ClientMsg::BindResponse {
                    request_id,
                    accepted: false,
                    reason: "该手机已绑定其他主控电脑，请先解绑后再试".to_string(),
                    identity,
                };
                write_final_ctrl_msg(&conn, &mut send, &resp).await;
                return Ok(());
            }

            let approved = if current_saved
                .as_ref()
                .is_some_and(|s| s.host_endpoint_id == remote_id)
            {
                // Re-bind from the already-trusted host (e.g. host re-added device): auto-approve silently.
                true
            } else {
                // First-time binding from an untrusted host: require explicit mobile user confirmation within 30s.
                let (tx, rx) = oneshot::channel::<bool>();
                let prompt_id = next_conn_gen();
                let already_prompting = {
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
                if already_prompting {
                    let resp = ClientMsg::BindResponse {
                        request_id,
                        accepted: false,
                        reason: "手机端正在处理另一个绑定请求，请稍后重试".to_string(),
                        identity,
                    };
                    write_final_ctrl_msg(&conn, &mut send, &resp).await;
                    return Ok(());
                }
                let _bind_guard = PendingBindGuard {
                    shared: &shared,
                    prompt_id,
                };

                let host_code = encode_device_code(&remote_id);
                shared.listener.on_event(MobileEvent::BindRequestReceived {
                    request_id,
                    host_name: host_name.clone(),
                    host_endpoint_id: host_code,
                    timeout_sec: BIND_CONFIRM_TIMEOUT_SECS,
                });

                let wait_res = tokio::select! {
                    decision = rx => match decision {
                        Ok(allow) => Ok(allow),
                        Err(_) => Err("cancelled"),
                    },
                    _ = tokio::time::sleep(Duration::from_secs(u64::from(BIND_CONFIRM_TIMEOUT_SECS))) => {
                        Err("timeout")
                    }
                    // Detect host cancelling/closing the stream while the modal is open
                    probe = read_ctrl_msg::<_, HostMsg>(&mut recv) => {
                        match probe {
                            Ok(Some(HostMsg::Unpair { .. })) | Ok(None) | Err(_) => Err("cancelled_by_host"),
                            Ok(Some(_)) => Err("unexpected_msg"),
                        }
                    }
                    _ = conn.closed() => Err("cancelled_by_host"),
                };
                drop(_bind_guard);

                match wait_res {
                    Ok(true) => true,
                    Ok(false) => {
                        let resp = ClientMsg::BindResponse {
                            request_id,
                            accepted: false,
                            reason: "手机端用户已拒绝绑定".to_string(),
                            identity,
                        };
                        write_final_ctrl_msg(&conn, &mut send, &resp).await;
                        return Ok(());
                    }
                    Err(reason) => {
                        shared.listener.on_event(MobileEvent::BindRequestCancelled {
                            request_id,
                            reason: reason.to_string(),
                        });
                        if reason == "timeout" {
                            let resp = ClientMsg::BindResponse {
                                request_id,
                                accepted: false,
                                reason: "手机端确认超时（30秒）".to_string(),
                                identity,
                            };
                            write_final_ctrl_msg(&conn, &mut send, &resp).await;
                        }
                        return Ok(());
                    }
                }
            };

            debug_assert!(approved);
            if shared.manual_disconnect.load(Ordering::Acquire) {
                conn.close(401u32.into(), b"disconnected");
                return Ok(());
            }
            shared.clock.seed_from_host_utc(host_utc_us);
            let remote_addrs = extract_remote_ip_addrs(&conn);
            let saved = SavedPairingRecord {
                assigned_device_id: assigned_device_id.clone(),
                alias: alias.clone(),
                host_endpoint_id: remote_id,
                host_addrs: remote_addrs,
                iroh_relay_mode,
                custom_iroh_relay_urls,
                iroh_relay_token,
                moq_relay_url,
                moq_relay_token,
                moq_routing,
            };
            let persisted = shared
                .persist_pairing_record_async(saved.clone(), false)
                .await
                .map_err(|e| format!("persist pairing: {e}"))?;
            if !persisted {
                conn.close(401u32.into(), b"disconnected");
                return Ok(());
            }

            let resp = ClientMsg::BindResponse {
                request_id,
                accepted: true,
                reason: String::new(),
                identity,
            };
            write_ctrl_msg(&mut send, &resp).await?;

            let endpoint = shared
                .ensure_persistent_endpoint()
                .await
                .map_err(|e| e.to_string())?;
            shared.sync_endpoint_relay_policy().await;
            activate_control_session(shared, endpoint, conn, send, recv, saved, false, true)
                .map_err(|e| e.to_string())
        }
        HostMsg::Hello {
            protocol_version,
            alias,
            host_utc_us,
            iroh_relay_mode,
            custom_iroh_relay_urls,
            iroh_relay_token,
            moq_relay_url,
            moq_relay_token,
            moq_routing,
        } => {
            if protocol_version != 1 {
                let ack = ClientMsg::HelloAck {
                    accepted: false,
                    assigned_device_id: String::new(),
                    reason: format!("unsupported protocol_version {protocol_version}"),
                };
                write_final_ctrl_msg(&conn, &mut send, &ack).await;
                return Err("unsupported protocol_version".into());
            }
            let current_saved = shared
                .saved_record
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            let Some(saved) = current_saved.filter(|s| s.host_endpoint_id == remote_id) else {
                let ack = ClientMsg::HelloAck {
                    accepted: false,
                    assigned_device_id: String::new(),
                    reason: "untrusted_host".to_string(),
                };
                write_final_ctrl_msg(&conn, &mut send, &ack).await;
                return Err("rejected Hello from untrusted host".into());
            };

            shared.clock.seed_from_host_utc(host_utc_us);
            let Some(saved) = shared
                .reconcile_and_save_pairing(
                    saved,
                    alias,
                    iroh_relay_mode,
                    custom_iroh_relay_urls,
                    iroh_relay_token,
                    moq_relay_url,
                    moq_relay_token,
                    moq_routing,
                    &conn,
                )
                .await
            else {
                conn.close(401u32.into(), b"unpaired_or_disconnected");
                return Ok(());
            };

            let ack = ClientMsg::HelloAck {
                accepted: true,
                assigned_device_id: saved.assigned_device_id.clone(),
                reason: String::new(),
            };
            write_ctrl_msg(&mut send, &ack).await?;

            let endpoint = shared
                .ensure_persistent_endpoint()
                .await
                .map_err(|e| e.to_string())?;
            shared.sync_endpoint_relay_policy().await;
            activate_control_session(shared, endpoint, conn, send, recv, saved, false, false)
                .map_err(|e| e.to_string())
        }
        _ => Err("expected BindRequest or Hello as first HostMsg".into()),
    }
}

fn extract_remote_ip_addrs(conn: &Connection) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    for path in conn.paths().iter() {
        if let TransportAddr::Ip(sa) = path.remote_addr()
            && !out.contains(sa)
        {
            out.push(*sa);
        }
    }
    out
}

async fn dial_saved_host_once(
    shared: Arc<SessionShared>,
    saved: SavedPairingRecord,
) -> Result<(), ClientError> {
    let endpoint = shared.ensure_persistent_endpoint().await?;
    let dial_addr = shared.build_dial_addr(saved.host_endpoint_id, &saved.host_addrs);
    let identity = shared.identity();

    // Phase 1 (pre-Hello QUIC connect): safe to cancel immediately if an inbound Host `Hello`
    // already established the session OR if mDNS discovered a different LAN port than `dial_addr`.
    let ctrl_conn = {
        let mut connected_woke = std::pin::pin!(shared.connected_notify.notified());
        connected_woke.as_mut().enable();
        if shared.connected.load(Ordering::Acquire) {
            return Ok(());
        }
        tokio::select! {
            _ = connected_woke => return Ok(()),
            _ = async {
                loop {
                    shared.lan_notify.notified().await;
                    if shared.build_dial_addr(saved.host_endpoint_id, &saved.host_addrs) != dial_addr {
                        break;
                    }
                }
            } => {
                return Err(ClientError::Transport("LAN dial target updated".into()));
            }
            res = tokio::time::timeout(
                Duration::from_secs(6),
                endpoint.connect(dial_addr.clone(), ALPN_CTRL),
            ) => match res {
                Ok(Ok(c)) => c,
                Ok(Err(e)) => return Err(ClientError::Transport(format!("dial ctrl: {e}"))),
                Err(_) => return Err(ClientError::Transport("dial ctrl timed out".into())),
            }
        }
    };

    if ctrl_conn.remote_id() != saved.host_endpoint_id {
        ctrl_conn.close(401u32.into(), b"host_id_mismatch");
        return Err(ClientError::Transport("host EndpointId mismatch".into()));
    }

    // Phase 2 (Hello/HelloAck): once `ClientMsg::Hello` is sent on `ctrl_conn`, always let it
    // finish so `Mobile-Outbound-Wins` resolves unanimously on both Host and Mobile.
    let (send, recv, resp) = tokio::time::timeout(Duration::from_secs(5), async {
        let (mut send, mut recv) = ctrl_conn
            .open_bi()
            .await
            .map_err(|e| ClientError::Transport(format!("open_bi ctrl: {e}")))?;
        let hello = ClientMsg::Hello {
            protocol_version: 1,
            assigned_device_id: saved.assigned_device_id.clone(),
            identity,
        };
        write_ctrl_msg(&mut send, &hello)
            .await
            .map_err(ClientError::Transport)?;
        let Some(resp) = read_ctrl_msg::<_, HostMsg>(&mut recv)
            .await
            .map_err(ClientError::Transport)?
        else {
            return Err(ClientError::Transport(
                "ctrl stream closed during Hello".into(),
            ));
        };
        Ok::<_, ClientError>((send, recv, resp))
    })
    .await
    .map_err(|_| ClientError::Transport("ctrl Hello handshake timed out".into()))??;

    match resp {
        HostMsg::HelloAck {
            accepted,
            alias,
            host_utc_us,
            iroh_relay_mode,
            custom_iroh_relay_urls,
            iroh_relay_token,
            moq_relay_url,
            moq_relay_token,
            moq_routing,
        } => {
            if !accepted {
                // Cryptographically verified `saved.host_endpoint_id` explicitly rejected our pairing -> clean up stale lock!
                ctrl_conn.close(0u32.into(), b"host_unpaired");
                shared.apply_remote_unpair("主控端已解除绑定记录".to_string());
                return Err(ClientError::NotPaired);
            }
            shared.clock.seed_from_host_utc(host_utc_us);
            let Some(updated) = shared
                .reconcile_and_save_pairing(
                    saved,
                    alias,
                    iroh_relay_mode,
                    custom_iroh_relay_urls,
                    iroh_relay_token,
                    moq_relay_url,
                    moq_relay_token,
                    moq_routing,
                    &ctrl_conn,
                )
                .await
            else {
                ctrl_conn.close(401u32.into(), b"unpaired_or_disconnected");
                return Ok(());
            };
            shared.sync_endpoint_relay_policy().await;
            activate_control_session(
                shared, endpoint, ctrl_conn, send, recv, updated, true, false,
            )
        }
        HostMsg::Unpair { reason } => {
            ctrl_conn.close(0u32.into(), b"unpaired");
            shared.apply_remote_unpair(reason);
            Err(ClientError::NotPaired)
        }
        _ => {
            ctrl_conn.close(1u32.into(), b"unexpected_msg");
            Err(ClientError::Transport(
                "unexpected response to Hello".into(),
            ))
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn activate_control_session(
    shared: Arc<SessionShared>,
    endpoint: Endpoint,
    ctrl_conn: Connection,
    mut send: iroh::endpoint::SendStream,
    mut recv: iroh::endpoint::RecvStream,
    saved: SavedPairingRecord,
    is_outbound: bool,
    initially_confirmed: bool,
) -> Result<(), ClientError> {
    let conn_gen = next_conn_gen();
    let shutdown = CancellationToken::new();
    let alive = Arc::new(AtomicBool::new(true));
    let (ctrl_tx, mut ctrl_rx) = mpsc::unbounded_channel::<ClientMsg>();

    // Atomic admission + time-window-free glare resolution inside a single critical section:
    // 1. Re-verify `!manual_disconnect` and trusted `saved_record` so an in-flight reconnect
    //    cannot ghost-reconnect right after the user clicked Disconnect or Unpair (TOCTOU fix).
    // 2. Mobile outbound (`is_outbound == true`) ALWAYS wins over incoming host redials.
    let prev_to_close = {
        let mut active_guard = shared.active_conn.lock().unwrap_or_else(|e| e.into_inner());
        if shared.manual_disconnect.load(Ordering::Acquire) {
            ctrl_conn.close(2u32.into(), b"manual_disconnect");
            return Ok(());
        }
        if !initially_confirmed {
            let still_paired = shared
                .saved_record
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
                .is_some_and(|s| s.host_endpoint_id == saved.host_endpoint_id);
            if !still_paired {
                ctrl_conn.close(2u32.into(), b"unpaired");
                return Ok(());
            }
        }
        if !initially_confirmed
            && !is_outbound
            && let Some(ref existing) = *active_guard
            && existing.alive.load(Ordering::Acquire)
            && existing.is_outbound
            && existing.conn_gen != conn_gen
        {
            debug!("closing incoming host control connection in favor of mobile outbound dial");
            ctrl_conn.close(3u32.into(), b"glare");
            return Ok(());
        }
        active_guard.replace(ActiveConnectionHandles {
            conn_gen,
            is_outbound,
            alive: Arc::clone(&alive),
            ctrl_conn: ctrl_conn.clone(),
            ctrl_tx: ctrl_tx.clone(),
            shutdown: shutdown.clone(),
            tasks: Vec::new(),
        })
    };
    shared.stop_unpaired_presence_supervisor();

    let superseded_prior = prev_to_close.is_some();
    if let Some(mut old) = prev_to_close {
        old.alive.store(false, Ordering::Release);
        old.shutdown.cancel();
        if old.conn_gen != conn_gen {
            old.ctrl_conn.close(2u32.into(), b"superseded");
        }
        for t in old.tasks.drain(..) {
            t.abort();
        }
    }

    let origin = shared.get_or_create_origin(saved.host_endpoint_id, &saved.assigned_device_id);
    if let Err(err) = shared.ingest.attach_session(
        saved.host_endpoint_id,
        saved.assigned_device_id.clone(),
        origin.clone(),
        MODE_LIVE,
        1,
    ) {
        alive.store(false, Ordering::Release);
        shutdown.cancel();
        let removed_active = {
            let mut active_guard = shared.active_conn.lock().unwrap_or_else(|e| e.into_inner());
            if active_guard
                .as_ref()
                .is_some_and(|a| a.conn_gen == conn_gen)
            {
                active_guard.take();
                true
            } else {
                false
            }
        };
        if removed_active {
            shared.active_session_gen.store(0, Ordering::Release);
            shared.connected.store(false, Ordering::Release);
            shared
                .path_kind
                .store(LinkPathKind::Disconnected.to_u8(), Ordering::Release);
            shared.srtt_us.store(0, Ordering::Release);
            if !shared.manual_disconnect.load(Ordering::Acquire)
                && shared
                    .saved_record
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .is_some()
            {
                if superseded_prior {
                    shared.listener.on_event(MobileEvent::ConnectionChanged {
                        state: MobileConnState::Reconnecting,
                        assigned_device_id: String::new(),
                        alias: String::new(),
                        path_kind: LinkPathKind::Disconnected,
                        srtt_us: 0,
                    });
                }
                spawn_reconnect_supervisor_with_backoff(
                    Arc::clone(&shared),
                    Duration::from_millis(300),
                );
            }
        }
        ctrl_conn.close(1u32.into(), b"attach_failed");
        return Err(err);
    }

    let session_gen = shared.next_session_gen.fetch_add(1, Ordering::Relaxed);
    shared
        .active_session_gen
        .store(session_gen, Ordering::Release);
    shared.connected.store(true, Ordering::Release);
    shared.connected_notify.notify_waiters();

    let (path_kind, srtt_us) = inspect_connection_path(&ctrl_conn, Some(&endpoint));
    shared.srtt_us.store(srtt_us, Ordering::Release);
    shared.path_kind.store(path_kind.to_u8(), Ordering::Release);

    shared.listener.on_event(MobileEvent::ConnectionChanged {
        state: MobileConnState::Connected,
        assigned_device_id: saved.assigned_device_id.clone(),
        alias: saved.alias.clone(),
        path_kind,
        srtt_us,
    });

    let (policy_tx, mut policy_rx) = mpsc::unbounded_channel::<(String, String, MoqRouting)>();

    if let Some(caps) = shared
        .last_capabilities
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
    {
        let _ = ctrl_tx.send(ClientMsg::Capabilities(caps));
    }
    if let Some((retired_ep, total_groups, retired_spec)) = shared.ingest.retired_record_summary() {
        if let Some(spec) = retired_spec {
            let _ = ctrl_tx.send(ClientMsg::TrackStarted {
                epoch: retired_ep,
                spec,
            });
        }
        let _ = ctrl_tx.send(ClientMsg::TrackFinish {
            epoch: retired_ep,
            total_groups,
        });
    }
    if let Some((active_ep, active_spec)) = shared.ingest.active_track_spec() {
        let _ = ctrl_tx.send(ClientMsg::TrackStarted {
            epoch: active_ep,
            spec: active_spec,
        });
    }

    // Dynamic Media Transport Coordinator:
    // - `ForceRelay`: keeps `luma-relay` (`UDP 39411` / `TCP 3340`) running continuously, no direct `ALPN_MOQ`.
    // - `Auto`: dials direct `ALPN_MOQ` (`cost=1`) immediately; only arms fallback `luma-relay` (`cost=10`)
    //   if direct fails to connect within 600ms or drops mid-stream, and parks the idle relay once
    //   direct stays healthy for 3s (saves cellular/Wi-Fi radio wakeups & cloud bandwidth).
    let _ = policy_tx.send((
        saved.moq_relay_url.clone(),
        saved.moq_relay_token.clone(),
        saved.moq_routing,
    ));
    let media_shared = Arc::clone(&shared);
    let media_ep = endpoint.clone();
    let media_ctrl_conn = ctrl_conn.clone();
    let media_origin = origin.clone();
    let media_host_id = saved.host_endpoint_id;
    let media_host_addrs = saved.host_addrs.clone();
    let media_shutdown = shutdown.clone();
    let media_task = shared.rt_handle.spawn(async move {
        let mut handles = MediaTransportHandles {
            direct_moq_shutdown: None,
            direct_moq_task: None,
            relay_link: None,
        };
        let (direct_up_tx, mut direct_up_rx) = tokio::sync::watch::channel::<bool>(false);
        let mut cur_policy: Option<(String, String, MoqRouting)> = None;
        let mut relay_arm_deadline: Option<tokio::time::Instant> = None;
        let mut relay_park_deadline: Option<tokio::time::Instant> = None;

        let media_scope = moq_namespace_prefix(&media_host_id);
        let spawn_relay_now = |handles: &mut MediaTransportHandles,
                               url: &str,
                               tok: &str,
                               ep: &Endpoint,
                               org: &origin::Producer,
                               sh: &SessionShared,
                               sd: &CancellationToken| {
            if handles.relay_link.is_some() || url.is_empty() {
                return;
            }
            match spawn_relay_link(
                RelayLinkConfig::new(url.to_string(), tok.to_string(), media_scope.clone()),
                ep.clone(),
                Some(org.consume()),
                None,
                Some(Arc::clone(&sh.rate_ctrl)),
                sd.clone(),
            ) {
                Ok(h) => {
                    sh.set_relay_rtt_handle(Some(h.rtt_us_handle()));
                    handles.relay_link = Some(h);
                }
                Err(err) => warn!("failed spawning mobile MoQ relay link: {err}"),
            }
        };

        loop {
            let next_timer = match (relay_arm_deadline, relay_park_deadline) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (Some(a), None) => Some(a),
                (None, Some(b)) => Some(b),
                (None, None) => None,
            };
            tokio::select! {
                _ = media_shutdown.cancelled() => break,
                next = policy_rx.recv() => {
                    let Some((raw_url, raw_tok, routing)) = next else { break };
                    let (eff_url, eff_tok) = media_shared.effective_moq_relay(&raw_url, &raw_tok);
                    let target = (eff_url.clone(), eff_tok.clone(), routing);
                    if cur_policy.as_ref() == Some(&target) {
                        continue;
                    }
                    handles.shutdown().await;
                    media_shared.set_relay_rtt_handle(None);
                    reset_direct_up_watch(&direct_up_tx, &mut direct_up_rx);
                    relay_arm_deadline = None;
                    relay_park_deadline = None;
                    cur_policy = Some(target);

                    if routing == MoqRouting::ForceRelay {
                        spawn_relay_now(
                            &mut handles,
                            &eff_url,
                            &eff_tok,
                            &media_ep,
                            &media_origin,
                            &media_shared,
                            &media_shutdown,
                        );
                    } else {
                        let direct_cancel = media_shutdown.child_token();
                        let dc_task = direct_cancel.clone();
                        let ep_d = media_ep.clone();
                        let ctrl_d = media_ctrl_conn.clone();
                        let sh_d = Arc::clone(&media_shared);
                        let addrs_d = media_host_addrs.clone();
                        let org_d = media_origin.clone();
                        let up_tx_d = direct_up_tx.clone();
                        handles.direct_moq_shutdown = Some(direct_cancel);
                        handles.direct_moq_task = Some(tokio::spawn(async move {
                            run_direct_moq_publisher_loop(
                                ep_d,
                                ctrl_d,
                                sh_d,
                                media_host_id,
                                addrs_d,
                                org_d,
                                up_tx_d,
                                dc_task,
                            )
                            .await;
                        }));
                        if !eff_url.is_empty() {
                            relay_arm_deadline = Some(tokio::time::Instant::now() + AUTO_RELAY_ARM_DELAY);
                        }
                    }
                }
                changed = direct_up_rx.changed() => {
                    if changed.is_err() {
                        break;
                    }
                    let direct_up = *direct_up_rx.borrow();
                    if let Some((ref eff_url, ref eff_tok, MoqRouting::Auto)) = cur_policy {
                        if direct_up {
                            relay_arm_deadline = None;
                            if handles.relay_link.is_some() {
                                relay_park_deadline = Some(tokio::time::Instant::now() + AUTO_RELAY_PARK_DELAY);
                            }
                        } else {
                            relay_park_deadline = None;
                            relay_arm_deadline = None;
                            spawn_relay_now(
                                &mut handles,
                                eff_url,
                                eff_tok,
                                &media_ep,
                                &media_origin,
                                &media_shared,
                                &media_shutdown,
                            );
                        }
                    }
                }
                _ = async {
                    if let Some(dl) = next_timer {
                        tokio::time::sleep_until(dl).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    let now = tokio::time::Instant::now();
                    if let Some(arm_at) = relay_arm_deadline && now >= arm_at {
                        relay_arm_deadline = None;
                        if !*direct_up_rx.borrow()
                            && let Some((ref eff_url, ref eff_tok, MoqRouting::Auto)) = cur_policy
                        {
                            info!("direct ALPN_MOQ still dialing after 600ms; arming domestic luma-relay fallback");
                            spawn_relay_now(
                                &mut handles,
                                eff_url,
                                eff_tok,
                                &media_ep,
                                &media_origin,
                                &media_shared,
                                &media_shutdown,
                            );
                        }
                    }
                    if let Some(park_at) = relay_park_deadline && now >= park_at {
                        relay_park_deadline = None;
                        if *direct_up_rx.borrow()
                            && let Some(( _, _, MoqRouting::Auto)) = cur_policy
                            && let Some(link) = handles.relay_link.take()
                        {
                            info!("direct ALPN_MOQ stable >= 3s; parking idle mobile luma-relay link to save power");
                            media_shared.set_relay_rtt_handle(None);
                            link.shutdown().await;
                        }
                    }
                }
            }
        }
        handles.shutdown().await;
        media_shared.set_relay_rtt_handle(None);
    });

    let send_shutdown = shutdown.clone();
    let send_task = shared.rt_handle.spawn(async move {
        loop {
            tokio::select! {
                _ = send_shutdown.cancelled() => break,
                msg = ctrl_rx.recv() => match msg {
                    Some(m) => {
                        if write_ctrl_msg(&mut send, &m).await.is_err() {
                            break;
                        }
                    }
                    None => break,
                }
            }
        }
    });

    // Control receiver + 12-second Inbound-Silence Watchdog
    let recv_shutdown = shutdown.clone();
    let shared_recv = Arc::clone(&shared);
    let ctrl_conn_recv = ctrl_conn.clone();
    let alive_recv = Arc::clone(&alive);
    let policy_tx_recv = policy_tx.clone();
    let recv_task = shared.rt_handle.spawn(async move {
        let mut unpair_received = false;
        loop {
            let msg_res = tokio::select! {
                _ = recv_shutdown.cancelled() => break,
                res = tokio::time::timeout(INBOUND_SILENCE_WATCHDOG, read_ctrl_msg::<_, HostMsg>(&mut recv)) => res,
            };
            let msg = match msg_res {
                Ok(Ok(Some(m))) => m,
                Ok(Ok(None)) | Ok(Err(_)) => break,
                Err(_) => {
                    warn!("mobile 12s inbound-silence watchdog triggered; evicting black-hole session");
                    ctrl_conn_recv.close(408u32.into(), b"watchdog_silence");
                    break;
                }
            };
            match msg {
                HostMsg::SetCaptureState { hw_mode, epoch } => {
                    shared_recv.ingest.set_mode_epoch(hw_mode, epoch);
                    shared_recv
                        .listener
                        .on_event(MobileEvent::SetCaptureState { hw_mode, epoch });
                }
                HostMsg::ApplyMediaSelection(selection) => {
                    shared_recv
                        .listener
                        .on_event(MobileEvent::ApplyMediaSelection { selection });
                }
                HostMsg::RebalanceExposure {
                    target_exposure_time_ns,
                } => {
                    shared_recv
                        .listener
                        .on_event(MobileEvent::RebalanceExposure {
                            target_exposure_time_ns,
                        });
                }
                HostMsg::TriggerPointFocus {
                    norm_x_x10000,
                    norm_y_x10000,
                } => {
                    shared_recv
                        .listener
                        .on_event(MobileEvent::TriggerPointFocus {
                            norm_x_x10000,
                            norm_y_x10000,
                        });
                }
                HostMsg::RequestKeyframe { epoch } => {
                    shared_recv
                        .listener
                        .on_event(MobileEvent::RequestKeyframe { epoch });
                }
                HostMsg::ArchiveDrained { epoch } => {
                    if shared_recv.ingest.release_retired_record(epoch) {
                        info!(epoch, "host confirmed archive drained; freed retired record RAM pool");
                    }
                }
                HostMsg::UpdateTransportPolicy {
                    iroh_relay_mode,
                    custom_iroh_relay_urls,
                    iroh_relay_token,
                    moq_relay_url,
                    moq_relay_token,
                    moq_routing,
                } => {
                    let updated_opt = {
                        let guard = shared_recv
                            .saved_record
                            .read()
                            .unwrap_or_else(|e| e.into_inner());
                        guard.as_ref().map(|rec| {
                            let mut next = rec.clone();
                            next.iroh_relay_mode = iroh_relay_mode;
                            next.custom_iroh_relay_urls = custom_iroh_relay_urls.clone();
                            next.iroh_relay_token = iroh_relay_token.clone();
                            next.moq_relay_url = moq_relay_url.clone();
                            next.moq_relay_token = moq_relay_token.clone();
                            next.moq_routing = moq_routing;
                            next
                        })
                    };
                    if let Some(rec) = updated_opt {
                        match shared_recv.persist_pairing_record_async(rec, true).await {
                            Ok(true) => {
                                shared_recv.sync_endpoint_relay_policy().await;
                                let _ = policy_tx_recv
                                    .send((moq_relay_url, moq_relay_token, moq_routing));
                            }
                            Ok(false) => {}
                            Err(err) => {
                                warn!("persist transport policy failed: {err}");
                                if !shared_recv.manual_disconnect.load(Ordering::Acquire)
                                    && shared_recv
                                        .saved_record
                                        .read()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .is_some()
                                {
                                    shared_recv.sync_endpoint_relay_policy().await;
                                    let _ = policy_tx_recv
                                        .send((moq_relay_url, moq_relay_token, moq_routing));
                                }
                            }
                        }
                    }
                }
                HostMsg::Unpair { reason } => {
                    unpair_received = true;
                    alive_recv.store(false, Ordering::Release);
                    recv_shutdown.cancel();
                    ctrl_conn_recv.close(0u32.into(), b"unpaired");
                    shared_recv.clear_active_conn_if_gen(conn_gen);
                    shared_recv.apply_remote_unpair(reason);
                    break;
                }
                HostMsg::ClockSyncResp {
                    seq,
                    t1_mono_us,
                    t2_host_utc_us,
                    t3_host_utc_us,
                } => {
                    let t4 = clock_mono_us();
                    let pong = ClockPong {
                        seq,
                        t1_mono_us,
                        t2_host_utc_us,
                        t3_host_utc_us,
                    };
                    shared_recv.clock.update_sample(&pong, t4);
                }
                HostMsg::Heartbeat
                | HostMsg::BindRequest { .. }
                | HostMsg::Hello { .. }
                | HostMsg::HelloAck { .. } => {}
            }
        }

        alive_recv.store(false, Ordering::Release);
        recv_shutdown.cancel();
        shared_recv.clear_active_conn_if_gen(conn_gen);
        if unpair_received {
            return;
        }
        // Only transition to Reconnecting if this session is still the active generation (was not superseded).
        if shared_recv
            .active_session_gen
            .compare_exchange(session_gen, 0, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            shared_recv.connected.store(false, Ordering::Release);
            shared_recv
                .path_kind
                .store(LinkPathKind::Disconnected.to_u8(), Ordering::Release);
            shared_recv.srtt_us.store(0, Ordering::Release);
            if !shared_recv.manual_disconnect.load(Ordering::Acquire)
                && shared_recv
                    .saved_record
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .is_some()
            {
                shared_recv.listener.on_event(MobileEvent::ConnectionChanged {
                    state: MobileConnState::Reconnecting,
                    assigned_device_id: String::new(),
                    alias: String::new(),
                    path_kind: LinkPathKind::Disconnected,
                    srtt_us: 0,
                });
                let superseded_by_another_instance = matches!(
                    ctrl_conn_recv.close_reason(),
                    Some(iroh::endpoint::ConnectionError::ApplicationClosed(ref ac))
                        if ac.error_code == 2u32.into()
                );
                let init_bo = if superseded_by_another_instance {
                    Duration::from_secs(15)
                } else {
                    Duration::from_millis(300)
                };
                spawn_reconnect_supervisor_with_backoff(Arc::clone(&shared_recv), init_bo);
            }
        }
    });

    // Datagram ClockPong reader
    let dg_conn = ctrl_conn.clone();
    let dg_clock = Arc::clone(&shared.clock);
    let dg_shutdown = shutdown.clone();
    let dg_task = shared.rt_handle.spawn(async move {
        loop {
            let res = tokio::select! {
                _ = dg_shutdown.cancelled() => break,
                r = dg_conn.read_datagram() => r,
            };
            let Ok(bytes) = res else { break };
            let t4 = clock_mono_us();
            if bytes.len() == CLOCK_PONG_LEN
                && let Some(pong) = ClockPong::decode(&bytes)
            {
                dg_clock.update_sample(&pong, t4);
            }
        }
    });

    // Fast startup ClockPing burst (8x @ 40ms -> <320ms convergence) + adaptive mode-aware cruise
    // (RECORD 2s / LIVE 5s / STANDBY 10s), zero Vec allocs, control-stream fallback only if needed.
    let ping_conn = ctrl_conn.clone();
    let ping_ctrl_tx = ctrl_tx.clone();
    let ping_clock = Arc::clone(&shared.clock);
    let ping_ingest = Arc::clone(&shared.ingest);
    let ping_lan_notify = Arc::clone(&shared.lan_notify);
    let ping_mode_notify = ping_ingest.mode_notify();
    let ping_shutdown = shutdown.clone();
    let mut seq_counter = shared.ping_seq.fetch_add(1, Ordering::Relaxed) as u32;
    let ping_task = shared.rt_handle.spawn(async move {
        seq_counter = seq_counter.wrapping_add(1);
        let _ = ping_ctrl_tx.send(ClientMsg::ClockSyncReq {
            seq: seq_counter,
            t1_mono_us: clock_mono_us(),
        });

        for _ in 0..8 {
            seq_counter = seq_counter.wrapping_add(1);
            let ping = ClockPing {
                seq: seq_counter,
                t1_mono_us: clock_mono_us(),
            };
            let _ = ping_conn.send_datagram(Bytes::copy_from_slice(&ping.encode()));
            tokio::select! {
                _ = ping_shutdown.cancelled() => return,
                _ = tokio::time::sleep(Duration::from_millis(40)) => {}
            }
        }

        loop {
            let sleep_jumped = ping_clock.check_sleep_jump();
            let synced = ping_clock.is_synchronized();
            let wait_dur = if sleep_jumped || !synced {
                Duration::from_millis(120)
            } else {
                match ping_ingest.current_mode() {
                    MODE_RECORD => Duration::from_secs(2),
                    MODE_STANDBY => Duration::from_secs(10),
                    _ => Duration::from_secs(5),
                }
            };
            tokio::select! {
                _ = ping_shutdown.cancelled() => break,
                _ = ping_lan_notify.notified() => {}
                _ = ping_mode_notify.notified() => {}
                _ = tokio::time::sleep(wait_dur) => {}
            }
            let jumped_now = ping_clock.check_sleep_jump();
            seq_counter = seq_counter.wrapping_add(1);
            let t1 = clock_mono_us();
            let ping = ClockPing {
                seq: seq_counter,
                t1_mono_us: t1,
            };
            let dgram_ok = ping_conn
                .send_datagram(Bytes::copy_from_slice(&ping.encode()))
                .is_ok();
            if jumped_now || !dgram_ok || !ping_clock.is_synchronized() {
                let _ = ping_ctrl_tx.send(ClientMsg::ClockSyncReq {
                    seq: seq_counter,
                    t1_mono_us: t1,
                });
            }
        }
    });

    // 1 Hz telemetry loop (also serves as outbound heartbeat to keep Host's 12s watchdog alive)
    let telem_shutdown = shutdown.clone();
    let telem_tx = ctrl_tx.clone();
    let telem_shared = Arc::clone(&shared);
    let telem_ctrl_conn = ctrl_conn.clone();
    let telem_ep = endpoint.clone();
    let telem_task = shared.rt_handle.spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(1));
        let mut last_reported_path = LinkPathKind::Disconnected;
        loop {
            tokio::select! {
                _ = telem_shutdown.cancelled() => break,
                _ = interval.tick() => {
                    let (m, ep, fps_x10, enc_frames, br, cached_groups) =
                        telem_shared.ingest.stats_snapshot();
                    let (pk, srtt) = telem_shared.inspect_media_path(&telem_ctrl_conn, &telem_ep);
                    telem_shared.srtt_us.store(srtt, Ordering::Release);
                    telem_shared.path_kind.store(pk.to_u8(), Ordering::Release);

                    if pk != last_reported_path
                        && last_reported_path != LinkPathKind::Disconnected
                        && let Some(rec) = telem_shared
                            .saved_record
                            .read()
                            .unwrap_or_else(|e| e.into_inner())
                            .clone()
                    {
                        telem_shared.listener.on_event(MobileEvent::ConnectionChanged {
                            state: MobileConnState::Connected,
                            assigned_device_id: rec.assigned_device_id,
                            alias: rec.alias,
                            path_kind: pk,
                            srtt_us: srtt,
                        });
                    }
                    last_reported_path = pk;

                    let health = telem_shared
                        .health
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .clone();

                    let snap = TelemetrySnapshot {
                        mode: m,
                        epoch: ep,
                        actual_fps_x10: fps_x10,
                        encoded_frames: enc_frames,
                        bitrate_bps: br,
                        ram_buffer_bytes: telem_shared.ram_pool.ram_used_bytes(),
                        unacked_groups: cached_groups,
                        srtt_us: srtt,
                        path_kind: pk,
                        network_kind: MobileNetworkKind::from_u8(
                            telem_shared.network_kind.load(Ordering::Acquire),
                        ),
                        battery_percent: health.battery_percent,
                        bluetooth_audio: health.bluetooth_audio,
                        thermal_state: health.thermal_state,
                        camera_health_code: health.camera_health_code,
                    };
                    let _ = telem_tx.send(ClientMsg::Telemetry(snap));
                }
            }
        }
    });

    // 200ms RateController + MODE_LIVE dynamic encoder bitrate follower (ABR) + 5s diagnostic log
    let abr_shutdown = shutdown.clone();
    let abr_shared = Arc::clone(&shared);
    let abr_task = shared.rt_handle.spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_millis(200));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut abr = LiveAbrController::new();
        let mut diag_ticks: u32 = 0;
        let mut disconnect_drain_started: Option<Instant> = None;

        loop {
            tokio::select! {
                _ = abr_shutdown.cancelled() => break,
                _ = interval.tick() => {
                    let now = Instant::now();
                    let (mode, configured_live_bps, cur_bps, actual_enc_bps) =
                        abr_shared.ingest.live_abr_context();
                    if should_arm_retired_record_fallback(
                        mode,
                        abr_shared.ingest.retired_record_summary().is_some(),
                        abr_shared.ram_pool.ram_used_bytes(),
                        abr_shared.ram_pool.live_budget_bytes(),
                    ) {
                        let started = *disconnect_drain_started.get_or_insert(now);
                        if now.saturating_duration_since(started) >= RETIRED_RECORD_FALLBACK_RELEASE
                        {
                            let _ = abr_shared.ingest.release_retired_record(0);
                            disconnect_drain_started = None;
                        }
                    } else {
                        disconnect_drain_started = None;
                    }

                    let probe_bps = if mode == MODE_LIVE && configured_live_bps > 0 {
                        Some(u64::from(configured_live_bps))
                    } else {
                        None
                    };
                    abr_shared.rate_ctrl.set_probe_target_bps(probe_bps);
                    let (est_opt, sample_opt) = abr_shared.rate_ctrl.update();

                    if let Some(next_bps) = abr.step(
                        now,
                        mode,
                        configured_live_bps,
                        actual_enc_bps,
                        est_opt,
                        sample_opt,
                    ) {
                        let s = sample_opt.unwrap_or_default();
                        abr_shared.ingest.set_dynamic_live_bitrate(next_bps);
                        info!(
                            target_kbps = next_bps / 1000,
                            est_kbps = est_opt.map(|r| r.as_bps() / 1000).unwrap_or(0),
                            goodput_kbps = s.goodput.map(|r| r.as_bps() / 1000).unwrap_or(0),
                            actual_enc_kbps = actual_enc_bps / 1000,
                            capped = s.capped,
                            ceiling_kbps = configured_live_bps / 1000,
                            "LIVE ABR dynamic encoder bitrate adjusted"
                        );
                        abr_shared.listener.on_event(MobileEvent::SetDynamicBitrate {
                            bitrate_bps: next_bps,
                        });
                    }

                    diag_ticks = diag_ticks.wrapping_add(1);
                    if diag_ticks.is_multiple_of(25) {
                        let pk = LinkPathKind::from_u8(abr_shared.path_kind.load(Ordering::Acquire));
                        let s = sample_opt.unwrap_or_default();
                        info!(
                            mode,
                            path = ?pk,
                            relayed = s.relayed,
                            rtt_ms = s.rtt.map(|d| d.as_millis() as u64).unwrap_or(0),
                            min_rtt_ms = s.min_rtt.map(|d| d.as_millis() as u64).unwrap_or(0),
                            queue_ms = s.queue_delay.map(|d| d.as_millis() as u64).unwrap_or(0),
                            loss_pct = (s.loss * 100.0).round() as u64,
                            goodput_kbps = s.goodput.map(|r| r.as_bps() / 1000).unwrap_or(0),
                            est_kbps = est_opt.map(|r| r.as_bps() / 1000).unwrap_or(0),
                            enc_kbps = cur_bps / 1000,
                            actual_enc_kbps = actual_enc_bps / 1000,
                            capped = s.capped,
                            stale_resets = s.stale_resets_total,
                            ram_kb = abr_shared.ram_pool.ram_used_bytes() / 1024,
                            "mobile link telemetry"
                        );
                    }
                }
            }
        }
    });

    let mut tasks = vec![
        media_task, send_task, recv_task, dg_task, ping_task, telem_task, abr_task,
    ];

    {
        let mut active_guard = shared.active_conn.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref mut cur) = *active_guard
            && cur.conn_gen == conn_gen
        {
            cur.tasks = tasks;
        } else {
            alive.store(false, Ordering::Release);
            shutdown.cancel();
            ctrl_conn.close(2u32.into(), b"superseded");
            for t in tasks.drain(..) {
                t.abort();
            }
        }
    }
    Ok(())
}

#[inline]
fn lan_key_matches_host(key: &str, host_hex: &str, host_code: &str) -> bool {
    let base_key = key.split([' ', '-']).next().unwrap_or(key);
    key == "_default"
        || base_key.eq_ignore_ascii_case(host_hex)
        || base_key.eq_ignore_ascii_case(host_code)
}

fn spawn_unpaired_presence_supervisor(shared: Arc<SessionShared>) {
    if shared.manual_disconnect.load(Ordering::Acquire)
        || shared
            .saved_record
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
    {
        return;
    }
    let mut slot = shared
        .presence_task
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if slot.as_ref().is_some_and(|h| !h.is_finished()) {
        return;
    }
    let handle = shared.rt_handle.clone();
    let task_shared = Arc::clone(&shared);
    let task = handle.spawn(async move {
        loop {
            let mut connected_woke = std::pin::pin!(task_shared.connected_notify.notified());
            connected_woke.as_mut().enable();
            let mut lan_woke = std::pin::pin!(task_shared.lan_notify.notified());
            lan_woke.as_mut().enable();

            if task_shared.manual_disconnect.load(Ordering::Acquire)
                || task_shared
                    .saved_record
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .is_some()
            {
                break;
            }

            let targets = task_shared.unpaired_presence_targets();
            if !targets.is_empty()
                && let Ok(endpoint) = task_shared.ensure_persistent_endpoint().await
            {
                for (host_id, addrs) in targets {
                    if task_shared.manual_disconnect.load(Ordering::Acquire)
                        || task_shared
                            .saved_record
                            .read()
                            .unwrap_or_else(|e| e.into_inner())
                            .is_some()
                    {
                        return;
                    }
                    let mut dial_addr = EndpointAddr::new(host_id);
                    for sa in addrs {
                        dial_addr.addrs.insert(TransportAddr::Ip(sa));
                    }
                    let Ok(Ok(conn)) = tokio::time::timeout(
                        Duration::from_secs(4),
                        endpoint.connect(dial_addr, ALPN_CTRL),
                    )
                    .await
                    else {
                        continue;
                    };
                    if let Ok(Ok((mut send, mut recv))) =
                        tokio::time::timeout(Duration::from_secs(2), conn.open_bi()).await
                    {
                        let _ = tokio::time::timeout(
                            Duration::from_secs(2),
                            write_ctrl_msg(&mut send, &ClientMsg::LanPresence),
                        )
                        .await;
                        let _ = send.finish();
                        let _ = tokio::time::timeout(Duration::from_secs(2), recv.read_to_end(16))
                            .await;
                    }
                    conn.close(0u32.into(), b"lan_presence_ok");
                }
            }

            tokio::select! {
                _ = connected_woke => break,
                _ = lan_woke => {
                    tokio::time::sleep(Duration::from_millis(80)).await;
                }
                _ = tokio::time::sleep(Duration::from_secs(15)) => {}
            }
        }
    });
    *slot = Some(task);
}

fn spawn_reconnect_supervisor(shared: Arc<SessionShared>) {
    spawn_reconnect_supervisor_with_backoff(shared, Duration::from_millis(300));
}

fn spawn_reconnect_supervisor_with_backoff(shared: Arc<SessionShared>, initial_backoff: Duration) {
    let mut slot = shared
        .reconnect_task
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if slot.as_ref().is_some_and(|(_, h)| !h.is_finished()) {
        return;
    }
    let task_gen = shared.reconnect_seq.fetch_add(1, Ordering::Relaxed) + 1;
    let handle = shared.rt_handle.clone();
    let task_shared = Arc::clone(&shared);
    let task = handle.spawn(async move {
        struct ReconnectTaskGuard {
            shared: Arc<SessionShared>,
            task_gen: u64,
        }
        impl Drop for ReconnectTaskGuard {
            fn drop(&mut self) {
                let mut slot = self
                    .shared
                    .reconnect_task
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if slot.as_ref().is_some_and(|(g, _)| *g == self.task_gen) {
                    *slot = None;
                }
            }
        }
        let _guard = ReconnectTaskGuard {
            shared: Arc::clone(&task_shared),
            task_gen,
        };
        let mut backoff = initial_backoff;
        if backoff >= Duration::from_secs(5) {
            let mut conn_woke = std::pin::pin!(task_shared.connected_notify.notified());
            conn_woke.as_mut().enable();
            if !task_shared.connected.load(Ordering::Acquire) {
                let notified = task_shared.lan_notify.notified();
                tokio::select! {
                    _ = conn_woke => return,
                    _ = notified => { backoff = Duration::from_millis(100); }
                    _ = tokio::time::sleep(jitter_duration(backoff)) => {}
                }
            }
        }
        loop {
            if task_shared.manual_disconnect.load(Ordering::Acquire) {
                break;
            }
            let saved_opt = task_shared
                .saved_record
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            let Some(saved) = saved_opt else {
                break;
            };
            if task_shared.connected.load(Ordering::Acquire) {
                break;
            }

            match dial_saved_host_once(Arc::clone(&task_shared), saved).await {
                Ok(()) => {
                    break;
                }
                Err(ClientError::NotPaired) => break,
                Err(err) => {
                    debug!("mobile active redial attempt failed: {err}");
                    if task_shared.manual_disconnect.load(Ordering::Acquire)
                        || task_shared.connected.load(Ordering::Acquire)
                    {
                        break;
                    }
                    let mut conn_woke = std::pin::pin!(task_shared.connected_notify.notified());
                    conn_woke.as_mut().enable();
                    if task_shared.connected.load(Ordering::Acquire) {
                        break;
                    }
                    let notified = task_shared.lan_notify.notified();
                    tokio::select! {
                        _ = conn_woke => break,
                        _ = notified => {
                            backoff = Duration::from_millis(100);
                        }
                        _ = tokio::time::sleep(jitter_duration(backoff)) => {
                            backoff = (backoff * 2).min(Duration::from_secs(15));
                        }
                    }
                }
            }
        }
    });
    *slot = Some((task_gen, task));
}

#[allow(clippy::too_many_arguments)]
async fn run_direct_moq_publisher_loop(
    endpoint: Endpoint,
    ctrl_conn: Connection,
    shared: Arc<SessionShared>,
    host_id: EndpointId,
    base_addrs: Vec<SocketAddr>,
    origin: origin::Producer,
    direct_up_tx: tokio::sync::watch::Sender<bool>,
    shutdown: CancellationToken,
) {
    let mut backoff = Duration::from_millis(200);
    loop {
        if shutdown.is_cancelled() {
            break;
        }
        // If `ctrl_conn` is currently stuck on `iroh-relay` TCP `:3340` (`is_relay() == true`)
        // after initial hole-punch window, wait until `RemoteStateActor` discovers a real direct UDP
        // path before opening `cost=1` `ALPN_MOQ`, so video never hijacks TCP `:3340` over UDP `luma-relay`!
        let ctrl_is_direct_ip = {
            let paths = ctrl_conn.paths();
            paths
                .iter()
                .find(|p| p.is_selected())
                .is_some_and(|p| !p.is_relay())
        };
        if !ctrl_is_direct_ip && backoff >= Duration::from_secs(1) {
            let notified = shared.lan_notify.notified();
            tokio::select! {
                _ = shutdown.cancelled() => break,
                _ = notified => { backoff = Duration::from_millis(200); }
                _ = tokio::time::sleep(Duration::from_millis(500)) => {}
            }
            continue;
        }

        let latest_addrs = shared
            .saved_record
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .filter(|s| s.host_endpoint_id == host_id)
            .map(|s| s.host_addrs.clone())
            .unwrap_or_else(|| base_addrs.clone());
        let target_addr = shared.build_dial_addr(host_id, &latest_addrs);
        let target_watch = target_addr.clone();
        let dial_fut = tokio::time::timeout(
            Duration::from_secs(6),
            endpoint.connect(target_addr, ALPN_MOQ),
        );
        let conn = tokio::select! {
            _ = shutdown.cancelled() => break,
            _ = async {
                loop {
                    shared.lan_notify.notified().await;
                    let cur_addrs = shared
                        .saved_record
                        .read()
                        .unwrap_or_else(|e| e.into_inner())
                        .as_ref()
                        .filter(|s| s.host_endpoint_id == host_id)
                        .map(|s| s.host_addrs.clone())
                        .unwrap_or_else(|| base_addrs.clone());
                    if shared.build_dial_addr(host_id, &cur_addrs) != target_watch {
                        break;
                    }
                }
            } => {
                backoff = Duration::from_millis(100);
                continue;
            }
            res = dial_fut => match res {
                Ok(Ok(c)) => c,
                Ok(Err(err)) => {
                    debug!("direct ALPN_MOQ dial failed: {err}");
                    let notified = shared.lan_notify.notified();
                    tokio::select! {
                        _ = shutdown.cancelled() => break,
                        _ = notified => { backoff = Duration::from_millis(200); }
                        _ = tokio::time::sleep(jitter_duration(backoff)) => {
                            backoff = (backoff * 2).min(Duration::from_secs(8));
                        }
                    }
                    continue;
                }
                Err(_) => {
                    debug!("direct ALPN_MOQ dial timed out");
                    tokio::select! {
                        _ = shutdown.cancelled() => break,
                        _ = tokio::time::sleep(jitter_duration(backoff)) => {
                            backoff = (backoff * 2).min(Duration::from_secs(8));
                        }
                    }
                    continue;
                }
            }
        };

        let conn_track = conn.clone();
        let conn_monitor = conn.clone();
        let conn_gen = next_conn_gen();
        let host_peer_id = conn.remote_id();
        let iroh_sess = IrohSession::new(conn);
        let _rate_reg = shared.rate_ctrl.register(iroh_sess.rate());
        let client = moq_net::Client::new()
            .with_versions(moq_versions())
            .with_peer_node(peer_node_id(&host_peer_id))
            .with_cost(1u64)
            .with_allocator(shared.rate_ctrl.allocator())
            .with_publisher(origin.consume());
        let connect_fut = tokio::time::timeout(
            MOQ_HANDSHAKE_TIMEOUT,
            client.connect(moq_net::clock::Instant::now(), iroh_sess),
        );
        let (session, driver) = tokio::select! {
            _ = shutdown.cancelled() => break,
            res = connect_fut => match res {
                Ok(Ok(pair)) => pair,
                Ok(Err(err)) => {
                    debug!("direct ALPN_MOQ handshake failed: {err}");
                    tokio::select! {
                        _ = shutdown.cancelled() => break,
                        _ = tokio::time::sleep(jitter_duration(backoff)) => {}
                    }
                    backoff = (backoff * 2).min(Duration::from_secs(8));
                    continue;
                }
                Err(_) => {
                    debug!("direct ALPN_MOQ handshake timed out");
                    tokio::select! {
                        _ = shutdown.cancelled() => break,
                        _ = tokio::time::sleep(jitter_duration(backoff)) => {}
                    }
                    backoff = (backoff * 2).min(Duration::from_secs(8));
                    continue;
                }
            }
        };

        if !shared.try_register_active_moq_conn(conn_gen, conn_track, host_id) {
            break;
        }
        let started = Instant::now();
        let mut driver_fut = std::pin::pin!(moq_net::clock::run(driver));
        let mut driver_done = false;

        let mut sampler_tick = tokio::time::interval(Duration::from_millis(250));
        sampler_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut relay_since: Option<Instant> = None;
        let mut last_rx_dgrams = conn_monitor.stats().udp_rx.datagrams;
        let mut last_enc_frames = shared.ingest.stats_snapshot().3;
        let mut last_rx_progress_at = Instant::now();
        let mut marked_healthy = false;
        let mut degraded_evict = false;

        loop {
            tokio::select! {
                _ = shutdown.cancelled() => {
                    session.abort(moq_net::Error::Session(moq_net::SessionError::Cancel));
                    break;
                }
                _ = &mut driver_fut => {
                    driver_done = true;
                    break;
                }
                _ = session.closed() => break,
                _ = sampler_tick.tick() => {
                    let is_relayed = {
                        let paths = conn_monitor.paths();
                        paths
                            .iter()
                            .find(|p| p.is_selected())
                            .or_else(|| paths.iter().next())
                            .is_none_or(|p| p.is_relay())
                    };
                    let cur_rx = conn_monitor.stats().udp_rx.datagrams;
                    let (cur_mode, _, _, cur_enc, _, _) = shared.ingest.stats_snapshot();
                    if cur_rx > last_rx_dgrams || cur_mode == MODE_STANDBY || cur_enc == last_enc_frames {
                        last_rx_dgrams = cur_rx;
                        last_enc_frames = cur_enc;
                        last_rx_progress_at = Instant::now();
                    }

                    if is_relayed {
                        if marked_healthy {
                            marked_healthy = false;
                            let _ = direct_up_tx.send(false);
                        }
                        let rs = *relay_since.get_or_insert_with(Instant::now);
                        if rs.elapsed() >= DIRECT_MOQ_RELAY_DEGRADE_LIMIT {
                            warn!("direct ALPN_MOQ degraded to TCP iroh-relay (:3340); yielding media to UDP luma-relay (:39411)");
                            degraded_evict = true;
                            session.abort(moq_net::Error::Session(moq_net::SessionError::Cancel));
                            conn_monitor.close(410u32.into(), b"yield_tcp_relay");
                            break;
                        }
                    } else {
                        relay_since = None;
                        if last_rx_progress_at.elapsed() >= DIRECT_MOQ_BLACKHOLE_TIMEOUT {
                            warn!("direct ALPN_MOQ black-hole detected (3.5s zero UDP ACK progress); switching to UDP luma-relay");
                            degraded_evict = true;
                            let _ = direct_up_tx.send(false);
                            session.abort(moq_net::Error::Session(moq_net::SessionError::Cancel));
                            conn_monitor.close(408u32.into(), b"moq_blackhole");
                            break;
                        }
                        if !marked_healthy {
                            marked_healthy = true;
                            let _ = direct_up_tx.send(true);
                            info!("verified direct UDP P2P/LAN ALPN_MOQ session active (cost=1)");
                        }
                    }
                }
            }
        }
        if !driver_done {
            let _ = tokio::time::timeout(Duration::from_millis(200), driver_fut).await;
        }
        drop(_rate_reg);
        shared.clear_active_moq_conn(conn_gen);
        let _ = direct_up_tx.send(false);
        if shutdown.is_cancelled() {
            break;
        }
        let (wait_base, next_backoff) =
            next_direct_moq_retry_delay(degraded_evict, started.elapsed(), backoff);
        backoff = next_backoff;
        let lan_notified = shared.lan_notify.notified();
        tokio::select! {
            _ = shutdown.cancelled() => break,
            _ = lan_notified => {
                backoff = Duration::from_millis(200);
            }
            _ = tokio::time::sleep(jitter_duration(wait_base)) => {}
        }
    }
}

#[inline]
fn reset_direct_up_watch(
    tx: &tokio::sync::watch::Sender<bool>,
    rx: &mut tokio::sync::watch::Receiver<bool>,
) {
    tx.send_if_modified(|v| {
        let was = *v;
        *v = false;
        was
    });
    // Mark the reset baseline as already seen so `rx.changed()` does not fire spuriously
    // at t=0ms and bypass `AUTO_RELAY_ARM_DELAY` (600ms) on fresh LAN connections.
    let _ = rx.borrow_and_update();
}

#[inline]
fn should_arm_retired_record_fallback(
    mode: u8,
    has_retired_record: bool,
    ram_used_bytes: u64,
    live_budget_bytes: u64,
) -> bool {
    mode != MODE_RECORD && (has_retired_record || ram_used_bytes > live_budget_bytes)
}

#[inline]
fn next_direct_moq_retry_delay(
    degraded_evict: bool,
    session_elapsed: Duration,
    current_backoff: Duration,
) -> (Duration, Duration) {
    if degraded_evict {
        let wait = Duration::from_secs(2);
        (wait, wait)
    } else if session_elapsed >= Duration::from_secs(10) {
        let wait = Duration::from_millis(200);
        (wait, wait)
    } else {
        let next = (current_backoff * 2).min(Duration::from_secs(8));
        (current_backoff, next)
    }
}

fn load_saved_pairing(path: &str) -> Option<SavedPairingRecord> {
    let bytes = std::fs::read(path).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn save_pairing(path: &str, rec: &SavedPairingRecord) -> Result<(), ClientError> {
    let bytes = serde_json::to_vec_pretty(rec)
        .map_err(|e| ClientError::InvalidState(format!("serialize paired_host: {e}")))?;
    write_file_atomic(Path::new(path), &bytes).map_err(ClientError::Io)
}

/// Deterministic `MODE_LIVE` dynamic bitrate controller with:
/// - **Anti-inversion backpressure**: reacts immediately to `RateSample::capped`, AND detects
///   sustained (`>= 1.5s`) encoder-vs-goodput inversion (`actual_enc_bps >= 500 kbps` while
///   `goodput < 0.65 * actual_enc_bps`), holding steady while active mismatch is being timed
///   (never climbing into congestion) without falsely ratcheting down static VBR scenes or
///   interfering with Cubic slow-start under high RTT.
/// - **Anti-storm cooldown & hysteresis**: protects hardware HEVC rate control (`c2.qti.hevc.encoder`
///   / VideoToolbox) from `setParameters` oscillation storms:
///   - Drop cooldown `>= 1.0s` (first severe single-step drop `>= 30%` breaks cooldown immediately;
///     consecutive severe drops obey a `500 ms` minimum encoder-protection guard);
///   - Climb cooldown `>= 2.6s` (+25%/s smooth ramp, strictly `<= 4` adjustments in any closed 10s
///     window even across a full `350 -> 3000 kbps` recovery);
///   - Minimum effective delta `>= max(12% of last, 100 kbps)` (ceiling convergence exempted).
pub(crate) struct LiveAbrController {
    prev_mode: u8,
    last_configured_bps: u32,
    smoothed_live_bps: Option<u32>,
    last_emitted_bps: Option<u32>,
    last_tick_at: Option<Instant>,
    last_adjust_at: Option<Instant>,
    last_adjust_was_drop: bool,
    mismatch_since: Option<Instant>,
}

impl LiveAbrController {
    const DROP_COOLDOWN: Duration = Duration::from_secs(1);
    const SEVERE_DROP_COOLDOWN: Duration = Duration::from_millis(500);
    const CLIMB_COOLDOWN: Duration = Duration::from_millis(2600);
    const INVERSION_HOLD: Duration = Duration::from_millis(1500);
    const INVERSION_ENC_FLOOR_BPS: u64 = 500_000;
    const INVERSION_GOODPUT_RATIO: f64 = 0.65;
    const INVERSION_TARGET_BACKOFF: f64 = 0.85;
    const SEVERE_DROP_RATIO: f64 = 0.30;
    const CLIMB_RATE_PER_SEC: f64 = 0.25;
    const CLIMB_MIN_BPS_PER_SEC: f64 = 50_000.0;
    const MIN_CHANGE_ABS_BPS: u32 = 100_000;

    pub(crate) fn new() -> Self {
        Self {
            prev_mode: MODE_STANDBY,
            last_configured_bps: 0,
            smoothed_live_bps: None,
            last_emitted_bps: None,
            last_tick_at: None,
            last_adjust_at: None,
            last_adjust_was_drop: false,
            mismatch_since: None,
        }
    }

    pub(crate) fn step(
        &mut self,
        now: Instant,
        mode: u8,
        configured_live_bps: u32,
        actual_enc_bps: u64,
        est_opt: Option<moq_net::bandwidth::Rate>,
        sample_opt: Option<RateSample>,
    ) -> Option<u32> {
        let dt_s = self
            .last_tick_at
            .map(|prev| now.saturating_duration_since(prev).as_secs_f64())
            .unwrap_or(0.2)
            .clamp(0.05, 1.0);
        self.last_tick_at = Some(now);

        if mode != self.prev_mode
            || (mode == MODE_LIVE && configured_live_bps != self.last_configured_bps)
        {
            self.prev_mode = mode;
            self.last_configured_bps = configured_live_bps;
            self.smoothed_live_bps = (configured_live_bps > 0).then_some(configured_live_bps);
            self.last_emitted_bps = self.smoothed_live_bps;
            self.last_adjust_at = None;
            self.last_adjust_was_drop = false;
            self.mismatch_since = None;
            return None;
        }

        if mode != MODE_LIVE || configured_live_bps == 0 {
            self.mismatch_since = None;
            return None;
        }
        let s = sample_opt?;
        if est_opt.is_none() && s.goodput.is_none() && !s.capped {
            return None;
        }

        let floor_bps = MIN_LIVE_ABR_BITRATE_BPS.min(configured_live_bps);
        let goodput_bps = s.goodput.map(moq_net::bandwidth::Rate::as_bps);

        let sustained_inversion = if !s.capped
            && actual_enc_bps >= Self::INVERSION_ENC_FLOOR_BPS
            && goodput_bps.is_some_and(|gp| {
                (gp as f64) < (actual_enc_bps as f64) * Self::INVERSION_GOODPUT_RATIO
            }) {
            let since = *self.mismatch_since.get_or_insert(now);
            now.saturating_duration_since(since) >= Self::INVERSION_HOLD
        } else {
            self.mismatch_since = None;
            false
        };

        let current = self.smoothed_live_bps.unwrap_or(configured_live_bps);
        let raw_target = if s.capped {
            let est_bps = est_opt
                .map(moq_net::bandwidth::Rate::as_bps)
                .unwrap_or(u64::from(configured_live_bps));
            (est_bps.min(u64::from(configured_live_bps)) as u32).max(floor_bps)
        } else if sustained_inversion {
            let gp = goodput_bps.unwrap_or(0);
            let target = (gp as f64 * Self::INVERSION_TARGET_BACKOFF) as u64;
            (target.min(u64::from(configured_live_bps)) as u32).max(floor_bps)
        } else if self.mismatch_since.is_some() {
            // Active encoder-vs-goodput mismatch is being observed: hold steady instead of climbing!
            current
        } else {
            configured_live_bps
        };

        let next_smoothed = if raw_target < current {
            raw_target
        } else if raw_target > current {
            let proportional = (current as f64) * Self::CLIMB_RATE_PER_SEC * dt_s;
            let floor_step = Self::CLIMB_MIN_BPS_PER_SEC * dt_s;
            let step = proportional.max(floor_step).round().max(1.0) as u32;
            current.saturating_add(step).min(raw_target)
        } else {
            current
        };
        self.smoothed_live_bps = Some(next_smoothed);

        let last = self.last_emitted_bps.unwrap_or(configured_live_bps);
        if next_smoothed == last {
            return None;
        }

        let since_adjust = self
            .last_adjust_at
            .map(|prev| now.saturating_duration_since(prev));
        let min_delta =
            ((u64::from(last) * 12) / 100).max(u64::from(Self::MIN_CHANGE_ABS_BPS)) as u32;

        let should_emit = if next_smoothed < last {
            let drop_bps = last - next_smoothed;
            let drop_ratio = (drop_bps as f64) / (last.max(1) as f64);
            let severe_drop = drop_ratio >= Self::SEVERE_DROP_RATIO;
            if severe_drop {
                !self.last_adjust_was_drop
                    || since_adjust.is_none_or(|d| d >= Self::SEVERE_DROP_COOLDOWN)
            } else {
                since_adjust.is_none_or(|d| d >= Self::DROP_COOLDOWN) && drop_bps >= min_delta
            }
        } else {
            let climb_bps = next_smoothed - last;
            let reached_ceiling =
                next_smoothed == configured_live_bps && last != configured_live_bps;
            since_adjust.is_none_or(|d| d >= Self::CLIMB_COOLDOWN)
                && (reached_ceiling || climb_bps >= min_delta)
        };

        if should_emit {
            let is_drop = next_smoothed < last;
            self.last_emitted_bps = Some(next_smoothed);
            self.last_adjust_at = Some(now);
            self.last_adjust_was_drop = is_drop;
            if is_drop {
                // Give hardware encoder a fresh window to settle before re-evaluating inversion.
                self.mismatch_since = None;
            }
            Some(next_smoothed)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod abr_tests {
    use super::*;
    use moq_net::bandwidth::Rate;

    fn sample(goodput_bps: u64, est_bps: u64, capped: bool) -> (Option<Rate>, Option<RateSample>) {
        let est = Rate::from_bps(est_bps);
        (
            Some(est),
            Some(RateSample {
                estimate: Some(est),
                goodput: Some(Rate::from_bps(goodput_bps)),
                rtt: Some(Duration::from_millis(28)),
                min_rtt: Some(Duration::from_millis(24)),
                queue_delay: Some(Duration::from_millis(4)),
                loss: 0.0,
                capped,
                relayed: false,
                path_generation: 0,
                stale_resets_delta: 0,
                stale_resets_total: 0,
            }),
        )
    }

    #[test]
    fn abr_static_vbr_scene_never_false_downgrades() {
        let mut abr = LiveAbrController::new();
        let t0 = Instant::now();
        // Enter MODE_LIVE @ 3 Mbps
        assert_eq!(
            abr.step(t0, MODE_LIVE, 3_000_000, 320_000, None, None),
            None
        );

        // 10 seconds of static VBR scene: encoder emits ~380 kbps, network delivers ~380 kbps, !capped
        for tick in 1..=50u64 {
            let (est, s) = sample(380_000, 1_200_000, false);
            let out = abr.step(
                t0 + Duration::from_millis(tick * 200),
                MODE_LIVE,
                3_000_000,
                380_000,
                est,
                s,
            );
            assert_eq!(
                out, None,
                "static VBR scene must never trigger false ABR downgrade"
            );
        }
        // Even at 700 kbps actual VBR output matched by 680 kbps goodput (ratio 0.97 >= 0.65): no downgrade
        for tick in 51..=70u64 {
            let (est, s) = sample(680_000, 1_500_000, false);
            let out = abr.step(
                t0 + Duration::from_millis(tick * 200),
                MODE_LIVE,
                3_000_000,
                700_000,
                est,
                s,
            );
            assert_eq!(out, None);
        }
    }

    #[test]
    fn abr_breaks_sustained_encoder_goodput_inversion_even_when_uncapped() {
        let mut abr = LiveAbrController::new();
        let t0 = Instant::now();
        assert_eq!(
            abr.step(t0, MODE_LIVE, 3_000_000, 3_000_000, None, None),
            None
        );

        // Reproduces the exact 5G failure mode: !capped, encoder pushes 3000 kbps, goodput is stuck at 450 kbps.
        let mut cut_at_ms = None;
        let mut cut_bps = 0u32;
        for tick in 1..=15u64 {
            let elapsed_ms = tick * 200;
            let (est, s) = sample(450_000, 450_000, false);
            if let Some(bps) = abr.step(
                t0 + Duration::from_millis(elapsed_ms),
                MODE_LIVE,
                3_000_000,
                3_000_000,
                est,
                s,
            ) {
                cut_at_ms = Some(elapsed_ms);
                cut_bps = bps;
                break;
            }
        }
        assert!(
            cut_at_ms.is_some_and(|ms| (1500..=2000).contains(&ms)),
            "sustained inversion must break after ~1.5s hold, got {cut_at_ms:?}"
        );
        assert!(
            (350_000..=420_000).contains(&cut_bps),
            "inversion backoff must target ~0.85 * goodput (~382 kbps), got {cut_bps}"
        );
    }

    #[test]
    fn abr_cooldown_and_hysteresis_prevent_oscillation_storms() {
        let mut abr = LiveAbrController::new();
        let t0 = Instant::now();
        assert_eq!(
            abr.step(t0, MODE_LIVE, 3_000_000, 2_900_000, None, None),
            None
        );

        // Rapid fluctuating capped estimates over 10 seconds (50 ticks)
        let mut emissions = Vec::new();
        for tick in 1..=50u64 {
            let now = t0 + Duration::from_millis(tick * 200);
            // Fluctuate gently between 2.2 Mbps and 2.5 Mbps after an initial drop to 1.8 Mbps
            let est_bps = if tick == 1 {
                1_800_000 // -40% severe drop -> break-ice allowed immediately!
            } else if tick <= 15 {
                if tick % 2 == 0 { 1_650_000 } else { 1_780_000 } // <12% jitter within cooldown
            } else {
                3_000_000 // clean recovery
            };
            let capped = tick <= 15;
            let (est, s) = sample(est_bps, est_bps, capped);
            if let Some(bps) = abr.step(now, MODE_LIVE, 3_000_000, 2_000_000, est, s) {
                emissions.push((tick * 200, bps));
            }
        }

        // First severe drop (-40%) must fire immediately on tick 1
        assert_eq!(emissions[0], (200, 1_800_000));
        // Total emissions across the entire 10-second turbulent + recovery window must stay <= 4 (vs 23 storm!)
        assert!(
            emissions.len() <= 4,
            "ABR must suppress setParameters storms (<=4/10s), got {}: {emissions:?}",
            emissions.len()
        );
        // Must converge all the way back to configured ceiling 3_000_000
        assert_eq!(
            emissions.last().map(|&(_, b)| b),
            Some(3_000_000),
            "ABR must recover cleanly back to 3 Mbps ceiling: {emissions:?}"
        );
    }

    #[test]
    fn abr_holds_steady_during_active_mismatch_and_caps_full_recovery_to_4_per_10s() {
        let mut abr = LiveAbrController::new();
        let t0 = Instant::now();
        assert_eq!(
            abr.step(t0, MODE_LIVE, 3_000_000, 3_000_000, None, None),
            None
        );

        // 1. Severe drop to floor 350 kbps on tick 1
        let (est_drop, s_drop) = sample(350_000, 350_000, true);
        assert_eq!(
            abr.step(
                t0 + Duration::from_millis(200),
                MODE_LIVE,
                3_000_000,
                3_000_000,
                est_drop,
                s_drop
            ),
            Some(350_000)
        );

        // 2. Immediately after drop, uncapped but encoder still outputting 2.5 Mbps while goodput is 600 kbps:
        //    during active mismatch hold (<1.5s), smoothed_live_bps MUST NOT climb!
        for tick in 2..=8u64 {
            let (est, s) = sample(600_000, 600_000, false);
            let out = abr.step(
                t0 + Duration::from_millis(tick * 200),
                MODE_LIVE,
                3_000_000,
                2_500_000,
                est,
                s,
            );
            assert_eq!(
                out, None,
                "must not climb during active encoder/goodput mismatch"
            );
        }
        assert_eq!(
            abr.smoothed_live_bps,
            Some(350_000),
            "smoothed_live_bps must hold steady while mismatch_since is armed"
        );

        // 3. Full clean recovery from 350 kbps -> 3000 kbps: check EVERY closed 10.0s sliding window <= 4!
        let mut times_ms = vec![200u64];
        let mut last_bps = 350_000u32;
        for tick in 9..=85u64 {
            let ms = tick * 200;
            let (est, s) = sample(3_200_000, 6_000_000, false);
            if let Some(bps) = abr.step(
                t0 + Duration::from_millis(ms),
                MODE_LIVE,
                3_000_000,
                u64::from(last_bps),
                est,
                s,
            ) {
                times_ms.push(ms);
                last_bps = bps;
            }
        }
        assert_eq!(
            last_bps, 3_000_000,
            "full 350 -> 3000 kbps recovery must converge to ceiling"
        );
        for (i, &start_ms) in times_ms.iter().enumerate() {
            let in_window = times_ms[i..]
                .iter()
                .take_while(|&&ts| ts - start_ms <= 10_000)
                .count();
            assert!(
                in_window <= 4,
                "any closed 10.0s window must emit <= 4 ABR adjustments, got {in_window} from {times_ms:?}"
            );
        }
    }

    #[test]
    fn abr_consecutive_severe_drops_respect_half_second_encoder_guard() {
        let mut abr = LiveAbrController::new();
        let t0 = Instant::now();
        assert_eq!(
            abr.step(t0, MODE_LIVE, 3_000_000, 3_000_000, None, None),
            None
        );

        // Initial severe drop (-40%) fires immediately
        let (e1, s1) = sample(1_800_000, 1_800_000, true);
        assert_eq!(
            abr.step(
                t0 + Duration::from_millis(200),
                MODE_LIVE,
                3_000_000,
                3_000_000,
                e1,
                s1
            ),
            Some(1_800_000)
        );
        // Back-to-back severe drop 200ms later (-44%) is held by SEVERE_DROP_COOLDOWN (500ms)
        let (e2, s2) = sample(1_000_000, 1_000_000, true);
        assert_eq!(
            abr.step(
                t0 + Duration::from_millis(400),
                MODE_LIVE,
                3_000_000,
                1_800_000,
                e2,
                s2
            ),
            None
        );
        // At +600ms (>= 500ms after first drop), severe drop fires cleanly
        let (e3, s3) = sample(1_000_000, 1_000_000, true);
        assert_eq!(
            abr.step(
                t0 + Duration::from_millis(800),
                MODE_LIVE,
                3_000_000,
                1_800_000,
                e3,
                s3
            ),
            Some(1_000_000)
        );
    }

    #[test]
    fn reconnect_supervisor_releases_slot_on_early_connected_wake() {
        struct NoopListener;
        impl MobileEventListener for NoopListener {
            fn on_event(&self, _event: MobileEvent) {}
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = ClientConfig {
            device_model: "TestPhone".to_string(),
            os: "TestOS".to_string(),
            os_version: "1.0".to_string(),
            secret_path: dir
                .path()
                .join("iroh_secret")
                .to_string_lossy()
                .into_owned(),
            paired_host_path: dir
                .path()
                .join("paired.json")
                .to_string_lossy()
                .into_owned(),
            ram_budget_bytes: 16 * 1024 * 1024,
            iroh_relay_url: "disabled".to_string(),
            iroh_relay_token: String::new(),
            moq_relay_url: "disabled".to_string(),
            moq_relay_token: String::new(),
        };
        let client = MobileSessionRunner::new(cfg, Box::new(NoopListener)).expect("mobile client");

        spawn_reconnect_supervisor_with_backoff(Arc::clone(&client.shared), Duration::from_secs(6));
        assert!(
            client
                .shared
                .reconnect_task
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_some()
        );

        // Give the spawned task a tick to park on `conn_woke` in the >=5s backoff select,
        // then wake it just like an inbound connection establishment does.
        std::thread::sleep(Duration::from_millis(30));
        client.shared.connected.store(true, Ordering::Release);
        client.shared.connected_notify.notify_waiters();
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if client
                .shared
                .reconnect_task
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_none()
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            client
                .shared
                .reconnect_task
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_none(),
            "early return on connected_notify must release reconnect_task slot"
        );

        // Subsequent disconnect must be able to spawn a fresh supervisor (not stuck forever).
        client.shared.connected.store(false, Ordering::Release);
        let seq_before = client.shared.reconnect_seq.load(Ordering::Relaxed);
        spawn_reconnect_supervisor_with_backoff(Arc::clone(&client.shared), Duration::from_secs(6));
        assert_eq!(
            client.shared.reconnect_seq.load(Ordering::Relaxed),
            seq_before + 1,
            "second reconnect supervisor must spawn cleanly after early wake"
        );
        client.disconnect();
    }

    #[test]
    fn unpair_while_disconnected_clears_state_without_delayed_teardown() {
        let events = Arc::new(Mutex::new(Vec::<MobileEvent>::new()));
        struct RecordingListener(Arc<Mutex<Vec<MobileEvent>>>);
        impl MobileEventListener for RecordingListener {
            fn on_event(&self, event: MobileEvent) {
                self.0.lock().unwrap_or_else(|e| e.into_inner()).push(event);
            }
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let paired_path = dir.path().join("paired.json");
        std::fs::write(&paired_path, "{}").expect("seed paired file");
        let cfg = ClientConfig {
            device_model: "TestPhone".to_string(),
            os: "TestOS".to_string(),
            os_version: "1.0".to_string(),
            secret_path: dir
                .path()
                .join("iroh_secret")
                .to_string_lossy()
                .into_owned(),
            paired_host_path: paired_path.to_string_lossy().into_owned(),
            ram_budget_bytes: 16 * 1024 * 1024,
            iroh_relay_url: "disabled".to_string(),
            iroh_relay_token: String::new(),
            moq_relay_url: "disabled".to_string(),
            moq_relay_token: String::new(),
        };
        let client =
            MobileSessionRunner::new(cfg, Box::new(RecordingListener(Arc::clone(&events))))
                .expect("mobile client");

        client.shared.connected.store(true, Ordering::Release);
        client.shared.active_session_gen.store(7, Ordering::Release);

        let started = Instant::now();
        client.unpair().expect("unpair while disconnected");
        let elapsed = started.elapsed();

        assert!(
            elapsed < Duration::from_millis(50),
            "unpair while disconnected must skip 60ms connected drain sleep, took {elapsed:?}"
        );
        assert!(!client.shared.connected.load(Ordering::Acquire));
        assert_eq!(client.shared.active_session_gen.load(Ordering::Acquire), 0);
        assert!(!paired_path.exists());
        let recorded = events.lock().unwrap_or_else(|e| e.into_inner());
        assert!(
            recorded
                .iter()
                .any(|e| matches!(e, MobileEvent::Unpaired { .. }))
        );
        assert!(recorded.iter().any(|e| matches!(
            e,
            MobileEvent::ConnectionChanged {
                state: MobileConnState::Unpaired,
                ..
            }
        )));
        drop(recorded);
        client.disconnect();
    }

    #[test]
    fn retired_record_fallback_arms_for_small_retired_recordings_and_moq_retry_backs_off() {
        // <= 4 MiB retired recording in MODE_LIVE must still arm the 90s fallback release.
        assert!(should_arm_retired_record_fallback(
            MODE_LIVE,
            true,
            512 * 1024,
            4 * 1024 * 1024,
        ));
        assert!(!should_arm_retired_record_fallback(
            MODE_RECORD,
            true,
            512 * 1024,
            4 * 1024 * 1024,
        ));
        assert!(!should_arm_retired_record_fallback(
            MODE_LIVE,
            false,
            512 * 1024,
            4 * 1024 * 1024,
        ));

        // Immediate post-handshake disconnect must sleep and exponentially back off up to 8s.
        let (wait1, next1) = next_direct_moq_retry_delay(
            false,
            Duration::from_millis(50),
            Duration::from_millis(200),
        );
        assert_eq!(wait1, Duration::from_millis(200));
        assert_eq!(next1, Duration::from_millis(400));

        let (wait_cap, next_cap) =
            next_direct_moq_retry_delay(false, Duration::from_millis(50), Duration::from_secs(6));
        assert_eq!(wait_cap, Duration::from_secs(6));
        assert_eq!(next_cap, Duration::from_secs(8));

        // Healthy long-lived session resets backoff to 200ms, while degraded eviction backs off 2s.
        assert_eq!(
            next_direct_moq_retry_delay(false, Duration::from_secs(15), Duration::from_secs(4)),
            (Duration::from_millis(200), Duration::from_millis(200))
        );
        assert_eq!(
            next_direct_moq_retry_delay(true, Duration::from_secs(15), Duration::from_millis(200)),
            (Duration::from_secs(2), Duration::from_secs(2))
        );
    }

    #[tokio::test]
    async fn reset_direct_up_watch_preserves_auto_relay_arm_delay_without_spurious_wakeup() {
        let (tx, mut rx) = tokio::sync::watch::channel::<bool>(false);
        reset_direct_up_watch(&tx, &mut rx);
        assert!(
            !rx.has_changed().unwrap(),
            "resetting already-false watch must not mark receiver dirty"
        );

        let _ = tx.send(true);
        assert!(rx.has_changed().unwrap());
        reset_direct_up_watch(&tx, &mut rx);
        assert!(
            !rx.has_changed().unwrap(),
            "resetting true->false on policy switch must mark baseline seen for AUTO_RELAY_ARM_DELAY"
        );
        assert!(!*rx.borrow());

        // Subsequent explicit failure notification from direct loop MUST still wake receiver.
        let _ = tx.send(false);
        assert!(rx.has_changed().unwrap());
    }

    #[tokio::test]
    async fn active_moq_conn_registry_tracks_multiple_conns_and_rejects_after_unpair_or_disconnect()
    {
        struct NoopListener;
        impl MobileEventListener for NoopListener {
            fn on_event(&self, _event: MobileEvent) {}
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = ClientConfig {
            device_model: "TestPhone".to_string(),
            os: "TestOS".to_string(),
            os_version: "1.0".to_string(),
            secret_path: dir
                .path()
                .join("iroh_secret")
                .to_string_lossy()
                .into_owned(),
            paired_host_path: dir
                .path()
                .join("paired.json")
                .to_string_lossy()
                .into_owned(),
            ram_budget_bytes: 16 * 1024 * 1024,
            iroh_relay_url: "disabled".to_string(),
            iroh_relay_token: String::new(),
            moq_relay_url: "disabled".to_string(),
            moq_relay_token: String::new(),
        };
        let client = MobileSessionRunner::new(cfg, Box::new(NoopListener)).expect("mobile client");

        let server_ep = crate::transport_iroh::bind_client_endpoint_on_port(
            None,
            vec![ALPN_MOQ.to_vec()],
            iroh::RelayMode::Disabled,
            None,
            true,
        )
        .await
        .expect("server ep");
        let client_ep = crate::transport_iroh::bind_client_endpoint_on_port(
            None,
            vec![ALPN_MOQ.to_vec()],
            iroh::RelayMode::Disabled,
            None,
            true,
        )
        .await
        .expect("client ep");
        let host_id = server_ep.id();
        let server_addr = server_ep.addr();

        *client
            .shared
            .saved_record
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Some(SavedPairingRecord {
            host_endpoint_id: host_id,
            assigned_device_id: "cam-1".to_string(),
            alias: "Cam 1".to_string(),
            host_addrs: Vec::new(),
            iroh_relay_mode: IrohRelayMode::Disabled,
            custom_iroh_relay_urls: Vec::new(),
            iroh_relay_token: String::new(),
            moq_relay_url: String::new(),
            moq_relay_token: String::new(),
            moq_routing: MoqRouting::Auto,
        });

        let open_pair = || {
            let s_ep = server_ep.clone();
            let c_ep = client_ep.clone();
            let addr = server_addr.clone();
            async move {
                let accept_task = tokio::spawn(async move {
                    let inc = s_ep.accept().await.expect("incoming");
                    inc.await.expect("server conn")
                });
                let c_conn = c_ep.connect(addr, ALPN_MOQ).await.expect("client connect");
                let s_conn = accept_task.await.expect("accept join");
                (c_conn, s_conn)
            }
        };

        let (c1, s1) = open_pair().await;
        let (c2, s2) = open_pair().await;
        assert!(client.shared.try_register_active_moq_conn(1, c1, host_id));
        assert!(client.shared.try_register_active_moq_conn(2, c2, host_id));

        // Closing all active MoQ conns must close BOTH concurrent connections (no single-slot overwrite leak).
        client.shared.close_all_active_moq_conns(b"test_close");
        let _ = tokio::time::timeout(Duration::from_secs(2), s1.closed())
            .await
            .expect("peer 1 closed promptly");
        let _ = tokio::time::timeout(Duration::from_secs(2), s2.closed())
            .await
            .expect("peer 2 closed promptly");

        // After manual_disconnect=true, registration must atomically reject and close the connection.
        client
            .shared
            .manual_disconnect
            .store(true, Ordering::Release);
        let (c3, s3) = open_pair().await;
        assert!(!client.shared.try_register_active_moq_conn(3, c3, host_id));
        let _ = tokio::time::timeout(Duration::from_secs(2), s3.closed())
            .await
            .expect("rejected conn on manual_disconnect closed promptly");

        // After saved_record=None (unpair), registration must atomically reject and close even if not disconnected.
        client
            .shared
            .manual_disconnect
            .store(false, Ordering::Release);
        *client
            .shared
            .saved_record
            .write()
            .unwrap_or_else(|e| e.into_inner()) = None;
        let (c4, s4) = open_pair().await;
        assert!(!client.shared.try_register_active_moq_conn(4, c4, host_id));
        let _ = tokio::time::timeout(Duration::from_secs(2), s4.closed())
            .await
            .expect("rejected conn on unpair closed promptly");

        client_ep.close().await;
        server_ep.close().await;
        client.disconnect();
    }

    #[tokio::test]
    async fn activate_control_session_and_incoming_ctrl_reject_when_manually_disconnected() {
        struct NoopListener;
        impl MobileEventListener for NoopListener {
            fn on_event(&self, _event: MobileEvent) {}
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = ClientConfig {
            device_model: "TestPhone".to_string(),
            os: "TestOS".to_string(),
            os_version: "1.0".to_string(),
            secret_path: dir
                .path()
                .join("iroh_secret")
                .to_string_lossy()
                .into_owned(),
            paired_host_path: dir
                .path()
                .join("paired.json")
                .to_string_lossy()
                .into_owned(),
            ram_budget_bytes: 16 * 1024 * 1024,
            iroh_relay_url: "disabled".to_string(),
            iroh_relay_token: String::new(),
            moq_relay_url: "disabled".to_string(),
            moq_relay_token: String::new(),
        };
        let client = MobileSessionRunner::new(cfg, Box::new(NoopListener)).expect("mobile client");

        let server_ep = crate::transport_iroh::bind_client_endpoint_on_port(
            None,
            vec![ALPN_CTRL.to_vec()],
            iroh::RelayMode::Disabled,
            None,
            true,
        )
        .await
        .expect("server ep");
        let client_ep = crate::transport_iroh::bind_client_endpoint_on_port(
            None,
            vec![ALPN_CTRL.to_vec()],
            iroh::RelayMode::Disabled,
            None,
            true,
        )
        .await
        .expect("client ep");
        let host_id = server_ep.id();
        let server_addr = server_ep.addr();
        let saved = SavedPairingRecord {
            host_endpoint_id: host_id,
            assigned_device_id: "cam-1".to_string(),
            alias: "Cam 1".to_string(),
            host_addrs: Vec::new(),
            iroh_relay_mode: IrohRelayMode::Disabled,
            custom_iroh_relay_urls: Vec::new(),
            iroh_relay_token: String::new(),
            moq_relay_url: String::new(),
            moq_relay_token: String::new(),
            moq_routing: MoqRouting::Auto,
        };
        *client
            .shared
            .saved_record
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Some(saved.clone());
        client
            .shared
            .manual_disconnect
            .store(true, Ordering::Release);

        // 1. handle_incoming_ctrl must immediately reject and close when manual_disconnect=true.
        let accept_task = tokio::spawn({
            let ep = server_ep.clone();
            async move { ep.accept().await.expect("inc").await.expect("srv conn") }
        });
        let c1 = client_ep
            .connect(server_addr.clone(), ALPN_CTRL)
            .await
            .expect("connect 1");
        let s1 = accept_task.await.expect("accept 1");
        handle_incoming_ctrl(Arc::clone(&client.shared), c1)
            .await
            .expect("incoming ctrl clean reject");
        let _ = tokio::time::timeout(Duration::from_secs(2), s1.closed())
            .await
            .expect("peer closed on incoming ctrl reject");

        // 2. activate_control_session must reject and close even if saved_record is still paired.
        let accept_task2 = tokio::spawn({
            let ep = server_ep.clone();
            async move { ep.accept().await.expect("inc2").await.expect("srv conn2") }
        });
        let c2 = client_ep
            .connect(server_addr, ALPN_CTRL)
            .await
            .expect("connect 2");
        let (send, recv) = c2.open_bi().await.expect("open_bi");
        let s2 = accept_task2.await.expect("accept 2");
        activate_control_session(
            Arc::clone(&client.shared),
            client_ep.clone(),
            c2,
            send,
            recv,
            saved,
            true,
            false,
        )
        .expect("activate clean reject");
        let _ = tokio::time::timeout(Duration::from_secs(2), s2.closed())
            .await
            .expect("peer closed on activate_control_session reject");
        assert!(!client.shared.connected.load(Ordering::Acquire));
        assert!(
            client
                .shared
                .active_conn
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_none()
        );

        // 3. ensure_persistent_endpoint must refuse to bind a zombie endpoint while disconnected.
        assert!(
            client.shared.ensure_persistent_endpoint().await.is_err(),
            "ensure_persistent_endpoint must reject while manual_disconnect=true"
        );
        assert!(client.shared.node.lock().await.is_none());

        client_ep.close().await;
        server_ep.close().await;
        client.disconnect();
    }

    #[tokio::test]
    async fn pairing_persist_and_reconcile_never_resurrect_after_unpair_or_disconnect() {
        struct NoopListener;
        impl MobileEventListener for NoopListener {
            fn on_event(&self, _event: MobileEvent) {}
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let paired_path = dir.path().join("paired.json");
        let cfg = ClientConfig {
            device_model: "TestPhone".to_string(),
            os: "TestOS".to_string(),
            os_version: "1.0".to_string(),
            secret_path: dir
                .path()
                .join("iroh_secret")
                .to_string_lossy()
                .into_owned(),
            paired_host_path: paired_path.to_string_lossy().into_owned(),
            ram_budget_bytes: 16 * 1024 * 1024,
            iroh_relay_url: "disabled".to_string(),
            iroh_relay_token: String::new(),
            moq_relay_url: "disabled".to_string(),
            moq_relay_token: String::new(),
        };
        let client = MobileSessionRunner::new(cfg, Box::new(NoopListener)).expect("mobile client");

        let server_ep = crate::transport_iroh::bind_client_endpoint_on_port(
            None,
            vec![ALPN_CTRL.to_vec()],
            iroh::RelayMode::Disabled,
            None,
            true,
        )
        .await
        .expect("server ep");
        let client_ep = crate::transport_iroh::bind_client_endpoint_on_port(
            None,
            vec![ALPN_CTRL.to_vec()],
            iroh::RelayMode::Disabled,
            None,
            true,
        )
        .await
        .expect("client ep");
        let host_id = server_ep.id();
        let server_addr = server_ep.addr();
        let saved = SavedPairingRecord {
            host_endpoint_id: host_id,
            assigned_device_id: "cam-1".to_string(),
            alias: "Cam 1".to_string(),
            host_addrs: Vec::new(),
            iroh_relay_mode: IrohRelayMode::Disabled,
            custom_iroh_relay_urls: Vec::new(),
            iroh_relay_token: String::new(),
            moq_relay_url: String::new(),
            moq_relay_token: String::new(),
            moq_routing: MoqRouting::Auto,
        };

        // 1. BindRequest persistence must refuse without writing paired.json or saved_record while disconnected.
        client
            .shared
            .manual_disconnect
            .store(true, Ordering::Release);
        let persisted = client
            .shared
            .persist_pairing_record_async(saved.clone(), false)
            .await
            .expect("persist check");
        assert!(
            !persisted,
            "BindRequest persist must reject when manual_disconnect=true"
        );
        assert!(!client.is_paired());
        assert!(!paired_path.exists());

        // 2. Normal bind persists both memory and disk; unpair clears both.
        client
            .shared
            .manual_disconnect
            .store(false, Ordering::Release);
        assert!(
            client
                .shared
                .persist_pairing_record_async(saved.clone(), false)
                .await
                .expect("persist bind")
        );
        assert!(client.is_paired());
        assert!(paired_path.exists());
        client.unpair().expect("unpair");
        assert!(!client.is_paired());
        assert!(!paired_path.exists());

        // 3. In-flight Hello/dial reconcile with changed alias & remote addr after unpair
        //    must return None and must NOT resurrect saved_record or recreate paired.json.
        let accept_task = tokio::spawn({
            let ep = server_ep.clone();
            async move { ep.accept().await.expect("inc").await.expect("srv conn") }
        });
        let c1 = client_ep
            .connect(server_addr, ALPN_CTRL)
            .await
            .expect("connect");
        let _s1 = accept_task.await.expect("accept");
        let reconciled = client
            .shared
            .reconcile_and_save_pairing(
                saved.clone(),
                "Cam 1 Renamed".to_string(),
                IrohRelayMode::Default,
                Vec::new(),
                String::new(),
                "iroh://relay".to_string(),
                "tok".to_string(),
                MoqRouting::ForceRelay,
                &c1,
            )
            .await;
        assert!(
            reconciled.is_none(),
            "reconcile_and_save_pairing must not resurrect pairing after unpair"
        );
        assert!(!client.is_paired());
        assert!(!paired_path.exists());

        c1.close(0u32.into(), b"done");
        client_ep.close().await;
        server_ep.close().await;
        client.disconnect();
    }

    #[test]
    fn empty_relay_client_config_resolves_cleanly_and_starts_loopback_without_relay() {
        struct NoopListener;
        impl MobileEventListener for NoopListener {
            fn on_event(&self, _event: MobileEvent) {}
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let empty_cfg = ClientConfig {
            device_model: "EmptyRelayPhone".to_string(),
            os: "TestOS".to_string(),
            os_version: "1.0".to_string(),
            secret_path: dir
                .path()
                .join("iroh_secret_empty")
                .to_string_lossy()
                .into_owned(),
            paired_host_path: dir
                .path()
                .join("paired_empty.json")
                .to_string_lossy()
                .into_owned(),
            ram_budget_bytes: 16 * 1024 * 1024,
            iroh_relay_url: String::new(),
            iroh_relay_token: String::new(),
            moq_relay_url: String::new(),
            moq_relay_token: String::new(),
        };
        let empty_client =
            MobileSessionRunner::new(empty_cfg, Box::new(NoopListener)).expect("mobile client");

        let unpaired_map = empty_client
            .shared
            .resolve_unpaired_relay_map()
            .expect("empty iroh_relay_url must resolve cleanly");
        let (eff_map, loopback_sentinel) = empty_client
            .shared
            .resolve_effective_relay_map()
            .expect("effective relay map with empty config must resolve cleanly");
        assert!(!loopback_sentinel);
        let (moq_url, moq_tok) = empty_client.shared.effective_moq_relay("", "");
        let dummy_host_id = SecretKey::generate().public();
        let dial_addr = empty_client.shared.build_dial_addr(dummy_host_id, &[]);

        if default_iroh_relay_url().is_empty() {
            assert!(unpaired_map.is_empty());
            assert!(eff_map.is_empty());
            assert_eq!(dial_addr.relay_urls().count(), 0);
        }
        if default_moq_relay_url().is_empty() {
            assert!(moq_url.is_empty());
            assert!(moq_tok.is_empty());
        }

        // Bind strictly on loopback using the resolved RelayMap (never 0.0.0.0 / [::] in tests).
        empty_client.rt().block_on(async move {
            let ep = bind_client_endpoint_on_port(
                None,
                vec![ALPN_CTRL.to_vec(), ALPN_MOQ.to_vec()],
                RelayMode::Custom(eff_map),
                None,
                true,
            )
            .await
            .expect("loopback endpoint bind with resolved empty-relay map");
            assert!(ep.addr().ip_addrs().all(|sa| sa.ip().is_loopback()));
            if default_iroh_relay_url().is_empty() {
                assert_eq!(ep.addr().relay_urls().count(), 0);
            }
            ep.close().await;
        });
        empty_client.disconnect();

        // Also verify MobileSessionRunner::start succeeds on loopback when relays are disabled.
        let loopback_cfg = ClientConfig {
            device_model: "LoopbackPhone".to_string(),
            os: "TestOS".to_string(),
            os_version: "1.0".to_string(),
            secret_path: dir
                .path()
                .join("iroh_secret")
                .to_string_lossy()
                .into_owned(),
            paired_host_path: dir
                .path()
                .join("paired.json")
                .to_string_lossy()
                .into_owned(),
            ram_budget_bytes: 16 * 1024 * 1024,
            iroh_relay_url: "disabled".to_string(),
            iroh_relay_token: String::new(),
            moq_relay_url: "disabled".to_string(),
            moq_relay_token: String::new(),
        };
        let client =
            MobileSessionRunner::new(loopback_cfg, Box::new(NoopListener)).expect("mobile client");
        let caps = DeviceCapabilities {
            bluetooth_audio: false,
            lenses: vec![],
            live_profiles: vec![],
            record_profiles: vec![],
            current_selection: crate::protocol::MediaSelection {
                live_profile_id: "1080p60".to_string(),
                live_bitrate_bps: 6_000_000,
                record_profile_id: "1080p120".to_string(),
                record_bitrate_bps: 16_000_000,
                lens_id: "0".to_string(),
                rotation_adjustment_degrees: 0,
                zoom_ratio_x100: 100,
                exposure_compensation: 0,
                antibanding_mode: crate::protocol::AntibandingMode::Auto,
                mirror_horizontal: false,
                exposure_mode: crate::protocol::ExposureMode::Auto,
                exposure_time_ns: 0,
                sensitivity_iso: 0,
                focus_mode: crate::protocol::FocusMode::Auto,
                focus_distance_millidiopters: 0,
                isp_denoise_minimal: false,
            },
        };

        client
            .start(caps)
            .expect("start with disabled relay config must succeed");
        let addr = client.endpoint_addr().expect("endpoint_addr present");
        assert!(addr.ip_addrs().all(|sa| sa.ip().is_loopback()));
        assert_eq!(addr.relay_urls().count(), 0);
        client.disconnect();
    }
}
