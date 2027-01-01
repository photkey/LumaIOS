use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

#[cfg(any(test, feature = "host", feature = "test-utils"))]
use iroh::endpoint::transports::CustomTransport;
use iroh::endpoint::Connection;
use iroh::protocol::Router;
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMap, SecretKey};
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::clock::MasterClock;
use crate::crypto::{
    default_relay_token, default_udp_relay_addr, derive_secret_key_from_seed,
    load_or_create_secret_key,
};
use crate::mobile_client::spool::MobileEpochSpool;
use crate::protocol::{
    CameraHealth, ClientConfig, ClientError, ClientMsg, ColorSpec, DeviceCapabilities,
    IrohRelayMode, LinkPathKind, LumaRoutingMode, MOBILE_HOT_TAIL_RING_BYTES, MobileConnState,
    MobileEvent, MobileEventListener, MobileNetworkKind, PeerTelemetry, TelemetrySnapshot,
    ThermalState, TrackBeginParams, encode_endpoint_id, normalize_device_code,
};
use crate::transport_iroh::{
    LumaPathSelector, LumaUdpRelayTransport, canonical_socket_addr, resolve_socket_addr_async,
};
#[cfg(not(target_os = "ios"))]
use crate::transport_iroh::{
    LumaLanTransport, set_lan_network_handle as set_global_lan_network_handle,
};

use super::ingest::MediaIngest;
use super::pairing::{
    PendingBindPrompt, load_cached_device_code, load_pairing, spawn_device_code_acquire_supervisor,
    spawn_unpaired_presence_supervisor,
};
use super::path_health::PathFailoverState;
use super::supervisor::{handle_wake_knock, spawn_reconnect_supervisor};

pub use super::pairing::SavedPairingRecord;
pub use super::supervisor::next_ctrl_reconnect_delay;

const MAX_LAN_ADDR_HOSTS: usize = 16;

/// Rust-only test overrides for loopback isolation, mock relays, and custom transports.
#[derive(Clone)]
pub struct MobileTestOptions {
    pub ram_budget_bytes: u64,
    pub iroh_relay_url: String,
    pub iroh_relay_token: String,
    pub udp_relay_addr: String,
    #[cfg(any(test, feature = "host", feature = "test-utils"))]
    pub extra_custom_transports: Vec<Arc<dyn CustomTransport>>,
    pub clear_ip_transports: bool,
    pub reconnect_stage1_window: Option<Duration>,
    pub reconnect_stage2_cadence: Option<Duration>,
}

impl Default for MobileTestOptions {
    fn default() -> Self {
        Self {
            ram_budget_bytes: MOBILE_HOT_TAIL_RING_BYTES as u64,
            iroh_relay_url: String::new(),
            iroh_relay_token: String::new(),
            udp_relay_addr: String::new(),
            #[cfg(any(test, feature = "host", feature = "test-utils"))]
            extra_custom_transports: Vec::new(),
            clear_ip_transports: false,
            reconnect_stage1_window: None,
            reconnect_stage2_cadence: None,
        }
    }
}

impl MobileTestOptions {
    #[must_use]
    pub fn loopback() -> Self {
        Self {
            iroh_relay_url: "disabled".to_string(),
            udp_relay_addr: "disabled".to_string(),
            ..Self::default()
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct HealthState {
    battery_percent: u8,
    thermal_state: ThermalState,
    bluetooth_audio: bool,
    camera_health: CameraHealth,
}

impl Default for HealthState {
    fn default() -> Self {
        Self {
            battery_percent: 100,
            thermal_state: ThermalState::Nominal,
            bluetooth_audio: false,
            camera_health: CameraHealth::Ok,
        }
    }
}

pub(super) struct PersistentNode {
    pub(super) endpoint: Endpoint,
    pub(super) router: Router,
}

pub(super) struct ActiveConnectionHandles {
    pub(super) conn_gen: u64,
    pub(super) conn: Connection,
    pub(super) shutdown: CancellationToken,
    pub(super) tasks: Vec<JoinHandle<()>>,
}

pub(super) struct LanAddrBook {
    entries: HashMap<String, (u64, Vec<SocketAddr>)>,
    next_seq: u64,
}

impl LanAddrBook {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            next_seq: 0,
        }
    }

    pub(super) fn upsert(&mut self, key: String, addrs: Vec<SocketAddr>) {
        self.next_seq = self.next_seq.wrapping_add(1);
        let seq = self.next_seq;
        if let Some(slot) = self.entries.get_mut(&key) {
            *slot = (seq, addrs);
            return;
        }
        while self.entries.len() >= MAX_LAN_ADDR_HOSTS {
            let Some(oldest_key) = self
                .entries
                .iter()
                .min_by_key(|(_, (s, _))| *s)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            self.entries.remove(&oldest_key);
        }
        self.entries.insert(key, (seq, addrs));
    }

    fn clear(&mut self) {
        self.entries.clear();
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = (&String, &Vec<SocketAddr>)> {
        self.entries.iter().map(|(k, (_, v))| (k, v))
    }

    fn iter_mut(&mut self) -> impl Iterator<Item = (&String, &mut Vec<SocketAddr>)> {
        self.entries.iter_mut().map(|(k, (_, v))| (k, v))
    }
}

pub(super) struct SessionShared {
    pub(super) storage_dir: PathBuf,
    pub(super) test_opts: MobileTestOptions,
    pub(super) secret_key: SecretKey,
    pub(super) device_code: RwLock<String>,
    pub(super) device_code_confirmed: AtomicBool,
    pub(super) listener: Arc<Box<dyn MobileEventListener>>,
    pub(super) spool: Arc<MobileEpochSpool>,
    pub(super) clock: Arc<MasterClock>,
    pub(super) ingest: Arc<MediaIngest>,
    #[cfg(not(target_os = "ios"))]
    pub(super) lan_transport: Arc<LumaLanTransport>,
    pub(super) udp_relay_transport: Arc<LumaUdpRelayTransport>,
    pub(super) path_selector: Arc<LumaPathSelector>,
    pub(super) health: Mutex<HealthState>,
    pub(super) lan_addrs: Mutex<LanAddrBook>,
    pub(super) lan_notify: Arc<Notify>,
    pub(super) connected_notify: Notify,
    pub(super) watermark_notify: Arc<Notify>,
    pub(super) last_capabilities: Mutex<Option<DeviceCapabilities>>,
    pub(super) pending_bind: Mutex<Option<PendingBindPrompt>>,
    pub(super) srtt_us: AtomicU64,
    pub(super) path_kind: AtomicU8,
    pub(super) network_kind: AtomicU8,
    pub(super) connected: AtomicBool,
    pub(super) manual_disconnect: AtomicBool,
    pub(super) version_mismatch_paused: AtomicBool,
    pub(super) reconnect_seq: AtomicU64,
    pub(super) reconnect_count: AtomicU32,
    pub(super) short_session_backoff_ms: AtomicU64,
    pub(super) next_session_gen: AtomicU64,
    pub(super) active_session_gen: AtomicU64,
    pub(super) saved_record: RwLock<Option<SavedPairingRecord>>,
    pub(super) pairing_epoch: AtomicU64,
    pub(super) pairing_io_lock: Mutex<()>,
    pub(super) node: tokio::sync::Mutex<Option<PersistentNode>>,
    pub(super) endpoint_relay_map: tokio::sync::Mutex<RelayMap>,
    pub(super) relay_policy_gen: AtomicU64,
    pub(super) active_conn: Mutex<Option<ActiveConnectionHandles>>,
    pub(super) reconnect_task: Mutex<Option<(u64, JoinHandle<()>)>>,
    pub(super) presence_task: Mutex<Option<JoinHandle<()>>>,
    pub(super) acquire_task: Mutex<Option<JoinHandle<()>>>,
    pub(super) mbb_requested: AtomicBool,
    pub(super) path_failover: Mutex<PathFailoverState>,
    pub(super) reconnect_trigger_gen: AtomicU64,
    pub(super) last_wake_knock_mono_us: AtomicU64,
    pub(super) rt_handle: tokio::runtime::Handle,
}

pub(super) fn select_udp_relay_config(
    test_opts: &MobileTestOptions,
    saved_opt: Option<&SavedPairingRecord>,
) -> (Option<String>, String) {
    let cfg_raw = test_opts.udp_relay_addr.trim();
    if cfg_raw.eq_ignore_ascii_case("disabled") {
        return (None, String::new());
    }
    let (rec_raw, rec_token) = match saved_opt {
        Some(rec) => {
            if rec.policy.iroh_relay_mode == IrohRelayMode::Disabled
                || rec
                    .policy
                    .udp_relay_addr
                    .trim()
                    .eq_ignore_ascii_case("disabled")
            {
                return (None, String::new());
            }
            (
                rec.policy.udp_relay_addr.trim(),
                rec.policy.iroh_relay_token.trim(),
            )
        }
        None => {
            if cfg_raw.is_empty()
                && test_opts
                    .iroh_relay_url
                    .trim()
                    .eq_ignore_ascii_case("disabled")
            {
                return (None, String::new());
            }
            ("", "")
        }
    };
    let chosen = if !rec_raw.is_empty() {
        rec_raw.to_string()
    } else if !cfg_raw.is_empty() {
        cfg_raw.to_string()
    } else {
        default_udp_relay_addr()
    };
    let trimmed = chosen.trim();
    let addr = (!trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("disabled"))
        .then(|| trimmed.to_string());
    let token = if !rec_token.is_empty() {
        rec_token.to_string()
    } else if !test_opts.iroh_relay_token.trim().is_empty() {
        test_opts.iroh_relay_token.trim().to_string()
    } else {
        default_relay_token()
    };
    (addr, token)
}

fn resolve_udp_relay_config_literal(
    test_opts: &MobileTestOptions,
    saved_opt: Option<&SavedPairingRecord>,
) -> (Option<SocketAddr>, String) {
    let (addr_str, token) = select_udp_relay_config(test_opts, saved_opt);
    let addr = addr_str.and_then(|s| s.parse::<SocketAddr>().ok().map(canonical_socket_addr));
    (addr, token)
}

pub(super) async fn resolve_udp_relay_config_async(
    test_opts: &MobileTestOptions,
    saved_opt: Option<&SavedPairingRecord>,
) -> (Option<SocketAddr>, String) {
    let (addr_str, token) = select_udp_relay_config(test_opts, saved_opt);
    let addr = match addr_str {
        Some(s) => resolve_socket_addr_async(&s).await,
        None => None,
    };
    (addr, token)
}

pub(super) fn lan_key_matches_host(key: &str, host_hex: &str, host_code: &str) -> bool {
    let base = key.split([' ', '-']).next().unwrap_or(key);
    base.eq_ignore_ascii_case(host_hex) || base.eq_ignore_ascii_case(host_code)
}

impl SessionShared {
    pub(super) fn record_verified_host_addrs(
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
        let host_code = encode_endpoint_id(&host_id);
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

    pub(super) fn emit_connection_changed(&self, state: MobileConnState, bound_host_id: &str) {
        self.listener.on_event(MobileEvent::ConnectionChanged {
            state,
            bound_host_id: bound_host_id.to_string(),
            path_kind: LinkPathKind::from_u8(self.path_kind.load(Ordering::Acquire)),
            srtt_us: self.srtt_us.load(Ordering::Acquire),
        });
    }

    fn next_telemetry_snapshot(&self) -> TelemetrySnapshot {
        let (
            actual_fps_x10,
            bitrate_bps,
            ram_buffer_bytes,
            _spool_ram_bytes,
            disk_spill_bytes,
            unacked_frames,
            dropped_live_frames,
        ) = self.ingest.telemetry_fields();
        let clock_synced = self.clock.is_synchronized();
        TelemetrySnapshot {
            actual_fps_x10,
            bitrate_bps,
            ram_buffer_bytes,
            disk_spill_bytes,
            unacked_frames,
            dropped_live_frames,
            reconnect_count: self.reconnect_count.load(Ordering::Acquire),
            srtt_us: self.srtt_us.load(Ordering::Acquire),
            clock_offset_us: self.clock.offset_us(),
            clock_best_rtt_us: self.clock.best_rtt_us(),
            clock_synced,
            path_kind: LinkPathKind::from_u8(self.path_kind.load(Ordering::Acquire)),
        }
    }

    pub(super) fn next_peer_telemetry(&self) -> PeerTelemetry {
        let (
            actual_fps_x10,
            bitrate_bps,
            _ram_buffer_bytes,
            spool_ram_bytes,
            spool_disk_bytes,
            unacked_frames,
            dropped_live_frames,
        ) = self.ingest.telemetry_fields();
        let health = *self.health.lock().unwrap_or_else(|e| e.into_inner());
        let clock_synced = self.clock.is_synchronized();
        PeerTelemetry {
            actual_fps_x10,
            bitrate_bps,
            network_kind: MobileNetworkKind::from_u8(self.network_kind.load(Ordering::Acquire)),
            active_path: LinkPathKind::from_u8(self.path_kind.load(Ordering::Acquire)),
            battery_percent: health.battery_percent,
            bluetooth_audio: health.bluetooth_audio,
            thermal_state: health.thermal_state,
            camera_health: health.camera_health,
            srtt_us: self.srtt_us.load(Ordering::Acquire),
            clock_offset_us: self.clock.offset_us(),
            clock_best_rtt_us: self.clock.best_rtt_us(),
            clock_synced,
            spool_ram_bytes,
            spool_disk_bytes,
            unacked_frames,
            dropped_live_frames,
            reconnect_count: self.reconnect_count.load(Ordering::Acquire),
        }
    }
}

#[cfg_attr(feature = "mobile", derive(uniffi::Object))]
pub struct LumaMobileClient {
    pub(super) shared: Arc<SessionShared>,
    rt: Option<tokio::runtime::Runtime>,
}

#[cfg_attr(feature = "mobile", uniffi::export)]
impl LumaMobileClient {
    #[cfg_attr(feature = "mobile", uniffi::constructor)]
    pub fn new(
        config: ClientConfig,
        listener: Box<dyn MobileEventListener>,
    ) -> Result<Arc<Self>, ClientError> {
        Self::new_with_test_opts(config, MobileTestOptions::default(), listener)
    }

    /// Returns this mobile's 12-digit numeric device code (empty until acquired or loaded from cache).
    pub fn device_code(&self) -> String {
        self.shared.current_device_code()
    }

    pub fn is_paired(&self) -> bool {
        self.shared
            .saved_record
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
    }

    pub fn start(&self, capabilities: DeviceCapabilities) -> Result<(), ClientError> {
        self.shared.manual_disconnect.store(false, Ordering::Release);
        self.shared
            .version_mismatch_paused
            .store(false, Ordering::Release);
        self.shared
            .ingest
            .set_configured_live_bitrate(capabilities.current_selection.live_bitrate_bps.max(0) as u32);
        *self
            .shared
            .last_capabilities
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(capabilities);

        #[cfg(target_os = "android")]
        crate::mobile_client::register_active_ingest(&self.shared.ingest);

        let shared = Arc::clone(&self.shared);
        self.rt()
            .block_on(async move { shared.ensure_persistent_endpoint().await })?;

        spawn_device_code_acquire_supervisor(Arc::clone(&self.shared));

        let saved_opt = self
            .shared
            .saved_record
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(saved) = saved_opt {
            let bound_host_id = encode_endpoint_id(&saved.host_endpoint_id);
            self.shared
                .emit_connection_changed(MobileConnState::Connecting, &bound_host_id);
            spawn_reconnect_supervisor(Arc::clone(&self.shared));
        } else {
            self.shared
                .emit_connection_changed(MobileConnState::Unpaired, "");
            spawn_unpaired_presence_supervisor(Arc::clone(&self.shared));
        }
        Ok(())
    }

    pub fn respond_bind_request(&self, request_id: u64, accept: bool) -> Result<(), ClientError> {
        let tx = {
            let mut guard = self
                .shared
                .pending_bind
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let Some(pending) = guard.take() else {
                return Err(ClientError::InvalidState(
                    "no pending bind request".to_string(),
                ));
            };
            if pending.request_id != request_id {
                *guard = Some(pending);
                return Err(ClientError::InvalidState(format!(
                    "bind request id {request_id} mismatch"
                )));
            }
            pending.tx
        };
        tx.send(accept)
            .map_err(|_| ClientError::InvalidState("bind waiter closed".to_string()))
    }

    pub fn connect_saved_host(&self) -> Result<(), ClientError> {
        let saved = self
            .shared
            .saved_record
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .ok_or(ClientError::NotPaired)?;
        self.shared.manual_disconnect.store(false, Ordering::Release);
        self.shared
            .version_mismatch_paused
            .store(false, Ordering::Release);
        self.shared.clear_path_failover_penalties();
        spawn_device_code_acquire_supervisor(Arc::clone(&self.shared));
        if !self.shared.connected.load(Ordering::Acquire) {
            let bound_host_id = encode_endpoint_id(&saved.host_endpoint_id);
            self.shared
                .emit_connection_changed(MobileConnState::Connecting, &bound_host_id);
        }
        self.shared.signal_reconnect_trigger(true, true);
        Ok(())
    }

    pub fn begin_track(&self, params: TrackBeginParams) -> Result<(), ClientError> {
        self.shared.ingest.begin_track(params)
    }

    pub fn update_track_color_spec(&self, color_spec: ColorSpec) {
        self.shared.ingest.update_track_color_spec(color_spec);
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
        self.shared.ingest.end_track()
    }

    pub fn update_capabilities(&self, caps: DeviceCapabilities) {
        self.shared
            .ingest
            .set_configured_live_bitrate(caps.current_selection.live_bitrate_bps.max(0) as u32);
        *self
            .shared
            .last_capabilities
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(caps.clone());
        self.shared.ingest.send_ctrl(ClientMsg::Capabilities(caps));
    }

    pub fn update_health(
        &self,
        battery_percent: u8,
        thermal_state: ThermalState,
        bluetooth_audio: bool,
        camera_health: CameraHealth,
    ) {
        let mut guard = self.shared.health.lock().unwrap_or_else(|e| e.into_inner());
        guard.battery_percent = battery_percent;
        guard.thermal_state = thermal_state;
        guard.bluetooth_audio = bluetooth_audio;
        guard.camera_health = camera_health;
    }

    pub fn set_memory_pressure(&self, under_pressure: bool) {
        self.shared.ingest.set_memory_pressure(under_pressure);
    }

    pub fn set_network_kind(&self, network_kind: MobileNetworkKind) {
        self.shared
            .network_kind
            .store(network_kind.to_u8(), Ordering::Release);
        let peer_tel = self.shared.next_peer_telemetry();
        self.shared
            .ingest
            .send_ctrl(ClientMsg::Telemetry(peer_tel));
    }

    /// Sets the Android `Network.networkHandle` (`TRANSPORT_WIFI` / `TRANSPORT_ETHERNET`) used
    /// exclusively by `LUMALAN0` sockets via `android_setsocknetwork`.
    pub fn set_lan_network_handle(&self, handle: i64) {
        #[cfg(not(target_os = "ios"))]
        {
            set_global_lan_network_handle(handle);
            self.shared.lan_transport.notify_network_change();
            self.shared.lan_notify.notify_waiters();
        }
        #[cfg(target_os = "ios")]
        {
            let _ = handle;
        }
    }

    /// Binds (or unbinds when `target <= 0`) the `LUMAUDP2` UDP relay socket onto the cellular
    /// hot-standby interface (Android `Network.networkHandle` / iOS `if_nametoindex`).
    pub fn set_cellular_backup_interface(&self, target: i64) {
        if self
            .shared
            .udp_relay_transport
            .set_cellular_bind_target(target)
        {
            self.shared.lan_notify.notify_waiters();
        }
    }

    /// Returns the currently effective `LUMAUDP2` UDP relay socket address (`host:port`),
    /// or empty string when UDP relay is disabled or unconfigured.
    pub fn effective_udp_relay_addr(&self) -> String {
        self.shared
            .udp_relay_transport
            .relay_addr()
            .map(|sa| sa.to_string())
            .unwrap_or_default()
    }

    pub fn add_lan_addr(&self, host_endpoint_id: String, socket_addrs_csv: String) {
        let mut parsed = Vec::new();
        for tok in socket_addrs_csv.split(',') {
            let trimmed = tok.trim();
            if let Ok(sa) = trimmed.parse::<SocketAddr>() {
                let c = canonical_socket_addr(sa);
                if !parsed.contains(&c) {
                    parsed.push(c);
                }
            }
        }
        if parsed.is_empty() {
            return;
        }
        let should_upgrade_mbb = {
            let saved_guard = self
                .shared
                .saved_record
                .read()
                .unwrap_or_else(|e| e.into_inner());
            match saved_guard.as_ref() {
                Some(rec) => {
                    if !lan_key_matches_host(
                        &host_endpoint_id,
                        &rec.host_endpoint_id.to_string(),
                        &encode_endpoint_id(&rec.host_endpoint_id),
                    ) {
                        return;
                    }
                    rec.policy.routing_mode != LumaRoutingMode::ForceRelay
                }
                None => false,
            }
        };
        self.shared
            .lan_addrs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .upsert(host_endpoint_id, parsed);
        if should_upgrade_mbb && !self.shared.version_mismatch_paused.load(Ordering::Acquire) {
            let cur_pk = LinkPathKind::from_u8(self.shared.path_kind.load(Ordering::Acquire));
            let need_mbb = cur_pk != LinkPathKind::Lan && !self.shared.is_direct_penalized();
            if need_mbb {
                self.shared.mbb_requested.store(true, Ordering::Release);
            }
            if need_mbb || !self.shared.connected.load(Ordering::Acquire) {
                self.shared.signal_reconnect_trigger(true, need_mbb);
            } else {
                self.shared.lan_notify.notify_waiters();
            }
        } else {
            self.shared.lan_notify.notify_waiters();
        }
    }

    pub fn notify_network_change(&self, clear_lan_addrs: bool) {
        if clear_lan_addrs {
            self.shared
                .lan_addrs
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
            self.shared.clear_path_failover_penalties();
        }
        let shared = Arc::clone(&self.shared);
        self.rt().spawn(async move {
            let ep_opt = { shared.node.lock().await.as_ref().map(|n| n.endpoint.clone()) };
            if let Some(ep) = ep_opt {
                ep.network_change().await;
            }
            #[cfg(not(target_os = "ios"))]
            shared.lan_transport.notify_network_change();
            shared.udp_relay_transport.notify_network_change();
            let should_spawn = !shared.manual_disconnect.load(Ordering::Acquire)
                && !shared.version_mismatch_paused.load(Ordering::Acquire)
                && shared
                    .saved_record
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .is_some();
            shared.signal_reconnect_trigger(false, should_spawn);
        });
    }

    pub fn get_telemetry(&self) -> TelemetrySnapshot {
        self.shared.next_telemetry_snapshot()
    }

    pub fn disconnect(&self) {
        self.shared.manual_disconnect.store(true, Ordering::Release);
        self.shared.clear_path_failover_penalties();
        self.shared.stop_reconnect_supervisor();
        self.shared.stop_unpaired_presence_supervisor();
        self.shared.stop_device_code_acquire_supervisor();
        if let Some(pending) = self
            .shared
            .pending_bind
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            let _ = pending.tx.send(false);
        }
        #[cfg(target_os = "android")]
        crate::mobile_client::unregister_active_ingest(&self.shared.ingest);

        let shared = Arc::clone(&self.shared);
        let rt_owned = self.rt().clone();
        let shutdown_fut = async move {
            shared.teardown_session_only_sync(b"client_disconnect");
            let node = shared.node.lock().await.take();
            if let Some(n) = node {
                let _ = n.router.shutdown().await;
                n.endpoint.close().await;
            }
        };
        if tokio::runtime::Handle::try_current().is_ok() {
            std::thread::scope(|s| {
                s.spawn(move || rt_owned.block_on(shutdown_fut));
            });
        } else {
            rt_owned.block_on(shutdown_fut);
        }
        self.shared.ingest.reset_to_standby();
        self.shared.spool.abandon_all();
        self.shared.ingest.sync_backfill_drain_state();
    }
}

impl LumaMobileClient {
    fn rt(&self) -> &tokio::runtime::Handle {
        &self.shared.rt_handle
    }

    /// Rust-only constructor accepting test overrides (loopback relays, custom spool RAM cap, `SimImpairedTransport`).
    pub fn new_with_test_opts(
        config: ClientConfig,
        test_opts: MobileTestOptions,
        listener: Box<dyn MobileEventListener>,
    ) -> Result<Arc<Self>, ClientError> {
        let storage_trimmed = config.storage_dir.trim();
        if storage_trimmed.is_empty() {
            return Err(ClientError::InvalidConfig(
                "storage_dir must not be empty".to_string(),
            ));
        }
        let storage_dir = PathBuf::from(storage_trimmed);
        std::fs::create_dir_all(&storage_dir).map_err(|e| {
            ClientError::Io(format!("create storage_dir '{}': {e}", storage_dir.display()))
        })?;

        let secret_key = if !config.device_seed.trim().is_empty() {
            derive_secret_key_from_seed(&config.device_seed)
        } else {
            load_or_create_secret_key(&storage_dir.join("device.key")).map_err(ClientError::Io)?
        };
        let paired_host_path = storage_dir.join("paired_host.json");
        let device_code_path = storage_dir.join("device_code.json");
        let saved_record = load_pairing(&paired_host_path);
        let my_ep_id = encode_endpoint_id(&secret_key.public());
        let initial_device_code = load_cached_device_code(&device_code_path, &my_ep_id)
            .or_else(|| {
                saved_record
                    .as_ref()
                    .and_then(|r| normalize_device_code(&r.device_code).ok())
            })
            .unwrap_or_default();
        let spool_dir = storage_dir.join("spool");
        let spool = Arc::new(MobileEpochSpool::new(spool_dir, test_opts.ram_budget_bytes));
        spool.cleanup_orphan_files();

        let clock = Arc::new(MasterClock::new());
        let listener = Arc::new(listener);
        let ingest = Arc::new(MediaIngest::new(
            Arc::clone(&clock),
            Arc::clone(&spool),
            Arc::clone(&listener),
        ));
        let loopback_only = test_opts
            .iroh_relay_url
            .trim()
            .eq_ignore_ascii_case("disabled");
        #[cfg(not(target_os = "ios"))]
        let lan_transport = Arc::new(LumaLanTransport::new(loopback_only));
        let (init_udp_addr, init_udp_token) =
            resolve_udp_relay_config_literal(&test_opts, saved_record.as_ref());
        let udp_relay_transport = Arc::new(LumaUdpRelayTransport::new(
            secret_key.clone(),
            init_udp_addr,
            init_udp_token,
            loopback_only,
        ));
        let init_routing = saved_record
            .as_ref()
            .map(|r| r.policy.routing_mode)
            .unwrap_or(LumaRoutingMode::Auto);
        let path_selector = Arc::new(LumaPathSelector::new(init_routing));

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(3)
            .enable_all()
            .build()
            .map_err(|e| ClientError::Io(format!("create tokio runtime: {e}")))?;
        let rt_handle = rt.handle().clone();

        let shared = Arc::new(SessionShared {
            storage_dir,
            test_opts,
            secret_key,
            device_code: RwLock::new(initial_device_code),
            device_code_confirmed: AtomicBool::new(false),
            listener,
            spool,
            clock,
            ingest,
            #[cfg(not(target_os = "ios"))]
            lan_transport,
            udp_relay_transport,
            path_selector,
            health: Mutex::new(HealthState::default()),
            lan_addrs: Mutex::new(LanAddrBook::new()),
            lan_notify: Arc::new(Notify::new()),
            connected_notify: Notify::new(),
            watermark_notify: Arc::new(Notify::new()),
            last_capabilities: Mutex::new(None),
            pending_bind: Mutex::new(None),
            srtt_us: AtomicU64::new(0),
            path_kind: AtomicU8::new(LinkPathKind::Disconnected.to_u8()),
            network_kind: AtomicU8::new(MobileNetworkKind::Unknown.to_u8()),
            connected: AtomicBool::new(false),
            manual_disconnect: AtomicBool::new(false),
            version_mismatch_paused: AtomicBool::new(false),
            reconnect_seq: AtomicU64::new(0),
            reconnect_count: AtomicU32::new(0),
            short_session_backoff_ms: AtomicU64::new(0),
            next_session_gen: AtomicU64::new(1),
            active_session_gen: AtomicU64::new(0),
            saved_record: RwLock::new(saved_record),
            pairing_epoch: AtomicU64::new(0),
            pairing_io_lock: Mutex::new(()),
            node: tokio::sync::Mutex::new(None),
            endpoint_relay_map: tokio::sync::Mutex::new(RelayMap::empty()),
            relay_policy_gen: AtomicU64::new(0),
            active_conn: Mutex::new(None),
            reconnect_task: Mutex::new(None),
            presence_task: Mutex::new(None),
            acquire_task: Mutex::new(None),
            mbb_requested: AtomicBool::new(false),
            path_failover: Mutex::new(PathFailoverState::default()),
            reconnect_trigger_gen: AtomicU64::new(0),
            last_wake_knock_mono_us: AtomicU64::new(0),
            rt_handle,
        });

        let wake_shared = Arc::downgrade(&shared);
        shared
            .udp_relay_transport
            .set_wake_knock_handler(move |host_id| {
                let Some(s) = wake_shared.upgrade() else {
                    return;
                };
                handle_wake_knock(&s, host_id);
            });

        Ok(Arc::new(Self {
            shared,
            rt: Some(rt),
        }))
    }

    /// Rust-only Annex-B frame push (Android uses direct JNI `nativePushAnnexbFrame`, iOS uses `push_hvcc_frame`).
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

    /// Rust-only helper returning the live `EndpointAddr` of the persistent mobile node.
    pub fn endpoint_addr(&self) -> Option<EndpointAddr> {
        self.rt().block_on(async {
            self.shared
                .node
                .lock()
                .await
                .as_ref()
                .map(|n| n.endpoint.addr())
        })
    }

    /// Rust-only test helper overriding available disk space reported to `MobileEpochSpool`.
    pub fn set_free_space_override_for_test(&self, free_bytes: Option<u64>) {
        self.shared.spool.set_free_space_override(free_bytes);
    }

    /// Rust-only test helper to trigger an overlapping Make-Before-Break redial immediately.
    pub fn trigger_mbb_redial_for_test(&self) {
        self.shared.mbb_requested.store(true, Ordering::Release);
        spawn_reconnect_supervisor(Arc::clone(&self.shared));
        self.shared.lan_notify.notify_waiters();
    }

    /// Rust-only test helper seeding a 12-digit numeric device code for offline simulation tests.
    pub fn seed_device_code_for_test(&self, code: &str) {
        if let Ok(norm) = normalize_device_code(code) {
            self.shared.set_device_code_and_emit(norm, true);
        }
    }
}

impl Drop for LumaMobileClient {
    fn drop(&mut self) {
        if let Some(rt) = self.rt.take() {
            if !self.shared.manual_disconnect.load(Ordering::Acquire) {
                self.disconnect();
            }
            rt.shutdown_timeout(Duration::from_secs(2));
        }
    }
}

#[cfg(test)]
mod tests {
    use iroh::TransportAddr;

    use super::super::path_health::{DialPathOverride, PATH_PENALTY_US};
    use super::*;
    use crate::clock::clock_mono_us;
    use crate::protocol::TransportPolicy;
    use crate::transport_iroh::{encode_lumaudp2_addr, peer_short_id};

    #[test]
    fn effective_udp_relay_addr_and_failover_dial_overrides_and_penalties() {
        struct NoopListener;
        impl MobileEventListener for NoopListener {
            fn on_event(&self, _event: MobileEvent) {}
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = ClientConfig {
            device_seed: String::new(),
            storage_dir: dir.path().to_string_lossy().into_owned(),
        };
        let disabled_client = LumaMobileClient::new_with_test_opts(
            cfg.clone(),
            MobileTestOptions::loopback(),
            Box::new(NoopListener),
        )
        .expect("disabled relay mobile client");
        assert_eq!(disabled_client.effective_udp_relay_addr(), "");
        disabled_client.disconnect();

        let dir2 = tempfile::tempdir().expect("tempdir2");
        let cfg2 = ClientConfig {
            device_seed: String::new(),
            storage_dir: dir2.path().to_string_lossy().into_owned(),
        };
        let mut opts = MobileTestOptions::loopback();
        opts.iroh_relay_url = "https://relay.example.invalid:3340".to_string();
        opts.iroh_relay_token = "test-tok".to_string();
        opts.udp_relay_addr = "127.0.0.1:39411".to_string();
        let client = LumaMobileClient::new_with_test_opts(cfg2, opts, Box::new(NoopListener))
            .expect("mobile client");
        assert_eq!(client.effective_udp_relay_addr(), "127.0.0.1:39411");

        let relay_sa: SocketAddr = "127.0.0.1:39411".parse().unwrap();
        let host_id = SecretKey::from_bytes(&[0x77; 32]).public();
        let lan_sa: SocketAddr = "192.168.1.50:39410".parse().unwrap();
        let udp2_ta = TransportAddr::Custom(encode_lumaudp2_addr(relay_sa, peer_short_id(&host_id)));

        let normal_dial = client.shared.build_dial_addr_with_override(
            host_id,
            &[lan_sa],
            DialPathOverride::Normal,
        );
        assert!(
            normal_dial.addrs.contains(&TransportAddr::Ip(lan_sa)),
            "normal dial should include LAN IP"
        );
        assert!(normal_dial.addrs.contains(&udp2_ta));
        assert!(
            normal_dial
                .addrs
                .iter()
                .any(|a| matches!(a, TransportAddr::Relay(_)))
        );

        let udp_failover_dial = client.shared.build_dial_addr_with_override(
            host_id,
            &[lan_sa],
            DialPathOverride::PreferUdpRelayOnce,
        );
        assert!(
            !udp_failover_dial.addrs.contains(&TransportAddr::Ip(lan_sa)),
            "PreferUdpRelayOnce dial must omit degraded LAN IP"
        );
        assert!(
            udp_failover_dial.addrs.contains(&udp2_ta),
            "PreferUdpRelayOnce dial must target LUMAUDP2"
        );

        let relay_only_dial = client.shared.build_dial_addr_with_override(
            host_id,
            &[lan_sa],
            DialPathOverride::RelayOnly,
        );
        assert!(!relay_only_dial.addrs.contains(&TransportAddr::Ip(lan_sa)));
        assert!(relay_only_dial.addrs.contains(&udp2_ta));
        assert!(
            relay_only_dial
                .addrs
                .iter()
                .any(|a| matches!(a, TransportAddr::Relay(_)))
        );

        let iroh_only_dial = client.shared.build_dial_addr_with_override(
            host_id,
            &[lan_sa],
            DialPathOverride::IrohRelayOnly,
        );
        assert!(!iroh_only_dial.addrs.contains(&TransportAddr::Ip(lan_sa)));
        assert!(!iroh_only_dial.addrs.contains(&udp2_ta));
        assert!(
            iroh_only_dial
                .addrs
                .iter()
                .any(|a| matches!(a, TransportAddr::Relay(_))),
            "IrohRelayOnly dial must target IrohRelay exclusively"
        );

        // Active direct & UDP relay penalties suppress degraded paths even on Normal dial.
        let now_us = (clock_mono_us().max(0) as u64).max(1);
        {
            let mut pf = client.shared.path_failover.lock().unwrap();
            pf.direct_penalty_until_mono_us = now_us + PATH_PENALTY_US;
        }
        let penalized_direct = client.shared.build_dial_addr_with_override(
            host_id,
            &[lan_sa],
            DialPathOverride::Normal,
        );
        assert!(!penalized_direct.addrs.contains(&TransportAddr::Ip(lan_sa)));
        assert!(penalized_direct.addrs.contains(&udp2_ta));

        {
            let mut pf = client.shared.path_failover.lock().unwrap();
            pf.udp_relay_penalty_until_mono_us = now_us + PATH_PENALTY_US;
        }
        let penalized_both = client.shared.build_dial_addr_with_override(
            host_id,
            &[lan_sa],
            DialPathOverride::Normal,
        );
        assert!(!penalized_both.addrs.contains(&TransportAddr::Ip(lan_sa)));
        assert!(!penalized_both.addrs.contains(&udp2_ta));
        assert!(
            penalized_both
                .addrs
                .iter()
                .any(|a| matches!(a, TransportAddr::Relay(_)))
        );

        // Clearing penalties restores normal LAN + LUMAUDP2 dialing.
        client.shared.clear_path_failover_penalties();
        let restored = client.shared.build_dial_addr_with_override(
            host_id,
            &[lan_sa],
            DialPathOverride::Normal,
        );
        assert!(restored.addrs.contains(&TransportAddr::Ip(lan_sa)));
        assert!(restored.addrs.contains(&udp2_ta));

        client.disconnect();
    }

    #[test]
    fn lan_addrs_caps_at_max_hosts_and_ignores_strangers_when_paired() {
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

        // 1. Unpaired: inserting > MAX_LAN_ADDR_HOSTS caps at 16 and evicts oldest entries.
        let mut host_keys = Vec::new();
        for idx in 0..20u8 {
            let ep_id = SecretKey::from_bytes(&[idx.wrapping_add(1); 32]).public();
            let key = encode_endpoint_id(&ep_id);
            client.add_lan_addr(key.clone(), format!("192.168.1.{}:39410", idx + 10));
            host_keys.push(key);
        }
        {
            let guard = client.shared.lan_addrs.lock().unwrap();
            assert_eq!(guard.entries.len(), MAX_LAN_ADDR_HOSTS);
            for evicted in &host_keys[..4] {
                assert!(
                    !guard.entries.contains_key(evicted),
                    "oldest host {evicted} must be evicted"
                );
            }
            for retained in &host_keys[4..] {
                assert!(
                    guard.entries.contains_key(retained),
                    "newest host {retained} must be retained"
                );
            }
        }

        // 2. Paired to host A: stranger host B is ignored while host A is accepted and updated.
        client.shared.lan_addrs.lock().unwrap().clear();
        let host_a = SecretKey::from_bytes(&[0xA1; 32]).public();
        let host_b = SecretKey::from_bytes(&[0xB2; 32]).public();
        *client.shared.saved_record.write().unwrap() = Some(SavedPairingRecord {
            device_code: "123456789012".into(),
            host_name: "HostA".into(),
            host_endpoint_id: host_a,
            host_addrs: Vec::new(),
            policy: TransportPolicy::default(),
        });
        let key_a = encode_endpoint_id(&host_a);
        let key_b = encode_endpoint_id(&host_b);
        client.add_lan_addr(key_b.clone(), "192.168.1.99:39410".into());
        client.add_lan_addr(key_a.clone(), "192.168.1.50:39410".into());
        {
            let guard = client.shared.lan_addrs.lock().unwrap();
            assert!(
                !guard.entries.contains_key(&key_b),
                "stranger must be ignored when paired"
            );
            assert_eq!(
                guard.entries.get(&key_a).map(|(_, v)| v.clone()),
                Some(vec!["192.168.1.50:39410".parse().unwrap()])
            );
        }

        client.disconnect();
    }
}
