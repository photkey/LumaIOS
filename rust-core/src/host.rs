use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use bytes::Bytes;
use iroh::endpoint::Connection;
use iroh::protocol::{AcceptError, ProtocolHandler, Router};
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMap, RelayMode, SecretKey, TransportAddr};
use moq_net::origin;
use moq_net::track::{Order, Range, Start, Subscription};
use tokio::sync::{Notify, broadcast, mpsc};
pub use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::clock::{CLOCK_PING_LEN, ClockPing, ClockPong, clock_mono_us, clock_utc_us};
use crate::crypto::{
    Lmf1Header, default_iroh_relay_url, default_moq_relay_url, default_relay_token,
    jitter_duration, write_file_atomic,
};
use crate::protocol::{
    ALPN_CTRL, ALPN_MOQ, BIND_CONFIRM_TIMEOUT_SECS, ClientError, ClientMsg,
    DEFAULT_HOST_RAM_BUDGET_BYTES, HostMsg, IrohRelayMode, LIVE_GROUP_MAX_AGE,
    LUMA_MDNS_SERVICE_NAME, LinkPathKind, MODE_LIVE, MODE_RECORD, MODE_STANDBY,
    MOQ_HANDSHAKE_TIMEOUT, MediaSelection, MoqRouting, NetHostEvent, PAIRED_STORE_SCHEMA_VERSION,
    PRESET_NATIVE_CLEAR, PersistedPairedDevice, PersistedPairedStore, SessionStoreReader,
    TrackDrainProgress, TrackSpec, VideoPostParams, encode_device_code, host_namespace,
    moq_broadcast_path, moq_namespace_prefix, next_conn_gen, parse_device_code, peer_node_id,
    read_ctrl_msg, write_ctrl_msg,
};
use crate::relay_link::{RelayLinkConfig, RelayLinkHandle, spawn_relay_link};
use crate::transport_iroh::{
    IrohSession, MdnsHandle, apply_endpoint_relay_map, bind_endpoint, inspect_connection_path,
    resolve_relay_map,
};
use crate::unified_store::{DEFAULT_SLAB_SIZE_BYTES, IngestFrame, UnifiedSessionStore};

const INBOUND_SILENCE_WATCHDOG: Duration = Duration::from_secs(12);
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(3);
const MAX_LIVE_OPEN_GROUPS: usize = 2;
const LIVE_RX_STALL_KEYFRAME_MS: u64 = 3000;
const NO_LIVE_FRAME_WATERMARK: u64 = u64::MAX;
const HOST_ORIGIN_CACHE_BUDGET_BYTES: u64 = 32 << 20;
const UNPAIRED_LAN_HINT_TTL: Duration = Duration::from_secs(120);
const MAX_UNPAIRED_LAN_HINTS: usize = 64;
const HOST_ORIGIN_CACHE_EXPIRY: Duration = Duration::from_secs(10);
const EXTRA_EVENT_CONTROL_RESERVE: usize = 16;

/// Single-point per-device PLI (`RequestKeyframe`) exponential backoff gate shared by both
/// `LumaHost::request_keyframe()` (GPU gap/decode-error requests) and the 3s `stall_tick` watchdog.
/// Enforces `1.5s -> 3.0s -> 5.0s` (capped at `5.0s`) and resets `streak = 0` immediately on an
/// incoming IDR keyframe while retaining the `1.5s` minimum cooldown against flapping links.
#[derive(Debug, Clone, Default)]
pub(crate) struct PliBackoffState {
    last_sent: Option<Instant>,
    streak: u32,
}

impl PliBackoffState {
    pub(crate) const MIN_COOLDOWN: Duration = Duration::from_millis(1500);
    pub(crate) const MAX_COOLDOWN: Duration = Duration::from_secs(5);

    #[inline]
    pub(crate) fn required_cooldown(&self) -> Duration {
        match self.streak {
            0 => Duration::ZERO,
            1 => Self::MIN_COOLDOWN,
            2 => Duration::from_secs(3),
            _ => Self::MAX_COOLDOWN,
        }
    }

    pub(crate) fn try_acquire(&mut self, now: Instant) -> bool {
        if let Some(prev) = self.last_sent {
            let min_gap = self.required_cooldown().max(Self::MIN_COOLDOWN);
            if now.saturating_duration_since(prev) < min_gap {
                return false;
            }
        }
        self.last_sent = Some(now);
        self.streak = self.streak.saturating_add(1);
        true
    }

    #[inline]
    pub(crate) fn on_keyframe_received(&mut self) {
        self.streak = 0;
    }
}

const EXTRA_EVENT_KEYFRAME_RESERVE: usize = EXTRA_EVENT_CONTROL_RESERVE / 2;

#[inline]
fn try_send_extra_event(tx: &mpsc::Sender<NetHostEvent>, ev: NetHostEvent) -> Option<NetHostEvent> {
    match &ev {
        NetHostEvent::LiveFrameArrived {
            is_keyframe: false, ..
        }
        | NetHostEvent::TelemetryUpdated { .. }
        | NetHostEvent::SessionWriteAdvanced {
            progress:
                TrackDrainProgress {
                    track_finished: false,
                    ..
                },
            ..
        } => {
            if tx.capacity() > EXTRA_EVENT_CONTROL_RESERVE {
                let _ = tx.try_send(ev);
            }
            None
        }
        NetHostEvent::LiveFrameArrived {
            is_keyframe: true, ..
        } => {
            if tx.capacity() > EXTRA_EVENT_KEYFRAME_RESERVE {
                let _ = tx.try_send(ev);
            }
            None
        }
        _ => match tx.try_send(ev) {
            Ok(()) => None,
            Err(tokio::sync::mpsc::error::TrySendError::Full(unsent)) => Some(unsent),
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => None,
        },
    }
}

#[inline]
fn advance_live_frame_watermark(watermark: &AtomicU64, frame_id: u32, is_keyframe: bool) -> bool {
    watermark
        .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
            let accept = if cur == NO_LIVE_FRAME_WATERMARK {
                true
            } else {
                let prev = cur as u32;
                (is_keyframe && frame_id == 0 && prev > 0) || frame_id > prev
            };
            accept.then_some(u64::from(frame_id))
        })
        .is_ok()
}

#[derive(Clone, Debug)]
pub struct LumaHostConfig {
    pub session_id: String,
    pub host_name: String,
    pub bind_port: u16,
    pub loopback_only: bool,
    pub hot_ram_budget_bytes: usize,
    pub iroh_relay_mode: IrohRelayMode,
    pub custom_iroh_relay_urls: Vec<String>,
    pub iroh_relay_token: String,
    pub moq_relay_url: String,
    pub moq_relay_token: String,
    pub moq_routing: MoqRouting,
    pub enable_mdns: bool,
    pub secret_key: Option<SecretKey>,
    pub paired_db_path: Option<PathBuf>,
}

impl Default for LumaHostConfig {
    fn default() -> Self {
        let host_name = std::env::var("COMPUTERNAME")
            .or_else(|_| std::env::var("HOSTNAME"))
            .unwrap_or_else(|_| "Luma Workstation".to_string());
        Self {
            session_id: "session-1".to_string(),
            host_name,
            bind_port: 0,
            loopback_only: false,
            hot_ram_budget_bytes: DEFAULT_HOST_RAM_BUDGET_BYTES,
            iroh_relay_mode: IrohRelayMode::Default,
            custom_iroh_relay_urls: Vec::new(),
            iroh_relay_token: default_relay_token(),
            moq_relay_url: default_moq_relay_url(),
            moq_relay_token: default_relay_token(),
            moq_routing: MoqRouting::Auto,
            enable_mdns: true,
            secret_key: None,
            paired_db_path: None,
        }
    }
}

pub fn live_subscription() -> Subscription {
    Subscription::default().with_ranges([Range::from(Start::Live {
        min: Some(Duration::ZERO),
        max: Some(LIVE_GROUP_MAX_AGE),
    })
    .with_priority(10)
    .with_order(Order::Descending)])
}

pub fn dual_mode_record_subscription(from_ms: u64) -> Subscription {
    Subscription::default().with_ranges([
        Range::from(Start::Live {
            min: Some(Duration::ZERO),
            max: Some(LIVE_GROUP_MAX_AGE),
        })
        .with_priority(10)
        .with_order(Order::Descending),
        Range::from(Start::Time(from_ms))
            .with_priority(1)
            .with_order(Order::Ascending),
    ])
}

struct PeerHandle {
    conn_gen: u64,
    ctrl_tx: mpsc::UnboundedSender<HostMsg>,
    conn: Connection,
    established_at: Instant,
    is_outbound: bool,
    alive: Arc<AtomicBool>,
}

struct TrackedMoqConn {
    conn_gen: u64,
    conn: Connection,
    cancel: CancellationToken,
}

struct SubscribedTrack {
    device_id: String,
    epoch: u64,
    is_record: bool,
    sub_gen: u64,
    live_watermark: Arc<AtomicU64>,
    wakeup: Arc<Notify>,
    cancel: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

impl SubscribedTrack {
    fn cancel_and_abort(self) {
        self.cancel.cancel();
        self.task.abort();
    }
}

fn resolve_effective_moq_settings(
    iroh_relay_mode: IrohRelayMode,
    moq_relay_url: &str,
    moq_relay_token: &str,
) -> (String, String) {
    if iroh_relay_mode == IrohRelayMode::Disabled {
        return ("disabled".to_string(), String::new());
    }
    let trimmed_url = moq_relay_url.trim();
    if trimmed_url.eq_ignore_ascii_case("disabled") {
        return ("disabled".to_string(), String::new());
    }
    let eff_url = if trimmed_url.is_empty() {
        default_moq_relay_url()
    } else {
        trimmed_url.to_string()
    };
    let trimmed_tok = moq_relay_token.trim();
    let eff_tok = if trimmed_tok.is_empty() {
        default_relay_token()
    } else {
        trimmed_tok.to_string()
    };
    (eff_url, eff_tok)
}

#[derive(Default)]
struct PairedPersistState {
    dirty: bool,
    running: bool,
}

struct HostShared {
    config: RwLock<LumaHostConfig>,
    origin: origin::Producer,
    endpoint: Endpoint,
    endpoint_relay_map: Mutex<RelayMap>,
    _mdns: Option<MdnsHandle>,
    active_epoch: AtomicU64,
    active_mode: AtomicU8,
    next_cam_seq: AtomicU64,
    next_sub_gen: AtomicU64,
    next_bind_req_id: AtomicU64,
    store: RwLock<Arc<UnifiedSessionStore>>,
    draining_record_store: RwLock<Option<(u64, Arc<UnifiedSessionStore>)>>,
    paired_devices: RwLock<HashMap<String, PersistedPairedDevice>>,
    paired_io_lock: Mutex<()>,
    paired_persist: Mutex<PairedPersistState>,
    paired_persist_done: Notify,
    addr_hints: RwLock<HashMap<EndpointId, Vec<SocketAddr>>>,
    unpaired_lan_hints: RwLock<HashMap<EndpointId, (Vec<SocketAddr>, Instant)>>,
    device_consumers: RwLock<HashMap<String, (bool, bool)>>,
    track_specs: RwLock<HashMap<String, TrackSpec>>,
    peers: Mutex<HashMap<String, PeerHandle>>,
    inbound_handshaking: Mutex<HashMap<EndpointId, usize>>,
    moq_conns: Mutex<HashMap<EndpointId, TrackedMoqConn>>,
    subscribers: Mutex<HashMap<String, SubscribedTrack>>,
    announced_broadcasts: Mutex<HashMap<String, String>>,
    pli_states: Mutex<HashMap<String, PliBackoffState>>,
    pli_has_streak: AtomicBool,
    redial_wakeup: Notify,
    event_tx: broadcast::Sender<NetHostEvent>,
    extra_event_tx: Option<mpsc::Sender<NetHostEvent>>,
    rt_handle: tokio::runtime::Handle,
    shutdown: CancellationToken,
}

impl HostShared {
    fn emit(&self, ev: NetHostEvent) {
        if let Some(ref tx) = self.extra_event_tx {
            if self.event_tx.receiver_count() > 0 {
                let _ = self.event_tx.send(ev.clone());
            }
            if let Some(unsent) = try_send_extra_event(tx, ev) {
                let tx = tx.clone();
                self.rt_handle.spawn(async move {
                    let _ = tx.send(unsent).await;
                });
            }
        } else if self.event_tx.receiver_count() > 0 {
            let _ = self.event_tx.send(ev);
        }
    }

    fn inspect_peer_media_path(
        &self,
        remote_id: &EndpointId,
        ctrl_conn: &Connection,
    ) -> (LinkPathKind, u64) {
        let (_, _, cur_routing) = self.transport_policy_snapshot();
        let (ctrl_pk, ctrl_srtt) = inspect_connection_path(ctrl_conn, Some(&self.endpoint));
        if cur_routing == MoqRouting::ForceRelay && ctrl_pk != LinkPathKind::Disconnected {
            return (LinkPathKind::MoqRelay, ctrl_srtt);
        }
        let moq_opt = self
            .moq_conns
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(remote_id)
            .filter(|t| t.conn.close_reason().is_none())
            .map(|t| t.conn.clone());
        if let Some(ref mc) = moq_opt {
            let (pk, srtt) = inspect_connection_path(mc, Some(&self.endpoint));
            if pk != LinkPathKind::Disconnected {
                return (pk, srtt);
            }
        }
        (ctrl_pk, ctrl_srtt)
    }

    fn current_store(&self) -> Arc<UnifiedSessionStore> {
        Arc::clone(&self.store.read().unwrap_or_else(|e| e.into_inner()))
    }

    fn hot_ram_budget_bytes(&self) -> usize {
        self.config
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .hot_ram_budget_bytes
    }

    fn transport_policy_snapshot(&self) -> (String, String, MoqRouting) {
        let cfg = self.config.read().unwrap_or_else(|e| e.into_inner());
        let (eff_moq_url, eff_moq_tok) = resolve_effective_moq_settings(
            cfg.iroh_relay_mode,
            &cfg.moq_relay_url,
            &cfg.moq_relay_token,
        );
        (eff_moq_url, eff_moq_tok, cfg.moq_routing)
    }

    fn full_transport_policy_snapshot(
        &self,
    ) -> (
        IrohRelayMode,
        Vec<String>,
        String,
        String,
        String,
        MoqRouting,
    ) {
        let cfg = self.config.read().unwrap_or_else(|e| e.into_inner());
        let (eff_moq_url, eff_moq_tok) = resolve_effective_moq_settings(
            cfg.iroh_relay_mode,
            &cfg.moq_relay_url,
            &cfg.moq_relay_token,
        );
        let eff_iroh_tok = if cfg.iroh_relay_mode != IrohRelayMode::Disabled
            && cfg.iroh_relay_token.trim().is_empty()
        {
            default_relay_token()
        } else {
            cfg.iroh_relay_token.clone()
        };
        (
            cfg.iroh_relay_mode,
            cfg.custom_iroh_relay_urls.clone(),
            eff_iroh_tok,
            eff_moq_url,
            eff_moq_tok,
            cfg.moq_routing,
        )
    }

    fn is_trusted_peer(&self, remote_id: &EndpointId) -> bool {
        let guard = self
            .paired_devices
            .read()
            .unwrap_or_else(|e| e.into_inner());
        guard.values().any(|entry| {
            parse_device_code(&entry.peer_endpoint_id)
                .map(|id| &id == remote_id)
                .unwrap_or(false)
        })
    }

    fn is_trusted_device(&self, device_id: &str, remote_id: &EndpointId) -> bool {
        let guard = self
            .paired_devices
            .read()
            .unwrap_or_else(|e| e.into_inner());
        guard.get(device_id).is_some_and(|entry| {
            parse_device_code(&entry.peer_endpoint_id)
                .map(|id| &id == remote_id)
                .unwrap_or(false)
        })
    }

    fn find_paired_by_endpoint(&self, remote_id: &EndpointId) -> Option<PersistedPairedDevice> {
        let guard = self
            .paired_devices
            .read()
            .unwrap_or_else(|e| e.into_inner());
        guard
            .values()
            .find(|entry| {
                parse_device_code(&entry.peer_endpoint_id)
                    .map(|id| &id == remote_id)
                    .unwrap_or(false)
            })
            .cloned()
    }

    fn build_peer_dial_addr(&self, peer_id: EndpointId) -> EndpointAddr {
        let mut addr = EndpointAddr::new(peer_id);
        if let Some(hints) = self
            .addr_hints
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&peer_id)
        {
            for &sa in hints {
                addr.addrs.insert(TransportAddr::Ip(sa));
            }
        }
        let now = Instant::now();
        if let Some((hints, seen_at)) = self
            .unpaired_lan_hints
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&peer_id)
            && now.duration_since(*seen_at) <= UNPAIRED_LAN_HINT_TTL
        {
            for &sa in hints {
                addr.addrs.insert(TransportAddr::Ip(sa));
            }
        }
        let cfg = self.config.read().unwrap_or_else(|e| e.into_inner());
        match cfg.iroh_relay_mode {
            IrohRelayMode::Disabled => {}
            IrohRelayMode::Default => {
                let url = default_iroh_relay_url();
                if !url.is_empty()
                    && let Ok(rurl) = url.parse()
                {
                    addr.addrs.insert(TransportAddr::Relay(rurl));
                }
            }
            IrohRelayMode::Custom => {
                for raw in &cfg.custom_iroh_relay_urls {
                    if let Ok(rurl) = raw.trim().parse() {
                        addr.addrs.insert(TransportAddr::Relay(rurl));
                    }
                }
            }
        }
        addr
    }

    fn record_conn_addr_hints(&self, conn: &Connection) {
        let peer_id = conn.remote_id();
        let mut addrs = Vec::new();
        for p in conn.paths().iter() {
            if let TransportAddr::Ip(sa) = p.remote_addr()
                && !addrs.contains(sa)
            {
                addrs.push(*sa);
            }
        }
        if !addrs.is_empty() {
            self.addr_hints
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .insert(peer_id, addrs);
        }
    }

    fn record_unpaired_lan_hint(&self, conn: &Connection) {
        let peer_id = conn.remote_id();
        if self.find_paired_by_endpoint(&peer_id).is_some() {
            return;
        }
        let mut addrs = Vec::new();
        for p in conn.paths().iter() {
            if let TransportAddr::Ip(sa) = p.remote_addr()
                && !addrs.contains(sa)
            {
                addrs.push(*sa);
            }
        }
        if addrs.is_empty() {
            return;
        }
        let now = Instant::now();
        let mut guard = self
            .unpaired_lan_hints
            .write()
            .unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, (_, seen_at)| now.duration_since(*seen_at) <= UNPAIRED_LAN_HINT_TTL);
        if !guard.contains_key(&peer_id)
            && guard.len() >= MAX_UNPAIRED_LAN_HINTS
            && let Some(oldest_key) = guard
                .iter()
                .min_by_key(|(_, (_, seen_at))| *seen_at)
                .map(|(k, _)| *k)
        {
            guard.remove(&oldest_key);
        }
        guard.insert(peer_id, (addrs, now));
    }

    fn is_epoch_preempted(&self, epoch: u64, is_record: bool) -> bool {
        let active_ep = self.active_epoch.load(Ordering::Acquire);
        if active_ep <= epoch {
            return false;
        }
        !is_record || self.active_mode.load(Ordering::Acquire) == MODE_RECORD
    }

    fn target_hw_mode_for_device(&self, device_id: &str) -> u8 {
        let (live_on, detect_on) = self
            .device_consumers
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(device_id)
            .copied()
            .unwrap_or((true, true));
        let active_mode = self.active_mode.load(Ordering::Acquire);
        if active_mode == MODE_RECORD {
            if live_on || detect_on {
                MODE_RECORD
            } else {
                MODE_STANDBY
            }
        } else if live_on {
            MODE_LIVE
        } else {
            MODE_STANDBY
        }
    }

    fn persist_paired_devices(&self) {
        let _io_guard = self
            .paired_io_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let Some(path) = self
            .config
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .paired_db_path
            .clone()
        else {
            return;
        };
        let next_cam_seq = self.next_cam_seq.load(Ordering::Acquire);
        let devices: Vec<PersistedPairedDevice> = {
            let guard = self
                .paired_devices
                .read()
                .unwrap_or_else(|e| e.into_inner());
            let mut list: Vec<_> = guard.values().cloned().collect();
            list.sort_by(|a, b| a.device_id.cmp(&b.device_id));
            list
        };
        let payload = PersistedPairedStore {
            schema_version: PAIRED_STORE_SCHEMA_VERSION,
            next_cam_seq,
            devices,
        };
        if let Err(err) = save_paired_store_file(&path, &payload) {
            warn!(path = %path.display(), "failed persisting paired devices: {err}");
        }
    }

    fn schedule_persist_paired_devices(self: &Arc<Self>) {
        let should_spawn = {
            let mut st = self
                .paired_persist
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            st.dirty = true;
            if st.running {
                false
            } else {
                st.running = true;
                true
            }
        };
        if !should_spawn {
            return;
        }
        let shared = Arc::clone(self);
        self.rt_handle.spawn(async move {
            loop {
                {
                    let mut st = shared
                        .paired_persist
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    st.dirty = false;
                }
                let s = Arc::clone(&shared);
                let _ = tokio::task::spawn_blocking(move || {
                    s.persist_paired_devices();
                })
                .await;
                let mut st = shared
                    .paired_persist
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if st.dirty {
                    continue;
                }
                st.running = false;
                drop(st);
                shared.paired_persist_done.notify_waiters();
                break;
            }
        });
    }

    fn remove_paired_entry(self: &Arc<Self>, device_id: &str) -> Option<PersistedPairedDevice> {
        let removed = self
            .paired_devices
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(device_id);
        self.device_consumers
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(device_id);
        self.track_specs
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(device_id);
        self.announced_broadcasts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|_, dev| dev != device_id);
        {
            let mut subs = self.subscribers.lock().unwrap_or_else(|e| e.into_inner());
            let to_drop: Vec<String> = subs
                .iter()
                .filter(|(_, s)| s.device_id == device_id)
                .map(|(k, _)| k.clone())
                .collect();
            for k in to_drop {
                if let Some(sub) = subs.remove(&k) {
                    sub.cancel_and_abort();
                }
            }
        }
        if let Some(ref entry) = removed
            && let Ok(pid) = parse_device_code(&entry.peer_endpoint_id)
        {
            self.addr_hints
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&pid);
            if let Some(tracked) = self
                .moq_conns
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&pid)
            {
                tracked.cancel.cancel();
                tracked.conn.close(1u32.into(), b"unpaired");
            }
        }
        self.schedule_persist_paired_devices();
        removed
    }

    fn try_insert_paired_device(
        &self,
        peer_id: &EndpointId,
        entry: PersistedPairedDevice,
    ) -> Result<(), (String, String)> {
        let mut paired = self
            .paired_devices
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = paired.values().find(|e| {
            parse_device_code(&e.peer_endpoint_id)
                .ok()
                .is_some_and(|id| &id == peer_id)
        }) {
            return Err((existing.alias.clone(), existing.device_id.clone()));
        }
        paired.insert(entry.device_id.clone(), entry);
        Ok(())
    }

    fn verify_hello(
        &self,
        remote_id: &EndpointId,
        claimed_device_id: &str,
    ) -> Result<(String, String), String> {
        let paired = self
            .paired_devices
            .read()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = paired.get(claimed_device_id)
            && let Ok(expected_id) = parse_device_code(&entry.peer_endpoint_id)
            && &expected_id == remote_id
        {
            return Ok((entry.device_id.clone(), entry.alias.clone()));
        }
        // Fallback lookup directly by authenticated Ed25519 EndpointId
        for entry in paired.values() {
            if let Ok(expected_id) = parse_device_code(&entry.peer_endpoint_id)
                && &expected_id == remote_id
            {
                return Ok((entry.device_id.clone(), entry.alias.clone()));
            }
        }
        Err(format!(
            "untrusted peer {} claiming '{}'",
            remote_id.fmt_short(),
            claimed_device_id
        ))
    }

    fn spawn_epoch_subscriber(
        self: &Arc<Self>,
        broadcast_path: String,
        device_id: String,
        epoch: u64,
    ) {
        let is_record = self.active_mode.load(Ordering::Acquire) == MODE_RECORD;
        if !is_record && self.target_hw_mode_for_device(&device_id) == MODE_STANDBY {
            return;
        }
        let track_store = self.current_store();
        self.spawn_epoch_subscriber_with_store(
            broadcast_path,
            device_id,
            epoch,
            is_record,
            track_store,
        );
    }

    fn spawn_epoch_subscriber_with_store(
        self: &Arc<Self>,
        broadcast_path: String,
        device_id: String,
        epoch: u64,
        is_record: bool,
        track_store: Arc<UnifiedSessionStore>,
    ) {
        let key = format!("{broadcast_path}#e{epoch}");
        let mut subs = self.subscribers.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = subs.get(&key) {
            existing.wakeup.notify_one();
            return;
        }
        let sub_gen = self.next_sub_gen.fetch_add(1, Ordering::Relaxed) + 1;
        let live_watermark = Arc::new(AtomicU64::new(NO_LIVE_FRAME_WATERMARK));
        let wakeup = Arc::new(Notify::new());
        let sub_cancel = self.shutdown.child_token();
        let shared_clone = Arc::clone(self);
        let path_clone = broadcast_path;
        let dev_clone = device_id.clone();
        let watermark_task = Arc::clone(&live_watermark);
        let wakeup_task = Arc::clone(&wakeup);
        let cancel_task = sub_cancel.clone();
        let task = self.rt_handle.spawn(async move {
            run_track_subscriber(TrackSubscriberParams {
                shared: shared_clone,
                broadcast_path: path_clone,
                device_id: dev_clone,
                epoch,
                is_record,
                track_store,
                sub_gen,
                live_watermark: watermark_task,
                wakeup: wakeup_task,
                sub_cancel: cancel_task,
            })
            .await;
        });
        subs.insert(
            key,
            SubscribedTrack {
                device_id,
                epoch,
                is_record,
                sub_gen,
                live_watermark,
                wakeup,
                cancel: sub_cancel,
                task,
            },
        );
    }

    fn cancel_idle_live_subscribers_for_device(&self, device_id: &str) {
        let mut subs = self.subscribers.lock().unwrap_or_else(|e| e.into_inner());
        let to_drop: Vec<String> = subs
            .iter()
            .filter(|(_, s)| !s.is_record && s.device_id == device_id)
            .map(|(k, _)| k.clone())
            .collect();
        for k in to_drop {
            if let Some(sub) = subs.remove(&k) {
                sub.cancel_and_abort();
            }
        }
    }

    fn send_archive_drained_to_peer(&self, device_id: &str, epoch: u64) {
        let peers = self.peers.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(peer) = peers.get(device_id) {
            let _ = peer.ctrl_tx.send(HostMsg::ArchiveDrained { epoch });
        }
    }

    fn request_keyframe_internal(&self, device_id: &str, epoch: u64) -> bool {
        let ctrl_tx = {
            let peers = self.peers.lock().unwrap_or_else(|e| e.into_inner());
            let Some(peer) = peers.get(device_id) else {
                return false;
            };
            peer.ctrl_tx.clone()
        };
        let now = Instant::now();
        {
            let mut pli_map = self.pli_states.lock().unwrap_or_else(|e| e.into_inner());
            let state = pli_map.entry(device_id.to_string()).or_default();
            if !state.try_acquire(now) {
                return false;
            }
            self.pli_has_streak.store(true, Ordering::Release);
        }
        ctrl_tx.send(HostMsg::RequestKeyframe { epoch }).is_ok()
    }

    #[inline]
    fn on_device_keyframe_received(&self, device_id: &str) {
        if !self.pli_has_streak.load(Ordering::Acquire) {
            return;
        }
        let mut pli_map = self.pli_states.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(state) = pli_map.get_mut(device_id) {
            state.on_keyframe_received();
        }
        if pli_map.values().all(|s| s.streak == 0) {
            self.pli_has_streak.store(false, Ordering::Release);
        }
    }

    fn clear_pli_state(&self, device_id: &str) {
        let mut pli_map = self.pli_states.lock().unwrap_or_else(|e| e.into_inner());
        pli_map.remove(device_id);
        if pli_map.values().all(|s| s.streak == 0) {
            self.pli_has_streak.store(false, Ordering::Release);
        }
    }

    fn resolve_or_insert_broadcast_paths(&self, device_id: &str) -> Vec<String> {
        let mut paths: Vec<String> = {
            let guard = self
                .announced_broadcasts
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard
                .iter()
                .filter(|(_, dev)| dev.as_str() == device_id)
                .map(|(path, _)| path.clone())
                .collect()
        };
        if paths.is_empty()
            && self
                .paired_devices
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .contains_key(device_id)
        {
            // Recover if MoQ Event::Present arrived before paired_devices.insert during initial bind
            // or if a reconnecting camera announces slightly after control messages:
            // origin.consume().follow(canonical, None) subscribes to both active and future announcements.
            let canonical = moq_broadcast_path(&self.endpoint.id(), device_id);
            self.announced_broadcasts
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(canonical.clone(), device_id.to_string());
            paths.push(canonical);
        }
        paths
    }

    fn wake_or_spawn_device_subscriber(self: &Arc<Self>, device_id: &str, epoch: u64) {
        for path in self.resolve_or_insert_broadcast_paths(device_id) {
            self.spawn_epoch_subscriber(path, device_id.to_string(), epoch);
        }
    }

    fn wake_or_spawn_draining_subscriber(
        self: &Arc<Self>,
        device_id: &str,
        epoch: u64,
        drain_store: Arc<UnifiedSessionStore>,
    ) {
        if drain_store.drain_progress(device_id).track_finished {
            return;
        }
        for path in self.resolve_or_insert_broadcast_paths(device_id) {
            self.spawn_epoch_subscriber_with_store(
                path,
                device_id.to_string(),
                epoch,
                true,
                Arc::clone(&drain_store),
            );
        }
    }
}

#[derive(Clone)]
struct CtrlProtocolHandler {
    shared: Arc<HostShared>,
}

impl std::fmt::Debug for CtrlProtocolHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CtrlProtocolHandler")
            .finish_non_exhaustive()
    }
}

struct InboundHandshakeGuard {
    shared: Arc<HostShared>,
    peer_id: EndpointId,
}

impl InboundHandshakeGuard {
    fn enter(shared: &Arc<HostShared>, peer_id: EndpointId) -> Self {
        *shared
            .inbound_handshaking
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(peer_id)
            .or_insert(0) += 1;
        Self {
            shared: Arc::clone(shared),
            peer_id,
        }
    }
}

impl Drop for InboundHandshakeGuard {
    fn drop(&mut self) {
        let mut map = self
            .shared
            .inbound_handshaking
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(count) = map.get_mut(&self.peer_id) {
            if *count <= 1 {
                map.remove(&self.peer_id);
            } else {
                *count -= 1;
            }
        }
    }
}

impl ProtocolHandler for CtrlProtocolHandler {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        let guard = InboundHandshakeGuard::enter(&self.shared, connection.remote_id());
        if let Err(err) =
            handle_incoming_ctrl_connection(Arc::clone(&self.shared), connection, guard).await
        {
            debug!("ctrl connection ended: {err}");
        }
        Ok(())
    }
}

#[derive(Clone)]
struct MoqProtocolHandler {
    shared: Arc<HostShared>,
}

impl std::fmt::Debug for MoqProtocolHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MoqProtocolHandler").finish_non_exhaustive()
    }
}

impl ProtocolHandler for MoqProtocolHandler {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        let shared = Arc::clone(&self.shared);
        let remote_id = connection.remote_id();
        if !shared.is_trusted_peer(&remote_id) {
            warn!(%remote_id, "rejecting ALPN_MOQ from untrusted EndpointId");
            connection.close(401u32.into(), b"untrusted");
            return Ok(());
        }
        let (_, _, routing) = shared.transport_policy_snapshot();
        if routing == MoqRouting::ForceRelay {
            debug!(%remote_id, "closing direct ALPN_MOQ because ForceRelay is active");
            connection.close(412u32.into(), b"force_relay");
            return Ok(());
        }

        let conn_track = connection.clone();
        let conn_gen = next_conn_gen();
        let session_cancel = CancellationToken::new();
        let session_cancel_reg = session_cancel.clone();
        {
            let mut map = shared.moq_conns.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(old) = map.insert(
                remote_id,
                TrackedMoqConn {
                    conn_gen,
                    conn: conn_track,
                    cancel: session_cancel_reg,
                },
            ) && old.conn_gen != conn_gen
            {
                old.cancel.cancel();
                old.conn.close(2u32.into(), b"superseded_moq");
            }
        }

        let server = moq_net::Server::new()
            .with_subscriber(shared.origin.clone().with_link(origin::Link::Peer));
        let hs_res = tokio::time::timeout(
            MOQ_HANDSHAKE_TIMEOUT,
            server.handshake(moq_net::clock::Instant::now(), IrohSession::new(connection)),
        )
        .await;
        match hs_res {
            Ok(Ok(hs)) => {
                match tokio::time::timeout(
                    MOQ_HANDSHAKE_TIMEOUT,
                    hs.with_peer_node(peer_node_id(&remote_id)).ok(),
                )
                .await
                {
                    Ok(Ok((session, driver))) => {
                        let mut driver_fut = std::pin::pin!(moq_net::clock::run(driver));
                        let mut driver_done = false;
                        tokio::select! {
                            _ = shared.shutdown.cancelled() => {
                                session.abort(moq_net::Error::Session(moq_net::SessionError::Cancel));
                            }
                            _ = session_cancel.cancelled() => {
                                session.abort(moq_net::Error::Session(moq_net::SessionError::Cancel));
                            }
                            _ = &mut driver_fut => {
                                driver_done = true;
                            }
                            _ = session.closed() => {}
                        }
                        if !driver_done {
                            let _ =
                                tokio::time::timeout(Duration::from_millis(200), driver_fut).await;
                        }
                    }
                    Ok(Err(err)) => debug!("ALPN_MOQ accept failed: {err}"),
                    Err(_) => debug!("ALPN_MOQ accept timed out"),
                }
            }
            Ok(Err(err)) => debug!("ALPN_MOQ handshake failed: {err}"),
            Err(_) => debug!("ALPN_MOQ handshake timed out"),
        }

        let mut map = shared.moq_conns.lock().unwrap_or_else(|e| e.into_inner());
        if map.get(&remote_id).is_some_and(|t| t.conn_gen == conn_gen) {
            map.remove(&remote_id);
        }
        Ok(())
    }
}

pub struct LumaHost {
    shared: Arc<HostShared>,
    router: Router,
    relay_link: Arc<Mutex<Option<RelayLinkHandle>>>,
    tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    origin_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl LumaHost {
    pub async fn bind(
        config: LumaHostConfig,
        extra_event_tx: Option<mpsc::Sender<NetHostEvent>>,
    ) -> Result<Self, ClientError> {
        let init_relay_map = resolve_relay_map(
            config.iroh_relay_mode,
            &config.custom_iroh_relay_urls,
            Some(&config.iroh_relay_token),
        )
        .map_err(ClientError::InvalidConfig)?;
        let relay_mode = RelayMode::Custom(init_relay_map.clone());
        let mdns_arg = if config.enable_mdns && !config.loopback_only {
            Some(LUMA_MDNS_SERVICE_NAME)
        } else {
            None
        };
        let bind_port = (config.bind_port > 0).then_some(config.bind_port);
        let (endpoint, mdns) = bind_endpoint(
            config.secret_key.clone(),
            vec![ALPN_CTRL.to_vec(), ALPN_MOQ.to_vec()],
            relay_mode,
            bind_port,
            config.loopback_only,
            mdns_arg,
        )
        .await
        .map_err(ClientError::Transport)?;

        let host_origin_pool = moq_net::cache::Pool::new(
            moq_net::cache::Config::default()
                .with_capacity(Some(HOST_ORIGIN_CACHE_BUDGET_BYTES))
                .with_expiry(Some(HOST_ORIGIN_CACHE_EXPIRY)),
        );
        let mut host_origin_cfg = moq_net::origin::Config::default();
        host_origin_cfg.pool = host_origin_pool;
        let (origin, origin_driver) = moq_net::origin::Producer::new(host_origin_cfg);
        let origin_task = tokio::spawn(async move {
            let _ = moq_net::clock::run(origin_driver).await;
        });

        let (event_tx, _) = broadcast::channel(512);
        let store = Arc::new(UnifiedSessionStore::with_limits(
            &config.session_id,
            1,
            config.hot_ram_budget_bytes,
            DEFAULT_SLAB_SIZE_BYTES,
        ));
        let shutdown = CancellationToken::new();

        let (initial_seq, initial_paired, paired_reset_reason) =
            load_paired_store_file(config.paired_db_path.as_deref());

        let shared = Arc::new(HostShared {
            config: RwLock::new(config.clone()),
            origin: origin.clone(),
            endpoint: endpoint.clone(),
            endpoint_relay_map: Mutex::new(init_relay_map),
            _mdns: mdns,
            active_epoch: AtomicU64::new(1),
            active_mode: AtomicU8::new(MODE_LIVE),
            next_cam_seq: AtomicU64::new(initial_seq),
            next_sub_gen: AtomicU64::new(0),
            next_bind_req_id: AtomicU64::new(1),
            store: RwLock::new(store),
            draining_record_store: RwLock::new(None),
            paired_devices: RwLock::new(initial_paired),
            paired_io_lock: Mutex::new(()),
            paired_persist: Mutex::new(PairedPersistState::default()),
            paired_persist_done: Notify::new(),
            addr_hints: RwLock::new(HashMap::new()),
            unpaired_lan_hints: RwLock::new(HashMap::new()),
            device_consumers: RwLock::new(HashMap::new()),
            track_specs: RwLock::new(HashMap::new()),
            peers: Mutex::new(HashMap::new()),
            inbound_handshaking: Mutex::new(HashMap::new()),
            moq_conns: Mutex::new(HashMap::new()),
            subscribers: Mutex::new(HashMap::new()),
            announced_broadcasts: Mutex::new(HashMap::new()),
            pli_states: Mutex::new(HashMap::new()),
            pli_has_streak: AtomicBool::new(false),
            redial_wakeup: Notify::new(),
            event_tx,
            extra_event_tx,
            rt_handle: tokio::runtime::Handle::current(),
            shutdown: shutdown.clone(),
        });
        if let Some(reason) = paired_reset_reason {
            shared.emit(NetHostEvent::PairedStoreReset { reason });
        }

        let router = Router::builder(endpoint.clone())
            .accept(
                ALPN_CTRL,
                CtrlProtocolHandler {
                    shared: Arc::clone(&shared),
                },
            )
            .accept(
                ALPN_MOQ,
                MoqProtocolHandler {
                    shared: Arc::clone(&shared),
                },
            )
            .spawn();

        let (eff_moq_url, eff_moq_token) = resolve_effective_moq_settings(
            config.iroh_relay_mode,
            &config.moq_relay_url,
            &config.moq_relay_token,
        );
        let relay_handle = if config.iroh_relay_mode != IrohRelayMode::Disabled
            && !eff_moq_url.trim().is_empty()
            && !eff_moq_url.trim().eq_ignore_ascii_case("disabled")
        {
            let link_cfg = RelayLinkConfig::new(
                &eff_moq_url,
                &eff_moq_token,
                moq_namespace_prefix(&endpoint.id()),
            );
            Some(spawn_relay_link(
                link_cfg,
                endpoint.clone(),
                None,
                Some(origin.clone()),
                None,
                shutdown.clone(),
            )?)
        } else {
            None
        };
        let relay_link = Arc::new(Mutex::new(relay_handle));

        let announce_task = spawn_origin_consumer_loop(Arc::clone(&shared));
        let redial_task = spawn_host_redial_supervisor(Arc::clone(&shared));
        let relay_status_task =
            spawn_relay_status_monitor(Arc::clone(&shared), Arc::clone(&relay_link));

        Ok(Self {
            shared,
            router,
            relay_link,
            tasks: Mutex::new(vec![announce_task, redial_task, relay_status_task]),
            origin_task: Mutex::new(Some(origin_task)),
        })
    }

    pub fn endpoint(&self) -> &Endpoint {
        &self.shared.endpoint
    }

    /// Returns this desktop host's own 52-char Base32 device code (for self-bind prevention & diagnostics).
    pub fn host_device_code(&self) -> String {
        encode_device_code(&self.shared.endpoint.id())
    }

    pub fn origin(&self) -> &origin::Producer {
        &self.shared.origin
    }

    pub fn store(&self) -> Arc<UnifiedSessionStore> {
        self.shared.current_store()
    }

    pub fn active_epoch(&self) -> u64 {
        self.shared.active_epoch.load(Ordering::Acquire)
    }

    pub fn active_mode(&self) -> u8 {
        self.shared.active_mode.load(Ordering::Acquire)
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<NetHostEvent> {
        self.shared.event_tx.subscribe()
    }

    /// Injects known direct IP socket addresses for `addr.id` (used by loopback tests and LAN discovery).
    pub fn register_addr_hint(&self, addr: EndpointAddr) {
        let ips: Vec<SocketAddr> = addr.ip_addrs().copied().collect();
        if !ips.is_empty() {
            self.shared
                .addr_hints
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .insert(addr.id, ips);
            self.shared.redial_wakeup.notify_waiters();
        }
    }

    /// Initiates PC-to-Mobile first-time binding using the mobile's 52-char device code.
    ///
    /// Validates the cryptographic Ed25519 code, blocks self-binding & duplicate bindings,
    /// dials the mobile over `ALPN_CTRL` (via domestic `iroh-relay` and/or LAN), waits up to 30s
    /// for mobile user confirmation, and supports instant cancellation via `cancel`.
    pub async fn bind_device_by_code(
        &self,
        raw_code: &str,
        host_name_override: Option<String>,
        cancel: CancellationToken,
    ) -> Result<PersistedPairedDevice, ClientError> {
        let peer_id = parse_device_code(raw_code).map_err(ClientError::InvalidDeviceCode)?;
        if peer_id == self.shared.endpoint.id() {
            return Err(ClientError::InvalidDeviceCode(
                "不能输入当前电脑自身的设备码，请在手机端复制设备码".to_string(),
            ));
        }
        if let Some(existing) = self.shared.find_paired_by_endpoint(&peer_id) {
            return Err(ClientError::InvalidDeviceCode(format!(
                "该手机已绑定为 {} ({})",
                existing.alias, existing.device_id
            )));
        }

        let canonical_peer_code = encode_device_code(&peer_id);
        let request_id = self.shared.next_bind_req_id.fetch_add(1, Ordering::Relaxed);
        let seq = self.shared.next_cam_seq.fetch_add(1, Ordering::Relaxed);
        let provisional_device_id = format!("cam-{}", 1000 + seq);
        let provisional_alias = format!("Cam {seq}");

        let host_name = {
            let cfg = self.shared.config.read().unwrap_or_else(|e| e.into_inner());
            host_name_override
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| cfg.host_name.clone())
        };
        let (
            iroh_relay_mode,
            custom_iroh_relay_urls,
            iroh_relay_token,
            moq_relay_url,
            moq_relay_token,
            moq_routing,
        ) = self.shared.full_transport_policy_snapshot();

        let dial_addr = self.shared.build_peer_dial_addr(peer_id);
        let conn = tokio::select! {
            _ = cancel.cancelled() => return Err(ClientError::BindCancelled),
            _ = self.shared.shutdown.cancelled() => return Err(ClientError::BindCancelled),
            res = tokio::time::timeout(
                Duration::from_secs(12),
                self.shared.endpoint.connect(dial_addr, ALPN_CTRL),
            ) => match res {
                Ok(Ok(c)) => c,
                Ok(Err(e)) => {
                    let reason = format!("无法寻址连接该手机（请确认手机端已启动在线）: {e}");
                    self.shared.emit(NetHostEvent::BindFailed {
                        peer_endpoint_id: canonical_peer_code,
                        reason: reason.clone(),
                    });
                    return Err(ClientError::Transport(reason));
                }
                Err(_) => {
                    let reason = "连接手机超时（请确认手机端在线或网络正常）".to_string();
                    self.shared.emit(NetHostEvent::BindFailed {
                        peer_endpoint_id: canonical_peer_code,
                        reason: reason.clone(),
                    });
                    return Err(ClientError::Transport(reason));
                }
            }
        };

        if conn.remote_id() != peer_id {
            conn.close(401u32.into(), b"peer_id_mismatch");
            return Err(ClientError::Transport("远端公钥校验不匹配".into()));
        }

        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| ClientError::Transport(format!("open_bi ctrl: {e}")))?;

        let req_msg = HostMsg::BindRequest {
            request_id,
            host_name,
            assigned_device_id: provisional_device_id.clone(),
            alias: provisional_alias.clone(),
            host_utc_us: clock_utc_us(),
            iroh_relay_mode,
            custom_iroh_relay_urls,
            iroh_relay_token,
            moq_relay_url,
            moq_relay_token,
            moq_routing,
        };
        write_ctrl_msg(&mut send, &req_msg)
            .await
            .map_err(ClientError::Transport)?;

        let wait_timeout = Duration::from_secs(u64::from(BIND_CONFIRM_TIMEOUT_SECS) + 4);
        let resp_res = tokio::select! {
            _ = cancel.cancelled() => {
                let _ = write_ctrl_msg(&mut send, &HostMsg::Unpair { reason: "cancelled".into() }).await;
                let _ = send.finish();
                conn.close(0u32.into(), b"bind_cancelled");
                return Err(ClientError::BindCancelled);
            }
            _ = self.shared.shutdown.cancelled() => {
                conn.close(0u32.into(), b"shutdown");
                return Err(ClientError::BindCancelled);
            }
            res = tokio::time::timeout(wait_timeout, read_ctrl_msg::<_, ClientMsg>(&mut recv)) => res,
        };

        let msg = match resp_res {
            Ok(Ok(Some(m))) => m,
            Ok(Ok(None)) => {
                let reason = "手机端关闭了绑定连接".to_string();
                self.shared.emit(NetHostEvent::BindFailed {
                    peer_endpoint_id: canonical_peer_code,
                    reason: reason.clone(),
                });
                return Err(ClientError::Transport(reason));
            }
            Ok(Err(err)) => {
                self.shared.emit(NetHostEvent::BindFailed {
                    peer_endpoint_id: canonical_peer_code,
                    reason: err.clone(),
                });
                return Err(ClientError::Transport(err));
            }
            Err(_) => {
                conn.close(408u32.into(), b"bind_timeout");
                let reason = "等待手机端确认超时（30秒）".to_string();
                self.shared.emit(NetHostEvent::BindFailed {
                    peer_endpoint_id: canonical_peer_code,
                    reason: reason.clone(),
                });
                return Err(ClientError::BindRejected(reason));
            }
        };

        let ClientMsg::BindResponse {
            request_id: resp_id,
            accepted,
            reason,
            identity,
        } = msg
        else {
            conn.close(1u32.into(), b"unexpected_bind_resp");
            return Err(ClientError::Transport("收到非预期的绑定响应消息".into()));
        };

        if resp_id != request_id {
            conn.close(1u32.into(), b"bind_req_id_mismatch");
            return Err(ClientError::Transport("绑定请求序号不匹配".into()));
        }

        if !accepted {
            conn.close(0u32.into(), b"bind_rejected");
            let reject_msg = if reason.trim().is_empty() {
                "手机端拒绝了绑定请求".to_string()
            } else {
                reason
            };
            self.shared.emit(NetHostEvent::BindFailed {
                peer_endpoint_id: canonical_peer_code,
                reason: reject_msg.clone(),
            });
            return Err(ClientError::BindRejected(reject_msg));
        }

        let alias = if identity.device_model.trim().is_empty() {
            provisional_alias
        } else {
            format!("{} #{seq}", identity.device_model.trim())
        };
        let entry = PersistedPairedDevice {
            device_id: provisional_device_id.clone(),
            peer_endpoint_id: canonical_peer_code.clone(),
            alias: alias.clone(),
            saved_selection: None,
            active_preset: PRESET_NATIVE_CLEAR.to_string(),
            saved_post: VideoPostParams::native_clear(),
        };
        if let Err((existing_alias, existing_dev_id)) = self
            .shared
            .try_insert_paired_device(&peer_id, entry.clone())
        {
            conn.close(1u32.into(), b"already_paired");
            return Err(ClientError::InvalidDeviceCode(format!(
                "该手机已绑定为 {existing_alias} ({existing_dev_id})"
            )));
        }
        self.shared.record_conn_addr_hints(&conn);
        self.shared
            .unpaired_lan_hints
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&peer_id);
        let persist_shared = Arc::clone(&self.shared);
        let _ = tokio::task::spawn_blocking(move || {
            persist_shared.persist_paired_devices();
        })
        .await;

        self.shared.emit(NetHostEvent::BindSucceeded {
            device_id: provisional_device_id.clone(),
            peer_endpoint_id: canonical_peer_code,
            alias: alias.clone(),
        });

        // Upgrade this exact connection into the live control session with 0 extra round trips!
        let shared_session = Arc::clone(&self.shared);
        tokio::spawn(async move {
            if let Err(err) = run_active_peer_session(
                shared_session,
                conn,
                send,
                recv,
                provisional_device_id,
                alias,
                true,
                true,
                None,
            )
            .await
            {
                debug!("bound peer session ended: {err}");
            }
        });

        Ok(entry)
    }

    pub fn set_device_consumer_flags(&self, device_id: &str, live_on: bool, detect_on: bool) {
        self.shared
            .device_consumers
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(device_id.to_string(), (live_on, detect_on));
        let epoch = self.active_epoch();
        let hw_mode = self.shared.target_hw_mode_for_device(device_id);
        {
            let peers = self.shared.peers.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(peer) = peers.get(device_id) {
                let _ = peer
                    .ctrl_tx
                    .send(HostMsg::SetCaptureState { hw_mode, epoch });
            }
        }
        if hw_mode == MODE_STANDBY {
            self.shared
                .cancel_idle_live_subscribers_for_device(device_id);
        } else {
            self.shared
                .wake_or_spawn_device_subscriber(device_id, epoch);
        }
    }

    pub fn sync_device_consumer_flags(&self, flags: &[(String, bool, bool)]) {
        {
            let mut map = self
                .shared
                .device_consumers
                .write()
                .unwrap_or_else(|e| e.into_inner());
            for (dev_id, live_on, detect_on) in flags {
                map.insert(dev_id.clone(), (*live_on, *detect_on));
            }
        }
        let epoch = self.active_epoch();
        let peer_modes: Vec<(String, u8)> = {
            let peers = self.shared.peers.lock().unwrap_or_else(|e| e.into_inner());
            peers
                .iter()
                .map(|(dev_id, peer)| {
                    let hw_mode = self.shared.target_hw_mode_for_device(dev_id);
                    let _ = peer
                        .ctrl_tx
                        .send(HostMsg::SetCaptureState { hw_mode, epoch });
                    (dev_id.clone(), hw_mode)
                })
                .collect()
        };
        for (dev_id, hw_mode) in peer_modes {
            if hw_mode == MODE_STANDBY {
                self.shared.cancel_idle_live_subscribers_for_device(&dev_id);
            } else {
                self.shared.wake_or_spawn_device_subscriber(&dev_id, epoch);
            }
        }
    }

    pub fn advance_epoch(&self, session_id: impl Into<String>, new_epoch: u64, mode: u8) {
        self.advance_epoch_with_flags(session_id, new_epoch, mode, None);
    }

    pub fn advance_epoch_with_flags(
        &self,
        session_id: impl Into<String>,
        new_epoch: u64,
        mode: u8,
        consumer_flags: Option<&[(String, bool, bool)]>,
    ) {
        if let Some(flags) = consumer_flags {
            let mut map = self
                .shared
                .device_consumers
                .write()
                .unwrap_or_else(|e| e.into_inner());
            for (dev_id, live_on, detect_on) in flags {
                map.insert(dev_id.clone(), (*live_on, *detect_on));
            }
        }

        let prev_epoch = self.shared.active_epoch.load(Ordering::Acquire);
        let prev_mode = self.shared.active_mode.load(Ordering::Acquire);
        let prev_store = self.shared.current_store();
        if prev_mode == MODE_RECORD && mode == MODE_LIVE {
            *self
                .shared
                .draining_record_store
                .write()
                .unwrap_or_else(|e| e.into_inner()) = Some((prev_epoch, prev_store));
        } else if mode == MODE_RECORD {
            *self
                .shared
                .draining_record_store
                .write()
                .unwrap_or_else(|e| e.into_inner()) = None;
        }

        let new_store = Arc::new(UnifiedSessionStore::with_limits(
            session_id,
            new_epoch,
            self.shared.hot_ram_budget_bytes(),
            DEFAULT_SLAB_SIZE_BYTES,
        ));
        *self.shared.store.write().unwrap_or_else(|e| e.into_inner()) = new_store;

        self.shared.active_epoch.store(new_epoch, Ordering::Release);
        self.shared.active_mode.store(mode, Ordering::Release);

        {
            let mut subs = self
                .shared
                .subscribers
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let old_keys: Vec<String> = subs
                .iter()
                .filter(|(_, s)| s.epoch < new_epoch && (!s.is_record || mode == MODE_RECORD))
                .map(|(k, _)| k.clone())
                .collect();
            for k in old_keys {
                if let Some(old) = subs.remove(&k) {
                    old.cancel_and_abort();
                }
            }
        }

        let announced: Vec<(String, String)> = {
            let guard = self
                .shared
                .announced_broadcasts
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.iter().map(|(p, d)| (p.clone(), d.clone())).collect()
        };
        for (path, dev) in announced {
            self.shared.spawn_epoch_subscriber(path, dev, new_epoch);
        }

        let peers = self.shared.peers.lock().unwrap_or_else(|e| e.into_inner());
        for (dev_id, peer) in peers.iter() {
            let hw_mode = self.shared.target_hw_mode_for_device(dev_id);
            let _ = peer.ctrl_tx.send(HostMsg::SetCaptureState {
                hw_mode,
                epoch: new_epoch,
            });
        }
    }

    pub fn set_peer_selection(&self, device_id: &str, selection: MediaSelection) -> bool {
        let persisted = selection.without_transient_focus();
        let updated = {
            let mut guard = self
                .shared
                .paired_devices
                .write()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = guard.get_mut(device_id)
                && entry.saved_selection.as_ref() != Some(&persisted)
            {
                entry.saved_selection = Some(persisted);
                true
            } else {
                false
            }
        };
        if updated {
            self.shared.schedule_persist_paired_devices();
        }
        updated
    }

    pub fn send_media_selection(&self, device_id: &str, selection: MediaSelection) -> bool {
        let sent = {
            let peers = self.shared.peers.lock().unwrap_or_else(|e| e.into_inner());
            peers.get(device_id).is_some_and(|peer| {
                peer.ctrl_tx
                    .send(HostMsg::ApplyMediaSelection(selection.clone()))
                    .is_ok()
            })
        };
        self.set_peer_selection(device_id, selection);
        sent
    }

    /// Atomically updates alias, selection, active preset, and post parameters for all listed peers
    /// and writes `paired_devices.json` at most once when any field actually changed.
    pub fn sync_peers_metadata(
        &self,
        peers: &[(
            String,
            String,
            Option<MediaSelection>,
            String,
            VideoPostParams,
        )],
    ) -> bool {
        let updated = {
            let mut guard = self
                .shared
                .paired_devices
                .write()
                .unwrap_or_else(|e| e.into_inner());
            let mut dirty = false;
            for (device_id, alias, sel, active_preset, post) in peers {
                let Some(entry) = guard.get_mut(device_id) else {
                    continue;
                };
                if entry.alias != *alias {
                    entry.alias = alias.clone();
                    dirty = true;
                }
                if let Some(s) = sel {
                    let clean_sel = s.without_transient_focus();
                    if entry.saved_selection.as_ref() != Some(&clean_sel) {
                        entry.saved_selection = Some(clean_sel);
                        dirty = true;
                    }
                }
                let clamped = post.clamped();
                if entry.active_preset != *active_preset || entry.saved_post != clamped {
                    entry.active_preset = active_preset.clone();
                    entry.saved_post = clamped;
                    dirty = true;
                }
            }
            dirty
        };
        if updated {
            self.shared.schedule_persist_paired_devices();
        }
        updated
    }

    pub fn send_rebalance_exposure(&self, device_id: &str, target_exposure_time_ns: i64) -> bool {
        let peers = self.shared.peers.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(peer) = peers.get(device_id) {
            peer.ctrl_tx
                .send(HostMsg::RebalanceExposure {
                    target_exposure_time_ns,
                })
                .is_ok()
        } else {
            false
        }
    }

    pub fn send_point_focus(
        &self,
        device_id: &str,
        norm_x_x10000: u16,
        norm_y_x10000: u16,
    ) -> bool {
        let peers = self.shared.peers.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(peer) = peers.get(device_id) {
            peer.ctrl_tx
                .send(HostMsg::TriggerPointFocus {
                    norm_x_x10000: norm_x_x10000.min(10_000),
                    norm_y_x10000: norm_y_x10000.min(10_000),
                })
                .is_ok()
        } else {
            false
        }
    }

    pub fn request_keyframe(&self, device_id: &str) -> bool {
        self.shared
            .request_keyframe_internal(device_id, self.active_epoch())
    }

    /// Releases any draining record store & stale draining subscribers for `<= epoch`, then
    /// broadcasts `HostMsg::ArchiveDrained { epoch }` to all connected peers so they immediately
    /// free their finished 512 MiB `retired_record_track` and shrink back to the 4 MiB live pool.
    pub fn notify_archive_drained(&self, epoch: u64) {
        let active_ep = self.shared.active_epoch.load(Ordering::Acquire);
        {
            let mut drain = self
                .shared
                .draining_record_store
                .write()
                .unwrap_or_else(|e| e.into_inner());
            if drain
                .as_ref()
                .is_some_and(|(ep, _)| *ep <= epoch && *ep < active_ep)
            {
                *drain = None;
            }
        }
        {
            let mut subs = self
                .shared
                .subscribers
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let stale_keys: Vec<String> = subs
                .iter()
                .filter(|(_, s)| s.is_record && s.epoch <= epoch && s.epoch < active_ep)
                .map(|(k, _)| k.clone())
                .collect();
            for k in stale_keys {
                if let Some(tracked) = subs.remove(&k) {
                    tracked.cancel_and_abort();
                }
            }
        }
        let peers = self.shared.peers.lock().unwrap_or_else(|e| e.into_inner());
        for peer in peers.values() {
            let _ = peer.ctrl_tx.send(HostMsg::ArchiveDrained { epoch });
        }
    }

    pub fn unpair_peer(&self, device_id: &str, reason: impl Into<String>) -> bool {
        let existed = self.shared.remove_paired_entry(device_id).is_some();
        let peer_opt = self
            .shared
            .peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(device_id);
        self.shared.clear_pli_state(device_id);
        if let Some(peer) = peer_opt {
            peer.alive.store(false, Ordering::Release);
            let _ = peer.ctrl_tx.send(HostMsg::Unpair {
                reason: reason.into(),
            });
            self.shared.emit(NetHostEvent::DeviceDisconnected {
                device_id: device_id.to_string(),
            });
            true
        } else {
            existed
        }
    }

    /// Hot-updates Iroh relay mode / custom URLs / token, MoQ relay URL / token, and routing mode
    /// (`Auto` vs `ForceRelay`), mutating the live `iroh::Endpoint` `RelayMap`, re-attaching the
    /// host MoQ relay link if changed, and pushing the policy live to all connected mobiles.
    pub async fn update_transport_policy(
        &self,
        iroh_relay_mode: IrohRelayMode,
        custom_iroh_relay_urls: Vec<String>,
        iroh_relay_token: String,
        moq_relay_url: String,
        moq_relay_token: String,
        moq_routing: MoqRouting,
    ) -> Result<(), ClientError> {
        let target_relay_map = resolve_relay_map(
            iroh_relay_mode,
            &custom_iroh_relay_urls,
            Some(&iroh_relay_token),
        )
        .map_err(ClientError::InvalidConfig)?;
        crate::relay_link::validate_relay_url(&moq_relay_url)?;
        let (eff_moq_url, eff_moq_token) =
            resolve_effective_moq_settings(iroh_relay_mode, &moq_relay_url, &moq_relay_token);
        crate::relay_link::validate_relay_url(&eff_moq_url)?;
        let eff_iroh_token =
            if iroh_relay_mode != IrohRelayMode::Disabled && iroh_relay_token.trim().is_empty() {
                default_relay_token()
            } else {
                iroh_relay_token.clone()
            };

        let (prev_eff_moq_url, prev_moq_token, _) = self.shared.transport_policy_snapshot();
        let should_attach_moq = iroh_relay_mode != IrohRelayMode::Disabled
            && !eff_moq_url.trim().is_empty()
            && !eff_moq_url.trim().eq_ignore_ascii_case("disabled");
        let has_relay_link = self
            .relay_link
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some();
        if prev_eff_moq_url != eff_moq_url
            || prev_moq_token != eff_moq_token
            || should_attach_moq != has_relay_link
        {
            self.reattach_relay_link(eff_moq_url.clone(), eff_moq_token.clone())
                .await?;
        }
        {
            let mut cfg = self
                .shared
                .config
                .write()
                .unwrap_or_else(|e| e.into_inner());
            cfg.iroh_relay_mode = iroh_relay_mode;
            cfg.custom_iroh_relay_urls = custom_iroh_relay_urls.clone();
            cfg.iroh_relay_token = iroh_relay_token;
            cfg.moq_relay_url = moq_relay_url;
            cfg.moq_relay_token = moq_relay_token;
            cfg.moq_routing = moq_routing;
        }
        let prev_relay_map = self
            .shared
            .endpoint_relay_map
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        apply_endpoint_relay_map(&self.shared.endpoint, &prev_relay_map, &target_relay_map).await;
        *self
            .shared
            .endpoint_relay_map
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = target_relay_map;
        if iroh_relay_mode != IrohRelayMode::Disabled {
            self.shared.redial_wakeup.notify_one();
        }
        if moq_routing == MoqRouting::ForceRelay {
            // Immediately close existing direct cost=1 ALPN_MOQ connections so traffic promotes to cost=10 relay.
            let mut map = self
                .shared
                .moq_conns
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for (_, tracked) in map.drain() {
                tracked.cancel.cancel();
                tracked.conn.close(412u32.into(), b"force_relay");
            }
        }
        let peers = self.shared.peers.lock().unwrap_or_else(|e| e.into_inner());
        for peer in peers.values() {
            let _ = peer.ctrl_tx.send(HostMsg::UpdateTransportPolicy {
                iroh_relay_mode,
                custom_iroh_relay_urls: custom_iroh_relay_urls.clone(),
                iroh_relay_token: eff_iroh_token.clone(),
                moq_relay_url: eff_moq_url.clone(),
                moq_relay_token: eff_moq_token.clone(),
                moq_routing,
            });
        }
        Ok(())
    }

    async fn reattach_relay_link(
        &self,
        moq_relay_url: String,
        moq_relay_token: String,
    ) -> Result<(), ClientError> {
        crate::relay_link::validate_relay_url(&moq_relay_url)?;
        let old = self
            .relay_link
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(handle) = old {
            handle.shutdown().await;
        }
        if moq_relay_url.trim().is_empty() || moq_relay_url.trim().eq_ignore_ascii_case("disabled")
        {
            return Ok(());
        }
        let handle = spawn_relay_link(
            RelayLinkConfig::new(
                moq_relay_url,
                moq_relay_token,
                moq_namespace_prefix(&self.shared.endpoint.id()),
            ),
            self.shared.endpoint.clone(),
            None,
            Some(self.shared.origin.clone()),
            None,
            self.shared.shutdown.clone(),
        )?;
        *self.relay_link.lock().unwrap_or_else(|e| e.into_inner()) = Some(handle);
        Ok(())
    }

    pub async fn shutdown(&self) {
        self.shared.shutdown.cancel();

        // 1. Signal all active peer control & MoQ sessions to drain and close cleanly.
        {
            let mut peers = self.shared.peers.lock().unwrap_or_else(|e| e.into_inner());
            for (_, p) in peers.drain() {
                p.alive.store(false, Ordering::Release);
                p.conn.close(0u32.into(), b"host_shutdown");
            }
        }
        {
            let mut moqs = self
                .shared
                .moq_conns
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for (_, t) in moqs.drain() {
                t.cancel.cancel();
                t.conn.close(0u32.into(), b"host_shutdown");
            }
        }

        // 2. Join background supervisors and track subscribers in deterministic order.
        let sub_tasks: Vec<tokio::task::JoinHandle<()>> = {
            let mut subs = self
                .shared
                .subscribers
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            subs.drain()
                .map(|(_, s)| {
                    s.cancel.cancel();
                    s.task
                })
                .collect()
        };
        for mut task in sub_tasks {
            if tokio::time::timeout(Duration::from_secs(2), &mut task)
                .await
                .is_err()
            {
                task.abort();
                let _ = task.await;
            }
        }

        let worker_tasks: Vec<tokio::task::JoinHandle<()>> = {
            let mut tasks = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
            tasks.drain(..).collect()
        };
        for task in worker_tasks {
            let _ = task.await;
        }

        // 3. Shut down outbound relay link, inbound router handlers, endpoint, and MoQ origin driver.
        let relay = self
            .relay_link
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(h) = relay {
            h.shutdown().await;
        }
        let _ = self.router.shutdown().await;
        self.shared.endpoint.close().await;
        let origin_driver = self
            .origin_task
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(t) = origin_driver {
            t.abort();
            let _ = t.await;
        }

        // 4. Flush any coalesced paired_devices.json persistence before returning.
        loop {
            let mut notified = std::pin::pin!(self.shared.paired_persist_done.notified());
            notified.as_mut().enable();
            let need_schedule = {
                let st = self
                    .shared
                    .paired_persist
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if !st.running && !st.dirty {
                    break;
                }
                st.dirty && !st.running
            };
            if need_schedule {
                self.shared.schedule_persist_paired_devices();
            }
            notified.await;
        }
    }
}

fn spawn_relay_status_monitor(
    shared: Arc<HostShared>,
    relay_link: Arc<Mutex<Option<RelayLinkHandle>>>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(2));
        let mut last_state: Option<(bool, bool, Option<u32>)> = None;
        loop {
            tokio::select! {
                _ = shared.shutdown.cancelled() => break,
                _ = interval.tick() => {
                    let iroh_relay_online = shared.endpoint.addr().relay_urls().next().is_some();
                    let (moq_connected, moq_rtt) = {
                        let guard = relay_link.lock().unwrap_or_else(|e| e.into_inner());
                        match guard.as_ref() {
                            Some(h) => (h.is_connected(), h.rtt_ms()),
                            None => (false, None),
                        }
                    };
                    let cur = (iroh_relay_online, moq_connected, moq_rtt);
                    if last_state != Some(cur) {
                        last_state = Some(cur);
                        shared.emit(NetHostEvent::RelayStatusChanged {
                            iroh_relay_online,
                            moq_relay_connected: moq_connected,
                            moq_relay_rtt_ms: moq_rtt,
                        });
                    }
                }
            }
        }
    })
}

/// Proactive Host-to-Mobile exponential-backoff redial coordinator for all offline paired devices.
fn spawn_host_redial_supervisor(shared: Arc<HostShared>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut next_attempt: HashMap<String, (Instant, Duration)> = HashMap::new();
        loop {
            if shared.shutdown.is_cancelled() {
                break;
            }
            let now = Instant::now();
            let offline_targets: Vec<PersistedPairedDevice> = {
                let paired = shared
                    .paired_devices
                    .read()
                    .unwrap_or_else(|e| e.into_inner());
                let peers = shared.peers.lock().unwrap_or_else(|e| e.into_inner());
                paired
                    .values()
                    .filter(|entry| {
                        !peers
                            .get(&entry.device_id)
                            .is_some_and(|p| p.alive.load(Ordering::Acquire))
                    })
                    .cloned()
                    .collect()
            };

            // Clean up backoff entries for devices that are now connected or unpaired
            next_attempt.retain(|dev_id, _| offline_targets.iter().any(|e| &e.device_id == dev_id));

            for entry in offline_targets {
                let (due_at, cur_backoff) =
                    next_attempt.get(&entry.device_id).copied().unwrap_or((
                        now + Duration::from_millis(1500),
                        Duration::from_millis(750),
                    ));
                if now < due_at {
                    next_attempt
                        .entry(entry.device_id.clone())
                        .or_insert((due_at, cur_backoff));
                    continue;
                }
                let next_bo = (cur_backoff * 2).min(Duration::from_secs(15));
                next_attempt.insert(
                    entry.device_id.clone(),
                    (now + jitter_duration(cur_backoff), next_bo),
                );

                let Ok(peer_id) = parse_device_code(&entry.peer_endpoint_id) else {
                    continue;
                };
                let shared_dial = Arc::clone(&shared);
                tokio::spawn(async move {
                    let _ = dial_paired_mobile_once(shared_dial, entry, peer_id).await;
                });
            }

            tokio::select! {
                _ = shared.shutdown.cancelled() => break,
                _ = shared.redial_wakeup.notified() => {
                    next_attempt.clear();
                }
                _ = tokio::time::sleep(Duration::from_millis(750)) => {}
            }
        }
    })
}

async fn dial_paired_mobile_once(
    shared: Arc<HostShared>,
    entry: PersistedPairedDevice,
    peer_id: EndpointId,
) -> Result<(), String> {
    if shared
        .inbound_handshaking
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .contains_key(&peer_id)
    {
        return Ok(());
    }
    if shared
        .peers
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&entry.device_id)
        .is_some_and(|p| p.alive.load(Ordering::Acquire))
    {
        return Ok(());
    }

    let dial_addr = shared.build_peer_dial_addr(peer_id);
    let conn = tokio::time::timeout(
        Duration::from_secs(6),
        shared.endpoint.connect(dial_addr, ALPN_CTRL),
    )
    .await
    .map_err(|_| "outbound Hello dial timed out".to_string())?
    .map_err(|e| format!("outbound Hello dial: {e}"))?;

    if conn.remote_id() != peer_id {
        conn.close(401u32.into(), b"peer_id_mismatch");
        return Err("peer_id mismatch".into());
    }

    let (mut send, mut recv) = tokio::time::timeout(Duration::from_secs(5), conn.open_bi())
        .await
        .map_err(|_| "open_bi timed out".to_string())?
        .map_err(|e| format!("open_bi: {e}"))?;

    let (
        iroh_relay_mode,
        custom_iroh_relay_urls,
        iroh_relay_token,
        moq_relay_url,
        moq_relay_token,
        moq_routing,
    ) = shared.full_transport_policy_snapshot();
    let hello = HostMsg::Hello {
        protocol_version: 1,
        alias: entry.alias.clone(),
        host_utc_us: clock_utc_us(),
        iroh_relay_mode,
        custom_iroh_relay_urls,
        iroh_relay_token,
        moq_relay_url,
        moq_relay_token,
        moq_routing,
    };
    write_ctrl_msg(&mut send, &hello).await?;

    let Some(ack) = tokio::time::timeout(
        Duration::from_secs(5),
        read_ctrl_msg::<_, ClientMsg>(&mut recv),
    )
    .await
    .map_err(|_| "read HelloAck timed out".to_string())??
    else {
        return Err("closed before HelloAck".into());
    };

    match ack {
        ClientMsg::HelloAck {
            accepted: true,
            assigned_device_id: _,
            reason: _,
        } => {
            shared.record_conn_addr_hints(&conn);
            run_active_peer_session(
                shared,
                conn,
                send,
                recv,
                entry.device_id,
                entry.alias,
                true,
                false,
                None,
            )
            .await
        }
        ClientMsg::HelloAck {
            accepted: false,
            reason,
            ..
        } if reason == "untrusted_host" => {
            // Cryptographically authenticated mobile explicitly told us it unpaired locally while offline!
            conn.close(0u32.into(), b"mobile_unpaired");
            if shared.remove_paired_entry(&entry.device_id).is_some() {
                shared.emit(NetHostEvent::PeerUnpaired {
                    device_id: entry.device_id,
                    reason: "采集端已解除绑定".to_string(),
                });
            }
            Ok(())
        }
        _ => {
            conn.close(1u32.into(), b"hello_rejected");
            Err("outbound Hello rejected".into())
        }
    }
}

fn spawn_origin_consumer_loop(shared: Arc<HostShared>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let expected_host_ns = host_namespace(&shared.endpoint.id());
        let mut announced = shared.origin.consume().announced();
        loop {
            let ev = tokio::select! {
                _ = shared.shutdown.cancelled() => break,
                next = announced.next() => match next {
                    Some(ev) => ev,
                    None => break,
                }
            };
            match ev {
                moq_net::announce::Event::Present(announce) => {
                    let path_str = announce
                        .prefix
                        .to_string()
                        .trim_start_matches('/')
                        .to_string();
                    let Some(device_id) = extract_device_id_from_path(&path_str, &expected_host_ns)
                    else {
                        debug!(path = %path_str, "ignoring MoQ broadcast outside host namespace");
                        continue;
                    };
                    let is_paired = shared
                        .paired_devices
                        .read()
                        .unwrap_or_else(|e| e.into_inner())
                        .contains_key(&device_id);
                    if !is_paired {
                        warn!(path = %path_str, %device_id, "ignoring MoQ broadcast for unpaired device_id");
                        continue;
                    }
                    shared
                        .announced_broadcasts
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert(path_str.clone(), device_id.clone());
                    let active_ep = shared.active_epoch.load(Ordering::Acquire);
                    let draining_opt = shared
                        .draining_record_store
                        .read()
                        .unwrap_or_else(|e| e.into_inner())
                        .clone();
                    if let Some((drain_ep, drain_store)) = draining_opt
                        && drain_ep < active_ep
                        && !drain_store.drain_progress(&device_id).track_finished
                    {
                        shared.spawn_epoch_subscriber_with_store(
                            path_str.clone(),
                            device_id.clone(),
                            drain_ep,
                            true,
                            drain_store,
                        );
                    }
                    shared.spawn_epoch_subscriber(path_str, device_id, active_ep);
                }
                moq_net::announce::Event::Absent(announce) => {
                    let path_str = announce
                        .prefix
                        .to_string()
                        .trim_start_matches('/')
                        .to_string();
                    shared
                        .announced_broadcasts
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&path_str);
                    let mut subs = shared.subscribers.lock().unwrap_or_else(|e| e.into_inner());
                    let prefix_match = format!("{path_str}#");
                    let to_drop: Vec<String> = subs
                        .keys()
                        .filter(|k| k.starts_with(&prefix_match))
                        .cloned()
                        .collect();
                    for k in to_drop {
                        if let Some(sub) = subs.remove(&k) {
                            sub.cancel_and_abort();
                        }
                    }
                }
                _ => {}
            }
        }
    })
}

fn apply_track_finish_hint(store: &UnifiedSessionStore, device_id: &str, total_groups: u32) {
    // Only mark track_finished immediately when there are 0 groups to drain;
    // otherwise let MoQ stream EOF mark completion after all backfill groups land.
    let finished_hint = (total_groups == 0).then_some(true);
    store.set_track_progress_hint(device_id, Some(total_groups), finished_hint);
}

fn handle_track_finish_msg(
    shared: &Arc<HostShared>,
    device_id: &str,
    epoch: u64,
    total_groups: u32,
) {
    let active_ep = shared.active_epoch.load(Ordering::Acquire);
    let (target_store, is_draining) = if epoch == active_ep {
        (Some(shared.current_store()), false)
    } else {
        let drain = shared
            .draining_record_store
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .filter(|(ep, _)| *ep == epoch)
            .map(|(_, st)| Arc::clone(st));
        (drain, true)
    };
    if let Some(st) = target_store {
        apply_track_finish_hint(&st, device_id, total_groups);
        let progress = st.drain_progress(device_id);
        let already_drained = total_groups == 0
            || (progress.track_finished && progress.received_groups >= total_groups);
        if already_drained {
            shared.send_archive_drained_to_peer(device_id, epoch);
            shared.emit(NetHostEvent::SessionWriteAdvanced {
                session_id: st.session_id().to_string(),
                epoch,
                device_id: device_id.to_string(),
                progress,
            });
        } else if is_draining {
            shared.wake_or_spawn_draining_subscriber(device_id, epoch, st);
        }
    } else if total_groups == 0 || epoch < active_ep {
        // Obsolete retired recording whose host-side archive already finished/rolled over:
        // acknowledge immediately so the mobile releases its 512 MiB RAM buffer without a 90s stall.
        shared.send_archive_drained_to_peer(device_id, epoch);
    }
}

fn extract_device_id_from_path(path: &str, expected_host_ns: &str) -> Option<String> {
    let mut parts = path.trim_start_matches('/').split('/');
    if parts.next() != Some("luma")
        || parts.next() != Some(expected_host_ns)
        || parts.next() != Some("cam")
    {
        return None;
    }
    let device_id = parts.next().filter(|s| !s.is_empty())?;
    parts.next().is_none().then(|| device_id.to_string())
}

struct SubscriberCleanupGuard {
    shared: Arc<HostShared>,
    key: String,
    sub_gen: u64,
}

impl Drop for SubscriberCleanupGuard {
    fn drop(&mut self) {
        let mut subs = self
            .shared
            .subscribers
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if subs
            .get(&self.key)
            .is_some_and(|tracked| tracked.sub_gen == self.sub_gen)
        {
            subs.remove(&self.key);
        }
    }
}

struct TrackSubscriberParams {
    shared: Arc<HostShared>,
    broadcast_path: String,
    device_id: String,
    epoch: u64,
    is_record: bool,
    track_store: Arc<UnifiedSessionStore>,
    sub_gen: u64,
    live_watermark: Arc<AtomicU64>,
    wakeup: Arc<Notify>,
    sub_cancel: CancellationToken,
}

async fn run_track_subscriber(params: TrackSubscriberParams) {
    let TrackSubscriberParams {
        shared,
        broadcast_path,
        device_id,
        epoch,
        is_record,
        track_store,
        sub_gen,
        live_watermark: max_live_frame_id,
        wakeup,
        sub_cancel,
    } = params;
    let key = format!("{broadcast_path}#e{epoch}");
    let _cleanup = SubscriberCleanupGuard {
        shared: Arc::clone(&shared),
        key,
        sub_gen,
    };

    let Ok(mut following) = shared
        .origin
        .consume()
        .follow(broadcast_path.as_str(), None)
    else {
        return;
    };

    // Owned directly inside `run_track_subscriber` (zero detached `tokio::spawn`!):
    // dropping or aborting `run_track_subscriber` synchronously drops `active_fut` and its
    // inner `group_tasks: JoinSet`, making zombie duplicate video subscribers impossible.
    type InnerLoopFut = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>;
    let mut active_fut: Option<InnerLoopFut> = None;
    let mut current_broadcast: Option<moq_net::broadcast::Consumer> = None;

    let make_inner = |shared: &Arc<HostShared>,
                      broadcast: moq_net::broadcast::Consumer,
                      broadcast_path: &str,
                      device_id: &str,
                      track_store: &Arc<UnifiedSessionStore>,
                      wakeup: &Arc<Notify>,
                      max_live_frame_id: &Arc<AtomicU64>,
                      sub_cancel: &CancellationToken|
     -> InnerLoopFut {
        Box::pin(run_broadcast_track_loop(
            Arc::clone(shared),
            broadcast,
            broadcast_path.to_string(),
            device_id.to_string(),
            epoch,
            is_record,
            Arc::clone(track_store),
            Arc::clone(wakeup),
            Arc::clone(max_live_frame_id),
            sub_cancel.child_token(),
        ))
    };

    loop {
        if sub_cancel.is_cancelled() || shared.is_epoch_preempted(epoch, is_record) {
            break;
        }
        if !is_record && shared.target_hw_mode_for_device(&device_id) == MODE_STANDBY {
            break;
        }

        enum Step {
            Available(Option<moq_net::broadcast::Consumer>),
            TaskEnded,
        }

        let step = tokio::select! {
            _ = sub_cancel.cancelled() => break,
            res = kio::wait(|w| following.poll_available(w)) => match res {
                Ok(b) => Step::Available(b),
                Err(err) => {
                    debug!(%broadcast_path, "following broadcast ended: {err}");
                    break;
                }
            },
            _ = async {
                match active_fut.as_mut() {
                    Some(fut) => fut.as_mut().await,
                    None => std::future::pending::<()>().await,
                }
            } => Step::TaskEnded,
        };

        match step {
            Step::Available(next_broadcast) => {
                active_fut = None;
                current_broadcast = next_broadcast.clone();
                if let Some(broadcast) = next_broadcast {
                    active_fut = Some(make_inner(
                        &shared,
                        broadcast,
                        &broadcast_path,
                        &device_id,
                        &track_store,
                        &wakeup,
                        &max_live_frame_id,
                        &sub_cancel,
                    ));
                }
            }
            Step::TaskEnded => {
                active_fut = None;
                if sub_cancel.is_cancelled() || shared.is_epoch_preempted(epoch, is_record) {
                    break;
                }
                if is_record && track_store.drain_progress(&device_id).track_finished {
                    break;
                }
                if !is_record && shared.target_hw_mode_for_device(&device_id) == MODE_STANDBY {
                    break;
                }
                tokio::select! {
                    _ = sub_cancel.cancelled() => break,
                    _ = wakeup.notified() => {}
                    _ = tokio::time::sleep(Duration::from_millis(150)) => {}
                }
                let reusable = current_broadcast
                    .as_ref()
                    .filter(|b| !b.is_closed())
                    .cloned();
                let next_b = match reusable {
                    Some(b) => Some(b),
                    None => shared
                        .origin
                        .consume()
                        .request(broadcast_path.as_str(), None)
                        .await
                        .ok()
                        .filter(|b| !b.is_closed()),
                };
                if let Some(broadcast) = next_b {
                    warn!(
                        %device_id,
                        %broadcast_path,
                        epoch,
                        "re-subscribing video track after inner loop exit"
                    );
                    current_broadcast = Some(broadcast.clone());
                    active_fut = Some(make_inner(
                        &shared,
                        broadcast,
                        &broadcast_path,
                        &device_id,
                        &track_store,
                        &wakeup,
                        &max_live_frame_id,
                        &sub_cancel,
                    ));
                }
            }
        }
    }

    drop(active_fut);
}

#[allow(clippy::too_many_arguments)]
async fn run_broadcast_track_loop(
    shared: Arc<HostShared>,
    broadcast: moq_net::broadcast::Consumer,
    broadcast_path: String,
    device_id: String,
    epoch: u64,
    is_record: bool,
    track_store: Arc<UnifiedSessionStore>,
    wakeup: Arc<Notify>,
    max_live_frame_id: Arc<AtomicU64>,
    loop_cancel: CancellationToken,
) {
    let track_name = format!("video_e{epoch}");
    let mut backoff = Duration::from_millis(50);

    let mut subscriber = loop {
        if loop_cancel.is_cancelled() || shared.is_epoch_preempted(epoch, is_record) {
            return;
        }
        if !is_record && shared.target_hw_mode_for_device(&device_id) == MODE_STANDBY {
            return;
        }
        let track = match broadcast.track(&track_name) {
            Ok(t) => t,
            Err(err) => {
                debug!(%broadcast_path, %track_name, "open video track retry: {err}");
                tokio::select! {
                    _ = loop_cancel.cancelled() => return,
                    _ = wakeup.notified() => { backoff = Duration::from_millis(50); }
                    _ = tokio::time::sleep(backoff) => {
                        backoff = (backoff * 2).min(Duration::from_millis(300));
                    }
                }
                continue;
            }
        };

        let sub_pref = if is_record {
            dual_mode_record_subscription(0)
        } else {
            live_subscription()
        };
        let sub_res = tokio::select! {
            _ = loop_cancel.cancelled() => return,
            res = track.subscribe(sub_pref) => res,
        };
        match sub_res {
            Ok(s) => break s,
            Err(err) => {
                debug!(%broadcast_path, %track_name, "subscribe retry (waiting for mobile track): {err}");
                tokio::select! {
                    _ = loop_cancel.cancelled() => return,
                    _ = wakeup.notified() => { backoff = Duration::from_millis(50); }
                    _ = tokio::time::sleep(backoff) => {
                        backoff = (backoff * 2).min(Duration::from_millis(300));
                    }
                }
            }
        }
    };

    info!(%broadcast_path, %track_name, %device_id, "subscribed to mobile video track");
    if !is_record && shared.active_mode.load(Ordering::Acquire) == MODE_RECORD {
        let _ = subscriber.update(dual_mode_record_subscription(0));
    }

    let last_progress_emit_ms = Arc::new(AtomicU64::new(0));
    let now_init_ms = (clock_mono_us() / 1000).max(0) as u64;
    let last_frame_rx_ms = Arc::new(AtomicU64::new(now_init_ms));
    let live_group_aborts: Arc<Mutex<VecDeque<(u64, tokio::task::AbortHandle)>>> =
        Arc::new(Mutex::new(VecDeque::with_capacity(4)));
    let mut group_tasks = tokio::task::JoinSet::new();
    let mut stall_tick = tokio::time::interval(Duration::from_secs(1));
    stall_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut drain_on_exit = false;

    loop {
        if loop_cancel.is_cancelled() || shared.is_epoch_preempted(epoch, is_record) {
            break;
        }
        if !is_record && shared.target_hw_mode_for_device(&device_id) == MODE_STANDBY {
            break;
        }
        let group_res = tokio::select! {
            _ = loop_cancel.cancelled() => break,
            Some(_) = group_tasks.join_next(), if !group_tasks.is_empty() => continue,
            _ = stall_tick.tick(), if !is_record => {
                if shared.target_hw_mode_for_device(&device_id) == MODE_LIVE {
                    let now_ms = (clock_mono_us() / 1000).max(0) as u64;
                    let last_ms = last_frame_rx_ms.load(Ordering::Relaxed);
                    if now_ms.saturating_sub(last_ms) >= LIVE_RX_STALL_KEYFRAME_MS
                        && shared.request_keyframe_internal(&device_id, epoch)
                    {
                        warn!(%device_id, epoch, "live video stream stalled >=3s; requesting keyframe");
                    }
                }
                continue;
            }
            res = kio::wait(|w| subscriber.poll_recv_group(w)) => res,
        };
        let mut group = match group_res {
            Ok(Some(g)) => g,
            Ok(None) => {
                drain_on_exit = true;
                break;
            }
            Err(err) => {
                warn!(%device_id, %track_name, "subscriber group ended with error: {err}");
                break;
            }
        };
        let group_key = group.start;
        let is_live_only = !is_record && shared.active_mode.load(Ordering::Acquire) != MODE_RECORD;
        if is_live_only {
            let mut aborts = live_group_aborts.lock().unwrap_or_else(|e| e.into_inner());
            aborts.retain(|(_, h)| !h.is_finished());
            while aborts.len() >= MAX_LIVE_OPEN_GROUPS {
                if let Some((_, old_h)) = aborts.pop_front() {
                    old_h.abort();
                }
            }
        }

        let shared_g = Arc::clone(&shared);
        let store_g = Arc::clone(&track_store);
        let device_id_g = device_id.clone();
        let max_live_g = Arc::clone(&max_live_frame_id);
        let last_prog_g = Arc::clone(&last_progress_emit_ms);
        let last_rx_g = Arc::clone(&last_frame_rx_ms);
        let aborts_g = Arc::clone(&live_group_aborts);
        let cancel_g = loop_cancel.clone();

        let abort_handle = group_tasks.spawn(async move {
            let mut first_frame = true;
            loop {
                if cancel_g.is_cancelled() || shared_g.is_epoch_preempted(epoch, is_record) {
                    break;
                }
                let frame_opt = tokio::select! {
                    _ = cancel_g.cancelled() => None,
                    res = group.read_frame() => match res {
                        Ok(f) => f,
                        Err(err) => {
                            debug!(device_id = %device_id_g, group_key, "read_frame ended: {err}");
                            None
                        }
                    }
                };
                let Some(frame) = frame_opt else {
                    break;
                };

                if cancel_g.is_cancelled() || shared_g.is_epoch_preempted(epoch, is_record) {
                    break;
                }
                let rx_now_ms = (clock_mono_us() / 1000).max(0) as u64;
                last_rx_g.store(rx_now_ms, Ordering::Relaxed);

                // O(1) zero-copy LMF1 header decode + Bytes::slice(24..)!
                let Ok((hdr, annexb)) = Lmf1Header::unpack_frame(&frame.payload) else {
                    continue;
                };
                let is_keyframe = (hdr.flags as u32 & crate::protocol::FLAG_KEYFRAME) != 0;
                if is_keyframe {
                    shared_g.on_device_keyframe_received(&device_id_g);
                }

                let should_store =
                    is_record || shared_g.active_mode.load(Ordering::Acquire) == MODE_RECORD;
                if first_frame {
                    first_frame = false;
                    // In MODE_LIVE, as soon as the newer group's IDR arrives, abort every older
                    // in-flight group so dropping its `group::Consumer` sends QUIC `STOP_SENDING` immediately.
                    if !should_store {
                        let mut aborts = aborts_g.lock().unwrap_or_else(|e| e.into_inner());
                        aborts.retain(|(k, h)| {
                            if *k < group_key {
                                h.abort();
                                false
                            } else {
                                !h.is_finished()
                            }
                        });
                    }
                }

                let Ok(hdr_color_spec) = hdr.color_spec() else {
                    continue;
                };
                let is_active_epoch = epoch == shared_g.active_epoch.load(Ordering::Acquire);
                let shared_active_spec = if is_active_epoch {
                    shared_g
                        .track_specs
                        .read()
                        .unwrap_or_else(|e| e.into_inner())
                        .get(&device_id_g)
                        .copied()
                } else {
                    None
                };
                let store_spec = if should_store {
                    store_g.track_spec(&device_id_g)
                } else {
                    None
                };
                let (spec, spec_override) =
                    resolve_subscriber_track_spec(is_active_epoch, shared_active_spec, store_spec);

                if !should_store {
                    // MODE_LIVE zero-store fast path: lock-free monotonic `frame_id` watermark
                    // prevents any duplicate or late out-of-order frame across route handovers.
                    if let Some(s) = spec
                        && advance_live_frame_watermark(&max_live_g, hdr.frame_id, is_keyframe)
                        && is_active_epoch
                    {
                        shared_g.emit(NetHostEvent::LiveFrameArrived {
                            device_id: device_id_g.clone(),
                            spec: TrackSpec {
                                color_spec: hdr_color_spec,
                                ..s
                            },
                            frame_id: hdr.frame_id,
                            is_keyframe,
                            capture_utc_us: hdr.capture_utc_us,
                            annexb,
                        });
                    }
                    continue;
                }

                let store = &store_g;
                let pts_us = (hdr.frame_id as i64) * (1_000_000 / hdr.nominal_fps.max(1) as i64);

                let store_spec_override = spec_override
                    .map(|s| TrackSpec {
                        color_spec: hdr_color_spec,
                        ..s
                    })
                    .or_else(|| {
                        store_spec
                            .filter(|st| st.color_spec != hdr_color_spec)
                            .map(|st| TrackSpec {
                                color_spec: hdr_color_spec,
                                ..st
                            })
                    });

                if let Ok((_meta, inserted, progress)) = store.append_frame_with_status(
                    IngestFrame {
                        device_id: &device_id_g,
                        group_key,
                        frame_id: hdr.frame_id,
                        gop_idr_frame_id: hdr.gop_idr_frame_id,
                        pts_us,
                        capture_utc_us: hdr.capture_utc_us,
                        flags: hdr.flags as u32,
                        annexb_bytes: &annexb,
                    },
                    store_spec_override,
                ) {
                    if !inserted {
                        continue;
                    }
                    if let Some(s) = spec
                        && advance_live_frame_watermark(&max_live_g, hdr.frame_id, is_keyframe)
                        && epoch == shared_g.active_epoch.load(Ordering::Acquire)
                    {
                        shared_g.emit(NetHostEvent::LiveFrameArrived {
                            device_id: device_id_g.clone(),
                            spec: TrackSpec {
                                color_spec: hdr_color_spec,
                                ..s
                            },
                            frame_id: hdr.frame_id,
                            is_keyframe,
                            capture_utc_us: hdr.capture_utc_us,
                            annexb,
                        });
                    }
                    // Emit SessionWriteAdvanced on keyframes or at most 10 Hz (cuts 240fps event flood >95%).
                    let now_ms = (clock_mono_us() / 1000).max(0) as u64;
                    let prev_ms = last_prog_g.load(Ordering::Relaxed);
                    if is_keyframe || now_ms.saturating_sub(prev_ms) >= 100 {
                        last_prog_g.store(now_ms, Ordering::Relaxed);
                        shared_g.emit(NetHostEvent::SessionWriteAdvanced {
                            session_id: store.session_id().to_string(),
                            epoch,
                            device_id: device_id_g.clone(),
                            progress,
                        });
                    }
                }
            }
        });
        if is_live_only {
            live_group_aborts
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push_back((group_key, abort_handle));
        }
    }
    if drain_on_exit {
        while !group_tasks.is_empty() {
            tokio::select! {
                _ = loop_cancel.cancelled() => break,
                _ = group_tasks.join_next() => {}
            }
        }
    }
    group_tasks.abort_all();
    // Drop the MoQ subscriber before sending `ArchiveDrained` so the publisher releases
    // its subscription demand and immediately frees the retired record RAM pool.
    drop(subscriber);
    if drain_on_exit
        && is_record
        && !loop_cancel.is_cancelled()
        && !shared.is_epoch_preempted(epoch, is_record)
    {
        track_store.set_track_progress_hint(&device_id, None, Some(true));
        let progress = track_store.drain_progress(&device_id);
        shared.send_archive_drained_to_peer(&device_id, epoch);
        shared.emit(NetHostEvent::SessionWriteAdvanced {
            session_id: track_store.session_id().to_string(),
            epoch,
            device_id: device_id.clone(),
            progress,
        });
    }
}

async fn handle_incoming_ctrl_connection(
    shared: Arc<HostShared>,
    conn: Connection,
    handshake_guard: InboundHandshakeGuard,
) -> Result<(), String> {
    let remote_id = conn.remote_id();
    let (mut send, mut recv) = tokio::time::timeout(Duration::from_secs(8), conn.accept_bi())
        .await
        .map_err(|_| "accept_bi timed out".to_string())?
        .map_err(|e| format!("accept_bi ctrl: {e}"))?;

    let Some(first_msg) = tokio::time::timeout(
        Duration::from_secs(8),
        read_ctrl_msg::<_, ClientMsg>(&mut recv),
    )
    .await
    .map_err(|_| "read first ClientMsg timed out".to_string())??
    else {
        return Err("ctrl closed before Hello".to_string());
    };

    let (
        iroh_relay_mode,
        custom_iroh_relay_urls,
        iroh_relay_token,
        moq_relay_url,
        moq_relay_token,
        moq_routing,
    ) = shared.full_transport_policy_snapshot();
    match first_msg {
        ClientMsg::Hello {
            protocol_version,
            assigned_device_id,
            identity: _,
        } => {
            if protocol_version != 1 {
                let ack = HostMsg::HelloAck {
                    accepted: false,
                    alias: String::new(),
                    host_utc_us: clock_utc_us(),
                    iroh_relay_mode,
                    custom_iroh_relay_urls,
                    iroh_relay_token,
                    moq_relay_url,
                    moq_relay_token,
                    moq_routing,
                };
                let _ = write_ctrl_msg(&mut send, &ack).await;
                return Err(format!("unsupported protocol_version {protocol_version}"));
            }
            match shared.verify_hello(&remote_id, &assigned_device_id) {
                Ok((verified_device_id, alias)) => {
                    shared.record_conn_addr_hints(&conn);
                    let ack = HostMsg::HelloAck {
                        accepted: true,
                        alias: alias.clone(),
                        host_utc_us: clock_utc_us(),
                        iroh_relay_mode,
                        custom_iroh_relay_urls,
                        iroh_relay_token,
                        moq_relay_url,
                        moq_relay_token,
                        moq_routing,
                    };
                    write_ctrl_msg(&mut send, &ack).await?;
                    run_active_peer_session(
                        shared,
                        conn,
                        send,
                        recv,
                        verified_device_id,
                        alias,
                        false,
                        false,
                        Some(handshake_guard),
                    )
                    .await
                }
                Err(reason) => {
                    shared.record_unpaired_lan_hint(&conn);
                    let ack = HostMsg::HelloAck {
                        accepted: false,
                        alias: String::new(),
                        host_utc_us: clock_utc_us(),
                        iroh_relay_mode,
                        custom_iroh_relay_urls,
                        iroh_relay_token,
                        moq_relay_url,
                        moq_relay_token,
                        moq_routing,
                    };
                    if write_ctrl_msg(&mut send, &ack).await.is_ok() {
                        let _ = send.finish();
                        let _ = tokio::time::timeout(Duration::from_millis(500), async {
                            tokio::select! {
                                _ = send.stopped() => {}
                                _ = conn.closed() => {}
                            }
                        })
                        .await;
                    }
                    Err(reason)
                }
            }
        }
        ClientMsg::LanPresence => {
            shared.record_unpaired_lan_hint(&conn);
            let _ = send.finish();
            let _ = tokio::time::timeout(Duration::from_millis(500), async {
                tokio::select! {
                    _ = send.stopped() => {}
                    _ = conn.closed() => {}
                }
            })
            .await;
            Ok(())
        }
        _ => {
            conn.close(403u32.into(), b"host_initiates_bind_only");
            Err("expected Hello from paired mobile (binding is strictly PC-initiated)".to_string())
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_active_peer_session(
    shared: Arc<HostShared>,
    conn: Connection,
    mut send: iroh::endpoint::SendStream,
    mut recv: iroh::endpoint::RecvStream,
    device_id: String,
    alias: String,
    is_outbound: bool,
    initially_confirmed: bool,
    handshake_guard: Option<InboundHandshakeGuard>,
) -> Result<(), String> {
    let remote_id = conn.remote_id();
    let conn_gen = next_conn_gen();
    let alive = Arc::new(AtomicBool::new(true));

    // Atomic admission + time-window-free glare tie-breaker inside a single critical section:
    // 1. Re-check `!shutdown` and `is_trusted_device` so an Unpair/Shutdown triggered while
    //    `Hello`/`HelloAck` was in flight never creates a ghost active session (TOCTOU fix).
    // 2. Mobile outbound (`!is_outbound` on Host) ALWAYS wins over simultaneous host outbound
    //    (`is_outbound` on Host), keeping steady-state client connections strictly on mobile.
    let (old_peer_opt, peer_ctrl_tx, mut ctrl_rx) = {
        let mut peers = shared.peers.lock().unwrap_or_else(|e| e.into_inner());
        if shared.shutdown.is_cancelled() {
            conn.close(0u32.into(), b"host_shutdown");
            return Ok(());
        }
        if !initially_confirmed && !shared.is_trusted_device(&device_id, &remote_id) {
            debug!(%device_id, %remote_id, "aborting in-flight peer session after concurrent unpair");
            conn.close(2u32.into(), b"unpaired");
            return Ok(());
        }
        if !initially_confirmed
            && is_outbound
            && let Some(existing) = peers.get(&device_id)
            && existing.alive.load(Ordering::Acquire)
            && !existing.is_outbound
            && existing.conn_gen != conn_gen
        {
            debug!(%device_id, "closing host outbound control connection in favor of mobile outbound dial");
            conn.close(3u32.into(), b"glare");
            return Ok(());
        }

        let (ctrl_tx, ctrl_rx) = mpsc::unbounded_channel::<HostMsg>();
        let reply_tx = ctrl_tx.clone();
        let old = peers.insert(
            device_id.clone(),
            PeerHandle {
                conn_gen,
                ctrl_tx,
                conn: conn.clone(),
                established_at: Instant::now(),
                is_outbound,
                alive: Arc::clone(&alive),
            },
        );
        (old, reply_tx, ctrl_rx)
    };
    // Peer is now registered in `shared.peers` (alive = true); release the inbound handshake guard
    // before the session runs so an eventual disconnect can redial immediately without self-blocking.
    drop(handshake_guard);
    shared.clear_pli_state(&device_id);

    let superseded_prior = old_peer_opt.is_some();
    let rapid_path_upgrade = old_peer_opt.as_ref().is_some_and(|old| {
        (old.is_outbound && !is_outbound) || old.established_at.elapsed() < Duration::from_secs(4)
    });
    if let Some(old_peer) = old_peer_opt {
        old_peer.alive.store(false, Ordering::Release);
        let old_remote = old_peer.conn.remote_id();
        if old_peer.conn_gen != conn_gen {
            old_peer.conn.close(2u32.into(), b"superseded");
        }
        if old_remote != remote_id
            && let Some(tracked) = shared
                .moq_conns
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&old_remote)
        {
            tracked.cancel.cancel();
            tracked.conn.close(2u32.into(), b"superseded");
        }
    }

    if shared.active_mode.load(Ordering::Acquire) == MODE_LIVE {
        {
            let subs = shared.subscribers.lock().unwrap_or_else(|e| e.into_inner());
            for s in subs.values() {
                if !s.is_record && s.device_id == device_id {
                    s.live_watermark
                        .store(NO_LIVE_FRAME_WATERMARK, Ordering::Release);
                }
            }
        }
        shared.current_store().reset_device_track(&device_id);
    }
    if superseded_prior || initially_confirmed {
        let active_ep = shared.active_epoch.load(Ordering::Acquire);
        shared.wake_or_spawn_device_subscriber(&device_id, active_ep);
    }

    // Send per-device target capture mode, epoch, and saved media selection immediately upon join
    let state_msg = HostMsg::SetCaptureState {
        hw_mode: shared.target_hw_mode_for_device(&device_id),
        epoch: shared.active_epoch.load(Ordering::Acquire),
    };
    if let Err(err) = write_ctrl_msg(&mut send, &state_msg).await {
        alive.store(false, Ordering::Release);
        let removed_active = {
            let mut peers = shared.peers.lock().unwrap_or_else(|e| e.into_inner());
            if peers
                .get(&device_id)
                .is_some_and(|p| p.conn_gen == conn_gen)
            {
                peers.remove(&device_id);
                true
            } else {
                false
            }
        };
        if removed_active {
            shared.clear_pli_state(&device_id);
            if superseded_prior {
                shared.emit(NetHostEvent::DeviceDisconnected {
                    device_id: device_id.clone(),
                });
            }
            shared.redial_wakeup.notify_waiters();
        }
        return Err(err);
    }

    if !rapid_path_upgrade {
        let saved_sel = shared
            .paired_devices
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&device_id)
            .and_then(|d| d.saved_selection.clone());
        if let Some(sel) = saved_sel {
            let _ = write_ctrl_msg(&mut send, &HostMsg::ApplyMediaSelection(sel)).await;
        }
    }

    let (ctrl_path_kind, srtt_us) = inspect_connection_path(&conn, Some(&shared.endpoint));
    let (_, _, routing) = shared.transport_policy_snapshot();
    let path_kind =
        if routing == MoqRouting::ForceRelay && ctrl_path_kind != LinkPathKind::Disconnected {
            LinkPathKind::MoqRelay
        } else {
            ctrl_path_kind
        };
    info!(%device_id, ?path_kind, srtt_us, "mobile peer connected");

    shared.emit(NetHostEvent::DeviceConnected {
        device_id: device_id.clone(),
        alias,
        path_kind,
        srtt_us,
    });

    // Outbound writer + 3s Heartbeat emitter (feeds Mobile's 12s Inbound-Silence Watchdog)
    let send_conn = conn.clone();
    let send_task = tokio::spawn(async move {
        let mut hb = tokio::time::interval(HEARTBEAT_INTERVAL);
        loop {
            tokio::select! {
                msg_opt = ctrl_rx.recv() => {
                    let Some(msg) = msg_opt else { break };
                    let is_unpair = matches!(msg, HostMsg::Unpair { .. });
                    if write_ctrl_msg(&mut send, &msg).await.is_err() {
                        break;
                    }
                    if is_unpair {
                        let _ = tokio::io::AsyncWriteExt::flush(&mut send).await;
                        let _ = send.finish();
                        let _ = tokio::time::timeout(
                            Duration::from_millis(250),
                            send_conn.closed(),
                        )
                        .await;
                        send_conn.close(1u32.into(), b"unpaired");
                        break;
                    }
                }
                _ = hb.tick() => {
                    if write_ctrl_msg(&mut send, &HostMsg::Heartbeat).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    let conn_dg = conn.clone();
    let dgram_task = tokio::spawn(async move {
        while let Ok(bytes) = conn_dg.read_datagram().await {
            if bytes.len() == CLOCK_PING_LEN
                && let Some(ping) = ClockPing::decode(&bytes)
            {
                let t2 = clock_utc_us();
                let pong = ClockPong {
                    seq: ping.seq,
                    t1_mono_us: ping.t1_mono_us,
                    t2_host_utc_us: t2,
                    t3_host_utc_us: clock_utc_us(),
                };
                let _ = conn_dg.send_datagram(Bytes::copy_from_slice(&pong.encode()));
            }
        }
    });

    let mut mobile_initiated_unpair: Option<String> = None;
    loop {
        let msg_res = tokio::select! {
            _ = shared.shutdown.cancelled() => break,
            res = tokio::time::timeout(INBOUND_SILENCE_WATCHDOG, read_ctrl_msg::<_, ClientMsg>(&mut recv)) => res,
        };
        let msg = match msg_res {
            Ok(Ok(Some(m))) => m,
            Ok(Ok(None)) | Ok(Err(_)) => break,
            Err(_) => {
                warn!(%device_id, "host 12s inbound-silence watchdog triggered; evicting black-hole session");
                conn.close(408u32.into(), b"watchdog_silence");
                break;
            }
        };
        match msg {
            ClientMsg::Capabilities(caps) => {
                shared.emit(NetHostEvent::CapabilitiesUpdated {
                    device_id: device_id.clone(),
                    capabilities: caps,
                });
            }
            ClientMsg::Telemetry(mut snap) => {
                let (pk, media_srtt) = shared.inspect_peer_media_path(&remote_id, &conn);
                snap.path_kind = pk;
                if pk != LinkPathKind::MoqRelay && media_srtt > 0 {
                    snap.srtt_us = media_srtt;
                }
                shared.emit(NetHostEvent::TelemetryUpdated {
                    device_id: device_id.clone(),
                    path_kind: pk,
                    telemetry: snap,
                });
            }
            ClientMsg::TrackStarted { epoch, spec } => {
                if epoch == shared.active_epoch.load(Ordering::Acquire) {
                    shared
                        .track_specs
                        .write()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert(device_id.clone(), spec);
                    shared.current_store().ensure_track(&device_id, spec);
                    shared.wake_or_spawn_device_subscriber(&device_id, epoch);
                } else {
                    let draining = shared
                        .draining_record_store
                        .read()
                        .unwrap_or_else(|e| e.into_inner())
                        .as_ref()
                        .filter(|(ep, _)| *ep == epoch)
                        .map(|(_, st)| Arc::clone(st));
                    if let Some(st) = draining {
                        st.ensure_track(&device_id, spec);
                        shared.wake_or_spawn_draining_subscriber(&device_id, epoch, st);
                    }
                }
            }
            ClientMsg::TrackFinish {
                epoch,
                total_groups,
            } => {
                handle_track_finish_msg(&shared, &device_id, epoch, total_groups);
            }
            ClientMsg::ClockSyncReq { seq, t1_mono_us } => {
                let t2 = clock_utc_us();
                let _ = peer_ctrl_tx.send(HostMsg::ClockSyncResp {
                    seq,
                    t1_mono_us,
                    t2_host_utc_us: t2,
                    t3_host_utc_us: clock_utc_us(),
                });
            }
            ClientMsg::Unpair { reason } => {
                mobile_initiated_unpair = Some(reason);
                break;
            }
            ClientMsg::Heartbeat
            | ClientMsg::LanPresence
            | ClientMsg::BindResponse { .. }
            | ClientMsg::Hello { .. }
            | ClientMsg::HelloAck { .. } => {}
        }
    }

    alive.store(false, Ordering::Release);
    let was_active_peer = {
        let mut peers = shared.peers.lock().unwrap_or_else(|e| e.into_inner());
        if peers
            .get(&device_id)
            .is_some_and(|p| p.conn_gen == conn_gen)
        {
            peers.remove(&device_id);
            true
        } else {
            false
        }
    };
    if was_active_peer {
        shared.clear_pli_state(&device_id);
    }
    send_task.abort();
    dgram_task.abort();

    if let Some(reason) = mobile_initiated_unpair {
        let _ = shared.remove_paired_entry(&device_id);
        if was_active_peer {
            shared.emit(NetHostEvent::DeviceDisconnected {
                device_id: device_id.clone(),
            });
        }
        shared.emit(NetHostEvent::PeerUnpaired { device_id, reason });
    } else if was_active_peer {
        shared.emit(NetHostEvent::DeviceDisconnected { device_id });
        shared.redial_wakeup.notify_waiters();
    }
    Ok(())
}

/// Resolves `(emit_spec, store_spec_override)` for an incoming MoQ media frame.
///
/// Never fabricates placeholder dimensions: when `TrackStarted` has not arrived yet, returns
/// `(None, None)` so `UnifiedSessionStore` buffers frames in its bounded pending queue.
/// For a draining historical RECORD epoch (`!is_active_epoch`), `shared.track_specs` already
/// belongs to the newer LIVE epoch and must not overwrite the draining store's `TrackSpec`.
fn resolve_subscriber_track_spec(
    is_active_epoch: bool,
    shared_active_spec: Option<TrackSpec>,
    store_spec: Option<TrackSpec>,
) -> (Option<TrackSpec>, Option<TrackSpec>) {
    if is_active_epoch {
        let spec = shared_active_spec.or(store_spec);
        let override_spec = shared_active_spec.filter(|s| store_spec != Some(*s));
        (spec, override_spec)
    } else {
        (store_spec, None)
    }
}

pub fn bump_next_cam_seq(next_cam_seq: &mut u64, device_id: &str) {
    if let Some(num_str) = device_id.strip_prefix("cam-")
        && let Ok(num) = num_str.parse::<u64>()
        && num >= 1000
    {
        *next_cam_seq = (*next_cam_seq).max((num - 1000) + 1);
    }
}

/// Strictly parses v3 `paired_devices.json` bytes into `(next_cam_seq, devices)`.
/// Older or incompatible schemas are rejected with no migration shim.
pub fn parse_paired_store_bytes(bytes: &[u8]) -> Result<(u64, Vec<PersistedPairedDevice>), String> {
    if bytes.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok((1, Vec::new()));
    }
    let file = serde_json::from_slice::<PersistedPairedStore>(bytes)
        .map_err(|e| format!("parse paired devices store: {e}"))?;
    if file.schema_version != PAIRED_STORE_SCHEMA_VERSION {
        return Err(format!(
            "unsupported paired store schema_version {} (expected {PAIRED_STORE_SCHEMA_VERSION})",
            file.schema_version
        ));
    }
    let mut next_cam_seq = file.next_cam_seq.max(1);
    let mut devices = Vec::with_capacity(file.devices.len());
    for mut dev in file.devices {
        bump_next_cam_seq(&mut next_cam_seq, &dev.device_id);
        dev.saved_selection = dev.saved_selection.map(|s| s.without_transient_focus());
        devices.push(dev);
    }
    Ok((next_cam_seq, devices))
}

fn load_paired_store_file(
    path_opt: Option<&Path>,
) -> (u64, HashMap<String, PersistedPairedDevice>, Option<String>) {
    let mut paired = HashMap::new();
    let Some(path) = path_opt else {
        return (1, paired, None);
    };
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return (1, paired, None),
        Err(err) => {
            let reason = format!(
                "paired_devices.json reset to v{PAIRED_STORE_SCHEMA_VERSION}: read error: {err}"
            );
            warn!(path = %path.display(), "{reason}");
            if let Err(save_err) = save_paired_store_file(path, &PersistedPairedStore::default()) {
                warn!(path = %path.display(), "failed writing reset v3 paired store: {save_err}");
            }
            return (1, paired, Some(reason));
        }
    };
    let (max_seq, devices) = match parse_paired_store_bytes(&bytes) {
        Ok(parsed) => parsed,
        Err(err) => {
            let reason =
                format!("paired_devices.json reset to v{PAIRED_STORE_SCHEMA_VERSION}: {err}");
            warn!(path = %path.display(), "{reason}");
            if let Err(save_err) = save_paired_store_file(path, &PersistedPairedStore::default()) {
                warn!(path = %path.display(), "failed writing reset v3 paired store: {save_err}");
            }
            return (1, paired, Some(reason));
        }
    };
    for dev in devices {
        if parse_device_code(&dev.peer_endpoint_id).is_err() {
            warn!(device_id = %dev.device_id, "skipping paired device with invalid peer_endpoint_id");
            continue;
        }
        paired.insert(dev.device_id.clone(), dev);
    }
    info!(
        count = paired.len(),
        next_cam_seq = max_seq,
        "restored persisted paired devices"
    );
    (max_seq, paired, None)
}

pub fn save_paired_store_file(path: &Path, data: &PersistedPairedStore) -> Result<(), String> {
    let bytes =
        serde_json::to_vec_pretty(data).map_err(|e| format!("serialize paired devices: {e}"))?;
    write_file_atomic(path, &bytes)
}

#[cfg(test)]
mod host_tests {
    use super::*;
    use crate::protocol::{ColorSpec, Rotation90};

    #[test]
    fn live_and_dual_mode_subscriptions_align_with_live_group_max_age() {
        let live_sub = live_subscription();
        assert_eq!(live_sub.ranges.len(), 1);
        assert_eq!(
            live_sub.ranges[0].start,
            Start::Live {
                min: Some(Duration::ZERO),
                max: Some(LIVE_GROUP_MAX_AGE),
            }
        );

        let dual_sub = dual_mode_record_subscription(1234);
        assert_eq!(dual_sub.ranges.len(), 2);
        assert_eq!(
            dual_sub.ranges[0].start,
            Start::Live {
                min: Some(Duration::ZERO),
                max: Some(LIVE_GROUP_MAX_AGE),
            }
        );
        assert_eq!(dual_sub.ranges[1].start, Start::Time(1234));
    }

    #[test]
    fn pli_backoff_enforces_exponential_cooldown_and_resets_streak_on_frame() {
        let mut gate = PliBackoffState::default();
        let t0 = Instant::now();

        // First PLI fires immediately
        assert!(gate.try_acquire(t0));
        // Blocked before 1.5s
        assert!(!gate.try_acquire(t0 + Duration::from_millis(1499)));
        // Second PLI fires at 1.5s -> streak becomes 2 (next cooldown 3.0s)
        let t1 = t0 + Duration::from_millis(1500);
        assert!(gate.try_acquire(t1));
        assert!(!gate.try_acquire(t1 + Duration::from_millis(2999)));
        // Third PLI fires at +3.0s -> streak becomes 3 (capped at 5.0s)
        let t2 = t1 + Duration::from_secs(3);
        assert!(gate.try_acquire(t2));
        assert!(!gate.try_acquire(t2 + Duration::from_millis(4999)));
        let t3 = t2 + Duration::from_secs(5);
        assert!(gate.try_acquire(t3));
        // Remains capped at 5.0s
        assert!(!gate.try_acquire(t3 + Duration::from_millis(4999)));
        let t4 = t3 + Duration::from_secs(5);
        assert!(gate.try_acquire(t4));

        // Receiving an IDR keyframe resets consecutive streak back to 0, while keeping MIN_COOLDOWN (1.5s)
        gate.on_keyframe_received();
        assert!(!gate.try_acquire(t4 + Duration::from_millis(1499)));
        let t5 = t4 + Duration::from_millis(1500);
        assert!(gate.try_acquire(t5));
        // Streak is now 1 again -> next cooldown is 1.5s (not 5.0s)
        assert!(gate.try_acquire(t5 + Duration::from_millis(1500)));
    }

    #[test]
    fn extra_event_backpressure_preserves_keyframes_and_final_drain_progress() {
        let (tx, mut rx) = mpsc::channel(24);
        let spec = TrackSpec {
            width: 1280,
            height: 720,
            nominal_fps: 30,
            rotation_90: Rotation90::Deg0,
            mirror_h: false,
            color_spec: ColorSpec::default(),
        };
        // Fill channel down to capacity == EXTRA_EVENT_CONTROL_RESERVE (16)
        for fid in 0..8u32 {
            assert!(
                try_send_extra_event(
                    &tx,
                    NetHostEvent::LiveFrameArrived {
                        device_id: "cam-1".into(),
                        spec,
                        frame_id: fid,
                        is_keyframe: false,
                        capture_utc_us: 0,
                        annexb: Bytes::new(),
                    },
                )
                .is_none()
            );
        }
        assert_eq!(tx.capacity(), EXTRA_EVENT_CONTROL_RESERVE);

        // Droppable P-frame & intermediate SessionWriteAdvanced are shed at reserve boundary
        assert!(
            try_send_extra_event(
                &tx,
                NetHostEvent::LiveFrameArrived {
                    device_id: "cam-1".into(),
                    spec,
                    frame_id: 99,
                    is_keyframe: false,
                    capture_utc_us: 0,
                    annexb: Bytes::new(),
                },
            )
            .is_none()
        );
        assert!(
            try_send_extra_event(
                &tx,
                NetHostEvent::SessionWriteAdvanced {
                    session_id: "s1".into(),
                    epoch: 1,
                    device_id: "cam-1".into(),
                    progress: TrackDrainProgress {
                        track_finished: false,
                        ..Default::default()
                    },
                },
            )
            .is_none()
        );
        assert_eq!(tx.capacity(), EXTRA_EVENT_CONTROL_RESERVE);

        // Live IDR keyframe & final track_finished=true progress MUST pass into the reserve!
        assert!(
            try_send_extra_event(
                &tx,
                NetHostEvent::LiveFrameArrived {
                    device_id: "cam-1".into(),
                    spec,
                    frame_id: 100,
                    is_keyframe: true,
                    capture_utc_us: 0,
                    annexb: Bytes::new(),
                },
            )
            .is_none()
        );
        assert!(
            try_send_extra_event(
                &tx,
                NetHostEvent::SessionWriteAdvanced {
                    session_id: "s1".into(),
                    epoch: 1,
                    device_id: "cam-1".into(),
                    progress: TrackDrainProgress {
                        track_finished: true,
                        ..Default::default()
                    },
                },
            )
            .is_none()
        );
        assert_eq!(tx.capacity(), EXTRA_EVENT_CONTROL_RESERVE - 2);

        let mut received = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            received.push(ev);
        }
        assert_eq!(received.len(), 10);
        assert!(matches!(
            received[8],
            NetHostEvent::LiveFrameArrived {
                frame_id: 100,
                is_keyframe: true,
                ..
            }
        ));
        assert!(matches!(
            received[9],
            NetHostEvent::SessionWriteAdvanced {
                progress: TrackDrainProgress {
                    track_finished: true,
                    ..
                },
                ..
            }
        ));
    }

    #[test]
    fn extract_device_id_enforces_host_namespace_and_exact_shape() {
        let ns = "0123456789abcdef";
        assert_eq!(
            extract_device_id_from_path(&format!("luma/{ns}/cam/cam1"), ns).as_deref(),
            Some("cam1")
        );
        assert_eq!(
            extract_device_id_from_path(&format!("/luma/{ns}/cam/cam1"), ns).as_deref(),
            Some("cam1")
        );
        assert_eq!(
            extract_device_id_from_path("luma/fedcba9876543210/cam/cam1", ns),
            None
        );
        assert_eq!(extract_device_id_from_path("cam1", ns), None);
        assert_eq!(extract_device_id_from_path("other/ns/cam/cam1", ns), None);
        assert_eq!(
            extract_device_id_from_path(&format!("luma/{ns}/cam/"), ns),
            None
        );
        assert_eq!(
            extract_device_id_from_path(&format!("luma/{ns}/cam/cam1/extra"), ns),
            None
        );
    }

    #[tokio::test]
    async fn incompatible_paired_store_resets_to_empty_v3_and_emits_reset_event() {
        use crate::protocol::{AntibandingMode, ExposureMode, FocusMode, PRESET_SMART_ANTI_BLUR};

        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("paired_devices.json");
        let code_a = encode_device_code(&iroh::SecretKey::from_bytes(&[0x11u8; 32]).public());

        let sel = MediaSelection {
            live_profile_id: "live_1280x720_30".to_string(),
            live_bitrate_bps: 3_000_000,
            record_profile_id: "hs_1920x1080_120".to_string(),
            record_bitrate_bps: 16_000_000,
            lens_id: "0".to_string(),
            rotation_adjustment_degrees: 90,
            zoom_ratio_x100: 100,
            exposure_compensation: 0,
            antibanding_mode: AntibandingMode::Hz50,
            mirror_horizontal: false,
            exposure_mode: ExposureMode::Auto,
            exposure_time_ns: 0,
            sensitivity_iso: 0,
            focus_mode: FocusMode::Manual,
            focus_distance_millidiopters: 1500,
            isp_denoise_minimal: false,
        };

        // Older v2 store resets cleanly to an empty v3 store and emits PairedStoreReset.
        let v2_json = serde_json::json!({
            "schema_version": 2,
            "next_cam_seq": 3,
            "devices": [{
                "device_id": "cam-1001",
                "peer_endpoint_id": code_a,
                "alias": "Table Left",
                "saved_selection": sel,
                "active_preset": PRESET_SMART_ANTI_BLUR,
                "saved_post": VideoPostParams::smart_anti_blur()
            }]
        });
        std::fs::write(&path, serde_json::to_vec_pretty(&v2_json).unwrap()).unwrap();

        let (extra_tx, mut extra_rx) = mpsc::channel(16);
        let cfg = LumaHostConfig {
            host_name: "TestHost".to_string(),
            secret_key: Some(SecretKey::generate()),
            paired_db_path: Some(path.clone()),
            iroh_relay_mode: IrohRelayMode::Disabled,
            custom_iroh_relay_urls: Vec::new(),
            moq_relay_url: String::new(),
            moq_relay_token: String::new(),
            moq_routing: MoqRouting::Auto,
            loopback_only: true,
            enable_mdns: false,
            ..Default::default()
        };
        let host = LumaHost::bind(cfg, Some(extra_tx))
            .await
            .expect("bind host");
        match extra_rx.try_recv().expect("PairedStoreReset event") {
            NetHostEvent::PairedStoreReset { reason } => {
                assert!(reason.contains("schema_version 2"), "unexpected: {reason}");
            }
            other => panic!("expected PairedStoreReset, got {other:?}"),
        }
        let reset_on_disk: PersistedPairedStore =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(reset_on_disk, PersistedPairedStore::default());
        assert_eq!(reset_on_disk.schema_version, PAIRED_STORE_SCHEMA_VERSION);
        host.shutdown().await;

        // Saving a valid v3 store preserves saved_selection (stripping transient manual focus).
        let v3_store = PersistedPairedStore {
            schema_version: PAIRED_STORE_SCHEMA_VERSION,
            next_cam_seq: 2,
            devices: vec![PersistedPairedDevice {
                device_id: "cam-1001".to_string(),
                peer_endpoint_id: code_a,
                alias: "Table Left".to_string(),
                saved_selection: Some(sel),
                active_preset: PRESET_SMART_ANTI_BLUR.to_string(),
                saved_post: VideoPostParams::smart_anti_blur(),
            }],
        };
        save_paired_store_file(&path, &v3_store).unwrap();

        let (seq, reloaded_v3, reset_reason) = load_paired_store_file(Some(&path));
        assert!(reset_reason.is_none());
        assert_eq!(seq, 2);
        let restored_a = reloaded_v3
            .get("cam-1001")
            .unwrap()
            .saved_selection
            .as_ref()
            .expect("v3 schema must preserve saved_selection");
        assert_eq!(restored_a.record_profile_id, "hs_1920x1080_120");
        assert_eq!(restored_a.focus_mode, FocusMode::Auto);
        assert_eq!(restored_a.focus_distance_millidiopters, 0);
    }

    #[tokio::test]
    async fn update_transport_policy_rejects_invalid_url_without_mutating_config() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cfg = LumaHostConfig {
            host_name: "TestHost".to_string(),
            secret_key: Some(SecretKey::generate()),
            paired_db_path: Some(tmp.path().join("paired.json")),
            iroh_relay_mode: IrohRelayMode::Disabled,
            custom_iroh_relay_urls: Vec::new(),
            moq_relay_url: String::new(),
            moq_relay_token: "orig-tok".to_string(),
            moq_routing: MoqRouting::Auto,
            loopback_only: true,
            enable_mdns: false,
            ..Default::default()
        };
        let host = LumaHost::bind(cfg, None).await.expect("bind host");

        let err = host
            .update_transport_policy(
                IrohRelayMode::Disabled,
                Vec::new(),
                String::new(),
                "http://invalid-scheme-relay".to_string(),
                "bad-tok".to_string(),
                MoqRouting::ForceRelay,
            )
            .await;
        assert!(err.is_err(), "invalid relay URL must fail validation");

        let invalid_custom = host
            .update_transport_policy(
                IrohRelayMode::Custom,
                Vec::new(),
                String::new(),
                String::new(),
                "bad-tok".to_string(),
                MoqRouting::ForceRelay,
            )
            .await;
        assert!(
            invalid_custom.is_err(),
            "custom iroh_relay_mode with empty URLs must fail validation"
        );

        let snapshot = host
            .shared
            .config
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        assert_eq!(snapshot.iroh_relay_mode, IrohRelayMode::Disabled);
        assert_eq!(snapshot.moq_relay_url, "");
        assert_eq!(snapshot.moq_relay_token, "orig-tok");
        assert_eq!(snapshot.moq_routing, MoqRouting::Auto);

        host.shutdown().await;
    }

    #[cfg(feature = "mobile-core")]
    #[tokio::test]
    async fn update_transport_policy_hot_switches_iroh_relay_mode_and_notifies_connected_peer() {
        use crate::protocol::{ClientConfig, MobileEvent, MobileEventListener};

        let tmp = tempfile::tempdir().expect("tempdir");
        let cfg = LumaHostConfig {
            host_name: "PolicyHost".to_string(),
            secret_key: Some(SecretKey::generate()),
            paired_db_path: Some(tmp.path().join("paired.json")),
            iroh_relay_mode: IrohRelayMode::Disabled,
            custom_iroh_relay_urls: Vec::new(),
            iroh_relay_token: String::new(),
            moq_relay_url: String::new(),
            moq_relay_token: String::new(),
            moq_routing: MoqRouting::Auto,
            loopback_only: true,
            enable_mdns: false,
            ..Default::default()
        };
        let host = LumaHost::bind(cfg, None).await.expect("bind host");
        let mut events = host.subscribe_events();

        struct AutoApprove {
            client: std::sync::OnceLock<Arc<crate::mobile_client::LumaMobileClient>>,
        }
        impl MobileEventListener for AutoApprove {
            fn on_event(&self, ev: MobileEvent) {
                if let MobileEvent::BindRequestReceived { request_id, .. } = ev
                    && let Some(c) = self.client.get()
                {
                    let _ = c.respond_bind_request(request_id, true);
                }
            }
        }
        struct Proxy(Arc<AutoApprove>);
        impl MobileEventListener for Proxy {
            fn on_event(&self, ev: MobileEvent) {
                self.0.on_event(ev);
            }
        }
        let cb = Arc::new(AutoApprove {
            client: std::sync::OnceLock::new(),
        });
        let paired_host_path = tmp.path().join("mobile_paired.json");
        let client_cfg = ClientConfig {
            device_model: "PolicyPhone".to_string(),
            os: "TestOS".to_string(),
            os_version: "1.0".to_string(),
            secret_path: tmp.path().join("mob_secret").to_string_lossy().into_owned(),
            paired_host_path: paired_host_path.to_string_lossy().into_owned(),
            ram_budget_bytes: 16 * 1024 * 1024,
            iroh_relay_url: "disabled".to_string(),
            iroh_relay_token: String::new(),
            moq_relay_url: "disabled".to_string(),
            moq_relay_token: String::new(),
        };
        let client = crate::mobile_client::LumaMobileClient::new(
            client_cfg,
            Box::new(Proxy(Arc::clone(&cb))),
        )
        .expect("mobile client");
        let _ = cb.client.set(Arc::clone(&client));

        let caps = crate::protocol::DeviceCapabilities {
            bluetooth_audio: false,
            lenses: vec![],
            live_profiles: vec![],
            record_profiles: vec![],
            current_selection: crate::protocol::MediaSelection {
                live_profile_id: "720p30".to_string(),
                live_bitrate_bps: 3_000_000,
                record_profile_id: "1080p60".to_string(),
                record_bitrate_bps: 10_000_000,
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
        let client_start = Arc::clone(&client);
        tokio::task::spawn_blocking(move || client_start.start(caps))
            .await
            .unwrap()
            .expect("client start");
        let mob_addr = tokio::task::spawn_blocking({
            let c = Arc::clone(&client);
            move || c.endpoint_addr()
        })
        .await
        .unwrap()
        .expect("mobile endpoint_addr");
        host.register_addr_hint(mob_addr);

        let host_ip_csv: String = host
            .endpoint()
            .addr()
            .ip_addrs()
            .map(|s| s.to_string())
            .collect::<Vec<_>>()
            .join(",");
        client.add_lan_addr(host.host_device_code(), host_ip_csv);

        host.bind_device_by_code(
            &client.device_code(),
            Some("PolicyPC".to_string()),
            CancellationToken::new(),
        )
        .await
        .expect("bind");

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while tokio::time::Instant::now() < deadline {
            if let Ok(Ok(NetHostEvent::DeviceConnected { .. })) =
                tokio::time::timeout(Duration::from_millis(200), events.recv()).await
            {
                break;
            }
        }
        assert!(host.endpoint().addr().relay_urls().next().is_none());

        // Toggle Disabled -> Custom + ForceRelay
        let custom_iroh_url = "https://127.0.0.1:13340";
        host.update_transport_policy(
            IrohRelayMode::Custom,
            vec![custom_iroh_url.to_string()],
            "custom-iroh-tok".to_string(),
            "disabled".to_string(),
            "custom-moq-tok".to_string(),
            MoqRouting::ForceRelay,
        )
        .await
        .expect("enable custom relay policy");

        {
            let cfg_snap = host.shared.config.read().unwrap_or_else(|e| e.into_inner());
            assert_eq!(cfg_snap.iroh_relay_mode, IrohRelayMode::Custom);
            assert_eq!(
                cfg_snap.custom_iroh_relay_urls,
                vec![custom_iroh_url.to_string()]
            );
            assert_eq!(cfg_snap.iroh_relay_token, "custom-iroh-tok");
            assert_eq!(cfg_snap.moq_routing, MoqRouting::ForceRelay);
        }
        let custom_url_parsed: iroh::RelayUrl = custom_iroh_url.parse().unwrap();
        assert!(
            host.shared
                .endpoint_relay_map
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains(&custom_url_parsed),
            "host endpoint_relay_map must contain custom relay URL"
        );
        let host_dial = host
            .shared
            .build_peer_dial_addr(client_id_for_assert(&client));
        assert!(
            host_dial.relay_urls().any(|u| u == &custom_url_parsed),
            "host build_peer_dial_addr must advertise custom relay URL"
        );

        let wait_deadline = tokio::time::Instant::now() + Duration::from_secs(4);
        let mut mobile_updated = false;
        while tokio::time::Instant::now() < wait_deadline {
            if let Ok(bytes) = std::fs::read(&paired_host_path)
                && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&bytes)
                && val.get("iroh_relay_mode").and_then(|v| v.as_str()) == Some("custom")
                && val.get("moq_routing").and_then(|v| v.as_str()) == Some("force_relay")
            {
                mobile_updated = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            mobile_updated,
            "mobile paired_host.json must persist hot-updated iroh_relay_mode=custom and ForceRelay"
        );

        // Toggle Custom -> Disabled + Auto
        host.update_transport_policy(
            IrohRelayMode::Disabled,
            Vec::new(),
            String::new(),
            "disabled".to_string(),
            String::new(),
            MoqRouting::Auto,
        )
        .await
        .expect("disable relay policy");
        assert!(
            host.shared
                .endpoint_relay_map
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_empty(),
            "host endpoint_relay_map must be empty after switching back to Disabled"
        );
        assert!(
            host.endpoint().addr().relay_urls().next().is_none(),
            "host endpoint relay_urls must be empty after switching back to Disabled"
        );
        assert!(
            host.shared
                .build_peer_dial_addr(client_id_for_assert(&client))
                .relay_urls()
                .next()
                .is_none(),
            "host build_peer_dial_addr must omit relay URLs when Disabled"
        );

        let wait_deadline2 = tokio::time::Instant::now() + Duration::from_secs(4);
        let mut mobile_disabled = false;
        while tokio::time::Instant::now() < wait_deadline2 {
            if let Ok(bytes) = std::fs::read(&paired_host_path)
                && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&bytes)
                && val.get("iroh_relay_mode").and_then(|v| v.as_str()) == Some("disabled")
                && val.get("moq_routing").and_then(|v| v.as_str()) == Some("auto")
            {
                mobile_disabled = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            mobile_disabled,
            "mobile paired_host.json must persist iroh_relay_mode=disabled"
        );

        let mob_relays_after: Vec<String> = tokio::task::spawn_blocking({
            let c = Arc::clone(&client);
            move || {
                c.endpoint_addr()
                    .map(|a| a.relay_urls().map(|u| u.to_string()).collect())
                    .unwrap_or_default()
            }
        })
        .await
        .unwrap();
        assert!(
            mob_relays_after.is_empty(),
            "mobile endpoint relay_urls must be empty after Disabled: {mob_relays_after:?}"
        );

        tokio::task::spawn_blocking(move || client.disconnect())
            .await
            .unwrap();
        host.shutdown().await;
    }

    #[cfg(feature = "mobile-core")]
    fn client_id_for_assert(client: &crate::mobile_client::LumaMobileClient) -> EndpointId {
        parse_device_code(&client.device_code()).expect("valid mobile device code")
    }

    #[tokio::test]
    async fn remove_paired_entry_cancels_active_subscribers_and_announced_broadcasts() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cfg = LumaHostConfig {
            host_name: "TestHost".to_string(),
            secret_key: Some(SecretKey::generate()),
            paired_db_path: Some(tmp.path().join("paired.json")),
            iroh_relay_mode: IrohRelayMode::Disabled,
            custom_iroh_relay_urls: Vec::new(),
            moq_relay_url: String::new(),
            moq_relay_token: String::new(),
            moq_routing: MoqRouting::Auto,
            loopback_only: true,
            enable_mdns: false,
            ..Default::default()
        };
        let host = LumaHost::bind(cfg, None).await.expect("bind host");

        let path = crate::protocol::moq_broadcast_path(&host.shared.endpoint.id(), "cam-1001");
        host.shared
            .announced_broadcasts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(path.clone(), "cam-1001".to_string());
        let sub_cancel = CancellationToken::new();
        let sub_cancel_check = sub_cancel.clone();
        let dummy_task = tokio::spawn(std::future::pending::<()>());
        host.shared
            .subscribers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                format!("{path}#1"),
                SubscribedTrack {
                    sub_gen: 1,
                    epoch: 1,
                    device_id: "cam-1001".to_string(),
                    is_record: false,
                    live_watermark: Arc::new(AtomicU64::new(0)),
                    cancel: sub_cancel,
                    wakeup: Arc::new(Notify::new()),
                    task: dummy_task,
                },
            );

        host.shared.remove_paired_entry("cam-1001");
        assert!(sub_cancel_check.is_cancelled());
        assert!(
            host.shared
                .subscribers
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_empty()
        );
        assert!(
            host.shared
                .announced_broadcasts
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_empty()
        );

        host.shutdown().await;
    }

    #[test]
    fn track_finish_hint_waits_for_moq_eof_when_groups_nonzero() {
        let store = UnifiedSessionStore::new("s-finish", 1);
        store.ensure_track(
            "cam1",
            TrackSpec {
                width: 1920,
                height: 1080,
                nominal_fps: 60,
                rotation_90: Rotation90::Deg0,
                mirror_h: false,
                color_spec: ColorSpec::default(),
            },
        );

        apply_track_finish_hint(&store, "cam1", 12);
        let prog = store.drain_progress("cam1");
        assert_eq!(prog.expected_total_groups, Some(12));
        assert!(
            !prog.track_finished,
            "non-zero TrackFinish must keep drain open until MoQ stream EOF completes"
        );

        // Zero-group track has nothing to drain and finishes immediately.
        store.ensure_track(
            "cam_empty",
            TrackSpec {
                width: 1920,
                height: 1080,
                nominal_fps: 60,
                rotation_90: Rotation90::Deg0,
                mirror_h: false,
                color_spec: ColorSpec::default(),
            },
        );
        apply_track_finish_hint(&store, "cam_empty", 0);
        let prog_empty = store.drain_progress("cam_empty");
        assert_eq!(prog_empty.expected_total_groups, Some(0));
        assert!(prog_empty.track_finished);
    }

    #[test]
    fn draining_epoch_spec_is_not_clobbered_by_newer_live_epoch_spec() {
        let record_spec = TrackSpec {
            width: 1920,
            height: 1080,
            nominal_fps: 240,
            rotation_90: Rotation90::Deg90,
            mirror_h: true,
            color_spec: ColorSpec::default(),
        };
        let live_spec = TrackSpec {
            width: 1280,
            height: 720,
            nominal_fps: 30,
            rotation_90: Rotation90::Deg0,
            mirror_h: false,
            color_spec: ColorSpec::default(),
        };

        // 1. Draining RECORD store with confirmed spec ignores newer active LIVE spec.
        let (emit_spec, override_spec) =
            resolve_subscriber_track_spec(false, Some(live_spec), Some(record_spec));
        assert_eq!(emit_spec, Some(record_spec));
        assert_eq!(override_spec, None);

        // 2. Placeholder created by early TrackFinish has unconfirmed spec, so store.track_spec()
        //    returns None and frame resolution yields (None, None) for pending buffering.
        let store = UnifiedSessionStore::new("s-drain-placeholder", 2);
        apply_track_finish_hint(&store, "cam-late", 5);
        assert_eq!(store.track_spec("cam-late"), None);
        let (emit_late, override_late) =
            resolve_subscriber_track_spec(false, Some(live_spec), store.track_spec("cam-late"));
        assert_eq!(emit_late, None);
        assert_eq!(override_late, None);

        // 3. Active epoch adopts shared_active_spec and only overrides when store differs.
        let (emit_active, override_active) =
            resolve_subscriber_track_spec(true, Some(live_spec), Some(record_spec));
        assert_eq!(emit_active, Some(live_spec));
        assert_eq!(override_active, Some(live_spec));
        let (emit_same, override_same) =
            resolve_subscriber_track_spec(true, Some(live_spec), Some(live_spec));
        assert_eq!(emit_same, Some(live_spec));
        assert_eq!(override_same, None);
    }

    #[tokio::test]
    async fn inbound_handshake_guard_refcounts_and_clears_before_session_exit() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cfg = LumaHostConfig {
            host_name: "TestHost".to_string(),
            secret_key: Some(SecretKey::generate()),
            paired_db_path: Some(tmp.path().join("paired.json")),
            iroh_relay_mode: IrohRelayMode::Disabled,
            custom_iroh_relay_urls: Vec::new(),
            moq_relay_url: String::new(),
            moq_relay_token: String::new(),
            moq_routing: MoqRouting::Auto,
            loopback_only: true,
            enable_mdns: false,
            ..Default::default()
        };
        let host = LumaHost::bind(cfg, None).await.expect("bind host");
        let peer_id = SecretKey::generate().public();

        let g1 = InboundHandshakeGuard::enter(&host.shared, peer_id);
        let g2 = InboundHandshakeGuard::enter(&host.shared, peer_id);
        assert_eq!(
            host.shared
                .inbound_handshaking
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&peer_id)
                .copied(),
            Some(2)
        );
        drop(g1);
        assert!(
            host.shared
                .inbound_handshaking
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains_key(&peer_id),
            "dropping first concurrent handshake must keep peer protected until second drops"
        );
        drop(g2);
        assert!(
            !host
                .shared
                .inbound_handshaking
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains_key(&peer_id)
        );

        host.shutdown().await;
    }

    #[tokio::test]
    async fn try_insert_paired_device_rejects_duplicate_endpoint_and_recovers_canonical_broadcast()
    {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cfg = LumaHostConfig {
            host_name: "TestHost".to_string(),
            secret_key: Some(SecretKey::generate()),
            paired_db_path: Some(tmp.path().join("paired.json")),
            iroh_relay_mode: IrohRelayMode::Disabled,
            custom_iroh_relay_urls: Vec::new(),
            moq_relay_url: String::new(),
            moq_relay_token: String::new(),
            moq_routing: MoqRouting::Auto,
            loopback_only: true,
            enable_mdns: false,
            ..Default::default()
        };
        let host = LumaHost::bind(cfg, None).await.expect("bind host");
        let peer_id = SecretKey::generate().public();
        let peer_code = encode_device_code(&peer_id);

        let entry1 = PersistedPairedDevice {
            device_id: "cam-1001".to_string(),
            peer_endpoint_id: peer_code.clone(),
            alias: "Phone #1".to_string(),
            saved_selection: None,
            active_preset: PRESET_NATIVE_CLEAR.to_string(),
            saved_post: VideoPostParams::native_clear(),
        };
        assert!(
            host.shared
                .try_insert_paired_device(&peer_id, entry1)
                .is_ok()
        );

        let entry2 = PersistedPairedDevice {
            device_id: "cam-1002".to_string(),
            peer_endpoint_id: peer_code,
            alias: "Phone #2".to_string(),
            saved_selection: None,
            active_preset: PRESET_NATIVE_CLEAR.to_string(),
            saved_post: VideoPostParams::native_clear(),
        };
        assert_eq!(
            host.shared.try_insert_paired_device(&peer_id, entry2),
            Err(("Phone #1".to_string(), "cam-1001".to_string()))
        );

        // Even with empty announced_broadcasts (simulating Event::Present lost before pairing),
        // wake_or_spawn_device_subscriber derives canonical path and spawns a subscriber.
        host.shared.wake_or_spawn_device_subscriber("cam-1001", 1);
        let canonical = moq_broadcast_path(&host.shared.endpoint.id(), "cam-1001");
        assert_eq!(
            host.shared
                .announced_broadcasts
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&canonical)
                .map(String::as_str),
            Some("cam-1001")
        );
        assert!(
            host.shared
                .subscribers
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains_key(&format!("{canonical}#e1"))
        );

        // Removing the paired entry must also prune cached addr_hints.
        host.shared
            .addr_hints
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(peer_id, vec!["127.0.0.1:4567".parse().unwrap()]);
        assert!(host.shared.remove_paired_entry("cam-1001").is_some());
        assert!(
            !host
                .shared
                .addr_hints
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .contains_key(&peer_id)
        );

        host.shutdown().await;
    }

    #[tokio::test]
    async fn zero_group_track_finish_emits_session_write_advanced_and_sends_archive_drained() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (extra_tx, mut extra_rx) = mpsc::channel(16);
        let cfg = LumaHostConfig {
            host_name: "TestHost".to_string(),
            secret_key: Some(SecretKey::generate()),
            paired_db_path: Some(tmp.path().join("paired.json")),
            iroh_relay_mode: IrohRelayMode::Disabled,
            custom_iroh_relay_urls: Vec::new(),
            moq_relay_url: String::new(),
            moq_relay_token: String::new(),
            moq_routing: MoqRouting::Auto,
            loopback_only: true,
            enable_mdns: false,
            ..Default::default()
        };
        let host = LumaHost::bind(cfg, Some(extra_tx))
            .await
            .expect("bind host");
        let store = host.shared.current_store();
        store.ensure_track(
            "cam-empty",
            TrackSpec {
                width: 1920,
                height: 1080,
                nominal_fps: 60,
                rotation_90: Rotation90::Deg0,
                mirror_h: false,
                color_spec: ColorSpec::default(),
            },
        );

        handle_track_finish_msg(&host.shared, "cam-empty", 1, 0);

        let ev = tokio::time::timeout(Duration::from_secs(1), extra_rx.recv())
            .await
            .expect("event timeout")
            .expect("event present");
        match ev {
            NetHostEvent::SessionWriteAdvanced {
                epoch,
                device_id,
                progress,
                ..
            } => {
                assert_eq!(epoch, 1);
                assert_eq!(device_id, "cam-empty");
                assert_eq!(progress.expected_total_groups, Some(0));
                assert!(progress.track_finished);
            }
            other => panic!("expected SessionWriteAdvanced, got {other:?}"),
        }

        host.shutdown().await;
    }

    #[tokio::test]
    async fn draining_track_finish_nonzero_spawns_record_subscriber_for_reconnecting_camera() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cfg = LumaHostConfig {
            host_name: "TestHost".to_string(),
            secret_key: Some(SecretKey::generate()),
            paired_db_path: Some(tmp.path().join("paired.json")),
            iroh_relay_mode: IrohRelayMode::Disabled,
            custom_iroh_relay_urls: Vec::new(),
            moq_relay_url: String::new(),
            moq_relay_token: String::new(),
            moq_routing: MoqRouting::Auto,
            loopback_only: true,
            enable_mdns: false,
            ..Default::default()
        };
        let host = LumaHost::bind(cfg, None).await.expect("bind host");
        let peer_id = SecretKey::generate().public();
        host.shared
            .try_insert_paired_device(
                &peer_id,
                PersistedPairedDevice {
                    device_id: "cam-drain".to_string(),
                    peer_endpoint_id: encode_device_code(&peer_id),
                    alias: "Drain Cam".to_string(),
                    saved_selection: None,
                    active_preset: PRESET_NATIVE_CLEAR.to_string(),
                    saved_post: VideoPostParams::native_clear(),
                },
            )
            .expect("pair cam-drain");

        // Enter RECORD epoch 2, then stop to LIVE epoch 3 so epoch 2 moves to draining_record_store.
        host.advance_epoch("rec-ep2", 2, MODE_RECORD);
        host.advance_epoch("live-ep3", 3, MODE_LIVE);

        // Camera reconnects during LIVE epoch 3 and announces retired epoch 2 with 4 groups.
        handle_track_finish_msg(&host.shared, "cam-drain", 2, 4);

        let canonical = moq_broadcast_path(&host.shared.endpoint.id(), "cam-drain");
        let sub_key = format!("{canonical}#e2");
        {
            let subs = host
                .shared
                .subscribers
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let tracked = subs
                .get(&sub_key)
                .expect("draining epoch 2 subscriber must be spawned on TrackFinish");
            assert!(tracked.is_record);
            assert_eq!(tracked.epoch, 2);
        }

        host.shutdown().await;
    }

    #[tokio::test]
    async fn notify_archive_drained_clears_draining_store_and_acks_obsolete_or_already_finished_tracks()
     {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (extra_tx, mut extra_rx) = mpsc::channel(16);
        let cfg = LumaHostConfig {
            host_name: "TestHost".to_string(),
            secret_key: Some(SecretKey::generate()),
            paired_db_path: Some(tmp.path().join("paired.json")),
            iroh_relay_mode: IrohRelayMode::Disabled,
            custom_iroh_relay_urls: Vec::new(),
            moq_relay_url: String::new(),
            moq_relay_token: String::new(),
            moq_routing: MoqRouting::Auto,
            loopback_only: true,
            enable_mdns: false,
            ..Default::default()
        };
        let host = LumaHost::bind(cfg, Some(extra_tx))
            .await
            .expect("bind host");
        let peer_id = SecretKey::generate().public();
        host.shared
            .try_insert_paired_device(
                &peer_id,
                PersistedPairedDevice {
                    device_id: "cam-obsolete".to_string(),
                    peer_endpoint_id: encode_device_code(&peer_id),
                    alias: "Obs Cam".to_string(),
                    saved_selection: None,
                    active_preset: PRESET_NATIVE_CLEAR.to_string(),
                    saved_post: VideoPostParams::native_clear(),
                },
            )
            .expect("pair cam-obsolete");

        // Attach a real loopback dummy Connection so we can inspect outgoing HostMsg::ArchiveDrained.
        let dummy_server = crate::transport_iroh::bind_client_endpoint_on_port(
            None,
            vec![ALPN_CTRL.to_vec()],
            iroh::RelayMode::Disabled,
            None,
            true,
        )
        .await
        .expect("dummy server");
        let dummy_addr = dummy_server.addr();
        let dummy_accept = tokio::spawn({
            let ep = dummy_server.clone();
            async move { ep.accept().await.expect("inc").await.expect("conn") }
        });
        let dummy_conn = host
            .shared
            .endpoint
            .connect(dummy_addr, ALPN_CTRL)
            .await
            .expect("dummy connect");
        let _server_conn = dummy_accept.await.expect("accept");

        let (peer_tx, mut peer_rx) = mpsc::unbounded_channel::<HostMsg>();
        host.shared
            .peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                "cam-obsolete".to_string(),
                PeerHandle {
                    conn_gen: next_conn_gen(),
                    ctrl_tx: peer_tx,
                    conn: dummy_conn.clone(),
                    established_at: Instant::now(),
                    is_outbound: false,
                    alive: Arc::new(AtomicBool::new(true)),
                },
            );

        // Enter RECORD epoch 2, seed 1 received group marked track_finished, then stop to LIVE epoch 3.
        host.advance_epoch("rec-ep2", 2, MODE_RECORD);
        let rec_store = host.shared.current_store();
        let spec = TrackSpec {
            width: 1280,
            height: 720,
            nominal_fps: 60,
            rotation_90: Rotation90::Deg0,
            mirror_h: false,
            color_spec: ColorSpec::default(),
        };
        rec_store.ensure_track("cam-obsolete", spec);
        rec_store
            .append_frame(
                crate::unified_store::IngestFrame {
                    device_id: "cam-obsolete",
                    group_key: 0,
                    frame_id: 0,
                    gop_idr_frame_id: 0,
                    pts_us: 0,
                    capture_utc_us: 1_000,
                    flags: crate::FLAG_KEYFRAME,
                    annexb_bytes: &[0, 0, 0, 1, 0x26, 0x01],
                },
                Some(spec),
            )
            .expect("append frame");
        rec_store.set_track_progress_hint("cam-obsolete", None, Some(true));
        host.advance_epoch("live-ep3", 3, MODE_LIVE);
        // Drain SetCaptureState messages emitted by the two advance_epoch calls above.
        while peer_rx.try_recv().is_ok() {}

        // Case 1: Reconnecting camera resends TrackFinish for an already-finished draining track -> immediate ArchiveDrained.
        handle_track_finish_msg(&host.shared, "cam-obsolete", 2, 1);
        match peer_rx
            .try_recv()
            .expect("ArchiveDrained for already-finished track")
        {
            HostMsg::ArchiveDrained { epoch } => assert_eq!(epoch, 2),
            other => panic!("expected ArchiveDrained(2), got {other:?}"),
        }
        let _ = tokio::time::timeout(Duration::from_secs(1), extra_rx.recv())
            .await
            .expect("SessionWriteAdvanced timeout")
            .expect("SessionWriteAdvanced event");

        // Case 2: Spawn a draining subscriber for another unfinished device, then call notify_archive_drained(2).
        let peer2_id = SecretKey::generate().public();
        host.shared
            .try_insert_paired_device(
                &peer2_id,
                PersistedPairedDevice {
                    device_id: "cam-unfinished".to_string(),
                    peer_endpoint_id: encode_device_code(&peer2_id),
                    alias: "Unfinished Cam".to_string(),
                    saved_selection: None,
                    active_preset: PRESET_NATIVE_CLEAR.to_string(),
                    saved_post: VideoPostParams::native_clear(),
                },
            )
            .expect("pair cam-unfinished");
        handle_track_finish_msg(&host.shared, "cam-unfinished", 2, 4);
        let canonical = moq_broadcast_path(&host.shared.endpoint.id(), "cam-unfinished");
        let sub_key = format!("{canonical}#e2");
        assert!(
            host.shared
                .subscribers
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains_key(&sub_key),
            "unfinished draining track must spawn epoch-2 subscriber"
        );

        host.notify_archive_drained(2);
        assert!(
            host.shared
                .draining_record_store
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .is_none(),
            "notify_archive_drained must clear draining_record_store for <= epoch"
        );
        assert!(
            !host
                .shared
                .subscribers
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains_key(&sub_key),
            "notify_archive_drained must cancel and remove stale draining subscribers"
        );
        match peer_rx.try_recv().expect("broadcast ArchiveDrained(2)") {
            HostMsg::ArchiveDrained { epoch } => assert_eq!(epoch, 2),
            other => panic!("expected broadcast ArchiveDrained(2), got {other:?}"),
        }

        // Case 3: Late camera reconnects with obsolete non-zero epoch 2 after archive finished -> immediate ArchiveDrained, no respawn.
        handle_track_finish_msg(&host.shared, "cam-obsolete", 2, 9);
        match peer_rx
            .try_recv()
            .expect("ArchiveDrained for obsolete epoch 2")
        {
            HostMsg::ArchiveDrained { epoch } => assert_eq!(epoch, 2),
            other => panic!("expected ArchiveDrained(2), got {other:?}"),
        }
        assert!(
            host.shared
                .subscribers
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_empty(),
            "obsolete epoch TrackFinish must NOT respawn any draining subscriber"
        );

        dummy_conn.close(0u32.into(), b"done");
        dummy_server.close().await;
        host.shutdown().await;
    }

    #[tokio::test]
    async fn rapid_set_peer_selection_coalesces_and_flushes_on_shutdown() {
        use crate::protocol::{AntibandingMode, ExposureMode, FocusMode};

        let tmp = tempfile::tempdir().expect("tempdir");
        let paired_path = tmp.path().join("paired_devices.json");
        let cfg = LumaHostConfig {
            host_name: "CoalesceHost".to_string(),
            secret_key: Some(SecretKey::generate()),
            paired_db_path: Some(paired_path.clone()),
            iroh_relay_mode: IrohRelayMode::Disabled,
            custom_iroh_relay_urls: Vec::new(),
            moq_relay_url: String::new(),
            moq_relay_token: String::new(),
            moq_routing: MoqRouting::Auto,
            loopback_only: true,
            enable_mdns: false,
            ..Default::default()
        };
        let host = LumaHost::bind(cfg, None).await.expect("bind host");
        let peer_id = SecretKey::generate().public();
        host.shared
            .try_insert_paired_device(
                &peer_id,
                PersistedPairedDevice {
                    device_id: "cam-1001".to_string(),
                    peer_endpoint_id: encode_device_code(&peer_id),
                    alias: "Phone #1".to_string(),
                    saved_selection: None,
                    active_preset: PRESET_NATIVE_CLEAR.to_string(),
                    saved_post: VideoPostParams::native_clear(),
                },
            )
            .expect("insert paired device");

        let make_sel = |zoom: i32| MediaSelection {
            live_profile_id: "live_1080p60".to_string(),
            live_bitrate_bps: 6_000_000,
            record_profile_id: "rec_1080p240".to_string(),
            record_bitrate_bps: 20_000_000,
            lens_id: "0".to_string(),
            rotation_adjustment_degrees: 0,
            zoom_ratio_x100: zoom,
            exposure_compensation: 0,
            antibanding_mode: AntibandingMode::Hz50,
            mirror_horizontal: false,
            exposure_mode: ExposureMode::Auto,
            exposure_time_ns: 0,
            sensitivity_iso: 0,
            focus_mode: FocusMode::Manual,
            focus_distance_millidiopters: 1200,
            isp_denoise_minimal: false,
        };

        for step in 0..25i32 {
            assert!(host.set_peer_selection("cam-1001", make_sel(100 + step)));
        }

        host.shutdown().await;

        let (_, reloaded, reset_reason) = load_paired_store_file(Some(&paired_path));
        assert!(reset_reason.is_none());
        let saved = reloaded
            .get("cam-1001")
            .and_then(|d| d.saved_selection.as_ref())
            .expect("final coalesced selection must be persisted on shutdown");
        assert_eq!(saved.zoom_ratio_x100, 124);
        assert_eq!(saved.focus_mode, FocusMode::Auto);
        assert_eq!(saved.focus_distance_millidiopters, 0);
    }

    #[cfg(feature = "mobile-core")]
    #[tokio::test]
    async fn unpaired_lan_presence_enables_relayless_bind_and_rebind_after_unpair() {
        use crate::protocol::{ClientConfig, MobileEvent, MobileEventListener};

        let tmp = tempfile::tempdir().expect("tempdir");
        let cfg = LumaHostConfig {
            host_name: "PresenceHost".to_string(),
            secret_key: Some(SecretKey::generate()),
            paired_db_path: Some(tmp.path().join("paired.json")),
            iroh_relay_mode: IrohRelayMode::Disabled,
            custom_iroh_relay_urls: Vec::new(),
            iroh_relay_token: String::new(),
            moq_relay_url: String::new(),
            moq_relay_token: String::new(),
            moq_routing: MoqRouting::Auto,
            loopback_only: true,
            enable_mdns: false,
            ..Default::default()
        };
        let host = LumaHost::bind(cfg, None).await.expect("bind host");
        let host_id = host.shared.endpoint.id();
        let host_code = host.host_device_code();
        let host_csv = host
            .shared
            .endpoint
            .addr()
            .ip_addrs()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",");
        assert!(!host_csv.is_empty(), "host must expose loopback address");

        struct AutoApprove {
            client: std::sync::OnceLock<Arc<crate::mobile_client::LumaMobileClient>>,
        }
        impl MobileEventListener for AutoApprove {
            fn on_event(&self, ev: MobileEvent) {
                if let MobileEvent::BindRequestReceived { request_id, .. } = ev
                    && let Some(c) = self.client.get()
                {
                    let _ = c.respond_bind_request(request_id, true);
                }
            }
        }
        struct Proxy(Arc<AutoApprove>);
        impl MobileEventListener for Proxy {
            fn on_event(&self, ev: MobileEvent) {
                self.0.on_event(ev);
            }
        }
        let cb = Arc::new(AutoApprove {
            client: std::sync::OnceLock::new(),
        });
        let client_cfg = ClientConfig {
            device_model: "PresencePhone".to_string(),
            os: "TestOS".to_string(),
            os_version: "1.0".to_string(),
            secret_path: tmp.path().join("mob_secret").to_string_lossy().into_owned(),
            paired_host_path: tmp
                .path()
                .join("mobile_paired.json")
                .to_string_lossy()
                .into_owned(),
            ram_budget_bytes: 16 * 1024 * 1024,
            iroh_relay_url: "disabled".to_string(),
            iroh_relay_token: String::new(),
            moq_relay_url: "disabled".to_string(),
            moq_relay_token: String::new(),
        };
        let client = crate::mobile_client::LumaMobileClient::new(
            client_cfg,
            Box::new(Proxy(Arc::clone(&cb))),
        )
        .expect("mobile client");
        let _ = cb.client.set(Arc::clone(&client));
        let mobile_code = client.device_code();
        let mobile_id = parse_device_code(&mobile_code).expect("parse mobile code");

        let caps = crate::protocol::DeviceCapabilities {
            bluetooth_audio: false,
            lenses: vec![],
            live_profiles: vec![],
            record_profiles: vec![],
            current_selection: crate::protocol::MediaSelection {
                live_profile_id: "720p30".to_string(),
                live_bitrate_bps: 3_000_000,
                record_profile_id: "1080p60".to_string(),
                record_bitrate_bps: 10_000_000,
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
        let c_start = Arc::clone(&client);
        tokio::task::spawn_blocking(move || c_start.start(caps))
            .await
            .unwrap()
            .expect("client start");
        client.add_lan_addr(format!("{host_code} (2)"), host_csv);

        let wait_for_hint = || async {
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    if host
                        .shared
                        .unpaired_lan_hints
                        .read()
                        .unwrap_or_else(|e| e.into_inner())
                        .contains_key(&mobile_id)
                    {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            })
            .await
            .expect("host must learn unpaired mobile LAN address via ClientMsg::LanPresence");
        };

        // First bind with ZERO register_addr_hint and relay disabled.
        wait_for_hint().await;
        let bound = host
            .bind_device_by_code(&mobile_code, None, CancellationToken::new())
            .await
            .expect("relay-less first bind via LanPresence");
        assert!(
            !host
                .shared
                .unpaired_lan_hints
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .contains_key(&mobile_id),
            "binding must clear mobile from unpaired_lan_hints"
        );
        assert_ne!(host_id, mobile_id);

        // Wait until the upgraded live control session is registered before unpairing.
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if host
                    .shared
                    .peers
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .contains_key(&bound.device_id)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("bound control session must register on host");

        // Unpair from host; mobile must automatically re-announce LanPresence without a new add_lan_addr call.
        assert!(host.unpair_peer(&bound.device_id, "test_unpair"));
        tokio::time::timeout(Duration::from_secs(5), async {
            while client.is_paired() {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("mobile must clear pairing after host unpair");

        wait_for_hint().await;
        let rebound = host
            .bind_device_by_code(&mobile_code, None, CancellationToken::new())
            .await
            .expect("relay-less re-bind after unpair via LanPresence");
        assert_ne!(rebound.device_id, "");

        let c_disc = Arc::clone(&client);
        let _ = tokio::task::spawn_blocking(move || c_disc.disconnect()).await;
        host.shutdown().await;
    }
}
