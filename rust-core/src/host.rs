use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::task::Poll;
use std::time::{Duration, Instant};

use bytes::Bytes;
use iroh::endpoint::transports::CustomTransport;
use iroh::endpoint::{Connection, RecvStream, SendStream};
use iroh::protocol::{AcceptError, ProtocolHandler, Router};
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMap, RelayMode, SecretKey, TransportAddr};
use serde::Deserialize;
use tokio::io::{AsyncRead, ReadBuf};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, broadcast, mpsc};
use tokio::task::JoinSet;
pub use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::clock::{CLOCK_PING_LEN, ClockPing, ClockPong, clock_mono_us, host_timeline_us};
use crate::crypto::{
    backup_corrupt_file, default_iroh_relay_url, default_relay_token, default_udp_relay_addr,
    is_transient_fs_lock_error, write_file_atomic,
};
use crate::impairment::ImpairmentController;
use crate::lan_proxy::LanImpairmentFrontProxy;
use crate::protocol::{
    ALPN_LTP_V2, BIND_CONFIRM_TIMEOUT_SECS, ClientError, ClientMsg, CtrlStreamStatus,
    EpochSpoolSummary, FLAG_KEYFRAME, HostMsg, IrohRelayMode, LTP_FRAME_HEADER_LEN,
    LTP_PROTOCOL_VERSION, LUMA_MDNS_SERVICE_NAME, LinkPathKind, LiveFramePacket, LiveFrameSink,
    LtpFrameHeader, LumaRoutingMode, MAX_PREAUTH_CTRL_FRAME_LEN, MODE_LIVE, MODE_RECORD,
    MODE_STANDBY,
    MediaSelection, NetHostEvent, PAIRED_STORE_SCHEMA_VERSION, PRESET_NATIVE_CLEAR,
    PairedStoreAlert, PeerMetadataUpdate, PersistedPairedDevice, PersistedPairedStore,
    TrackDrainProgress, TrackSpec, TrackStopReason, TransportPolicy, UNI_STREAM_BACKFILL,
    UNI_STREAM_LIVE_FRAME, VideoPostParams, accept_ctrl_uni, accept_host_ctrl_uni,
    drain_uni_to_fin_bounded, encode_endpoint_id, format_device_display_name,
    format_protocol_version_mismatch, next_conn_gen, normalize_device_code, open_ctrl_uni,
    parse_endpoint_id, read_ctrl_msg, read_ctrl_msg_bounded, reject_ctrl_uni, write_ctrl_msg,
};
use crate::registry::resolve_device_code_udp;
use crate::transport_iroh::{
    EndpointBindOptions, LumaPathSelector, LumaUdpRelayTransport, MdnsHandle,
    apply_endpoint_relay_map, bind_endpoint_with_opts, canonical_socket_addr,
    collect_conn_ip_addrs, encode_lumaudp2_addr, inspect_connection_path_resolved, peer_short_id,
    resolve_relay_map, resolve_socket_addr_async,
};
use crate::unified_store::{IngestFrame, UnifiedSessionStore};

const INBOUND_SILENCE_WATCHDOG: Duration = Duration::from_secs(12);
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(3);
const UNPAIRED_LAN_HINT_TTL: Duration = Duration::from_secs(120);
const MAX_UNPAIRED_LAN_HINTS: usize = 64;
const EXTRA_EVENT_CONTROL_RESERVE: usize = 16;
const ARCHIVE_WATERMARK_INTERVAL: Duration = Duration::from_millis(200);
const ARCHIVE_WATERMARK_IMMEDIATE_BYTES: usize = 512 * 1024;
const HOST_STREAM_SLAB_BYTES: usize = 2 * 1024 * 1024;
const MAX_MEDIA_FRAME_BYTES: usize = 32 * 1024 * 1024;
const MAX_CONCURRENT_PRE_AUTH_CONNS: usize = 32;
const MAX_CONCURRENT_BACKFILL_STREAMS: usize = 16;
const BACKFILL_READ_INIT_BYTES: usize = 64 * 1024;
const BACKFILL_READ_CHUNK_BYTES: usize = 256 * 1024;
const MBB_OLD_DRAIN_TIMEOUT: Duration = Duration::from_millis(500);
const MAX_PENDING_LIVE_UNI_STREAMS: usize = 256;
const MAX_DRAINING_LIVE_UNI_STREAMS: usize = 256;
const MAX_PRELUDE_INFLIGHT: usize = 128;
const UNI_PRELUDE_TIMEOUT: Duration = Duration::from_secs(15);
const HOST_INGEST_QUEUE_CAPACITY: usize = 4096;
const UNPAIR_FORCE_CLOSE_TIMEOUT: Duration = Duration::from_millis(200);
const STALE_BACKFILL_DRAINED_COOLDOWN: Duration = Duration::from_millis(500);
const DEFAULT_POST_RECORD_DRAIN_TIMEOUT_SECS: u32 = 60;
const MAX_POST_RECORD_DRAIN_TIMEOUT_SECS: u32 = 300;

#[inline]
fn is_track_drain_complete(progress: TrackDrainProgress) -> bool {
    progress.track_finished
        && progress
            .expected_total_frames
            .is_some_and(|exp| progress.contiguous_frames >= exp)
}

/// Single authoritative startup outcome of loading `state/paired_devices.json`,
/// shared by `DeviceStore` and `LumaHost` to prevent split-brain reads or destructive overwrites.
#[derive(Debug, Clone)]
pub enum PairedStoreLoadOutcome {
    Loaded(HashMap<String, PersistedPairedDevice>),
    LegacySchemaReset {
        found_version: u32,
    },
    CorruptBackedUp {
        backup_path: PathBuf,
        reason: String,
    },
    ReadLocked {
        reason: String,
    },
}

impl PairedStoreLoadOutcome {
    #[must_use]
    pub fn devices(&self) -> Option<&HashMap<String, PersistedPairedDevice>> {
        match self {
            Self::Loaded(map) => Some(map),
            _ => None,
        }
    }

    #[must_use]
    pub const fn is_readonly(&self) -> bool {
        matches!(self, Self::ReadLocked { .. })
    }

    #[must_use]
    pub fn to_alert(&self) -> Option<PairedStoreAlert> {
        match self {
            Self::Loaded(_) => None,
            Self::LegacySchemaReset { found_version } => Some(PairedStoreAlert::LegacySchemaReset {
                found_version: *found_version,
            }),
            Self::CorruptBackedUp {
                backup_path,
                reason,
            } => Some(PairedStoreAlert::CorruptBackedUp {
                backup_path: backup_path.display().to_string(),
                reason: reason.clone(),
            }),
            Self::ReadLocked { reason } => Some(PairedStoreAlert::ReadLocked {
                reason: reason.clone(),
            }),
        }
    }
}

#[derive(Default)]
struct PeerProgressTracker {
    unacked_wm_bytes: AtomicU64,
    last_emit_mono_ms: AtomicU64,
}

impl PeerProgressTracker {
    #[inline]
    fn note_ingested_and_check_due(&self, added_bytes: usize, force: bool) -> bool {
        let now_ms = (clock_mono_us().max(0) / 1000) as u64;
        let accum = self
            .unacked_wm_bytes
            .fetch_add(added_bytes as u64, Ordering::AcqRel)
            .saturating_add(added_bytes as u64);
        let prev_ms = self.last_emit_mono_ms.load(Ordering::Acquire);
        let interval_ms = ARCHIVE_WATERMARK_INTERVAL.as_millis() as u64;
        if force
            || accum >= ARCHIVE_WATERMARK_IMMEDIATE_BYTES as u64
            || prev_ms == 0
            || now_ms.saturating_sub(prev_ms) >= interval_ms
        {
            self.unacked_wm_bytes.store(0, Ordering::Release);
            self.last_emit_mono_ms.store(now_ms.max(1), Ordering::Release);
            true
        } else {
            false
        }
    }
}

struct HostIngestJob {
    store: Arc<UnifiedSessionStore>,
    device_id: Arc<str>,
    epoch: u32,
    spec: TrackSpec,
    frame_id: u32,
    gop_idr_frame_id: u32,
    capture_utc_us: i64,
    flags: u32,
    annexb: Bytes,
    ctrl_tx: mpsc::UnboundedSender<HostMsg>,
    progress_tracker: Arc<PeerProgressTracker>,
    ingest_allowed: Arc<AtomicBool>,
}

enum HostIngestCmd {
    Frame(Box<HostIngestJob>),
    Shutdown,
}

#[inline]
fn is_droppable_extra_event(ev: &NetHostEvent) -> bool {
    matches!(
        ev,
        NetHostEvent::TelemetryUpdated { .. }
            | NetHostEvent::SessionWriteAdvanced {
                progress: TrackDrainProgress {
                    track_finished: false,
                    ..
                },
                ..
            }
    )
}

#[inline]
fn try_send_extra_event(tx: &mpsc::Sender<NetHostEvent>, ev: NetHostEvent) -> Option<NetHostEvent> {
    if is_droppable_extra_event(&ev) {
        if tx.capacity() > EXTRA_EVENT_CONTROL_RESERVE {
            let _ = tx.try_send(ev);
        }
        None
    } else {
        match tx.try_send(ev) {
            Ok(()) => None,
            Err(tokio::sync::mpsc::error::TrySendError::Full(unsent)) => Some(unsent),
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => None,
        }
    }
}

#[derive(Clone)]
pub struct LumaHostConfig {
    pub session_id: String,
    pub host_name: String,
    pub bind_port: u16,
    pub loopback_only: bool,
    pub iroh_relay_mode: IrohRelayMode,
    pub custom_iroh_relay_urls: Vec<String>,
    pub iroh_relay_token: String,
    pub udp_relay_addr: String,
    pub routing_mode: LumaRoutingMode,
    pub enable_mdns: bool,
    pub secret_key: Option<SecretKey>,
    pub paired_db_path: Option<PathBuf>,
    pub initial_paired_store: Option<PairedStoreLoadOutcome>,
    pub custom_transports: Vec<Arc<dyn CustomTransport>>,
    pub clear_ip_transports: bool,
    pub enable_test_impairment: bool,
    pub post_record_drain_timeout_secs: u32,
}

impl std::fmt::Debug for LumaHostConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LumaHostConfig")
            .field("session_id", &self.session_id)
            .field("host_name", &self.host_name)
            .field("bind_port", &self.bind_port)
            .field("loopback_only", &self.loopback_only)
            .field("iroh_relay_mode", &self.iroh_relay_mode)
            .field("udp_relay_addr", &self.udp_relay_addr)
            .field("routing_mode", &self.routing_mode)
            .field("enable_test_impairment", &self.enable_test_impairment)
            .field(
                "post_record_drain_timeout_secs",
                &self.post_record_drain_timeout_secs,
            )
            .finish_non_exhaustive()
    }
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
            iroh_relay_mode: IrohRelayMode::Default,
            custom_iroh_relay_urls: Vec::new(),
            iroh_relay_token: default_relay_token(),
            udp_relay_addr: default_udp_relay_addr(),
            routing_mode: LumaRoutingMode::Auto,
            enable_mdns: true,
            secret_key: None,
            paired_db_path: None,
            initial_paired_store: None,
            custom_transports: Vec::new(),
            clear_ip_transports: false,
            enable_test_impairment: false,
            post_record_drain_timeout_secs: DEFAULT_POST_RECORD_DRAIN_TIMEOUT_SECS,
        }
    }
}

impl LumaHostConfig {
    pub fn transport_policy(&self) -> TransportPolicy {
        TransportPolicy {
            iroh_relay_mode: self.iroh_relay_mode,
            custom_iroh_relay_urls: self.custom_iroh_relay_urls.clone(),
            iroh_relay_token: resolve_effective_relay_token(
                self.iroh_relay_mode,
                &self.iroh_relay_token,
            ),
            udp_relay_addr: resolve_effective_udp_relay_str(
                self.iroh_relay_mode,
                &self.udp_relay_addr,
            ),
            routing_mode: self.routing_mode,
        }
    }
}

struct PeerHandle {
    conn_gen: u64,
    ctrl_tx: mpsc::UnboundedSender<HostMsg>,
    conn: Connection,
    alive: Arc<AtomicBool>,
    ingest_allowed: Arc<AtomicBool>,
    shutdown: CancellationToken,
}

#[derive(Default)]
struct PairedPersistState {
    dirty: bool,
    running: bool,
}

struct UnpairedLanHint {
    addrs: Vec<SocketAddr>,
    device_code: Option<String>,
    seen_at: Instant,
}

struct DrainingRecordState {
    epoch: u32,
    store: Arc<UnifiedSessionStore>,
    deadline: Instant,
    deadline_mono_ms: u64,
    exclusive_devices: HashSet<String>,
}

struct HostShared {
    config: RwLock<LumaHostConfig>,
    endpoint: Endpoint,
    endpoint_relay_map: tokio::sync::Mutex<RelayMap>,
    relay_policy_gen: AtomicU64,
    iroh_relay_severed: AtomicBool,
    udp_relay_transport: Arc<LumaUdpRelayTransport>,
    impairment: Option<Arc<ImpairmentController>>,
    lan_proxy: Option<Arc<LanImpairmentFrontProxy>>,
    path_selector: Arc<LumaPathSelector>,
    _mdns: Option<MdnsHandle>,
    active_epoch: AtomicU32,
    active_mode: AtomicU8,
    next_bind_req_id: AtomicU64,
    store: RwLock<Arc<UnifiedSessionStore>>,
    draining_state: RwLock<Option<DrainingRecordState>>,
    post_record_drain_timeout_secs: AtomicU32,
    drain_deadline_notify: Notify,
    paired_devices: RwLock<HashMap<String, PersistedPairedDevice>>,
    paired_db_readonly: AtomicBool,
    paired_io_lock: Mutex<()>,
    paired_persist: Mutex<PairedPersistState>,
    paired_persist_done: Notify,
    addr_hints: RwLock<HashMap<EndpointId, Vec<SocketAddr>>>,
    code_hints: RwLock<HashMap<String, EndpointId>>,
    unpaired_lan_hints: RwLock<HashMap<EndpointId, UnpairedLanHint>>,
    device_consumers: RwLock<HashMap<String, (bool, bool)>>,
    pre_auth_permits: Arc<Semaphore>,
    peers: Mutex<HashMap<String, PeerHandle>>,
    live_frame_sink: RwLock<Option<Arc<dyn LiveFrameSink>>>,
    ingest_tx: mpsc::Sender<HostIngestCmd>,
    ingest_queued: AtomicUsize,
    event_tx: broadcast::Sender<NetHostEvent>,
    /// Strictly FIFO event queue fed into a single forwarder task (never spawns unordered
    /// per-event tasks when `extra_event_tx` fills up).
    extra_event_tx: Option<(mpsc::UnboundedSender<NetHostEvent>, Arc<AtomicUsize>)>,
    rt_handle: tokio::runtime::Handle,
    shutdown: CancellationToken,
}

impl HostShared {
    fn emit(&self, ev: NetHostEvent) {
        if let Some((ref tx, ref pending)) = self.extra_event_tx {
            if self.event_tx.receiver_count() > 0 {
                let _ = self.event_tx.send(ev.clone());
            }
            if is_droppable_extra_event(&ev) && pending.load(Ordering::Acquire) > 16 {
                return;
            }
            pending.fetch_add(1, Ordering::AcqRel);
            if tx.send(ev).is_err() {
                pending.fetch_sub(1, Ordering::AcqRel);
            }
        } else if self.event_tx.receiver_count() > 0 {
            let _ = self.event_tx.send(ev);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_ingest_progress(
        &self,
        store: &UnifiedSessionStore,
        epoch: u32,
        device_id: &str,
        progress: TrackDrainProgress,
        added_bytes: usize,
        tracker: &PeerProgressTracker,
        ctrl_tx: &mpsc::UnboundedSender<HostMsg>,
    ) {
        let complete = is_track_drain_complete(progress);
        let force = complete || progress.total_received_frames == 1;
        let due = tracker.note_ingested_and_check_due(added_bytes, force);
        if complete || due {
            let _ = ctrl_tx.send(HostMsg::ArchiveWatermark {
                epoch,
                contiguous_frames: progress.contiguous_frames,
                complete,
            });
        }
        if due {
            self.emit(NetHostEvent::SessionWriteAdvanced {
                session_id: store.session_id().to_string(),
                epoch,
                device_id: device_id.to_string(),
                progress,
            });
        }
        if complete {
            self.maybe_release_exclusive_drain_device(epoch, device_id);
        }
    }

    fn current_store(&self) -> Arc<UnifiedSessionStore> {
        Arc::clone(&self.store.read().unwrap_or_else(|e| e.into_inner()))
    }

    fn store_for_epoch(&self, epoch: u32) -> Option<Arc<UnifiedSessionStore>> {
        if self.active_mode.load(Ordering::Acquire) == MODE_RECORD {
            let cur = self.current_store();
            if cur.epoch() == epoch {
                return Some(cur);
            }
        }
        let drain = self
            .draining_state
            .read()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(ref st) = *drain
            && st.epoch == epoch
        {
            return Some(Arc::clone(&st.store));
        }
        None
    }

    fn maybe_release_exclusive_drain_device(&self, epoch: u32, device_id: &str) {
        let should_release = self
            .draining_state
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .is_some_and(|st| st.epoch == epoch && st.exclusive_devices.contains(device_id));
        if !should_release {
            return;
        }
        let peers = self.peers.lock().unwrap_or_else(|e| e.into_inner());
        let removed = {
            let mut guard = self
                .draining_state
                .write()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(ref mut st) = *guard
                && st.epoch == epoch
            {
                st.exclusive_devices.remove(device_id)
            } else {
                false
            }
        };
        if !removed {
            return;
        }
        let active_epoch = self.active_epoch.load(Ordering::Acquire);
        let hw_mode = self.target_hw_mode_for_device(device_id);
        if let Some(peer) = peers.get(device_id) {
            let _ = peer.ctrl_tx.send(HostMsg::SetCaptureState {
                hw_mode,
                epoch: active_epoch,
            });
        }
        self.emit(NetHostEvent::ExclusiveDrainUpdated {
            device_id: device_id.to_string(),
            epoch,
            active: false,
            deadline_mono_ms: None,
        });
        self.drain_deadline_notify.notify_one();
    }

    fn abandon_exclusive_drain_device_for_epoch(
        &self,
        device_id: &str,
        expected_epoch: Option<u32>,
    ) -> bool {
        let peers = self.peers.lock().unwrap_or_else(|e| e.into_inner());
        let removed = {
            let mut guard = self
                .draining_state
                .write()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(ref mut st) = *guard
                && expected_epoch.is_none_or(|ep| st.epoch == ep)
                && st.exclusive_devices.remove(device_id)
            {
                Some((st.epoch, Arc::clone(&st.store)))
            } else {
                None
            }
        };
        let Some((drained_epoch, drained_store)) = removed else {
            return false;
        };
        let progress = drained_store.mark_track_abandoned(device_id);
        self.emit(NetHostEvent::SessionWriteAdvanced {
            session_id: drained_store.session_id().to_string(),
            epoch: drained_epoch,
            device_id: device_id.to_string(),
            progress,
        });
        let active_epoch = self.active_epoch.load(Ordering::Acquire);
        let hw_mode = self.target_hw_mode_for_device(device_id);
        if let Some(peer) = peers.get(device_id) {
            let _ = peer.ctrl_tx.send(HostMsg::ArchiveDrained {
                epoch: drained_epoch,
            });
            let _ = peer.ctrl_tx.send(HostMsg::SetCaptureState {
                hw_mode,
                epoch: active_epoch,
            });
        }
        self.emit(NetHostEvent::ExclusiveDrainUpdated {
            device_id: device_id.to_string(),
            epoch: drained_epoch,
            active: false,
            deadline_mono_ms: None,
        });
        self.drain_deadline_notify.notify_one();
        true
    }

    fn expire_overdue_exclusive_drains_at(&self, now: Instant) -> usize {
        let overdue = {
            let guard = self
                .draining_state
                .read()
                .unwrap_or_else(|e| e.into_inner());
            match guard.as_ref() {
                Some(st) if now >= st.deadline && !st.exclusive_devices.is_empty() => {
                    let mut devices: Vec<String> = st.exclusive_devices.iter().cloned().collect();
                    devices.sort();
                    Some((st.epoch, devices))
                }
                _ => None,
            }
        };
        let Some((epoch, devices)) = overdue else {
            return 0;
        };
        let mut abandoned = 0usize;
        for dev_id in devices {
            if self.abandon_exclusive_drain_device_for_epoch(&dev_id, Some(epoch)) {
                abandoned += 1;
            }
        }
        abandoned
    }

    fn full_transport_policy_snapshot(&self) -> TransportPolicy {
        self.config
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .transport_policy()
    }

    fn find_paired_by_endpoint(&self, remote_id: &EndpointId) -> Option<PersistedPairedDevice> {
        let guard = self
            .paired_devices
            .read()
            .unwrap_or_else(|e| e.into_inner());
        guard
            .values()
            .find(|entry| {
                parse_endpoint_id(&entry.peer_endpoint_id)
                    .map(|id| &id == remote_id)
                    .unwrap_or(false)
            })
            .cloned()
    }

    fn offline_paired_peer_ids(&self) -> Vec<EndpointId> {
        let online_ids: std::collections::HashSet<String> = {
            let peers = self.peers.lock().unwrap_or_else(|e| e.into_inner());
            peers
                .iter()
                .filter(|(_, h)| h.alive.load(Ordering::Acquire))
                .map(|(k, _)| k.clone())
                .collect()
        };
        let guard = self
            .paired_devices
            .read()
            .unwrap_or_else(|e| e.into_inner());
        guard
            .iter()
            .filter(|(dev_id, _)| !online_ids.contains(*dev_id))
            .filter_map(|(_, entry)| parse_endpoint_id(&entry.peer_endpoint_id).ok())
            .collect()
    }

    fn resolve_local_device_code_hint(&self, device_code: &str) -> Option<EndpointId> {
        if let Some(&ep_id) = self
            .code_hints
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(device_code)
        {
            return Some(ep_id);
        }
        let now = Instant::now();
        let guard = self
            .unpaired_lan_hints
            .read()
            .unwrap_or_else(|e| e.into_inner());
        guard.iter().find_map(|(&ep_id, hint)| {
            if now.duration_since(hint.seen_at) <= UNPAIRED_LAN_HINT_TTL
                && hint.device_code.as_deref() == Some(device_code)
            {
                Some(ep_id)
            } else {
                None
            }
        })
    }

    fn resolve_registry_udp_target(&self) -> (Option<String>, String, bool) {
        let cfg = self.config.read().unwrap_or_else(|e| e.into_inner());
        if cfg.iroh_relay_mode != IrohRelayMode::Disabled {
            let eff = resolve_effective_udp_relay_str(cfg.iroh_relay_mode, &cfg.udp_relay_addr);
            let tok = resolve_effective_relay_token(cfg.iroh_relay_mode, &cfg.iroh_relay_token);
            let target = (!eff.is_empty() && !eff.eq_ignore_ascii_case("disabled")).then_some(eff);
            (target, tok, cfg.loopback_only)
        } else if cfg.loopback_only {
            let raw = cfg.udp_relay_addr.trim();
            if !raw.is_empty() && !raw.eq_ignore_ascii_case("disabled") {
                let tok = {
                    let t = cfg.iroh_relay_token.trim();
                    if t.is_empty() {
                        default_relay_token()
                    } else {
                        t.to_string()
                    }
                };
                (Some(raw.to_string()), tok, true)
            } else {
                (None, String::new(), true)
            }
        } else {
            (None, String::new(), false)
        }
    }

    fn build_peer_dial_addr(&self, peer_id: EndpointId) -> EndpointAddr {
        let mut addr = EndpointAddr::new(peer_id);
        let cfg = self.config.read().unwrap_or_else(|e| e.into_inner());
        let force_relay = cfg.routing_mode == LumaRoutingMode::ForceRelay;

        if !force_relay && !cfg.clear_ip_transports {
            let peer_short = peer_short_id(&peer_id);
            let push_ip = |addr: &mut EndpointAddr, sa: SocketAddr| {
                if let Some(ref proxy) = self.lan_proxy {
                    match proxy.ensure_loopback_peer(sa, Some(peer_short)) {
                        Ok(lb_sa) => {
                            addr.addrs.insert(TransportAddr::Ip(lb_sa));
                        }
                        Err(err) => {
                            warn!(%sa, %err, "LAN impairment proxy failed creating outbound slot");
                        }
                    }
                } else {
                    addr.addrs.insert(TransportAddr::Ip(sa));
                }
            };
            if let Some(hints) = self
                .addr_hints
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .get(&peer_id)
            {
                for &sa in hints {
                    push_ip(&mut addr, sa);
                }
            }
            let now = Instant::now();
            if let Some(hint) = self
                .unpaired_lan_hints
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .get(&peer_id)
                && now.duration_since(hint.seen_at) <= UNPAIRED_LAN_HINT_TTL
            {
                for &sa in &hint.addrs {
                    push_ip(&mut addr, sa);
                }
            }
        }
        if !cfg.custom_transports.is_empty() {
            addr.addrs.insert(TransportAddr::Custom(
                crate::impairment::encode_sim_addr(peer_id),
            ));
        }
        if let Some(udp_sa) = self.udp_relay_transport.relay_addr() {
            addr.addrs.insert(TransportAddr::Custom(encode_lumaudp2_addr(
                udp_sa,
                peer_short_id(&peer_id),
            )));
        }
        if !self.iroh_relay_severed.load(Ordering::Acquire) {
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
        }
        addr
    }

    fn associate_conn_with_lan_proxy(&self, conn: &Connection) {
        let Some(ref proxy) = self.lan_proxy else {
            return;
        };
        let short_id = peer_short_id(&conn.remote_id());
        for sa in collect_conn_ip_addrs(conn) {
            proxy.associate_loopback_peer(sa, short_id);
        }
    }

    fn resolved_conn_ip_addrs(&self, conn: &Connection) -> Vec<SocketAddr> {
        let raw = collect_conn_ip_addrs(conn);
        let Some(ref proxy) = self.lan_proxy else {
            return raw;
        };
        let mut out = Vec::with_capacity(raw.len());
        for sa in raw {
            let resolved = match proxy.resolve_real_peer_addr(sa) {
                Some(real) => real,
                None if !proxy.is_loopback_only() && sa.ip().is_loopback() => continue,
                None => sa,
            };
            if !out.contains(&resolved) {
                out.push(resolved);
            }
        }
        out
    }

    fn inspect_conn_path(&self, conn: &Connection) -> (LinkPathKind, u64) {
        inspect_connection_path_resolved(conn, Some(&self.endpoint), |sa| {
            self.lan_proxy
                .as_ref()
                .and_then(|p| p.resolve_real_peer_addr(sa))
                .unwrap_or(sa)
        })
    }

    fn record_conn_addr_hints(&self, conn: &Connection) {
        let peer_id = conn.remote_id();
        let addrs = self.resolved_conn_ip_addrs(conn);
        if !addrs.is_empty() {
            self.addr_hints
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .insert(peer_id, addrs);
        }
    }

    fn record_unpaired_lan_hint(&self, conn: &Connection, raw_device_code: &str) {
        let peer_id = conn.remote_id();
        if self.find_paired_by_endpoint(&peer_id).is_some() {
            return;
        }
        let addrs = self.resolved_conn_ip_addrs(conn);
        if addrs.is_empty() {
            return;
        }
        let code_opt = normalize_device_code(raw_device_code).ok();
        let now = Instant::now();
        let mut guard = self
            .unpaired_lan_hints
            .write()
            .unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, hint| now.duration_since(hint.seen_at) <= UNPAIRED_LAN_HINT_TTL);
        if !guard.contains_key(&peer_id)
            && guard.len() >= MAX_UNPAIRED_LAN_HINTS
            && let Some(oldest_key) = guard
                .iter()
                .min_by_key(|(_, hint)| hint.seen_at)
                .map(|(k, _)| *k)
        {
            guard.remove(&oldest_key);
        }
        let merged_code = code_opt.or_else(|| {
            guard
                .get(&peer_id)
                .and_then(|hint| hint.device_code.clone())
        });
        guard.insert(
            peer_id,
            UnpairedLanHint {
                addrs,
                device_code: merged_code,
                seen_at: now,
            },
        );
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
        } else {
            let in_exclusive_drain = self
                .draining_state
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
                .is_some_and(|st| st.exclusive_devices.contains(device_id));
            if in_exclusive_drain || !live_on {
                MODE_STANDBY
            } else {
                MODE_LIVE
            }
        }
    }

    fn persist_paired_devices(&self) -> Result<(), String> {
        if self.paired_db_readonly.load(Ordering::Acquire) {
            return Err(
                "已配对设备库处于只读保护状态，无法写入 paired_devices.json".to_string(),
            );
        }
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
            return Ok(());
        };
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
            devices,
        };
        save_paired_store_file(&path, &payload)
    }

    fn rollback_paired_device(&self, device_id: &str, peer_endpoint_id: &str) {
        let mut paired = self
            .paired_devices
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if paired
            .get(device_id)
            .is_some_and(|entry| entry.peer_endpoint_id == peer_endpoint_id)
        {
            paired.remove(device_id);
        }
    }

    fn schedule_persist_paired_devices(self: &Arc<Self>) {
        if self.paired_db_readonly.load(Ordering::Acquire) {
            warn!("skipping paired_devices.json persist: store is in read-only protection mode");
            return;
        }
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
                    if let Err(err) = s.persist_paired_devices() {
                        warn!("failed persisting paired devices: {err}");
                    }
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
        if let Some(ref entry) = removed
            && let Ok(pid) = parse_endpoint_id(&entry.peer_endpoint_id)
        {
            self.addr_hints
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&pid);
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
            parse_endpoint_id(&e.peer_endpoint_id)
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
            && let Ok(expected_id) = parse_endpoint_id(&entry.peer_endpoint_id)
            && &expected_id == remote_id
        {
            return Ok((entry.device_id.clone(), entry.alias.clone()));
        }
        for entry in paired.values() {
            if let Ok(expected_id) = parse_endpoint_id(&entry.peer_endpoint_id)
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

    fn request_keyframe_internal(&self, device_id: &str) -> bool {
        let peers = self.peers.lock().unwrap_or_else(|e| e.into_inner());
        let Some(peer) = peers.get(device_id) else {
            return false;
        };
        peer.ctrl_tx.send(HostMsg::KeyframeRequest).is_ok()
    }
}

#[derive(Clone)]
struct LtpHostAcceptor {
    shared: Arc<HostShared>,
}

impl std::fmt::Debug for LtpHostAcceptor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LtpHostAcceptor").finish_non_exhaustive()
    }
}

impl ProtocolHandler for LtpHostAcceptor {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        let Ok(pre_auth_permit) = Arc::clone(&self.shared.pre_auth_permits).try_acquire_owned()
        else {
            connection.close(1u32.into(), b"host_busy");
            return Ok(());
        };
        let shared = Arc::clone(&self.shared);
        if let Err(err) = handle_incoming_ltp_v2(shared, connection, pre_auth_permit).await {
            debug!("host incoming LTP v2 ended: {err}");
        }
        Ok(())
    }
}

pub struct LumaHost {
    shared: Arc<HostShared>,
    router: Router,
    tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    ingest_thread: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl Drop for LumaHost {
    fn drop(&mut self) {
        // Close all active QUIC connections BEFORE cancelling session tokens so in-flight
        // RecvStream drops never transmit STOP_SENDING frames.
        if let Ok(peers) = self.shared.peers.lock() {
            for p in peers.values() {
                p.alive.store(false, Ordering::Release);
                p.ingest_allowed.store(false, Ordering::Release);
                p.conn.close(0u32.into(), b"host_dropped");
            }
        }
        if let Some(ref proxy) = self.shared.lan_proxy {
            proxy.shutdown();
        }
        self.shared.shutdown.cancel();
        let _ = self.shared.ingest_tx.try_send(HostIngestCmd::Shutdown);
    }
}

impl LumaHost {
    pub async fn bind(
        mut config: LumaHostConfig,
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

        let sk = config
            .secret_key
            .clone()
            .unwrap_or_else(iroh::SecretKey::generate);
        let init_udp_addr =
            resolve_udp_relay_socket_addr(config.iroh_relay_mode, &config.udp_relay_addr).await;
        let init_udp_token =
            resolve_effective_relay_token(config.iroh_relay_mode, &config.iroh_relay_token);

        let (impairment, lan_proxy, udp_relay_transport, ep_bind_port, ep_loopback, mdns_proxy_port) =
            if config.enable_test_impairment {
                let imp = Arc::new(ImpairmentController::new());
                let udp_tr = Arc::new(LumaUdpRelayTransport::with_impairment(
                    sk.clone(),
                    init_udp_addr,
                    init_udp_token,
                    config.loopback_only,
                    Some(Arc::clone(&imp)),
                ));
                if !config.clear_ip_transports {
                    let proxy = Arc::new(
                        LanImpairmentFrontProxy::bind(
                            config.bind_port,
                            config.loopback_only,
                            Arc::clone(&imp),
                        )
                        .map_err(|e| {
                            ClientError::Transport(format!(
                                "bind LAN impairment front proxy failed: {e}"
                            ))
                        })?,
                    );
                    let ext_port = proxy.external_port();
                    (
                        Some(imp),
                        Some(proxy),
                        udp_tr,
                        None,
                        true,
                        Some(ext_port),
                    )
                } else {
                    (
                        Some(imp),
                        None,
                        udp_tr,
                        bind_port,
                        config.loopback_only,
                        None,
                    )
                }
            } else {
                let udp_tr = Arc::new(LumaUdpRelayTransport::new(
                    sk.clone(),
                    init_udp_addr,
                    init_udp_token,
                    config.loopback_only,
                ));
                (None, None, udp_tr, bind_port, config.loopback_only, None)
            };

        let path_selector = Arc::new(LumaPathSelector::new(config.routing_mode));

        let mut custom_transports: Vec<Arc<dyn CustomTransport>> = Vec::new();
        if !config.clear_ip_transports {
            // Desktop receives LUMALAN0 packets directly on its standard `:39410` IP UDP socket;
            // only register LUMAUDP2 for stateless UDP relay forwarding.
            custom_transports.push(udp_relay_transport.clone());
        }
        for ct in &config.custom_transports {
            custom_transports.push(Arc::clone(ct));
        }

        let (endpoint, mdns) = bind_endpoint_with_opts(
            Some(sk),
            vec![ALPN_LTP_V2.to_vec()],
            relay_mode,
            ep_bind_port,
            ep_loopback,
            EndpointBindOptions {
                custom_transports,
                path_selector: Some(path_selector.clone()),
                clear_ip_transports: config.clear_ip_transports,
                mdns_proxy_port,
                prefer_ipv6_loopback_internal: lan_proxy.is_some(),
            },
            mdns_arg,
        )
        .await
        .map_err(ClientError::Transport)?;

        if let Some(ref proxy) = lan_proxy {
            let internal_sa = endpoint
                .addr()
                .ip_addrs()
                .copied()
                .map(canonical_socket_addr)
                .find(|sa| sa.ip().is_loopback())
                .ok_or_else(|| {
                    ClientError::Transport(
                        "internal loopback iroh endpoint has no loopback address".to_string(),
                    )
                })?;
            proxy.start(internal_sa);
        }

        let (event_tx, _) = broadcast::channel(512);
        let (ingest_tx, ingest_rx) = mpsc::channel(HOST_INGEST_QUEUE_CAPACITY);
        let store = Arc::new(UnifiedSessionStore::new(&config.session_id, 1));
        let shutdown = CancellationToken::new();

        let preloaded_by_caller = config.initial_paired_store.is_some();
        let paired_outcome = if let Some(preloaded) = config.initial_paired_store.take() {
            preloaded
        } else if let Some(ref p) = config.paired_db_path {
            load_paired_store_authoritative(p)
        } else {
            PairedStoreLoadOutcome::Loaded(HashMap::new())
        };
        let paired_readonly = paired_outcome.is_readonly();
        let paired_alert = (!preloaded_by_caller)
            .then(|| paired_outcome.to_alert())
            .flatten();
        let initial_paired = match paired_outcome {
            PairedStoreLoadOutcome::Loaded(map) => map,
            _ => HashMap::new(),
        };

        let extra_event_pipe = extra_event_tx.map(|target_tx| {
            let (fifo_tx, mut fifo_rx) = mpsc::unbounded_channel::<NetHostEvent>();
            let pending = Arc::new(AtomicUsize::new(0));
            let pending_bg = Arc::clone(&pending);
            tokio::spawn(async move {
                while let Some(ev) = fifo_rx.recv().await {
                    pending_bg.fetch_sub(1, Ordering::AcqRel);
                    if let Some(unsent) = try_send_extra_event(&target_tx, ev)
                        && target_tx.send(unsent).await.is_err()
                    {
                        break;
                    }
                }
            });
            (fifo_tx, pending)
        });

        let post_record_drain_timeout_secs = config
            .post_record_drain_timeout_secs
            .min(MAX_POST_RECORD_DRAIN_TIMEOUT_SECS);
        config.post_record_drain_timeout_secs = post_record_drain_timeout_secs;

        let shared = Arc::new(HostShared {
            config: RwLock::new(config),
            endpoint: endpoint.clone(),
            endpoint_relay_map: tokio::sync::Mutex::new(init_relay_map),
            relay_policy_gen: AtomicU64::new(0),
            iroh_relay_severed: AtomicBool::new(false),
            udp_relay_transport,
            impairment,
            lan_proxy,
            path_selector,
            _mdns: mdns,
            active_epoch: AtomicU32::new(1),
            active_mode: AtomicU8::new(MODE_LIVE),
            next_bind_req_id: AtomicU64::new(1),
            store: RwLock::new(store),
            draining_state: RwLock::new(None),
            post_record_drain_timeout_secs: AtomicU32::new(post_record_drain_timeout_secs),
            drain_deadline_notify: Notify::new(),
            paired_devices: RwLock::new(initial_paired),
            paired_db_readonly: AtomicBool::new(paired_readonly),
            paired_io_lock: Mutex::new(()),
            paired_persist: Mutex::new(PairedPersistState::default()),
            paired_persist_done: Notify::new(),
            addr_hints: RwLock::new(HashMap::new()),
            code_hints: RwLock::new(HashMap::new()),
            unpaired_lan_hints: RwLock::new(HashMap::new()),
            device_consumers: RwLock::new(HashMap::new()),
            pre_auth_permits: Arc::new(Semaphore::new(MAX_CONCURRENT_PRE_AUTH_CONNS)),
            peers: Mutex::new(HashMap::new()),
            live_frame_sink: RwLock::new(None),
            ingest_tx,
            ingest_queued: AtomicUsize::new(0),
            event_tx,
            extra_event_tx: extra_event_pipe,
            rt_handle: tokio::runtime::Handle::current(),
            shutdown: shutdown.clone(),
        });
        if let Some(alert) = paired_alert {
            shared.emit(NetHostEvent::PairedStoreAlert(alert));
        }

        let ingest_weak = Arc::downgrade(&shared);
        let ingest_thread = std::thread::Builder::new()
            .name("luma-host-ingest".to_string())
            .spawn(move || run_host_ingest_worker(ingest_weak, ingest_rx))
            .map_err(|e| ClientError::Io(format!("spawn host ingest worker: {e}")))?;

        let router = Router::builder(endpoint)
            .accept(
                ALPN_LTP_V2,
                LtpHostAcceptor {
                    shared: Arc::clone(&shared),
                },
            )
            .spawn();

        let relay_status_task = spawn_relay_status_monitor(Arc::clone(&shared));
        let drain_deadline_task = spawn_drain_deadline_watcher(Arc::clone(&shared));

        Ok(Self {
            shared,
            router,
            tasks: Mutex::new(vec![relay_status_task, drain_deadline_task]),
            ingest_thread: Mutex::new(Some(ingest_thread)),
        })
    }

    pub fn endpoint(&self) -> &Endpoint {
        &self.shared.endpoint
    }

    pub fn host_endpoint_id(&self) -> String {
        encode_endpoint_id(&self.shared.endpoint.id())
    }

    pub fn store(&self) -> Arc<UnifiedSessionStore> {
        self.shared.current_store()
    }

    pub fn active_epoch(&self) -> u32 {
        self.shared.active_epoch.load(Ordering::Acquire)
    }

    pub fn active_mode(&self) -> u8 {
        self.shared.active_mode.load(Ordering::Acquire)
    }

    pub fn is_paired_db_readonly(&self) -> bool {
        self.shared.paired_db_readonly.load(Ordering::Acquire)
    }

    /// Attaches a direct zero-hop live video frame sink bypassing `extra_event_tx` completely.
    pub fn set_live_frame_sink(&self, sink: Option<Arc<dyn LiveFrameSink>>) {
        *self
            .shared
            .live_frame_sink
            .write()
            .unwrap_or_else(|e| e.into_inner()) = sink;
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<NetHostEvent> {
        self.shared.event_tx.subscribe()
    }

    pub fn udp_relay_status(&self) -> (bool, Option<u32>) {
        (
            self.shared.udp_relay_transport.is_connected(),
            self.shared.udp_relay_transport.rtt_ms(),
        )
    }

    /// Returns the shared bidirectional packet impairment controller when
    /// `LumaHostConfig::enable_test_impairment == true` (always `None` in production).
    #[must_use]
    pub fn impairment_controller(&self) -> Option<Arc<ImpairmentController>> {
        self.shared.impairment.clone()
    }

    /// Returns the external IPv4 bind address of the LAN impairment front proxy when active.
    #[must_use]
    pub fn lan_proxy_addr(&self) -> Option<SocketAddr> {
        self.shared.lan_proxy.as_ref().map(|p| p.external_v4_addr())
    }

    /// Resolves the 64-bit `peer_short_id` for a connected or paired `device_id`.
    #[must_use]
    pub fn peer_short_id_for_device(&self, device_id: &str) -> Option<u64> {
        {
            let peers = self.shared.peers.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(handle) = peers.get(device_id) {
                return Some(peer_short_id(&handle.conn.remote_id()));
            }
        }
        let paired = self
            .shared
            .paired_devices
            .read()
            .unwrap_or_else(|e| e.into_inner());
        let entry = paired.get(device_id)?;
        let ep_id = parse_endpoint_id(&entry.peer_endpoint_id).ok()?;
        Some(peer_short_id(&ep_id))
    }

    /// Swaps the local ephemeral UDP socket on `LumaUdpRelayTransport` without tearing down
    /// QUIC connections, naturally triggering `0x04 Rebind` + `0x09 RegChallenge` self-healing.
    pub fn rebind_udp_relay_socket(&self) -> Result<SocketAddr, String> {
        self.shared
            .udp_relay_transport
            .rebind_ephemeral_socket()
            .map_err(|e| format!("rebind LUMAUDP2 socket failed: {e}"))
    }

    /// Rotates the peer's 1:1 loopback proxy socket onto a fresh ephemeral port, triggering real
    /// QUIC `PATH_CHALLENGE`/`PATH_RESPONSE` path migration when LAN impairment proxy is active.
    pub fn rotate_lan_peer_port(&self, device_id: &str) -> Result<SocketAddr, String> {
        let Some(ref proxy) = self.shared.lan_proxy else {
            return Err("LAN impairment proxy is not enabled on this host".to_string());
        };
        let short_id = self
            .peer_short_id_for_device(device_id)
            .ok_or_else(|| format!("unknown device '{device_id}'"))?;
        proxy.rotate_peer_loopback_port(short_id)
    }

    /// Severs or restores the `:3340` `iroh-relay` fallback path cleanly without altering the
    /// persisted transport configuration. Non-blocking for UI/test-control callers.
    pub fn set_iroh_relay_severed(&self, severed: bool) -> Result<(), String> {
        if !severed {
            let cfg = self
                .shared
                .config
                .read()
                .unwrap_or_else(|e| e.into_inner());
            let _ = resolve_relay_map(
                cfg.iroh_relay_mode,
                &cfg.custom_iroh_relay_urls,
                Some(&cfg.iroh_relay_token),
            )?;
        }
        self.shared
            .iroh_relay_severed
            .store(severed, Ordering::Release);
        self.shared.path_selector.set_iroh_relay_severed(severed);
        let shared = Arc::clone(&self.shared);
        self.shared.rt_handle.spawn(async move {
            let mut current_relay_map = shared.endpoint_relay_map.lock().await;
            let effective_map = if shared.iroh_relay_severed.load(Ordering::Acquire) {
                RelayMap::empty()
            } else {
                let cfg = shared.config.read().unwrap_or_else(|e| e.into_inner());
                match resolve_relay_map(
                    cfg.iroh_relay_mode,
                    &cfg.custom_iroh_relay_urls,
                    Some(&cfg.iroh_relay_token),
                ) {
                    Ok(map) => map,
                    Err(err) => {
                        warn!("failed resolving relay map while restoring iroh-relay: {err}");
                        return;
                    }
                }
            };
            apply_endpoint_relay_map(&shared.endpoint, &current_relay_map, &effective_map).await;
            *current_relay_map = effective_map;
        });
        Ok(())
    }

    #[must_use]
    pub fn is_iroh_relay_severed(&self) -> bool {
        self.shared.iroh_relay_severed.load(Ordering::Acquire)
    }

    pub fn register_addr_hint(&self, addr: EndpointAddr) {
        let ips: Vec<SocketAddr> = addr.ip_addrs().copied().map(canonical_socket_addr).collect();
        if !ips.is_empty() {
            self.shared
                .addr_hints
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .insert(addr.id, ips);
        }
    }

    /// Registers a local `12-digit device_code -> EndpointAddr` mapping for offline/simulation tests.
    pub fn register_device_code_hint(&self, device_code: &str, addr: EndpointAddr) {
        if let Ok(norm) = normalize_device_code(device_code) {
            self.shared
                .code_hints
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .insert(norm, addr.id);
        }
        self.register_addr_hint(addr);
    }

    /// Initiates PC-to-Mobile first-time binding using the mobile's 12-digit numeric device code
    /// and an optional PC-side remark name (`remark_alias`).
    /// Sole unpaired outbound dial on `LumaHost`; once paired, mobile initiates all dials.
    pub async fn bind_device_by_code(
        &self,
        raw_code: &str,
        remark_alias: &str,
        host_name_override: Option<String>,
        cancel: CancellationToken,
    ) -> Result<PersistedPairedDevice, ClientError> {
        if self.shared.paired_db_readonly.load(Ordering::Acquire) {
            let reason = "已配对设备库处于只读保护状态，请先修复或清理 paired_devices.json 后再绑定新设备"
                .to_string();
            self.shared.emit(NetHostEvent::BindFailed {
                reason: reason.clone(),
            });
            return Err(ClientError::Io(reason));
        }
        let device_code = normalize_device_code(raw_code).map_err(ClientError::InvalidDeviceCode)?;
        if let Some(existing) = self
            .shared
            .paired_devices
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&device_code)
            .cloned()
        {
            return Err(ClientError::InvalidDeviceCode(format!(
                "该手机已绑定为 {}",
                format_device_display_name(&existing.device_id, &existing.alias)
            )));
        }

        let peer_id = {
            let (udp_target_opt, udp_token, loopback_only) =
                self.shared.resolve_registry_udp_target();
            let mut udp_err: Option<String> = None;
            let resolved_via_udp = if let Some(udp_str) = udp_target_opt {
                let relay_sa_opt = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return Err(ClientError::BindCancelled),
                    _ = self.shared.shutdown.cancelled() => return Err(ClientError::BindCancelled),
                    resolved = resolve_socket_addr_async(&udp_str) => resolved,
                };
                if let Some(relay_sa) = relay_sa_opt {
                    let rpc_fut = resolve_device_code_udp(
                        relay_sa,
                        &udp_token,
                        &device_code,
                        loopback_only,
                    );
                    let res = tokio::select! {
                        biased;
                        _ = cancel.cancelled() => return Err(ClientError::BindCancelled),
                        _ = self.shared.shutdown.cancelled() => return Err(ClientError::BindCancelled),
                        r = rpc_fut => r,
                    };
                    match res {
                        Ok(ep_id) => Some(ep_id),
                        Err(err) => {
                            udp_err = Some(err);
                            None
                        }
                    }
                } else {
                    udp_err = Some("无法解析设备码服务器地址".to_string());
                    None
                }
            } else {
                None
            };

            if let Some(ep_id) = resolved_via_udp {
                ep_id
            } else if let Some(ep_id) = self.shared.resolve_local_device_code_hint(&device_code) {
                ep_id
            } else {
                let reason = udp_err.unwrap_or_else(|| {
                    "未找到该设备码对应的在线手机，请确认 12 位设备码无误且手机已联网".to_string()
                });
                self.shared.emit(NetHostEvent::BindFailed {
                    reason: reason.clone(),
                });
                return Err(ClientError::InvalidDeviceCode(reason));
            }
        };

        if peer_id == self.shared.endpoint.id() {
            return Err(ClientError::InvalidDeviceCode(
                "不能输入当前电脑自身的设备码，请在手机端复制设备码".to_string(),
            ));
        }
        if let Some(existing) = self.shared.find_paired_by_endpoint(&peer_id) {
            return Err(ClientError::InvalidDeviceCode(format!(
                "该手机已绑定为 {}",
                format_device_display_name(&existing.device_id, &existing.alias)
            )));
        }

        let canonical_peer_code = encode_endpoint_id(&peer_id);
        let request_id = self.shared.next_bind_req_id.fetch_add(1, Ordering::Relaxed);
        let clean_alias = remark_alias.trim().to_string();

        let host_name = {
            let cfg = self.shared.config.read().unwrap_or_else(|e| e.into_inner());
            host_name_override
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| cfg.host_name.clone())
        };
        let policy = self.shared.full_transport_policy_snapshot();

        let dial_addr = self.shared.build_peer_dial_addr(peer_id);
        let conn = tokio::select! {
            _ = cancel.cancelled() => return Err(ClientError::BindCancelled),
            _ = self.shared.shutdown.cancelled() => return Err(ClientError::BindCancelled),
            res = tokio::time::timeout(
                Duration::from_secs(12),
                self.shared.endpoint.connect(dial_addr, ALPN_LTP_V2),
            ) => match res {
                Ok(Ok(c)) => c,
                Ok(Err(e)) => {
                    let reason = format!("无法寻址连接该手机（请确认手机端已启动在线）: {e}");
                    self.shared.emit(NetHostEvent::BindFailed {
                        reason: reason.clone(),
                    });
                    return Err(ClientError::Transport(reason));
                }
                Err(_) => {
                    let reason = "连接手机超时（请确认手机端在线或网络正常）".to_string();
                    self.shared.emit(NetHostEvent::BindFailed {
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
        self.shared.associate_conn_with_lan_proxy(&conn);

        let mut send = open_ctrl_uni(&conn, CtrlStreamStatus::Ok)
            .await
            .map_err(ClientError::Transport)?;

        let req_msg = HostMsg::BindRequest {
            request_id,
            host_name,
            device_code: device_code.clone(),
            policy,
        };
        write_ctrl_msg(&mut send, &req_msg)
            .await
            .map_err(ClientError::Transport)?;

        let wait_timeout = Duration::from_secs(u64::from(BIND_CONFIRM_TIMEOUT_SECS) + 4);
        let resp_res = tokio::select! {
            _ = cancel.cancelled() => {
                let _ = write_ctrl_msg(&mut send, &HostMsg::Unpair).await;
                let _ = send.finish();
                conn.close(0u32.into(), b"bind_cancelled");
                return Err(ClientError::BindCancelled);
            }
            _ = self.shared.shutdown.cancelled() => {
                conn.close(0u32.into(), b"shutdown");
                return Err(ClientError::BindCancelled);
            }
            res = tokio::time::timeout(wait_timeout, accept_and_read_bind_resp(&conn)) => res,
        };

        let (msg, mut recv) = match resp_res {
            Ok(Ok(Some((m, r)))) => (m, r),
            Ok(Ok(None)) => {
                let reason = "手机端关闭了绑定连接".to_string();
                self.shared.emit(NetHostEvent::BindFailed {
                    reason: reason.clone(),
                });
                return Err(ClientError::Transport(reason));
            }
            Ok(Err(err)) => {
                self.shared.emit(NetHostEvent::BindFailed {
                    reason: err.clone(),
                });
                return Err(ClientError::Transport(err));
            }
            Err(_) => {
                conn.close(408u32.into(), b"bind_timeout");
                let reason = "等待手机端确认超时（30秒）".to_string();
                self.shared.emit(NetHostEvent::BindFailed {
                    reason: reason.clone(),
                });
                return Err(ClientError::BindRejected(reason));
            }
        };

        let ClientMsg::BindResponse {
            request_id: resp_id,
            accepted,
            reason,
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
                reason: reject_msg.clone(),
            });
            return Err(ClientError::BindRejected(reject_msg));
        }

        let initial_caps = match tokio::time::timeout(
            Duration::from_millis(200),
            read_ctrl_msg::<_, ClientMsg>(&mut recv),
        )
        .await
        .unwrap_or(Ok(None))
        {
            Ok(Some(ClientMsg::Capabilities(caps))) => Some(caps),
            _ => None,
        };

        let entry = PersistedPairedDevice {
            device_id: device_code.clone(),
            peer_endpoint_id: canonical_peer_code.clone(),
            alias: clean_alias.clone(),
            saved_selection: None,
            mirror_vertical: false,
            active_preset: PRESET_NATIVE_CLEAR.to_string(),
            saved_post: VideoPostParams::native_clear(),
        };
        if let Err((existing_alias, existing_dev_id)) = self
            .shared
            .try_insert_paired_device(&peer_id, entry.clone())
        {
            conn.close(1u32.into(), b"already_paired");
            return Err(ClientError::InvalidDeviceCode(format!(
                "该手机已绑定为 {}",
                format_device_display_name(&existing_dev_id, &existing_alias)
            )));
        }
        let persist_shared = Arc::clone(&self.shared);
        let persist_res = tokio::task::spawn_blocking(move || persist_shared.persist_paired_devices())
            .await
            .map_err(|e| format!("persist task failed: {e}"))
            .and_then(|r| r);
        if let Err(err) = persist_res {
            self.shared
                .rollback_paired_device(&device_code, &canonical_peer_code);
            let reason = format!("保存已配对设备失败，已回滚本次绑定: {err}");
            self.shared.emit(NetHostEvent::BindFailed {
                reason: reason.clone(),
            });
            conn.close(1u32.into(), b"bind_persist_failed");
            return Err(ClientError::Io(reason));
        }

        self.shared.record_conn_addr_hints(&conn);
        self.shared
            .unpaired_lan_hints
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&peer_id);

        self.shared.emit(NetHostEvent::BindSucceeded {
            device_id: device_code.clone(),
            peer_endpoint_id: canonical_peer_code,
            alias: clean_alias,
        });
        if let Some(caps) = initial_caps {
            self.shared.emit(NetHostEvent::CapabilitiesUpdated {
                device_id: device_code,
                capabilities: caps,
            });
        }

        let _ = send.finish();
        conn.close(0u32.into(), b"bind_complete");
        Ok(entry)
    }

    pub fn set_device_consumer_flags(&self, device_id: &str, live_on: bool, detect_on: bool) {
        let peers = self.shared.peers.lock().unwrap_or_else(|e| e.into_inner());
        self.shared
            .device_consumers
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(device_id.to_string(), (live_on, detect_on));
        let epoch = self.active_epoch();
        let hw_mode = self.shared.target_hw_mode_for_device(device_id);
        if let Some(peer) = peers.get(device_id) {
            let _ = peer
                .ctrl_tx
                .send(HostMsg::SetCaptureState { hw_mode, epoch });
        }
    }

    pub fn sync_device_consumer_flags(&self, flags: &[(String, bool, bool)]) {
        let peers = self.shared.peers.lock().unwrap_or_else(|e| e.into_inner());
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
        for (dev_id, peer) in peers.iter() {
            let hw_mode = self.shared.target_hw_mode_for_device(dev_id);
            let _ = peer
                .ctrl_tx
                .send(HostMsg::SetCaptureState { hw_mode, epoch });
        }
    }

    pub fn set_post_record_drain_timeout(&self, timeout_secs: u32) {
        let clamped = timeout_secs.min(MAX_POST_RECORD_DRAIN_TIMEOUT_SECS);
        self.shared
            .post_record_drain_timeout_secs
            .store(clamped, Ordering::Release);
        self.shared
            .config
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .post_record_drain_timeout_secs = clamped;
        if clamped == 0 {
            let active = {
                let guard = self
                    .shared
                    .draining_state
                    .read()
                    .unwrap_or_else(|e| e.into_inner());
                guard.as_ref().map(|st| {
                    let mut devices: Vec<String> = st.exclusive_devices.iter().cloned().collect();
                    devices.sort();
                    (st.epoch, devices)
                })
            };
            if let Some((epoch, devices)) = active {
                for dev_id in devices {
                    self.shared
                        .abandon_exclusive_drain_device_for_epoch(&dev_id, Some(epoch));
                }
                let mut guard = self
                    .shared
                    .draining_state
                    .write()
                    .unwrap_or_else(|e| e.into_inner());
                if guard.as_ref().is_some_and(|st| st.epoch == epoch) {
                    *guard = None;
                }
                drop(guard);
                self.shared.drain_deadline_notify.notify_one();
            }
        } else {
            let now = Instant::now();
            let new_deadline = now + Duration::from_secs(u64::from(clamped));
            let now_mono_ms = (clock_mono_us().max(0) / 1000) as u64;
            let new_deadline_mono_ms =
                now_mono_ms.saturating_add(u64::from(clamped).saturating_mul(1000));
            let shortened_events = {
                let mut guard = self
                    .shared
                    .draining_state
                    .write()
                    .unwrap_or_else(|e| e.into_inner());
                if let Some(ref mut st) = *guard
                    && new_deadline < st.deadline
                {
                    st.deadline = new_deadline;
                    st.deadline_mono_ms = st.deadline_mono_ms.min(new_deadline_mono_ms);
                    let mut devs: Vec<String> = st.exclusive_devices.iter().cloned().collect();
                    devs.sort();
                    Some((st.epoch, st.deadline_mono_ms, devs))
                } else {
                    None
                }
            };
            if let Some((epoch, deadline_mono_ms, devs)) = shortened_events {
                for dev_id in devs {
                    self.shared.emit(NetHostEvent::ExclusiveDrainUpdated {
                        device_id: dev_id,
                        epoch,
                        active: true,
                        deadline_mono_ms: Some(deadline_mono_ms),
                    });
                }
                self.shared.drain_deadline_notify.notify_one();
            }
        }
    }

    pub fn abandon_exclusive_drain_device(&self, device_id: &str) -> bool {
        self.shared
            .abandon_exclusive_drain_device_for_epoch(device_id, None)
    }

    #[must_use]
    pub fn exclusive_drain_deadline_mono_ms(&self, device_id: &str) -> Option<u64> {
        self.shared
            .draining_state
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .filter(|st| st.exclusive_devices.contains(device_id))
            .map(|st| st.deadline_mono_ms)
    }

    pub fn expire_overdue_exclusive_drains_at(&self, now: Instant) -> usize {
        self.shared.expire_overdue_exclusive_drains_at(now)
    }

    pub fn advance_epoch(&self, session_id: impl Into<String>, new_epoch: u32, mode: u8) {
        self.advance_epoch_with_flags(session_id, new_epoch, mode, None);
    }

    pub fn advance_epoch_with_flags(
        &self,
        session_id: impl Into<String>,
        new_epoch: u32,
        mode: u8,
        consumer_flags: Option<&[(String, bool, bool)]>,
    ) {
        // Hold `peers` across state transition + control enqueues so concurrent `Hello`,
        // completion releases, and abandonment cannot reorder `SetCaptureState`.
        let peers = self.shared.peers.lock().unwrap_or_else(|e| e.into_inner());
        let prev_epoch = self.shared.active_epoch.load(Ordering::Acquire);
        let prev_mode = self.shared.active_mode.load(Ordering::Acquire);
        let prev_store = self.shared.current_store();

        // Snapshot recording-epoch candidates from the PREVIOUS `device_consumers` BEFORE
        // overwriting them with post-stop `consumer_flags` (e.g., Window 1 minimized on Stop
        // sets `live_on = false` for live-only cameras that still recorded frames).
        let record_stop_candidates: HashSet<String> =
            if prev_mode == MODE_RECORD && mode == MODE_LIVE {
                let mut candidates: HashSet<String> = HashSet::new();
                {
                    let consumers = self
                        .shared
                        .device_consumers
                        .read()
                        .unwrap_or_else(|e| e.into_inner());
                    for dev_id in peers.keys() {
                        let (live_on, detect_on) =
                            consumers.get(dev_id).copied().unwrap_or((true, true));
                        if live_on || detect_on {
                            candidates.insert(dev_id.clone());
                        }
                    }
                }
                for dev_id in prev_store.device_ids() {
                    candidates.insert(dev_id);
                }
                candidates
            } else {
                HashSet::new()
            };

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

        let mut epochs_to_drain: Vec<u32> = Vec::with_capacity(2);
        if prev_mode == MODE_RECORD && mode == MODE_LIVE {
            let candidates = record_stop_candidates;

            let timeout_secs = self
                .shared
                .post_record_drain_timeout_secs
                .load(Ordering::Acquire);
            if timeout_secs == 0 {
                let old_opt = self
                    .shared
                    .draining_state
                    .write()
                    .unwrap_or_else(|e| e.into_inner())
                    .take();
                if let Some(old_st) = old_opt {
                    let mut old_devs: Vec<String> = old_st.exclusive_devices.into_iter().collect();
                    old_devs.sort();
                    for dev_id in old_devs {
                        self.shared.emit(NetHostEvent::ExclusiveDrainUpdated {
                            device_id: dev_id,
                            epoch: old_st.epoch,
                            active: false,
                            deadline_mono_ms: None,
                        });
                    }
                    if old_st.epoch != prev_epoch && !epochs_to_drain.contains(&old_st.epoch) {
                        epochs_to_drain.push(old_st.epoch);
                    }
                }
                let mut sorted_candidates: Vec<String> = candidates.into_iter().collect();
                sorted_candidates.sort();
                for dev_id in sorted_candidates {
                    let progress = prev_store.mark_track_abandoned(&dev_id);
                    self.shared.emit(NetHostEvent::SessionWriteAdvanced {
                        session_id: prev_store.session_id().to_string(),
                        epoch: prev_epoch,
                        device_id: dev_id,
                        progress,
                    });
                }
                if !epochs_to_drain.contains(&prev_epoch) {
                    epochs_to_drain.push(prev_epoch);
                }
                self.shared.drain_deadline_notify.notify_one();
            } else {
                let timeout = Duration::from_secs(u64::from(timeout_secs));
                let deadline = Instant::now() + timeout;
                let now_mono_ms = (clock_mono_us().max(0) / 1000) as u64;
                let deadline_mono_ms =
                    now_mono_ms.saturating_add(u64::from(timeout_secs).saturating_mul(1000));

                // Inspect completion and install `draining_state` under the same write lock so
                // concurrent ingest/`TrackEnded` completion can never race past installation.
                let (old_opt, sorted_exclusive) = {
                    let mut drain_guard = self
                        .shared
                        .draining_state
                        .write()
                        .unwrap_or_else(|e| e.into_inner());
                    let mut exclusive_devices = HashSet::new();
                    for dev_id in candidates {
                        let dp = prev_store.drain_progress(&dev_id);
                        if !is_track_drain_complete(dp) {
                            exclusive_devices.insert(dev_id);
                        }
                    }
                    let mut sorted_exclusive: Vec<String> =
                        exclusive_devices.iter().cloned().collect();
                    sorted_exclusive.sort();
                    let old_opt = drain_guard.replace(DrainingRecordState {
                        epoch: prev_epoch,
                        store: prev_store,
                        deadline,
                        deadline_mono_ms,
                        exclusive_devices,
                    });
                    (old_opt, sorted_exclusive)
                };
                if let Some(old_st) = old_opt {
                    let mut old_devs: Vec<String> = old_st.exclusive_devices.into_iter().collect();
                    old_devs.sort();
                    for dev_id in old_devs {
                        self.shared.emit(NetHostEvent::ExclusiveDrainUpdated {
                            device_id: dev_id,
                            epoch: old_st.epoch,
                            active: false,
                            deadline_mono_ms: None,
                        });
                    }
                    if old_st.epoch != prev_epoch && !epochs_to_drain.contains(&old_st.epoch) {
                        epochs_to_drain.push(old_st.epoch);
                    }
                }
                for dev_id in sorted_exclusive {
                    self.shared.emit(NetHostEvent::ExclusiveDrainUpdated {
                        device_id: dev_id,
                        epoch: prev_epoch,
                        active: true,
                        deadline_mono_ms: Some(deadline_mono_ms),
                    });
                }
                self.shared.drain_deadline_notify.notify_one();
            }
        } else if mode == MODE_RECORD {
            drop(prev_store);
            let old_opt = self
                .shared
                .draining_state
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .take();
            if let Some(old_st) = old_opt {
                let mut old_devs: Vec<String> = old_st.exclusive_devices.into_iter().collect();
                old_devs.sort();
                for dev_id in old_devs {
                    self.shared.emit(NetHostEvent::ExclusiveDrainUpdated {
                        device_id: dev_id,
                        epoch: old_st.epoch,
                        active: false,
                        deadline_mono_ms: None,
                    });
                }
                if old_st.epoch != new_epoch && !epochs_to_drain.contains(&old_st.epoch) {
                    epochs_to_drain.push(old_st.epoch);
                }
                self.shared.drain_deadline_notify.notify_one();
            }
            if prev_mode == MODE_RECORD
                && prev_epoch != new_epoch
                && !epochs_to_drain.contains(&prev_epoch)
            {
                epochs_to_drain.push(prev_epoch);
            }
        } else {
            drop(prev_store);
        }

        let new_store = Arc::new(UnifiedSessionStore::new(session_id, new_epoch));
        *self.shared.store.write().unwrap_or_else(|e| e.into_inner()) = new_store;

        self.shared.active_epoch.store(new_epoch, Ordering::Release);
        self.shared.active_mode.store(mode, Ordering::Release);

        for (dev_id, peer) in peers.iter() {
            for &drained_ep in &epochs_to_drain {
                let _ = peer
                    .ctrl_tx
                    .send(HostMsg::ArchiveDrained { epoch: drained_ep });
            }
            let hw_mode = self.shared.target_hw_mode_for_device(dev_id);
            let _ = peer.ctrl_tx.send(HostMsg::SetCaptureState {
                hw_mode,
                epoch: new_epoch,
            });
        }
    }

    pub fn send_media_selection(&self, device_id: &str, selection: MediaSelection) -> bool {
        let peers = self.shared.peers.lock().unwrap_or_else(|e| e.into_inner());
        peers.get(device_id).is_some_and(|peer| {
            peer.ctrl_tx
                .send(HostMsg::ApplyMediaSelection(selection))
                .is_ok()
        })
    }

    pub fn sync_peers_metadata(&self, peers: &[PeerMetadataUpdate]) -> bool {
        let updated = {
            let mut guard = self
                .shared
                .paired_devices
                .write()
                .unwrap_or_else(|e| e.into_inner());
            let mut dirty = false;
            for update in peers {
                let Some(entry) = guard.get_mut(&update.device_id) else {
                    continue;
                };
                if entry.alias != update.alias {
                    entry.alias = update.alias.clone();
                    dirty = true;
                }
                if let Some(s) = &update.saved_selection {
                    let clean_sel = s.without_transient_focus();
                    if entry.saved_selection.as_ref() != Some(&clean_sel) {
                        entry.saved_selection = Some(clean_sel);
                        dirty = true;
                    }
                }
                if entry.mirror_vertical != update.mirror_vertical {
                    entry.mirror_vertical = update.mirror_vertical;
                    dirty = true;
                }
                let clamped = update.saved_post.clamped();
                if entry.active_preset != update.active_preset || entry.saved_post != clamped {
                    entry.active_preset = update.active_preset.clone();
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
        self.shared.request_keyframe_internal(device_id)
    }

    pub fn notify_archive_drained(&self, epoch: u32) {
        let peers = self.shared.peers.lock().unwrap_or_else(|e| e.into_inner());
        let active_ep = self.shared.active_epoch.load(Ordering::Acquire);
        let cleared = {
            let mut drain = self
                .shared
                .draining_state
                .write()
                .unwrap_or_else(|e| e.into_inner());
            if drain
                .as_ref()
                .is_some_and(|st| st.epoch <= epoch && st.epoch < active_ep)
            {
                drain.take()
            } else {
                None
            }
        };
        for peer in peers.values() {
            let _ = peer.ctrl_tx.send(HostMsg::ArchiveDrained { epoch });
        }
        if let Some(st) = cleared {
            let mut remaining: Vec<String> = st.exclusive_devices.into_iter().collect();
            remaining.sort();
            for dev_id in remaining {
                let hw_mode = self.shared.target_hw_mode_for_device(&dev_id);
                if let Some(peer) = peers.get(&dev_id) {
                    let _ = peer.ctrl_tx.send(HostMsg::SetCaptureState {
                        hw_mode,
                        epoch: active_ep,
                    });
                }
                self.shared.emit(NetHostEvent::ExclusiveDrainUpdated {
                    device_id: dev_id,
                    epoch: st.epoch,
                    active: false,
                    deadline_mono_ms: None,
                });
            }
            self.shared.drain_deadline_notify.notify_one();
        }
    }

    pub fn unpair_peer(&self, device_id: &str) -> bool {
        let existed = self.shared.remove_paired_entry(device_id).is_some();
        let peer_opt = self
            .shared
            .peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(device_id);
        let _ = self.abandon_exclusive_drain_device(device_id);
        if let Some(peer) = peer_opt {
            peer.alive.store(false, Ordering::Release);
            peer.ingest_allowed.store(false, Ordering::Release);
            let _ = peer.ctrl_tx.send(HostMsg::Unpair);
            let shutdown = peer.shutdown.clone();
            let conn = peer.conn.clone();
            self.shared.rt_handle.spawn(async move {
                tokio::time::sleep(UNPAIR_FORCE_CLOSE_TIMEOUT).await;
                conn.close(401u32.into(), b"unpaired");
                shutdown.cancel();
            });
            self.shared.emit(NetHostEvent::DeviceDisconnected {
                device_id: device_id.to_string(),
            });
            true
        } else {
            existed
        }
    }

    pub async fn update_transport_policy(
        &self,
        policy: TransportPolicy,
    ) -> Result<(), ClientError> {
        let TransportPolicy {
            iroh_relay_mode,
            custom_iroh_relay_urls,
            iroh_relay_token,
            udp_relay_addr,
            routing_mode,
        } = policy;
        let target_relay_map = resolve_relay_map(
            iroh_relay_mode,
            &custom_iroh_relay_urls,
            Some(&iroh_relay_token),
        )
        .map_err(ClientError::InvalidConfig)?;
        let policy_gen = self.shared.relay_policy_gen.fetch_add(1, Ordering::AcqRel) + 1;
        let eff_iroh_token = resolve_effective_relay_token(iroh_relay_mode, &iroh_relay_token);
        let eff_udp_str = resolve_effective_udp_relay_str(iroh_relay_mode, &udp_relay_addr);
        let resolved_udp_sa = resolve_udp_relay_socket_addr(iroh_relay_mode, &udp_relay_addr).await;

        let mut current_relay_map = self.shared.endpoint_relay_map.lock().await;
        if self.shared.relay_policy_gen.load(Ordering::Acquire) != policy_gen {
            return Ok(());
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
            cfg.udp_relay_addr = udp_relay_addr;
            cfg.routing_mode = routing_mode;
        }
        self.shared.path_selector.set_routing_mode(routing_mode);
        self.shared
            .udp_relay_transport
            .set_relay_config(resolved_udp_sa, eff_iroh_token.clone());

        let effective_relay_map = if self.shared.iroh_relay_severed.load(Ordering::Acquire) {
            RelayMap::empty()
        } else {
            target_relay_map
        };
        apply_endpoint_relay_map(
            &self.shared.endpoint,
            &current_relay_map,
            &effective_relay_map,
        )
        .await;
        *current_relay_map = effective_relay_map;

        let eff_policy = TransportPolicy {
            iroh_relay_mode,
            custom_iroh_relay_urls,
            iroh_relay_token: eff_iroh_token,
            udp_relay_addr: eff_udp_str,
            routing_mode,
        };
        let peers = self.shared.peers.lock().unwrap_or_else(|e| e.into_inner());
        for peer in peers.values() {
            let _ = peer
                .ctrl_tx
                .send(HostMsg::UpdateTransportPolicy(eff_policy.clone()));
        }
        Ok(())
    }

    pub async fn shutdown(&self) {
        {
            let mut peers = self.shared.peers.lock().unwrap_or_else(|e| e.into_inner());
            for (_, p) in peers.drain() {
                p.alive.store(false, Ordering::Release);
                p.ingest_allowed.store(false, Ordering::Release);
                p.conn.close(0u32.into(), b"host_shutdown");
                p.shutdown.cancel();
            }
        }
        self.shared.shutdown.cancel();

        let worker_tasks: Vec<tokio::task::JoinHandle<()>> = {
            let mut tasks = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
            tasks.drain(..).collect()
        };
        for task in worker_tasks {
            let _ = task.await;
        }

        let _ = self.router.shutdown().await;
        if let Some(ref proxy) = self.shared.lan_proxy {
            proxy.shutdown();
        }
        self.shared.endpoint.close().await;

        let _ = self.shared.ingest_tx.send(HostIngestCmd::Shutdown).await;
        let ingest_join = self
            .ingest_thread
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(handle) = ingest_join {
            let _ = tokio::task::spawn_blocking(move || {
                let _ = handle.join();
            })
            .await;
        }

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

async fn accept_and_read_bind_resp(
    conn: &Connection,
) -> Result<Option<(ClientMsg, RecvStream)>, String> {
    let Ok((mut recv, status, peer_ver)) = accept_ctrl_uni(conn, Duration::from_secs(6)).await
    else {
        return Ok(None);
    };
    if status == CtrlStreamStatus::VersionMismatch || peer_ver != LTP_PROTOCOL_VERSION {
        return Err(format_protocol_version_mismatch(
            "电脑",
            LTP_PROTOCOL_VERSION,
            "手机",
            peer_ver,
        ));
    }
    if status != CtrlStreamStatus::Ok {
        return Err(format!("手机端返回异常控制流状态 ({status:?})"));
    }
    let msg = read_ctrl_msg_bounded::<_, ClientMsg>(&mut recv, MAX_PREAUTH_CTRL_FRAME_LEN)
        .await
        .map_err(|e| e.to_string())?;
    Ok(msg.map(|m| (m, recv)))
}

async fn handle_incoming_ltp_v2(
    shared: Arc<HostShared>,
    conn: Connection,
    pre_auth_permit: OwnedSemaphorePermit,
) -> Result<(), String> {
    let remote_id = conn.remote_id();
    shared.associate_conn_with_lan_proxy(&conn);

    let (mut ctrl_recv, status, peer_ver, early_media) =
        accept_host_ctrl_uni(&conn, Duration::from_secs(6)).await?;

    if status != CtrlStreamStatus::Ok {
        conn.close(1u32.into(), b"unexpected_ctrl_status");
        return Ok(());
    }
    if peer_ver != LTP_PROTOCOL_VERSION {
        reject_ctrl_uni(
            &conn,
            CtrlStreamStatus::VersionMismatch,
            1,
            b"protocol_version_mismatch",
        )
        .await;
        return Err(format!(
            "unsupported mobile protocol_version {peer_ver} (expected {LTP_PROTOCOL_VERSION})"
        ));
    }

    let Some(first_msg) = tokio::time::timeout(
        Duration::from_secs(6),
        read_ctrl_msg_bounded::<_, ClientMsg>(&mut ctrl_recv, MAX_PREAUTH_CTRL_FRAME_LEN),
    )
    .await
    .map_err(|_| {
        conn.close(1u32.into(), b"first_ctrl_timeout");
        "host read first ClientMsg timeout".to_string()
    })?
    .map_err(|e| {
        conn.close(1u32.into(), b"first_ctrl_decode_err");
        e.to_string()
    })?
    else {
        conn.close(0u32.into(), b"ctrl_eof_before_hello");
        return Ok(());
    };

    match first_msg {
        ClientMsg::LanPresence { device_code } => {
            shared.record_unpaired_lan_hint(&conn, &device_code);
            conn.close(0u32.into(), b"lan_presence_ok");
            Ok(())
        }
        ClientMsg::Hello {
            device_code,
            spooled_epochs,
        } => {
            let Ok((device_id, alias)) = shared.verify_hello(&remote_id, &device_code) else {
                reject_ctrl_uni(&conn, CtrlStreamStatus::UntrustedPeer, 401, b"untrusted_host")
                    .await;
                return Err("untrusted mobile Hello".into());
            };
            // Authentication succeeded: release pre-auth admission slot before entering session.
            drop(pre_auth_permit);

            let mut ctrl_send = match open_ctrl_uni(&conn, CtrlStreamStatus::Ok).await {
                Ok(s) => s,
                Err(e) => {
                    conn.close(1u32.into(), b"hello_ack_open_err");
                    drop(ctrl_recv);
                    drop(early_media);
                    return Err(e);
                }
            };
            let policy = shared.full_transport_policy_snapshot();
            if let Err(e) = write_ctrl_msg(
                &mut ctrl_send,
                &HostMsg::HelloAck {
                    host_utc_us: host_timeline_us(),
                    policy,
                },
            )
            .await
            {
                conn.close(1u32.into(), b"hello_ack_write_err");
                drop(ctrl_recv);
                drop(early_media);
                return Err(e);
            }

            shared.record_conn_addr_hints(&conn);
            run_active_peer_session(
                shared,
                conn,
                ctrl_send,
                ctrl_recv,
                device_id,
                alias,
                spooled_epochs,
                early_media,
            )
            .await
        }
        other => {
            warn!("unexpected initial ClientMsg on host ALPN_LTP_V2: {other:?}");
            conn.close(1u32.into(), b"unexpected_first_msg");
            Ok(())
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_active_peer_session(
    shared: Arc<HostShared>,
    conn: Connection,
    mut ctrl_send: SendStream,
    mut ctrl_recv: RecvStream,
    device_id: String,
    alias: String,
    spooled_epochs: Vec<EpochSpoolSummary>,
    early_media: Vec<(u8, RecvStream)>,
) -> Result<(), String> {
    let conn_gen = next_conn_gen();
    let alive = Arc::new(AtomicBool::new(true));
    let ingest_allowed = Arc::new(AtomicBool::new(true));
    let progress_tracker = Arc::new(PeerProgressTracker::default());
    let device_arc: Arc<str> = Arc::from(device_id.as_str());
    let session_cancel = shared.shutdown.child_token();
    let (ctrl_tx, mut ctrl_rx) = mpsc::unbounded_channel::<HostMsg>();

    // Atomically verify pairing and register PeerHandle BEFORE enqueuing the initial
    // `SetCaptureState` and spool reconciliation so concurrent `advance_epoch` or `unpair_peer`
    // can never be lost or reordered around peer activation.
    // Defer `SessionWriteAdvanced` / `ExclusiveDrainUpdated` until AFTER `DeviceConnected` is
    // emitted so UI consumers always see the device online before per-session drain events.
    let mut post_connect_events: Vec<NetHostEvent> = Vec::new();
    let old_peer = {
        let mut peers = shared.peers.lock().unwrap_or_else(|e| e.into_inner());
        let still_paired = shared
            .paired_devices
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(&device_id);
        if !still_paired || shared.shutdown.is_cancelled() {
            conn.close(401u32.into(), b"unpaired");
            return Ok(());
        }
        let host_epoch = shared.active_epoch.load(Ordering::Acquire);
        let mut spool_msgs: Vec<HostMsg> = Vec::with_capacity(spooled_epochs.len());
        for summary in spooled_epochs {
            if let Some(st) = shared.store_for_epoch(summary.epoch) {
                if let Some(total) = summary.total_frames {
                    st.set_track_progress_hint(&device_id, Some(total), Some(true));
                }
                let progress = st.drain_progress(&device_id);
                let complete = is_track_drain_complete(progress);
                if summary.total_frames.is_some() {
                    post_connect_events.push(NetHostEvent::SessionWriteAdvanced {
                        session_id: st.session_id().to_string(),
                        epoch: summary.epoch,
                        device_id: device_id.clone(),
                        progress,
                    });
                }
                let drain_event = {
                    let mut drain = shared
                        .draining_state
                        .write()
                        .unwrap_or_else(|e| e.into_inner());
                    if let Some(ref mut ds) = *drain
                        && ds.epoch == summary.epoch
                    {
                        if complete {
                            ds.exclusive_devices
                                .remove(&device_id)
                                .then_some((ds.epoch, false, None))
                        } else if Instant::now() < ds.deadline {
                            ds.exclusive_devices.insert(device_id.clone());
                            Some((ds.epoch, true, Some(ds.deadline_mono_ms)))
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                };
                if let Some((ep, active, deadline_mono_ms)) = drain_event {
                    post_connect_events.push(NetHostEvent::ExclusiveDrainUpdated {
                        device_id: device_id.clone(),
                        epoch: ep,
                        active,
                        deadline_mono_ms,
                    });
                    shared.drain_deadline_notify.notify_one();
                }
                spool_msgs.push(HostMsg::ArchiveWatermark {
                    epoch: summary.epoch,
                    contiguous_frames: progress.contiguous_frames,
                    complete,
                });
            } else {
                // Any spooled epoch not tracked by active/draining stores (including higher epochs
                // left over from before a desktop host restart) is abandoned immediately.
                spool_msgs.push(HostMsg::ArchiveDrained {
                    epoch: summary.epoch,
                });
            }
        }
        let hw_mode = shared.target_hw_mode_for_device(&device_id);
        let _ = ctrl_tx.send(HostMsg::SetCaptureState {
            hw_mode,
            epoch: host_epoch,
        });
        for msg in spool_msgs {
            let _ = ctrl_tx.send(msg);
        }
        peers.insert(
            device_id.clone(),
            PeerHandle {
                conn_gen,
                ctrl_tx: ctrl_tx.clone(),
                conn: conn.clone(),
                alive: Arc::clone(&alive),
                ingest_allowed: Arc::clone(&ingest_allowed),
                shutdown: session_cancel.clone(),
            },
        )
    };

    if let Some(old) = old_peer {
        old.alive.store(false, Ordering::Release);
        tokio::spawn(async move {
            tokio::time::sleep(MBB_OLD_DRAIN_TIMEOUT).await;
            old.ingest_allowed.store(false, Ordering::Release);
            // Close the QUIC connection before cancelling reader tasks so dropping in-flight
            // RecvStreams never emits STOP_SENDING on an active connection.
            old.conn.close(0u32.into(), b"mbb_superseded");
            old.shutdown.cancel();
        });
    }

    shared.associate_conn_with_lan_proxy(&conn);
    let (pk, srtt) = shared.inspect_conn_path(&conn);
    shared.emit(NetHostEvent::DeviceConnected {
        device_id: device_id.clone(),
        alias: alias.clone(),
        path_kind: pk,
        srtt_us: srtt,
    });
    for ev in post_connect_events {
        shared.emit(ev);
    }

    let last_inbound_mono_ms = Arc::new(AtomicU64::new((clock_mono_us() / 1000).max(0) as u64));

    // Task A: Control Writer (`PRIO_CONTROL`)
    let writer_handle = {
        let tok = session_cancel.clone();
        let c = conn.clone();
        let s_w = Arc::clone(&shared);
        let dev_w = device_id.clone();
        tokio::spawn(async move {
            let mut hb = tokio::time::interval(HEARTBEAT_INTERVAL);
            let mut wm_tick = tokio::time::interval(ARCHIVE_WATERMARK_INTERVAL);
            let mut last_wm_sent: HashMap<u32, (u32, bool)> = HashMap::new();
            let mut sent_unpair = false;
            let try_advance_wm = |wm_map: &mut HashMap<u32, (u32, bool)>,
                                  epoch: u32,
                                  contiguous_frames: u32,
                                  complete: bool|
             -> bool {
                let advances = match wm_map.get(&epoch).copied() {
                    None => true,
                    Some((prev_frames, prev_complete)) => {
                        !prev_complete
                            && (contiguous_frames > prev_frames
                                || (contiguous_frames == prev_frames && complete))
                    }
                };
                if advances {
                    wm_map.insert(epoch, (contiguous_frames, complete));
                }
                advances
            };
            loop {
                tokio::select! {
                    _ = tok.cancelled() => break,
                    maybe_msg = ctrl_rx.recv() => match maybe_msg {
                        Some(msg) => {
                            let is_unpair = matches!(msg, HostMsg::Unpair);
                            if let HostMsg::ArchiveWatermark { epoch, contiguous_frames, complete } = msg
                                && !try_advance_wm(&mut last_wm_sent, epoch, contiguous_frames, complete)
                            {
                                continue;
                            }
                            if write_ctrl_msg(&mut ctrl_send, &msg).await.is_err() {
                                break;
                            }
                            if is_unpair {
                                sent_unpair = true;
                                break;
                            }
                        }
                        None => break,
                    },
                    _ = wm_tick.tick() => {
                        let pending_msgs = {
                            let mut candidates: Vec<Arc<UnifiedSessionStore>> = Vec::with_capacity(2);
                            if s_w.active_mode.load(Ordering::Acquire) == MODE_RECORD {
                                candidates.push(s_w.current_store());
                            }
                            if let Some(ref ds) = *s_w
                                .draining_state
                                .read()
                                .unwrap_or_else(|e| e.into_inner())
                            {
                                candidates.push(Arc::clone(&ds.store));
                            }
                            let mut msgs = Vec::new();
                            for st in candidates {
                                let ep = st.epoch();
                                let progress = st.drain_progress(&dev_w);
                                if progress.contiguous_frames == 0 && !progress.track_finished {
                                    continue;
                                }
                                let complete = is_track_drain_complete(progress);
                                if try_advance_wm(&mut last_wm_sent, ep, progress.contiguous_frames, complete) {
                                    msgs.push(HostMsg::ArchiveWatermark {
                                        epoch: ep,
                                        contiguous_frames: progress.contiguous_frames,
                                        complete,
                                    });
                                }
                            }
                            msgs
                        };
                        for msg in pending_msgs {
                            if write_ctrl_msg(&mut ctrl_send, &msg).await.is_err() {
                                break;
                            }
                        }
                    }
                    _ = hb.tick() => {
                        if write_ctrl_msg(&mut ctrl_send, &HostMsg::Heartbeat).await.is_err() {
                            break;
                        }
                    }
                }
            }
            let _ = ctrl_send.finish();
            if sent_unpair {
                let _ = tokio::time::timeout(UNPAIR_FORCE_CLOSE_TIMEOUT, ctrl_send.stopped()).await;
                c.close(401u32.into(), b"unpaired");
            } else {
                c.close(0u32.into(), b"host_ctrl_writer_ended");
            }
        })
    };

    // Task B: Datagram ClockResponder (`0x10 ClockPing` -> `0x11 ClockPong`)
    let dgram_handle = {
        let tok = session_cancel.clone();
        let c = conn.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = tok.cancelled() => break,
                    res = c.read_datagram() => match res {
                        Ok(dgram) => {
                            if dgram.len() == CLOCK_PING_LEN
                                && let Some(ping) = ClockPing::decode(&dgram)
                            {
                                let pong = ClockPong {
                                    t1_mono_us: ping.t1_mono_us,
                                    host_utc_us: host_timeline_us(),
                                };
                                let _ = c.send_datagram(Bytes::copy_from_slice(&pong.encode()));
                            }
                        }
                        Err(_) => break,
                    }
                }
            }
        })
    };

    // Task C: Zero-Spawn Strictly-FIFO Two-Stage Uni-Stream Demuxer
    // Stage 1 (`unclassified`) reads 1B preludes in strict arrival order with an activity-aware
    // 15s prelude timeout and zero per-frame task spawning: 0x03 backfill goes directly to bounded
    // `BackfillStreamPool` (reaped + capped at `MAX_CONCURRENT_BACKFILL_STREAMS`, immune to live
    // congestion), while 0x02 live enters bounded FIFO `live_streams` whose overflow evictions
    // drain to FIN via `drain_uni_to_fin_bounded` (strictly zero STOP_SENDING).
    let media_handle = {
        let s = Arc::clone(&shared);
        let tok = session_cancel.clone();
        let c = conn.clone();
        let dev = Arc::clone(&device_arc);
        let tx = ctrl_tx.clone();
        let alive_m = Arc::clone(&alive);
        let ingest_ok_m = Arc::clone(&ingest_allowed);
        let tracker_m = Arc::clone(&progress_tracker);
        let inbound_ms = Arc::clone(&last_inbound_mono_ms);
        tokio::spawn(async move {
            let mut unclassified: VecDeque<UnclassifiedUni> = VecDeque::with_capacity(16);
            let mut live_streams: VecDeque<LiveUniReader> = VecDeque::with_capacity(16);
            let mut free_live_bufs: Vec<bytes::BytesMut> = Vec::with_capacity(16);
            let mut live_payload_slab = bytes::BytesMut::with_capacity(HOST_STREAM_SLAB_BYTES);
            let mut drain_set: JoinSet<()> = JoinSet::new();
            let mut backfill_pool = BackfillStreamPool::new(
                Arc::clone(&s),
                c.clone(),
                Arc::clone(&dev),
                tx.clone(),
                Arc::clone(&ingest_ok_m),
                Arc::clone(&tracker_m),
                tok.clone(),
                Arc::clone(&inbound_ms),
            );
            let mut prelude_check = tokio::time::interval(Duration::from_secs(1));
            let mut next_accept_seq: u64 = 0;
            let mut last_demux_activity = Instant::now();

            let mut early_overflow = false;
            let mut early_iter = early_media.into_iter();
            for (kind, uni) in early_iter.by_ref() {
                let seq = next_accept_seq;
                next_accept_seq = next_accept_seq.wrapping_add(1);
                if kind == UNI_STREAM_LIVE_FRAME {
                    live_streams.push_back(LiveUniReader {
                        accept_seq: seq,
                        stream: uni,
                        buf: bytes::BytesMut::with_capacity(32 * 1024),
                    });
                } else if kind == UNI_STREAM_BACKFILL && !backfill_pool.try_spawn(uni) {
                    early_overflow = true;
                    break;
                }
            }
            drop(early_iter);

            if !early_overflow {
                loop {
                    tokio::select! {
                        biased;
                        _ = tok.cancelled() => break,
                        ev = poll_uni_demux(&mut unclassified, &mut live_streams) => {
                            inbound_ms.store((clock_mono_us() / 1000).max(0) as u64, Ordering::Release);
                            if matches!(
                                ev,
                                UniDemuxEvent::LiveFrame(_)
                                    | UniDemuxEvent::LiveClassified(_, _)
                                    | UniDemuxEvent::Backfill(_)
                            ) {
                                last_demux_activity = Instant::now();
                            }
                            match ev {
                                UniDemuxEvent::LiveFrame(mut raw_buf) => {
                                    if ingest_ok_m.load(Ordering::Acquire) {
                                        dispatch_live_frame_bytes(
                                            &s,
                                            &dev,
                                            &tx,
                                            &alive_m,
                                            &ingest_ok_m,
                                            &tracker_m,
                                            &raw_buf,
                                            &mut live_payload_slab,
                                        );
                                    }
                                    raw_buf.clear();
                                    if free_live_bufs.len() < MAX_PENDING_LIVE_UNI_STREAMS
                                        && raw_buf.capacity() <= 256 * 1024
                                    {
                                        free_live_bufs.push(raw_buf);
                                    }
                                }
                                UniDemuxEvent::LiveClassified(accept_seq, uni) => {
                                    while drain_set.try_join_next().is_some() {}
                                    if live_streams.len() >= MAX_PENDING_LIVE_UNI_STREAMS {
                                        if drain_set.len() >= MAX_DRAINING_LIVE_UNI_STREAMS {
                                            warn!(%dev, "closing peer connection: live uni drain queue saturated");
                                            c.close(2u32.into(), b"live_uni_drain_overflow");
                                            drop(uni);
                                            break;
                                        }
                                        if let Some(mut evicted) = live_streams.pop_front() {
                                            let c_drain = c.clone();
                                            let remaining_budget = (LTP_FRAME_HEADER_LEN + MAX_MEDIA_FRAME_BYTES)
                                                .saturating_sub(evicted.buf.len());
                                            evicted.buf.clear();
                                            if free_live_bufs.len() < MAX_PENDING_LIVE_UNI_STREAMS {
                                                free_live_bufs.push(evicted.buf);
                                            }
                                            drain_set.spawn(async move {
                                                drain_uni_to_fin_bounded(
                                                    evicted.stream,
                                                    &c_drain,
                                                    remaining_budget,
                                                )
                                                .await;
                                            });
                                        }
                                    }
                                    let recycled_buf = free_live_bufs
                                        .pop()
                                        .unwrap_or_else(|| bytes::BytesMut::with_capacity(32 * 1024));
                                    let reader = LiveUniReader {
                                        accept_seq,
                                        stream: uni,
                                        buf: recycled_buf,
                                    };
                                    if live_streams
                                        .back()
                                        .is_none_or(|b| b.accept_seq <= accept_seq)
                                    {
                                        live_streams.push_back(reader);
                                    } else {
                                        let pos = live_streams
                                            .iter()
                                            .position(|item| item.accept_seq > accept_seq)
                                            .unwrap_or(live_streams.len());
                                        live_streams.insert(pos, reader);
                                    }
                                }
                                UniDemuxEvent::Backfill(uni) => {
                                    if !backfill_pool.try_spawn(uni) {
                                        break;
                                    }
                                }
                                UniDemuxEvent::ProtocolViolation { reason, stream } => {
                                    warn!(%dev, reason = %String::from_utf8_lossy(reason), "closing peer connection on uni protocol violation");
                                    c.close(2u32.into(), reason);
                                    drop(stream);
                                    break;
                                }
                            }
                        }
                        Some(_) = drain_set.join_next(), if !drain_set.is_empty() => {}
                        res = c.accept_uni(), if unclassified.len() < MAX_PRELUDE_INFLIGHT => match res {
                            Ok(uni) => {
                                let seq = next_accept_seq;
                                next_accept_seq = next_accept_seq.wrapping_add(1);
                                unclassified.push_back(UnclassifiedUni {
                                    accept_seq: seq,
                                    stream: uni,
                                    accepted_at: Instant::now(),
                                });
                            }
                            Err(_) => break,
                        },
                        _ = prelude_check.tick(), if !unclassified.is_empty() => {
                            let since_activity = last_demux_activity.elapsed();
                            let unclass_len = unclassified.len();
                            if unclassified.front().is_some_and(|u| {
                                should_timeout_unclassified_prelude(
                                    u.accepted_at.elapsed(),
                                    since_activity,
                                    unclass_len,
                                )
                            }) {
                                warn!(%dev, "closing peer connection on uni prelude timeout");
                                c.close(2u32.into(), b"uni_prelude_timeout");
                                break;
                            }
                        }
                        Some(_) = backfill_pool.join_next(), if !backfill_pool.is_empty() => {}
                    }
                }
            }
            // Idempotently close the connection BEFORE dropping any unclassified/live/backfill
            // RecvStreams so teardown strictly emits zero STOP_SENDING.
            c.close(0u32.into(), b"media_demux_ended");
            drop(unclassified);
            drop(live_streams);
            drain_set.abort_all();
            backfill_pool.abort_all();
        })
    };

    // Task D: Control Reader + Silence Watchdog
    let mut watchdog = tokio::time::interval(Duration::from_secs(2));
    loop {
        tokio::select! {
            _ = session_cancel.cancelled() => break,
            _ = watchdog.tick() => {
                let now_ms = (clock_mono_us() / 1000).max(0) as u64;
                let prev = last_inbound_mono_ms.load(Ordering::Acquire);
                if now_ms.saturating_sub(prev) > INBOUND_SILENCE_WATCHDOG.as_millis() as u64 {
                    warn!(%device_id, "host inbound silence watchdog fired");
                    break;
                }
            }
            res = read_ctrl_msg::<_, ClientMsg>(&mut ctrl_recv) => match res {
                Ok(Some(msg)) => {
                    last_inbound_mono_ms.store((clock_mono_us() / 1000).max(0) as u64, Ordering::Release);
                    if !ingest_allowed.load(Ordering::Acquire) {
                        break;
                    }
                    // During the 500ms MBB drain window (`alive == false && ingest_allowed == true`),
                    // keep draining in-flight media and still commit `TrackEnded`, while ignoring
                    // superseded telemetry/capabilities without aborting the drain window early.
                    let should_handle =
                        alive.load(Ordering::Acquire) || matches!(msg, ClientMsg::TrackEnded { .. });
                    if should_handle
                        && !handle_client_ctrl_msg(&shared, &conn, &ctrl_tx, &device_id, &alias, msg)
                    {
                        break;
                    }
                }
                Ok(None) => break,
                Err(err) => {
                    debug!(%device_id, "host ctrl read error: {err}");
                    break;
                }
            }
        }
    }

    // Close the connection BEFORE aborting media tasks so dropping any live/backfill RecvStream
    // never emits STOP_SENDING frames on an open QUIC connection.
    conn.close(0u32.into(), b"host_session_ended");
    alive.store(false, Ordering::Release);
    ingest_allowed.store(false, Ordering::Release);
    session_cancel.cancel();
    writer_handle.abort();
    dgram_handle.abort();
    media_handle.abort();

    let removed_current = {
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
    if removed_current {
        shared.emit(NetHostEvent::DeviceDisconnected { device_id });
    }
    Ok(())
}

struct UnclassifiedUni {
    accept_seq: u64,
    stream: RecvStream,
    accepted_at: Instant,
}

#[inline]
fn should_timeout_unclassified_prelude(
    oldest_accepted_elapsed: Duration,
    since_last_demux_activity: Duration,
    unclassified_len: usize,
) -> bool {
    if oldest_accepted_elapsed < UNI_PRELUDE_TIMEOUT {
        return false;
    }
    unclassified_len >= MAX_PRELUDE_INFLIGHT / 2 || since_last_demux_activity >= UNI_PRELUDE_TIMEOUT
}

struct LiveUniReader {
    accept_seq: u64,
    stream: RecvStream,
    buf: bytes::BytesMut,
}

enum UniDemuxEvent {
    LiveClassified(u64, RecvStream),
    LiveFrame(bytes::BytesMut),
    Backfill(RecvStream),
    ProtocolViolation {
        reason: &'static [u8],
        stream: RecvStream,
    },
}

async fn poll_uni_demux(
    unclassified: &mut VecDeque<UnclassifiedUni>,
    live_streams: &mut VecDeque<LiveUniReader>,
) -> UniDemuxEvent {
    if unclassified.is_empty() && live_streams.is_empty() {
        return std::future::pending().await;
    }
    std::future::poll_fn(|cx| {
        // 1. Classify newly accepted streams without head-of-line blocking 0x03 backfill;
        //    0x02 live streams carry their monotonic accept_seq so live_streams keeps strict FIFO order.
        let mut uidx = 0usize;
        while uidx < unclassified.len() {
            let mut kind_byte = [0u8; 1];
            let mut rbuf = ReadBuf::new(&mut kind_byte);
            match Pin::new(&mut unclassified[uidx].stream).poll_read(cx, &mut rbuf) {
                Poll::Pending => {
                    uidx += 1;
                }
                Poll::Ready(Ok(())) => {
                    let item = unclassified.remove(uidx).expect("uidx in bounds");
                    if rbuf.filled().is_empty() {
                        continue;
                    }
                    match kind_byte[0] {
                        UNI_STREAM_BACKFILL => {
                            return Poll::Ready(UniDemuxEvent::Backfill(item.stream));
                        }
                        UNI_STREAM_LIVE_FRAME => {
                            return Poll::Ready(UniDemuxEvent::LiveClassified(
                                item.accept_seq,
                                item.stream,
                            ));
                        }
                        _ => {
                            return Poll::Ready(UniDemuxEvent::ProtocolViolation {
                                reason: b"invalid_uni_prelude",
                                stream: item.stream,
                            });
                        }
                    }
                }
                Poll::Ready(Err(_)) => {
                    unclassified.remove(uidx);
                }
            }
        }

        // 2. Poll classified 0x02 live streams in strict FIFO arrival order directly into pooled
        //    `BytesMut::spare_capacity_mut()` (zero 16 KiB intermediate stack buffer copy).
        const MAX_LIVE_WIRE_LEN: usize = LTP_FRAME_HEADER_LEN + MAX_MEDIA_FRAME_BYTES;
        let mut idx = 0usize;
        while idx < live_streams.len() {
            let item = &mut live_streams[idx];
            let mut finished = false;
            let mut oversize = false;
            let mut errored = false;
            loop {
                if item.buf.capacity() - item.buf.len() < 8 * 1024 {
                    item.buf.reserve(32 * 1024);
                }
                let spare = item.buf.spare_capacity_mut();
                let mut rbuf = ReadBuf::uninit(spare);
                match Pin::new(&mut item.stream).poll_read(cx, &mut rbuf) {
                    Poll::Pending => break,
                    Poll::Ready(Ok(())) => {
                        let n = rbuf.filled().len();
                        if n == 0 {
                            finished = true;
                            break;
                        }
                        let next_len = item.buf.len().saturating_add(n);
                        // SAFETY: `poll_read` initialized `n` bytes at the start of `spare`.
                        unsafe {
                            item.buf.set_len(next_len);
                        }
                        if next_len > MAX_LIVE_WIRE_LEN {
                            oversize = true;
                            break;
                        }
                    }
                    Poll::Ready(Err(_)) => {
                        errored = true;
                        break;
                    }
                }
            }
            if finished {
                let ready = live_streams.remove(idx).expect("idx in bounds");
                return Poll::Ready(UniDemuxEvent::LiveFrame(ready.buf));
            }
            if oversize {
                let bad = live_streams.remove(idx).expect("idx in bounds");
                return Poll::Ready(UniDemuxEvent::ProtocolViolation {
                    reason: b"live_frame_oversize",
                    stream: bad.stream,
                });
            }
            if errored {
                live_streams.remove(idx);
                continue;
            }
            idx += 1;
        }
        Poll::Pending
    })
    .await
}

fn handle_client_ctrl_msg(
    shared: &Arc<HostShared>,
    conn: &Connection,
    ctrl_tx: &mpsc::UnboundedSender<HostMsg>,
    device_id: &str,
    alias: &str,
    msg: ClientMsg,
) -> bool {
    match msg {
        ClientMsg::Capabilities(caps) => {
            shared.emit(NetHostEvent::CapabilitiesUpdated {
                device_id: device_id.to_string(),
                capabilities: caps,
            });
        }
        ClientMsg::Telemetry(tel) => {
            shared.associate_conn_with_lan_proxy(conn);
            let (pk, srtt) = shared.inspect_conn_path(conn);
            shared.emit(NetHostEvent::TelemetryUpdated {
                device_id: device_id.to_string(),
                path_kind: pk,
                srtt_us: srtt,
                telemetry: tel,
            });
        }
        ClientMsg::TrackEnded {
            epoch,
            total_frames,
            stop_reason,
        } => {
            if let Some(st) = shared.store_for_epoch(epoch) {
                st.set_track_progress_hint(device_id, Some(total_frames), Some(true));
                let progress = st.drain_progress(device_id);
                let complete = is_track_drain_complete(progress);
                let _ = ctrl_tx.send(HostMsg::ArchiveWatermark {
                    epoch,
                    contiguous_frames: progress.contiguous_frames,
                    complete,
                });
                shared.emit(NetHostEvent::SessionWriteAdvanced {
                    session_id: st.session_id().to_string(),
                    epoch,
                    device_id: device_id.to_string(),
                    progress,
                });
                if complete {
                    shared.maybe_release_exclusive_drain_device(epoch, device_id);
                }
            }
            if stop_reason == TrackStopReason::StorageFull {
                shared.emit(NetHostEvent::StorageFull {
                    device_id: device_id.to_string(),
                    alias: alias.to_string(),
                    epoch,
                });
            }
        }
        ClientMsg::Heartbeat
        | ClientMsg::LanPresence { .. }
        | ClientMsg::BindResponse { .. }
        | ClientMsg::Hello { .. } => {}
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn dispatch_live_frame_bytes(
    shared: &Arc<HostShared>,
    device_id: &Arc<str>,
    ctrl_tx: &mpsc::UnboundedSender<HostMsg>,
    peer_active: &Arc<AtomicBool>,
    ingest_allowed: &Arc<AtomicBool>,
    tracker: &Arc<PeerProgressTracker>,
    raw_frame: &[u8],
    payload_slab: &mut bytes::BytesMut,
) {
    if raw_frame.len() < LTP_FRAME_HEADER_LEN || !ingest_allowed.load(Ordering::Acquire) {
        return;
    }
    let Ok(hdr) = LtpFrameHeader::decode(&raw_frame[..LTP_FRAME_HEADER_LEN]) else {
        return;
    };
    let Ok(spec) = hdr.track_spec() else {
        return;
    };
    let payload_slice = &raw_frame[LTP_FRAME_HEADER_LEN..];
    let payload_len = payload_slice.len();
    if payload_slab.capacity() < payload_len {
        payload_slab.reserve(payload_len.max(HOST_STREAM_SLAB_BYTES));
    }
    payload_slab.extend_from_slice(payload_slice);
    let payload_bytes = payload_slab.split().freeze();

    let active_epoch = shared.active_epoch.load(Ordering::Acquire);
    let frame_epoch = hdr.epoch;

    // 1. Always deliver live preview first so overflow spilling never stalls live video.
    if frame_epoch == active_epoch && peer_active.load(Ordering::Acquire) {
        let sink_opt = shared
            .live_frame_sink
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(sink) = sink_opt {
            sink.on_live_frame(LiveFramePacket {
                device_id: device_id.to_string(),
                epoch: hdr.epoch,
                spec,
                frame_id: hdr.frame_id,
                gop_idr_frame_id: hdr.gop_idr_frame_id,
                base_seq: hdr.base_seq,
                tid: hdr.tid(),
                is_keyframe: hdr.is_irap(),
                capture_utc_us: hdr.capture_utc_us,
                annexb: payload_bytes.clone(),
            });
        }
    }

    // 2. Opportunistically ingest MODE_RECORD frames without ever blocking `media_handle`.
    //    When overflow spill jobs are queued (`ingest_queued > 0`), skip the in-memory fast path
    //    so live frames never starve queued spill frames; if `ingest_tx` is momentarily full,
    //    drop the opportunistic live copy cleanly because MobileEpochSpool + backfill reliably
    //    delivers every recorded frame under proper per-stream QUIC backpressure.
    let record_store = if hdr.is_mode_record() {
        shared.store_for_epoch(frame_epoch)
    } else {
        None
    };
    if let Some(st) = record_store
        && ingest_allowed.load(Ordering::Acquire)
    {
        let flags = if hdr.is_irap() { FLAG_KEYFRAME } else { 0 };
        if shared.ingest_queued.load(Ordering::Acquire) == 0
            && let Some((_meta, inserted, progress)) = st.try_append_frame_in_memory_fast(
                IngestFrame {
                    device_id: device_id.as_ref(),
                    frame_id: hdr.frame_id,
                    gop_idr_frame_id: hdr.gop_idr_frame_id,
                    capture_utc_us: hdr.capture_utc_us,
                    flags,
                    annexb_bytes: payload_bytes.clone(),
                },
                Some(spec),
            )
        {
            if inserted {
                shared.emit_ingest_progress(
                    st.as_ref(),
                    frame_epoch,
                    device_id.as_ref(),
                    progress,
                    payload_len,
                    tracker.as_ref(),
                    ctrl_tx,
                );
            } else if is_track_drain_complete(progress) {
                shared.maybe_release_exclusive_drain_device(frame_epoch, device_id.as_ref());
            }
            return;
        }
        let job = HostIngestCmd::Frame(Box::new(HostIngestJob {
            store: st,
            device_id: Arc::clone(device_id),
            epoch: frame_epoch,
            spec,
            frame_id: hdr.frame_id,
            gop_idr_frame_id: hdr.gop_idr_frame_id,
            capture_utc_us: hdr.capture_utc_us,
            flags,
            annexb: payload_bytes,
            ctrl_tx: ctrl_tx.clone(),
            progress_tracker: Arc::clone(tracker),
            ingest_allowed: Arc::clone(ingest_allowed),
        }));
        shared.ingest_queued.fetch_add(1, Ordering::AcqRel);
        if shared.ingest_tx.try_send(job).is_err() {
            shared.ingest_queued.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

struct BackfillStreamPool {
    shared: Arc<HostShared>,
    conn: Connection,
    device_id: Arc<str>,
    ctrl_tx: mpsc::UnboundedSender<HostMsg>,
    ingest_allowed: Arc<AtomicBool>,
    tracker: Arc<PeerProgressTracker>,
    session_cancel: CancellationToken,
    inbound_ms: Arc<AtomicU64>,
    tasks: JoinSet<()>,
}

impl BackfillStreamPool {
    #[allow(clippy::too_many_arguments)]
    fn new(
        shared: Arc<HostShared>,
        conn: Connection,
        device_id: Arc<str>,
        ctrl_tx: mpsc::UnboundedSender<HostMsg>,
        ingest_allowed: Arc<AtomicBool>,
        tracker: Arc<PeerProgressTracker>,
        session_cancel: CancellationToken,
        inbound_ms: Arc<AtomicU64>,
    ) -> Self {
        Self {
            shared,
            conn,
            device_id,
            ctrl_tx,
            ingest_allowed,
            tracker,
            session_cancel,
            inbound_ms,
            tasks: JoinSet::new(),
        }
    }

    fn try_spawn(&mut self, mut uni: RecvStream) -> bool {
        while self.tasks.try_join_next().is_some() {}
        if self.tasks.len() >= MAX_CONCURRENT_BACKFILL_STREAMS {
            warn!(
                dev = %self.device_id,
                active = self.tasks.len(),
                limit = MAX_CONCURRENT_BACKFILL_STREAMS,
                "closing peer connection: concurrent backfill streams exceeded limit"
            );
            self.conn.close(2u32.into(), b"backfill_stream_overflow");
            drop(uni);
            return false;
        }
        let shared = Arc::clone(&self.shared);
        let conn = self.conn.clone();
        let device_id = Arc::clone(&self.device_id);
        let ctrl_tx = self.ctrl_tx.clone();
        let ingest_allowed = Arc::clone(&self.ingest_allowed);
        let tracker = Arc::clone(&self.tracker);
        let session_cancel = self.session_cancel.clone();
        let inbound_ms = Arc::clone(&self.inbound_ms);
        self.tasks.spawn(async move {
            handle_backfill_stream(
                &shared,
                &conn,
                &device_id,
                &ctrl_tx,
                &ingest_allowed,
                &tracker,
                &session_cancel,
                &mut uni,
                inbound_ms,
            )
            .await;
        });
        true
    }

    fn is_empty(&self) -> bool {
        self.tasks.is_empty()
    }

    async fn join_next(&mut self) -> Option<Result<(), tokio::task::JoinError>> {
        self.tasks.join_next().await
    }

    fn abort_all(&mut self) {
        self.tasks.abort_all();
    }
}

/// Incrementally reads `len` payload bytes into `buf` in bounded chunks (starting at 64 KiB and
/// growing by at most `min(remaining, 256 KiB)` only after earlier bytes actually arrive), so an
/// unverified length prefix followed by EOF or stall can never pre-allocate multi-megabyte buffers.
async fn read_backfill_payload_chunked_into<R: AsyncRead + Unpin>(
    reader: &mut R,
    len: usize,
    buf: &mut bytes::BytesMut,
) -> Result<Bytes, ()> {
    if len == 0 || len > MAX_MEDIA_FRAME_BYTES {
        return Err(());
    }
    buf.clear();
    let init_cap = len.min(BACKFILL_READ_INIT_BYTES);
    if buf.capacity() < init_cap {
        buf.reserve(init_cap);
    }
    while buf.len() < len {
        let remaining = len - buf.len();
        let step = remaining.min(BACKFILL_READ_CHUNK_BYTES);
        if buf.len() == buf.capacity() {
            buf.reserve(step);
        }
        let to_read = (buf.capacity() - buf.len()).min(step);
        let spare = &mut buf.spare_capacity_mut()[..to_read];
        let mut rbuf = ReadBuf::uninit(spare);
        let read_res =
            std::future::poll_fn(|cx| Pin::new(&mut *reader).poll_read(cx, &mut rbuf)).await;
        if read_res.is_err() {
            buf.clear();
            return Err(());
        }
        let n = rbuf.filled().len();
        if n == 0 {
            buf.clear();
            return Err(());
        }
        let next_len = buf.len() + n;
        // SAFETY: `poll_read` initialized `n` additional bytes at the start of `spare`.
        unsafe {
            buf.set_len(next_len);
        }
    }
    Ok(buf.split_to(len).freeze())
}

async fn read_backfill_payload_chunked<R: AsyncRead + Unpin>(
    reader: &mut R,
    len: usize,
) -> Result<Bytes, ()> {
    let mut buf = bytes::BytesMut::new();
    read_backfill_payload_chunked_into(reader, len, &mut buf).await
}

#[allow(clippy::too_many_arguments)]
async fn handle_backfill_stream(
    shared: &Arc<HostShared>,
    conn: &Connection,
    device_id: &Arc<str>,
    ctrl_tx: &mpsc::UnboundedSender<HostMsg>,
    ingest_allowed: &Arc<AtomicBool>,
    tracker: &Arc<PeerProgressTracker>,
    session_cancel: &CancellationToken,
    uni: &mut RecvStream,
    inbound_ms: Arc<AtomicU64>,
) {
    let mut last_drained_sent: HashMap<u32, Instant> = HashMap::new();
    let mut len_buf = [0u8; 4];
    let mut hdr_buf = [0u8; LTP_FRAME_HEADER_LEN];

    loop {
        if !ingest_allowed.load(Ordering::Acquire) {
            session_cancel.cancelled().await;
            break;
        }
        let read_len = tokio::select! {
            _ = session_cancel.cancelled() => break,
            res = uni.read_exact(&mut len_buf) => res,
        };
        if read_len.is_err() {
            break;
        }
        let payload_len = u32::from_le_bytes(len_buf) as usize;
        if payload_len == 0 || payload_len > MAX_MEDIA_FRAME_BYTES {
            warn!(%device_id, payload_len, "closing peer connection on invalid backfill frame length");
            conn.close(2u32.into(), b"invalid_backfill_frame_len");
            break;
        }
        let read_hdr = tokio::select! {
            _ = session_cancel.cancelled() => break,
            res = uni.read_exact(&mut hdr_buf) => res,
        };
        if read_hdr.is_err() {
            break;
        }
        let read_payload = tokio::select! {
            _ = session_cancel.cancelled() => break,
            res = read_backfill_payload_chunked(uni, payload_len) => res,
        };
        let Ok(backfill_bytes) = read_payload else {
            break;
        };
        inbound_ms.store((clock_mono_us() / 1000).max(0) as u64, Ordering::Release);
        if !ingest_allowed.load(Ordering::Acquire) {
            session_cancel.cancelled().await;
            break;
        }

        let Ok(hdr) = LtpFrameHeader::decode(&hdr_buf) else {
            continue;
        };
        let Ok(spec) = hdr.track_spec() else {
            continue;
        };
        let epoch = hdr.epoch;
        let Some(st) = shared.store_for_epoch(epoch) else {
            let now = Instant::now();
            if last_drained_sent
                .get(&epoch)
                .is_none_or(|prev| now.saturating_duration_since(*prev) >= STALE_BACKFILL_DRAINED_COOLDOWN)
            {
                last_drained_sent.insert(epoch, now);
                let _ = ctrl_tx.send(HostMsg::ArchiveDrained { epoch });
            }
            continue;
        };

        let flags = if hdr.is_irap() { FLAG_KEYFRAME } else { 0 };
        if shared.ingest_queued.load(Ordering::Acquire) == 0
            && let Some((_meta, inserted, progress)) = st.try_append_frame_in_memory_fast(
                IngestFrame {
                    device_id: device_id.as_ref(),
                    frame_id: hdr.frame_id,
                    gop_idr_frame_id: hdr.gop_idr_frame_id,
                    capture_utc_us: hdr.capture_utc_us,
                    flags,
                    annexb_bytes: backfill_bytes.clone(),
                },
                Some(spec),
            )
        {
            let added = if inserted { payload_len } else { 0 };
            shared.emit_ingest_progress(
                st.as_ref(),
                epoch,
                device_id.as_ref(),
                progress,
                added,
                tracker.as_ref(),
                ctrl_tx,
            );
            continue;
        }

        let job = HostIngestCmd::Frame(Box::new(HostIngestJob {
            store: st,
            device_id: Arc::clone(device_id),
            epoch,
            spec,
            frame_id: hdr.frame_id,
            gop_idr_frame_id: hdr.gop_idr_frame_id,
            capture_utc_us: hdr.capture_utc_us,
            flags,
            annexb: backfill_bytes,
            ctrl_tx: ctrl_tx.clone(),
            progress_tracker: Arc::clone(tracker),
            ingest_allowed: Arc::clone(ingest_allowed),
        }));
        shared.ingest_queued.fetch_add(1, Ordering::AcqRel);
        tokio::select! {
            _ = session_cancel.cancelled() => {
                shared.ingest_queued.fetch_sub(1, Ordering::AcqRel);
                break;
            }
            res = shared.ingest_tx.send(job) => {
                if res.is_err() {
                    shared.ingest_queued.fetch_sub(1, Ordering::AcqRel);
                    break;
                }
            }
        }
    }
}

fn run_host_ingest_worker(shared_weak: Weak<HostShared>, mut rx: mpsc::Receiver<HostIngestCmd>) {
    let mut storage_err_epochs: HashSet<u32> = HashSet::new();

    while let Some(cmd) = rx.blocking_recv() {
        let HostIngestCmd::Frame(job) = cmd else {
            break;
        };
        let Some(shared) = shared_weak.upgrade() else {
            break;
        };
        shared.ingest_queued.fetch_sub(1, Ordering::AcqRel);
        if !job.ingest_allowed.load(Ordering::Acquire) {
            continue;
        }
        let payload_len = job.annexb.len();
        match job.store.append_frame_with_status(
            IngestFrame {
                device_id: job.device_id.as_ref(),
                frame_id: job.frame_id,
                gop_idr_frame_id: job.gop_idr_frame_id,
                capture_utc_us: job.capture_utc_us,
                flags: job.flags,
                annexb_bytes: job.annexb,
            },
            Some(job.spec),
        ) {
            Ok((_, inserted, progress)) => {
                let added = if inserted { payload_len } else { 0 };
                shared.emit_ingest_progress(
                    job.store.as_ref(),
                    job.epoch,
                    job.device_id.as_ref(),
                    progress,
                    added,
                    job.progress_tracker.as_ref(),
                    &job.ctrl_tx,
                );
            }
            Err(err) => {
                warn!(
                    device_id = %job.device_id,
                    epoch = job.epoch,
                    frame_id = job.frame_id,
                    %err,
                    "host tempfile store append failed"
                );
                if storage_err_epochs.insert(job.epoch) {
                    shared.emit(NetHostEvent::HostStorageError {
                        session_id: job.store.session_id().to_string(),
                        epoch: job.epoch,
                        reason: err,
                    });
                }
            }
        }
    }
}

fn spawn_wake_knock_burst(shared: Arc<HostShared>) {
    tokio::spawn(async move {
        let targets = shared.offline_paired_peer_ids();
        if targets.is_empty() {
            return;
        }
        let mut sent = 0usize;
        for peer_id in &targets {
            if shared.udp_relay_transport.send_wake_knock(peer_id) {
                sent += 1;
            }
        }
        tracing::info!(
            offline_paired = targets.len(),
            sent, "LUMAUDP2 wake knock burst #1 sent to offline paired devices"
        );
        tokio::select! {
            _ = shared.shutdown.cancelled() => return,
            _ = tokio::time::sleep(Duration::from_millis(600)) => {}
        }
        if !shared.udp_relay_transport.is_connected() {
            return;
        }
        let remaining = shared.offline_paired_peer_ids();
        if remaining.is_empty() {
            return;
        }
        let mut resent = 0usize;
        for peer_id in &remaining {
            if shared.udp_relay_transport.send_wake_knock(peer_id) {
                resent += 1;
            }
        }
        tracing::info!(
            offline_paired = remaining.len(),
            resent, "LUMAUDP2 wake knock burst #2 sent to still-offline paired devices"
        );
    });
}

fn spawn_drain_deadline_watcher(shared: Arc<HostShared>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            if shared.shutdown.is_cancelled() {
                break;
            }
            // Register Notify waiter BEFORE inspecting `draining_state` so concurrent
            // state installations or updates can never lose a wakeup.
            let notified = shared.drain_deadline_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            let next_deadline: Option<Instant> = {
                let guard = shared
                    .draining_state
                    .read()
                    .unwrap_or_else(|e| e.into_inner());
                guard
                    .as_ref()
                    .filter(|st| !st.exclusive_devices.is_empty())
                    .map(|st| st.deadline)
            };

            match next_deadline {
                None => {
                    tokio::select! {
                        _ = shared.shutdown.cancelled() => break,
                        _ = notified => {}
                    }
                }
                Some(deadline) => {
                    let now = Instant::now();
                    if now >= deadline {
                        shared.expire_overdue_exclusive_drains_at(now);
                        continue;
                    }
                    let sleep_until = tokio::time::Instant::from_std(deadline);
                    tokio::select! {
                        _ = shared.shutdown.cancelled() => break,
                        _ = notified => {}
                        _ = tokio::time::sleep_until(sleep_until) => {
                            shared.expire_overdue_exclusive_drains_at(Instant::now().max(deadline));
                        }
                    }
                }
            }
        }
    })
}

fn spawn_relay_status_monitor(shared: Arc<HostShared>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(2));
        let mut last_state: Option<(bool, bool, Option<u32>)> = None;
        let mut last_knock_epoch = 0u64;
        let mut tick_idx = 0u32;
        loop {
            let is_timer_tick = tokio::select! {
                _ = shared.shutdown.cancelled() => break,
                _ = shared.udp_relay_transport.reg_ack_notified() => false,
                _ = interval.tick() => true,
            };
            if is_timer_tick {
                tick_idx = tick_idx.wrapping_add(1);
                if tick_idx.is_multiple_of(10) {
                    shared.udp_relay_transport.refresh_registration();
                }
            }
            let iroh_relay_online = shared.endpoint.addr().relay_urls().next().is_some();
            let udp_connected = shared.udp_relay_transport.is_connected();
            let udp_rtt = shared.udp_relay_transport.rtt_ms();
            if udp_connected {
                let epoch = shared.udp_relay_transport.connected_epoch();
                if epoch > 0 && epoch != last_knock_epoch {
                    last_knock_epoch = epoch;
                    spawn_wake_knock_burst(Arc::clone(&shared));
                }
            }
            let cur = (iroh_relay_online, udp_connected, udp_rtt);
            if last_state != Some(cur) {
                last_state = Some(cur);
                shared.emit(NetHostEvent::RelayStatusChanged {
                    iroh_relay_online,
                    udp_relay_connected: udp_connected,
                    udp_relay_rtt_ms: udp_rtt,
                });
            }
        }
    })
}

fn resolve_effective_relay_token(iroh_relay_mode: IrohRelayMode, raw: &str) -> String {
    if iroh_relay_mode == IrohRelayMode::Disabled {
        return String::new();
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        default_relay_token()
    } else {
        trimmed.to_string()
    }
}

fn resolve_effective_udp_relay_str(iroh_relay_mode: IrohRelayMode, raw: &str) -> String {
    if iroh_relay_mode == IrohRelayMode::Disabled {
        return "disabled".to_string();
    }
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("disabled") {
        return "disabled".to_string();
    }
    if trimmed.is_empty() {
        default_udp_relay_addr()
    } else {
        trimmed.to_string()
    }
}

async fn resolve_udp_relay_socket_addr(
    iroh_relay_mode: IrohRelayMode,
    raw: &str,
) -> Option<SocketAddr> {
    let eff = resolve_effective_udp_relay_str(iroh_relay_mode, raw);
    resolve_socket_addr_async(&eff).await
}

pub fn parse_paired_store_bytes(
    bytes: &[u8],
) -> Result<HashMap<String, PersistedPairedDevice>, String> {
    let store: PersistedPairedStore =
        serde_json::from_slice(bytes).map_err(|e| format!("parse paired store: {e}"))?;
    if store.schema_version != PAIRED_STORE_SCHEMA_VERSION {
        return Err(format!(
            "schema_version {} != {PAIRED_STORE_SCHEMA_VERSION}",
            store.schema_version
        ));
    }
    let mut map = HashMap::new();
    for mut dev in store.devices {
        if let Some(sel) = dev.saved_selection.take() {
            dev.saved_selection = Some(sel.without_transient_focus());
        } else {
            dev.mirror_vertical = false;
        }
        dev.saved_post = dev.saved_post.clamped();
        map.insert(dev.device_id.clone(), dev);
    }
    Ok(map)
}

pub fn save_paired_store_file(path: &Path, store: &PersistedPairedStore) -> Result<(), String> {
    let json = serde_json::to_vec_pretty(store).map_err(|e| format!("encode paired store: {e}"))?;
    write_file_atomic(path, &json)
}

/// Single authoritative loader for `state/paired_devices.json`:
/// - Retries transient Windows sharing/AV locks before entering `ReadLocked` protection mode.
/// - Cleanly deletes only valid legacy `schema_version != v5` files (`LegacySchemaReset`).
/// - Backs up corrupt JSON/schema files to `paired_devices.json.corrupt.<unix_ms>` (`CorruptBackedUp`)
///   or degrades to `ReadLocked` if even backup creation fails, ensuring zero silent data loss.
pub fn load_paired_store_authoritative(path: &Path) -> PairedStoreLoadOutcome {
    #[derive(Deserialize)]
    struct SchemaVersionProbe {
        schema_version: u32,
    }

    let mut last_err = None;
    let mut raw_bytes = None;
    for attempt in 0..6u64 {
        match std::fs::read(path) {
            Ok(bytes) => {
                raw_bytes = Some(bytes);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return PairedStoreLoadOutcome::Loaded(HashMap::new());
            }
            Err(e) if is_transient_fs_lock_error(&e) && attempt < 5 => {
                last_err = Some(e);
                std::thread::sleep(Duration::from_millis(10 * (attempt + 1)));
            }
            Err(e) => {
                last_err = Some(e);
                break;
            }
        }
    }
    let Some(bytes) = raw_bytes else {
        let reason = format!(
            "无法读取配对文件 '{}': {}",
            path.display(),
            last_err.expect("read loop sets error on failure")
        );
        warn!("{reason}; entering read-only protection mode");
        return PairedStoreLoadOutcome::ReadLocked { reason };
    };

    if let Ok(probe) = serde_json::from_slice::<SchemaVersionProbe>(&bytes)
        && probe.schema_version != PAIRED_STORE_SCHEMA_VERSION
    {
        warn!(
            path = %path.display(),
            found_version = probe.schema_version,
            expected_version = PAIRED_STORE_SCHEMA_VERSION,
            "legacy paired_devices.json schema detected; removing old file"
        );
        let _ = std::fs::remove_file(path);
        return PairedStoreLoadOutcome::LegacySchemaReset {
            found_version: probe.schema_version,
        };
    }

    match parse_paired_store_bytes(&bytes) {
        Ok(map) => PairedStoreLoadOutcome::Loaded(map),
        Err(reason) => match backup_corrupt_file(path, &bytes) {
            Ok(backup_path) => {
                warn!(
                    path = %path.display(),
                    backup = %backup_path.display(),
                    %reason,
                    "corrupt paired_devices.json backed up; starting with empty paired list"
                );
                PairedStoreLoadOutcome::CorruptBackedUp {
                    backup_path,
                    reason,
                }
            }
            Err(backup_err) => {
                let lock_reason = format!(
                    "配对文件 '{}' 损坏且无法创建备份（{backup_err}），已进入只读保护模式: {reason}",
                    path.display()
                );
                warn!("{lock_reason}");
                PairedStoreLoadOutcome::ReadLocked {
                    reason: lock_reason,
                }
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{AntibandingMode, ExposureMode, FocusMode};

    fn sample_selection(rot: i32, mirror_h: bool) -> MediaSelection {
        MediaSelection {
            live_profile_id: "1440x1080@60".to_string(),
            live_bitrate_bps: 6_000_000,
            record_profile_id: "1440x1080@120".to_string(),
            record_bitrate_bps: 16_000_000,
            lens_id: "back-0".to_string(),
            rotation_adjustment_degrees: rot,
            zoom_ratio_x100: 100,
            exposure_compensation: 0,
            antibanding_mode: AntibandingMode::Auto,
            mirror_horizontal: mirror_h,
            exposure_mode: ExposureMode::Auto,
            exposure_time_ns: 0,
            sensitivity_iso: 0,
            focus_mode: FocusMode::Auto,
            focus_distance_millidiopters: 0,
            isp_denoise_minimal: true,
        }
    }

    #[test]
    fn schema_v4_paired_store_is_cleanly_reset_on_v5() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("paired_devices.json");
        let v4_json = r#"{"schema_version":4,"next_cam_seq":2,"devices":[]}"#;
        std::fs::write(&path, v4_json).expect("write v4");
        let outcome = load_paired_store_authoritative(&path);
        assert!(matches!(
            outcome,
            PairedStoreLoadOutcome::LegacySchemaReset { found_version: 4 }
        ));
        assert!(!path.exists());
    }

    #[test]
    fn corrupt_paired_store_is_backed_up_and_preserves_bytes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("paired_devices.json");
        let raw_corrupt = b"{corrupt_json_payload_should_be_backed_up";
        std::fs::write(&path, raw_corrupt).expect("write corrupt");
        let outcome = load_paired_store_authoritative(&path);
        match outcome {
            PairedStoreLoadOutcome::CorruptBackedUp { backup_path, .. } => {
                assert!(!path.exists());
                assert!(backup_path.exists());
                assert_eq!(std::fs::read(&backup_path).expect("read backup"), raw_corrupt);
            }
            other => panic!("expected CorruptBackedUp, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn read_locked_paired_store_enters_readonly_mode_and_refuses_overwrite() {
        let dir = tempfile::tempdir().expect("tempdir");
        // Pointing at a directory causes a non-NotFound OS read failure across platforms.
        let locked_path = dir.path().join("paired_devices.json");
        std::fs::create_dir(&locked_path).expect("create dir sentinel");

        let outcome = load_paired_store_authoritative(&locked_path);
        assert!(outcome.is_readonly());

        let host = LumaHost::bind(
            LumaHostConfig {
                iroh_relay_mode: IrohRelayMode::Disabled,
                udp_relay_addr: "disabled".to_string(),
                enable_mdns: false,
                loopback_only: true,
                paired_db_path: Some(locked_path.clone()),
                initial_paired_store: Some(outcome),
                ..Default::default()
            },
            None,
        )
        .await
        .expect("bind readonly host");
        assert!(host.is_paired_db_readonly());
        // Mutating in-memory paired state must never clobber the locked path on disk.
        let _ = host.unpair_peer("582910473621");
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(locked_path.is_dir(), "readonly guard must not touch disk path");
        host.shutdown().await;
    }

    #[tokio::test]
    async fn live_uni_congestion_drains_without_stop_sending_and_never_evicts_backfill() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("paired_devices.json");
        let mob_sk = iroh::SecretKey::generate();
        let device_id = "582910473621";
        let initial = PersistedPairedStore {
            schema_version: PAIRED_STORE_SCHEMA_VERSION,
            devices: vec![PersistedPairedDevice {
                device_id: device_id.to_string(),
                peer_endpoint_id: encode_endpoint_id(&mob_sk.public()),
                alias: "压测机位".to_string(),
                saved_selection: None,
                mirror_vertical: false,
                active_preset: PRESET_NATIVE_CLEAR.to_string(),
                saved_post: VideoPostParams::native_clear(),
            }],
        };
        save_paired_store_file(&path, &initial).expect("seed paired db");

        let host = LumaHost::bind(
            LumaHostConfig {
                iroh_relay_mode: IrohRelayMode::Disabled,
                udp_relay_addr: "disabled".to_string(),
                enable_mdns: false,
                loopback_only: true,
                paired_db_path: Some(path),
                ..Default::default()
            },
            None,
        )
        .await
        .expect("bind host");
        host.advance_epoch("sess-uni-isolation", 2, MODE_RECORD);
        let store = host.store();
        let epoch = host.active_epoch();

        let (mob_ep, _mdns) = bind_endpoint_with_opts(
            Some(mob_sk),
            vec![ALPN_LTP_V2.to_vec()],
            RelayMode::Disabled,
            None,
            true,
            EndpointBindOptions::default(),
            None,
        )
        .await
        .expect("bind mobile ep");
        let conn = mob_ep
            .connect(host.endpoint().addr(), ALPN_LTP_V2)
            .await
            .expect("connect host");

        let mut ctrl_tx = open_ctrl_uni(&conn, CtrlStreamStatus::Ok)
            .await
            .expect("open ctrl");
        write_ctrl_msg(
            &mut ctrl_tx,
            &ClientMsg::Hello {
                device_code: device_id.to_string(),
                spooled_epochs: Vec::new(),
            },
        )
        .await
        .expect("write Hello");
        let (mut ctrl_rx, status, _) = accept_ctrl_uni(&conn, Duration::from_secs(5))
            .await
            .expect("accept HelloAck");
        assert_eq!(status, CtrlStreamStatus::Ok);
        let ack = read_ctrl_msg::<_, HostMsg>(&mut ctrl_rx)
            .await
            .expect("read HelloAck");
        assert!(matches!(ack, Some(HostMsg::HelloAck { .. })));

        // Open 1 concurrent 0x03 backfill stream FIRST, holding it open before flooding 0x02 live.
        let mut bf_tx = conn.open_uni().await.expect("open backfill uni");
        bf_tx.write_all(&[UNI_STREAM_BACKFILL]).await.expect("write backfill prelude");

        // Open > MAX_PENDING_LIVE_UNI_STREAMS (270 > 256) unfinished 0x02 live streams so at
        // least 14 oldest streams are evicted into bounded drain-to-FIN.
        let flood_count = MAX_PENDING_LIVE_UNI_STREAMS + 14;
        let mut live_txs = Vec::with_capacity(flood_count);
        for _ in 0..flood_count {
            let mut tx = conn.open_uni().await.expect("open live uni");
            tx.write_all(&[UNI_STREAM_LIVE_FRAME])
                .await
                .expect("write live prelude");
            live_txs.push(tx);
        }
        tokio::time::sleep(Duration::from_millis(120)).await;

        // Every single evicted & active 0x02 stream must finish cleanly with ZERO STOP_SENDING.
        let color_spec = crate::protocol::ColorSpec::default().to_u8();
        for (i, mut tx) in live_txs.into_iter().enumerate() {
            let hdr = LtpFrameHeader {
                epoch,
                frame_id: i as u32,
                gop_idr_frame_id: 0,
                base_seq: i as u32,
                capture_utc_us: 1_000_000 + i as i64 * 16_666,
                width: 1440,
                height: 1080,
                nominal_fps: 60,
                flags: 0,
                color_spec,
                reserved: 0,
            };
            tx.write_all(&hdr.encode())
                .await
                .expect("evicted live stream must not receive STOP_SENDING on header");
            tx.write_all(&[0, 0, 0, 1, 0x02, 0x01, (i & 0xff) as u8])
                .await
                .expect("evicted live stream must not receive STOP_SENDING on payload");
            tx.finish().expect("finish live stream");
            let stopped_res = tokio::time::timeout(Duration::from_secs(3), tx.stopped())
                .await
                .expect("live stream fin ack timeout")
                .expect("live stream stopped query");
            assert!(
                stopped_res.is_none(),
                "receiver must NEVER send STOP_SENDING on live stream {i}, got {stopped_res:?}"
            );
        }

        // Now send a real record frame over the backfill stream opened before the flood; it must
        // never have been evicted or killed by live congestion.
        let bf_payload = [0u8, 0, 0, 1, 0x26, 0x01, 0xAF, 0x22];
        let bf_hdr = LtpFrameHeader {
            epoch,
            frame_id: 0,
            gop_idr_frame_id: 0,
            base_seq: 0,
            capture_utc_us: 2_000_000,
            width: 1440,
            height: 1080,
            nominal_fps: 60,
            flags: crate::protocol::LTP_FLAG_IRAP | crate::protocol::LTP_FLAG_MODE_RECORD,
            color_spec,
            reserved: 0,
        };
        bf_tx
            .write_all(&(bf_payload.len() as u32).to_le_bytes())
            .await
            .expect("write backfill len");
        bf_tx
            .write_all(&bf_hdr.encode())
            .await
            .expect("write backfill hdr");
        bf_tx
            .write_all(&bf_payload)
            .await
            .expect("write backfill payload");
        bf_tx.finish().expect("finish backfill");
        let bf_stopped = tokio::time::timeout(Duration::from_secs(3), bf_tx.stopped())
            .await
            .expect("backfill fin timeout")
            .expect("backfill stopped query");
        assert!(
            bf_stopped.is_none(),
            "backfill stream must NEVER receive STOP_SENDING, got {bf_stopped:?}"
        );

        let dl = tokio::time::Instant::now() + Duration::from_secs(3);
        loop {
            if store.frame_count(device_id) >= 1 {
                break;
            }
            assert!(
                tokio::time::Instant::now() < dl,
                "backfill frame never arrived in UnifiedSessionStore"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        conn.close(0u32.into(), b"test_done");
        mob_ep.close().await;
        host.shutdown().await;
    }

    #[test]
    fn schema_v5_without_mirror_vertical_loads_losslessly_and_skips_false_on_save() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("paired_devices.json");
        let sel = sample_selection(90, true);
        let legacy_v5_json = serde_json::json!({
            "schema_version": PAIRED_STORE_SCHEMA_VERSION,
            "devices": [{
                "device_id": "582910473621",
                "peer_endpoint_id": "peer-v5-compat",
                "alias": "1号机位",
                "saved_selection": sel,
                "active_preset": PRESET_NATIVE_CLEAR,
                "saved_post": VideoPostParams::native_clear(),
            }]
        });
        std::fs::write(
            &path,
            serde_json::to_vec_pretty(&legacy_v5_json).expect("serialize v5"),
        )
        .expect("write v5");

        let outcome = load_paired_store_authoritative(&path);
        let map = match outcome {
            PairedStoreLoadOutcome::Loaded(m) => m,
            other => panic!("expected Loaded, got {other:?}"),
        };
        assert!(path.exists());
        let dev = map.get("582910473621").expect("loaded device");
        assert!(!dev.mirror_vertical);
        assert_eq!(dev.alias, "1号机位");
        assert_eq!(dev.saved_selection.as_ref(), Some(&sel));
        assert_eq!(dev.active_preset, PRESET_NATIVE_CLEAR);

        // Saving with mirror_vertical == false must omit the key for rollback safety.
        let store_false = PersistedPairedStore {
            schema_version: PAIRED_STORE_SCHEMA_VERSION,
            devices: vec![dev.clone()],
        };
        save_paired_store_file(&path, &store_false).expect("save false");
        let text_false = std::fs::read_to_string(&path).expect("read false");
        assert!(
            !text_false.contains("\"mirror_vertical\""),
            "mirror_vertical=false must be omitted from JSON"
        );

        // Saving with mirror_vertical == true must write the key and roundtrip cleanly.
        let mut dev_true = dev.clone();
        dev_true.mirror_vertical = true;
        let store_true = PersistedPairedStore {
            schema_version: PAIRED_STORE_SCHEMA_VERSION,
            devices: vec![dev_true.clone()],
        };
        save_paired_store_file(&path, &store_true).expect("save true");
        let text_true = std::fs::read_to_string(&path).expect("read true");
        assert!(text_true.contains("\"mirror_vertical\": true"));
        let reloaded = match load_paired_store_authoritative(&path) {
            PairedStoreLoadOutcome::Loaded(m) => m,
            other => panic!("expected Loaded, got {other:?}"),
        };
        assert_eq!(reloaded.get("582910473621"), Some(&dev_true));
    }

    #[tokio::test]
    async fn sync_peers_metadata_updates_selection_and_mirror_vertical_independently() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("paired_devices.json");
        let folded_sel = sample_selection(180, true);
        let initial = PersistedPairedStore {
            schema_version: PAIRED_STORE_SCHEMA_VERSION,
            devices: vec![PersistedPairedDevice {
                device_id: "582910473621".to_string(),
                peer_endpoint_id: "peer-sync-test".to_string(),
                alias: "主视角".to_string(),
                saved_selection: Some(folded_sel.clone()),
                mirror_vertical: false,
                active_preset: PRESET_NATIVE_CLEAR.to_string(),
                saved_post: VideoPostParams::native_clear(),
            }],
        };
        save_paired_store_file(&path, &initial).expect("seed paired db");

        let host = LumaHost::bind(
            LumaHostConfig {
                iroh_relay_mode: IrohRelayMode::Disabled,
                udp_relay_addr: "disabled".to_string(),
                enable_mdns: false,
                loopback_only: true,
                paired_db_path: Some(path.clone()),
                ..Default::default()
            },
            None,
        )
        .await
        .expect("bind host");

        // Same wire selection (180°, H=true), but UI decomposition flipped from
        // (180°, H=true, V=false) to (0°, H=false, V=true): mirror_vertical alone must mark dirty.
        let update = PeerMetadataUpdate {
            device_id: "582910473621".to_string(),
            alias: "主视角".to_string(),
            saved_selection: Some(folded_sel.clone()),
            mirror_vertical: true,
            active_preset: PRESET_NATIVE_CLEAR.to_string(),
            saved_post: VideoPostParams::native_clear(),
        };
        assert!(host.sync_peers_metadata(std::slice::from_ref(&update)));
        assert!(!host.sync_peers_metadata(std::slice::from_ref(&update)));

        let dl = tokio::time::Instant::now() + Duration::from_secs(3);
        loop {
            if let PairedStoreLoadOutcome::Loaded(map) = load_paired_store_authoritative(&path)
                && map.get("582910473621").is_some_and(|d| d.mirror_vertical)
            {
                break;
            }
            assert!(
                tokio::time::Instant::now() < dl,
                "mirror_vertical=true was not persisted"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        // Flipping back to false must also mark dirty and omit the key on disk.
        let update_off = PeerMetadataUpdate {
            mirror_vertical: false,
            ..update
        };
        assert!(host.sync_peers_metadata(std::slice::from_ref(&update_off)));
        let dl2 = tokio::time::Instant::now() + Duration::from_secs(3);
        loop {
            let raw = std::fs::read_to_string(&path).unwrap_or_default();
            if !raw.contains("\"mirror_vertical\"") {
                break;
            }
            assert!(
                tokio::time::Instant::now() < dl2,
                "mirror_vertical=false was not persisted"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        host.shutdown().await;
    }

    #[tokio::test]
    async fn backfill_stream_pool_rejects_over_16_concurrent_streams_with_overflow() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("paired_devices.json");
        let mob_sk = iroh::SecretKey::generate();
        let device_id = "582910473621";
        let initial = PersistedPairedStore {
            schema_version: PAIRED_STORE_SCHEMA_VERSION,
            devices: vec![PersistedPairedDevice {
                device_id: device_id.to_string(),
                peer_endpoint_id: encode_endpoint_id(&mob_sk.public()),
                alias: "回补流限流测试".to_string(),
                saved_selection: None,
                mirror_vertical: false,
                active_preset: PRESET_NATIVE_CLEAR.to_string(),
                saved_post: VideoPostParams::native_clear(),
            }],
        };
        save_paired_store_file(&path, &initial).expect("seed paired db");

        let host = LumaHost::bind(
            LumaHostConfig {
                iroh_relay_mode: IrohRelayMode::Disabled,
                udp_relay_addr: "disabled".to_string(),
                enable_mdns: false,
                loopback_only: true,
                paired_db_path: Some(path),
                ..Default::default()
            },
            None,
        )
        .await
        .expect("bind host");
        host.advance_epoch("sess-bf-pool", 2, MODE_RECORD);
        let store = host.store();
        let epoch = host.active_epoch();
        let color_spec = crate::protocol::ColorSpec::default().to_u8();

        let (mob_ep, _mdns) = bind_endpoint_with_opts(
            Some(mob_sk),
            vec![ALPN_LTP_V2.to_vec()],
            RelayMode::Disabled,
            None,
            true,
            EndpointBindOptions::default(),
            None,
        )
        .await
        .expect("bind mobile ep");

        // Phase 1: Reaping completed backfill streams lets >16 sequential streams succeed.
        let conn = mob_ep
            .connect(host.endpoint().addr(), ALPN_LTP_V2)
            .await
            .expect("connect host");
        let mut ctrl_tx = open_ctrl_uni(&conn, CtrlStreamStatus::Ok)
            .await
            .expect("open ctrl");
        write_ctrl_msg(
            &mut ctrl_tx,
            &ClientMsg::Hello {
                device_code: device_id.to_string(),
                spooled_epochs: Vec::new(),
            },
        )
        .await
        .expect("write Hello");
        let (mut ctrl_rx, status, _) = accept_ctrl_uni(&conn, Duration::from_secs(5))
            .await
            .expect("accept HelloAck");
        assert_eq!(status, CtrlStreamStatus::Ok);
        assert!(matches!(
            read_ctrl_msg::<_, HostMsg>(&mut ctrl_rx).await.expect("read ack"),
            Some(HostMsg::HelloAck { .. })
        ));

        let payload = [0u8, 0, 0, 1, 0x26, 0x01, 0xAF, 0x11];
        for i in 0..(MAX_CONCURRENT_BACKFILL_STREAMS + 4) {
            let mut bf = conn.open_uni().await.expect("open seq backfill");
            bf.write_all(&[UNI_STREAM_BACKFILL]).await.expect("prelude");
            let hdr = LtpFrameHeader {
                epoch,
                frame_id: i as u32,
                gop_idr_frame_id: 0,
                base_seq: i as u32,
                capture_utc_us: 1_000_000 + i as i64 * 16_666,
                width: 1440,
                height: 1080,
                nominal_fps: 60,
                flags: crate::protocol::LTP_FLAG_IRAP | crate::protocol::LTP_FLAG_MODE_RECORD,
                color_spec,
                reserved: 0,
            };
            bf.write_all(&(payload.len() as u32).to_le_bytes())
                .await
                .expect("len");
            bf.write_all(&hdr.encode()).await.expect("hdr");
            bf.write_all(&payload).await.expect("payload");
            bf.finish().expect("finish seq backfill");
            let _ = tokio::time::timeout(Duration::from_secs(2), bf.stopped()).await;
            let expected = i + 1;
            let dl = tokio::time::Instant::now() + Duration::from_secs(2);
            while store.frame_count(device_id) < expected {
                assert!(tokio::time::Instant::now() < dl, "seq backfill {i} timed out");
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }

        // Phase 2: Hold 16 concurrent backfill streams open; connection stays alive.
        let mut held = Vec::with_capacity(MAX_CONCURRENT_BACKFILL_STREAMS);
        for _ in 0..MAX_CONCURRENT_BACKFILL_STREAMS {
            let mut bf = conn.open_uni().await.expect("open held backfill");
            bf.write_all(&[UNI_STREAM_BACKFILL]).await.expect("prelude");
            held.push(bf);
        }
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert!(
            conn.close_reason().is_none(),
            "exactly 16 concurrent backfill streams must remain allowed"
        );

        // 17th concurrent backfill stream triggers immediate backfill_stream_overflow disconnect.
        let mut overflow_bf = conn.open_uni().await.expect("open 17th backfill");
        let _ = overflow_bf.write_all(&[UNI_STREAM_BACKFILL]).await;
        let close_err = tokio::time::timeout(Duration::from_secs(3), conn.closed())
            .await
            .expect("overflow conn must close promptly");
        assert!(
            matches!(
                close_err,
                iroh::endpoint::ConnectionError::ApplicationClosed(ref c)
                    if c.reason.as_ref() == b"backfill_stream_overflow"
            ),
            "expected ApplicationClosed(backfill_stream_overflow), got {close_err:?}"
        );
        drop(held);
        drop(overflow_bf);

        // Phase 3: Early media path (>16 early 0x03 streams before control header) also enforces limit.
        let early_conn = mob_ep
            .connect(host.endpoint().addr(), ALPN_LTP_V2)
            .await
            .expect("connect early overflow");
        let mut early_held = Vec::with_capacity(MAX_CONCURRENT_BACKFILL_STREAMS + 1);
        for _ in 0..=MAX_CONCURRENT_BACKFILL_STREAMS {
            let mut bf = early_conn.open_uni().await.expect("open early bf");
            bf.write_all(&[UNI_STREAM_BACKFILL]).await.expect("early prelude");
            early_held.push(bf);
        }
        tokio::time::sleep(Duration::from_millis(60)).await;
        let mut early_ctrl = open_ctrl_uni(&early_conn, CtrlStreamStatus::Ok)
            .await
            .expect("open early ctrl");
        write_ctrl_msg(
            &mut early_ctrl,
            &ClientMsg::Hello {
                device_code: device_id.to_string(),
                spooled_epochs: Vec::new(),
            },
        )
        .await
        .expect("write early Hello");
        let early_close = tokio::time::timeout(Duration::from_secs(3), early_conn.closed())
            .await
            .expect("early backfill overflow must close promptly");
        assert!(
            matches!(
                early_close,
                iroh::endpoint::ConnectionError::ApplicationClosed(ref c)
                    if c.reason.as_ref() == b"backfill_stream_overflow"
            ),
            "expected early ApplicationClosed(backfill_stream_overflow), got {early_close:?}"
        );
        drop(early_held);

        mob_ep.close().await;
        host.shutdown().await;
    }

    #[tokio::test]
    async fn backfill_chunked_reader_rejects_forged_32mib_eof_without_prealloc() {
        // 1. Direct capacity assertion: forged 32 MiB length + immediate EOF never allocates > 64 KiB.
        let mut empty: &[u8] = &[];
        let mut buf_empty = bytes::BytesMut::new();
        assert!(
            read_backfill_payload_chunked_into(&mut empty, MAX_MEDIA_FRAME_BYTES, &mut buf_empty)
                .await
                .is_err()
        );
        assert!(
            buf_empty.capacity() <= BACKFILL_READ_INIT_BYTES,
            "forged 32 MiB EOF must not pre-allocate beyond 64 KiB, got {} bytes",
            buf_empty.capacity()
        );

        let mut short: &[u8] = &[0xAA; 16];
        let mut buf_short = bytes::BytesMut::new();
        assert!(
            read_backfill_payload_chunked_into(&mut short, MAX_MEDIA_FRAME_BYTES, &mut buf_short)
                .await
                .is_err()
        );
        assert!(
            buf_short.capacity() <= BACKFILL_READ_INIT_BYTES,
            "truncated 32 MiB stream must stay <= 64 KiB, got {} bytes",
            buf_short.capacity()
        );

        // Zero and oversize lengths fail before allocating any buffer.
        let mut zero_buf = bytes::BytesMut::new();
        let mut dummy: &[u8] = &[1, 2, 3];
        assert!(read_backfill_payload_chunked_into(&mut dummy, 0, &mut zero_buf).await.is_err());
        assert_eq!(zero_buf.capacity(), 0);
        assert!(
            read_backfill_payload_chunked_into(
                &mut dummy,
                MAX_MEDIA_FRAME_BYTES + 1,
                &mut zero_buf
            )
            .await
            .is_err()
        );
        assert_eq!(zero_buf.capacity(), 0);

        // 2. Multi-chunk real payload (600 KiB > 64 KiB init + 256 KiB step) reads losslessly.
        let expected: Vec<u8> = (0..(600 * 1024)).map(|i| (i % 251) as u8).collect();
        let mut cursor = expected.as_slice();
        let got = read_backfill_payload_chunked(&mut cursor, expected.len())
            .await
            .expect("multi-chunk real payload");
        assert_eq!(got.as_ref(), expected.as_slice());

        // 3. End-to-end loopback QUIC backfill stream: forged 32 MiB + EOF is rejected cleanly
        //    and a subsequent valid backfill stream ingests normally.
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("paired_devices.json");
        let mob_sk = iroh::SecretKey::generate();
        let device_id = "582910473621";
        save_paired_store_file(
            &path,
            &PersistedPairedStore {
                schema_version: PAIRED_STORE_SCHEMA_VERSION,
                devices: vec![PersistedPairedDevice {
                    device_id: device_id.to_string(),
                    peer_endpoint_id: encode_endpoint_id(&mob_sk.public()),
                    alias: "分块读测试".to_string(),
                    saved_selection: None,
                    mirror_vertical: false,
                    active_preset: PRESET_NATIVE_CLEAR.to_string(),
                    saved_post: VideoPostParams::native_clear(),
                }],
            },
        )
        .expect("seed paired db");

        let host = LumaHost::bind(
            LumaHostConfig {
                iroh_relay_mode: IrohRelayMode::Disabled,
                udp_relay_addr: "disabled".to_string(),
                enable_mdns: false,
                loopback_only: true,
                paired_db_path: Some(path),
                ..Default::default()
            },
            None,
        )
        .await
        .expect("bind host");
        host.advance_epoch("sess-bf-chunked", 2, MODE_RECORD);
        let store = host.store();
        let epoch = host.active_epoch();
        let color_spec = crate::protocol::ColorSpec::default().to_u8();

        let (mob_ep, _mdns) = bind_endpoint_with_opts(
            Some(mob_sk),
            vec![ALPN_LTP_V2.to_vec()],
            RelayMode::Disabled,
            None,
            true,
            EndpointBindOptions::default(),
            None,
        )
        .await
        .expect("bind mobile ep");
        let conn = mob_ep
            .connect(host.endpoint().addr(), ALPN_LTP_V2)
            .await
            .expect("connect host");
        let mut ctrl_tx = open_ctrl_uni(&conn, CtrlStreamStatus::Ok).await.unwrap();
        write_ctrl_msg(
            &mut ctrl_tx,
            &ClientMsg::Hello {
                device_code: device_id.to_string(),
                spooled_epochs: Vec::new(),
            },
        )
        .await
        .unwrap();
        let (mut ctrl_rx, status, _) = accept_ctrl_uni(&conn, Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(status, CtrlStreamStatus::Ok);
        assert!(matches!(
            read_ctrl_msg::<_, HostMsg>(&mut ctrl_rx).await.unwrap(),
            Some(HostMsg::HelloAck { .. })
        ));

        let hdr = LtpFrameHeader {
            epoch,
            frame_id: 0,
            gop_idr_frame_id: 0,
            base_seq: 0,
            capture_utc_us: 1_000_000,
            width: 1440,
            height: 1080,
            nominal_fps: 60,
            flags: crate::protocol::LTP_FLAG_IRAP | crate::protocol::LTP_FLAG_MODE_RECORD,
            color_spec,
            reserved: 0,
        };
        let mut forged = conn.open_uni().await.unwrap();
        forged.write_all(&[UNI_STREAM_BACKFILL]).await.unwrap();
        forged
            .write_all(&(MAX_MEDIA_FRAME_BYTES as u32).to_le_bytes())
            .await
            .unwrap();
        forged.write_all(&hdr.encode()).await.unwrap();
        forged.finish().unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), forged.stopped()).await;

        let valid_payload = [0u8, 0, 0, 1, 0x26, 0x01, 0xAF, 0x77];
        let mut valid = conn.open_uni().await.unwrap();
        valid.write_all(&[UNI_STREAM_BACKFILL]).await.unwrap();
        valid
            .write_all(&(valid_payload.len() as u32).to_le_bytes())
            .await
            .unwrap();
        valid.write_all(&hdr.encode()).await.unwrap();
        valid.write_all(&valid_payload).await.unwrap();
        valid.finish().unwrap();

        let dl = tokio::time::Instant::now() + Duration::from_secs(3);
        while store.frame_count(device_id) < 1 {
            assert!(
                tokio::time::Instant::now() < dl,
                "valid backfill frame after forged EOF never arrived"
            );
            tokio::time::sleep(Duration::from_millis(15)).await;
        }

        conn.close(0u32.into(), b"done");
        mob_ep.close().await;
        host.shutdown().await;
    }

    #[tokio::test]
    async fn pre_auth_admission_bounds_32_concurrent_and_64kib_frame() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("paired_devices.json");
        let paired_sk = iroh::SecretKey::generate();
        let device_id = "582910473621";
        save_paired_store_file(
            &path,
            &PersistedPairedStore {
                schema_version: PAIRED_STORE_SCHEMA_VERSION,
                devices: vec![PersistedPairedDevice {
                    device_id: device_id.to_string(),
                    peer_endpoint_id: encode_endpoint_id(&paired_sk.public()),
                    alias: "预鉴权测试".to_string(),
                    saved_selection: None,
                    mirror_vertical: false,
                    active_preset: PRESET_NATIVE_CLEAR.to_string(),
                    saved_post: VideoPostParams::native_clear(),
                }],
            },
        )
        .expect("seed paired db");

        let host = LumaHost::bind(
            LumaHostConfig {
                iroh_relay_mode: IrohRelayMode::Disabled,
                udp_relay_addr: "disabled".to_string(),
                enable_mdns: false,
                loopback_only: true,
                paired_db_path: Some(path),
                ..Default::default()
            },
            None,
        )
        .await
        .expect("bind host");
        let host_addr = host.endpoint().addr();

        let (peer_ep, _mdns) = bind_endpoint_with_opts(
            None,
            vec![ALPN_LTP_V2.to_vec()],
            RelayMode::Disabled,
            None,
            true,
            EndpointBindOptions::default(),
            None,
        )
        .await
        .expect("bind unauth peer ep");

        // 1. Saturate all 32 pre-auth admission permits with idle unauthenticated connections.
        let mut dial_set = JoinSet::new();
        for _ in 0..MAX_CONCURRENT_PRE_AUTH_CONNS {
            let ep = peer_ep.clone();
            let addr = host_addr.clone();
            dial_set.spawn(async move {
                ep.connect(addr, ALPN_LTP_V2).await.expect("dial held preauth")
            });
        }
        let mut held = Vec::with_capacity(MAX_CONCURRENT_PRE_AUTH_CONNS);
        while let Some(res) = dial_set.join_next().await {
            held.push(res.expect("dial join"));
        }
        tokio::time::timeout(Duration::from_secs(3), async {
            while host.shared.pre_auth_permits.available_permits() > 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("all 32 pre-auth permits must be acquired");

        // 2. 33rd unauthenticated connection must be rejected immediately with `host_busy`.
        let excess = peer_ep
            .connect(host_addr.clone(), ALPN_LTP_V2)
            .await
            .expect("dial 33rd conn");
        let excess_close = tokio::time::timeout(Duration::from_secs(3), excess.closed())
            .await
            .expect("33rd conn must close promptly");
        assert!(
            matches!(
                excess_close,
                iroh::endpoint::ConnectionError::ApplicationClosed(ref c)
                    if c.reason.as_ref() == b"host_busy"
            ),
            "expected ApplicationClosed(host_busy), got {excess_close:?}"
        );

        // 3. Releasing all 32 idle connections restores all 32 permits.
        for c in held {
            c.close(0u32.into(), b"release");
        }
        tokio::time::timeout(Duration::from_secs(3), async {
            while host.shared.pre_auth_permits.available_permits() < MAX_CONCURRENT_PRE_AUTH_CONNS {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("all 32 pre-auth permits must return after close");

        // 4. Authenticated session explicitly releases its pre-auth permit while staying connected.
        let (paired_ep, _mdns2) = bind_endpoint_with_opts(
            Some(paired_sk),
            vec![ALPN_LTP_V2.to_vec()],
            RelayMode::Disabled,
            None,
            true,
            EndpointBindOptions::default(),
            None,
        )
        .await
        .expect("bind paired ep");
        let auth_conn = paired_ep
            .connect(host_addr.clone(), ALPN_LTP_V2)
            .await
            .expect("connect paired");
        let mut auth_ctrl_tx = open_ctrl_uni(&auth_conn, CtrlStreamStatus::Ok)
            .await
            .expect("open auth ctrl");
        write_ctrl_msg(
            &mut auth_ctrl_tx,
            &ClientMsg::Hello {
                device_code: device_id.to_string(),
                spooled_epochs: Vec::new(),
            },
        )
        .await
        .expect("write Hello");
        let (mut auth_ctrl_rx, status, _) = accept_ctrl_uni(&auth_conn, Duration::from_secs(5))
            .await
            .expect("accept HelloAck");
        assert_eq!(status, CtrlStreamStatus::Ok);
        assert!(matches!(
            read_ctrl_msg::<_, HostMsg>(&mut auth_ctrl_rx)
                .await
                .expect("read HelloAck"),
            Some(HostMsg::HelloAck { .. })
        ));
        tokio::time::timeout(Duration::from_secs(2), async {
            while host.shared.pre_auth_permits.available_permits() < MAX_CONCURRENT_PRE_AUTH_CONNS {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("authenticated peer must release pre-auth permit");

        // 5. Pre-auth control frame > 64 KiB must be rejected immediately.
        let oversize = peer_ep
            .connect(host_addr, ALPN_LTP_V2)
            .await
            .expect("dial oversize preauth");
        let mut tx = oversize.open_uni().await.expect("open oversize ctrl");
        tx.write_all(&crate::protocol::encode_ctrl_stream_header(
            CtrlStreamStatus::Ok,
            LTP_PROTOCOL_VERSION,
        ))
        .await
        .expect("write header");
        let bad_len = (MAX_PREAUTH_CTRL_FRAME_LEN as u32) + 1;
        tx.write_all(&bad_len.to_le_bytes())
            .await
            .expect("write oversize len");
        tx.write_all(&[0xCD; 16]).await.expect("write bytes");
        let _ = tx.finish();
        let oversize_close = tokio::time::timeout(Duration::from_secs(3), oversize.closed())
            .await
            .expect("oversize pre-auth conn must close promptly");
        assert!(
            matches!(
                oversize_close,
                iroh::endpoint::ConnectionError::ApplicationClosed(ref c)
                    if c.reason.as_ref() == b"first_ctrl_decode_err"
            ),
            "expected ApplicationClosed(first_ctrl_decode_err), got {oversize_close:?}"
        );

        auth_conn.close(0u32.into(), b"done");
        paired_ep.close().await;
        peer_ep.close().await;
        host.shutdown().await;
    }

    #[tokio::test]
    async fn bind_device_by_code_rolls_back_memory_and_emits_bind_failed_on_persist_error() {
        #[derive(Clone, Debug)]
        struct AutoAcceptBindPeer {
            close_tx: Arc<Mutex<Option<tokio::sync::oneshot::Sender<iroh::endpoint::ConnectionError>>>>,
        }

        impl ProtocolHandler for AutoAcceptBindPeer {
            async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
                let Ok((mut rx, CtrlStreamStatus::Ok, LTP_PROTOCOL_VERSION)) =
                    accept_ctrl_uni(&conn, Duration::from_secs(5)).await
                else {
                    return Ok(());
                };
                let Ok(Some(HostMsg::BindRequest { request_id, .. })) =
                    read_ctrl_msg_bounded::<_, HostMsg>(&mut rx, MAX_PREAUTH_CTRL_FRAME_LEN).await
                else {
                    return Ok(());
                };
                if let Ok(mut tx) = open_ctrl_uni(&conn, CtrlStreamStatus::Ok).await {
                    let _ = write_ctrl_msg(
                        &mut tx,
                        &ClientMsg::BindResponse {
                            request_id,
                            accepted: true,
                            reason: String::new(),
                        },
                    )
                    .await;
                    let _ = tx.finish();
                }
                let err = conn.closed().await;
                if let Some(ch) = self.close_tx.lock().unwrap().take() {
                    let _ = ch.send(err);
                }
                Ok(())
            }
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("paired_devices.json");
        let host = LumaHost::bind(
            LumaHostConfig {
                iroh_relay_mode: IrohRelayMode::Disabled,
                udp_relay_addr: "disabled".to_string(),
                enable_mdns: false,
                loopback_only: true,
                paired_db_path: Some(db_path.clone()),
                ..Default::default()
            },
            None,
        )
        .await
        .expect("bind host");
        assert!(!host.is_paired_db_readonly());
        let mut events = host.subscribe_events();

        // Replace target paired_devices.json path with a non-empty directory so atomic save fails.
        std::fs::create_dir(&db_path).expect("create blocking dir");
        std::fs::write(db_path.join("sentinel"), b"block").expect("write sentinel");

        let (mob_ep, _mdns) = bind_endpoint_with_opts(
            None,
            vec![ALPN_LTP_V2.to_vec()],
            RelayMode::Disabled,
            None,
            true,
            EndpointBindOptions::default(),
            None,
        )
        .await
        .expect("bind mock mobile ep");
        let (close_tx, close_rx) = tokio::sync::oneshot::channel();
        let mob_router = Router::builder(mob_ep.clone())
            .accept(
                ALPN_LTP_V2,
                AutoAcceptBindPeer {
                    close_tx: Arc::new(Mutex::new(Some(close_tx))),
                },
            )
            .spawn();

        let code = "582910473621";
        host.register_device_code_hint(code, mob_ep.addr());

        let bind_res = host
            .bind_device_by_code(
                code,
                "故障回滚测试机位",
                Some("TestPC".to_string()),
                CancellationToken::new(),
            )
            .await;
        assert!(
            matches!(bind_res, Err(ClientError::Io(_))),
            "persist failure must return Err(ClientError::Io), got {bind_res:?}"
        );

        // In-memory paired_devices must be atomically rolled back.
        assert!(
            host.shared
                .paired_devices
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .is_empty(),
            "failed bind persist must roll back in-memory paired_devices"
        );

        // NetHostEvent::BindFailed must be emitted, and never BindSucceeded.
        let mut saw_bind_failed = false;
        while let Ok(ev) = events.try_recv() {
            match ev {
                NetHostEvent::BindFailed { .. } => saw_bind_failed = true,
                NetHostEvent::BindSucceeded { .. } => {
                    panic!("BindSucceeded must NOT be emitted when persistence fails")
                }
                _ => {}
            }
        }
        assert!(saw_bind_failed, "expected NetHostEvent::BindFailed");

        // Peer connection must have been closed with `bind_persist_failed`.
        let peer_close = tokio::time::timeout(Duration::from_secs(3), close_rx)
            .await
            .expect("peer close timeout")
            .expect("peer close channel");
        assert!(
            matches!(
                peer_close,
                iroh::endpoint::ConnectionError::ApplicationClosed(ref c)
                    if c.reason.as_ref() == b"bind_persist_failed"
            ),
            "expected ApplicationClosed(bind_persist_failed), got {peer_close:?}"
        );

        let _ = mob_router.shutdown().await;
        mob_ep.close().await;
        host.shutdown().await;
    }

    #[cfg(feature = "mobile-core")]
    mod session_protocol_tests {
        use std::net::{Ipv4Addr, SocketAddr};
        use std::sync::atomic::AtomicUsize;
        use std::sync::OnceLock;

        use iroh::endpoint::presets;
        use iroh::{Endpoint, EndpointAddr, SecretKey, TransportAddr};

        use super::*;
        use crate::clock::clock_mono_us;
        use crate::mobile_client::{LumaMobileClient, MobileTestOptions};
        use crate::protocol::{
            ClientConfig, DeviceCapabilities, LiveFramePacket, LiveFrameSink, MODE_LIVE,
            MobileConnState, MobileEvent, MobileEventListener, PRIO_CONTROL, TrackBeginParams,
            encode_ctrl_stream_header,
        };

        struct ChannelLiveFrameSink(mpsc::UnboundedSender<LiveFramePacket>);
        impl LiveFrameSink for ChannelLiveFrameSink {
            fn on_live_frame(&self, frame: LiveFramePacket) {
                let _ = self.0.send(frame);
            }
        }

        fn test_caps() -> DeviceCapabilities {
            DeviceCapabilities {
                bluetooth_audio: false,
                lenses: Vec::new(),
                live_profiles: Vec::new(),
                record_profiles: Vec::new(),
                current_selection: sample_selection(0, false),
                local_selection_override: false,
            }
        }

        fn test_idr(tag: u8) -> Vec<u8> {
            let mut v = Vec::new();
            v.extend_from_slice(&[
                0, 0, 0, 1, 0x40, 0x01, 0x0c, 0x01, 0, 0, 0, 1, 0x42, 0x01, 0x01, 0, 0, 0, 1, 0x44,
                0x01, 0xc1, 0, 0, 0, 1, 0x26, 0x01, 0xaf, tag, 0x11, 0x22,
            ]);
            v
        }

        fn test_p(tag: u8) -> Vec<u8> {
            vec![0, 0, 0, 1, 0x02, 0x01, 0xd0, tag, 0x11, 0x22]
        }

        struct EventRecorder {
            client: OnceLock<Arc<LumaMobileClient>>,
            events: Mutex<Vec<MobileEvent>>,
            connected_count: AtomicUsize,
        }

        impl EventRecorder {
            fn new() -> Arc<Self> {
                Arc::new(Self {
                    client: OnceLock::new(),
                    events: Mutex::new(Vec::new()),
                    connected_count: AtomicUsize::new(0),
                })
            }
        }

        struct RecorderProxy(Arc<EventRecorder>);
        impl MobileEventListener for RecorderProxy {
            fn on_event(&self, event: MobileEvent) {
                match &event {
                    MobileEvent::BindRequestReceived { request_id, .. } => {
                        if let Some(c) = self.0.client.get() {
                            let _ = c.respond_bind_request(*request_id, true);
                        }
                    }
                    MobileEvent::ConnectionChanged {
                        state: MobileConnState::Connected,
                        ..
                    } => {
                        self.0.connected_count.fetch_add(1, Ordering::SeqCst);
                    }
                    _ => {}
                }
                self.0.events.lock().unwrap().push(event);
            }
        }

        async fn bind_loopback_ep(secret_key: Option<SecretKey>) -> Endpoint {
            let mut builder = Endpoint::builder(presets::Minimal)
                .relay_mode(RelayMode::Disabled)
                .clear_ip_transports()
                .alpns(vec![ALPN_LTP_V2.to_vec()])
                .bind_addr(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
                .expect("bind loopback addr");
            if let Some(sk) = secret_key {
                builder = builder.secret_key(sk);
            }
            let ep = builder.bind().await.expect("bind loopback endpoint");
            assert!(
                ep.addr().ip_addrs().all(|a| a.ip().is_loopback()),
                "test endpoint must bind strictly to loopback"
            );
            ep
        }

        async fn bind_loopback_pair(
            host: &LumaHost,
            client: &Arc<LumaMobileClient>,
            code: &str,
        ) -> String {
            let c_start = Arc::clone(client);
            tokio::task::spawn_blocking(move || c_start.start(test_caps()))
                .await
                .unwrap()
                .expect("start mobile");
            let mob_addr = tokio::task::spawn_blocking({
                let c = Arc::clone(client);
                move || c.endpoint_addr()
            })
            .await
            .unwrap()
            .expect("mob_addr");
            client.seed_device_code_for_test(code);
            host.register_device_code_hint(code, mob_addr);
            let host_ip_csv: String = host
                .endpoint()
                .addr()
                .ip_addrs()
                .map(|a| a.to_string())
                .collect::<Vec<_>>()
                .join(",");
            client.add_lan_addr(host.host_endpoint_id(), host_ip_csv);
            host.bind_device_by_code(
                code,
                "测试机位",
                Some("TestHost".into()),
                CancellationToken::new(),
            )
            .await
            .expect("bind_device_by_code")
            .device_id
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn version_mismatch_preserves_mobile_pairing_and_spool_and_guards_bind() {
            let tmp = tempfile::tempdir().unwrap();
            let host_sk = SecretKey::from_bytes(&[0x6Au8; 32]);
            let host = LumaHost::bind(
                LumaHostConfig {
                    secret_key: Some(host_sk.clone()),
                    paired_db_path: Some(tmp.path().join("host_paired.json")),
                    iroh_relay_mode: IrohRelayMode::Disabled,
                    udp_relay_addr: "disabled".into(),
                    enable_mdns: false,
                    loopback_only: true,
                    ..Default::default()
                },
                None,
            )
            .await
            .expect("bind host");
            let host_port = host
                .endpoint()
                .addr()
                .ip_addrs()
                .next()
                .copied()
                .expect("host loopback addr")
                .port();
            let host_ep_addr = EndpointAddr::from_parts(
                host.endpoint().id(),
                [TransportAddr::Ip(SocketAddr::from((
                    Ipv4Addr::LOCALHOST,
                    host_port,
                )))],
            );

            // 1. v99 peer sending corrupt non-postcard bytes to LumaHost is rejected via 4-byte
            //    VersionMismatch header BEFORE any postcard decode occurs.
            {
                let v99_ep = bind_loopback_ep(None).await;
                let conn = v99_ep
                    .connect(host_ep_addr, ALPN_LTP_V2)
                    .await
                    .expect("connect v99 -> host");
                let mut tx = conn.open_uni().await.unwrap();
                let _ = tx.set_incremental(false);
                let _ = tx.set_priority(PRIO_CONTROL);
                tx.write_all(&encode_ctrl_stream_header(CtrlStreamStatus::Ok, 99))
                    .await
                    .unwrap();
                tx.write_all(&[0xFF, 0xFF, 0xFF, 0x7F, 0xDE, 0xAD, 0xBE, 0xEF])
                    .await
                    .unwrap();
                let _ = tx.finish();

                let (mut rx, status, reported_ver) =
                    accept_ctrl_uni(&conn, Duration::from_secs(3))
                        .await
                        .expect("accept host mismatch reply");
                assert_eq!(status, CtrlStreamStatus::VersionMismatch);
                assert_eq!(reported_ver, LTP_PROTOCOL_VERSION);
                assert!(read_ctrl_msg::<_, HostMsg>(&mut rx).await.unwrap().is_none());
                conn.close(0u32.into(), b"done");
                v99_ep.close().await;
            }

            // 2. Host bind_device_by_code against a v99 mobile fails immediately with version error.
            {
                let fake_mob_ep = bind_loopback_ep(None).await;
                let fake_mob_addr = fake_mob_ep.addr();
                let fake_ep_clone = fake_mob_ep.clone();
                let fake_srv = tokio::spawn(async move {
                    if let Some(inc) = fake_ep_clone.accept().await
                        && let Ok(conn) = inc.await
                    {
                        let (_rx, st, h_ver) =
                            accept_ctrl_uni(&conn, Duration::from_secs(3)).await.unwrap();
                        assert_eq!(st, CtrlStreamStatus::Ok);
                        assert_eq!(h_ver, LTP_PROTOCOL_VERSION);
                        let mut tx = conn.open_uni().await.unwrap();
                        tx.write_all(&encode_ctrl_stream_header(
                            CtrlStreamStatus::VersionMismatch,
                            99,
                        ))
                        .await
                        .unwrap();
                        let _ = tx.finish();
                        let _ =
                            tokio::time::timeout(Duration::from_millis(300), tx.stopped()).await;
                        conn.close(1u32.into(), b"protocol_version_mismatch");
                    }
                });

                host.register_device_code_hint("777788889999", fake_mob_addr);
                let bind_err = host
                    .bind_device_by_code(
                        "777788889999",
                        "不匹配手机",
                        Some("PC".into()),
                        CancellationToken::new(),
                    )
                    .await
                    .expect_err("bind to v99 mobile must fail immediately");
                let err_msg = bind_err.to_string();
                assert!(
                    err_msg.contains("协议版本不匹配") && err_msg.contains("v99"),
                    "expected clear version mismatch error, got: {err_msg}"
                );
                let _ = fake_srv.await;
                fake_mob_ep.close().await;
            }

            // 3. Pair real mobile, spool 4 frames offline, hit v99 host with same SecretKey:
            //    pairing & spool stay 100% intact and reconnect pauses; restoring matching host drains all 4 frames.
            let rec = EventRecorder::new();
            let mob_dir = tmp.path().join("mob_store");
            let paired_path = mob_dir.join("paired_host.json");
            let client = LumaMobileClient::new_with_test_opts(
                ClientConfig {
                    device_seed: String::new(),
                    storage_dir: mob_dir.display().to_string(),
                },
                MobileTestOptions::loopback(),
                Box::new(RecorderProxy(Arc::clone(&rec))),
            )
            .expect("create mobile client");
            let _ = rec.client.set(Arc::clone(&client));

            let mut host_events = host.subscribe_events();
            let dev_id = bind_loopback_pair(&host, &client, "582910473621").await;

            let join_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            let mut connected_ok = false;
            while tokio::time::Instant::now() < join_deadline {
                if let Ok(Ok(NetHostEvent::DeviceConnected { device_id, .. })) =
                    tokio::time::timeout(Duration::from_millis(200), host_events.recv()).await
                    && device_id == dev_id
                {
                    connected_ok = true;
                    break;
                }
            }
            assert!(connected_ok, "mobile must connect after bind");

            let host_ep_id_str = host.host_endpoint_id();
            drop(host_events);
            host.shutdown().await;
            drop(host);

            client
                .begin_track(TrackBeginParams {
                    mode: MODE_RECORD,
                    epoch: 2,
                    width: 1280,
                    height: 720,
                    nominal_fps: 60,
                    bitrate_bps: 8_000_000,
                    rotation_90: 0,
                    mirror_h: false,
                })
                .expect("begin offline record track");
            let rec_idr = test_idr(0x55);
            for i in 0..4i64 {
                client
                    .push_annexb_frame(&rec_idr, &[], clock_mono_us() + i * 16_666, true)
                    .expect("push offline frame");
            }
            client.end_track().expect("seal offline track");
            assert_eq!(client.get_telemetry().unacked_frames, 4);

            rec.events.lock().unwrap().clear();
            let v99_accept_count = Arc::new(AtomicUsize::new(0));
            let v99_host_ep = bind_loopback_ep(Some(host_sk.clone())).await;
            let v99_port = v99_host_ep
                .addr()
                .ip_addrs()
                .next()
                .copied()
                .expect("v99 loopback addr")
                .port();
            let v99_ip_csv = format!("127.0.0.1:{v99_port}");
            client.add_lan_addr(host_ep_id_str.clone(), v99_ip_csv.clone());
            let v99_ep_clone = v99_host_ep.clone();
            let v99_cnt_clone = Arc::clone(&v99_accept_count);
            let v99_cancel = CancellationToken::new();
            let v99_cancel_bg = v99_cancel.clone();
            let v99_task = tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = v99_cancel_bg.cancelled() => break,
                        inc_opt = v99_ep_clone.accept() => {
                            let Some(inc) = inc_opt else { break };
                            if let Ok(conn) = inc.await {
                                v99_cnt_clone.fetch_add(1, Ordering::AcqRel);
                                let (_rx, st, m_ver) =
                                    accept_ctrl_uni(&conn, Duration::from_secs(3)).await.unwrap();
                                assert_eq!(st, CtrlStreamStatus::Ok);
                                assert_eq!(m_ver, LTP_PROTOCOL_VERSION);
                                let mut tx = conn.open_uni().await.unwrap();
                                tx.write_all(&encode_ctrl_stream_header(
                                    CtrlStreamStatus::VersionMismatch,
                                    99,
                                ))
                                .await
                                .unwrap();
                                let _ = tx.finish();
                                let _ = tokio::time::timeout(
                                    Duration::from_millis(300),
                                    tx.stopped(),
                                )
                                .await;
                                conn.close(1u32.into(), b"protocol_version_mismatch");
                            }
                        }
                    }
                }
            });

            client
                .connect_saved_host()
                .expect("trigger reconnect to v99 host");

            let mismatch_dl = tokio::time::Instant::now() + Duration::from_secs(5);
            let mut saw_mismatch = false;
            while tokio::time::Instant::now() < mismatch_dl {
                if rec.events.lock().unwrap().iter().any(|ev| {
                    matches!(
                        ev,
                        MobileEvent::ProtocolVersionMismatch { reason } if reason.contains("v99")
                    )
                }) {
                    saw_mismatch = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            assert!(saw_mismatch, "paired mobile must emit ProtocolVersionMismatch");
            assert!(
                !rec.events.lock().unwrap().iter().any(|ev| {
                    matches!(
                        ev,
                        MobileEvent::Unpaired
                            | MobileEvent::ConnectionChanged {
                                state: MobileConnState::Unpaired,
                                ..
                            }
                    )
                }),
                "VersionMismatch must NEVER unpair mobile"
            );
            assert!(
                rec.events.lock().unwrap().iter().any(|ev| matches!(
                    ev,
                    MobileEvent::ConnectionChanged {
                        state: MobileConnState::Idle,
                        ..
                    }
                )),
                "VersionMismatch must transition mobile to Idle"
            );
            assert!(client.is_paired());
            assert!(paired_path.is_file());
            assert_eq!(client.get_telemetry().unacked_frames, 4);

            // Reconnect supervisor must stay paused while version_mismatch_paused is true.
            let count_after_mismatch = v99_accept_count.load(Ordering::Acquire);
            client.add_lan_addr(host_ep_id_str.clone(), v99_ip_csv);
            tokio::time::sleep(Duration::from_millis(500)).await;
            assert_eq!(
                v99_accept_count.load(Ordering::Acquire),
                count_after_mismatch,
                "reconnect supervisor must stay paused across version mismatch"
            );

            v99_cancel.cancel();
            let _ = v99_task.await;
            v99_host_ep.close().await;

            // Restore matching host and manually reconnect -> all 4 preserved spool frames drain.
            let host_restored = LumaHost::bind(
                LumaHostConfig {
                    secret_key: Some(host_sk),
                    paired_db_path: Some(tmp.path().join("host_paired.json")),
                    iroh_relay_mode: IrohRelayMode::Disabled,
                    udp_relay_addr: "disabled".into(),
                    enable_mdns: false,
                    loopback_only: true,
                    ..Default::default()
                },
                None,
            )
            .await
            .expect("rebind restored host");
            let restored_port = host_restored
                .endpoint()
                .addr()
                .ip_addrs()
                .next()
                .copied()
                .expect("restored loopback addr")
                .port();
            client.add_lan_addr(host_ep_id_str, format!("127.0.0.1:{restored_port}"));
            host_restored.advance_epoch("rec-e2", 2, MODE_RECORD);
            let restored_store = host_restored.store();

            client
                .connect_saved_host()
                .expect("manual reconnect after version alignment");

            let drain_dl = tokio::time::Instant::now() + Duration::from_secs(6);
            loop {
                if restored_store.frame_count(&dev_id) == 4
                    && client.get_telemetry().unacked_frames == 0
                {
                    break;
                }
                assert!(
                    tokio::time::Instant::now() < drain_dl,
                    "timed out draining preserved spool; host_frames={}, unacked={}",
                    restored_store.frame_count(&dev_id),
                    client.get_telemetry().unacked_frames
                );
                tokio::time::sleep(Duration::from_millis(30)).await;
            }

            tokio::task::spawn_blocking(move || {
                client.disconnect();
                drop(client);
            })
            .await
            .unwrap();
            host_restored.shutdown().await;
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn stranger_version_mismatch_does_not_disturb_online_paired_session() {
            let tmp = tempfile::tempdir().unwrap();
            let host_sk = SecretKey::from_bytes(&[0x7Bu8; 32]);
            let host = LumaHost::bind(
                LumaHostConfig {
                    secret_key: Some(host_sk.clone()),
                    paired_db_path: Some(tmp.path().join("host_paired.json")),
                    iroh_relay_mode: IrohRelayMode::Disabled,
                    udp_relay_addr: "disabled".into(),
                    enable_mdns: false,
                    loopback_only: true,
                    ..Default::default()
                },
                None,
            )
            .await
            .expect("bind host");
            let mut host_events = host.subscribe_events();
            let (live_tx, mut live_rx) = mpsc::unbounded_channel();
            host.set_live_frame_sink(Some(Arc::new(ChannelLiveFrameSink(live_tx))));

            let rec = EventRecorder::new();
            let client = LumaMobileClient::new_with_test_opts(
                ClientConfig {
                    device_seed: String::new(),
                    storage_dir: tmp.path().join("mob").display().to_string(),
                },
                MobileTestOptions::loopback(),
                Box::new(RecorderProxy(Arc::clone(&rec))),
            )
            .expect("mobile client");
            let _ = rec.client.set(Arc::clone(&client));

            let dev_id = bind_loopback_pair(&host, &client, "582910473621").await;
            let dl_conn = tokio::time::Instant::now() + Duration::from_secs(4);
            while tokio::time::Instant::now() < dl_conn
                && rec.connected_count.load(Ordering::SeqCst) == 0
            {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert!(rec.connected_count.load(Ordering::SeqCst) >= 1);
            let mob_addr = tokio::task::spawn_blocking({
                let c = Arc::clone(&client);
                move || c.endpoint_addr()
            })
            .await
            .unwrap()
            .expect("mob_addr");
            while host_events.try_recv().is_ok() {}
            rec.events.lock().unwrap().clear();

            client
                .begin_track(TrackBeginParams {
                    mode: MODE_LIVE,
                    epoch: 1,
                    width: 1280,
                    height: 720,
                    nominal_fps: 30,
                    bitrate_bps: 3_000_000,
                    rotation_90: 0,
                    mirror_h: false,
                })
                .expect("begin live");

            // Stranger (different SecretKey) dials BOTH host and paired mobile with v99.
            let stranger_ep = bind_loopback_ep(Some(SecretKey::from_bytes(&[0x99u8; 32]))).await;

            // Stranger -> Host
            {
                let h_conn = stranger_ep
                    .connect(host.endpoint().addr(), ALPN_LTP_V2)
                    .await
                    .expect("stranger dial host");
                let mut tx = h_conn.open_uni().await.unwrap();
                tx.write_all(&encode_ctrl_stream_header(CtrlStreamStatus::Ok, 99))
                    .await
                    .unwrap();
                tx.write_all(&[0xFF, 0xFF, 0xFF, 0x7F]).await.unwrap();
                let _ = tx.finish();
                let (_rx, st, host_ver) = accept_ctrl_uni(&h_conn, Duration::from_secs(3))
                    .await
                    .expect("stranger receives host VersionMismatch");
                assert_eq!(st, CtrlStreamStatus::VersionMismatch);
                assert_eq!(host_ver, LTP_PROTOCOL_VERSION);
                let _ = tokio::time::timeout(Duration::from_secs(2), h_conn.closed())
                    .await
                    .expect("stranger->host connection closes");
            }

            // Stranger -> Paired Mobile
            {
                let m_conn = stranger_ep
                    .connect(mob_addr.clone(), ALPN_LTP_V2)
                    .await
                    .expect("stranger dial paired mobile");
                let mut tx = m_conn.open_uni().await.unwrap();
                tx.write_all(&encode_ctrl_stream_header(CtrlStreamStatus::Ok, 99))
                    .await
                    .unwrap();
                tx.write_all(&[0xFF, 0xFF, 0xFF, 0x7F]).await.unwrap();
                let _ = tx.finish();
                let (_rx, st, mob_ver) = accept_ctrl_uni(&m_conn, Duration::from_secs(3))
                    .await
                    .expect("stranger receives mobile VersionMismatch");
                assert_eq!(st, CtrlStreamStatus::VersionMismatch);
                assert_eq!(mob_ver, LTP_PROTOCOL_VERSION);
                let _ = tokio::time::timeout(Duration::from_secs(2), m_conn.closed())
                    .await
                    .expect("stranger->mobile connection closes");
            }

            // Online paired session must remain undisturbed: live frames keep flowing, zero
            // DeviceDisconnected on host, zero ProtocolVersionMismatch on mobile.
            let t0 = clock_mono_us();
            client
                .push_annexb_frame(&test_idr(1), &[], t0, true)
                .expect("push live idr after stranger mismatch");
            client
                .push_annexb_frame(&test_p(2), &[], t0 + 33_333, false)
                .expect("push live p after stranger mismatch");
            let mut got_live = 0usize;
            let dl_live = tokio::time::Instant::now() + Duration::from_secs(3);
            while tokio::time::Instant::now() < dl_live && got_live < 2 {
                if let Ok(Some(pkt)) =
                    tokio::time::timeout(Duration::from_millis(100), live_rx.recv()).await
                    && pkt.device_id == dev_id
                {
                    got_live += 1;
                }
            }
            assert!(
                got_live >= 2,
                "online paired session must continue delivering live frames after stranger mismatch"
            );
            while let Ok(ev) = host_events.try_recv() {
                assert!(
                    !matches!(ev, NetHostEvent::DeviceDisconnected { .. }),
                    "stranger mismatch must not disconnect paired peer"
                );
            }
            assert!(
                !rec.events
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|ev| matches!(ev, MobileEvent::ProtocolVersionMismatch { .. })),
                "paired mobile must NOT emit ProtocolVersionMismatch for stranger connection"
            );
            assert!(client.is_paired());

            stranger_ep.close().await;
            host.shutdown().await;

            // Conversely, the PAIRED host (same SecretKey) dialing with v99 MUST emit ProtocolVersionMismatch
            // while keeping pairing intact.
            rec.events.lock().unwrap().clear();
            let paired_v99_ep = bind_loopback_ep(Some(host_sk)).await;
            let paired_conn = paired_v99_ep
                .connect(mob_addr, ALPN_LTP_V2)
                .await
                .expect("paired v99 dial mobile");
            let mut ptx = paired_conn.open_uni().await.unwrap();
            ptx.write_all(&encode_ctrl_stream_header(CtrlStreamStatus::Ok, 99))
                .await
                .unwrap();
            ptx.write_all(&[0xFF, 0xFF, 0xFF, 0x7F]).await.unwrap();
            let _ = ptx.finish();
            let (_rx, st2, mob_ver2) = accept_ctrl_uni(&paired_conn, Duration::from_secs(3))
                .await
                .expect("paired host receives VersionMismatch");
            assert_eq!(st2, CtrlStreamStatus::VersionMismatch);
            assert_eq!(mob_ver2, LTP_PROTOCOL_VERSION);

            let dl_pm = tokio::time::Instant::now() + Duration::from_secs(2);
            let mut saw_paired_mismatch = false;
            while tokio::time::Instant::now() < dl_pm {
                if rec.events.lock().unwrap().iter().any(|ev| {
                    matches!(
                        ev,
                        MobileEvent::ProtocolVersionMismatch { reason } if reason.contains("v99")
                    )
                }) {
                    saw_paired_mismatch = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert!(
                saw_paired_mismatch,
                "paired mobile must emit ProtocolVersionMismatch for paired host v99"
            );
            assert!(client.is_paired());

            paired_v99_ep.close().await;
            tokio::task::spawn_blocking(move || {
                client.disconnect();
                drop(client);
            })
            .await
            .unwrap();
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn conn_gen_session_supersede_delivers_zero_duplicate_live_frames() {
            let tmp = tempfile::tempdir().unwrap();
            let mob_dir = tmp.path().join("mob_store");
            let host = LumaHost::bind(
                LumaHostConfig {
                    iroh_relay_mode: IrohRelayMode::Disabled,
                    udp_relay_addr: "disabled".into(),
                    enable_mdns: false,
                    loopback_only: true,
                    ..Default::default()
                },
                None,
            )
            .await
            .expect("bind host");
            let mut ev_rx = host.subscribe_events();
            let (live_tx, mut live_rx) = mpsc::unbounded_channel();
            host.set_live_frame_sink(Some(Arc::new(ChannelLiveFrameSink(live_tx))));

            let rec1 = EventRecorder::new();
            let client1 = LumaMobileClient::new_with_test_opts(
                ClientConfig {
                    device_seed: "android:conn-gen-supersede-phone".into(),
                    storage_dir: mob_dir.display().to_string(),
                },
                MobileTestOptions::loopback(),
                Box::new(RecorderProxy(Arc::clone(&rec1))),
            )
            .expect("new client1");
            let _ = rec1.client.set(Arc::clone(&client1));

            let dev_id = bind_loopback_pair(&host, &client1, "582910473621").await;
            let gen1 = host
                .shared
                .peers
                .lock()
                .unwrap()
                .get(&dev_id)
                .map(|p| p.conn_gen);

            client1
                .begin_track(TrackBeginParams {
                    mode: MODE_LIVE,
                    epoch: 1,
                    width: 1280,
                    height: 720,
                    nominal_fps: 30,
                    bitrate_bps: 3_000_000,
                    rotation_90: 1,
                    mirror_h: false,
                })
                .expect("begin live #1");

            let t0 = clock_mono_us();
            for i in 0..8u32 {
                let kf = i % 4 == 0;
                let nal = if kf { test_idr(i as u8) } else { test_p(i as u8) };
                client1
                    .push_annexb_frame(&nal, &[], t0 + i64::from(i) * 33_333, kf)
                    .unwrap();
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
            let mut phase1_seen = 0usize;
            let dl1 = tokio::time::Instant::now() + Duration::from_secs(3);
            while tokio::time::Instant::now() < dl1 && phase1_seen < 4 {
                if let Ok(Some(_)) =
                    tokio::time::timeout(Duration::from_millis(80), live_rx.recv()).await
                {
                    phase1_seen += 1;
                }
            }
            assert!(phase1_seen >= 4, "expected >=4 initial live frames");
            while ev_rx.try_recv().is_ok() {}
            while live_rx.try_recv().is_ok() {}

            // Supersede live session #1 while client1 is still open by connecting client2 with the
            // exact same mobile identity + persisted paired_host.json.
            let rec2 = EventRecorder::new();
            let client2 = LumaMobileClient::new_with_test_opts(
                ClientConfig {
                    device_seed: "android:conn-gen-supersede-phone".into(),
                    storage_dir: mob_dir.display().to_string(),
                },
                MobileTestOptions::loopback(),
                Box::new(RecorderProxy(Arc::clone(&rec2))),
            )
            .expect("new client2");
            let _ = rec2.client.set(Arc::clone(&client2));

            let host_addrs_csv: String = host
                .endpoint()
                .addr()
                .ip_addrs()
                .map(|a| a.to_string())
                .collect::<Vec<_>>()
                .join(",");
            client2.add_lan_addr(host.host_endpoint_id(), host_addrs_csv);
            let c2_start = Arc::clone(&client2);
            tokio::task::spawn_blocking(move || c2_start.start(test_caps()))
                .await
                .unwrap()
                .expect("start client2");
            let dl_c2 = tokio::time::Instant::now() + Duration::from_secs(4);
            while tokio::time::Instant::now() < dl_c2
                && rec2.connected_count.load(Ordering::SeqCst) == 0
            {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert!(
                rec2.connected_count.load(Ordering::SeqCst) >= 1,
                "client2 must supersede client1 via Hello"
            );

            let gen2 = host
                .shared
                .peers
                .lock()
                .unwrap()
                .get(&dev_id)
                .map(|p| p.conn_gen);
            assert!(
                gen2 > gen1,
                "superseding session must strictly advance conn_gen ({gen1:?} -> {gen2:?})"
            );

            // Drain any pre-supersede frames queued before client2 registered, then start client2
            // back at frame_id = 0 while pushing stale frames on superseded client1 simultaneously.
            while live_rx.try_recv().is_ok() {}
            client2
                .begin_track(TrackBeginParams {
                    mode: MODE_LIVE,
                    epoch: 1,
                    width: 1280,
                    height: 720,
                    nominal_fps: 30,
                    bitrate_bps: 3_000_000,
                    rotation_90: 1,
                    mirror_h: false,
                })
                .expect("begin live #2");

            let mut seen = HashSet::new();
            let mut prev_fid: Option<u32> = None;
            let mut bogus_disconnects = 0usize;
            let t1 = clock_mono_us();
            for i in 0..24u32 {
                let kf = i % 8 == 0;
                let nal = if kf { test_idr(i as u8) } else { test_p(i as u8) };
                client2
                    .push_annexb_frame(&nal, &[], t1 + i64::from(i) * 33_333, kf)
                    .unwrap();
                // Old superseded session pushing frames must NEVER leak into LiveFrameSink.
                let _ = client1.push_annexb_frame(&test_p(0xEE), &[], t1 + i64::from(i) * 33_333, false);
                tokio::time::sleep(Duration::from_millis(20)).await;
                while let Ok(pkt) = live_rx.try_recv() {
                    assert!(
                        seen.insert(pkt.frame_id),
                        "conn_gen supersede leaked duplicate live frame_id={}",
                        pkt.frame_id
                    );
                    assert!(
                        prev_fid.is_none_or(|p| pkt.frame_id > p),
                        "non-monotonic live frame_id after supersede: {prev_fid:?} -> {}",
                        pkt.frame_id
                    );
                    prev_fid = Some(pkt.frame_id);
                }
                while let Ok(ev) = ev_rx.try_recv() {
                    if matches!(ev, NetHostEvent::DeviceDisconnected { .. }) {
                        bogus_disconnects += 1;
                    }
                }
            }
            let drain_until = tokio::time::Instant::now() + Duration::from_millis(350);
            while tokio::time::Instant::now() < drain_until {
                if let Ok(Some(pkt)) =
                    tokio::time::timeout(Duration::from_millis(40), live_rx.recv()).await
                {
                    assert!(
                        seen.insert(pkt.frame_id),
                        "trailing duplicate live frame_id={} after supersede",
                        pkt.frame_id
                    );
                    assert!(
                        prev_fid.is_none_or(|p| pkt.frame_id > p),
                        "trailing non-monotonic live frame_id: {prev_fid:?} -> {}",
                        pkt.frame_id
                    );
                    prev_fid = Some(pkt.frame_id);
                }
                while let Ok(ev) = ev_rx.try_recv() {
                    if matches!(ev, NetHostEvent::DeviceDisconnected { .. }) {
                        bogus_disconnects += 1;
                    }
                }
            }
            assert_eq!(
                bogus_disconnects, 0,
                "superseded old conn_gen must NOT emit DeviceDisconnected"
            );
            assert!(
                seen.len() >= 12,
                "expected >=12 unique strictly-monotonic live frames after supersede, got {}",
                seen.len()
            );

            tokio::task::spawn_blocking(move || {
                client2.disconnect();
                client1.disconnect();
            })
            .await
            .unwrap();
            host.shutdown().await;
        }
    }

    #[test]
    fn unclassified_uni_prelude_timeout_defers_while_active_streams_deliver_traffic() {
        // Freshly accepted stream never times out before UNI_PRELUDE_TIMEOUT (15s).
        assert!(!should_timeout_unclassified_prelude(
            Duration::from_secs(14),
            Duration::from_secs(30),
            1,
        ));
        // Priority-preempted lower-ID backfill streams (1..4 streams) do NOT tear down a live
        // connection while higher-priority live streams actively deliver media.
        assert!(!should_timeout_unclassified_prelude(
            Duration::from_secs(45),
            Duration::from_millis(20),
            4,
        ));
        // Idle stalled connection with no demux progress past UNI_PRELUDE_TIMEOUT closes cleanly.
        assert!(should_timeout_unclassified_prelude(
            Duration::from_secs(15),
            Duration::from_secs(15),
            1,
        ));
        // DoS guard: >= MAX_PRELUDE_INFLIGHT / 2 empty streams still time out even if trickling media.
        assert!(should_timeout_unclassified_prelude(
            Duration::from_secs(15),
            Duration::from_millis(10),
            MAX_PRELUDE_INFLIGHT / 2,
        ));
    }

    async fn connect_raw_paired_peer(
        host: &LumaHost,
        mob_sk: SecretKey,
        device_id: &str,
        spooled_epochs: Vec<EpochSpoolSummary>,
    ) -> (Endpoint, Connection, SendStream, RecvStream) {
        let (mob_ep, _mdns) = bind_endpoint_with_opts(
            Some(mob_sk),
            vec![ALPN_LTP_V2.to_vec()],
            RelayMode::Disabled,
            None,
            true,
            EndpointBindOptions::default(),
            None,
        )
        .await
        .expect("bind raw mobile ep");
        let conn = mob_ep
            .connect(host.endpoint().addr(), ALPN_LTP_V2)
            .await
            .expect("connect raw peer to host");
        let mut ctrl_tx = open_ctrl_uni(&conn, CtrlStreamStatus::Ok)
            .await
            .expect("open ctrl");
        write_ctrl_msg(
            &mut ctrl_tx,
            &ClientMsg::Hello {
                device_code: device_id.to_string(),
                spooled_epochs,
            },
        )
        .await
        .expect("write Hello");
        let (mut ctrl_rx, status, _) = accept_ctrl_uni(&conn, Duration::from_secs(5))
            .await
            .expect("accept host ctrl");
        assert_eq!(status, CtrlStreamStatus::Ok);
        let ack = read_ctrl_msg::<_, HostMsg>(&mut ctrl_rx)
            .await
            .expect("read HelloAck");
        assert!(matches!(ack, Some(HostMsg::HelloAck { .. })));
        (mob_ep, conn, ctrl_tx, ctrl_rx)
    }

    async fn read_next_host_msg_matching<F>(
        ctrl_rx: &mut RecvStream,
        timeout: Duration,
        mut pred: F,
    ) -> HostMsg
    where
        F: FnMut(&HostMsg) -> bool,
    {
        let deadline = tokio::time::Instant::now() + timeout;
        let mut seen = Vec::new();
        loop {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            assert!(
                !rem.is_zero(),
                "timed out awaiting matching HostMsg; saw {seen:?}"
            );
            let msg = tokio::time::timeout(rem, read_ctrl_msg::<_, HostMsg>(ctrl_rx))
                .await
                .expect("read_ctrl_msg timeout")
                .expect("read_ctrl_msg io")
                .expect("unexpected EOF on host ctrl stream");
            if pred(&msg) {
                return msg;
            }
            seen.push(format!("{msg:?}"));
        }
    }

    async fn send_backfill_frame_raw(
        conn: &Connection,
        epoch: u32,
        frame_id: u32,
        is_keyframe: bool,
    ) {
        let mut tx = conn.open_uni().await.expect("open backfill uni");
        tx.write_all(&[UNI_STREAM_BACKFILL])
            .await
            .expect("write backfill prelude");
        let payload = [0u8, 0, 0, 1, 0x26, 0x01, 0xAF, (frame_id & 0xff) as u8];
        let hdr = LtpFrameHeader {
            epoch,
            frame_id,
            gop_idr_frame_id: 0,
            base_seq: frame_id,
            capture_utc_us: 1_000_000 + i64::from(frame_id) * 16_666,
            width: 1440,
            height: 1080,
            nominal_fps: 60,
            flags: (if is_keyframe {
                crate::protocol::LTP_FLAG_IRAP
            } else {
                0
            }) | crate::protocol::LTP_FLAG_MODE_RECORD,
            color_spec: crate::protocol::ColorSpec::default().to_u8(),
            reserved: 0,
        };
        tx.write_all(&(payload.len() as u32).to_le_bytes())
            .await
            .expect("write bf len");
        tx.write_all(&hdr.encode()).await.expect("write bf hdr");
        tx.write_all(&payload).await.expect("write bf payload");
        tx.finish().expect("finish bf uni");
        let _ = tokio::time::timeout(Duration::from_secs(3), tx.stopped()).await;
    }

    fn seed_paired_db(path: &Path, devices: &[(&str, &SecretKey)]) {
        let store = PersistedPairedStore {
            schema_version: PAIRED_STORE_SCHEMA_VERSION,
            devices: devices
                .iter()
                .map(|(dev_id, sk)| PersistedPairedDevice {
                    device_id: (*dev_id).to_string(),
                    peer_endpoint_id: encode_endpoint_id(&sk.public()),
                    alias: (*dev_id).to_string(),
                    saved_selection: None,
                    mirror_vertical: false,
                    active_preset: PRESET_NATIVE_CLEAR.to_string(),
                    saved_post: VideoPostParams::native_clear(),
                })
                .collect(),
        };
        save_paired_store_file(path, &store).expect("seed paired db");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn exclusive_drain_releases_cameras_independently_on_completion() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("paired.json");
        let sk_fast = SecretKey::from_bytes(&[0x31u8; 32]);
        let sk_slow = SecretKey::from_bytes(&[0x32u8; 32]);
        seed_paired_db(&db_path, &[("cam-fast", &sk_fast), ("cam-slow", &sk_slow)]);

        let host = LumaHost::bind(
            LumaHostConfig {
                iroh_relay_mode: IrohRelayMode::Disabled,
                udp_relay_addr: "disabled".to_string(),
                enable_mdns: false,
                loopback_only: true,
                paired_db_path: Some(db_path),
                ..Default::default()
            },
            None,
        )
        .await
        .expect("bind host");
        let mut ev_rx = host.subscribe_events();

        let (ep_fast, conn_fast, mut tx_fast, mut rx_fast) =
            connect_raw_paired_peer(&host, sk_fast, "cam-fast", Vec::new()).await;
        let (ep_slow, conn_slow, mut tx_slow, mut rx_slow) =
            connect_raw_paired_peer(&host, sk_slow, "cam-slow", Vec::new()).await;

        // Consume initial epoch-1 SetCaptureState.
        let _ = read_next_host_msg_matching(&mut rx_fast, Duration::from_secs(3), |m| {
            matches!(m, HostMsg::SetCaptureState { epoch: 1, .. })
        })
        .await;
        let _ = read_next_host_msg_matching(&mut rx_slow, Duration::from_secs(3), |m| {
            matches!(m, HostMsg::SetCaptureState { epoch: 1, .. })
        })
        .await;

        // Enter MODE_RECORD epoch 2.
        host.advance_epoch("rec-2", 2, MODE_RECORD);
        let rec_store = host.store();
        let _ = read_next_host_msg_matching(&mut rx_fast, Duration::from_secs(3), |m| {
            matches!(
                m,
                HostMsg::SetCaptureState {
                    hw_mode: MODE_RECORD,
                    epoch: 2
                }
            )
        })
        .await;
        let _ = read_next_host_msg_matching(&mut rx_slow, Duration::from_secs(3), |m| {
            matches!(
                m,
                HostMsg::SetCaptureState {
                    hw_mode: MODE_RECORD,
                    epoch: 2
                }
            )
        })
        .await;

        // cam-fast finishes all 2 frames + TrackEnded before Stop; cam-slow only sends frame 0.
        send_backfill_frame_raw(&conn_fast, 2, 0, true).await;
        send_backfill_frame_raw(&conn_fast, 2, 1, false).await;
        write_ctrl_msg(
            &mut tx_fast,
            &ClientMsg::TrackEnded {
                epoch: 2,
                total_frames: 2,
                stop_reason: TrackStopReason::Normal,
            },
        )
        .await
        .expect("cam-fast TrackEnded");
        send_backfill_frame_raw(&conn_slow, 2, 0, true).await;

        let wait_dl = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < wait_dl {
            let pf = rec_store.drain_progress("cam-fast");
            let ps = rec_store.drain_progress("cam-slow");
            if is_track_drain_complete(pf) && ps.contiguous_frames == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(is_track_drain_complete(rec_store.drain_progress("cam-fast")));
        assert_eq!(rec_store.drain_progress("cam-slow").contiguous_frames, 1);
        while ev_rx.try_recv().is_ok() {}

        // Stop recording: MODE_RECORD -> MODE_LIVE (epoch 3).
        host.advance_epoch("live-3", 3, MODE_LIVE);

        // cam-fast must immediately receive MODE_LIVE; cam-slow must stay in MODE_STANDBY.
        let fast_cmd = read_next_host_msg_matching(&mut rx_fast, Duration::from_secs(3), |m| {
            matches!(m, HostMsg::SetCaptureState { epoch: 3, .. })
        })
        .await;
        assert!(matches!(
            fast_cmd,
            HostMsg::SetCaptureState {
                hw_mode: MODE_LIVE,
                epoch: 3
            }
        ));
        let slow_cmd = read_next_host_msg_matching(&mut rx_slow, Duration::from_secs(3), |m| {
            matches!(m, HostMsg::SetCaptureState { epoch: 3, .. })
        })
        .await;
        assert!(matches!(
            slow_cmd,
            HostMsg::SetCaptureState {
                hw_mode: MODE_STANDBY,
                epoch: 3
            }
        ));
        assert_eq!(host.exclusive_drain_deadline_mono_ms("cam-fast"), None);
        assert!(host.exclusive_drain_deadline_mono_ms("cam-slow").is_some());

        let mut saw_slow_active = false;
        let mut saw_fast_active = false;
        while let Ok(ev) = ev_rx.try_recv() {
            if let NetHostEvent::ExclusiveDrainUpdated {
                device_id,
                epoch: 2,
                active: true,
                deadline_mono_ms: Some(_),
            } = ev
            {
                if device_id == "cam-slow" {
                    saw_slow_active = true;
                } else if device_id == "cam-fast" {
                    saw_fast_active = true;
                }
            }
        }
        assert!(saw_slow_active);
        assert!(!saw_fast_active);

        // Consumer toggle on cam-slow during exclusive drain MUST keep MODE_STANDBY.
        host.set_device_consumer_flags("cam-slow", true, true);
        let slow_still_standby =
            read_next_host_msg_matching(&mut rx_slow, Duration::from_secs(3), |m| {
                matches!(m, HostMsg::SetCaptureState { epoch: 3, .. })
            })
            .await;
        assert!(matches!(
            slow_still_standby,
            HostMsg::SetCaptureState {
                hw_mode: MODE_STANDBY,
                epoch: 3
            }
        ));

        // cam-slow sends TrackEnded(total=2) first (still missing frame 1 -> still exclusive),
        // then backfills frame 1 -> must immediately release to MODE_LIVE.
        write_ctrl_msg(
            &mut tx_slow,
            &ClientMsg::TrackEnded {
                epoch: 2,
                total_frames: 2,
                stop_reason: TrackStopReason::Normal,
            },
        )
        .await
        .expect("cam-slow TrackEnded");
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(host.exclusive_drain_deadline_mono_ms("cam-slow").is_some());

        send_backfill_frame_raw(&conn_slow, 2, 1, false).await;
        let slow_released =
            read_next_host_msg_matching(&mut rx_slow, Duration::from_secs(3), |m| {
                matches!(
                    m,
                    HostMsg::SetCaptureState {
                        hw_mode: MODE_LIVE,
                        epoch: 3
                    }
                )
            })
            .await;
        assert!(matches!(
            slow_released,
            HostMsg::SetCaptureState {
                hw_mode: MODE_LIVE,
                epoch: 3
            }
        ));
        assert_eq!(host.exclusive_drain_deadline_mono_ms("cam-slow"), None);

        let mut saw_slow_released_ev = false;
        let ev_dl = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < ev_dl && !saw_slow_released_ev {
            if let Ok(Ok(NetHostEvent::ExclusiveDrainUpdated {
                device_id,
                epoch: 2,
                active: false,
                deadline_mono_ms: None,
            })) = tokio::time::timeout(Duration::from_millis(100), ev_rx.recv()).await
                && device_id == "cam-slow"
            {
                saw_slow_released_ev = true;
            }
        }
        assert!(saw_slow_released_ev);

        conn_fast.close(0u32.into(), b"done");
        conn_slow.close(0u32.into(), b"done");
        ep_fast.close().await;
        ep_slow.close().await;
        host.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn exclusive_drain_timeout_abandonment_marks_store_sends_drained_and_restores_live() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("paired.json");
        let sk_a = SecretKey::from_bytes(&[0x33u8; 32]);
        seed_paired_db(&db_path, &[("cam-a", &sk_a)]);

        let host = LumaHost::bind(
            LumaHostConfig {
                iroh_relay_mode: IrohRelayMode::Disabled,
                udp_relay_addr: "disabled".to_string(),
                enable_mdns: false,
                loopback_only: true,
                paired_db_path: Some(db_path),
                ..Default::default()
            },
            None,
        )
        .await
        .expect("bind host");
        let mut ev_rx = host.subscribe_events();

        let (ep_a, conn_a, _tx_a, mut rx_a) =
            connect_raw_paired_peer(&host, sk_a, "cam-a", Vec::new()).await;
        let _ = read_next_host_msg_matching(&mut rx_a, Duration::from_secs(3), |m| {
            matches!(m, HostMsg::SetCaptureState { epoch: 1, .. })
        })
        .await;

        host.advance_epoch("rec-2", 2, MODE_RECORD);
        let rec_store = host.store();
        let _ = read_next_host_msg_matching(&mut rx_a, Duration::from_secs(3), |m| {
            matches!(
                m,
                HostMsg::SetCaptureState {
                    hw_mode: MODE_RECORD,
                    epoch: 2
                }
            )
        })
        .await;

        // Send only frame 0 (never finishes) so cam-a enters exclusive drain on Stop.
        send_backfill_frame_raw(&conn_a, 2, 0, true).await;
        let wait_dl = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < wait_dl
            && rec_store.drain_progress("cam-a").contiguous_frames < 1
        {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert_eq!(rec_store.drain_progress("cam-a").contiguous_frames, 1);

        host.advance_epoch("live-3", 3, MODE_LIVE);
        let standby = read_next_host_msg_matching(&mut rx_a, Duration::from_secs(3), |m| {
            matches!(m, HostMsg::SetCaptureState { epoch: 3, .. })
        })
        .await;
        assert!(matches!(
            standby,
            HostMsg::SetCaptureState {
                hw_mode: MODE_STANDBY,
                epoch: 3
            }
        ));
        assert!(host.exclusive_drain_deadline_mono_ms("cam-a").is_some());
        while ev_rx.try_recv().is_ok() {}

        // Before 60s deadline: zero abandonments.
        assert_eq!(
            host.expire_overdue_exclusive_drains_at(Instant::now() + Duration::from_secs(30)),
            0
        );
        assert!(host.exclusive_drain_deadline_mono_ms("cam-a").is_some());

        // Past 60s deadline: abandons cam-a, marks store complete, sends ArchiveDrained + MODE_LIVE.
        assert_eq!(
            host.expire_overdue_exclusive_drains_at(Instant::now() + Duration::from_secs(61)),
            1
        );
        assert_eq!(host.exclusive_drain_deadline_mono_ms("cam-a"), None);

        let dp = rec_store.drain_progress("cam-a");
        assert_eq!(dp.contiguous_frames, 1);
        assert_eq!(dp.expected_total_frames, Some(1));
        assert!(dp.track_finished);

        let drained = read_next_host_msg_matching(&mut rx_a, Duration::from_secs(3), |m| {
            matches!(m, HostMsg::ArchiveDrained { epoch: 2 })
        })
        .await;
        assert!(matches!(drained, HostMsg::ArchiveDrained { epoch: 2 }));
        let restored_live =
            read_next_host_msg_matching(&mut rx_a, Duration::from_secs(3), |m| {
                matches!(
                    m,
                    HostMsg::SetCaptureState {
                        hw_mode: MODE_LIVE,
                        epoch: 3
                    }
                )
            })
            .await;
        assert!(matches!(
            restored_live,
            HostMsg::SetCaptureState {
                hw_mode: MODE_LIVE,
                epoch: 3
            }
        ));

        let mut saw_write_adv = false;
        let mut saw_drain_off = false;
        while let Ok(ev) = ev_rx.try_recv() {
            match ev {
                NetHostEvent::SessionWriteAdvanced {
                    epoch: 2,
                    device_id,
                    progress,
                    ..
                } if device_id == "cam-a" && is_track_drain_complete(progress) => {
                    saw_write_adv = true;
                }
                NetHostEvent::ExclusiveDrainUpdated {
                    device_id,
                    epoch: 2,
                    active: false,
                    deadline_mono_ms: None,
                } if device_id == "cam-a" => {
                    saw_drain_off = true;
                }
                _ => {}
            }
        }
        assert!(saw_write_adv);
        assert!(saw_drain_off);

        // Also verify the live event-driven Tokio deadline watcher fires automatically at 1s.
        host.set_post_record_drain_timeout(1);
        host.advance_epoch("rec-4", 4, MODE_RECORD);
        let rec_store_4 = host.store();
        let _ = read_next_host_msg_matching(&mut rx_a, Duration::from_secs(3), |m| {
            matches!(
                m,
                HostMsg::SetCaptureState {
                    hw_mode: MODE_RECORD,
                    epoch: 4
                }
            )
        })
        .await;
        host.advance_epoch("live-5", 5, MODE_LIVE);
        let _ = read_next_host_msg_matching(&mut rx_a, Duration::from_secs(3), |m| {
            matches!(
                m,
                HostMsg::SetCaptureState {
                    hw_mode: MODE_STANDBY,
                    epoch: 5
                }
            )
        })
        .await;
        assert!(host.exclusive_drain_deadline_mono_ms("cam-a").is_some());

        // Watcher must automatically fire around ~1s without calling expire_overdue_exclusive_drains_at.
        let _ = read_next_host_msg_matching(&mut rx_a, Duration::from_secs(4), |m| {
            matches!(m, HostMsg::ArchiveDrained { epoch: 4 })
        })
        .await;
        let _ = read_next_host_msg_matching(&mut rx_a, Duration::from_secs(4), |m| {
            matches!(
                m,
                HostMsg::SetCaptureState {
                    hw_mode: MODE_LIVE,
                    epoch: 5
                }
            )
        })
        .await;
        assert_eq!(host.exclusive_drain_deadline_mono_ms("cam-a"), None);
        assert!(is_track_drain_complete(rec_store_4.drain_progress("cam-a")));

        conn_a.close(0u32.into(), b"done");
        ep_a.close().await;
        host.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn exclusive_drain_timeout_zero_immediately_abandons_and_switches_live() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("paired.json");
        let sk_a = SecretKey::from_bytes(&[0x34u8; 32]);
        let sk_b = SecretKey::from_bytes(&[0x35u8; 32]);
        seed_paired_db(&db_path, &[("cam-a", &sk_a), ("cam-b", &sk_b)]);

        let host = LumaHost::bind(
            LumaHostConfig {
                iroh_relay_mode: IrohRelayMode::Disabled,
                udp_relay_addr: "disabled".to_string(),
                enable_mdns: false,
                loopback_only: true,
                paired_db_path: Some(db_path),
                post_record_drain_timeout_secs: 0,
                ..Default::default()
            },
            None,
        )
        .await
        .expect("bind host");

        let (ep_a, conn_a, _tx_a, mut rx_a) =
            connect_raw_paired_peer(&host, sk_a, "cam-a", Vec::new()).await;
        let (ep_b, conn_b, _tx_b, mut rx_b) =
            connect_raw_paired_peer(&host, sk_b, "cam-b", Vec::new()).await;
        let _ = read_next_host_msg_matching(&mut rx_a, Duration::from_secs(3), |m| {
            matches!(m, HostMsg::SetCaptureState { epoch: 1, .. })
        })
        .await;
        let _ = read_next_host_msg_matching(&mut rx_b, Duration::from_secs(3), |m| {
            matches!(m, HostMsg::SetCaptureState { epoch: 1, .. })
        })
        .await;

        // Part 1: timeout=0 on stop abandons all candidates immediately and emits MODE_LIVE.
        host.advance_epoch("rec-2", 2, MODE_RECORD);
        let rec_store = host.store();
        let _ = read_next_host_msg_matching(&mut rx_a, Duration::from_secs(3), |m| {
            matches!(
                m,
                HostMsg::SetCaptureState {
                    hw_mode: MODE_RECORD,
                    epoch: 2
                }
            )
        })
        .await;
        let _ = read_next_host_msg_matching(&mut rx_b, Duration::from_secs(3), |m| {
            matches!(
                m,
                HostMsg::SetCaptureState {
                    hw_mode: MODE_RECORD,
                    epoch: 2
                }
            )
        })
        .await;

        send_backfill_frame_raw(&conn_a, 2, 0, true).await;
        let wait_dl = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < wait_dl
            && rec_store.drain_progress("cam-a").contiguous_frames < 1
        {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }

        host.advance_epoch("live-3", 3, MODE_LIVE);
        assert_eq!(host.exclusive_drain_deadline_mono_ms("cam-a"), None);
        assert_eq!(host.exclusive_drain_deadline_mono_ms("cam-b"), None);

        let dp_a = rec_store.drain_progress("cam-a");
        assert_eq!(dp_a.contiguous_frames, 1);
        assert_eq!(dp_a.expected_total_frames, Some(1));
        assert!(dp_a.track_finished);
        let dp_b = rec_store.drain_progress("cam-b");
        assert_eq!(dp_b.contiguous_frames, 0);
        assert_eq!(dp_b.expected_total_frames, Some(0));
        assert!(dp_b.track_finished);

        for rx in [&mut rx_a, &mut rx_b] {
            let _ = read_next_host_msg_matching(rx, Duration::from_secs(3), |m| {
                matches!(m, HostMsg::ArchiveDrained { epoch: 2 })
            })
            .await;
            let live = read_next_host_msg_matching(rx, Duration::from_secs(3), |m| {
                matches!(m, HostMsg::SetCaptureState { epoch: 3, .. })
            })
            .await;
            assert!(matches!(
                live,
                HostMsg::SetCaptureState {
                    hw_mode: MODE_LIVE,
                    epoch: 3
                }
            ));
        }

        // Part 2: clamping > 300 -> 300, and dynamic set_post_record_drain_timeout(0) mid-drain
        // immediately abandons all active exclusive devices.
        host.set_post_record_drain_timeout(999);
        assert_eq!(
            host.shared
                .post_record_drain_timeout_secs
                .load(Ordering::Acquire),
            300
        );
        host.advance_epoch("rec-4", 4, MODE_RECORD);
        let rec_store_4 = host.store();
        for rx in [&mut rx_a, &mut rx_b] {
            let _ = read_next_host_msg_matching(rx, Duration::from_secs(3), |m| {
                matches!(
                    m,
                    HostMsg::SetCaptureState {
                        hw_mode: MODE_RECORD,
                        epoch: 4
                    }
                )
            })
            .await;
        }
        host.advance_epoch("live-5", 5, MODE_LIVE);
        for rx in [&mut rx_a, &mut rx_b] {
            let _ = read_next_host_msg_matching(rx, Duration::from_secs(3), |m| {
                matches!(
                    m,
                    HostMsg::SetCaptureState {
                        hw_mode: MODE_STANDBY,
                        epoch: 5
                    }
                )
            })
            .await;
        }
        assert!(host.exclusive_drain_deadline_mono_ms("cam-a").is_some());
        assert!(host.exclusive_drain_deadline_mono_ms("cam-b").is_some());

        host.set_post_record_drain_timeout(0);
        assert_eq!(host.exclusive_drain_deadline_mono_ms("cam-a"), None);
        assert_eq!(host.exclusive_drain_deadline_mono_ms("cam-b"), None);
        assert!(is_track_drain_complete(rec_store_4.drain_progress("cam-a")));
        assert!(is_track_drain_complete(rec_store_4.drain_progress("cam-b")));
        for rx in [&mut rx_a, &mut rx_b] {
            let _ = read_next_host_msg_matching(rx, Duration::from_secs(3), |m| {
                matches!(m, HostMsg::ArchiveDrained { epoch: 4 })
            })
            .await;
            let _ = read_next_host_msg_matching(rx, Duration::from_secs(3), |m| {
                matches!(
                    m,
                    HostMsg::SetCaptureState {
                        hw_mode: MODE_LIVE,
                        epoch: 5
                    }
                )
            })
            .await;
        }

        conn_a.close(0u32.into(), b"done");
        conn_b.close(0u32.into(), b"done");
        ep_a.close().await;
        ep_b.close().await;
        host.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn abandon_exclusive_drain_device_releases_single_device_manually() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("paired.json");
        let sk_a = SecretKey::from_bytes(&[0x36u8; 32]);
        let sk_b = SecretKey::from_bytes(&[0x37u8; 32]);
        seed_paired_db(&db_path, &[("cam-a", &sk_a), ("cam-b", &sk_b)]);

        let host = LumaHost::bind(
            LumaHostConfig {
                iroh_relay_mode: IrohRelayMode::Disabled,
                udp_relay_addr: "disabled".to_string(),
                enable_mdns: false,
                loopback_only: true,
                paired_db_path: Some(db_path),
                ..Default::default()
            },
            None,
        )
        .await
        .expect("bind host");
        let mut ev_rx = host.subscribe_events();

        let (ep_a, conn_a, _tx_a, mut rx_a) =
            connect_raw_paired_peer(&host, sk_a, "cam-a", Vec::new()).await;
        let (ep_b, conn_b, _tx_b, mut rx_b) =
            connect_raw_paired_peer(&host, sk_b, "cam-b", Vec::new()).await;
        for rx in [&mut rx_a, &mut rx_b] {
            let _ = read_next_host_msg_matching(rx, Duration::from_secs(3), |m| {
                matches!(m, HostMsg::SetCaptureState { epoch: 1, .. })
            })
            .await;
        }

        host.advance_epoch("rec-2", 2, MODE_RECORD);
        let rec_store = host.store();
        for rx in [&mut rx_a, &mut rx_b] {
            let _ = read_next_host_msg_matching(rx, Duration::from_secs(3), |m| {
                matches!(
                    m,
                    HostMsg::SetCaptureState {
                        hw_mode: MODE_RECORD,
                        epoch: 2
                    }
                )
            })
            .await;
        }

        host.advance_epoch("live-3", 3, MODE_LIVE);
        for rx in [&mut rx_a, &mut rx_b] {
            let _ = read_next_host_msg_matching(rx, Duration::from_secs(3), |m| {
                matches!(
                    m,
                    HostMsg::SetCaptureState {
                        hw_mode: MODE_STANDBY,
                        epoch: 3
                    }
                )
            })
            .await;
        }
        assert!(host.exclusive_drain_deadline_mono_ms("cam-a").is_some());
        assert!(host.exclusive_drain_deadline_mono_ms("cam-b").is_some());
        while ev_rx.try_recv().is_ok() {}

        // Manually abandon ONLY cam-a.
        assert!(host.abandon_exclusive_drain_device("cam-a"));
        assert!(!host.abandon_exclusive_drain_device("cam-a"));
        assert_eq!(host.exclusive_drain_deadline_mono_ms("cam-a"), None);
        assert!(host.exclusive_drain_deadline_mono_ms("cam-b").is_some());
        assert!(is_track_drain_complete(rec_store.drain_progress("cam-a")));
        assert!(!is_track_drain_complete(rec_store.drain_progress("cam-b")));

        let _ = read_next_host_msg_matching(&mut rx_a, Duration::from_secs(3), |m| {
            matches!(m, HostMsg::ArchiveDrained { epoch: 2 })
        })
        .await;
        let _ = read_next_host_msg_matching(&mut rx_a, Duration::from_secs(3), |m| {
            matches!(
                m,
                HostMsg::SetCaptureState {
                    hw_mode: MODE_LIVE,
                    epoch: 3
                }
            )
        })
        .await;

        let mut saw_a_released = false;
        let mut saw_b_released = false;
        while let Ok(ev) = ev_rx.try_recv() {
            if let NetHostEvent::ExclusiveDrainUpdated {
                device_id,
                epoch: 2,
                active: false,
                deadline_mono_ms: None,
            } = ev
            {
                if device_id == "cam-a" {
                    saw_a_released = true;
                } else if device_id == "cam-b" {
                    saw_b_released = true;
                }
            }
        }
        assert!(saw_a_released);
        assert!(!saw_b_released);

        // notify_archive_drained(2) clears draining_state and releases remaining cam-b to MODE_LIVE.
        host.notify_archive_drained(2);
        assert_eq!(host.exclusive_drain_deadline_mono_ms("cam-b"), None);
        let _ = read_next_host_msg_matching(&mut rx_b, Duration::from_secs(3), |m| {
            matches!(m, HostMsg::ArchiveDrained { epoch: 2 })
        })
        .await;
        let _ = read_next_host_msg_matching(&mut rx_b, Duration::from_secs(3), |m| {
            matches!(
                m,
                HostMsg::SetCaptureState {
                    hw_mode: MODE_LIVE,
                    epoch: 3
                }
            )
        })
        .await;

        conn_a.close(0u32.into(), b"done");
        conn_b.close(0u32.into(), b"done");
        ep_a.close().await;
        ep_b.close().await;
        host.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn peer_reconnect_mid_drain_inherits_standby_and_new_record_clears_drain() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("paired.json");
        let sk_off = SecretKey::from_bytes(&[0x38u8; 32]);
        seed_paired_db(&db_path, &[("cam-off", &sk_off)]);

        let host = LumaHost::bind(
            LumaHostConfig {
                iroh_relay_mode: IrohRelayMode::Disabled,
                udp_relay_addr: "disabled".to_string(),
                enable_mdns: false,
                loopback_only: true,
                paired_db_path: Some(db_path),
                ..Default::default()
            },
            None,
        )
        .await
        .expect("bind host");
        let mut ev_rx = host.subscribe_events();

        // Start & stop recording while cam-off is offline (0 frames in store, not in peers).
        host.advance_epoch("rec-2", 2, MODE_RECORD);
        host.advance_epoch("live-3", 3, MODE_LIVE);
        assert_eq!(host.exclusive_drain_deadline_mono_ms("cam-off"), None);
        while ev_rx.try_recv().is_ok() {}

        // cam-off reconnects mid-drain window advertising unfinished spool for epoch 2.
        let (ep_off, conn_off, _tx_off, mut rx_off) = connect_raw_paired_peer(
            &host,
            sk_off,
            "cam-off",
            vec![EpochSpoolSummary {
                epoch: 2,
                total_frames: Some(2),
            }],
        )
        .await;

        // First SetCaptureState after HelloAck MUST be MODE_STANDBY (never MODE_LIVE!).
        let first_ctrl = read_next_host_msg_matching(&mut rx_off, Duration::from_secs(3), |m| {
            matches!(m, HostMsg::SetCaptureState { .. })
        })
        .await;
        assert!(matches!(
            first_ctrl,
            HostMsg::SetCaptureState {
                hw_mode: MODE_STANDBY,
                epoch: 3
            }
        ));
        let wm = read_next_host_msg_matching(&mut rx_off, Duration::from_secs(3), |m| {
            matches!(m, HostMsg::ArchiveWatermark { epoch: 2, .. })
        })
        .await;
        assert!(matches!(
            wm,
            HostMsg::ArchiveWatermark {
                epoch: 2,
                contiguous_frames: 0,
                complete: false
            }
        ));
        assert!(host.exclusive_drain_deadline_mono_ms("cam-off").is_some());

        let mut saw_connected = false;
        let mut saw_write_adv_after_connected = false;
        let mut saw_active_ev_after_connected = false;
        let ev_dl = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < ev_dl
            && (!saw_write_adv_after_connected || !saw_active_ev_after_connected)
        {
            if let Ok(Ok(ev)) =
                tokio::time::timeout(Duration::from_millis(100), ev_rx.recv()).await
            {
                match ev {
                    NetHostEvent::DeviceConnected { device_id, .. } if device_id == "cam-off" => {
                        saw_connected = true;
                    }
                    NetHostEvent::SessionWriteAdvanced {
                        epoch: 2,
                        device_id,
                        ..
                    } if device_id == "cam-off" => {
                        assert!(
                            saw_connected,
                            "DeviceConnected must be emitted BEFORE SessionWriteAdvanced on reconnect"
                        );
                        saw_write_adv_after_connected = true;
                    }
                    NetHostEvent::ExclusiveDrainUpdated {
                        device_id,
                        epoch: 2,
                        active: true,
                        deadline_mono_ms: Some(_),
                    } if device_id == "cam-off" => {
                        assert!(
                            saw_connected,
                            "DeviceConnected must be emitted BEFORE ExclusiveDrainUpdated on reconnect"
                        );
                        saw_active_ev_after_connected = true;
                    }
                    _ => {}
                }
            }
        }
        assert!(saw_connected);
        assert!(saw_write_adv_after_connected);
        assert!(saw_active_ev_after_connected);

        // Starting a new MODE_RECORD while exclusive drain is still active clears draining_state,
        // emits ExclusiveDrainUpdated(active=false), sends ArchiveDrained(2) and MODE_RECORD(4).
        host.advance_epoch("rec-4", 4, MODE_RECORD);
        assert_eq!(host.exclusive_drain_deadline_mono_ms("cam-off"), None);
        let _ = read_next_host_msg_matching(&mut rx_off, Duration::from_secs(3), |m| {
            matches!(m, HostMsg::ArchiveDrained { epoch: 2 })
        })
        .await;
        let _ = read_next_host_msg_matching(&mut rx_off, Duration::from_secs(3), |m| {
            matches!(
                m,
                HostMsg::SetCaptureState {
                    hw_mode: MODE_RECORD,
                    epoch: 4
                }
            )
        })
        .await;

        let mut saw_cleared_ev = false;
        let ev_dl2 = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < ev_dl2 && !saw_cleared_ev {
            if let Ok(Ok(NetHostEvent::ExclusiveDrainUpdated {
                device_id,
                epoch: 2,
                active: false,
                deadline_mono_ms: None,
            })) = tokio::time::timeout(Duration::from_millis(100), ev_rx.recv()).await
                && device_id == "cam-off"
            {
                saw_cleared_ev = true;
            }
        }
        assert!(saw_cleared_ev);

        conn_off.close(0u32.into(), b"done");
        ep_off.close().await;
        host.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stop_with_minimized_consumer_flags_uses_recording_epoch_candidates_and_shortens_timeout() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("paired.json");
        let sk_live = SecretKey::from_bytes(&[0x39u8; 32]);
        seed_paired_db(&db_path, &[("cam-live-only", &sk_live)]);

        let host = LumaHost::bind(
            LumaHostConfig {
                iroh_relay_mode: IrohRelayMode::Disabled,
                udp_relay_addr: "disabled".to_string(),
                enable_mdns: false,
                loopback_only: true,
                paired_db_path: Some(db_path),
                ..Default::default()
            },
            None,
        )
        .await
        .expect("bind host");
        let mut ev_rx = host.subscribe_events();

        // Live-only camera (`live_on = true, detect_on = false`) records while Window 1 is open.
        let (ep_live, conn_live, _tx_live, mut rx_live) =
            connect_raw_paired_peer(&host, sk_live, "cam-live-only", Vec::new()).await;
        let _ = read_next_host_msg_matching(&mut rx_live, Duration::from_secs(3), |m| {
            matches!(m, HostMsg::SetCaptureState { epoch: 1, .. })
        })
        .await;

        host.advance_epoch_with_flags(
            "rec-2",
            2,
            MODE_RECORD,
            Some(&[("cam-live-only".to_string(), true, false)]),
        );
        let rec_store = host.store();
        let _ = read_next_host_msg_matching(&mut rx_live, Duration::from_secs(3), |m| {
            matches!(
                m,
                HostMsg::SetCaptureState {
                    hw_mode: MODE_RECORD,
                    epoch: 2
                }
            )
        })
        .await;

        // 0 frames have reached `rec_store` yet (e.g. phone buffered under stall), and Window 1 is
        // minimized on Stop so post-stop consumer_flags sets `(live_on=false, detect_on=false)`.
        while ev_rx.try_recv().is_ok() {}
        host.advance_epoch_with_flags(
            "live-3",
            3,
            MODE_LIVE,
            Some(&[("cam-live-only".to_string(), false, false)]),
        );
        let orig_deadline = host
            .exclusive_drain_deadline_mono_ms("cam-live-only")
            .expect("recording-epoch live-only camera must enter exclusive drain even if post-stop flags are (false, false)");

        // Lowering timeout mid-drain (60s -> 1s) must shorten active deadline, emit updated
        // ExclusiveDrainUpdated, and wake watcher so it abandons cleanly around ~1s.
        host.set_post_record_drain_timeout(1);
        let shortened_deadline = host
            .exclusive_drain_deadline_mono_ms("cam-live-only")
            .expect("still active until shortened 1s deadline fires");
        assert!(
            shortened_deadline < orig_deadline,
            "lowering timeout mid-drain must shorten deadline ({orig_deadline} -> {shortened_deadline})"
        );
        let mut saw_shortened_ev = false;
        while let Ok(ev) = ev_rx.try_recv() {
            if let NetHostEvent::ExclusiveDrainUpdated {
                device_id,
                epoch: 2,
                active: true,
                deadline_mono_ms: Some(dl),
            } = ev
                && device_id == "cam-live-only"
                && dl == shortened_deadline
            {
                saw_shortened_ev = true;
            }
        }
        assert!(saw_shortened_ev);

        let _ = read_next_host_msg_matching(&mut rx_live, Duration::from_secs(4), |m| {
            matches!(m, HostMsg::ArchiveDrained { epoch: 2 })
        })
        .await;
        assert_eq!(host.exclusive_drain_deadline_mono_ms("cam-live-only"), None);
        assert!(is_track_drain_complete(
            rec_store.drain_progress("cam-live-only")
        ));

        // Now verify `set_post_record_drain_timeout(0)` mid-drain clears `draining_state` to `None`.
        host.set_post_record_drain_timeout(60);
        host.advance_epoch_with_flags(
            "rec-4",
            4,
            MODE_RECORD,
            Some(&[("cam-live-only".to_string(), true, false)]),
        );
        let _ = read_next_host_msg_matching(&mut rx_live, Duration::from_secs(3), |m| {
            matches!(
                m,
                HostMsg::SetCaptureState {
                    hw_mode: MODE_RECORD,
                    epoch: 4
                }
            )
        })
        .await;
        host.advance_epoch_with_flags(
            "live-5",
            5,
            MODE_LIVE,
            Some(&[("cam-live-only".to_string(), true, false)]),
        );
        assert!(host.shared.draining_state.read().unwrap().is_some());
        host.set_post_record_drain_timeout(0);
        assert!(
            host.shared.draining_state.read().unwrap().is_none(),
            "setting timeout to 0 mid-drain must clear draining_state cleanly"
        );

        conn_live.close(0u32.into(), b"done");
        ep_live.close().await;
        host.shutdown().await;
    }
}
