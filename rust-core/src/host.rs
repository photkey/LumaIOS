use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::task::Poll;
use std::time::{Duration, Instant};

use bytes::Bytes;
use iroh::endpoint::transports::CustomTransport;
use iroh::endpoint::{Connection, RecvStream, SendStream};
use iroh::protocol::{AcceptError, ProtocolHandler, Router};
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMap, RelayMode, SecretKey, TransportAddr};
use tokio::io::{AsyncRead, ReadBuf};
use tokio::sync::{Notify, broadcast, mpsc};
use tokio::task::JoinSet;
pub use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::clock::{CLOCK_PING_LEN, ClockPing, ClockPong, clock_mono_us, host_timeline_us};
use crate::crypto::{
    default_iroh_relay_url, default_relay_token, default_udp_relay_addr, write_file_atomic,
};
use crate::protocol::{
    ALPN_LTP_V2, BIND_CONFIRM_TIMEOUT_SECS, ClientError, ClientMsg, CtrlStreamStatus,
    EpochSpoolSummary, FLAG_KEYFRAME, HostMsg, IrohRelayMode, LTP_FRAME_HEADER_LEN,
    LTP_PROTOCOL_VERSION, LUMA_MDNS_SERVICE_NAME, LiveFramePacket, LiveFrameSink, LtpFrameHeader,
    LumaRoutingMode, MODE_LIVE, MODE_RECORD, MODE_STANDBY, MediaSelection, NetHostEvent,
    PAIRED_STORE_SCHEMA_VERSION, PRESET_NATIVE_CLEAR, PeerMetadataUpdate, PersistedPairedDevice,
    PersistedPairedStore, TrackDrainProgress, TrackSpec, TrackStopReason, TransportPolicy,
    UNI_STREAM_BACKFILL, UNI_STREAM_LIVE_FRAME, VideoPostParams, accept_ctrl_uni,
    encode_endpoint_id,
    format_device_display_name, format_protocol_version_mismatch, next_conn_gen,
    normalize_device_code, open_ctrl_uni, parse_endpoint_id, read_ctrl_msg, reject_ctrl_uni,
    write_ctrl_msg,
};
use crate::registry::resolve_device_code_udp;
use crate::transport_iroh::{
    EndpointBindOptions, LumaPathSelector, LumaUdpRelayTransport, MdnsHandle,
    apply_endpoint_relay_map, bind_endpoint_with_opts, canonical_socket_addr,
    collect_conn_ip_addrs, encode_lumaudp2_addr, inspect_connection_path, peer_short_id,
    resolve_relay_map, resolve_socket_addr_async,
};
use crate::unified_store::{IngestFrame, UnifiedSessionStore};

const INBOUND_SILENCE_WATCHDOG: Duration = Duration::from_secs(12);
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(3);
const UNPAIRED_LAN_HINT_TTL: Duration = Duration::from_secs(120);
const MAX_UNPAIRED_LAN_HINTS: usize = 64;
const EXTRA_EVENT_CONTROL_RESERVE: usize = 16;
const ARCHIVE_WATERMARK_INTERVAL: Duration = Duration::from_millis(250);
const MAX_MEDIA_FRAME_BYTES: usize = 32 * 1024 * 1024;
const MBB_OLD_DRAIN_TIMEOUT: Duration = Duration::from_millis(500);
const MAX_PENDING_LIVE_UNI_STREAMS: usize = 256;
const HOST_INGEST_QUEUE_CAPACITY: usize = 4096;
const UNPAIR_FORCE_CLOSE_TIMEOUT: Duration = Duration::from_millis(200);
const STALE_BACKFILL_DRAINED_COOLDOWN: Duration = Duration::from_millis(500);

struct HostIngestJob {
    store: Arc<UnifiedSessionStore>,
    device_id: String,
    epoch: u32,
    spec: TrackSpec,
    frame_id: u32,
    gop_idr_frame_id: u32,
    capture_utc_us: i64,
    flags: u32,
    annexb: Bytes,
    is_backfill: bool,
    ctrl_tx: mpsc::UnboundedSender<HostMsg>,
    alive: Arc<AtomicBool>,
}

enum HostIngestCmd {
    Frame(Box<HostIngestJob>),
    Shutdown,
}

#[inline]
fn try_send_extra_event(tx: &mpsc::Sender<NetHostEvent>, ev: NetHostEvent) -> Option<NetHostEvent> {
    match &ev {
        NetHostEvent::TelemetryUpdated { .. }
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
        _ => match tx.try_send(ev) {
            Ok(()) => None,
            Err(tokio::sync::mpsc::error::TrySendError::Full(unsent)) => Some(unsent),
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => None,
        },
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
    pub custom_transports: Vec<Arc<dyn CustomTransport>>,
    pub clear_ip_transports: bool,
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
            custom_transports: Vec::new(),
            clear_ip_transports: false,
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

struct HostShared {
    config: RwLock<LumaHostConfig>,
    endpoint: Endpoint,
    endpoint_relay_map: tokio::sync::Mutex<RelayMap>,
    relay_policy_gen: AtomicU64,
    udp_relay_transport: Arc<LumaUdpRelayTransport>,
    path_selector: Arc<LumaPathSelector>,
    _mdns: Option<MdnsHandle>,
    active_epoch: AtomicU32,
    active_mode: AtomicU8,
    next_bind_req_id: AtomicU64,
    store: RwLock<Arc<UnifiedSessionStore>>,
    draining_record_store: RwLock<Option<(u32, Arc<UnifiedSessionStore>)>>,
    paired_devices: RwLock<HashMap<String, PersistedPairedDevice>>,
    paired_io_lock: Mutex<()>,
    paired_persist: Mutex<PairedPersistState>,
    paired_persist_done: Notify,
    addr_hints: RwLock<HashMap<EndpointId, Vec<SocketAddr>>>,
    code_hints: RwLock<HashMap<String, EndpointId>>,
    unpaired_lan_hints: RwLock<HashMap<EndpointId, UnpairedLanHint>>,
    device_consumers: RwLock<HashMap<String, (bool, bool)>>,
    peers: Mutex<HashMap<String, PeerHandle>>,
    live_frame_sink: RwLock<Option<Arc<dyn LiveFrameSink>>>,
    ingest_tx: mpsc::Sender<HostIngestCmd>,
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
            .draining_record_store
            .read()
            .unwrap_or_else(|e| e.into_inner());
        if let Some((dep, ref ds)) = *drain
            && dep == epoch
        {
            return Some(Arc::clone(ds));
        }
        None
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
            if let Some(hint) = self
                .unpaired_lan_hints
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .get(&peer_id)
                && now.duration_since(hint.seen_at) <= UNPAIRED_LAN_HINT_TTL
            {
                for &sa in &hint.addrs {
                    addr.addrs.insert(TransportAddr::Ip(sa));
                }
            }
        }
        if !cfg.custom_transports.is_empty() {
            addr.addrs.insert(TransportAddr::Custom(
                crate::transport_iroh::encode_sim_addr(peer_id),
            ));
        }
        if let Some(udp_sa) = self.udp_relay_transport.relay_addr() {
            addr.addrs.insert(TransportAddr::Custom(encode_lumaudp2_addr(
                udp_sa,
                peer_short_id(&peer_id),
            )));
        }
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
        let addrs = collect_conn_ip_addrs(conn);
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
        let addrs = collect_conn_ip_addrs(conn);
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
        let shared = Arc::clone(&self.shared);
        if let Err(err) = handle_incoming_ltp_v2(shared, connection).await {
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
        self.shared.shutdown.cancel();
        let _ = self.shared.ingest_tx.try_send(HostIngestCmd::Shutdown);
    }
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

        let sk = config
            .secret_key
            .clone()
            .unwrap_or_else(iroh::SecretKey::generate);
        let init_udp_addr =
            resolve_udp_relay_socket_addr(config.iroh_relay_mode, &config.udp_relay_addr).await;
        let init_udp_token =
            resolve_effective_relay_token(config.iroh_relay_mode, &config.iroh_relay_token);
        let udp_relay_transport = Arc::new(LumaUdpRelayTransport::new(
            sk.clone(),
            init_udp_addr,
            init_udp_token,
            config.loopback_only,
        ));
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
            bind_port,
            config.loopback_only,
            EndpointBindOptions {
                custom_transports,
                path_selector: Some(path_selector.clone()),
                clear_ip_transports: config.clear_ip_transports,
            },
            mdns_arg,
        )
        .await
        .map_err(ClientError::Transport)?;

        let (event_tx, _) = broadcast::channel(512);
        let (ingest_tx, ingest_rx) = mpsc::channel(HOST_INGEST_QUEUE_CAPACITY);
        let store = Arc::new(UnifiedSessionStore::new(&config.session_id, 1));
        let shutdown = CancellationToken::new();

        let (initial_paired, paired_reset_reason) =
            load_paired_store_file(config.paired_db_path.as_deref());

        let shared = Arc::new(HostShared {
            config: RwLock::new(config),
            endpoint: endpoint.clone(),
            endpoint_relay_map: tokio::sync::Mutex::new(init_relay_map),
            relay_policy_gen: AtomicU64::new(0),
            udp_relay_transport,
            path_selector,
            _mdns: mdns,
            active_epoch: AtomicU32::new(1),
            active_mode: AtomicU8::new(MODE_LIVE),
            next_bind_req_id: AtomicU64::new(1),
            store: RwLock::new(store),
            draining_record_store: RwLock::new(None),
            paired_devices: RwLock::new(initial_paired),
            paired_io_lock: Mutex::new(()),
            paired_persist: Mutex::new(PairedPersistState::default()),
            paired_persist_done: Notify::new(),
            addr_hints: RwLock::new(HashMap::new()),
            code_hints: RwLock::new(HashMap::new()),
            unpaired_lan_hints: RwLock::new(HashMap::new()),
            device_consumers: RwLock::new(HashMap::new()),
            peers: Mutex::new(HashMap::new()),
            live_frame_sink: RwLock::new(None),
            ingest_tx,
            event_tx,
            extra_event_tx,
            rt_handle: tokio::runtime::Handle::current(),
            shutdown: shutdown.clone(),
        });
        if let Some(reason) = paired_reset_reason {
            shared.emit(NetHostEvent::PairedStoreReset { reason });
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

        Ok(Self {
            shared,
            router,
            tasks: Mutex::new(vec![relay_status_task]),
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
        self.shared
            .device_consumers
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(device_id.to_string(), (live_on, detect_on));
        let epoch = self.active_epoch();
        let hw_mode = self.shared.target_hw_mode_for_device(device_id);
        let peers = self.shared.peers.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(peer) = peers.get(device_id) {
            let _ = peer
                .ctrl_tx
                .send(HostMsg::SetCaptureState { hw_mode, epoch });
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
        let peers = self.shared.peers.lock().unwrap_or_else(|e| e.into_inner());
        for (dev_id, peer) in peers.iter() {
            let hw_mode = self.shared.target_hw_mode_for_device(dev_id);
            let _ = peer
                .ctrl_tx
                .send(HostMsg::SetCaptureState { hw_mode, epoch });
        }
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
        let mut epochs_to_drain: Vec<u32> = Vec::with_capacity(2);
        if prev_mode == MODE_RECORD && mode == MODE_LIVE {
            let mut drain_guard = self
                .shared
                .draining_record_store
                .write()
                .unwrap_or_else(|e| e.into_inner());
            if let Some((old_dep, _)) = drain_guard.replace((prev_epoch, prev_store))
                && old_dep != prev_epoch
                && !epochs_to_drain.contains(&old_dep)
            {
                epochs_to_drain.push(old_dep);
            }
        } else if mode == MODE_RECORD {
            let mut drain_guard = self
                .shared
                .draining_record_store
                .write()
                .unwrap_or_else(|e| e.into_inner());
            if let Some((old_dep, _)) = drain_guard.take()
                && old_dep != new_epoch
                && !epochs_to_drain.contains(&old_dep)
            {
                epochs_to_drain.push(old_dep);
            }
            if prev_mode == MODE_RECORD
                && prev_epoch != new_epoch
                && !epochs_to_drain.contains(&prev_epoch)
            {
                epochs_to_drain.push(prev_epoch);
            }
        }

        let new_store = Arc::new(UnifiedSessionStore::new(session_id, new_epoch));
        *self.shared.store.write().unwrap_or_else(|e| e.into_inner()) = new_store;

        self.shared.active_epoch.store(new_epoch, Ordering::Release);
        self.shared.active_mode.store(mode, Ordering::Release);

        let peers = self.shared.peers.lock().unwrap_or_else(|e| e.into_inner());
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
        let peers = self.shared.peers.lock().unwrap_or_else(|e| e.into_inner());
        for peer in peers.values() {
            let _ = peer.ctrl_tx.send(HostMsg::ArchiveDrained { epoch });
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
        if let Some(peer) = peer_opt {
            peer.alive.store(false, Ordering::Release);
            let _ = peer.ctrl_tx.send(HostMsg::Unpair);
            let shutdown = peer.shutdown.clone();
            let conn = peer.conn.clone();
            self.shared.rt_handle.spawn(async move {
                tokio::time::sleep(UNPAIR_FORCE_CLOSE_TIMEOUT).await;
                shutdown.cancel();
                conn.close(401u32.into(), b"unpaired");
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

        apply_endpoint_relay_map(&self.shared.endpoint, &current_relay_map, &target_relay_map)
            .await;
        *current_relay_map = target_relay_map;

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
        self.shared.shutdown.cancel();

        {
            let mut peers = self.shared.peers.lock().unwrap_or_else(|e| e.into_inner());
            for (_, p) in peers.drain() {
                p.alive.store(false, Ordering::Release);
                p.shutdown.cancel();
                p.conn.close(0u32.into(), b"host_shutdown");
            }
        }

        let worker_tasks: Vec<tokio::task::JoinHandle<()>> = {
            let mut tasks = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
            tasks.drain(..).collect()
        };
        for task in worker_tasks {
            let _ = task.await;
        }

        let _ = self.router.shutdown().await;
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
    let Ok((mut recv, status, peer_ver)) = accept_ctrl_uni(conn).await else {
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
    let msg = read_ctrl_msg::<_, ClientMsg>(&mut recv)
        .await
        .map_err(|e| e.to_string())?;
    Ok(msg.map(|m| (m, recv)))
}

async fn handle_incoming_ltp_v2(shared: Arc<HostShared>, conn: Connection) -> Result<(), String> {
    let remote_id = conn.remote_id();

    let (mut ctrl_recv, status, peer_ver) =
        tokio::time::timeout(Duration::from_secs(6), accept_ctrl_uni(&conn))
            .await
            .map_err(|_| "host control stream timeout".to_string())??;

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
        read_ctrl_msg::<_, ClientMsg>(&mut ctrl_recv),
    )
    .await
    .map_err(|_| "host read first ClientMsg timeout".to_string())?
    .map_err(|e| e.to_string())?
    else {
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

            let mut ctrl_send = open_ctrl_uni(&conn, CtrlStreamStatus::Ok).await?;
            let policy = shared.full_transport_policy_snapshot();
            write_ctrl_msg(
                &mut ctrl_send,
                &HostMsg::HelloAck {
                    host_utc_us: host_timeline_us(),
                    policy,
                },
            )
            .await?;

            shared.record_conn_addr_hints(&conn);
            run_active_peer_session(
                shared,
                conn,
                ctrl_send,
                ctrl_recv,
                device_id,
                alias,
                spooled_epochs,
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

async fn run_active_peer_session(
    shared: Arc<HostShared>,
    conn: Connection,
    mut ctrl_send: SendStream,
    mut ctrl_recv: RecvStream,
    device_id: String,
    alias: String,
    spooled_epochs: Vec<EpochSpoolSummary>,
) -> Result<(), String> {
    let conn_gen = next_conn_gen();
    let alive = Arc::new(AtomicBool::new(true));
    let session_cancel = shared.shutdown.child_token();
    let (ctrl_tx, mut ctrl_rx) = mpsc::unbounded_channel::<HostMsg>();

    // Atomically verify pairing and register PeerHandle BEFORE enqueuing the initial
    // `SetCaptureState` and spool reconciliation so concurrent `advance_epoch` or `unpair_peer`
    // can never be lost or reordered around peer activation.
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
        let hw_mode = shared.target_hw_mode_for_device(&device_id);
        let _ = ctrl_tx.send(HostMsg::SetCaptureState {
            hw_mode,
            epoch: host_epoch,
        });
        for summary in spooled_epochs {
            if let Some(st) = shared.store_for_epoch(summary.epoch) {
                if let Some(total) = summary.total_frames {
                    st.set_track_progress_hint(&device_id, Some(total), Some(true));
                }
                let progress = st.drain_progress(&device_id);
                let complete = progress.track_finished
                    && progress
                        .expected_total_frames
                        .is_some_and(|exp| progress.contiguous_frames >= exp);
                let _ = ctrl_tx.send(HostMsg::ArchiveWatermark {
                    epoch: summary.epoch,
                    contiguous_frames: progress.contiguous_frames,
                    complete,
                });
            } else {
                // Any spooled epoch not tracked by active/draining stores (including higher epochs
                // left over from before a desktop host restart) is abandoned immediately.
                let _ = ctrl_tx.send(HostMsg::ArchiveDrained {
                    epoch: summary.epoch,
                });
            }
        }
        peers.insert(
            device_id.clone(),
            PeerHandle {
                conn_gen,
                ctrl_tx: ctrl_tx.clone(),
                conn: conn.clone(),
                alive: Arc::clone(&alive),
                shutdown: session_cancel.clone(),
            },
        )
    };

    if let Some(old) = old_peer {
        old.alive.store(false, Ordering::Release);
        tokio::spawn(async move {
            tokio::time::sleep(MBB_OLD_DRAIN_TIMEOUT).await;
            old.shutdown.cancel();
            old.conn.close(0u32.into(), b"mbb_superseded");
        });
    }

    let (pk, srtt) = inspect_connection_path(&conn, Some(&shared.endpoint));
    shared.emit(NetHostEvent::DeviceConnected {
        device_id: device_id.clone(),
        alias: alias.clone(),
        path_kind: pk,
        srtt_us: srtt,
    });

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
            loop {
                tokio::select! {
                    _ = tok.cancelled() => break,
                    maybe_msg = ctrl_rx.recv() => match maybe_msg {
                        Some(msg) => {
                            let is_unpair = matches!(msg, HostMsg::Unpair);
                            if let HostMsg::ArchiveWatermark { epoch, contiguous_frames, complete } = msg {
                                last_wm_sent.insert(epoch, (contiguous_frames, complete));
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
                            if let Some((_, ref ds)) = *s_w
                                .draining_record_store
                                .read()
                                .unwrap_or_else(|e| e.into_inner())
                            {
                                candidates.push(Arc::clone(ds));
                            }
                            let mut msgs = Vec::new();
                            for st in candidates {
                                let ep = st.epoch();
                                let progress = st.drain_progress(&dev_w);
                                if progress.contiguous_frames == 0 && !progress.track_finished {
                                    continue;
                                }
                                let complete = progress.track_finished
                                    && progress
                                        .expected_total_frames
                                        .is_some_and(|exp| progress.contiguous_frames >= exp);
                                let state = (progress.contiguous_frames, complete);
                                if last_wm_sent.get(&ep).copied() != Some(state) {
                                    last_wm_sent.insert(ep, state);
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

    // Task C: Ordered Single-Task Live Uni-Stream Receiver (`0x02`) + Bounded Backfill Set (`0x03`)
    let media_handle = {
        let s = Arc::clone(&shared);
        let tok = session_cancel.clone();
        let c = conn.clone();
        let dev = device_id.clone();
        let tx = ctrl_tx.clone();
        let alive_m = Arc::clone(&alive);
        let inbound_ms = Arc::clone(&last_inbound_mono_ms);
        tokio::spawn(async move {
            let mut pending_uni: Vec<PendingUniStream> = Vec::with_capacity(16);
            let mut backfill_set: JoinSet<()> = JoinSet::new();
            loop {
                tokio::select! {
                    biased;
                    _ = tok.cancelled() => break,
                    ready = poll_next_ready_uni(&mut pending_uni) => {
                        inbound_ms.store((clock_mono_us() / 1000).max(0) as u64, Ordering::Release);
                        match ready {
                            ReadyUni::Live(raw_frame) => {
                                if alive_m.load(Ordering::Acquire) {
                                    dispatch_live_frame_bytes(
                                        &s,
                                        &dev,
                                        &tx,
                                        &alive_m,
                                        raw_frame,
                                    )
                                    .await;
                                }
                            }
                            ReadyUni::Backfill(mut uni) => {
                                let s2 = Arc::clone(&s);
                                let dev2 = dev.clone();
                                let tx2 = tx.clone();
                                let alive2 = Arc::clone(&alive_m);
                                let tok2 = tok.clone();
                                let inbound2 = Arc::clone(&inbound_ms);
                                backfill_set.spawn(async move {
                                    handle_backfill_stream(
                                        &s2,
                                        &dev2,
                                        &tx2,
                                        &alive2,
                                        &tok2,
                                        &mut uni,
                                        inbound2,
                                    )
                                    .await;
                                });
                            }
                        }
                    }
                    res = c.accept_uni() => match res {
                        Ok(uni) => {
                            if pending_uni.len() >= MAX_PENDING_LIVE_UNI_STREAMS {
                                pending_uni.remove(0);
                            }
                            pending_uni.push(PendingUniStream {
                                stream: uni,
                                kind_read: false,
                                buf: Vec::new(),
                            });
                        }
                        Err(_) => break,
                    },
                    Some(_) = backfill_set.join_next(), if !backfill_set.is_empty() => {}
                }
            }
            backfill_set.abort_all();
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
                    if !alive.load(Ordering::Acquire)
                        || !handle_client_ctrl_msg(&shared, &conn, &ctrl_tx, &device_id, &alias, msg)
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

    alive.store(false, Ordering::Release);
    session_cancel.cancel();
    writer_handle.abort();
    dgram_handle.abort();
    media_handle.abort();
    conn.close(0u32.into(), b"host_session_ended");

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

struct PendingUniStream {
    stream: RecvStream,
    kind_read: bool,
    buf: Vec<u8>,
}

enum ReadyUni {
    Live(Vec<u8>),
    Backfill(RecvStream),
}

async fn poll_next_ready_uni(pending: &mut Vec<PendingUniStream>) -> ReadyUni {
    if pending.is_empty() {
        return std::future::pending().await;
    }
    std::future::poll_fn(|cx| {
        let mut idx = 0usize;
        let mut tmp = [0u8; 16 * 1024];
        while idx < pending.len() {
            let item = &mut pending[idx];
            if !item.kind_read {
                let mut kind_byte = [0u8; 1];
                let mut rbuf = ReadBuf::new(&mut kind_byte);
                match Pin::new(&mut item.stream).poll_read(cx, &mut rbuf) {
                    Poll::Pending => {
                        idx += 1;
                        continue;
                    }
                    Poll::Ready(Ok(())) => {
                        if rbuf.filled().is_empty() {
                            pending.remove(idx);
                            continue;
                        }
                        match kind_byte[0] {
                            UNI_STREAM_BACKFILL => {
                                let ready = pending.remove(idx);
                                return Poll::Ready(ReadyUni::Backfill(ready.stream));
                            }
                            UNI_STREAM_LIVE_FRAME => {
                                item.kind_read = true;
                                item.buf.reserve(4096);
                            }
                            _ => {
                                pending.remove(idx);
                                continue;
                            }
                        }
                    }
                    Poll::Ready(Err(_)) => {
                        pending.remove(idx);
                        continue;
                    }
                }
            }

            let mut drop_stream = false;
            let mut finished = false;
            loop {
                let mut rbuf = ReadBuf::new(&mut tmp);
                match Pin::new(&mut item.stream).poll_read(cx, &mut rbuf) {
                    Poll::Pending => break,
                    Poll::Ready(Ok(())) => {
                        let filled = rbuf.filled();
                        if filled.is_empty() {
                            finished = true;
                            break;
                        }
                        if item.buf.len().saturating_add(filled.len())
                            > LTP_FRAME_HEADER_LEN + MAX_MEDIA_FRAME_BYTES
                        {
                            drop_stream = true;
                            break;
                        }
                        item.buf.extend_from_slice(filled);
                    }
                    Poll::Ready(Err(_)) => {
                        drop_stream = true;
                        break;
                    }
                }
            }
            if finished {
                let ready = pending.remove(idx);
                return Poll::Ready(ReadyUni::Live(ready.buf));
            }
            if drop_stream {
                pending.remove(idx);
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
            let (pk, srtt) = inspect_connection_path(conn, Some(&shared.endpoint));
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
                let complete = progress.contiguous_frames >= total_frames;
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

async fn dispatch_live_frame_bytes(
    shared: &Arc<HostShared>,
    device_id: &str,
    ctrl_tx: &mpsc::UnboundedSender<HostMsg>,
    alive: &Arc<AtomicBool>,
    raw_frame: Vec<u8>,
) {
    if raw_frame.len() < LTP_FRAME_HEADER_LEN || !alive.load(Ordering::Acquire) {
        return;
    }
    let Ok(hdr) = LtpFrameHeader::decode(&raw_frame[..LTP_FRAME_HEADER_LEN]) else {
        return;
    };
    let Ok(spec) = hdr.track_spec() else {
        return;
    };
    let mut annexb = Some(Bytes::from(raw_frame).slice(LTP_FRAME_HEADER_LEN..));
    let active_epoch = shared.active_epoch.load(Ordering::Acquire);
    let frame_epoch = hdr.epoch;
    let record_store = if hdr.is_mode_record() {
        shared.store_for_epoch(frame_epoch)
    } else {
        None
    };
    let need_store = record_store.is_some();

    // Gate live display strictly to the host's authoritative active_epoch and live session.
    if frame_epoch == active_epoch && alive.load(Ordering::Acquire) {
        let sink_opt = shared
            .live_frame_sink
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(sink) = sink_opt {
            let sink_bytes = if need_store {
                annexb.as_ref().expect("live payload").clone()
            } else {
                annexb.take().expect("live payload")
            };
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
                annexb: sink_bytes,
            });
        }
    }

    if let Some(st) = record_store
        && alive.load(Ordering::Acquire)
        && let Some(store_bytes) = annexb.take()
    {
        let job = HostIngestCmd::Frame(Box::new(HostIngestJob {
            store: st,
            device_id: device_id.to_string(),
            epoch: frame_epoch,
            spec,
            frame_id: hdr.frame_id,
            gop_idr_frame_id: hdr.gop_idr_frame_id,
            capture_utc_us: hdr.capture_utc_us,
            flags: if hdr.is_irap() { FLAG_KEYFRAME } else { 0 },
            annexb: store_bytes,
            is_backfill: false,
            ctrl_tx: ctrl_tx.clone(),
            alive: Arc::clone(alive),
        }));
        if let Err(tokio::sync::mpsc::error::TrySendError::Full(job)) =
            shared.ingest_tx.try_send(job)
        {
            let _ = shared.ingest_tx.send(job).await;
        }
    }
}

async fn handle_backfill_stream(
    shared: &Arc<HostShared>,
    device_id: &str,
    ctrl_tx: &mpsc::UnboundedSender<HostMsg>,
    alive: &Arc<AtomicBool>,
    session_cancel: &CancellationToken,
    uni: &mut RecvStream,
    inbound_ms: Arc<AtomicU64>,
) {
    let mut last_drained_sent: HashMap<u32, Instant> = HashMap::new();
    let mut len_buf = [0u8; 4];
    let mut hdr_buf = [0u8; LTP_FRAME_HEADER_LEN];

    loop {
        if !alive.load(Ordering::Acquire) {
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
            break;
        }
        let read_hdr = tokio::select! {
            _ = session_cancel.cancelled() => break,
            res = uni.read_exact(&mut hdr_buf) => res,
        };
        if read_hdr.is_err() {
            break;
        }
        let mut payload = vec![0u8; payload_len];
        let read_payload = tokio::select! {
            _ = session_cancel.cancelled() => break,
            res = uni.read_exact(&mut payload) => res,
        };
        if read_payload.is_err() {
            break;
        }
        inbound_ms.store((clock_mono_us() / 1000).max(0) as u64, Ordering::Release);
        if !alive.load(Ordering::Acquire) {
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

        let job = HostIngestCmd::Frame(Box::new(HostIngestJob {
            store: st,
            device_id: device_id.to_string(),
            epoch,
            spec,
            frame_id: hdr.frame_id,
            gop_idr_frame_id: hdr.gop_idr_frame_id,
            capture_utc_us: hdr.capture_utc_us,
            flags: if hdr.is_irap() { FLAG_KEYFRAME } else { 0 },
            annexb: Bytes::from(payload),
            is_backfill: true,
            ctrl_tx: ctrl_tx.clone(),
            alive: Arc::clone(alive),
        }));
        tokio::select! {
            _ = session_cancel.cancelled() => break,
            res = shared.ingest_tx.send(job) => {
                if res.is_err() {
                    break;
                }
            }
        }
    }
}

/// Dedicated blocking OS worker executing host tempfile writes outside the Tokio async executor,
/// throttling live `SessionWriteAdvanced` to 250ms, and surfacing disk write errors via
/// `NetHostEvent::HostStorageError`.
fn run_host_ingest_worker(shared_weak: Weak<HostShared>, mut rx: mpsc::Receiver<HostIngestCmd>) {
    let mut last_progress_emit: HashMap<(u32, String), Instant> = HashMap::new();
    let mut storage_err_epochs: HashSet<u32> = HashSet::new();

    while let Some(cmd) = rx.blocking_recv() {
        let HostIngestCmd::Frame(job) = cmd else {
            break;
        };
        let Some(shared) = shared_weak.upgrade() else {
            break;
        };
        if !job.alive.load(Ordering::Acquire) {
            continue;
        }
        match job.store.append_frame_with_status(
            IngestFrame {
                device_id: &job.device_id,
                frame_id: job.frame_id,
                gop_idr_frame_id: job.gop_idr_frame_id,
                capture_utc_us: job.capture_utc_us,
                flags: job.flags,
                annexb_bytes: job.annexb,
            },
            Some(job.spec),
        ) {
            Ok((_, inserted, progress)) => {
                if !inserted && !job.is_backfill {
                    continue;
                }
                let complete = progress.track_finished
                    && progress
                        .expected_total_frames
                        .is_some_and(|exp| progress.contiguous_frames >= exp);
                let now = Instant::now();
                let key = (job.epoch, job.device_id.clone());
                let due = complete
                    || progress.total_received_frames == 1
                    || last_progress_emit
                        .get(&key)
                        .is_none_or(|prev| now.saturating_duration_since(*prev) >= ARCHIVE_WATERMARK_INTERVAL);
                if complete {
                    let _ = job.ctrl_tx.send(HostMsg::ArchiveWatermark {
                        epoch: job.epoch,
                        contiguous_frames: progress.contiguous_frames,
                        complete: true,
                    });
                } else if job.is_backfill && due {
                    let _ = job.ctrl_tx.send(HostMsg::ArchiveWatermark {
                        epoch: job.epoch,
                        contiguous_frames: progress.contiguous_frames,
                        complete: false,
                    });
                }
                if due {
                    last_progress_emit.insert(key, now);
                    shared.emit(NetHostEvent::SessionWriteAdvanced {
                        session_id: job.store.session_id().to_string(),
                        epoch: job.epoch,
                        device_id: job.device_id,
                        progress,
                    });
                }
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

fn load_paired_store_file(
    path: Option<&Path>,
) -> (HashMap<String, PersistedPairedDevice>, Option<String>) {
    let Some(p) = path else {
        return (HashMap::new(), None);
    };
    let Ok(bytes) = std::fs::read(p) else {
        return (HashMap::new(), None);
    };
    match parse_paired_store_bytes(&bytes) {
        Ok(map) => (map, None),
        Err(reason) => {
            warn!(path = %p.display(), %reason, "incompatible paired_devices.json; resetting store");
            let _ = std::fs::remove_file(p);
            (HashMap::new(), Some(reason))
        }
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
        let (map, reset_reason) = load_paired_store_file(Some(&path));
        assert!(map.is_empty());
        assert!(reset_reason.is_some());
        assert!(!path.exists());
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

        let (map, reset_reason) = load_paired_store_file(Some(&path));
        assert!(reset_reason.is_none());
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
        let (reloaded, reason2) = load_paired_store_file(Some(&path));
        assert!(reason2.is_none());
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
            let (map, _) = load_paired_store_file(Some(&path));
            if map.get("582910473621").is_some_and(|d| d.mirror_vertical) {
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
}
