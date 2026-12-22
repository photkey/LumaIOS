use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use bytes::Bytes;
use iroh::endpoint::transports::CustomTransport;
use iroh::endpoint::{Connection, RecvStream, SendStream};
use iroh::protocol::{AcceptError, ProtocolHandler, Router};
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMap, RelayMode, SecretKey, TransportAddr};
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::clock::{CLOCK_PONG_LEN, ClockPing, ClockPong, MasterClock, clock_mono_us};
use crate::crypto::{
    default_iroh_relay_url, default_relay_token, default_udp_relay_addr, jitter_duration,
    load_or_create_secret_key, write_file_atomic,
};
use crate::mobile_client::spool::{MobileEpochSpool, SpoolAppendOutcome};
use crate::protocol::{
    ALPN_LTP_V2, BACKFILL_INFLIGHT_DRAIN_MAX_BYTES, BACKFILL_INFLIGHT_STREAMING_MAX_BYTES,
    BIND_CONFIRM_TIMEOUT_SECS, ClientConfig, ClientError, ClientMsg, ColorSpec, DeviceCapabilities,
    HostMsg, IrohRelayMode, LIVE_MOBILE_RAM_BUDGET_BYTES, LTP_PROTOCOL_VERSION,
    LinkPathKind, LtpFrameHeader, LumaRoutingMode, MIN_LIVE_ABR_BITRATE_BPS, MODE_LIVE,
    MODE_RECORD, MODE_STANDBY, MobileConnState, MobileEvent, MobileEventListener, MobileIdentity,
    MobileNetworkKind, PRIO_BACKFILL, PRIO_CONTROL, PRIO_LIVE_BASE, PRIO_LIVE_ENH, Rotation90,
    TelemetrySnapshot, ThermalState, TrackBeginParams, TrackStopReason, UNI_STREAM_BACKFILL,
    UNI_STREAM_CONTROL, annexb_has_parameter_sets, encode_device_code,
    extract_hevc_tid, format_device_code_short, hvcc_to_annexb_into, is_ctrl_wire_format_error,
    next_conn_gen, parse_device_code, read_ctrl_msg, validate_hvcc, write_ctrl_msg,
};
use crate::transport_iroh::{
    EndpointBindOptions, LumaLanTransport, LumaPathSelector, LumaUdpRelayTransport,
    apply_endpoint_relay_map, bind_client_endpoint_with_opts, canonical_socket_addr,
    encode_lumalan0_addr, encode_lumaudp2_addr, inspect_connection_path, peer_short_id,
    resolve_relay_map, set_lan_network_handle as set_global_lan_network_handle,
};

const INBOUND_SILENCE_WATCHDOG: Duration = Duration::from_secs(12);
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(3);
const PLI_DEBOUNCE: Duration = Duration::from_millis(120);
const MBB_OLD_DRAIN_TIMEOUT: Duration = Duration::from_millis(500);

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
    pub udp_relay_addr: String,
    pub routing_mode: LumaRoutingMode,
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

struct ActiveTrackState {
    params: TrackBeginParams,
    rotation_90: Rotation90,
    color_spec: ColorSpec,
    next_frame_id: u32,
    gop_idr_frame_id: u32,
    base_seq: u32,
}

struct LiveQueuedFrame {
    header: LtpFrameHeader,
    annexb: Bytes,
}

struct IngestInner {
    active_track: Option<ActiveTrackState>,
    live_queue: VecDeque<LiveQueuedFrame>,
    live_queue_bytes: usize,
    live_queue_cap: usize,
    encoded_frames: u64,
    fps_window_us: VecDeque<(i64, u32)>,
    current_mode: u8,
    current_epoch: u64,
    configured_live_bitrate_bps: u32,
    current_bitrate_bps: u32,
    last_pli_at: Option<Instant>,
    hvcc_scratch: Vec<u8>,
}

pub(crate) struct MediaIngest {
    clock: Arc<MasterClock>,
    spool: Arc<MobileEpochSpool>,
    listener: Arc<Box<dyn MobileEventListener>>,
    mode_atomic: AtomicU8,
    epoch_atomic: AtomicU64,
    under_pressure: AtomicBool,
    live_notify: Arc<Notify>,
    backfill_notify: Arc<Notify>,
    ctrl_forward_tx: RwLock<Option<mpsc::UnboundedSender<ClientMsg>>>,
    inner: Mutex<IngestInner>,
}

impl MediaIngest {
    fn new(
        clock: Arc<MasterClock>,
        spool: Arc<MobileEpochSpool>,
        listener: Arc<Box<dyn MobileEventListener>>,
    ) -> Self {
        Self {
            clock,
            spool,
            listener,
            mode_atomic: AtomicU8::new(MODE_STANDBY),
            epoch_atomic: AtomicU64::new(0),
            under_pressure: AtomicBool::new(false),
            live_notify: Arc::new(Notify::new()),
            backfill_notify: Arc::new(Notify::new()),
            ctrl_forward_tx: RwLock::new(None),
            inner: Mutex::new(IngestInner {
                active_track: None,
                live_queue: VecDeque::with_capacity(64),
                live_queue_bytes: 0,
                live_queue_cap: LIVE_MOBILE_RAM_BUDGET_BYTES as usize,
                encoded_frames: 0,
                fps_window_us: VecDeque::with_capacity(256),
                current_mode: MODE_STANDBY,
                current_epoch: 0,
                configured_live_bitrate_bps: 0,
                current_bitrate_bps: 0,
                last_pli_at: None,
                hvcc_scratch: Vec::new(),
            }),
        }
    }

    fn set_ctrl_sender(&self, tx: Option<mpsc::UnboundedSender<ClientMsg>>) {
        *self
            .ctrl_forward_tx
            .write()
            .unwrap_or_else(|e| e.into_inner()) = tx;
    }

    fn send_ctrl(&self, msg: ClientMsg) {
        if let Some(ref tx) = *self
            .ctrl_forward_tx
            .read()
            .unwrap_or_else(|e| e.into_inner())
        {
            let _ = tx.send(msg);
        }
    }

    #[inline]
    fn current_mode(&self) -> u8 {
        self.mode_atomic.load(Ordering::Acquire)
    }

    #[inline]
    fn is_streaming(&self) -> bool {
        matches!(self.current_mode(), MODE_LIVE | MODE_RECORD)
    }

    fn set_memory_pressure(&self, under_pressure: bool) {
        self.under_pressure.store(under_pressure, Ordering::Release);
        self.spool.set_memory_pressure(under_pressure);
        let cap = if under_pressure {
            (LIVE_MOBILE_RAM_BUDGET_BYTES as usize) / 2
        } else {
            LIVE_MOBILE_RAM_BUDGET_BYTES as usize
        };
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.live_queue_cap = cap;
        while g.live_queue_bytes > cap {
            let Some(evicted) = g.live_queue.pop_front() else {
                break;
            };
            g.live_queue_bytes = g.live_queue_bytes.saturating_sub(evicted.annexb.len());
        }
    }

    fn set_configured_live_bitrate(&self, bps: u32) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.configured_live_bitrate_bps = bps;
        if g.current_mode == MODE_LIVE && g.current_bitrate_bps == 0 {
            g.current_bitrate_bps = bps;
        }
    }

    fn set_mode_epoch_hint(&self, hw_mode: u8, epoch: u64) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.current_mode = hw_mode;
        g.current_epoch = epoch;
        self.mode_atomic.store(hw_mode, Ordering::Release);
        self.epoch_atomic.store(epoch, Ordering::Release);
        if hw_mode == MODE_RECORD {
            // Starting a new recording round immediately abandons any previous draining spool epoch.
            for summary in self.spool.summaries() {
                if summary.epoch < epoch {
                    self.spool.abandon_epoch(summary.epoch);
                }
            }
        }
        self.backfill_notify.notify_waiters();
    }

    fn begin_track(&self, params: TrackBeginParams) -> Result<(), ClientError> {
        let rotation_90 = Rotation90::try_from(params.rotation_90)
            .map_err(ClientError::InvalidConfig)?;

        if params.mode == MODE_RECORD {
            let ok = self
                .spool
                .begin_epoch(params.epoch)
                .map_err(ClientError::Io)?;
            if !ok {
                self.send_ctrl(ClientMsg::TrackEnded {
                    epoch: params.epoch,
                    total_frames: 0,
                    stop_reason: TrackStopReason::StorageFull,
                });
                self.listener.on_event(MobileEvent::StorageFull {
                    epoch: params.epoch,
                });
                return Err(ClientError::Io(
                    "insufficient storage (<512 MiB free)".to_string(),
                ));
            }
        }

        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.live_queue.clear();
        g.live_queue_bytes = 0;
        g.fps_window_us.clear();
        g.current_mode = params.mode;
        g.current_epoch = params.epoch;
        g.current_bitrate_bps = params.bitrate_bps;
        if params.mode == MODE_LIVE {
            g.configured_live_bitrate_bps = params.bitrate_bps;
        }
        g.active_track = Some(ActiveTrackState {
            params,
            rotation_90,
            color_spec: ColorSpec::default(),
            next_frame_id: 0,
            gop_idr_frame_id: 0,
            base_seq: 0,
        });
        self.mode_atomic.store(params.mode, Ordering::Release);
        self.epoch_atomic.store(params.epoch, Ordering::Release);
        self.live_notify.notify_waiters();
        self.backfill_notify.notify_waiters();
        Ok(())
    }

    fn update_track_color_spec(&self, color_spec: ColorSpec) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref mut tr) = g.active_track {
            tr.color_spec = color_spec;
        }
    }

    pub(crate) fn push_annexb(
        &self,
        nal_data: &[u8],
        csd_annexb: &[u8],
        capture_mono_us: i64,
        is_keyframe: bool,
    ) -> Result<(), ClientError> {
        let annexb = if is_keyframe
            && !csd_annexb.is_empty()
            && !annexb_has_parameter_sets(nal_data)
        {
            let mut buf = Vec::with_capacity(csd_annexb.len() + nal_data.len());
            buf.extend_from_slice(csd_annexb);
            buf.extend_from_slice(nal_data);
            Bytes::from(buf)
        } else {
            Bytes::copy_from_slice(nal_data)
        };
        self.push_prepared_annexb(annexb, capture_mono_us, is_keyframe)
    }

    fn push_hvcc(
        &self,
        hvcc_data: &[u8],
        csd_annexb: &[u8],
        nal_len_size: u8,
        capture_mono_us: i64,
        is_keyframe: bool,
    ) -> Result<(), ClientError> {
        let validated = validate_hvcc(hvcc_data, nal_len_size).map_err(ClientError::Codec)?;
        let annexb = {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let mut scratch = std::mem::take(&mut g.hvcc_scratch);
            hvcc_to_annexb_into(
                hvcc_data,
                nal_len_size,
                csd_annexb,
                is_keyframe,
                validated,
                &mut scratch,
            );
            let out = Bytes::copy_from_slice(&scratch);
            g.hvcc_scratch = scratch;
            out
        };
        self.push_prepared_annexb(annexb, capture_mono_us, is_keyframe)
    }

    fn push_prepared_annexb(
        &self,
        annexb: Bytes,
        capture_mono_us: i64,
        is_keyframe: bool,
    ) -> Result<(), ClientError> {
        let tid = if is_keyframe {
            0
        } else {
            extract_hevc_tid(&annexb)
        };
        let capture_utc_us = self.clock.mono_to_utc_us(capture_mono_us);

        let (epoch, is_record, header, notify_storage_full) = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let g = &mut *guard;
            let (epoch, is_record, header) = {
                let Some(ref mut tr) = g.active_track else {
                    return Err(ClientError::InvalidState("no active track".into()));
                };
                let frame_id = tr.next_frame_id;
                tr.next_frame_id = tr.next_frame_id.wrapping_add(1);
                if is_keyframe {
                    tr.gop_idr_frame_id = frame_id;
                }
                if tid == 0 {
                    tr.base_seq = tr.base_seq.wrapping_add(1);
                }
                let is_record = tr.params.mode == MODE_RECORD;
                let header = LtpFrameHeader {
                    epoch: tr.params.epoch as u32,
                    frame_id,
                    gop_idr_frame_id: tr.gop_idr_frame_id,
                    base_seq: tr.base_seq,
                    capture_utc_us,
                    width: tr.params.width,
                    height: tr.params.height,
                    nominal_fps: tr.params.nominal_fps.min(u16::from(u8::MAX)) as u8,
                    flags: LtpFrameHeader::build_flags(
                        is_keyframe,
                        tr.params.mirror_h,
                        is_record,
                        tr.rotation_90,
                        tid,
                        false,
                    ),
                    color_spec: tr.color_spec.to_u8(),
                    reserved: 0,
                };
                (tr.params.epoch, is_record, header)
            };
            g.encoded_frames = g.encoded_frames.saturating_add(1);
            g.fps_window_us.push_back((capture_mono_us, 1));
            while g
                .fps_window_us
                .front()
                .is_some_and(|(t, _)| capture_mono_us.saturating_sub(*t) > 1_000_000)
            {
                g.fps_window_us.pop_front();
            }

            let mut storage_full = false;
            if is_record {
                match self
                    .spool
                    .append_frame(epoch, header, annexb.clone())
                    .map_err(ClientError::Io)?
                {
                    SpoolAppendOutcome::Appended => {}
                    SpoolAppendOutcome::StorageFull => {
                        storage_full = true;
                        g.active_track = None;
                        g.current_mode = MODE_STANDBY;
                        self.mode_atomic.store(MODE_STANDBY, Ordering::Release);
                    }
                }
            }

            if !storage_full {
                let cap = g.live_queue_cap;
                while g.live_queue_bytes.saturating_add(annexb.len()) > cap {
                    let drop_idx = g
                        .live_queue
                        .iter()
                        .position(|f| !f.header.is_irap() && f.header.tid() > 0)
                        .or_else(|| g.live_queue.iter().position(|f| !f.header.is_irap()))
                        .unwrap_or(0);
                    if let Some(dropped) = g.live_queue.remove(drop_idx) {
                        g.live_queue_bytes =
                            g.live_queue_bytes.saturating_sub(dropped.annexb.len());
                    } else {
                        break;
                    }
                }
                g.live_queue_bytes += annexb.len();
                g.live_queue.push_back(LiveQueuedFrame { header, annexb });
            }

            (epoch, is_record, header, storage_full)
        };

        if notify_storage_full {
            let total_frames = self
                .spool
                .seal_epoch_with_reason(epoch, TrackStopReason::StorageFull)
                .unwrap_or(header.frame_id);
            self.send_ctrl(ClientMsg::TrackEnded {
                epoch,
                total_frames,
                stop_reason: TrackStopReason::StorageFull,
            });
            self.listener.on_event(MobileEvent::StorageFull { epoch });
            self.backfill_notify.notify_waiters();
            return Ok(());
        }

        self.live_notify.notify_one();
        if is_record {
            self.backfill_notify.notify_one();
        }
        Ok(())
    }

    fn end_track(&self) -> Result<(), ClientError> {
        let ended = {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let Some(tr) = g.active_track.take() else {
                return Ok(());
            };
            g.current_mode = MODE_STANDBY;
            self.mode_atomic.store(MODE_STANDBY, Ordering::Release);
            (tr.params.epoch, tr.params.mode, tr.next_frame_id)
        };
        let (epoch, mode, pushed_frames) = ended;
        let total_frames = if mode == MODE_RECORD {
            self.spool.seal_epoch(epoch).unwrap_or(pushed_frames)
        } else {
            pushed_frames
        };
        self.send_ctrl(ClientMsg::TrackEnded {
            epoch,
            total_frames,
            stop_reason: TrackStopReason::Normal,
        });
        self.backfill_notify.notify_waiters();
        Ok(())
    }

    fn pop_live_frame(&self, skip_non_irap: bool) -> Option<LiveQueuedFrame> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if skip_non_irap {
            while let Some(front) = g.live_queue.front() {
                if front.header.is_irap() {
                    break;
                }
                if let Some(skipped) = g.live_queue.pop_front() {
                    g.live_queue_bytes = g.live_queue_bytes.saturating_sub(skipped.annexb.len());
                }
            }
        }
        let popped = g.live_queue.pop_front()?;
        g.live_queue_bytes = g.live_queue_bytes.saturating_sub(popped.annexb.len());
        Some(popped)
    }

    fn drop_stale_non_irap_live(&self) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut kept = VecDeque::with_capacity(4);
        let mut kept_bytes = 0usize;
        for item in g.live_queue.drain(..) {
            if item.header.is_irap() {
                kept_bytes += item.annexb.len();
                kept.push_back(item);
            }
        }
        g.live_queue = kept;
        g.live_queue_bytes = kept_bytes;
    }

    fn try_request_keyframe_debounced(&self, epoch: u64) -> bool {
        let now = Instant::now();
        {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(prev) = g.last_pli_at
                && now.saturating_duration_since(prev) < PLI_DEBOUNCE
            {
                return false;
            }
            g.last_pli_at = Some(now);
        }
        self.listener.on_event(MobileEvent::RequestKeyframe { epoch });
        true
    }

    fn apply_abr_bitrate_step(&self, next_bps: u32) -> bool {
        let clamped = next_bps.max(MIN_LIVE_ABR_BITRATE_BPS);
        let changed = {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if g.current_mode != MODE_LIVE || g.current_bitrate_bps == clamped {
                false
            } else {
                g.current_bitrate_bps = clamped;
                true
            }
        };
        if changed {
            self.listener.on_event(MobileEvent::SetDynamicBitrate {
                bitrate_bps: clamped,
            });
        }
        changed
    }

    fn current_and_target_live_bitrate(&self) -> (u8, u32, u32, u16) {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let fps = g
            .active_track
            .as_ref()
            .map(|t| t.params.nominal_fps)
            .unwrap_or(60);
        (
            g.current_mode,
            g.current_bitrate_bps,
            g.configured_live_bitrate_bps,
            fps,
        )
    }

    fn telemetry_fields(&self) -> (u8, u64, u16, u64, u32, u64, u32) {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let actual_fps_x10 = if g.fps_window_us.len() >= 2 {
            let first = g.fps_window_us.front().map(|(t, _)| *t).unwrap_or(0);
            let last = g.fps_window_us.back().map(|(t, _)| *t).unwrap_or(0);
            let span_us = last.saturating_sub(first) as u64;
            if span_us >= 100_000 {
                let intervals = (g.fps_window_us.len() as u64).saturating_sub(1);
                ((intervals * 10_000_000 + span_us / 2) / span_us).min(u16::MAX as u64) as u16
            } else {
                (g.fps_window_us.len() as u64 * 10).min(u16::MAX as u64) as u16
            }
        } else {
            (g.fps_window_us.len() as u64 * 10).min(u16::MAX as u64) as u16
        };
        let ram_bytes = (g.live_queue_bytes as u64).saturating_add(self.spool.hot_ram_bytes());
        let unacked_frames = self.spool.unacked_frames();
        (
            g.current_mode,
            g.current_epoch,
            actual_fps_x10,
            g.encoded_frames,
            g.current_bitrate_bps,
            ram_bytes,
            unacked_frames,
        )
    }
}

struct PersistentNode {
    endpoint: Endpoint,
    router: Router,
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

struct ActiveConnectionHandles {
    conn_gen: u64,
    alive: Arc<AtomicBool>,
    conn: Connection,
    ctrl_tx: mpsc::UnboundedSender<ClientMsg>,
    shutdown: CancellationToken,
    tasks: Vec<JoinHandle<()>>,
}

struct SessionShared {
    config: ClientConfig,
    secret_key: SecretKey,
    device_code: String,
    listener: Arc<Box<dyn MobileEventListener>>,
    spool: Arc<MobileEpochSpool>,
    clock: Arc<MasterClock>,
    ingest: Arc<MediaIngest>,
    lan_transport: Arc<LumaLanTransport>,
    udp_relay_transport: Arc<LumaUdpRelayTransport>,
    path_selector: Arc<LumaPathSelector>,
    extra_custom_transports: Vec<Arc<dyn CustomTransport>>,
    clear_ip_transports: bool,
    health: Mutex<HealthState>,
    lan_addrs: Mutex<HashMap<String, Vec<SocketAddr>>>,
    lan_notify: Arc<Notify>,
    connected_notify: Notify,
    watermark_notify: Arc<Notify>,
    last_capabilities: Mutex<Option<DeviceCapabilities>>,
    pending_bind: Mutex<Option<PendingBindPrompt>>,
    srtt_us: AtomicU64,
    path_kind: AtomicU8,
    network_kind: AtomicU8,
    connected: AtomicBool,
    manual_disconnect: AtomicBool,
    reconnect_seq: AtomicU64,
    short_session_backoff_ms: AtomicU64,
    ping_seq: AtomicU64,
    next_session_gen: AtomicU64,
    active_session_gen: AtomicU64,
    saved_record: RwLock<Option<SavedPairingRecord>>,
    pairing_io_lock: Mutex<()>,
    node: tokio::sync::Mutex<Option<PersistentNode>>,
    endpoint_relay_map: Mutex<RelayMap>,
    active_conn: Mutex<Option<ActiveConnectionHandles>>,
    reconnect_task: Mutex<Option<(u64, JoinHandle<()>)>>,
    presence_task: Mutex<Option<JoinHandle<()>>>,
    mbb_requested: AtomicBool,
    rt_handle: tokio::runtime::Handle,
}

impl SessionShared {
    fn identity(&self) -> MobileIdentity {
        MobileIdentity {
            device_model: self.config.device_model.clone(),
            os: self.config.os.clone(),
            os_version: self.config.os_version.clone(),
        }
    }

    fn effective_udp_relay_addr(
        &self,
        iroh_relay_mode: IrohRelayMode,
        rec_addr: &str,
    ) -> Option<SocketAddr> {
        if iroh_relay_mode == IrohRelayMode::Disabled {
            return None;
        }
        let cfg_raw = self.config.udp_relay_addr.trim();
        let rec_raw = rec_addr.trim();
        if cfg_raw.eq_ignore_ascii_case("disabled") || rec_raw.eq_ignore_ascii_case("disabled") {
            return None;
        }
        let chosen = if !rec_raw.is_empty() {
            rec_raw.to_string()
        } else if !cfg_raw.is_empty() {
            cfg_raw.to_string()
        } else {
            default_udp_relay_addr()
        };
        resolve_socket_addr(&chosen)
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
        let saved_opt = self
            .saved_record
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(ref rec) = saved_opt {
            self.path_selector.set_routing_mode(rec.routing_mode);
            let udp_addr = self.effective_udp_relay_addr(rec.iroh_relay_mode, &rec.udp_relay_addr);
            self.udp_relay_transport.set_relay_addr(udp_addr);
        } else {
            self.path_selector.set_routing_mode(LumaRoutingMode::Auto);
            let udp_addr = self.effective_udp_relay_addr(IrohRelayMode::Default, "");
            self.udp_relay_transport.set_relay_addr(udp_addr);
        }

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
        let saved_opt = self
            .saved_record
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(ref rec) = saved_opt {
            self.path_selector.set_routing_mode(rec.routing_mode);
            self.udp_relay_transport.set_relay_addr(
                self.effective_udp_relay_addr(rec.iroh_relay_mode, &rec.udp_relay_addr),
            );
        }

        let mut custom_transports: Vec<Arc<dyn CustomTransport>> = Vec::new();
        if !self.clear_ip_transports {
            custom_transports.push(self.lan_transport.clone());
            custom_transports.push(self.udp_relay_transport.clone());
        }
        for ct in &self.extra_custom_transports {
            custom_transports.push(Arc::clone(ct));
        }

        let endpoint = bind_client_endpoint_with_opts(
            Some(self.secret_key.clone()),
            vec![ALPN_LTP_V2.to_vec()],
            relay_mode,
            None,
            loopback_only,
            EndpointBindOptions {
                custom_transports,
                path_selector: Some(self.path_selector.clone()),
                clear_ip_transports: self.clear_ip_transports,
            },
        )
        .await
        .map_err(ClientError::Transport)?;

        if self.manual_disconnect.load(Ordering::Acquire) {
            endpoint.close().await;
            return Err(ClientError::InvalidState("client disconnected".into()));
        }

        let router = Router::builder(endpoint.clone())
            .accept(
                ALPN_LTP_V2,
                MobileBindAcceptor {
                    shared: Arc::clone(self),
                },
            )
            .spawn();

        info!(
            device_code = %self.device_code,
            endpoint_id = %endpoint.id(),
            "mobile persistent LTP v2 endpoint & router active"
        );
        let ep_clone = endpoint.clone();
        *guard = Some(PersistentNode { endpoint, router });
        Ok(ep_clone)
    }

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

    fn build_dial_addr(&self, host_id: EndpointId, base_addrs: &[SocketAddr]) -> EndpointAddr {
        let mut merged = EndpointAddr::new(host_id);
        let saved_opt = self
            .saved_record
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let force_relay = saved_opt
            .as_ref()
            .is_some_and(|r| r.routing_mode == LumaRoutingMode::ForceRelay);

        if !force_relay && !self.clear_ip_transports {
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
                    merged
                        .addrs
                        .insert(TransportAddr::Custom(encode_lumalan0_addr(sa, 0)));
                }
            }
            for sa in fresh_addrs {
                merged.addrs.insert(TransportAddr::Ip(sa));
                merged
                    .addrs
                    .insert(TransportAddr::Custom(encode_lumalan0_addr(sa, 0)));
            }
        }

        if !self.extra_custom_transports.is_empty() {
            merged.addrs.insert(TransportAddr::Custom(
                crate::transport_iroh::encode_sim_addr(host_id),
            ));
        }

        if let Some(udp_sa) = self.udp_relay_transport.relay_addr() {
            merged.addrs.insert(TransportAddr::Custom(encode_lumaudp2_addr(
                udp_sa,
                peer_short_id(&host_id),
            )));
        }

        match saved_opt.as_ref().map(|r| (r.iroh_relay_mode, &r.custom_iroh_relay_urls)) {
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
            self.ingest.set_ctrl_sender(None);
            let my_id = tokio::task::try_id();
            for t in old.tasks.drain(..) {
                if my_id != Some(t.id()) {
                    t.abort();
                }
            }
        }
    }

    fn teardown_session_only_sync(&self, close_reason: &[u8]) {
        let prev = self
            .active_conn
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        self.ingest.set_ctrl_sender(None);
        self.connected.store(false, Ordering::Release);
        self.active_session_gen.store(0, Ordering::Release);
        if let Some(handles) = prev {
            close_connection_handles_sync(handles, close_reason);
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
        udp_relay_addr: String,
        routing_mode: LumaRoutingMode,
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
            || saved.udp_relay_addr != udp_relay_addr
            || saved.routing_mode != routing_mode
        {
            saved.iroh_relay_mode = iroh_relay_mode;
            saved.custom_iroh_relay_urls = custom_iroh_relay_urls;
            saved.iroh_relay_token = iroh_relay_token;
            saved.udp_relay_addr = udp_relay_addr;
            saved.routing_mode = routing_mode;
            changed = true;
        }
        let live_addrs = collect_conn_ip_addrs(conn);
        if self.record_verified_host_addrs(saved.host_endpoint_id, &live_addrs, &mut saved.host_addrs)
        {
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

    fn emit_connection_changed(&self, state: MobileConnState, device_id: &str, alias: &str) {
        self.listener.on_event(MobileEvent::ConnectionChanged {
            state,
            assigned_device_id: device_id.to_string(),
            alias: alias.to_string(),
            path_kind: LinkPathKind::from_u8(self.path_kind.load(Ordering::Acquire)),
            srtt_us: self.srtt_us.load(Ordering::Acquire),
        });
    }

    fn next_telemetry_snapshot(&self) -> TelemetrySnapshot {
        let (mode, epoch, actual_fps_x10, encoded_frames, bitrate_bps, ram_buffer_bytes, unacked_frames) =
            self.ingest.telemetry_fields();
        let health = self.health.lock().unwrap_or_else(|e| e.into_inner()).clone();
        TelemetrySnapshot {
            mode,
            epoch,
            actual_fps_x10,
            encoded_frames,
            bitrate_bps,
            ram_buffer_bytes,
            unacked_frames,
            srtt_us: self.srtt_us.load(Ordering::Acquire),
            path_kind: LinkPathKind::from_u8(self.path_kind.load(Ordering::Acquire)),
            network_kind: MobileNetworkKind::from_u8(self.network_kind.load(Ordering::Acquire)),
            battery_percent: health.battery_percent,
            bluetooth_audio: health.bluetooth_audio,
            thermal_state: health.thermal_state,
            camera_health_code: health.camera_health_code,
        }
    }
}

pub struct MobileSessionRunner {
    shared: Arc<SessionShared>,
    rt: Option<tokio::runtime::Runtime>,
}

impl MobileSessionRunner {
    pub fn new(
        config: ClientConfig,
        listener: Box<dyn MobileEventListener>,
    ) -> Result<Self, ClientError> {
        Self::new_with_opts(config, listener, Vec::new(), false)
    }

    pub fn new_with_opts(
        config: ClientConfig,
        listener: Box<dyn MobileEventListener>,
        extra_custom_transports: Vec<Arc<dyn CustomTransport>>,
        clear_ip_transports: bool,
    ) -> Result<Self, ClientError> {
        let secret_key = load_or_create_secret_key(Path::new(&config.secret_path))
            .map_err(ClientError::Io)?;
        let device_code = encode_device_code(&secret_key.public());
        let saved_record = load_pairing(&config.paired_host_path);
        let spool_dir = resolve_spool_dir(&config);
        let spool = Arc::new(MobileEpochSpool::new(spool_dir, config.ram_budget_bytes));
        spool.cleanup_orphan_files();

        let clock = Arc::new(MasterClock::new());
        let listener = Arc::new(listener);
        let ingest = Arc::new(MediaIngest::new(
            Arc::clone(&clock),
            Arc::clone(&spool),
            Arc::clone(&listener),
        ));
        let loopback_only = config
            .iroh_relay_url
            .trim()
            .eq_ignore_ascii_case("disabled");
        let lan_transport = Arc::new(LumaLanTransport::new(loopback_only));
        let init_udp_addr = if let Some(ref rec) = saved_record {
            if rec.iroh_relay_mode == IrohRelayMode::Disabled
                || rec.udp_relay_addr.trim().eq_ignore_ascii_case("disabled")
                || config.udp_relay_addr.trim().eq_ignore_ascii_case("disabled")
            {
                None
            } else {
                let raw = if !rec.udp_relay_addr.trim().is_empty() {
                    rec.udp_relay_addr.trim().to_string()
                } else if !config.udp_relay_addr.trim().is_empty() {
                    config.udp_relay_addr.trim().to_string()
                } else {
                    default_udp_relay_addr()
                };
                resolve_socket_addr(&raw)
            }
        } else if config.iroh_relay_url.trim().eq_ignore_ascii_case("disabled")
            || config.udp_relay_addr.trim().eq_ignore_ascii_case("disabled")
        {
            None
        } else {
            let raw = if !config.udp_relay_addr.trim().is_empty() {
                config.udp_relay_addr.trim().to_string()
            } else {
                default_udp_relay_addr()
            };
            resolve_socket_addr(&raw)
        };
        let udp_relay_transport = Arc::new(LumaUdpRelayTransport::new(
            secret_key.clone(),
            init_udp_addr,
            loopback_only,
        ));
        let init_routing = saved_record
            .as_ref()
            .map(|r| r.routing_mode)
            .unwrap_or(LumaRoutingMode::Auto);
        let path_selector = Arc::new(LumaPathSelector::new(init_routing));

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(3)
            .enable_all()
            .build()
            .map_err(|e| ClientError::Io(format!("create tokio runtime: {e}")))?;
        let rt_handle = rt.handle().clone();

        let shared = Arc::new(SessionShared {
            config,
            secret_key,
            device_code,
            listener,
            spool,
            clock,
            ingest,
            lan_transport,
            udp_relay_transport,
            path_selector,
            extra_custom_transports,
            clear_ip_transports,
            health: Mutex::new(HealthState::default()),
            lan_addrs: Mutex::new(HashMap::new()),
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
            reconnect_seq: AtomicU64::new(0),
            short_session_backoff_ms: AtomicU64::new(0),
            ping_seq: AtomicU64::new(1),
            next_session_gen: AtomicU64::new(1),
            active_session_gen: AtomicU64::new(0),
            saved_record: RwLock::new(saved_record),
            pairing_io_lock: Mutex::new(()),
            node: tokio::sync::Mutex::new(None),
            endpoint_relay_map: Mutex::new(RelayMap::empty()),
            active_conn: Mutex::new(None),
            reconnect_task: Mutex::new(None),
            presence_task: Mutex::new(None),
            mbb_requested: AtomicBool::new(false),
            rt_handle,
        });

        Ok(Self {
            shared,
            rt: Some(rt),
        })
    }

    fn rt(&self) -> &tokio::runtime::Handle {
        &self.shared.rt_handle
    }

    pub fn device_code(&self) -> String {
        self.shared.device_code.clone()
    }

    pub fn device_code_short(&self) -> String {
        format_device_code_short(self.shared.device_code.clone())
    }

    pub fn is_paired(&self) -> bool {
        self.shared
            .saved_record
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
    }

    pub fn endpoint_addr(&self) -> Option<EndpointAddr> {
        self.rt()
            .block_on(async { self.shared.node.lock().await.as_ref().map(|n| n.endpoint.addr()) })
    }

    pub fn set_free_space_override_for_test(&self, free_bytes: Option<u64>) {
        self.shared.spool.set_free_space_override(free_bytes);
    }

    pub fn trigger_mbb_redial_for_test(&self) {
        self.shared.mbb_requested.store(true, Ordering::Release);
        spawn_reconnect_supervisor(Arc::clone(&self.shared));
        self.shared.lan_notify.notify_waiters();
    }

    pub fn start(&self, capabilities: DeviceCapabilities) -> Result<(), ClientError> {
        self.shared.manual_disconnect.store(false, Ordering::Release);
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

        let saved_opt = self
            .shared
            .saved_record
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(saved) = saved_opt {
            self.shared
                .emit_connection_changed(MobileConnState::Connecting, &saved.assigned_device_id, &saved.alias);
            spawn_reconnect_supervisor(Arc::clone(&self.shared));
        } else {
            self.shared
                .emit_connection_changed(MobileConnState::Unpaired, "", "");
            spawn_unpaired_presence_supervisor(Arc::clone(&self.shared));
        }
        Ok(())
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
        if !self.shared.connected.load(Ordering::Acquire) {
            self.shared.emit_connection_changed(
                MobileConnState::Connecting,
                &saved.assigned_device_id,
                &saved.alias,
            );
        }
        spawn_reconnect_supervisor(Arc::clone(&self.shared));
        self.shared.lan_notify.notify_waiters();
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

    pub fn unpair(&self) -> Result<(), ClientError> {
        let ctrl_tx_opt = {
            let active = self
                .shared
                .active_conn
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            active.as_ref().map(|a| a.ctrl_tx.clone())
        };
        if let Some(tx) = ctrl_tx_opt {
            let _ = tx.send(ClientMsg::Unpair {
                reason: "mobile_unpaired".to_string(),
            });
        }
        let shared = Arc::clone(&self.shared);
        self.rt().block_on(async move {
            apply_remote_unpair(&shared, "已解除绑定".to_string(), false);
        });
        Ok(())
    }

    pub fn begin_track(&self, params: TrackBeginParams) -> Result<(), ClientError> {
        self.shared.ingest.begin_track(params)
    }

    pub fn update_track_color_spec(&self, color_spec: ColorSpec) {
        self.shared.ingest.update_track_color_spec(color_spec);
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
        self.shared
            .ingest
            .push_hvcc(hvcc_data, csd_annexb, nal_len_size, capture_mono_us, is_keyframe)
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
        camera_health_code: String,
    ) {
        let mut guard = self.shared.health.lock().unwrap_or_else(|e| e.into_inner());
        guard.battery_percent = battery_percent;
        guard.thermal_state = thermal_state;
        guard.bluetooth_audio = bluetooth_audio;
        guard.camera_health_code = camera_health_code;
    }

    pub fn set_memory_pressure(&self, under_pressure: bool) {
        self.shared.ingest.set_memory_pressure(under_pressure);
    }

    pub fn set_network_kind(&self, network_kind: MobileNetworkKind) {
        self.shared
            .network_kind
            .store(network_kind.to_u8(), Ordering::Release);
        let snapshot = self.shared.next_telemetry_snapshot();
        self.shared
            .ingest
            .send_ctrl(ClientMsg::Telemetry(snapshot));
    }

    pub fn set_lan_network_handle(&self, handle: i64) {
        set_global_lan_network_handle(handle);
        self.shared.lan_transport.notify_network_change();
        self.shared.lan_notify.notify_waiters();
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
        if !parsed.is_empty() {
            self.shared
                .lan_addrs
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(host_endpoint_id, parsed);
            self.shared.short_session_backoff_ms.store(0, Ordering::Release);
            let cur_pk = LinkPathKind::from_u8(self.shared.path_kind.load(Ordering::Acquire));
            if matches!(
                cur_pk,
                LinkPathKind::IrohRelay | LinkPathKind::UdpRelay | LinkPathKind::Disconnected
            ) {
                self.shared.mbb_requested.store(true, Ordering::Release);
                spawn_reconnect_supervisor(Arc::clone(&self.shared));
            }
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
        }
        let shared = Arc::clone(&self.shared);
        self.rt().spawn(async move {
            let ep_opt = { shared.node.lock().await.as_ref().map(|n| n.endpoint.clone()) };
            if let Some(ep) = ep_opt {
                ep.network_change().await;
            }
            shared.lan_transport.notify_network_change();
            shared.udp_relay_transport.notify_network_change();
            shared.lan_notify.notify_waiters();
        });
    }

    pub fn get_telemetry(&self) -> TelemetrySnapshot {
        self.shared.next_telemetry_snapshot()
    }

    pub fn disconnect(&self) {
        self.shared.manual_disconnect.store(true, Ordering::Release);
        self.shared.stop_reconnect_supervisor();
        self.shared.stop_unpaired_presence_supervisor();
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
        self.shared.spool.abandon_all();
    }
}

impl Drop for MobileSessionRunner {
    fn drop(&mut self) {
        if let Some(rt) = self.rt.take() {
            if !self.shared.manual_disconnect.load(Ordering::Acquire) {
                self.disconnect();
            }
            rt.shutdown_timeout(Duration::from_secs(2));
        }
    }
}

#[derive(Clone)]
struct MobileBindAcceptor {
    shared: Arc<SessionShared>,
}

impl std::fmt::Debug for MobileBindAcceptor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MobileBindAcceptor").finish_non_exhaustive()
    }
}

impl ProtocolHandler for MobileBindAcceptor {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        let shared = Arc::clone(&self.shared);
        if let Err(err) = handle_incoming_ltp_v2(shared, connection).await {
            debug!("mobile incoming ALPN_LTP_V2 ended: {err}");
        }
        Ok(())
    }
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

    let mut ctrl_recv = tokio::time::timeout(Duration::from_secs(6), async {
        loop {
            let mut uni = conn
                .accept_uni()
                .await
                .map_err(|e| format!("accept_uni bind ctrl: {e}"))?;
            let mut kind = [0u8; 1];
            match uni.read_exact(&mut kind).await {
                Ok(()) if kind[0] == UNI_STREAM_CONTROL => return Ok::<_, String>(uni),
                Ok(_) => continue,
                Err(e) => return Err(format!("read uni prelude: {e}")),
            }
        }
    })
    .await
    .map_err(|_| "incoming control stream timeout".to_string())??;

    let Some(first_msg) = tokio::time::timeout(
        Duration::from_secs(6),
        read_ctrl_msg::<_, HostMsg>(&mut ctrl_recv),
    )
    .await
    .map_err(|_| "incoming first HostMsg timeout".to_string())??
    else {
        return Ok(());
    };

    let mut ctrl_send = conn
        .open_uni()
        .await
        .map_err(|e| format!("open_uni bind resp: {e}"))?;
    ctrl_send
        .set_incremental(false)
        .map_err(|e| format!("set_incremental: {e}"))?;
    ctrl_send
        .set_priority(PRIO_CONTROL)
        .map_err(|e| format!("set_priority: {e}"))?;
    ctrl_send
        .write_all(&[UNI_STREAM_CONTROL])
        .await
        .map_err(|e| format!("write ctrl prelude: {e}"))?;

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
            udp_relay_addr,
            routing_mode,
        } => {
            let existing_opt = shared
                .saved_record
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
                .cloned();
            if let Some(existing) = existing_opt {
                let _ = write_ctrl_msg(
                    &mut ctrl_send,
                    &ClientMsg::BindResponse {
                        request_id,
                        accepted: false,
                        reason: format!("该手机已绑定到 {}", existing.alias),
                        identity: shared.identity(),
                    },
                )
                .await;
                let _ = ctrl_send.finish();
                tokio::time::sleep(Duration::from_millis(80)).await;
                conn.close(1u32.into(), b"already_paired");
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
                        identity: shared.identity(),
                    },
                )
                .await;
                let _ = ctrl_send.finish();
                conn.close(1u32.into(), b"bind_busy");
                return Ok(());
            }
            let _guard = PendingBindGuard {
                shared: &shared,
                prompt_id,
            };

            shared.listener.on_event(MobileEvent::BindRequestReceived {
                request_id,
                host_name,
                host_endpoint_id: encode_device_code(&remote_id),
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
                            identity: shared.identity(),
                        },
                    )
                    .await;
                    let _ = ctrl_send.finish();
                    tokio::time::sleep(Duration::from_millis(80)).await;
                    conn.close(0u32.into(), b"bind_rejected");
                    return Ok(());
                }
                Err(why) => {
                    shared.listener.on_event(MobileEvent::BindRequestCancelled {
                        request_id,
                        reason: why.to_string(),
                    });
                    conn.close(0u32.into(), b"bind_cancelled");
                    return Ok(());
                }
            };

            let host_addrs = collect_conn_ip_addrs(&conn);
            let rec = SavedPairingRecord {
                assigned_device_id: assigned_device_id.clone(),
                alias: alias.clone(),
                host_endpoint_id: remote_id,
                host_addrs,
                iroh_relay_mode,
                custom_iroh_relay_urls,
                iroh_relay_token,
                udp_relay_addr,
                routing_mode,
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
                        identity: shared.identity(),
                    },
                )
                .await;
                let _ = ctrl_send.finish();
                conn.close(0u32.into(), b"bind_superseded");
                return Ok(());
            }

            shared.stop_unpaired_presence_supervisor();
            shared.clock.seed_from_host_utc(host_utc_us);
            shared.sync_endpoint_relay_policy().await;

            write_ctrl_msg(
                &mut ctrl_send,
                &ClientMsg::BindResponse {
                    request_id,
                    accepted,
                    reason: String::new(),
                    identity: shared.identity(),
                },
            )
            .await?;

            let caps_opt = shared
                .last_capabilities
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            if let Some(caps) = caps_opt {
                let _ = write_ctrl_msg(&mut ctrl_send, &ClientMsg::Capabilities(caps)).await;
            }
            let _ = ctrl_send.finish();

            // After binding, close temporary bind conn cleanly or let reconnect supervisor establish
            // the canonical mobile-dialed LTP v2 session (or wait briefly for any immediate host frames).
            // Wait: mobile is the sole dialer once paired! Start reconnect supervisor immediately!
            tokio::time::sleep(Duration::from_millis(60)).await;
            conn.close(0u32.into(), b"bind_complete");
            spawn_reconnect_supervisor(Arc::clone(&shared));
            Ok(())
        }
        other => {
            warn!("unexpected first HostMsg on incoming mobile LTP v2: {other:?}");
            conn.close(1u32.into(), b"mobile_dials_only");
            Ok(())
        }
    }
}

fn spawn_unpaired_presence_supervisor(shared: Arc<SessionShared>) {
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
                for (host_id, addrs) in targets {
                    let dial_addr = s.build_dial_addr(host_id, &addrs);
                    let ep_c = ep.clone();
                    let _ = tokio::time::timeout(Duration::from_secs(3), async move {
                        if let Ok(conn) = ep_c.connect(dial_addr, ALPN_LTP_V2).await {
                            if let Ok(mut send) = conn.open_uni().await {
                                                            let _ = send.set_incremental(false);
                                let _ = send.set_priority(PRIO_CONTROL);
                                let _ = send.write_all(&[UNI_STREAM_CONTROL]).await;
                                let _ = write_ctrl_msg(&mut send, &ClientMsg::LanPresence).await;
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

fn spawn_reconnect_supervisor(shared: Arc<SessionShared>) {
    spawn_reconnect_supervisor_with_backoff(shared, Duration::from_millis(300));
}

fn spawn_reconnect_supervisor_with_backoff(shared: Arc<SessionShared>, initial_backoff: Duration) {
    let mut guard = shared
        .reconnect_task
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if guard.as_ref().is_some_and(|(_, t)| !t.is_finished()) {
        return;
    }
    let my_seq = shared.reconnect_seq.fetch_add(1, Ordering::Relaxed) + 1;
    let s = Arc::clone(&shared);
    let task = shared.rt_handle.spawn(async move {
        let mut backoff = initial_backoff;
        loop {
            if s.manual_disconnect.load(Ordering::Acquire) {
                break;
            }
            let Some(saved) = s
                .saved_record
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
            else {
                break;
            };

            let is_connected = s.connected.load(Ordering::Acquire);
            let mbb_wanted = s.mbb_requested.swap(false, Ordering::AcqRel);
            if is_connected && !mbb_wanted {
                break;
            }

            if !is_connected {
                let penalty_ms = s.short_session_backoff_ms.load(Ordering::Acquire);
                if penalty_ms > 0 {
                    let wait_dur = Duration::from_millis(penalty_ms);
                    let sleep = tokio::time::sleep(wait_dur);
                    tokio::pin!(sleep);
                    loop {
                        tokio::select! {
                            _ = &mut sleep => break,
                            _ = s.connected_notify.notified() => {
                                if s.connected.load(Ordering::Acquire) || s.manual_disconnect.load(Ordering::Acquire) {
                                    break;
                                }
                            }
                            _ = s.lan_notify.notified() => {
                                // Do not short-circuit active short-session penalty backoff on lan_notify.
                                if s.manual_disconnect.load(Ordering::Acquire) {
                                    break;
                                }
                            }
                        }
                    }
                    if s.manual_disconnect.load(Ordering::Acquire)
                        || (s.connected.load(Ordering::Acquire)
                            && !s.mbb_requested.load(Ordering::Acquire))
                    {
                        break;
                    }
                }
            }

            let Ok(ep) = s.ensure_persistent_endpoint().await else {
                break;
            };
            s.udp_relay_transport.refresh_registration();
            let dial_addr = s.build_dial_addr(saved.host_endpoint_id, &saved.host_addrs);

            match tokio::time::timeout(Duration::from_secs(8), ep.connect(dial_addr, ALPN_LTP_V2))
                .await
            {
                Ok(Ok(conn)) => {
                    if conn.remote_id() != saved.host_endpoint_id {
                        conn.close(401u32.into(), b"host_id_mismatch");
                    } else if let Err(err) =
                        perform_hello_and_activate(Arc::clone(&s), ep, conn, saved.clone()).await
                    {
                        debug!("mobile Hello/MBB attempt failed: {err}");
                        if err == "untrusted_host" {
                            apply_remote_unpair(&s, "桌面端已解除绑定".to_string(), false);
                            break;
                        }
                    } else {
                        backoff = Duration::from_millis(300);
                        continue;
                    }
                }
                Ok(Err(err)) => {
                    debug!("mobile dial ALPN_LTP_V2 failed: {err}");
                }
                Err(_) => {
                    debug!("mobile dial ALPN_LTP_V2 timed out");
                }
            }

            let wait = jitter_duration(backoff);
            backoff = (backoff * 2).min(Duration::from_secs(15));
            tokio::select! {
                _ = s.lan_notify.notified() => {}
                _ = tokio::time::sleep(wait) => {}
            }
        }
        let mut g = s.reconnect_task.lock().unwrap_or_else(|e| e.into_inner());
        if g.as_ref().is_some_and(|(seq, _)| *seq == my_seq) {
            *g = None;
        }
    });
    *guard = Some((my_seq, task));
}

async fn perform_hello_and_activate(
    shared: Arc<SessionShared>,
    ep: Endpoint,
    conn: Connection,
    saved: SavedPairingRecord,
) -> Result<(), String> {
    let mut ctrl_send = tokio::time::timeout(Duration::from_secs(4), conn.open_uni())
        .await
        .map_err(|_| "open_uni Hello timeout".to_string())?
        .map_err(|e| format!("open_uni Hello: {e}"))?;
    ctrl_send
        .set_incremental(false)
        .map_err(|e| format!("set_incremental: {e}"))?;
    ctrl_send
        .set_priority(PRIO_CONTROL)
        .map_err(|e| format!("set_priority: {e}"))?;
    ctrl_send
        .write_all(&[UNI_STREAM_CONTROL])
        .await
        .map_err(|e| format!("write ctrl prelude: {e}"))?;

    let active_epoch = shared.ingest.epoch_atomic.load(Ordering::Acquire);
    let spooled_epochs = shared.spool.summaries();
    let hello = ClientMsg::Hello {
        protocol_version: LTP_PROTOCOL_VERSION,
        assigned_device_id: saved.assigned_device_id.clone(),
        identity: shared.identity(),
        active_epoch,
        spooled_epochs,
    };
    write_ctrl_msg(&mut ctrl_send, &hello).await?;

    let mut ctrl_recv = tokio::time::timeout(Duration::from_secs(6), async {
        loop {
            let mut uni = conn
                .accept_uni()
                .await
                .map_err(|e| format!("accept_uni HelloAck: {e}"))?;
            let mut kind = [0u8; 1];
            match uni.read_exact(&mut kind).await {
                Ok(()) if kind[0] == UNI_STREAM_CONTROL => return Ok::<_, String>(uni),
                Ok(_) => continue,
                Err(e) => return Err(format!("read HelloAck prelude: {e}")),
            }
        }
    })
    .await
    .map_err(|_| "accept_uni HelloAck timeout".to_string())??;

    let Some(ack) = tokio::time::timeout(
        Duration::from_secs(6),
        read_ctrl_msg::<_, HostMsg>(&mut ctrl_recv),
    )
    .await
    .map_err(|_| "read HelloAck timeout".to_string())??
    else {
        return Err("closed before HelloAck".into());
    };

    let HostMsg::HelloAck {
        accepted,
        alias,
        host_utc_us,
        iroh_relay_mode,
        custom_iroh_relay_urls,
        iroh_relay_token,
        udp_relay_addr,
        routing_mode,
    } = ack
    else {
        conn.close(1u32.into(), b"expected_hello_ack");
        return Err("expected HostMsg::HelloAck".into());
    };

    if !accepted {
        conn.close(401u32.into(), b"hello_rejected");
        return Err("untrusted_host".into());
    }

    shared.clock.seed_from_host_utc(host_utc_us);
    let updated = shared
        .reconcile_and_save_pairing(
            saved,
            alias,
            iroh_relay_mode,
            custom_iroh_relay_urls,
            iroh_relay_token,
            udp_relay_addr,
            routing_mode,
            &conn,
        )
        .await
        .ok_or_else(|| "pairing cleared during handshake".to_string())?;

    let caps_opt = shared
        .last_capabilities
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    if let Some(caps) = caps_opt {
        let _ = write_ctrl_msg(&mut ctrl_send, &ClientMsg::Capabilities(caps)).await;
    }

    activate_ltp_v2_session(shared, ep, conn, ctrl_send, ctrl_recv, updated)
}

fn activate_ltp_v2_session(
    shared: Arc<SessionShared>,
    ep: Endpoint,
    conn: Connection,
    mut ctrl_send: SendStream,
    mut ctrl_recv: RecvStream,
    saved: SavedPairingRecord,
) -> Result<(), String> {
    if shared.manual_disconnect.load(Ordering::Acquire) {
        conn.close(0u32.into(), b"manual_disconnect");
        return Ok(());
    }
    let still_paired = shared
        .saved_record
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .is_some_and(|s| s.host_endpoint_id == saved.host_endpoint_id);
    if !still_paired {
        conn.close(401u32.into(), b"unpaired");
        return Ok(());
    }

    let conn_gen = shared.next_session_gen.fetch_add(1, Ordering::AcqRel);
    let shutdown = CancellationToken::new();
    let alive = Arc::new(AtomicBool::new(true));
    let (ctrl_tx, mut ctrl_rx) = mpsc::unbounded_channel::<ClientMsg>();

    shared.spool.reset_backfill_cursors_to_ack();
    shared.ingest.set_ctrl_sender(Some(ctrl_tx.clone()));
    shared.active_session_gen.store(conn_gen, Ordering::Release);
    shared.connected.store(true, Ordering::Release);
    shared.connected_notify.notify_waiters();

    let (pk, srtt) = inspect_connection_path(&conn, Some(&ep));
    shared.path_kind.store(pk.to_u8(), Ordering::Release);
    shared.srtt_us.store(srtt, Ordering::Release);
    shared.emit_connection_changed(
        MobileConnState::Connected,
        &saved.assigned_device_id,
        &saved.alias,
    );

    let established_at = Instant::now();
    let last_inbound_mono_ms = Arc::new(AtomicU64::new((clock_mono_us() / 1000).max(0) as u64));

    // Task 1: Control Writer (`PRIO_CONTROL = 30`)
    let writer_task = {
        let s = Arc::clone(&shared);
        let tok = shutdown.clone();
        let c = conn.clone();
        tokio::spawn(async move {
            let mut hb = tokio::time::interval(HEARTBEAT_INTERVAL);
            loop {
                tokio::select! {
                    _ = tok.cancelled() => break,
                    maybe_msg = ctrl_rx.recv() => match maybe_msg {
                        Some(msg) => {
                            if let Err(err) = write_ctrl_msg(&mut ctrl_send, &msg).await {
                                debug!("mobile ctrl write failed: {err}");
                                break;
                            }
                        }
                        None => break,
                    },
                    _ = hb.tick() => {
                        if write_ctrl_msg(&mut ctrl_send, &ClientMsg::Heartbeat).await.is_err() {
                            break;
                        }
                    }
                }
            }
            let _ = ctrl_send.finish();
            if !tok.is_cancelled() {
                c.close(0u32.into(), b"ctrl_writer_ended");
            }
            let _ = s;
        })
    };

    // Task 2: Control Reader + Watchdog
    let reader_task = {
        let s = Arc::clone(&shared);
        let tok = shutdown.clone();
        let c = conn.clone();
        let alive_flag = Arc::clone(&alive);
        let inbound_ms = Arc::clone(&last_inbound_mono_ms);
        let dev_id = saved.assigned_device_id.clone();
        let alias = saved.alias.clone();
        tokio::spawn(async move {
            let mut wire_err = false;
            let mut watchdog = tokio::time::interval(Duration::from_secs(2));
            loop {
                tokio::select! {
                    _ = tok.cancelled() => break,
                    _ = watchdog.tick() => {
                        let now_ms = (clock_mono_us() / 1000).max(0) as u64;
                        let prev = inbound_ms.load(Ordering::Acquire);
                        if now_ms.saturating_sub(prev) > INBOUND_SILENCE_WATCHDOG.as_millis() as u64 {
                            warn!("mobile inbound control silence watchdog fired");
                            break;
                        }
                    }
                    res = read_ctrl_msg::<_, HostMsg>(&mut ctrl_recv) => match res {
                        Ok(Some(msg)) => {
                            inbound_ms.store((clock_mono_us() / 1000).max(0) as u64, Ordering::Release);
                            handle_host_ctrl_msg(&s, msg).await;
                        }
                        Ok(None) => break,
                        Err(err) => {
                            wire_err = is_ctrl_wire_format_error(&err);
                            debug!("mobile ctrl read error: {err}");
                            break;
                        }
                    }
                }
            }
            alive_flag.store(false, Ordering::Release);
            if !tok.is_cancelled() {
                c.close(0u32.into(), b"ctrl_reader_ended");
            }
            s.clear_active_conn_if_gen(conn_gen);

            let cur_gen = s.active_session_gen.load(Ordering::Acquire);
            if cur_gen == conn_gen {
                s.connected.store(false, Ordering::Release);
                s.path_kind
                    .store(LinkPathKind::Disconnected.to_u8(), Ordering::Release);
                let prev_bo = s.short_session_backoff_ms.load(Ordering::Acquire);
                let (_, next_bo) = next_ctrl_reconnect_delay(prev_bo, established_at.elapsed(), wire_err);
                s.short_session_backoff_ms.store(next_bo, Ordering::Release);
                if s.saved_record
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .is_some()
                    && !s.manual_disconnect.load(Ordering::Acquire)
                {
                    s.emit_connection_changed(MobileConnState::Reconnecting, &dev_id, &alias);
                    spawn_reconnect_supervisor(Arc::clone(&s));
                }
            }
        })
    };

    // Task 3: QUIC Datagram Clock Sync (`0x10 ClockPing` / `0x11 ClockPong`)
    let clock_task = {
        let s = Arc::clone(&shared);
        let tok = shutdown.clone();
        let c = conn.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(1));
            loop {
                tokio::select! {
                    _ = tok.cancelled() => break,
                    _ = interval.tick() => {
                        let _ = s.clock.check_sleep_jump();
                        let seq = s.ping_seq.fetch_add(1, Ordering::Relaxed) as u32;
                        let ping = ClockPing {
                            seq,
                            t1_mono_us: clock_mono_us(),
                        };
                        let _ = c.send_datagram(Bytes::copy_from_slice(&ping.encode()));
                    }
                    res = c.read_datagram() => match res {
                        Ok(dgram) => {
                            let t4 = clock_mono_us();
                            if dgram.len() == CLOCK_PONG_LEN
                                && let Some(pong) = ClockPong::decode(&dgram)
                            {
                                s.clock.update_sample(&pong, t4);
                            }
                        }
                        Err(_) => break,
                    }
                }
            }
        })
    };

    // Task 4: Live Frame Uni-Stream Sender + `oldest_unacked_live_age` ABR (`PRIO_LIVE_BASE=20` / `PRIO_LIVE_ENH=10`)
    let live_task = {
        let s = Arc::clone(&shared);
        let tok = shutdown.clone();
        let c = conn.clone();
        tokio::spawn(async move {
            run_live_sender_loop(s, c, tok).await;
        })
    };

    // Task 5: Record Backfill Uni-Stream Sender (`PRIO_BACKFILL = 0`)
    let backfill_task = {
        let s = Arc::clone(&shared);
        let tok = shutdown.clone();
        let c = conn.clone();
        tokio::spawn(async move {
            run_backfill_sender_loop(s, c, tok).await;
        })
    };

    // Task 6: Telemetry & Path Probe Loop
    let telemetry_task = {
        let s = Arc::clone(&shared);
        let tok = shutdown.clone();
        let c = conn.clone();
        let ep_c = ep.clone();
        let tx = ctrl_tx.clone();
        let dev_id = saved.assigned_device_id.clone();
        let alias = saved.alias.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_millis(250));
            let mut reg_counter = 0u32;
            loop {
                tokio::select! {
                    _ = tok.cancelled() => break,
                    _ = tick.tick() => {
                        let (pk, srtt) = inspect_connection_path(&c, Some(&ep_c));
                        let prev_pk = LinkPathKind::from_u8(s.path_kind.swap(pk.to_u8(), Ordering::Release));
                        s.srtt_us.store(srtt, Ordering::Release);
                        if prev_pk != pk {
                            s.emit_connection_changed(MobileConnState::Connected, &dev_id, &alias);
                        }
                        let snap = s.next_telemetry_snapshot();
                        let _ = tx.send(ClientMsg::Telemetry(snap));
                        reg_counter = reg_counter.wrapping_add(1);
                        if reg_counter.is_multiple_of(80) {
                            s.udp_relay_transport.refresh_registration();
                        }
                    }
                }
            }
        })
    };

    let new_handles = ActiveConnectionHandles {
        conn_gen,
        alive,
        conn,
        ctrl_tx,
        shutdown,
        tasks: vec![
            writer_task,
            reader_task,
            clock_task,
            live_task,
            backfill_task,
            telemetry_task,
        ],
    };

    // Make-Before-Break atomic swap: install new active connection first, then drain old connection up to 500ms.
    let old_opt = {
        let mut active_guard = shared.active_conn.lock().unwrap_or_else(|e| e.into_inner());
        active_guard.replace(new_handles)
    };
    for (epoch, total_frames, stop_reason) in shared.spool.sealed_pending_stops() {
        shared.ingest.send_ctrl(ClientMsg::TrackEnded {
            epoch,
            total_frames,
            stop_reason,
        });
    }
    if let Some(old) = old_opt {
        shared.rt_handle.spawn(async move {
            close_connection_handles_mbb_async(old, b"mbb_superseded").await;
        });
    }
    Ok(())
}

async fn handle_host_ctrl_msg(shared: &Arc<SessionShared>, msg: HostMsg) {
    match msg {
        HostMsg::SetCaptureState { hw_mode, epoch } => {
            shared.ingest.set_mode_epoch_hint(hw_mode, epoch);
            shared
                .listener
                .on_event(MobileEvent::SetCaptureState { hw_mode, epoch });
        }
        HostMsg::ApplyMediaSelection(sel) => {
            shared
                .ingest
                .set_configured_live_bitrate(sel.live_bitrate_bps.max(0) as u32);
            shared
                .listener
                .on_event(MobileEvent::ApplyMediaSelection { selection: sel });
        }
        HostMsg::RebalanceExposure {
            target_exposure_time_ns,
        } => {
            shared.listener.on_event(MobileEvent::RebalanceExposure {
                target_exposure_time_ns,
            });
        }
        HostMsg::TriggerPointFocus {
            norm_x_x10000,
            norm_y_x10000,
        } => {
            shared.listener.on_event(MobileEvent::TriggerPointFocus {
                norm_x_x10000,
                norm_y_x10000,
            });
        }
        HostMsg::KeyframeRequest { epoch } => {
            let _ = shared.ingest.try_request_keyframe_debounced(epoch);
        }
        HostMsg::ArchiveWatermark {
            epoch,
            contiguous_frames,
            complete,
        } => {
            shared
                .spool
                .update_watermark(epoch, contiguous_frames, complete);
            shared.watermark_notify.notify_waiters();
        }
        HostMsg::ArchiveDrained { epoch } => {
            shared.spool.abandon_epoch(epoch);
            shared.watermark_notify.notify_waiters();
        }
        HostMsg::UpdateTransportPolicy {
            iroh_relay_mode,
            custom_iroh_relay_urls,
            iroh_relay_token,
            udp_relay_addr,
            routing_mode,
        } => {
            let saved_opt = shared
                .saved_record
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            if let Some(mut rec) = saved_opt {
                rec.iroh_relay_mode = iroh_relay_mode;
                rec.custom_iroh_relay_urls = custom_iroh_relay_urls;
                rec.iroh_relay_token = iroh_relay_token;
                rec.udp_relay_addr = udp_relay_addr;
                rec.routing_mode = routing_mode;
                if let Ok(true) = shared.persist_pairing_record_async(rec, true).await {
                    shared.sync_endpoint_relay_policy().await;
                }
            }
        }
        HostMsg::Unpair { reason } => {
            apply_remote_unpair(shared, reason, true);
        }
        HostMsg::Heartbeat | HostMsg::BindRequest { .. } | HostMsg::Hello { .. } | HostMsg::HelloAck { .. } => {}
    }
}

struct InFlightLiveStream {
    id: u64,
    sent_at: Instant,
    stream: SendStream,
}

async fn run_live_sender_loop(
    shared: Arc<SessionShared>,
    conn: Connection,
    shutdown: CancellationToken,
) {
    let in_flight: Arc<Mutex<Vec<InFlightLiveStream>>> = Arc::new(Mutex::new(Vec::new()));
    let mut next_stream_seq = 1u64;
    let mut jump_to_next_irap = false;
    let mut last_abr_step_down = Instant::now() - Duration::from_secs(10);
    let mut healthy_since: Option<Instant> = None;
    let mut last_abr_step_up = Instant::now();

    loop {
        if shutdown.is_cancelled() {
            break;
        }

        let (mode, cur_bitrate, target_live_bitrate, nominal_fps) =
            shared.ingest.current_and_target_live_bitrate();
        let now = Instant::now();
        let oldest_age = {
            let guard = in_flight.lock().unwrap_or_else(|e| e.into_inner());
            guard
                .iter()
                .map(|e| now.saturating_duration_since(e.sent_at))
                .max()
                .unwrap_or(Duration::ZERO)
        };
        let frame_interval_us = 1_000_000u64 / u64::from(nominal_fps.max(1));
        let skip_enh_thresh = Duration::from_micros(frame_interval_us * 2).max(Duration::from_millis(25));

        if oldest_age > Duration::from_millis(250) && mode == MODE_LIVE {
            healthy_since = None;
            let to_reset: Vec<InFlightLiveStream> = {
                let mut guard = in_flight.lock().unwrap_or_else(|e| e.into_inner());
                std::mem::take(&mut *guard)
            };
            for mut item in to_reset {
                let _ = item.stream.reset(0u32.into());
            }
            shared.ingest.drop_stale_non_irap_live();
            if now.saturating_duration_since(last_abr_step_down) >= Duration::from_millis(800) {
                let next_bps = ((u64::from(cur_bitrate) * 7) / 10) as u32;
                let _ = shared.ingest.apply_abr_bitrate_step(next_bps);
                last_abr_step_down = now;
            }
            let ep = shared.ingest.epoch_atomic.load(Ordering::Acquire);
            let _ = shared.ingest.try_request_keyframe_debounced(ep);
        } else if oldest_age > Duration::from_millis(120) {
            healthy_since = None;
            if mode == MODE_LIVE {
                if now.saturating_duration_since(last_abr_step_down) >= Duration::from_millis(800) {
                    let next_bps = ((u64::from(cur_bitrate) * 7) / 10) as u32;
                    let _ = shared.ingest.apply_abr_bitrate_step(next_bps);
                    last_abr_step_down = now;
                }
            } else if mode == MODE_RECORD {
                // MODE_RECORD keeps full spool bitrate and jumps live preview cursor to next GOP IRAP.
                jump_to_next_irap = true;
            }
        }

        let Some(frame) = shared.ingest.pop_live_frame(jump_to_next_irap) else {
            // Check smooth recovery when queue is idle and healthy.
            if mode == MODE_LIVE && oldest_age <= skip_enh_thresh && cur_bitrate < target_live_bitrate {
                let hs = *healthy_since.get_or_insert(now);
                if now.saturating_duration_since(hs) >= Duration::from_secs(2)
                    && now.saturating_duration_since(last_abr_step_up) >= Duration::from_secs(2)
                {
                    let next_bps = ((u64::from(cur_bitrate) * 6) / 5)
                        .min(u64::from(target_live_bitrate)) as u32;
                    let _ = shared.ingest.apply_abr_bitrate_step(next_bps);
                    last_abr_step_up = now;
                }
            }
            tokio::select! {
                _ = shutdown.cancelled() => break,
                _ = shared.ingest.live_notify.notified() => continue,
                _ = tokio::time::sleep(Duration::from_millis(100)) => continue,
            }
        };

        if frame.header.is_irap() {
            jump_to_next_irap = false;
        }
        if oldest_age > skip_enh_thresh && frame.header.tid() > 0 {
            healthy_since = None;
            continue;
        }
        if oldest_age <= skip_enh_thresh {
            let hs = *healthy_since.get_or_insert(now);
            if mode == MODE_LIVE
                && cur_bitrate < target_live_bitrate
                && now.saturating_duration_since(hs) >= Duration::from_secs(2)
                && now.saturating_duration_since(last_abr_step_up) >= Duration::from_secs(2)
            {
                let next_bps = ((u64::from(cur_bitrate) * 6) / 5)
                    .min(u64::from(target_live_bitrate)) as u32;
                let _ = shared.ingest.apply_abr_bitrate_step(next_bps);
                last_abr_step_up = now;
            }
        }

        let mut send = match conn.open_uni().await {
            Ok(s) => s,
            Err(_) => break,
        };
        let prio = if frame.header.tid() == 0 {
            PRIO_LIVE_BASE
        } else {
            PRIO_LIVE_ENH
        };
        let _ = send.set_incremental(false);
        let _ = send.set_priority(prio);
        let wire = frame.header.pack_live_stream_frame(&frame.annexb);
        if send.write_all(&wire).await.is_err() {
            break;
        }
        let _ = send.finish();

        let id = next_stream_seq;
        next_stream_seq += 1;
        let sent_at = Instant::now();
        let stopped_fut = send.stopped();
        in_flight
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(InFlightLiveStream { id, sent_at, stream: send });

        let in_flight_c = Arc::clone(&in_flight);
        tokio::spawn(async move {
            let _ = stopped_fut.await;
            let mut guard = in_flight_c.lock().unwrap_or_else(|e| e.into_inner());
            guard.retain(|entry| entry.id != id);
        });
    }
}

async fn run_backfill_sender_loop(
    shared: Arc<SessionShared>,
    conn: Connection,
    shutdown: CancellationToken,
) {
    let mut stream_opt: Option<SendStream> = None;
    let mut sent_in_flight: VecDeque<(u64, u32, usize)> = VecDeque::new();
    let mut in_flight_bytes: usize = 0;
    let mut last_acked_snapshot: HashMap<u64, u32> = HashMap::new();

    loop {
        if shutdown.is_cancelled() {
            break;
        }

        // Reclaim in-flight bytes acknowledged via HostMsg::ArchiveWatermark.
        for summary in shared.spool.summaries() {
            let prev = last_acked_snapshot.get(&summary.epoch).copied().unwrap_or(0);
            if summary.received_watermark > prev || summary.complete {
                last_acked_snapshot.insert(summary.epoch, summary.received_watermark);
            }
        }
        while let Some(&(ep, fid, sz)) = sent_in_flight.front() {
            let acked = last_acked_snapshot.get(&ep).copied().unwrap_or(0);
            let still_exists = shared
                .spool
                .summaries()
                .iter()
                .any(|s| s.epoch == ep && !s.complete);
            if !still_exists || fid < acked {
                sent_in_flight.pop_front();
                in_flight_bytes = in_flight_bytes.saturating_sub(sz);
            } else {
                break;
            }
        }

        let cap = compute_backfill_inflight_cap(&conn, shared.ingest.is_streaming());
        if in_flight_bytes >= cap {
            tokio::select! {
                _ = shutdown.cancelled() => break,
                _ = shared.watermark_notify.notified() => continue,
                _ = tokio::time::sleep(Duration::from_millis(80)) => continue,
            }
        }

        let next = match shared.spool.next_backfill_frame() {
            Ok(Some(v)) => v,
            Ok(None) => {
                tokio::select! {
                    _ = shutdown.cancelled() => break,
                    _ = shared.ingest.backfill_notify.notified() => continue,
                    _ = tokio::time::sleep(Duration::from_millis(120)) => continue,
                }
            }
            Err(err) => {
                warn!("spool next_backfill_frame error: {err}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };

        let (epoch, frame) = next;
        let record = match frame.header.pack_backfill_record(&frame.annexb) {
            Ok(r) => r,
            Err(_) => continue,
        };

        let stream = match stream_opt {
            Some(ref mut s) => s,
            None => {
                let mut s = match conn.open_uni().await {
                    Ok(s) => s,
                    Err(_) => break,
                };
                let _ = s.set_incremental(false);
                let _ = s.set_priority(PRIO_BACKFILL);
                if s.write_all(&[UNI_STREAM_BACKFILL]).await.is_err() {
                    break;
                }
                stream_opt = Some(s);
                stream_opt.as_mut().expect("just inserted")
            }
        };

        if stream.write_all(&record).await.is_err() {
            break;
        }
        in_flight_bytes += record.len();
        sent_in_flight.push_back((epoch, frame.header.frame_id, record.len()));
    }

    if let Some(mut s) = stream_opt {
        let _ = s.finish();
    }
}

fn compute_backfill_inflight_cap(conn: &Connection, is_streaming: bool) -> usize {
    if !is_streaming {
        return BACKFILL_INFLIGHT_DRAIN_MAX_BYTES;
    }
    let paths = conn.paths();
    let selected = paths
        .iter()
        .find(|p| p.is_selected())
        .or_else(|| paths.iter().next());
    let bdp = match selected {
        Some(p) => {
            let stats = p.stats();
            let rtt_s = stats.rtt.as_secs_f64().max(0.005);
            let bw_bps = stats.bandwidth_estimate.unwrap_or(20_000_000).max(1_000_000) as f64;
            ((rtt_s * bw_bps) / 8.0) as usize
        }
        None => 256 * 1024,
    };
    bdp.saturating_mul(2)
        .clamp(64 * 1024, BACKFILL_INFLIGHT_STREAMING_MAX_BYTES)
}

fn apply_remote_unpair(shared: &Arc<SessionShared>, reason: String, emit_unpaired_ev: bool) {
    shared.stop_reconnect_supervisor();
    {
        let _io_guard = shared
            .pairing_io_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *shared
            .saved_record
            .write()
            .unwrap_or_else(|e| e.into_inner()) = None;
        let _ = std::fs::remove_file(&shared.config.paired_host_path);
    }
    shared.teardown_session_only_sync(b"unpaired");
    shared.spool.abandon_all();
    shared
        .path_kind
        .store(LinkPathKind::Disconnected.to_u8(), Ordering::Release);
    shared.srtt_us.store(0, Ordering::Release);
    shared.emit_connection_changed(MobileConnState::Unpaired, "", "");
    if emit_unpaired_ev {
        shared.listener.on_event(MobileEvent::Unpaired { reason });
    }
    if !shared.manual_disconnect.load(Ordering::Acquire) {
        spawn_unpaired_presence_supervisor(Arc::clone(shared));
    }
}

fn close_connection_handles_sync(mut handles: ActiveConnectionHandles, reason: &[u8]) {
    handles.alive.store(false, Ordering::Release);
    handles.shutdown.cancel();
    for task in handles.tasks.drain(..) {
        task.abort();
    }
    handles.conn.close(0u32.into(), reason);
}

async fn close_connection_handles_mbb_async(mut handles: ActiveConnectionHandles, reason: &[u8]) {
    // Stop old control/media/backfill/telemetry tasks IMMEDIATELY so they cannot race with the
    // newly activated session, while leaving the QUIC connection open 500ms to drain queued uni streams.
    handles.alive.store(false, Ordering::Release);
    handles.shutdown.cancel();
    for task in handles.tasks.drain(..) {
        task.abort();
    }
    tokio::time::sleep(MBB_OLD_DRAIN_TIMEOUT).await;
    handles.conn.close(0u32.into(), reason);
}

fn resolve_spool_dir(config: &ClientConfig) -> PathBuf {
    let trimmed = config.spool_dir.trim();
    if !trimmed.is_empty() {
        return PathBuf::from(trimmed);
    }
    Path::new(&config.paired_host_path)
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .join("spool")
}

fn resolve_socket_addr(raw: &str) -> Option<SocketAddr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("disabled") {
        return None;
    }
    if let Ok(sa) = trimmed.parse::<SocketAddr>() {
        return Some(canonical_socket_addr(sa));
    }
    trimmed
        .to_socket_addrs()
        .ok()
        .and_then(|mut it| it.next())
        .map(canonical_socket_addr)
}

fn collect_conn_ip_addrs(conn: &Connection) -> Vec<SocketAddr> {
    let mut addrs = Vec::new();
    for p in conn.paths().iter() {
        if let TransportAddr::Ip(sa) = p.remote_addr() {
            let c = canonical_socket_addr(*sa);
            if !addrs.contains(&c) {
                addrs.push(c);
            }
        }
    }
    addrs
}

fn lan_key_matches_host(key: &str, host_hex: &str, host_code: &str) -> bool {
    let base = key.split([' ', '-']).next().unwrap_or(key);
    base.eq_ignore_ascii_case(host_hex) || base.eq_ignore_ascii_case(host_code)
}

pub fn next_ctrl_reconnect_delay(
    prev_backoff_ms: u64,
    session_duration: Duration,
    wire_format_error: bool,
) -> (Duration, u64) {
    if wire_format_error {
        return (Duration::from_secs(15), 15_000);
    }
    if session_duration >= Duration::from_secs(5) {
        return (Duration::from_millis(300), 0);
    }
    let next_ms = if prev_backoff_ms == 0 {
        300
    } else {
        prev_backoff_ms.saturating_mul(2).min(15_000)
    };
    (Duration::from_millis(next_ms), next_ms)
}

fn load_pairing(path: &str) -> Option<SavedPairingRecord> {
    let data = std::fs::read(path).ok()?;
    serde_json::from_slice::<SavedPairingRecord>(&data).ok()
}

fn save_pairing(path: &str, rec: &SavedPairingRecord) -> Result<(), String> {
    let json = serde_json::to_vec_pretty(rec).map_err(|e| format!("encode pairing json: {e}"))?;
    write_file_atomic(Path::new(path), &json)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ctrl_wire_format_error_and_reconnect_delay_backoff() {
        assert!(is_ctrl_wire_format_error("ctrl decode: bad enum"));
        assert!(is_ctrl_wire_format_error("trailing 3 bytes in ctrl frame"));
        assert!(is_ctrl_wire_format_error("invalid ctrl payload length: 0"));
        assert!(!is_ctrl_wire_format_error("ctrl read header: reset by peer"));
        assert!(!is_ctrl_wire_format_error("ctrl read payload: unexpected eof"));

        let mut prev = 0u64;
        for expected_ms in [300u64, 600, 1200, 2400, 4800, 9600, 15_000, 15_000] {
            let (delay, next) = next_ctrl_reconnect_delay(prev, Duration::from_millis(50), false);
            assert_eq!(delay, Duration::from_millis(expected_ms));
            assert_eq!(next, expected_ms);
            prev = next;
        }
        assert_eq!(
            next_ctrl_reconnect_delay(prev, Duration::from_secs(10), false),
            (Duration::from_millis(300), 0)
        );
        assert_eq!(
            next_ctrl_reconnect_delay(0, Duration::from_secs(30), true),
            (Duration::from_secs(15), 15_000)
        );
    }

    #[test]
    fn reconnect_supervisor_respects_sub_5s_initial_backoff() {
        struct NoopListener;
        impl MobileEventListener for NoopListener {
            fn on_event(&self, _event: MobileEvent) {}
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = ClientConfig {
            device_model: "TestPhone".to_string(),
            os: "TestOS".to_string(),
            os_version: "1.0".to_string(),
            secret_path: dir.path().join("iroh_secret").to_string_lossy().into_owned(),
            paired_host_path: dir.path().join("paired.json").to_string_lossy().into_owned(),
            spool_dir: dir.path().join("spool").to_string_lossy().into_owned(),
            ram_budget_bytes: 16 * 1024 * 1024,
            iroh_relay_url: "disabled".to_string(),
            iroh_relay_token: String::new(),
            udp_relay_addr: "disabled".to_string(),
        };
        let client = MobileSessionRunner::new(cfg, Box::new(NoopListener)).expect("mobile client");
        let host_sk = SecretKey::from_bytes(&[0x55; 32]);
        *client
            .shared
            .saved_record
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Some(SavedPairingRecord {
            host_endpoint_id: host_sk.public(),
            assigned_device_id: "cam-test".to_string(),
            alias: "TestCam".to_string(),
            host_addrs: Vec::new(),
            iroh_relay_mode: IrohRelayMode::Disabled,
            custom_iroh_relay_urls: Vec::new(),
            iroh_relay_token: String::new(),
            udp_relay_addr: "disabled".to_string(),
            routing_mode: LumaRoutingMode::Auto,
        });

        client
            .shared
            .short_session_backoff_ms
            .store(300, Ordering::Release);
        spawn_reconnect_supervisor_with_backoff(
            Arc::clone(&client.shared),
            Duration::from_millis(300),
        );
        std::thread::sleep(Duration::from_millis(40));
        assert!(
            client
                .shared
                .reconnect_task
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_some(),
        );
        client.shared.lan_notify.notify_waiters();
        std::thread::sleep(Duration::from_millis(40));
        assert!(
            client
                .shared
                .reconnect_task
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_some(),
        );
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
        );
        client.disconnect();
    }
}
