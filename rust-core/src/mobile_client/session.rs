use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context, Poll, Waker};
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
    default_iroh_relay_url, default_relay_token, default_udp_relay_addr,
    derive_secret_key_from_seed, jitter_duration, load_or_create_secret_key, write_file_atomic,
};
use crate::mobile_client::spool::{
    BackfillBatchPoll, MobileEpochSpool, STREAMING_BACKFILL_MIN_AGE_MS, SpoolAppendOutcome,
    SpooledFrame,
};
use crate::protocol::{
    ALPN_LTP_V2, BACKFILL_INFLIGHT_DRAIN_MAX_BYTES, BACKFILL_INFLIGHT_STREAMING_MAX_BYTES,
    BIND_CONFIRM_TIMEOUT_SECS, CameraHealth, ClientConfig, ClientError, ClientMsg, ColorSpec,
    CtrlStreamStatus, DeviceCapabilities, HostMsg, IrohRelayMode, LIVE_MOBILE_RAM_BUDGET_BYTES,
    LTP_FRAME_HEADER_LEN, LTP_PROTOCOL_VERSION, LinkPathKind, LtpFrameHeader, LumaRoutingMode,
    MIN_LIVE_ABR_BITRATE_BPS, MODE_LIVE, MODE_RECORD, MODE_STANDBY, MOBILE_HOT_TAIL_RING_BYTES,
    MobileConnState, MobileEvent, MobileEventListener, MobileNetworkKind, PRIO_BACKFILL,
    PRIO_LIVE_BASE, PRIO_LIVE_ENH, PeerTelemetry, Rotation90, TelemetrySnapshot, ThermalState,
    TrackBeginParams, TrackStopReason, TransportPolicy, UNI_STREAM_BACKFILL,
    UNI_STREAM_LIVE_FRAME, accept_ctrl_uni, annexb_has_parameter_sets, encode_endpoint_id,
    extract_hevc_sps_max_sub_layers_minus1, extract_hevc_tid, format_protocol_version_mismatch,
    hvcc_to_annexb_bytes, next_conn_gen, normalize_device_code, open_ctrl_uni, parse_endpoint_id,
    read_ctrl_msg, reject_ctrl_uni, write_ctrl_msg,
};
use crate::registry::acquire_device_code_udp;
use crate::transport_iroh::{
    EndpointBindOptions, LumaLanTransport, LumaPathSelector, LumaUdpRelayTransport,
    apply_endpoint_relay_map, bind_client_endpoint_with_opts, canonical_socket_addr,
    collect_conn_ip_addrs, current_lan_network_handle, encode_lumalan0_addr,
    encode_lumaudp2_addr, inspect_connection_path, is_lan_ip_with_local_prefixes, peer_short_id,
    resolve_relay_map, resolve_socket_addr_async,
    set_lan_network_handle as set_global_lan_network_handle,
};

const INBOUND_SILENCE_WATCHDOG: Duration = Duration::from_secs(12);
const WATCHDOG_TICK_INTERVAL: Duration = Duration::from_secs(2);
const WATCHDOG_FREEZE_GAP_MS: u64 = 4_500;
const WATCHDOG_FREEZE_GRACE_MS: u64 = 4_000;
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(3);
const RECONNECT_INITIAL_BACKOFF: Duration = Duration::from_millis(300);
const RECONNECT_STAGE1_WINDOW: Duration = Duration::from_secs(60);
const RECONNECT_STAGE1_MAX_BACKOFF: Duration = Duration::from_secs(5);
const RECONNECT_STAGE1_DIAL_TIMEOUT: Duration = Duration::from_secs(6);
const RECONNECT_STAGE2_CADENCE: Duration = Duration::from_secs(24);
const RECONNECT_STAGE2_DIAL_TIMEOUT: Duration = Duration::from_secs(5);
const FREEZE_DIAL_OVERSHOOT_MARGIN: Duration = Duration::from_millis(1500);
const FREEZE_SLEEP_OVERSHOOT_MARGIN: Duration = Duration::from_secs(2);
const WAKE_KNOCK_CLIENT_COOLDOWN_US: u64 = 2_000_000;
const MBB_OLD_DRAIN_TIMEOUT: Duration = Duration::from_millis(500);
const LIVE_SEND_STALL_TIMEOUT: Duration = Duration::from_millis(250);
const LIVE_IRAP_HARD_STALL_TIMEOUT: Duration = Duration::from_millis(1200);
const LIVE_ABR_CONGESTION_COOLDOWN: Duration = Duration::from_millis(800);
const LIVE_ABR_STALL_COOLDOWN: Duration = Duration::from_millis(300);
const CELLULAR_FAILOVER_STALL_TIMEOUT: Duration = Duration::from_millis(600);
const CELLULAR_BACKFILL_STALL_TIMEOUT: Duration = Duration::from_millis(800);
const CELLULAR_FAILOVER_COOLDOWN_US: u64 = 2_000_000;
const BACKFILL_DRAIN_STREAMS: usize = 4;

#[inline]
fn compute_live_stall_timeouts(srtt_us: u64) -> (Duration, Duration) {
    let srtt = Duration::from_micros(srtt_us);
    let non_irap = LIVE_SEND_STALL_TIMEOUT.max(srtt.saturating_mul(3));
    let irap = LIVE_IRAP_HARD_STALL_TIMEOUT.max(srtt.saturating_mul(4));
    (non_irap, irap)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavedPairingRecord {
    pub device_code: String,
    pub host_name: String,
    pub host_endpoint_id: EndpointId,
    pub host_addrs: Vec<SocketAddr>,
    pub policy: TransportPolicy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReconnectCycleAction {
    Dial { timeout: Duration },
    KeepaliveOnly,
}

fn plan_reconnect_cycle(
    disconnected_for: Duration,
    stage1_window: Duration,
    stage2_tick: u64,
    forced_dial: bool,
) -> ReconnectCycleAction {
    if forced_dial || disconnected_for < stage1_window {
        return ReconnectCycleAction::Dial {
            timeout: RECONNECT_STAGE1_DIAL_TIMEOUT,
        };
    }
    if stage2_tick.is_multiple_of(2) {
        ReconnectCycleAction::Dial {
            timeout: RECONNECT_STAGE2_DIAL_TIMEOUT,
        }
    } else {
        ReconnectCycleAction::KeepaliveOnly
    }
}

fn next_reconnect_sleep(
    disconnected_for: Duration,
    stage1_window: Duration,
    stage2_cadence: Duration,
    current_backoff: Duration,
) -> (Duration, Duration) {
    if disconnected_for < stage1_window {
        let next = (current_backoff * 2).min(RECONNECT_STAGE1_MAX_BACKOFF);
        (current_backoff, next)
    } else {
        (stage2_cadence, RECONNECT_STAGE1_MAX_BACKOFF)
    }
}

#[inline]
fn is_freeze_overshoot(elapsed: Duration, expected: Duration, margin: Duration) -> bool {
    elapsed > expected.saturating_add(margin)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WatchdogDecision {
    Healthy,
    GrantFreezeGrace { new_inbound_floor_ms: u64 },
    TimedOut,
}

fn evaluate_inbound_watchdog(
    now_ms: u64,
    last_tick_ms: u64,
    last_inbound_ms: u64,
    grace_already_used: bool,
) -> WatchdogDecision {
    let silence_ms = now_ms.saturating_sub(last_inbound_ms);
    let limit_ms = INBOUND_SILENCE_WATCHDOG.as_millis() as u64;
    if silence_ms <= limit_ms {
        return WatchdogDecision::Healthy;
    }
    let tick_gap_ms = now_ms.saturating_sub(last_tick_ms);
    if !grace_already_used && tick_gap_ms > WATCHDOG_FREEZE_GAP_MS {
        let grace_floor = now_ms.saturating_sub(limit_ms.saturating_sub(WATCHDOG_FREEZE_GRACE_MS));
        return WatchdogDecision::GrantFreezeGrace {
            new_inbound_floor_ms: grace_floor.max(last_inbound_ms),
        };
    }
    WatchdogDecision::TimedOut
}

/// Rust-only test overrides for loopback isolation, mock relays, and custom transports.
#[derive(Clone)]
pub struct MobileTestOptions {
    pub ram_budget_bytes: u64,
    pub iroh_relay_url: String,
    pub iroh_relay_token: String,
    pub udp_relay_addr: String,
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

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CachedDeviceCode {
    endpoint_id: String,
    device_code: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct HealthState {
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

struct ActiveTrackState {
    params: TrackBeginParams,
    rotation_90: Rotation90,
    color_spec: ColorSpec,
    sps_has_sublayers: Option<bool>,
    /// Locked MasterClock offset captured on the first keyframe of a `MODE_RECORD` epoch so
    /// intra-epoch frame deltas remain strictly faithful to camera monotonic hardware timestamps.
    record_offset_us: Option<i64>,
    has_irap: bool,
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
    fps_window_us: VecDeque<i64>,
    current_mode: u8,
    current_epoch: u32,
    configured_live_bitrate_bps: u32,
    current_bitrate_bps: u32,
}

pub(crate) struct MediaIngest {
    clock: Arc<MasterClock>,
    spool: Arc<MobileEpochSpool>,
    listener: Arc<Box<dyn MobileEventListener>>,
    mode_atomic: AtomicU8,
    epoch_atomic: AtomicU32,
    drain_active: AtomicBool,
    drain_state_lock: Mutex<()>,
    live_notify: Arc<Notify>,
    backfill_notify: Arc<Notify>,
    ctrl_forward_tx: RwLock<Option<mpsc::UnboundedSender<ClientMsg>>>,
    push_lock: Mutex<()>,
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
            epoch_atomic: AtomicU32::new(0),
            drain_active: AtomicBool::new(false),
            drain_state_lock: Mutex::new(()),
            live_notify: Arc::new(Notify::new()),
            backfill_notify: Arc::new(Notify::new()),
            ctrl_forward_tx: RwLock::new(None),
            push_lock: Mutex::new(()),
            inner: Mutex::new(IngestInner {
                active_track: None,
                live_queue: VecDeque::with_capacity(64),
                live_queue_bytes: 0,
                live_queue_cap: LIVE_MOBILE_RAM_BUDGET_BYTES as usize,
                fps_window_us: VecDeque::with_capacity(256),
                current_mode: MODE_STANDBY,
                current_epoch: 0,
                configured_live_bitrate_bps: 0,
                current_bitrate_bps: 0,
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

    pub(crate) fn sync_backfill_drain_state(&self) {
        let _g = self
            .drain_state_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mode = self.mode_atomic.load(Ordering::Acquire);
        let remaining = if mode == MODE_RECORD {
            0
        } else {
            self.spool.unacked_frames()
        };
        let want_active = mode != MODE_RECORD && remaining > 0;
        let was_active = self.drain_active.swap(want_active, Ordering::AcqRel);
        if was_active != want_active {
            self.listener
                .on_event(MobileEvent::BackfillDrainStateChanged {
                    active: want_active,
                    remaining_frames: remaining,
                });
        }
    }

    fn set_memory_pressure(&self, under_pressure: bool) {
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

    fn reset_track_state_locked(&self, g: &mut IngestInner) {
        g.active_track = None;
        g.live_queue.clear();
        g.live_queue_bytes = 0;
        g.fps_window_us.clear();
        g.current_mode = MODE_STANDBY;
        g.current_bitrate_bps = 0;
        self.mode_atomic.store(MODE_STANDBY, Ordering::Release);
    }

    fn reset_to_standby(&self) {
        {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            self.reset_track_state_locked(&mut g);
            g.current_epoch = 0;
            g.configured_live_bitrate_bps = 0;
        }
        self.sync_backfill_drain_state();
    }

    fn set_mode_epoch_hint(&self, hw_mode: u8, epoch: u32) {
        {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.current_mode = hw_mode;
            g.current_epoch = epoch;
            if hw_mode == MODE_STANDBY {
                g.live_queue.clear();
                g.live_queue_bytes = 0;
                g.fps_window_us.clear();
                g.current_bitrate_bps = 0;
            }
            self.mode_atomic.store(hw_mode, Ordering::Release);
            self.epoch_atomic.store(epoch, Ordering::Release);
        }
        if hw_mode == MODE_RECORD {
            // Starting a new recording round (including after host restart resetting epoch to 1)
            // abandons every stale spool whose epoch differs from the host's active round.
            for summary in self.spool.summaries() {
                if summary.epoch != epoch {
                    self.spool.abandon_epoch(summary.epoch);
                }
            }
        }
        self.sync_backfill_drain_state();
        self.backfill_notify.notify_waiters();
    }

    fn begin_track(&self, params: TrackBeginParams) -> Result<(), ClientError> {
        let rotation_90 =
            Rotation90::try_from(params.rotation_90).map_err(ClientError::InvalidConfig)?;

        // Check in-place reconfiguration vs. switching tracks while holding `inner` briefly.
        let prev_record_to_seal = {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(ref mut tr) = g.active_track
                && tr.params.mode == params.mode
                && tr.params.epoch == params.epoch
            {
                // Same `(mode, epoch)` reconfiguration (rotation/mirror/bitrate/encoder recovery):
                // preserve active spool, monotonic `frame_id`, `base_seq`, and `gop_idr_frame_id`.
                tr.params = params;
                tr.rotation_90 = rotation_90;
                tr.sps_has_sublayers = None;
                g.current_bitrate_bps = params.bitrate_bps;
                if params.mode == MODE_LIVE {
                    g.configured_live_bitrate_bps = params.bitrate_bps;
                }
                return Ok(());
            }
            let prev = g.active_track.take();
            prev.and_then(|tr| {
                (tr.params.mode == MODE_RECORD).then_some((tr.params.epoch, tr.next_frame_id))
            })
        };

        if let Some((prev_epoch, pushed_frames)) = prev_record_to_seal {
            let total_frames = self.spool.seal_epoch(prev_epoch).unwrap_or(pushed_frames);
            self.send_ctrl(ClientMsg::TrackEnded {
                epoch: prev_epoch,
                total_frames,
                stop_reason: TrackStopReason::Normal,
            });
        }

        if params.mode == MODE_RECORD {
            let ok = self
                .spool
                .begin_epoch(params.epoch)
                .map_err(ClientError::Io)?;
            if !ok {
                {
                    let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                    self.reset_track_state_locked(&mut g);
                }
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

        {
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
                sps_has_sublayers: None,
                record_offset_us: None,
                has_irap: false,
                next_frame_id: 0,
                gop_idr_frame_id: 0,
                base_seq: 0,
            });
            self.mode_atomic.store(params.mode, Ordering::Release);
            self.epoch_atomic.store(params.epoch, Ordering::Release);
        }
        self.sync_backfill_drain_state();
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
        let out = hvcc_to_annexb_bytes(hvcc_data, nal_len_size, csd_annexb, is_keyframe)
            .map_err(ClientError::Codec)?;
        self.push_prepared_annexb(out, capture_mono_us, is_keyframe)
    }

    fn push_prepared_annexb(
        &self,
        annexb: Bytes,
        capture_mono_us: i64,
        is_keyframe: bool,
    ) -> Result<(), ClientError> {
        let sps_sublayers_seen = if is_keyframe {
            extract_hevc_sps_max_sub_layers_minus1(&annexb).map(|m| m > 0)
        } else {
            None
        };
        let raw_tid = if is_keyframe {
            0
        } else {
            extract_hevc_tid(&annexb)
        };
        let now_mono_us = clock_mono_us();

        // Serialize producer pushes so `spool.entries` stays strictly aligned with `frame_id`
        // without ever holding `self.inner` across flash `write_at` syscalls.
        let _push_guard = self.push_lock.lock().unwrap_or_else(|e| e.into_inner());

        // Phase 1: snapshot candidate frame metadata without mutating sequence counters yet.
        let (
            epoch,
            is_record,
            eff_sps_sublayers,
            locked_record_offset,
            next_gop_idr,
            next_base_seq,
            header,
        ) = {
            let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let Some(ref tr) = guard.active_track else {
                return Err(ClientError::InvalidState("no active track".into()));
            };
            // Drop any leading P-frames arriving before the track's first IRAP keyframe.
            if !tr.has_irap && !is_keyframe {
                return Ok(());
            }
            let eff_sps_sublayers = sps_sublayers_seen.or(tr.sps_has_sublayers);
            // Guard against hardware encoders that ignore KEY_TEMPORAL_LAYERING and emit
            // sps_max_sub_layers_minus1 == 0: force tid = 0 so every P-frame is base_seq checked.
            let tid = if eff_sps_sublayers == Some(false) {
                0
            } else {
                raw_tid
            };
            let frame_id = tr.next_frame_id;
            let next_gop_idr = if is_keyframe {
                frame_id
            } else {
                tr.gop_idr_frame_id
            };
            let next_base_seq = if tid == 0 {
                tr.base_seq.wrapping_add(1)
            } else {
                tr.base_seq
            };
            let is_record = tr.params.mode == MODE_RECORD;
            let (locked_record_offset, capture_utc_us) = if is_record {
                if let Some(off) = tr.record_offset_us {
                    (Some(off), capture_mono_us.saturating_add(off))
                } else {
                    let off = self.clock.offset_us();
                    // Only freeze record_offset_us once MasterClock has a real RTT-calibrated sample.
                    let lock_now = self.clock.is_synchronized().then_some(off);
                    (lock_now, capture_mono_us.saturating_add(off))
                }
            } else {
                (None, self.clock.mono_to_utc_us(capture_mono_us))
            };
            let header = LtpFrameHeader {
                epoch: tr.params.epoch,
                frame_id,
                gop_idr_frame_id: next_gop_idr,
                base_seq: next_base_seq,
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
                ),
                color_spec: tr.color_spec.to_u8(),
                reserved: 0,
            };
            (
                tr.params.epoch,
                is_record,
                eff_sps_sublayers,
                locked_record_offset,
                next_gop_idr,
                next_base_seq,
                header,
            )
        };

        // Phase 1.5: flash persistence runs completely outside `MediaIngest::inner`.
        if is_record {
            match self
                .spool
                .append_frame(epoch, header, annexb.clone())
                .map_err(ClientError::Io)?
            {
                SpoolAppendOutcome::Appended => {}
                SpoolAppendOutcome::StorageFull => {
                    {
                        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                        if g.active_track
                            .as_ref()
                            .is_some_and(|t| t.params.mode == MODE_RECORD && t.params.epoch == epoch)
                        {
                            self.reset_track_state_locked(&mut g);
                        }
                    }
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
                    self.sync_backfill_drain_state();
                    self.backfill_notify.notify_waiters();
                    return Ok(());
                }
            }
        }

        // Phase 2: commit counters and enqueue into live queue only after durable spool append.
        let committed = {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let expected_mode = if is_record { MODE_RECORD } else { MODE_LIVE };
            let matches = g.active_track.as_ref().is_some_and(|tr| {
                tr.params.mode == expected_mode
                    && tr.params.epoch == epoch
                    && tr.next_frame_id == header.frame_id
            });
            if !matches {
                false
            } else {
                if let Some(ref mut tr) = g.active_track {
                    tr.has_irap = true;
                    tr.sps_has_sublayers = eff_sps_sublayers;
                    if tr.record_offset_us.is_none() {
                        tr.record_offset_us = locked_record_offset;
                    }
                    tr.next_frame_id = header.frame_id.wrapping_add(1);
                    tr.gop_idr_frame_id = next_gop_idr;
                    tr.base_seq = next_base_seq;
                }
                g.fps_window_us.push_back(now_mono_us);
                while g
                    .fps_window_us
                    .front()
                    .is_some_and(|&t| now_mono_us.saturating_sub(t) > 1_000_000)
                {
                    g.fps_window_us.pop_front();
                }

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
                true
            }
        };

        if committed {
            self.live_notify.notify_one();
            if is_record {
                self.backfill_notify.notify_one();
            }
        }
        Ok(())
    }

    fn end_track(&self) -> Result<(), ClientError> {
        let ended = {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let prev = g.active_track.take();
            self.reset_track_state_locked(&mut g);
            prev.map(|tr| (tr.params.epoch, tr.params.mode, tr.next_frame_id))
        };
        let Some((epoch, mode, pushed_frames)) = ended else {
            return Ok(());
        };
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
        self.sync_backfill_drain_state();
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

    fn request_keyframe(&self) {
        self.listener.on_event(MobileEvent::RequestKeyframe);
    }

    fn step_down_live_bitrate(&self, num: u64, den: u64) -> bool {
        let next = {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if g.current_mode != MODE_LIVE {
                None
            } else {
                let candidate = ((u64::from(g.current_bitrate_bps) * num) / den)
                    .max(u64::from(MIN_LIVE_ABR_BITRATE_BPS)) as u32;
                if candidate == g.current_bitrate_bps {
                    None
                } else {
                    g.current_bitrate_bps = candidate;
                    Some(candidate)
                }
            }
        };
        if let Some(bitrate_bps) = next {
            self.listener
                .on_event(MobileEvent::SetDynamicBitrate { bitrate_bps });
            true
        } else {
            false
        }
    }

    fn step_up_live_bitrate(&self, num: u64, den: u64) -> bool {
        let next = {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if g.current_mode != MODE_LIVE
                || g.current_bitrate_bps >= g.configured_live_bitrate_bps
            {
                None
            } else {
                let candidate = ((u64::from(g.current_bitrate_bps) * num) / den)
                    .min(u64::from(g.configured_live_bitrate_bps))
                    .max(u64::from(MIN_LIVE_ABR_BITRATE_BPS)) as u32;
                if candidate == g.current_bitrate_bps {
                    None
                } else {
                    g.current_bitrate_bps = candidate;
                    Some(candidate)
                }
            }
        };
        if let Some(bitrate_bps) = next {
            self.listener
                .on_event(MobileEvent::SetDynamicBitrate { bitrate_bps });
            true
        } else {
            false
        }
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

    fn telemetry_fields(&self) -> (u16, u32, u64, u32) {
        let now_mono_us = clock_mono_us();
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        while g
            .fps_window_us
            .front()
            .is_some_and(|&t| now_mono_us.saturating_sub(t) > 1_000_000)
        {
            g.fps_window_us.pop_front();
        }
        let actual_fps_x10 = if g.fps_window_us.len() >= 2 {
            let first = g.fps_window_us.front().copied().unwrap_or(0);
            let last = g.fps_window_us.back().copied().unwrap_or(0);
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
            actual_fps_x10,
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
    conn: Connection,
    shutdown: CancellationToken,
    tasks: Vec<JoinHandle<()>>,
}

struct SessionShared {
    storage_dir: PathBuf,
    test_opts: MobileTestOptions,
    secret_key: SecretKey,
    device_code: RwLock<String>,
    device_code_confirmed: AtomicBool,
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
    version_mismatch_paused: AtomicBool,
    reconnect_seq: AtomicU64,
    short_session_backoff_ms: AtomicU64,
    next_session_gen: AtomicU64,
    active_session_gen: AtomicU64,
    saved_record: RwLock<Option<SavedPairingRecord>>,
    pairing_io_lock: Mutex<()>,
    node: tokio::sync::Mutex<Option<PersistentNode>>,
    endpoint_relay_map: tokio::sync::Mutex<RelayMap>,
    relay_policy_gen: AtomicU64,
    active_conn: Mutex<Option<ActiveConnectionHandles>>,
    reconnect_task: Mutex<Option<(u64, JoinHandle<()>)>>,
    presence_task: Mutex<Option<JoinHandle<()>>>,
    acquire_task: Mutex<Option<JoinHandle<()>>>,
    mbb_requested: AtomicBool,
    prefer_udp_relay_once: AtomicBool,
    last_cellular_failover_mono_us: AtomicU64,
    reconnect_trigger_gen: AtomicU64,
    last_wake_knock_mono_us: AtomicU64,
    rt_handle: tokio::runtime::Handle,
}

fn select_udp_relay_config(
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

async fn resolve_udp_relay_config_async(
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

impl SessionShared {
    #[inline]
    fn paired_host_path(&self) -> PathBuf {
        self.storage_dir.join("paired_host.json")
    }

    #[inline]
    fn device_code_path(&self) -> PathBuf {
        self.storage_dir.join("device_code.json")
    }

    fn current_device_code(&self) -> String {
        self.device_code
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn set_device_code_and_emit(&self, code: String, confirmed: bool) {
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

    fn resolve_unpaired_relay_map(&self) -> Result<RelayMap, ClientError> {
        let raw = self.test_opts.iroh_relay_url.trim();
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
        let tok = if self.test_opts.iroh_relay_token.trim().is_empty() {
            default_relay_token()
        } else {
            self.test_opts.iroh_relay_token.trim().to_string()
        };
        resolve_relay_map(
            IrohRelayMode::Custom,
            &[url],
            (!tok.is_empty()).then_some(tok.as_str()),
        )
        .map_err(ClientError::InvalidConfig)
    }

    fn resolve_effective_relay_map_for(
        &self,
        saved_opt: Option<&SavedPairingRecord>,
    ) -> Result<(RelayMap, bool), ClientError> {
        let is_loopback_sentinel = self
            .test_opts
            .iroh_relay_url
            .trim()
            .eq_ignore_ascii_case("disabled");
        if let Some(rec) = saved_opt {
            let map = resolve_relay_map(
                rec.policy.iroh_relay_mode,
                &rec.policy.custom_iroh_relay_urls,
                Some(&rec.policy.iroh_relay_token),
            )
            .map_err(ClientError::InvalidConfig)?;
            return Ok((map, is_loopback_sentinel));
        }
        Ok((self.resolve_unpaired_relay_map()?, is_loopback_sentinel))
    }

    async fn sync_local_transport_policy_if_current(
        &self,
        saved_opt: Option<&SavedPairingRecord>,
        expected_gen: u64,
    ) -> bool {
        let routing = saved_opt
            .map(|r| r.policy.routing_mode)
            .unwrap_or(LumaRoutingMode::Auto);
        let (udp_addr, udp_token) =
            resolve_udp_relay_config_async(&self.test_opts, saved_opt).await;
        if self.relay_policy_gen.load(Ordering::Acquire) != expected_gen {
            return false;
        }
        self.path_selector.set_routing_mode(routing);
        self.udp_relay_transport
            .set_relay_config(udp_addr, udp_token);
        true
    }

    async fn sync_endpoint_relay_policy(&self) {
        let policy_gen = self.relay_policy_gen.fetch_add(1, Ordering::AcqRel) + 1;
        let saved_opt = self
            .saved_record
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let target_map = match self.resolve_effective_relay_map_for(saved_opt.as_ref()) {
            Ok((m, _)) => m,
            Err(err) => {
                warn!("failed resolving mobile endpoint relay map: {err}");
                return;
            }
        };
        if !self
            .sync_local_transport_policy_if_current(saved_opt.as_ref(), policy_gen)
            .await
        {
            return;
        }

        let ep_opt = {
            let guard = self.node.lock().await;
            guard.as_ref().map(|n| n.endpoint.clone())
        };
        if self.relay_policy_gen.load(Ordering::Acquire) != policy_gen {
            return;
        }
        if let Some(ep) = ep_opt {
            let mut map_guard = self.endpoint_relay_map.lock().await;
            if self.relay_policy_gen.load(Ordering::Acquire) != policy_gen {
                return;
            }
            apply_endpoint_relay_map(&ep, &map_guard, &target_map).await;
            *map_guard = target_map;
        }
    }

    async fn ensure_persistent_endpoint(self: &Arc<Self>) -> Result<Endpoint, ClientError> {
        {
            let guard = self.node.lock().await;
            if self.manual_disconnect.load(Ordering::Acquire) {
                return Err(ClientError::InvalidState("client disconnected".into()));
            }
            if let Some(ref existing) = *guard {
                return Ok(existing.endpoint.clone());
            }
        }

        // Resolve async UDP relay DNS outside `self.node` so concurrent disconnect /
        // network_change / policy updates are never blocked on DNS resolution.
        let policy_gen = self.relay_policy_gen.fetch_add(1, Ordering::AcqRel) + 1;
        let saved_opt = self
            .saved_record
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let _ = self.resolve_effective_relay_map_for(saved_opt.as_ref())?;
        self.sync_local_transport_policy_if_current(saved_opt.as_ref(), policy_gen)
            .await;

        let mut guard = self.node.lock().await;
        if self.manual_disconnect.load(Ordering::Acquire) {
            return Err(ClientError::InvalidState("client disconnected".into()));
        }
        if let Some(ref existing) = *guard {
            return Ok(existing.endpoint.clone());
        }
        let latest_saved = self
            .saved_record
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let (init_map, loopback_only) =
            self.resolve_effective_relay_map_for(latest_saved.as_ref())?;
        let relay_mode = RelayMode::Custom(init_map.clone());

        let mut custom_transports: Vec<Arc<dyn CustomTransport>> = Vec::new();
        if !self.clear_ip_transports {
            #[cfg(target_os = "android")]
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

        *self.endpoint_relay_map.lock().await = init_map;
        info!(
            device_code = %self.current_device_code(),
            endpoint_id = %endpoint.id(),
            "mobile persistent LTP v2 endpoint & router active"
        );
        let ep_clone = endpoint.clone();
        *guard = Some(PersistentNode { endpoint, router });
        Ok(ep_clone)
    }

    async fn reset_persistent_endpoint(&self) {
        let old = self.node.lock().await.take();
        if let Some(node) = old {
            let _ = node.router.shutdown().await;
            node.endpoint.close().await;
        }
    }

    /// Rebuilds the persistent endpoint from scratch under `ForceRelay` so `iroh`'s append-only
    /// `RemoteStateActor` drops any cached direct/LAN IP paths from unpaired presence or prior
    /// `Auto` sessions, then ensures `LUMAUDP2` registration is warm before redialing.
    async fn prepare_clean_force_relay_endpoint(self: &Arc<Self>) {
        self.reset_persistent_endpoint().await;
        if self.ensure_persistent_endpoint().await.is_ok()
            && self.udp_relay_transport.relay_addr().is_some()
        {
            for _ in 0..35 {
                if self.udp_relay_transport.is_connected() {
                    break;
                }
                self.udp_relay_transport.refresh_registration();
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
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

    fn build_dial_addr(&self, host_id: EndpointId, base_addrs: &[SocketAddr]) -> EndpointAddr {
        self.build_dial_addr_with_mode(host_id, base_addrs, false)
    }

    fn build_dial_addr_with_mode(
        &self,
        host_id: EndpointId,
        base_addrs: &[SocketAddr],
        prefer_udp_relay: bool,
    ) -> EndpointAddr {
        let mut merged = EndpointAddr::new(host_id);
        let saved_opt = self
            .saved_record
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let force_relay = saved_opt
            .as_ref()
            .is_some_and(|r| r.policy.routing_mode == LumaRoutingMode::ForceRelay);

        if !force_relay && !prefer_udp_relay && !self.clear_ip_transports {
            let lan_guard = self.lan_addrs.lock().unwrap_or_else(|e| e.into_inner());
            let mut fresh_addrs: Vec<SocketAddr> = Vec::new();
            let mut fresh_ips: Vec<IpAddr> = Vec::new();
            let host_hex = host_id.to_string();
            let host_code = encode_endpoint_id(&host_id);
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

            let use_lumalan0 = cfg!(target_os = "android") && current_lan_network_handle() != 0;
            for &sa in base_addrs {
                if !fresh_ips.contains(&sa.ip()) {
                    merged.addrs.insert(TransportAddr::Ip(sa));
                    if use_lumalan0 && is_lan_ip_with_local_prefixes(sa.ip(), &[]) {
                        merged
                            .addrs
                            .insert(TransportAddr::Custom(encode_lumalan0_addr(sa, 0)));
                    }
                }
            }
            for sa in fresh_addrs {
                merged.addrs.insert(TransportAddr::Ip(sa));
                if use_lumalan0 && is_lan_ip_with_local_prefixes(sa.ip(), &[]) {
                    merged
                        .addrs
                        .insert(TransportAddr::Custom(encode_lumalan0_addr(sa, 0)));
                }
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

        match saved_opt
            .as_ref()
            .map(|r| (r.policy.iroh_relay_mode, &r.policy.custom_iroh_relay_urls))
        {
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
                    .test_opts
                    .iroh_relay_url
                    .trim()
                    .eq_ignore_ascii_case("disabled")
                {
                    let rurl_str = if self.test_opts.iroh_relay_url.trim().is_empty() {
                        default_iroh_relay_url()
                    } else {
                        self.test_opts.iroh_relay_url.trim().to_string()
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

    fn stop_device_code_acquire_supervisor(&self) {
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

    fn clear_active_conn_if_gen(&self, conn_gen: u64) {
        let cleared = {
            let mut active_guard = self.active_conn.lock().unwrap_or_else(|e| e.into_inner());
            if active_guard
                .as_ref()
                .is_some_and(|a| a.conn_gen == conn_gen)
            {
                let old = active_guard.take();
                self.ingest.set_ctrl_sender(None);
                old
            } else {
                None
            }
        };
        if let Some(mut old) = cleared {
            old.shutdown.cancel();
            let my_id = tokio::task::try_id();
            for t in old.tasks.drain(..) {
                if my_id != Some(t.id()) {
                    t.abort();
                }
            }
        }
    }

    fn teardown_session_only_sync(&self, close_reason: &[u8]) {
        let prev = {
            let mut active_guard = self.active_conn.lock().unwrap_or_else(|e| e.into_inner());
            let prev = active_guard.take();
            self.ingest.set_ctrl_sender(None);
            self.connected.store(false, Ordering::Release);
            self.active_session_gen.store(0, Ordering::Release);
            prev
        };
        if let Some(handles) = prev {
            close_connection_handles_sync(handles, close_reason);
        }
    }

    fn can_cellular_fast_failover(&self) -> bool {
        let now_us = (clock_mono_us().max(0) as u64).max(1);
        let prev = self.last_cellular_failover_mono_us.load(Ordering::Acquire);
        if prev != 0 && now_us.saturating_sub(prev) < CELLULAR_FAILOVER_COOLDOWN_US {
            return false;
        }
        self.connected.load(Ordering::Acquire)
            && !self.manual_disconnect.load(Ordering::Acquire)
            && self.udp_relay_transport.cellular_bind_target() > 0
            && self.udp_relay_transport.relay_addr().is_some()
            && LinkPathKind::from_u8(self.path_kind.load(Ordering::Acquire))
                != LinkPathKind::UdpRelay
            && self
                .saved_record
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .is_some()
    }

    /// Fast-switches off a stalled or lost non-`UdpRelay` connection onto the pre-warmed 5G
    /// `LUMAUDP2` transport. Closes the dead connection first so `iroh 1.7.0`'s `RemoteStateActor`
    /// clears `selected_path = None` and routes the replacement QUIC Initial directly over 5G.
    fn signal_reconnect_trigger(self: &Arc<Self>, clear_penalty: bool, spawn_if_idle: bool) {
        if clear_penalty {
            self.short_session_backoff_ms.store(0, Ordering::Release);
        }
        self.reconnect_trigger_gen.fetch_add(1, Ordering::AcqRel);
        if spawn_if_idle {
            spawn_reconnect_supervisor(Arc::clone(self));
        }
        self.lan_notify.notify_waiters();
    }

    fn maybe_trigger_cellular_fast_failover(self: &Arc<Self>, reason: &'static str) -> bool {
        if !self.can_cellular_fast_failover() {
            return false;
        }
        let now_us = (clock_mono_us().max(0) as u64).max(1);
        let prev = self.last_cellular_failover_mono_us.load(Ordering::Acquire);
        if prev != 0 && now_us.saturating_sub(prev) < CELLULAR_FAILOVER_COOLDOWN_US {
            return false;
        }
        if self
            .last_cellular_failover_mono_us
            .compare_exchange(prev, now_us, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return false;
        }
        info!(
            reason,
            "triggering fast 5G LUMAUDP2 failover (replacing stalled non-UDP-relay connection)"
        );
        if !self.udp_relay_transport.is_connected() {
            self.udp_relay_transport.refresh_registration();
        }
        self.short_session_backoff_ms.store(0, Ordering::Release);
        self.prefer_udp_relay_once.store(true, Ordering::Release);
        self.teardown_session_only_sync(b"cellular_failover");
        let s = Arc::clone(self);
        self.rt_handle.spawn(async move {
            // Brief yield lets iroh RemoteStateActor observe OnClosed and clear selected_path.
            tokio::time::sleep(Duration::from_millis(10)).await;
            s.signal_reconnect_trigger(true, true);
        });
        true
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
            let paired_path = shared.paired_host_path();
            save_pairing(&paired_path, &rec).map_err(|e| e.to_string())?;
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
                    let _ = std::fs::remove_file(&paired_path);
                }
                return Ok(false);
            }
            *saved_guard = Some(rec);
            Ok(true)
        })
        .await
        .map_err(|e| format!("spawn_blocking persist_pairing_record: {e}"))?
    }

    async fn rollback_pairing_record_async(self: &Arc<Self>, host_id: EndpointId) {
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
                let _ = std::fs::remove_file(shared.paired_host_path());
            }
        })
        .await;
    }

    async fn reconcile_and_save_pairing(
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

    fn emit_connection_changed(&self, state: MobileConnState, bound_host_id: &str) {
        self.listener.on_event(MobileEvent::ConnectionChanged {
            state,
            bound_host_id: bound_host_id.to_string(),
            path_kind: LinkPathKind::from_u8(self.path_kind.load(Ordering::Acquire)),
            srtt_us: self.srtt_us.load(Ordering::Acquire),
        });
    }

    fn next_telemetry_snapshot(&self) -> TelemetrySnapshot {
        let (actual_fps_x10, bitrate_bps, ram_buffer_bytes, unacked_frames) =
            self.ingest.telemetry_fields();
        TelemetrySnapshot {
            actual_fps_x10,
            bitrate_bps,
            ram_buffer_bytes,
            unacked_frames,
            srtt_us: self.srtt_us.load(Ordering::Acquire),
            path_kind: LinkPathKind::from_u8(self.path_kind.load(Ordering::Acquire)),
        }
    }

    fn next_peer_telemetry(&self) -> PeerTelemetry {
        let (actual_fps_x10, bitrate_bps, _, _) = self.ingest.telemetry_fields();
        let health = *self.health.lock().unwrap_or_else(|e| e.into_inner());
        PeerTelemetry {
            actual_fps_x10,
            bitrate_bps,
            network_kind: MobileNetworkKind::from_u8(self.network_kind.load(Ordering::Acquire)),
            battery_percent: health.battery_percent,
            bluetooth_audio: health.bluetooth_audio,
            thermal_state: health.thermal_state,
            camera_health: health.camera_health,
        }
    }
}

#[cfg_attr(feature = "mobile", derive(uniffi::Object))]
pub struct LumaMobileClient {
    shared: Arc<SessionShared>,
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
        set_global_lan_network_handle(handle);
        self.shared.lan_transport.notify_network_change();
        self.shared.lan_notify.notify_waiters();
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
        if !parsed.is_empty() {
            self.shared
                .lan_addrs
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(host_endpoint_id.clone(), parsed);
            let should_upgrade_mbb = {
                let saved_guard = self
                    .shared
                    .saved_record
                    .read()
                    .unwrap_or_else(|e| e.into_inner());
                saved_guard.as_ref().is_some_and(|rec| {
                    rec.policy.routing_mode != LumaRoutingMode::ForceRelay
                        && lan_key_matches_host(
                            &host_endpoint_id,
                            &rec.host_endpoint_id.to_string(),
                            &encode_endpoint_id(&rec.host_endpoint_id),
                        )
                })
            };
            if should_upgrade_mbb && !self.shared.version_mismatch_paused.load(Ordering::Acquire) {
                let cur_pk = LinkPathKind::from_u8(self.shared.path_kind.load(Ordering::Acquire));
                let need_mbb = cur_pk != LinkPathKind::Lan;
                if need_mbb {
                    self.shared.mbb_requested.store(true, Ordering::Release);
                }
                self.shared.signal_reconnect_trigger(true, need_mbb);
            } else {
                self.shared.lan_notify.notify_waiters();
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
            let ep_opt = { shared.node.lock().await.as_ref().map(|n| n.endpoint.clone()) };
            if let Some(ep) = ep_opt {
                ep.network_change().await;
            }
            shared.lan_transport.notify_network_change();
            shared.udp_relay_transport.notify_network_change();
            if clear_lan_addrs {
                let _ = shared.maybe_trigger_cellular_fast_failover("lan_lost");
            }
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
        mut test_opts: MobileTestOptions,
        listener: Box<dyn MobileEventListener>,
    ) -> Result<Arc<Self>, ClientError> {
        let storage_trimmed = config.storage_dir.trim();
        if storage_trimmed.is_empty() {
            return Err(ClientError::InvalidConfig(
                "storage_dir must not be empty".to_string(),
            ));
        }
        let storage_dir = PathBuf::from(storage_trimmed);
        std::fs::create_dir_all(&storage_dir)
            .map_err(|e| ClientError::Io(format!("create storage_dir '{}': {e}", storage_dir.display())))?;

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

        let extra_custom_transports = std::mem::take(&mut test_opts.extra_custom_transports);
        let clear_ip_transports = test_opts.clear_ip_transports;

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
            version_mismatch_paused: AtomicBool::new(false),
            reconnect_seq: AtomicU64::new(0),
            short_session_backoff_ms: AtomicU64::new(0),
            next_session_gen: AtomicU64::new(1),
            active_session_gen: AtomicU64::new(0),
            saved_record: RwLock::new(saved_record),
            pairing_io_lock: Mutex::new(()),
            node: tokio::sync::Mutex::new(None),
            endpoint_relay_map: tokio::sync::Mutex::new(RelayMap::empty()),
            relay_policy_gen: AtomicU64::new(0),
            active_conn: Mutex::new(None),
            reconnect_task: Mutex::new(None),
            presence_task: Mutex::new(None),
            acquire_task: Mutex::new(None),
            mbb_requested: AtomicBool::new(false),
            prefer_udp_relay_once: AtomicBool::new(false),
            last_cellular_failover_mono_us: AtomicU64::new(0),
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
        self.rt()
            .block_on(async { self.shared.node.lock().await.as_ref().map(|n| n.endpoint.addr()) })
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

    let (mut ctrl_recv, status, host_ver) = accept_ctrl_uni(&conn, Duration::from_secs(6)).await?;

    if status != CtrlStreamStatus::Ok {
        conn.close(1u32.into(), b"unexpected_ctrl_status");
        return Ok(());
    }
    if host_ver != LTP_PROTOCOL_VERSION {
        let reason =
            format_protocol_version_mismatch("手机", LTP_PROTOCOL_VERSION, "电脑", host_ver);
        shared
            .listener
            .on_event(MobileEvent::ProtocolVersionMismatch { reason });
        reject_ctrl_uni(
            &conn,
            CtrlStreamStatus::VersionMismatch,
            1,
            b"protocol_version_mismatch",
        )
        .await;
        return Ok(());
    }

    let Some(first_msg) = tokio::time::timeout(
        Duration::from_secs(6),
        read_ctrl_msg::<_, HostMsg>(&mut ctrl_recv),
    )
    .await
    .map_err(|_| "incoming first HostMsg timeout".to_string())?
    .map_err(|e| e.to_string())?
    else {
        return Ok(());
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

fn spawn_device_code_acquire_supervisor(shared: Arc<SessionShared>) {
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

fn handle_wake_knock(s: &Arc<SessionShared>, host_id: EndpointId) {
    let now_us = (clock_mono_us().max(0) as u64).max(1);
    let _ = handle_wake_knock_at(s, host_id, now_us);
}

fn handle_wake_knock_at(s: &Arc<SessionShared>, host_id: EndpointId, now_us: u64) -> bool {
    if s.manual_disconnect.load(Ordering::Acquire)
        || s.version_mismatch_paused.load(Ordering::Acquire)
        || s.connected.load(Ordering::Acquire)
    {
        return false;
    }
    let matches_saved = s
        .saved_record
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .is_some_and(|rec| rec.host_endpoint_id == host_id);
    if !matches_saved {
        return false;
    }
    let prev = s.last_wake_knock_mono_us.load(Ordering::Acquire);
    if prev != 0 && now_us.saturating_sub(prev) < WAKE_KNOCK_CLIENT_COOLDOWN_US {
        return false;
    }
    if s.last_wake_knock_mono_us
        .compare_exchange(prev, now_us, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return false;
    }
    info!(
        host_id = %encode_endpoint_id(&host_id),
        "received authenticated LUMAUDP2 wake knock; dialing host immediately"
    );
    s.signal_reconnect_trigger(true, true);
    true
}

fn spawn_reconnect_supervisor(shared: Arc<SessionShared>) {
    if shared.version_mismatch_paused.load(Ordering::Acquire) {
        return;
    }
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
        let stage1_window = s
            .test_opts
            .reconnect_stage1_window
            .unwrap_or(RECONNECT_STAGE1_WINDOW);
        let stage2_cadence = s
            .test_opts
            .reconnect_stage2_cadence
            .unwrap_or(RECONNECT_STAGE2_CADENCE);
        let mut backoff = RECONNECT_INITIAL_BACKOFF;
        let mut reconnecting_emitted = false;
        let mut disconnected_since_us = clock_mono_us().max(0) as u64;
        let mut stage2_tick = 0u64;
        let mut consecutive_freeze_retries = 0u8;
        let mut seen_trigger_gen = s.reconnect_trigger_gen.load(Ordering::Acquire);
        let mut force_dial_once = true;
        loop {
            if s.manual_disconnect.load(Ordering::Acquire)
                || s.version_mismatch_paused.load(Ordering::Acquire)
            {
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
                                // Only break penalty wait on manual disconnect or explicit clear
                                // (e.g., Wake-on-Relay knock, connect_saved_host, LAN MBB).
                                if s.manual_disconnect.load(Ordering::Acquire)
                                    || s.short_session_backoff_ms.load(Ordering::Acquire) == 0
                                {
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

            // Consume external reconnect triggers at a single point after any penalty wait so
            // stage reset and forced immediate dial stay strictly atomic.
            let cur_trigger_gen = s.reconnect_trigger_gen.load(Ordering::Acquire);
            let trigger_reset = cur_trigger_gen != seen_trigger_gen;
            if trigger_reset {
                seen_trigger_gen = cur_trigger_gen;
                disconnected_since_us = clock_mono_us().max(0) as u64;
                stage2_tick = 0;
                consecutive_freeze_retries = 0;
                backoff = RECONNECT_INITIAL_BACKOFF;
            }

            let ep = match s.ensure_persistent_endpoint().await {
                Ok(ep) => ep,
                Err(err) => {
                    warn!("reconnect supervisor failed ensuring persistent endpoint: {err}");
                    let wait = backoff;
                    backoff = (backoff * 2).min(RECONNECT_STAGE1_MAX_BACKOFF);
                    tokio::select! {
                        _ = s.connected_notify.notified() => continue,
                        _ = s.lan_notify.notified() => continue,
                        _ = tokio::time::sleep(wait) => continue,
                    }
                }
            };
            s.udp_relay_transport.refresh_registration();

            let forced_dial = mbb_wanted || trigger_reset || std::mem::take(&mut force_dial_once);
            let now_us = clock_mono_us().max(0) as u64;
            let disconnected_for = Duration::from_micros(now_us.saturating_sub(disconnected_since_us));
            if !forced_dial && disconnected_for >= stage1_window {
                stage2_tick = stage2_tick.wrapping_add(1);
            }
            let action = plan_reconnect_cycle(disconnected_for, stage1_window, stage2_tick, forced_dial);

            match action {
                ReconnectCycleAction::KeepaliveOnly => {
                    debug!(
                        stage2_tick,
                        disconnected_secs = disconnected_for.as_secs(),
                        "mobile Stage 2 cellular RRC_IDLE keepalive-only tick (LUMAUDP2 refreshed)"
                    );
                    consecutive_freeze_retries = 0;
                }
                ReconnectCycleAction::Dial { timeout: dial_timeout } => {
                    let prefer_udp_relay = s.prefer_udp_relay_once.swap(false, Ordering::AcqRel);
                    let dial_addr = s.build_dial_addr_with_mode(
                        saved.host_endpoint_id,
                        &saved.host_addrs,
                        prefer_udp_relay,
                    );
                    let attempt_started_us = clock_mono_us().max(0) as u64;
                    match tokio::time::timeout(dial_timeout, ep.connect(dial_addr, ALPN_LTP_V2))
                        .await
                    {
                        Ok(Ok(conn)) => {
                            consecutive_freeze_retries = 0;
                            if conn.remote_id() != saved.host_endpoint_id {
                                conn.close(401u32.into(), b"host_id_mismatch");
                            } else {
                                match perform_hello_and_activate(
                                    Arc::clone(&s),
                                    ep,
                                    conn,
                                    saved.clone(),
                                )
                                .await
                                {
                                    Ok(()) => {
                                        seen_trigger_gen =
                                            s.reconnect_trigger_gen.load(Ordering::Acquire);
                                        backoff = RECONNECT_INITIAL_BACKOFF;
                                        reconnecting_emitted = false;
                                        disconnected_since_us = clock_mono_us().max(0) as u64;
                                        stage2_tick = 0;
                                        continue;
                                    }
                                    Err(HelloError::UntrustedHost) => {
                                        apply_remote_unpair(&s, false);
                                        break;
                                    }
                                    Err(HelloError::VersionMismatch {
                                        mobile_version,
                                        host_version,
                                    }) => {
                                        apply_protocol_version_mismatch(
                                            &s,
                                            &saved,
                                            mobile_version,
                                            host_version,
                                        );
                                        break;
                                    }
                                    Err(HelloError::Transient(err)) => {
                                        debug!("mobile Hello/MBB attempt failed: {err}");
                                    }
                                }
                            }
                        }
                        Ok(Err(err)) => {
                            consecutive_freeze_retries = 0;
                            debug!("mobile dial ALPN_LTP_V2 failed: {err}");
                        }
                        Err(_) => {
                            let elapsed = Duration::from_micros(
                                (clock_mono_us().max(0) as u64).saturating_sub(attempt_started_us),
                            );
                            if is_freeze_overshoot(elapsed, dial_timeout, FREEZE_DIAL_OVERSHOOT_MARGIN)
                                && consecutive_freeze_retries == 0
                            {
                                consecutive_freeze_retries = 1;
                                info!(
                                    elapsed_ms = elapsed.as_millis() as u64,
                                    dial_timeout_ms = dial_timeout.as_millis() as u64,
                                    "mobile dial timed out across OS freeze; retrying immediately in thaw window"
                                );
                                force_dial_once = true;
                                continue;
                            }
                            consecutive_freeze_retries = 0;
                            debug!("mobile dial ALPN_LTP_V2 timed out");
                        }
                    }
                }
            }

            if !s.connected.load(Ordering::Acquire) && !reconnecting_emitted {
                reconnecting_emitted = true;
                s.path_kind
                    .store(LinkPathKind::Disconnected.to_u8(), Ordering::Release);
                let bound_host_id = encode_endpoint_id(&saved.host_endpoint_id);
                s.emit_connection_changed(MobileConnState::Reconnecting, &bound_host_id);
            }

            if s.reconnect_trigger_gen.load(Ordering::Acquire) != seen_trigger_gen {
                continue;
            }

            let now_after_us = clock_mono_us().max(0) as u64;
            let disconnected_after =
                Duration::from_micros(now_after_us.saturating_sub(disconnected_since_us));
            let (base_wait, next_backoff) =
                next_reconnect_sleep(disconnected_after, stage1_window, stage2_cadence, backoff);
            let wait = jitter_duration(base_wait);
            backoff = next_backoff;

            let sleep_started_us = clock_mono_us().max(0) as u64;
            let woke_by_notify = tokio::select! {
                _ = s.lan_notify.notified() => true,
                _ = tokio::time::sleep(wait) => false,
            };
            if woke_by_notify {
                backoff = RECONNECT_INITIAL_BACKOFF;
                consecutive_freeze_retries = 0;
            } else {
                let slept = Duration::from_micros(
                    (clock_mono_us().max(0) as u64).saturating_sub(sleep_started_us),
                );
                if is_freeze_overshoot(slept, wait, FREEZE_SLEEP_OVERSHOOT_MARGIN) {
                    debug!(
                        slept_ms = slept.as_millis() as u64,
                        expected_ms = wait.as_millis() as u64,
                        "reconnect sleep overshot due to OS freeze/doze; refreshing & dialing now"
                    );
                    force_dial_once = true;
                }
            }
        }
        let mut g = s.reconnect_task.lock().unwrap_or_else(|e| e.into_inner());
        if g.as_ref().is_some_and(|(seq, _)| *seq == my_seq) {
            *g = None;
        }
    });
    *guard = Some((my_seq, task));
}

enum HelloError {
    UntrustedHost,
    VersionMismatch {
        mobile_version: u16,
        host_version: u16,
    },
    Transient(String),
}

async fn perform_hello_and_activate(
    shared: Arc<SessionShared>,
    ep: Endpoint,
    conn: Connection,
    saved: SavedPairingRecord,
) -> Result<(), HelloError> {
    let mut ctrl_send = tokio::time::timeout(
        Duration::from_secs(4),
        open_ctrl_uni(&conn, CtrlStreamStatus::Ok),
    )
    .await
    .map_err(|_| HelloError::Transient("open_uni Hello timeout".to_string()))?
    .map_err(HelloError::Transient)?;

    let spooled_epochs = shared.spool.summaries();
    let device_code = {
        let cur = shared.current_device_code();
        if cur.is_empty() {
            saved.device_code.clone()
        } else {
            cur
        }
    };
    let hello = ClientMsg::Hello {
        device_code,
        spooled_epochs,
    };
    write_ctrl_msg(&mut ctrl_send, &hello)
        .await
        .map_err(HelloError::Transient)?;

    let (mut ctrl_recv, status, host_ver) = accept_ctrl_uni(&conn, Duration::from_secs(6))
        .await
        .map_err(HelloError::Transient)?;

    if status == CtrlStreamStatus::VersionMismatch || host_ver != LTP_PROTOCOL_VERSION {
        conn.close(1u32.into(), b"protocol_version_mismatch");
        return Err(HelloError::VersionMismatch {
            mobile_version: LTP_PROTOCOL_VERSION,
            host_version: host_ver,
        });
    }
    if status == CtrlStreamStatus::UntrustedPeer {
        conn.close(401u32.into(), b"untrusted_host");
        return Err(HelloError::UntrustedHost);
    }

    let Some(ack) = tokio::time::timeout(
        Duration::from_secs(6),
        read_ctrl_msg::<_, HostMsg>(&mut ctrl_recv),
    )
    .await
    .map_err(|_| HelloError::Transient("read HelloAck timeout".to_string()))?
    .map_err(|e| HelloError::Transient(e.to_string()))?
    else {
        return Err(HelloError::Transient("closed before HelloAck".into()));
    };

    let HostMsg::HelloAck {
        host_utc_us,
        policy,
    } = ack
    else {
        conn.close(1u32.into(), b"expected_hello_ack");
        return Err(HelloError::Transient("expected HostMsg::HelloAck".into()));
    };

    if !shared.connected.load(Ordering::Acquire) {
        shared.clock.reset_filter();
    }
    shared.clock.seed_from_host_utc(host_utc_us);
    if !shared.clock.is_synchronized() {
        let sync_deadline = tokio::time::Instant::now() + Duration::from_millis(180);
        let mut retry_tick = tokio::time::interval(Duration::from_millis(60));
        while tokio::time::Instant::now() < sync_deadline && !shared.clock.is_synchronized() {
            tokio::select! {
                _ = retry_tick.tick() => {
                    let ping = ClockPing {
                        t1_mono_us: clock_mono_us(),
                    };
                    let _ = conn.send_datagram(Bytes::copy_from_slice(&ping.encode()));
                }
                res = tokio::time::timeout_at(sync_deadline, conn.read_datagram()) => {
                    match res {
                        Ok(Ok(dgram)) => {
                            let t4 = clock_mono_us();
                            if dgram.len() == CLOCK_PONG_LEN
                                && let Some(pong) = ClockPong::decode(&dgram)
                            {
                                shared.clock.update_sample(&pong, t4);
                            }
                        }
                        _ => break,
                    }
                }
            }
        }
    }
    let updated = shared
        .reconcile_and_save_pairing(saved, policy, &conn)
        .await
        .ok_or_else(|| HelloError::Transient("pairing cleared during handshake".to_string()))?;

    let caps_opt = shared
        .last_capabilities
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    if let Some(caps) = caps_opt {
        let _ = write_ctrl_msg(&mut ctrl_send, &ClientMsg::Capabilities(caps)).await;
    }

    activate_ltp_v2_session(shared, ep, conn, ctrl_send, ctrl_recv, updated)
        .map_err(HelloError::Transient)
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

fn activate_ltp_v2_session(
    shared: Arc<SessionShared>,
    ep: Endpoint,
    conn: Connection,
    mut ctrl_send: SendStream,
    mut ctrl_recv: RecvStream,
    saved: SavedPairingRecord,
) -> Result<(), String> {
    let (pk, srtt) = inspect_connection_path(&conn, Some(&ep));

    // Atomically validate pairing/disconnect state, allocate `conn_gen`, install `ctrl_sender`,
    // and swap `active_conn` under one lock so an exiting old `reader_task` can never clear the
    // new connection's `ctrl_sender`.
    let old_opt = {
        let mut active_guard = shared.active_conn.lock().unwrap_or_else(|e| e.into_inner());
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
        let (ctrl_tx, mut ctrl_rx) = mpsc::unbounded_channel::<ClientMsg>();

        shared.spool.reset_backfill_cursors_to_ack();
        shared.ingest.set_ctrl_sender(Some(ctrl_tx.clone()));
        shared.active_session_gen.store(conn_gen, Ordering::Release);
        shared
            .version_mismatch_paused
            .store(false, Ordering::Release);
        shared.connected.store(true, Ordering::Release);
        shared.path_kind.store(pk.to_u8(), Ordering::Release);
        shared.srtt_us.store(srtt, Ordering::Release);
        shared.connected_notify.notify_waiters();

        let established_at = Instant::now();
        let last_inbound_mono_ms =
            Arc::new(AtomicU64::new((clock_mono_us() / 1000).max(0) as u64));

        // Task 1: Control Writer (`PRIO_CONTROL = 30`)
        let writer_task = {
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
            })
        };

        // Task 2: Control Reader + Watchdog
        let bound_host_id = encode_endpoint_id(&saved.host_endpoint_id);
        let reader_task = {
            let s = Arc::clone(&shared);
            let tok = shutdown.clone();
            let c = conn.clone();
            let inbound_ms = Arc::clone(&last_inbound_mono_ms);
            let host_id = bound_host_id.clone();
            tokio::spawn(async move {
                let mut wire_err = false;
                let mut watchdog = tokio::time::interval(WATCHDOG_TICK_INTERVAL);
                watchdog.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                let mut last_tick_ms = (clock_mono_us() / 1000).max(0) as u64;
                let mut freeze_grace_used = false;
                loop {
                    tokio::select! {
                        biased;
                        _ = tok.cancelled() => break,
                        res = read_ctrl_msg::<_, HostMsg>(&mut ctrl_recv) => match res {
                            Ok(Some(msg)) => {
                                let now_ms = (clock_mono_us() / 1000).max(0) as u64;
                                inbound_ms.store(now_ms, Ordering::Release);
                                freeze_grace_used = false;
                                handle_host_ctrl_msg(&s, msg).await;
                            }
                            Ok(None) => break,
                            Err(err) => {
                                wire_err = err.is_wire_format();
                                debug!("mobile ctrl read error: {err}");
                                break;
                            }
                        },
                        _ = watchdog.tick() => {
                            let now_ms = (clock_mono_us() / 1000).max(0) as u64;
                            let prev = inbound_ms.load(Ordering::Acquire);
                            let decision = evaluate_inbound_watchdog(
                                now_ms,
                                last_tick_ms,
                                prev,
                                freeze_grace_used,
                            );
                            last_tick_ms = now_ms;
                            match decision {
                                WatchdogDecision::Healthy => {}
                                WatchdogDecision::GrantFreezeGrace { new_inbound_floor_ms } => {
                                    freeze_grace_used = true;
                                    inbound_ms.store(new_inbound_floor_ms, Ordering::Release);
                                    info!(
                                        silence_ms = now_ms.saturating_sub(prev),
                                        grace_ms = WATCHDOG_FREEZE_GRACE_MS,
                                        "mobile inbound watchdog detected OS freeze recovery; granting grace window"
                                    );
                                }
                                WatchdogDecision::TimedOut => {
                                    warn!("mobile inbound control silence watchdog fired");
                                    break;
                                }
                            }
                        }
                    }
                }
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
                    let (_, next_bo) =
                        next_ctrl_reconnect_delay(prev_bo, established_at.elapsed(), wire_err);
                    s.short_session_backoff_ms.store(next_bo, Ordering::Release);
                    if s.saved_record
                        .read()
                        .unwrap_or_else(|e| e.into_inner())
                        .is_some()
                        && !s.manual_disconnect.load(Ordering::Acquire)
                        && !s.version_mismatch_paused.load(Ordering::Acquire)
                    {
                        s.emit_connection_changed(MobileConnState::Reconnecting, &host_id);
                        spawn_reconnect_supervisor(Arc::clone(&s));
                    }
                }
            })
        };

        // Task 3: QUIC Datagram Clock Sync (`0x10 ClockPing` / `0x11 ClockPong`)
        // Fires a 6x50ms rapid lock burst on session start before settling into 1Hz steady-state.
        let clock_task = {
            let s = Arc::clone(&shared);
            let tok = shutdown.clone();
            let c = conn.clone();
            tokio::spawn(async move {
                let mut burst_left: u8 = 6;
                let next_ping = tokio::time::sleep(Duration::ZERO);
                tokio::pin!(next_ping);
                loop {
                    tokio::select! {
                        _ = tok.cancelled() => break,
                        _ = &mut next_ping => {
                            let ping = ClockPing {
                                t1_mono_us: clock_mono_us(),
                            };
                            let _ = c.send_datagram(Bytes::copy_from_slice(&ping.encode()));
                            let delay = if burst_left > 1 {
                                burst_left -= 1;
                                Duration::from_millis(50)
                            } else {
                                burst_left = 0;
                                Duration::from_secs(1)
                            };
                            next_ping.as_mut().reset(tokio::time::Instant::now() + delay);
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
            let host_id = bound_host_id.clone();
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
                                s.emit_connection_changed(MobileConnState::Connected, &host_id);
                            }
                            let snap = s.next_peer_telemetry();
                            let _ = tx.send(ClientMsg::Telemetry(snap));
                            reg_counter = reg_counter.wrapping_add(1);
                            let cellular_needs_warmup = s.udp_relay_transport.cellular_bind_target() > 0
                                && s.udp_relay_transport.relay_addr().is_some()
                                && !s.udp_relay_transport.is_connected();
                            if reg_counter.is_multiple_of(80)
                                || (cellular_needs_warmup && reg_counter.is_multiple_of(4))
                            {
                                s.udp_relay_transport.refresh_registration();
                            }
                        }
                    }
                }
            })
        };

        let new_handles = ActiveConnectionHandles {
            conn_gen,
            conn,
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
        active_guard.replace(new_handles)
    };

    let bound_host_id = encode_endpoint_id(&saved.host_endpoint_id);
    shared.emit_connection_changed(MobileConnState::Connected, &bound_host_id);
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
            if let Some(ref mut caps) = *shared
                .last_capabilities
                .lock()
                .unwrap_or_else(|e| e.into_inner())
            {
                caps.current_selection = sel.clone();
                caps.local_selection_override = false;
            }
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
        HostMsg::KeyframeRequest => {
            shared.ingest.request_keyframe();
        }
        HostMsg::ArchiveWatermark {
            epoch,
            contiguous_frames,
            complete,
        } => {
            shared
                .spool
                .update_watermark(epoch, contiguous_frames, complete);
            shared.ingest.sync_backfill_drain_state();
            shared.watermark_notify.notify_waiters();
        }
        HostMsg::ArchiveDrained { epoch } => {
            shared.spool.abandon_epoch(epoch);
            shared.ingest.sync_backfill_drain_state();
            shared.watermark_notify.notify_waiters();
        }
        HostMsg::UpdateTransportPolicy(policy) => {
            let saved_opt = shared
                .saved_record
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            if let Some(mut rec) = saved_opt {
                let prev_routing_mode = rec.policy.routing_mode;
                let prev_udp_relay_addr = rec.policy.udp_relay_addr.clone();
                let routing_mode = policy.routing_mode;
                rec.policy = policy;
                if let Ok(true) = shared.persist_pairing_record_async(rec.clone(), true).await {
                    shared.sync_endpoint_relay_policy().await;
                    spawn_device_code_acquire_supervisor(Arc::clone(shared));
                    let cur_pk = LinkPathKind::from_u8(shared.path_kind.load(Ordering::Acquire));
                    let udp_changed = prev_udp_relay_addr != rec.policy.udp_relay_addr;
                    if routing_mode == LumaRoutingMode::ForceRelay
                        && (prev_routing_mode != LumaRoutingMode::ForceRelay || udp_changed)
                        && (!matches!(cur_pk, LinkPathKind::UdpRelay | LinkPathKind::IrohRelay)
                            || udp_changed)
                    {
                        info!(
                            prev_path = ?cur_pk,
                            "switching active session to ForceRelay via clean relay redial"
                        );
                        shared.short_session_backoff_ms.store(0, Ordering::Release);
                        shared.stop_reconnect_supervisor();
                        shared.teardown_session_only_sync(b"routing_policy_change");
                        let s = Arc::clone(shared);
                        shared.rt_handle.spawn(async move {
                            s.prepare_clean_force_relay_endpoint().await;
                            s.signal_reconnect_trigger(true, true);
                        });
                    } else if routing_mode == LumaRoutingMode::Auto
                        && prev_routing_mode == LumaRoutingMode::ForceRelay
                        && cur_pk != LinkPathKind::Lan
                    {
                        info!(
                            prev_path = ?cur_pk,
                            "switching active session from ForceRelay to Auto via MBB upgrade"
                        );
                        shared.mbb_requested.store(true, Ordering::Release);
                        shared.signal_reconnect_trigger(true, true);
                    }
                }
            }
        }
        HostMsg::Unpair => {
            apply_remote_unpair(shared, true);
        }
        HostMsg::Heartbeat | HostMsg::BindRequest { .. } | HostMsg::HelloAck { .. } => {}
    }
}

type StoppedFuture = Pin<
    Box<
        dyn Future<Output = Result<Option<iroh::endpoint::VarInt>, iroh::endpoint::StoppedError>>
            + Send,
    >,
>;

struct InFlightLiveStream {
    sent_at: Instant,
    is_irap: bool,
    stream: SendStream,
    stopped: Option<StoppedFuture>,
}

fn reap_ready_in_flight(in_flight: &mut Vec<InFlightLiveStream>) -> usize {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut reaped = 0usize;
    let mut i = 0;
    while i < in_flight.len() {
        let is_done = match in_flight[i].stopped.as_mut() {
            Some(fut) => fut.as_mut().poll(&mut cx).is_ready(),
            None => in_flight[i].stream.priority().is_err(),
        };
        if is_done {
            in_flight.swap_remove(i);
            reaped += 1;
        } else {
            i += 1;
        }
    }
    reaped
}

async fn wait_any_in_flight_done(in_flight: &mut Vec<InFlightLiveStream>) -> usize {
    if in_flight.is_empty() {
        std::future::pending::<usize>().await
    } else {
        std::future::poll_fn(|cx| {
            let mut completed = 0usize;
            let mut i = 0;
            while i < in_flight.len() {
                let entry = &mut in_flight[i];
                if entry.stopped.is_none() && entry.stream.priority().is_err() {
                    in_flight.swap_remove(i);
                    completed += 1;
                    continue;
                }
                if entry.stopped.is_none() {
                    entry.stopped = Some(Box::pin(entry.stream.stopped()));
                }
                if entry
                    .stopped
                    .as_mut()
                    .expect("initialized stopped future")
                    .as_mut()
                    .poll(cx)
                    .is_ready()
                {
                    in_flight.swap_remove(i);
                    completed += 1;
                } else {
                    i += 1;
                }
            }
            if completed > 0 {
                Poll::Ready(completed)
            } else {
                Poll::Pending
            }
        })
        .await
    }
}

struct LiveSenderState {
    in_flight: Vec<InFlightLiveStream>,
    /// Tracks uninterrupted live stall start across 250ms P-frame stream resets so 600ms 5G
    /// failover fires deterministically on blackholed Wi-Fi links.
    stall_since: Option<Instant>,
    jump_to_next_irap: bool,
    last_abr_step_down: Instant,
    healthy_since: Option<Instant>,
    last_abr_step_up: Instant,
}

impl LiveSenderState {
    fn new() -> Self {
        let now = Instant::now();
        Self {
            in_flight: Vec::with_capacity(32),
            stall_since: None,
            jump_to_next_irap: false,
            last_abr_step_down: now - Duration::from_secs(10),
            healthy_since: None,
            last_abr_step_up: now,
        }
    }

    fn note_live_ack(&mut self, reaped: usize) {
        if reaped > 0 {
            self.stall_since = self.oldest_sent();
        }
    }

    fn note_work_started(&mut self, now: Instant) {
        self.stall_since.get_or_insert(now);
    }

    fn stall_elapsed(&self, now: Instant) -> Duration {
        self.stall_since
            .map(|t| now.saturating_duration_since(t))
            .unwrap_or(Duration::ZERO)
    }

    fn oldest_sent(&self) -> Option<Instant> {
        self.in_flight.iter().map(|e| e.sent_at).min()
    }

    fn oldest_non_irap_sent(&self) -> Option<Instant> {
        self.in_flight
            .iter()
            .filter(|e| !e.is_irap)
            .map(|e| e.sent_at)
            .min()
    }

    fn oldest_irap_sent(&self) -> Option<Instant> {
        self.in_flight
            .iter()
            .filter(|e| e.is_irap)
            .map(|e| e.sent_at)
            .min()
    }

    fn has_in_flight_irap(&self) -> bool {
        self.in_flight.iter().any(|e| e.is_irap)
    }

    fn has_stalled_stream(
        &self,
        now: Instant,
        non_irap_timeout: Duration,
        irap_timeout: Duration,
    ) -> bool {
        self.in_flight.iter().any(|e| {
            let limit = if e.is_irap {
                irap_timeout
            } else {
                non_irap_timeout
            };
            now.saturating_duration_since(e.sent_at) >= limit
        })
    }

    fn earliest_inflight_deadline(
        &self,
        non_irap_timeout: Duration,
        irap_timeout: Duration,
        can_failover: bool,
    ) -> Option<Instant> {
        let mut deadline: Option<Instant> = None;
        if let Some(t) = self.oldest_non_irap_sent() {
            let d = t + non_irap_timeout;
            deadline = Some(deadline.map_or(d, |cur| cur.min(d)));
        }
        if let Some(t) = self.oldest_irap_sent() {
            let d = t + irap_timeout;
            deadline = Some(deadline.map_or(d, |cur| cur.min(d)));
        }
        if can_failover
            && !self.in_flight.is_empty()
            && let Some(st) = self.stall_since
        {
            let d = st + CELLULAR_FAILOVER_STALL_TIMEOUT;
            deadline = Some(deadline.map_or(d, |cur| cur.min(d)));
        }
        deadline
    }

    fn next_stall_deadline(
        &self,
        op_started: Instant,
        op_is_irap: bool,
        non_irap_timeout: Duration,
        irap_timeout: Duration,
        can_failover: bool,
    ) -> Instant {
        let mut deadline = op_started + if op_is_irap { irap_timeout } else { non_irap_timeout };
        if let Some(d) = self.earliest_inflight_deadline(non_irap_timeout, irap_timeout, can_failover)
        {
            deadline = deadline.min(d);
        }
        if can_failover && let Some(st) = self.stall_since {
            deadline = deadline.min(st + CELLULAR_FAILOVER_STALL_TIMEOUT);
        }
        deadline
    }

    #[allow(clippy::too_many_arguments)]
    fn reset_stalled_streams(
        &mut self,
        shared: &SessionShared,
        active_send: Option<SendStream>,
        mode: u8,
        now: Instant,
        non_irap_timeout: Duration,
        irap_timeout: Duration,
    ) {
        self.healthy_since = None;
        if let Some(mut s) = active_send {
            let _ = s.reset(0u32.into());
        }
        // Protect in-flight IRAP keyframes up to `irap_timeout` so high-RTT / 4-6 Mbps links
        // never abort keyframes mid-flight and fall into a black-screen livelock.
        let mut idx = 0;
        while idx < self.in_flight.len() {
            let limit = if self.in_flight[idx].is_irap {
                irap_timeout
            } else {
                non_irap_timeout
            };
            if now.saturating_duration_since(self.in_flight[idx].sent_at) >= limit {
                let mut item = self.in_flight.swap_remove(idx);
                let _ = item.stream.reset(0u32.into());
            } else {
                idx += 1;
            }
        }
        if self.in_flight.is_empty() {
            self.stall_since = None;
        }
        shared.ingest.drop_stale_non_irap_live();
        if mode == MODE_LIVE {
            if now.saturating_duration_since(self.last_abr_step_down) >= LIVE_ABR_STALL_COOLDOWN {
                let _ = shared.ingest.step_down_live_bitrate(7, 10);
                self.last_abr_step_down = now;
            }
            if !self.has_in_flight_irap() {
                shared.ingest.request_keyframe();
            }
        } else if mode == MODE_RECORD {
            self.jump_to_next_irap = true;
        }
    }
}

enum LiveOpOutcome<T> {
    Ready(T),
    Stalled,
    Shutdown,
    Failover,
}

#[allow(clippy::too_many_arguments)]
async fn drive_live_stream_op<F, T>(
    shared: &Arc<SessionShared>,
    shutdown: &CancellationToken,
    state: &mut LiveSenderState,
    mode: u8,
    op_started: Instant,
    frame_is_irap: bool,
    non_irap_timeout: Duration,
    irap_timeout: Duration,
    failover_reason: &'static str,
    op: F,
) -> LiveOpOutcome<T>
where
    F: Future<Output = T>,
{
    let op_timeout = if frame_is_irap {
        irap_timeout
    } else {
        non_irap_timeout
    };
    tokio::pin!(op);
    let mut failover_checked = false;
    loop {
        let wake_at = state.next_stall_deadline(
            op_started,
            frame_is_irap,
            non_irap_timeout,
            irap_timeout,
            !failover_checked && shared.can_cellular_fast_failover(),
        );
        tokio::select! {
            _ = shutdown.cancelled() => return LiveOpOutcome::Shutdown,
            reaped = wait_any_in_flight_done(&mut state.in_flight) => {
                state.note_live_ack(reaped);
                continue;
            }
            _ = tokio::time::sleep_until(tokio::time::Instant::from_std(wake_at)) => {
                let tick_now = Instant::now();
                if !failover_checked
                    && state.stall_elapsed(tick_now) >= CELLULAR_FAILOVER_STALL_TIMEOUT
                {
                    failover_checked = true;
                    if shared.maybe_trigger_cellular_fast_failover(failover_reason) {
                        return LiveOpOutcome::Failover;
                    }
                }
                if tick_now.saturating_duration_since(op_started) >= op_timeout {
                    return LiveOpOutcome::Stalled;
                }
                if state.has_stalled_stream(tick_now, non_irap_timeout, irap_timeout) {
                    state.reset_stalled_streams(
                        shared,
                        None,
                        mode,
                        tick_now,
                        non_irap_timeout,
                        irap_timeout,
                    );
                }
            }
            res = &mut op => return LiveOpOutcome::Ready(res),
        }
    }
}

async fn sleep_until_opt(deadline: Option<Instant>) {
    match deadline {
        Some(t) => tokio::time::sleep_until(tokio::time::Instant::from_std(t)).await,
        None => std::future::pending::<()>().await,
    }
}

#[inline]
fn sample_live_conn_rtt_us(conn: &Connection, shared: &SessionShared) -> u64 {
    let paths = conn.paths();
    let live_rtt = paths
        .iter()
        .find(|p| p.is_selected())
        .or_else(|| paths.iter().next())
        .map(|p| p.rtt().as_micros() as u64)
        .unwrap_or(0);
    if live_rtt > 0 {
        live_rtt
    } else {
        shared.srtt_us.load(Ordering::Acquire)
    }
}

async fn run_live_sender_loop(
    shared: Arc<SessionShared>,
    conn: Connection,
    shutdown: CancellationToken,
) {
    const HDR_WIRE_LEN: usize = 1 + LTP_FRAME_HEADER_LEN;
    let mut state = LiveSenderState::new();
    let mut hdr_slab = bytes::BytesMut::with_capacity(4096);

    loop {
        if shutdown.is_cancelled() {
            break;
        }

        let reaped = reap_ready_in_flight(&mut state.in_flight);
        state.note_live_ack(reaped);

        let (mode, cur_bitrate, target_live_bitrate, nominal_fps) =
            shared.ingest.current_and_target_live_bitrate();
        let now = Instant::now();
        let (non_irap_timeout, irap_timeout) =
            compute_live_stall_timeouts(sample_live_conn_rtt_us(&conn, &shared));
        let oldest_age = state
            .oldest_sent()
            .map(|t| now.saturating_duration_since(t))
            .unwrap_or(Duration::ZERO);
        if state.stall_elapsed(now) >= CELLULAR_FAILOVER_STALL_TIMEOUT
            && shared.maybe_trigger_cellular_fast_failover("live_stall")
        {
            return;
        }
        let frame_interval_us = 1_000_000u64 / u64::from(nominal_fps.max(1));
        let skip_enh_thresh =
            Duration::from_micros(frame_interval_us * 2).max(Duration::from_millis(25));

        if state.has_stalled_stream(now, non_irap_timeout, irap_timeout) {
            state.reset_stalled_streams(
                &shared,
                None,
                mode,
                now,
                non_irap_timeout,
                irap_timeout,
            );
        } else if oldest_age > Duration::from_millis(120) {
            state.healthy_since = None;
            if mode == MODE_LIVE {
                if now.saturating_duration_since(state.last_abr_step_down)
                    >= LIVE_ABR_CONGESTION_COOLDOWN
                {
                    let _ = shared.ingest.step_down_live_bitrate(7, 10);
                    state.last_abr_step_down = now;
                }
            } else if mode == MODE_RECORD {
                // MODE_RECORD keeps full spool bitrate and jumps live preview cursor to next GOP IRAP.
                state.jump_to_next_irap = true;
            }
        }

        let Some(frame) = shared.ingest.pop_live_frame(state.jump_to_next_irap) else {
            let mut wake_deadline = state.earliest_inflight_deadline(
                non_irap_timeout,
                irap_timeout,
                shared.can_cellular_fast_failover(),
            );
            if mode == MODE_LIVE && oldest_age <= skip_enh_thresh && cur_bitrate < target_live_bitrate
            {
                let hs = *state.healthy_since.get_or_insert(now);
                let step_up_at =
                    (hs + Duration::from_secs(2)).max(state.last_abr_step_up + Duration::from_secs(2));
                if now >= step_up_at {
                    let _ = shared.ingest.step_up_live_bitrate(6, 5);
                    state.last_abr_step_up = now;
                } else {
                    wake_deadline = Some(wake_deadline.map_or(step_up_at, |cur| cur.min(step_up_at)));
                }
            }
            tokio::select! {
                _ = shutdown.cancelled() => break,
                reaped = wait_any_in_flight_done(&mut state.in_flight) => {
                    state.note_live_ack(reaped);
                    continue;
                }
                _ = shared.ingest.live_notify.notified() => continue,
                _ = sleep_until_opt(wake_deadline) => continue,
            }
        };

        let frame_is_irap = frame.header.is_irap();
        if frame_is_irap {
            state.jump_to_next_irap = false;
        }
        if oldest_age > skip_enh_thresh && frame.header.tid() > 0 {
            state.healthy_since = None;
            continue;
        }
        if oldest_age <= skip_enh_thresh {
            let hs = *state.healthy_since.get_or_insert(now);
            if mode == MODE_LIVE
                && cur_bitrate < target_live_bitrate
                && now.saturating_duration_since(hs) >= Duration::from_secs(2)
                && now.saturating_duration_since(state.last_abr_step_up) >= Duration::from_secs(2)
            {
                let _ = shared.ingest.step_up_live_bitrate(6, 5);
                state.last_abr_step_up = now;
            }
        }

        // Bound `open_uni()` and `write_all_chunks()` with SRTT-scaled, IRAP-protected deadlines
        // so QUIC send_window congestion triggers timely non-IRAP resets without aborting keyframes.
        let op_started = Instant::now();
        state.note_work_started(op_started);
        let mut send_stream = match drive_live_stream_op(
            &shared,
            &shutdown,
            &mut state,
            mode,
            op_started,
            frame_is_irap,
            non_irap_timeout,
            irap_timeout,
            "live_open_stall",
            conn.open_uni(),
        )
        .await
        {
            LiveOpOutcome::Ready(Ok(s)) => s,
            LiveOpOutcome::Ready(Err(_)) => {
                if !shutdown.is_cancelled() {
                    conn.close(2u32.into(), b"live_sender_open_err");
                    shutdown.cancel();
                }
                return;
            }
            LiveOpOutcome::Shutdown | LiveOpOutcome::Failover => {
                return;
            }
            LiveOpOutcome::Stalled => {
                state.reset_stalled_streams(
                    &shared,
                    None,
                    mode,
                    Instant::now(),
                    non_irap_timeout,
                    irap_timeout,
                );
                continue;
            }
        };

        let prio = if frame.header.tid() == 0 {
            PRIO_LIVE_BASE
        } else {
            PRIO_LIVE_ENH
        };
        let _ = send_stream.set_incremental(false);
        let _ = send_stream.set_priority(prio);

        // Zero-copy vectored write (`[1B kind=0x02 || 32B header]` from pooled slab + shared `Bytes` annexb).
        if hdr_slab.capacity() < HDR_WIRE_LEN {
            hdr_slab.reserve(4096);
        }
        hdr_slab.extend_from_slice(&[UNI_STREAM_LIVE_FRAME]);
        hdr_slab.extend_from_slice(&frame.header.encode());
        let hdr_bytes = hdr_slab.split().freeze();
        let mut chunks = [hdr_bytes, frame.annexb.clone()];
        let write_outcome = drive_live_stream_op(
            &shared,
            &shutdown,
            &mut state,
            mode,
            op_started,
            frame_is_irap,
            non_irap_timeout,
            irap_timeout,
            "live_write_stall",
            send_stream.write_all_chunks(&mut chunks),
        )
        .await;
        match write_outcome {
            LiveOpOutcome::Ready(Ok(())) => {}
            LiveOpOutcome::Ready(Err(_)) => {
                if !shutdown.is_cancelled() {
                    conn.close(2u32.into(), b"live_sender_write_err");
                    shutdown.cancel();
                }
                break;
            }
            LiveOpOutcome::Shutdown | LiveOpOutcome::Failover => return,
            LiveOpOutcome::Stalled => {
                state.reset_stalled_streams(
                    &shared,
                    Some(send_stream),
                    mode,
                    Instant::now(),
                    non_irap_timeout,
                    irap_timeout,
                );
                continue;
            }
        }
        let _ = send_stream.finish();

        let sent_at = Instant::now();
        state.in_flight.push(InFlightLiveStream {
            sent_at,
            is_irap: frame_is_irap,
            stream: send_stream,
            stopped: None,
        });
    }
}

const BACKFILL_CHUNK_MAX_BYTES: usize = 1024 * 1024;
const BACKFILL_CHUNK_MAX_FRAMES: usize = 32;

struct BackfillStreamWriteDone {
    epoch: u32,
    sent_records: Vec<(u32, usize)>,
    unsent_frames: Option<Vec<SpooledFrame>>,
    stalled: bool,
    fatal_err: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BackfillWriteDisposition {
    Continue,
    Failover,
    Fatal,
}

fn reclaim_acked_backfill_inflight(
    sent_in_flight: &mut VecDeque<(u32, u32, usize)>,
    in_flight_bytes: &mut usize,
    last_acked_snapshot: &mut HashMap<u32, u32>,
    watermarks: &[(u32, u32)],
) -> bool {
    let mut ack_advanced = false;
    for &(ep, wm) in watermarks {
        let prev = last_acked_snapshot.get(&ep).copied().unwrap_or(0);
        if wm > prev {
            last_acked_snapshot.insert(ep, wm);
            ack_advanced = true;
        }
    }
    sent_in_flight.retain(|&(ep, fid, sz)| {
        let acked = last_acked_snapshot.get(&ep).copied().unwrap_or(0);
        let still_exists = watermarks.iter().any(|&(w_ep, _)| w_ep == ep);
        if !still_exists || fid < acked {
            *in_flight_bytes = in_flight_bytes.saturating_sub(sz);
            ack_advanced = true;
            false
        } else {
            true
        }
    });
    ack_advanced
}

fn pop_next_retry_backfill_batch(
    retry_batches: &mut VecDeque<(u32, Vec<SpooledFrame>)>,
    watermarks: &[(u32, u32)],
) -> Option<(u32, Vec<SpooledFrame>)> {
    while let Some((epoch, mut frames)) = retry_batches.pop_front() {
        let Some(&(_, acked)) = watermarks.iter().find(|&&(w_ep, _)| w_ep == epoch) else {
            continue;
        };
        frames.retain(|f| f.header.frame_id >= acked);
        if !frames.is_empty() {
            return Some((epoch, frames));
        }
    }
    None
}

struct BackfillSenderState {
    sent_in_flight: VecDeque<(u32, u32, usize)>,
    retry_batches: VecDeque<(u32, Vec<SpooledFrame>)>,
    pending_write_bytes: usize,
    in_flight_bytes: usize,
    last_acked_snapshot: HashMap<u32, u32>,
}

impl BackfillSenderState {
    fn new() -> Self {
        Self {
            sent_in_flight: VecDeque::new(),
            retry_batches: VecDeque::new(),
            pending_write_bytes: 0,
            in_flight_bytes: 0,
            last_acked_snapshot: HashMap::new(),
        }
    }

    fn apply_write_done(
        &mut self,
        done: BackfillStreamWriteDone,
        shared: &Arc<SessionShared>,
    ) -> BackfillWriteDisposition {
        let chunk_bytes: usize = done.sent_records.iter().map(|(_, sz)| *sz).sum();
        self.pending_write_bytes = self.pending_write_bytes.saturating_sub(chunk_bytes);
        if done.fatal_err {
            return BackfillWriteDisposition::Fatal;
        }
        if done.stalled {
            if shared.maybe_trigger_cellular_fast_failover("backfill_write_stall") {
                return BackfillWriteDisposition::Failover;
            }
            if let Some(frames) = done.unsent_frames
                && !frames.is_empty()
            {
                self.retry_batches.push_front((done.epoch, frames));
            }
            return BackfillWriteDisposition::Continue;
        }
        for (fid, sz) in done.sent_records {
            self.in_flight_bytes += sz;
            self.sent_in_flight.push_back((done.epoch, fid, sz));
        }
        BackfillWriteDisposition::Continue
    }
}

async fn run_backfill_sender_loop(
    shared: Arc<SessionShared>,
    conn: Connection,
    shutdown: CancellationToken,
) {
    let mut st = BackfillSenderState::new();
    let mut active_writes: tokio::task::JoinSet<BackfillStreamWriteDone> =
        tokio::task::JoinSet::new();
    let mut last_drain_progress = Instant::now();
    let mut fatal_close = false;

    loop {
        if shutdown.is_cancelled() {
            break;
        }

        while let Some(joined) = active_writes.try_join_next() {
            let Ok(done) = joined else {
                continue;
            };
            match st.apply_write_done(done, &shared) {
                BackfillWriteDisposition::Continue => {}
                BackfillWriteDisposition::Failover => {
                    active_writes.abort_all();
                    return;
                }
                BackfillWriteDisposition::Fatal => {
                    fatal_close = true;
                    break;
                }
            }
        }
        if fatal_close {
            break;
        }

        // Reclaim in-flight bytes acknowledged via HostMsg::ArchiveWatermark across all streams.
        let watermarks = shared.spool.acked_watermarks();
        let ack_advanced = reclaim_acked_backfill_inflight(
            &mut st.sent_in_flight,
            &mut st.in_flight_bytes,
            &mut st.last_acked_snapshot,
            &watermarks,
        );

        let is_streaming = shared.ingest.is_streaming();
        let total_inflight = st.in_flight_bytes.saturating_add(st.pending_write_bytes);
        if is_streaming || ack_advanced || total_inflight == 0 {
            last_drain_progress = Instant::now();
        }
        let desired_streams = if is_streaming {
            1
        } else {
            BACKFILL_DRAIN_STREAMS
        };

        let cap = compute_backfill_inflight_cap(&conn, is_streaming);
        if total_inflight >= cap || active_writes.len() >= desired_streams {
            if !is_streaming
                && last_drain_progress.elapsed() >= CELLULAR_BACKFILL_STALL_TIMEOUT
                && shared.maybe_trigger_cellular_fast_failover("backfill_watermark_stall")
            {
                break;
            }
            let failover_deadline = (!is_streaming && shared.can_cellular_fast_failover())
                .then_some(last_drain_progress + CELLULAR_BACKFILL_STALL_TIMEOUT);
            tokio::select! {
                _ = shutdown.cancelled() => break,
                Some(joined) = active_writes.join_next(), if !active_writes.is_empty() => {
                    if let Ok(done) = joined {
                        match st.apply_write_done(done, &shared) {
                            BackfillWriteDisposition::Continue => {}
                            BackfillWriteDisposition::Failover => break,
                            BackfillWriteDisposition::Fatal => {
                                fatal_close = true;
                                break;
                            }
                        }
                    }
                    continue;
                }
                _ = shared.watermark_notify.notified() => continue,
                _ = shared.ingest.backfill_notify.notified() => continue,
                _ = sleep_until_opt(failover_deadline) => continue,
            }
        }

        let (epoch, frames) = if let Some(retry) =
            pop_next_retry_backfill_batch(&mut st.retry_batches, &watermarks)
        {
            retry
        } else {
            let chunk_budget = if is_streaming {
                256 * 1024
            } else {
                BACKFILL_CHUNK_MAX_BYTES.min(cap.saturating_sub(total_inflight).max(64 * 1024))
            };
            let max_frames = if is_streaming {
                8
            } else {
                BACKFILL_CHUNK_MAX_FRAMES
            };
            let now_mono_ms = (clock_mono_us() / 1_000).max(0) as u64;
            match shared
                .spool
                .next_backfill_batch_async(
                    now_mono_ms,
                    STREAMING_BACKFILL_MIN_AGE_MS,
                    chunk_budget,
                    max_frames,
                )
                .await
            {
                Ok(BackfillBatchPoll::Batch {
                    epoch,
                    frames,
                    ..
                }) => (epoch, frames),
                Ok(BackfillBatchPoll::Wait(dur)) => {
                    let wake = Instant::now() + dur;
                    tokio::select! {
                        _ = shutdown.cancelled() => break,
                        Some(joined) = active_writes.join_next(), if !active_writes.is_empty() => {
                            if let Ok(done) = joined {
                                match st.apply_write_done(done, &shared) {
                                    BackfillWriteDisposition::Continue => {}
                                    BackfillWriteDisposition::Failover => break,
                                    BackfillWriteDisposition::Fatal => {
                                        fatal_close = true;
                                        break;
                                    }
                                }
                            }
                            continue;
                        }
                        _ = shared.ingest.backfill_notify.notified() => continue,
                        _ = shared.watermark_notify.notified() => continue,
                        _ = tokio::time::sleep_until(tokio::time::Instant::from_std(wake)) => continue,
                    }
                }
                Ok(BackfillBatchPoll::Idle) => {
                    if !is_streaming
                        && total_inflight > 0
                        && last_drain_progress.elapsed() >= CELLULAR_BACKFILL_STALL_TIMEOUT
                        && shared.maybe_trigger_cellular_fast_failover("backfill_tail_stall")
                    {
                        break;
                    }
                    let failover_deadline = (!is_streaming
                        && total_inflight > 0
                        && shared.can_cellular_fast_failover())
                    .then_some(last_drain_progress + CELLULAR_BACKFILL_STALL_TIMEOUT);
                    tokio::select! {
                        _ = shutdown.cancelled() => break,
                        Some(joined) = active_writes.join_next(), if !active_writes.is_empty() => {
                            if let Ok(done) = joined {
                                match st.apply_write_done(done, &shared) {
                                    BackfillWriteDisposition::Continue => {}
                                    BackfillWriteDisposition::Failover => break,
                                    BackfillWriteDisposition::Fatal => {
                                        fatal_close = true;
                                        break;
                                    }
                                }
                            }
                            continue;
                        }
                        _ = shared.ingest.backfill_notify.notified() => continue,
                        _ = shared.watermark_notify.notified() => continue,
                        _ = sleep_until_opt(failover_deadline) => continue,
                    }
                }
                Err(err) => {
                    warn!("spool next_backfill_batch_async error: {err}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            }
        };

        // Pack all 36-byte frame headers of the batch into a single contiguous slab and build
        // a zero-copy vectored chunk list `[hdr_0, annexb_0, hdr_1, annexb_1, ...]`.
        const REC_HDR_LEN: usize = 4 + LTP_FRAME_HEADER_LEN;
        let mut hdr_slab = bytes::BytesMut::with_capacity(frames.len() * REC_HDR_LEN);
        let mut chunks: Vec<Bytes> = Vec::with_capacity(frames.len() * 2);
        let mut sent_records: Vec<(u32, usize)> = Vec::with_capacity(frames.len());
        let mut batch_wire_bytes = 0usize;

        for frame in &frames {
            let Ok(payload_len) = u32::try_from(frame.annexb.len()) else {
                continue;
            };
            let rec_len = REC_HDR_LEN + frame.annexb.len();
            hdr_slab.extend_from_slice(&payload_len.to_le_bytes());
            hdr_slab.extend_from_slice(&frame.header.encode());
            let hdr_bytes = hdr_slab.split().freeze();
            chunks.push(hdr_bytes);
            chunks.push(frame.annexb.clone());
            sent_records.push((frame.header.frame_id, rec_len));
            batch_wire_bytes += rec_len;
        }
        if chunks.is_empty() {
            continue;
        }

        // Open a dedicated uni stream per batch and finish it immediately after write so
        // `stream.reset(0)` on a stalled batch can NEVER abort earlier unacked batches.
        let Ok(mut stream) = conn.open_uni().await else {
            fatal_close = true;
            break;
        };
        let _ = stream.set_incremental(false);
        let _ = stream.set_priority(PRIO_BACKFILL);
        if stream.write_all(&[UNI_STREAM_BACKFILL]).await.is_err() {
            fatal_close = true;
            break;
        }

        st.pending_write_bytes += batch_wire_bytes;
        let use_stall_timeout = !is_streaming && shared.can_cellular_fast_failover();
        active_writes.spawn(async move {
            if use_stall_timeout {
                match tokio::time::timeout(
                    CELLULAR_BACKFILL_STALL_TIMEOUT,
                    stream.write_all_chunks(&mut chunks),
                )
                .await
                {
                    Ok(Ok(())) => {
                        let _ = stream.finish();
                        BackfillStreamWriteDone {
                            epoch,
                            sent_records,
                            unsent_frames: None,
                            stalled: false,
                            fatal_err: false,
                        }
                    }
                    Ok(Err(_)) => BackfillStreamWriteDone {
                        epoch,
                        sent_records,
                        unsent_frames: None,
                        stalled: false,
                        fatal_err: true,
                    },
                    Err(_) => {
                        let _ = stream.reset(0u32.into());
                        BackfillStreamWriteDone {
                            epoch,
                            sent_records,
                            unsent_frames: Some(frames),
                            stalled: true,
                            fatal_err: false,
                        }
                    }
                }
            } else if stream.write_all_chunks(&mut chunks).await.is_ok() {
                let _ = stream.finish();
                BackfillStreamWriteDone {
                    epoch,
                    sent_records,
                    unsent_frames: None,
                    stalled: false,
                    fatal_err: false,
                }
            } else {
                BackfillStreamWriteDone {
                    epoch,
                    sent_records,
                    unsent_frames: None,
                    stalled: false,
                    fatal_err: true,
                }
            }
        });
    }

    active_writes.abort_all();
    if fatal_close && !shutdown.is_cancelled() {
        conn.close(2u32.into(), b"backfill_sender_fatal");
        shutdown.cancel();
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

fn apply_protocol_version_mismatch(
    shared: &Arc<SessionShared>,
    saved: &SavedPairingRecord,
    mobile_version: u16,
    host_version: u16,
) {
    shared
        .version_mismatch_paused
        .store(true, Ordering::Release);
    shared.teardown_session_only_sync(b"protocol_version_mismatch");
    shared
        .path_kind
        .store(LinkPathKind::Disconnected.to_u8(), Ordering::Release);
    shared.srtt_us.store(0, Ordering::Release);
    let bound_host_id = encode_endpoint_id(&saved.host_endpoint_id);
    shared.emit_connection_changed(MobileConnState::Idle, &bound_host_id);
    let reason =
        format_protocol_version_mismatch("手机", mobile_version, "电脑", host_version);
    shared
        .listener
        .on_event(MobileEvent::ProtocolVersionMismatch { reason });
}

fn apply_remote_unpair(shared: &Arc<SessionShared>, emit_unpaired_ev: bool) {
    shared
        .version_mismatch_paused
        .store(false, Ordering::Release);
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
        let _ = std::fs::remove_file(shared.paired_host_path());
    }
    shared.teardown_session_only_sync(b"unpaired");
    shared.ingest.reset_to_standby();
    shared.spool.abandon_all();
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
    shared.emit_connection_changed(MobileConnState::Unpaired, "");
    if emit_unpaired_ev {
        shared.listener.on_event(MobileEvent::Unpaired);
    }
    if !shared.manual_disconnect.load(Ordering::Acquire) {
        spawn_device_code_acquire_supervisor(Arc::clone(shared));
        spawn_unpaired_presence_supervisor(Arc::clone(shared));
    }
}

fn close_connection_handles_sync(mut handles: ActiveConnectionHandles, reason: &[u8]) {
    handles.shutdown.cancel();
    let my_id = tokio::task::try_id();
    for task in handles.tasks.drain(..) {
        if my_id != Some(task.id()) {
            task.abort();
        }
    }
    handles.conn.close(0u32.into(), reason);
}

async fn close_connection_handles_mbb_async(mut handles: ActiveConnectionHandles, reason: &[u8]) {
    // Stop old control/media/backfill/telemetry tasks IMMEDIATELY so they cannot race with the
    // newly activated session, while leaving the QUIC connection open 500ms to drain queued uni streams.
    handles.shutdown.cancel();
    for task in handles.tasks.drain(..) {
        task.abort();
    }
    tokio::time::sleep(MBB_OLD_DRAIN_TIMEOUT).await;
    handles.conn.close(0u32.into(), reason);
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

fn load_pairing(path: &Path) -> Option<SavedPairingRecord> {
    let data = std::fs::read(path).ok()?;
    serde_json::from_slice::<SavedPairingRecord>(&data).ok()
}

fn save_pairing(path: &Path, rec: &SavedPairingRecord) -> Result<(), String> {
    let json = serde_json::to_vec_pretty(rec).map_err(|e| format!("encode pairing json: {e}"))?;
    write_file_atomic(path, &json)
}

fn load_cached_device_code(path: &Path, expected_endpoint_id: &str) -> Option<String> {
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
    use super::*;

    #[test]
    fn ctrl_wire_format_error_and_reconnect_delay_backoff() {
        use crate::protocol::{
            CTRL_STREAM_HEADER_LEN, CtrlFrameError, UNI_STREAM_CONTROL, decode_ctrl_stream_header,
            encode_ctrl_stream_header,
        };

        for st in [
            CtrlStreamStatus::Ok,
            CtrlStreamStatus::VersionMismatch,
            CtrlStreamStatus::UntrustedPeer,
        ] {
            let hdr = encode_ctrl_stream_header(st, 42);
            assert_eq!(hdr.len(), CTRL_STREAM_HEADER_LEN);
            assert_eq!(hdr[0], UNI_STREAM_CONTROL);
            assert_eq!(decode_ctrl_stream_header(&hdr).unwrap(), (st, 42));
        }
        assert!(decode_ctrl_stream_header(&[UNI_STREAM_CONTROL, 0xFF, 5, 0]).is_err());
        assert!(decode_ctrl_stream_header(&[0x02, 0x00, 5, 0]).is_err());

        assert!(CtrlFrameError::WireFormat("ctrl decode: bad enum".into()).is_wire_format());
        assert!(!CtrlFrameError::Io("ctrl read header: reset".into()).is_wire_format());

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
            device_seed: String::new(),
            storage_dir: dir.path().to_string_lossy().into_owned(),
        };
        let client = LumaMobileClient::new_with_test_opts(
            cfg,
            MobileTestOptions::loopback(),
            Box::new(NoopListener),
        )
        .expect("mobile client");
        let host_sk = SecretKey::from_bytes(&[0x55; 32]);
        *client
            .shared
            .saved_record
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Some(SavedPairingRecord {
            host_endpoint_id: host_sk.public(),
            device_code: "582910473621".to_string(),
            host_name: "TestPC".to_string(),
            host_addrs: Vec::new(),
            policy: TransportPolicy {
                iroh_relay_mode: IrohRelayMode::Disabled,
                custom_iroh_relay_urls: Vec::new(),
                iroh_relay_token: String::new(),
                udp_relay_addr: "disabled".to_string(),
                routing_mode: LumaRoutingMode::Auto,
            },
        });

        client
            .shared
            .short_session_backoff_ms
            .store(300, Ordering::Release);
        spawn_reconnect_supervisor(Arc::clone(&client.shared));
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

    #[test]
    fn live_stall_timeouts_scale_with_srtt_and_protect_irap() {
        assert_eq!(
            compute_live_stall_timeouts(2_000),
            (Duration::from_millis(250), Duration::from_millis(1200))
        );
        assert_eq!(
            compute_live_stall_timeouts(80_000),
            (Duration::from_millis(250), Duration::from_millis(1200))
        );
        assert_eq!(
            compute_live_stall_timeouts(150_000),
            (Duration::from_millis(450), Duration::from_millis(1200))
        );
        assert_eq!(
            compute_live_stall_timeouts(400_000),
            (Duration::from_millis(1200), Duration::from_millis(1600))
        );
    }

    #[test]
    fn effective_udp_relay_addr_and_prefer_udp_relay_failover_dial_addr() {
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
        opts.iroh_relay_token = "test-tok".to_string();
        opts.udp_relay_addr = "127.0.0.1:39411".to_string();
        let client =
            LumaMobileClient::new_with_test_opts(cfg2, opts, Box::new(NoopListener)).expect("mobile client");
        assert_eq!(client.effective_udp_relay_addr(), "127.0.0.1:39411");

        let relay_sa: SocketAddr = "127.0.0.1:39411".parse().unwrap();
        let host_id = SecretKey::from_bytes(&[0x77; 32]).public();
        let lan_sa: SocketAddr = "192.168.1.50:39410".parse().unwrap();
        let normal_dial = client
            .shared
            .build_dial_addr_with_mode(host_id, &[lan_sa], false);
        assert!(
            normal_dial.addrs.contains(&TransportAddr::Ip(lan_sa)),
            "normal dial should include LAN IP"
        );
        let failover_dial = client
            .shared
            .build_dial_addr_with_mode(host_id, &[lan_sa], true);
        assert!(
            !failover_dial.addrs.contains(&TransportAddr::Ip(lan_sa)),
            "5G failover dial must omit dead LAN IP"
        );
        assert!(
            failover_dial
                .addrs
                .contains(&TransportAddr::Custom(encode_lumaudp2_addr(
                    relay_sa,
                    peer_short_id(&host_id),
                ))),
            "5G failover dial must target LUMAUDP2"
        );
        client.disconnect();
    }

    #[test]
    fn record_track_locks_clock_offset_at_first_keyframe_with_zero_mid_epoch_jump() {
        struct NoopListener;
        impl MobileEventListener for NoopListener {
            fn on_event(&self, _event: MobileEvent) {}
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = ClientConfig {
            device_seed: String::new(),
            storage_dir: dir.path().to_string_lossy().into_owned(),
        };
        let client = LumaMobileClient::new_with_test_opts(
            cfg,
            MobileTestOptions::loopback(),
            Box::new(NoopListener),
        )
        .expect("mobile client");

        // Uncalibrated HelloAck seed before first ClockPong must NOT lock record_offset_us.
        let uncal_off = 99_000_000i64;
        client
            .shared
            .clock
            .seed_from_host_utc(clock_mono_us() + uncal_off);
        assert!(!client.shared.clock.is_synchronized());

        let pre_params = TrackBeginParams {
            mode: MODE_RECORD,
            epoch: 6,
            width: 1440,
            height: 1080,
            nominal_fps: 120,
            bitrate_bps: 18_000_000,
            rotation_90: 0,
            mirror_h: false,
        };
        let idr = [0u8, 0, 0, 1, 0x40, 0x01, 0, 0, 0, 1, 0x42, 0x01, 0x01, 0, 0, 0, 1, 0x44, 0x01, 0, 0, 0, 1, 0x26, 0x01];
        let pframe = [0u8, 0, 0, 1, 0x02, 0x01];
        let step = 8_333i64;
        client.begin_track(pre_params).expect("begin uncal record track");
        client
            .shared
            .ingest
            .push_annexb(&idr, &[], 1_500_000, true)
            .expect("push uncal f0");

        // Sync MasterClock to offset = +10_000_000us: epoch 6 must adopt & lock initial_off on next frame.
        let initial_off = 10_000_000i64;
        client.shared.clock.update_sample(
            &ClockPong {
                t1_mono_us: 1_000_000,
                host_utc_us: 1_000_000 + initial_off + 500,
            },
            1_001_000,
        );
        assert_eq!(client.shared.clock.offset_us(), initial_off);
        client
            .shared
            .ingest
            .push_annexb(&pframe, &[], 1_500_000 + step, false)
            .expect("push calibrated f1");
        let _ = client.shared.ingest.pop_live_frame(false).expect("uncal f0");
        let cal_f1 = client.shared.ingest.pop_live_frame(false).expect("cal f1");
        assert_eq!(cal_f1.header.capture_utc_us, 1_500_000 + step + initial_off);

        let params = TrackBeginParams {
            mode: MODE_RECORD,
            epoch: 7,
            width: 1440,
            height: 1080,
            nominal_fps: 120,
            bitrate_bps: 18_000_000,
            rotation_90: 0,
            mirror_h: false,
        };
        client.begin_track(params).expect("begin record track");

        client
            .shared
            .ingest
            .push_annexb(&idr, &[], 2_000_000, true)
            .expect("push f0");

        // Mid-recording: violently jump MasterClock by -500ms (simulating host jump / congestion re-anchor).
        let jumped_off = initial_off - 500_000;
        client.shared.clock.update_sample(
            &ClockPong {
                t1_mono_us: 2_500_000,
                host_utc_us: 2_500_000 + jumped_off + 500,
            },
            2_501_000,
        );
        assert_eq!(client.shared.clock.offset_us(), jumped_off);

        // Same-epoch hot reconfig (e.g. rotation change) must ALSO keep the locked origin offset.
        let mut reconf = params;
        reconf.rotation_90 = 1;
        client.begin_track(reconf).expect("hot reconfig same epoch");

        client
            .shared
            .ingest
            .push_annexb(&pframe, &[], 2_000_000 + step, false)
            .expect("push f1");
        client
            .shared
            .ingest
            .push_annexb(&pframe, &[], 2_000_000 + 2 * step, false)
            .expect("push f2");

        let f0 = client.shared.ingest.pop_live_frame(false).expect("f0");
        let f1 = client.shared.ingest.pop_live_frame(false).expect("f1");
        let f2 = client.shared.ingest.pop_live_frame(false).expect("f2");
        assert_eq!(f0.header.capture_utc_us, 2_000_000 + initial_off);
        assert_eq!(f1.header.capture_utc_us - f0.header.capture_utc_us, step);
        assert_eq!(f2.header.capture_utc_us - f1.header.capture_utc_us, step);

        // Switching to MODE_LIVE uses the updated live MasterClock offset immediately.
        client
            .begin_track(TrackBeginParams {
                mode: MODE_LIVE,
                epoch: 8,
                width: 1440,
                height: 1080,
                nominal_fps: 60,
                bitrate_bps: 6_000_000,
                rotation_90: 0,
                mirror_h: false,
            })
            .expect("begin live track");
        client
            .shared
            .ingest
            .push_annexb(&idr, &[], 3_000_000, true)
            .expect("push live f0");
        let live0 = client.shared.ingest.pop_live_frame(false).expect("live0");
        assert_eq!(live0.header.capture_utc_us, 3_000_000 + jumped_off);

        client.disconnect();
    }

    #[test]
    fn reconnect_two_stage_cadence_and_freeze_overshoot() {
        let w = RECONNECT_STAGE1_WINDOW;
        let c = RECONNECT_STAGE2_CADENCE;
        // Stage 1 (< 60s): always dial with 6s timeout, backoff capped at 5s.
        assert_eq!(
            plan_reconnect_cycle(Duration::from_secs(0), w, 0, false),
            ReconnectCycleAction::Dial {
                timeout: RECONNECT_STAGE1_DIAL_TIMEOUT
            }
        );
        assert_eq!(
            plan_reconnect_cycle(Duration::from_secs(59), w, 1, false),
            ReconnectCycleAction::Dial {
                timeout: RECONNECT_STAGE1_DIAL_TIMEOUT
            }
        );
        assert_eq!(
            next_reconnect_sleep(Duration::from_secs(10), w, c, Duration::from_secs(3)),
            (Duration::from_secs(3), Duration::from_secs(5))
        );

        // Stage 2 (>= 60s): odd ticks refresh LUMAUDP2 only; even ticks do a 5s fallback dial.
        assert_eq!(
            plan_reconnect_cycle(Duration::from_secs(60), w, 1, false),
            ReconnectCycleAction::KeepaliveOnly
        );
        assert_eq!(
            plan_reconnect_cycle(Duration::from_secs(85), w, 2, false),
            ReconnectCycleAction::Dial {
                timeout: RECONNECT_STAGE2_DIAL_TIMEOUT
            }
        );
        assert_eq!(
            plan_reconnect_cycle(Duration::from_secs(110), w, 3, true),
            ReconnectCycleAction::Dial {
                timeout: RECONNECT_STAGE1_DIAL_TIMEOUT
            },
            "forced dial (wake knock / MBB / freeze thaw) must bypass Stage 2 keepalive-only tick"
        );
        assert_eq!(
            next_reconnect_sleep(Duration::from_secs(90), w, c, Duration::from_secs(5)),
            (RECONNECT_STAGE2_CADENCE, RECONNECT_STAGE1_MAX_BACKOFF)
        );

        // Freeze overshoot detection.
        assert!(!is_freeze_overshoot(
            Duration::from_millis(7400),
            RECONNECT_STAGE1_DIAL_TIMEOUT,
            FREEZE_DIAL_OVERSHOOT_MARGIN
        ));
        assert!(is_freeze_overshoot(
            Duration::from_millis(7600),
            RECONNECT_STAGE1_DIAL_TIMEOUT,
            FREEZE_DIAL_OVERSHOOT_MARGIN
        ));
    }

    #[test]
    fn watchdog_freeze_grace_policy() {
        // Normal silence within 12s -> Healthy.
        assert_eq!(
            evaluate_inbound_watchdog(10_000, 8_000, 1_000, false),
            WatchdogDecision::Healthy
        );
        // Normal silence > 12s with normal 2s tick cadence -> immediate TimedOut.
        assert_eq!(
            evaluate_inbound_watchdog(20_000, 18_000, 7_000, false),
            WatchdogDecision::TimedOut
        );
        // 18s OS freeze jump (tick gap 18s > 4.5s) -> grant 1x 4s grace window.
        let decision = evaluate_inbound_watchdog(25_000, 7_000, 6_000, false);
        assert_eq!(
            decision,
            WatchdogDecision::GrantFreezeGrace {
                new_inbound_floor_ms: 17_000
            }
        );
        // During the 4s grace window (27s - 17s = 10s <= 12s) -> Healthy.
        assert_eq!(
            evaluate_inbound_watchdog(27_000, 25_000, 17_000, true),
            WatchdogDecision::Healthy
        );
        // After the 4s grace window expires with no heartbeat (29.5s - 17s = 12.5s > 12s) -> TimedOut.
        assert_eq!(
            evaluate_inbound_watchdog(29_500, 27_500, 17_000, true),
            WatchdogDecision::TimedOut
        );
        // Second freeze while grace already used -> TimedOut (never infinite grace).
        assert_eq!(
            evaluate_inbound_watchdog(45_000, 25_000, 17_000, true),
            WatchdogDecision::TimedOut
        );
    }

    #[test]
    fn handle_wake_knock_gates_state_host_and_2s_cooldown() {
        struct NoopListener;
        impl MobileEventListener for NoopListener {
            fn on_event(&self, _event: MobileEvent) {}
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = ClientConfig {
            device_seed: String::new(),
            storage_dir: dir.path().to_string_lossy().into_owned(),
        };
        let client = LumaMobileClient::new_with_test_opts(
            cfg,
            MobileTestOptions::loopback(),
            Box::new(NoopListener),
        )
        .expect("mobile client");

        let saved_host = SecretKey::from_bytes(&[0xA1; 32]).public();
        let wrong_host = SecretKey::from_bytes(&[0xB2; 32]).public();

        // 1. Unpaired client rejects any knock without mutating cooldown or trigger gen.
        assert!(!handle_wake_knock_at(&client.shared, saved_host, 10_000_000));
        assert_eq!(client.shared.last_wake_knock_mono_us.load(Ordering::Acquire), 0);
        assert_eq!(client.shared.reconnect_trigger_gen.load(Ordering::Acquire), 0);

        // Install saved pairing record.
        *client.shared.saved_record.write().unwrap() = Some(SavedPairingRecord {
            device_code: "123456789012".into(),
            host_name: "PC".into(),
            host_endpoint_id: saved_host,
            host_addrs: Vec::new(),
            policy: TransportPolicy::default(),
        });
        client.shared.short_session_backoff_ms.store(9_000, Ordering::Release);

        // 2. Wrong host rejected without consuming cooldown or clearing penalty.
        assert!(!handle_wake_knock_at(&client.shared, wrong_host, 10_000_000));
        assert_eq!(client.shared.short_session_backoff_ms.load(Ordering::Acquire), 9_000);
        assert_eq!(client.shared.reconnect_trigger_gen.load(Ordering::Acquire), 0);

        // 3. State gates (manual_disconnect, version_mismatch_paused, connected) all reject cleanly.
        client.shared.manual_disconnect.store(true, Ordering::Release);
        assert!(!handle_wake_knock_at(&client.shared, saved_host, 10_000_000));
        client.shared.manual_disconnect.store(false, Ordering::Release);

        client.shared.version_mismatch_paused.store(true, Ordering::Release);
        assert!(!handle_wake_knock_at(&client.shared, saved_host, 10_000_000));
        client.shared.version_mismatch_paused.store(false, Ordering::Release);

        client.shared.connected.store(true, Ordering::Release);
        assert!(!handle_wake_knock_at(&client.shared, saved_host, 10_000_000));
        client.shared.connected.store(false, Ordering::Release);
        assert_eq!(client.shared.reconnect_trigger_gen.load(Ordering::Acquire), 0);

        // 4. Authentic knock accepted: clears penalty and increments reconnect_trigger_gen.
        assert!(handle_wake_knock_at(&client.shared, saved_host, 10_000_000));
        assert_eq!(client.shared.short_session_backoff_ms.load(Ordering::Acquire), 0);
        assert_eq!(client.shared.reconnect_trigger_gen.load(Ordering::Acquire), 1);

        // 5. Host +600ms burst #2 and +1999ms burst are suppressed by 2s cooldown.
        assert!(!handle_wake_knock_at(&client.shared, saved_host, 10_600_000));
        assert!(!handle_wake_knock_at(&client.shared, saved_host, 11_999_999));
        assert_eq!(client.shared.reconnect_trigger_gen.load(Ordering::Acquire), 1);

        // 6. Knock at >= +2000ms passes cooldown and triggers a fresh reconnect generation.
        assert!(handle_wake_knock_at(&client.shared, saved_host, 12_000_000));
        assert_eq!(client.shared.reconnect_trigger_gen.load(Ordering::Acquire), 2);

        client.disconnect();
    }

    #[test]
    fn multi_stream_out_of_order_backfill_reclaims_inflight_and_filters_retries() {
        // Stream 1 finishes frames 32..64 BEFORE stream 0 finishes frames 0..32,
        // placing higher frame IDs at `sent_in_flight.front()`.
        let mut sent_in_flight = VecDeque::from([
            (7u32, 32u32, 1024usize),
            (7u32, 33u32, 1024usize),
            (7u32, 0u32, 2048usize),
            (7u32, 1u32, 2048usize),
        ]);
        let mut in_flight_bytes = 1024 * 2 + 2048 * 2;
        let mut last_acked = HashMap::new();

        // Host watermark acknowledges contiguous 0..2 while 32..34 remain unacked at the front.
        let advanced = reclaim_acked_backfill_inflight(
            &mut sent_in_flight,
            &mut in_flight_bytes,
            &mut last_acked,
            &[(7, 2)],
        );
        assert!(advanced);
        assert_eq!(in_flight_bytes, 2048);
        assert_eq!(
            sent_in_flight.iter().map(|x| x.1).collect::<Vec<_>>(),
            vec![32, 33],
            "acked lower frame_ids behind an out-of-order front entry must be reclaimed"
        );

        // Retry batch filtering skips already-acked frames and completed epochs without cursor rewind.
        let mk_frame = |fid: u32| SpooledFrame {
            header: LtpFrameHeader {
                epoch: 7,
                frame_id: fid,
                gop_idr_frame_id: 0,
                base_seq: fid,
                capture_utc_us: 0,
                width: 1280,
                height: 720,
                nominal_fps: 60,
                flags: 0,
                color_spec: 0,
                reserved: 0,
            },
            annexb: Bytes::from_static(&[1, 2, 3]),
            appended_mono_ms: 0,
        };
        let mut retry_batches = VecDeque::from([
            (6u32, vec![mk_frame(0)]),
            (7u32, vec![mk_frame(0), mk_frame(1), mk_frame(2), mk_frame(3)]),
        ]);
        let (ep, remaining) =
            pop_next_retry_backfill_batch(&mut retry_batches, &[(7, 2)]).expect("retry batch");
        assert_eq!(ep, 7);
        assert_eq!(
            remaining.iter().map(|f| f.header.frame_id).collect::<Vec<_>>(),
            vec![2, 3]
        );
    }
}
