#![forbid(unsafe_code)]

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};

use iroh::EndpointId;
use moq_net::cache::{Config as CacheConfig, Pool};
use moq_net::frame::Frame;
use moq_net::group;
use moq_net::origin;
use moq_net::track::{self, Info as TrackInfo};
use moq_net::{Timescale, Timestamp};
use tokio::sync::Notify;

use crate::clock::{MasterClock, clock_mono_us};
use crate::crypto::Lmf1Header;
use crate::protocol::{
    ClientError, ColorSpec, DEFAULT_MOBILE_RAM_BUDGET_BYTES, FLAG_KEYFRAME, FLAG_MIRROR_H,
    LIVE_GROUP_MAX_AGE, LIVE_MOBILE_RAM_BUDGET_BYTES, MODE_LIVE, MODE_RECORD, Rotation90,
    TrackBeginParams, TrackSpec, moq_broadcast_path, validate_hvcc,
};

/// Dynamic two-tier pure in-memory MoQ group cache pool:
/// - `MODE_LIVE` / `MODE_STANDBY` (no draining recording): **4 MiB** target (`2 MiB` under OS
///   memory pressure) so superseded live GOPs stay tightly bounded (~3-4 GOPs at 3 Mbps) without
///   excessive retention or write-time eviction churn.
/// - `MODE_RECORD` (and while `retired_record_track` drains to Host): **512 MiB** target (`256 MiB`
///   only under genuine critical OS memory pressure, reversibly restored when pressure clears).
pub struct MobileRamPool {
    pool: Pool,
    record_ram_budget: u64,
    live_ram_budget: u64,
    under_pressure: AtomicBool,
    record_hold_active: AtomicBool,
}

impl MobileRamPool {
    pub fn new(ram_budget_bytes: u64) -> Self {
        let record_ram = if ram_budget_bytes == 0 {
            DEFAULT_MOBILE_RAM_BUDGET_BYTES
        } else {
            ram_budget_bytes
        };
        let live_ram = LIVE_MOBILE_RAM_BUDGET_BYTES.min(record_ram);
        let pool = Pool::new(
            CacheConfig::default()
                .with_capacity(live_ram)
                .with_expiry(None),
        );
        Self {
            pool,
            record_ram_budget: record_ram,
            live_ram_budget: live_ram,
            under_pressure: AtomicBool::new(false),
            record_hold_active: AtomicBool::new(false),
        }
    }

    #[inline]
    pub fn pool(&self) -> &Pool {
        &self.pool
    }

    #[inline]
    pub fn live_budget_bytes(&self) -> u64 {
        self.live_ram_budget
    }

    fn recompute_capacity(&self) {
        let holding_record = self.record_hold_active.load(Ordering::Acquire);
        let pressured = self.under_pressure.load(Ordering::Acquire);
        let target = if holding_record {
            if pressured {
                (self.record_ram_budget / 2).max(self.live_ram_budget)
            } else {
                self.record_ram_budget
            }
        } else if pressured {
            (self.live_ram_budget / 2).max((2 * 1024 * 1024).min(self.live_ram_budget))
        } else {
            self.live_ram_budget
        };
        self.pool.resize(Some(target));
    }

    pub fn set_record_hold(&self, active: bool) {
        self.record_hold_active.store(active, Ordering::Release);
        self.recompute_capacity();
    }

    pub fn set_memory_pressure(&self, under_pressure: bool) {
        self.under_pressure.store(under_pressure, Ordering::Release);
        self.recompute_capacity();
    }

    #[inline]
    pub fn ram_used_bytes(&self) -> u64 {
        self.pool.used()
    }
}

struct ActiveTrackState {
    params: TrackBeginParams,
    rotation_90: Rotation90,
    color_spec: ColorSpec,
    track_producer: track::Producer,
    current_group: Option<group::Producer>,
    has_group: bool,
    last_group_key: u64,
    last_frame_ts_ms: u64,
    next_frame_id: u32,
    current_gop_idr_frame_id: u32,
    group_count: u32,
}

struct IngestState {
    assigned_device_id: String,
    host_endpoint_id: Option<EndpointId>,
    origin: Option<origin::Producer>,
    route_holder: Option<origin::Route>,
    active_track: Option<ActiveTrackState>,
    /// Keeps the just-finished RECORD track alive in `MobileRamPool` across `RECORD -> LIVE` /
    /// `STANDBY` transitions until `HostMsg::ArchiveDrained` arrives (or next recording epoch starts).
    retired_record_track: Option<track::Finished>,
    retired_record_epoch: u64,
    retired_record_spec: Option<TrackSpec>,
    last_record_groups: u32,
    epoch_ts_floor: HashMap<u64, u64>,
    epoch_frame_floor: HashMap<u64, u32>,
    encoded_frames: u64,
    fps_window_us: VecDeque<(i64, u32)>,
    current_mode: u8,
    current_epoch: u64,
    configured_live_bitrate_bps: u32,
    current_bitrate_bps: u32,
}

pub struct MediaIngestEngine {
    clock: Arc<MasterClock>,
    ram_pool: Arc<MobileRamPool>,
    current_mode_atomic: AtomicU8,
    mode_notify: Arc<Notify>,
    state: Mutex<IngestState>,
}

impl MediaIngestEngine {
    pub fn new(clock: Arc<MasterClock>, ram_pool: Arc<MobileRamPool>) -> Self {
        Self {
            clock,
            ram_pool,
            current_mode_atomic: AtomicU8::new(MODE_LIVE),
            mode_notify: Arc::new(Notify::new()),
            state: Mutex::new(IngestState {
                assigned_device_id: String::new(),
                host_endpoint_id: None,
                origin: None,
                route_holder: None,
                active_track: None,
                retired_record_track: None,
                retired_record_epoch: 0,
                retired_record_spec: None,
                last_record_groups: 0,
                epoch_ts_floor: HashMap::new(),
                epoch_frame_floor: HashMap::new(),
                encoded_frames: 0,
                fps_window_us: VecDeque::with_capacity(256),
                current_mode: MODE_LIVE,
                current_epoch: 1,
                configured_live_bitrate_bps: 0,
                current_bitrate_bps: 0,
            }),
        }
    }

    #[inline]
    pub fn current_mode(&self) -> u8 {
        self.current_mode_atomic.load(Ordering::Acquire)
    }

    #[inline]
    pub fn mode_notify(&self) -> Arc<Notify> {
        Arc::clone(&self.mode_notify)
    }

    pub fn attach_session(
        &self,
        host_endpoint_id: EndpointId,
        assigned_device_id: String,
        origin: origin::Producer,
        mode: u8,
        epoch: u64,
    ) -> Result<(), ClientError> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let same_session = guard.host_endpoint_id == Some(host_endpoint_id)
            && guard.assigned_device_id == assigned_device_id
            && guard.route_holder.is_some();

        if same_session {
            // Reconnect to the same paired host: preserve active_track, route_holder & RAM pool!
            return Ok(());
        }

        Self::finish_active_track_locked(&mut guard, false);
        guard.retired_record_track = None;
        guard.retired_record_epoch = 0;
        guard.retired_record_spec = None;
        guard.last_record_groups = 0;
        self.ram_pool.set_record_hold(mode == MODE_RECORD);
        let route_path = moq_broadcast_path(&host_endpoint_id, &assigned_device_id);
        let route = origin
            .route(route_path.as_str(), origin::RouteOptions::default())
            .map_err(|e| ClientError::Transport(format!("route create '{route_path}': {e}")))?;
        route
            .announce()
            .map_err(|e| ClientError::Transport(format!("route announce '{route_path}': {e}")))?;

        guard.assigned_device_id = assigned_device_id;
        guard.host_endpoint_id = Some(host_endpoint_id);
        guard.origin = Some(origin);
        guard.route_holder = Some(route);
        guard.epoch_ts_floor.clear();
        guard.epoch_frame_floor.clear();
        guard.current_mode = mode;
        guard.current_epoch = epoch;
        self.current_mode_atomic.store(mode, Ordering::Release);
        self.mode_notify.notify_waiters();
        Ok(())
    }

    pub fn reset_session(&self) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        Self::finish_active_track_locked(&mut guard, false);
        guard.retired_record_track = None;
        guard.retired_record_epoch = 0;
        guard.retired_record_spec = None;
        guard.last_record_groups = 0;
        guard.route_holder = None;
        guard.origin = None;
        guard.host_endpoint_id = None;
        guard.assigned_device_id.clear();
        guard.epoch_ts_floor.clear();
        guard.epoch_frame_floor.clear();
        drop(guard);
        self.ram_pool.set_record_hold(false);
    }

    /// Drops `retired_record_track` immediately once Host confirms `ArchiveDrained` for `epoch`,
    /// shrinking `MobileRamPool` back to the 4 MiB live budget when not currently recording.
    pub fn release_retired_record(&self, epoch: u64) -> bool {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let retired_ep = guard.retired_record_epoch;
        let released =
            if guard.retired_record_track.is_some() && (epoch == 0 || retired_ep <= epoch) {
                guard.retired_record_track = None;
                guard.retired_record_epoch = 0;
                guard.retired_record_spec = None;
                guard.last_record_groups = 0;
                Self::reclaim_closed_track_locked(&guard, retired_ep);
                true
            } else {
                false
            };
        Self::prune_epoch_floors_locked(&mut guard);
        let keep_hold = guard.current_mode == MODE_RECORD || guard.retired_record_track.is_some();
        drop(guard);
        self.ram_pool.set_record_hold(keep_hold);
        released
    }

    /// Returns `(mode, configured_live_bitrate_bps, current_bitrate_bps, actual_enc_bps)` where
    /// `actual_enc_bps` is measured over the rolling 1-second encoded frame window.
    pub fn live_abr_context(&self) -> (u8, u32, u32, u64) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let now_mono = clock_mono_us();
        while let Some(&(front_us, _)) = guard.fps_window_us.front() {
            if now_mono.saturating_sub(front_us) > 1_000_000 {
                guard.fps_window_us.pop_front();
            } else {
                break;
            }
        }
        let actual_enc_bps = if guard.fps_window_us.len() >= 2 {
            let first_us = guard.fps_window_us.front().unwrap().0;
            let last_us = guard.fps_window_us.back().unwrap().0;
            let span_us = now_mono
                .saturating_sub(first_us)
                .max(last_us.saturating_sub(first_us))
                .max(250_000) as u128;
            let total_bytes: u128 = guard
                .fps_window_us
                .iter()
                .map(|&(_, bytes)| u128::from(bytes))
                .sum();
            ((total_bytes * 8 * 1_000_000) / span_us) as u64
        } else {
            0
        };
        (
            guard.current_mode,
            guard.configured_live_bitrate_bps,
            guard.current_bitrate_bps,
            actual_enc_bps,
        )
    }

    pub fn set_dynamic_live_bitrate(&self, bitrate_bps: u32) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.current_mode == MODE_LIVE {
            guard.current_bitrate_bps = bitrate_bps;
            if let Some(ref mut active) = guard.active_track
                && active.params.mode == MODE_LIVE
            {
                active.params.bitrate_bps = bitrate_bps;
            }
        }
    }

    pub fn retired_record_summary(&self) -> Option<(u64, u32, Option<TrackSpec>)> {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        (guard.retired_record_track.is_some() && guard.retired_record_epoch > 0).then_some((
            guard.retired_record_epoch,
            guard.last_record_groups,
            guard.retired_record_spec,
        ))
    }

    pub fn active_track_spec(&self) -> Option<(u64, TrackSpec)> {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.active_track.as_ref().map(|t| {
            (
                t.params.epoch,
                TrackSpec {
                    width: t.params.width,
                    height: t.params.height,
                    nominal_fps: t.params.nominal_fps,
                    rotation_90: t.rotation_90,
                    mirror_h: t.params.mirror_h,
                    color_spec: t.color_spec,
                },
            )
        })
    }

    /// Updates the active track's authoritative `ColorSpec` once the hardware encoder reports
    /// its negotiated output colorimetry/range (before frame 0 is pushed).
    pub fn update_track_color_spec(&self, color_spec: ColorSpec) -> Option<(u64, TrackSpec)> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let active = guard.active_track.as_mut()?;
        if active.color_spec == color_spec {
            return None;
        }
        active.color_spec = color_spec;
        Some((
            active.params.epoch,
            TrackSpec {
                width: active.params.width,
                height: active.params.height,
                nominal_fps: active.params.nominal_fps,
                rotation_90: active.rotation_90,
                mirror_h: active.params.mirror_h,
                color_spec,
            },
        ))
    }

    pub fn set_mode_epoch(&self, mode: u8, epoch: u64) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mode_changed = guard.current_mode != mode;
        guard.current_mode = mode;
        guard.current_epoch = epoch;
        if mode == MODE_RECORD
            && guard
                .active_track
                .as_ref()
                .is_none_or(|t| t.params.epoch != epoch)
        {
            let retired_ep = guard.retired_record_epoch;
            guard.retired_record_track = None;
            guard.retired_record_epoch = 0;
            guard.retired_record_spec = None;
            guard.last_record_groups = 0;
            Self::reclaim_closed_track_locked(&guard, retired_ep);
        }
        Self::prune_epoch_floors_locked(&mut guard);
        let keep_hold = mode == MODE_RECORD || guard.retired_record_track.is_some();
        drop(guard);
        self.ram_pool.set_record_hold(keep_hold);
        self.current_mode_atomic.store(mode, Ordering::Release);
        if mode_changed {
            self.mode_notify.notify_waiters();
        }
    }

    /// Starts (or reconfigures) the active publish track.
    /// Returns `Ok(Some((retired_epoch, total_groups)))` when retiring a prior `MODE_RECORD` track
    /// for background tail-drain so the caller can immediately emit `ClientMsg::TrackFinish`.
    pub fn begin_track(&self, params: TrackBeginParams) -> Result<Option<(u64, u32)>, ClientError> {
        let rotation_90 =
            Rotation90::try_from(params.rotation_90).map_err(ClientError::InvalidConfig)?;
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());

        // Same-epoch, same-mode reconfiguration:
        // - Bitrate-only updates refresh telemetry bitrate in-place with zero GOP break or FPS reset.
        // - Geometry/orientation changes finish the current group and keep the MoQ track open cleanly.
        if let Some(ref mut active) = guard.active_track
            && active.params.epoch == params.epoch
            && active.params.mode == params.mode
        {
            let geom_changed = active.params.width != params.width
                || active.params.height != params.height
                || active.params.nominal_fps != params.nominal_fps
                || active.rotation_90 != rotation_90
                || active.params.mirror_h != params.mirror_h;
            if geom_changed && let Some(prev_group) = active.current_group.take() {
                let _ = prev_group.finish();
            }
            active.params = params;
            active.rotation_90 = rotation_90;
            if params.mode == MODE_LIVE {
                guard.configured_live_bitrate_bps = params.bitrate_bps;
            }
            guard.current_bitrate_bps = params.bitrate_bps;
            if geom_changed {
                guard.fps_window_us.clear();
            }
            return Ok(None);
        }

        let keep_record = params.mode != MODE_RECORD;
        let retired_record = Self::finish_active_track_locked(&mut guard, keep_record);
        if !keep_record {
            let retired_ep = guard.retired_record_epoch;
            guard.retired_record_track = None;
            guard.retired_record_epoch = 0;
            guard.retired_record_spec = None;
            guard.last_record_groups = 0;
            Self::reclaim_closed_track_locked(&guard, retired_ep);
        }

        guard.current_mode = params.mode;
        guard.current_epoch = params.epoch;
        Self::prune_epoch_floors_locked(&mut guard);
        if params.mode == MODE_LIVE {
            guard.configured_live_bitrate_bps = params.bitrate_bps;
        }
        guard.current_bitrate_bps = params.bitrate_bps;
        guard.fps_window_us.clear();
        let keep_hold = params.mode == MODE_RECORD || guard.retired_record_track.is_some();
        self.ram_pool.set_record_hold(keep_hold);
        self.current_mode_atomic
            .store(params.mode, Ordering::Release);
        self.mode_notify.notify_waiters();

        if guard.route_holder.is_none() {
            let origin = guard
                .origin
                .as_ref()
                .ok_or_else(|| ClientError::InvalidState("not attached to host origin".into()))?
                .clone();
            let host_id = guard
                .host_endpoint_id
                .ok_or_else(|| ClientError::InvalidState("missing host endpoint id".into()))?;
            let route_path = moq_broadcast_path(&host_id, &guard.assigned_device_id);
            let route = origin
                .route(route_path.as_str(), origin::RouteOptions::default())
                .map_err(|e| ClientError::Transport(format!("route create '{route_path}': {e}")))?;
            route.announce().map_err(|e| {
                ClientError::Transport(format!("route announce '{route_path}': {e}"))
            })?;
            guard.route_holder = Some(route);
        }

        let route = guard.route_holder.as_ref().expect("route initialized");
        let mut info = TrackInfo::default();
        info.timescale = Some(Timescale::MILLI);
        info.max_age = if params.mode == MODE_LIVE {
            Some(LIVE_GROUP_MAX_AGE)
        } else {
            None
        };

        let track_name = format!("video_e{}", params.epoch);
        let track_producer = route
            .broadcast()
            .create_track(track_name, info)
            .ok_or_else(|| ClientError::Transport("create_track returned None".into()))?;

        let floor_ms = guard
            .epoch_ts_floor
            .get(&params.epoch)
            .copied()
            .unwrap_or(0);
        let floor_fid = guard
            .epoch_frame_floor
            .get(&params.epoch)
            .copied()
            .unwrap_or(0);

        guard.active_track = Some(ActiveTrackState {
            params,
            rotation_90,
            color_spec: ColorSpec::default(),
            track_producer,
            current_group: None,
            has_group: floor_ms > 0,
            last_group_key: floor_ms.saturating_sub(1),
            last_frame_ts_ms: floor_ms,
            next_frame_id: floor_fid,
            current_gop_idr_frame_id: floor_fid,
            group_count: 0,
        });
        Ok(retired_record)
    }

    pub fn end_track(&self) -> Option<(u64, u32)> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let finished_info = if let Some(ref active) = guard.active_track {
            Some((active.params.epoch, active.group_count))
        } else if guard.retired_record_track.is_some() && guard.retired_record_epoch > 0 {
            Some((guard.retired_record_epoch, guard.last_record_groups))
        } else {
            None
        };
        let _ = Self::finish_active_track_locked(&mut guard, true);
        let keep_hold = guard.current_mode == MODE_RECORD || guard.retired_record_track.is_some();
        drop(guard);
        self.ram_pool.set_record_hold(keep_hold);
        finished_info
    }

    pub fn push_annexb(
        &self,
        nal_data: &[u8],
        csd_annexb: &[u8],
        capture_mono_us: i64,
        is_keyframe: bool,
    ) -> Result<(), ClientError> {
        self.push_with_packer(capture_mono_us, is_keyframe, |hdr| {
            hdr.pack_annexb_frame(nal_data, csd_annexb, is_keyframe)
        })
    }

    pub fn push_hvcc(
        &self,
        hvcc_data: &[u8],
        csd_annexb: &[u8],
        nal_len_size: u8,
        capture_mono_us: i64,
        is_keyframe: bool,
    ) -> Result<(), ClientError> {
        // Validate NAL boundaries up-front outside the ingest lock (returns Codec error even if no track).
        let validated = validate_hvcc(hvcc_data, nal_len_size).map_err(ClientError::Codec)?;
        self.push_with_packer(capture_mono_us, is_keyframe, |hdr| {
            hdr.pack_hvcc_validated(hvcc_data, nal_len_size, csd_annexb, is_keyframe, validated)
        })
    }

    #[inline]
    fn push_with_packer<F>(
        &self,
        capture_mono_us: i64,
        is_keyframe: bool,
        pack: F,
    ) -> Result<(), ClientError>
    where
        F: FnOnce(&Lmf1Header) -> bytes::Bytes,
    {
        self.clock.check_sleep_jump();
        let capture_utc_us = self.clock.mono_to_utc_us(capture_mono_us);
        let now_mono = clock_mono_us();

        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());

        let Some(track) = guard.active_track.as_mut() else {
            return Err(ClientError::InvalidState("no active track".into()));
        };

        // Drop leading inter-frames emitted by a reused hardware encoder after `begin_track`
        // until the forced IDR opens group 0 cleanly (prevents un-decodable P-frame groups).
        if track.current_group.is_none() && !is_keyframe {
            return Ok(());
        }

        let frame_id = track.next_frame_id;
        track.next_frame_id = track.next_frame_id.wrapping_add(1);

        // MasterClock-aligned UTC milliseconds as MoQ Timescale::MILLI group key so restarted
        // mobile processes on the same epoch keep group starts strictly moving forward.
        let raw_ts_ms = (capture_utc_us / 1000).max(0) as u64;

        let starts_new_group = is_keyframe;
        let ts_ms = if starts_new_group {
            if let Some(prev_group) = track.current_group.take() {
                let _ = prev_group.finish();
            }
            let group_ts_ms = if track.has_group {
                raw_ts_ms.max(track.last_group_key.saturating_add(1))
            } else {
                raw_ts_ms
            };
            track.current_gop_idr_frame_id = frame_id;
            track.last_group_key = group_ts_ms;
            track.has_group = true;
            track.last_frame_ts_ms = group_ts_ms;
            track.group_count = track.group_count.saturating_add(1);
            group_ts_ms
        } else {
            let inter_ts_ms = raw_ts_ms.max(track.last_frame_ts_ms);
            track.last_frame_ts_ms = inter_ts_ms;
            inter_ts_ms
        };

        let ts = Timestamp::from_millis(ts_ms)
            .map_err(|e| ClientError::Transport(format!("timestamp overflow: {e}")))?;

        let mut flags = if is_keyframe { FLAG_KEYFRAME as u8 } else { 0 };
        if track.params.mirror_h {
            flags |= FLAG_MIRROR_H as u8;
        }
        flags |= track.color_spec.to_lmf1_flags_bits();
        let hdr = Lmf1Header {
            frame_id,
            gop_idr_frame_id: track.current_gop_idr_frame_id,
            capture_utc_us,
            rotation_90: track.rotation_90,
            flags,
            nominal_fps: track.params.nominal_fps,
        };
        let packet = pack(&hdr);
        let payload_bytes = packet.len().min(u32::MAX as usize) as u32;

        let moq_frame = Frame::new(ts, packet);
        if starts_new_group {
            let group_prod = track
                .track_producer
                .append_group(moq_frame)
                .map_err(|e| ClientError::Transport(format!("append_group: {e}")))?;
            track.current_group = Some(group_prod);
        } else if let Some(ref mut group_prod) = track.current_group {
            group_prod
                .write_frame(moq_frame)
                .map_err(|e| ClientError::Transport(format!("write_frame: {e}")))?;
        }
        let is_record = track.params.mode == MODE_RECORD;
        let gc = track.group_count;
        let ep = track.params.epoch;
        let next_fid = track.next_frame_id;
        guard.encoded_frames += 1;
        guard.fps_window_us.push_back((now_mono, payload_bytes));
        while let Some(&(front_us, _)) = guard.fps_window_us.front() {
            if now_mono.saturating_sub(front_us) > 1_000_000 {
                guard.fps_window_us.pop_front();
            } else {
                break;
            }
        }
        if is_record {
            guard.last_record_groups = gc;
        }
        let next_floor = ts_ms.saturating_add(1);
        let floor_entry = guard.epoch_ts_floor.entry(ep).or_insert(0);
        if next_floor > *floor_entry {
            *floor_entry = next_floor;
        }
        let fid_entry = guard.epoch_frame_floor.entry(ep).or_insert(0);
        if next_fid > *fid_entry {
            *fid_entry = next_fid;
        }
        Ok(())
    }

    pub fn stats_snapshot(&self) -> (u8, u64, u16, u64, u32, u32) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let now_mono = clock_mono_us();
        while let Some(&(front_us, _)) = guard.fps_window_us.front() {
            if now_mono.saturating_sub(front_us) > 1_000_000 {
                guard.fps_window_us.pop_front();
            } else {
                break;
            }
        }
        let fps_x10 = if guard.fps_window_us.len() >= 2 {
            let first = guard.fps_window_us.front().unwrap().0;
            let last = guard.fps_window_us.back().unwrap().0;
            let delta_mono_us = last.saturating_sub(first);
            if delta_mono_us > 0 {
                let delta_encoded_frames = (guard.fps_window_us.len() - 1) as u128;
                ((delta_encoded_frames * 10_000_000) / (delta_mono_us as u128).max(1))
                    .min(u16::MAX as u128) as u16
            } else {
                0
            }
        } else {
            0
        };
        let cached_groups = match guard.active_track.as_ref() {
            Some(t) if t.params.mode == MODE_RECORD => t.group_count,
            _ if guard.retired_record_track.is_some() => guard.last_record_groups,
            _ => 0,
        };
        (
            guard.current_mode,
            guard.current_epoch,
            fps_x10,
            guard.encoded_frames,
            guard.current_bitrate_bps,
            cached_groups,
        )
    }

    fn prune_epoch_floors_locked(guard: &mut IngestState) {
        let mut min_keep = guard.current_epoch;
        if guard.retired_record_epoch > 0 {
            min_keep = min_keep.min(guard.retired_record_epoch);
        }
        if let Some(ref active) = guard.active_track {
            min_keep = min_keep.min(active.params.epoch);
        }
        guard.epoch_ts_floor.retain(|&ep, _| ep >= min_keep);
        guard.epoch_frame_floor.retain(|&ep, _| ep >= min_keep);
    }

    /// Unlinks a closed `TrackWeak` from `moq_net::broadcast::BroadcastState`'s `WeakCache`
    /// immediately so its `TrackState` and cached groups leave `MobileRamPool` right away
    /// instead of remaining pinned across `MODE_STANDBY` until the next `create_track`.
    fn reclaim_closed_track_locked(guard: &IngestState, epoch: u64) {
        if epoch > 0
            && let Some(ref route) = guard.route_holder
        {
            let _ = route
                .broadcast()
                .consume()
                .track(&format!("video_e{epoch}"));
        }
    }

    fn finish_active_track_locked(
        guard: &mut IngestState,
        keep_record_for_drain: bool,
    ) -> Option<(u64, u32)> {
        if let Some(mut active) = guard.active_track.take() {
            if let Some(g) = active.current_group.take() {
                let _ = g.finish();
            }
            let finished = active.track_producer.finish().ok();
            if keep_record_for_drain && active.params.mode == MODE_RECORD {
                let prev_retired_ep = guard.retired_record_epoch;
                guard.retired_record_track = finished;
                guard.retired_record_epoch = active.params.epoch;
                guard.retired_record_spec = Some(TrackSpec {
                    width: active.params.width,
                    height: active.params.height,
                    nominal_fps: active.params.nominal_fps,
                    rotation_90: active.rotation_90,
                    mirror_h: active.params.mirror_h,
                    color_spec: active.color_spec,
                });
                guard.last_record_groups = active.group_count;
                if prev_retired_ep != active.params.epoch {
                    Self::reclaim_closed_track_locked(guard, prev_retired_ep);
                }
                return Some((active.params.epoch, active.group_count));
            } else if active.params.mode == MODE_RECORD {
                let prev_retired_ep = guard.retired_record_epoch;
                drop(finished);
                guard.retired_record_track = None;
                guard.retired_record_epoch = 0;
                guard.retired_record_spec = None;
                guard.last_record_groups = 0;
                Self::reclaim_closed_track_locked(guard, prev_retired_ep);
                Self::reclaim_closed_track_locked(guard, active.params.epoch);
            } else {
                drop(finished);
                Self::reclaim_closed_track_locked(guard, active.params.epoch);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{ChromaSiting, ColorMatrix, ColorRange};

    #[test]
    fn epoch_floors_prune_obsolete_entries_while_keeping_retired_epoch() {
        let engine = MediaIngestEngine::new(
            Arc::new(MasterClock::new()),
            Arc::new(MobileRamPool::new(4 << 20)),
        );
        let mut g = engine.state.lock().unwrap();
        for ep in 1..=5 {
            g.epoch_ts_floor.insert(ep, ep * 100);
            g.epoch_frame_floor.insert(ep, ep as u32);
        }
        g.retired_record_epoch = 3;
        g.current_epoch = 5;
        MediaIngestEngine::prune_epoch_floors_locked(&mut g);
        assert!(!g.epoch_ts_floor.contains_key(&1));
        assert!(!g.epoch_ts_floor.contains_key(&2));
        assert!(g.epoch_ts_floor.contains_key(&3));
        assert!(g.epoch_ts_floor.contains_key(&5));
        assert_eq!(g.epoch_frame_floor.len(), 3);

        g.retired_record_epoch = 0;
        MediaIngestEngine::prune_epoch_floors_locked(&mut g);
        assert_eq!(
            g.epoch_ts_floor.keys().copied().collect::<Vec<_>>(),
            vec![5]
        );
        assert_eq!(
            g.epoch_frame_floor.keys().copied().collect::<Vec<_>>(),
            vec![5]
        );
    }

    #[test]
    fn end_track_and_begin_track_report_ended_record_epoch_after_set_mode_epoch() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _guard = rt.enter();

        let ram_pool = Arc::new(MobileRamPool::new(4 << 20));
        let mut cfg = origin::Config::default();
        cfg.pool = ram_pool.pool().clone();
        let (origin_prod, _driver) = origin::Producer::new(cfg);

        let engine = MediaIngestEngine::new(Arc::new(MasterClock::new()), Arc::clone(&ram_pool));
        let host_id = iroh::SecretKey::generate().public();
        engine
            .attach_session(host_id, "cam_1".to_string(), origin_prod, MODE_RECORD, 2)
            .unwrap();

        let rec_params = TrackBeginParams {
            mode: MODE_RECORD,
            epoch: 2,
            width: 1920,
            height: 1080,
            nominal_fps: 240,
            bitrate_bps: 24_000_000,
            rotation_90: 0,
            mirror_h: false,
        };
        assert_eq!(engine.begin_track(rec_params).unwrap(), None);
        let idr = [0u8, 0, 0, 1, 0x26, 0x01, 0xAA, 0xBB];
        engine
            .push_annexb(&idr, &[], clock_mono_us(), true)
            .unwrap();
        engine
            .push_annexb(&idr, &[], clock_mono_us() + 20_000, true)
            .unwrap();

        // Simulate Host stopping recording: SetCaptureState(MODE_LIVE, epoch=3) arrives BEFORE end_track().
        engine.set_mode_epoch(MODE_LIVE, 3);
        assert_eq!(
            engine.end_track(),
            Some((2, 2)),
            "end_track must report the finished RECORD epoch (2), not the newly received LIVE epoch (3)"
        );
        let expected_rec_spec = TrackSpec {
            width: 1920,
            height: 1080,
            nominal_fps: 240,
            rotation_90: Rotation90::Deg0,
            mirror_h: false,
            color_spec: ColorSpec::default(),
        };
        assert_eq!(
            engine.retired_record_summary(),
            Some((2, 2, Some(expected_rec_spec)))
        );
        assert!(engine.release_retired_record(2));
        assert_eq!(engine.retired_record_summary(), None);
        assert_eq!(engine.end_track(), None);

        // Also verify direct RECORD(epoch=4) -> LIVE(epoch=5) via begin_track returns retired summary.
        let mut rec4 = rec_params;
        rec4.epoch = 4;
        assert_eq!(engine.begin_track(rec4).unwrap(), None);
        engine
            .push_annexb(&idr, &[], clock_mono_us() + 40_000, true)
            .unwrap();
        engine.set_mode_epoch(MODE_LIVE, 5);
        let live5 = TrackBeginParams {
            mode: MODE_LIVE,
            epoch: 5,
            width: 1280,
            height: 720,
            nominal_fps: 60,
            bitrate_bps: 3_000_000,
            rotation_90: 0,
            mirror_h: false,
        };
        assert_eq!(engine.begin_track(live5).unwrap(), Some((4, 1)));
        assert_eq!(
            engine.retired_record_summary(),
            Some((4, 1, Some(expected_rec_spec)))
        );
    }

    #[test]
    fn leading_inter_frames_before_first_keyframe_are_dropped_cleanly() {
        let clock = Arc::new(MasterClock::new());
        let ram_pool = Arc::new(MobileRamPool::new(16 << 20));
        let engine = MediaIngestEngine::new(clock, Arc::clone(&ram_pool));

        let mut origin_cfg = origin::Config::default();
        origin_cfg.pool = ram_pool.pool().clone();
        let (origin_prod, _driver) = origin::Producer::new(origin_cfg);
        let host_id = iroh::SecretKey::from_bytes(&[9u8; 32]).public();
        engine
            .attach_session(host_id, "cam_1".to_string(), origin_prod, MODE_RECORD, 10)
            .unwrap();

        let rec_params = TrackBeginParams {
            mode: MODE_RECORD,
            epoch: 10,
            width: 1920,
            height: 1080,
            nominal_fps: 60,
            bitrate_bps: 12_000_000,
            rotation_90: 0,
            mirror_h: false,
        };
        engine.begin_track(rec_params).unwrap();

        // In-flight P-frames arriving from a reused encoder before the forced IDR must NOT open group 0.
        let p_frame = [0u8, 0, 0, 1, 0x02, 0x01, 0x11, 0x22];
        let idr_frame = [0u8, 0, 0, 1, 0x26, 0x01, 0xAA, 0xBB];
        let t0 = clock_mono_us();
        engine.push_annexb(&p_frame, &[], t0, false).unwrap();
        engine
            .push_annexb(&p_frame, &[], t0 + 16_666, false)
            .unwrap();
        {
            let g = engine.state.lock().unwrap();
            let tr = g.active_track.as_ref().expect("active track");
            assert!(tr.current_group.is_none());
            assert_eq!(tr.group_count, 0);
            assert_eq!(tr.next_frame_id, 0);
            assert_eq!(g.encoded_frames, 0);
        }

        // First IDR cleanly starts group 0 with frame_id 0, followed by P-frame frame_id 1.
        engine
            .push_annexb(&idr_frame, &[], t0 + 33_333, true)
            .unwrap();
        engine
            .push_annexb(&p_frame, &[], t0 + 50_000, false)
            .unwrap();
        {
            let g = engine.state.lock().unwrap();
            let tr = g.active_track.as_ref().expect("active track");
            assert!(tr.current_group.is_some());
            assert_eq!(tr.group_count, 1);
            assert_eq!(tr.next_frame_id, 2);
            assert_eq!(tr.current_gop_idr_frame_id, 0);
            assert_eq!(g.encoded_frames, 2);
        }
    }

    #[test]
    fn release_retired_record_reclaims_ram_pool_immediately_in_standby() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _guard = rt.enter();

        let ram_pool = Arc::new(MobileRamPool::new(64 << 20));
        let mut cfg = origin::Config::default();
        cfg.pool = ram_pool.pool().clone();
        let (origin_prod, _driver) = origin::Producer::new(cfg);

        let engine = MediaIngestEngine::new(Arc::new(MasterClock::new()), Arc::clone(&ram_pool));
        let host_id = iroh::SecretKey::from_bytes(&[7u8; 32]).public();
        engine
            .attach_session(host_id, "cam_1".to_string(), origin_prod, MODE_RECORD, 2)
            .unwrap();

        let rec_params = TrackBeginParams {
            mode: MODE_RECORD,
            epoch: 2,
            width: 4096,
            height: 3072,
            nominal_fps: 30,
            bitrate_bps: 23_000_000,
            rotation_90: 1,
            mirror_h: false,
        };
        engine.begin_track(rec_params).unwrap();

        let mut payload = vec![0u8; 256 * 1024];
        payload[..6].copy_from_slice(&[0, 0, 0, 1, 0x26, 0x01]);
        let t0 = clock_mono_us();
        for i in 0..8u64 {
            engine
                .push_annexb(&payload, &[], t0 + (i as i64) * 33_333, true)
                .unwrap();
        }
        assert!(
            ram_pool.ram_used_bytes() >= 2 * 1024 * 1024,
            "expected >= 2 MiB cached in RECORD ram_pool, got {}",
            ram_pool.ram_used_bytes()
        );

        // Stop recording into MODE_STANDBY (no new LIVE track created) and confirm ArchiveDrained.
        engine.set_mode_epoch(crate::protocol::MODE_STANDBY, 3);
        assert_eq!(engine.end_track(), Some((2, 8)));
        assert!(engine.release_retired_record(2));
        assert_eq!(
            ram_pool.ram_used_bytes(),
            0,
            "retired RECORD track groups must be freed from MobileRamPool immediately in STANDBY"
        );
    }

    #[test]
    fn begin_track_rejects_invalid_rotation_and_update_track_color_spec_packs_lmf1() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _guard = rt.enter();

        let ram_pool = Arc::new(MobileRamPool::new(4 << 20));
        let mut cfg = origin::Config::default();
        cfg.pool = ram_pool.pool().clone();
        let (origin_prod, driver) = origin::Producer::new(cfg);
        let driver_task = rt.spawn(async move {
            let _ = moq_net::clock::run(driver).await;
        });

        let engine = MediaIngestEngine::new(Arc::new(MasterClock::new()), Arc::clone(&ram_pool));
        let host_id = iroh::SecretKey::from_bytes(&[11u8; 32]).public();
        let origin_sub = origin_prod.consume();
        engine
            .attach_session(host_id, "cam_1".to_string(), origin_prod, MODE_RECORD, 1)
            .unwrap();

        let bad_params = TrackBeginParams {
            mode: MODE_RECORD,
            epoch: 1,
            width: 1920,
            height: 1080,
            nominal_fps: 60,
            bitrate_bps: 10_000_000,
            rotation_90: 4,
            mirror_h: false,
        };
        assert!(matches!(
            engine.begin_track(bad_params),
            Err(ClientError::InvalidConfig(_))
        ));

        let good_params = TrackBeginParams {
            rotation_90: 2,
            ..bad_params
        };
        engine.begin_track(good_params).unwrap();
        assert_eq!(
            engine.active_track_spec().unwrap().1.color_spec,
            ColorSpec::default()
        );

        let updated_color = ColorSpec {
            matrix: ColorMatrix::Bt601,
            range: ColorRange::Full,
            siting: ChromaSiting::TopLeft,
        };
        let updated = engine
            .update_track_color_spec(updated_color)
            .expect("color spec update returns TrackStarted spec");
        assert_eq!(updated.0, 1);
        assert_eq!(updated.1.color_spec, updated_color);
        assert_eq!(updated.1.rotation_90, Rotation90::Deg180);
        // Idempotent second call returns None
        assert!(engine.update_track_color_spec(updated_color).is_none());

        // Frame 0 pushed after pre-frame-0 update carries updated ColorSpec and Rotation90 in LMF1.
        let idr = [0u8, 0, 0, 1, 0x26, 0x01, 0xAA, 0xBB];
        engine
            .push_annexb(&idr, &[], clock_mono_us(), true)
            .unwrap();
        let route_path = moq_broadcast_path(&host_id, "cam_1");
        let (hdr, _) = rt.block_on(async {
            let timeout = std::time::Duration::from_secs(2);
            let broadcast = tokio::time::timeout(timeout, origin_sub.request(&route_path, None))
                .await
                .expect("request timeout")
                .expect("request broadcast");
            let track = broadcast.track("video_e1").expect("video_e1");
            let mut sub = tokio::time::timeout(
                timeout,
                track.subscribe(moq_net::track::Subscription::default()),
            )
            .await
            .expect("subscribe timeout")
            .expect("subscribe");
            let mut group = tokio::time::timeout(timeout, kio::wait(|w| sub.poll_recv_group(w)))
                .await
                .expect("group timeout")
                .expect("poll")
                .expect("group 0");
            let frame = tokio::time::timeout(timeout, group.read_frame())
                .await
                .expect("frame timeout")
                .expect("read ok")
                .expect("frame 0");
            Lmf1Header::unpack_frame(&frame.payload).expect("decode LMF1")
        });
        assert_eq!(hdr.rotation_90, Rotation90::Deg180);
        assert_eq!(hdr.color_spec().expect("color spec"), updated_color);
        for invalid in 12..=15u8 {
            assert!(ColorSpec::try_from(invalid).is_err());
        }
        driver_task.abort();
    }
}
