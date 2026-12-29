use std::collections::VecDeque;
use std::sync::atomic::{AtomicU8, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use bytes::Bytes;
use tokio::sync::{Notify, mpsc};

use crate::clock::{MasterClock, clock_mono_us};
use crate::mobile_client::spool::{MobileEpochSpool, SpoolAppendOutcome};
use crate::protocol::{
    ClientError, ClientMsg, ColorSpec, LIVE_MOBILE_RAM_BUDGET_BYTES, LtpFrameHeader,
    MIN_LIVE_ABR_BITRATE_BPS, MODE_LIVE, MODE_RECORD, MODE_STANDBY, MobileEvent,
    MobileEventListener, Rotation90, TrackBeginParams, TrackStopReason, annexb_has_parameter_sets,
    extract_hevc_sps_max_sub_layers_minus1, extract_hevc_tid, hvcc_to_annexb_bytes,
};

struct ActiveTrackState {
    params: TrackBeginParams,
    rotation_90: Rotation90,
    color_spec: ColorSpec,
    sps_has_sublayers: Option<bool>,
    /// Locked MasterClock offset captured on the first keyframe of a `MODE_RECORD` epoch so
    /// intra-epoch frame deltas remain strictly faithful to camera monotonic hardware timestamps.
    record_offset_us: Option<i64>,
    /// Last committed `capture_utc_us` in the current `MODE_RECORD` epoch to guarantee strictly
    /// monotonic timestamps across initial `ClockPong` calibration steps.
    last_record_utc_us: Option<i64>,
    has_irap: bool,
    next_frame_id: u32,
    gop_idr_frame_id: u32,
    base_seq: u32,
}

struct DrainSyncState {
    last_emitted_active: bool,
    emitting: bool,
    dirty: bool,
}

struct DrainEmitGuard<'a> {
    lock: &'a Mutex<DrainSyncState>,
    disarmed: bool,
}

impl Drop for DrainEmitGuard<'_> {
    fn drop(&mut self) {
        if !self.disarmed {
            let mut st = self.lock.lock().unwrap_or_else(|e| e.into_inner());
            st.emitting = false;
        }
    }
}

pub(super) struct LiveQueuedFrame {
    pub(super) header: LtpFrameHeader,
    pub(super) annexb: Bytes,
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
    drain_state_lock: Mutex<DrainSyncState>,
    pub(super) live_notify: Arc<Notify>,
    pub(super) backfill_notify: Arc<Notify>,
    ctrl_forward_tx: RwLock<Option<mpsc::UnboundedSender<ClientMsg>>>,
    push_lock: Mutex<()>,
    inner: Mutex<IngestInner>,
}

impl MediaIngest {
    pub(super) fn new(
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
            drain_state_lock: Mutex::new(DrainSyncState {
                last_emitted_active: false,
                emitting: false,
                dirty: false,
            }),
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

    pub(super) fn set_ctrl_sender(&self, tx: Option<mpsc::UnboundedSender<ClientMsg>>) {
        *self
            .ctrl_forward_tx
            .write()
            .unwrap_or_else(|e| e.into_inner()) = tx;
    }

    pub(super) fn send_ctrl(&self, msg: ClientMsg) {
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
    pub(super) fn is_streaming(&self) -> bool {
        matches!(self.current_mode(), MODE_LIVE | MODE_RECORD)
    }

    pub(crate) fn sync_backfill_drain_state(&self) {
        let mut emit_guard = DrainEmitGuard {
            lock: &self.drain_state_lock,
            disarmed: true,
        };
        loop {
            let next_emit = {
                let mut st = self
                    .drain_state_lock
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if emit_guard.disarmed {
                    if st.emitting {
                        // Another emitter (or an outer frame on this thread) owns callback delivery;
                        // mark dirty so it re-evaluates in strict order after returning without deadlock.
                        st.dirty = true;
                        return;
                    }
                } else if !st.dirty {
                    st.emitting = false;
                    emit_guard.disarmed = true;
                    return;
                }
                st.dirty = false;

                let mode = self.mode_atomic.load(Ordering::Acquire);
                let remaining = if mode == MODE_RECORD {
                    0
                } else {
                    self.spool.unacked_frames()
                };
                let want_active = mode != MODE_RECORD && remaining > 0;
                if want_active != st.last_emitted_active {
                    st.last_emitted_active = want_active;
                    st.emitting = true;
                    emit_guard.disarmed = false;
                    Some((want_active, remaining))
                } else {
                    st.emitting = false;
                    emit_guard.disarmed = true;
                    None
                }
            };

            let Some((active, remaining_frames)) = next_emit else {
                return;
            };
            self.listener
                .on_event(MobileEvent::BackfillDrainStateChanged {
                    active,
                    remaining_frames,
                });
        }
    }

    pub(super) fn set_memory_pressure(&self, under_pressure: bool) {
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

    pub(super) fn set_configured_live_bitrate(&self, bps: u32) {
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

    pub(super) fn reset_to_standby(&self) {
        {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            self.reset_track_state_locked(&mut g);
            g.current_epoch = 0;
            g.configured_live_bitrate_bps = 0;
        }
        self.sync_backfill_drain_state();
    }

    pub(super) fn set_mode_epoch_hint(&self, hw_mode: u8, epoch: u32) {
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

    pub(super) fn begin_track(&self, params: TrackBeginParams) -> Result<(), ClientError> {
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
                last_record_utc_us: None,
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

    pub(super) fn update_track_color_spec(&self, color_spec: ColorSpec) {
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

    pub(super) fn push_hvcc(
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
                let (lock_now, off) = if let Some(off) = tr.record_offset_us {
                    (Some(off), off)
                } else {
                    // Acquire `initialized` before loading `offset_us` to pair with
                    // `MasterClock::update_sample`'s Release store order.
                    let synced = self.clock.is_synchronized();
                    let off = self.clock.offset_us();
                    (synced.then_some(off), off)
                };
                let raw_utc = capture_mono_us.saturating_add(off);
                let clamped_utc = match tr.last_record_utc_us {
                    Some(prev) if raw_utc <= prev => prev.saturating_add(1),
                    _ => raw_utc,
                };
                (lock_now, clamped_utc)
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
                    drop(_push_guard);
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
                    if is_record {
                        tr.last_record_utc_us = Some(header.capture_utc_us);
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

    pub(super) fn end_track(&self) -> Result<(), ClientError> {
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

    pub(super) fn pop_live_frame(&self, skip_non_irap: bool) -> Option<LiveQueuedFrame> {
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

    pub(super) fn drop_stale_non_irap_live(&self) {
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

    pub(super) fn request_keyframe(&self) {
        self.listener.on_event(MobileEvent::RequestKeyframe);
    }

    pub(super) fn step_down_live_bitrate(&self, num: u64, den: u64) -> bool {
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

    pub(super) fn step_up_live_bitrate(&self, num: u64, den: u64) -> bool {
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

    pub(super) fn current_and_target_live_bitrate(&self) -> (u8, u32, u32, u16) {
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

    pub(super) fn telemetry_fields(&self) -> (u16, u32, u64, u32) {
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

#[cfg(test)]
mod tests {
    use std::sync::OnceLock;

    use super::*;
    use crate::clock::ClockPong;
    use crate::mobile_client::session::{LumaMobileClient, MobileTestOptions};
    use crate::protocol::ClientConfig;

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

        // 1. Positive calibration step: uncalibrated seed (+5s) -> ClockPong (+10s) adopts & locks smoothly.
        let pos_uncal_off = 5_000_000i64;
        client
            .shared
            .clock
            .seed_from_host_utc(clock_mono_us() + pos_uncal_off);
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
        let idr = [
            0u8, 0, 0, 1, 0x40, 0x01, 0, 0, 0, 1, 0x42, 0x01, 0x01, 0, 0, 0, 1, 0x44, 0x01, 0, 0,
            0, 1, 0x26, 0x01,
        ];
        let pframe = [0u8, 0, 0, 1, 0x02, 0x01];
        let step = 8_333i64;
        client
            .begin_track(pre_params)
            .expect("begin uncal record track");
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
        let uncal_f0 = client.shared.ingest.pop_live_frame(false).expect("uncal f0");
        let cal_f1 = client.shared.ingest.pop_live_frame(false).expect("cal f1");
        assert!(cal_f1.header.capture_utc_us > uncal_f0.header.capture_utc_us);
        assert_eq!(cal_f1.header.capture_utc_us, 1_500_000 + step + initial_off);

        // 2. Negative calibration step: derive calibrated offset directly from the actual seeded
        //    offset (`seeded_off - 20ms`) so OS preemption between `clock_mono_us()` calls cannot
        //    skew the exact -20ms backward shift; timestamps must clamp monotonically (>= prev + 1)
        //    until calibrated time catches up, and then resume normal tracking.
        client.shared.clock.reset_filter();
        client
            .shared
            .clock
            .seed_from_host_utc(clock_mono_us() + initial_off + 20_000);
        assert!(!client.shared.clock.is_synchronized());
        let seeded_off = client.shared.clock.offset_us();
        let neg_cal_off = seeded_off - 20_000;
        let mut neg_params = pre_params;
        neg_params.epoch = 60;
        client.begin_track(neg_params).expect("begin neg-step epoch");
        client
            .shared
            .ingest
            .push_annexb(&idr, &[], 1_500_000, true)
            .expect("push neg f0");
        let neg_f0 = client.shared.ingest.pop_live_frame(false).expect("neg f0");
        assert_eq!(neg_f0.header.capture_utc_us, 1_500_000 + seeded_off);
        let neg_f0_ts = neg_f0.header.capture_utc_us;

        client.shared.clock.update_sample(
            &ClockPong {
                t1_mono_us: 1_000_000,
                host_utc_us: 1_000_000 + neg_cal_off + 500,
            },
            1_001_000,
        );
        assert_eq!(client.shared.clock.offset_us(), neg_cal_off);
        for k in 1..=4i64 {
            client
                .shared
                .ingest
                .push_annexb(&pframe, &[], 1_500_000 + k * step, false)
                .expect("push neg pframe");
        }
        let nf1 = client.shared.ingest.pop_live_frame(false).expect("nf1");
        let nf2 = client.shared.ingest.pop_live_frame(false).expect("nf2");
        let nf3 = client.shared.ingest.pop_live_frame(false).expect("nf3");
        let nf4 = client.shared.ingest.pop_live_frame(false).expect("nf4");
        assert_eq!(nf1.header.capture_utc_us, neg_f0_ts + 1);
        assert_eq!(nf2.header.capture_utc_us, neg_f0_ts + 2);
        // Frame 3: 3 * 8333 = 24_999us > exact 20_000us backward shift -> calibrated time catches up.
        assert_eq!(nf3.header.capture_utc_us, 1_500_000 + 3 * step + neg_cal_off);
        assert!(nf3.header.capture_utc_us > nf2.header.capture_utc_us);
        assert_eq!(nf4.header.capture_utc_us - nf3.header.capture_utc_us, step);

        // Restore `initial_off` cleanly before epoch 7 checks mid-epoch offset lock.
        client.shared.clock.reset_filter();
        client.shared.clock.update_sample(
            &ClockPong {
                t1_mono_us: 1_000_000,
                host_utc_us: 1_000_000 + initial_off + 500,
            },
            1_001_000,
        );
        assert_eq!(client.shared.clock.offset_us(), initial_off);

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
    fn reentrant_drain_state_listener_does_not_deadlock() {
        struct ReentrantListener {
            client: OnceLock<Arc<LumaMobileClient>>,
            events: Mutex<Vec<(bool, u32)>>,
        }
        impl MobileEventListener for ReentrantListener {
            fn on_event(&self, event: MobileEvent) {
                if let MobileEvent::BackfillDrainStateChanged {
                    active,
                    remaining_frames,
                } = event
                {
                    self.events.lock().unwrap().push((active, remaining_frames));
                    if let Some(c) = self.client.get() {
                        // Re-entrantly touch telemetry + drain_state_lock from inside the callback.
                        let _ = c.get_telemetry();
                        if active {
                            c.shared.spool.abandon_all();
                        }
                        c.shared.ingest.sync_backfill_drain_state();
                    }
                }
            }
        }

        struct Proxy(Arc<ReentrantListener>);
        impl MobileEventListener for Proxy {
            fn on_event(&self, event: MobileEvent) {
                self.0.on_event(event);
            }
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let listener = Arc::new(ReentrantListener {
            client: OnceLock::new(),
            events: Mutex::new(Vec::new()),
        });
        let client = LumaMobileClient::new_with_test_opts(
            ClientConfig {
                device_seed: String::new(),
                storage_dir: dir.path().to_string_lossy().into_owned(),
            },
            MobileTestOptions::loopback(),
            Box::new(Proxy(Arc::clone(&listener))),
        )
        .expect("mobile client");
        let _ = listener.client.set(Arc::clone(&client));

        let idr = [
            0u8, 0, 0, 1, 0x40, 0x01, 0, 0, 0, 1, 0x42, 0x01, 0x01, 0, 0, 0, 1, 0x44, 0x01, 0, 0,
            0, 1, 0x26, 0x01,
        ];
        client
            .begin_track(TrackBeginParams {
                mode: MODE_RECORD,
                epoch: 15,
                width: 1280,
                height: 720,
                nominal_fps: 60,
                bitrate_bps: 8_000_000,
                rotation_90: 0,
                mirror_h: false,
            })
            .expect("begin record");
        client
            .push_annexb_frame(&idr, &[], 100_000, true)
            .expect("push idr");
        // Ending the track triggers BackfillDrainStateChanged(true, 1); the re-entrant listener
        // abandons the spool and calls sync_backfill_drain_state() again without deadlocking.
        client.end_track().expect("end track");

        let recorded = listener.events.lock().unwrap().clone();
        assert_eq!(recorded, vec![(true, 1), (false, 0)]);
        client.disconnect();
    }
}
