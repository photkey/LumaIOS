use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use bytes::Bytes;
use iroh::endpoint::{Connection, SendStream};
use tokio_util::sync::CancellationToken;
use tracing::warn;

use crate::clock::clock_mono_us;
use crate::mobile_client::spool::{
    BackfillBatchPoll, STREAMING_BACKFILL_MIN_AGE_MS, SpooledFrame,
};
use crate::protocol::{
    BACKFILL_INFLIGHT_DRAIN_MAX_BYTES, BACKFILL_INFLIGHT_STREAMING_MAX_BYTES, LTP_FRAME_HEADER_LEN,
    MODE_LIVE, MODE_RECORD, PRIO_BACKFILL, PRIO_BACKFILL_SEALED, PRIO_LIVE_BASE, PRIO_LIVE_ENH,
    UNI_STREAM_BACKFILL, UNI_STREAM_LIVE_FRAME,
};

use super::path_health::{BackfillHealthTracker, FailoverReason, FailoverTarget};
use super::session::SessionShared;

const LIVE_SEND_STALL_TIMEOUT: Duration = Duration::from_millis(250);
const LIVE_IRAP_HARD_STALL_TIMEOUT: Duration = Duration::from_millis(1200);
const LIVE_ABR_CONGESTION_COOLDOWN: Duration = Duration::from_millis(800);
const LIVE_ABR_STALL_COOLDOWN: Duration = Duration::from_millis(300);
const BACKFILL_DRAIN_STREAMS: usize = 4;
const BACKFILL_CHUNK_MAX_BYTES: usize = 1024 * 1024;
const BACKFILL_CHUNK_MAX_FRAMES: usize = 32;

#[inline]
const fn backfill_stream_priority(has_sealed_unacked: bool) -> i32 {
    if has_sealed_unacked {
        PRIO_BACKFILL_SEALED
    } else {
        PRIO_BACKFILL
    }
}

#[inline]
fn live_failover_stall_timeout(shared: &SessionShared) -> Option<Duration> {
    shared
        .next_failover_target()
        .map(FailoverTarget::live_stall_timeout)
}

#[inline]
fn live_failover_deadline(
    state: &LiveSenderState,
    shared: &SessionShared,
    now: Instant,
) -> Option<Instant> {
    let timeout = live_failover_stall_timeout(shared)?;
    let st = state.stall_since?;
    let mut deadline = st + timeout;
    if let Some(rem) = shared.failover_cooldown_remaining() {
        deadline = deadline.max(now + rem);
    }
    Some(deadline)
}

#[inline]
fn backfill_health_deadline(
    health: &BackfillHealthTracker,
    shared: &SessionShared,
    now: Instant,
) -> Option<Instant> {
    let target = shared.next_failover_target()?;
    let mut deadline = health.next_check_deadline(now, target.is_cellular_fast())?;
    if let Some(rem) = shared.failover_cooldown_remaining() {
        deadline = deadline.max(now + rem);
    }
    Some(deadline)
}

#[inline]
fn evaluate_backfill_health_failover(
    health: &BackfillHealthTracker,
    shared: &Arc<SessionShared>,
    now: Instant,
) -> bool {
    let Some(target) = shared.next_failover_target() else {
        return false;
    };
    let Some(reason) = health.evaluate(now, target.is_cellular_fast()) else {
        return false;
    };
    shared.maybe_trigger_path_failover(reason)
}

#[inline]
fn compute_live_stall_timeouts(srtt_us: u64) -> (Duration, Duration) {
    let srtt = Duration::from_micros(srtt_us);
    let non_irap = LIVE_SEND_STALL_TIMEOUT.max(srtt.saturating_mul(3));
    let irap = LIVE_IRAP_HARD_STALL_TIMEOUT.max(srtt.saturating_mul(4));
    (non_irap, irap)
}

/// Computes SRTT-anchored SVC enhancement-shedding (`skip_enh_thresh`) and soft congestion
/// (`congestion_thresh`) thresholds above the physical `>= 1 * SRTT + peer_ack_delay` FIN-ACK floor.
#[inline]
fn compute_live_congestion_thresholds(srtt_us: u64, nominal_fps: u16) -> (Duration, Duration) {
    let srtt = Duration::from_micros(srtt_us);
    let fps = u64::from(nominal_fps.clamp(1, 240));
    let frame_interval_us = 1_000_000u64 / fps;
    let enh_margin = Duration::from_micros(frame_interval_us * 2).max(Duration::from_millis(45));
    let skip_enh_thresh = srtt.saturating_add(srtt / 2).saturating_add(enh_margin);
    let congestion_thresh = srtt
        .saturating_add(Duration::from_millis(120))
        .max(skip_enh_thresh.saturating_add(Duration::from_millis(35)));
    (skip_enh_thresh, congestion_thresh)
}

#[inline]
fn live_gop_skip_backlog_frames(nominal_fps: u16) -> usize {
    (usize::from(nominal_fps.clamp(1, 240)) / 5).max(4)
}

#[inline]
fn should_trigger_record_gop_skip(
    non_irap_oldest_age: Duration,
    congestion_thresh: Duration,
    queued_frames: usize,
    has_irap_behind_non_irap: bool,
    nominal_fps: u16,
) -> bool {
    non_irap_oldest_age > congestion_thresh
        && (has_irap_behind_non_irap || queued_frames >= live_gop_skip_backlog_frames(nominal_fps))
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
        return std::future::pending::<usize>().await;
    }
    // Stack-pinned zero-box fast paths for 1–2 concurrent live streams (typical LAN/Wi-Fi).
    if in_flight.len() == 1 && in_flight[0].stopped.is_none() {
        if in_flight[0].stream.priority().is_err() {
            in_flight.pop();
            return 1;
        }
        let _ = in_flight[0].stream.stopped().await;
        in_flight.pop();
        return 1;
    }
    if in_flight.len() == 2
        && in_flight[0].stopped.is_none()
        && in_flight[1].stopped.is_none()
    {
        let reaped = reap_ready_in_flight(in_flight);
        if reaped > 0 {
            return reaped;
        }
        let idx = tokio::select! {
            _ = in_flight[0].stream.stopped() => 0usize,
            _ = in_flight[1].stream.stopped() => 1usize,
        };
        in_flight.swap_remove(idx);
        return 1 + reap_ready_in_flight(in_flight);
    }

    std::future::poll_fn(|cx| {
        // Pass 1: reap already-finished or already-boxed streams without allocating new boxes.
        let mut completed = 0usize;
        let mut i = 0;
        while i < in_flight.len() {
            let entry = &mut in_flight[i];
            let ready = match entry.stopped.as_mut() {
                Some(fut) => fut.as_mut().poll(cx).is_ready(),
                None => entry.stream.priority().is_err(),
            };
            if ready {
                in_flight.swap_remove(i);
                completed += 1;
            } else {
                i += 1;
            }
        }
        if completed > 0 {
            return Poll::Ready(completed);
        }

        // Pass 2: lazily box only remaining unboxed streams so the task registers wakers.
        let mut i = 0;
        while i < in_flight.len() {
            let entry = &mut in_flight[i];
            if entry.stopped.is_none() {
                let mut fut = Box::pin(entry.stream.stopped());
                if fut.as_mut().poll(cx).is_ready() {
                    in_flight.swap_remove(i);
                    return Poll::Ready(1);
                }
                entry.stopped = Some(fut);
            }
            i += 1;
        }
        Poll::Pending
    })
    .await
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
        failover_deadline: Option<Instant>,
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
        if !self.in_flight.is_empty()
            && let Some(d) = failover_deadline
        {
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
        failover_deadline: Option<Instant>,
    ) -> Instant {
        let mut deadline = op_started + if op_is_irap { irap_timeout } else { non_irap_timeout };
        if let Some(d) =
            self.earliest_inflight_deadline(non_irap_timeout, irap_timeout, failover_deadline)
        {
            deadline = deadline.min(d);
        }
        if let Some(d) = failover_deadline {
            deadline = deadline.min(d);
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
        let mut reset_drops = 0u32;
        if let Some(mut s) = active_send {
            let _ = s.reset(0u32.into());
            reset_drops = reset_drops.saturating_add(1);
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
                reset_drops = reset_drops.saturating_add(1);
            } else {
                idx += 1;
            }
        }
        if reset_drops > 0 {
            shared.ingest.record_dropped_live_frames(reset_drops);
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
        let failover_deadline = (!failover_checked)
            .then(|| live_failover_deadline(state, shared, Instant::now()))
            .flatten();
        let wake_at = state.next_stall_deadline(
            op_started,
            frame_is_irap,
            non_irap_timeout,
            irap_timeout,
            failover_deadline,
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
                    && let Some(timeout) = live_failover_stall_timeout(shared)
                    && state.stall_elapsed(tick_now) >= timeout
                {
                    failover_checked = true;
                    if shared.maybe_trigger_path_failover(FailoverReason::LiveStall) {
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

pub(super) async fn run_live_sender_loop(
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

        let snap = shared.ingest.live_sender_snapshot();
        let mode = snap.mode;
        let cur_bitrate = snap.current_bitrate_bps;
        let target_live_bitrate = snap.configured_live_bitrate_bps;
        let now = Instant::now();
        let srtt_us = sample_live_conn_rtt_us(&conn, &shared);
        let (non_irap_timeout, irap_timeout) = compute_live_stall_timeouts(srtt_us);
        let (skip_enh_thresh, congestion_thresh) =
            compute_live_congestion_thresholds(srtt_us, snap.nominal_fps);
        let oldest_age = state
            .oldest_sent()
            .map(|t| now.saturating_duration_since(t))
            .unwrap_or(Duration::ZERO);
        let non_irap_oldest_age = state
            .oldest_non_irap_sent()
            .map(|t| now.saturating_duration_since(t))
            .unwrap_or(Duration::ZERO);
        if mode != MODE_LIVE && mode != MODE_RECORD && state.in_flight.is_empty() {
            state.stall_since = None;
        }
        if (!state.in_flight.is_empty() || snap.queued_frames > 0)
            && let Some(timeout) = live_failover_stall_timeout(&shared)
            && state.stall_elapsed(now) >= timeout
            && shared.maybe_trigger_path_failover(FailoverReason::LiveStall)
        {
            return;
        }

        if state.has_stalled_stream(now, non_irap_timeout, irap_timeout) {
            state.reset_stalled_streams(
                &shared,
                None,
                mode,
                now,
                non_irap_timeout,
                irap_timeout,
            );
        } else if mode == MODE_LIVE
            && (non_irap_oldest_age > congestion_thresh
                || oldest_age > congestion_thresh.saturating_add(Duration::from_millis(80)))
        {
            state.healthy_since = None;
            if now.saturating_duration_since(state.last_abr_step_down)
                >= LIVE_ABR_CONGESTION_COOLDOWN
            {
                let _ = shared.ingest.step_down_live_bitrate(7, 10);
                state.last_abr_step_down = now;
            }
        } else if mode == MODE_RECORD
            && should_trigger_record_gop_skip(
                non_irap_oldest_age,
                congestion_thresh,
                snap.queued_frames,
                snap.has_irap_behind_non_irap,
                snap.nominal_fps,
            )
        {
            state.healthy_since = None;
            state.jump_to_next_irap = true;
            shared.ingest.drop_stale_non_irap_live();
        }

        let link_healthy_for_step_up =
            non_irap_oldest_age <= skip_enh_thresh && oldest_age <= congestion_thresh;
        let Some(frame) = shared.ingest.pop_live_frame(state.jump_to_next_irap) else {
            let mut wake_deadline = state.earliest_inflight_deadline(
                non_irap_timeout,
                irap_timeout,
                live_failover_deadline(&state, &shared, now),
            );
            if mode == MODE_LIVE && link_healthy_for_step_up && cur_bitrate < target_live_bitrate {
                let hs = *state.healthy_since.get_or_insert(now);
                let step_up_at = (hs + Duration::from_secs(2))
                    .max(state.last_abr_step_up + Duration::from_secs(2));
                if now >= step_up_at {
                    let _ = shared.ingest.step_up_live_bitrate(6, 5);
                    state.last_abr_step_up = now;
                } else {
                    wake_deadline =
                        Some(wake_deadline.map_or(step_up_at, |cur| cur.min(step_up_at)));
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
        if non_irap_oldest_age > skip_enh_thresh && frame.header.tid() > 0 {
            state.healthy_since = None;
            shared.ingest.record_dropped_live_frames(1);
            continue;
        }
        if link_healthy_for_step_up {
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
                shared.ingest.record_dropped_live_frames(1);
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

struct BackfillStreamWriteDone {
    epoch: u32,
    sent_records: Vec<(u32, usize)>,
    stalled: bool,
    fatal_err: bool,
}

struct PendingBackfillWrite {
    epoch: u32,
    wire_bytes: usize,
    frames: Vec<SpooledFrame>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BackfillWriteDisposition {
    Continue,
    Failover,
    Fatal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BackfillOpenOutcome<T> {
    Ready(T),
    Shutdown,
    Stalled,
}

async fn drive_backfill_open_op<F, T>(
    shutdown: &CancellationToken,
    deadline: Option<Instant>,
    op: F,
) -> BackfillOpenOutcome<T>
where
    F: Future<Output = T>,
{
    tokio::select! {
        biased;
        _ = shutdown.cancelled() => BackfillOpenOutcome::Shutdown,
        res = op => BackfillOpenOutcome::Ready(res),
        _ = sleep_until_opt(deadline) => BackfillOpenOutcome::Stalled,
    }
}

fn reclaim_acked_backfill_inflight(
    sent_in_flight: &mut VecDeque<(u32, u32, usize)>,
    in_flight_bytes: &mut usize,
    last_acked_snapshot: &mut HashMap<u32, u32>,
    watermarks: &[(u32, u32)],
) -> u64 {
    for &(ep, wm) in watermarks {
        let prev = last_acked_snapshot.get(&ep).copied().unwrap_or(0);
        if wm > prev {
            last_acked_snapshot.insert(ep, wm);
        }
    }
    let mut reclaimed_bytes = 0u64;
    sent_in_flight.retain(|&(ep, fid, sz)| {
        let acked = last_acked_snapshot.get(&ep).copied().unwrap_or(0);
        let still_exists = watermarks.iter().any(|&(w_ep, _)| w_ep == ep);
        if !still_exists || fid < acked {
            *in_flight_bytes = in_flight_bytes.saturating_sub(sz);
            reclaimed_bytes = reclaimed_bytes.saturating_add(sz as u64);
            false
        } else {
            true
        }
    });
    last_acked_snapshot.retain(|ep, _| watermarks.iter().any(|&(w_ep, _)| w_ep == *ep));
    reclaimed_bytes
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

/// Packs a batch of backfill frames into zero-copy vectored wire chunks, coalescing the 1-byte
/// `UNI_STREAM_BACKFILL` stream prelude directly into the first frame's header slice so byte 0
/// is never split across a separate async write.
fn pack_backfill_wire_chunks(frames: &[SpooledFrame]) -> (Vec<Bytes>, Vec<(u32, usize)>, usize) {
    const REC_HDR_LEN: usize = 4 + LTP_FRAME_HEADER_LEN;
    let mut hdr_slab = bytes::BytesMut::with_capacity(1 + frames.len() * REC_HDR_LEN);
    let mut chunks: Vec<Bytes> = Vec::with_capacity(frames.len() * 2);
    let mut sent_records: Vec<(u32, usize)> = Vec::with_capacity(frames.len());
    let mut batch_wire_bytes = 0usize;

    for frame in frames {
        let Ok(payload_len) = u32::try_from(frame.annexb.len()) else {
            continue;
        };
        if chunks.is_empty() {
            hdr_slab.extend_from_slice(&[UNI_STREAM_BACKFILL]);
        }
        let rec_len = REC_HDR_LEN + frame.annexb.len();
        hdr_slab.extend_from_slice(&payload_len.to_le_bytes());
        hdr_slab.extend_from_slice(&frame.header.encode());
        let hdr_bytes = hdr_slab.split().freeze();
        chunks.push(hdr_bytes);
        chunks.push(frame.annexb.clone());
        sent_records.push((frame.header.frame_id, rec_len));
        batch_wire_bytes += rec_len;
    }
    (chunks, sent_records, batch_wire_bytes)
}

struct BackfillSenderState {
    sent_in_flight: VecDeque<(u32, u32, usize)>,
    retry_batches: VecDeque<(u32, Vec<SpooledFrame>)>,
    pending_writes: HashMap<tokio::task::Id, PendingBackfillWrite>,
    pending_write_bytes: usize,
    in_flight_bytes: usize,
    last_acked_snapshot: HashMap<u32, u32>,
}

impl BackfillSenderState {
    fn new() -> Self {
        Self {
            sent_in_flight: VecDeque::new(),
            retry_batches: VecDeque::new(),
            pending_writes: HashMap::new(),
            pending_write_bytes: 0,
            in_flight_bytes: 0,
            last_acked_snapshot: HashMap::new(),
        }
    }

    fn register_pending_write(
        &mut self,
        task_id: tokio::task::Id,
        epoch: u32,
        wire_bytes: usize,
        frames: Vec<SpooledFrame>,
    ) {
        self.pending_write_bytes = self.pending_write_bytes.saturating_add(wire_bytes);
        self.pending_writes.insert(
            task_id,
            PendingBackfillWrite {
                epoch,
                wire_bytes,
                frames,
            },
        );
    }

    fn apply_write_join(
        &mut self,
        joined: Result<(tokio::task::Id, BackfillStreamWriteDone), tokio::task::JoinError>,
        shared: &Arc<SessionShared>,
        shutdown_cancelled: bool,
    ) -> BackfillWriteDisposition {
        match joined {
            Ok((task_id, done)) => {
                let meta = self.pending_writes.remove(&task_id);
                let refund = meta
                    .as_ref()
                    .map(|m| m.wire_bytes)
                    .unwrap_or_else(|| done.sent_records.iter().map(|(_, sz)| *sz).sum());
                self.pending_write_bytes = self.pending_write_bytes.saturating_sub(refund);
                if done.fatal_err {
                    return BackfillWriteDisposition::Fatal;
                }
                if done.stalled {
                    if shared.maybe_trigger_path_failover(FailoverReason::BackfillWriteStall) {
                        return BackfillWriteDisposition::Failover;
                    }
                    if let Some(meta) = meta
                        && !meta.frames.is_empty()
                    {
                        self.retry_batches.push_front((meta.epoch, meta.frames));
                    }
                    return BackfillWriteDisposition::Continue;
                }
                for (fid, sz) in done.sent_records {
                    self.in_flight_bytes += sz;
                    self.sent_in_flight.push_back((done.epoch, fid, sz));
                }
                BackfillWriteDisposition::Continue
            }
            Err(join_err) => {
                if let Some(meta) = self.pending_writes.remove(&join_err.id()) {
                    self.pending_write_bytes =
                        self.pending_write_bytes.saturating_sub(meta.wire_bytes);
                    if !shutdown_cancelled && !meta.frames.is_empty() {
                        self.retry_batches.push_front((meta.epoch, meta.frames));
                    }
                }
                if join_err.is_panic() {
                    warn!("backfill write task panicked: {join_err}");
                }
                BackfillWriteDisposition::Continue
            }
        }
    }

    fn handle_open_stall(
        &mut self,
        shared: &Arc<SessionShared>,
        epoch: u32,
        frames: Vec<SpooledFrame>,
    ) -> bool {
        if !frames.is_empty() {
            self.retry_batches.push_front((epoch, frames));
        }
        shared.maybe_trigger_path_failover(FailoverReason::BackfillOpenStall)
    }
}

pub(super) async fn run_backfill_sender_loop(
    shared: Arc<SessionShared>,
    conn: Connection,
    shutdown: CancellationToken,
) {
    let mut st = BackfillSenderState::new();
    let mut active_writes: tokio::task::JoinSet<BackfillStreamWriteDone> =
        tokio::task::JoinSet::new();
    let mut health = BackfillHealthTracker::new(Instant::now());
    let mut fatal_close = false;

    loop {
        if shutdown.is_cancelled() {
            break;
        }

        let mut failover_exit = false;
        while let Some(joined) = active_writes.try_join_next_with_id() {
            match st.apply_write_join(joined, &shared, shutdown.is_cancelled()) {
                BackfillWriteDisposition::Continue => {}
                BackfillWriteDisposition::Failover => {
                    failover_exit = true;
                    break;
                }
                BackfillWriteDisposition::Fatal => {
                    fatal_close = true;
                    break;
                }
            }
        }
        if failover_exit || fatal_close {
            break;
        }

        // Reclaim in-flight bytes acknowledged via HostMsg::ArchiveWatermark across all streams.
        let watermarks = shared.spool.acked_watermarks();
        let reclaimed_bytes = reclaim_acked_backfill_inflight(
            &mut st.sent_in_flight,
            &mut st.in_flight_bytes,
            &mut st.last_acked_snapshot,
            &watermarks,
        );

        let is_streaming = shared.ingest.is_streaming();
        let has_sealed_unacked = shared.spool.has_sealed_unacked();
        let (throttle_for_live_record, desired_streams, cap) =
            compute_backfill_pacing(&conn, is_streaming, has_sealed_unacked);
        let total_inflight = st.in_flight_bytes.saturating_add(st.pending_write_bytes);
        let now = Instant::now();
        if !has_sealed_unacked {
            health.reset(now);
        } else if total_inflight > 0 {
            health.note_active(now);
            if reclaimed_bytes > 0 {
                health.record_acked_bytes(now, reclaimed_bytes);
            }
        } else if reclaimed_bytes > 0 && health.is_active() {
            health.record_acked_bytes(now, reclaimed_bytes);
        }

        if has_sealed_unacked
            && total_inflight > 0
            && evaluate_backfill_health_failover(&health, &shared, now)
        {
            break;
        }

        if total_inflight >= cap || active_writes.len() >= desired_streams {
            let failover_deadline = has_sealed_unacked
                .then(|| backfill_health_deadline(&health, &shared, now))
                .flatten();
            tokio::select! {
                _ = shutdown.cancelled() => break,
                Some(joined) = active_writes.join_next_with_id(), if !active_writes.is_empty() => {
                    match st.apply_write_join(joined, &shared, shutdown.is_cancelled()) {
                        BackfillWriteDisposition::Continue => {}
                        BackfillWriteDisposition::Failover => break,
                        BackfillWriteDisposition::Fatal => {
                            fatal_close = true;
                            break;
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
            let chunk_budget = if throttle_for_live_record {
                256 * 1024
            } else {
                BACKFILL_CHUNK_MAX_BYTES.min(cap.saturating_sub(total_inflight).max(64 * 1024))
            };
            let max_frames = if throttle_for_live_record {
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
                Ok(BackfillBatchPoll::Batch { epoch, frames, .. }) => (epoch, frames),
                Ok(BackfillBatchPoll::Wait(dur)) => {
                    let wait_now = Instant::now();
                    if !has_sealed_unacked || total_inflight == 0 {
                        health.reset(wait_now);
                    }
                    let mut wake = wait_now + dur;
                    if has_sealed_unacked
                        && total_inflight > 0
                        && let Some(fd) = backfill_health_deadline(&health, &shared, wait_now)
                    {
                        wake = wake.min(fd);
                    }
                    tokio::select! {
                        _ = shutdown.cancelled() => break,
                        Some(joined) = active_writes.join_next_with_id(), if !active_writes.is_empty() => {
                            match st.apply_write_join(joined, &shared, shutdown.is_cancelled()) {
                                BackfillWriteDisposition::Continue => {}
                                BackfillWriteDisposition::Failover => break,
                                BackfillWriteDisposition::Fatal => {
                                    fatal_close = true;
                                    break;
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
                    let idle_now = Instant::now();
                    if !has_sealed_unacked || total_inflight == 0 {
                        health.reset(idle_now);
                    } else if evaluate_backfill_health_failover(&health, &shared, idle_now) {
                        break;
                    }
                    let failover_deadline = (has_sealed_unacked && total_inflight > 0)
                        .then(|| backfill_health_deadline(&health, &shared, idle_now))
                        .flatten();
                    tokio::select! {
                        _ = shutdown.cancelled() => break,
                        Some(joined) = active_writes.join_next_with_id(), if !active_writes.is_empty() => {
                            match st.apply_write_join(joined, &shared, shutdown.is_cancelled()) {
                                BackfillWriteDisposition::Continue => {}
                                BackfillWriteDisposition::Failover => break,
                                BackfillWriteDisposition::Fatal => {
                                    fatal_close = true;
                                    break;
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

        let (mut chunks, sent_records, batch_wire_bytes) = pack_backfill_wire_chunks(&frames);
        if chunks.is_empty() {
            continue;
        }

        // Open a dedicated uni stream per batch and finish it immediately after write so
        // `stream.reset(0)` on a stalled batch can NEVER abort earlier unacked batches.
        let stall_timeout = (!throttle_for_live_record)
            .then(|| {
                shared
                    .next_failover_target()
                    .map(FailoverTarget::backfill_stall_timeout)
            })
            .flatten();
        let cooldown_rem = shared.failover_cooldown_remaining();
        let open_deadline = stall_timeout.map(|dur| {
            let open_now = Instant::now();
            let eff = cooldown_rem.map_or(dur, |rem| dur.max(rem));
            open_now + eff
        });
        let write_timeout = stall_timeout.map(|dur| cooldown_rem.map_or(dur, |rem| dur.max(rem)));
        let mut stream =
            match drive_backfill_open_op(&shutdown, open_deadline, conn.open_uni()).await {
                BackfillOpenOutcome::Ready(Ok(s)) => s,
                BackfillOpenOutcome::Ready(Err(_)) => {
                    fatal_close = true;
                    break;
                }
                BackfillOpenOutcome::Shutdown => break,
                BackfillOpenOutcome::Stalled => {
                    if st.handle_open_stall(&shared, epoch, frames) {
                        break;
                    }
                    continue;
                }
            };
        let _ = stream.set_incremental(false);
        let _ = stream.set_priority(backfill_stream_priority(has_sealed_unacked));

        let handle = active_writes.spawn(async move {
            if let Some(timeout_dur) = write_timeout {
                match tokio::time::timeout(timeout_dur, stream.write_all_chunks(&mut chunks)).await
                {
                    Ok(Ok(())) => {
                        let _ = stream.finish();
                        BackfillStreamWriteDone {
                            epoch,
                            sent_records,
                            stalled: false,
                            fatal_err: false,
                        }
                    }
                    Ok(Err(_)) => BackfillStreamWriteDone {
                        epoch,
                        sent_records,
                        stalled: false,
                        fatal_err: true,
                    },
                    Err(_) => {
                        let _ = stream.reset(0u32.into());
                        BackfillStreamWriteDone {
                            epoch,
                            sent_records,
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
                    stalled: false,
                    fatal_err: false,
                }
            } else {
                BackfillStreamWriteDone {
                    epoch,
                    sent_records,
                    stalled: false,
                    fatal_err: true,
                }
            }
        });
        st.register_pending_write(handle.id(), epoch, batch_wire_bytes, frames);
        if has_sealed_unacked {
            health.note_active(Instant::now());
        }
    }

    active_writes.abort_all();
    if fatal_close && !shutdown.is_cancelled() {
        conn.close(2u32.into(), b"backfill_sender_fatal");
        shutdown.cancel();
    }
}

fn plan_backfill_pacing(
    is_streaming: bool,
    has_sealed_unacked: bool,
    bdp_bytes: usize,
) -> (bool, usize, usize) {
    let throttle_for_live_record = is_streaming && !has_sealed_unacked;
    if !is_streaming {
        return (false, BACKFILL_DRAIN_STREAMS, BACKFILL_INFLIGHT_DRAIN_MAX_BYTES);
    }
    if has_sealed_unacked {
        let cap = bdp_bytes
            .saturating_mul(4)
            .clamp(2 << 20, BACKFILL_INFLIGHT_DRAIN_MAX_BYTES);
        return (false, BACKFILL_DRAIN_STREAMS, cap);
    }
    let cap = bdp_bytes
        .saturating_mul(2)
        .clamp(256 * 1024, BACKFILL_INFLIGHT_STREAMING_MAX_BYTES);
    (throttle_for_live_record, 1, cap)
}

fn compute_backfill_pacing(
    conn: &Connection,
    is_streaming: bool,
    has_sealed_unacked: bool,
) -> (bool, usize, usize) {
    if !is_streaming {
        return plan_backfill_pacing(false, has_sealed_unacked, 0);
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
    plan_backfill_pacing(is_streaming, has_sealed_unacked, bdp)
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr};

    use iroh::endpoint::{RecvStream, presets};
    use iroh::{Endpoint, RelayMode, SecretKey};

    use super::super::path_health::{
        CELLULAR_STALL_TIMEOUT, CRAWL_WINDOW, DialPathOverride, RELAY_STALL_TIMEOUT,
    };
    use super::*;
    use crate::mobile_client::pairing::SavedPairingRecord;
    use crate::mobile_client::session::{LumaMobileClient, MobileTestOptions};
    use crate::protocol::{
        ALPN_LTP_V2, ClientConfig, IrohRelayMode, LinkPathKind, LtpFrameHeader, LumaRoutingMode,
        MobileEvent, MobileEventListener, TransportPolicy,
    };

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
    fn live_congestion_thresholds_scale_above_srtt_and_gate_record_gop_skip() {
        for &fps in &[30u16, 60u16] {
            for &srtt_us in &[2_000u64, 50_000, 65_000, 80_000, 150_000, 300_000] {
                let (non_irap_stall, irap_stall) = compute_live_stall_timeouts(srtt_us);
                let (skip_enh, congestion) = compute_live_congestion_thresholds(srtt_us, fps);
                let srtt = Duration::from_micros(srtt_us);
                assert!(skip_enh > srtt);
                assert!(skip_enh < congestion);
                assert!(congestion < non_irap_stall);
                assert!(non_irap_stall <= irap_stall);
            }
        }

        // Clean 5G (60ms SRTT @ 30fps) & clean iroh_relay (65ms SRTT @ 60fps):
        // normal 95-115ms FIN-ACK (1*SRTT + delayed ACK + pacing) must NOT trip SVC drop or ABR congestion.
        let (enh_5g, cong_5g) = compute_live_congestion_thresholds(60_000, 30);
        assert!(Duration::from_millis(115) <= enh_5g);
        assert!(Duration::from_millis(150) <= cong_5g);

        let (enh_relay, cong_relay) = compute_live_congestion_thresholds(65_000, 60);
        assert!(Duration::from_millis(115) <= enh_relay);
        assert!(Duration::from_millis(150) <= cong_relay);

        // MODE_RECORD GOP-skip must NOT trigger on empty/1-frame queue even when non-IRAP age crosses threshold,
        // preventing clean-link 58-60fps GOP-skip livelock.
        assert!(!should_trigger_record_gop_skip(
            cong_relay + Duration::from_millis(25),
            cong_relay,
            1,
            false,
            60,
        ));
        // Sustained capture backlog (>= 12 frames @ 60fps) OR queued IRAP behind stale P-frames triggers GOP-skip.
        assert!(should_trigger_record_gop_skip(
            cong_relay + Duration::from_millis(25),
            cong_relay,
            12,
            false,
            60,
        ));
        assert!(should_trigger_record_gop_skip(
            cong_relay + Duration::from_millis(25),
            cong_relay,
            2,
            true,
            60,
        ));
    }

    #[test]
    fn pack_backfill_wire_chunks_coalesces_prelude_into_first_header() {
        let mk = |fid: u32, payload: &'static [u8]| SpooledFrame {
            header: LtpFrameHeader {
                epoch: 4,
                frame_id: fid,
                gop_idr_frame_id: 0,
                base_seq: fid,
                capture_utc_us: 1000,
                width: 1920,
                height: 1440,
                nominal_fps: 60,
                flags: 0,
                color_spec: 0,
                reserved: 0,
            },
            annexb: Bytes::from_static(payload),
            appended_mono_ms: 0,
        };
        let frames = vec![mk(0, &[0xAA, 0xBB, 0xCC]), mk(1, &[0xDD, 0xEE])];
        let (chunks, sent_records, total_bytes) = pack_backfill_wire_chunks(&frames);
        assert_eq!(chunks.len(), 4);
        assert_eq!(chunks[0][0], UNI_STREAM_BACKFILL);
        assert_eq!(chunks[0].len(), 1 + 4 + LTP_FRAME_HEADER_LEN);
        assert_eq!(&chunks[0][1..5], &(3u32.to_le_bytes()));
        assert_eq!(chunks[2].len(), 4 + LTP_FRAME_HEADER_LEN);
        assert_eq!(&chunks[2][0..4], &(2u32.to_le_bytes()));
        assert_eq!(
            total_bytes,
            sent_records.iter().map(|(_, sz)| *sz).sum::<usize>()
        );
    }

    #[test]
    fn sealed_epoch_backfill_uses_full_drain_concurrency_even_during_live_preview() {
        let dir = tempfile::tempdir().expect("tempdir");
        let spool = crate::mobile_client::spool::MobileEpochSpool::new(
            dir.path().to_path_buf(),
            16 << 20,
        );
        assert!(!spool.has_sealed_unacked());
        assert!(spool.begin_epoch(1).unwrap());
        let hdr = LtpFrameHeader {
            epoch: 1,
            frame_id: 0,
            gop_idr_frame_id: 0,
            base_seq: 1,
            capture_utc_us: 1000,
            width: 1920,
            height: 1440,
            nominal_fps: 60,
            flags: 0,
            color_spec: 0,
            reserved: 0,
        };
        spool
            .append_frame(1, hdr, Bytes::from_static(&[1, 2, 3, 4]))
            .unwrap();
        // Unsealed active recording epoch throttles to 1 stream while recording.
        assert!(!spool.has_sealed_unacked());
        let (throttle_rec, streams_rec, cap_rec) = plan_backfill_pacing(true, false, 8 * 1024);
        assert!(throttle_rec);
        assert_eq!(streams_rec, 1);
        assert_eq!(cap_rec, 256 * 1024);

        // Once stop-record seals the epoch, concurrent MODE_LIVE preview gets full 4-stream drain
        // concurrency and >= 2 MiB inflight floor even when BDP dips under burst loss.
        assert_eq!(spool.seal_epoch(1), Some(1));
        assert!(spool.has_sealed_unacked());
        let (throttle_drain, streams_drain, cap_drain) = plan_backfill_pacing(true, true, 8 * 1024);
        assert!(!throttle_drain);
        assert_eq!(streams_drain, BACKFILL_DRAIN_STREAMS);
        assert!(cap_drain >= (2 << 20));

        // Standby drain gets full BACKFILL_INFLIGHT_DRAIN_MAX_BYTES.
        let (throttle_stby, streams_stby, cap_stby) = plan_backfill_pacing(false, true, 8 * 1024);
        assert!(!throttle_stby);
        assert_eq!(streams_stby, BACKFILL_DRAIN_STREAMS);
        assert_eq!(cap_stby, BACKFILL_INFLIGHT_DRAIN_MAX_BYTES);

        // Full watermark completion clears has_sealed_unacked.
        assert!(spool.update_watermark(1, 1, true));
        assert!(!spool.has_sealed_unacked());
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
        let reclaimed = reclaim_acked_backfill_inflight(
            &mut sent_in_flight,
            &mut in_flight_bytes,
            &mut last_acked,
            &[(7, 2)],
        );
        assert_eq!(reclaimed, 4096);
        assert_eq!(in_flight_bytes, 2048);
        assert_eq!(
            sent_in_flight.iter().map(|x| x.1).collect::<Vec<_>>(),
            vec![32, 33],
            "acked lower frame_ids behind an out-of-order front entry must be reclaimed"
        );

        // Stale watermark that advances below in-flight frame_ids reclaims 0 bytes.
        let reclaimed_none = reclaim_acked_backfill_inflight(
            &mut sent_in_flight,
            &mut in_flight_bytes,
            &mut last_acked,
            &[(7, 10)],
        );
        assert_eq!(reclaimed_none, 0);
        assert_eq!(in_flight_bytes, 2048);

        // Completed/removed epoch reclaims all remaining bytes cleanly.
        let reclaimed_tail = reclaim_acked_backfill_inflight(
            &mut sent_in_flight,
            &mut in_flight_bytes,
            &mut last_acked,
            &[],
        );
        assert_eq!(reclaimed_tail, 2048);
        assert_eq!(in_flight_bytes, 0);
        assert!(last_acked.is_empty());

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

    #[test]
    fn backfill_stream_priority_promotes_sealed_epochs_above_live_base() {
        let sealed_prio = backfill_stream_priority(true);
        let active_prio = backfill_stream_priority(false);
        assert_eq!(sealed_prio, PRIO_BACKFILL_SEALED);
        assert_eq!(active_prio, PRIO_BACKFILL);
        assert!(sealed_prio > PRIO_LIVE_BASE);
    }

    #[tokio::test]
    async fn backfill_open_stall_triggers_failover_and_requeues_batch() {
        struct NoopListener;
        impl MobileEventListener for NoopListener {
            fn on_event(&self, _event: MobileEvent) {}
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let mut opts = MobileTestOptions::loopback();
        opts.iroh_relay_token = "tok".to_string();
        opts.udp_relay_addr = "127.0.0.1:39411".to_string();
        let client = LumaMobileClient::new_with_test_opts(
            ClientConfig {
                device_seed: String::new(),
                storage_dir: dir.path().to_string_lossy().into_owned(),
            },
            opts,
            Box::new(NoopListener),
        )
        .expect("mobile client");

        let host_id = SecretKey::from_bytes(&[0x33; 32]).public();
        *client.shared.saved_record.write().unwrap() = Some(SavedPairingRecord {
            device_code: "123456789012".into(),
            host_name: "PC".into(),
            host_endpoint_id: host_id,
            host_addrs: Vec::new(),
            policy: TransportPolicy::default(),
        });
        client.shared.connected.store(true, Ordering::Release);
        client
            .shared
            .path_kind
            .store(LinkPathKind::Lan.to_u8(), Ordering::Release);
        client.set_cellular_backup_interface(7);
        assert_eq!(
            client.shared.next_failover_target(),
            Some(FailoverTarget::UdpRelay)
        );
        assert_eq!(
            FailoverTarget::UdpRelay.backfill_stall_timeout(),
            CELLULAR_STALL_TIMEOUT
        );
        assert_eq!(
            FailoverTarget::RelayOnly.backfill_stall_timeout(),
            RELAY_STALL_TIMEOUT
        );

        let shutdown = CancellationToken::new();
        let short_timeout = Duration::from_millis(80);
        let started = Instant::now();
        let outcome = drive_backfill_open_op(
            &shutdown,
            Some(started + short_timeout),
            std::future::pending::<()>(),
        )
        .await;
        assert_eq!(outcome, BackfillOpenOutcome::Stalled);
        assert!(started.elapsed() >= short_timeout.saturating_sub(Duration::from_millis(15)));

        let frame = SpooledFrame {
            header: LtpFrameHeader {
                epoch: 3,
                frame_id: 10,
                gop_idr_frame_id: 0,
                base_seq: 10,
                capture_utc_us: 1000,
                width: 1280,
                height: 720,
                nominal_fps: 60,
                flags: 0,
                color_spec: 0,
                reserved: 0,
            },
            annexb: Bytes::from_static(&[1, 2, 3, 4]),
            appended_mono_ms: 0,
        };
        let mut st = BackfillSenderState::new();
        assert!(
            st.handle_open_stall(&client.shared, 3, vec![frame]),
            "stalled open/prelude must trigger unified path failover"
        );
        assert_eq!(
            client.shared.path_failover.lock().unwrap().dial_override,
            DialPathOverride::PreferUdpRelayOnce
        );
        assert!(client.shared.is_direct_penalized());
        assert_eq!(st.retry_batches.len(), 1);
        assert_eq!(st.retry_batches[0].0, 3);
        assert_eq!(st.retry_batches[0].1[0].header.frame_id, 10);

        // Shutdown cancellation short-circuits open_uni immediately.
        shutdown.cancel();
        let shut = drive_backfill_open_op(
            &shutdown,
            Some(Instant::now() + Duration::from_secs(10)),
            std::future::pending::<()>(),
        )
        .await;
        assert_eq!(shut, BackfillOpenOutcome::Shutdown);

        tokio::task::spawn_blocking(move || {
            client.disconnect();
            drop(client);
        })
        .await
        .unwrap();
    }

    #[test]
    fn backfill_crawl_rate_triggers_low_goodput_failover_while_healthy_drain_never_triggers() {
        struct NoopListener;
        impl MobileEventListener for NoopListener {
            fn on_event(&self, _event: MobileEvent) {}
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let mut opts = MobileTestOptions::loopback();
        opts.iroh_relay_url = "https://relay.example.invalid:3340".into();
        let client = LumaMobileClient::new_with_test_opts(
            ClientConfig {
                device_seed: String::new(),
                storage_dir: dir.path().to_string_lossy().into_owned(),
            },
            opts,
            Box::new(NoopListener),
        )
        .expect("mobile client");

        let host_id = SecretKey::from_bytes(&[0x55; 32]).public();
        *client.shared.saved_record.write().unwrap() = Some(SavedPairingRecord {
            device_code: "123456789012".into(),
            host_name: "PC".into(),
            host_endpoint_id: host_id,
            host_addrs: Vec::new(),
            policy: TransportPolicy {
                iroh_relay_mode: IrohRelayMode::Custom,
                custom_iroh_relay_urls: vec!["https://relay.example.invalid:3340".into()],
                iroh_relay_token: String::new(),
                udp_relay_addr: "disabled".into(),
                routing_mode: LumaRoutingMode::Auto,
            },
        });
        client.shared.connected.store(true, Ordering::Release);
        client
            .shared
            .path_kind
            .store(LinkPathKind::Lan.to_u8(), Ordering::Release);
        // Wi-Fi-only device (no cellular interface) gets RelayOnly target.
        assert_eq!(
            client.shared.next_failover_target(),
            Some(FailoverTarget::RelayOnly)
        );

        let t0 = Instant::now();

        // 1. Healthy 500 KB/s drain (250 KB every 500ms over 10s) must never trigger failover.
        let mut healthy = BackfillHealthTracker::new(t0);
        healthy.note_active(t0);
        for step in 1..=20u64 {
            let ts = t0 + Duration::from_millis(step * 500);
            healthy.record_acked_bytes(ts, 250_000);
            assert!(
                !evaluate_backfill_health_failover(&healthy, &client.shared, ts),
                "500 KB/s drain must never trigger failover at step {step}"
            );
        }
        assert!(client.shared.connected.load(Ordering::Acquire));
        assert!(!client.shared.is_direct_penalized());

        // 2. Degraded 14 KB/s trickle (7 KB every 500ms) keeps resetting stall timeout, but
        //    triggers BackfillLowGoodput failover cleanly at 6.0s on Wi-Fi-only client.
        let mut crawl = BackfillHealthTracker::new(t0);
        crawl.note_active(t0);
        for step in 1..12u64 {
            let ts = t0 + Duration::from_millis(step * 500);
            crawl.record_acked_bytes(ts, 7_000);
            assert!(!evaluate_backfill_health_failover(&crawl, &client.shared, ts));
        }
        let ts_6s = t0 + CRAWL_WINDOW;
        assert_eq!(
            crawl.evaluate(ts_6s, false),
            Some(FailoverReason::BackfillLowGoodput)
        );
        assert!(evaluate_backfill_health_failover(
            &crawl,
            &client.shared,
            ts_6s
        ));
        assert_eq!(
            client.shared.path_failover.lock().unwrap().dial_override,
            DialPathOverride::RelayOnly
        );
        assert!(client.shared.is_direct_penalized());

        client.disconnect();
    }

    #[tokio::test]
    async fn backfill_join_error_unwinds_pending_budget_and_requeues_frames() {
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

        let mk_frame = |fid: u32| SpooledFrame {
            header: LtpFrameHeader {
                epoch: 9,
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
            annexb: Bytes::from_static(&[0xAA, 0xBB]),
            appended_mono_ms: 0,
        };

        let mut st = BackfillSenderState::new();
        let mut active_writes: tokio::task::JoinSet<BackfillStreamWriteDone> =
            tokio::task::JoinSet::new();

        // 1. Simulated panic inside JoinSet refunds pending_write_bytes and re-queues frames.
        let h_panic = active_writes.spawn(async move {
            panic!("simulated backfill task panic");
        });
        st.register_pending_write(h_panic.id(), 9, 4096, vec![mk_frame(4), mk_frame(5)]);
        assert_eq!(st.pending_write_bytes, 4096);

        let joined = active_writes.join_next_with_id().await.expect("panic result");
        assert!(joined.is_err());
        assert_eq!(
            st.apply_write_join(joined, &client.shared, false),
            BackfillWriteDisposition::Continue
        );
        assert_eq!(st.pending_write_bytes, 0);
        assert!(st.pending_writes.is_empty());
        assert_eq!(st.retry_batches.len(), 1);
        assert_eq!(st.retry_batches[0].1.len(), 2);
        assert_eq!(st.retry_batches[0].1[0].header.frame_id, 4);

        // 2. Aborted task during shutdown refunds pending_write_bytes without re-queuing.
        let h_abort = active_writes.spawn(async move {
            std::future::pending::<BackfillStreamWriteDone>().await
        });
        st.register_pending_write(h_abort.id(), 9, 2048, vec![mk_frame(6)]);
        h_abort.abort();
        let joined = active_writes.join_next_with_id().await.expect("abort result");
        assert!(joined.is_err());
        assert_eq!(
            st.apply_write_join(joined, &client.shared, true),
            BackfillWriteDisposition::Continue
        );
        assert_eq!(st.pending_write_bytes, 0);
        assert_eq!(st.retry_batches.len(), 1, "shutdown abort must not re-queue");

        tokio::task::spawn_blocking(move || {
            client.disconnect();
            drop(client);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn wait_any_in_flight_done_handles_1_2_and_3_plus_streams_and_cancelled_poll() {
        let srv_ep = Endpoint::builder(presets::N0)
            .relay_mode(RelayMode::Disabled)
            .clear_address_lookup()
            .alpns(vec![ALPN_LTP_V2.to_vec()])
            .bind_addr(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .unwrap()
            .bind()
            .await
            .unwrap();
        let cli_ep = Endpoint::builder(presets::N0)
            .relay_mode(RelayMode::Disabled)
            .clear_address_lookup()
            .alpns(vec![ALPN_LTP_V2.to_vec()])
            .bind_addr(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .unwrap()
            .bind()
            .await
            .unwrap();
        let srv_addr = srv_ep.addr();
        let accept_task = tokio::spawn(async move {
            let incoming = srv_ep.accept().await.expect("incoming");
            let conn = incoming.await.expect("accept conn");
            (srv_ep, conn)
        });
        let cli_conn = cli_ep
            .connect(srv_addr, ALPN_LTP_V2)
            .await
            .expect("connect");
        let (srv_ep, srv_conn) = accept_task.await.expect("join accept");

        async fn open_tagged(
            cli: &Connection,
            srv: &Connection,
            tag: u8,
        ) -> (InFlightLiveStream, RecvStream) {
            let mut tx = cli.open_uni().await.expect("open_uni");
            tx.write_all(&[tag]).await.expect("write tag");
            let mut rx = srv.accept_uni().await.expect("accept_uni");
            let mut b = [0u8; 1];
            rx.read_exact(&mut b).await.expect("read tag");
            assert_eq!(b[0], tag);
            (
                InFlightLiveStream {
                    sent_at: Instant::now(),
                    is_irap: false,
                    stream: tx,
                    stopped: None,
                },
                rx,
            )
        }

        // 1a. 1-stream fast path (already-closed short-circuit via priority().is_err()).
        let (mut s0, mut r0) = open_tagged(&cli_conn, &srv_conn, 0).await;
        s0.stream.finish().expect("finish s0");
        let _ = r0.read_to_end(16).await.expect("drain r0");
        tokio::time::timeout(Duration::from_secs(2), async {
            while s0.stream.priority().is_ok() {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("finished+acked stream priority() must become Err(ClosedStream)");
        let mut in_flight = vec![s0];
        assert_eq!(wait_any_in_flight_done(&mut in_flight).await, 1);
        assert!(in_flight.is_empty());

        // 1b. 1-stream zero-box fast path awaiting peer STOP_SENDING.
        let (s1, mut r1) = open_tagged(&cli_conn, &srv_conn, 1).await;
        in_flight.push(s1);
        let stop_r1 = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(15)).await;
            let _ = r1.stop(0u32.into());
        });
        let reaped = tokio::time::timeout(
            Duration::from_secs(2),
            wait_any_in_flight_done(&mut in_flight),
        )
        .await
        .expect("1-stream wait must complete");
        stop_r1.await.unwrap();
        assert_eq!(reaped, 1);
        assert!(in_flight.is_empty());

        // 2. 2-stream zero-box fast path: stopping stream B reaps it and leaves stream A unboxed.
        let (s_a, mut r_a) = open_tagged(&cli_conn, &srv_conn, 2).await;
        let id_a = s_a.stream.id();
        let (s_b, mut r_b) = open_tagged(&cli_conn, &srv_conn, 3).await;
        in_flight.push(s_a);
        in_flight.push(s_b);
        let stop_b = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(15)).await;
            let _ = r_b.stop(0u32.into());
        });
        let reaped = tokio::time::timeout(
            Duration::from_secs(2),
            wait_any_in_flight_done(&mut in_flight),
        )
        .await
        .expect("2-stream wait must complete");
        stop_b.await.unwrap();
        assert_eq!(reaped, 1);
        assert_eq!(in_flight.len(), 1);
        assert_eq!(in_flight[0].stream.id(), id_a);
        assert!(in_flight[0].stopped.is_none());

        // 3. >=3-stream path: cancelled poll lazily boxes pending futures; subsequent poll
        //    reaps an already-finished unboxed stream on Pass 1 without boxing it, and reaps
        //    stopped pre-boxed streams cleanly.
        let (s_c, mut r_c) = open_tagged(&cli_conn, &srv_conn, 4).await;
        let (s_d, mut r_d) = open_tagged(&cli_conn, &srv_conn, 5).await;
        let id_d = s_d.stream.id();
        in_flight.push(s_c);
        in_flight.push(s_d);
        assert_eq!(in_flight.len(), 3);

        // Timed-out poll exercises Pass 2 lazy boxing and future cancellation safety.
        assert!(
            tokio::time::timeout(
                Duration::from_millis(20),
                wait_any_in_flight_done(&mut in_flight),
            )
            .await
            .is_err()
        );
        assert!(in_flight.iter().all(|e| e.stopped.is_some()));

        // Push a 4th already-finished+acked unboxed stream: Pass 1 must reap it immediately.
        let (mut s_e, mut r_e) = open_tagged(&cli_conn, &srv_conn, 6).await;
        s_e.stream.finish().expect("finish s_e");
        let _ = r_e.read_to_end(16).await.expect("drain r_e");
        tokio::time::timeout(Duration::from_secs(2), async {
            while s_e.stream.priority().is_ok() {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("s_e priority() must become Err(ClosedStream)");
        in_flight.push(s_e);
        assert_eq!(wait_any_in_flight_done(&mut in_flight).await, 1);
        assert_eq!(in_flight.len(), 3);

        // Stop stream D -> Pass 1 reaps the pre-boxed future.
        let _ = r_d.stop(0u32.into());
        let reaped = tokio::time::timeout(
            Duration::from_secs(2),
            wait_any_in_flight_done(&mut in_flight),
        )
        .await
        .expect("3-stream pre-boxed wait must complete");
        assert_eq!(reaped, 1);
        assert_eq!(in_flight.len(), 2);
        assert!(in_flight.iter().all(|e| e.stream.id() != id_d));

        // Stop remaining 2 pre-boxed streams and drain completely.
        let _ = r_a.stop(0u32.into());
        let _ = r_c.stop(0u32.into());
        let mut total = 0usize;
        tokio::time::timeout(Duration::from_secs(2), async {
            while !in_flight.is_empty() {
                total += wait_any_in_flight_done(&mut in_flight).await;
            }
        })
        .await
        .expect("remaining streams must drain");
        assert_eq!(total, 2);

        cli_conn.close(0u32.into(), b"done");
        srv_conn.close(0u32.into(), b"done");
        cli_ep.close().await;
        srv_ep.close().await;
    }
}
