use std::time::{Duration, Instant};

use crate::protocol::{LinkPathKind, LumaRoutingMode};

/// Penalty window keeping degraded LAN/DirectP2p or UdpRelay suppressed after failover (25s).
pub(super) const PATH_PENALTY_US: u64 = 25_000_000;
/// Cooldown between consecutive path failovers to prevent thrashing (4s).
pub(super) const FAILOVER_COOLDOWN_US: u64 = 4_000_000;

/// Live-stream stall failover thresholds for cellular `UdpRelay` vs Wi-Fi relay fallback.
pub(super) const LIVE_CELLULAR_STALL_TIMEOUT: Duration = Duration::from_millis(600);
pub(super) const LIVE_RELAY_STALL_TIMEOUT: Duration = Duration::from_millis(2500);

/// Backfill stall & sustained-crawl failover thresholds.
pub(super) const CELLULAR_STALL_TIMEOUT: Duration = Duration::from_millis(1500);
pub(super) const RELAY_STALL_TIMEOUT: Duration = Duration::from_millis(3000);
pub(super) const CRAWL_WINDOW: Duration = Duration::from_millis(6000);
pub(super) const MIN_SEALED_GOODPUT_BYTES_PER_SEC: u64 = 128 * 1024;

const GOODPUT_BUCKET_COUNT: usize = 12;
const GOODPUT_BUCKET_MS: u64 = 500;
/// 12 completed 500ms buckets + 1 in-progress bucket so the exact trailing 6.0s window
/// is preserved without losing the oldest bucket at 500ms boundaries.
const GOODPUT_RING_SLOTS: usize = GOODPUT_BUCKET_COUNT + 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FailoverReason {
    LiveStall,
    BackfillOpenStall,
    BackfillWriteStall,
    BackfillWatermarkStall,
    BackfillLowGoodput,
}

impl FailoverReason {
    #[inline]
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::LiveStall => "live_stall",
            Self::BackfillOpenStall => "backfill_open_stall",
            Self::BackfillWriteStall => "backfill_write_stall",
            Self::BackfillWatermarkStall => "backfill_watermark_stall",
            Self::BackfillLowGoodput => "backfill_low_goodput",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FailoverTarget {
    UdpRelay,
    RelayOnly,
    IrohRelayOnly,
}

impl FailoverTarget {
    #[inline]
    pub(super) const fn is_cellular_fast(self) -> bool {
        matches!(self, Self::UdpRelay)
    }

    #[inline]
    pub(super) const fn live_stall_timeout(self) -> Duration {
        if self.is_cellular_fast() {
            LIVE_CELLULAR_STALL_TIMEOUT
        } else {
            LIVE_RELAY_STALL_TIMEOUT
        }
    }

    #[inline]
    pub(super) const fn backfill_stall_timeout(self) -> Duration {
        if self.is_cellular_fast() {
            CELLULAR_STALL_TIMEOUT
        } else {
            RELAY_STALL_TIMEOUT
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum DialPathOverride {
    #[default]
    Normal,
    PreferUdpRelayOnce,
    RelayOnly,
    IrohRelayOnly,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct PathFailoverState {
    pub(super) dial_override: DialPathOverride,
    pub(super) direct_penalty_until_mono_us: u64,
    pub(super) udp_relay_penalty_until_mono_us: u64,
    pub(super) last_failover_mono_us: u64,
}

impl PathFailoverState {
    #[inline]
    pub(super) fn is_in_cooldown(&self, now_us: u64) -> bool {
        self.last_failover_mono_us != 0
            && now_us.saturating_sub(self.last_failover_mono_us) < FAILOVER_COOLDOWN_US
    }

    #[inline]
    pub(super) fn cooldown_remaining(&self, now_us: u64) -> Option<Duration> {
        if self.last_failover_mono_us == 0 {
            return None;
        }
        let elapsed = now_us.saturating_sub(self.last_failover_mono_us);
        if elapsed < FAILOVER_COOLDOWN_US {
            Some(Duration::from_micros(FAILOVER_COOLDOWN_US - elapsed))
        } else {
            None
        }
    }

    #[inline]
    pub(super) fn is_direct_penalized(&self, now_us: u64) -> bool {
        now_us < self.direct_penalty_until_mono_us
    }

    #[inline]
    pub(super) fn is_udp_relay_penalized(&self, now_us: u64) -> bool {
        now_us < self.udp_relay_penalty_until_mono_us
    }

    pub(super) fn record_failover(&mut self, target: FailoverTarget, now_us: u64) {
        let penalty_until = now_us.saturating_add(PATH_PENALTY_US);
        self.last_failover_mono_us = now_us;
        match target {
            FailoverTarget::UdpRelay => {
                self.dial_override = DialPathOverride::PreferUdpRelayOnce;
                self.direct_penalty_until_mono_us =
                    self.direct_penalty_until_mono_us.max(penalty_until);
            }
            FailoverTarget::RelayOnly => {
                self.dial_override = DialPathOverride::RelayOnly;
                self.direct_penalty_until_mono_us =
                    self.direct_penalty_until_mono_us.max(penalty_until);
            }
            FailoverTarget::IrohRelayOnly => {
                self.dial_override = DialPathOverride::IrohRelayOnly;
                self.direct_penalty_until_mono_us =
                    self.direct_penalty_until_mono_us.max(penalty_until);
                self.udp_relay_penalty_until_mono_us =
                    self.udp_relay_penalty_until_mono_us.max(penalty_until);
            }
        }
    }

    #[inline]
    pub(super) fn take_dial_override(&mut self) -> DialPathOverride {
        std::mem::replace(&mut self.dial_override, DialPathOverride::Normal)
    }

    pub(super) fn clear_penalties(&mut self) {
        self.dial_override = DialPathOverride::Normal;
        self.direct_penalty_until_mono_us = 0;
        self.udp_relay_penalty_until_mono_us = 0;
        self.last_failover_mono_us = 0;
    }
}

/// Resolves the next escape path for a stalled or low-goodput active connection.
pub(super) fn resolve_failover_target(
    current_path: LinkPathKind,
    routing_mode: LumaRoutingMode,
    has_cellular_udp_relay: bool,
    has_any_udp_relay: bool,
    has_iroh_relay: bool,
) -> Option<FailoverTarget> {
    match routing_mode {
        LumaRoutingMode::ForceRelay => {
            if current_path == LinkPathKind::UdpRelay && has_iroh_relay {
                Some(FailoverTarget::IrohRelayOnly)
            } else {
                None
            }
        }
        LumaRoutingMode::Auto => match current_path {
            LinkPathKind::Lan | LinkPathKind::DirectP2p => {
                if has_cellular_udp_relay {
                    Some(FailoverTarget::UdpRelay)
                } else if has_any_udp_relay || has_iroh_relay {
                    Some(FailoverTarget::RelayOnly)
                } else {
                    None
                }
            }
            LinkPathKind::UdpRelay => has_iroh_relay.then_some(FailoverTarget::IrohRelayOnly),
            LinkPathKind::IrohRelay | LinkPathKind::Disconnected => None,
        },
    }
}

/// Pure, zero-I/O sliding-window backfill health tracker detecting both hard watermark stalls
/// (`1.5s` cellular / `3.0s` relay) and sustained sub-128 KiB/s crawl over `6.0s`.
#[derive(Debug, Clone)]
pub(super) struct BackfillHealthTracker {
    active_since: Option<Instant>,
    last_ack_at: Option<Instant>,
    bucket_origin: Instant,
    last_bucket_seq: u64,
    buckets: [u64; GOODPUT_RING_SLOTS],
}

impl BackfillHealthTracker {
    pub(super) fn new(now: Instant) -> Self {
        Self {
            active_since: None,
            last_ack_at: None,
            bucket_origin: now,
            last_bucket_seq: 0,
            buckets: [0; GOODPUT_RING_SLOTS],
        }
    }

    #[inline]
    pub(super) fn is_active(&self) -> bool {
        self.active_since.is_some()
    }

    pub(super) fn reset(&mut self, now: Instant) {
        self.active_since = None;
        self.last_ack_at = None;
        self.bucket_origin = now;
        self.last_bucket_seq = 0;
        self.buckets = [0; GOODPUT_RING_SLOTS];
    }

    pub(super) fn note_active(&mut self, now: Instant) {
        if self.active_since.is_none() {
            self.active_since = Some(now);
            self.last_ack_at = Some(now);
            self.bucket_origin = now;
            self.last_bucket_seq = 0;
            self.buckets = [0; GOODPUT_RING_SLOTS];
        } else {
            self.advance_buckets(now);
        }
    }

    pub(super) fn record_acked_bytes(&mut self, now: Instant, bytes: u64) {
        if bytes == 0 {
            return;
        }
        if self.active_since.is_none() {
            self.note_active(now);
        } else {
            self.advance_buckets(now);
        }
        let idx = (self.last_bucket_seq as usize) % GOODPUT_RING_SLOTS;
        self.buckets[idx] = self.buckets[idx].saturating_add(bytes);
        self.last_ack_at = Some(now);
    }

    pub(super) fn evaluate(
        &self,
        now: Instant,
        has_cellular_fast_target: bool,
    ) -> Option<FailoverReason> {
        let origin = self.active_since?;
        let stall_timeout = if has_cellular_fast_target {
            CELLULAR_STALL_TIMEOUT
        } else {
            RELAY_STALL_TIMEOUT
        };
        if let Some(last_ack) = self.last_ack_at
            && now.saturating_duration_since(last_ack) >= stall_timeout
        {
            return Some(FailoverReason::BackfillWatermarkStall);
        }
        if now.saturating_duration_since(origin) >= CRAWL_WINDOW {
            let min_window_bytes = MIN_SEALED_GOODPUT_BYTES_PER_SEC.saturating_mul(CRAWL_WINDOW.as_secs());
            if self.window_bytes_at(now) < min_window_bytes {
                return Some(FailoverReason::BackfillLowGoodput);
            }
        }
        None
    }

    pub(super) fn next_check_deadline(
        &self,
        now: Instant,
        has_cellular_fast_target: bool,
    ) -> Option<Instant> {
        let origin = self.active_since?;
        let stall_timeout = if has_cellular_fast_target {
            CELLULAR_STALL_TIMEOUT
        } else {
            RELAY_STALL_TIMEOUT
        };
        let stall_deadline = self.last_ack_at.unwrap_or(origin) + stall_timeout;
        let crawl_ready_at = origin + CRAWL_WINDOW;
        let goodput_deadline = if now < crawl_ready_at {
            crawl_ready_at
        } else {
            let min_window_bytes =
                MIN_SEALED_GOODPUT_BYTES_PER_SEC.saturating_mul(CRAWL_WINDOW.as_secs());
            if self.window_bytes_at(now) < min_window_bytes {
                now
            } else {
                let elapsed_ms = now.saturating_duration_since(self.bucket_origin).as_millis() as u64;
                let next_boundary_ms = ((elapsed_ms / GOODPUT_BUCKET_MS) + 1) * GOODPUT_BUCKET_MS;
                self.bucket_origin + Duration::from_millis(next_boundary_ms)
            }
        };
        Some(stall_deadline.min(goodput_deadline))
    }

    fn advance_buckets(&mut self, now: Instant) {
        let elapsed_ms = now.saturating_duration_since(self.bucket_origin).as_millis() as u64;
        let target_seq = elapsed_ms / GOODPUT_BUCKET_MS;
        if target_seq <= self.last_bucket_seq {
            return;
        }
        let delta = target_seq - self.last_bucket_seq;
        if delta >= GOODPUT_RING_SLOTS as u64 {
            self.buckets = [0; GOODPUT_RING_SLOTS];
        } else {
            for step in 1..=delta {
                let idx = ((self.last_bucket_seq + step) as usize) % GOODPUT_RING_SLOTS;
                self.buckets[idx] = 0;
            }
        }
        self.last_bucket_seq = target_seq;
    }

    fn window_bytes_at(&self, now: Instant) -> u64 {
        let elapsed_ms = now.saturating_duration_since(self.bucket_origin).as_millis() as u64;
        let target_seq = elapsed_ms / GOODPUT_BUCKET_MS;
        let rem_ms = elapsed_ms % GOODPUT_BUCKET_MS;
        let oldest_seq = target_seq.saturating_sub(GOODPUT_BUCKET_COUNT as u64);
        let max_seq = target_seq.min(self.last_bucket_seq);
        if oldest_seq > max_seq {
            return 0;
        }
        let has_partial_oldest = target_seq >= GOODPUT_BUCKET_COUNT as u64;
        let mut total = 0u64;
        for seq in oldest_seq..=max_seq {
            let raw = self.buckets[(seq as usize) % GOODPUT_RING_SLOTS];
            if has_partial_oldest && seq == oldest_seq {
                let weighted = raw.saturating_mul(GOODPUT_BUCKET_MS - rem_ms) / GOODPUT_BUCKET_MS;
                total = total.saturating_add(weighted);
            } else {
                total = total.saturating_add(raw);
            }
        }
        total
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_failover_target_covers_all_paths_and_routing_modes() {
        // ForceRelay: only UdpRelay -> IrohRelayOnly when iroh relay exists.
        assert_eq!(
            resolve_failover_target(
                LinkPathKind::UdpRelay,
                LumaRoutingMode::ForceRelay,
                true,
                true,
                true,
            ),
            Some(FailoverTarget::IrohRelayOnly)
        );
        assert_eq!(
            resolve_failover_target(
                LinkPathKind::UdpRelay,
                LumaRoutingMode::ForceRelay,
                true,
                true,
                false,
            ),
            None
        );
        for path in [
            LinkPathKind::Lan,
            LinkPathKind::DirectP2p,
            LinkPathKind::IrohRelay,
            LinkPathKind::Disconnected,
        ] {
            assert_eq!(
                resolve_failover_target(path, LumaRoutingMode::ForceRelay, true, true, true),
                None,
                "ForceRelay must not fail over from {path:?}"
            );
        }

        // Auto on Lan / DirectP2p: cellular UdpRelay > Wi-Fi RelayOnly > None (pure LAN offline).
        for path in [LinkPathKind::Lan, LinkPathKind::DirectP2p] {
            assert_eq!(
                resolve_failover_target(path, LumaRoutingMode::Auto, true, true, true),
                Some(FailoverTarget::UdpRelay)
            );
            assert_eq!(
                resolve_failover_target(path, LumaRoutingMode::Auto, false, true, false),
                Some(FailoverTarget::RelayOnly)
            );
            assert_eq!(
                resolve_failover_target(path, LumaRoutingMode::Auto, false, false, true),
                Some(FailoverTarget::RelayOnly)
            );
            assert_eq!(
                resolve_failover_target(path, LumaRoutingMode::Auto, false, false, false),
                None
            );
        }

        // Auto on UdpRelay -> IrohRelayOnly if configured, else None.
        assert_eq!(
            resolve_failover_target(
                LinkPathKind::UdpRelay,
                LumaRoutingMode::Auto,
                true,
                true,
                true,
            ),
            Some(FailoverTarget::IrohRelayOnly)
        );
        assert_eq!(
            resolve_failover_target(
                LinkPathKind::UdpRelay,
                LumaRoutingMode::Auto,
                true,
                true,
                false,
            ),
            None
        );

        // Last-resort IrohRelay and Disconnected never self-kill.
        assert_eq!(
            resolve_failover_target(
                LinkPathKind::IrohRelay,
                LumaRoutingMode::Auto,
                true,
                true,
                true,
            ),
            None
        );
        assert_eq!(
            resolve_failover_target(
                LinkPathKind::Disconnected,
                LumaRoutingMode::Auto,
                true,
                true,
                true,
            ),
            None
        );
    }

    #[test]
    fn path_failover_state_enforces_cooldown_penalties_and_clear() {
        let mut st = PathFailoverState::default();
        let t0 = 100_000_000u64;
        assert!(!st.is_in_cooldown(t0));
        assert_eq!(st.cooldown_remaining(t0), None);
        assert!(!st.is_direct_penalized(t0));
        assert!(!st.is_udp_relay_penalized(t0));

        // 1. Lan -> UdpRelay sets PreferUdpRelayOnce + 25s direct penalty + 4s cooldown.
        st.record_failover(FailoverTarget::UdpRelay, t0);
        assert_eq!(st.dial_override, DialPathOverride::PreferUdpRelayOnce);
        assert!(st.is_in_cooldown(t0 + FAILOVER_COOLDOWN_US - 1));
        assert_eq!(
            st.cooldown_remaining(t0 + 1_000_000),
            Some(Duration::from_micros(FAILOVER_COOLDOWN_US - 1_000_000))
        );
        assert!(!st.is_in_cooldown(t0 + FAILOVER_COOLDOWN_US));
        assert!(st.is_direct_penalized(t0 + PATH_PENALTY_US - 1));
        assert!(!st.is_direct_penalized(t0 + PATH_PENALTY_US));
        assert!(!st.is_udp_relay_penalized(t0));
        assert_eq!(st.take_dial_override(), DialPathOverride::PreferUdpRelayOnce);
        assert_eq!(st.take_dial_override(), DialPathOverride::Normal);

        // 2. UdpRelay -> IrohRelayOnly sets IrohRelayOnly + 25s UDP relay & direct penalties.
        let t1 = t0 + FAILOVER_COOLDOWN_US;
        st.record_failover(FailoverTarget::IrohRelayOnly, t1);
        assert_eq!(st.dial_override, DialPathOverride::IrohRelayOnly);
        assert!(st.is_direct_penalized(t1 + PATH_PENALTY_US - 1));
        assert!(st.is_udp_relay_penalized(t1 + PATH_PENALTY_US - 1));
        assert!(!st.is_udp_relay_penalized(t1 + PATH_PENALTY_US));

        // 3. Wi-Fi-only RelayOnly sets RelayOnly + 25s direct penalty.
        let t2 = t1 + PATH_PENALTY_US;
        st.record_failover(FailoverTarget::RelayOnly, t2);
        assert_eq!(st.dial_override, DialPathOverride::RelayOnly);
        assert!(st.is_direct_penalized(t2 + PATH_PENALTY_US - 1));

        // 4. clear_penalties resets all overrides, penalties, and cooldown.
        st.clear_penalties();
        assert_eq!(st, PathFailoverState::default());
    }

    #[test]
    fn backfill_health_tracker_stall_thresholds_and_zero_byte_guard() {
        assert_eq!(
            GOODPUT_BUCKET_COUNT as u64 * GOODPUT_BUCKET_MS,
            CRAWL_WINDOW.as_millis() as u64
        );
        let t0 = Instant::now();
        let mut tracker = BackfillHealthTracker::new(t0);
        assert!(!tracker.is_active());
        assert_eq!(tracker.evaluate(t0, true), None);
        assert_eq!(tracker.next_check_deadline(t0, true), None);

        tracker.note_active(t0);
        assert!(tracker.is_active());
        assert_eq!(
            tracker.next_check_deadline(t0, true),
            Some(t0 + CELLULAR_STALL_TIMEOUT)
        );
        assert_eq!(
            tracker.next_check_deadline(t0, false),
            Some(t0 + RELAY_STALL_TIMEOUT)
        );

        // Zero-byte ack must NOT refresh stall timer.
        tracker.record_acked_bytes(t0 + Duration::from_millis(1000), 0);
        assert_eq!(
            tracker.evaluate(t0 + Duration::from_millis(1499), true),
            None
        );
        assert_eq!(
            tracker.evaluate(t0 + CELLULAR_STALL_TIMEOUT, true),
            Some(FailoverReason::BackfillWatermarkStall)
        );
        // Same timestamp under Wi-Fi relay target (3.0s) has not stalled yet.
        assert_eq!(tracker.evaluate(t0 + CELLULAR_STALL_TIMEOUT, false), None);
        assert_eq!(
            tracker.evaluate(t0 + RELAY_STALL_TIMEOUT, false),
            Some(FailoverReason::BackfillWatermarkStall)
        );

        tracker.reset(t0 + Duration::from_secs(4));
        assert!(!tracker.is_active());
        assert_eq!(tracker.evaluate(t0 + Duration::from_secs(20), true), None);
    }

    #[test]
    fn backfill_health_tracker_detects_14kb_crawl_and_allows_healthy_or_exact_threshold() {
        let t0 = Instant::now();

        // 1. 14 KB/s crawl (7 KB every 500ms) keeps resetting stall timer, but triggers
        //    BackfillLowGoodput deterministically at CRAWL_WINDOW (6.0s).
        let mut crawl = BackfillHealthTracker::new(t0);
        crawl.note_active(t0);
        for step in 1..12u64 {
            let ts = t0 + Duration::from_millis(step * 500);
            crawl.record_acked_bytes(ts, 7_000);
            assert_eq!(
                crawl.evaluate(ts, false),
                None,
                "must not fire low-goodput before 6s window at step {step}"
            );
        }
        // At 5.5s, next_check_deadline must wake right at 6.0s (crawl check) rather than 8.5s.
        assert_eq!(
            crawl.next_check_deadline(t0 + Duration::from_millis(5500), false),
            Some(t0 + CRAWL_WINDOW)
        );
        assert_eq!(
            crawl.evaluate(t0 + CRAWL_WINDOW, false),
            Some(FailoverReason::BackfillLowGoodput)
        );

        // 2. Exact 128 KiB/s boundary (128 KiB every 1.0s) at 6.0s must NOT false-trigger.
        let mut boundary = BackfillHealthTracker::new(t0);
        boundary.note_active(t0);
        for sec in 0..6u64 {
            let ts = t0 + Duration::from_secs(sec);
            boundary.record_acked_bytes(ts, MIN_SEALED_GOODPUT_BYTES_PER_SEC);
        }
        assert_eq!(boundary.evaluate(t0 + CRAWL_WINDOW, false), None);

        // 3. Healthy 500 KB/s drain over 12s never triggers.
        let mut healthy = BackfillHealthTracker::new(t0);
        healthy.note_active(t0);
        for step in 0..24u64 {
            let ts = t0 + Duration::from_millis(step * 500);
            healthy.record_acked_bytes(ts, 250_000);
            assert_eq!(healthy.evaluate(ts, true), None);
            assert_eq!(healthy.evaluate(ts, false), None);
        }

        // 4. Initial 2s healthy burst followed by 14 KB/s crawl triggers once burst ages out.
        let mut degraded = BackfillHealthTracker::new(t0);
        degraded.note_active(t0);
        for step in 0..4u64 {
            degraded.record_acked_bytes(t0 + Duration::from_millis(step * 500), 1_000_000);
        }
        let mut triggered_at = None;
        for step in 4..20u64 {
            let ts = t0 + Duration::from_millis(step * 500);
            degraded.record_acked_bytes(ts, 7_000);
            if let Some(reason) = degraded.evaluate(ts, false) {
                assert_eq!(reason, FailoverReason::BackfillLowGoodput);
                triggered_at = Some(step * 500);
                break;
            }
        }
        assert_eq!(
            triggered_at,
            Some(8_000),
            "2s burst must age out of 6s window at t=8.0s and trigger BackfillLowGoodput"
        );
    }
}
