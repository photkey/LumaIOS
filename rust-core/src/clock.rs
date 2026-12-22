use std::collections::VecDeque;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Wire type tags for LTP v2 QUIC datagram clock sync.
pub const CLOCK_PING_TAG: u8 = 0x10;
pub const CLOCK_PONG_TAG: u8 = 0x11;

/// 13-byte QUIC Datagram ping sent by mobile client: `[0x10][seq: u32 LE][t1_mono_us: i64 LE]`.
pub const CLOCK_PING_LEN: usize = 13;
/// 29-byte QUIC Datagram pong returned immediately by desktop host:
/// `[0x11][seq: u32 LE][t1_mono_us: i64 LE][t2_host_utc_us: i64 LE][t3_host_utc_us: i64 LE]`.
pub const CLOCK_PONG_LEN: usize = 29;
/// Monotonic-vs-uptime divergence threshold (`50ms`) indicating an OS sleep jump.
pub const CLOCK_SLEEP_JUMP_THRESHOLD_US: i64 = 50_000;

/// Returns current wall-clock UTC time in microseconds.
pub fn clock_utc_us() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_micros() as i64)
        .unwrap_or(0)
}

/// Returns platform monotonic time in microseconds aligned with hardware camera timestamps:
/// - Android: `CLOCK_BOOTTIME` (matches `SENSOR_INFO_TIMESTAMP_SOURCE_REALTIME` / `elapsedRealtimeNanos`)
/// - Apple (iOS/macOS): `CLOCK_UPTIME_RAW` (matches `CMClockGetHostTimeClock`)
/// - Other Unix: `CLOCK_MONOTONIC`
/// - Windows: monotonic `Instant` relative to process start
pub fn clock_mono_us() -> i64 {
    #[cfg(target_os = "android")]
    {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `ts` is a valid mutable pointer to `libc::timespec`.
        let rc = unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) };
        if rc == 0 {
            return (ts.tv_sec as i64) * 1_000_000 + (ts.tv_nsec as i64) / 1_000;
        }
    }

    #[cfg(any(target_os = "ios", target_os = "macos"))]
    {
        unsafe extern "C" {
            fn clock_gettime_nsec_np(clock_id: libc::clockid_t) -> u64;
        }
        // SAFETY: `CLOCK_UPTIME_RAW` is a valid Darwin clockid_t.
        let ns = unsafe { clock_gettime_nsec_np(libc::CLOCK_UPTIME_RAW) };
        if ns > 0 {
            return (ns / 1_000) as i64;
        }
    }

    #[cfg(all(
        unix,
        not(target_os = "android"),
        not(target_os = "ios"),
        not(target_os = "macos")
    ))]
    {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `ts` is a valid mutable pointer to `libc::timespec`.
        let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
        if rc == 0 {
            return (ts.tv_sec as i64) * 1_000_000 + (ts.tv_nsec as i64) / 1_000;
        }
    }

    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    let base = START.get_or_init(std::time::Instant::now);
    base.elapsed().as_micros() as i64
}

/// On Apple platforms, compares `CLOCK_MONOTONIC_RAW - CLOCK_UPTIME_RAW` to detect OS sleep
/// gaps exceeding 50ms. Returns the current difference in microseconds on platforms that expose both.
pub fn raw_minus_uptime_us() -> Option<i64> {
    #[cfg(any(target_os = "ios", target_os = "macos"))]
    {
        unsafe extern "C" {
            fn clock_gettime_nsec_np(clock_id: libc::clockid_t) -> u64;
        }
        // SAFETY: Both clock IDs are valid Darwin clockid_t constants.
        let (mono_ns, uptime_ns) = unsafe {
            (
                clock_gettime_nsec_np(libc::CLOCK_MONOTONIC_RAW),
                clock_gettime_nsec_np(libc::CLOCK_UPTIME_RAW),
            )
        };
        if mono_ns > 0 && uptime_ns > 0 {
            return Some(((mono_ns as i128 - uptime_ns as i128) / 1_000) as i64);
        }
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClockPing {
    pub seq: u32,
    pub t1_mono_us: i64,
}

impl ClockPing {
    pub fn encode(&self) -> [u8; CLOCK_PING_LEN] {
        let mut out = [0u8; CLOCK_PING_LEN];
        out[0] = CLOCK_PING_TAG;
        out[1..5].copy_from_slice(&self.seq.to_le_bytes());
        out[5..13].copy_from_slice(&self.t1_mono_us.to_le_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != CLOCK_PING_LEN || bytes[0] != CLOCK_PING_TAG {
            return None;
        }
        Some(Self {
            seq: u32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]),
            t1_mono_us: i64::from_le_bytes([
                bytes[5], bytes[6], bytes[7], bytes[8], bytes[9], bytes[10], bytes[11], bytes[12],
            ]),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClockPong {
    pub seq: u32,
    pub t1_mono_us: i64,
    pub t2_host_utc_us: i64,
    pub t3_host_utc_us: i64,
}

impl ClockPong {
    pub fn encode(&self) -> [u8; CLOCK_PONG_LEN] {
        let mut out = [0u8; CLOCK_PONG_LEN];
        out[0] = CLOCK_PONG_TAG;
        out[1..5].copy_from_slice(&self.seq.to_le_bytes());
        out[5..13].copy_from_slice(&self.t1_mono_us.to_le_bytes());
        out[13..21].copy_from_slice(&self.t2_host_utc_us.to_le_bytes());
        out[21..29].copy_from_slice(&self.t3_host_utc_us.to_le_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != CLOCK_PONG_LEN || bytes[0] != CLOCK_PONG_TAG {
            return None;
        }
        Some(Self {
            seq: u32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]),
            t1_mono_us: i64::from_le_bytes([
                bytes[5], bytes[6], bytes[7], bytes[8], bytes[9], bytes[10], bytes[11], bytes[12],
            ]),
            t2_host_utc_us: i64::from_le_bytes([
                bytes[13], bytes[14], bytes[15], bytes[16], bytes[17], bytes[18], bytes[19],
                bytes[20],
            ]),
            t3_host_utc_us: i64::from_le_bytes([
                bytes[21], bytes[22], bytes[23], bytes[24], bytes[25], bytes[26], bytes[27],
                bytes[28],
            ]),
        })
    }
}

#[derive(Debug, Clone, Copy)]
struct ClockSample {
    rtt_us: i64,
    offset_us: i64,
}

/// 8-sample minimum-RTT NTP-style clock offset filter aligning mobile monotonic exposure
/// timestamps to the desktop host's UTC microsecond clock within `< 2ms`.
pub struct MasterClock {
    samples: std::sync::Mutex<VecDeque<ClockSample>>,
    offset_us: AtomicI64,
    best_rtt_us: AtomicI64,
    last_sleep_gap_us: AtomicI64,
    initialized: std::sync::atomic::AtomicBool,
}

impl Default for MasterClock {
    fn default() -> Self {
        Self::new()
    }
}

impl MasterClock {
    pub const WINDOW_SIZE: usize = 8;

    pub fn new() -> Self {
        let initial_offset = clock_utc_us() - clock_mono_us();
        let gap = raw_minus_uptime_us().unwrap_or(0);
        Self {
            samples: std::sync::Mutex::new(VecDeque::with_capacity(Self::WINDOW_SIZE)),
            offset_us: AtomicI64::new(initial_offset),
            best_rtt_us: AtomicI64::new(0),
            last_sleep_gap_us: AtomicI64::new(gap),
            initialized: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Seeds an initial approximate offset from `HelloAck { host_utc_us }`.
    pub fn seed_from_host_utc(&self, host_utc_us: i64) {
        let _guard = self.samples.lock().unwrap_or_else(|e| e.into_inner());
        if !self.initialized.load(Ordering::Acquire) {
            let approx = host_utc_us.saturating_sub(clock_mono_us());
            self.offset_us.store(approx, Ordering::Release);
        }
    }

    /// Checks whether a sleep jump `> 50ms` occurred between `CLOCK_MONOTONIC_RAW` and `CLOCK_UPTIME_RAW`.
    /// When detected, clears the filter window so the next ping samples re-anchor immediately.
    pub fn check_sleep_jump(&self) -> bool {
        let Some(gap) = raw_minus_uptime_us() else {
            return false;
        };
        let prev = self.last_sleep_gap_us.swap(gap, Ordering::AcqRel);
        if gap.abs_diff(prev) > CLOCK_SLEEP_JUMP_THRESHOLD_US as u64 {
            self.reset_filter();
            return true;
        }
        false
    }

    pub fn reset_filter(&self) {
        let mut samples = self.samples.lock().unwrap_or_else(|e| e.into_inner());
        samples.clear();
        self.initialized.store(false, Ordering::Release);
    }

    /// Feeds a completed `ClockPong` with client receive time `t4_mono_us`.
    /// Computes `offset_us = ((t2 - t1) + (t3 - t4)) / 2` and selects the minimum-RTT sample
    /// from the 8-sample sliding window.
    pub fn update_sample(&self, pong: &ClockPong, t4_mono_us: i64) -> (i64, i64) {
        let t1 = i128::from(pong.t1_mono_us);
        let t2 = i128::from(pong.t2_host_utc_us);
        let t3 = i128::from(pong.t3_host_utc_us);
        let t4 = i128::from(t4_mono_us);
        let raw_rtt = (t4 - t1) - (t3 - t2);
        if t4 < t1 || t3 < t2 || raw_rtt < 0 {
            return (self.offset_us(), self.best_rtt_us() as i64);
        }
        let rtt_us = raw_rtt.min(i128::from(i64::MAX)) as i64;
        let offset_us =
            (((t2 - t1) + (t3 - t4)) / 2).clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64;

        let mut samples = self.samples.lock().unwrap_or_else(|e| e.into_inner());
        if samples.len() >= Self::WINDOW_SIZE {
            samples.pop_front();
        }
        samples.push_back(ClockSample { rtt_us, offset_us });

        let best = samples
            .iter()
            .min_by_key(|s| s.rtt_us)
            .copied()
            .unwrap_or(ClockSample { rtt_us, offset_us });

        self.offset_us.store(best.offset_us, Ordering::Release);
        self.best_rtt_us.store(best.rtt_us, Ordering::Release);
        self.initialized.store(true, Ordering::Release);
        (best.offset_us, best.rtt_us)
    }

    #[inline]
    pub fn mono_to_utc_us(&self, mono_us: i64) -> i64 {
        mono_us.saturating_add(self.offset_us.load(Ordering::Acquire))
    }

    #[inline]
    pub fn offset_us(&self) -> i64 {
        self.offset_us.load(Ordering::Acquire)
    }

    #[inline]
    pub fn best_rtt_us(&self) -> u64 {
        self.best_rtt_us.load(Ordering::Acquire).max(0) as u64
    }

    pub fn is_synchronized(&self) -> bool {
        self.initialized.load(Ordering::Acquire)
    }
}

/// Snapshot of end-to-end display latency quantiles computed from [`LatencyHistogram`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LatencyStats {
    pub count: u64,
    pub p50_ms: u32,
    pub p95_ms: u32,
    pub latest_ms: u32,
}

const LATENCY_BUCKET_COUNT: usize = 32;
/// Inclusive upper bounds in milliseconds for the 32 lock-free buckets of [`LatencyHistogram`].
const LATENCY_BUCKET_UPPER_MS: [u32; LATENCY_BUCKET_COUNT] = [
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 14, 16, 18, 20, 24, 28, 32, 36, 40, 48, 56, 64, 80, 96, 128,
    160, 192, 256, 384, 512, u32::MAX,
];

/// Lock-free 32-bucket atomic end-to-end latency histogram (`display_utc_us - capture_utc_us`)
/// with periodic exponential halving every 256 samples so P50/P95 track recent conditions.
pub struct LatencyHistogram {
    buckets: [AtomicU64; LATENCY_BUCKET_COUNT],
    count: AtomicU64,
    latest_us: AtomicU64,
}

const LATENCY_DECAY_STRIDE: u64 = 256;

impl Default for LatencyHistogram {
    fn default() -> Self {
        Self::new()
    }
}

impl LatencyHistogram {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            buckets: [const { AtomicU64::new(0) }; LATENCY_BUCKET_COUNT],
            count: AtomicU64::new(0),
            latest_us: AtomicU64::new(0),
        }
    }

    #[inline]
    pub fn record_us(&self, latency_us: u64) {
        let ms = (latency_us / 1_000).min(u64::from(u32::MAX)) as u32;
        let idx = LATENCY_BUCKET_UPPER_MS
            .iter()
            .position(|&upper| ms <= upper)
            .unwrap_or(LATENCY_BUCKET_COUNT - 1);
        self.buckets[idx].fetch_add(1, Ordering::Relaxed);
        self.latest_us.store(latency_us, Ordering::Relaxed);
        let prev = self.count.fetch_add(1, Ordering::Release);
        if (prev.wrapping_add(1) & (LATENCY_DECAY_STRIDE - 1)) == 0 {
            for b in &self.buckets {
                let mut cur = b.load(Ordering::Relaxed);
                while cur > 0 {
                    match b.compare_exchange_weak(
                        cur,
                        cur >> 1,
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                    ) {
                        Ok(_) => break,
                        Err(actual) => cur = actual,
                    }
                }
            }
        }
    }

    #[inline]
    pub fn record_display_delta(&self, display_utc_us: i64, capture_utc_us: i64) {
        let delta_us = display_utc_us.saturating_sub(capture_utc_us).max(0) as u64;
        self.record_us(delta_us);
    }

    #[must_use]
    pub fn snapshot(&self) -> LatencyStats {
        let mut counts = [0u64; LATENCY_BUCKET_COUNT];
        let mut total = 0u64;
        for (dst, src) in counts.iter_mut().zip(&self.buckets) {
            let v = src.load(Ordering::Relaxed);
            *dst = v;
            total = total.saturating_add(v);
        }
        if total == 0 {
            return LatencyStats::default();
        }
        let latest_ms = (self
            .latest_us
            .load(Ordering::Relaxed)
            .saturating_add(500)
            / 1_000)
            .min(u64::from(u32::MAX)) as u32;
        let p50_target = total.div_ceil(2);
        let p95_target = (total * 95).div_ceil(100);
        let mut cum = 0u64;
        let mut p50_ms = 0u32;
        let mut p95_ms = 0u32;
        let mut p50_done = false;

        for (idx, &c) in counts.iter().enumerate() {
            cum = cum.saturating_add(c);
            let rep_ms = if idx == LATENCY_BUCKET_COUNT - 1 {
                512
            } else {
                LATENCY_BUCKET_UPPER_MS[idx]
            };
            if !p50_done && cum >= p50_target {
                p50_ms = rep_ms;
                p50_done = true;
            }
            if cum >= p95_target {
                p95_ms = rep_ms;
                break;
            }
        }
        LatencyStats {
            count: total,
            p50_ms,
            p95_ms,
            latest_ms,
        }
    }

    pub fn reset(&self) {
        for b in &self.buckets {
            b.store(0, Ordering::Relaxed);
        }
        self.latest_us.store(0, Ordering::Relaxed);
        self.count.store(0, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clock_ping_pong_wire_roundtrip() {
        let ping = ClockPing {
            seq: 42,
            t1_mono_us: 123_456_789,
        };
        let encoded_ping = ping.encode();
        assert_eq!(encoded_ping.len(), 13);
        assert_eq!(encoded_ping[0], 0x10);
        assert_eq!(ClockPing::decode(&encoded_ping), Some(ping));
        assert!(ClockPing::decode(&[0x11; 13]).is_none());

        let pong = ClockPong {
            seq: 42,
            t1_mono_us: 123_456_789,
            t2_host_utc_us: 1_700_000_000_010,
            t3_host_utc_us: 1_700_000_000_020,
        };
        let encoded_pong = pong.encode();
        assert_eq!(encoded_pong.len(), 29);
        assert_eq!(encoded_pong[0], 0x11);
        assert_eq!(ClockPong::decode(&encoded_pong), Some(pong));
        assert!(ClockPong::decode(&[0x10; 29]).is_none());
    }

    #[test]
    fn update_sample_survives_extreme_timestamps_without_overflow() {
        let clock = MasterClock::new();
        let pong = ClockPong {
            seq: 1,
            t1_mono_us: i64::MIN,
            t2_host_utc_us: i64::MAX,
            t3_host_utc_us: i64::MAX,
        };
        let (offset, rtt) = clock.update_sample(&pong, i64::MAX);
        assert_eq!(rtt, i64::MAX);
        assert_eq!(offset, i64::MAX);
    }

    #[test]
    fn seed_from_host_utc_and_reset_filter_serialize_with_update_sample() {
        let clock = MasterClock::new();
        let pong = ClockPong {
            seq: 1,
            t1_mono_us: 1_000,
            t2_host_utc_us: 101_000,
            t3_host_utc_us: 101_000,
        };
        let (synced_offset, rtt) = clock.update_sample(&pong, 1_100);
        assert_eq!(rtt, 100);
        assert!(clock.is_synchronized());

        clock.seed_from_host_utc(9_999_999_999);
        assert_eq!(clock.offset_us(), synced_offset);

        clock.reset_filter();
        assert!(!clock.is_synchronized());
        clock.seed_from_host_utc(5_000_000_000);
        let expected_approx = 5_000_000_000i64.saturating_sub(clock_mono_us());
        assert!((clock.offset_us() - expected_approx).abs() < 100_000);
    }

    #[test]
    fn latency_histogram_quantiles_and_latest() {
        let hist = LatencyHistogram::new();
        assert_eq!(hist.snapshot(), LatencyStats::default());
        for _ in 0..90 {
            hist.record_us(12_000);
        }
        for _ in 0..5 {
            hist.record_us(20_000);
        }
        for _ in 0..5 {
            hist.record_us(64_000);
        }
        let stats = hist.snapshot();
        assert_eq!(stats.count, 100);
        assert_eq!(stats.p50_ms, 12);
        assert_eq!(stats.p95_ms, 20);
        assert_eq!(stats.latest_ms, 64);

        hist.reset();
        assert_eq!(hist.snapshot().count, 0);

        // Periodic exponential halving every 256 samples decays historical spikes cleanly.
        for _ in 0..200 {
            hist.record_us(200_000);
        }
        assert!(hist.snapshot().p95_ms >= 192);
        for _ in 0..1024 {
            hist.record_us(10_000);
        }
        let decayed = hist.snapshot();
        assert!(decayed.p50_ms <= 12, "p50 should recover: {decayed:?}");
        assert!(decayed.p95_ms <= 16, "p95 should decay after sustained low latency: {decayed:?}");
    }

    #[test]
    fn master_clock_rejects_non_causal_negative_rtt_and_histogram_overflow_is_stable() {
        let clock = MasterClock::new();
        let good = ClockPong {
            seq: 1,
            t1_mono_us: 1_000,
            t2_host_utc_us: 101_000,
            t3_host_utc_us: 101_000,
        };
        let (off0, rtt0) = clock.update_sample(&good, 1_200);
        assert_eq!(rtt0, 200);
        assert_eq!(off0, 99_900);

        // Negative RTT ((t4 - t1) = 100 < (t3 - t2) = 500) must be dropped without polluting window.
        let neg_rtt = ClockPong {
            seq: 2,
            t1_mono_us: 2_000,
            t2_host_utc_us: 102_000,
            t3_host_utc_us: 102_500,
        };
        assert_eq!(clock.update_sample(&neg_rtt, 2_100), (off0, rtt0));

        // Non-causal t4 < t1 must also be rejected.
        let reversed = ClockPong {
            seq: 3,
            t1_mono_us: 5_000,
            t2_host_utc_us: 105_000,
            t3_host_utc_us: 105_000,
        };
        assert_eq!(clock.update_sample(&reversed, 4_000), (off0, rtt0));
        assert_eq!(clock.offset_us(), off0);
        assert_eq!(clock.best_rtt_us(), 200);

        // Overflow bucket representative value is deterministic 512ms and latest_us saturates cleanly.
        let hist = LatencyHistogram::new();
        hist.record_us(u64::MAX);
        let snap = hist.snapshot();
        assert_eq!(snap.count, 1);
        assert_eq!(snap.p50_ms, 512);
        assert_eq!(snap.p95_ms, 512);
        assert_eq!(snap.latest_ms, u32::MAX);
    }
}
