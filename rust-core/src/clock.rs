use std::collections::VecDeque;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// 12-byte QUIC Datagram ping sent by mobile client for NTP-style clock sync.
pub const CLOCK_PING_LEN: usize = 12;
/// 28-byte QUIC Datagram pong returned immediately by desktop host.
pub const CLOCK_PONG_LEN: usize = 28;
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
        out[0..4].copy_from_slice(&self.seq.to_le_bytes());
        out[4..12].copy_from_slice(&self.t1_mono_us.to_le_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != CLOCK_PING_LEN {
            return None;
        }
        Some(Self {
            seq: u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            t1_mono_us: i64::from_le_bytes([
                bytes[4], bytes[5], bytes[6], bytes[7], bytes[8], bytes[9], bytes[10], bytes[11],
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
        out[0..4].copy_from_slice(&self.seq.to_le_bytes());
        out[4..12].copy_from_slice(&self.t1_mono_us.to_le_bytes());
        out[12..20].copy_from_slice(&self.t2_host_utc_us.to_le_bytes());
        out[20..28].copy_from_slice(&self.t3_host_utc_us.to_le_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != CLOCK_PONG_LEN {
            return None;
        }
        Some(Self {
            seq: u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            t1_mono_us: i64::from_le_bytes([
                bytes[4], bytes[5], bytes[6], bytes[7], bytes[8], bytes[9], bytes[10], bytes[11],
            ]),
            t2_host_utc_us: i64::from_le_bytes([
                bytes[12], bytes[13], bytes[14], bytes[15], bytes[16], bytes[17], bytes[18],
                bytes[19],
            ]),
            t3_host_utc_us: i64::from_le_bytes([
                bytes[20], bytes[21], bytes[22], bytes[23], bytes[24], bytes[25], bytes[26],
                bytes[27],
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
        let rtt_us = ((t4 - t1) - (t3 - t2)).clamp(0, i128::from(i64::MAX)) as i64;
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

#[cfg(test)]
mod tests {
    use super::*;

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

        // Once synchronized, seed_from_host_utc must not clobber the NTP offset.
        clock.seed_from_host_utc(9_999_999_999);
        assert_eq!(clock.offset_us(), synced_offset);

        // After reset_filter, sample window is cleared and seeding works again.
        clock.reset_filter();
        assert!(!clock.is_synchronized());
        clock.seed_from_host_utc(5_000_000_000);
        let expected_approx = 5_000_000_000i64.saturating_sub(clock_mono_us());
        assert!((clock.offset_us() - expected_approx).abs() < 100_000);
    }
}
