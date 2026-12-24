use std::sync::OnceLock;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Wire type tags for LTP v2 QUIC datagram clock sync.
pub const CLOCK_PING_TAG: u8 = 0x10;
pub const CLOCK_PONG_TAG: u8 = 0x11;

/// 13-byte QUIC Datagram ping sent by mobile client: `[0x10][seq: u32 LE][t1_mono_us: i64 LE]`.
pub const CLOCK_PING_LEN: usize = 13;
/// 29-byte QUIC Datagram pong returned immediately by desktop host:
/// `[0x11][seq: u32 LE][t1_mono_us: i64 LE][t2_host_utc_us: i64 LE][t3_host_utc_us: i64 LE]`.
pub const CLOCK_PONG_LEN: usize = 29;

/// Process-anchored monotonic host reference timeline in microseconds.
///
/// Sampled once from `SystemTime::now()` on first call and advanced strictly via
/// [`clock_mono_us`] thereafter so mid-session OS NTP steps or manual wall-clock edits
/// never jump `ClockPong`, live latency stats, or DVR/review timelines.
/// Note: this is a monotonic session timeline, NOT a real calendar wall clock.
pub fn host_timeline_us() -> i64 {
    static ANCHOR: OnceLock<(i64, i64)> = OnceLock::new();
    let &(boot_utc_us, boot_mono_us) = ANCHOR.get_or_init(|| {
        let wall = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_micros() as i64)
            .unwrap_or(0);
        (wall, clock_mono_us())
    });
    boot_utc_us.saturating_add(clock_mono_us().saturating_sub(boot_mono_us))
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

    static START: OnceLock<std::time::Instant> = OnceLock::new();
    let base = START.get_or_init(std::time::Instant::now);
    base.elapsed().as_micros() as i64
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

// shortcut: offset-only anchor (error bound <= rtt_min/2 + age*50ppm), fit linear clock skew over raw mono timestamps if >10min sub-ms sync is needed
const MAX_CRYSTAL_DRIFT_INV: i64 = 20_000;
/// Tight timestamp jitter margin beyond disjoint causal uncertainty bounds (2ms).
const CAUSAL_JUMP_MARGIN_US: i64 = 2_000;

#[derive(Debug, Clone, Copy)]
struct ClockAnchor {
    offset_us: i64,
    rtt_us: i64,
    at_mono_us: i64,
}

impl ClockAnchor {
    #[inline]
    fn uncertainty_at(&self, now_mono_us: i64) -> i64 {
        let age_us = now_mono_us.saturating_sub(self.at_mono_us).max(0);
        (self.rtt_us / 2).saturating_add(age_us / MAX_CRYSTAL_DRIFT_INV)
    }
}

/// Single drift-aged uncertainty anchor aligning mobile hardware monotonic timestamps to the
/// desktop host's monotonic reference timeline (`error bound <= rtt/2 + age * 50ppm`), with
/// instant re-anchoring whenever a new sample's causal interval is disjoint from the prior anchor.
pub struct MasterClock {
    anchor: std::sync::Mutex<Option<ClockAnchor>>,
    offset_us: AtomicI64,
    best_rtt_us: AtomicI64,
    initialized: std::sync::atomic::AtomicBool,
}

impl Default for MasterClock {
    fn default() -> Self {
        Self::new()
    }
}

impl MasterClock {
    pub fn new() -> Self {
        Self {
            anchor: std::sync::Mutex::new(None),
            offset_us: AtomicI64::new(0),
            best_rtt_us: AtomicI64::new(0),
            initialized: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Seeds an initial approximate offset from `HelloAck { host_utc_us }` strictly before
    /// the first RTT-measured `ClockPong` arrives.
    pub fn seed_from_host_utc(&self, host_utc_us: i64) {
        let _guard = self.anchor.lock().unwrap_or_else(|e| e.into_inner());
        if !self.initialized.load(Ordering::Acquire) {
            let approx = host_utc_us.saturating_sub(clock_mono_us());
            self.offset_us.store(approx, Ordering::Release);
        }
    }

    pub fn reset_filter(&self) {
        let mut anchor = self.anchor.lock().unwrap_or_else(|e| e.into_inner());
        *anchor = None;
        self.best_rtt_us.store(0, Ordering::Release);
        self.initialized.store(false, Ordering::Release);
    }

    /// Feeds a completed `ClockPong` with client receive time `t4_mono_us`.
    /// Computes `offset_us = ((t2 - t1) + (t3 - t4)) / 2`, replaces immediately on disjoint
    /// causal intervals (sleep wake / host restart), and otherwise keeps the minimum-uncertainty
    /// anchor aged at `50 ppm`.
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
        let new_unc = rtt_us / 2;

        let mut guard = self.anchor.lock().unwrap_or_else(|e| e.into_inner());
        let chosen = match *guard {
            None => ClockAnchor {
                offset_us,
                rtt_us,
                at_mono_us: t4_mono_us,
            },
            Some(prev) => {
                let prev_unc = prev.uncertainty_at(t4_mono_us);
                let jump_bound = prev_unc
                    .saturating_add(new_unc)
                    .saturating_add(CAUSAL_JUMP_MARGIN_US);
                let diff = (i128::from(offset_us) - i128::from(prev.offset_us)).abs();
                if diff > i128::from(jump_bound) || new_unc <= prev_unc {
                    ClockAnchor {
                        offset_us,
                        rtt_us,
                        at_mono_us: t4_mono_us,
                    }
                } else {
                    prev
                }
            }
        };
        *guard = Some(chosen);
        self.offset_us.store(chosen.offset_us, Ordering::Release);
        self.best_rtt_us.store(chosen.rtt_us, Ordering::Release);
        self.initialized.store(true, Ordering::Release);
        (chosen.offset_us, chosen.rtt_us)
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
    fn master_clock_rejects_non_causal_negative_rtt() {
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
    }

    #[test]
    fn host_timeline_us_is_monotonic_and_master_clock_handles_aging_and_disjoint_jumps() {
        let a = host_timeline_us();
        let b = host_timeline_us();
        assert!(b >= a, "host_timeline_us must never step backwards");

        let mc = MasterClock::new();
        assert_eq!(mc.offset_us(), 0);
        assert!(!mc.is_synchronized());
        let true_off = 8_000_000i64;

        // 1. Anchor on clean 1.6ms RTT sample at t = 10s.
        let t1 = 10_000_000i64;
        let (off, rtt) = mc.update_sample(
            &ClockPong {
                seq: 1,
                t1_mono_us: t1,
                t2_host_utc_us: t1 + true_off + 800,
                t3_host_utc_us: t1 + true_off + 900,
            },
            t1 + 1_700,
        );
        assert_eq!(rtt, 1_600);
        assert_eq!(off, true_off);

        // 2. Sustained 35ms asymmetric uplink congestion for 180s (unc = 800 + 9_000 = 9_800 < 17_500)
        //    must NOT evict the clean pre-record anchor.
        for sec in 1..=180i64 {
            let s_t1 = t1 + sec * 1_000_000;
            let s_t2 = s_t1 + true_off + 34_000;
            let s_t3 = s_t2 + 100;
            let s_t4 = s_t1 + 35_100; // RTT = 35_000us, skewed offset = true_off + 16_500
            let (cur_off, cur_rtt) = mc.update_sample(
                &ClockPong {
                    seq: (sec + 1) as u32,
                    t1_mono_us: s_t1,
                    t2_host_utc_us: s_t2,
                    t3_host_utc_us: s_t3,
                },
                s_t4,
            );
            assert_eq!(cur_off, true_off);
            assert_eq!(cur_rtt, 1_600);
        }

        // 3. After 600s, anchor uncertainty ages to 800 + 30_000 = 30_800 > 17_500, so a 35ms
        //    sample is accepted and error stays strictly bounded by anchor uncertainty (<= 17.5ms).
        let late_t1 = t1 + 600_000_000;
        let (aged_off, aged_rtt) = mc.update_sample(
            &ClockPong {
                seq: 200,
                t1_mono_us: late_t1,
                t2_host_utc_us: late_t1 + true_off + 34_000,
                t3_host_utc_us: late_t1 + true_off + 34_100,
            },
            late_t1 + 35_100,
        );
        assert_eq!(aged_rtt, 35_000);
        assert!((aged_off - true_off).abs() <= aged_rtt / 2);

        // 4. Disjoint causal interval (e.g. phone wake after 2s sleep or host restart) re-anchors
        //    on the VERY FIRST pong even when its RTT is larger than the prior anchor.
        let jumped_off = true_off + 2_000_000;
        let wake_t1 = late_t1 + 5_000_000;
        let (re_off, re_rtt) = mc.update_sample(
            &ClockPong {
                seq: 201,
                t1_mono_us: wake_t1,
                t2_host_utc_us: wake_t1 + jumped_off + 25_000,
                t3_host_utc_us: wake_t1 + jumped_off + 25_100,
            },
            wake_t1 + 50_100, // RTT = 50_000us > 35_000us
        );
        assert_eq!(re_off, jumped_off);
        assert_eq!(re_rtt, 50_000);

        // 5. Tight 2ms margin: a 2ms LAN anchor followed by a 25ms host-restart shift observed
        //    over a 40ms relay RTT (1ms + 20ms + 2ms = 23ms < 25ms) re-anchors on the first pong.
        mc.reset_filter();
        let base_t1 = 100_000_000i64;
        mc.update_sample(
            &ClockPong {
                seq: 300,
                t1_mono_us: base_t1,
                t2_host_utc_us: base_t1 + true_off + 1_000,
                t3_host_utc_us: base_t1 + true_off + 1_000,
            },
            base_t1 + 2_000,
        );
        let restarted_off = true_off + 25_000;
        let (restart_off, restart_rtt) = mc.update_sample(
            &ClockPong {
                seq: 301,
                t1_mono_us: base_t1 + 1_000_000,
                t2_host_utc_us: base_t1 + 1_000_000 + restarted_off + 20_000,
                t3_host_utc_us: base_t1 + 1_000_000 + restarted_off + 20_000,
            },
            base_t1 + 1_040_000,
        );
        assert_eq!(restart_off, restarted_off);
        assert_eq!(restart_rtt, 40_000);
    }
}
