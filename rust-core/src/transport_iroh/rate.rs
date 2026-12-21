use std::collections::VecDeque;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use iroh::endpoint::{Connection, PathId};
use moq_net::bandwidth::{self, Allocator, Rate};

use crate::protocol::LinkPathKind;

/// Extracts the active `(LinkPathKind, rtt_us)` from an `iroh` connection's selected path.
///
/// On dual-stack routers with IPv6 Prefix Delegation (`/64`), LAN peers often select their
/// shared on-link `/64` global IPv6 address over RFC1918 IPv4; matching the remote `/64`
/// against `local_ep`'s bound/observed `/64` prefixes classifies on-link Layer-2 IPv6 as
/// `LinkPathKind::Lan` while keeping cross-network cellular IPv6 as `LinkPathKind::DirectP2p`.
pub fn inspect_connection_path(
    conn: &iroh::endpoint::Connection,
    local_ep: Option<&iroh::Endpoint>,
) -> (LinkPathKind, u64) {
    let local_v6_prefixes: Vec<[u16; 4]> = local_ep
        .map(|ep| {
            ep.addr()
                .ip_addrs()
                .filter_map(|sa| match sa.ip() {
                    IpAddr::V6(v6) if is_global_unicast_v6(v6) => Some(v6_prefix64(v6)),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();

    let paths = conn.paths();
    let selected = paths
        .iter()
        .find(|p| p.is_selected())
        .or_else(|| paths.iter().next());
    match selected {
        Some(path) => {
            let rtt_us = path.rtt().as_micros() as u64;
            let kind = if path.is_relay() {
                LinkPathKind::IrohRelay
            } else if path.is_ip() {
                match path.remote_addr() {
                    iroh::TransportAddr::Ip(addr)
                        if is_lan_ip_with_local_prefixes(addr.ip(), &local_v6_prefixes) =>
                    {
                        LinkPathKind::Lan
                    }
                    _ => LinkPathKind::DirectP2p,
                }
            } else {
                LinkPathKind::DirectP2p
            };
            (kind, rtt_us)
        }
        None => (LinkPathKind::DirectP2p, 0),
    }
}

#[inline]
fn v6_prefix64(v6: Ipv6Addr) -> [u16; 4] {
    let s = v6.segments();
    [s[0], s[1], s[2], s[3]]
}

#[inline]
fn is_global_unicast_v6(v6: Ipv6Addr) -> bool {
    (v6.segments()[0] & 0xe000) == 0x2000
}

fn is_lan_ip_with_local_prefixes(ip: IpAddr, local_v6_prefixes: &[[u16; 4]]) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_loopback(),
        IpAddr::V6(v6) => {
            if v6.is_loopback()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
            {
                return true;
            }
            is_global_unicast_v6(v6) && local_v6_prefixes.contains(&v6_prefix64(v6))
        }
    }
}

// ---------------------------------------------------------------------------
// GCC-inspired application send-rate estimator (adapted from iroh-live)
// ---------------------------------------------------------------------------

const DEFAULT_SETTLE: Duration = Duration::from_secs(2);
const MIN_SAMPLE_INTERVAL: Duration = Duration::from_millis(50);
const MIN_RTT_WINDOW: Duration = Duration::from_secs(10);
const GOODPUT_WINDOW: Duration = Duration::from_millis(500);
const LOSS_WINDOW: Duration = Duration::from_secs(2);
const MIN_PACKETS: u64 = 20;
const QUEUE_FLOOR: Duration = Duration::from_millis(30);
const QUEUE_CEILING: Duration = Duration::from_millis(75);
const OVERUSE_READINGS: u32 = 3;
const BACKOFF: f64 = 0.85;
const FLOOR_BPS: u64 = 50_000;
const LOSS_DECREASE: f64 = 0.10;
const LOSS_CLEAN: f64 = 0.02;
const CLIMB_NEAR: f64 = 0.10;
const CLIMB_FAR: f64 = 0.25;
const CLIMB_FAR_MAX: f64 = 0.70;
const NEAR_RATIO: f64 = 1.25;
const GOODPUT_HEADROOM: f64 = 1.5;
const GOODPUT_SLACK_BPS: u64 = 10_000;
const HOLD_MIN: Duration = Duration::from_secs(1);
const HOLD_MAX: Duration = Duration::from_secs(4);
const HOLD_RESET: Duration = Duration::from_secs(10);
const REDECREASE: Duration = Duration::from_secs(2);
const DRAINING_RATIO: f64 = 0.9;
const GROWING_RATIO: f64 = 1.1;
const FLAT_WINDOW: Duration = Duration::from_secs(1);
const BACKED_OFF_RATIO: f64 = 0.9;
const MEDIA_GOODPUT_FLOOR: Rate = Rate::from_kbps(32);

#[inline]
fn headroom(goodput_bps: u64) -> u64 {
    ((goodput_bps as f64 * GOODPUT_HEADROOM) as u64).saturating_add(GOODPUT_SLACK_BPS)
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct RateSample {
    pub estimate: Option<Rate>,
    pub goodput: Option<Rate>,
    pub rtt: Option<Duration>,
    pub min_rtt: Option<Duration>,
    pub queue_delay: Option<Duration>,
    pub loss: f64,
    pub capped: bool,
    pub relayed: bool,
    pub path_generation: u64,
    pub stale_resets_delta: u64,
    pub stale_resets_total: u64,
}

#[derive(Clone, Debug)]
pub struct RateHandle {
    shared: Arc<RateShared>,
}

impl RateHandle {
    #[must_use]
    pub fn sample(&self) -> RateSample {
        self.shared.sample(Instant::now())
    }

    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.shared.connection.close_reason().is_some()
    }

    #[must_use]
    pub fn target(&self) -> Rate {
        self.shared.probe.target()
    }
}

pub(crate) struct RateShared {
    connection: Connection,
    pub(crate) probe: moq_net::transport::Probe,
    pub(crate) stale_group_resets: Arc<AtomicU64>,
    state: Mutex<EstimatingState>,
}

impl std::fmt::Debug for RateShared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RateShared").finish_non_exhaustive()
    }
}

struct EstimatingState {
    estimator: RateEstimator,
    last: Option<(Instant, RateSample)>,
    last_stale_resets: u64,
}

impl RateShared {
    pub(crate) fn new(connection: Connection) -> Self {
        Self {
            connection,
            probe: moq_net::transport::Probe::new(),
            stale_group_resets: Arc::new(AtomicU64::new(0)),
            state: Mutex::new(EstimatingState {
                estimator: RateEstimator::new(DEFAULT_SETTLE),
                last: None,
                last_stale_resets: 0,
            }),
        }
    }

    pub(crate) fn handle(self: &Arc<Self>) -> RateHandle {
        RateHandle {
            shared: Arc::clone(self),
        }
    }

    pub(crate) fn sample(&self, now: Instant) -> RateSample {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((at, sample)) = state.last
            && now.saturating_duration_since(at) < MIN_SAMPLE_INTERVAL
        {
            return sample;
        }
        let paths = self.connection.paths();
        let Some(selected) = paths
            .iter()
            .find(|p| p.is_selected())
            .or_else(|| paths.iter().next())
        else {
            return state.last.map(|(_, s)| s).unwrap_or_default();
        };
        let stats = selected.stats();
        let stale_resets_total = self.stale_group_resets.load(Ordering::Relaxed);
        let stale_resets_delta = stale_resets_total.saturating_sub(state.last_stale_resets);
        state.last_stale_resets = stale_resets_total;
        let input = PathSampleInput {
            path: selected.id(),
            relayed: selected.is_relay(),
            rtt: stats.rtt,
            cwnd: stats.cwnd,
            sent_bytes: stats.sent_bytes,
            lost_bytes: stats.lost_bytes,
            sent_packets: stats.sent_packets.saturating_sub(stats.sent_plpmtud_probes),
            lost_packets: stats.lost_packets.saturating_sub(stats.lost_plpmtud_probes),
            controller_bps: stats.bandwidth_estimate,
            stale_resets_delta,
        };
        let target = self.probe.target();
        let mut sample = state.estimator.on_sample(input, target, now);
        sample.stale_resets_total = stale_resets_total;
        state.last = Some((now, sample));
        sample
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct PathSampleInput {
    pub(crate) path: PathId,
    pub(crate) relayed: bool,
    pub(crate) rtt: Duration,
    pub(crate) cwnd: u64,
    pub(crate) sent_bytes: u64,
    pub(crate) lost_bytes: u64,
    pub(crate) sent_packets: u64,
    pub(crate) lost_packets: u64,
    pub(crate) controller_bps: Option<u64>,
    pub(crate) stale_resets_delta: u64,
}

#[derive(Debug, Clone, Copy)]
struct Reading {
    at: Instant,
    rtt: Duration,
    delivered: u64,
    sent_packets: u64,
    lost_packets: u64,
}

#[derive(Debug, Clone, Copy)]
struct Fallen {
    cap: Option<u64>,
    congested_at: Option<u64>,
    fell_at: Option<Instant>,
    hold: Duration,
    climbed: bool,
}

/// Deterministic clock-free GCC + Cubic/stale-reset hybrid send-rate estimator.
#[derive(Debug)]
pub(crate) struct RateEstimator {
    settle: Duration,
    path: Option<PathId>,
    path_generation: u64,
    settled_at: Option<Instant>,
    readings: VecDeque<Reading>,
    baseline_since: Option<Instant>,
    cap: Option<u64>,
    before_queue: Option<Fallen>,
    overused: u32,
    draining: bool,
    peak_queue: Duration,
    grew_at: Option<Instant>,
    grew_from: Duration,
    queued_at: Option<u64>,
    congested_at: Option<u64>,
    fell_at: Option<Instant>,
    climbing_since: Option<Instant>,
    hold: Duration,
    climbed: bool,
}

impl RateEstimator {
    pub(crate) fn new(settle: Duration) -> Self {
        Self {
            settle,
            path: None,
            path_generation: 0,
            settled_at: None,
            readings: VecDeque::new(),
            baseline_since: None,
            cap: None,
            before_queue: None,
            overused: 0,
            draining: false,
            peak_queue: Duration::ZERO,
            grew_at: None,
            grew_from: Duration::ZERO,
            queued_at: None,
            congested_at: None,
            fell_at: None,
            climbing_since: None,
            hold: HOLD_MIN,
            climbed: false,
        }
    }

    pub(crate) fn on_sample(
        &mut self,
        sample: PathSampleInput,
        target: Rate,
        now: Instant,
    ) -> RateSample {
        if self.path != Some(sample.path) {
            if self.path.is_some() {
                self.path_generation += 1;
                self.settled_at = Some(now + self.settle);
            }
            self.path = Some(sample.path);
            self.readings.clear();
            self.baseline_since = None;
            self.cap = None;
            self.before_queue = None;
            self.overused = 0;
            self.draining = false;
            self.peak_queue = Duration::ZERO;
            self.grew_at = None;
            self.grew_from = Duration::ZERO;
            self.queued_at = None;
            self.congested_at = None;
            self.fell_at = None;
            self.climbing_since = None;
            self.hold = HOLD_MIN;
            self.climbed = false;
        }
        let elapsed = self
            .readings
            .back()
            .map(|last| now.saturating_duration_since(last.at));
        self.readings.push_back(Reading {
            at: now,
            rtt: sample.rtt,
            delivered: sample.sent_bytes.saturating_sub(sample.lost_bytes),
            sent_packets: sample.sent_packets,
            lost_packets: sample.lost_packets,
        });
        while self
            .readings
            .front()
            .is_some_and(|first| now.saturating_duration_since(first.at) > MIN_RTT_WINDOW)
        {
            self.readings.pop_front();
        }

        let min_rtt = self
            .readings
            .iter()
            .filter(|r| self.baseline_since.is_none_or(|since| r.at >= since))
            .map(|r| r.rtt)
            .filter(|rtt| !rtt.is_zero())
            .min();
        let queue = min_rtt.map(|min| sample.rtt.saturating_sub(min));
        let goodput = min_rtt.and_then(|min| self.goodput(now, GOODPUT_WINDOW.max(min * 4)));
        let loss = self.loss(now, None);
        let fresh_loss = self.loss(now, self.fell_at);
        let window = (sample.cwnd > 0 && !sample.rtt.is_zero())
            .then(|| (sample.cwnd as f64 * 8.0 / sample.rtt.as_secs_f64()) as u64);
        let before = self.resolve_estimate(window, sample.controller_bps);
        let climbing_since = self.climbing_since.take();

        let settling = self.settled_at.is_some_and(|until| now < until);
        let threshold = min_rtt
            .map(|min| (min / 2).clamp(QUEUE_FLOOR, QUEUE_CEILING))
            .unwrap_or(QUEUE_CEILING);
        let queued = queue.is_some_and(|q| q > threshold);
        let drained = queue.is_none_or(|q| q < threshold / 2);
        self.overused = if queued && !settling {
            self.overused + 1
        } else {
            0
        };
        let since_fall = self.fell_at.map(|at| now.saturating_duration_since(at));
        let queue_now = queue.unwrap_or_default();
        let shrinking = queue_now.as_secs_f64() < self.peak_queue.as_secs_f64() * DRAINING_RATIO;
        if self.draining {
            if queue_now.as_secs_f64() > self.grew_from.as_secs_f64() * GROWING_RATIO {
                self.grew_at = Some(now);
                self.grew_from = queue_now;
            }
            self.peak_queue = self.peak_queue.max(queue_now);
        }
        let growing = self
            .grew_at
            .is_some_and(|at| now.saturating_duration_since(at) < FLAT_WINDOW);

        let backed_off = goodput
            .zip(self.queued_at)
            .is_some_and(|(gp, q)| (gp as f64) < q as f64 * BACKED_OFF_RATIO);
        let longer_path = self.draining
            && queued
            && !shrinking
            && !growing
            && backed_off
            && loss < LOSS_CLEAN
            && self.before_queue.is_some();

        if longer_path {
            self.baseline_since = Some(now);
            self.draining = false;
            self.overused = 0;
            if let Some(fallen) = self.before_queue.take() {
                self.cap = fallen.cap;
                self.congested_at = fallen.congested_at;
                self.fell_at = fallen.fell_at;
                self.hold = fallen.hold;
                self.climbed = fallen.climbed;
            }
        } else if self.overused >= OVERUSE_READINGS
            && let Some(gp) = goodput
            && (!self.draining
                || (since_fall.is_none_or(|since| since >= REDECREASE)
                    && !shrinking
                    && (growing || !backed_off || self.cap.is_some_and(|cap| cap > gp))))
        {
            if !self.draining {
                self.before_queue = Some(Fallen {
                    cap: self.cap,
                    congested_at: self.congested_at,
                    fell_at: self.fell_at,
                    hold: self.hold,
                    climbed: self.climbed,
                });
            }
            let lowered = (gp as f64 * BACKOFF) as u64;
            self.fall(
                self.cap.unwrap_or(u64::MAX).min(lowered),
                now,
                queue_now,
                Some(gp),
            );
        } else if fresh_loss > LOSS_DECREASE && since_fall.is_none_or(|since| since >= HOLD_MIN) {
            let ceiling = goodput.map_or(u64::MAX, headroom);
            let base = self.cap.or(before).unwrap_or(u64::MAX).min(ceiling);
            if base != u64::MAX {
                self.before_queue = None;
                self.fall(
                    (base as f64 * (1.0 - fresh_loss / 2.0)) as u64,
                    now,
                    queue_now,
                    goodput,
                );
            }
        } else if sample.stale_resets_delta > 0
            && !settling
            && since_fall.is_none_or(|since| since >= HOLD_MIN)
        {
            // Live groups expired in flight (`StreamError::Old = 0x34`), proving delivery capacity
            // fell below encoder output (e.g. Cubic halving cwnd under 1-5% cellular loss without
            // queuing or crossing 10% loss). Back off cleanly into `capped` so ABR ends inversion.
            let gp_nonzero = goodput.filter(|&gp| gp > 0);
            let base = match (self.cap, gp_nonzero) {
                (Some(cap), Some(gp)) => cap.min(gp),
                (Some(cap), None) => cap,
                (None, Some(gp)) => gp,
                (None, None) => {
                    let t = target.as_bps();
                    if t > 0 { t } else { before.unwrap_or(0) }
                }
            };
            if base > 0 {
                self.before_queue = None;
                self.fall((base as f64 * BACKOFF) as u64, now, queue_now, goodput);
            }
        } else if self.draining {
            self.draining = !drained;
            if drained {
                self.before_queue = None;
            }
        } else if let Some(cap) = self.cap
            && drained
            && !settling
            && loss < LOSS_CLEAN
            && since_fall.is_none_or(|since| since >= self.hold)
        {
            let ceiling = match target.as_bps() {
                0 => goodput.map_or(cap, headroom),
                t => t.max(goodput.map_or(0, headroom)),
            };
            if cap < ceiling {
                let near = self.congested_at.is_some_and(|congested| {
                    (congested..((congested as f64 * NEAR_RATIO) as u64)).contains(&cap)
                });
                let climb = if near {
                    CLIMB_NEAR
                } else {
                    let since = *self.climbing_since.insert(climbing_since.unwrap_or(now));
                    let speedup = now.saturating_duration_since(since).as_secs_f64();
                    (CLIMB_FAR * (1.0 + speedup)).min(CLIMB_FAR_MAX)
                };
                let step = elapsed.unwrap_or_default().min(Duration::from_secs(1));
                let grown = (cap as f64 * (1.0 + climb * step.as_secs_f64())).ceil() as u64;
                let next_cap = grown.min(ceiling);
                if target.as_bps() > 0 && next_cap >= target.as_bps() {
                    self.cap = None;
                } else {
                    self.cap = Some(next_cap);
                }
                self.climbed = true;
            } else if target.as_bps() > 0 && cap >= target.as_bps() {
                self.cap = None;
            }
        }

        let estimate = self.resolve_estimate(window, sample.controller_bps);
        RateSample {
            estimate: estimate.map(Rate::from_bps),
            goodput: goodput.map(Rate::from_bps),
            rtt: (!sample.rtt.is_zero()).then_some(sample.rtt),
            min_rtt,
            queue_delay: queue,
            loss,
            capped: self.cap.is_some(),
            relayed: sample.relayed,
            path_generation: self.path_generation,
            stale_resets_delta: sample.stale_resets_delta,
            stale_resets_total: 0,
        }
    }

    fn fall(&mut self, cap: u64, now: Instant, queue: Duration, goodput: Option<u64>) {
        self.hold = match self.fell_at {
            Some(at) if now.saturating_duration_since(at) < HOLD_RESET && self.climbed => {
                (self.hold * 2).min(HOLD_MAX)
            }
            Some(at) if now.saturating_duration_since(at) < HOLD_RESET => self.hold,
            _ => HOLD_MIN,
        };
        self.climbed = false;
        let cap = cap.max(FLOOR_BPS);
        self.cap = Some(cap);
        self.congested_at = Some((cap as f64 / BACKOFF) as u64);
        self.fell_at = Some(now);
        self.draining = true;
        self.overused = 0;
        self.peak_queue = queue;
        self.grew_at = Some(now);
        self.grew_from = queue;
        if goodput.is_some() {
            self.queued_at = goodput;
        }
    }

    #[inline]
    fn resolve_estimate(&self, window: Option<u64>, controller: Option<u64>) -> Option<u64> {
        match self.cap {
            // While GCC is actively capping/climbing after verified congestion, follow `cap`
            // directly so a static-scene VBR `controller` reading cannot freeze recovery climb.
            Some(cap) => Some(cap),
            None => controller.or(window),
        }
    }

    fn goodput(&self, now: Instant, window: Duration) -> Option<u64> {
        let latest = self.readings.back()?;
        let base = self
            .readings
            .iter()
            .rev()
            .find(|r| now.saturating_duration_since(r.at) >= window)?;
        let span = latest.at.saturating_duration_since(base.at).as_secs_f64();
        let bytes = latest.delivered.saturating_sub(base.delivered);
        (span > 0.0).then(|| (bytes as f64 * 8.0 / span) as u64)
    }

    fn loss(&self, now: Instant, since: Option<Instant>) -> f64 {
        let start = match (now.checked_sub(LOSS_WINDOW), since) {
            (Some(s), Some(f)) => Some(s.max(f)),
            (s, f) => s.or(f),
        };
        let (Some(latest), Some(base)) = (
            self.readings.back(),
            self.readings
                .iter()
                .rev()
                .find(|r| start.is_some_and(|st| r.at <= st))
                .or_else(|| self.readings.front()),
        ) else {
            return 0.0;
        };
        let sent = latest.sent_packets.saturating_sub(base.sent_packets);
        let lost = latest.lost_packets.saturating_sub(base.lost_packets);
        if sent < MIN_PACKETS {
            0.0
        } else {
            (lost as f64 / sent as f64).min(1.0)
        }
    }
}

/// RAII registration guard removing a link's `RateHandle` from [`RateController`] immediately on drop.
#[must_use = "dropping RateRegistration unregisters the link from RateController"]
pub struct RateRegistration {
    id: u64,
    links: Arc<Mutex<Vec<(u64, RateHandle)>>>,
}

impl Drop for RateRegistration {
    fn drop(&mut self) {
        let mut links = self.links.lock().unwrap_or_else(|e| e.into_inner());
        links.retain(|(id, _)| *id != self.id);
    }
}

/// Shared rate-control coordinator bridging active `IrohSession` links into one `moq_net::bandwidth::Allocator`.
pub struct RateController {
    uplink: bandwidth::Producer,
    allocator: Allocator,
    links: Arc<Mutex<Vec<(u64, RateHandle)>>>,
    next_link_id: AtomicU64,
}

impl Default for RateController {
    fn default() -> Self {
        Self::new()
    }
}

impl RateController {
    #[must_use]
    pub fn new() -> Self {
        let uplink = bandwidth::Producer::new();
        let allocator = Allocator::new(uplink.consume());
        Self {
            uplink,
            allocator,
            links: Arc::new(Mutex::new(Vec::new())),
            next_link_id: AtomicU64::new(1),
        }
    }

    #[must_use]
    pub fn allocator(&self) -> Allocator {
        self.allocator.clone()
    }

    pub fn set_probe_target_bps(&self, bps: Option<u64>) {
        self.allocator.set_target(bps.map(Rate::from_bps));
    }

    pub fn register(&self, handle: RateHandle) -> RateRegistration {
        let id = self.next_link_id.fetch_add(1, Ordering::Relaxed);
        let mut links = self.links.lock().unwrap_or_else(|e| e.into_inner());
        links.retain(|(_, l)| !l.is_closed());
        links.push((id, handle));
        RateRegistration {
            id,
            links: Arc::clone(&self.links),
        }
    }

    /// Refreshes all live links, selects the primary active link carrying traffic (rather than
    /// averaging high-bandwidth direct LAN with standby relay), pushes its estimate into `moq-net`,
    /// and returns `(estimate, primary_sample)`.
    pub fn update(&self) -> (Option<Rate>, Option<RateSample>) {
        let samples: Vec<RateSample> = {
            let mut links = self.links.lock().unwrap_or_else(|e| e.into_inner());
            links.retain(|(_, l)| !l.is_closed());
            links.iter().map(|(_, h)| h.sample()).collect()
        };
        if samples.is_empty() {
            let _ = self.uplink.set(None);
            return (None, None);
        }
        let primary = samples
            .iter()
            .copied()
            .filter(|s| s.goodput.is_some_and(|gp| gp >= MEDIA_GOODPUT_FLOOR))
            .max_by_key(|s| {
                (
                    s.goodput.map_or(0, Rate::as_bps),
                    u8::from(!s.relayed),
                    s.estimate.map_or(0, Rate::as_bps),
                )
            })
            .or_else(|| {
                samples
                    .iter()
                    .copied()
                    .max_by_key(|s| (u8::from(!s.relayed), s.estimate.map_or(0, Rate::as_bps)))
            });
        let est = primary.and_then(|s| s.estimate);
        let _ = self.uplink.set(est);
        (est, primary)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lan_ip_recognizes_same_prefix64_global_v6_and_distinguishes_cellular_v6() {
        let home_prefix = [0x2408, 0x8215, 0x2710, 0x6291];
        let same_lan_phone: IpAddr = "2408:8215:2710:6291:d56c:3993:d11d:57e5".parse().unwrap();
        let cellular_5g_phone: IpAddr = "2408:8418:27d1:4548:783a:30ff:fe05:b55a".parse().unwrap();
        let lan_v4: IpAddr = "192.168.50.117".parse().unwrap();

        assert!(is_lan_ip_with_local_prefixes(lan_v4, &[home_prefix]));
        assert!(is_lan_ip_with_local_prefixes(
            same_lan_phone,
            &[home_prefix]
        ));
        assert!(!is_lan_ip_with_local_prefixes(
            cellular_5g_phone,
            &[home_prefix]
        ));
    }

    #[test]
    fn gcc_estimator_backs_off_under_bbr3_app_limited_queue_and_recovers() {
        let mut est = RateEstimator::new(Duration::from_secs(2));
        let t0 = Instant::now();
        let mut sent_bytes = 0u64;
        let mut sent_pkts = 0u64;
        let stale_bbr_bps = Some(24_000_000u64); // Simulates BBR3 stuck high while app_limited

        // 1. Clean 20ms baseline at 1 Mbps goodput -> reports BBR3 ceiling initially
        for step in 0..15u64 {
            sent_bytes += 12_500; // 100ms * 1 Mbps = 12.5 KB
            sent_pkts += 10;
            let s = est.on_sample(
                PathSampleInput {
                    path: PathId::ZERO,
                    relayed: false,
                    rtt: Duration::from_millis(20),
                    cwnd: 256 * 1024,
                    sent_bytes,
                    lost_bytes: 0,
                    sent_packets: sent_pkts,
                    lost_packets: 0,
                    controller_bps: stale_bbr_bps,
                    stale_resets_delta: 0,
                },
                Rate::from_bps(3_000_000),
                t0 + Duration::from_millis(step * 100),
            );
            assert!(!s.capped);
            assert_eq!(s.estimate, Some(Rate::from_bps(24_000_000)));
        }

        // 2. Lossless 5G uplink cap drops below 1 Mbps -> RTT queues from 20ms to 75ms (+55ms > 15ms floor)
        let mut capped_bps = 0u64;
        for step in 15..20u64 {
            sent_bytes += 10_000; // ~800 kbps actual goodput
            sent_pkts += 8;
            let s = est.on_sample(
                PathSampleInput {
                    path: PathId::ZERO,
                    relayed: false,
                    rtt: Duration::from_millis(75),
                    cwnd: 256 * 1024,
                    sent_bytes,
                    lost_bytes: 0,
                    sent_packets: sent_pkts,
                    lost_packets: 0,
                    controller_bps: stale_bbr_bps,
                    stale_resets_delta: 0,
                },
                Rate::from_bps(3_000_000),
                t0 + Duration::from_millis(step * 100),
            );
            if s.capped {
                capped_bps = s.estimate.unwrap().as_bps();
            }
        }
        assert!(
            capped_bps > 400_000 && capped_bps < 1_000_000,
            "GCC cap must override stale 24 Mbps BBR3 model down to ~0.85x goodput, got {capped_bps}"
        );

        // 3. Queue drains back to 20ms -> after hold expires, cap climbs back to 3 Mbps probe target and clears `capped`
        let mut last_sample = RateSample::default();
        for step in 20..80u64 {
            sent_bytes += 5_000; // Even on a low-motion 400 kbps static VBR scene, recovery climb must not get stuck!
            sent_pkts += 5;
            last_sample = est.on_sample(
                PathSampleInput {
                    path: PathId::ZERO,
                    relayed: false,
                    rtt: Duration::from_millis(20),
                    cwnd: 16 * 1024,
                    sent_bytes,
                    lost_bytes: 0,
                    sent_packets: sent_pkts,
                    lost_packets: 0,
                    controller_bps: Some(400_000),
                    stale_resets_delta: 0,
                },
                Rate::from_bps(3_000_000),
                t0 + Duration::from_millis(step * 100),
            );
        }
        assert!(
            !last_sample.capped,
            "cap must release cleanly once recovered to probe target even under low-motion VBR delivery"
        );
    }

    #[test]
    fn path_switch_clears_previous_cellular_congestion_cap() {
        let mut est = RateEstimator::new(Duration::from_secs(2));
        let t0 = Instant::now();
        let mut sent_bytes = 0u64;
        let mut sent_pkts = 0u64;

        // Establish baseline on PathId(0) (5G)
        for step in 0..8u64 {
            sent_bytes += 10_000;
            sent_pkts += 8;
            let _ = est.on_sample(
                PathSampleInput {
                    path: PathId::ZERO,
                    relayed: false,
                    rtt: Duration::from_millis(25),
                    cwnd: 256 * 1024,
                    sent_bytes,
                    lost_bytes: 0,
                    sent_packets: sent_pkts,
                    lost_packets: 0,
                    controller_bps: Some(10_000_000),
                    stale_resets_delta: 0,
                },
                Rate::from_bps(4_000_000),
                t0 + Duration::from_millis(step * 100),
            );
        }
        // Trigger congestion cap on PathId(0)
        let mut capped = false;
        for step in 8..13u64 {
            sent_bytes += 7_000;
            sent_pkts += 6;
            let s = est.on_sample(
                PathSampleInput {
                    path: PathId::ZERO,
                    relayed: false,
                    rtt: Duration::from_millis(95),
                    cwnd: 256 * 1024,
                    sent_bytes,
                    lost_bytes: 0,
                    sent_packets: sent_pkts,
                    lost_packets: 0,
                    controller_bps: Some(10_000_000),
                    stale_resets_delta: 0,
                },
                Rate::from_bps(4_000_000),
                t0 + Duration::from_millis(step * 100),
            );
            if s.capped {
                capped = true;
            }
        }
        assert!(capped, "5G path must enter capped state under +70ms queue");

        // Switch immediately to gigabit Wi-Fi PathId(1): old 5G cap must be cleared on the very first sample
        let wifi_sample = est.on_sample(
            PathSampleInput {
                path: PathId::from(1u32),
                relayed: false,
                rtt: Duration::from_millis(4),
                cwnd: 512 * 1024,
                sent_bytes: sent_bytes + 50_000,
                lost_bytes: 0,
                sent_packets: sent_pkts + 40,
                lost_packets: 0,
                controller_bps: Some(80_000_000),
                stale_resets_delta: 0,
            },
            Rate::from_bps(4_000_000),
            t0 + Duration::from_millis(1400),
        );
        assert!(
            !wifi_sample.capped,
            "Wi-Fi path switch must immediately clear old 5G cap"
        );
        assert_eq!(wifi_sample.estimate, Some(Rate::from_bps(80_000_000)));
        assert_eq!(wifi_sample.path_generation, 1);
    }

    #[test]
    fn stale_group_reset_triggers_capped_backoff_respecting_hold_min() {
        let mut est = RateEstimator::new(Duration::from_secs(2));
        let t0 = Instant::now();
        let mut sent_bytes = 0u64;
        let mut sent_pkts = 0u64;

        // Establish clean 1.2 Mbps Cubic delivery (no queue buildup, 2% loss < LOSS_DECREASE 10%)
        for step in 0..10u64 {
            sent_bytes += 15_000; // 1.2 Mbps over 100ms
            sent_pkts += 12;
            let s = est.on_sample(
                PathSampleInput {
                    path: PathId::ZERO,
                    relayed: false,
                    rtt: Duration::from_millis(28),
                    cwnd: 24 * 1024,
                    sent_bytes,
                    lost_bytes: 0,
                    sent_packets: sent_pkts,
                    lost_packets: 0,
                    controller_bps: None, // Cubic provides cwnd/rtt window only
                    stale_resets_delta: 0,
                },
                Rate::from_bps(3_000_000),
                t0 + Duration::from_millis(step * 100),
            );
            assert!(!s.capped);
        }

        // First stale group reset (`StreamError::Old = 0x34`) enters `capped` at ~0.85 * goodput
        sent_bytes += 15_000;
        sent_pkts += 12;
        let s1 = est.on_sample(
            PathSampleInput {
                path: PathId::ZERO,
                relayed: false,
                rtt: Duration::from_millis(28),
                cwnd: 24 * 1024,
                sent_bytes,
                lost_bytes: 0,
                sent_packets: sent_pkts,
                lost_packets: 0,
                controller_bps: None,
                stale_resets_delta: 1,
            },
            Rate::from_bps(3_000_000),
            t0 + Duration::from_millis(1000),
        );
        assert!(s1.capped, "stale group reset must activate capped backoff");
        let cap1 = s1.estimate.unwrap().as_bps();
        assert!(
            (950_000..=1_100_000).contains(&cap1),
            "expected ~0.85 * 1.2 Mbps (~1.02 Mbps), got {cap1}"
        );

        // Another stale reset 300ms later (< HOLD_MIN = 1s) must NOT double-fall immediately
        sent_bytes += 15_000;
        sent_pkts += 12;
        let s2 = est.on_sample(
            PathSampleInput {
                path: PathId::ZERO,
                relayed: false,
                rtt: Duration::from_millis(28),
                cwnd: 24 * 1024,
                sent_bytes,
                lost_bytes: 0,
                sent_packets: sent_pkts,
                lost_packets: 0,
                controller_bps: None,
                stale_resets_delta: 2,
            },
            Rate::from_bps(3_000_000),
            t0 + Duration::from_millis(1300),
        );
        assert!(s2.capped);
        assert_eq!(
            s2.estimate.unwrap().as_bps(),
            cap1,
            "second stale reset within HOLD_MIN must not re-cut cap"
        );

        // Stale reset after HOLD_MIN (1.1s later) steps down again by BACKOFF
        sent_bytes += 15_000;
        sent_pkts += 12;
        let s3 = est.on_sample(
            PathSampleInput {
                path: PathId::ZERO,
                relayed: false,
                rtt: Duration::from_millis(28),
                cwnd: 24 * 1024,
                sent_bytes,
                lost_bytes: 0,
                sent_packets: sent_pkts,
                lost_packets: 0,
                controller_bps: None,
                stale_resets_delta: 1,
            },
            Rate::from_bps(3_000_000),
            t0 + Duration::from_millis(2100),
        );
        assert!(s3.capped);
        assert!(
            s3.estimate.unwrap().as_bps() < cap1,
            "stale reset after HOLD_MIN must step cap down further"
        );
    }
}
