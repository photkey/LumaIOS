use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap, HashMap};
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use iroh::EndpointId;
use iroh::endpoint::transports::{
    CustomEndpoint, CustomSender, CustomTransport, RecvInfo, Transmit,
};
use iroh_base::CustomAddr;
use n0_watcher::Watchable;
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, mpsc};

use crate::transport_iroh::peer_short_id;

/// Custom transport identifier for the in-process simulated impaired network.
pub const SIM_TRANSPORT_ID: u64 = 0x4C55_4D41_5349_4D30;

/// Safety cap on concurrently scheduled packets inside the single timer wheel.
const MAX_SCHEDULED_PACKETS: usize = 32_768;

/// Traffic direction relative to the desktop host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImpairmentDirection {
    /// Mobile -> Host ingress packets.
    UplinkRx,
    /// Host -> Mobile egress packets.
    DownlinkTx,
}

impl ImpairmentDirection {
    #[inline]
    const fn seed_bits(self) -> u64 {
        match self {
            Self::UplinkRx => 0xA5A5_5A5A_0000_0001,
            Self::DownlinkTx => 0x5A5A_A5A5_0000_0002,
        }
    }
}

/// First-principles directional packet pipe model supporting blackhole, fixed delay + jitter,
/// Gilbert-Elliott 2-state Markov burst loss (degenerating to Bernoulli when `burst_enter_prob == 0`),
/// token-bucket/virtual serialization rate limiting with tail-drop queue delay cap, and controlled reordering.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DirectionalPipeProfile {
    pub blackhole: bool,
    pub base_delay_ms: u32,
    pub jitter_ms: u32,
    pub loss_prob: f64,
    pub burst_enter_prob: f64,
    pub burst_exit_prob: f64,
    pub burst_drop_prob: f64,
    pub rate_limit_bps: u64,
    pub max_queue_delay_ms: u32,
    pub reorder_prob: f64,
    pub reorder_gap_ms: u32,
}

impl Default for DirectionalPipeProfile {
    fn default() -> Self {
        Self {
            blackhole: false,
            base_delay_ms: 0,
            jitter_ms: 0,
            loss_prob: 0.0,
            burst_enter_prob: 0.0,
            burst_exit_prob: 0.0,
            burst_drop_prob: 0.0,
            rate_limit_bps: 0,
            max_queue_delay_ms: 0,
            reorder_prob: 0.0,
            reorder_gap_ms: 0,
        }
    }
}

impl DirectionalPipeProfile {
    #[inline]
    #[must_use]
    pub fn is_passthrough(&self) -> bool {
        !self.blackhole
            && self.base_delay_ms == 0
            && self.jitter_ms == 0
            && self.loss_prob <= 0.0
            && self.burst_enter_prob <= 0.0
            && self.rate_limit_bps == 0
            && self.reorder_prob <= 0.0
    }
}

/// Periodic two-phase link oscillation switching deterministically between the base profile
/// (`phase < good_window_ms`) and `degraded` (`good_window_ms <= phase < period_ms`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SawtoothOscillation {
    pub period_ms: u32,
    pub good_window_ms: u32,
    pub degraded: DirectionalPipeProfile,
}

/// Per-peer bidirectional impairment configuration and path-blocking switches.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PeerImpairmentRule {
    pub uplink_rx: DirectionalPipeProfile,
    pub downlink_tx: DirectionalPipeProfile,
    pub uplink_sawtooth: Option<SawtoothOscillation>,
    pub downlink_sawtooth: Option<SawtoothOscillation>,
    pub block_udp_relay: bool,
    pub block_lan_ip: bool,
}

/// Per-direction packet accounting counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PipeCountersSnapshot {
    pub packets_in: u64,
    pub packets_out: u64,
    pub dropped_loss: u64,
    pub dropped_queue: u64,
    pub dropped_blackhole: u64,
    pub bytes_out: u64,
}

/// Bidirectional counter pair for one peer short ID (`0` represents unassociated wildcard traffic).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerPipeStatsSnapshot {
    pub uplink_rx: PipeCountersSnapshot,
    pub downlink_tx: PipeCountersSnapshot,
}

/// Serializable point-in-time snapshot of all active impairment rules and per-peer counters.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ImpairmentStatsSnapshot {
    pub default_rule: Option<PeerImpairmentRule>,
    pub peer_rules: BTreeMap<u64, PeerImpairmentRule>,
    pub per_peer: BTreeMap<u64, PeerPipeStatsSnapshot>,
}

/// Immediate disposition produced by [`ImpairmentController::decide_packet`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketAction {
    /// Deliver immediately on the caller's hot path without scheduling or extra allocation.
    PassNow,
    /// Schedule delivery at the given monotonic deadline via the single timer wheel.
    Delay(Instant),
    /// Drop the packet silently.
    Drop,
}

#[derive(Debug, Clone)]
struct InstalledRule {
    rule: PeerImpairmentRule,
    installed_at: Instant,
}

impl InstalledRule {
    #[inline]
    fn active_profile(&self, dir: ImpairmentDirection, now: Instant) -> &DirectionalPipeProfile {
        let (base, sawtooth) = match dir {
            ImpairmentDirection::UplinkRx => (&self.rule.uplink_rx, self.rule.uplink_sawtooth.as_ref()),
            ImpairmentDirection::DownlinkTx => {
                (&self.rule.downlink_tx, self.rule.downlink_sawtooth.as_ref())
            }
        };
        if let Some(saw) = sawtooth
            && saw.period_ms > 0
        {
            let elapsed_ms = now.saturating_duration_since(self.installed_at).as_millis() as u64;
            let phase_ms = elapsed_ms % u64::from(saw.period_ms);
            if phase_ms >= u64::from(saw.good_window_ms) {
                return &saw.degraded;
            }
        }
        base
    }
}

#[derive(Debug)]
struct PipeRuntimeState {
    counters: PipeCountersSnapshot,
    in_burst: bool,
    prng: u64,
    pacer_cursor: Instant,
    last_deliver_at: Instant,
    in_wheel: Arc<AtomicUsize>,
}

impl PipeRuntimeState {
    fn new(peer_short_id: u64, dir: ImpairmentDirection, now: Instant) -> Self {
        let seed = 0x9E37_79B9_7F4A_7C15u64
            ^ peer_short_id.rotate_left(17)
            ^ dir.seed_bits();
        Self {
            counters: PipeCountersSnapshot::default(),
            in_burst: false,
            prng: seed.max(1),
            pacer_cursor: now,
            last_deliver_at: now,
            in_wheel: Arc::new(AtomicUsize::new(0)),
        }
    }

    #[inline]
    fn next_f64(&mut self) -> f64 {
        let mut x = self.prng;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.prng = x.max(1);
        (x as f64) / (u64::MAX as f64)
    }

    fn reset_dynamics(&mut self, now: Instant) {
        self.in_burst = false;
        self.pacer_cursor = now;
        self.last_deliver_at = now;
    }
}

#[derive(Debug, Default)]
struct ControllerState {
    default_rule: Option<InstalledRule>,
    peer_rules: HashMap<u64, InstalledRule>,
    pipes: HashMap<(u64, ImpairmentDirection), PipeRuntimeState>,
}

impl ControllerState {
    #[inline]
    fn effective_rule(&self, peer_short_id: u64) -> Option<&InstalledRule> {
        self.peer_rules
            .get(&peer_short_id)
            .or(self.default_rule.as_ref())
    }

    fn pipe_mut(
        &mut self,
        peer_short_id: u64,
        dir: ImpairmentDirection,
        now: Instant,
    ) -> &mut PipeRuntimeState {
        self.pipes
            .entry((peer_short_id, dir))
            .or_insert_with(|| PipeRuntimeState::new(peer_short_id, dir, now))
    }

    fn pipe_in_wheel_counter(&self, peer_short_id: u64, dir: ImpairmentDirection) -> Option<Arc<AtomicUsize>> {
        self.pipes
            .get(&(peer_short_id, dir))
            .map(|p| Arc::clone(&p.in_wheel))
    }
}

enum ScheduledAction {
    UdpSend {
        sock: Arc<tokio::net::UdpSocket>,
        target: SocketAddr,
        data: Bytes,
    },
    Callback(Box<dyn FnOnce() + Send + 'static>),
}

struct ScheduledEntry {
    deliver_at: Instant,
    seq: u64,
    in_wheel: Option<Arc<AtomicUsize>>,
    action: ScheduledAction,
}

impl PartialEq for ScheduledEntry {
    fn eq(&self, other: &Self) -> bool {
        self.deliver_at == other.deliver_at && self.seq == other.seq
    }
}

impl Eq for ScheduledEntry {}

impl PartialOrd for ScheduledEntry {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ScheduledEntry {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.deliver_at
            .cmp(&other.deliver_at)
            .then_with(|| self.seq.cmp(&other.seq))
    }
}

struct WheelShared {
    heap: Mutex<BinaryHeap<Reverse<ScheduledEntry>>>,
    notify: Notify,
    next_seq: AtomicU64,
    shutdown: AtomicBool,
    started: AtomicBool,
    rt_handle: OnceLock<tokio::runtime::Handle>,
}

impl std::fmt::Debug for WheelShared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WheelShared")
            .field("started", &self.started.load(Ordering::Relaxed))
            .field("shutdown", &self.shutdown.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl WheelShared {
    fn new() -> Self {
        let rt_handle = OnceLock::new();
        if let Ok(h) = tokio::runtime::Handle::try_current() {
            let _ = rt_handle.set(h);
        }
        Self {
            heap: Mutex::new(BinaryHeap::new()),
            notify: Notify::new(),
            next_seq: AtomicU64::new(1),
            shutdown: AtomicBool::new(false),
            started: AtomicBool::new(false),
            rt_handle,
        }
    }

    fn ensure_started(self: &Arc<Self>) -> bool {
        if self.started.load(Ordering::Acquire) {
            return true;
        }
        let handle = match self.rt_handle.get() {
            Some(h) => h.clone(),
            None => match tokio::runtime::Handle::try_current() {
                Ok(h) => {
                    let _ = self.rt_handle.set(h.clone());
                    h
                }
                Err(_) => return false,
            },
        };
        if self
            .started
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            let wheel = Arc::clone(self);
            handle.spawn(async move {
                run_timer_wheel(wheel).await;
            });
        }
        true
    }

    /// Pushes an entry into the min-heap; returns `false` if the wheel is saturated (caller drops).
    fn push(
        self: &Arc<Self>,
        deliver_at: Instant,
        in_wheel: Option<Arc<AtomicUsize>>,
        action: ScheduledAction,
    ) -> bool {
        if !self.ensure_started() {
            return false;
        }
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        let wake_needed = {
            let mut heap = self.heap.lock().unwrap_or_else(|e| e.into_inner());
            if heap.len() >= MAX_SCHEDULED_PACKETS {
                return false;
            }
            if let Some(ref counter) = in_wheel {
                counter.fetch_add(1, Ordering::AcqRel);
            }
            let prev_earliest = heap.peek().map(|Reverse(top)| top.deliver_at);
            heap.push(Reverse(ScheduledEntry {
                deliver_at,
                seq,
                in_wheel,
                action,
            }));
            prev_earliest.is_none_or(|prev| deliver_at < prev)
        };
        if wake_needed {
            self.notify.notify_one();
        }
        true
    }
}

async fn run_timer_wheel(wheel: Arc<WheelShared>) {
    let mut ready: Vec<ScheduledEntry> = Vec::with_capacity(64);
    loop {
        ready.clear();
        let next_deadline = {
            let mut heap = wheel.heap.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            while let Some(Reverse(top)) = heap.peek() {
                if top.deliver_at <= now {
                    if let Some(Reverse(entry)) = heap.pop() {
                        ready.push(entry);
                    }
                } else {
                    break;
                }
            }
            heap.peek().map(|Reverse(top)| top.deliver_at)
        };

        for entry in ready.drain(..) {
            if let Some(ref counter) = entry.in_wheel {
                counter.fetch_sub(1, Ordering::AcqRel);
            }
            match entry.action {
                ScheduledAction::UdpSend { sock, target, data } => {
                    if let Err(err) = sock.try_send_to(&data, target)
                        && err.kind() == io::ErrorKind::WouldBlock
                    {
                        let _ = sock.send_to(&data, target).await;
                    }
                }
                ScheduledAction::Callback(f) => f(),
            }
        }

        if wheel.shutdown.load(Ordering::Acquire) {
            return;
        }

        // Register waiter BEFORE inspecting the heap so concurrent pushes with an earlier
        // deadline can never miss waking the wheel.
        let notified = wheel.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        if wheel.shutdown.load(Ordering::Acquire) {
            return;
        }
        let refreshed_deadline = {
            let heap = wheel.heap.lock().unwrap_or_else(|e| e.into_inner());
            heap.peek().map(|Reverse(top)| top.deliver_at)
        };
        let effective = match (next_deadline, refreshed_deadline) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        match effective {
            Some(deadline) if deadline <= Instant::now() => continue,
            Some(deadline) => {
                tokio::select! {
                    biased;
                    _ = &mut notified => {}
                    _ = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)) => {}
                }
            }
            None => {
                notified.await;
            }
        }
    }
}

#[derive(Debug)]
struct ControllerInner {
    state: Mutex<ControllerState>,
    wheel: Arc<WheelShared>,
}

impl Drop for ControllerInner {
    fn drop(&mut self) {
        self.wheel.shutdown.store(true, Ordering::Release);
        self.wheel.notify.notify_one();
    }
}

/// Central per-peer, per-direction packet impairment controller backed by a single monotonic
/// min-heap timer wheel task (zero per-packet task spawns).
#[derive(Debug)]
pub struct ImpairmentController {
    inner: ControllerInner,
}

impl Default for ImpairmentController {
    fn default() -> Self {
        Self::new()
    }
}

impl ImpairmentController {
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: ControllerInner {
                state: Mutex::new(ControllerState::default()),
                wheel: Arc::new(WheelShared::new()),
            },
        }
    }

    pub fn set_peer_rule(&self, peer_short_id: u64, rule: PeerImpairmentRule) {
        self.set_peer_rule_at(peer_short_id, rule, Instant::now());
    }

    fn set_peer_rule_at(&self, peer_short_id: u64, rule: PeerImpairmentRule, now: Instant) {
        let mut st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        st.peer_rules.insert(
            peer_short_id,
            InstalledRule {
                rule,
                installed_at: now,
            },
        );
        for dir in [ImpairmentDirection::UplinkRx, ImpairmentDirection::DownlinkTx] {
            if let Some(pipe) = st.pipes.get_mut(&(peer_short_id, dir)) {
                pipe.reset_dynamics(now);
            }
        }
    }

    pub fn set_default_rule(&self, rule: PeerImpairmentRule) {
        self.set_default_rule_at(rule, Instant::now());
    }

    fn set_default_rule_at(&self, rule: PeerImpairmentRule, now: Instant) {
        let mut st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        let ControllerState {
            ref mut default_rule,
            ref peer_rules,
            ref mut pipes,
        } = *st;
        *default_rule = Some(InstalledRule {
            rule,
            installed_at: now,
        });
        for (&(peer_id, _), pipe) in pipes.iter_mut() {
            if !peer_rules.contains_key(&peer_id) {
                pipe.reset_dynamics(now);
            }
        }
    }

    pub fn clear_default_rule(&self) {
        let now = Instant::now();
        let mut st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        let ControllerState {
            ref mut default_rule,
            ref peer_rules,
            ref mut pipes,
        } = *st;
        *default_rule = None;
        for (&(peer_id, _), pipe) in pipes.iter_mut() {
            if !peer_rules.contains_key(&peer_id) {
                pipe.reset_dynamics(now);
            }
        }
    }

    pub fn clear_peer_rule(&self, peer_short_id: u64) {
        let now = Instant::now();
        let mut st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        st.peer_rules.remove(&peer_short_id);
        for dir in [ImpairmentDirection::UplinkRx, ImpairmentDirection::DownlinkTx] {
            if let Some(pipe) = st.pipes.get_mut(&(peer_short_id, dir)) {
                pipe.reset_dynamics(now);
            }
        }
    }

    pub fn clear_all(&self) {
        let now = Instant::now();
        let mut st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        st.default_rule = None;
        st.peer_rules.clear();
        for pipe in st.pipes.values_mut() {
            pipe.reset_dynamics(now);
        }
    }

    pub fn reset_stats(&self) {
        let mut st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        for pipe in st.pipes.values_mut() {
            pipe.counters = PipeCountersSnapshot::default();
        }
    }

    #[must_use]
    pub fn snapshot_stats(&self) -> ImpairmentStatsSnapshot {
        let st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        let default_rule = st.default_rule.as_ref().map(|r| r.rule.clone());
        let peer_rules = st
            .peer_rules
            .iter()
            .map(|(&id, r)| (id, r.rule.clone()))
            .collect();
        let mut per_peer: BTreeMap<u64, PeerPipeStatsSnapshot> = BTreeMap::new();
        for (&(peer_id, dir), pipe) in &st.pipes {
            let entry = per_peer.entry(peer_id).or_default();
            match dir {
                ImpairmentDirection::UplinkRx => entry.uplink_rx = pipe.counters,
                ImpairmentDirection::DownlinkTx => entry.downlink_tx = pipe.counters,
            }
        }
        ImpairmentStatsSnapshot {
            default_rule,
            peer_rules,
            per_peer,
        }
    }

    #[must_use]
    pub fn is_udp_relay_blocked(&self, peer_short_id: u64) -> bool {
        let st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        st.effective_rule(peer_short_id)
            .is_some_and(|r| r.rule.block_udp_relay)
    }

    #[must_use]
    pub fn is_lan_ip_blocked(&self, peer_short_id: u64) -> bool {
        let st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        st.effective_rule(peer_short_id)
            .is_some_and(|r| r.rule.block_lan_ip)
    }

    pub fn record_blocked_drop(&self, peer_short_id: u64, dir: ImpairmentDirection) {
        let now = Instant::now();
        let mut st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        let pipe = st.pipe_mut(peer_short_id, dir, now);
        pipe.counters.packets_in = pipe.counters.packets_in.saturating_add(1);
        pipe.counters.dropped_blackhole = pipe.counters.dropped_blackhole.saturating_add(1);
    }

    #[inline]
    pub fn decide_packet(
        &self,
        peer_short_id: u64,
        dir: ImpairmentDirection,
        len_bytes: usize,
    ) -> PacketAction {
        self.decide_packet_at(peer_short_id, dir, len_bytes, Instant::now())
    }

    pub fn decide_packet_at(
        &self,
        peer_short_id: u64,
        dir: ImpairmentDirection,
        len_bytes: usize,
        now: Instant,
    ) -> PacketAction {
        let mut st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        let profile = st
            .effective_rule(peer_short_id)
            .map(|r| r.active_profile(dir, now).clone());
        let pipe = st.pipe_mut(peer_short_id, dir, now);
        pipe.counters.packets_in = pipe.counters.packets_in.saturating_add(1);

        let Some(profile) = profile else {
            pipe.in_burst = false;
            pipe.counters.packets_out = pipe.counters.packets_out.saturating_add(1);
            pipe.counters.bytes_out = pipe.counters.bytes_out.saturating_add(len_bytes as u64);
            if pipe.in_wheel.load(Ordering::Acquire) > 0 {
                let deliver_at = pipe.last_deliver_at.max(now);
                pipe.last_deliver_at = deliver_at;
                return PacketAction::Delay(deliver_at);
            }
            return PacketAction::PassNow;
        };

        if profile.is_passthrough() {
            pipe.in_burst = false;
            pipe.counters.packets_out = pipe.counters.packets_out.saturating_add(1);
            pipe.counters.bytes_out = pipe.counters.bytes_out.saturating_add(len_bytes as u64);
            if pipe.in_wheel.load(Ordering::Acquire) > 0 {
                let deliver_at = pipe.last_deliver_at.max(now);
                pipe.last_deliver_at = deliver_at;
                return PacketAction::Delay(deliver_at);
            }
            return PacketAction::PassNow;
        }

        if profile.blackhole {
            pipe.counters.dropped_blackhole = pipe.counters.dropped_blackhole.saturating_add(1);
            return PacketAction::Drop;
        }

        // Gilbert-Elliott 2-state Markov burst loss (degenerates to Bernoulli when burst_enter_prob <= 0).
        let enter_p = profile.burst_enter_prob.clamp(0.0, 1.0);
        let good_loss = profile.loss_prob.clamp(0.0, 1.0);
        let drop_prob = if enter_p <= 0.0 {
            pipe.in_burst = false;
            good_loss
        } else {
            let exit_p = profile.burst_exit_prob.clamp(0.0, 1.0);
            if !pipe.in_burst {
                if pipe.next_f64() < enter_p {
                    pipe.in_burst = true;
                }
            } else if exit_p > 0.0 && pipe.next_f64() < exit_p {
                pipe.in_burst = false;
            }
            if pipe.in_burst {
                profile.burst_drop_prob.clamp(0.0, 1.0)
            } else {
                good_loss
            }
        };
        if drop_prob > 0.0 && pipe.next_f64() < drop_prob {
            pipe.counters.dropped_loss = pipe.counters.dropped_loss.saturating_add(1);
            return PacketAction::Drop;
        }

        // Virtual serialization / token-bucket pacer with tail-drop queue delay ceiling.
        let serialized_at = if profile.rate_limit_bps > 0 {
            let ser_ns =
                ((len_bytes as u128).saturating_mul(8_000_000_000)) / u128::from(profile.rate_limit_bps);
            let ser_delay = Duration::from_nanos(ser_ns.min(u128::from(u64::MAX)) as u64);
            let start = pipe.pacer_cursor.max(now);
            let finish = start + ser_delay;
            if profile.max_queue_delay_ms > 0 {
                let max_q = Duration::from_millis(u64::from(profile.max_queue_delay_ms));
                if finish.saturating_duration_since(now) > max_q {
                    pipe.counters.dropped_queue = pipe.counters.dropped_queue.saturating_add(1);
                    return PacketAction::Drop;
                }
            }
            pipe.pacer_cursor = finish;
            finish
        } else {
            now
        };

        let base_delay = Duration::from_millis(u64::from(profile.base_delay_ms));
        let jitter_extra = if profile.jitter_ms > 0 {
            let max_ns = f64::from(profile.jitter_ms) * 1_000_000.0;
            Duration::from_nanos((max_ns * pipe.next_f64()) as u64)
        } else {
            Duration::ZERO
        };
        let mut deliver_at = serialized_at + base_delay + jitter_extra;

        let reorder_p = profile.reorder_prob.clamp(0.0, 1.0);
        let strict_fifo = reorder_p <= 0.0;
        if strict_fifo {
            // Preserve strict FIFO ordering even under random jitter.
            deliver_at = deliver_at.max(pipe.last_deliver_at);
            pipe.last_deliver_at = deliver_at;
        } else if pipe.next_f64() < reorder_p && profile.reorder_gap_ms > 0 {
            deliver_at += Duration::from_millis(u64::from(profile.reorder_gap_ms));
        }

        pipe.counters.packets_out = pipe.counters.packets_out.saturating_add(1);
        pipe.counters.bytes_out = pipe.counters.bytes_out.saturating_add(len_bytes as u64);

        if deliver_at > now || (strict_fifo && pipe.in_wheel.load(Ordering::Acquire) > 0) {
            PacketAction::Delay(deliver_at)
        } else {
            PacketAction::PassNow
        }
    }

    /// Enqueues a delayed UDP datagram send onto the single timer wheel (zero closure allocation).
    pub fn enqueue_udp_send(
        &self,
        peer_short_id: u64,
        dir: ImpairmentDirection,
        deliver_at: Instant,
        sock: Arc<tokio::net::UdpSocket>,
        target: SocketAddr,
        data: Bytes,
    ) {
        let data_len = data.len() as u64;
        let in_wheel = {
            let st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
            st.pipe_in_wheel_counter(peer_short_id, dir)
        };
        if !self.inner.wheel.push(
            deliver_at,
            in_wheel,
            ScheduledAction::UdpSend { sock, target, data },
        ) {
            let mut st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
            let pipe = st.pipe_mut(peer_short_id, dir, Instant::now());
            pipe.counters.packets_out = pipe.counters.packets_out.saturating_sub(1);
            pipe.counters.bytes_out = pipe.counters.bytes_out.saturating_sub(data_len);
            pipe.counters.dropped_queue = pipe.counters.dropped_queue.saturating_add(1);
        }
    }

    /// Enqueues a delayed delivery callback onto the single timer wheel.
    pub fn enqueue_callback<F>(
        &self,
        peer_short_id: u64,
        dir: ImpairmentDirection,
        deliver_at: Instant,
        len_bytes: usize,
        f: F,
    ) where
        F: FnOnce() + Send + 'static,
    {
        let in_wheel = {
            let st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
            st.pipe_in_wheel_counter(peer_short_id, dir)
        };
        if !self
            .inner
            .wheel
            .push(deliver_at, in_wheel, ScheduledAction::Callback(Box::new(f)))
        {
            let mut st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
            let pipe = st.pipe_mut(peer_short_id, dir, Instant::now());
            pipe.counters.packets_out = pipe.counters.packets_out.saturating_sub(1);
            pipe.counters.bytes_out = pipe.counters.bytes_out.saturating_sub(len_bytes as u64);
            pipe.counters.dropped_queue = pipe.counters.dropped_queue.saturating_add(1);
        }
    }
}

// ---------------------------------------------------------------------------
// SimImpairedNetwork & SimImpairedTransport (built cleanly on ImpairmentController)
// ---------------------------------------------------------------------------

/// Encodes a 26-byte inline custom address for [`SimImpairedTransport`].
#[must_use]
pub fn encode_sim_addr(id: EndpointId) -> CustomAddr {
    CustomAddr::from_parts(SIM_TRANSPORT_ID, &id.as_bytes()[..26])
}

#[derive(Debug)]
struct SimPacket {
    from: CustomAddr,
    data: Bytes,
}

#[derive(Debug, Clone)]
struct SimEndpointEntry {
    id: EndpointId,
    tx: mpsc::UnboundedSender<SimPacket>,
}

/// Multi-peer in-process simulated network routed entirely through [`ImpairmentController`]
/// and its single min-heap timer wheel (zero per-packet task spawns).
#[derive(Debug, Clone)]
pub struct SimImpairedNetwork {
    host_id: EndpointId,
    controller: Arc<ImpairmentController>,
    peers: Arc<Mutex<HashMap<EndpointId, SimEndpointEntry>>>,
}

impl SimImpairedNetwork {
    #[must_use]
    pub fn new(host_id: EndpointId, controller: Arc<ImpairmentController>) -> Self {
        Self {
            host_id,
            controller,
            peers: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    #[must_use]
    pub fn controller(&self) -> &Arc<ImpairmentController> {
        &self.controller
    }

    #[must_use]
    pub fn create_transport(&self, id: EndpointId) -> Arc<SimImpairedTransport> {
        let (tx, rx) = mpsc::unbounded_channel();
        self.peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, SimEndpointEntry { id, tx });
        Arc::new(SimImpairedTransport {
            id,
            local_addrs: Watchable::new(vec![encode_sim_addr(id)]),
            rx: Arc::new(Mutex::new(Some(rx))),
            network: self.clone(),
        })
    }
}

#[derive(Debug)]
pub struct SimImpairedTransport {
    id: EndpointId,
    local_addrs: Watchable<Vec<CustomAddr>>,
    rx: Arc<Mutex<Option<mpsc::UnboundedReceiver<SimPacket>>>>,
    network: SimImpairedNetwork,
}

impl CustomTransport for SimImpairedTransport {
    fn bind(&self) -> io::Result<Box<dyn CustomEndpoint>> {
        let rx = self
            .rx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
            .ok_or_else(|| io::Error::other("SimImpairedTransport bound twice"))?;
        Ok(Box::new(SimImpairedEndpoint {
            id: self.id,
            local_addrs: self.local_addrs.clone(),
            rx,
            network: self.network.clone(),
        }))
    }
}

#[derive(Debug)]
struct SimImpairedEndpoint {
    id: EndpointId,
    local_addrs: Watchable<Vec<CustomAddr>>,
    rx: mpsc::UnboundedReceiver<SimPacket>,
    network: SimImpairedNetwork,
}

impl CustomEndpoint for SimImpairedEndpoint {
    fn watch_local_addrs(&self) -> n0_watcher::Direct<Vec<CustomAddr>> {
        self.local_addrs.watch()
    }

    fn create_sender(&self) -> Arc<dyn CustomSender> {
        Arc::new(SimImpairedSender {
            id: self.id,
            network: self.network.clone(),
        })
    }

    fn max_transmit_segments(&self) -> NonZeroUsize {
        NonZeroUsize::MIN
    }

    fn poll_recv(
        &mut self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        metas: &mut [noq_udp::RecvMeta],
        recv_infos: &mut [RecvInfo],
    ) -> Poll<io::Result<usize>> {
        if bufs.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let max_attempts = bufs.len().saturating_mul(4).max(16);
        let mut attempts = 0usize;
        let mut count = 0usize;
        while count < bufs.len() && attempts < max_attempts {
            attempts += 1;
            match self.rx.poll_recv(cx) {
                Poll::Pending => {
                    return if count > 0 {
                        Poll::Ready(Ok(count))
                    } else {
                        Poll::Pending
                    };
                }
                Poll::Ready(None) => {
                    return if count > 0 {
                        Poll::Ready(Ok(count))
                    } else {
                        Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "sim channel closed",
                        )))
                    };
                }
                Poll::Ready(Some(pkt)) => {
                    if pkt.data.len() <= bufs[count].len() {
                        bufs[count][..pkt.data.len()].copy_from_slice(&pkt.data);
                        metas[count] = noq_udp::RecvMeta::default();
                        metas[count].len = pkt.data.len();
                        metas[count].stride = pkt.data.len();
                        recv_infos[count] = RecvInfo::new(pkt.from, Some(encode_sim_addr(self.id)));
                        count += 1;
                    }
                }
            }
        }
        if count > 0 {
            Poll::Ready(Ok(count))
        } else {
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

#[derive(Debug)]
struct SimImpairedSender {
    id: EndpointId,
    network: SimImpairedNetwork,
}

impl CustomSender for SimImpairedSender {
    fn is_valid_send_addr(&self, addr: &CustomAddr) -> bool {
        addr.id() == SIM_TRANSPORT_ID && addr.data().len() == 26
    }

    fn poll_send(
        &self,
        _cx: &mut Context,
        dst: &CustomAddr,
        _src: Option<&CustomAddr>,
        transmit: &Transmit<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.is_valid_send_addr(dst) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid sim addr",
            )));
        }
        let target = {
            let peers = self.network.peers.lock().unwrap_or_else(|e| e.into_inner());
            peers
                .iter()
                .find(|(eid, _)| eid.as_bytes()[..26] == *dst.data())
                .map(|(_, entry)| (entry.id, entry.tx.clone()))
        };
        let Some((dst_id, tx)) = target else {
            return Poll::Ready(Ok(()));
        };

        let (peer_key, dir) = if dst_id == self.network.host_id {
            (peer_short_id(&self.id), ImpairmentDirection::UplinkRx)
        } else if self.id == self.network.host_id {
            (peer_short_id(&dst_id), ImpairmentDirection::DownlinkTx)
        } else {
            (peer_short_id(&self.id), ImpairmentDirection::UplinkRx)
        };

        let seg_size = transmit
            .segment_size
            .unwrap_or(transmit.contents.len())
            .max(1);
        let from_addr = encode_sim_addr(self.id);

        for chunk in transmit.contents.chunks(seg_size) {
            match self
                .network
                .controller
                .decide_packet(peer_key, dir, chunk.len())
            {
                PacketAction::Drop => continue,
                PacketAction::PassNow => {
                    let _ = tx.send(SimPacket {
                        from: from_addr.clone(),
                        data: Bytes::copy_from_slice(chunk),
                    });
                }
                PacketAction::Delay(when) => {
                    let tx_c = tx.clone();
                    let pkt = SimPacket {
                        from: from_addr.clone(),
                        data: Bytes::copy_from_slice(chunk),
                    };
                    self.network.controller.enqueue_callback(
                        peer_key,
                        dir,
                        when,
                        chunk.len(),
                        move || {
                            let _ = tx_c.send(pkt);
                        },
                    );
                }
            }
        }
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passthrough_fast_path_and_stats_serde_roundtrip() {
        let ctrl = ImpairmentController::new();
        let now = Instant::now();
        for _ in 0..10 {
            assert_eq!(
                ctrl.decide_packet_at(42, ImpairmentDirection::UplinkRx, 1200, now),
                PacketAction::PassNow
            );
        }
        let snap = ctrl.snapshot_stats();
        let p42 = snap.per_peer.get(&42).expect("peer 42 stats");
        assert_eq!(p42.uplink_rx.packets_in, 10);
        assert_eq!(p42.uplink_rx.packets_out, 10);
        assert_eq!(p42.uplink_rx.bytes_out, 12_000);
        assert_eq!(p42.uplink_rx.dropped_loss, 0);
        assert_eq!(p42.downlink_tx.packets_in, 0);

        let json = serde_json::to_string(&snap).expect("serialize stats");
        let parsed: ImpairmentStatsSnapshot = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed, snap);
    }

    #[test]
    fn gilbert_elliott_burst_loss_and_bernoulli_degeneration() {
        let ctrl = ImpairmentController::new();
        let now = Instant::now();

        // 1. Bernoulli degeneration (`burst_enter_prob == 0.0`, `loss_prob == 0.25`).
        ctrl.set_peer_rule_at(
            1,
            PeerImpairmentRule {
                uplink_rx: DirectionalPipeProfile {
                    loss_prob: 0.25,
                    ..Default::default()
                },
                ..Default::default()
            },
            now,
        );
        let n = 4_000usize;
        let mut dropped = 0usize;
        for _ in 0..n {
            if ctrl.decide_packet_at(1, ImpairmentDirection::UplinkRx, 1000, now)
                == PacketAction::Drop
            {
                dropped += 1;
            }
        }
        let ratio = (dropped as f64) / (n as f64);
        assert!(
            (0.21..=0.29).contains(&ratio),
            "expected ~0.25 Bernoulli drop ratio, got {ratio:.4}"
        );

        // 2. Correlated Gilbert-Elliott burst loss (`enter=0.05, exit=0.20, burst_drop=1.0, good_loss=0.0`).
        // Steady-state burst occupancy = 0.05 / (0.05 + 0.20) = 0.20; mean burst run length = 5.
        ctrl.set_peer_rule_at(
            2,
            PeerImpairmentRule {
                uplink_rx: DirectionalPipeProfile {
                    loss_prob: 0.0,
                    burst_enter_prob: 0.05,
                    burst_exit_prob: 0.20,
                    burst_drop_prob: 1.0,
                    ..Default::default()
                },
                ..Default::default()
            },
            now,
        );
        let mut run = 0usize;
        let mut runs = Vec::new();
        let mut ge_dropped = 0usize;
        for _ in 0..10_000 {
            if ctrl.decide_packet_at(2, ImpairmentDirection::UplinkRx, 1000, now)
                == PacketAction::Drop
            {
                ge_dropped += 1;
                run += 1;
            } else if run > 0 {
                runs.push(run);
                run = 0;
            }
        }
        if run > 0 {
            runs.push(run);
        }
        let ge_ratio = (ge_dropped as f64) / 10_000.0;
        let mean_run = (runs.iter().sum::<usize>() as f64) / (runs.len().max(1) as f64);
        assert!(
            (0.14..=0.26).contains(&ge_ratio),
            "expected ~0.20 Gilbert-Elliott drop ratio, got {ge_ratio:.4}"
        );
        assert!(
            mean_run >= 3.0,
            "expected correlated burst runs (mean >= 3.0), got {mean_run:.2}"
        );
    }

    #[test]
    fn token_bucket_pacer_and_tail_drop_queue_limit() {
        let ctrl = ImpairmentController::new();
        let t0 = Instant::now();
        // 1 Mbps = 125_000 B/s -> each 1250B packet takes exactly 10ms to serialize.
        // max_queue_delay_ms = 25ms -> packets 1 (10ms) and 2 (20ms) pass, packet 3 (30ms) tail-drops!
        ctrl.set_peer_rule_at(
            10,
            PeerImpairmentRule {
                uplink_rx: DirectionalPipeProfile {
                    rate_limit_bps: 1_000_000,
                    max_queue_delay_ms: 25,
                    ..Default::default()
                },
                ..Default::default()
            },
            t0,
        );

        let a1 = ctrl.decide_packet_at(10, ImpairmentDirection::UplinkRx, 1250, t0);
        let a2 = ctrl.decide_packet_at(10, ImpairmentDirection::UplinkRx, 1250, t0);
        let a3 = ctrl.decide_packet_at(10, ImpairmentDirection::UplinkRx, 1250, t0);
        match (a1, a2, a3) {
            (PacketAction::Delay(d1), PacketAction::Delay(d2), PacketAction::Drop) => {
                assert_eq!(d1.duration_since(t0), Duration::from_millis(10));
                assert_eq!(d2.duration_since(t0), Duration::from_millis(20));
            }
            other => panic!("unexpected pacing outcomes: {other:?}"),
        }

        // After 15ms elapses, queue depth drops to 5ms, so a new 10ms packet fits at t0+30ms (15ms delay <= 25ms).
        let a4 = ctrl.decide_packet_at(
            10,
            ImpairmentDirection::UplinkRx,
            1250,
            t0 + Duration::from_millis(15),
        );
        assert_eq!(a4, PacketAction::Delay(t0 + Duration::from_millis(30)));

        let snap = ctrl.snapshot_stats();
        let c = snap.per_peer[&10].uplink_rx;
        assert_eq!(c.packets_in, 4);
        assert_eq!(c.packets_out, 3);
        assert_eq!(c.dropped_queue, 1);
    }

    #[test]
    fn sawtooth_oscillation_switches_between_good_and_degraded_windows() {
        let ctrl = ImpairmentController::new();
        let t0 = Instant::now();
        ctrl.set_peer_rule_at(
            77,
            PeerImpairmentRule {
                uplink_rx: DirectionalPipeProfile {
                    base_delay_ms: 5,
                    ..Default::default()
                },
                uplink_sawtooth: Some(SawtoothOscillation {
                    period_ms: 1000,
                    good_window_ms: 600,
                    degraded: DirectionalPipeProfile {
                        blackhole: true,
                        ..Default::default()
                    },
                }),
                ..Default::default()
            },
            t0,
        );

        // Good phase [0..600ms) -> 5ms delay.
        assert_eq!(
            ctrl.decide_packet_at(
                77,
                ImpairmentDirection::UplinkRx,
                500,
                t0 + Duration::from_millis(100),
            ),
            PacketAction::Delay(t0 + Duration::from_millis(105))
        );
        // Degraded phase [600..1000ms) -> blackhole drop.
        assert_eq!(
            ctrl.decide_packet_at(
                77,
                ImpairmentDirection::UplinkRx,
                500,
                t0 + Duration::from_millis(750),
            ),
            PacketAction::Drop
        );
        // Next cycle good phase [1000..1600ms) -> 5ms delay again.
        assert_eq!(
            ctrl.decide_packet_at(
                77,
                ImpairmentDirection::UplinkRx,
                500,
                t0 + Duration::from_millis(1200),
            ),
            PacketAction::Delay(t0 + Duration::from_millis(1205))
        );
    }

    #[test]
    fn per_peer_directional_isolation_and_block_flags() {
        let ctrl = ImpairmentController::new();
        let now = Instant::now();

        // Default rule blocks LAN IP and adds 10ms downlink delay.
        ctrl.set_default_rule_at(
            PeerImpairmentRule {
                downlink_tx: DirectionalPipeProfile {
                    base_delay_ms: 10,
                    ..Default::default()
                },
                block_lan_ip: true,
                ..Default::default()
            },
            now,
        );
        // Peer A overrides default: blackhole uplink only, block UDP relay, allow LAN IP.
        ctrl.set_peer_rule_at(
            100,
            PeerImpairmentRule {
                uplink_rx: DirectionalPipeProfile {
                    blackhole: true,
                    ..Default::default()
                },
                block_udp_relay: true,
                block_lan_ip: false,
                ..Default::default()
            },
            now,
        );

        assert!(ctrl.is_udp_relay_blocked(100));
        assert!(!ctrl.is_lan_ip_blocked(100));
        assert!(!ctrl.is_udp_relay_blocked(200));
        assert!(ctrl.is_lan_ip_blocked(200));

        assert_eq!(
            ctrl.decide_packet_at(100, ImpairmentDirection::UplinkRx, 500, now),
            PacketAction::Drop
        );
        assert_eq!(
            ctrl.decide_packet_at(100, ImpairmentDirection::DownlinkTx, 500, now),
            PacketAction::PassNow
        );
        assert_eq!(
            ctrl.decide_packet_at(200, ImpairmentDirection::UplinkRx, 500, now),
            PacketAction::PassNow
        );
        assert_eq!(
            ctrl.decide_packet_at(200, ImpairmentDirection::DownlinkTx, 500, now),
            PacketAction::Delay(now + Duration::from_millis(10))
        );

        // Clearing peer 100 restores wildcard default rule.
        ctrl.clear_peer_rule(100);
        assert!(!ctrl.is_udp_relay_blocked(100));
        assert!(ctrl.is_lan_ip_blocked(100));

        ctrl.clear_all();
        assert!(!ctrl.is_lan_ip_blocked(100));
        assert!(!ctrl.is_lan_ip_blocked(200));
    }

    #[tokio::test]
    async fn single_timer_wheel_preserves_strict_fifo_when_reorder_zero_and_reorders_when_enabled() {
        let ctrl = Arc::new(ImpairmentController::new());

        // 1. High random jitter (20ms) with reorder_prob = 0.0 must deliver strictly FIFO.
        ctrl.set_peer_rule(
            55,
            PeerImpairmentRule {
                uplink_rx: DirectionalPipeProfile {
                    base_delay_ms: 5,
                    jitter_ms: 20,
                    reorder_prob: 0.0,
                    ..Default::default()
                },
                ..Default::default()
            },
        );
        let (tx, mut rx) = mpsc::unbounded_channel::<u32>();
        for seq in 0..120u32 {
            match ctrl.decide_packet(55, ImpairmentDirection::UplinkRx, 1000) {
                PacketAction::PassNow => {
                    let _ = tx.send(seq);
                }
                PacketAction::Delay(when) => {
                    let tx_c = tx.clone();
                    ctrl.enqueue_callback(55, ImpairmentDirection::UplinkRx, when, 1000, move || {
                        let _ = tx_c.send(seq);
                    });
                }
                PacketAction::Drop => panic!("unexpected drop with zero loss"),
            }
        }
        let mut arrived = Vec::with_capacity(120);
        for _ in 0..120 {
            let v = tokio::time::timeout(Duration::from_secs(2), rx.recv())
                .await
                .expect("fifo delivery timeout")
                .expect("channel open");
            arrived.push(v);
        }
        let expected: Vec<u32> = (0..120).collect();
        assert_eq!(arrived, expected, "reorder_prob == 0.0 must preserve strict FIFO");

        // 2. Non-zero reorder_prob + reorder_gap_ms produces genuine out-of-order arrivals.
        ctrl.set_peer_rule(
            56,
            PeerImpairmentRule {
                uplink_rx: DirectionalPipeProfile {
                    base_delay_ms: 2,
                    reorder_prob: 0.5,
                    reorder_gap_ms: 35,
                    ..Default::default()
                },
                ..Default::default()
            },
        );
        let (tx2, mut rx2) = mpsc::unbounded_channel::<u32>();
        for seq in 0..40u32 {
            match ctrl.decide_packet(56, ImpairmentDirection::UplinkRx, 1000) {
                PacketAction::PassNow => {
                    let _ = tx2.send(seq);
                }
                PacketAction::Delay(when) => {
                    let tx_c = tx2.clone();
                    ctrl.enqueue_callback(56, ImpairmentDirection::UplinkRx, when, 1000, move || {
                        let _ = tx_c.send(seq);
                    });
                }
                PacketAction::Drop => panic!("unexpected drop with zero loss"),
            }
        }
        let mut arrived2 = Vec::with_capacity(40);
        for _ in 0..40 {
            let v = tokio::time::timeout(Duration::from_secs(2), rx2.recv())
                .await
                .expect("reorder delivery timeout")
                .expect("channel open");
            arrived2.push(v);
        }
        let expected2: Vec<u32> = (0..40).collect();
        assert_ne!(
            arrived2, expected2,
            "reorder_prob=0.5 + reorder_gap_ms=35 must deliver out-of-order packets"
        );
        arrived2.sort_unstable();
        assert_eq!(arrived2, expected2, "all 40 packets must still arrive");
    }
}
