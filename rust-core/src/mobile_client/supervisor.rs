use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use iroh::endpoint::transports::CustomTransport;
use iroh::endpoint::{Connection, RecvStream, SendStream};
use iroh::protocol::Router;
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMap, RelayMode, TransportAddr};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::clock::{CLOCK_PONG_LEN, ClockPing, ClockPong, clock_mono_us};
use crate::crypto::{default_iroh_relay_url, default_relay_token, jitter_duration};
use crate::protocol::{
    ALPN_LTP_V2, ClientError, ClientMsg, CtrlStreamStatus, HostMsg, IrohRelayMode,
    LTP_PROTOCOL_VERSION, LinkPathKind, LumaRoutingMode, MobileConnState, MobileEvent,
    accept_ctrl_uni, encode_endpoint_id, format_protocol_version_mismatch, open_ctrl_uni,
    read_ctrl_msg, write_ctrl_msg,
};
use crate::transport_iroh::{
    EndpointBindOptions, apply_endpoint_relay_map, bind_client_endpoint_with_opts,
    encode_lumaudp2_addr, inspect_connection_path, peer_short_id, resolve_relay_map,
};
#[cfg(not(target_os = "ios"))]
use crate::transport_iroh::{
    current_lan_network_handle, encode_lumalan0_addr, is_lan_ip_with_local_prefixes,
};

use super::pairing::{
    MobileBindAcceptor, SavedPairingRecord, apply_remote_unpair,
    spawn_device_code_acquire_supervisor,
};
use super::path_health::{
    DialPathOverride, FailoverReason, FailoverTarget, resolve_failover_target,
};
use super::senders::{run_backfill_sender_loop, run_live_sender_loop};
use super::session::{
    ActiveConnectionHandles, PersistentNode, SessionShared, lan_key_matches_host,
    resolve_udp_relay_config_async,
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
const RELAY_LAN_UPGRADE_INITIAL_INTERVAL: Duration = Duration::from_secs(10);
const RELAY_LAN_UPGRADE_MAX_INTERVAL: Duration = Duration::from_secs(60);
const MBB_LAN_PROBE_DIAL_TIMEOUT: Duration = Duration::from_secs(3);

#[inline]
fn now_mono_us() -> u64 {
    (clock_mono_us().max(0) as u64).max(1)
}

#[inline]
fn next_relay_lan_probe_interval(current: Duration) -> Duration {
    current
        .saturating_mul(2)
        .clamp(RELAY_LAN_UPGRADE_INITIAL_INTERVAL, RELAY_LAN_UPGRADE_MAX_INTERVAL)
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

impl SessionShared {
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
        if saved_opt.is_none() {
            self.clear_path_failover_penalties();
        }
        self.udp_relay_transport
            .set_relay_config(udp_addr, udp_token);
        true
    }

    pub(super) async fn sync_endpoint_relay_policy(&self) {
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

    pub(super) async fn ensure_persistent_endpoint(self: &Arc<Self>) -> Result<Endpoint, ClientError> {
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
        if !self.test_opts.clear_ip_transports {
            #[cfg(target_os = "android")]
            custom_transports.push(self.lan_transport.clone());
            custom_transports.push(self.udp_relay_transport.clone());
        }
        #[cfg(any(test, feature = "host", feature = "test-utils"))]
        for ct in &self.test_opts.extra_custom_transports {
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
                clear_ip_transports: self.test_opts.clear_ip_transports,
                #[cfg(feature = "host")]
                mdns_proxy_port: None,
                #[cfg(feature = "host")]
                prefer_ipv6_loopback_internal: false,
            },
        )
        .await
        .map_err(ClientError::Transport)?;

        if self.manual_disconnect.load(Ordering::Acquire) {
            endpoint.close().await;
            return Err(ClientError::InvalidState("client disconnected".into()));
        }

        let router = Router::builder(endpoint.clone())
            .accept(ALPN_LTP_V2, MobileBindAcceptor::new(Arc::clone(self)))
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
    pub(super) async fn prepare_clean_force_relay_endpoint(self: &Arc<Self>) {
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

    pub(super) fn build_dial_addr(
        &self,
        host_id: EndpointId,
        base_addrs: &[SocketAddr],
    ) -> EndpointAddr {
        self.build_dial_addr_with_override(host_id, base_addrs, DialPathOverride::Normal)
    }

    pub(super) fn build_dial_addr_with_override(
        &self,
        host_id: EndpointId,
        base_addrs: &[SocketAddr],
        dial_override: DialPathOverride,
    ) -> EndpointAddr {
        self.build_dial_addr_inner(host_id, base_addrs, dial_override, false)
    }

    pub(super) fn build_lan_probe_dial_addr(
        &self,
        host_id: EndpointId,
        base_addrs: &[SocketAddr],
    ) -> EndpointAddr {
        self.build_dial_addr_inner(host_id, base_addrs, DialPathOverride::Normal, true)
    }

    fn build_dial_addr_inner(
        &self,
        host_id: EndpointId,
        base_addrs: &[SocketAddr],
        dial_override: DialPathOverride,
        direct_only_if_present: bool,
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
        let now_us = now_mono_us();
        let (direct_penalized, udp_relay_penalized) = {
            let st = self
                .path_failover
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            (
                st.is_direct_penalized(now_us),
                st.is_udp_relay_penalized(now_us),
            )
        };
        let allow_direct =
            !force_relay && !direct_penalized && dial_override == DialPathOverride::Normal;

        if allow_direct && !self.test_opts.clear_ip_transports {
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

            #[cfg(not(target_os = "ios"))]
            let use_lumalan0 = cfg!(target_os = "android") && current_lan_network_handle() != 0;
            for &sa in base_addrs {
                if !fresh_ips.contains(&sa.ip()) {
                    merged.addrs.insert(TransportAddr::Ip(sa));
                    #[cfg(not(target_os = "ios"))]
                    if use_lumalan0 && is_lan_ip_with_local_prefixes(sa.ip(), &[]) {
                        merged
                            .addrs
                            .insert(TransportAddr::Custom(encode_lumalan0_addr(sa, 0)));
                    }
                }
            }
            for sa in fresh_addrs {
                merged.addrs.insert(TransportAddr::Ip(sa));
                #[cfg(not(target_os = "ios"))]
                if use_lumalan0 && is_lan_ip_with_local_prefixes(sa.ip(), &[]) {
                    merged
                        .addrs
                        .insert(TransportAddr::Custom(encode_lumalan0_addr(sa, 0)));
                }
            }
        }

        if direct_only_if_present && !merged.addrs.is_empty() {
            return merged;
        }

        #[cfg(any(test, feature = "host", feature = "test-utils"))]
        if allow_direct && !self.test_opts.extra_custom_transports.is_empty() {
            merged.addrs.insert(TransportAddr::Custom(
                crate::impairment::encode_sim_addr(host_id),
            ));
        }

        let allow_udp_relay = dial_override != DialPathOverride::IrohRelayOnly
            && (!udp_relay_penalized || dial_override == DialPathOverride::PreferUdpRelayOnce);
        if allow_udp_relay
            && let Some(udp_sa) = self.udp_relay_transport.relay_addr()
        {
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

    pub(super) fn stop_reconnect_supervisor(&self) {
        if let Some((_, task)) = self
            .reconnect_task
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
            && tokio::task::try_id() != Some(task.id())
        {
            task.abort();
        }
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

    pub(super) fn teardown_session_only_sync(&self, close_reason: &[u8]) {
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

    pub(super) fn should_probe_lan_mbb_upgrade(&self, active_pk: LinkPathKind) -> bool {
        if self.test_opts.clear_ip_transports
            || self.manual_disconnect.load(Ordering::Acquire)
            || self.version_mismatch_paused.load(Ordering::Acquire)
            || !self.connected.load(Ordering::Acquire)
            || !matches!(active_pk, LinkPathKind::IrohRelay | LinkPathKind::UdpRelay)
            || self.spool.has_sealed_unacked()
            || self.is_direct_penalized()
        {
            return false;
        }
        let Some(saved) = self
            .saved_record
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        else {
            return false;
        };
        if saved.policy.routing_mode != LumaRoutingMode::Auto {
            return false;
        }
        let host_hex = saved.host_endpoint_id.to_string();
        let host_code = encode_endpoint_id(&saved.host_endpoint_id);
        let has_discovered_lan = {
            let lan_guard = self.lan_addrs.lock().unwrap_or_else(|e| e.into_inner());
            lan_guard
                .iter()
                .any(|(key, list)| !list.is_empty() && lan_key_matches_host(key, &host_hex, &host_code))
        };
        if has_discovered_lan {
            return true;
        }
        let net_kind = crate::protocol::MobileNetworkKind::from_u8(
            self.network_kind.load(Ordering::Acquire),
        );
        !matches!(
            net_kind,
            crate::protocol::MobileNetworkKind::Cellular5g
                | crate::protocol::MobileNetworkKind::Cellular4g
                | crate::protocol::MobileNetworkKind::Cellular3g
        ) && !saved.host_addrs.is_empty()
    }

    pub(super) fn clear_path_failover_penalties(&self) {
        self.path_failover
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear_penalties();
        self.path_selector.set_direct_suppressed_until(0);
        self.path_selector.set_udp_relay_suppressed_until(0);
    }

    pub(super) fn is_direct_penalized(&self) -> bool {
        let now_us = now_mono_us();
        self.path_failover
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_direct_penalized(now_us)
    }

    pub(super) fn failover_cooldown_remaining(&self) -> Option<Duration> {
        let now_us = now_mono_us();
        self.path_failover
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .cooldown_remaining(now_us)
    }

    fn take_dial_override(&self) -> DialPathOverride {
        self.path_failover
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take_dial_override()
    }

    fn has_iroh_relay_configured(&self, saved: &SavedPairingRecord) -> bool {
        if self.path_selector.is_iroh_relay_severed() {
            return false;
        }
        match saved.policy.iroh_relay_mode {
            IrohRelayMode::Disabled => false,
            IrohRelayMode::Default => {
                let url = default_iroh_relay_url();
                !url.is_empty() && url.parse::<iroh::RelayUrl>().is_ok()
            }
            IrohRelayMode::Custom => saved
                .policy
                .custom_iroh_relay_urls
                .iter()
                .any(|raw| raw.trim().parse::<iroh::RelayUrl>().is_ok()),
        }
    }

    pub(super) fn next_failover_target(&self) -> Option<FailoverTarget> {
        if !self.connected.load(Ordering::Acquire) || self.manual_disconnect.load(Ordering::Acquire)
        {
            return None;
        }
        let saved = self
            .saved_record
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()?;
        let now_us = now_mono_us();
        let udp_relay_penalized = self
            .path_failover
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_udp_relay_penalized(now_us);
        let current_path = LinkPathKind::from_u8(self.path_kind.load(Ordering::Acquire));
        let has_any_udp_relay =
            !udp_relay_penalized && self.udp_relay_transport.relay_addr().is_some();
        let has_cellular_udp_relay =
            has_any_udp_relay && self.udp_relay_transport.cellular_bind_target() > 0;
        let has_iroh_relay = self.has_iroh_relay_configured(&saved);
        resolve_failover_target(
            current_path,
            saved.policy.routing_mode,
            has_cellular_udp_relay,
            has_any_udp_relay,
            has_iroh_relay,
        )
    }

    pub(super) fn signal_reconnect_trigger(
        self: &Arc<Self>,
        clear_penalty: bool,
        spawn_if_idle: bool,
    ) {
        if clear_penalty {
            self.short_session_backoff_ms.store(0, Ordering::Release);
        }
        self.reconnect_trigger_gen.fetch_add(1, Ordering::AcqRel);
        if spawn_if_idle {
            spawn_reconnect_supervisor(Arc::clone(self));
        }
        self.lan_notify.notify_waiters();
    }

    /// Unified all-path failover replacing a stalled or low-goodput session with the next healthy
    /// escape path (`UdpRelay`, `RelayOnly`, or `IrohRelayOnly`), applying a 25s penalty window to
    /// both dial address construction and `LumaPathSelector` so `iroh`'s cached `RemoteStateActor`
    /// paths cannot drag the connection back onto the impaired path before penalty expiry.
    pub(super) fn maybe_trigger_path_failover(
        self: &Arc<Self>,
        reason: FailoverReason,
    ) -> bool {
        if !self.connected.load(Ordering::Acquire) || self.manual_disconnect.load(Ordering::Acquire)
        {
            return false;
        }
        let Some(saved) = self
            .saved_record
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        else {
            return false;
        };
        let current_path = LinkPathKind::from_u8(self.path_kind.load(Ordering::Acquire));
        let has_iroh_relay = self.has_iroh_relay_configured(&saved);
        let has_udp_relay_addr = self.udp_relay_transport.relay_addr().is_some();
        let has_cellular_bind = self.udp_relay_transport.cellular_bind_target() > 0;
        let now_us = now_mono_us();

        let (target, direct_until, udp_until) = {
            let mut st = self
                .path_failover
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if st.is_in_cooldown(now_us) {
                return false;
            }
            let udp_relay_penalized = st.is_udp_relay_penalized(now_us);
            let has_any_udp_relay = !udp_relay_penalized && has_udp_relay_addr;
            let has_cellular_udp_relay = has_any_udp_relay && has_cellular_bind;
            let Some(target) = resolve_failover_target(
                current_path,
                saved.policy.routing_mode,
                has_cellular_udp_relay,
                has_any_udp_relay,
                has_iroh_relay,
            ) else {
                return false;
            };
            st.record_failover(target, now_us);
            (
                target,
                st.direct_penalty_until_mono_us,
                st.udp_relay_penalty_until_mono_us,
            )
        };

        self.path_selector.set_direct_suppressed_until(direct_until);
        self.path_selector.set_udp_relay_suppressed_until(udp_until);

        info!(
            reason = reason.as_str(),
            from_path = ?current_path,
            target = ?target,
            "triggering unified path failover (replacing degraded session)"
        );
        if matches!(target, FailoverTarget::UdpRelay | FailoverTarget::RelayOnly)
            && has_udp_relay_addr
            && !self.udp_relay_transport.is_connected()
        {
            self.udp_relay_transport.refresh_registration();
        }
        self.mbb_requested.store(false, Ordering::Release);
        self.short_session_backoff_ms.store(0, Ordering::Release);
        self.teardown_session_only_sync(b"path_failover");
        let s = Arc::clone(self);
        self.rt_handle.spawn(async move {
            // Brief yield lets iroh RemoteStateActor observe OnClosed and clear selected_path.
            tokio::time::sleep(Duration::from_millis(10)).await;
            s.signal_reconnect_trigger(true, true);
        });
        true
    }
}

pub(super) fn handle_wake_knock(s: &Arc<SessionShared>, host_id: EndpointId) {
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

pub(super) fn spawn_reconnect_supervisor(shared: Arc<SessionShared>) {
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
            let cur_pk = LinkPathKind::from_u8(s.path_kind.load(Ordering::Acquire));
            let mbb_wanted = s.mbb_requested.swap(false, Ordering::AcqRel)
                && !(is_connected
                    && s.is_direct_penalized()
                    && matches!(cur_pk, LinkPathKind::IrohRelay | LinkPathKind::UdpRelay));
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
                                if s.connected.load(Ordering::Acquire)
                                    || s.manual_disconnect.load(Ordering::Acquire)
                                {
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
            let disconnected_for =
                Duration::from_micros(now_us.saturating_sub(disconnected_since_us));
            if !forced_dial && disconnected_for >= stage1_window {
                stage2_tick = stage2_tick.wrapping_add(1);
            }
            let action =
                plan_reconnect_cycle(disconnected_for, stage1_window, stage2_tick, forced_dial);

            match action {
                ReconnectCycleAction::KeepaliveOnly => {
                    debug!(
                        stage2_tick,
                        disconnected_secs = disconnected_for.as_secs(),
                        "mobile Stage 2 cellular RRC_IDLE keepalive-only tick (LUMAUDP2 refreshed)"
                    );
                    consecutive_freeze_retries = 0;
                }
                ReconnectCycleAction::Dial {
                    timeout: dial_timeout,
                } => {
                    let dial_override = s.take_dial_override();
                    let relay_mbb_upgrade_only = is_connected
                        && mbb_wanted
                        && dial_override == DialPathOverride::Normal
                        && !s.is_direct_penalized()
                        && matches!(
                            LinkPathKind::from_u8(s.path_kind.load(Ordering::Acquire)),
                            LinkPathKind::IrohRelay | LinkPathKind::UdpRelay
                        );
                    let (dial_addr, eff_timeout) = if relay_mbb_upgrade_only {
                        (
                            s.build_lan_probe_dial_addr(saved.host_endpoint_id, &saved.host_addrs),
                            dial_timeout.min(MBB_LAN_PROBE_DIAL_TIMEOUT),
                        )
                    } else {
                        (
                            s.build_dial_addr_with_override(
                                saved.host_endpoint_id,
                                &saved.host_addrs,
                                dial_override,
                            ),
                            dial_timeout,
                        )
                    };
                    let attempt_started_us = clock_mono_us().max(0) as u64;
                    match tokio::time::timeout(eff_timeout, ep.connect(dial_addr, ALPN_LTP_V2))
                        .await
                    {
                        Ok(Ok(conn)) => {
                            consecutive_freeze_retries = 0;
                            if conn.remote_id() != saved.host_endpoint_id {
                                conn.close(401u32.into(), b"host_id_mismatch");
                            } else {
                                let mut abort_no_upgrade = false;
                                if relay_mbb_upgrade_only && s.connected.load(Ordering::Acquire) {
                                    let mut upgraded = !matches!(
                                        inspect_connection_path(&conn, Some(&ep)).0,
                                        LinkPathKind::IrohRelay | LinkPathKind::UdpRelay
                                    );
                                    if !upgraded {
                                        for _ in 0..3 {
                                            tokio::time::sleep(Duration::from_millis(50)).await;
                                            if !s.connected.load(Ordering::Acquire) {
                                                upgraded = true;
                                                break;
                                            }
                                            if !matches!(
                                                inspect_connection_path(&conn, Some(&ep)).0,
                                                LinkPathKind::IrohRelay | LinkPathKind::UdpRelay
                                            ) {
                                                upgraded = true;
                                                break;
                                            }
                                        }
                                    }
                                    if !upgraded && s.connected.load(Ordering::Acquire) {
                                        debug!(
                                            "MBB LAN upgrade probe stayed on relay; discarding probe without superseding active session"
                                        );
                                        conn.close(0u32.into(), b"mbb_still_relay");
                                        abort_no_upgrade = true;
                                    }
                                }
                                if !abort_no_upgrade {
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
                                            s.clear_path_failover_penalties();
                                            apply_remote_unpair(&s, false).await;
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
                        }
                        Ok(Err(err)) => {
                            consecutive_freeze_retries = 0;
                            debug!("mobile dial ALPN_LTP_V2 failed: {err}");
                        }
                        Err(_) => {
                            let elapsed = Duration::from_micros(
                                (clock_mono_us().max(0) as u64).saturating_sub(attempt_started_us),
                            );
                            if is_freeze_overshoot(
                                elapsed,
                                dial_timeout,
                                FREEZE_DIAL_OVERSHOOT_MARGIN,
                            ) && consecutive_freeze_retries == 0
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
        if conn_gen > 1 {
            shared.reconnect_count.fetch_add(1, Ordering::AcqRel);
        }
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

        // Task 5: Record Backfill Uni-Stream Sender (`PRIO_BACKFILL_SEALED = 25` / `PRIO_BACKFILL = 0`)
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
                let mut lan_probe_interval = RELAY_LAN_UPGRADE_INITIAL_INTERVAL;
                let mut last_lan_probe_at = Instant::now();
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
                            if !matches!(pk, LinkPathKind::IrohRelay | LinkPathKind::UdpRelay) {
                                lan_probe_interval = RELAY_LAN_UPGRADE_INITIAL_INTERVAL;
                                last_lan_probe_at = Instant::now();
                            } else if s.should_probe_lan_mbb_upgrade(pk)
                                && last_lan_probe_at.elapsed() >= lan_probe_interval
                            {
                                last_lan_probe_at = Instant::now();
                                let scheduled_backoff = lan_probe_interval;
                                lan_probe_interval = next_relay_lan_probe_interval(lan_probe_interval);
                                if !s.mbb_requested.swap(true, Ordering::AcqRel) {
                                    debug!(
                                        active_path = ?pk,
                                        probe_after_secs = scheduled_backoff.as_secs(),
                                        next_backoff_secs = lan_probe_interval.as_secs(),
                                        "triggering periodic Auto relay->LAN MBB upgrade probe"
                                    );
                                    s.signal_reconnect_trigger(false, true);
                                }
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
                        shared.clear_path_failover_penalties();
                        shared.mbb_requested.store(true, Ordering::Release);
                        shared.signal_reconnect_trigger(true, true);
                    }
                }
            }
        }
        HostMsg::Unpair => {
            shared.clear_path_failover_penalties();
            apply_remote_unpair(shared, true).await;
        }
        HostMsg::Heartbeat | HostMsg::BindRequest { .. } | HostMsg::HelloAck { .. } => {}
    }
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
    let reason = format_protocol_version_mismatch("手机", mobile_version, "电脑", host_version);
    shared
        .listener
        .on_event(MobileEvent::ProtocolVersionMismatch { reason });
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

#[cfg(test)]
mod tests {
    use iroh::SecretKey;

    use super::*;
    use crate::mobile_client::session::{LumaMobileClient, MobileTestOptions};
    use crate::protocol::{
        CTRL_STREAM_HEADER_LEN, ClientConfig, CtrlFrameError, MobileEventListener, TransportPolicy,
        UNI_STREAM_CONTROL, decode_ctrl_stream_header, encode_ctrl_stream_header,
    };

    #[test]
    fn ctrl_wire_format_error_and_reconnect_delay_backoff() {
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
        assert_eq!(
            client.shared.last_wake_knock_mono_us.load(Ordering::Acquire),
            0
        );
        assert_eq!(
            client.shared.reconnect_trigger_gen.load(Ordering::Acquire),
            0
        );

        // Install saved pairing record.
        *client.shared.saved_record.write().unwrap() = Some(SavedPairingRecord {
            device_code: "123456789012".into(),
            host_name: "PC".into(),
            host_endpoint_id: saved_host,
            host_addrs: Vec::new(),
            policy: TransportPolicy::default(),
        });
        client
            .shared
            .short_session_backoff_ms
            .store(9_000, Ordering::Release);

        // 2. Wrong host rejected without consuming cooldown or clearing penalty.
        assert!(!handle_wake_knock_at(&client.shared, wrong_host, 10_000_000));
        assert_eq!(
            client
                .shared
                .short_session_backoff_ms
                .load(Ordering::Acquire),
            9_000
        );
        assert_eq!(
            client.shared.reconnect_trigger_gen.load(Ordering::Acquire),
            0
        );

        // 3. State gates (manual_disconnect, version_mismatch_paused, connected) all reject cleanly.
        client
            .shared
            .manual_disconnect
            .store(true, Ordering::Release);
        assert!(!handle_wake_knock_at(&client.shared, saved_host, 10_000_000));
        client
            .shared
            .manual_disconnect
            .store(false, Ordering::Release);

        client
            .shared
            .version_mismatch_paused
            .store(true, Ordering::Release);
        assert!(!handle_wake_knock_at(&client.shared, saved_host, 10_000_000));
        client
            .shared
            .version_mismatch_paused
            .store(false, Ordering::Release);

        client.shared.connected.store(true, Ordering::Release);
        assert!(!handle_wake_knock_at(&client.shared, saved_host, 10_000_000));
        client.shared.connected.store(false, Ordering::Release);
        assert_eq!(
            client.shared.reconnect_trigger_gen.load(Ordering::Acquire),
            0
        );

        // 4. Authentic knock accepted: clears penalty and increments reconnect_trigger_gen.
        assert!(handle_wake_knock_at(&client.shared, saved_host, 10_000_000));
        assert_eq!(
            client
                .shared
                .short_session_backoff_ms
                .load(Ordering::Acquire),
            0
        );
        assert_eq!(
            client.shared.reconnect_trigger_gen.load(Ordering::Acquire),
            1
        );

        // 5. Host +600ms burst #2 and +1999ms burst are suppressed by 2s cooldown.
        assert!(!handle_wake_knock_at(&client.shared, saved_host, 10_600_000));
        assert!(!handle_wake_knock_at(&client.shared, saved_host, 11_999_999));
        assert_eq!(
            client.shared.reconnect_trigger_gen.load(Ordering::Acquire),
            1
        );

        // 6. Knock at >= +2000ms passes cooldown and triggers a fresh reconnect generation.
        assert!(handle_wake_knock_at(&client.shared, saved_host, 12_000_000));
        assert_eq!(
            client.shared.reconnect_trigger_gen.load(Ordering::Acquire),
            2
        );

        client.disconnect();
    }

    #[test]
    fn periodic_lan_mbb_upgrade_probe_gates_on_auto_relay_lan_candidates_and_sealed_drain() {
        struct NoopListener;
        impl MobileEventListener for NoopListener {
            fn on_event(&self, _event: MobileEvent) {}
        }

        assert_eq!(
            next_relay_lan_probe_interval(Duration::from_secs(10)),
            Duration::from_secs(20)
        );
        assert_eq!(
            next_relay_lan_probe_interval(Duration::from_secs(40)),
            Duration::from_secs(60)
        );
        assert_eq!(
            next_relay_lan_probe_interval(Duration::from_secs(60)),
            Duration::from_secs(60)
        );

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

        let host_id = SecretKey::from_bytes(&[0x77; 32]).public();
        let lan_sa: SocketAddr = "192.168.50.2:39410".parse().unwrap();
        *client.shared.saved_record.write().unwrap() = Some(SavedPairingRecord {
            device_code: "684083470796".into(),
            host_name: "Desk".into(),
            host_endpoint_id: host_id,
            host_addrs: vec![lan_sa],
            policy: TransportPolicy {
                iroh_relay_mode: IrohRelayMode::Custom,
                custom_iroh_relay_urls: vec!["https://relay.example.invalid:3340".into()],
                iroh_relay_token: String::new(),
                udp_relay_addr: "disabled".into(),
                routing_mode: LumaRoutingMode::Auto,
            },
        });
        client.shared.connected.store(true, Ordering::Release);

        // Already on Lan -> no probe; ForceRelay -> no probe.
        assert!(!client.shared.should_probe_lan_mbb_upgrade(LinkPathKind::Lan));
        client
            .shared
            .saved_record
            .write()
            .unwrap()
            .as_mut()
            .unwrap()
            .policy
            .routing_mode = LumaRoutingMode::ForceRelay;
        assert!(
            !client
                .shared
                .should_probe_lan_mbb_upgrade(LinkPathKind::IrohRelay)
        );
        client
            .shared
            .saved_record
            .write()
            .unwrap()
            .as_mut()
            .unwrap()
            .policy
            .routing_mode = LumaRoutingMode::Auto;

        // Pure 5G/4G/3G Cellular without discovered mDNS LAN addresses does NOT probe stale saved LAN IPs.
        for cell_kind in [
            crate::protocol::MobileNetworkKind::Cellular5g,
            crate::protocol::MobileNetworkKind::Cellular4g,
            crate::protocol::MobileNetworkKind::Cellular3g,
        ] {
            client
                .shared
                .network_kind
                .store(cell_kind.to_u8(), Ordering::Release);
            assert!(
                !client
                    .shared
                    .should_probe_lan_mbb_upgrade(LinkPathKind::IrohRelay)
            );
        }

        // Wi-Fi or discovered mDNS LAN address enables periodic probe on IrohRelay / UdpRelay.
        client
            .shared
            .lan_addrs
            .lock()
            .unwrap()
            .upsert(host_id.to_string(), vec![lan_sa]);
        assert!(
            client
                .shared
                .should_probe_lan_mbb_upgrade(LinkPathKind::IrohRelay)
        );
        assert!(
            client
                .shared
                .should_probe_lan_mbb_upgrade(LinkPathKind::UdpRelay)
        );

        // Direct probe dial address omits relay transports when direct IP candidates are present.
        let probe_addr = client.shared.build_lan_probe_dial_addr(host_id, &[lan_sa]);
        assert!(probe_addr.addrs.contains(&TransportAddr::Ip(lan_sa)));
        assert!(
            !probe_addr
                .addrs
                .iter()
                .any(|a| matches!(a, TransportAddr::Relay(_)))
        );

        // Defers probe while a sealed recording epoch is actively draining, then resumes immediately.
        assert!(client.shared.spool.begin_epoch(1).unwrap());
        client
            .shared
            .spool
            .append_frame(
                1,
                crate::protocol::LtpFrameHeader {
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
                },
                Bytes::from_static(&[1, 2, 3]),
            )
            .unwrap();
        client.shared.spool.seal_epoch(1);
        assert!(
            !client
                .shared
                .should_probe_lan_mbb_upgrade(LinkPathKind::IrohRelay)
        );
        // Full watermark completion resumes probe once direct penalty is not active.
        client.shared.spool.update_watermark(1, 1, true);
        assert!(
            client
                .shared
                .should_probe_lan_mbb_upgrade(LinkPathKind::IrohRelay)
        );

        // Active 25s direct penalty suppresses MBB probes and auto-resumes upon expiry.
        let now_us = now_mono_us();
        {
            let mut pf = client.shared.path_failover.lock().unwrap();
            pf.direct_penalty_until_mono_us = now_us + super::super::path_health::PATH_PENALTY_US;
        }
        assert!(
            !client
                .shared
                .should_probe_lan_mbb_upgrade(LinkPathKind::IrohRelay),
            "MBB probe must stay quiet during active 25s direct penalty window"
        );
        assert!(
            !client
                .shared
                .should_probe_lan_mbb_upgrade(LinkPathKind::UdpRelay)
        );
        {
            let mut pf = client.shared.path_failover.lock().unwrap();
            pf.direct_penalty_until_mono_us = now_us.saturating_sub(1);
        }
        assert!(
            client
                .shared
                .should_probe_lan_mbb_upgrade(LinkPathKind::IrohRelay),
            "MBB probe must resume automatically once direct penalty expires"
        );

        client.disconnect();
    }

    #[test]
    fn unified_path_failover_handles_wifi_only_relay_udp_to_iroh_and_penalty_clearing() {
        struct NoopListener;
        impl MobileEventListener for NoopListener {
            fn on_event(&self, _event: MobileEvent) {}
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let mut opts = MobileTestOptions::loopback();
        opts.iroh_relay_url = "https://relay.example.invalid:3340".into();
        opts.iroh_relay_token = "tok".into();
        opts.udp_relay_addr = "127.0.0.1:39411".into();
        let client = LumaMobileClient::new_with_test_opts(
            ClientConfig {
                device_seed: String::new(),
                storage_dir: dir.path().to_string_lossy().into_owned(),
            },
            opts,
            Box::new(NoopListener),
        )
        .expect("mobile client");

        let host_id = SecretKey::from_bytes(&[0x44; 32]).public();
        let lan_sa: SocketAddr = "192.168.50.9:39410".parse().unwrap();
        *client.shared.saved_record.write().unwrap() = Some(SavedPairingRecord {
            device_code: "123456789012".into(),
            host_name: "Desk".into(),
            host_endpoint_id: host_id,
            host_addrs: vec![lan_sa],
            policy: TransportPolicy {
                iroh_relay_mode: IrohRelayMode::Custom,
                custom_iroh_relay_urls: vec!["https://relay.example.invalid:3340".into()],
                iroh_relay_token: "tok".into(),
                udp_relay_addr: "127.0.0.1:39411".into(),
                routing_mode: LumaRoutingMode::Auto,
            },
        });
        client.shared.connected.store(true, Ordering::Release);
        client
            .shared
            .path_kind
            .store(LinkPathKind::Lan.to_u8(), Ordering::Release);

        // 1. Wi-Fi-only device (no cellular interface) on Lan fails over to RelayOnly.
        assert_eq!(
            client.shared.next_failover_target(),
            Some(FailoverTarget::RelayOnly)
        );
        assert!(
            client
                .shared
                .maybe_trigger_path_failover(FailoverReason::BackfillLowGoodput)
        );
        {
            let pf = client.shared.path_failover.lock().unwrap();
            assert_eq!(pf.dial_override, DialPathOverride::RelayOnly);
            assert!(pf.direct_penalty_until_mono_us > now_mono_us());
            assert_eq!(pf.udp_relay_penalty_until_mono_us, 0);
        }
        assert!(
            client
                .shared
                .path_selector
                .is_direct_suppressed_at(now_mono_us()),
            "LumaPathSelector must suppress direct paths during 25s penalty"
        );
        assert!(
            !client
                .shared
                .path_selector
                .is_udp_relay_suppressed_at(now_mono_us())
        );

        // 2. Cooldown blocks immediate second failover even after simulated reconnect.
        client.shared.connected.store(true, Ordering::Release);
        client
            .shared
            .path_kind
            .store(LinkPathKind::UdpRelay.to_u8(), Ordering::Release);
        assert!(
            !client
                .shared
                .maybe_trigger_path_failover(FailoverReason::BackfillWatermarkStall),
            "4s cooldown must block immediate back-to-back failover"
        );

        // 3. After cooldown expires, UdpRelay -> IrohRelayOnly suppresses both direct & LUMAUDP2.
        {
            let mut pf = client.shared.path_failover.lock().unwrap();
            pf.last_failover_mono_us =
                now_mono_us().saturating_sub(super::super::path_health::FAILOVER_COOLDOWN_US + 1);
        }
        assert_eq!(
            client.shared.next_failover_target(),
            Some(FailoverTarget::IrohRelayOnly)
        );
        assert!(
            client
                .shared
                .maybe_trigger_path_failover(FailoverReason::BackfillWatermarkStall)
        );
        {
            let pf = client.shared.path_failover.lock().unwrap();
            assert_eq!(pf.dial_override, DialPathOverride::IrohRelayOnly);
            assert!(pf.udp_relay_penalty_until_mono_us > now_mono_us());
        }
        assert!(
            client
                .shared
                .path_selector
                .is_udp_relay_suppressed_at(now_mono_us()),
            "LumaPathSelector must suppress LUMAUDP2 after UdpRelay -> IrohRelayOnly failover"
        );

        // 4. Last-resort IrohRelay never self-kills.
        client.shared.connected.store(true, Ordering::Release);
        client
            .shared
            .path_kind
            .store(LinkPathKind::IrohRelay.to_u8(), Ordering::Release);
        assert_eq!(client.shared.next_failover_target(), None);
        assert!(
            !client
                .shared
                .maybe_trigger_path_failover(FailoverReason::LiveStall)
        );

        // 5. notify_network_change(true) and connect_saved_host() clear penalties and selector suppression.
        client.notify_network_change(true);
        assert!(!client.shared.is_direct_penalized());
        assert!(
            !client
                .shared
                .path_selector
                .is_direct_suppressed_at(now_mono_us())
        );
        assert!(
            !client
                .shared
                .path_selector
                .is_udp_relay_suppressed_at(now_mono_us())
        );

        // Set penalties again and verify connect_saved_host clears them too.
        {
            let mut pf = client.shared.path_failover.lock().unwrap();
            pf.record_failover(FailoverTarget::IrohRelayOnly, now_mono_us());
            client
                .shared
                .path_selector
                .set_direct_suppressed_until(pf.direct_penalty_until_mono_us);
            client
                .shared
                .path_selector
                .set_udp_relay_suppressed_until(pf.udp_relay_penalty_until_mono_us);
        }
        client.connect_saved_host().expect("connect_saved_host");
        assert!(!client.shared.is_direct_penalized());
        assert!(
            !client
                .shared
                .path_selector
                .is_udp_relay_suppressed_at(now_mono_us())
        );

        client.disconnect();
    }
}
