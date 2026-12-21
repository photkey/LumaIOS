use std::borrow::Cow;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use iroh::address_lookup::AddrFilter;
#[cfg(not(feature = "host"))]
use iroh::endpoint::PortmapperConfig;
use iroh::endpoint::{
    BindOpts, IdleTimeout, MtuDiscoveryConfig, QuicTransportConfig, VarInt, presets,
};
use iroh::{Endpoint, RelayConfig, RelayMap, RelayMode, RelayUrl, SecretKey, TransportAddr};
use noq_proto::congestion::{ControllerFactory, CubicConfig};

use crate::crypto::{
    default_iroh_relay_url, default_relay_ca_tls_config, default_relay_token,
    ensure_rustls_crypto_provider,
};
use crate::protocol::IrohRelayMode;

/// Returns true for local proxy/TUN virtual interfaces, link-local APIPA/IPv6 addresses,
/// and carrier IMS/vgate point-to-point tunnels (`vgate0` `172.30.244.0/24`) that must never
/// be advertised as P2P hole-punch candidates.
#[inline]
pub fn is_filtered_candidate_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, d] = v4.octets();
            // Karing/sing-box default TUN 10.20.0.0/30, FakeIP 198.18.0.0/15,
            // APIPA 169.254.0.0/16, or carrier vgate0 tunnel 172.30.244.0/24.
            (a == 10 && b == 20 && c == 0 && d <= 3)
                || (a == 198 && (b == 18 || b == 19))
                || (a == 169 && b == 254)
                || (a == 172 && b == 30 && c == 244)
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            // Karing TUN ULA prefix fdfe:dcba:9876::/48 or IPv6 link-local fe80::/10.
            (segs[0] == 0xfdfe && segs[1] == 0xdcba && segs[2] == 0x9876)
                || (segs[0] & 0xffc0) == 0xfe80
        }
    }
}

/// Filters invalid TUN/link-local/vgate candidates AND deterministically collapses multiple
/// global unicast IPv6 addresses sharing the same `(port, /64 prefix)` (e.g. Windows temporary
/// privacy `/128` + permanent SLAAC `/64`) down to a single canonical IPv6 address so `iroh`'s
/// 60s holepunch check never flip-flops `selected_path` between two local IPv6 aliases.
#[allow(clippy::ptr_arg)]
pub fn filter_candidate_addrs(addrs: &Vec<TransportAddr>) -> Cow<'_, Vec<TransportAddr>> {
    let mut best_global_v6: Vec<(u16, [u16; 4], Ipv6Addr)> = Vec::new();
    let mut needs_rewrite = false;

    for addr in addrs {
        if let TransportAddr::Ip(sa) = addr {
            if is_filtered_candidate_ip(sa.ip()) {
                needs_rewrite = true;
                continue;
            }
            if let IpAddr::V6(v6) = sa.ip() {
                let s = v6.segments();
                if (s[0] & 0xe000) == 0x2000 {
                    let prefix = [s[0], s[1], s[2], s[3]];
                    if let Some(entry) = best_global_v6
                        .iter_mut()
                        .find(|(p, pfx, _)| *p == sa.port() && *pfx == prefix)
                    {
                        needs_rewrite = true;
                        if v6 < entry.2 {
                            entry.2 = v6;
                        }
                    } else {
                        best_global_v6.push((sa.port(), prefix, v6));
                    }
                }
            }
        }
    }

    if !needs_rewrite {
        return Cow::Borrowed(addrs);
    }

    let mut emitted_v6: Vec<(u16, [u16; 4])> = Vec::with_capacity(best_global_v6.len());
    let mut out = Vec::with_capacity(addrs.len());
    for addr in addrs {
        match addr {
            TransportAddr::Ip(sa) => {
                if is_filtered_candidate_ip(sa.ip()) {
                    continue;
                }
                if let IpAddr::V6(v6) = sa.ip() {
                    let s = v6.segments();
                    if (s[0] & 0xe000) == 0x2000 {
                        let prefix = [s[0], s[1], s[2], s[3]];
                        let key = (sa.port(), prefix);
                        if emitted_v6.contains(&key) {
                            continue;
                        }
                        let chosen = best_global_v6
                            .iter()
                            .find(|(p, pfx, _)| *p == sa.port() && *pfx == prefix)
                            .map(|(_, _, ip)| *ip)
                            .unwrap_or(v6);
                        emitted_v6.push(key);
                        out.push(TransportAddr::Ip(std::net::SocketAddr::new(
                            IpAddr::V6(chosen),
                            sa.port(),
                        )));
                        continue;
                    }
                }
                out.push(addr.clone());
            }
            _ => out.push(addr.clone()),
        }
    }
    Cow::Owned(out)
}

#[inline]
pub(crate) fn build_quic_congestion_factory() -> Arc<dyn ControllerFactory + Send + Sync> {
    Arc::new(CubicConfig::default())
}

/// Builds a `QuicTransportConfig` tuned for ultra-low-latency, bufferbloat-free HEVC streaming
/// over 4G/5G cellular and LAN:
/// - **CUBIC** congestion control (production default, immune to experimental BBR3 `#873`/`#939`
///   pacer deadlock and periodic 5s `ProbeRTT` pauses; lossless cellular bufferbloat is gated by
///   application-layer GCC delay + `StreamError::Old` backpressure in `rate.rs`)
/// - **1352B** MTU cap (fits 1400B cellular IPv6 MTU without PMTU blackholes)
/// - BDP-sized **4 MiB** send window, **8 MiB** connection receive window, **2 MiB** stream receive window
///   (supports >300 Mbps at 50ms RTT while keeping `moq-net` stream backpressure & stale-group resets crisp)
/// - **4s** keep-alive + **15s** idle timeout
pub fn build_quic_transport_config() -> QuicTransportConfig {
    let mut mtu_cfg = MtuDiscoveryConfig::default();
    mtu_cfg.upper_bound(1352);

    let mut builder = QuicTransportConfig::builder()
        .congestion_controller_factory(build_quic_congestion_factory())
        .mtu_discovery_config(Some(mtu_cfg))
        .send_window(4 * 1024 * 1024)
        .max_concurrent_uni_streams(VarInt::from_u32(4096))
        .max_concurrent_bidi_streams(VarInt::from_u32(128))
        .keep_alive_interval(Duration::from_secs(4));
    if let Ok(recv_win) = VarInt::try_from(8u64 * 1024 * 1024) {
        builder = builder.receive_window(recv_win);
    }
    if let Ok(stream_win) = VarInt::try_from(2u64 * 1024 * 1024) {
        builder = builder.stream_receive_window(stream_win);
    }
    if let Ok(idle) = IdleTimeout::try_from(Duration::from_secs(15)) {
        builder = builder.max_idle_timeout(Some(idle));
    }
    #[cfg(feature = "qlog")]
    {
        builder = builder.qlog_from_env("luma");
    }
    builder.build()
}

/// Converts typed `IrohRelayMode`, optional custom URLs, and Bearer token into `iroh::RelayMap`.
pub fn resolve_relay_map(
    mode: IrohRelayMode,
    custom_urls: &[String],
    auth_token: Option<&str>,
) -> Result<RelayMap, String> {
    let resolved_token = auth_token
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    match mode {
        IrohRelayMode::Disabled => Ok(RelayMap::empty()),
        IrohRelayMode::Default => {
            let default_url = default_iroh_relay_url();
            if default_url.is_empty() {
                return Ok(RelayMap::empty());
            }
            let url = RelayUrl::from_str(&default_url)
                .map_err(|e| format!("invalid default iroh relay URL: {e}"))?;
            let default_tok = default_relay_token();
            let token = resolved_token.or_else(|| (!default_tok.is_empty()).then_some(default_tok));
            let mut cfg = RelayConfig::from(url);
            if let Some(tok) = token {
                cfg = cfg.with_auth_token(tok);
            }
            Ok(RelayMap::from_iter([cfg]))
        }
        IrohRelayMode::Custom => {
            if custom_urls.is_empty() {
                return Err("custom iroh_relay_mode requires at least one URL".to_string());
            }
            let default_url = default_iroh_relay_url();
            let default_tok = default_relay_token();
            let mut configs = Vec::with_capacity(custom_urls.len());
            for raw in custom_urls {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let url = RelayUrl::from_str(trimmed)
                    .map_err(|e| format!("invalid custom iroh relay URL '{raw}': {e}"))?;
                let mut cfg = RelayConfig::from(url);
                if let Some(ref tok) = resolved_token {
                    cfg = cfg.with_auth_token(tok.clone());
                } else if !default_url.is_empty()
                    && trimmed == default_url
                    && !default_tok.is_empty()
                {
                    cfg = cfg.with_auth_token(default_tok.clone());
                }
                configs.push(cfg);
            }
            if configs.is_empty() {
                return Err(
                    "custom iroh_relay_mode requires at least one non-empty URL".to_string()
                );
            }
            Ok(RelayMap::from_iter(configs))
        }
    }
}

/// Converts typed `IrohRelayMode`, optional custom URLs, and Bearer token into `iroh::RelayMode`.
///
/// `IrohRelayMode::Default` uses the configured self-hosted `iroh-relay` (`LUMA_IROH_RELAY_URL` /
/// `LUMA_DEFAULT_IROH_RELAY_URL`, with UDP QAD and Bearer Token auth) or disables relay when unset.
pub fn resolve_relay_mode(
    mode: IrohRelayMode,
    custom_urls: &[String],
    auth_token: Option<&str>,
) -> Result<RelayMode, String> {
    if mode == IrohRelayMode::Disabled {
        return Ok(RelayMode::Disabled);
    }
    Ok(RelayMode::Custom(resolve_relay_map(
        mode,
        custom_urls,
        auth_token,
    )?))
}

/// Synchronizes a live `iroh::Endpoint`'s active `RelayMap` from `prev_map` to `target_map` without rebinding.
pub async fn apply_endpoint_relay_map(
    endpoint: &Endpoint,
    prev_map: &RelayMap,
    target_map: &RelayMap,
) {
    let mut to_remove: Vec<RelayUrl> = prev_map
        .urls::<Vec<RelayUrl>>()
        .into_iter()
        .filter(|u| !target_map.contains(u))
        .collect();
    for url in endpoint.addr().relay_urls() {
        if !target_map.contains(url) && !to_remove.contains(url) {
            to_remove.push(url.clone());
        }
    }
    for url in to_remove {
        endpoint.remove_relay(&url).await;
    }
    for cfg in target_map.relays::<Vec<Arc<RelayConfig>>>() {
        endpoint.insert_relay(cfg.url.clone(), cfg).await;
    }
}

async fn bind_endpoint_with_ips(
    secret_key: Option<SecretKey>,
    alpns: Vec<Vec<u8>>,
    relay_mode: RelayMode,
    ip_bind: Option<(Ipv4Addr, Option<Ipv6Addr>, u16, bool)>,
    #[cfg(feature = "host")] enable_mdns_service: Option<&str>,
) -> Result<(Endpoint, Option<MdnsHandle>), String> {
    ensure_rustls_crypto_provider();

    let build_base_builder = || {
        let tun_filter = AddrFilter::new(filter_candidate_addrs);
        let mut builder = Endpoint::builder(presets::Minimal)
            .relay_mode(relay_mode.clone())
            .ca_tls_config(default_relay_ca_tls_config())
            .addr_filter(tun_filter)
            .transport_config(build_quic_transport_config())
            .alpns(alpns.clone());
        #[cfg(not(feature = "host"))]
        {
            builder = builder.portmapper_config(PortmapperConfig::Disabled);
        }
        #[cfg(feature = "host")]
        if let Some(service_name) = enable_mdns_service
            && let Ok(ud) = service_name.parse()
        {
            builder = builder.user_data_for_address_lookup(ud);
        }
        if let Some(ref sk) = secret_key {
            builder = builder.secret_key(sk.clone());
        }
        builder
    };

    let builder = if let Some((v4_ip, v6_ip, port, clear_existing)) = ip_bind {
        let make_v4_builder = || -> Result<iroh::endpoint::Builder, String> {
            let mut b = build_base_builder();
            if clear_existing {
                b = b.clear_ip_transports();
            }
            b.bind_addr((v4_ip, port))
                .map_err(|e| format!("iroh bind_addr v4 {v4_ip}:{port} failed: {e}"))
        };
        let b = make_v4_builder()?;
        if let Some(v6) = v6_ip {
            // Bind matching IPv6 port opportunistically so dual-stack hole-punching stays symmetric.
            match b.bind_addr_with_opts((v6, port), BindOpts::default().set_is_required(false)) {
                Ok(dual) => dual,
                Err(err) => {
                    tracing::warn!(
                        "iroh bind_addr v6 {v6}:{port} rejected ({err}); continuing with IPv4 only"
                    );
                    make_v4_builder()?
                }
            }
        } else {
            b
        }
    } else {
        build_base_builder()
    };

    let ep = builder
        .bind()
        .await
        .map_err(|e| format!("iroh Endpoint::bind failed: {e}"))?;

    #[cfg(feature = "host")]
    let mdns_handle = if let Some(service_name) = enable_mdns_service {
        match LanMdnsAdvertiser::new(service_name, ep.id()) {
            Ok(mdns) => {
                let mdns = Arc::new(mdns);
                if let Ok(svc) = ep.address_lookup() {
                    svc.add(mdns.clone());
                }
                Some(mdns)
            }
            Err(err) => {
                tracing::warn!(%err, "failed to initialize mDNS address lookup");
                None
            }
        }
    } else {
        None
    };

    #[cfg(not(feature = "host"))]
    let mdns_handle: Option<MdnsHandle> = None;

    Ok((ep, mdns_handle))
}

/// Binds a persistent dual-stack `iroh::Endpoint` with `ring` crypto provider, CUBIC CC,
/// pinned self-hosted Root CA (`CaTlsConfig::embedded().with_extra_roots`), TUN candidate filtering,
/// configured relay mode, ALPNs, optional fixed dual-stack port, and optional mDNS discovery.
pub async fn bind_endpoint(
    secret_key: Option<SecretKey>,
    alpns: Vec<Vec<u8>>,
    relay_mode: RelayMode,
    bind_port: Option<u16>,
    loopback_only: bool,
    #[cfg(feature = "host")] enable_mdns_service: Option<&str>,
) -> Result<(Endpoint, Option<MdnsHandle>), String> {
    let ip_bind = if loopback_only {
        Some((Ipv4Addr::LOCALHOST, None, bind_port.unwrap_or(0), true))
    } else {
        bind_port.filter(|&p| p > 0).map(|port| {
            (
                Ipv4Addr::UNSPECIFIED,
                Some(Ipv6Addr::UNSPECIFIED),
                port,
                false,
            )
        })
    };
    bind_endpoint_with_ips(
        secret_key,
        alpns,
        relay_mode,
        ip_bind,
        #[cfg(feature = "host")]
        enable_mdns_service,
    )
    .await
}

/// Binds a client or relay endpoint without mDNS, optionally pinning an explicit dual-stack UDP port
/// or binding loopback-only (for offline unit/integration tests).
pub async fn bind_client_endpoint_on_port(
    secret_key: Option<SecretKey>,
    alpns: Vec<Vec<u8>>,
    relay_mode: RelayMode,
    bind_port: Option<u16>,
    loopback_only: bool,
) -> Result<Endpoint, String> {
    #[cfg(feature = "host")]
    let (ep, _) = bind_endpoint(
        secret_key,
        alpns,
        relay_mode,
        bind_port,
        loopback_only,
        None,
    )
    .await?;
    #[cfg(not(feature = "host"))]
    let (ep, _) = bind_endpoint(secret_key, alpns, relay_mode, bind_port, loopback_only).await?;
    Ok(ep)
}

#[cfg(feature = "host")]
pub struct LanMdnsAdvertiser {
    guard: swarm_discovery::DropGuard,
    active_v4: std::sync::Mutex<std::collections::BTreeSet<Ipv4Addr>>,
}

#[cfg(feature = "host")]
impl std::fmt::Debug for LanMdnsAdvertiser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LanMdnsAdvertiser").finish_non_exhaustive()
    }
}

#[cfg(feature = "host")]
impl LanMdnsAdvertiser {
    fn new(service_name: &str, endpoint_id: iroh::EndpointId) -> Result<Self, String> {
        let handle = tokio::runtime::Handle::current();
        let guard = swarm_discovery::Discoverer::new_interactive(
            service_name.to_string(),
            crate::protocol::encode_device_code(&endpoint_id),
        )
        .with_ip_class(swarm_discovery::IpClass::Auto)
        .spawn(&handle)
        .map_err(|e| format!("swarm-discovery spawn failed: {e}"))?;
        Ok(Self {
            guard,
            active_v4: std::sync::Mutex::new(std::collections::BTreeSet::new()),
        })
    }
}

#[cfg(feature = "host")]
fn is_lan_mdns_ip(ip: IpAddr) -> bool {
    if is_filtered_candidate_ip(ip) {
        return false;
    }
    match ip {
        IpAddr::V4(v4) => v4.is_private(),
        IpAddr::V6(v6) => {
            !v6.is_loopback() && !v6.is_unspecified() && (v6.segments()[0] & 0xfe00) == 0xfc00
        }
    }
}

#[cfg(feature = "host")]
impl iroh::address_lookup::AddressLookup for LanMdnsAdvertiser {
    fn publish(&self, data: &iroh::address_lookup::EndpointData) {
        let mut by_port: std::collections::HashMap<u16, Vec<IpAddr>> =
            std::collections::HashMap::new();
        let mut next_v4: std::collections::BTreeSet<Ipv4Addr> = std::collections::BTreeSet::new();
        for sa in data.ip_addrs() {
            let ip = sa.ip();
            if !is_lan_mdns_ip(ip) {
                continue;
            }
            if let IpAddr::V4(v4) = ip {
                next_v4.insert(v4);
            }
            let entry = by_port.entry(sa.port()).or_default();
            if !entry.contains(&ip) {
                entry.push(ip);
            }
        }

        // Reconcile per-interface IPv4 multicast sockets before publishing addresses so
        // announcements egress on physical LAN adapters even when a TUN owns the default route.
        {
            let mut active = self.active_v4.lock().unwrap_or_else(|e| e.into_inner());
            for old_ip in active.difference(&next_v4) {
                self.guard.remove_interface_v4(*old_ip);
            }
            for new_ip in next_v4.difference(&active) {
                self.guard.add_interface_v4(*new_ip);
            }
            *active = next_v4;
        }

        self.guard.remove_all();
        for (port, ips) in by_port {
            self.guard.add(port, ips);
        }
        if let Some(relay) = data.relay_urls().next() {
            if let Err(err) = self
                .guard
                .set_txt_attribute("relay".to_string(), Some(relay.to_string()))
            {
                tracing::warn!(%err, "failed to set mDNS relay TXT attribute");
            }
        } else {
            self.guard.remove_txt_attribute("relay".to_string());
        }
        if let Some(user_data) = data.user_data() {
            if let Err(err) = self
                .guard
                .set_txt_attribute("user-data".to_string(), Some(user_data.to_string()))
            {
                tracing::warn!(%err, "failed to set mDNS user-data TXT attribute");
            }
        } else {
            self.guard.remove_txt_attribute("user-data".to_string());
        }
    }
}

#[cfg(feature = "host")]
pub type MdnsHandle = Arc<LanMdnsAdvertiser>;

#[cfg(not(feature = "host"))]
pub type MdnsHandle = ();

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn candidate_filter_strips_tun_apipa_vgate_and_dedups_dual_global_ipv6() {
        let dual_v6_a: TransportAddr = TransportAddr::Ip(
            "[2408:8215:2710:6291:ec2f:ff37:18d3:3ad0]:39410"
                .parse()
                .unwrap(),
        );
        let dual_v6_b: TransportAddr = TransportAddr::Ip(
            "[2408:8215:2710:6291:660a:7b63:be0c:310d]:39410"
                .parse()
                .unwrap(),
        );
        let other_prefix_v6: TransportAddr =
            TransportAddr::Ip("[2408:8418:27d1:4548::1]:39410".parse().unwrap());
        let lan_v4: TransportAddr = TransportAddr::Ip("192.168.50.2:39410".parse().unwrap());
        let tun_v4: TransportAddr = TransportAddr::Ip("10.20.0.1:39410".parse().unwrap());
        let fake_v4: TransportAddr = TransportAddr::Ip("198.18.0.2:39410".parse().unwrap());
        let apipa_v4: TransportAddr = TransportAddr::Ip("169.254.12.34:39410".parse().unwrap());
        let vgate_v4: TransportAddr = TransportAddr::Ip("172.30.244.33:39410".parse().unwrap());
        let tun_v6: TransportAddr = TransportAddr::Ip("[fdfe:dcba:9876::1]:39410".parse().unwrap());
        let ll_v6: TransportAddr = TransportAddr::Ip("[fe80::1234]:39410".parse().unwrap());

        let order1 = vec![
            dual_v6_a.clone(),
            dual_v6_b.clone(),
            other_prefix_v6.clone(),
            lan_v4.clone(),
            tun_v4,
            fake_v4,
            apipa_v4,
            vgate_v4,
            tun_v6,
            ll_v6,
        ];
        let order2 = vec![
            dual_v6_b.clone(),
            dual_v6_a,
            other_prefix_v6.clone(),
            lan_v4.clone(),
        ];

        let res1 = filter_candidate_addrs(&order1).into_owned();
        let res2 = filter_candidate_addrs(&order2).into_owned();

        assert_eq!(res1, vec![dual_v6_b.clone(), other_prefix_v6, lan_v4]);
        assert_eq!(
            res1, res2,
            "same-/64 IPv6 selection must be order-independent"
        );
    }

    #[test]
    fn quic_transport_config_uses_cubic_congestion_controller() {
        let controller = build_quic_congestion_factory().build(std::time::Instant::now(), 1352);
        assert!(
            controller
                .into_any()
                .downcast_ref::<noq_proto::congestion::Cubic>()
                .is_some(),
            "QUIC transport factory must construct production Cubic congestion controller"
        );
        let cfg = build_quic_transport_config();
        let dbg = format!("{cfg:?}");
        assert!(
            dbg.contains("upper_bound: 1352") && dbg.contains("send_window: 4194304"),
            "unexpected QuicTransportConfig settings: {dbg}"
        );
    }

    #[tokio::test]
    async fn ipv6_port_occupied_falls_back_cleanly_to_ipv4_loopback() {
        let mut occupied_v6 = None;
        let mut chosen_port = 0u16;
        for _ in 0..16 {
            let Ok(v6_sock) = std::net::UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)) else {
                break;
            };
            let port = v6_sock.local_addr().expect("v6 local_addr").port();
            if let Ok(v4_probe) = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, port)) {
                drop(v4_probe);
                occupied_v6 = Some(v6_sock);
                chosen_port = port;
                break;
            }
        }
        if chosen_port == 0 {
            let v4_probe = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("v4 probe");
            chosen_port = v4_probe.local_addr().expect("v4 local_addr").port();
            drop(v4_probe);
        }

        let (ep, _) = bind_endpoint_with_ips(
            None,
            vec![b"luma-v6-fallback-test".to_vec()],
            RelayMode::Disabled,
            Some((
                Ipv4Addr::LOCALHOST,
                Some(Ipv6Addr::LOCALHOST),
                chosen_port,
                true,
            )),
            #[cfg(feature = "host")]
            None,
        )
        .await
        .expect("optional IPv6 bind failure must fall back cleanly to IPv4");

        let addr = ep.addr();
        let bound_ips: Vec<std::net::SocketAddr> = addr.ip_addrs().copied().collect();
        assert!(
            bound_ips.contains(&std::net::SocketAddr::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                chosen_port
            )),
            "expected IPv4 loopback :{chosen_port} in {bound_ips:?}"
        );
        if occupied_v6.is_some() {
            assert!(
                !bound_ips.contains(&std::net::SocketAddr::new(
                    IpAddr::V6(Ipv6Addr::LOCALHOST),
                    chosen_port
                )),
                "occupied IPv6 loopback :{chosen_port} must not appear in {bound_ips:?}"
            );
        }

        ep.close().await;
        drop(occupied_v6);
    }

    #[test]
    fn resolve_relay_map_returns_empty_when_default_is_unconfigured() {
        if default_iroh_relay_url().is_empty() {
            let map = resolve_relay_map(IrohRelayMode::Default, &[], None)
                .expect("unconfigured default relay mode must succeed with empty map");
            assert!(map.is_empty());
        }
    }
}
