use std::borrow::Cow;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use iroh::address_lookup::AddrFilter;
#[cfg(not(feature = "host"))]
use iroh::endpoint::PortmapperConfig;
use iroh::endpoint::transports::{CustomTransport, PathSelector};
use iroh::endpoint::{
    BindOpts, Connection, IdleTimeout, MtuDiscoveryConfig, QuicTransportConfig, VarInt, presets,
};
use iroh::{Endpoint, RelayConfig, RelayMap, RelayMode, RelayUrl, SecretKey, TransportAddr};
use noq_proto::congestion::{Bbr3Config, ControllerFactory};

use crate::crypto::{
    default_iroh_relay_url, default_relay_ca_tls_config, default_relay_token,
    ensure_rustls_crypto_provider, warn_if_empty_relay_token,
};
use crate::protocol::{IrohRelayMode, LinkPathKind};
use crate::transport_iroh::custom::{
    LUMALAN0_TRANSPORT_ID, LUMAUDP2_TRANSPORT_ID, canonical_socket_addr,
};

/// Returns true for local proxy/TUN virtual interfaces, link-local APIPA/IPv6 addresses,
/// and carrier IMS/vgate point-to-point tunnels (`vgate0` `172.30.244.0/24`) that must never
/// be advertised as P2P hole-punch candidates.
#[inline]
pub fn is_filtered_candidate_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let [a, b, c, d] = v4.octets();
            (a == 10 && b == 20 && c == 0 && d <= 3)
                || (a == 198 && (b == 18 || b == 19))
                || (a == 169 && b == 254)
                || (a == 172 && b == 30 && c == 244)
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            (segs[0] == 0xfdfe && segs[1] == 0xdcba && segs[2] == 0x9876)
                || (segs[0] & 0xffc0) == 0xfe80
        }
    }
}

/// Filters invalid TUN/link-local/vgate candidates AND deterministically collapses multiple
/// global unicast IPv6 addresses sharing the same `(port, /64 prefix)` down to a single
/// canonical IPv6 address.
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
    let mut bbr3 = Bbr3Config::default();
    bbr3.initial_window(262_144);
    Arc::new(bbr3)
}

/// Builds the canonical LTP v2 `QuicTransportConfig` using BBR3 (`initial_window = 262_144`),
/// 80ms initial RTT, per-path PMTUD from 1200B, 1s keep-alive, 3s path idle, 30s conn idle,
/// 1024 uni streams, 16 MiB stream receive window, 64 MiB connection receive window, and 32 MiB send window.
pub fn build_quic_transport_config() -> QuicTransportConfig {
    let builder = QuicTransportConfig::builder()
        .congestion_controller_factory(build_quic_congestion_factory())
        .initial_rtt(Duration::from_millis(80))
        .initial_mtu(1200)
        .min_mtu(1200)
        .mtu_discovery_config(Some(MtuDiscoveryConfig::default()))
        .keep_alive_interval(Duration::from_secs(1))
        .default_path_keep_alive_interval(Duration::from_secs(1))
        .default_path_max_idle_timeout(Duration::from_secs(3))
        .max_idle_timeout(Some(
            IdleTimeout::try_from(Duration::from_secs(30)).expect("30s fits IdleTimeout"),
        ))
        .max_concurrent_uni_streams(VarInt::from_u32(1024))
        .max_concurrent_bidi_streams(VarInt::from_u32(128))
        .stream_receive_window(VarInt::from_u32(16 * 1024 * 1024))
        .receive_window(VarInt::from_u32(64 * 1024 * 1024))
        .send_window(32 * 1024 * 1024);
    #[cfg(feature = "qlog")]
    let builder = builder.qlog_from_env("luma");
    builder.build()
}

/// Extracts `(LinkPathKind, rtt_us)` from an `iroh` connection's selected path.
pub fn inspect_connection_path(
    conn: &Connection,
    local_ep: Option<&Endpoint>,
) -> (LinkPathKind, u64) {
    inspect_connection_path_resolved(conn, local_ep, |sa| sa)
}

pub(crate) fn inspect_connection_path_resolved<F>(
    conn: &Connection,
    local_ep: Option<&Endpoint>,
    resolve_ip: F,
) -> (LinkPathKind, u64)
where
    F: Fn(SocketAddr) -> SocketAddr,
{
    let ep_ips = local_ep
        .into_iter()
        .flat_map(|ep| ep.addr().ip_addrs().map(|sa| sa.ip()).collect::<Vec<_>>());
    let local_v6_prefixes = resolve_local_v6_prefixes(ep_ips, fallback_interface_v6_prefixes);

    let paths = conn.paths();
    let selected = paths
        .iter()
        .find(|p| p.is_selected())
        .or_else(|| paths.iter().next());
    match selected {
        Some(path) => {
            let rtt_us = path.rtt().as_micros() as u64;
            let kind = match path.remote_addr() {
                TransportAddr::Custom(c) if c.id() == LUMALAN0_TRANSPORT_ID => LinkPathKind::Lan,
                TransportAddr::Custom(c) if c.id() == LUMAUDP2_TRANSPORT_ID => {
                    LinkPathKind::UdpRelay
                }
                TransportAddr::Custom(_) => LinkPathKind::DirectP2p,
                TransportAddr::Relay(_) => LinkPathKind::IrohRelay,
                TransportAddr::Ip(addr) => {
                    let effective = resolve_ip(*addr);
                    if is_lan_ip_with_local_prefixes(effective.ip(), &local_v6_prefixes) {
                        LinkPathKind::Lan
                    } else {
                        LinkPathKind::DirectP2p
                    }
                }
                _ => LinkPathKind::DirectP2p,
            };
            (kind, rtt_us)
        }
        None => (LinkPathKind::Disconnected, 0),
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

fn collect_v6_gua_prefixes(ips: impl IntoIterator<Item = IpAddr>) -> Vec<[u16; 4]> {
    let mut prefixes = Vec::new();
    for ip in ips {
        if let IpAddr::V6(v6) = ip.to_canonical()
            && is_global_unicast_v6(v6)
        {
            let p = v6_prefix64(v6);
            if !prefixes.contains(&p) {
                prefixes.push(p);
            }
        }
    }
    prefixes
}

fn resolve_local_v6_prefixes<I, F>(ep_ips: I, fallback_prefixes: F) -> Vec<[u16; 4]>
where
    I: IntoIterator<Item = IpAddr>,
    F: FnOnce() -> Vec<[u16; 4]>,
{
    let prefixes = collect_v6_gua_prefixes(ep_ips);
    if prefixes.is_empty() {
        fallback_prefixes()
    } else {
        prefixes
    }
}

#[cfg(feature = "host")]
fn fallback_interface_v6_prefixes() -> Vec<[u16; 4]> {
    use std::sync::Mutex;
    use std::time::Instant;

    struct CachedV6Prefixes {
        sampled_at: Instant,
        prefixes: Vec<[u16; 4]>,
    }

    const CACHE_TTL: Duration = Duration::from_secs(5);
    static CACHE: Mutex<Option<CachedV6Prefixes>> = Mutex::new(None);
    if let Some(ref entry) = *CACHE.lock().unwrap_or_else(|e| e.into_inner())
        && entry.sampled_at.elapsed() < CACHE_TTL
    {
        return entry.prefixes.clone();
    }
    let fresh = collect_v6_gua_prefixes(enumerate_local_interface_ips());
    *CACHE.lock().unwrap_or_else(|e| e.into_inner()) = Some(CachedV6Prefixes {
        sampled_at: Instant::now(),
        prefixes: fresh.clone(),
    });
    fresh
}

#[cfg(not(feature = "host"))]
#[inline]
fn fallback_interface_v6_prefixes() -> Vec<[u16; 4]> {
    Vec::new()
}

pub(crate) fn is_lan_ip_with_local_prefixes(ip: IpAddr, local_v6_prefixes: &[[u16; 4]]) -> bool {
    match ip.to_canonical() {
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

#[cfg(any(feature = "host", feature = "mobile-core"))]
pub(crate) async fn resolve_socket_addr_async(raw: &str) -> Option<SocketAddr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("disabled") {
        return None;
    }
    if let Ok(sa) = trimmed.parse::<SocketAddr>() {
        return Some(canonical_socket_addr(sa));
    }
    tokio::time::timeout(Duration::from_secs(3), tokio::net::lookup_host(trimmed))
        .await
        .ok()
        .and_then(Result::ok)
        .and_then(|mut it| it.next())
        .map(canonical_socket_addr)
}

#[cfg(any(feature = "host", feature = "mobile-core"))]
pub(crate) fn collect_conn_ip_addrs(conn: &Connection) -> Vec<SocketAddr> {
    let mut addrs = Vec::new();
    for p in conn.paths().iter() {
        if let TransportAddr::Ip(sa) = p.remote_addr() {
            let c = canonical_socket_addr(*sa);
            if !addrs.contains(&c) {
                addrs.push(c);
            }
        }
    }
    addrs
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
            } else {
                warn_if_empty_relay_token("iroh-relay", &default_url, "");
            }
            Ok(RelayMap::from_iter([cfg]))
        }
        IrohRelayMode::Custom => {
            if custom_urls.is_empty() {
                return Err("custom iroh_relay_mode requires at least one URL".to_string());
            }
            let default_url_parsed = {
                let raw_default = default_iroh_relay_url();
                let trimmed = raw_default.trim();
                (!trimmed.is_empty())
                    .then(|| RelayUrl::from_str(trimmed).ok())
                    .flatten()
            };
            let default_tok = default_relay_token();
            let mut configs = Vec::with_capacity(custom_urls.len());
            for raw in custom_urls {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let url = RelayUrl::from_str(trimmed)
                    .map_err(|e| format!("invalid custom iroh relay URL '{raw}': {e}"))?;
                let matches_default = default_url_parsed.as_ref() == Some(&url);
                let mut cfg = RelayConfig::from(url);
                if let Some(ref tok) = resolved_token {
                    cfg = cfg.with_auth_token(tok.clone());
                } else if matches_default && !default_tok.is_empty() {
                    cfg = cfg.with_auth_token(default_tok.clone());
                } else {
                    warn_if_empty_relay_token("iroh-relay", trimmed, "");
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
        if prev_map.get(&cfg.url).as_deref() == Some(cfg.as_ref()) {
            continue;
        }
        endpoint.insert_relay(cfg.url.clone(), cfg).await;
    }
}

#[derive(Default)]
pub struct EndpointBindOptions {
    pub custom_transports: Vec<Arc<dyn CustomTransport>>,
    pub path_selector: Option<Arc<dyn PathSelector>>,
    pub clear_ip_transports: bool,
    #[cfg(feature = "host")]
    pub mdns_proxy_port: Option<u16>,
    /// When binding an internal loopback endpoint behind `LanImpairmentFrontProxy`, prefer `[::1]:0`
    /// (falling back to `127.0.0.1:0`) so IPv4 loopback peers cannot bypass the front proxy via QNT.
    #[cfg(feature = "host")]
    pub prefer_ipv6_loopback_internal: bool,
}

async fn bind_endpoint_with_ips(
    secret_key: Option<SecretKey>,
    alpns: Vec<Vec<u8>>,
    relay_mode: RelayMode,
    ip_bind: Option<(Ipv4Addr, Option<Ipv6Addr>, u16, bool)>,
    opts: EndpointBindOptions,
    #[cfg(feature = "host")] enable_mdns_service: Option<&str>,
) -> Result<(Endpoint, Option<MdnsHandle>), String> {
    ensure_rustls_crypto_provider();
    let custom_transports = opts.custom_transports;
    let path_selector = opts.path_selector;
    let force_clear_ip = opts.clear_ip_transports;
    #[cfg(feature = "host")]
    let mdns_proxy_port = opts.mdns_proxy_port;
    #[cfg(feature = "host")]
    let prefer_ipv6_loopback_internal = opts.prefer_ipv6_loopback_internal;

    let build_base_builder = || {
        let tun_filter = AddrFilter::new(filter_candidate_addrs);
        let mut builder = Endpoint::builder(presets::Minimal)
            .relay_mode(relay_mode.clone())
            .ca_tls_config(default_relay_ca_tls_config())
            .addr_filter(tun_filter)
            .transport_config(build_quic_transport_config())
            .alpns(alpns.clone());
        if force_clear_ip {
            builder = builder.clear_ip_transports();
        }
        for ct in &custom_transports {
            builder = builder.add_custom_transport(Arc::clone(ct));
        }
        if let Some(ref ps) = path_selector {
            builder = builder.path_selector(Arc::clone(ps));
        }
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

    let build_ip_builder = |prefer_v6_only: bool| -> Result<iroh::endpoint::Builder, String> {
        if force_clear_ip {
            return Ok(build_base_builder());
        }
        if prefer_v6_only {
            return build_base_builder()
                .clear_ip_transports()
                .bind_addr((Ipv6Addr::LOCALHOST, 0))
                .map_err(|e| format!("iroh bind_addr [::1]:0 failed: {e}"));
        }
        if let Some((v4_ip, v6_ip, port, clear_existing)) = ip_bind {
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
                match b.bind_addr_with_opts((v6, port), BindOpts::default().set_is_required(false))
                {
                    Ok(dual) => Ok(dual),
                    Err(err) => {
                        tracing::warn!(
                            "iroh bind_addr v6 {v6}:{port} rejected ({err}); continuing with IPv4 only"
                        );
                        make_v4_builder()
                    }
                }
            } else {
                Ok(b)
            }
        } else {
            Ok(build_base_builder())
        }
    };

    #[cfg(feature = "host")]
    let ep = if prefer_ipv6_loopback_internal && !force_clear_ip {
        match build_ip_builder(true) {
            Ok(b_v6) => match b_v6.bind().await {
                Ok(ep) => ep,
                Err(err) => {
                    tracing::warn!(
                        %err,
                        "internal proxy endpoint [::1]:0 bind failed; falling back to 127.0.0.1:0"
                    );
                    build_ip_builder(false)?
                        .bind()
                        .await
                        .map_err(|e| format!("iroh Endpoint::bind failed: {e}"))?
                }
            },
            Err(_) => build_ip_builder(false)?
                .bind()
                .await
                .map_err(|e| format!("iroh Endpoint::bind failed: {e}"))?,
        }
    } else {
        build_ip_builder(false)?
            .bind()
            .await
            .map_err(|e| format!("iroh Endpoint::bind failed: {e}"))?
    };

    #[cfg(not(feature = "host"))]
    let ep = build_ip_builder(false)?
        .bind()
        .await
        .map_err(|e| format!("iroh Endpoint::bind failed: {e}"))?;

    #[cfg(feature = "host")]
    let mdns_handle = if let Some(service_name) = enable_mdns_service {
        match LanMdnsAdvertiser::new(service_name, ep.id(), mdns_proxy_port) {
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

/// Binds a persistent dual-stack `iroh::Endpoint` with optional custom transports, `LumaPathSelector`,
/// and mDNS discovery.
pub async fn bind_endpoint_with_opts(
    secret_key: Option<SecretKey>,
    alpns: Vec<Vec<u8>>,
    relay_mode: RelayMode,
    bind_port: Option<u16>,
    loopback_only: bool,
    opts: EndpointBindOptions,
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
        opts,
        #[cfg(feature = "host")]
        enable_mdns_service,
    )
    .await
}

pub async fn bind_client_endpoint_with_opts(
    secret_key: Option<SecretKey>,
    alpns: Vec<Vec<u8>>,
    relay_mode: RelayMode,
    bind_port: Option<u16>,
    loopback_only: bool,
    opts: EndpointBindOptions,
) -> Result<Endpoint, String> {
    #[cfg(feature = "host")]
    let (ep, _) = bind_endpoint_with_opts(
        secret_key,
        alpns,
        relay_mode,
        bind_port,
        loopback_only,
        opts,
        None,
    )
    .await?;
    #[cfg(not(feature = "host"))]
    let (ep, _) = bind_endpoint_with_opts(
        secret_key,
        alpns,
        relay_mode,
        bind_port,
        loopback_only,
        opts,
    )
    .await?;
    Ok(ep)
}

#[cfg(feature = "host")]
pub struct LanMdnsAdvertiser {
    guard: swarm_discovery::DropGuard,
    active_v4: std::sync::Mutex<std::collections::BTreeSet<Ipv4Addr>>,
    proxy_external_port: Option<u16>,
}

#[cfg(feature = "host")]
impl std::fmt::Debug for LanMdnsAdvertiser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LanMdnsAdvertiser")
            .field("proxy_external_port", &self.proxy_external_port)
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "host")]
impl LanMdnsAdvertiser {
    fn new(
        service_name: &str,
        endpoint_id: iroh::EndpointId,
        proxy_external_port: Option<u16>,
    ) -> Result<Self, String> {
        let handle = tokio::runtime::Handle::current();
        let guard = swarm_discovery::Discoverer::new_interactive(
            service_name.to_string(),
            crate::protocol::encode_endpoint_id(&endpoint_id),
        )
        .with_ip_class(swarm_discovery::IpClass::Auto)
        .spawn(&handle)
        .map_err(|e| format!("swarm-discovery spawn failed: {e}"))?;
        Ok(Self {
            guard,
            active_v4: std::sync::Mutex::new(std::collections::BTreeSet::new()),
            proxy_external_port,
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

#[cfg(all(feature = "host", windows))]
fn enumerate_local_interface_ips() -> Vec<IpAddr> {
    const AF_UNSPEC: u16 = 0;
    const AF_INET: u16 = 2;
    const AF_INET6: u16 = 23;
    const IP_DAD_STATE_PREFERRED: i32 = 4;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SockAddrInet {
        raw: [u32; 7],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MibUnicastIpAddressRow {
        address: SockAddrInet,
        interface_luid: u64,
        interface_index: u32,
        prefix_origin: i32,
        suffix_origin: i32,
        valid_lifetime: u32,
        preferred_lifetime: u32,
        on_link_prefix_length: u8,
        skip_as_source: u8,
        dad_state: i32,
        scope_id: u32,
        creation_timestamp: i64,
    }

    #[repr(C)]
    struct MibUnicastIpAddressTable {
        num_entries: u32,
        table: [MibUnicastIpAddressRow; 1],
    }

    const _: () = assert!(std::mem::size_of::<MibUnicastIpAddressRow>() == 80);
    const _: () = assert!(std::mem::offset_of!(MibUnicastIpAddressTable, table) == 8);

    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        fn GetUnicastIpAddressTable(
            family: u16,
            table: *mut *mut MibUnicastIpAddressTable,
        ) -> u32;
        fn FreeMibTable(memory: *mut std::ffi::c_void);
    }

    let mut table_ptr: *mut MibUnicastIpAddressTable = std::ptr::null_mut();
    // SAFETY: `table_ptr` is a valid out-pointer released via `FreeMibTable` below.
    let rc = unsafe { GetUnicastIpAddressTable(AF_UNSPEC, &mut table_ptr) };
    if rc != 0 || table_ptr.is_null() {
        return Vec::new();
    }
    let mut out = Vec::new();
    // SAFETY: `GetUnicastIpAddressTable` succeeded and allocated `num_entries` contiguous rows.
    unsafe {
        let count = (*table_ptr).num_entries as usize;
        let rows = std::slice::from_raw_parts((*table_ptr).table.as_ptr(), count);
        for row in rows {
            if row.dad_state != IP_DAD_STATE_PREFERRED || row.skip_as_source != 0 {
                continue;
            }
            let bytes = std::slice::from_raw_parts(
                (&raw const row.address).cast::<u8>(),
                std::mem::size_of::<SockAddrInet>(),
            );
            let family = u16::from_ne_bytes([bytes[0], bytes[1]]);
            let ip = match family {
                AF_INET => Some(IpAddr::V4(Ipv4Addr::new(
                    bytes[4], bytes[5], bytes[6], bytes[7],
                ))),
                AF_INET6 => {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(&bytes[8..24]);
                    Some(IpAddr::V6(Ipv6Addr::from(octets)))
                }
                _ => None,
            };
            if let Some(ip) = ip
                && !out.contains(&ip)
            {
                out.push(ip);
            }
        }
        FreeMibTable(table_ptr.cast());
    }
    out
}

#[cfg(all(feature = "host", unix))]
fn enumerate_local_interface_ips() -> Vec<IpAddr> {
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `head` is a valid out-pointer freed below via `freeifaddrs`.
    if unsafe { libc::getifaddrs(&mut head) } != 0 || head.is_null() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut cur = head;
    while !cur.is_null() {
        // SAFETY: `cur` points to a valid node in the list returned by `getifaddrs`.
        let ifa = unsafe { &*cur };
        cur = ifa.ifa_next;
        let flags = ifa.ifa_flags as i32;
        if (flags & libc::IFF_UP) == 0
            || (flags & libc::IFF_LOOPBACK) != 0
            || ifa.ifa_addr.is_null()
        {
            continue;
        }
        // SAFETY: `ifa.ifa_addr` is non-null and holds a valid sockaddr for `sa_family`.
        let family = unsafe { (*ifa.ifa_addr).sa_family as i32 };
        let ip = if family == libc::AF_INET {
            let sin = unsafe { &*(ifa.ifa_addr.cast::<libc::sockaddr_in>()) };
            Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr))))
        } else if family == libc::AF_INET6 {
            let sin6 = unsafe { &*(ifa.ifa_addr.cast::<libc::sockaddr_in6>()) };
            Some(IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.s6_addr)))
        } else {
            None
        };
        if let Some(ip) = ip
            && !out.contains(&ip)
        {
            out.push(ip);
        }
    }
    // SAFETY: `head` was allocated by `getifaddrs`.
    unsafe { libc::freeifaddrs(head) };
    out
}

#[cfg(feature = "host")]
fn collect_mdns_publish_addrs(
    endpoint_addrs: impl Iterator<Item = SocketAddr>,
    proxy_external_port: Option<u16>,
    local_nic_ips: &[IpAddr],
) -> (
    std::collections::HashMap<u16, Vec<IpAddr>>,
    std::collections::BTreeSet<Ipv4Addr>,
) {
    let mut by_port: std::collections::HashMap<u16, Vec<IpAddr>> = std::collections::HashMap::new();
    let mut next_v4: std::collections::BTreeSet<Ipv4Addr> = std::collections::BTreeSet::new();
    if let Some(ext_port) = proxy_external_port {
        let entry = by_port.entry(ext_port).or_default();
        for &ip in local_nic_ips {
            if !is_lan_mdns_ip(ip) {
                continue;
            }
            if let IpAddr::V4(v4) = ip {
                next_v4.insert(v4);
            }
            if !entry.contains(&ip) {
                entry.push(ip);
            }
        }
        if entry.is_empty() {
            by_port.remove(&ext_port);
        }
    } else {
        for sa in endpoint_addrs {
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
    }
    (by_port, next_v4)
}

#[cfg(feature = "host")]
impl iroh::address_lookup::AddressLookup for LanMdnsAdvertiser {
    fn publish(&self, data: &iroh::address_lookup::EndpointData) {
        let nic_ips = if self.proxy_external_port.is_some() {
            enumerate_local_interface_ips()
        } else {
            Vec::new()
        };
        let (by_port, next_v4) = collect_mdns_publish_addrs(
            data.ip_addrs().copied(),
            self.proxy_external_port,
            &nic_ips,
        );

        // Reconcile per-interface IPv4 multicast sockets before publishing addresses.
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
    fn quic_transport_config_uses_bbr3_and_ltp_v2_windows() {
        let controller = build_quic_congestion_factory().build(std::time::Instant::now(), 1200);
        assert!(
            controller
                .into_any()
                .downcast_ref::<noq_proto::congestion::Bbr3>()
                .is_some(),
            "QUIC transport factory must construct Bbr3 congestion controller"
        );
        let cfg = build_quic_transport_config();
        let dbg = format!("{cfg:?}");
        assert!(
            dbg.contains("send_window: 33554432")
                && dbg.contains("receive_window: 67108864")
                && dbg.contains("stream_receive_window: 16777216")
                && dbg.contains("initial_rtt: 80ms"),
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
            EndpointBindOptions::default(),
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

    #[test]
    fn resolve_relay_map_custom_matches_normalized_default_url() {
        let def_url = default_iroh_relay_url();
        let def_tok = default_relay_token();
        if def_url.is_empty() || def_tok.is_empty() {
            return;
        }
        let with_slash = format!("{}/", def_url.trim_end_matches('/'));
        let map = resolve_relay_map(IrohRelayMode::Custom, &[with_slash], None)
            .expect("custom default URL with trailing slash must resolve");
        let parsed = RelayUrl::from_str(&def_url).expect("parse default URL");
        let cfg = map.get(&parsed).expect("normalized default URL present");
        assert_eq!(cfg.auth_token.as_deref(), Some(def_tok.as_str()));
    }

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
    fn loopback_proxied_endpoint_falls_back_to_nic_v6_prefixes_for_lan_classification() {
        let loopback_ep_ips: Vec<IpAddr> = vec![
            "127.0.0.1".parse().unwrap(),
            "::1".parse().unwrap(),
        ];
        let nic_ips: Vec<IpAddr> = vec![
            "192.168.50.2".parse().unwrap(),
            "2408:8215:2710:6291::2".parse().unwrap(),
            "fe80::1".parse().unwrap(),
        ];
        let prefixes =
            resolve_local_v6_prefixes(loopback_ep_ips, || collect_v6_gua_prefixes(nic_ips));
        assert_eq!(prefixes, vec![[0x2408, 0x8215, 0x2710, 0x6291]]);

        let same_lan_ios: IpAddr = "2408:8215:2710:6291:d56c:3993:d11d:57e5".parse().unwrap();
        let cellular_5g: IpAddr = "2408:8418:27d1:4548:783a:30ff:fe05:b55a".parse().unwrap();
        assert!(is_lan_ip_with_local_prefixes(same_lan_ios, &prefixes));
        assert!(!is_lan_ip_with_local_prefixes(cellular_5g, &prefixes));
    }

    #[cfg(feature = "host")]
    #[test]
    fn mdns_proxy_mode_advertises_real_private_nics_with_external_port() {
        let internal_ep = ["127.0.0.1:54321".parse::<SocketAddr>().unwrap()];
        let nic_ips: Vec<IpAddr> = vec![
            "127.0.0.1".parse().unwrap(),
            "192.168.50.10".parse().unwrap(),
            "10.20.0.1".parse().unwrap(),      // TUN filtered
            "169.254.1.2".parse().unwrap(),    // APIPA filtered
            "fd12:3456:789a::1".parse().unwrap(),
            "fe80::1".parse().unwrap(),        // link-local filtered
        ];

        let (by_port, next_v4) =
            collect_mdns_publish_addrs(internal_ep.iter().copied(), Some(39410), &nic_ips);
        assert!(!by_port.contains_key(&54321));
        let advertised = by_port.get(&39410).expect("external proxy port advertised");
        assert_eq!(
            advertised,
            &vec![
                "192.168.50.10".parse::<IpAddr>().unwrap(),
                "fd12:3456:789a::1".parse::<IpAddr>().unwrap(),
            ]
        );
        assert!(next_v4.contains(&Ipv4Addr::new(192, 168, 50, 10)));
        assert_eq!(next_v4.len(), 1);

        // Smoke-check OS interface enumerator never panics and returns valid IPs.
        let _ = enumerate_local_interface_ips();
    }
}
