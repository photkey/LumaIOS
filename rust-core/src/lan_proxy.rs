use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

use bytes::Bytes;
use socket2::{Domain, Protocol, Socket, Type};
use tokio_util::sync::CancellationToken;

use crate::impairment::{ImpairmentController, ImpairmentDirection, PacketAction};
use crate::protocol::LUMA_LAN_DEFAULT_PORT;
use crate::transport_iroh::{canonical_socket_addr, disable_windows_udp_connreset};

const PROXY_UDP_BUF_BYTES: usize = 16 * 1024 * 1024;
const PROXY_UDP_FALLBACK_BUF_BYTES: usize = 4 * 1024 * 1024;
const MAX_PROXY_PEERS: usize = 64;
const MAX_LOOPBACK_HISTORY: usize = 256;

#[derive(Debug)]
struct PeerIdentityTag {
    associated: AtomicBool,
    short_id: AtomicU64,
}

impl PeerIdentityTag {
    fn new(initial: Option<u64>) -> Self {
        match initial {
            Some(id) => Self {
                associated: AtomicBool::new(true),
                short_id: AtomicU64::new(id),
            },
            None => Self {
                associated: AtomicBool::new(false),
                short_id: AtomicU64::new(0),
            },
        }
    }

    #[inline]
    fn set(&self, short_id: u64) {
        self.short_id.store(short_id, Ordering::Release);
        self.associated.store(true, Ordering::Release);
    }

    #[inline]
    fn get(&self) -> Option<u64> {
        self.associated
            .load(Ordering::Acquire)
            .then(|| self.short_id.load(Ordering::Acquire))
    }

    #[inline]
    fn key_or_wildcard(&self) -> u64 {
        self.get().unwrap_or(0)
    }
}

struct PeerProxySlot {
    real_peer_sa: SocketAddr,
    loopback_sa: SocketAddr,
    loopback_sock: Arc<tokio::net::UdpSocket>,
    identity: Arc<PeerIdentityTag>,
    last_active: Instant,
    slot_cancel: CancellationToken,
}

#[derive(Default)]
struct ProxyTable {
    by_real: HashMap<SocketAddr, PeerProxySlot>,
    by_loopback: HashMap<SocketAddr, SocketAddr>,
    history_by_loopback: VecDeque<(SocketAddr, SocketAddr)>,
}

impl ProxyTable {
    fn record_history(&mut self, loopback_sa: SocketAddr, real_peer_sa: SocketAddr) {
        if self.history_by_loopback.len() >= MAX_LOOPBACK_HISTORY {
            self.history_by_loopback.pop_front();
        }
        self.history_by_loopback
            .push_back((loopback_sa, real_peer_sa));
    }

    fn evict_lru_if_full(&mut self) {
        while self.by_real.len() >= MAX_PROXY_PEERS {
            let Some(oldest_real) = self
                .by_real
                .iter()
                .min_by_key(|(_, s)| s.last_active)
                .map(|(k, _)| *k)
            else {
                break;
            };
            if let Some(old) = self.by_real.remove(&oldest_real) {
                old.slot_cancel.cancel();
                self.by_loopback.remove(&old.loopback_sa);
                self.record_history(old.loopback_sa, old.real_peer_sa);
            }
        }
    }
}

struct LanProxyInner {
    ext_v4: Arc<tokio::net::UdpSocket>,
    ext_v6: Option<Arc<tokio::net::UdpSocket>>,
    external_v4_addr: SocketAddr,
    external_v6_addr: Option<SocketAddr>,
    internal_host_sa: OnceLock<SocketAddr>,
    loopback_only: bool,
    impairment: Arc<ImpairmentController>,
    table: Mutex<ProxyTable>,
    rt_handle: tokio::runtime::Handle,
    shutdown: CancellationToken,
    started: AtomicBool,
}

impl std::fmt::Debug for LanProxyInner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LanProxyInner")
            .field("external_v4_addr", &self.external_v4_addr)
            .field("external_v6_addr", &self.external_v6_addr)
            .field("loopback_only", &self.loopback_only)
            .finish_non_exhaustive()
    }
}

fn bind_proxy_udp(addr: SocketAddr, only_v6: bool) -> io::Result<(Arc<tokio::net::UdpSocket>, SocketAddr)> {
    let domain = match addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    if only_v6 {
        let _ = sock.set_only_v6(true);
    }
    sock.set_nonblocking(true)?;
    if sock.set_recv_buffer_size(PROXY_UDP_BUF_BYTES).is_err() {
        let _ = sock.set_recv_buffer_size(PROXY_UDP_FALLBACK_BUF_BYTES);
    }
    if sock.set_send_buffer_size(PROXY_UDP_BUF_BYTES).is_err() {
        let _ = sock.set_send_buffer_size(PROXY_UDP_FALLBACK_BUF_BYTES);
    }
    sock.bind(&addr.into())?;
    let std_sock: std::net::UdpSocket = sock.into();
    disable_windows_udp_connreset(&std_sock);
    let local_sa = canonical_socket_addr(std_sock.local_addr()?);
    let tokio_sock = tokio::net::UdpSocket::from_std(std_sock)?;
    Ok((Arc::new(tokio_sock), local_sa))
}

fn spawn_downlink_loop(
    inner: Arc<LanProxyInner>,
    loopback_sock: Arc<tokio::net::UdpSocket>,
    real_peer_sa: SocketAddr,
    identity: Arc<PeerIdentityTag>,
    slot_cancel: CancellationToken,
) {
    let rt = inner.rt_handle.clone();
    rt.spawn(async move {
        let mut buf = vec![0u8; 65_536];
        loop {
            let recv_res = tokio::select! {
                biased;
                _ = inner.shutdown.cancelled() => break,
                _ = slot_cancel.cancelled() => break,
                res = loopback_sock.recv_from(&mut buf) => res,
            };
            let (n, from_sa) = match recv_res {
                Ok(pair) => pair,
                Err(e) if e.kind() == io::ErrorKind::ConnectionReset => continue,
                Err(_) => break,
            };
            let from_sa = canonical_socket_addr(from_sa);
            if let Some(&expected_host) = inner.internal_host_sa.get()
                && from_sa != expected_host
            {
                continue;
            }
            let ext_sock = match real_peer_sa {
                SocketAddr::V4(_) => Arc::clone(&inner.ext_v4),
                SocketAddr::V6(_) => match inner.ext_v6 {
                    Some(ref v6) => Arc::clone(v6),
                    None => continue,
                },
            };
            let peer_key = identity.key_or_wildcard();
            if inner.impairment.is_lan_ip_blocked(peer_key) {
                inner
                    .impairment
                    .record_blocked_drop(peer_key, ImpairmentDirection::DownlinkTx);
                continue;
            }
            match inner
                .impairment
                .decide_packet(peer_key, ImpairmentDirection::DownlinkTx, n)
            {
                PacketAction::PassNow => {
                    if let Err(err) = ext_sock.try_send_to(&buf[..n], real_peer_sa)
                        && err.kind() == io::ErrorKind::WouldBlock
                    {
                        let _ = ext_sock.send_to(&buf[..n], real_peer_sa).await;
                    }
                }
                PacketAction::Drop => {}
                PacketAction::Delay(when) => {
                    inner.impairment.enqueue_udp_send(
                        peer_key,
                        ImpairmentDirection::DownlinkTx,
                        when,
                        ext_sock,
                        real_peer_sa,
                        Bytes::copy_from_slice(&buf[..n]),
                    );
                }
            }
        }
    });
}

fn spawn_external_uplink_loop(
    inner: Arc<LanProxyInner>,
    ext_sock: Arc<tokio::net::UdpSocket>,
    internal_host_sa: SocketAddr,
) {
    let rt = inner.rt_handle.clone();
    rt.spawn(async move {
        let mut buf = vec![0u8; 65_536];
        loop {
            let recv_res = tokio::select! {
                biased;
                _ = inner.shutdown.cancelled() => break,
                res = ext_sock.recv_from(&mut buf) => res,
            };
            let (n, raw_from) = match recv_res {
                Ok(pair) => pair,
                Err(e) if e.kind() == io::ErrorKind::ConnectionReset => continue,
                Err(_) => break,
            };
            let real_from = canonical_socket_addr(raw_from);
            let Ok((loopback_sock, identity)) = get_or_create_peer_slot(&inner, real_from, None)
            else {
                continue;
            };
            let peer_key = identity.key_or_wildcard();
            if inner.impairment.is_lan_ip_blocked(peer_key) {
                inner
                    .impairment
                    .record_blocked_drop(peer_key, ImpairmentDirection::UplinkRx);
                continue;
            }
            match inner
                .impairment
                .decide_packet(peer_key, ImpairmentDirection::UplinkRx, n)
            {
                PacketAction::PassNow => {
                    if let Err(err) = loopback_sock.try_send_to(&buf[..n], internal_host_sa)
                        && err.kind() == io::ErrorKind::WouldBlock
                    {
                        let _ = loopback_sock.send_to(&buf[..n], internal_host_sa).await;
                    }
                }
                PacketAction::Drop => {}
                PacketAction::Delay(when) => {
                    inner.impairment.enqueue_udp_send(
                        peer_key,
                        ImpairmentDirection::UplinkRx,
                        when,
                        loopback_sock,
                        internal_host_sa,
                        Bytes::copy_from_slice(&buf[..n]),
                    );
                }
            }
        }
    });
}

fn bind_internal_loopback_udp(
    inner: &LanProxyInner,
) -> io::Result<(Arc<tokio::net::UdpSocket>, SocketAddr)> {
    let bind_addr = match inner.internal_host_sa.get() {
        Some(SocketAddr::V6(_)) => SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0)),
        _ => SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
    };
    bind_proxy_udp(bind_addr, bind_addr.is_ipv6())
}

fn get_or_create_peer_slot(
    inner: &Arc<LanProxyInner>,
    real_peer_sa: SocketAddr,
    initial_short_id: Option<u64>,
) -> io::Result<(Arc<tokio::net::UdpSocket>, Arc<PeerIdentityTag>)> {
    let real_peer_sa = canonical_socket_addr(real_peer_sa);
    let now = Instant::now();
    {
        let mut table = inner.table.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(slot) = table.by_real.get_mut(&real_peer_sa) {
            slot.last_active = now;
            if let Some(id) = initial_short_id {
                slot.identity.set(id);
            }
            return Ok((Arc::clone(&slot.loopback_sock), Arc::clone(&slot.identity)));
        }
    }

    let _enter = inner.rt_handle.enter();
    let (new_sock, new_loopback_sa) = bind_internal_loopback_udp(inner)?;
    let slot_cancel = inner.shutdown.child_token();
    let identity = Arc::new(PeerIdentityTag::new(initial_short_id));

    let inserted = {
        let mut table = inner.table.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = table.by_real.get_mut(&real_peer_sa) {
            existing.last_active = now;
            if let Some(id) = initial_short_id {
                existing.identity.set(id);
            }
            return Ok((
                Arc::clone(&existing.loopback_sock),
                Arc::clone(&existing.identity),
            ));
        }
        table.evict_lru_if_full();
        table.by_loopback.insert(new_loopback_sa, real_peer_sa);
        table.by_real.insert(
            real_peer_sa,
            PeerProxySlot {
                real_peer_sa,
                loopback_sa: new_loopback_sa,
                loopback_sock: Arc::clone(&new_sock),
                identity: Arc::clone(&identity),
                last_active: now,
                slot_cancel: slot_cancel.clone(),
            },
        );
        (Arc::clone(&new_sock), Arc::clone(&identity))
    };

    spawn_downlink_loop(
        Arc::clone(inner),
        new_sock,
        real_peer_sa,
        Arc::clone(&identity),
        slot_cancel,
    );
    Ok(inserted)
}

/// Userspace 1:1 LAN/IP UDP front proxy positioned in front of an internal loopback `iroh::Endpoint`
/// when `LumaHostConfig::enable_test_impairment == true`.
///
/// Maps each external `real_peer_sa` to a dedicated `127.0.0.1:<ephemeral>` socket so `iroh`
/// distinguishes peers normally while every ingress (`UplinkRx`) and egress (`DownlinkTx`) datagram
/// traverses [`ImpairmentController`] and supports deterministic port rotation (`PATH_CHALLENGE`).
#[derive(Debug)]
pub struct LanImpairmentFrontProxy {
    inner: Arc<LanProxyInner>,
}

impl LanImpairmentFrontProxy {
    /// Binds external UDP socket(s) (`127.0.0.1:<port>` when `loopback_only`, else `0.0.0.0:<port>`
    /// plus optional `[::]:<port>`). Must be called within a Tokio runtime context.
    pub fn bind(
        bind_port: u16,
        loopback_only: bool,
        impairment: Arc<ImpairmentController>,
    ) -> io::Result<Self> {
        let rt_handle = tokio::runtime::Handle::current();
        let (ext_v4, external_v4_addr, ext_v6, external_v6_addr) = if loopback_only {
            let v4_target = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, bind_port));
            let (v4_sock, v4_sa) = bind_proxy_udp(v4_target, false)?;
            (v4_sock, v4_sa, None, None)
        } else {
            let port = if bind_port > 0 {
                bind_port
            } else {
                LUMA_LAN_DEFAULT_PORT
            };
            let v4_target = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port));
            let (v4_sock, v4_sa) = bind_proxy_udp(v4_target, false)?;
            let v6_target =
                SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, v4_sa.port(), 0, 0));
            let (v6_sock, v6_sa) = match bind_proxy_udp(v6_target, true) {
                Ok((s, sa)) => (Some(s), Some(sa)),
                Err(err) => {
                    tracing::warn!(
                        port = v4_sa.port(),
                        %err,
                        "LanImpairmentFrontProxy IPv6 bind skipped; continuing with IPv4 only"
                    );
                    (None, None)
                }
            };
            (v4_sock, v4_sa, v6_sock, v6_sa)
        };

        Ok(Self {
            inner: Arc::new(LanProxyInner {
                ext_v4,
                ext_v6,
                external_v4_addr,
                external_v6_addr,
                internal_host_sa: OnceLock::new(),
                loopback_only,
                impairment,
                table: Mutex::new(ProxyTable::default()),
                rt_handle,
                shutdown: CancellationToken::new(),
                started: AtomicBool::new(false),
            }),
        })
    }

    #[inline]
    #[must_use]
    pub fn external_port(&self) -> u16 {
        self.inner.external_v4_addr.port()
    }

    #[inline]
    #[must_use]
    pub fn external_v4_addr(&self) -> SocketAddr {
        self.inner.external_v4_addr
    }

    #[inline]
    #[must_use]
    pub fn external_v6_addr(&self) -> Option<SocketAddr> {
        self.inner.external_v6_addr
    }

    #[inline]
    #[must_use]
    pub fn is_loopback_only(&self) -> bool {
        self.inner.loopback_only
    }

    /// Starts forwarding external datagrams to `internal_host_sa` (`127.0.0.1:<internal_port>`).
    pub fn start(&self, internal_host_sa: SocketAddr) {
        let internal_host_sa = canonical_socket_addr(internal_host_sa);
        let _ = self.inner.internal_host_sa.set(internal_host_sa);
        if self
            .inner
            .started
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        spawn_external_uplink_loop(
            Arc::clone(&self.inner),
            Arc::clone(&self.inner.ext_v4),
            internal_host_sa,
        );
        if let Some(ref ext_v6) = self.inner.ext_v6 {
            spawn_external_uplink_loop(
                Arc::clone(&self.inner),
                Arc::clone(ext_v6),
                internal_host_sa,
            );
        }
    }

    /// Associates a peer's 1:1 loopback proxy address with its TLS-authenticated `peer_short_id`
    /// so [`ImpairmentController`] routes directional rules and `block_lan_ip` accurately.
    pub fn associate_loopback_peer(&self, loopback_sa: SocketAddr, peer_short_id: u64) -> bool {
        let loopback_sa = canonical_socket_addr(loopback_sa);
        let table = self.inner.table.lock().unwrap_or_else(|e| e.into_inner());
        let Some(&real_sa) = table.by_loopback.get(&loopback_sa) else {
            return false;
        };
        if let Some(slot) = table.by_real.get(&real_sa) {
            slot.identity.set(peer_short_id);
            true
        } else {
            false
        }
    }

    /// Translates an internal loopback proxy address back to the peer's real external `SocketAddr`.
    #[must_use]
    pub fn resolve_real_peer_addr(&self, loopback_sa: SocketAddr) -> Option<SocketAddr> {
        let loopback_sa = canonical_socket_addr(loopback_sa);
        let table = self.inner.table.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(&real_sa) = table.by_loopback.get(&loopback_sa) {
            return Some(real_sa);
        }
        table
            .history_by_loopback
            .iter()
            .rev()
            .find(|(lb, _)| *lb == loopback_sa)
            .map(|(_, real)| *real)
    }

    /// Ensures a 1:1 loopback proxy socket exists for outbound dialing to `real_peer_sa`
    /// (e.g. during `bind_device_by_code`), returning the loopback address `iroh` should dial.
    pub fn ensure_loopback_peer(
        &self,
        real_peer_sa: SocketAddr,
        peer_short_id: Option<u64>,
    ) -> io::Result<SocketAddr> {
        let real_peer_sa = canonical_socket_addr(real_peer_sa);
        let (sock, _) = get_or_create_peer_slot(&self.inner, real_peer_sa, peer_short_id)?;
        Ok(canonical_socket_addr(sock.local_addr()?))
    }

    /// Rotates the 1:1 loopback socket for `peer_short_id` onto a fresh ephemeral port, simulating
    /// NAT rebinding and triggering real RFC 9000 QUIC `PATH_CHALLENGE`/`PATH_RESPONSE` migration.
    pub fn rotate_peer_loopback_port(&self, peer_short_id: u64) -> Result<SocketAddr, String> {
        let target_real = {
            let table = self.inner.table.lock().unwrap_or_else(|e| e.into_inner());
            table
                .by_real
                .values()
                .filter(|slot| slot.identity.get() == Some(peer_short_id))
                .max_by_key(|slot| slot.last_active)
                .map(|slot| slot.real_peer_sa)
        }
        .ok_or_else(|| format!("no active LAN proxy slot associated with peer {peer_short_id:#x}"))?;

        let _enter = self.inner.rt_handle.enter();
        let (new_sock, new_loopback_sa) = bind_internal_loopback_udp(&self.inner)
            .map_err(|e| format!("bind rotated loopback proxy socket: {e}"))?;
        let new_cancel = self.inner.shutdown.child_token();

        let (identity, old_cancel) = {
            let mut table = self.inner.table.lock().unwrap_or_else(|e| e.into_inner());
            let (old_loopback_sa, old_cancel, identity) = {
                let Some(slot) = table.by_real.get_mut(&target_real) else {
                    return Err(format!(
                        "LAN proxy slot for peer {peer_short_id:#x} disappeared during rotation"
                    ));
                };
                let old_lb = slot.loopback_sa;
                let old_c = std::mem::replace(&mut slot.slot_cancel, new_cancel.clone());
                slot.loopback_sa = new_loopback_sa;
                slot.loopback_sock = Arc::clone(&new_sock);
                slot.last_active = Instant::now();
                (old_lb, old_c, Arc::clone(&slot.identity))
            };
            table.by_loopback.remove(&old_loopback_sa);
            table.record_history(old_loopback_sa, target_real);
            table.by_loopback.insert(new_loopback_sa, target_real);
            (identity, old_cancel)
        };

        // Spawn replacement downlink listener first so PATH_CHALLENGE packets are never dropped.
        spawn_downlink_loop(
            Arc::clone(&self.inner),
            new_sock,
            target_real,
            identity,
            new_cancel,
        );
        old_cancel.cancel();
        Ok(new_loopback_sa)
    }

    pub fn shutdown(&self) {
        self.inner.shutdown.cancel();
        let mut table = self.inner.table.lock().unwrap_or_else(|e| e.into_inner());
        for (_, slot) in table.by_real.drain() {
            slot.slot_cancel.cancel();
        }
        table.by_loopback.clear();
    }
}

impl Drop for LanImpairmentFrontProxy {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::impairment::{DirectionalPipeProfile, PeerImpairmentRule};

    #[tokio::test]
    async fn lan_proxy_forwards_bidirectionally_translates_real_addr_and_rotates_port() {
        let ctrl = Arc::new(ImpairmentController::new());
        let proxy = LanImpairmentFrontProxy::bind(0, true, Arc::clone(&ctrl)).expect("bind proxy");
        let ext_sa = proxy.external_v4_addr();
        assert!(ext_sa.ip().is_loopback());

        // Simulated internal iroh host socket on 127.0.0.1:0.
        let host_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let host_sa = host_sock.local_addr().unwrap();
        proxy.start(host_sa);

        // Simulated mobile peer socket on 127.0.0.1:0.
        let peer_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_real_sa = peer_sock.local_addr().unwrap();

        // 1. Uplink mobile -> proxy -> internal host.
        peer_sock.send_to(b"hello-uplink", ext_sa).await.unwrap();
        let mut buf = [0u8; 64];
        let (n, lb_sa_1) =
            tokio::time::timeout(Duration::from_secs(2), host_sock.recv_from(&mut buf))
                .await
                .expect("uplink timeout")
                .unwrap();
        assert_eq!(&buf[..n], b"hello-uplink");
        assert_ne!(lb_sa_1, peer_real_sa);
        assert_eq!(proxy.resolve_real_peer_addr(lb_sa_1), Some(peer_real_sa));

        // 2. Associate TLS peer_short_id & verify downlink internal host -> proxy -> mobile.
        const PEER_ID: u64 = 0x1234_5678_9ABC_DEF0;
        assert!(proxy.associate_loopback_peer(lb_sa_1, PEER_ID));
        host_sock.send_to(b"hello-downlink", lb_sa_1).await.unwrap();
        let (n2, from_ext) =
            tokio::time::timeout(Duration::from_secs(2), peer_sock.recv_from(&mut buf))
                .await
                .expect("downlink timeout")
                .unwrap();
        assert_eq!(&buf[..n2], b"hello-downlink");
        assert_eq!(from_ext, ext_sa);

        // 3. Apply directional delay on uplink only and verify RTT increases cleanly.
        ctrl.set_peer_rule(
            PEER_ID,
            PeerImpairmentRule {
                uplink_rx: DirectionalPipeProfile {
                    base_delay_ms: 40,
                    ..Default::default()
                },
                ..Default::default()
            },
        );
        let t0 = Instant::now();
        peer_sock.send_to(b"delayed-up", ext_sa).await.unwrap();
        let (n3, lb_sa_check) =
            tokio::time::timeout(Duration::from_secs(2), host_sock.recv_from(&mut buf))
                .await
                .expect("delayed uplink timeout")
                .unwrap();
        assert_eq!(&buf[..n3], b"delayed-up");
        assert_eq!(lb_sa_check, lb_sa_1);
        assert!(
            t0.elapsed() >= Duration::from_millis(30),
            "expected >=30ms uplink delay, got {:?}",
            t0.elapsed()
        );

        // 4. Rotate loopback port -> next uplink arrives from new port while old port still resolves.
        ctrl.clear_all();
        let lb_sa_2 = proxy
            .rotate_peer_loopback_port(PEER_ID)
            .expect("rotate loopback port");
        assert_ne!(lb_sa_2, lb_sa_1);
        assert_eq!(proxy.resolve_real_peer_addr(lb_sa_2), Some(peer_real_sa));
        assert_eq!(proxy.resolve_real_peer_addr(lb_sa_1), Some(peer_real_sa));

        peer_sock.send_to(b"post-rotate", ext_sa).await.unwrap();
        let (n4, got_sa) =
            tokio::time::timeout(Duration::from_secs(2), host_sock.recv_from(&mut buf))
                .await
                .expect("post-rotate uplink timeout")
                .unwrap();
        assert_eq!(&buf[..n4], b"post-rotate");
        assert_eq!(got_sa, lb_sa_2);

        // 5. block_lan_ip drops both uplink and downlink immediately.
        ctrl.set_peer_rule(
            PEER_ID,
            PeerImpairmentRule {
                block_lan_ip: true,
                ..Default::default()
            },
        );
        peer_sock.send_to(b"blocked-up", ext_sa).await.unwrap();
        host_sock.send_to(b"blocked-down", lb_sa_2).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(80), host_sock.recv_from(&mut buf))
                .await
                .is_err()
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(80), peer_sock.recv_from(&mut buf))
                .await
                .is_err()
        );

        proxy.shutdown();
    }
}
