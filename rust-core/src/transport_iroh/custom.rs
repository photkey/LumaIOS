use std::collections::HashMap;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use iroh::endpoint::transports::{
    AddrKind, CustomEndpoint, CustomSender, CustomTransport, PathSelection, PathSelectionContext,
    PathSelector, RecvInfo, Transmit,
};
use iroh::{EndpointId, SecretKey};
use iroh_base::{CustomAddr, Signature};
use n0_watcher::Watchable;
use tokio::sync::mpsc;

use crate::clock::{clock_mono_us, clock_utc_us};
use crate::protocol::LumaRoutingMode;

pub const LUMALAN0_TRANSPORT_ID: u64 = 0x4C55_4D41_4C41_4E30;
pub const LUMAUDP2_TRANSPORT_ID: u64 = 0x4C55_4D41_5544_5032;
pub const SIM_TRANSPORT_ID: u64 = 0x4C55_4D41_5349_4D30;

pub const LUMAUDP2_MAGIC: u8 = 0x4C;
pub const LUMAUDP2_MSG_REG_REQ: u8 = 0x01;
pub const LUMAUDP2_MSG_REG_ACK: u8 = 0x02;
pub const LUMAUDP2_MSG_FWD_DATA: u8 = 0x03;
pub const LUMAUDP2_MSG_REBIND: u8 = 0x04;

pub const LUMAUDP2_REG_REQ_LEN: usize = 116;
pub const LUMAUDP2_REG_ACK_LEN: usize = 18;
pub const LUMAUDP2_FWD_HDR_LEN: usize = 10;
pub const LUMAUDP2_REBIND_LEN: usize = 10;

const HYSTERESIS_NS: i128 = 5_000_000; // 5ms
const UDP_RELAY_BIAS_NS: i128 = 15_000_000; // +15ms

#[inline]
pub fn canonical_socket_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V4(_) => addr,
        SocketAddr::V6(v6) => SocketAddr::new(v6.ip().to_canonical(), v6.port()),
    }
}

#[inline]
pub fn peer_short_id(id: &EndpointId) -> u64 {
    let bytes: [u8; 8] = id.as_bytes()[..8].try_into().expect("EndpointId is 32B");
    u64::from_le_bytes(bytes)
}

// ---------------------------------------------------------------------------
// LUMALAN0 (26-byte inline CustomAddr + Android android_setsocknetwork)
// ---------------------------------------------------------------------------

/// Encodes `[16B ipv6/v4-mapped][2B port BE][4B scope_id BE][4B if_hint BE]` (26B inline).
pub fn encode_lumalan0_addr(addr: SocketAddr, if_hint: u32) -> CustomAddr {
    let mut raw = [0u8; 26];
    let v6_octets = match addr.ip() {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => v6.octets(),
    };
    raw[0..16].copy_from_slice(&v6_octets);
    raw[16..18].copy_from_slice(&addr.port().to_be_bytes());
    let scope_id = match addr {
        SocketAddr::V6(v6) => v6.scope_id(),
        SocketAddr::V4(_) => 0,
    };
    raw[18..22].copy_from_slice(&scope_id.to_be_bytes());
    raw[22..26].copy_from_slice(&if_hint.to_be_bytes());
    CustomAddr::from_parts(LUMALAN0_TRANSPORT_ID, &raw)
}

pub fn decode_lumalan0_addr(addr: &CustomAddr) -> Option<(SocketAddr, u32)> {
    if addr.id() != LUMALAN0_TRANSPORT_ID || addr.data().len() != 26 {
        return None;
    }
    let d = addr.data();
    let v6_bytes: [u8; 16] = d[0..16].try_into().ok()?;
    let port = u16::from_be_bytes([d[16], d[17]]);
    let scope_id = u32::from_be_bytes([d[18], d[19], d[20], d[21]]);
    let if_hint = u32::from_be_bytes([d[22], d[23], d[24], d[25]]);
    let v6 = Ipv6Addr::from(v6_bytes);
    let ip = v6.to_canonical();
    let sa = match ip {
        IpAddr::V4(v4) => SocketAddr::V4(SocketAddrV4::new(v4, port)),
        IpAddr::V6(v6) => SocketAddr::V6(SocketAddrV6::new(v6, port, 0, scope_id)),
    };
    Some((sa, if_hint))
}

static LAN_NETWORK_HANDLE: AtomicU64 = AtomicU64::new(0);

#[inline]
pub fn current_lan_network_handle() -> u64 {
    LAN_NETWORK_HANDLE.load(Ordering::Acquire)
}

/// Sets the Android `Network.networkHandle` (`TRANSPORT_WIFI` / `TRANSPORT_ETHERNET`) used
/// exclusively by `LUMALAN0` sockets via `android_setsocknetwork(network, fd)`.
pub fn set_lan_network_handle(handle: i64) {
    let val = if handle <= 0 { 0 } else { handle as u64 };
    LAN_NETWORK_HANDLE.store(val, Ordering::Release);
}

#[cfg(target_os = "android")]
fn apply_android_setsocknetwork_fd(fd: std::os::unix::io::RawFd, net_handle: u64) -> io::Result<()> {
    type FnAndroidSetSockNetwork = unsafe extern "C" fn(u64, libc::c_int) -> libc::c_int;
    let sym = unsafe { libc::dlsym(libc::RTLD_DEFAULT, c"android_setsocknetwork".as_ptr()) };
    if sym.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "android_setsocknetwork symbol unavailable",
        ));
    }
    // SAFETY: `android_setsocknetwork(uint64_t network, int fd)` is part of Android NDK multinetwork.h (API 23+).
    let func: FnAndroidSetSockNetwork = unsafe { std::mem::transmute(sym) };
    let rc = unsafe { func(net_handle, fd) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(not(target_os = "android"))]
fn apply_android_setsocknetwork_socket(_sock: &tokio::net::UdpSocket, _net_handle: u64) {}

#[cfg(target_os = "android")]
fn apply_android_setsocknetwork_socket(sock: &tokio::net::UdpSocket, net_handle: u64) {
    use std::os::unix::io::AsRawFd;
    if let Err(err) = apply_android_setsocknetwork_fd(sock.as_raw_fd(), net_handle) {
        tracing::warn!(net_handle, %err, "android_setsocknetwork failed on LUMALAN0 socket");
    }
}

#[inline]
fn send_target_addr(is_v6: bool, canonical_dst: SocketAddr) -> SocketAddr {
    if !is_v6 {
        return canonical_dst;
    }
    match canonical_dst {
        SocketAddr::V4(v4) => {
            SocketAddr::V6(SocketAddrV6::new(v4.ip().to_ipv6_mapped(), v4.port(), 0, 0))
        }
        SocketAddr::V6(_) => canonical_dst,
    }
}

fn bind_nonblocking_udp(
    loopback_only: bool,
    lan_handle: u64,
) -> io::Result<(Arc<tokio::net::UdpSocket>, SocketAddr, bool)> {
    let (sock, is_v6) = if loopback_only {
        (
            socket2::Socket::new(
                socket2::Domain::IPV4,
                socket2::Type::DGRAM,
                Some(socket2::Protocol::UDP),
            )?,
            false,
        )
    } else {
        match socket2::Socket::new(
            socket2::Domain::IPV6,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        ) {
            Ok(s) => (s, true),
            Err(_) => (
                socket2::Socket::new(
                    socket2::Domain::IPV4,
                    socket2::Type::DGRAM,
                    Some(socket2::Protocol::UDP),
                )?,
                false,
            ),
        }
    };
    if is_v6 {
        let _ = sock.set_only_v6(false);
    }
    sock.set_nonblocking(true)?;
    let bind_addr: SocketAddr = if loopback_only {
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
    } else if is_v6 {
        SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0))
    } else {
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
    };
    sock.bind(&bind_addr.into())?;
    let std_sock: std::net::UdpSocket = sock.into();
    let tokio_sock = tokio::net::UdpSocket::from_std(std_sock)?;
    if lan_handle > 0 {
        apply_android_setsocknetwork_socket(&tokio_sock, lan_handle);
    }
    let local_sa = canonical_socket_addr(tokio_sock.local_addr()?);
    Ok((Arc::new(tokio_sock), local_sa, is_v6))
}

#[derive(Debug)]
struct LanSocketState {
    socket: RwLock<(Arc<tokio::net::UdpSocket>, bool, u64)>,
    local_addrs: Watchable<Vec<CustomAddr>>,
    recv_waker: Mutex<Option<std::task::Waker>>,
    loopback_only: bool,
}

impl LanSocketState {
    fn sync_handle_if_needed(&self) {
        let desired = current_lan_network_handle();
        let current = self.socket.read().unwrap_or_else(|e| e.into_inner()).2;
        if desired == current {
            return;
        }
        let sock = Arc::clone(&self.socket.read().unwrap_or_else(|e| e.into_inner()).0);
        apply_android_setsocknetwork_socket(&sock, desired);
        self.socket.write().unwrap_or_else(|e| e.into_inner()).2 = desired;
    }

    fn current_socket(&self) -> (Arc<tokio::net::UdpSocket>, bool) {
        self.sync_handle_if_needed();
        let guard = self.socket.read().unwrap_or_else(|e| e.into_inner());
        (Arc::clone(&guard.0), guard.1)
    }

    fn rebind(&self) -> io::Result<()> {
        let desired = current_lan_network_handle();
        let (new_sock, local_sa, is_v6) = bind_nonblocking_udp(self.loopback_only, desired)?;
        *self.socket.write().unwrap_or_else(|e| e.into_inner()) = (new_sock, is_v6, desired);
        let _ = self
            .local_addrs
            .set(vec![encode_lumalan0_addr(local_sa, desired as u32)]);
        if let Some(waker) = self
            .recv_waker
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            waker.wake();
        }
        Ok(())
    }
}

/// Dedicated `LUMALAN0` custom transport that binds directly to the Wi-Fi / Ethernet interface
/// (via `android_setsocknetwork` on Android without `bindProcessToNetwork`) so LAN frames
/// bypass cellular default routes cleanly.
#[derive(Debug, Clone)]
pub struct LumaLanTransport {
    loopback_only: bool,
    state: Arc<Mutex<Option<Arc<LanSocketState>>>>,
}

impl LumaLanTransport {
    #[must_use]
    pub fn new(loopback_only: bool) -> Self {
        Self {
            loopback_only,
            state: Arc::new(Mutex::new(None)),
        }
    }

    pub fn notify_network_change(&self) {
        if let Some(st) = self.state.lock().unwrap_or_else(|e| e.into_inner()).as_ref()
            && let Err(err) = st.rebind()
        {
            tracing::warn!(%err, "LUMALAN0 socket rebind failed");
        }
    }
}

impl CustomTransport for LumaLanTransport {
    fn bind(&self) -> io::Result<Box<dyn CustomEndpoint>> {
        let handle = current_lan_network_handle();
        let (sock, local_sa, is_v6) = bind_nonblocking_udp(self.loopback_only, handle)?;
        let custom_local = encode_lumalan0_addr(local_sa, handle as u32);
        let state = Arc::new(LanSocketState {
            socket: RwLock::new((sock, is_v6, handle)),
            local_addrs: Watchable::new(vec![custom_local]),
            recv_waker: Mutex::new(None),
            loopback_only: self.loopback_only,
        });
        *self.state.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::clone(&state));
        Ok(Box::new(LumaLanEndpoint { state }))
    }
}

#[derive(Debug)]
struct LumaLanEndpoint {
    state: Arc<LanSocketState>,
}

impl CustomEndpoint for LumaLanEndpoint {
    fn watch_local_addrs(&self) -> n0_watcher::Direct<Vec<CustomAddr>> {
        self.state.local_addrs.watch()
    }

    fn create_sender(&self) -> Arc<dyn CustomSender> {
        Arc::new(LumaLanSender {
            state: Arc::clone(&self.state),
        })
    }

    fn poll_recv(
        &mut self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        metas: &mut [noq_udp::RecvMeta],
        recv_infos: &mut [RecvInfo],
    ) -> Poll<io::Result<usize>> {
        // Register the recv waker BEFORE sampling `current_socket` so a concurrent `rebind()` can
        // never slip between socket acquisition and `Poll::Pending` without waking us.
        *self
            .state
            .recv_waker
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(cx.waker().clone());
        let (sock, _) = self.state.current_socket();
        let local_custom = self.state.local_addrs.get().into_iter().next();
        let mut count = 0usize;
        while count < bufs.len() {
            match sock.try_recv_from(&mut bufs[count]) {
                Ok((n, from_sa)) => {
                    let remote_sa = canonical_socket_addr(from_sa);
                    metas[count].len = n;
                    metas[count].stride = n;
                    recv_infos[count] =
                        RecvInfo::new(encode_lumalan0_addr(remote_sa, 0), local_custom.clone());
                    count += 1;
                }
                Err(e) if e.kind() == io::ErrorKind::ConnectionReset => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if count > 0 {
                        return Poll::Ready(Ok(count));
                    }
                    match sock.poll_recv_ready(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Ok(())) => continue,
                        Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    }
                }
                Err(err) => {
                    if count > 0 {
                        return Poll::Ready(Ok(count));
                    }
                    return Poll::Ready(Err(err));
                }
            }
        }
        Poll::Ready(Ok(count))
    }
}

#[derive(Debug)]
struct LumaLanSender {
    state: Arc<LanSocketState>,
}

impl LumaLanSender {
    fn poll_send_chunks(
        &self,
        cx: &mut Context,
        dst: &CustomAddr,
        contents: &[u8],
        segment_size: Option<usize>,
    ) -> Poll<io::Result<()>> {
        let Some((dst_sa, _)) = decode_lumalan0_addr(dst) else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid LUMALAN0 address",
            )));
        };
        let (sock, is_v6) = self.state.current_socket();
        let dst_sa = send_target_addr(is_v6, canonical_socket_addr(dst_sa));
        let seg_size = segment_size.unwrap_or(contents.len()).max(1);
        for chunk in contents.chunks(seg_size) {
            loop {
                match sock.try_send_to(chunk, dst_sa) {
                    Ok(_) => break,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        match sock.poll_send_ready(cx) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Ok(())) => continue,
                            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                        }
                    }
                    Err(err) => return Poll::Ready(Err(err)),
                }
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl CustomSender for LumaLanSender {
    fn is_valid_send_addr(&self, addr: &CustomAddr) -> bool {
        decode_lumalan0_addr(addr).is_some()
    }

    fn poll_send(
        &self,
        cx: &mut Context,
        dst: &CustomAddr,
        _src: Option<&CustomAddr>,
        transmit: &Transmit<'_>,
    ) -> Poll<io::Result<()>> {
        self.poll_send_chunks(cx, dst, transmit.contents, transmit.segment_size)
    }
}

// ---------------------------------------------------------------------------
// LUMAUDP2 Stateless Authenticated UDP Relay Wire Codec & CustomTransport
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LumaUdp2RegReq {
    pub flags: u16,
    pub client_pubkey: EndpointId,
    pub nonce_ms: u64,
    pub client_tag: u64,
}

/// Encodes and Ed25519-signs a 116-byte `0x01 RegReq` packet.
pub fn encode_lumaudp2_reg_req(
    secret_key: &SecretKey,
    nonce_ms: u64,
    client_tag: u64,
    flags: u16,
) -> [u8; LUMAUDP2_REG_REQ_LEN] {
    let mut pkt = [0u8; LUMAUDP2_REG_REQ_LEN];
    pkt[0] = LUMAUDP2_MAGIC;
    pkt[1] = LUMAUDP2_MSG_REG_REQ;
    pkt[2..4].copy_from_slice(&flags.to_le_bytes());
    pkt[4..36].copy_from_slice(secret_key.public().as_bytes());
    pkt[36..44].copy_from_slice(&nonce_ms.to_le_bytes());
    pkt[44..52].copy_from_slice(&client_tag.to_le_bytes());
    let sig = secret_key.sign(&pkt[0..52]);
    pkt[52..116].copy_from_slice(&sig.to_bytes());
    pkt
}

/// Decodes and cryptographically verifies a 116-byte `0x01 RegReq` packet.
pub fn decode_lumaudp2_reg_req(pkt: &[u8]) -> Result<LumaUdp2RegReq, String> {
    if pkt.len() != LUMAUDP2_REG_REQ_LEN || pkt[0] != LUMAUDP2_MAGIC || pkt[1] != LUMAUDP2_MSG_REG_REQ
    {
        return Err("invalid LUMAUDP2 RegReq framing".to_string());
    }
    let flags = u16::from_le_bytes([pkt[2], pkt[3]]);
    let pk_bytes: [u8; 32] = pkt[4..36].try_into().expect("32B");
    let client_pubkey =
        EndpointId::from_bytes(&pk_bytes).map_err(|e| format!("invalid client pubkey: {e}"))?;
    let nonce_ms = u64::from_le_bytes(pkt[36..44].try_into().expect("8B"));
    let client_tag = u64::from_le_bytes(pkt[44..52].try_into().expect("8B"));
    let sig_bytes: [u8; 64] = pkt[52..116].try_into().expect("64B");
    let sig = Signature::from_bytes(&sig_bytes);
    client_pubkey
        .verify(&pkt[0..52], &sig)
        .map_err(|e| format!("RegReq signature invalid: {e}"))?;
    Ok(LumaUdp2RegReq {
        flags,
        client_pubkey,
        nonce_ms,
        client_tag,
    })
}

pub fn encode_lumaudp2_reg_ack(conn_tag: u64, echo_nonce_ms: u64) -> [u8; LUMAUDP2_REG_ACK_LEN] {
    let mut pkt = [0u8; LUMAUDP2_REG_ACK_LEN];
    pkt[0] = LUMAUDP2_MAGIC;
    pkt[1] = LUMAUDP2_MSG_REG_ACK;
    pkt[2..10].copy_from_slice(&conn_tag.to_le_bytes());
    pkt[10..18].copy_from_slice(&echo_nonce_ms.to_le_bytes());
    pkt
}

pub fn decode_lumaudp2_reg_ack(pkt: &[u8]) -> Option<(u64, u64)> {
    if pkt.len() != LUMAUDP2_REG_ACK_LEN || pkt[0] != LUMAUDP2_MAGIC || pkt[1] != LUMAUDP2_MSG_REG_ACK
    {
        return None;
    }
    let conn_tag = u64::from_le_bytes(pkt[2..10].try_into().ok()?);
    let echo_nonce_ms = u64::from_le_bytes(pkt[10..18].try_into().ok()?);
    Some((conn_tag, echo_nonce_ms))
}

pub fn encode_lumaudp2_rebind(conn_tag: u64) -> [u8; LUMAUDP2_REBIND_LEN] {
    let mut pkt = [0u8; LUMAUDP2_REBIND_LEN];
    pkt[0] = LUMAUDP2_MAGIC;
    pkt[1] = LUMAUDP2_MSG_REBIND;
    pkt[2..10].copy_from_slice(&conn_tag.to_le_bytes());
    pkt
}

pub fn decode_lumaudp2_rebind(pkt: &[u8]) -> Option<u64> {
    if pkt.len() != LUMAUDP2_REBIND_LEN || pkt[0] != LUMAUDP2_MAGIC || pkt[1] != LUMAUDP2_MSG_REBIND
    {
        return None;
    }
    let conn_tag = u64::from_le_bytes(pkt[2..10].try_into().ok()?);
    Some(conn_tag)
}

/// Encodes a 26-byte inline `LUMAUDP2` `CustomAddr`: `[16B relay_ip][2B relay_port BE][8B peer_short_id LE]`.
pub fn encode_lumaudp2_addr(relay_addr: SocketAddr, peer_short_id: u64) -> CustomAddr {
    let relay_addr = canonical_socket_addr(relay_addr);
    let mut raw = [0u8; 26];
    let v6_octets = match relay_addr.ip() {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => v6.octets(),
    };
    raw[0..16].copy_from_slice(&v6_octets);
    raw[16..18].copy_from_slice(&relay_addr.port().to_be_bytes());
    raw[18..26].copy_from_slice(&peer_short_id.to_le_bytes());
    CustomAddr::from_parts(LUMAUDP2_TRANSPORT_ID, &raw)
}

pub fn decode_lumaudp2_addr(addr: &CustomAddr) -> Option<(SocketAddr, u64)> {
    if addr.id() != LUMAUDP2_TRANSPORT_ID || addr.data().len() != 26 {
        return None;
    }
    let d = addr.data();
    let v6_bytes: [u8; 16] = d[0..16].try_into().ok()?;
    let port = u16::from_be_bytes([d[16], d[17]]);
    let peer_short_id = u64::from_le_bytes(d[18..26].try_into().ok()?);
    let ip = Ipv6Addr::from(v6_bytes).to_canonical();
    Some((SocketAddr::new(ip, port), peer_short_id))
}

#[derive(Debug)]
struct UdpRelayInner {
    secret_key: SecretKey,
    relay_addr: RwLock<Option<SocketAddr>>,
    socket: RwLock<Option<(Arc<tokio::net::UdpSocket>, bool)>>,
    local_addrs: Watchable<Vec<CustomAddr>>,
    conn_tag: AtomicU64,
    last_nonce_ms: AtomicU64,
    last_ping_sent_nonce: AtomicU64,
    last_ping_sent_mono_us: AtomicU64,
    rtt_us: AtomicU64,
    connected: AtomicBool,
    loopback_only: bool,
}

impl UdpRelayInner {
    fn next_nonce_ms(&self) -> u64 {
        let now_ms = (clock_utc_us() / 1_000).max(1) as u64;
        loop {
            let prev = self.last_nonce_ms.load(Ordering::Acquire);
            let next = now_ms.max(prev.saturating_add(1));
            if self
                .last_nonce_ms
                .compare_exchange(prev, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return next;
            }
        }
    }

    fn send_register_now(&self) {
        let Some(relay_sa) = *self.relay_addr.read().unwrap_or_else(|e| e.into_inner()) else {
            return;
        };
        let Some((sock, is_v6)) = self
            .socket
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        else {
            return;
        };
        let nonce_ms = self.next_nonce_ms();
        let client_tag = peer_short_id(&self.secret_key.public());
        let pkt = encode_lumaudp2_reg_req(&self.secret_key, nonce_ms, client_tag, 0);
        self.last_ping_sent_nonce.store(nonce_ms, Ordering::Release);
        self.last_ping_sent_mono_us
            .store(clock_mono_us().max(0) as u64, Ordering::Release);
        if let Err(err) =
            sock.try_send_to(&pkt, send_target_addr(is_v6, canonical_socket_addr(relay_sa)))
            && err.kind() != io::ErrorKind::WouldBlock
        {
            tracing::warn!(%err, "LUMAUDP2 send_register_now try_send_to failed");
        }
    }

    fn send_rebind_now(&self) {
        let tag = self.conn_tag.load(Ordering::Acquire);
        if tag == 0 {
            self.send_register_now();
            return;
        }
        let Some(relay_sa) = *self.relay_addr.read().unwrap_or_else(|e| e.into_inner()) else {
            return;
        };
        let Some((sock, is_v6)) = self
            .socket
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        else {
            return;
        };
        let pkt = encode_lumaudp2_rebind(tag);
        if let Err(err) =
            sock.try_send_to(&pkt, send_target_addr(is_v6, canonical_socket_addr(relay_sa)))
            && err.kind() != io::ErrorKind::WouldBlock
        {
            tracing::warn!(%err, "LUMAUDP2 send_rebind_now try_send_to failed");
        }
        // Also send a fresh signed RegReq so RTT and session TTL refresh deterministically.
        self.send_register_now();
    }
}

/// Stateless authenticated `LUMAUDP2` UDP relay client transport registered on `iroh::Endpoint`.
#[derive(Debug, Clone)]
pub struct LumaUdpRelayTransport {
    inner: Arc<UdpRelayInner>,
}

impl LumaUdpRelayTransport {
    #[must_use]
    pub fn new(
        secret_key: SecretKey,
        relay_addr: Option<SocketAddr>,
        loopback_only: bool,
    ) -> Self {
        let relay_addr = relay_addr.map(canonical_socket_addr);
        let initial_addrs = relay_addr
            .map(|sa| vec![encode_lumaudp2_addr(sa, peer_short_id(&secret_key.public()))])
            .unwrap_or_default();
        Self {
            inner: Arc::new(UdpRelayInner {
                secret_key,
                relay_addr: RwLock::new(relay_addr),
                socket: RwLock::new(None),
                local_addrs: Watchable::new(initial_addrs),
                conn_tag: AtomicU64::new(0),
                last_nonce_ms: AtomicU64::new(0),
                last_ping_sent_nonce: AtomicU64::new(0),
                last_ping_sent_mono_us: AtomicU64::new(0),
                rtt_us: AtomicU64::new(0),
                connected: AtomicBool::new(false),
                loopback_only,
            }),
        }
    }

    pub fn set_relay_addr(&self, relay_addr: Option<SocketAddr>) {
        let canon = relay_addr.map(canonical_socket_addr);
        *self
            .inner
            .relay_addr
            .write()
            .unwrap_or_else(|e| e.into_inner()) = canon;
        self.inner.conn_tag.store(0, Ordering::Release);
        self.inner.connected.store(false, Ordering::Release);
        self.inner.rtt_us.store(0, Ordering::Release);
        let next_addrs = canon
            .map(|sa| {
                vec![encode_lumaudp2_addr(
                    sa,
                    peer_short_id(&self.inner.secret_key.public()),
                )]
            })
            .unwrap_or_default();
        let _ = self.inner.local_addrs.set(next_addrs);
        if canon.is_some() {
            self.inner.send_register_now();
        }
    }

    pub fn relay_addr(&self) -> Option<SocketAddr> {
        *self
            .inner
            .relay_addr
            .read()
            .unwrap_or_else(|e| e.into_inner())
    }

    pub fn refresh_registration(&self) {
        self.inner.send_register_now();
    }

    pub fn notify_network_change(&self) {
        self.inner.send_rebind_now();
    }

    #[must_use]
    pub fn is_connected(&self) -> bool {
        self.inner.connected.load(Ordering::Acquire) && self.relay_addr().is_some()
    }

    #[must_use]
    pub fn rtt_ms(&self) -> Option<u32> {
        if !self.is_connected() {
            return None;
        }
        let us = self.inner.rtt_us.load(Ordering::Acquire);
        (us > 0).then_some(((us + 500) / 1_000) as u32)
    }

    #[must_use]
    pub fn rtt_us(&self) -> u64 {
        if !self.is_connected() {
            return 0;
        }
        self.inner.rtt_us.load(Ordering::Acquire)
    }
}

impl CustomTransport for LumaUdpRelayTransport {
    fn bind(&self) -> io::Result<Box<dyn CustomEndpoint>> {
        let (sock, _, is_v6) = bind_nonblocking_udp(self.inner.loopback_only, 0)?;
        *self.inner.socket.write().unwrap_or_else(|e| e.into_inner()) = Some((sock, is_v6));
        self.inner.send_register_now();
        Ok(Box::new(LumaUdpRelayEndpoint {
            inner: Arc::clone(&self.inner),
            scratch: vec![0u8; 4096],
        }))
    }
}

#[derive(Debug)]
struct LumaUdpRelayEndpoint {
    inner: Arc<UdpRelayInner>,
    scratch: Vec<u8>,
}

impl CustomEndpoint for LumaUdpRelayEndpoint {
    fn watch_local_addrs(&self) -> n0_watcher::Direct<Vec<CustomAddr>> {
        self.inner.local_addrs.watch()
    }

    fn create_sender(&self) -> Arc<dyn CustomSender> {
        Arc::new(LumaUdpRelaySender {
            inner: Arc::clone(&self.inner),
        })
    }

    fn poll_recv(
        &mut self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        metas: &mut [noq_udp::RecvMeta],
        recv_infos: &mut [RecvInfo],
    ) -> Poll<io::Result<usize>> {
        let Some((sock, _)) = self
            .inner
            .socket
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        else {
            return Poll::Pending;
        };
        let local_custom = self.inner.local_addrs.get().into_iter().next();
        let mut count = 0usize;
        while count < bufs.len() {
            match sock.try_recv_from(&mut self.scratch) {
                Ok((n, from_sa)) => {
                    let from_sa = canonical_socket_addr(from_sa);
                    let pkt = &self.scratch[..n];
                    if n >= 2 && pkt[0] == LUMAUDP2_MAGIC {
                        match pkt[1] {
                            LUMAUDP2_MSG_REG_ACK => {
                                if let Some((tag, echo_nonce)) = decode_lumaudp2_reg_ack(pkt) {
                                    self.inner.conn_tag.store(tag, Ordering::Release);
                                    self.inner.connected.store(true, Ordering::Release);
                                    if self.inner.last_ping_sent_nonce.load(Ordering::Acquire)
                                        == echo_nonce
                                    {
                                        let now_us = clock_mono_us().max(0) as u64;
                                        let sent_us = self
                                            .inner
                                            .last_ping_sent_mono_us
                                            .load(Ordering::Acquire);
                                        if now_us >= sent_us {
                                            self.inner.rtt_us.store(
                                                (now_us - sent_us).max(1),
                                                Ordering::Release,
                                            );
                                        }
                                    }
                                }
                            }
                            LUMAUDP2_MSG_FWD_DATA if n > LUMAUDP2_FWD_HDR_LEN => {
                                let src_short_id =
                                    u64::from_le_bytes(pkt[2..10].try_into().expect("8B"));
                                let payload = &pkt[LUMAUDP2_FWD_HDR_LEN..n];
                                if payload.len() <= bufs[count].len() {
                                    bufs[count][..payload.len()].copy_from_slice(payload);
                                    metas[count].len = payload.len();
                                    metas[count].stride = payload.len();
                                    recv_infos[count] = RecvInfo::new(
                                        encode_lumaudp2_addr(from_sa, src_short_id),
                                        local_custom.clone(),
                                    );
                                    count += 1;
                                }
                            }
                            _ => {}
                        }
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::ConnectionReset => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if count > 0 {
                        return Poll::Ready(Ok(count));
                    }
                    match sock.poll_recv_ready(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Ok(())) => continue,
                        Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    }
                }
                Err(err) => {
                    if count > 0 {
                        return Poll::Ready(Ok(count));
                    }
                    return Poll::Ready(Err(err));
                }
            }
        }
        Poll::Ready(Ok(count))
    }
}

#[derive(Debug)]
struct LumaUdpRelaySender {
    inner: Arc<UdpRelayInner>,
}

impl LumaUdpRelaySender {
    fn poll_send_chunks(
        &self,
        cx: &mut Context,
        dst: &CustomAddr,
        contents: &[u8],
        segment_size: Option<usize>,
    ) -> Poll<io::Result<()>> {
        let Some((relay_sa, dst_short_id)) = decode_lumaudp2_addr(dst) else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid LUMAUDP2 address",
            )));
        };
        let Some((sock, is_v6)) = self
            .inner
            .socket
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        else {
            return Poll::Ready(Err(io::Error::other("LUMAUDP2 socket not bound")));
        };
        let relay_sa = send_target_addr(is_v6, canonical_socket_addr(relay_sa));
        let seg_size = segment_size.unwrap_or(contents.len()).max(1);
        let mut pkt = Vec::with_capacity(LUMAUDP2_FWD_HDR_LEN + seg_size);
        for chunk in contents.chunks(seg_size) {
            pkt.clear();
            pkt.push(LUMAUDP2_MAGIC);
            pkt.push(LUMAUDP2_MSG_FWD_DATA);
            pkt.extend_from_slice(&dst_short_id.to_le_bytes());
            pkt.extend_from_slice(chunk);
            loop {
                match sock.try_send_to(&pkt, relay_sa) {
                    Ok(_) => break,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        match sock.poll_send_ready(cx) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Ok(())) => continue,
                            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                        }
                    }
                    Err(err) => return Poll::Ready(Err(err)),
                }
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl CustomSender for LumaUdpRelaySender {
    fn is_valid_send_addr(&self, addr: &CustomAddr) -> bool {
        decode_lumaudp2_addr(addr).is_some()
    }

    fn poll_send(
        &self,
        cx: &mut Context,
        dst: &CustomAddr,
        _src: Option<&CustomAddr>,
        transmit: &Transmit<'_>,
    ) -> Poll<io::Result<()>> {
        self.poll_send_chunks(cx, dst, transmit.contents, transmit.segment_size)
    }
}

// ---------------------------------------------------------------------------
// LumaPathSelector (Biased RTT + 5ms Hysteresis + ForceRelay)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum PathTier {
    Primary = 0,
    Backup = 1,
}

/// Stateless biased-RTT + 5ms hysteresis `PathSelector` implementing LTP v2 path policy:
/// - `Ip` / `LUMALAN0` / `SIM_TRANSPORT_ID`: Primary (`+0ms` bias), suppressed under `ForceRelay`
/// - `LUMAUDP2`: Primary (`+15ms` bias)
/// - `Relay` (`:3340`): Backup (used only when no Primary path is available)
#[derive(Debug, Clone)]
pub struct LumaPathSelector {
    routing_mode: Arc<AtomicU8>,
}

impl Default for LumaPathSelector {
    fn default() -> Self {
        Self::new(LumaRoutingMode::Auto)
    }
}

impl LumaPathSelector {
    #[must_use]
    pub fn new(mode: LumaRoutingMode) -> Self {
        Self {
            routing_mode: Arc::new(AtomicU8::new(Self::encode_mode(mode))),
        }
    }

    #[inline]
    fn encode_mode(mode: LumaRoutingMode) -> u8 {
        match mode {
            LumaRoutingMode::Auto => 0,
            LumaRoutingMode::ForceRelay => 1,
        }
    }

    #[inline]
    pub fn set_routing_mode(&self, mode: LumaRoutingMode) {
        self.routing_mode
            .store(Self::encode_mode(mode), Ordering::Release);
    }

    #[inline]
    #[must_use]
    pub fn routing_mode(&self) -> LumaRoutingMode {
        if self.routing_mode.load(Ordering::Acquire) == 1 {
            LumaRoutingMode::ForceRelay
        } else {
            LumaRoutingMode::Auto
        }
    }

    fn classify_kind(kind: AddrKind, force_relay: bool) -> Option<(PathTier, i128)> {
        match kind {
            AddrKind::IpV4 | AddrKind::IpV6 => (!force_relay).then_some((PathTier::Primary, 0)),
            AddrKind::Custom(id) if id == LUMALAN0_TRANSPORT_ID || id == SIM_TRANSPORT_ID => {
                (!force_relay).then_some((PathTier::Primary, 0))
            }
            AddrKind::Custom(id) if id == LUMAUDP2_TRANSPORT_ID => {
                Some((PathTier::Primary, UDP_RELAY_BIAS_NS))
            }
            AddrKind::Custom(_) => (!force_relay).then_some((PathTier::Primary, 0)),
            AddrKind::Relay => Some((PathTier::Backup, 0)),
        }
    }

    fn sort_key_kind(kind: AddrKind, rtt: Duration, force_relay: bool) -> Option<(PathTier, i128)> {
        let (tier, bias_ns) = Self::classify_kind(kind, force_relay)?;
        let biased = (rtt.as_nanos() as i128).saturating_add(bias_ns);
        Some((tier, biased))
    }

    pub(crate) fn select_candidate<T>(
        candidates: impl IntoIterator<Item = (T, bool, AddrKind, Duration)>,
        routing_mode: LumaRoutingMode,
    ) -> Option<T> {
        let force_relay = routing_mode == LumaRoutingMode::ForceRelay;
        let mut best: Option<(T, (PathTier, i128))> = None;
        let mut current_key: Option<(PathTier, i128)> = None;

        for (item, is_current, kind, rtt) in candidates {
            let Some(key) = Self::sort_key_kind(kind, rtt, force_relay) else {
                continue;
            };
            if is_current && current_key.is_none_or(|c| key < c) {
                current_key = Some(key);
            }
            if best.as_ref().is_none_or(|(_, b)| key < *b) {
                best = Some((item, key));
            }
        }

        let (best_item, (best_tier, best_biased)) = best?;
        let Some((current_tier, current_biased)) = current_key else {
            return Some(best_item);
        };

        if current_tier != best_tier || best_biased + HYSTERESIS_NS < current_biased {
            Some(best_item)
        } else {
            None
        }
    }
}

impl PathSelector for LumaPathSelector {
    fn select(&self, ctx: &PathSelectionContext<'_>) -> PathSelection {
        let mut selection = PathSelection::none();
        let current = ctx.current();
        let picked = Self::select_candidate(
            ctx.paths().filter_map(|psd| {
                let (is_current, kind, rtt) = {
                    let np = psd.network_path();
                    let stats = psd.stats()?;
                    (Some(np) == current, np.addr_kind(), stats.rtt)
                };
                Some((psd, is_current, kind, rtt))
            }),
            self.routing_mode(),
        );
        if let Some(best_psd) = picked {
            selection.set(&best_psd);
        }
        selection
    }
}

// ---------------------------------------------------------------------------
// SimImpairedTransport (in-process packet-loss, bandwidth & RTT simulator)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct SimImpairmentConfig {
    pub drop_rate: f64,
    pub bandwidth_bps: u64,
    pub one_way_delay: Duration,
    pub jitter: Duration,
    pub max_queue_delay: Duration,
    pub enabled: bool,
}

impl Default for SimImpairmentConfig {
    fn default() -> Self {
        Self {
            drop_rate: 0.0,
            bandwidth_bps: 0,
            one_way_delay: Duration::ZERO,
            jitter: Duration::ZERO,
            max_queue_delay: Duration::from_millis(400),
            enabled: true,
        }
    }
}

#[derive(Debug)]
struct SimPacket {
    from: CustomAddr,
    data: Bytes,
}

#[derive(Debug)]
struct SimLinkState {
    config: SimImpairmentConfig,
    prng: u64,
    pacer_cursor: Instant,
}

impl SimLinkState {
    fn next_rand_f64(&mut self) -> f64 {
        let mut x = self.prng;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.prng = x.max(1);
        (x as f64) / (u64::MAX as f64)
    }
}

#[derive(Debug, Clone)]
struct SimEndpointEntry {
    tx: mpsc::UnboundedSender<SimPacket>,
}

#[derive(Debug, Clone)]
pub struct SimImpairedNetwork {
    peers: Arc<Mutex<HashMap<EndpointId, SimEndpointEntry>>>,
    impairment: Arc<Mutex<SimLinkState>>,
    rt: tokio::runtime::Handle,
}

impl SimImpairedNetwork {
    pub fn new(config: SimImpairmentConfig) -> Self {
        Self {
            peers: Arc::new(Mutex::new(HashMap::new())),
            impairment: Arc::new(Mutex::new(SimLinkState {
                config,
                prng: 0x9E37_79B9_7F4A_7C15,
                pacer_cursor: Instant::now(),
            })),
            rt: tokio::runtime::Handle::current(),
        }
    }

    pub fn set_impairment(&self, config: SimImpairmentConfig) {
        let mut st = self.impairment.lock().unwrap_or_else(|e| e.into_inner());
        st.config = config;
        st.pacer_cursor = Instant::now();
    }

    pub fn create_transport(&self, id: EndpointId) -> Arc<SimImpairedTransport> {
        let (tx, rx) = mpsc::unbounded_channel();
        self.peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, SimEndpointEntry { tx });
        Arc::new(SimImpairedTransport {
            id,
            local_addrs: Watchable::new(vec![encode_sim_addr(id)]),
            rx: Arc::new(Mutex::new(Some(rx))),
            network: self.clone(),
        })
    }
}

#[must_use]
pub fn encode_sim_addr(id: EndpointId) -> CustomAddr {
    CustomAddr::from_parts(SIM_TRANSPORT_ID, &id.as_bytes()[..26])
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
        let mut count = 0usize;
        while count < bufs.len() {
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
                        metas[count].len = pkt.data.len();
                        metas[count].stride = pkt.data.len();
                        recv_infos[count] = RecvInfo::new(pkt.from, Some(encode_sim_addr(self.id)));
                        count += 1;
                    }
                }
            }
        }
        Poll::Ready(Ok(count))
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
        let target_tx = {
            let peers = self.network.peers.lock().unwrap_or_else(|e| e.into_inner());
            peers
                .iter()
                .find(|(eid, _)| eid.as_bytes()[..26] == *dst.data())
                .map(|(_, entry)| entry.tx.clone())
        };
        let Some(tx) = target_tx else {
            return Poll::Ready(Ok(()));
        };
        let seg_size = transmit
            .segment_size
            .unwrap_or(transmit.contents.len())
            .max(1);
        let from_addr = encode_sim_addr(self.id);
        let now = Instant::now();

        for chunk in transmit.contents.chunks(seg_size) {
            let deliver_at = {
                let mut st = self
                    .network
                    .impairment
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if !st.config.enabled {
                    None
                } else {
                    if st.config.drop_rate > 0.0 && st.next_rand_f64() < st.config.drop_rate {
                        continue;
                    }
                    let ser_delay = if st.config.bandwidth_bps > 0 {
                        let bits = (chunk.len() as f64) * 8.0;
                        Duration::from_secs_f64(bits / (st.config.bandwidth_bps as f64))
                    } else {
                        Duration::ZERO
                    };
                    let start = st.pacer_cursor.max(now);
                    let finish = start + ser_delay;
                    if st.config.max_queue_delay > Duration::ZERO
                        && finish.saturating_duration_since(now) > st.config.max_queue_delay
                    {
                        // Tail drop when simulated bottleneck buffer overflows.
                        continue;
                    }
                    st.pacer_cursor = finish;
                    let jitter_extra = if !st.config.jitter.is_zero() {
                        Duration::from_secs_f64(
                            st.config.jitter.as_secs_f64() * st.next_rand_f64(),
                        )
                    } else {
                        Duration::ZERO
                    };
                    let deliver = finish + st.config.one_way_delay + jitter_extra;
                    (deliver > now).then_some(deliver)
                }
            };

            let pkt = SimPacket {
                from: from_addr.clone(),
                data: Bytes::copy_from_slice(chunk),
            };
            if let Some(when) = deliver_at {
                let tx_clone = tx.clone();
                self.network.rt.spawn(async move {
                    tokio::time::sleep_until(tokio::time::Instant::from_std(when)).await;
                    let _ = tx_clone.send(pkt);
                });
            } else {
                let _ = tx.send(pkt);
            }
        }
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_selector_bias_hysteresis_backup_and_force_relay() {
        let ms = |v: u64| Duration::from_millis(v);

        // 1. Ip/LUMALAN0 (+0ms) vs LUMAUDP2 (+15ms): LAN at 10ms beats UDP2 at 5ms (biased 20ms)
        let picked = LumaPathSelector::select_candidate(
            [
                ("udp2", true, AddrKind::Custom(LUMAUDP2_TRANSPORT_ID), ms(5)),
                ("lan", false, AddrKind::Custom(LUMALAN0_TRANSPORT_ID), ms(10)),
            ],
            LumaRoutingMode::Auto,
        );
        assert_eq!(picked, Some("lan"));

        // UDP2 at 2ms (biased 17ms) beats IpV4 at 25ms (17 + 5 < 25)
        let picked = LumaPathSelector::select_candidate(
            [
                ("ip", true, AddrKind::IpV4, ms(25)),
                ("udp2", false, AddrKind::Custom(LUMAUDP2_TRANSPORT_ID), ms(2)),
            ],
            LumaRoutingMode::Auto,
        );
        assert_eq!(picked, Some("udp2"));

        // 2. 5ms hysteresis prevents ping-pong when candidate only improves by <=5ms
        let no_switch = LumaPathSelector::select_candidate(
            [
                ("ip_cur", true, AddrKind::IpV4, ms(14)),
                ("lan_cand", false, AddrKind::Custom(LUMALAN0_TRANSPORT_ID), ms(10)),
            ],
            LumaRoutingMode::Auto,
        );
        assert_eq!(no_switch, None);
        let switch = LumaPathSelector::select_candidate(
            [
                ("ip_cur", true, AddrKind::IpV4, ms(16)),
                ("lan_cand", false, AddrKind::Custom(LUMALAN0_TRANSPORT_ID), ms(10)),
            ],
            LumaRoutingMode::Auto,
        );
        assert_eq!(switch, Some("lan_cand"));

        // 3. Relay (:3340) is Backup-only: Primary at 80ms still beats Relay at 1ms
        let keep_primary = LumaPathSelector::select_candidate(
            [
                ("relay", true, AddrKind::Relay, ms(1)),
                ("udp2", false, AddrKind::Custom(LUMAUDP2_TRANSPORT_ID), ms(80)),
            ],
            LumaRoutingMode::Auto,
        );
        assert_eq!(keep_primary, Some("udp2"));

        // Relay used only when no primary exists
        let fallback_relay = LumaPathSelector::select_candidate(
            [("relay", false, AddrKind::Relay, ms(25))],
            LumaRoutingMode::Auto,
        );
        assert_eq!(fallback_relay, Some("relay"));

        // 4. ForceRelay suppresses Ip/LUMALAN0 and keeps/switches to LUMAUDP2 or Relay
        let forced = LumaPathSelector::select_candidate(
            [
                ("ip", true, AddrKind::IpV4, ms(1)),
                ("lan", false, AddrKind::Custom(LUMALAN0_TRANSPORT_ID), ms(1)),
                ("udp2", false, AddrKind::Custom(LUMAUDP2_TRANSPORT_ID), ms(30)),
                ("relay", false, AddrKind::Relay, ms(15)),
            ],
            LumaRoutingMode::ForceRelay,
        );
        assert_eq!(forced, Some("udp2"));

        let forced_relay_only = LumaPathSelector::select_candidate(
            [
                ("lan", true, AddrKind::Custom(LUMALAN0_TRANSPORT_ID), ms(1)),
                ("relay", false, AddrKind::Relay, ms(15)),
            ],
            LumaRoutingMode::ForceRelay,
        );
        assert_eq!(forced_relay_only, Some("relay"));
    }

    #[tokio::test]
    async fn dual_stack_non_loopback_lan_and_udp_relay_send_to_ipv4_loopback() {
        // Bind a plain IPv4 listener on 127.0.0.1 and verify dual-stack (loopback_only: false)
        // LumaLanTransport + LumaUdpRelayTransport send & receive against 127.0.0.1 cleanly.
        let echo_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_sa = echo_sock.local_addr().unwrap();

        let lan = LumaLanTransport::new(false);
        let mut lan_ep = lan.bind().unwrap();
        let lan_sender = LumaLanSender {
            state: Arc::clone(
                lan.state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .as_ref()
                    .unwrap(),
            ),
        };
        let lan_dst = encode_lumalan0_addr(echo_sa, 0);
        std::future::poll_fn(|cx| {
            lan_sender.poll_send_chunks(cx, &lan_dst, b"lumalan0_dualstack_ok", None)
        })
        .await
        .expect("dual-stack LUMALAN0 poll_send to 127.0.0.1 must succeed");

        let mut rx_buf = [0u8; 64];
        let (n, peer_sa) = echo_sock.recv_from(&mut rx_buf).await.unwrap();
        assert_eq!(&rx_buf[..n], b"lumalan0_dualstack_ok");
        echo_sock.send_to(b"lumalan0_pong", peer_sa).await.unwrap();

        // Also test rebind waker wakeup + receiving reply
        let mut storage = vec![0u8; 128];
        let mut metas = [noq_udp::RecvMeta::default()];
        let mut infos = [RecvInfo::new(lan_dst.clone(), None)];
        let got_n = tokio::time::timeout(
            Duration::from_secs(2),
            std::future::poll_fn(|cx| {
                let mut slice = [IoSliceMut::new(&mut storage)];
                lan_ep.poll_recv(cx, &mut slice, &mut metas, &mut infos)
            }),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(got_n, 1);
        assert_eq!(&storage[..metas[0].len], b"lumalan0_pong");

        // Verify rebind wakes a pending LumaLanEndpoint::poll_recv
        let woken = Arc::new(AtomicBool::new(false));
        let woken_c = Arc::clone(&woken);
        let rebind_task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            lan.notify_network_change();
        });
        let mut seen_pending = false;
        tokio::time::timeout(
            Duration::from_secs(2),
            std::future::poll_fn(|cx| {
                let mut slice = [IoSliceMut::new(&mut storage)];
                let p = lan_ep.poll_recv(cx, &mut slice, &mut metas, &mut infos);
                if p.is_pending() {
                    if !seen_pending {
                        seen_pending = true;
                        Poll::Pending
                    } else {
                        woken_c.store(true, Ordering::Release);
                        Poll::Ready(())
                    }
                } else {
                    woken_c.store(true, Ordering::Release);
                    Poll::Ready(())
                }
            }),
        )
        .await
        .unwrap();
        rebind_task.await.unwrap();
        assert!(woken.load(Ordering::Acquire));

        // Dual-stack LUMAUDP2 send/recv targeting 127.0.0.1 (RegReq, FwdData, Rebind)
        let mock_relay = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mock_sa = mock_relay.local_addr().unwrap();
        let relay_task = tokio::spawn(async move {
            let mut buf = [0u8; 256];
            let (n, peer) = mock_relay.recv_from(&mut buf).await.unwrap();
            let req = decode_lumaudp2_reg_req(&buf[..n]).unwrap();
            let ack = encode_lumaudp2_reg_ack(0xAABB_CCDD, req.nonce_ms);
            mock_relay.send_to(&ack, peer).await.unwrap();

            // Verify FwdData and Rebind sent over dual-stack socket to 127.0.0.1
            let mut saw_fwd = false;
            let mut saw_rebind = false;
            for _ in 0..4 {
                let (n, _) = mock_relay.recv_from(&mut buf).await.unwrap();
                if n >= 2 && buf[0] == LUMAUDP2_MAGIC {
                    if buf[1] == LUMAUDP2_MSG_FWD_DATA {
                        assert_eq!(&buf[LUMAUDP2_FWD_HDR_LEN..n], b"lumaudp2_fwd_ok");
                        saw_fwd = true;
                    } else if buf[1] == LUMAUDP2_MSG_REBIND {
                        assert_eq!(decode_lumaudp2_rebind(&buf[..n]), Some(0xAABB_CCDD));
                        saw_rebind = true;
                    }
                }
                if saw_fwd && saw_rebind {
                    break;
                }
            }
            assert!(saw_fwd && saw_rebind);
        });
        let sk = SecretKey::from_bytes(&[0x7Au8; 32]);
        let udp_tr = LumaUdpRelayTransport::new(sk, Some(mock_sa), false);
        let mut udp_ep = udp_tr.bind().unwrap();
        let udp_dst = encode_lumaudp2_addr(mock_sa, 0x1122);
        let mut udp_infos = [RecvInfo::new(udp_dst.clone(), None)];
        tokio::time::timeout(Duration::from_secs(2), async {
            let mut retry = tokio::time::interval(Duration::from_millis(25));
            retry.tick().await;
            loop {
                tokio::select! {
                    _ = std::future::poll_fn(|cx| {
                        let mut slice = [IoSliceMut::new(&mut storage)];
                        let _ = udp_ep.poll_recv(cx, &mut slice, &mut metas, &mut udp_infos);
                        if udp_tr.is_connected() {
                            Poll::Ready(())
                        } else {
                            Poll::Pending
                        }
                    }) => break,
                    _ = retry.tick() => {
                        udp_tr.refresh_registration();
                    }
                }
            }
        })
        .await
        .unwrap();
        assert!(udp_tr.is_connected());

        let udp_sender = LumaUdpRelaySender {
            inner: Arc::clone(&udp_tr.inner),
        };
        std::future::poll_fn(|cx| {
            udp_sender.poll_send_chunks(cx, &udp_dst, b"lumaudp2_fwd_ok", None)
        })
        .await
        .expect("dual-stack LUMAUDP2 FwdData to 127.0.0.1 must succeed");
        udp_tr.notify_network_change();
        relay_task.await.unwrap();
    }
}
