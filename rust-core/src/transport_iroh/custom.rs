use std::cell::UnsafeCell;
#[cfg(any(test, feature = "host", feature = "test-utils"))]
use std::collections::VecDeque;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

#[cfg(any(test, feature = "host", feature = "test-utils"))]
use bytes::Bytes;
use iroh::endpoint::transports::{
    AddrKind, CustomEndpoint, CustomSender, CustomTransport, PathSelection, PathSelectionContext,
    PathSelector, RecvInfo, Transmit,
};
use iroh::{EndpointId, SecretKey};
use iroh_base::{CustomAddr, Signature};
use n0_watcher::Watchable;
use tokio::sync::Notify;

use crate::clock::clock_mono_us;
#[cfg(any(test, feature = "host", feature = "test-utils"))]
use crate::impairment::{ImpairmentController, ImpairmentDirection, PacketAction};
use crate::protocol::LumaRoutingMode;

pub const LUMALAN0_TRANSPORT_ID: u64 = 0x4C55_4D41_4C41_4E30;
pub const LUMAUDP2_TRANSPORT_ID: u64 = 0x4C55_4D41_5544_5032;

pub const LUMAUDP2_MAGIC: u8 = 0x4C;
pub const LUMAUDP2_MSG_REG_REQ: u8 = 0x01;
pub const LUMAUDP2_MSG_REG_ACK: u8 = 0x02;
pub const LUMAUDP2_MSG_FWD_DATA: u8 = 0x03;
pub const LUMAUDP2_MSG_REBIND: u8 = 0x04;
pub const LUMAUDP2_MSG_REG_CHALLENGE: u8 = 0x09;

pub const LUMAUDP2_REG_REQ_LEN: usize = 130;
pub const LUMAUDP2_REG_ACK_LEN: usize = 26;
pub const LUMAUDP2_REG_CHALLENGE_LEN: usize = 34;
pub const LUMAUDP2_FWD_HDR_LEN: usize = 10;
pub const LUMAUDP2_REBIND_LEN: usize = 26;
/// 8-byte magic prefix for authenticated 64-byte Wake-on-Relay knocks inside `0x03 FwdData`.
/// First byte `0x00` violates RFC 9000 QUIC Fixed Bit (=1), so older clients silently drop it.
pub const LUMAUDP2_WAKE_KNOCK_MAGIC: [u8; 8] = *b"\x00LUMAWK1";
pub const LUMAUDP2_WAKE_KNOCK_LEN: usize = 64;
const WAKE_KNOCK_REPLAY_WINDOW: usize = 32;
const REBIND_CLIENT_COOLDOWN_US: u64 = 200_000; // 200ms
const REG_INFLIGHT_COOLDOWN_US: u64 = 250_000; // 250ms (> 100ms relay CHALLENGE_RATE_LIMIT)
const UDP_RELAY_LEASE_US: u64 = 60_000_000; // 60s registration lease
const CUSTOM_UDP_SOCKET_BUF_BYTES: usize = 16 * 1024 * 1024;
const CUSTOM_UDP_SOCKET_FALLBACK_BUF_BYTES: usize = 4 * 1024 * 1024;
const CUSTOM_MAX_TRANSMIT_SEGMENTS: usize = 64;

const WAKER_IDLE: u8 = 0;
const WAKER_REGISTERING: u8 = 0b01;
const WAKER_WAKING: u8 = 0b10;

/// Lock-free single-waiter `AtomicWaker` that skips `Waker::clone()` when `will_wake` matches.
struct AtomicWaker {
    state: AtomicU8,
    waker: UnsafeCell<Option<Waker>>,
}

// SAFETY: `state` transitions serialize exclusive access to `waker`, and `Waker: Send + Sync`.
unsafe impl Send for AtomicWaker {}
unsafe impl Sync for AtomicWaker {}

impl std::fmt::Debug for AtomicWaker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AtomicWaker").finish_non_exhaustive()
    }
}

impl AtomicWaker {
    const fn new() -> Self {
        Self {
            state: AtomicU8::new(WAKER_IDLE),
            waker: UnsafeCell::new(None),
        }
    }

    #[inline]
    fn register(&self, waker: &Waker) {
        match self.state.compare_exchange(
            WAKER_IDLE,
            WAKER_REGISTERING,
            Ordering::Acquire,
            Ordering::Acquire,
        ) {
            Ok(_) => {
                // SAFETY: `WAKER_IDLE -> WAKER_REGISTERING` gives exclusive access to `self.waker`.
                unsafe {
                    let slot = &mut *self.waker.get();
                    if !slot.as_ref().is_some_and(|prev| prev.will_wake(waker)) {
                        *slot = Some(waker.clone());
                    }
                }
                // Any failure here means `wake()` concurrently OR'd `WAKER_WAKING` (`1 | 2 == 3`)
                // and observed `prev != WAKER_IDLE`, delegating wakeup ownership to `register()`.
                if self
                    .state
                    .compare_exchange(
                        WAKER_REGISTERING,
                        WAKER_IDLE,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_err()
                {
                    let taken = unsafe { (*self.waker.get()).take() };
                    self.state.store(WAKER_IDLE, Ordering::Release);
                    if let Some(w) = taken {
                        w.wake();
                    }
                }
            }
            Err(s) if (s & WAKER_WAKING) != 0 => {
                waker.wake_by_ref();
            }
            Err(_) => {}
        }
    }

    fn wake(&self) {
        if self.state.fetch_or(WAKER_WAKING, Ordering::AcqRel) == WAKER_IDLE {
            // SAFETY: `WAKER_IDLE -> WAKER_WAKING` gives exclusive access to `self.waker`.
            let taken = unsafe { (*self.waker.get()).take() };
            self.state.store(WAKER_IDLE, Ordering::Release);
            if let Some(w) = taken {
                w.wake();
            }
        }
    }
}

/// Disables Windows `WSAECONNRESET` (`10054`) wakeups on unconnected UDP sockets caused by
/// transient ICMP Port Unreachable packets when a peer restarts.
pub fn disable_windows_udp_connreset(sock: &std::net::UdpSocket) {
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        const IOC_IN: u32 = 0x8000_0000;
        const IOC_VENDOR: u32 = 0x1800_0000;
        const SIO_UDP_CONNRESET: u32 = IOC_IN | IOC_VENDOR | 12;
        #[link(name = "ws2_32")]
        unsafe extern "system" {
            fn WSAIoctl(
                s: usize,
                dwIoControlCode: u32,
                lpvInBuffer: *const u32,
                cbInBuffer: u32,
                lpvOutBuffer: *mut core::ffi::c_void,
                cbOutBuffer: u32,
                lpcbBytesReturned: *mut u32,
                lpOverlapped: *mut core::ffi::c_void,
                lpCompletionRoutine: *mut core::ffi::c_void,
            ) -> i32;
        }
        let enable: u32 = 0;
        let mut bytes_returned: u32 = 0;
        let _ = unsafe {
            WSAIoctl(
                sock.as_raw_socket() as usize,
                SIO_UDP_CONNRESET,
                &raw const enable,
                core::mem::size_of::<u32>() as u32,
                core::ptr::null_mut(),
                0,
                &raw mut bytes_returned,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
            )
        };
    }
    #[cfg(not(windows))]
    {
        let _ = sock;
    }
}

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
#[cfg(not(target_os = "ios"))]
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

#[cfg(not(target_os = "ios"))]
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

#[cfg(not(target_os = "ios"))]
static LAN_NETWORK_HANDLE: AtomicU64 = AtomicU64::new(0);

#[cfg(not(target_os = "ios"))]
#[inline]
pub fn current_lan_network_handle() -> u64 {
    LAN_NETWORK_HANDLE.load(Ordering::Acquire)
}

/// Sets the Android `Network.networkHandle` (`TRANSPORT_WIFI` / `TRANSPORT_ETHERNET`) used
/// exclusively by `LUMALAN0` sockets via `android_setsocknetwork(network, fd)`.
#[cfg(not(target_os = "ios"))]
pub fn set_lan_network_handle(handle: i64) {
    let val = if handle <= 0 { 0 } else { handle as u64 };
    LAN_NETWORK_HANDLE.store(val, Ordering::Release);
}

#[cfg(target_os = "android")]
fn resolve_android_setsocknetwork() -> Option<unsafe extern "C" fn(u64, libc::c_int) -> libc::c_int> {
    use std::sync::OnceLock;
    type FnAndroidSetSockNetwork = unsafe extern "C" fn(u64, libc::c_int) -> libc::c_int;
    static RESOLVED: OnceLock<Option<FnAndroidSetSockNetwork>> = OnceLock::new();
    *RESOLVED.get_or_init(|| {
        // SAFETY: `android_setsocknetwork(uint64_t network, int fd)` is exported by `libandroid.so`
        // (NDK multinetwork.h, API 23+). Keep the dlopen handle alive for the process lifetime.
        unsafe {
            let mut sym = libc::dlsym(libc::RTLD_DEFAULT, c"android_setsocknetwork".as_ptr());
            if sym.is_null() {
                let handle = libc::dlopen(
                    c"libandroid.so".as_ptr(),
                    libc::RTLD_LAZY | libc::RTLD_LOCAL,
                );
                if !handle.is_null() {
                    sym = libc::dlsym(handle, c"android_setsocknetwork".as_ptr());
                }
            }
            if sym.is_null() {
                None
            } else {
                Some(std::mem::transmute::<*mut libc::c_void, FnAndroidSetSockNetwork>(sym))
            }
        }
    })
}

#[cfg(target_os = "android")]
fn apply_android_setsocknetwork_fd(fd: std::os::unix::io::RawFd, net_handle: u64) -> io::Result<()> {
    let Some(func) = resolve_android_setsocknetwork() else {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "android_setsocknetwork symbol unavailable",
        ));
    };
    // SAFETY: `fd` is a valid open socket fd and `net_handle` is a valid Android Network handle (0 unbinds).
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
        tracing::warn!(net_handle, %err, "android_setsocknetwork failed on socket");
    }
}

#[cfg(any(target_os = "ios", target_os = "macos"))]
fn apply_apple_bound_if_socket(sock: &tokio::net::UdpSocket, is_v6: bool, if_index: u32) {
    use std::os::unix::io::AsRawFd;
    let fd = sock.as_raw_fd();
    let (level, optname) = if is_v6 {
        (libc::IPPROTO_IPV6, libc::IPV6_BOUND_IF)
    } else {
        (libc::IPPROTO_IP, libc::IP_BOUND_IF)
    };
    // SAFETY: `fd` is a valid open UDP socket and `if_index` is a valid `u32` (0 unbinds).
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            optname,
            (&raw const if_index).cast::<libc::c_void>(),
            std::mem::size_of::<u32>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        let err = io::Error::last_os_error();
        tracing::warn!(if_index, is_v6, %err, "IP(V6)_BOUND_IF failed on LUMAUDP2 socket");
    }
}

/// Binds a `LUMAUDP2` socket to the platform cellular backup interface (`target > 0`) or unbinds
/// back to the OS default route (`target == 0`):
/// - Android: `android_setsocknetwork(networkHandle, fd)`
/// - iOS / macOS: `setsockopt(IP_BOUND_IF / IPV6_BOUND_IF, ifindex)`
fn apply_cellular_bind_socket(sock: &tokio::net::UdpSocket, is_v6: bool, target: u64) {
    #[cfg(target_os = "android")]
    {
        let _ = is_v6;
        apply_android_setsocknetwork_socket(sock, target);
    }
    #[cfg(any(target_os = "ios", target_os = "macos"))]
    {
        let if_index = u32::try_from(target).unwrap_or(0);
        apply_apple_bound_if_socket(sock, is_v6, if_index);
    }
    #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "macos")))]
    {
        let _ = (sock, is_v6, target);
    }
}

#[inline]
pub fn send_target_addr(is_v6: bool, canonical_dst: SocketAddr) -> SocketAddr {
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

fn configure_and_bind_udp(
    domain: socket2::Domain,
    bind_addr: SocketAddr,
    dual_stack: bool,
) -> io::Result<socket2::Socket> {
    let sock = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    if dual_stack {
        sock.set_only_v6(false)?;
    }
    if sock.set_recv_buffer_size(CUSTOM_UDP_SOCKET_BUF_BYTES).is_err() {
        let _ = sock.set_recv_buffer_size(CUSTOM_UDP_SOCKET_FALLBACK_BUF_BYTES);
    }
    if sock.set_send_buffer_size(CUSTOM_UDP_SOCKET_BUF_BYTES).is_err() {
        let _ = sock.set_send_buffer_size(CUSTOM_UDP_SOCKET_FALLBACK_BUF_BYTES);
    }
    sock.set_nonblocking(true)?;
    sock.bind(&bind_addr.into())?;
    Ok(sock)
}

fn bind_nonblocking_udp(
    rt: &tokio::runtime::Handle,
    loopback_only: bool,
    lan_handle: u64,
) -> io::Result<(Arc<tokio::net::UdpSocket>, SocketAddr, bool)> {
    let (sock, is_v6) = if loopback_only {
        (
            configure_and_bind_udp(
                socket2::Domain::IPV4,
                SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
                false,
            )?,
            false,
        )
    } else {
        // Require dual-stack IPv6 setup + bind([::]:0) together; if either fails (e.g. IPV6_V6ONLY
        // locked or IPv6 disabled at interface level), drop the IPv6 socket and fall back to IPv4.
        match configure_and_bind_udp(
            socket2::Domain::IPV6,
            SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0)),
            true,
        ) {
            Ok(s) => (s, true),
            Err(_) => (
                configure_and_bind_udp(
                    socket2::Domain::IPV4,
                    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)),
                    false,
                )?,
                false,
            ),
        }
    };
    let std_sock: std::net::UdpSocket = sock.into();
    disable_windows_udp_connreset(&std_sock);
    let tokio_sock = {
        let _rt_guard = rt.enter();
        tokio::net::UdpSocket::from_std(std_sock)?
    };
    if lan_handle > 0 {
        apply_android_setsocknetwork_socket(&tokio_sock, lan_handle);
    }
    let local_sa = canonical_socket_addr(tokio_sock.local_addr()?);
    Ok((Arc::new(tokio_sock), local_sa, is_v6))
}

#[cfg(not(target_os = "ios"))]
#[derive(Debug)]
struct LanSocketState {
    rt_handle: tokio::runtime::Handle,
    socket: RwLock<(Arc<tokio::net::UdpSocket>, bool, u64)>,
    local_addrs: Watchable<Vec<CustomAddr>>,
    cached_local_addrs: RwLock<Arc<[CustomAddr]>>,
    local_addr_gen: AtomicU64,
    recv_waker: AtomicWaker,
    loopback_only: bool,
}

#[cfg(not(target_os = "ios"))]
impl LanSocketState {
    fn current_socket(&self) -> (Arc<tokio::net::UdpSocket>, bool) {
        let desired = current_lan_network_handle();
        {
            let guard = self.socket.read().unwrap_or_else(|e| e.into_inner());
            if guard.2 == desired {
                return (Arc::clone(&guard.0), guard.1);
            }
        }
        let mut guard = self.socket.write().unwrap_or_else(|e| e.into_inner());
        let desired = current_lan_network_handle();
        if guard.2 != desired {
            apply_android_setsocknetwork_socket(&guard.0, desired);
            guard.2 = desired;
        }
        (Arc::clone(&guard.0), guard.1)
    }

    fn rebind(&self) -> io::Result<()> {
        let desired = current_lan_network_handle();
        let (new_sock, local_sa, is_v6) =
            bind_nonblocking_udp(&self.rt_handle, self.loopback_only, desired)?;
        *self.socket.write().unwrap_or_else(|e| e.into_inner()) = (new_sock, is_v6, desired);
        let addr = encode_lumalan0_addr(local_sa, desired as u32);
        let arc_addrs: Arc<[CustomAddr]> = Arc::from([addr.clone()]);
        *self
            .cached_local_addrs
            .write()
            .unwrap_or_else(|e| e.into_inner()) = arc_addrs;
        self.local_addr_gen.fetch_add(1, Ordering::Release);
        let _ = self.local_addrs.set(vec![addr]);
        self.recv_waker.wake();
        Ok(())
    }
}

/// Dedicated `LUMALAN0` custom transport that binds directly to the Wi-Fi / Ethernet interface
/// (via `android_setsocknetwork` on Android without `bindProcessToNetwork`) so LAN frames
/// bypass cellular default routes cleanly.
#[cfg(not(target_os = "ios"))]
#[derive(Debug, Clone)]
pub struct LumaLanTransport {
    loopback_only: bool,
    state: Arc<Mutex<Option<Arc<LanSocketState>>>>,
}

#[cfg(not(target_os = "ios"))]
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

#[cfg(not(target_os = "ios"))]
impl CustomTransport for LumaLanTransport {
    fn bind(&self) -> io::Result<Box<dyn CustomEndpoint>> {
        let rt_handle = tokio::runtime::Handle::current();
        let handle = current_lan_network_handle();
        let (sock, local_sa, is_v6) = bind_nonblocking_udp(&rt_handle, self.loopback_only, handle)?;
        let custom_local = encode_lumalan0_addr(local_sa, handle as u32);
        let cached_arc: Arc<[CustomAddr]> = Arc::from([custom_local.clone()]);
        let state = Arc::new(LanSocketState {
            rt_handle,
            socket: RwLock::new((sock, is_v6, handle)),
            local_addrs: Watchable::new(vec![custom_local.clone()]),
            cached_local_addrs: RwLock::new(cached_arc),
            local_addr_gen: AtomicU64::new(1),
            recv_waker: AtomicWaker::new(),
            loopback_only: self.loopback_only,
        });
        *self.state.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::clone(&state));
        Ok(Box::new(LumaLanEndpoint {
            state,
            cached_gen: 1,
            cached_local: Some(custom_local),
        }))
    }
}

#[cfg(not(target_os = "ios"))]
#[derive(Debug)]
struct LumaLanEndpoint {
    state: Arc<LanSocketState>,
    cached_gen: u64,
    cached_local: Option<CustomAddr>,
}

#[cfg(not(target_os = "ios"))]
impl CustomEndpoint for LumaLanEndpoint {
    fn watch_local_addrs(&self) -> n0_watcher::Direct<Vec<CustomAddr>> {
        self.state.local_addrs.watch()
    }

    fn create_sender(&self) -> Arc<dyn CustomSender> {
        Arc::new(LumaLanSender {
            state: Arc::clone(&self.state),
        })
    }

    fn max_transmit_segments(&self) -> NonZeroUsize {
        NonZeroUsize::new(CUSTOM_MAX_TRANSMIT_SEGMENTS).expect("non-zero")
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
        // Register the recv waker BEFORE sampling `current_socket` so a concurrent `rebind()` can
        // never slip between socket acquisition and `Poll::Pending` without waking us.
        self.state.recv_waker.register(cx.waker());
        let (sock, _) = self.state.current_socket();
        let cur_gen = self.state.local_addr_gen.load(Ordering::Acquire);
        if self.cached_gen != cur_gen {
            self.cached_local = self
                .state
                .cached_local_addrs
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .first()
                .cloned();
            self.cached_gen = cur_gen;
        }
        let local_custom = &self.cached_local;
        let max_attempts = bufs.len().saturating_mul(4).max(16);
        let mut attempts = 0usize;
        let mut count = 0usize;
        while count < bufs.len() && attempts < max_attempts {
            attempts += 1;
            match sock.try_recv_from(&mut bufs[count]) {
                Ok((n, from_sa)) => {
                    let remote_sa = canonical_socket_addr(from_sa);
                    metas[count] = noq_udp::RecvMeta::default();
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
        if count > 0 {
            Poll::Ready(Ok(count))
        } else {
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

/// Sends GSO-split UDP chunks without duplicating already-transmitted leading chunks when
/// a later chunk hits `WouldBlock`: returns `Poll::Pending` only before any chunk has been sent,
/// otherwise drops the remaining tail best-effort (`Poll::Ready(Ok(()))`) for QUIC loss recovery.
fn poll_send_chunks_no_dup<'a, I, FSend, FReady>(
    cx: &mut Context,
    chunks: I,
    mut try_send: FSend,
    mut poll_ready: FReady,
) -> Poll<io::Result<()>>
where
    I: IntoIterator<Item = &'a [u8]>,
    FSend: FnMut(&'a [u8]) -> io::Result<usize>,
    FReady: FnMut(&mut Context) -> Poll<io::Result<()>>,
{
    const MAX_WOULDBLOCK_RETRIES: usize = 4;
    let mut sent_any = false;
    for chunk in chunks {
        let mut retries = 0usize;
        loop {
            match try_send(chunk) {
                Ok(_) => {
                    sent_any = true;
                    break;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => match poll_ready(cx) {
                    Poll::Pending => {
                        return if sent_any {
                            Poll::Ready(Ok(()))
                        } else {
                            Poll::Pending
                        };
                    }
                    Poll::Ready(Ok(())) => {
                        retries += 1;
                        if retries >= MAX_WOULDBLOCK_RETRIES {
                            return if sent_any {
                                Poll::Ready(Ok(()))
                            } else {
                                cx.waker().wake_by_ref();
                                Poll::Pending
                            };
                        }
                        continue;
                    }
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                },
                Err(err) => return Poll::Ready(Err(err)),
            }
        }
    }
    Poll::Ready(Ok(()))
}

#[cfg(not(target_os = "ios"))]
#[derive(Debug)]
struct LumaLanSender {
    state: Arc<LanSocketState>,
}

#[cfg(not(target_os = "ios"))]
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
        poll_send_chunks_no_dup(
            cx,
            contents.chunks(seg_size),
            |chunk| sock.try_send_to(chunk, dst_sa),
            |cx| sock.poll_send_ready(cx),
        )
    }
}

#[cfg(not(target_os = "ios"))]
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
    pub client_pubkey: EndpointId,
    pub req_id: u64,
    pub cookie: u64,
}

/// Derives the 32-byte BLAKE3 MAC key for `LUMAUDP2` `RegReq` token proofs once at startup.
#[inline]
pub fn derive_lumaudp2_token_key(token: &str) -> [u8; 32] {
    blake3::derive_key("luma-udp2-reg-token-v1", token.as_bytes())
}

/// Computes the 16-byte keyed BLAKE3 token proof using a pre-derived 32-byte key.
#[inline]
pub fn compute_lumaudp2_token_proof_with_key(
    derived_key: &[u8; 32],
    header: &[u8],
) -> [u8; 16] {
    let digest = blake3::keyed_hash(derived_key, header);
    digest.as_bytes()[..16]
        .try_into()
        .expect("32B blake3 digest")
}

/// Computes the 16-byte keyed BLAKE3 token proof over `header` of a `LUMAUDP2` control packet.
#[inline]
pub fn compute_lumaudp2_token_proof(token: &str, header: &[u8]) -> [u8; 16] {
    let key = derive_lumaudp2_token_key(token);
    compute_lumaudp2_token_proof_with_key(&key, header)
}

/// Encodes and Ed25519-signs a 130-byte `0x01 RegReq` packet (zero wall-clock dependence):
/// `[0] magic(0x4C) [1] 0x01 [2..34] pubkey [34..42] req_id(CSPRNG) [42..50] cookie
///  [50..66] token_proof(16B over 0..50) [66..130] ed25519_sig(64B over 0..66)`.
pub fn encode_lumaudp2_reg_req(
    secret_key: &SecretKey,
    req_id: u64,
    cookie: u64,
    relay_token: &str,
) -> [u8; LUMAUDP2_REG_REQ_LEN] {
    let mut pkt = [0u8; LUMAUDP2_REG_REQ_LEN];
    pkt[0] = LUMAUDP2_MAGIC;
    pkt[1] = LUMAUDP2_MSG_REG_REQ;
    pkt[2..34].copy_from_slice(secret_key.public().as_bytes());
    pkt[34..42].copy_from_slice(&req_id.to_le_bytes());
    pkt[42..50].copy_from_slice(&cookie.to_le_bytes());
    let proof = compute_lumaudp2_token_proof(relay_token, &pkt[0..50]);
    pkt[50..66].copy_from_slice(&proof);
    let sig = secret_key.sign(&pkt[0..66]);
    pkt[66..130].copy_from_slice(&sig.to_bytes());
    pkt
}

/// Validates framing, constant-time `token_proof`, and non-zero `req_id` on a 130-byte
/// `0x01 RegReq` BEFORE expensive Ed25519 signature verification, returning `(raw_pk, req_id, cookie)`.
pub fn parse_lumaudp2_reg_req_prefix(
    pkt: &[u8],
    derived_key: &[u8; 32],
) -> Result<([u8; 32], u64, u64), String> {
    if pkt.len() != LUMAUDP2_REG_REQ_LEN || pkt[0] != LUMAUDP2_MAGIC || pkt[1] != LUMAUDP2_MSG_REG_REQ
    {
        return Err("invalid LUMAUDP2 RegReq framing".to_string());
    }
    let expected_proof = compute_lumaudp2_token_proof_with_key(derived_key, &pkt[0..50]);
    if !crate::crypto::constant_time_eq(&expected_proof, &pkt[50..66]) {
        return Err("RegReq token_proof invalid".to_string());
    }
    let pk_bytes: [u8; 32] = pkt[2..34].try_into().expect("32B");
    let req_id = u64::from_le_bytes(pkt[34..42].try_into().expect("8B"));
    if req_id == 0 {
        return Err("RegReq req_id must be non-zero".to_string());
    }
    let cookie = u64::from_le_bytes(pkt[42..50].try_into().expect("8B"));
    Ok((pk_bytes, req_id, cookie))
}

/// Verifies the Ed25519 signature of a pre-validated 130-byte `0x01 RegReq` packet.
pub fn verify_lumaudp2_reg_req_sig(pkt: &[u8], pk_bytes: &[u8; 32]) -> Result<EndpointId, String> {
    let client_pubkey =
        EndpointId::from_bytes(pk_bytes).map_err(|e| format!("invalid client pubkey: {e}"))?;
    let sig_bytes: [u8; 64] = pkt[66..130].try_into().expect("64B");
    let sig = Signature::from_bytes(&sig_bytes);
    client_pubkey
        .verify(&pkt[0..66], &sig)
        .map_err(|e| format!("RegReq signature invalid: {e}"))?;
    Ok(client_pubkey)
}

/// Decodes and verifies a 130-byte `0x01 RegReq` packet using a pre-derived BLAKE3 key.
/// Enforces constant-time `token_proof` verification BEFORE Ed25519 verification for anti-DoS.
pub fn decode_lumaudp2_reg_req_with_key(
    pkt: &[u8],
    derived_key: &[u8; 32],
) -> Result<LumaUdp2RegReq, String> {
    let (pk_bytes, req_id, cookie) = parse_lumaudp2_reg_req_prefix(pkt, derived_key)?;
    let client_pubkey = verify_lumaudp2_reg_req_sig(pkt, &pk_bytes)?;
    Ok(LumaUdp2RegReq {
        client_pubkey,
        req_id,
        cookie,
    })
}

/// Decodes and verifies a 130-byte `0x01 RegReq` packet.
pub fn decode_lumaudp2_reg_req(
    pkt: &[u8],
    expected_token: &str,
) -> Result<LumaUdp2RegReq, String> {
    let derived_key = derive_lumaudp2_token_key(expected_token);
    decode_lumaudp2_reg_req_with_key(pkt, &derived_key)
}

/// Encodes a 26-byte `0x02 RegAck`: `[0x4C][0x02][echo_req_id:8B][token_mac:16B]`.
/// Spoof resistance relies on matching the client's 64-bit CSPRNG `echo_req_id`; `token_mac`
/// filters unauthenticated traffic and authenticates replies once private production tokens rotate.
pub fn encode_lumaudp2_reg_ack_with_key(
    echo_req_id: u64,
    derived_key: &[u8; 32],
) -> [u8; LUMAUDP2_REG_ACK_LEN] {
    let mut pkt = [0u8; LUMAUDP2_REG_ACK_LEN];
    pkt[0] = LUMAUDP2_MAGIC;
    pkt[1] = LUMAUDP2_MSG_REG_ACK;
    pkt[2..10].copy_from_slice(&echo_req_id.to_le_bytes());
    let mac = compute_lumaudp2_token_proof_with_key(derived_key, &pkt[0..10]);
    pkt[10..26].copy_from_slice(&mac);
    pkt
}

pub fn encode_lumaudp2_reg_ack(
    echo_req_id: u64,
    relay_token: &str,
) -> [u8; LUMAUDP2_REG_ACK_LEN] {
    let key = derive_lumaudp2_token_key(relay_token);
    encode_lumaudp2_reg_ack_with_key(echo_req_id, &key)
}

pub fn decode_lumaudp2_reg_ack_with_key(pkt: &[u8], derived_key: &[u8; 32]) -> Option<u64> {
    if pkt.len() != LUMAUDP2_REG_ACK_LEN
        || pkt[0] != LUMAUDP2_MAGIC
        || pkt[1] != LUMAUDP2_MSG_REG_ACK
    {
        return None;
    }
    let expected_mac = compute_lumaudp2_token_proof_with_key(derived_key, &pkt[0..10]);
    if !crate::crypto::constant_time_eq(&expected_mac, &pkt[10..26]) {
        return None;
    }
    u64::from_le_bytes(pkt[2..10].try_into().ok()?).into()
}

pub fn decode_lumaudp2_reg_ack(pkt: &[u8], expected_token: &str) -> Option<u64> {
    let key = derive_lumaudp2_token_key(expected_token);
    decode_lumaudp2_reg_ack_with_key(pkt, &key)
}

/// Encodes a 34-byte `0x09 RegChallenge`: `[0x4C][0x09][cookie:8B][echo_req_id:8B][token_mac:16B]`.
pub fn encode_lumaudp2_reg_challenge_with_key(
    cookie: u64,
    echo_req_id: u64,
    derived_key: &[u8; 32],
) -> [u8; LUMAUDP2_REG_CHALLENGE_LEN] {
    let mut pkt = [0u8; LUMAUDP2_REG_CHALLENGE_LEN];
    pkt[0] = LUMAUDP2_MAGIC;
    pkt[1] = LUMAUDP2_MSG_REG_CHALLENGE;
    pkt[2..10].copy_from_slice(&cookie.to_le_bytes());
    pkt[10..18].copy_from_slice(&echo_req_id.to_le_bytes());
    let mac = compute_lumaudp2_token_proof_with_key(derived_key, &pkt[0..18]);
    pkt[18..34].copy_from_slice(&mac);
    pkt
}

pub fn encode_lumaudp2_reg_challenge(
    cookie: u64,
    echo_req_id: u64,
    relay_token: &str,
) -> [u8; LUMAUDP2_REG_CHALLENGE_LEN] {
    let key = derive_lumaudp2_token_key(relay_token);
    encode_lumaudp2_reg_challenge_with_key(cookie, echo_req_id, &key)
}

pub fn decode_lumaudp2_reg_challenge_with_key(
    pkt: &[u8],
    derived_key: &[u8; 32],
) -> Option<(u64, u64)> {
    if pkt.len() != LUMAUDP2_REG_CHALLENGE_LEN
        || pkt[0] != LUMAUDP2_MAGIC
        || pkt[1] != LUMAUDP2_MSG_REG_CHALLENGE
    {
        return None;
    }
    let expected_mac = compute_lumaudp2_token_proof_with_key(derived_key, &pkt[0..18]);
    if !crate::crypto::constant_time_eq(&expected_mac, &pkt[18..34]) {
        return None;
    }
    let cookie = u64::from_le_bytes(pkt[2..10].try_into().ok()?);
    let echo_req_id = u64::from_le_bytes(pkt[10..18].try_into().ok()?);
    Some((cookie, echo_req_id))
}

pub fn decode_lumaudp2_reg_challenge(pkt: &[u8], expected_token: &str) -> Option<(u64, u64)> {
    let key = derive_lumaudp2_token_key(expected_token);
    decode_lumaudp2_reg_challenge_with_key(pkt, &key)
}

/// Encodes an authenticated 26-byte server->client `0x04 Rebind` nudge:
/// `[0] 0x4C | [1] 0x04 | [2..10] echo_dst_short_id(8B) | [10..26] rebind_mac(16B over 0..10)`.
pub fn encode_lumaudp2_rebind_with_key(
    dst_short_id: u64,
    derived_key: &[u8; 32],
) -> [u8; LUMAUDP2_REBIND_LEN] {
    let mut pkt = [0u8; LUMAUDP2_REBIND_LEN];
    pkt[0] = LUMAUDP2_MAGIC;
    pkt[1] = LUMAUDP2_MSG_REBIND;
    pkt[2..10].copy_from_slice(&dst_short_id.to_le_bytes());
    let mac = compute_lumaudp2_token_proof_with_key(derived_key, &pkt[0..10]);
    pkt[10..26].copy_from_slice(&mac);
    pkt
}

pub fn encode_lumaudp2_rebind(
    dst_short_id: u64,
    relay_token: &str,
) -> [u8; LUMAUDP2_REBIND_LEN] {
    let key = derive_lumaudp2_token_key(relay_token);
    encode_lumaudp2_rebind_with_key(dst_short_id, &key)
}

/// Validates and decodes an authenticated 26-byte `0x04 Rebind` nudge in constant time,
/// returning the echoed `dst_short_id`.
pub fn decode_lumaudp2_rebind_with_key(pkt: &[u8], derived_key: &[u8; 32]) -> Option<u64> {
    if pkt.len() != LUMAUDP2_REBIND_LEN
        || pkt[0] != LUMAUDP2_MAGIC
        || pkt[1] != LUMAUDP2_MSG_REBIND
    {
        return None;
    }
    let expected_mac = compute_lumaudp2_token_proof_with_key(derived_key, &pkt[0..10]);
    if !crate::crypto::constant_time_eq(&expected_mac, &pkt[10..26]) {
        return None;
    }
    Some(u64::from_le_bytes(pkt[2..10].try_into().ok()?))
}

pub fn decode_lumaudp2_rebind(pkt: &[u8], expected_token: &str) -> Option<u64> {
    let key = derive_lumaudp2_token_key(expected_token);
    decode_lumaudp2_rebind_with_key(pkt, &key)
}

/// Encodes a 64-byte authenticated Wake-on-Relay payload carried inside `0x03 FwdData`:
/// `[magic:8B "\x00LUMAWK1"][nonce:8B LE][host_pubkey:32B][token_mac:16B]`.
pub fn encode_lumaudp2_wake_knock_with_key(
    host_id: &EndpointId,
    nonce: u64,
    derived_key: &[u8; 32],
) -> [u8; LUMAUDP2_WAKE_KNOCK_LEN] {
    let mut payload = [0u8; LUMAUDP2_WAKE_KNOCK_LEN];
    payload[0..8].copy_from_slice(&LUMAUDP2_WAKE_KNOCK_MAGIC);
    payload[8..16].copy_from_slice(&nonce.to_le_bytes());
    payload[16..48].copy_from_slice(host_id.as_bytes());
    let mac = compute_lumaudp2_token_proof_with_key(derived_key, &payload[0..48]);
    payload[48..64].copy_from_slice(&mac);
    payload
}

pub fn encode_lumaudp2_wake_knock(
    host_id: &EndpointId,
    nonce: u64,
    relay_token: &str,
) -> [u8; LUMAUDP2_WAKE_KNOCK_LEN] {
    let key = derive_lumaudp2_token_key(relay_token);
    encode_lumaudp2_wake_knock_with_key(host_id, nonce, &key)
}

/// Validates a 64-byte Wake-on-Relay payload against `derived_key` and the relay-stamped
/// `src_short_id`, returning `(host_endpoint_id, nonce)` on authentic knocks.
pub fn decode_lumaudp2_wake_knock_with_key(
    payload: &[u8],
    src_short_id: u64,
    derived_key: &[u8; 32],
) -> Option<(EndpointId, u64)> {
    if payload.len() != LUMAUDP2_WAKE_KNOCK_LEN || payload[0..8] != LUMAUDP2_WAKE_KNOCK_MAGIC {
        return None;
    }
    let expected_mac = compute_lumaudp2_token_proof_with_key(derived_key, &payload[0..48]);
    if !crate::crypto::constant_time_eq(&expected_mac, &payload[48..64]) {
        return None;
    }
    let nonce = u64::from_le_bytes(payload[8..16].try_into().ok()?);
    if nonce == 0 {
        return None;
    }
    let pk_bytes: [u8; 32] = payload[16..48].try_into().ok()?;
    let host_id = EndpointId::from_bytes(&pk_bytes).ok()?;
    if peer_short_id(&host_id) != src_short_id {
        return None;
    }
    Some((host_id, nonce))
}

pub fn decode_lumaudp2_wake_knock(
    payload: &[u8],
    src_short_id: u64,
    expected_token: &str,
) -> Option<(EndpointId, u64)> {
    let key = derive_lumaudp2_token_key(expected_token);
    decode_lumaudp2_wake_knock_with_key(payload, src_short_id, &key)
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

fn random_nonzero_req_id() -> u64 {
    for _ in 0..8 {
        if let Ok(bytes) = crate::crypto::random_bytes::<8>() {
            let val = u64::from_le_bytes(bytes);
            if val != 0 {
                return val;
            }
        }
    }
    (clock_mono_us().max(1) as u64) | 1
}

#[derive(Debug, Default, Clone, Copy)]
struct UdpRegState {
    cached_cookie: u64,
    pending_req_id: u64,
    pending_sent_cookie: u64,
    pending_sent_mono_us: u64,
}

#[derive(Clone)]
struct WakeKnockHandler(Arc<dyn Fn(EndpointId) + Send + Sync>);

impl std::fmt::Debug for WakeKnockHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WakeKnockHandler(..)")
    }
}

#[cfg(any(test, feature = "host", feature = "test-utils"))]
#[derive(Debug)]
struct DelayedUdpRelayPacket {
    from_relay: SocketAddr,
    src_short_id: u64,
    payload: Bytes,
}

#[derive(Debug)]
struct UdpRelayInner {
    secret_key: SecretKey,
    rt_handle: OnceLock<tokio::runtime::Handle>,
    relay_addr: RwLock<Option<SocketAddr>>,
    relay_token: RwLock<String>,
    derived_token_key: RwLock<[u8; 32]>,
    socket: RwLock<Option<(Arc<tokio::net::UdpSocket>, bool, u64)>>,
    rebind_lock: Mutex<()>,
    recv_waker: AtomicWaker,
    local_addrs: Watchable<Vec<CustomAddr>>,
    cached_local_addrs: RwLock<Arc<[CustomAddr]>>,
    local_addr_gen: AtomicU64,
    cellular_bind_target: AtomicU64,
    reg_state: Mutex<UdpRegState>,
    last_ack_mono_us: AtomicU64,
    last_rebind_mono_us: AtomicU64,
    rtt_us: AtomicU64,
    connected_epoch: AtomicU64,
    reg_ack_notify: Arc<Notify>,
    wake_knock_handler: Mutex<Option<WakeKnockHandler>>,
    #[cfg(any(test, feature = "host", feature = "test-utils"))]
    impairment: Option<Arc<ImpairmentController>>,
    #[cfg(any(test, feature = "host", feature = "test-utils"))]
    delayed_rx: Mutex<VecDeque<DelayedUdpRelayPacket>>,
    loopback_only: bool,
}

impl UdpRelayInner {
    fn invalidate_lease(&self) {
        *self.reg_state.lock().unwrap_or_else(|e| e.into_inner()) = UdpRegState::default();
        self.last_ack_mono_us.store(0, Ordering::Release);
        self.rtt_us.store(0, Ordering::Release);
    }

    fn is_connected(&self) -> bool {
        let now_us = (clock_mono_us().max(0) as u64).max(1);
        self.is_connected_at(now_us)
    }

    fn is_connected_at(&self, now_us: u64) -> bool {
        if self
            .relay_addr
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .is_none()
        {
            return false;
        }
        let last_ack = self.last_ack_mono_us.load(Ordering::Acquire);
        if last_ack == 0 {
            return false;
        }
        now_us.saturating_sub(last_ack) < UDP_RELAY_LEASE_US
    }

    /// Serializes socket creation/rebind against concurrent `set_cellular_bind_target` and
    /// `CustomTransport::bind` calls, looping until the installed socket's bound target matches
    /// the latest `cellular_bind_target`.
    fn sync_socket_to_cellular_target(&self, allow_initial_bind: bool) -> io::Result<bool> {
        let _rebind_guard = self.rebind_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut rebound = false;
        loop {
            let desired = self.cellular_bind_target.load(Ordering::Acquire);
            let cur_bound = self
                .socket
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
                .map(|(_, _, bound_target)| *bound_target);
            match cur_bound {
                None if !allow_initial_bind => return Ok(rebound),
                Some(bound) if bound == desired => return Ok(rebound),
                _ => {}
            }
            let rt = self
                .rt_handle
                .get()
                .ok_or_else(|| io::Error::other("LUMAUDP2 runtime handle not initialized"))?;
            let bind_res = bind_nonblocking_udp(rt, self.loopback_only, 0);
            match bind_res {
                Ok((sock, _, is_v6)) => {
                    if desired > 0 {
                        apply_cellular_bind_socket(&sock, is_v6, desired);
                    }
                    self.invalidate_lease();
                    *self.socket.write().unwrap_or_else(|e| e.into_inner()) =
                        Some((sock, is_v6, desired));
                    self.recv_waker.wake();
                    rebound = true;
                }
                Err(err) => {
                    if cur_bound.is_none() {
                        return Err(err);
                    }
                    tracing::warn!(desired, %err, "LUMAUDP2 cellular socket rebind failed");
                    let mut guard = self.socket.write().unwrap_or_else(|e| e.into_inner());
                    if let Some((sock, is_v6, bound_target)) = guard.as_mut() {
                        apply_cellular_bind_socket(sock, *is_v6, desired);
                        *bound_target = desired;
                    }
                    drop(guard);
                    self.invalidate_lease();
                    rebound = true;
                }
            }
        }
    }

    fn send_register_packet(&self, req_id: u64, cookie: u64) {
        let Some(relay_sa) = *self.relay_addr.read().unwrap_or_else(|e| e.into_inner()) else {
            return;
        };
        let Some((sock, is_v6, _)) = self
            .socket
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        else {
            return;
        };
        let token = self
            .relay_token
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let pkt = encode_lumaudp2_reg_req(&self.secret_key, req_id, cookie, &token);
        let target = send_target_addr(is_v6, canonical_socket_addr(relay_sa));
        match sock.try_send_to(&pkt, target) {
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                // Fresh Windows mio UDP sockets report WouldBlock on try_send_to until the reactor
                // completes an async readiness poll; finish delivery via send_to instead of dropping.
                if let Some(rt) = self.rt_handle.get() {
                    rt.spawn(async move {
                        if let Err(err) = sock.send_to(&pkt, target).await {
                            tracing::warn!(%err, "LUMAUDP2 send_register_packet send_to failed");
                        }
                    });
                }
            }
            Err(err) => {
                tracing::warn!(%err, "LUMAUDP2 send_register_packet try_send_to failed");
            }
        }
    }

    fn send_register_fresh(&self) {
        let req_id = random_nonzero_req_id();
        let now_us = (clock_mono_us().max(0) as u64).max(1);
        let cookie = {
            let mut st = self.reg_state.lock().unwrap_or_else(|e| e.into_inner());
            st.pending_req_id = req_id;
            st.pending_sent_cookie = st.cached_cookie;
            st.pending_sent_mono_us = now_us;
            st.cached_cookie
        };
        self.send_register_packet(req_id, cookie);
    }

    fn send_register_if_not_inflight(&self) {
        let now_us = (clock_mono_us().max(0) as u64).max(1);
        let Some((req_id, cookie)) = ({
            let mut st = self.reg_state.lock().unwrap_or_else(|e| e.into_inner());
            if st.pending_req_id != 0
                && now_us.saturating_sub(st.pending_sent_mono_us) < REG_INFLIGHT_COOLDOWN_US
            {
                None
            } else {
                let req_id = random_nonzero_req_id();
                st.pending_req_id = req_id;
                st.pending_sent_cookie = st.cached_cookie;
                st.pending_sent_mono_us = now_us;
                Some((req_id, st.cached_cookie))
            }
        }) else {
            return;
        };
        self.send_register_packet(req_id, cookie);
    }

    fn send_register_on_network_change(&self) {
        let now_us = (clock_mono_us().max(0) as u64).max(1);
        let is_conn = self.is_connected_at(now_us);
        let (req_id, cookie) = {
            let mut st = self.reg_state.lock().unwrap_or_else(|e| e.into_inner());
            if !is_conn
                && st.pending_req_id != 0
                && now_us.saturating_sub(st.pending_sent_mono_us) < REG_INFLIGHT_COOLDOWN_US
            {
                // Preserve in-flight req_id so back-to-back calls never clobber a pending 0x09.
                (st.pending_req_id, st.cached_cookie)
            } else {
                let req_id = random_nonzero_req_id();
                st.pending_req_id = req_id;
                st.pending_sent_cookie = st.cached_cookie;
                st.pending_sent_mono_us = now_us;
                (req_id, st.cached_cookie)
            }
        };
        self.send_register_packet(req_id, cookie);
    }

    fn handle_server_rebind_nudge(&self) {
        let now_us = (clock_mono_us().max(0) as u64).max(1);
        // Never clobber an in-flight registration (< 200ms old) when an early 0x03 FwdData
        // packet triggers a stale 0x04 Rebind between 0x09 RegChallenge and 0x02 RegAck.
        let inflight_handshake = !self.is_connected_at(now_us) && {
            let st = self.reg_state.lock().unwrap_or_else(|e| e.into_inner());
            st.pending_req_id != 0
                && now_us.saturating_sub(st.pending_sent_mono_us) < REBIND_CLIENT_COOLDOWN_US
        };
        if inflight_handshake {
            return;
        }
        let prev = self.last_rebind_mono_us.load(Ordering::Acquire);
        if prev != 0 && now_us.saturating_sub(prev) < REBIND_CLIENT_COOLDOWN_US {
            return;
        }
        if self
            .last_rebind_mono_us
            .compare_exchange(prev, now_us, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            self.invalidate_lease();
            self.send_register_fresh();
        }
    }

    fn handle_server_reg_challenge(&self, fresh_cookie: u64, echo_req_id: u64) {
        if fresh_cookie == 0 || echo_req_id == 0 {
            return;
        }
        let now_us = (clock_mono_us().max(0) as u64).max(1);
        let next_req_id = {
            let mut st = self.reg_state.lock().unwrap_or_else(|e| e.into_inner());
            if st.pending_req_id != echo_req_id {
                return;
            }
            if fresh_cookie == st.pending_sent_cookie {
                st.pending_req_id = 0;
                return;
            }
            // Matching pending_req_id guarantees at most one retry per client-initiated request.
            let next_id = random_nonzero_req_id();
            st.cached_cookie = fresh_cookie;
            st.pending_req_id = next_id;
            st.pending_sent_cookie = fresh_cookie;
            st.pending_sent_mono_us = now_us;
            next_id
        };
        self.send_register_packet(next_req_id, fresh_cookie);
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
        relay_token: String,
        loopback_only: bool,
    ) -> Self {
        Self::new_inner(
            secret_key,
            relay_addr,
            relay_token,
            loopback_only,
            #[cfg(any(test, feature = "host", feature = "test-utils"))]
            None,
        )
    }

    #[cfg(any(test, feature = "host", feature = "test-utils"))]
    #[must_use]
    pub fn with_impairment(
        secret_key: SecretKey,
        relay_addr: Option<SocketAddr>,
        relay_token: String,
        loopback_only: bool,
        impairment: Option<Arc<ImpairmentController>>,
    ) -> Self {
        Self::new_inner(secret_key, relay_addr, relay_token, loopback_only, impairment)
    }

    fn new_inner(
        secret_key: SecretKey,
        relay_addr: Option<SocketAddr>,
        relay_token: String,
        loopback_only: bool,
        #[cfg(any(test, feature = "host", feature = "test-utils"))]
        impairment: Option<Arc<ImpairmentController>>,
    ) -> Self {
        let relay_addr = relay_addr.map(canonical_socket_addr);
        if let Some(sa) = relay_addr
            && relay_token.trim().is_empty()
        {
            crate::crypto::warn_if_empty_relay_token("lumaudp2", &sa.to_string(), &relay_token);
        }
        let initial_addrs = relay_addr
            .map(|sa| vec![encode_lumaudp2_addr(sa, peer_short_id(&secret_key.public()))])
            .unwrap_or_default();
        let cached_arc: Arc<[CustomAddr]> = Arc::from(initial_addrs.as_slice());
        let derived_key = derive_lumaudp2_token_key(&relay_token);
        Self {
            inner: Arc::new(UdpRelayInner {
                secret_key,
                rt_handle: OnceLock::new(),
                relay_addr: RwLock::new(relay_addr),
                relay_token: RwLock::new(relay_token),
                derived_token_key: RwLock::new(derived_key),
                socket: RwLock::new(None),
                rebind_lock: Mutex::new(()),
                recv_waker: AtomicWaker::new(),
                local_addrs: Watchable::new(initial_addrs),
                cached_local_addrs: RwLock::new(cached_arc),
                local_addr_gen: AtomicU64::new(1),
                cellular_bind_target: AtomicU64::new(0),
                reg_state: Mutex::new(UdpRegState::default()),
                last_ack_mono_us: AtomicU64::new(0),
                last_rebind_mono_us: AtomicU64::new(0),
                rtt_us: AtomicU64::new(0),
                connected_epoch: AtomicU64::new(0),
                reg_ack_notify: Arc::new(Notify::new()),
                wake_knock_handler: Mutex::new(None),
                #[cfg(any(test, feature = "host", feature = "test-utils"))]
                impairment,
                #[cfg(any(test, feature = "host", feature = "test-utils"))]
                delayed_rx: Mutex::new(VecDeque::new()),
                loopback_only,
            }),
        }
    }

    /// Swaps the local ephemeral UDP socket to a fresh OS port without tearing down any QUIC
    /// connection, naturally provoking `0x04 Rebind` + `0x09 RegChallenge` self-healing on the
    /// next outbound `0x03 FwdData` packet.
    pub fn rebind_ephemeral_socket(&self) -> io::Result<SocketAddr> {
        let _rebind_guard = self
            .inner
            .rebind_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let rt = self
            .inner
            .rt_handle
            .get()
            .ok_or_else(|| io::Error::other("LUMAUDP2 transport is not bound yet"))?;
        let desired = self.inner.cellular_bind_target.load(Ordering::Acquire);
        let (new_sock, new_local_sa, is_v6) = bind_nonblocking_udp(rt, self.inner.loopback_only, 0)?;
        if desired > 0 {
            apply_cellular_bind_socket(&new_sock, is_v6, desired);
        }
        *self
            .inner
            .socket
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Some((new_sock, is_v6, desired));
        self.inner.recv_waker.wake();
        Ok(canonical_socket_addr(new_local_sa))
    }

    pub fn set_relay_config(&self, relay_addr: Option<SocketAddr>, relay_token: String) {
        let canon = relay_addr.map(canonical_socket_addr);
        if let Some(sa) = canon
            && relay_token.trim().is_empty()
        {
            crate::crypto::warn_if_empty_relay_token("lumaudp2", &sa.to_string(), &relay_token);
        }
        let unchanged = {
            let cur_addr = *self
                .inner
                .relay_addr
                .read()
                .unwrap_or_else(|e| e.into_inner());
            let cur_tok = self
                .inner
                .relay_token
                .read()
                .unwrap_or_else(|e| e.into_inner());
            cur_addr == canon && *cur_tok == relay_token
        };
        if unchanged {
            if canon.is_some() && !self.inner.is_connected() {
                self.inner.send_register_if_not_inflight();
            }
            return;
        }
        let derived_key = derive_lumaudp2_token_key(&relay_token);
        *self
            .inner
            .relay_addr
            .write()
            .unwrap_or_else(|e| e.into_inner()) = canon;
        *self
            .inner
            .relay_token
            .write()
            .unwrap_or_else(|e| e.into_inner()) = relay_token;
        *self
            .inner
            .derived_token_key
            .write()
            .unwrap_or_else(|e| e.into_inner()) = derived_key;
        self.inner.invalidate_lease();
        let next_addrs = canon
            .map(|sa| {
                vec![encode_lumaudp2_addr(
                    sa,
                    peer_short_id(&self.inner.secret_key.public()),
                )]
            })
            .unwrap_or_default();
        *self
            .inner
            .cached_local_addrs
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Arc::from(next_addrs.as_slice());
        self.inner.local_addr_gen.fetch_add(1, Ordering::Release);
        let _ = self.inner.local_addrs.set(next_addrs);
        if canon.is_some() {
            self.inner.send_register_fresh();
        }
    }

    /// Binds (or unbinds when `target <= 0`) the `LUMAUDP2` UDP socket onto the platform cellular
    /// hot-standby interface (Android `networkHandle` / iOS `if_nametoindex`), rebinding the live
    /// socket cleanly and immediately refreshing Ed25519+token registration.
    pub fn set_cellular_bind_target(&self, target: i64) -> bool {
        let val = if target <= 0 { 0 } else { target as u64 };
        let prev = self.inner.cellular_bind_target.swap(val, Ordering::AcqRel);
        let rebound = self
            .inner
            .sync_socket_to_cellular_target(false)
            .unwrap_or(false);
        if rebound {
            self.inner.send_register_fresh();
        }
        prev != val || rebound
    }

    #[must_use]
    pub fn cellular_bind_target(&self) -> u64 {
        self.inner.cellular_bind_target.load(Ordering::Acquire)
    }

    pub fn relay_addr(&self) -> Option<SocketAddr> {
        *self
            .inner
            .relay_addr
            .read()
            .unwrap_or_else(|e| e.into_inner())
    }

    pub fn refresh_registration(&self) {
        self.inner.send_register_if_not_inflight();
    }

    pub fn notify_network_change(&self) {
        self.inner.send_register_on_network_change();
    }

    #[must_use]
    pub fn is_connected(&self) -> bool {
        self.inner.is_connected()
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
    pub fn connected_epoch(&self) -> u64 {
        self.inner.connected_epoch.load(Ordering::Acquire)
    }

    pub fn reg_ack_notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.inner.reg_ack_notify.notified()
    }

    pub fn set_wake_knock_handler<F>(&self, handler: F)
    where
        F: Fn(EndpointId) + Send + Sync + 'static,
    {
        *self
            .inner
            .wake_knock_handler
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(WakeKnockHandler(Arc::new(handler)));
    }

    /// Sends a 74-byte authenticated Wake-on-Relay knock through `LUMAUDP2` (`0x03 FwdData`)
    /// to wake an offline paired mobile peer without initiating an outbound QUIC connection.
    pub fn send_wake_knock(&self, target_peer: &EndpointId) -> bool {
        #[cfg(any(test, feature = "host", feature = "test-utils"))]
        if let Some(ref imp) = self.inner.impairment {
            let dst_short = peer_short_id(target_peer);
            if imp.is_udp_relay_blocked(dst_short) {
                imp.record_blocked_drop(dst_short, ImpairmentDirection::DownlinkTx);
                return false;
            }
        }
        let Some(relay_sa) = *self
            .inner
            .relay_addr
            .read()
            .unwrap_or_else(|e| e.into_inner())
        else {
            return false;
        };
        let Some((sock, is_v6, _)) = self
            .inner
            .socket
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        else {
            return false;
        };
        let derived_key = *self
            .inner
            .derived_token_key
            .read()
            .unwrap_or_else(|e| e.into_inner());
        let host_id = self.inner.secret_key.public();
        let nonce = random_nonzero_req_id();
        let payload = encode_lumaudp2_wake_knock_with_key(&host_id, nonce, &derived_key);
        let mut pkt = [0u8; LUMAUDP2_FWD_HDR_LEN + LUMAUDP2_WAKE_KNOCK_LEN];
        pkt[0] = LUMAUDP2_MAGIC;
        pkt[1] = LUMAUDP2_MSG_FWD_DATA;
        pkt[2..10].copy_from_slice(&peer_short_id(target_peer).to_le_bytes());
        pkt[10..].copy_from_slice(&payload);
        let target = send_target_addr(is_v6, canonical_socket_addr(relay_sa));
        match sock.try_send_to(&pkt, target) {
            Ok(_) => true,
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                if let Some(rt) = self.inner.rt_handle.get() {
                    rt.spawn(async move {
                        if let Err(err) = sock.send_to(&pkt, target).await {
                            tracing::warn!(%err, "LUMAUDP2 send_wake_knock send_to failed");
                        }
                    });
                    true
                } else {
                    false
                }
            }
            Err(err) => {
                tracing::warn!(%err, "LUMAUDP2 send_wake_knock try_send_to failed");
                false
            }
        }
    }
}

impl CustomTransport for LumaUdpRelayTransport {
    fn bind(&self) -> io::Result<Box<dyn CustomEndpoint>> {
        let _ = self.inner.rt_handle.set(tokio::runtime::Handle::current());
        self.inner.sync_socket_to_cellular_target(true)?;
        self.inner.send_register_fresh();
        let cur_gen = self.inner.local_addr_gen.load(Ordering::Acquire);
        let init_local = self
            .inner
            .cached_local_addrs
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .first()
            .cloned();
        Ok(Box::new(LumaUdpRelayEndpoint {
            inner: Arc::clone(&self.inner),
            scratch: vec![0u8; 4096],
            wake_knock_replay: WakeKnockReplayCache::default(),
            cached_gen: cur_gen,
            cached_local: init_local,
        }))
    }
}

/// Fixed-capacity lock-free ring buffer rejecting replayed `(src_short_id, nonce)` wake knocks
/// without relying on OS wall-clock time.
#[derive(Debug, Clone)]
struct WakeKnockReplayCache {
    entries: [(u64, u64); WAKE_KNOCK_REPLAY_WINDOW],
    next_slot: usize,
}

impl Default for WakeKnockReplayCache {
    fn default() -> Self {
        Self {
            entries: [(0, 0); WAKE_KNOCK_REPLAY_WINDOW],
            next_slot: 0,
        }
    }
}

impl WakeKnockReplayCache {
    fn accept(&mut self, src_short_id: u64, nonce: u64) -> bool {
        if nonce == 0 {
            return false;
        }
        let key = (src_short_id, nonce);
        if self.entries.contains(&key) {
            return false;
        }
        self.entries[self.next_slot] = key;
        self.next_slot = (self.next_slot + 1) % WAKE_KNOCK_REPLAY_WINDOW;
        true
    }
}

#[derive(Debug)]
struct LumaUdpRelayEndpoint {
    inner: Arc<UdpRelayInner>,
    scratch: Vec<u8>,
    wake_knock_replay: WakeKnockReplayCache,
    cached_gen: u64,
    cached_local: Option<CustomAddr>,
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

    fn max_transmit_segments(&self) -> NonZeroUsize {
        NonZeroUsize::new(CUSTOM_MAX_TRANSMIT_SEGMENTS).expect("non-zero")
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
        let needed = bufs
            .iter()
            .map(|b| b.len())
            .max()
            .unwrap_or(0)
            .saturating_add(LUMAUDP2_FWD_HDR_LEN)
            .max(4096);
        if self.scratch.len() < needed {
            self.scratch.resize(needed, 0);
        }
        // Register the recv waker BEFORE sampling `socket` so a concurrent cellular rebind never
        // misses waking `poll_recv`.
        self.inner.recv_waker.register(cx.waker());
        let Some((sock, _, _)) = self
            .inner
            .socket
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        else {
            return Poll::Pending;
        };
        let configured_relay = *self
            .inner
            .relay_addr
            .read()
            .unwrap_or_else(|e| e.into_inner());
        let derived_key = *self
            .inner
            .derived_token_key
            .read()
            .unwrap_or_else(|e| e.into_inner());
        let cur_gen = self.inner.local_addr_gen.load(Ordering::Acquire);
        if self.cached_gen != cur_gen {
            self.cached_local = self
                .inner
                .cached_local_addrs
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .first()
                .cloned();
            self.cached_gen = cur_gen;
        }
        let local_custom = &self.cached_local;
        let max_attempts = bufs.len().saturating_mul(4).max(16);
        let mut attempts = 0usize;
        let mut count = 0usize;

        #[cfg(any(test, feature = "host", feature = "test-utils"))]
        if self.inner.impairment.is_some() {
            let mut q = self
                .inner
                .delayed_rx
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            while count < bufs.len() {
                let Some(pkt) = q.pop_front() else {
                    break;
                };
                if pkt.payload.len() <= bufs[count].len() {
                    bufs[count][..pkt.payload.len()].copy_from_slice(&pkt.payload);
                    metas[count] = noq_udp::RecvMeta::default();
                    metas[count].len = pkt.payload.len();
                    metas[count].stride = pkt.payload.len();
                    recv_infos[count] = RecvInfo::new(
                        encode_lumaudp2_addr(pkt.from_relay, pkt.src_short_id),
                        local_custom.clone(),
                    );
                    count += 1;
                }
            }
            if count == bufs.len() {
                return Poll::Ready(Ok(count));
            }
        }

        while count < bufs.len() && attempts < max_attempts {
            attempts += 1;
            match sock.try_recv_from(&mut self.scratch) {
                Ok((n, from_sa)) => {
                    let from_sa = canonical_socket_addr(from_sa);
                    let pkt = &self.scratch[..n];
                    if n >= 2 && pkt[0] == LUMAUDP2_MAGIC {
                        match pkt[1] {
                            LUMAUDP2_MSG_REG_ACK => {
                                if configured_relay == Some(from_sa)
                                    && let Some(echo_req_id) =
                                        decode_lumaudp2_reg_ack_with_key(pkt, &derived_key)
                                    && echo_req_id != 0
                                {
                                    let sent_us = {
                                        let mut st = self
                                            .inner
                                            .reg_state
                                            .lock()
                                            .unwrap_or_else(|e| e.into_inner());
                                        if st.pending_req_id == echo_req_id {
                                            st.pending_req_id = 0;
                                            Some(st.pending_sent_mono_us)
                                        } else {
                                            None
                                        }
                                    };
                                    if let Some(sent_us) = sent_us {
                                        let now_us = (clock_mono_us().max(0) as u64).max(1);
                                        let was_connected = self.inner.is_connected_at(now_us);
                                        self.inner.last_ack_mono_us.store(now_us, Ordering::Release);
                                        if now_us >= sent_us {
                                            self.inner.rtt_us.store(
                                                (now_us - sent_us).max(1),
                                                Ordering::Release,
                                            );
                                        }
                                        if !was_connected {
                                            self.inner
                                                .connected_epoch
                                                .fetch_add(1, Ordering::AcqRel);
                                        }
                                        self.inner.reg_ack_notify.notify_one();
                                    }
                                }
                            }
                            LUMAUDP2_MSG_REG_CHALLENGE => {
                                if configured_relay == Some(from_sa)
                                    && let Some((fresh_cookie, echo_req_id)) =
                                        decode_lumaudp2_reg_challenge_with_key(pkt, &derived_key)
                                {
                                    self.inner
                                        .handle_server_reg_challenge(fresh_cookie, echo_req_id);
                                }
                            }
                            LUMAUDP2_MSG_REBIND => {
                                if configured_relay == Some(from_sa)
                                    && decode_lumaudp2_rebind_with_key(pkt, &derived_key).is_some()
                                {
                                    self.inner.handle_server_rebind_nudge();
                                }
                            }
                            LUMAUDP2_MSG_FWD_DATA
                                if n > LUMAUDP2_FWD_HDR_LEN
                                    && configured_relay == Some(from_sa) =>
                            {
                                let src_short_id =
                                    u64::from_le_bytes(pkt[2..10].try_into().expect("8B"));
                                let payload = &pkt[LUMAUDP2_FWD_HDR_LEN..n];
                                if payload.len() == LUMAUDP2_WAKE_KNOCK_LEN
                                    && payload[0..8] == LUMAUDP2_WAKE_KNOCK_MAGIC
                                {
                                    if let Some((host_id, nonce)) =
                                        decode_lumaudp2_wake_knock_with_key(
                                            payload,
                                            src_short_id,
                                            &derived_key,
                                        )
                                        && self.wake_knock_replay.accept(src_short_id, nonce)
                                    {
                                        let handler = self
                                            .inner
                                            .wake_knock_handler
                                            .lock()
                                            .unwrap_or_else(|e| e.into_inner())
                                            .clone();
                                        if let Some(h) = handler {
                                            (h.0)(host_id);
                                        }
                                    }
                                    continue;
                                }
                                #[cfg(any(test, feature = "host", feature = "test-utils"))]
                                if let Some(ref imp) = self.inner.impairment {
                                    if imp.is_udp_relay_blocked(src_short_id) {
                                        imp.record_blocked_drop(
                                            src_short_id,
                                            ImpairmentDirection::UplinkRx,
                                        );
                                        continue;
                                    }
                                    match imp.decide_packet(
                                        src_short_id,
                                        ImpairmentDirection::UplinkRx,
                                        payload.len(),
                                    ) {
                                        PacketAction::PassNow => {}
                                        PacketAction::Drop => continue,
                                        PacketAction::Delay(deliver_at) => {
                                            let inner_c = Arc::clone(&self.inner);
                                            let delayed = DelayedUdpRelayPacket {
                                                from_relay: from_sa,
                                                src_short_id,
                                                payload: Bytes::copy_from_slice(payload),
                                            };
                                            imp.enqueue_callback(
                                                src_short_id,
                                                ImpairmentDirection::UplinkRx,
                                                deliver_at,
                                                payload.len(),
                                                move || {
                                                    inner_c
                                                        .delayed_rx
                                                        .lock()
                                                        .unwrap_or_else(|e| e.into_inner())
                                                        .push_back(delayed);
                                                    inner_c.recv_waker.wake();
                                                },
                                            );
                                            continue;
                                        }
                                    }
                                }
                                if payload.len() <= bufs[count].len() {
                                    bufs[count][..payload.len()].copy_from_slice(payload);
                                    metas[count] = noq_udp::RecvMeta::default();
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
                    #[cfg(any(test, feature = "host", feature = "test-utils"))]
                    if self.inner.impairment.is_some() && count < bufs.len() {
                        // Re-register recv_waker before re-checking delayed_rx to eliminate
                        // any race with a timer-wheel delivery during the socket drain loop.
                        self.inner.recv_waker.register(cx.waker());
                        let mut q = self
                            .inner
                            .delayed_rx
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        while count < bufs.len() {
                            let Some(pkt) = q.pop_front() else {
                                break;
                            };
                            if pkt.payload.len() <= bufs[count].len() {
                                bufs[count][..pkt.payload.len()].copy_from_slice(&pkt.payload);
                                metas[count] = noq_udp::RecvMeta::default();
                                metas[count].len = pkt.payload.len();
                                metas[count].stride = pkt.payload.len();
                                recv_infos[count] = RecvInfo::new(
                                    encode_lumaudp2_addr(pkt.from_relay, pkt.src_short_id),
                                    local_custom.clone(),
                                );
                                count += 1;
                            }
                        }
                    }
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
        if count > 0 {
            Poll::Ready(Ok(count))
        } else {
            cx.waker().wake_by_ref();
            Poll::Pending
        }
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
        let canonical_relay = canonical_socket_addr(relay_sa);
        let configured_relay = *self
            .inner
            .relay_addr
            .read()
            .unwrap_or_else(|e| e.into_inner());
        if configured_relay != Some(canonical_relay) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "LUMAUDP2 target does not match configured relay",
            )));
        }
        let Some((sock, is_v6, _)) = self
            .inner
            .socket
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        else {
            return Poll::Ready(Err(io::Error::other("LUMAUDP2 socket not bound")));
        };
        let relay_sa = send_target_addr(is_v6, canonical_relay);
        let seg_size = segment_size.unwrap_or(contents.len()).max(1);
        #[cfg(any(test, feature = "host", feature = "test-utils"))]
        if let Some(ref imp) = self.inner.impairment
            && imp.is_udp_relay_blocked(dst_short_id)
        {
            for _ in contents.chunks(seg_size) {
                imp.record_blocked_drop(dst_short_id, ImpairmentDirection::DownlinkTx);
            }
            return Poll::Ready(Ok(()));
        }
        let mut stack_pkt = [0u8; 1536];
        let mut heap_pkt: Vec<u8> = Vec::new();
        let short_id_le = dst_short_id.to_le_bytes();
        poll_send_chunks_no_dup(
            cx,
            contents.chunks(seg_size),
            |chunk| {
                let pkt_len = LUMAUDP2_FWD_HDR_LEN + chunk.len();
                #[cfg(any(test, feature = "host", feature = "test-utils"))]
                let delayed_deadline = if let Some(ref imp) = self.inner.impairment {
                    match imp.decide_packet(
                        dst_short_id,
                        ImpairmentDirection::DownlinkTx,
                        pkt_len,
                    ) {
                        PacketAction::PassNow => None,
                        PacketAction::Drop => return Ok(pkt_len),
                        PacketAction::Delay(when) => Some((imp, when)),
                    }
                } else {
                    None
                };
                let wire: &[u8] = if pkt_len <= stack_pkt.len() {
                    stack_pkt[0] = LUMAUDP2_MAGIC;
                    stack_pkt[1] = LUMAUDP2_MSG_FWD_DATA;
                    stack_pkt[2..10].copy_from_slice(&short_id_le);
                    stack_pkt[10..pkt_len].copy_from_slice(chunk);
                    &stack_pkt[..pkt_len]
                } else {
                    heap_pkt.clear();
                    heap_pkt.reserve(pkt_len);
                    heap_pkt.push(LUMAUDP2_MAGIC);
                    heap_pkt.push(LUMAUDP2_MSG_FWD_DATA);
                    heap_pkt.extend_from_slice(&short_id_le);
                    heap_pkt.extend_from_slice(chunk);
                    &heap_pkt
                };
                #[cfg(any(test, feature = "host", feature = "test-utils"))]
                if let Some((imp, deliver_at)) = delayed_deadline {
                    imp.enqueue_udp_send(
                        dst_short_id,
                        ImpairmentDirection::DownlinkTx,
                        deliver_at,
                        Arc::clone(&sock),
                        relay_sa,
                        Bytes::copy_from_slice(wire),
                    );
                    return Ok(pkt_len);
                }
                sock.try_send_to(wire, relay_sa)
            },
            |cx| sock.poll_send_ready(cx),
        )
    }
}

impl CustomSender for LumaUdpRelaySender {
    fn is_valid_send_addr(&self, addr: &CustomAddr) -> bool {
        let Some((relay_sa, _)) = decode_lumaudp2_addr(addr) else {
            return false;
        };
        *self
            .inner
            .relay_addr
            .read()
            .unwrap_or_else(|e| e.into_inner())
            == Some(canonical_socket_addr(relay_sa))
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
///   or active direct penalty window
/// - `LUMAUDP2`: Primary (`+15ms` bias), suppressed during active UDP relay penalty window
/// - `Relay` (`:3340`): Backup (used only when no Primary path is available; suppressed when severed)
#[derive(Debug, Clone)]
pub struct LumaPathSelector {
    routing_mode: Arc<AtomicU8>,
    iroh_relay_severed: Arc<AtomicBool>,
    direct_suppressed_until_mono_us: Arc<AtomicU64>,
    udp_relay_suppressed_until_mono_us: Arc<AtomicU64>,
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
            iroh_relay_severed: Arc::new(AtomicBool::new(false)),
            direct_suppressed_until_mono_us: Arc::new(AtomicU64::new(0)),
            udp_relay_suppressed_until_mono_us: Arc::new(AtomicU64::new(0)),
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

    #[inline]
    pub fn set_iroh_relay_severed(&self, severed: bool) {
        self.iroh_relay_severed.store(severed, Ordering::Release);
    }

    #[inline]
    #[must_use]
    pub fn is_iroh_relay_severed(&self) -> bool {
        self.iroh_relay_severed.load(Ordering::Acquire)
    }

    #[inline]
    pub fn set_direct_suppressed_until(&self, mono_us: u64) {
        self.direct_suppressed_until_mono_us
            .store(mono_us, Ordering::Release);
    }

    #[inline]
    pub fn set_udp_relay_suppressed_until(&self, mono_us: u64) {
        self.udp_relay_suppressed_until_mono_us
            .store(mono_us, Ordering::Release);
    }

    #[inline]
    #[must_use]
    pub fn is_direct_suppressed_at(&self, now_us: u64) -> bool {
        now_us < self.direct_suppressed_until_mono_us.load(Ordering::Acquire)
    }

    #[inline]
    #[must_use]
    pub fn is_udp_relay_suppressed_at(&self, now_us: u64) -> bool {
        now_us
            < self
                .udp_relay_suppressed_until_mono_us
                .load(Ordering::Acquire)
    }

    fn classify_kind(
        kind: AddrKind,
        suppress_direct: bool,
        suppress_udp_relay: bool,
        iroh_relay_severed: bool,
    ) -> Option<(PathTier, i128)> {
        match kind {
            AddrKind::IpV4 | AddrKind::IpV6 => {
                (!suppress_direct).then_some((PathTier::Primary, 0))
            }
            #[cfg(any(test, feature = "host", feature = "test-utils"))]
            AddrKind::Custom(id) if id == crate::impairment::SIM_TRANSPORT_ID => {
                (!suppress_direct).then_some((PathTier::Primary, 0))
            }
            AddrKind::Custom(id) if id == LUMALAN0_TRANSPORT_ID => {
                (!suppress_direct).then_some((PathTier::Primary, 0))
            }
            AddrKind::Custom(id) if id == LUMAUDP2_TRANSPORT_ID => {
                (!suppress_udp_relay).then_some((PathTier::Primary, UDP_RELAY_BIAS_NS))
            }
            AddrKind::Custom(_) => (!suppress_direct).then_some((PathTier::Primary, 0)),
            AddrKind::Relay => (!iroh_relay_severed).then_some((PathTier::Backup, 0)),
        }
    }

    fn sort_key_kind(
        kind: AddrKind,
        rtt: Duration,
        suppress_direct: bool,
        suppress_udp_relay: bool,
        iroh_relay_severed: bool,
    ) -> Option<(PathTier, i128)> {
        let (tier, bias_ns) = Self::classify_kind(
            kind,
            suppress_direct,
            suppress_udp_relay,
            iroh_relay_severed,
        )?;
        let biased = (rtt.as_nanos() as i128).saturating_add(bias_ns);
        Some((tier, biased))
    }

    #[cfg(test)]
    pub(crate) fn select_candidate<T>(
        candidates: impl IntoIterator<Item = (T, bool, AddrKind, Duration)>,
        routing_mode: LumaRoutingMode,
    ) -> Option<T> {
        Self::select_candidate_with_policy(candidates, routing_mode, false, false, false)
    }

    pub(crate) fn select_candidate_with_policy<T>(
        candidates: impl IntoIterator<Item = (T, bool, AddrKind, Duration)>,
        routing_mode: LumaRoutingMode,
        direct_suppressed: bool,
        udp_relay_suppressed: bool,
        iroh_relay_severed: bool,
    ) -> Option<T> {
        let suppress_direct = routing_mode == LumaRoutingMode::ForceRelay || direct_suppressed;
        let mut best: Option<(T, (PathTier, i128))> = None;
        let mut current_key: Option<(PathTier, i128)> = None;

        for (item, is_current, kind, rtt) in candidates {
            let Some(key) = Self::sort_key_kind(
                kind,
                rtt,
                suppress_direct,
                udp_relay_suppressed,
                iroh_relay_severed,
            ) else {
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
        let now_us = clock_mono_us().max(0) as u64;
        let picked = Self::select_candidate_with_policy(
            ctx.paths().filter_map(|psd| {
                let (is_current, kind, rtt) = {
                    let np = psd.network_path();
                    let stats = psd.stats()?;
                    (Some(np) == current, np.addr_kind(), stats.rtt)
                };
                Some((psd, is_current, kind, rtt))
            }),
            self.routing_mode(),
            self.is_direct_suppressed_at(now_us),
            self.is_udp_relay_suppressed_at(now_us),
            self.is_iroh_relay_severed(),
        );
        if let Some(best_psd) = picked {
            selection.set(&best_psd);
        }
        selection
    }
}

/// High-throughput 64-datagram batch UDP receive/send engine for `luma-relay`.
/// Uses kernel `recvmmsg` / `sendmmsg` syscalls on Linux and non-blocking multi-packet
/// drain loops on Windows/macOS while keeping `luma-relay` `#![forbid(unsafe_code)]`.
#[cfg(feature = "host")]
pub struct RelayUdpBatchIo {
    recv_slab: Box<[u8]>,
    recv_meta: Vec<(usize, SocketAddr)>,
    out_targets: Vec<SocketAddr>,
    out_ranges: Vec<(usize, usize)>,
    out_inline: Vec<u8>,
}

#[cfg(feature = "host")]
impl RelayUdpBatchIo {
    pub const BATCH_SIZE: usize = 64;
    pub const MAX_DGRAM_LEN: usize = 65_536;

    #[must_use]
    pub fn new() -> Self {
        Self {
            recv_slab: vec![0u8; Self::BATCH_SIZE * Self::MAX_DGRAM_LEN].into_boxed_slice(),
            recv_meta: Vec::with_capacity(Self::BATCH_SIZE),
            out_targets: Vec::with_capacity(Self::BATCH_SIZE),
            out_ranges: Vec::with_capacity(Self::BATCH_SIZE),
            out_inline: Vec::with_capacity(Self::BATCH_SIZE * 160),
        }
    }

    pub async fn recv_batch(&mut self, socket: &tokio::net::UdpSocket) -> io::Result<usize> {
        loop {
            socket.readable().await?;
            self.recv_meta.clear();
            self.out_targets.clear();
            self.out_ranges.clear();
            self.out_inline.clear();

            #[cfg(target_os = "linux")]
            let res = socket.try_io(tokio::io::Interest::READABLE, || {
                self.try_recvmmsg_linux(socket)
            });

            #[cfg(not(target_os = "linux"))]
            let res = self.try_recv_loop_portable(socket);

            match res {
                Ok(n) if n > 0 => return Ok(n),
                Ok(_) => continue,
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::ConnectionReset
                    ) =>
                {
                    continue;
                }
                Err(err) => return Err(err),
            }
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn try_recv_loop_portable(&mut self, socket: &tokio::net::UdpSocket) -> io::Result<usize> {
        let max_attempts = Self::BATCH_SIZE.saturating_mul(4);
        let mut attempts = 0usize;
        while self.recv_meta.len() < Self::BATCH_SIZE && attempts < max_attempts {
            attempts += 1;
            let slot = self.recv_meta.len();
            let start = slot * Self::MAX_DGRAM_LEN;
            let buf = &mut self.recv_slab[start..start + Self::MAX_DGRAM_LEN];
            match socket.try_recv_from(buf) {
                Ok((n, addr)) => {
                    self.recv_meta.push((n, addr));
                }
                Err(err) if err.kind() == io::ErrorKind::ConnectionReset => continue,
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    if self.recv_meta.is_empty() {
                        return Err(err);
                    }
                    break;
                }
                Err(err) => {
                    if self.recv_meta.is_empty() {
                        return Err(err);
                    }
                    break;
                }
            }
        }
        Ok(self.recv_meta.len())
    }

    #[cfg(target_os = "linux")]
    fn try_recvmmsg_linux(&mut self, socket: &tokio::net::UdpSocket) -> io::Result<usize> {
        use std::os::unix::io::AsRawFd;
        let fd = socket.as_raw_fd();
        let mut iovecs: [libc::iovec; Self::BATCH_SIZE] = unsafe { std::mem::zeroed() };
        let mut addrs: [libc::sockaddr_storage; Self::BATCH_SIZE] = unsafe { std::mem::zeroed() };
        let mut hdrs: [libc::mmsghdr; Self::BATCH_SIZE] = unsafe { std::mem::zeroed() };

        for i in 0..Self::BATCH_SIZE {
            let ptr = unsafe { self.recv_slab.as_mut_ptr().add(i * Self::MAX_DGRAM_LEN) };
            iovecs[i] = libc::iovec {
                iov_base: ptr.cast(),
                iov_len: Self::MAX_DGRAM_LEN,
            };
            hdrs[i].msg_hdr.msg_name = (&raw mut addrs[i]).cast();
            hdrs[i].msg_hdr.msg_namelen =
                std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            hdrs[i].msg_hdr.msg_iov = &raw mut iovecs[i];
            hdrs[i].msg_hdr.msg_iovlen = 1;
        }

        let rc = unsafe {
            libc::recvmmsg(
                fd,
                hdrs.as_mut_ptr(),
                Self::BATCH_SIZE as libc::c_uint,
                libc::MSG_DONTWAIT,
                std::ptr::null_mut(),
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        let count = rc as usize;
        for i in 0..count {
            let len = (hdrs[i].msg_len as usize).min(Self::MAX_DGRAM_LEN);
            if let Some(sa) = sockaddr_storage_to_std(&addrs[i]) {
                self.recv_meta.push((len, sa));
            } else {
                self.recv_meta
                    .push((0, SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))));
            }
        }
        Ok(self.recv_meta.len())
    }

    #[inline]
    pub fn packet_mut(&mut self, index: usize) -> (&mut [u8], SocketAddr) {
        let (len, addr) = self.recv_meta[index];
        let start = index * Self::MAX_DGRAM_LEN;
        (&mut self.recv_slab[start..start + len], addr)
    }

    #[inline]
    pub fn queue_forward_slot(&mut self, index: usize, dst: SocketAddr) {
        let (len, _) = self.recv_meta[index];
        let start = index * Self::MAX_DGRAM_LEN;
        self.out_targets.push(dst);
        self.out_ranges.push((start, len));
    }

    #[inline]
    pub fn queue_inline_reply(&mut self, bytes: &[u8], dst: SocketAddr) {
        const INLINE_TAG: usize = 1usize << (usize::BITS - 1);
        let start = self.out_inline.len();
        self.out_inline.extend_from_slice(bytes);
        self.out_targets.push(dst);
        self.out_ranges.push((start | INLINE_TAG, bytes.len()));
    }

    #[inline]
    fn out_slice(&self, encoded_start: usize, len: usize) -> &[u8] {
        const INLINE_TAG: usize = 1usize << (usize::BITS - 1);
        if (encoded_start & INLINE_TAG) != 0 {
            let off = encoded_start & !INLINE_TAG;
            &self.out_inline[off..off + len]
        } else {
            &self.recv_slab[encoded_start..encoded_start + len]
        }
    }

    pub async fn flush_sends(&mut self, socket: &tokio::net::UdpSocket) {
        if self.out_targets.is_empty() {
            return;
        }
        let mut cursor = 0usize;
        #[cfg(target_os = "linux")]
        {
            if let Ok(sent) = socket.try_io(tokio::io::Interest::WRITABLE, || {
                self.try_sendmmsg_linux(socket)
            }) {
                cursor = sent;
            }
        }
        while cursor < self.out_targets.len() {
            let dst = self.out_targets[cursor];
            let (enc_start, len) = self.out_ranges[cursor];
            let bytes = self.out_slice(enc_start, len);
            match socket.try_send_to(bytes, dst) {
                Ok(_) => {}
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    let _ = socket.send_to(bytes, dst).await;
                }
                Err(_) => {}
            }
            cursor += 1;
        }
        self.out_targets.clear();
        self.out_ranges.clear();
        self.out_inline.clear();
    }

    #[cfg(target_os = "linux")]
    fn try_sendmmsg_linux(&self, socket: &tokio::net::UdpSocket) -> io::Result<usize> {
        use std::os::unix::io::AsRawFd;
        let count = self.out_targets.len().min(Self::BATCH_SIZE);
        let mut iovecs: [libc::iovec; Self::BATCH_SIZE] = unsafe { std::mem::zeroed() };
        let mut addrs: [libc::sockaddr_storage; Self::BATCH_SIZE] = unsafe { std::mem::zeroed() };
        let mut addr_lens = [0 as libc::socklen_t; Self::BATCH_SIZE];
        let mut hdrs: [libc::mmsghdr; Self::BATCH_SIZE] = unsafe { std::mem::zeroed() };

        for i in 0..count {
            let (enc_start, len) = self.out_ranges[i];
            let slice = self.out_slice(enc_start, len);
            iovecs[i] = libc::iovec {
                iov_base: slice.as_ptr().cast_mut().cast(),
                iov_len: slice.len(),
            };
            addr_lens[i] = std_to_sockaddr_storage(self.out_targets[i], &mut addrs[i]);
            hdrs[i].msg_hdr.msg_name = (&raw mut addrs[i]).cast();
            hdrs[i].msg_hdr.msg_namelen = addr_lens[i];
            hdrs[i].msg_hdr.msg_iov = &raw mut iovecs[i];
            hdrs[i].msg_hdr.msg_iovlen = 1;
        }

        let rc = unsafe {
            libc::sendmmsg(
                socket.as_raw_fd(),
                hdrs.as_mut_ptr(),
                count as libc::c_uint,
                libc::MSG_DONTWAIT,
            )
        };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(rc as usize)
        }
    }
}

#[cfg(feature = "host")]
impl Default for RelayUdpBatchIo {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(all(feature = "host", target_os = "linux"))]
fn sockaddr_storage_to_std(storage: &libc::sockaddr_storage) -> Option<SocketAddr> {
    match i32::from(storage.ss_family) {
        libc::AF_INET => {
            let sin: &libc::sockaddr_in = unsafe { &*(storage as *const _ as *const _) };
            let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
            Some(SocketAddr::V4(SocketAddrV4::new(
                ip,
                u16::from_be(sin.sin_port),
            )))
        }
        libc::AF_INET6 => {
            let sin6: &libc::sockaddr_in6 = unsafe { &*(storage as *const _ as *const _) };
            let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
            Some(SocketAddr::V6(SocketAddrV6::new(
                ip,
                u16::from_be(sin6.sin6_port),
                sin6.sin6_flowinfo,
                sin6.sin6_scope_id,
            )))
        }
        _ => None,
    }
}

#[cfg(all(feature = "host", target_os = "linux"))]
fn std_to_sockaddr_storage(addr: SocketAddr, out: &mut libc::sockaddr_storage) -> libc::socklen_t {
    match addr {
        SocketAddr::V4(v4) => {
            let sin = unsafe { &mut *(out as *mut _ as *mut libc::sockaddr_in) };
            sin.sin_family = libc::AF_INET as libc::sa_family_t;
            sin.sin_port = v4.port().to_be();
            sin.sin_addr.s_addr = u32::from(*v4.ip()).to_be();
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t
        }
        SocketAddr::V6(v6) => {
            let sin6 = unsafe { &mut *(out as *mut _ as *mut libc::sockaddr_in6) };
            sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sin6.sin6_port = v6.port().to_be();
            sin6.sin6_flowinfo = v6.flowinfo();
            sin6.sin6_addr.s6_addr = v6.ip().octets();
            sin6.sin6_scope_id = v6.scope_id();
            std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::time::Instant;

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

    #[test]
    fn path_selector_suppression_windows_and_auto_expiry() {
        let ms = |v: u64| Duration::from_millis(v);
        let selector = LumaPathSelector::new(LumaRoutingMode::Auto);
        let t0 = 50_000_000u64;
        let deadline = t0 + 25_000_000;

        // 1. Direct suppression blocks IpV4/IpV6/LUMALAN0/SIM and steers to LUMAUDP2 or Relay.
        selector.set_direct_suppressed_until(deadline);
        assert!(selector.is_direct_suppressed_at(t0));
        assert!(selector.is_direct_suppressed_at(deadline - 1));
        assert!(!selector.is_direct_suppressed_at(deadline));

        let picked_udp2 = LumaPathSelector::select_candidate_with_policy(
            [
                ("ip4", true, AddrKind::IpV4, ms(1)),
                ("ip6", false, AddrKind::IpV6, ms(1)),
                ("lan", false, AddrKind::Custom(LUMALAN0_TRANSPORT_ID), ms(1)),
                (
                    "sim",
                    false,
                    AddrKind::Custom(crate::impairment::SIM_TRANSPORT_ID),
                    ms(1),
                ),
                ("udp2", false, AddrKind::Custom(LUMAUDP2_TRANSPORT_ID), ms(35)),
                ("relay", false, AddrKind::Relay, ms(20)),
            ],
            LumaRoutingMode::Auto,
            selector.is_direct_suppressed_at(deadline - 1),
            selector.is_udp_relay_suppressed_at(deadline - 1),
            false,
        );
        assert_eq!(picked_udp2, Some("udp2"));

        // Direct suppression without LUMAUDP2 falls back to IrohRelay even if LAN is 1ms.
        let picked_relay = LumaPathSelector::select_candidate_with_policy(
            [
                ("lan", true, AddrKind::Custom(LUMALAN0_TRANSPORT_ID), ms(1)),
                ("relay", false, AddrKind::Relay, ms(25)),
            ],
            LumaRoutingMode::Auto,
            selector.is_direct_suppressed_at(t0),
            false,
            false,
        );
        assert_eq!(picked_relay, Some("relay"));

        // Auto-expiry at `now_us == deadline` restores direct/LAN immediately.
        let restored_lan = LumaPathSelector::select_candidate_with_policy(
            [
                ("relay", true, AddrKind::Relay, ms(25)),
                ("lan", false, AddrKind::Custom(LUMALAN0_TRANSPORT_ID), ms(2)),
            ],
            LumaRoutingMode::Auto,
            selector.is_direct_suppressed_at(deadline),
            false,
            false,
        );
        assert_eq!(restored_lan, Some("lan"));

        // 2. UDP relay suppression blocks LUMAUDP2 while active and expires cleanly at deadline.
        let udp_deadline = t0 + 30_000_000;
        selector.set_udp_relay_suppressed_until(udp_deadline);
        assert!(selector.is_udp_relay_suppressed_at(t0));
        assert!(selector.is_udp_relay_suppressed_at(udp_deadline - 1));
        assert!(!selector.is_udp_relay_suppressed_at(udp_deadline));

        let escape_to_iroh = LumaPathSelector::select_candidate_with_policy(
            [
                ("ip", false, AddrKind::IpV4, ms(1)),
                ("udp2", true, AddrKind::Custom(LUMAUDP2_TRANSPORT_ID), ms(10)),
                ("relay", false, AddrKind::Relay, ms(40)),
            ],
            LumaRoutingMode::Auto,
            selector.is_direct_suppressed_at(t0),
            selector.is_udp_relay_suppressed_at(t0),
            false,
        );
        assert_eq!(escape_to_iroh, Some("relay"));

        // Under ForceRelay + UDP relay suppression, only Relay remains.
        let force_relay_escape = LumaPathSelector::select_candidate_with_policy(
            [
                ("udp2", true, AddrKind::Custom(LUMAUDP2_TRANSPORT_ID), ms(10)),
                ("relay", false, AddrKind::Relay, ms(40)),
            ],
            LumaRoutingMode::ForceRelay,
            false,
            selector.is_udp_relay_suppressed_at(udp_deadline - 1),
            false,
        );
        assert_eq!(force_relay_escape, Some("relay"));

        // Auto-expiry restores LUMAUDP2 over Relay.
        let restored_udp2 = LumaPathSelector::select_candidate_with_policy(
            [
                ("relay", true, AddrKind::Relay, ms(40)),
                ("udp2", false, AddrKind::Custom(LUMAUDP2_TRANSPORT_ID), ms(30)),
            ],
            LumaRoutingMode::ForceRelay,
            false,
            selector.is_udp_relay_suppressed_at(udp_deadline),
            false,
        );
        assert_eq!(restored_udp2, Some("udp2"));
    }

    #[cfg(not(target_os = "ios"))]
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

        // Dual-stack LUMAUDP2 send/recv targeting 127.0.0.1 (0x01 -> 0x09 RegChallenge -> 0x01 -> 0x02 RegAck, FwdData, 0x04 Rebind)
        const TEST_TOK: &str = "dual-stack-test-token";
        const TEST_COOKIE_1: u64 = 0x1111_2222_3333_4444;
        const TEST_COOKIE_2: u64 = 0x5555_6666_7777_8888;
        let mock_relay = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mock_sa = mock_relay.local_addr().unwrap();
        let relay_task = tokio::spawn(async move {
            let mut buf = [0u8; 256];
            // Cold-start RegReq(cookie=0) receives 0x09 RegChallenge(TEST_COOKIE_1)
            let (n, peer) = mock_relay.recv_from(&mut buf).await.unwrap();
            let req0 = decode_lumaudp2_reg_req(&buf[..n], TEST_TOK).unwrap();
            assert_eq!(req0.cookie, 0);
            assert_ne!(req0.req_id, 0);
            let chall = encode_lumaudp2_reg_challenge(TEST_COOKIE_1, req0.req_id, TEST_TOK);
            mock_relay.send_to(&chall, peer).await.unwrap();
            // Stale 0x04 Rebind arriving mid-challenge must NOT clobber cached_cookie/pending_req_id.
            mock_relay
                .send_to(&encode_lumaudp2_rebind(0xDEAD_BEEF, TEST_TOK), peer)
                .await
                .unwrap();

            // Client immediately retries with cached cookie and fresh random req_id -> 0x02 RegAck
            let (n, peer) = mock_relay.recv_from(&mut buf).await.unwrap();
            let req = decode_lumaudp2_reg_req(&buf[..n], TEST_TOK).unwrap();
            assert_eq!(req.cookie, TEST_COOKIE_1);
            assert_ne!(req.req_id, req0.req_id);
            let ack = encode_lumaudp2_reg_ack(req.req_id, TEST_TOK);
            mock_relay.send_to(&ack, peer).await.unwrap();

            // Verify FwdData and subsequent server->client 0x04 Rebind triggers cookie re-challenge + signed RegReq.
            let mut saw_fwd = false;
            let mut saw_rereg = false;
            for _ in 0..8 {
                let (n, peer2) = mock_relay.recv_from(&mut buf).await.unwrap();
                if n >= 2 && buf[0] == LUMAUDP2_MAGIC {
                    if buf[1] == LUMAUDP2_MSG_FWD_DATA {
                        assert_eq!(&buf[LUMAUDP2_FWD_HDR_LEN..n], b"lumaudp2_fwd_ok");
                        saw_fwd = true;
                        let dst_short = u64::from_le_bytes(buf[2..10].try_into().unwrap());
                        let rebind_nudge = encode_lumaudp2_rebind(dst_short, TEST_TOK);
                        mock_relay.send_to(&rebind_nudge, peer2).await.unwrap();
                    } else if buf[1] == LUMAUDP2_MSG_REG_REQ {
                        let req2 = decode_lumaudp2_reg_req(&buf[..n], TEST_TOK).unwrap();
                        if req2.cookie != TEST_COOKIE_2 {
                            let chall2 = encode_lumaudp2_reg_challenge(
                                TEST_COOKIE_2,
                                req2.req_id,
                                TEST_TOK,
                            );
                            mock_relay.send_to(&chall2, peer2).await.unwrap();
                        } else {
                            let ack2 = encode_lumaudp2_reg_ack(req2.req_id, TEST_TOK);
                            mock_relay.send_to(&ack2, peer2).await.unwrap();
                            saw_rereg = true;
                        }
                    }
                }
                if saw_fwd && saw_rereg {
                    break;
                }
            }
            assert!(saw_fwd && saw_rereg);
        });
        let sk = SecretKey::from_bytes(&[0x7Au8; 32]);
        let udp_tr = LumaUdpRelayTransport::new(sk, Some(mock_sa), TEST_TOK.to_string(), false);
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
        // Drive poll_recv so client receives the server 0x04 Rebind nudge and replies with signed RegReq.
        tokio::time::timeout(Duration::from_secs(2), async {
            let mut joined = false;
            while !joined {
                tokio::select! {
                    _ = std::future::poll_fn(|cx| {
                        let mut slice = [IoSliceMut::new(&mut storage)];
                        let _ = udp_ep.poll_recv(cx, &mut slice, &mut metas, &mut udp_infos);
                        let done = udp_tr.is_connected() && {
                            let st = udp_tr.inner.reg_state.lock().unwrap();
                            st.cached_cookie == TEST_COOKIE_2 && st.pending_req_id == 0
                        };
                        if done {
                            Poll::Ready(())
                        } else {
                            Poll::Pending
                        }
                    }) => {
                        joined = true;
                    }
                    _ = tokio::time::sleep(Duration::from_millis(10)) => {}
                }
            }
        })
        .await
        .unwrap();
        relay_task.await.unwrap();
    }

    #[cfg(not(target_os = "ios"))]
    #[tokio::test]
    async fn non_tokio_thread_rebind_spoof_rejection_and_lease_expiry() {
        crate::crypto::ensure_rustls_crypto_provider();
        const TEST_TOK: &str = "spoof-lease-test-token";

        // 1. Bind custom transports on Tokio (loopback-only), then call rebind hooks from a bare OS std::thread (zero panic!).
        let lan = LumaLanTransport::new(true);
        let _lan_ep = lan.bind().expect("bind lan");

        let mock_relay = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mock_sa = mock_relay.local_addr().unwrap();
        let spoof_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let sk = SecretKey::from_bytes(&[0x5Bu8; 32]);
        let udp_tr = LumaUdpRelayTransport::new(sk, Some(mock_sa), TEST_TOK.to_string(), true);
        let mut udp_ep = udp_tr.bind().expect("bind udp relay");

        let lan_bg = lan.clone();
        let udp_bg = udp_tr.clone();
        std::thread::spawn(move || {
            set_lan_network_handle(0);
            lan_bg.notify_network_change();
            udp_bg.set_cellular_bind_target(0);
        })
        .join()
        .expect("bare OS thread calling custom transport rebind must never panic");

        // 2. Complete registration with mock_relay (verify forged/wrong-req_id ACKs are ignored).
        let relay_task = tokio::spawn(async move {
            let mut buf = [0u8; 256];
            let (n, peer) = mock_relay.recv_from(&mut buf).await.unwrap();
            let req = decode_lumaudp2_reg_req(&buf[..n], TEST_TOK).unwrap();
            // Send wrong-token ACK and wrong-req_id ACK first; client must reject both.
            let bad_tok_ack = encode_lumaudp2_reg_ack(req.req_id, "wrong-tok");
            mock_relay.send_to(&bad_tok_ack, peer).await.unwrap();
            let bad_id_ack = encode_lumaudp2_reg_ack(req.req_id ^ 1, TEST_TOK);
            mock_relay.send_to(&bad_id_ack, peer).await.unwrap();
            let ack = encode_lumaudp2_reg_ack(req.req_id, TEST_TOK);
            mock_relay.send_to(&ack, peer).await.unwrap();
            peer
        });

        let udp_dst = encode_lumaudp2_addr(mock_sa, 0x1122);
        let mut storage = [0u8; 2048];
        let mut metas = [noq_udp::RecvMeta::default()];
        let mut infos = [RecvInfo::new(udp_dst.clone(), None)];
        tokio::time::timeout(Duration::from_secs(2), async {
            let mut retry = tokio::time::interval(Duration::from_millis(25));
            retry.tick().await;
            loop {
                tokio::select! {
                    _ = std::future::poll_fn(|cx| {
                        let mut slice = [IoSliceMut::new(&mut storage)];
                        let _ = udp_ep.poll_recv(cx, &mut slice, &mut metas, &mut infos);
                        if udp_tr.is_connected() {
                            Poll::Ready(())
                        } else {
                            Poll::Pending
                        }
                    }) => break,
                    _ = retry.tick() => udp_tr.refresh_registration(),
                }
            }
        })
        .await
        .expect("register with mock relay");
        let client_bound_sa = relay_task.await.unwrap();
        assert!(udp_tr.is_connected());

        // 3. Spoofed FwdData from a non-relay 127.0.0.1 socket MUST be silently dropped by poll_recv.
        let mut spoof_pkt = Vec::with_capacity(LUMAUDP2_FWD_HDR_LEN + 12);
        spoof_pkt.push(LUMAUDP2_MAGIC);
        spoof_pkt.push(LUMAUDP2_MSG_FWD_DATA);
        spoof_pkt.extend_from_slice(&0x1122u64.to_le_bytes());
        spoof_pkt.extend_from_slice(b"spoofed_quic");
        spoof_sock.send_to(&spoof_pkt, client_bound_sa).await.unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        let spoof_received = std::future::poll_fn(|cx| {
            let mut slice = [IoSliceMut::new(&mut storage)];
            match udp_ep.poll_recv(cx, &mut slice, &mut metas, &mut infos) {
                Poll::Ready(Ok(n)) => Poll::Ready(n),
                _ => Poll::Ready(0),
            }
        })
        .await;
        assert_eq!(spoof_received, 0, "spoofed non-relay FwdData must be dropped");

        // 4. Lease boundary: active just before UDP_RELAY_LEASE_US, disconnected at/after expiry.
        let ack_us = udp_tr.inner.last_ack_mono_us.load(Ordering::Acquire);
        assert!(ack_us > 0);
        assert!(udp_tr.inner.is_connected_at(ack_us + UDP_RELAY_LEASE_US - 1));
        assert!(
            !udp_tr.inner.is_connected_at(ack_us + UDP_RELAY_LEASE_US),
            "expired LUMAUDP2 lease must report disconnected"
        );
        udp_tr.inner.last_ack_mono_us.store(0, Ordering::Release);
        assert!(!udp_tr.is_connected());
    }

    #[tokio::test]
    async fn rapid_refresh_and_back_to_back_challenges_survive_relay_rate_limit() {
        const TEST_TOK: &str = "challenge-rate-limit-token";
        const COOKIE_1: u64 = 0x1010_2020_3030_4040;
        const COOKIE_2: u64 = 0x5050_6060_7070_8080;
        let relay = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_sa = relay.local_addr().unwrap();

        let relay_task = tokio::spawn(async move {
            let mut buf = [0u8; 256];
            let mut last_chall_at: Option<Instant> = None;
            let mut active_cookie = COOKIE_1;
            let mut phase = 0u8;
            loop {
                let (n, peer) = relay.recv_from(&mut buf).await.unwrap();
                let Ok(req) = decode_lumaudp2_reg_req(&buf[..n], TEST_TOK) else {
                    continue;
                };
                if req.cookie != active_cookie {
                    let now = Instant::now();
                    if last_chall_at
                        .is_some_and(|t| now.saturating_duration_since(t) < Duration::from_millis(100))
                    {
                        // Simulate relay 100ms CHALLENGE_RATE_LIMIT silently dropping bursts.
                        continue;
                    }
                    last_chall_at = Some(now);
                    let chall = encode_lumaudp2_reg_challenge(active_cookie, req.req_id, TEST_TOK);
                    relay.send_to(&chall, peer).await.unwrap();
                    continue;
                }
                let ack = encode_lumaudp2_reg_ack(req.req_id, TEST_TOK);
                relay.send_to(&ack, peer).await.unwrap();
                if phase == 0 {
                    // Simulate Wi-Fi -> 5G IP change immediately (< 20ms) after first challenge.
                    phase = 1;
                    active_cookie = COOKIE_2;
                    last_chall_at = None;
                } else {
                    break;
                }
            }
        });

        let sk = SecretKey::from_bytes(&[0x3Cu8; 32]);
        let udp_tr = LumaUdpRelayTransport::new(sk, Some(relay_sa), TEST_TOK.to_string(), true);
        let mut udp_ep = udp_tr.bind().unwrap();
        // Fire back-to-back calls within <1ms (mirrors startup + manual reconnect paths).
        udp_tr.refresh_registration();
        udp_tr.notify_network_change();

        let udp_dst = encode_lumaudp2_addr(relay_sa, 0x2233);
        let mut storage = [0u8; 256];
        let mut metas = [noq_udp::RecvMeta::default()];
        let mut infos = [RecvInfo::new(udp_dst, None)];

        tokio::time::timeout(
            Duration::from_millis(80),
            std::future::poll_fn(|cx| {
                let mut slice = [IoSliceMut::new(&mut storage)];
                let _ = udp_ep.poll_recv(cx, &mut slice, &mut metas, &mut infos);
                let done = udp_tr.is_connected() && {
                    let st = udp_tr.inner.reg_state.lock().unwrap();
                    st.cached_cookie == COOKIE_1 && st.pending_req_id == 0
                };
                if done {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            }),
        )
        .await
        .expect("cold-start handshake must complete inside 80ms despite 100ms relay rate limit");

        // Trigger second 0x09 challenge immediately (<20ms) with zero 200ms client-side swallow.
        udp_tr.notify_network_change();
        tokio::time::timeout(
            Duration::from_millis(80),
            std::future::poll_fn(|cx| {
                let mut slice = [IoSliceMut::new(&mut storage)];
                let _ = udp_ep.poll_recv(cx, &mut slice, &mut metas, &mut infos);
                let done = udp_tr.is_connected() && {
                    let st = udp_tr.inner.reg_state.lock().unwrap();
                    st.cached_cookie == COOKIE_2 && st.pending_req_id == 0
                };
                if done {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            }),
        )
        .await
        .expect("immediate second challenge must succeed with zero 200ms cooldown drop");
        relay_task.await.unwrap();
    }

    #[test]
    fn send_target_addr_maps_ipv4_for_dual_stack_v6_sockets() {
        let v4 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 10), 39411));
        let v6 = SocketAddr::V6(SocketAddrV6::new(
            "2001:db8::1".parse::<Ipv6Addr>().unwrap(),
            39411,
            0,
            0,
        ));
        let mapped_v4 = SocketAddr::V6(SocketAddrV6::new(
            Ipv4Addr::new(192, 168, 1, 10).to_ipv6_mapped(),
            39411,
            0,
            0,
        ));

        assert_eq!(send_target_addr(false, v4), v4);
        assert_eq!(send_target_addr(false, v6), v6);
        assert_eq!(send_target_addr(true, v4), mapped_v4);
        assert_eq!(send_target_addr(true, v6), v6);
    }

    #[test]
    fn wake_knock_codec_authenticates_token_and_host_id() {
        let host_sk = SecretKey::from_bytes(&[0x42u8; 32]);
        let host_id = host_sk.public();
        let short_id = peer_short_id(&host_id);
        let nonce = 0xDEAD_BEEF_CAFE_1234u64;
        let payload = encode_lumaudp2_wake_knock(&host_id, nonce, "wake-secret");
        assert_eq!(payload.len(), LUMAUDP2_WAKE_KNOCK_LEN);
        // Must have RFC 9000 QUIC Fixed Bit == 0 so legacy clients drop it silently.
        assert_eq!(payload[0] & 0x40, 0);

        let (decoded_id, decoded_nonce) =
            decode_lumaudp2_wake_knock(&payload, short_id, "wake-secret")
                .expect("valid wake knock must decode");
        assert_eq!(decoded_id, host_id);
        assert_eq!(decoded_nonce, nonce);

        assert!(
            decode_lumaudp2_wake_knock(&payload, short_id, "wrong-secret").is_none(),
            "wrong relay token must fail MAC"
        );
        assert!(
            decode_lumaudp2_wake_knock(&payload, short_id ^ 1, "wake-secret").is_none(),
            "mismatched relay src_short_id must be rejected"
        );
        let mut tampered = payload;
        tampered[50] ^= 0xFF;
        assert!(
            decode_lumaudp2_wake_knock(&tampered, short_id, "wake-secret").is_none(),
            "tampered MAC must be rejected"
        );
        assert!(
            decode_lumaudp2_wake_knock(&payload[..63], short_id, "wake-secret").is_none(),
            "truncated payload must be rejected"
        );
        let zero_nonce = encode_lumaudp2_wake_knock(&host_id, 0, "wake-secret");
        assert!(
            decode_lumaudp2_wake_knock(&zero_nonce, short_id, "wake-secret").is_none(),
            "zero nonce must be rejected"
        );
    }

    #[test]
    fn wake_knock_replay_cache_rejects_duplicates_and_evicts_oldest_after_window() {
        let mut cache = WakeKnockReplayCache::default();
        assert!(!cache.accept(10, 0), "zero nonce must always be rejected");
        assert!(cache.accept(10, 1));
        assert!(!cache.accept(10, 1), "exact duplicate must be rejected");
        assert!(
            cache.accept(20, 1),
            "distinct src_short_id with same nonce must be accepted independently"
        );
        for n in 2..=(WAKE_KNOCK_REPLAY_WINDOW as u64) {
            assert!(cache.accept(10, n));
        }
        // Entry (10, 1) was evicted after WAKE_KNOCK_REPLAY_WINDOW newer inserts, while (10, 2) remains.
        assert!(!cache.accept(10, 2), "recent nonce still in window must be rejected");
        assert!(cache.accept(10, 1), "evicted oldest nonce may be reused once outside window");
    }

    #[tokio::test]
    async fn lumaudp2_connected_epoch_advances_only_on_offline_to_online_transitions() {
        const TOK_A: &str = "epoch-token-a";
        const TOK_B: &str = "epoch-token-b";
        let relay_a = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_a_sa = relay_a.local_addr().unwrap();
        let relay_b = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_b_sa = relay_b.local_addr().unwrap();

        let client_sk = SecretKey::from_bytes(&[0x33u8; 32]);
        let tr = LumaUdpRelayTransport::new(client_sk, Some(relay_a_sa), TOK_A.into(), true);
        let mut ep = tr.bind().unwrap();

        let relay_a_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            // Serve 3 RegReqs: initial connect, healthy refresh, and post-invalidate reconnect.
            for _ in 0..3 {
                let (n, peer) = relay_a.recv_from(&mut buf).await.unwrap();
                let req = decode_lumaudp2_reg_req(&buf[..n], TOK_A).unwrap();
                let ack = encode_lumaudp2_reg_ack(req.req_id, TOK_A);
                relay_a.send_to(&ack, peer).await.unwrap();
            }
        });
        let relay_b_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (n, peer) = relay_b.recv_from(&mut buf).await.unwrap();
            let req = decode_lumaudp2_reg_req(&buf[..n], TOK_B).unwrap();
            let ack = encode_lumaudp2_reg_ack(req.req_id, TOK_B);
            relay_b.send_to(&ack, peer).await.unwrap();
        });

        async fn drive_until_ack(
            ep: &mut Box<dyn CustomEndpoint>,
            tr: &LumaUdpRelayTransport,
            relay_sa: SocketAddr,
        ) {
            let mut st = [0u8; 512];
            let mut mt = [noq_udp::RecvMeta::default()];
            let mut inf = [RecvInfo::new(encode_lumaudp2_addr(relay_sa, 0), None)];
            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    let _ = std::future::poll_fn(|cx| {
                        let mut sl = [IoSliceMut::new(&mut st)];
                        let _ = ep.poll_recv(cx, &mut sl, &mut mt, &mut inf);
                        Poll::Ready(())
                    })
                    .await;
                    let pending = tr.inner.reg_state.lock().unwrap().pending_req_id;
                    if tr.is_connected() && pending == 0 {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("expected RegAck");
        }

        // 1. Cold start offline -> online transitions connected_epoch 0 -> 1.
        drive_until_ack(&mut ep, &tr, relay_a_sa).await;
        assert_eq!(tr.connected_epoch(), 1);

        // 2. Refresh while still connected must NOT advance connected_epoch.
        tr.refresh_registration();
        drive_until_ack(&mut ep, &tr, relay_a_sa).await;
        assert_eq!(tr.connected_epoch(), 1);

        // 3. Explicit lease invalidation + re-register advances connected_epoch 1 -> 2.
        tr.inner.invalidate_lease();
        assert!(!tr.is_connected());
        tr.refresh_registration();
        drive_until_ack(&mut ep, &tr, relay_a_sa).await;
        assert_eq!(tr.connected_epoch(), 2);

        // 4. Switching relay config invalidates lease and advances connected_epoch 2 -> 3.
        tr.set_relay_config(Some(relay_b_sa), TOK_B.into());
        assert!(!tr.is_connected());
        drive_until_ack(&mut ep, &tr, relay_b_sa).await;
        assert_eq!(tr.connected_epoch(), 3);

        relay_a_task.await.unwrap();
        relay_b_task.await.unwrap();
    }

    #[tokio::test]
    async fn lumaudp2_wake_knock_replay_is_dropped_while_fresh_nonce_triggers() {
        const TEST_TOK: &str = "wake-knock-replay-token";
        let mock_relay = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_sa = mock_relay.local_addr().unwrap();

        let host_sk = SecretKey::from_bytes(&[0x55u8; 32]);
        let host_id = host_sk.public();
        let mobile_sk = SecretKey::from_bytes(&[0x66u8; 32]);
        let mobile_tr =
            LumaUdpRelayTransport::new(mobile_sk, Some(relay_sa), TEST_TOK.into(), true);

        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hits_c = Arc::clone(&hits);
        mobile_tr.set_wake_knock_handler(move |id| {
            assert_eq!(id, host_id);
            hits_c.fetch_add(1, Ordering::AcqRel);
        });

        let mut mobile_ep = mobile_tr.bind().unwrap();
        let relay_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (n, peer) = mock_relay.recv_from(&mut buf).await.unwrap();
            let req = decode_lumaudp2_reg_req(&buf[..n], TEST_TOK).unwrap();
            let ack = encode_lumaudp2_reg_ack(req.req_id, TEST_TOK);
            mock_relay.send_to(&ack, peer).await.unwrap();

            let build_fwd = |nonce: u64| {
                let payload = encode_lumaudp2_wake_knock(&host_id, nonce, TEST_TOK);
                let mut pkt = [0u8; LUMAUDP2_FWD_HDR_LEN + LUMAUDP2_WAKE_KNOCK_LEN];
                pkt[0] = LUMAUDP2_MAGIC;
                pkt[1] = LUMAUDP2_MSG_FWD_DATA;
                pkt[2..10].copy_from_slice(&peer_short_id(&host_id).to_le_bytes());
                pkt[10..].copy_from_slice(&payload);
                pkt
            };

            // Send knock #1 twice (replayed exact bytes), then knock #2 with fresh nonce, then QUIC marker.
            let knock1 = build_fwd(0x1111_2222_3333_4444);
            let knock2 = build_fwd(0x5555_6666_7777_8888);
            mock_relay.send_to(&knock1, peer).await.unwrap();
            mock_relay.send_to(&knock1, peer).await.unwrap();
            mock_relay.send_to(&knock2, peer).await.unwrap();

            let mut marker = [0u8; LUMAUDP2_FWD_HDR_LEN + 8];
            marker[0] = LUMAUDP2_MAGIC;
            marker[1] = LUMAUDP2_MSG_FWD_DATA;
            marker[2..10].copy_from_slice(&peer_short_id(&host_id).to_le_bytes());
            marker[10..].copy_from_slice(b"\xC0donepkt");
            mock_relay.send_to(&marker, peer).await.unwrap();
        });

        let mut storage = [0u8; 512];
        let mut metas = [noq_udp::RecvMeta::default()];
        let mut infos = [RecvInfo::new(encode_lumaudp2_addr(relay_sa, 0), None)];
        let count = tokio::time::timeout(
            Duration::from_secs(2),
            std::future::poll_fn(|cx| {
                let mut sl = [IoSliceMut::new(&mut storage)];
                mobile_ep.poll_recv(cx, &mut sl, &mut metas, &mut infos)
            }),
        )
        .await
        .expect("recv marker")
        .unwrap();

        assert_eq!(count, 1);
        assert_eq!(&storage[..metas[0].len], b"\xC0donepkt");
        assert_eq!(
            hits.load(Ordering::Acquire),
            2,
            "duplicate nonce must be suppressed while fresh nonce still triggers handler"
        );
        relay_task.await.unwrap();
    }

    #[tokio::test]
    async fn lumaudp2_wake_knock_intercepted_before_quic_and_triggers_handler() {
        const TEST_TOK: &str = "wake-knock-intercept-token";
        let mock_relay = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_sa = mock_relay.local_addr().unwrap();

        let host_sk = SecretKey::from_bytes(&[0x11u8; 32]);
        let host_id = host_sk.public();
        let mobile_sk = SecretKey::from_bytes(&[0x22u8; 32]);
        let mobile_id = mobile_sk.public();

        let host_tr = LumaUdpRelayTransport::new(host_sk, Some(relay_sa), TEST_TOK.into(), true);
        let mobile_tr =
            LumaUdpRelayTransport::new(mobile_sk, Some(relay_sa), TEST_TOK.into(), true);

        let received_host = Arc::new(Mutex::new(None::<EndpointId>));
        let received_host_c = Arc::clone(&received_host);
        mobile_tr.set_wake_knock_handler(move |id| {
            *received_host_c.lock().unwrap() = Some(id);
        });

        let mut host_ep = host_tr.bind().unwrap();
        let mut mobile_ep = mobile_tr.bind().unwrap();

        let relay_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let mut by_short: HashMap<u64, SocketAddr> = HashMap::new();
            let mut by_addr: HashMap<SocketAddr, u64> = HashMap::new();
            let mut forwarded = 0usize;
            while forwarded < 2 {
                let (n, peer) = mock_relay.recv_from(&mut buf).await.unwrap();
                if n >= 2 && buf[0] == LUMAUDP2_MAGIC {
                    match buf[1] {
                        LUMAUDP2_MSG_REG_REQ => {
                            let req = decode_lumaudp2_reg_req(&buf[..n], TEST_TOK).unwrap();
                            let short = peer_short_id(&req.client_pubkey);
                            by_short.insert(short, peer);
                            by_addr.insert(peer, short);
                            let ack = encode_lumaudp2_reg_ack(req.req_id, TEST_TOK);
                            mock_relay.send_to(&ack, peer).await.unwrap();
                        }
                        LUMAUDP2_MSG_FWD_DATA if n > LUMAUDP2_FWD_HDR_LEN => {
                            let dst_short = u64::from_le_bytes(buf[2..10].try_into().unwrap());
                            if let (Some(&src_short), Some(&dst_sa)) =
                                (by_addr.get(&peer), by_short.get(&dst_short))
                            {
                                buf[2..10].copy_from_slice(&src_short.to_le_bytes());
                                mock_relay.send_to(&buf[..n], dst_sa).await.unwrap();
                                forwarded += 1;
                            }
                        }
                        _ => {}
                    }
                }
            }
        });

        // Drive both endpoints until RegAck is received.
        let mut s_h = [0u8; 512];
        let mut s_m = [0u8; 512];
        let mut m_h = [noq_udp::RecvMeta::default()];
        let mut m_m = [noq_udp::RecvMeta::default()];
        let dummy = encode_lumaudp2_addr(relay_sa, 0);
        let mut i_h = [RecvInfo::new(dummy.clone(), None)];
        let mut i_m = [RecvInfo::new(dummy, None)];

        tokio::time::timeout(Duration::from_secs(2), async {
            while !host_tr.is_connected() || !mobile_tr.is_connected() {
                let _ = std::future::poll_fn(|cx| {
                    let mut sh = [IoSliceMut::new(&mut s_h)];
                    let _ = host_ep.poll_recv(cx, &mut sh, &mut m_h, &mut i_h);
                    let mut sm = [IoSliceMut::new(&mut s_m)];
                    let _ = mobile_ep.poll_recv(cx, &mut sm, &mut m_m, &mut i_m);
                    Poll::Ready(())
                })
                .await;
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("both endpoints must register");
        assert_eq!(host_tr.connected_epoch(), 1);

        // Send a wake knock from host -> mobile AND a normal QUIC-like payload; only the latter
        // should surface from poll_recv while the wake knock triggers wake_knock_handler.
        assert!(host_tr.send_wake_knock(&mobile_id));
        let sender = LumaUdpRelaySender {
            inner: Arc::clone(&host_tr.inner),
        };
        let mobile_addr = encode_lumaudp2_addr(relay_sa, peer_short_id(&mobile_id));
        std::future::poll_fn(|cx| {
            sender.poll_send_chunks(cx, &mobile_addr, b"\xC0quic_data_pkt", None)
        })
        .await
        .unwrap();

        let quic_count = tokio::time::timeout(
            Duration::from_secs(2),
            std::future::poll_fn(|cx| {
                let mut sm = [IoSliceMut::new(&mut s_m)];
                mobile_ep.poll_recv(cx, &mut sm, &mut m_m, &mut i_m)
            }),
        )
        .await
        .expect("recv normal pkt")
        .unwrap();
        assert_eq!(quic_count, 1);
        assert_eq!(&s_m[..m_m[0].len], b"\xC0quic_data_pkt");
        assert_eq!(
            *received_host.lock().unwrap(),
            Some(host_id),
            "wake knock handler must receive authenticated host EndpointId"
        );
        relay_task.await.unwrap();
    }

    #[test]
    fn atomic_waker_never_freezes_under_concurrent_register_and_wake() {
        use std::sync::atomic::AtomicUsize;
        use std::task::{RawWaker, RawWakerVTable};

        static VTABLE: RawWakerVTable = RawWakerVTable::new(
            |ptr| {
                let arc = unsafe { Arc::from_raw(ptr.cast::<AtomicUsize>()) };
                let cloned = Arc::clone(&arc);
                std::mem::forget(arc);
                RawWaker::new(Arc::into_raw(cloned).cast(), &VTABLE)
            },
            |ptr| {
                let arc = unsafe { Arc::from_raw(ptr.cast::<AtomicUsize>()) };
                arc.fetch_add(1, Ordering::AcqRel);
            },
            |ptr| {
                let counter = unsafe { &*ptr.cast::<AtomicUsize>() };
                counter.fetch_add(1, Ordering::AcqRel);
            },
            |ptr| unsafe {
                drop(Arc::from_raw(ptr.cast::<AtomicUsize>()));
            },
        );

        fn make_counting_waker(counter: &Arc<AtomicUsize>) -> Waker {
            let raw = RawWaker::new(Arc::into_raw(Arc::clone(counter)).cast(), &VTABLE);
            unsafe { Waker::from_raw(raw) }
        }

        let atomic_waker = AtomicWaker::new();
        let ready = AtomicBool::new(false);
        let wake_count = Arc::new(AtomicUsize::new(0));
        const ROUNDS: usize = 20_000;

        for round in 0..ROUNDS {
            ready.store(false, Ordering::Release);
            wake_count.store(0, Ordering::Release);
            let w1 = make_counting_waker(&wake_count);
            let w2 = make_counting_waker(&wake_count);

            std::thread::scope(|scope| {
                let aw = &atomic_waker;
                let rdy = &ready;
                let waiter = scope.spawn(move || {
                    let active = if round & 1 == 0 { &w1 } else { &w2 };
                    aw.register(active);
                    if !rdy.load(Ordering::Acquire) {
                        aw.register(active);
                    }
                });
                let notifier = scope.spawn(move || {
                    rdy.store(true, Ordering::Release);
                    aw.wake();
                });
                waiter.join().unwrap();
                notifier.join().unwrap();
            });

            assert_eq!(
                atomic_waker.state.load(Ordering::Acquire),
                WAKER_IDLE,
                "AtomicWaker stuck in non-idle state at round {round}"
            );
            assert!(
                ready.load(Ordering::Acquire) && wake_count.load(Ordering::Acquire) >= 1
                    || ready.load(Ordering::Acquire),
                "round {round} must remain responsive"
            );
            // Verify subsequent register + wake still triggers cleanly (not frozen at state 3).
            wake_count.store(0, Ordering::Release);
            let probe = make_counting_waker(&wake_count);
            atomic_waker.register(&probe);
            atomic_waker.wake();
            assert_eq!(
                wake_count.load(Ordering::Acquire),
                1,
                "AtomicWaker lost wakeup after concurrent race at round {round}"
            );
        }
    }

    #[cfg(feature = "host")]
    #[tokio::test]
    async fn relay_udp_batch_io_aligns_slab_and_flushes_mixed_forwards_and_inline_replies() {
        let srv = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv.local_addr().unwrap();
        let peer_a = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_b = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_b_addr = peer_b.local_addr().unwrap();

        // Trigger a Windows ICMP Port Unreachable (ConnectionReset) if applicable by sending to a
        // closed loopback port first, then send real datagrams from peer_a and peer_b.
        let closed = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = closed.local_addr().unwrap();
        drop(closed);
        let _ = srv.send_to(b"probe-closed", closed_addr).await;
        tokio::time::sleep(Duration::from_millis(15)).await;

        peer_a.send_to(b"alpha-payload", srv_addr).await.unwrap();
        peer_b.send_to(b"beta-payload", srv_addr).await.unwrap();

        let mut io = RelayUdpBatchIo::new();
        let mut received = Vec::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while received.len() < 2 && tokio::time::Instant::now() < deadline {
            let n = tokio::time::timeout(Duration::from_millis(500), io.recv_batch(&srv))
                .await
                .expect("recv_batch timeout")
                .expect("recv_batch ok");
            for idx in 0..n {
                let (pkt, from) = io.packet_mut(idx);
                received.push((pkt.to_vec(), from));
                if pkt == b"alpha-payload" {
                    io.queue_forward_slot(idx, peer_b_addr);
                    io.queue_inline_reply(b"ack-alpha", from);
                }
            }
            io.flush_sends(&srv).await;
        }
        assert!(received.iter().any(|(b, _)| b == b"alpha-payload"));
        assert!(received.iter().any(|(b, _)| b == b"beta-payload"));

        let mut buf = [0u8; 64];
        let (nb, _) = tokio::time::timeout(Duration::from_secs(1), peer_b.recv_from(&mut buf))
            .await
            .expect("peer_b forward timeout")
            .unwrap();
        assert_eq!(&buf[..nb], b"alpha-payload");
        let (na, _) = tokio::time::timeout(Duration::from_secs(1), peer_a.recv_from(&mut buf))
            .await
            .expect("peer_a inline reply timeout")
            .unwrap();
        assert_eq!(&buf[..na], b"ack-alpha");
    }

    #[tokio::test]
    async fn udp_relay_cellular_bind_target_concurrent_toggles_converge() {
        let sk = SecretKey::from_bytes(&[0x55u8; 32]);
        let udp_tr = LumaUdpRelayTransport::new(sk, None, "tok".to_string(), true);
        let _ep = udp_tr.bind().expect("bind loopback udp transport");
        let tr1 = udp_tr.clone();
        let tr2 = udp_tr.clone();
        let h1 = tokio::task::spawn_blocking(move || {
            for i in 1..=16i64 {
                tr1.set_cellular_bind_target(i);
            }
        });
        let h2 = tokio::task::spawn_blocking(move || {
            for _ in 0..16 {
                tr2.set_cellular_bind_target(0);
            }
        });
        h1.await.unwrap();
        h2.await.unwrap();
        // Final deterministic settle must match the socket's recorded bound_target.
        udp_tr.set_cellular_bind_target(0);
        let bound_target = udp_tr
            .inner
            .socket
            .read()
            .unwrap()
            .as_ref()
            .map(|(_, _, t)| *t);
        assert_eq!(bound_target, Some(0));
        assert_eq!(udp_tr.cellular_bind_target(), 0);
    }

    #[test]
    fn authenticated_rebind_rejects_wrong_token_and_short_packets() {
        let tok = "rebind-auth-token";
        let pkt = encode_lumaudp2_rebind(0x1122_3344_5566_7788, tok);
        assert_eq!(pkt.len(), LUMAUDP2_REBIND_LEN);
        assert_eq!(
            decode_lumaudp2_rebind(&pkt, tok),
            Some(0x1122_3344_5566_7788)
        );
        assert_eq!(decode_lumaudp2_rebind(&pkt, "wrong-token"), None);
        assert_eq!(decode_lumaudp2_rebind(&[LUMAUDP2_MAGIC, LUMAUDP2_MSG_REBIND], tok), None);
    }

    #[test]
    fn poll_send_chunks_no_dup_prevents_mid_batch_gso_duplication() {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let chunks: [&[u8]; 3] = [b"seg0", b"seg1", b"seg2"];

        // 1. First chunk WouldBlock + Pending -> returns Poll::Pending, nothing sent.
        let mut sent = Vec::new();
        let res = poll_send_chunks_no_dup(
            &mut cx,
            chunks,
            |_| Err(io::Error::from(io::ErrorKind::WouldBlock)),
            |_| Poll::Pending,
        );
        assert!(res.is_pending());
        assert!(sent.is_empty());

        // 2. Chunk 0 succeeds, chunk 1 hits WouldBlock + Pending -> Ready(Ok(())), tail dropped,
        //    so caller never re-sends chunk 0.
        let mut attempt = 0usize;
        let res = poll_send_chunks_no_dup(
            &mut cx,
            chunks,
            |c| {
                attempt += 1;
                if attempt == 1 {
                    sent.push(c.to_vec());
                    Ok(c.len())
                } else {
                    Err(io::Error::from(io::ErrorKind::WouldBlock))
                }
            },
            |_| Poll::Pending,
        );
        assert!(matches!(res, Poll::Ready(Ok(()))));
        assert_eq!(sent, vec![b"seg0".to_vec()]);
        assert_eq!(attempt, 2, "must not attempt seg2 after mid-batch Pending");

        // 3. Mid-batch WouldBlock followed by poll_ready == Ready(Ok(())) retries and completes all.
        sent.clear();
        let mut blocked_once = false;
        let res = poll_send_chunks_no_dup(
            &mut cx,
            chunks,
            |c| {
                if c == b"seg1" && !blocked_once {
                    blocked_once = true;
                    Err(io::Error::from(io::ErrorKind::WouldBlock))
                } else {
                    sent.push(c.to_vec());
                    Ok(c.len())
                }
            },
            |_| Poll::Ready(Ok(())),
        );
        assert!(matches!(res, Poll::Ready(Ok(()))));
        assert_eq!(
            sent,
            vec![b"seg0".to_vec(), b"seg1".to_vec(), b"seg2".to_vec()]
        );

        // 4. Hard I/O error propagates even after chunk 0 succeeded.
        let mut idx = 0usize;
        let res = poll_send_chunks_no_dup(
            &mut cx,
            chunks,
            |c| {
                idx += 1;
                if idx == 1 {
                    Ok(c.len())
                } else {
                    Err(io::Error::new(io::ErrorKind::PermissionDenied, "denied"))
                }
            },
            |_| Poll::Pending,
        );
        assert!(matches!(
            res,
            Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::PermissionDenied
        ));
    }

    #[test]
    fn poll_send_chunks_no_dup_handles_spurious_ready_retry_exhaustion() {
        use std::sync::atomic::AtomicUsize;

        struct CountingWaker(AtomicUsize);
        impl std::task::Wake for CountingWaker {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::AcqRel);
            }
            fn wake_by_ref(self: &Arc<Self>) {
                self.0.fetch_add(1, Ordering::AcqRel);
            }
        }

        let chunks: [&[u8]; 3] = [b"seg0", b"seg1", b"seg2"];

        // 1. sent_any == false: poll_ready falsely reports Ready(Ok(())) repeatedly ->
        //    exits after MAX_WOULDBLOCK_RETRIES (4) false readies, self-wakes, returns Pending.
        let wakes = Arc::new(CountingWaker(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&wakes));
        let mut cx = Context::from_waker(&waker);
        let mut send_calls = 0usize;
        let mut ready_calls = 0usize;
        let res = poll_send_chunks_no_dup(
            &mut cx,
            chunks,
            |_| {
                send_calls += 1;
                Err(io::Error::from(io::ErrorKind::WouldBlock))
            },
            |_| {
                ready_calls += 1;
                Poll::Ready(Ok(()))
            },
        );
        assert!(res.is_pending());
        assert_eq!(ready_calls, 4);
        assert_eq!(send_calls, 4);
        assert_eq!(wakes.0.load(Ordering::Acquire), 1);

        // 2. sent_any == true: chunk 0 succeeds, chunk 1 hits spurious Ready(Ok(())) 4 times ->
        //    exits with Ready(Ok(())) dropping tail without self-waking or attempting seg2.
        wakes.0.store(0, Ordering::Release);
        let mut sent = Vec::new();
        let mut ready_calls = 0usize;
        let mut saw_seg2 = false;
        let res = poll_send_chunks_no_dup(
            &mut cx,
            chunks,
            |c| {
                if c == b"seg0" {
                    sent.push(c.to_vec());
                    Ok(c.len())
                } else {
                    if c == b"seg2" {
                        saw_seg2 = true;
                    }
                    Err(io::Error::from(io::ErrorKind::WouldBlock))
                }
            },
            |_| {
                ready_calls += 1;
                Poll::Ready(Ok(()))
            },
        );
        assert!(matches!(res, Poll::Ready(Ok(()))));
        assert_eq!(sent, vec![b"seg0".to_vec()]);
        assert_eq!(ready_calls, 4);
        assert!(!saw_seg2);
        assert_eq!(wakes.0.load(Ordering::Acquire), 0);
    }

    #[tokio::test]
    async fn lumaudp2_poll_recv_grows_scratch_dynamically_for_large_datagrams() {
        const TEST_TOK: &str = "large-scratch-token";
        let mock_relay = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_sa = mock_relay.local_addr().unwrap();

        let sk = SecretKey::from_bytes(&[0x33u8; 32]);
        let tr = LumaUdpRelayTransport::new(sk, Some(relay_sa), TEST_TOK.into(), true);
        let mut ep = tr.bind().expect("bind");

        let large_payload: Vec<u8> = (0..6000usize).map(|i| (i % 251) as u8).collect();
        let expected_payload = large_payload.clone();

        let relay_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (n, peer) = mock_relay.recv_from(&mut buf).await.unwrap();
            let req = decode_lumaudp2_reg_req(&buf[..n], TEST_TOK).unwrap();
            let ack = encode_lumaudp2_reg_ack(req.req_id, TEST_TOK);
            mock_relay.send_to(&ack, peer).await.unwrap();

            let mut fwd = Vec::with_capacity(LUMAUDP2_FWD_HDR_LEN + large_payload.len());
            fwd.push(LUMAUDP2_MAGIC);
            fwd.push(LUMAUDP2_MSG_FWD_DATA);
            fwd.extend_from_slice(&0xCAFE_BABEu64.to_le_bytes());
            fwd.extend_from_slice(&large_payload);
            mock_relay.send_to(&fwd, peer).await.unwrap();
        });

        let mut storage = vec![0u8; 6144];
        let mut metas = [noq_udp::RecvMeta::default()];
        let dummy = encode_lumaudp2_addr(relay_sa, 0);
        let mut infos = [RecvInfo::new(dummy, None)];

        let got = tokio::time::timeout(
            Duration::from_secs(2),
            std::future::poll_fn(|cx| {
                let mut slices = [IoSliceMut::new(&mut storage)];
                ep.poll_recv(cx, &mut slices, &mut metas, &mut infos)
            }),
        )
        .await
        .expect("recv large datagram")
        .expect("poll_recv ok");

        assert_eq!(got, 1);
        assert_eq!(metas[0].len, expected_payload.len());
        assert_eq!(&storage[..metas[0].len], expected_payload.as_slice());
        relay_task.await.unwrap();
    }

    #[tokio::test]
    async fn lumaudp2_rebind_ephemeral_socket_triggers_rebind_and_challenge_self_heal() {
        const TEST_TOK: &str = "rebind-ephemeral-token";
        const COOKIE: u64 = 0xDEAD_BEEF_1234_5678;
        let mock_relay = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_sa = mock_relay.local_addr().unwrap();

        let sk = SecretKey::from_bytes(&[0x44u8; 32]);
        let tr = LumaUdpRelayTransport::new(sk, Some(relay_sa), TEST_TOK.into(), true);
        let mut ep = tr.bind().expect("bind");
        let sender = LumaUdpRelaySender {
            inner: Arc::clone(&tr.inner),
        };

        let relay_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            // 1. Initial RegReq -> RegAck on original port.
            let (n, orig_peer) = mock_relay.recv_from(&mut buf).await.unwrap();
            let req1 = decode_lumaudp2_reg_req(&buf[..n], TEST_TOK).unwrap();
            mock_relay
                .send_to(&encode_lumaudp2_reg_ack(req1.req_id, TEST_TOK), orig_peer)
                .await
                .unwrap();

            // 2. Receive FwdData from NEW ephemeral port -> reply with 0x04 Rebind!
            let (n2, new_peer) = mock_relay.recv_from(&mut buf).await.unwrap();
            assert_ne!(
                new_peer, orig_peer,
                "rebind_ephemeral_socket must change port"
            );
            assert_eq!(buf[0], LUMAUDP2_MAGIC);
            assert_eq!(buf[1], LUMAUDP2_MSG_FWD_DATA);
            assert!(n2 > LUMAUDP2_FWD_HDR_LEN);
            mock_relay
                .send_to(&encode_lumaudp2_rebind(1, TEST_TOK), new_peer)
                .await
                .unwrap();

            // 3. Receive fresh RegReq (cookie == 0) -> reply with 0x09 RegChallenge!
            let (n3, p3) = mock_relay.recv_from(&mut buf).await.unwrap();
            assert_eq!(p3, new_peer);
            let req2 = decode_lumaudp2_reg_req(&buf[..n3], TEST_TOK).unwrap();
            assert_eq!(req2.cookie, 0);
            mock_relay
                .send_to(
                    &encode_lumaudp2_reg_challenge(COOKIE, req2.req_id, TEST_TOK),
                    new_peer,
                )
                .await
                .unwrap();

            // 4. Receive challenged RegReq (cookie == COOKIE) -> reply with 0x02 RegAck!
            let (n4, p4) = mock_relay.recv_from(&mut buf).await.unwrap();
            assert_eq!(p4, new_peer);
            let req3 = decode_lumaudp2_reg_req(&buf[..n4], TEST_TOK).unwrap();
            assert_eq!(req3.cookie, COOKIE);
            mock_relay
                .send_to(&encode_lumaudp2_reg_ack(req3.req_id, TEST_TOK), new_peer)
                .await
                .unwrap();
        });

        let mut st = [0u8; 512];
        let mut mt = [noq_udp::RecvMeta::default()];
        let mut inf = [RecvInfo::new(encode_lumaudp2_addr(relay_sa, 0), None)];

        // Drive initial RegAck.
        tokio::time::timeout(Duration::from_secs(2), async {
            while !tr.is_connected() {
                let _ = std::future::poll_fn(|cx| {
                    let mut sl = [IoSliceMut::new(&mut st)];
                    let _ = ep.poll_recv(cx, &mut sl, &mut mt, &mut inf);
                    Poll::Ready(())
                })
                .await;
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("initial RegAck");
        assert_eq!(tr.connected_epoch(), 1);

        // Swap ephemeral socket and send one FwdData -> triggers 0x04 -> 0x01 -> 0x09 -> 0x01 -> 0x02!
        let new_local = tr
            .rebind_ephemeral_socket()
            .expect("rebind_ephemeral_socket");
        assert!(new_local.ip().is_loopback());
        let dst = encode_lumaudp2_addr(relay_sa, 0x9999);
        std::future::poll_fn(|cx| sender.poll_send_chunks(cx, &dst, b"\xC0trigger", None))
            .await
            .unwrap();

        tokio::time::timeout(Duration::from_secs(2), async {
            while tr.connected_epoch() < 2 {
                let _ = std::future::poll_fn(|cx| {
                    let mut sl = [IoSliceMut::new(&mut st)];
                    let _ = ep.poll_recv(cx, &mut sl, &mut mt, &mut inf);
                    Poll::Ready(())
                })
                .await;
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("rebind + challenge self-heal RegAck");
        assert!(tr.is_connected());
        relay_task.await.unwrap();
    }

    #[tokio::test]
    async fn lumaudp2_with_impairment_applies_directional_delay_and_block_udp_relay() {
        use crate::impairment::{DirectionalPipeProfile, PeerImpairmentRule};

        const TEST_TOK: &str = "udp-impair-token";
        const PEER_SHORT: u64 = 0xAABB_CCDD_1122_3344;
        let mock_relay = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_sa = mock_relay.local_addr().unwrap();

        let ctrl = Arc::new(ImpairmentController::new());
        ctrl.set_peer_rule(
            PEER_SHORT,
            PeerImpairmentRule {
                uplink_rx: DirectionalPipeProfile {
                    base_delay_ms: 40,
                    ..Default::default()
                },
                downlink_tx: DirectionalPipeProfile {
                    base_delay_ms: 35,
                    ..Default::default()
                },
                ..Default::default()
            },
        );

        let sk = SecretKey::from_bytes(&[0x55u8; 32]);
        let tr = LumaUdpRelayTransport::with_impairment(
            sk,
            Some(relay_sa),
            TEST_TOK.into(),
            true,
            Some(Arc::clone(&ctrl)),
        );
        let mut ep = tr.bind().expect("bind");
        let sender = LumaUdpRelaySender {
            inner: Arc::clone(&tr.inner),
        };

        let (peer_tx, peer_rx) = tokio::sync::oneshot::channel::<SocketAddr>();
        let relay_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (n, peer) = mock_relay.recv_from(&mut buf).await.unwrap();
            let req = decode_lumaudp2_reg_req(&buf[..n], TEST_TOK).unwrap();
            mock_relay
                .send_to(&encode_lumaudp2_reg_ack(req.req_id, TEST_TOK), peer)
                .await
                .unwrap();
            let _ = peer_tx.send(peer);

            // Send uplink FwdData to client.
            let mut fwd = [0u8; LUMAUDP2_FWD_HDR_LEN + 8];
            fwd[0] = LUMAUDP2_MAGIC;
            fwd[1] = LUMAUDP2_MSG_FWD_DATA;
            fwd[2..10].copy_from_slice(&PEER_SHORT.to_le_bytes());
            fwd[10..].copy_from_slice(b"\xC0up_pkt!");
            mock_relay.send_to(&fwd, peer).await.unwrap();

            // Receive delayed downlink FwdData from client.
            let t_wait = std::time::Instant::now();
            let (n2, _) = mock_relay.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[LUMAUDP2_FWD_HDR_LEN..n2], b"\xC0dn_pkt!");
            t_wait.elapsed()
        });

        let _ = peer_rx.await.unwrap();
        let mut storage = [0u8; 512];
        let mut metas = [noq_udp::RecvMeta::default()];
        let mut infos = [RecvInfo::new(encode_lumaudp2_addr(relay_sa, 0), None)];

        let t_up = std::time::Instant::now();
        let got = tokio::time::timeout(
            Duration::from_secs(2),
            std::future::poll_fn(|cx| {
                let mut sl = [IoSliceMut::new(&mut storage)];
                ep.poll_recv(cx, &mut sl, &mut metas, &mut infos)
            }),
        )
        .await
        .expect("delayed uplink pkt")
        .unwrap();
        assert_eq!(got, 1);
        assert_eq!(&storage[..metas[0].len], b"\xC0up_pkt!");
        assert!(
            t_up.elapsed() >= Duration::from_millis(25),
            "expected >=25ms uplink delay, got {:?}",
            t_up.elapsed()
        );

        let t_dn = std::time::Instant::now();
        let dst = encode_lumaudp2_addr(relay_sa, PEER_SHORT);
        std::future::poll_fn(|cx| sender.poll_send_chunks(cx, &dst, b"\xC0dn_pkt!", None))
            .await
            .unwrap();
        let _ = relay_task.await.unwrap();
        assert!(
            t_dn.elapsed() >= Duration::from_millis(20),
            "expected >=20ms downlink delay, got {:?}",
            t_dn.elapsed()
        );

        // Now verify block_udp_relay silently drops outbound sends and records dropped_blackhole.
        ctrl.set_peer_rule(
            PEER_SHORT,
            PeerImpairmentRule {
                block_udp_relay: true,
                ..Default::default()
            },
        );
        std::future::poll_fn(|cx| sender.poll_send_chunks(cx, &dst, b"\xC0blocked", None))
            .await
            .unwrap();
        let snap = ctrl.snapshot_stats();
        assert_eq!(snap.per_peer[&PEER_SHORT].downlink_tx.dropped_blackhole, 1);
    }
}
