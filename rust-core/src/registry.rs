use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use iroh::{EndpointId, SecretKey};
use iroh_base::Signature;

use crate::crypto::{constant_time_eq, random_bytes};
use crate::protocol::normalize_device_code;
use crate::transport_iroh::{
    LUMAUDP2_MAGIC, canonical_socket_addr, compute_lumaudp2_token_proof,
    compute_lumaudp2_token_proof_with_key, decode_lumaudp2_reg_challenge_with_key,
    derive_lumaudp2_token_key,
};

pub const LUMAUDP2_MSG_ID_ACQUIRE_REQ: u8 = 0x05;
pub const LUMAUDP2_MSG_ID_ACQUIRE_ACK: u8 = 0x06;
pub const LUMAUDP2_MSG_ID_RESOLVE_REQ: u8 = 0x07;
pub const LUMAUDP2_MSG_ID_RESOLVE_ACK: u8 = 0x08;

pub const LUMAUDP2_ID_ACQUIRE_REQ_LEN: usize = 130;
pub const LUMAUDP2_ID_ACQUIRE_ACK_LEN: usize = 71;
pub const LUMAUDP2_ID_RESOLVE_REQ_LEN: usize = 38;
pub const LUMAUDP2_ID_RESOLVE_ACK_LEN: usize = 71;

pub const REGISTRY_STATUS_OK: u8 = 0x00;
pub const REGISTRY_STATUS_NOT_FOUND: u8 = 0x01;
pub const REGISTRY_STATUS_FULL: u8 = 0x02;
pub const REGISTRY_STATUS_INTERNAL_ERR: u8 = 0x03;
pub const REGISTRY_STATUS_INVALID_CODE: u8 = 0x04;

// shortcut: 100_000 permanent device codes in JSON registry, migrate to append-only log if fleet exceeds 100k
pub const MAX_REGISTERED_DEVICES: usize = 100_000;

const RPC_ATTEMPTS: usize = 3;
const RPC_ATTEMPT_TIMEOUT: Duration = Duration::from_millis(800);

/// Generates a non-zero 64-bit CSPRNG request ID for `0x05`/`0x07` reply matching without
/// depending on OS wall clocks.
pub fn random_registry_req_id() -> Result<u64, String> {
    for _ in 0..8 {
        let val = u64::from_le_bytes(random_bytes::<8>()?);
        if val != 0 {
            return Ok(val);
        }
    }
    Err("CSPRNG failed to produce non-zero registry req_id".to_string())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdAcquireReq {
    pub client_pubkey: EndpointId,
    pub req_id: u64,
    pub cookie: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdAcquireAck {
    pub status: u8,
    pub echo_req_id: u64,
    pub client_pubkey: EndpointId,
    pub device_code: [u8; 12],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdResolveReq {
    pub req_id: u64,
    pub device_code: [u8; 12],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdResolveAck {
    pub status: u8,
    pub echo_req_id: u64,
    pub device_code: [u8; 12],
    pub endpoint_id: Option<EndpointId>,
}

/// Encodes a 130-byte `0x05 IdAcquireReq` packet (symmetric with `0x01 RegReq`):
/// `[0] 0x4C | [1] 0x05 | [2..34] pubkey | [34..42] req_id | [42..50] cookie
///  | [50..66] token_proof(16B over 0..50) | [66..130] ed25519_sig(64B over 0..66)`.
pub fn encode_id_acquire_req(
    secret_key: &SecretKey,
    req_id: u64,
    cookie: u64,
    relay_token: &str,
) -> [u8; LUMAUDP2_ID_ACQUIRE_REQ_LEN] {
    let mut pkt = [0u8; LUMAUDP2_ID_ACQUIRE_REQ_LEN];
    pkt[0] = LUMAUDP2_MAGIC;
    pkt[1] = LUMAUDP2_MSG_ID_ACQUIRE_REQ;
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
/// `0x05 IdAcquireReq` BEFORE cookie check or Ed25519 signature verification.
pub fn parse_id_acquire_req_prefix(
    pkt: &[u8],
    derived_key: &[u8; 32],
) -> Result<([u8; 32], u64, u64), String> {
    if pkt.len() != LUMAUDP2_ID_ACQUIRE_REQ_LEN
        || pkt[0] != LUMAUDP2_MAGIC
        || pkt[1] != LUMAUDP2_MSG_ID_ACQUIRE_REQ
    {
        return Err("invalid IdAcquireReq framing".to_string());
    }
    let expected_proof = compute_lumaudp2_token_proof_with_key(derived_key, &pkt[0..50]);
    if !constant_time_eq(&expected_proof, &pkt[50..66]) {
        return Err("IdAcquireReq token_proof invalid".to_string());
    }
    let pk_bytes: [u8; 32] = pkt[2..34].try_into().expect("32B");
    let req_id = u64::from_le_bytes(pkt[34..42].try_into().expect("8B"));
    if req_id == 0 {
        return Err("IdAcquireReq req_id must be non-zero".to_string());
    }
    let cookie = u64::from_le_bytes(pkt[42..50].try_into().expect("8B"));
    Ok((pk_bytes, req_id, cookie))
}

/// Verifies the Ed25519 signature of a pre-validated 130-byte `0x05 IdAcquireReq` packet.
pub fn verify_id_acquire_req_sig(pkt: &[u8], pk_bytes: &[u8; 32]) -> Result<EndpointId, String> {
    let client_pubkey =
        EndpointId::from_bytes(pk_bytes).map_err(|e| format!("invalid client pubkey: {e}"))?;
    let sig_bytes: [u8; 64] = pkt[66..130].try_into().expect("64B");
    let sig = Signature::from_bytes(&sig_bytes);
    client_pubkey
        .verify(&pkt[0..66], &sig)
        .map_err(|e| format!("IdAcquireReq signature invalid: {e}"))?;
    Ok(client_pubkey)
}

/// Decodes and verifies a 130-byte `0x05 IdAcquireReq` packet using a pre-derived BLAKE3 key.
/// Verifies `token_proof` in constant time BEFORE Ed25519 signature verification.
pub fn decode_id_acquire_req_with_key(
    pkt: &[u8],
    derived_key: &[u8; 32],
) -> Result<IdAcquireReq, String> {
    let (pk_bytes, req_id, cookie) = parse_id_acquire_req_prefix(pkt, derived_key)?;
    let client_pubkey = verify_id_acquire_req_sig(pkt, &pk_bytes)?;
    Ok(IdAcquireReq {
        client_pubkey,
        req_id,
        cookie,
    })
}

/// Encodes an authenticated 71-byte `0x06 IdAcquireAck` packet:
/// `[0] 0x4C | [1] 0x06 | [2] status | [3..11] echo_req_id | [11..43] pubkey
///  | [43..55] code(12B) | [55..71] ack_mac(16B keyed BLAKE3 over 0..55)`.
pub fn encode_id_acquire_ack_with_key(
    status: u8,
    echo_req_id: u64,
    client_pubkey: &EndpointId,
    device_code: &[u8; 12],
    derived_key: &[u8; 32],
) -> [u8; LUMAUDP2_ID_ACQUIRE_ACK_LEN] {
    let mut pkt = [0u8; LUMAUDP2_ID_ACQUIRE_ACK_LEN];
    pkt[0] = LUMAUDP2_MAGIC;
    pkt[1] = LUMAUDP2_MSG_ID_ACQUIRE_ACK;
    pkt[2] = status;
    pkt[3..11].copy_from_slice(&echo_req_id.to_le_bytes());
    pkt[11..43].copy_from_slice(client_pubkey.as_bytes());
    pkt[43..55].copy_from_slice(device_code);
    let mac = compute_lumaudp2_token_proof_with_key(derived_key, &pkt[0..55]);
    pkt[55..71].copy_from_slice(&mac);
    pkt
}

/// Decodes and MAC-verifies a 71-byte `0x06 IdAcquireAck` packet in constant time.
pub fn decode_id_acquire_ack_with_key(
    pkt: &[u8],
    derived_key: &[u8; 32],
) -> Option<IdAcquireAck> {
    if pkt.len() != LUMAUDP2_ID_ACQUIRE_ACK_LEN
        || pkt[0] != LUMAUDP2_MAGIC
        || pkt[1] != LUMAUDP2_MSG_ID_ACQUIRE_ACK
    {
        return None;
    }
    let expected_mac = compute_lumaudp2_token_proof_with_key(derived_key, &pkt[0..55]);
    if !constant_time_eq(&expected_mac, &pkt[55..71]) {
        return None;
    }
    let status = pkt[2];
    let echo_req_id = u64::from_le_bytes(pkt[3..11].try_into().ok()?);
    let pk_bytes: [u8; 32] = pkt[11..43].try_into().ok()?;
    let client_pubkey = EndpointId::from_bytes(&pk_bytes).ok()?;
    let device_code: [u8; 12] = pkt[43..55].try_into().ok()?;
    Some(IdAcquireAck {
        status,
        echo_req_id,
        client_pubkey,
        device_code,
    })
}

/// Encodes a 38-byte `0x07 IdResolveReq` packet:
/// `[0] 0x4C | [1] 0x07 | [2..10] req_id | [10..22] code(12B) | [22..38] token_proof(16B over 0..22)`.
pub fn encode_id_resolve_req(
    req_id: u64,
    device_code: &[u8; 12],
    relay_token: &str,
) -> [u8; LUMAUDP2_ID_RESOLVE_REQ_LEN] {
    let mut pkt = [0u8; LUMAUDP2_ID_RESOLVE_REQ_LEN];
    pkt[0] = LUMAUDP2_MAGIC;
    pkt[1] = LUMAUDP2_MSG_ID_RESOLVE_REQ;
    pkt[2..10].copy_from_slice(&req_id.to_le_bytes());
    pkt[10..22].copy_from_slice(device_code);
    let proof = compute_lumaudp2_token_proof(relay_token, &pkt[0..22]);
    pkt[22..38].copy_from_slice(&proof);
    pkt
}

pub fn decode_id_resolve_req_with_key(
    pkt: &[u8],
    derived_key: &[u8; 32],
) -> Result<IdResolveReq, String> {
    if pkt.len() != LUMAUDP2_ID_RESOLVE_REQ_LEN
        || pkt[0] != LUMAUDP2_MAGIC
        || pkt[1] != LUMAUDP2_MSG_ID_RESOLVE_REQ
    {
        return Err("invalid IdResolveReq framing".to_string());
    }
    let expected_proof = compute_lumaudp2_token_proof_with_key(derived_key, &pkt[0..22]);
    if !constant_time_eq(&expected_proof, &pkt[22..38]) {
        return Err("IdResolveReq token_proof invalid".to_string());
    }
    let req_id = u64::from_le_bytes(pkt[2..10].try_into().expect("8B"));
    if req_id == 0 {
        return Err("IdResolveReq req_id must be non-zero".to_string());
    }
    let device_code: [u8; 12] = pkt[10..22].try_into().expect("12B");
    Ok(IdResolveReq {
        req_id,
        device_code,
    })
}

/// Encodes an authenticated 71-byte `0x08 IdResolveAck` packet:
/// `[0] 0x4C | [1] 0x08 | [2] status | [3..11] echo_req_id | [11..23] code(12B)
///  | [23..55] endpoint_id(32B) | [55..71] ack_mac(16B keyed BLAKE3 over 0..55)`.
pub fn encode_id_resolve_ack_with_key(
    status: u8,
    echo_req_id: u64,
    device_code: &[u8; 12],
    endpoint_id: Option<&EndpointId>,
    derived_key: &[u8; 32],
) -> [u8; LUMAUDP2_ID_RESOLVE_ACK_LEN] {
    let mut pkt = [0u8; LUMAUDP2_ID_RESOLVE_ACK_LEN];
    pkt[0] = LUMAUDP2_MAGIC;
    pkt[1] = LUMAUDP2_MSG_ID_RESOLVE_ACK;
    pkt[2] = status;
    pkt[3..11].copy_from_slice(&echo_req_id.to_le_bytes());
    pkt[11..23].copy_from_slice(device_code);
    if let Some(ep) = endpoint_id {
        pkt[23..55].copy_from_slice(ep.as_bytes());
    }
    let mac = compute_lumaudp2_token_proof_with_key(derived_key, &pkt[0..55]);
    pkt[55..71].copy_from_slice(&mac);
    pkt
}

/// Decodes and MAC-verifies a 71-byte `0x08 IdResolveAck` packet in constant time.
pub fn decode_id_resolve_ack_with_key(
    pkt: &[u8],
    derived_key: &[u8; 32],
) -> Option<IdResolveAck> {
    if pkt.len() != LUMAUDP2_ID_RESOLVE_ACK_LEN
        || pkt[0] != LUMAUDP2_MAGIC
        || pkt[1] != LUMAUDP2_MSG_ID_RESOLVE_ACK
    {
        return None;
    }
    let expected_mac = compute_lumaudp2_token_proof_with_key(derived_key, &pkt[0..55]);
    if !constant_time_eq(&expected_mac, &pkt[55..71]) {
        return None;
    }
    let status = pkt[2];
    let echo_req_id = u64::from_le_bytes(pkt[3..11].try_into().ok()?);
    let device_code: [u8; 12] = pkt[11..23].try_into().ok()?;
    let endpoint_id = if status == REGISTRY_STATUS_OK {
        let ep_bytes: [u8; 32] = pkt[23..55].try_into().ok()?;
        Some(EndpointId::from_bytes(&ep_bytes).ok()?)
    } else {
        None
    };
    Some(IdResolveAck {
        status,
        echo_req_id,
        device_code,
        endpoint_id,
    })
}

#[inline]
pub fn is_valid_device_code_bytes(bytes: &[u8; 12]) -> bool {
    bytes[0] >= b'1' && bytes[0] <= b'9' && bytes.iter().all(u8::is_ascii_digit)
}

async fn bind_ephemeral_rpc_socket(
    relay_addr: SocketAddr,
    loopback_only: bool,
) -> Result<(tokio::net::UdpSocket, SocketAddr), String> {
    let target = canonical_socket_addr(relay_addr);
    let force_loopback = loopback_only || target.ip().is_loopback();
    let bind_addr: SocketAddr = match (force_loopback, target.ip()) {
        (true, IpAddr::V4(_)) => SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        (true, IpAddr::V6(_)) => SocketAddr::from((Ipv6Addr::LOCALHOST, 0)),
        (false, IpAddr::V4(_)) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        (false, IpAddr::V6(_)) => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
    };
    let sock = tokio::net::UdpSocket::bind(bind_addr)
        .await
        .map_err(|e| format!("bind ephemeral registry UDP socket {bind_addr}: {e}"))?;
    Ok((sock, target))
}

async fn registry_udp_rpc<T, F>(
    relay_addr: SocketAddr,
    loopback_only: bool,
    req_pkt: &[u8],
    rpc_label: &str,
    timeout_msg: impl FnOnce(SocketAddr) -> String,
    mut parse_ack: F,
) -> Result<T, String>
where
    F: FnMut(&[u8]) -> Option<Result<T, String>>,
{
    let (sock, target) = bind_ephemeral_rpc_socket(relay_addr, loopback_only).await?;
    let mut buf = [0u8; 128];

    for _attempt in 0..RPC_ATTEMPTS {
        sock.send_to(req_pkt, target)
            .await
            .map_err(|e| format!("send {rpc_label}Req to {target}: {e}"))?;

        let deadline = tokio::time::Instant::now() + RPC_ATTEMPT_TIMEOUT;
        loop {
            let now = tokio::time::Instant::now();
            if now >= deadline {
                break;
            }
            match tokio::time::timeout(deadline - now, sock.recv_from(&mut buf)).await {
                Ok(Ok((n, from))) => {
                    if canonical_socket_addr(from) != target {
                        continue;
                    }
                    if let Some(res) = parse_ack(&buf[..n]) {
                        return res;
                    }
                }
                Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionReset => continue,
                Ok(Err(e)) => return Err(format!("recv {rpc_label}Ack from {target}: {e}")),
                Err(_) => break,
            }
        }
    }
    Err(timeout_msg(target))
}

/// Requests (or retrieves idempotently) this device's 12-digit numeric device code from `luma-relay` (`:39411`).
/// Completes the stateless `0x09 RegChallenge` source-IP verification before allocation.
pub async fn acquire_device_code_udp(
    secret_key: &SecretKey,
    relay_addr: SocketAddr,
    relay_token: &str,
    loopback_only: bool,
) -> Result<String, String> {
    let expected_pub = secret_key.public();
    let derived_key = derive_lumaudp2_token_key(relay_token);
    let (sock, target) = bind_ephemeral_rpc_socket(relay_addr, loopback_only).await?;
    let mut buf = [0u8; 160];
    let mut cookie = 0u64;
    let mut req_id = random_registry_req_id()?;
    let mut pkt = encode_id_acquire_req(secret_key, req_id, cookie, relay_token);

    for _attempt in 0..RPC_ATTEMPTS {
        sock.send_to(&pkt, target)
            .await
            .map_err(|e| format!("send IdAcquireReq to {target}: {e}"))?;

        let mut deadline = tokio::time::Instant::now() + RPC_ATTEMPT_TIMEOUT;
        loop {
            let now = tokio::time::Instant::now();
            if now >= deadline {
                break;
            }
            match tokio::time::timeout(deadline - now, sock.recv_from(&mut buf)).await {
                Ok(Ok((n, from))) => {
                    if canonical_socket_addr(from) != target {
                        continue;
                    }
                    let raw = &buf[..n];
                    if let Some((fresh_cookie, echo_req_id)) =
                        decode_lumaudp2_reg_challenge_with_key(raw, &derived_key)
                        && fresh_cookie != 0
                        && echo_req_id == req_id
                        && fresh_cookie != cookie
                    {
                        cookie = fresh_cookie;
                        req_id = random_registry_req_id()?;
                        pkt = encode_id_acquire_req(secret_key, req_id, cookie, relay_token);
                        sock.send_to(&pkt, target)
                            .await
                            .map_err(|e| format!("send IdAcquireReq(cookie) to {target}: {e}"))?;
                        deadline = tokio::time::Instant::now() + RPC_ATTEMPT_TIMEOUT;
                        continue;
                    }
                    if let Some(ack) = decode_id_acquire_ack_with_key(raw, &derived_key)
                        && ack.echo_req_id == req_id
                        && ack.client_pubkey == expected_pub
                    {
                        return match ack.status {
                            REGISTRY_STATUS_OK => {
                                let code_str = std::str::from_utf8(&ack.device_code).map_err(|_| {
                                    "registry returned non-UTF8 device code".to_string()
                                });
                                code_str.and_then(normalize_device_code)
                            }
                            REGISTRY_STATUS_FULL => Err("设备码服务器注册容量已满".to_string()),
                            other => Err(format!("设备码服务器返回异常状态 ({other})")),
                        };
                    }
                }
                Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionReset => continue,
                Ok(Err(e)) => return Err(format!("recv IdAcquireAck from {target}: {e}")),
                Err(_) => break,
            }
        }
    }
    Err(format!("向设备码服务器 {target} 请求 12 位设备码超时"))
}

/// Resolves a 12-digit numeric device code into its Ed25519 `iroh::EndpointId` via `luma-relay` (`:39411`).
pub async fn resolve_device_code_udp(
    relay_addr: SocketAddr,
    relay_token: &str,
    device_code: &str,
    loopback_only: bool,
) -> Result<EndpointId, String> {
    let norm = normalize_device_code(device_code)?;
    let code_bytes: [u8; 12] = norm.as_bytes().try_into().expect("12 ASCII digits");
    let derived_key = derive_lumaudp2_token_key(relay_token);
    // Reuse the same CSPRNG req_id across retries so delayed ACKs from earlier attempts are accepted.
    let req_id = random_registry_req_id()?;
    let pkt = encode_id_resolve_req(req_id, &code_bytes, relay_token);

    registry_udp_rpc(
        relay_addr,
        loopback_only,
        &pkt,
        "IdResolve",
        |target| format!("向设备码服务器 {target} 解析设备码超时"),
        |raw| {
            let ack = decode_id_resolve_ack_with_key(raw, &derived_key)?;
            if ack.echo_req_id != req_id || ack.device_code != code_bytes {
                return None;
            }
            Some(match ack.status {
                REGISTRY_STATUS_OK => ack
                    .endpoint_id
                    .ok_or_else(|| "设备码解析响应缺少公钥".to_string()),
                REGISTRY_STATUS_NOT_FOUND => Err(
                    "未找到该设备码对应的在线手机，请确认 12 位设备码无误且手机已联网".to_string(),
                ),
                REGISTRY_STATUS_INVALID_CODE => {
                    Err("无效的设备码（请输入 12 位纯数字设备码）".to_string())
                }
                other => Err(format!("设备码解析服务器返回异常状态 ({other})")),
            })
        },
    )
    .await
}

#[cfg(feature = "host")]
mod host_registry {
    use std::collections::HashMap;
    use std::net::{Ipv4Addr, SocketAddr};
    use std::path::Path;

    use iroh::EndpointId;
    use serde::{Deserialize, Serialize};
    use tokio::net::UdpSocket;
    use tokio::task::JoinHandle;
    use tokio_util::sync::CancellationToken;

    use super::{
        LUMAUDP2_MSG_ID_ACQUIRE_REQ, LUMAUDP2_MSG_ID_RESOLVE_REQ, MAX_REGISTERED_DEVICES,
        REGISTRY_STATUS_FULL, REGISTRY_STATUS_INTERNAL_ERR, REGISTRY_STATUS_INVALID_CODE,
        REGISTRY_STATUS_NOT_FOUND, REGISTRY_STATUS_OK, decode_id_resolve_req_with_key,
        encode_id_acquire_ack_with_key, encode_id_resolve_ack_with_key, is_valid_device_code_bytes,
        parse_id_acquire_req_prefix, verify_id_acquire_req_sig,
    };
    use crate::crypto::random_bytes;
    use crate::protocol::{encode_endpoint_id, normalize_device_code, parse_endpoint_id};
    use crate::transport_iroh::{
        LUMAUDP2_MAGIC, canonical_socket_addr, compute_lumaudp2_token_proof_with_key,
        derive_lumaudp2_token_key, encode_lumaudp2_reg_challenge_with_key,
    };

    const DEVICE_REGISTRY_SCHEMA_VERSION: u32 = 1;
    const CODE_SPAN: u64 = 900_000_000_000;
    const CODE_MIN: u64 = 100_000_000_000;
    const CODE_REJECT_LIMIT: u64 = (u64::MAX / CODE_SPAN) * CODE_SPAN;

    #[derive(Debug, Clone, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct PersistedDeviceRegistry {
        schema_version: u32,
        entries: Vec<PersistedDeviceRegistryEntry>,
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct PersistedDeviceRegistryEntry {
        device_code: String,
        endpoint_id: String,
    }

    /// Authoritative in-memory bidirectional `EndpointId <-> 12-digit code` registry backed by a
    /// lightweight JSON file (`state/device_registry.json`). Zero disk writes on repeat `acquire`
    /// or `resolve` lookups; serializes a fresh JSON snapshot only when allocating a brand-new device.
    #[derive(Debug)]
    pub struct DeviceRegistry {
        by_pubkey: HashMap<[u8; 32], [u8; 12]>,
        by_code: HashMap<[u8; 12], [u8; 32]>,
        max_devices: usize,
    }

    impl Default for DeviceRegistry {
        fn default() -> Self {
            Self {
                by_pubkey: HashMap::new(),
                by_code: HashMap::new(),
                max_devices: MAX_REGISTERED_DEVICES,
            }
        }
    }

    impl DeviceRegistry {
        pub fn in_memory() -> Self {
            Self::default()
        }

        #[cfg(test)]
        pub fn in_memory_with_max(max_devices: usize) -> Self {
            Self {
                max_devices,
                ..Self::default()
            }
        }

        /// Loads `path` if present, or initializes an empty registry when `path` does not exist.
        /// Refuses to silently overwrite a corrupted or unreadable file.
        pub fn load_or_create(path: &Path) -> Result<Self, String> {
            let bytes = match std::fs::read(path) {
                Ok(b) => b,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
                Err(e) => return Err(format!("read device registry '{}': {e}", path.display())),
            };
            let parsed: PersistedDeviceRegistry = serde_json::from_slice(&bytes)
                .map_err(|e| format!("parse device registry '{}': {e}", path.display()))?;
            if parsed.schema_version != DEVICE_REGISTRY_SCHEMA_VERSION {
                return Err(format!(
                    "unsupported device registry schema_version {} in '{}' (expected {DEVICE_REGISTRY_SCHEMA_VERSION})",
                    parsed.schema_version,
                    path.display()
                ));
            }
            let mut reg = Self::default();
            for entry in parsed.entries {
                let norm_code = normalize_device_code(&entry.device_code).map_err(|e| {
                    format!(
                        "invalid device_code '{}' in '{}': {e}",
                        entry.device_code,
                        path.display()
                    )
                })?;
                let ep_id = parse_endpoint_id(&entry.endpoint_id).map_err(|e| {
                    format!(
                        "invalid endpoint_id '{}' in '{}': {e}",
                        entry.endpoint_id,
                        path.display()
                    )
                })?;
                let code_bytes: [u8; 12] = norm_code.as_bytes().try_into().expect("12B");
                let pk_bytes = *ep_id.as_bytes();
                if reg.by_code.contains_key(&code_bytes) || reg.by_pubkey.contains_key(&pk_bytes) {
                    return Err(format!(
                        "duplicate mapping for device_code '{norm_code}' in '{}'",
                        path.display()
                    ));
                }
                reg.by_pubkey.insert(pk_bytes, code_bytes);
                reg.by_code.insert(code_bytes, pk_bytes);
            }
            Ok(reg)
        }

        pub fn len(&self) -> usize {
            self.by_pubkey.len()
        }

        pub fn is_empty(&self) -> bool {
            self.by_pubkey.is_empty()
        }

        pub fn lookup_pubkey(&self, pubkey: EndpointId) -> Option<[u8; 12]> {
            self.by_pubkey.get(pubkey.as_bytes()).copied()
        }

        /// Returns `(code_bytes, newly_allocated)` in O(1) without blocking the caller on JSON
        /// serialization. Callers persisting new allocations should serialize `export_entries()`
        /// off the hot loop and call `rollback_pubkey` if atomic persistence fails.
        pub fn acquire_existing_or_allocate(
            &mut self,
            pubkey: EndpointId,
        ) -> Result<([u8; 12], bool), u8> {
            let pk = *pubkey.as_bytes();
            if let Some(&existing) = self.by_pubkey.get(&pk) {
                return Ok((existing, false));
            }
            if self.by_pubkey.len() >= self.max_devices {
                return Err(REGISTRY_STATUS_FULL);
            }
            let code = self.generate_unique_code()?;
            self.by_pubkey.insert(pk, code);
            self.by_code.insert(code, pk);
            Ok((code, true))
        }

        /// Removes a newly allocated pubkey mapping when atomic persistence fails.
        pub fn rollback_pubkey(&mut self, pubkey: EndpointId) {
            let pk = *pubkey.as_bytes();
            if let Some(code) = self.by_pubkey.remove(&pk)
                && self.by_code.get(&code) == Some(&pk)
            {
                self.by_code.remove(&code);
            }
        }

        pub fn resolve_code(&self, code: &[u8; 12]) -> Option<EndpointId> {
            let pk = self.by_code.get(code)?;
            EndpointId::from_bytes(pk).ok()
        }

        /// Compact raw-byte snapshot of all entries (`44 B/entry`) for off-loop JSON serialization.
        pub fn export_entries(&self) -> Vec<([u8; 12], [u8; 32])> {
            self.by_code.iter().map(|(&c, &p)| (c, p)).collect()
        }

        pub fn serialize_entries_json(
            entries_raw: Vec<([u8; 12], [u8; 32])>,
        ) -> Result<Vec<u8>, String> {
            let mut entries = Vec::with_capacity(entries_raw.len());
            for (code_bytes, pk_bytes) in entries_raw {
                let ep = EndpointId::from_bytes(&pk_bytes)
                    .map_err(|e| format!("invalid EndpointId in registry: {e}"))?;
                let code_str = std::str::from_utf8(&code_bytes)
                    .map_err(|e| format!("invalid code UTF-8: {e}"))?;
                entries.push(PersistedDeviceRegistryEntry {
                    device_code: code_str.to_string(),
                    endpoint_id: encode_endpoint_id(&ep),
                });
            }
            entries.sort_by(|a, b| a.device_code.cmp(&b.device_code));
            let payload = PersistedDeviceRegistry {
                schema_version: DEVICE_REGISTRY_SCHEMA_VERSION,
                entries,
            };
            serde_json::to_vec_pretty(&payload)
                .map_err(|e| format!("serialize device registry: {e}"))
        }

        fn generate_unique_code(&self) -> Result<[u8; 12], u8> {
            for _ in 0..256 {
                let n = unbiased_random_12_digit()?;
                let s = format!("{n:012}");
                let bytes: [u8; 12] = s.as_bytes().try_into().expect("12 ASCII digits");
                debug_assert!(is_valid_device_code_bytes(&bytes));
                if !self.by_code.contains_key(&bytes) {
                    return Ok(bytes);
                }
            }
            Err(REGISTRY_STATUS_INTERNAL_ERR)
        }

        pub fn serialize_snapshot(&self) -> Result<Vec<u8>, String> {
            Self::serialize_entries_json(self.export_entries())
        }
    }

    fn unbiased_random_12_digit() -> Result<u64, u8> {
        for _ in 0..64 {
            let raw = random_bytes::<8>().map_err(|_| REGISTRY_STATUS_INTERNAL_ERR)?;
            let val = u64::from_le_bytes(raw);
            if val < CODE_REJECT_LIMIT {
                return Ok(CODE_MIN + (val % CODE_SPAN));
            }
        }
        Err(REGISTRY_STATUS_INTERNAL_ERR)
    }

    /// Loopback-only (`127.0.0.1:0`) mock `0x05..0x08` device-code registry server for integration tests.
    pub struct LoopbackRegistryServer {
        addr: SocketAddr,
        cancel: CancellationToken,
        task: Option<JoinHandle<()>>,
    }

    impl LoopbackRegistryServer {
        pub async fn spawn(expected_token: &str) -> Result<Self, String> {
            let sock = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
                .await
                .map_err(|e| format!("bind LoopbackRegistryServer: {e}"))?;
            let addr = sock
                .local_addr()
                .map_err(|e| format!("LoopbackRegistryServer local_addr: {e}"))?;
            let derived_key = derive_lumaudp2_token_key(expected_token);
            let cookie_secret = random_bytes::<32>().unwrap_or([0x5Au8; 32]);
            let cancel = CancellationToken::new();
            let cancel_bg = cancel.clone();
            let task = tokio::spawn(async move {
                let mut reg = DeviceRegistry::in_memory();
                let mut buf = [0u8; 512];
                loop {
                    tokio::select! {
                        _ = cancel_bg.cancelled() => break,
                        res = sock.recv_from(&mut buf) => {
                            let Ok((n, from)) = res else { continue };
                            if n < 2 || buf[0] != LUMAUDP2_MAGIC {
                                continue;
                            }
                            match buf[1] {
                                LUMAUDP2_MSG_ID_ACQUIRE_REQ => {
                                    if let Ok((raw_pk, req_id, cookie)) =
                                        parse_id_acquire_req_prefix(&buf[..n], &derived_key)
                                    {
                                        let canon = canonical_socket_addr(from);
                                        let mut cbuf = [0u8; 50];
                                        cbuf[0..32].copy_from_slice(&raw_pk);
                                        let clen = match canon {
                                            SocketAddr::V4(v4) => {
                                                cbuf[32] = 4;
                                                cbuf[33..37].copy_from_slice(&v4.ip().octets());
                                                cbuf[37..39].copy_from_slice(&v4.port().to_le_bytes());
                                                39
                                            }
                                            SocketAddr::V6(v6) => {
                                                cbuf[32] = 6;
                                                cbuf[33..49].copy_from_slice(&v6.ip().octets());
                                                cbuf[49] = (v6.port() & 0xFF) as u8;
                                                50
                                            }
                                        };
                                        let mac = compute_lumaudp2_token_proof_with_key(
                                            &cookie_secret,
                                            &cbuf[..clen],
                                        );
                                        let expected_cookie =
                                            u64::from_le_bytes(mac[..8].try_into().expect("8B"))
                                                .max(1);
                                        if cookie != expected_cookie {
                                            let chall = encode_lumaudp2_reg_challenge_with_key(
                                                expected_cookie,
                                                req_id,
                                                &derived_key,
                                            );
                                            let _ = sock.send_to(&chall, from).await;
                                            continue;
                                        }
                                        if let Ok(client_pubkey) =
                                            verify_id_acquire_req_sig(&buf[..n], &raw_pk)
                                        {
                                            let ack = match reg.acquire_existing_or_allocate(client_pubkey) {
                                                Ok((code, _)) => encode_id_acquire_ack_with_key(
                                                    REGISTRY_STATUS_OK,
                                                    req_id,
                                                    &client_pubkey,
                                                    &code,
                                                    &derived_key,
                                                ),
                                                Err(status) => encode_id_acquire_ack_with_key(
                                                    status,
                                                    req_id,
                                                    &client_pubkey,
                                                    &[0u8; 12],
                                                    &derived_key,
                                                ),
                                            };
                                            let _ = sock.send_to(&ack, from).await;
                                        }
                                    }
                                }
                                LUMAUDP2_MSG_ID_RESOLVE_REQ => {
                                    if let Ok(req) = decode_id_resolve_req_with_key(&buf[..n], &derived_key) {
                                        let ack = if !is_valid_device_code_bytes(&req.device_code) {
                                            encode_id_resolve_ack_with_key(
                                                REGISTRY_STATUS_INVALID_CODE,
                                                req.req_id,
                                                &req.device_code,
                                                None,
                                                &derived_key,
                                            )
                                        } else if let Some(ep) = reg.resolve_code(&req.device_code) {
                                            encode_id_resolve_ack_with_key(
                                                REGISTRY_STATUS_OK,
                                                req.req_id,
                                                &req.device_code,
                                                Some(&ep),
                                                &derived_key,
                                            )
                                        } else {
                                            encode_id_resolve_ack_with_key(
                                                REGISTRY_STATUS_NOT_FOUND,
                                                req.req_id,
                                                &req.device_code,
                                                None,
                                                &derived_key,
                                            )
                                        };
                                        let _ = sock.send_to(&ack, from).await;
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                }
            });
            Ok(Self {
                addr,
                cancel,
                task: Some(task),
            })
        }

        pub fn addr(&self) -> SocketAddr {
            self.addr
        }

        pub async fn shutdown(mut self) {
            self.cancel.cancel();
            if let Some(t) = self.task.take() {
                let _ = t.await;
            }
        }
    }

    impl Drop for LoopbackRegistryServer {
        fn drop(&mut self) {
            self.cancel.cancel();
        }
    }
}

#[cfg(feature = "host")]
pub use host_registry::{DeviceRegistry, LoopbackRegistryServer};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport_iroh::derive_lumaudp2_token_key;

    #[test]
    fn wire_codec_roundtrip_and_auth_checks() {
        let sk = SecretKey::from_bytes(&[0x24u8; 32]);
        let token = "registry-unit-token";
        let key = derive_lumaudp2_token_key(token);
        let wrong_key = derive_lumaudp2_token_key("wrong-token");

        let req_pkt = encode_id_acquire_req(&sk, 0x1234_5678_9ABC_DEF0, 0xCAFE_BABE, token);
        assert_eq!(req_pkt.len(), LUMAUDP2_ID_ACQUIRE_REQ_LEN);
        let decoded = decode_id_acquire_req_with_key(&req_pkt, &key).expect("valid acquire req");
        assert_eq!(decoded.client_pubkey, sk.public());
        assert_eq!(decoded.req_id, 0x1234_5678_9ABC_DEF0);
        assert_eq!(decoded.cookie, 0xCAFE_BABE);
        assert!(decode_id_acquire_req_with_key(&req_pkt, &wrong_key).is_err());

        let mut bad_sig = req_pkt;
        bad_sig[100] ^= 0xAA;
        assert!(decode_id_acquire_req_with_key(&bad_sig, &key).is_err());

        let code = *b"582910473621";
        let ack_pkt = encode_id_acquire_ack_with_key(
            REGISTRY_STATUS_OK,
            decoded.req_id,
            &sk.public(),
            &code,
            &key,
        );
        assert_eq!(ack_pkt.len(), LUMAUDP2_ID_ACQUIRE_ACK_LEN);
        let ack = decode_id_acquire_ack_with_key(&ack_pkt, &key).expect("valid acquire ack");
        assert_eq!(ack.status, REGISTRY_STATUS_OK);
        assert_eq!(ack.echo_req_id, decoded.req_id);
        assert_eq!(ack.client_pubkey, sk.public());
        assert_eq!(ack.device_code, code);
        // Forged / tampered acquire ACK must be rejected
        assert!(decode_id_acquire_ack_with_key(&ack_pkt, &wrong_key).is_none());
        let mut tampered_ack = ack_pkt;
        tampered_ack[45] ^= 0x01;
        assert!(decode_id_acquire_ack_with_key(&tampered_ack, &key).is_none());

        let res_req = encode_id_resolve_req(42, &code, token);
        assert_eq!(res_req.len(), LUMAUDP2_ID_RESOLVE_REQ_LEN);
        let dec_res = decode_id_resolve_req_with_key(&res_req, &key).expect("valid resolve req");
        assert_eq!(dec_res.req_id, 42);
        assert_eq!(dec_res.device_code, code);
        assert!(decode_id_resolve_req_with_key(&res_req, &wrong_key).is_err());

        let res_ack = encode_id_resolve_ack_with_key(
            REGISTRY_STATUS_OK,
            42,
            &code,
            Some(&sk.public()),
            &key,
        );
        assert_eq!(res_ack.len(), LUMAUDP2_ID_RESOLVE_ACK_LEN);
        let dec_ack = decode_id_resolve_ack_with_key(&res_ack, &key).expect("valid resolve ack");
        assert_eq!(dec_ack.status, REGISTRY_STATUS_OK);
        assert_eq!(dec_ack.endpoint_id, Some(sk.public()));
        // Spoofed MITM endpoint substitution in resolve ACK must be rejected
        assert!(decode_id_resolve_ack_with_key(&res_ack, &wrong_key).is_none());
        let mut spoofed_res_ack = res_ack;
        spoofed_res_ack[30] ^= 0x55;
        assert!(decode_id_resolve_ack_with_key(&spoofed_res_ack, &key).is_none());

        let nf_ack =
            encode_id_resolve_ack_with_key(REGISTRY_STATUS_NOT_FOUND, 42, &code, None, &key);
        let dec_nf = decode_id_resolve_ack_with_key(&nf_ack, &key).expect("valid not_found ack");
        assert_eq!(dec_nf.status, REGISTRY_STATUS_NOT_FOUND);
        assert_eq!(dec_nf.endpoint_id, None);
    }

    #[cfg(feature = "host")]
    #[tokio::test]
    async fn registry_persistence_idempotency_and_loopback_rpc() {
        let dir = tempfile::tempdir().expect("tempdir");
        let reg_path = dir.path().join("device_registry.json");

        let mut reg = DeviceRegistry::load_or_create(&reg_path).expect("empty load");
        assert!(reg.is_empty());

        let sk_a = SecretKey::from_bytes(&[0x11; 32]);
        let sk_b = SecretKey::from_bytes(&[0x22; 32]);
        let sk_rollback = SecretKey::from_bytes(&[0x33; 32]);

        let (code_a1, newly_a1) = reg
            .acquire_existing_or_allocate(sk_a.public())
            .expect("alloc a");
        assert!(is_valid_device_code_bytes(&code_a1));
        assert!(newly_a1);

        // Repeat acquire is O(1) idempotent with zero persistence flag
        let (code_a2, newly_a2) = reg
            .acquire_existing_or_allocate(sk_a.public())
            .expect("repeat a");
        assert_eq!(code_a1, code_a2);
        assert!(!newly_a2);

        // Rollback removes failed allocation cleanly from both maps
        let (code_rb, newly_rb) = reg
            .acquire_existing_or_allocate(sk_rollback.public())
            .expect("alloc rb");
        assert!(newly_rb);
        reg.rollback_pubkey(sk_rollback.public());
        assert_eq!(reg.resolve_code(&code_rb), None);
        assert_eq!(reg.len(), 1);

        let (code_b, newly_b) = reg
            .acquire_existing_or_allocate(sk_b.public())
            .expect("alloc b");
        assert!(newly_b);
        assert_ne!(code_a1, code_b);
        let bytes = reg.serialize_snapshot().expect("snapshot b");
        crate::crypto::write_file_atomic(&reg_path, &bytes).expect("persist registry");

        let reloaded = DeviceRegistry::load_or_create(&reg_path).expect("reload registry");
        assert_eq!(reloaded.len(), 2);
        assert_eq!(reloaded.resolve_code(&code_a1), Some(sk_a.public()));
        assert_eq!(reloaded.resolve_code(&code_b), Some(sk_b.public()));

        // Corrupted JSON & malformed schema/entries must error instead of silently clobbering
        std::fs::write(&reg_path, b"{not valid json").expect("write corrupt");
        assert!(DeviceRegistry::load_or_create(&reg_path).is_err());

        let ep_a = crate::protocol::encode_endpoint_id(&sk_a.public());
        let ep_b = crate::protocol::encode_endpoint_id(&sk_b.public());
        // Wrong schema_version
        std::fs::write(&reg_path, r#"{"schema_version":99,"entries":[]}"#).unwrap();
        assert!(DeviceRegistry::load_or_create(&reg_path).is_err());
        // Invalid device_code (leading zero)
        std::fs::write(
            &reg_path,
            format!(
                r#"{{"schema_version":1,"entries":[{{"device_code":"012345678901","endpoint_id":"{ep_a}"}}]}}"#
            ),
        )
        .unwrap();
        assert!(DeviceRegistry::load_or_create(&reg_path).is_err());
        // Duplicate device_code
        std::fs::write(
            &reg_path,
            format!(
                r#"{{"schema_version":1,"entries":[{{"device_code":"111111111111","endpoint_id":"{ep_a}"}},{{"device_code":"111111111111","endpoint_id":"{ep_b}"}}]}}"#
            ),
        )
        .unwrap();
        assert!(DeviceRegistry::load_or_create(&reg_path).is_err());
        // Duplicate endpoint_id
        std::fs::write(
            &reg_path,
            format!(
                r#"{{"schema_version":1,"entries":[{{"device_code":"111111111111","endpoint_id":"{ep_a}"}},{{"device_code":"222222222222","endpoint_id":"{ep_a}"}}]}}"#
            ),
        )
        .unwrap();
        assert!(DeviceRegistry::load_or_create(&reg_path).is_err());

        // Full-capacity rejection returns REGISTRY_STATUS_FULL while existing keys remain idempotent
        let mut capped = DeviceRegistry::in_memory_with_max(1);
        let (c1, newly1) = capped.acquire_existing_or_allocate(sk_a.public()).unwrap();
        assert!(newly1);
        let (c1_again, newly1_again) = capped.acquire_existing_or_allocate(sk_a.public()).unwrap();
        assert_eq!(c1, c1_again);
        assert!(!newly1_again);
        assert_eq!(
            capped.acquire_existing_or_allocate(sk_b.public()),
            Err(REGISTRY_STATUS_FULL)
        );

        // End-to-end loopback UDP RPC
        let srv = LoopbackRegistryServer::spawn("loopback-tok")
            .await
            .expect("spawn loopback registry");
        let acquired = acquire_device_code_udp(&sk_a, srv.addr(), "loopback-tok", true)
            .await
            .expect("acquire");
        let acquired_again = acquire_device_code_udp(&sk_a, srv.addr(), "loopback-tok", true)
            .await
            .expect("acquire again");
        assert_eq!(acquired, acquired_again);

        let resolved = resolve_device_code_udp(srv.addr(), "loopback-tok", &acquired, true)
            .await
            .expect("resolve");
        assert_eq!(resolved, sk_a.public());

        let missing =
            resolve_device_code_udp(srv.addr(), "loopback-tok", "999999999999", true).await;
        assert!(missing.is_err());

        // Wrong-token MITM responder returning unauthenticated ACKs must be ignored by client
        let rogue_sock = tokio::net::UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .expect("bind rogue");
        let rogue_addr = rogue_sock.local_addr().unwrap();
        let attacker_sk = SecretKey::from_bytes(&[0xEE; 32]);
        let wrong_key = derive_lumaudp2_token_key("wrong-attacker-tok");
        let rogue_task = tokio::spawn(async move {
            let mut rbuf = [0u8; 128];
            for _ in 0..3 {
                let Ok(Ok((n, from))) =
                    tokio::time::timeout(Duration::from_secs(3), rogue_sock.recv_from(&mut rbuf))
                        .await
                else {
                    break;
                };
                if n == LUMAUDP2_ID_RESOLVE_REQ_LEN
                    && rbuf[0] == LUMAUDP2_MAGIC
                    && rbuf[1] == LUMAUDP2_MSG_ID_RESOLVE_REQ
                {
                    let req_id = u64::from_le_bytes(rbuf[2..10].try_into().unwrap());
                    let code: [u8; 12] = rbuf[10..22].try_into().unwrap();
                    let spoof = encode_id_resolve_ack_with_key(
                        REGISTRY_STATUS_OK,
                        req_id,
                        &code,
                        Some(&attacker_sk.public()),
                        &wrong_key,
                    );
                    let _ = rogue_sock.send_to(&spoof, from).await;
                }
            }
        });
        let spoof_res =
            resolve_device_code_udp(rogue_addr, "loopback-tok", &acquired, true).await;
        assert!(
            spoof_res.is_err(),
            "forged resolve ACK with bad MAC must NEVER be accepted"
        );
        let _ = rogue_task.await;

        srv.shutdown().await;
    }
}
