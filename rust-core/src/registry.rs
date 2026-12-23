use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use iroh::{EndpointId, SecretKey};
use iroh_base::Signature;

use crate::crypto::{constant_time_eq, random_bytes};
use crate::protocol::normalize_device_code;
use crate::transport_iroh::{
    LUMAUDP2_MAGIC, canonical_socket_addr, compute_lumaudp2_token_proof,
    compute_lumaudp2_token_proof_with_key,
};

pub const LUMAUDP2_MSG_ID_ACQUIRE_REQ: u8 = 0x05;
pub const LUMAUDP2_MSG_ID_ACQUIRE_ACK: u8 = 0x06;
pub const LUMAUDP2_MSG_ID_RESOLVE_REQ: u8 = 0x07;
pub const LUMAUDP2_MSG_ID_RESOLVE_ACK: u8 = 0x08;

pub const LUMAUDP2_ID_ACQUIRE_REQ_LEN: usize = 124;
pub const LUMAUDP2_ID_ACQUIRE_ACK_LEN: usize = 56;
pub const LUMAUDP2_ID_RESOLVE_REQ_LEN: usize = 40;
pub const LUMAUDP2_ID_RESOLVE_ACK_LEN: usize = 56;

pub const REGISTRY_STATUS_OK: u8 = 0x00;
pub const REGISTRY_STATUS_NOT_FOUND: u8 = 0x01;
pub const REGISTRY_STATUS_FULL: u8 = 0x02;
pub const REGISTRY_STATUS_INTERNAL_ERR: u8 = 0x03;
pub const REGISTRY_STATUS_INVALID_CODE: u8 = 0x04;

// shortcut: 10_000 devices in JSON registry, migrate to append-only log if fleet exceeds 10k
pub const MAX_REGISTERED_DEVICES: usize = 10_000;

const RPC_ATTEMPTS: usize = 3;
const RPC_ATTEMPT_TIMEOUT: Duration = Duration::from_millis(800);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdAcquireReq {
    pub flags: u16,
    pub client_pubkey: EndpointId,
    pub req_id: u64,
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

/// Encodes a 124-byte `0x05 IdAcquireReq` packet:
/// `[0] 0x4C | [1] 0x05 | [2..4] flags | [4..36] pubkey | [36..44] req_id
///  | [44..60] token_proof(16B over 0..44) | [60..124] ed25519_sig(64B over 0..60)`.
pub fn encode_id_acquire_req(
    secret_key: &SecretKey,
    req_id: u64,
    relay_token: &str,
) -> [u8; LUMAUDP2_ID_ACQUIRE_REQ_LEN] {
    let mut pkt = [0u8; LUMAUDP2_ID_ACQUIRE_REQ_LEN];
    pkt[0] = LUMAUDP2_MAGIC;
    pkt[1] = LUMAUDP2_MSG_ID_ACQUIRE_REQ;
    pkt[2..4].copy_from_slice(&0u16.to_le_bytes());
    pkt[4..36].copy_from_slice(secret_key.public().as_bytes());
    pkt[36..44].copy_from_slice(&req_id.to_le_bytes());
    let proof = compute_lumaudp2_token_proof(relay_token, &pkt[0..44]);
    pkt[44..60].copy_from_slice(&proof);
    let sig = secret_key.sign(&pkt[0..60]);
    pkt[60..124].copy_from_slice(&sig.to_bytes());
    pkt
}

/// Decodes and verifies a 124-byte `0x05 IdAcquireReq` packet using a pre-derived BLAKE3 key.
/// Verifies `token_proof` in constant time BEFORE Ed25519 signature verification.
pub fn decode_id_acquire_req_with_key(
    pkt: &[u8],
    derived_key: &[u8; 32],
) -> Result<IdAcquireReq, String> {
    if pkt.len() != LUMAUDP2_ID_ACQUIRE_REQ_LEN
        || pkt[0] != LUMAUDP2_MAGIC
        || pkt[1] != LUMAUDP2_MSG_ID_ACQUIRE_REQ
    {
        return Err("invalid IdAcquireReq framing".to_string());
    }
    let expected_proof = compute_lumaudp2_token_proof_with_key(derived_key, &pkt[0..44]);
    if !constant_time_eq(&expected_proof, &pkt[44..60]) {
        return Err("IdAcquireReq token_proof invalid".to_string());
    }
    let flags = u16::from_le_bytes([pkt[2], pkt[3]]);
    let pk_bytes: [u8; 32] = pkt[4..36].try_into().expect("32B");
    let client_pubkey =
        EndpointId::from_bytes(&pk_bytes).map_err(|e| format!("invalid client pubkey: {e}"))?;
    let req_id = u64::from_le_bytes(pkt[36..44].try_into().expect("8B"));
    let sig_bytes: [u8; 64] = pkt[60..124].try_into().expect("64B");
    let sig = Signature::from_bytes(&sig_bytes);
    client_pubkey
        .verify(&pkt[0..60], &sig)
        .map_err(|e| format!("IdAcquireReq signature invalid: {e}"))?;
    Ok(IdAcquireReq {
        flags,
        client_pubkey,
        req_id,
    })
}

/// Encodes a 56-byte `0x06 IdAcquireAck` packet:
/// `[0] 0x4C | [1] 0x06 | [2] status | [3] 0 | [4..12] echo_req_id | [12..44] pubkey | [44..56] code`.
pub fn encode_id_acquire_ack(
    status: u8,
    echo_req_id: u64,
    client_pubkey: &EndpointId,
    device_code: &[u8; 12],
) -> [u8; LUMAUDP2_ID_ACQUIRE_ACK_LEN] {
    let mut pkt = [0u8; LUMAUDP2_ID_ACQUIRE_ACK_LEN];
    pkt[0] = LUMAUDP2_MAGIC;
    pkt[1] = LUMAUDP2_MSG_ID_ACQUIRE_ACK;
    pkt[2] = status;
    pkt[3] = 0;
    pkt[4..12].copy_from_slice(&echo_req_id.to_le_bytes());
    pkt[12..44].copy_from_slice(client_pubkey.as_bytes());
    pkt[44..56].copy_from_slice(device_code);
    pkt
}

pub fn decode_id_acquire_ack(pkt: &[u8]) -> Option<IdAcquireAck> {
    if pkt.len() != LUMAUDP2_ID_ACQUIRE_ACK_LEN
        || pkt[0] != LUMAUDP2_MAGIC
        || pkt[1] != LUMAUDP2_MSG_ID_ACQUIRE_ACK
    {
        return None;
    }
    let status = pkt[2];
    let echo_req_id = u64::from_le_bytes(pkt[4..12].try_into().ok()?);
    let pk_bytes: [u8; 32] = pkt[12..44].try_into().ok()?;
    let client_pubkey = EndpointId::from_bytes(&pk_bytes).ok()?;
    let device_code: [u8; 12] = pkt[44..56].try_into().ok()?;
    Some(IdAcquireAck {
        status,
        echo_req_id,
        client_pubkey,
        device_code,
    })
}

/// Encodes a 40-byte `0x07 IdResolveReq` packet:
/// `[0] 0x4C | [1] 0x07 | [2..10] req_id | [10..22] code(12B) | [22..24] 0 | [24..40] token_proof(16B over 0..24)`.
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
    pkt[22..24].copy_from_slice(&0u16.to_le_bytes());
    let proof = compute_lumaudp2_token_proof(relay_token, &pkt[0..24]);
    pkt[24..40].copy_from_slice(&proof);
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
    let expected_proof = compute_lumaudp2_token_proof_with_key(derived_key, &pkt[0..24]);
    if !constant_time_eq(&expected_proof, &pkt[24..40]) {
        return Err("IdResolveReq token_proof invalid".to_string());
    }
    let req_id = u64::from_le_bytes(pkt[2..10].try_into().expect("8B"));
    let device_code: [u8; 12] = pkt[10..22].try_into().expect("12B");
    Ok(IdResolveReq {
        req_id,
        device_code,
    })
}

/// Encodes a 56-byte `0x08 IdResolveAck` packet:
/// `[0] 0x4C | [1] 0x08 | [2] status | [3] 0 | [4..12] echo_req_id | [12..24] code(12B) | [24..56] endpoint_id(32B)`.
pub fn encode_id_resolve_ack(
    status: u8,
    echo_req_id: u64,
    device_code: &[u8; 12],
    endpoint_id: Option<&EndpointId>,
) -> [u8; LUMAUDP2_ID_RESOLVE_ACK_LEN] {
    let mut pkt = [0u8; LUMAUDP2_ID_RESOLVE_ACK_LEN];
    pkt[0] = LUMAUDP2_MAGIC;
    pkt[1] = LUMAUDP2_MSG_ID_RESOLVE_ACK;
    pkt[2] = status;
    pkt[3] = 0;
    pkt[4..12].copy_from_slice(&echo_req_id.to_le_bytes());
    pkt[12..24].copy_from_slice(device_code);
    if let Some(ep) = endpoint_id {
        pkt[24..56].copy_from_slice(ep.as_bytes());
    }
    pkt
}

pub fn decode_id_resolve_ack(pkt: &[u8]) -> Option<IdResolveAck> {
    if pkt.len() != LUMAUDP2_ID_RESOLVE_ACK_LEN
        || pkt[0] != LUMAUDP2_MAGIC
        || pkt[1] != LUMAUDP2_MSG_ID_RESOLVE_ACK
    {
        return None;
    }
    let status = pkt[2];
    let echo_req_id = u64::from_le_bytes(pkt[4..12].try_into().ok()?);
    let device_code: [u8; 12] = pkt[12..24].try_into().ok()?;
    let endpoint_id = if status == REGISTRY_STATUS_OK {
        let ep_bytes: [u8; 32] = pkt[24..56].try_into().ok()?;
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

fn next_req_id() -> Result<u64, String> {
    let raw = random_bytes::<8>()?;
    let id = u64::from_le_bytes(raw);
    Ok(if id == 0 { 1 } else { id })
}

/// Requests (or retrieves idempotently) this device's 12-digit numeric device code from `luma-relay` (`:39411`).
pub async fn acquire_device_code_udp(
    secret_key: &SecretKey,
    relay_addr: SocketAddr,
    relay_token: &str,
    loopback_only: bool,
) -> Result<String, String> {
    let (sock, target) = bind_ephemeral_rpc_socket(relay_addr, loopback_only).await?;
    let expected_pub = secret_key.public();
    let mut buf = [0u8; 128];

    for _attempt in 0..RPC_ATTEMPTS {
        let req_id = next_req_id()?;
        let pkt = encode_id_acquire_req(secret_key, req_id, relay_token);
        sock.send_to(&pkt, target)
            .await
            .map_err(|e| format!("send IdAcquireReq to {target}: {e}"))?;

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
                    let Some(ack) = decode_id_acquire_ack(&buf[..n]) else {
                        continue;
                    };
                    if ack.echo_req_id != req_id || ack.client_pubkey != expected_pub {
                        continue;
                    }
                    return match ack.status {
                        REGISTRY_STATUS_OK => {
                            let code_str = std::str::from_utf8(&ack.device_code)
                                .map_err(|_| "registry returned non-UTF8 device code".to_string())?;
                            normalize_device_code(code_str)
                        }
                        REGISTRY_STATUS_FULL => {
                            Err("设备码服务器注册容量已满".to_string())
                        }
                        other => Err(format!("设备码服务器返回异常状态 ({other})")),
                    };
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
    let (sock, target) = bind_ephemeral_rpc_socket(relay_addr, loopback_only).await?;
    let mut buf = [0u8; 128];

    for _attempt in 0..RPC_ATTEMPTS {
        let req_id = next_req_id()?;
        let pkt = encode_id_resolve_req(req_id, &code_bytes, relay_token);
        sock.send_to(&pkt, target)
            .await
            .map_err(|e| format!("send IdResolveReq to {target}: {e}"))?;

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
                    let Some(ack) = decode_id_resolve_ack(&buf[..n]) else {
                        continue;
                    };
                    if ack.echo_req_id != req_id || ack.device_code != code_bytes {
                        continue;
                    }
                    return match ack.status {
                        REGISTRY_STATUS_OK => ack
                            .endpoint_id
                            .ok_or_else(|| "设备码解析响应缺少公钥".to_string()),
                        REGISTRY_STATUS_NOT_FOUND => {
                            Err("未找到该设备码对应的在线手机，请确认 12 位设备码无误且手机已联网".to_string())
                        }
                        REGISTRY_STATUS_INVALID_CODE => {
                            Err("无效的设备码（请输入 12 位纯数字设备码）".to_string())
                        }
                        other => Err(format!("设备码解析服务器返回异常状态 ({other})")),
                    };
                }
                Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionReset => continue,
                Ok(Err(e)) => return Err(format!("recv IdResolveAck from {target}: {e}")),
                Err(_) => break,
            }
        }
    }
    Err(format!("向设备码服务器 {target} 解析设备码超时"))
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
        REGISTRY_STATUS_NOT_FOUND, REGISTRY_STATUS_OK, decode_id_acquire_req_with_key,
        decode_id_resolve_req_with_key, encode_id_acquire_ack, encode_id_resolve_ack,
        is_valid_device_code_bytes,
    };
    use crate::crypto::random_bytes;
    use crate::protocol::{encode_endpoint_id, normalize_device_code, parse_endpoint_id};
    use crate::transport_iroh::{LUMAUDP2_MAGIC, derive_lumaudp2_token_key};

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
    #[derive(Debug, Default)]
    pub struct DeviceRegistry {
        by_pubkey: HashMap<[u8; 32], [u8; 12]>,
        by_code: HashMap<[u8; 12], [u8; 32]>,
    }

    impl DeviceRegistry {
        pub fn in_memory() -> Self {
            Self::default()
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

        /// Returns `(code_bytes, Some(json_snapshot))` when newly allocated, or `(code_bytes, None)`
        /// when `pubkey` is already registered (O(1), zero disk I/O).
        pub fn acquire_or_get(
            &mut self,
            pubkey: EndpointId,
        ) -> Result<([u8; 12], Option<Vec<u8>>), u8> {
            let pk = *pubkey.as_bytes();
            if let Some(&existing) = self.by_pubkey.get(&pk) {
                return Ok((existing, None));
            }
            if self.by_pubkey.len() >= MAX_REGISTERED_DEVICES {
                return Err(REGISTRY_STATUS_FULL);
            }
            let code = self.generate_unique_code()?;
            self.by_pubkey.insert(pk, code);
            self.by_code.insert(code, pk);
            let snapshot = self
                .serialize_snapshot()
                .map_err(|_| REGISTRY_STATUS_INTERNAL_ERR)?;
            Ok((code, Some(snapshot)))
        }

        pub fn resolve_code(&self, code: &[u8; 12]) -> Option<EndpointId> {
            let pk = self.by_code.get(code)?;
            EndpointId::from_bytes(pk).ok()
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
            let mut entries = Vec::with_capacity(self.by_pubkey.len());
            for (code_bytes, pk_bytes) in &self.by_code {
                let ep = EndpointId::from_bytes(pk_bytes)
                    .map_err(|e| format!("invalid EndpointId in registry: {e}"))?;
                let code_str = std::str::from_utf8(code_bytes)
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
                                    if let Ok(req) = decode_id_acquire_req_with_key(&buf[..n], &derived_key) {
                                        let ack = match reg.acquire_or_get(req.client_pubkey) {
                                            Ok((code, _)) => encode_id_acquire_ack(
                                                REGISTRY_STATUS_OK,
                                                req.req_id,
                                                &req.client_pubkey,
                                                &code,
                                            ),
                                            Err(status) => encode_id_acquire_ack(
                                                status,
                                                req.req_id,
                                                &req.client_pubkey,
                                                &[0u8; 12],
                                            ),
                                        };
                                        let _ = sock.send_to(&ack, from).await;
                                    }
                                }
                                LUMAUDP2_MSG_ID_RESOLVE_REQ => {
                                    if let Ok(req) = decode_id_resolve_req_with_key(&buf[..n], &derived_key) {
                                        let ack = if !is_valid_device_code_bytes(&req.device_code) {
                                            encode_id_resolve_ack(
                                                REGISTRY_STATUS_INVALID_CODE,
                                                req.req_id,
                                                &req.device_code,
                                                None,
                                            )
                                        } else if let Some(ep) = reg.resolve_code(&req.device_code) {
                                            encode_id_resolve_ack(
                                                REGISTRY_STATUS_OK,
                                                req.req_id,
                                                &req.device_code,
                                                Some(&ep),
                                            )
                                        } else {
                                            encode_id_resolve_ack(
                                                REGISTRY_STATUS_NOT_FOUND,
                                                req.req_id,
                                                &req.device_code,
                                                None,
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

        let req_pkt = encode_id_acquire_req(&sk, 0x1234_5678_9ABC_DEF0, token);
        assert_eq!(req_pkt.len(), LUMAUDP2_ID_ACQUIRE_REQ_LEN);
        let decoded = decode_id_acquire_req_with_key(&req_pkt, &key).expect("valid acquire req");
        assert_eq!(decoded.client_pubkey, sk.public());
        assert_eq!(decoded.req_id, 0x1234_5678_9ABC_DEF0);
        assert!(decode_id_acquire_req_with_key(&req_pkt, &wrong_key).is_err());

        let mut bad_sig = req_pkt;
        bad_sig[100] ^= 0xAA;
        assert!(decode_id_acquire_req_with_key(&bad_sig, &key).is_err());

        let code = *b"582910473621";
        let ack_pkt = encode_id_acquire_ack(REGISTRY_STATUS_OK, decoded.req_id, &sk.public(), &code);
        assert_eq!(ack_pkt.len(), LUMAUDP2_ID_ACQUIRE_ACK_LEN);
        let ack = decode_id_acquire_ack(&ack_pkt).expect("valid acquire ack");
        assert_eq!(ack.status, REGISTRY_STATUS_OK);
        assert_eq!(ack.echo_req_id, decoded.req_id);
        assert_eq!(ack.client_pubkey, sk.public());
        assert_eq!(ack.device_code, code);

        let res_req = encode_id_resolve_req(42, &code, token);
        assert_eq!(res_req.len(), LUMAUDP2_ID_RESOLVE_REQ_LEN);
        let dec_res = decode_id_resolve_req_with_key(&res_req, &key).expect("valid resolve req");
        assert_eq!(dec_res.req_id, 42);
        assert_eq!(dec_res.device_code, code);
        assert!(decode_id_resolve_req_with_key(&res_req, &wrong_key).is_err());

        let res_ack = encode_id_resolve_ack(REGISTRY_STATUS_OK, 42, &code, Some(&sk.public()));
        assert_eq!(res_ack.len(), LUMAUDP2_ID_RESOLVE_ACK_LEN);
        let dec_ack = decode_id_resolve_ack(&res_ack).expect("valid resolve ack");
        assert_eq!(dec_ack.status, REGISTRY_STATUS_OK);
        assert_eq!(dec_ack.endpoint_id, Some(sk.public()));

        let nf_ack = encode_id_resolve_ack(REGISTRY_STATUS_NOT_FOUND, 42, &code, None);
        let dec_nf = decode_id_resolve_ack(&nf_ack).expect("valid not_found ack");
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

        let (code_a1, snap_a1) = reg.acquire_or_get(sk_a.public()).expect("alloc a");
        assert!(is_valid_device_code_bytes(&code_a1));
        assert!(snap_a1.is_some());

        // Repeat acquire is O(1) idempotent with zero snapshot/disk write
        let (code_a2, snap_a2) = reg.acquire_or_get(sk_a.public()).expect("repeat a");
        assert_eq!(code_a1, code_a2);
        assert!(snap_a2.is_none());

        let (code_b, snap_b) = reg.acquire_or_get(sk_b.public()).expect("alloc b");
        assert_ne!(code_a1, code_b);
        let bytes = snap_b.expect("snapshot b");
        crate::crypto::write_file_atomic(&reg_path, &bytes).expect("persist registry");

        let reloaded = DeviceRegistry::load_or_create(&reg_path).expect("reload registry");
        assert_eq!(reloaded.len(), 2);
        assert_eq!(reloaded.resolve_code(&code_a1), Some(sk_a.public()));
        assert_eq!(reloaded.resolve_code(&code_b), Some(sk_b.public()));

        // Corrupted JSON must error instead of silently clobbering
        std::fs::write(&reg_path, b"{not valid json").expect("write corrupt");
        assert!(DeviceRegistry::load_or_create(&reg_path).is_err());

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

        let missing = resolve_device_code_udp(srv.addr(), "loopback-tok", "999999999999", true)
            .await;
        assert!(missing.is_err());

        srv.shutdown().await;
    }
}
