use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

static ATOMIC_WRITE_SEQ: AtomicU64 = AtomicU64::new(0);

use bytes::{BufMut, Bytes, BytesMut};
use iroh::SecretKey;
use iroh::tls::CaTlsConfig;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;

use crate::protocol::{
    ColorSpec, FLAG_KEYFRAME, FLAG_MIRROR_H, LMF1_HEADER_LEN, LMF1_MAGIC, Rotation90,
};

/// Built-in domestic self-hosted relay defaults (`101.132.79.194`), overridable via
/// `LUMA_DEFAULT_*` at compile time or `LUMA_*` environment variables at runtime.
pub const DEFAULT_IROH_RELAY_URL: &str = match option_env!("LUMA_DEFAULT_IROH_RELAY_URL") {
    Some(v) => v,
    None => "https://101.132.79.194:3340",
};
pub const DEFAULT_MOQ_RELAY_IROH_URL: &str = match option_env!("LUMA_DEFAULT_MOQ_RELAY_URL") {
    Some(v) => v,
    None => {
        "iroh://cc6ec275ea2219296dc5fcce9b9ad3b03d50ae3894839005176be7cea843f52c?addr=101.132.79.194:39411&relay=https://101.132.79.194:3340"
    }
};
pub const DEFAULT_RELAY_TOKEN: &str = match option_env!("LUMA_DEFAULT_RELAY_TOKEN") {
    Some(v) => v,
    None => "6fee7ba8e591cb099feb2747d6b532364d2f4b6487415276c0608ced0d103a31",
};
pub const DEFAULT_RELAY_CA_PEM: &str = match option_env!("LUMA_DEFAULT_RELAY_CA_PEM") {
    Some(v) => v,
    None => {
        "\
-----BEGIN CERTIFICATE-----
MIIBwTCCAWagAwIBAgIUW/wNzXYYgciXFapHfiqw+uIpy/wwCgYIKoZIzj0EAwIw
LDEbMBkGA1UEAwwSTHVtYSBSZWxheSBSb290IENBMQ0wCwYDVQQKDARMdW1hMB4X
DTI2MTIxMTIwMDMwOVoXDTM2MTIwODIwMDMwOVowLDEbMBkGA1UEAwwSTHVtYSBS
ZWxheSBSb290IENBMQ0wCwYDVQQKDARMdW1hMFkwEwYHKoZIzj0CAQYIKoZIzj0D
AQcDQgAEZ8c9DSapxyRuxoL0REF2IaiHkx/xNLIUYgpjaimSKE9pTjGUOrkdiRci
2ztT0gf7rI1TkwEndROhnhWzrlA5G6NmMGQwHQYDVR0OBBYEFAryZ5EYnGKE/qk9
B7W1BPZD+YJCMB8GA1UdIwQYMBaAFAryZ5EYnGKE/qk9B7W1BPZD+YJCMBIGA1Ud
EwEB/wQIMAYBAf8CAQAwDgYDVR0PAQH/BAQDAgEGMAoGCCqGSM49BAMCA0kAMEYC
IQD+y8aPSWO4XWVJkqLXmOEr0w27JyrGkht5QbVDamK4QgIhAJuhCKRg7WFmZNrA
PkMKZh4Xsqx4iHAxYWySLa4nQcKW
-----END CERTIFICATE-----
"
    }
};

fn env_or_default(var_name: &str, compile_default: &str) -> String {
    if let Ok(val) = std::env::var(var_name) {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    compile_default.trim().to_string()
}

/// Returns the default `iroh-relay` HTTPS URL (`LUMA_IROH_RELAY_URL` or compile-time default;
/// empty when unconfigured).
pub fn default_iroh_relay_url() -> String {
    env_or_default("LUMA_IROH_RELAY_URL", DEFAULT_IROH_RELAY_URL)
}

/// Returns the default `luma-relay` MoQ URL (`LUMA_MOQ_RELAY_URL` or compile-time default;
/// empty when unconfigured).
pub fn default_moq_relay_url() -> String {
    env_or_default("LUMA_MOQ_RELAY_URL", DEFAULT_MOQ_RELAY_IROH_URL)
}

/// Returns the default relay Bearer token (`LUMA_RELAY_TOKEN` or compile-time default;
/// empty when unconfigured).
pub fn default_relay_token() -> String {
    env_or_default("LUMA_RELAY_TOKEN", DEFAULT_RELAY_TOKEN)
}

fn load_relay_ca_pem() -> Option<String> {
    if let Ok(path) = std::env::var("LUMA_RELAY_CA_CERT") {
        let trimmed = path.trim();
        if !trimmed.is_empty() {
            match std::fs::read_to_string(trimmed) {
                Ok(pem) if !pem.trim().is_empty() => return Some(pem),
                Ok(_) => {
                    tracing::warn!(path = trimmed, "LUMA_RELAY_CA_CERT file is empty");
                }
                Err(err) => {
                    tracing::warn!(path = trimmed, %err, "failed reading LUMA_RELAY_CA_CERT");
                }
            }
        }
    }
    if let Ok(inline) = std::env::var("LUMA_RELAY_CA_PEM") {
        let trimmed = inline.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    let compiled = DEFAULT_RELAY_CA_PEM.trim();
    (!compiled.is_empty()).then(|| compiled.to_string())
}

/// Installs `iroh::tls::default_provider()` (`ring` + `X25519MLKEM768` post-quantum hybrid KX)
/// as the process-wide `rustls` crypto provider (idempotent).
pub fn ensure_rustls_crypto_provider() {
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        let provider = std::sync::Arc::unwrap_or_clone(iroh::tls::default_provider());
        let _ = provider.install_default();
    }
}

/// Builds a cross-platform `CaTlsConfig` anchored on embedded Mozilla roots plus any optional
/// custom relay Root CA (`LUMA_RELAY_CA_CERT` / `LUMA_RELAY_CA_PEM` / `LUMA_DEFAULT_RELAY_CA_PEM`).
///
/// Uses `CaTlsConfig::embedded()` rather than `system()` because `iroh-relay` ignores `extra_roots`
/// under `CaTlsConfig::system()` on Android; embedded `webpki-roots` + extra roots work identically
/// across Windows, Linux, Android, and iOS with strict TLS certificate & IP SAN verification.
pub fn default_relay_ca_tls_config() -> CaTlsConfig {
    let Some(pem) = load_relay_ca_pem() else {
        return CaTlsConfig::embedded();
    };
    let mut certs = Vec::new();
    for item in CertificateDer::pem_slice_iter(pem.as_bytes()) {
        match item {
            Ok(der) => certs.push(der.into_owned()),
            Err(err) => {
                tracing::warn!(%err, "ignoring malformed certificate in relay CA PEM");
            }
        }
    }
    if certs.is_empty() {
        tracing::warn!("relay CA PEM contained no valid certificates; using embedded roots only");
        CaTlsConfig::embedded()
    } else {
        CaTlsConfig::embedded().with_extra_roots(certs)
    }
}

/// Constant-time byte-slice equality check.
#[inline]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.is_empty() || a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

/// Loads a 32-byte `iroh::SecretKey` from `path`, or generates one from OS CSPRNG and persists it atomically.
pub fn load_or_create_secret_key(path: &Path) -> Result<SecretKey, String> {
    if let Ok(bytes) = std::fs::read(path)
        && let Ok(arr) = <[u8; 32]>::try_from(bytes.as_slice())
    {
        return Ok(SecretKey::from_bytes(&arr));
    }
    let key = SecretKey::generate();
    write_file_atomic_inner(path, &key.to_bytes(), true)?;
    Ok(key)
}

/// Atomically writes `bytes` to `path` via a sibling temporary file + rename.
pub fn write_file_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    write_file_atomic_inner(path, bytes, false)
}

fn write_file_atomic_inner(path: &Path, bytes: &[u8], secret: bool) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)
        .map_err(|e| format!("create dir '{}': {e}", parent.display()))?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("luma.state");
    let seq = ATOMIC_WRITE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(
        ".{file_name}.{}.{}.{seq}.tmp",
        std::process::id(),
        crate::clock::clock_mono_us()
    ));
    let write_res = (|| -> Result<(), String> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        if secret {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        #[cfg(not(unix))]
        let _ = secret;
        let mut f = opts
            .open(&tmp_path)
            .map_err(|e| format!("create tmp '{}': {e}", tmp_path.display()))?;
        f.write_all(bytes)
            .map_err(|e| format!("write tmp '{}': {e}", tmp_path.display()))?;
        f.sync_all()
            .map_err(|e| format!("sync tmp '{}': {e}", tmp_path.display()))?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }
    rename_file_with_retry(&tmp_path, path)
}

#[inline]
pub(crate) fn is_transient_fs_lock_error(err: &std::io::Error) -> bool {
    if err.kind() == std::io::ErrorKind::PermissionDenied {
        return true;
    }
    #[cfg(windows)]
    {
        // ERROR_ACCESS_DENIED (5), ERROR_SHARING_VIOLATION (32), ERROR_LOCK_VIOLATION (33)
        if matches!(err.raw_os_error(), Some(5 | 32 | 33)) {
            return true;
        }
    }
    false
}

/// Atomically renames `src` to `dst`, retrying transient `PermissionDenied` / Windows sharing-lock
/// errors (e.g. Defender/indexer locks right after `sync_all`) and removing `src` on failure.
pub(crate) fn rename_file_with_retry(src: &Path, dst: &Path) -> Result<(), String> {
    let mut last_err = None;
    for attempt in 0..6u64 {
        match std::fs::rename(src, dst) {
            Ok(()) => return Ok(()),
            Err(e) if is_transient_fs_lock_error(&e) && attempt < 5 => {
                last_err = Some(e);
                std::thread::sleep(std::time::Duration::from_millis(10 * (attempt + 1)));
            }
            Err(e) => {
                last_err = Some(e);
                break;
            }
        }
    }
    let _ = std::fs::remove_file(src);
    Err(format!(
        "rename '{}' -> '{}': {}",
        src.display(),
        dst.display(),
        last_err.expect("rename loop sets error on failure")
    ))
}

/// Generates `N` cryptographically secure random bytes using `iroh::tls::default_provider().secure_random`.
pub fn random_bytes<const N: usize>() -> Result<[u8; N], String> {
    let mut out = [0u8; N];
    iroh::tls::default_provider()
        .secure_random
        .fill(&mut out)
        .map_err(|_| "rustls CSPRNG fill failed".to_string())?;
    Ok(out)
}

/// Adds +/- 20% CSPRNG jitter (with a 100ms floor) to prevent reconnect thundering herds.
pub fn jitter_duration(base: std::time::Duration) -> std::time::Duration {
    let b = random_bytes::<1>().map(|x| x[0]).unwrap_or(128);
    let scale = 0.8 + (f64::from(b) / 255.0) * 0.4;
    std::time::Duration::from_secs_f64((base.as_secs_f64() * scale).max(0.1))
}

/// 24-byte plaintext `LMF1` frame header.
///
/// Transport confidentiality and endpoint identity authentication are already enforced
/// by hardware-accelerated QUIC TLS 1.3 (`iroh` + self-hosted authenticated `luma-relay`),
/// so media payloads travel as `[24B Lmf1Header][raw Annex-B HEVC]` with zero extra
/// application-layer crypto copies or tags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lmf1Header {
    pub frame_id: u32,
    pub gop_idr_frame_id: u32,
    pub capture_utc_us: i64,
    pub rotation_90: Rotation90,
    pub flags: u8,
    pub nominal_fps: u16,
}

impl Lmf1Header {
    #[inline]
    pub fn color_spec(&self) -> Result<ColorSpec, String> {
        ColorSpec::from_lmf1_flags(self.flags)
    }

    #[inline]
    pub fn with_color_spec(mut self, spec: ColorSpec) -> Self {
        self.flags = (self.flags & !(crate::protocol::FLAG_COLOR_SPEC_MASK as u8))
            | spec.to_lmf1_flags_bits();
        self
    }

    #[inline]
    pub const fn is_keyframe(&self) -> bool {
        (self.flags & (FLAG_KEYFRAME as u8)) != 0
    }

    #[inline]
    pub const fn is_mirror_h(&self) -> bool {
        (self.flags & (FLAG_MIRROR_H as u8)) != 0
    }

    #[inline]
    pub fn encode(&self) -> [u8; LMF1_HEADER_LEN] {
        let mut buf = [0u8; LMF1_HEADER_LEN];
        buf[0..4].copy_from_slice(&LMF1_MAGIC);
        buf[4..8].copy_from_slice(&self.frame_id.to_le_bytes());
        buf[8..12].copy_from_slice(&self.gop_idr_frame_id.to_le_bytes());
        buf[12..20].copy_from_slice(&self.capture_utc_us.to_le_bytes());
        buf[20] = self.rotation_90.as_u8();
        buf[21] = self.flags;
        buf[22..24].copy_from_slice(&self.nominal_fps.to_le_bytes());
        buf
    }

    #[inline]
    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() < LMF1_HEADER_LEN {
            return Err(format!("LMF1 header too short: {}", bytes.len()));
        }
        if bytes[0..4] != LMF1_MAGIC {
            return Err("invalid LMF1 magic".to_string());
        }
        let rotation_90 = Rotation90::try_from(bytes[20])?;
        let flags = bytes[21];
        let _ = ColorSpec::from_lmf1_flags(flags)?;
        Ok(Self {
            frame_id: u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            gop_idr_frame_id: u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
            capture_utc_us: i64::from_le_bytes([
                bytes[12], bytes[13], bytes[14], bytes[15], bytes[16], bytes[17], bytes[18],
                bytes[19],
            ]),
            rotation_90,
            flags,
            nominal_fps: u16::from_le_bytes([bytes[22], bytes[23]]),
        })
    }

    /// Packs `[24B Lmf1Header][annexb]` into a single contiguous `Bytes` buffer.
    #[inline]
    pub fn pack_frame(&self, annexb: &[u8]) -> Bytes {
        let mut out = BytesMut::with_capacity(LMF1_HEADER_LEN + annexb.len());
        out.put_slice(&self.encode());
        out.put_slice(annexb);
        out.freeze()
    }

    /// Single-allocation Annex-B frame packer: prepends `csd_annexb` only on keyframes lacking
    /// inline SPS+PPS, writing `[24B Lmf1Header][optional CSD][nal_data]` in one `BytesMut`.
    #[inline]
    pub fn pack_annexb_frame(
        &self,
        nal_data: &[u8],
        csd_annexb: &[u8],
        is_keyframe: bool,
    ) -> Bytes {
        let prepend_csd = is_keyframe
            && !csd_annexb.is_empty()
            && !crate::protocol::annexb_has_parameter_sets(nal_data);
        let csd_len = if prepend_csd { csd_annexb.len() } else { 0 };
        let mut out = BytesMut::with_capacity(LMF1_HEADER_LEN + csd_len + nal_data.len());
        out.put_slice(&self.encode());
        if prepend_csd {
            out.put_slice(csd_annexb);
        }
        out.put_slice(nal_data);
        out.freeze()
    }

    /// Single-allocation pre-validated `hvcC` frame packer: writes `[24B Lmf1Header][optional CSD][Annex-B NALUs]`
    /// directly into one exact-capacity `BytesMut` with zero intermediate `Vec<u8>`.
    #[inline]
    pub fn pack_hvcc_validated(
        &self,
        hvcc_data: &[u8],
        nal_len_size: u8,
        csd_annexb: &[u8],
        is_keyframe: bool,
        validated: crate::protocol::ValidatedHvcc,
    ) -> Bytes {
        let len_bytes = nal_len_size as usize;
        let prepend_csd = is_keyframe && !csd_annexb.is_empty() && !validated.has_sps_pps;
        let csd_len = if prepend_csd { csd_annexb.len() } else { 0 };
        let total_cap =
            LMF1_HEADER_LEN + csd_len + validated.total_nal_bytes + validated.nalu_count * 4;
        let mut out = BytesMut::with_capacity(total_cap);
        out.put_slice(&self.encode());
        if prepend_csd {
            out.put_slice(csd_annexb);
        }

        let mut offset = 0usize;
        while offset < hvcc_data.len() {
            let mut nal_len = 0usize;
            for &b in &hvcc_data[offset..offset + len_bytes] {
                nal_len = (nal_len << 8) | (b as usize);
            }
            offset += len_bytes;
            if nal_len > 0 {
                out.put_slice(&[0x00, 0x00, 0x00, 0x01]);
                out.put_slice(&hvcc_data[offset..offset + nal_len]);
            }
            offset += nal_len;
        }
        out.freeze()
    }

    /// Zero-copy unpack: decodes the 24-byte header and returns an `O(1)` sliced `Bytes` payload.
    #[inline]
    pub fn unpack_frame(packet: &Bytes) -> Result<(Self, Bytes), String> {
        let header = Self::decode(packet)?;
        Ok((header, packet.slice(LMF1_HEADER_LEN..)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_file_atomic_uses_unique_temp_files_across_rapid_writes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("state.bin");
        for i in 0..32u8 {
            write_file_atomic(&target, &[i; 64]).expect("atomic write");
        }
        assert_eq!(std::fs::read(&target).expect("read"), vec![31u8; 64]);
        let leftovers: Vec<_> = std::fs::read_dir(dir.path())
            .expect("read_dir")
            .filter_map(|e| e.ok())
            .collect();
        assert_eq!(leftovers.len(), 1, "no temporary files should remain");
    }

    #[test]
    fn load_or_create_secret_key_round_trips() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("iroh_secret");
        let k1 = load_or_create_secret_key(&path).expect("create key");
        let k2 = load_or_create_secret_key(&path).expect("reload key");
        assert_eq!(k1.to_bytes(), k2.to_bytes());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn default_relay_ca_tls_config_does_not_panic_when_unconfigured() {
        ensure_rustls_crypto_provider();
        let _cfg = default_relay_ca_tls_config();
    }

    #[test]
    fn built_in_relay_defaults_and_root_ca_are_valid() {
        ensure_rustls_crypto_provider();
        assert!(!DEFAULT_IROH_RELAY_URL.is_empty());
        assert!(DEFAULT_IROH_RELAY_URL.parse::<iroh::RelayUrl>().is_ok());
        assert!(!DEFAULT_MOQ_RELAY_IROH_URL.is_empty());
        assert!(crate::relay_link::validate_relay_url(DEFAULT_MOQ_RELAY_IROH_URL).is_ok());
        assert!(!DEFAULT_RELAY_TOKEN.is_empty());
        let certs = CertificateDer::pem_slice_iter(DEFAULT_RELAY_CA_PEM.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .expect("valid DEFAULT_RELAY_CA_PEM");
        assert_eq!(certs.len(), 1);
        let _cfg = default_relay_ca_tls_config();
    }
}
