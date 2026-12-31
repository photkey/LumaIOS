use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use iroh::SecretKey;
use iroh::tls::CaTlsConfig;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;

static ATOMIC_WRITE_SEQ: AtomicU64 = AtomicU64::new(0);
static EMPTY_RELAY_TOKEN_WARNED: AtomicBool = AtomicBool::new(false);

const fn non_empty_or(opt: Option<&'static str>, fallback: &'static str) -> &'static str {
    match opt {
        Some(v) if !v.is_empty() => v,
        _ => fallback,
    }
}

/// Built-in domestic self-hosted relay defaults (`101.132.79.194`), overridable via
/// `LUMA_DEFAULT_*` (or gitignored `state/relay_token` in `build.rs`) at compile time,
/// or `LUMA_*` environment variables at runtime. Relay token is never hardcoded in source.
pub const DEFAULT_IROH_RELAY_URL: &str = non_empty_or(
    option_env!("LUMA_DEFAULT_IROH_RELAY_URL"),
    "https://101.132.79.194:3340",
);
pub const DEFAULT_UDP_RELAY_ADDR: &str = non_empty_or(
    option_env!("LUMA_DEFAULT_UDP_RELAY_ADDR"),
    "101.132.79.194:39411",
);
pub const DEFAULT_RELAY_TOKEN: &str = non_empty_or(
    option_env!("LUMA_DEFAULT_RELAY_TOKEN"),
    "",
);
pub const DEFAULT_RELAY_CA_PEM: &str = non_empty_or(
    option_env!("LUMA_DEFAULT_RELAY_CA_PEM"),
    "\
-----BEGIN CERTIFICATE-----
MIIBrTCCAVOgAwIBAgICEAAwCgYIKoZIzj0EAwIwLDENMAsGA1UECgwETHVtYTEb
MBkGA1UEAwwSTHVtYSBSZWxheSBSb290IENBMCAXDTAwMDEwMTAwMDAwMFoYDzIw
OTkxMjMxMjM1OTU5WjAsMQ0wCwYDVQQKDARMdW1hMRswGQYDVQQDDBJMdW1hIFJl
bGF5IFJvb3QgQ0EwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAARn5gaHeQkAuOe0
p8zpxJi31CXjhk+n0YAKb+vc3FCduEFm0IVD+SrLGaZY+1yqEPFX+vZuO4t1w4jV
Sq1vxb9Jo2MwYTAdBgNVHQ4EFgQUeUZG+ewJzhQR7kcLRbOB0ii0Bg8wHwYDVR0j
BBgwFoAUeUZG+ewJzhQR7kcLRbOB0ii0Bg8wDwYDVR0TAQH/BAUwAwEB/zAOBgNV
HQ8BAf8EBAMCAYYwCgYIKoZIzj0EAwIDSAAwRQIgXDerV0wdSGaoHvOE/MW+mxma
40s7Xs/E7hT++vvr/t4CIQD+IoFWtTQct2zqKgP8S0/A87VbODtltl1t5JIHLjWa
LQ==
-----END CERTIFICATE-----
",
);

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

/// Returns the default `LUMAUDP2` UDP relay socket address (`LUMA_UDP_RELAY_ADDR` or compile-time default;
/// empty when unconfigured).
pub fn default_udp_relay_addr() -> String {
    env_or_default("LUMA_UDP_RELAY_ADDR", DEFAULT_UDP_RELAY_ADDR)
}

/// Returns the default relay Bearer token (`LUMA_RELAY_TOKEN` or compile-time default;
/// empty when unconfigured).
pub fn default_relay_token() -> String {
    env_or_default("LUMA_RELAY_TOKEN", DEFAULT_RELAY_TOKEN)
}

#[inline]
fn is_loopback_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => v4.is_loopback(),
        std::net::IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

/// Returns `true` when `target` (IP, `SocketAddr`, `host:port`, or URL) resolves to loopback.
pub(crate) fn is_loopback_target(target: &str) -> bool {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return false;
    }
    if let Ok(sa) = trimmed.parse::<std::net::SocketAddr>() {
        return is_loopback_ip(sa.ip());
    }
    if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
        return is_loopback_ip(ip);
    }
    let without_scheme = trimmed
        .split_once("://")
        .map_or(trimmed, |(_, rest)| rest);
    let authority = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("");
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, rest)| rest);
    let host = if let Some(rest) = host_port.strip_prefix('[') {
        match rest.split_once(']') {
            Some((v6, after))
                if after.is_empty()
                    || after.strip_prefix(':').is_some_and(|p| {
                        !p.is_empty() && p.chars().all(|c| c.is_ascii_digit())
                    }) =>
            {
                v6
            }
            _ => return false,
        }
    } else if let Some((h, port)) = host_port.rsplit_once(':')
        && !h.contains(':')
        && !port.is_empty()
        && port.chars().all(|c| c.is_ascii_digit())
    {
        h
    } else {
        host_port
    };
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return is_loopback_ip(ip);
    }
    let normalized = host.trim_end_matches('.');
    normalized.eq_ignore_ascii_case("localhost")
        || normalized
            .rsplit_once('.')
            .is_some_and(|(prefix, tld)| !prefix.is_empty() && tld.eq_ignore_ascii_case("localhost"))
}

#[inline]
fn should_warn_empty_relay_token(target: &str, token: &str) -> bool {
    token.trim().is_empty() && !target.trim().is_empty() && !is_loopback_target(target)
}

/// Logs a one-time warning when a relay endpoint is configured against a non-loopback target
/// without an authentication token.
pub(crate) fn warn_if_empty_relay_token(component: &str, target: &str, token: &str) {
    if !should_warn_empty_relay_token(target, token) {
        return;
    }
    if !EMPTY_RELAY_TOKEN_WARNED.swap(true, Ordering::AcqRel) {
        tracing::warn!(
            component,
            target = target.trim(),
            "relay configured against non-loopback address with an empty token; \
             set LUMA_DEFAULT_RELAY_TOKEN / state/relay_token at build time or LUMA_RELAY_TOKEN at runtime"
        );
    }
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

/// Deterministically derives a 32-byte Ed25519 `iroh::SecretKey` from a platform device seed
/// (e.g. `"android:<ANDROID_ID>"` or `"ios:<keychain-uuid>"`) so reinstalling the app preserves
/// the same cryptographic identity and retrieves the same 12-digit device code from `luma-relay`.
pub fn derive_secret_key_from_seed(seed: &str) -> SecretKey {
    let key_bytes = blake3::derive_key("luma-mobile-device-identity-v1", seed.trim().as_bytes());
    SecretKey::from_bytes(&key_bytes)
}

/// Loads a 32-byte `iroh::SecretKey` from `path`, or generates and atomically persists a new key
/// exclusively when `path` does not exist. Any corrupt file size or I/O error returns `Err` rather
/// than silently regenerating and clobbering paired device identity.
pub fn load_or_create_secret_key(path: &Path) -> Result<SecretKey, String> {
    match std::fs::read(path) {
        Ok(bytes) => {
            let arr: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
                format!(
                    "corrupt secret key '{}' (expected 32 bytes, got {})",
                    path.display(),
                    bytes.len()
                )
            })?;
            Ok(SecretKey::from_bytes(&arr))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let key = SecretKey::generate();
            write_secret_file_atomic(path, &key.to_bytes())?;
            Ok(key)
        }
        Err(e) => Err(format!("read secret key '{}': {e}", path.display())),
    }
}

/// Atomically writes `bytes` to `path` via a sibling temporary file + rename.
pub fn write_file_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    write_file_atomic_inner(path, bytes, false)
}

/// Atomically writes secret `bytes` to `path` via a sibling temporary file + rename,
/// restricting permissions to owner-only (`0o600`) on Unix.
pub fn write_secret_file_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    write_file_atomic_inner(path, bytes, true)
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
    if let Err(err) = rename_file_with_retry(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }
    #[cfg(unix)]
    {
        if let Ok(dir) = std::fs::File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

#[inline]
pub fn is_transient_fs_lock_error(err: &std::io::Error) -> bool {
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
/// errors (e.g. Defender/indexer locks right after `sync_all`). Never deletes `src` on failure;
/// callers creating temporary files remain responsible for their own cleanup.
pub fn rename_file_with_retry(src: &Path, dst: &Path) -> Result<(), String> {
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
    Err(format!(
        "rename '{}' -> '{}': {}",
        src.display(),
        dst.display(),
        last_err.expect("rename loop sets error on failure")
    ))
}

fn allocate_corrupt_backup_path(path: &Path, ts_ms: u128) -> Result<PathBuf, String> {
    let orig_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("luma.state");
    let base = path.with_file_name(format!("{orig_name}.corrupt.{ts_ms}"));
    if std::fs::symlink_metadata(&base).is_err() {
        return Ok(base);
    }
    for suffix in 1..=100u32 {
        let candidate = path.with_file_name(format!("{orig_name}.corrupt.{ts_ms}.{suffix}"));
        if std::fs::symlink_metadata(&candidate).is_err() {
            return Ok(candidate);
        }
    }
    Err(format!(
        "all corrupt backup slots exhausted for '{}' at ts_ms={ts_ms}",
        path.display()
    ))
}

fn backup_corrupt_file_to(
    path: &Path,
    backup_path: PathBuf,
    raw_bytes: &[u8],
) -> Result<PathBuf, String> {
    if let Err(rename_err) = rename_file_with_retry(path, &backup_path) {
        if let Err(write_err) = write_file_atomic(&backup_path, raw_bytes) {
            return Err(format!(
                "backup corrupt file '{}' failed (rename: {rename_err}; atomic write: {write_err})",
                path.display()
            ));
        }
        let _ = std::fs::remove_file(path);
    }
    Ok(backup_path)
}

fn backup_corrupt_file_at(path: &Path, raw_bytes: &[u8], ts_ms: u128) -> Result<PathBuf, String> {
    let backup_path = allocate_corrupt_backup_path(path, ts_ms)?;
    backup_corrupt_file_to(path, backup_path, raw_bytes)
}

/// Moves or copies a corrupt state file to `<orig>.corrupt.<ts_ms>` (probing `.1..=100` on
/// same-millisecond collisions). Tries `rename_file_with_retry` first without ever deleting
/// `path` on failure, falling back to `write_file_atomic` before removing `path`. If both
/// strategies fail, `path` is left completely untouched and `Err` is returned.
pub fn backup_corrupt_file(path: &Path, raw_bytes: &[u8]) -> Result<PathBuf, String> {
    let ts_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    backup_corrupt_file_at(path, raw_bytes, ts_ms)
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

#[cfg(all(windows, any(feature = "host", feature = "mobile-core")))]
pub(crate) fn write_all_at(
    file: &std::fs::File,
    mut offset: u64,
    mut buf: &[u8],
) -> std::io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !buf.is_empty() {
        let n = file.seek_write(buf, offset)?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                format!("short positional write at {offset}"),
            ));
        }
        offset += n as u64;
        buf = &buf[n..];
    }
    Ok(())
}

#[cfg(all(unix, any(feature = "host", feature = "mobile-core")))]
pub(crate) fn write_all_at(
    file: &std::fs::File,
    offset: u64,
    buf: &[u8],
) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;
    file.write_all_at(buf, offset)
}

#[cfg(all(windows, any(feature = "host", feature = "mobile-core")))]
pub(crate) fn read_exact_at(
    file: &std::fs::File,
    mut offset: u64,
    mut buf: &mut [u8],
) -> std::io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !buf.is_empty() {
        let n = file.seek_read(buf, offset)?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                format!("unexpected EOF at {offset}"),
            ));
        }
        offset += n as u64;
        buf = &mut buf[n..];
    }
    Ok(())
}

#[cfg(all(unix, any(feature = "host", feature = "mobile-core")))]
pub(crate) fn read_exact_at(
    file: &std::fs::File,
    offset: u64,
    buf: &mut [u8],
) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;
    file.read_exact_at(buf, offset)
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
    fn load_or_create_secret_key_refuses_to_overwrite_corrupt_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("iroh_secret");
        let corrupt = vec![0xABu8; 16];
        std::fs::write(&path, &corrupt).expect("write corrupt key");
        let err = load_or_create_secret_key(&path).expect_err("corrupt key must fail");
        assert!(err.contains("corrupt secret key"), "unexpected error: {err}");
        assert_eq!(
            std::fs::read(&path).expect("read back"),
            corrupt,
            "corrupt secret key file must not be overwritten"
        );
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
        assert!(!DEFAULT_UDP_RELAY_ADDR.is_empty());
        assert!(DEFAULT_UDP_RELAY_ADDR.parse::<std::net::SocketAddr>().is_ok());
        assert!(!DEFAULT_RELAY_TOKEN.contains(['\r', '\n']));
        let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let has_local_token_file = ["../../state/relay_token", "../../Luma/state/relay_token"]
            .iter()
            .any(|rel| manifest_dir.join(rel).is_file());
        if option_env!("LUMA_DEFAULT_RELAY_TOKEN").is_some() || has_local_token_file {
            assert!(
                DEFAULT_RELAY_TOKEN.len() >= 32,
                "build.rs must inject configured LUMA_DEFAULT_RELAY_TOKEN"
            );
        }
        let certs = CertificateDer::pem_slice_iter(DEFAULT_RELAY_CA_PEM.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .expect("valid DEFAULT_RELAY_CA_PEM");
        assert_eq!(certs.len(), 1);
        let _cfg = default_relay_ca_tls_config();
    }

    #[test]
    fn non_empty_or_falls_back_on_none_and_empty_string() {
        assert_eq!(non_empty_or(None, "fallback"), "fallback");
        assert_eq!(non_empty_or(Some(""), "fallback"), "fallback");
        assert_eq!(non_empty_or(Some("custom"), "fallback"), "custom");
    }

    #[test]
    fn built_in_relay_ca_verifies_wide_validity_leaf_across_2001_to_2090() {
        use std::net::{IpAddr, Ipv4Addr};
        use std::sync::Arc;
        use rustls::client::danger::ServerCertVerifier;
        use rustls::pki_types::{ServerName, UnixTime};

        const STAGED_SERVER_LEAF_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBzzCCAXSgAwIBAgICEAEwCgYIKoZIzj0EAwIwLDENMAsGA1UECgwETHVtYTEb
MBkGA1UEAwwSTHVtYSBSZWxheSBSb290IENBMCAXDTAwMDEwMTAwMDAwMFoYDzIw
OTkxMjMxMjM1OTU5WjAoMQ0wCwYDVQQKDARMdW1hMRcwFQYDVQQDDA4xMDEuMTMy
Ljc5LjE5NDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABJzWalpcWXH4QOJMlA45
j5zEVcK4dQ8oavHOpkYBAAg46U0zdIdTGroyTufauJFLz3v0bp4n72CJtpjeVJZ1
icyjgYcwgYQwHQYDVR0OBBYEFKglRUJFlGpwL89g+pa6pdLlG6hsMB8GA1UdIwQY
MBaAFHlGRvnsCc4UEe5HC0WzgdIotAYPMAwGA1UdEwEB/wQCMAAwDgYDVR0PAQH/
BAQDAgeAMBMGA1UdJQQMMAoGCCsGAQUFBwMBMA8GA1UdEQQIMAaHBGWET8IwCgYI
KoZIzj0EAwIDSQAwRgIhAMnaH7DPcc2aN9LAZuFeqFpDZ6Botxzvw/T5qXeYs87+
AiEA0nuKZbxV+INmiaF8AiOUTyXAVy3P91PvhLseyCIL3kQ=
-----END CERTIFICATE-----
";
        ensure_rustls_crypto_provider();
        let mut roots = rustls::RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(DEFAULT_RELAY_CA_PEM.as_bytes()) {
            roots
                .add(cert.expect("valid CA PEM"))
                .expect("add root CA");
        }
        let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            iroh::tls::default_provider(),
        )
        .build()
        .expect("build WebPkiServerVerifier");
        let leaf = CertificateDer::pem_slice_iter(STAGED_SERVER_LEAF_PEM.as_bytes())
            .next()
            .expect("leaf cert present")
            .expect("valid leaf PEM");
        let server_name = ServerName::IpAddress(IpAddr::V4(Ipv4Addr::new(101, 132, 79, 194)).into());

        // 2001-01-01, 2024-06-01, 2026-12-23, 2090-01-01 must all pass.
        for unix_secs in [978_307_200u64, 1_717_200_000, 1_797_984_000, 3_786_912_000] {
            let now = UnixTime::since_unix_epoch(std::time::Duration::from_secs(unix_secs));
            verifier
                .verify_server_cert(&leaf, &[], &server_name, &[], now)
                .unwrap_or_else(|e| panic!("cert must validate at unix_secs={unix_secs}: {e}"));
        }
        // 1999-12-31 (before 2000-01-01) must fail.
        let before = UnixTime::since_unix_epoch(std::time::Duration::from_secs(946_598_400));
        assert!(
            verifier
                .verify_server_cert(&leaf, &[], &server_name, &[], before)
                .is_err()
        );
    }

    #[test]
    fn derive_secret_key_from_seed_is_deterministic_and_distinct() {
        let k1 = derive_secret_key_from_seed("android:deadbeef12345678");
        let k2 = derive_secret_key_from_seed("  android:deadbeef12345678 \n");
        let k3 = derive_secret_key_from_seed("ios:deadbeef12345678");
        assert_eq!(k1.to_bytes(), k2.to_bytes());
        assert_eq!(k1.public(), k2.public());
        assert_ne!(k1.public(), k3.public());
    }

    #[test]
    fn constant_time_eq_rejects_empty_length_mismatch_and_single_bit_diff() {
        assert!(!constant_time_eq(b"", b""));
        assert!(!constant_time_eq(b"abc", b"ab"));
        assert!(constant_time_eq(b"0123456789abcdef", b"0123456789abcdef"));
        let mut flipped = *b"0123456789abcdef";
        flipped[15] ^= 0x01;
        assert!(!constant_time_eq(b"0123456789abcdef", &flipped));
    }

    #[test]
    fn write_secret_file_atomic_writes_atomically_with_owner_only_mode() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("paired_host.json");
        write_secret_file_atomic(&target, br#"{"token":"first"}"#).expect("first write");
        write_secret_file_atomic(&target, br#"{"token":"second"}"#).expect("overwrite");
        assert_eq!(
            std::fs::read(&target).expect("read"),
            br#"{"token":"second"}"#
        );
        let leftovers: Vec<_> = std::fs::read_dir(dir.path())
            .expect("read_dir")
            .filter_map(|e| e.ok())
            .collect();
        assert_eq!(leftovers.len(), 1, "no temporary files should remain");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&target).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "secret file must be owner-only (0o600)");
        }
    }

    #[test]
    fn loopback_target_detection_and_empty_token_warning_gate() {
        for loopback in [
            "127.0.0.1",
            "127.0.1.5:39411",
            "::1",
            "[::1]:3340",
            "::ffff:127.0.0.1",
            "https://[::ffff:127.0.0.1]:3340/relay",
            "localhost",
            "localhost:39411",
            "https://LOCALHOST.:3340",
            "http://sub.localhost:8080/path",
        ] {
            assert!(
                is_loopback_target(loopback),
                "expected loopback for '{loopback}'"
            );
            assert!(
                !should_warn_empty_relay_token(loopback, ""),
                "must not warn on loopback '{loopback}'"
            );
        }

        for remote in [
            "101.132.79.194:39411",
            "https://101.132.79.194:3340",
            "relay.example.com:39411",
            "https://notlocalhost:3340",
            "[2001:db8::1]:39411",
            "https://[::ffff:101.132.79.194]:3340",
        ] {
            assert!(
                !is_loopback_target(remote),
                "expected non-loopback for '{remote}'"
            );
            assert!(
                should_warn_empty_relay_token(remote, ""),
                "must warn on empty token for '{remote}'"
            );
            assert!(
                should_warn_empty_relay_token(remote, "   "),
                "must warn on whitespace token for '{remote}'"
            );
            assert!(
                !should_warn_empty_relay_token(remote, "configured-token"),
                "must not warn when token is present for '{remote}'"
            );
        }

        assert!(!should_warn_empty_relay_token("", ""));
        assert!(!is_loopback_target(""));
        assert!(!is_loopback_target(".localhost"));
        assert!(!is_loopback_target("127.0.0.1:"));
        assert!(!is_loopback_target("localhost:"));
        assert!(!is_loopback_target("[::1]:"));
        assert!(!is_loopback_target("[::1]extra"));
    }

    #[test]
    fn rename_file_with_retry_preserves_src_on_failure() {
        let dir = tempfile::tempdir().expect("tempdir");
        let src = dir.path().join("paired_devices.json");
        let original = b"{corrupt_but_precious_bytes}";
        std::fs::write(&src, original).expect("write src");

        let missing_parent_dst = dir.path().join("nonexistent_dir").join("backup.json");
        assert!(rename_file_with_retry(&src, &missing_parent_dst).is_err());
        assert_eq!(
            std::fs::read(&src).expect("src must still exist"),
            original,
            "rename failure must never delete src"
        );
    }

    #[test]
    fn backup_corrupt_file_preserves_original_when_rename_and_write_both_fail() {
        let dir = tempfile::tempdir().expect("tempdir");
        let orig = dir.path().join("paired_devices.json");
        let corrupt_bytes = b"{broken_json_must_survive_unwritable_backup}";
        std::fs::write(&orig, corrupt_bytes).expect("write corrupt orig");

        // A non-empty directory at the backup destination causes both rename and atomic overwrite
        // to fail across Windows and Unix, without touching the source file.
        let unwritable_dst = dir.path().join("paired_devices.json.corrupt.locked");
        std::fs::create_dir(&unwritable_dst).expect("create blocking dir");
        std::fs::write(unwritable_dst.join("sentinel"), b"keep").expect("write sentinel");

        let err = backup_corrupt_file_to(&orig, unwritable_dst.clone(), corrupt_bytes)
            .expect_err("unwritable backup target must fail");
        assert!(err.contains("backup corrupt file"), "unexpected err: {err}");
        assert_eq!(
            std::fs::read(&orig).expect("original corrupt file must remain intact"),
            corrupt_bytes
        );

        // Verify write_file_atomic_inner cleaned up its temporary file after rename failure.
        let tmp_leftovers: Vec<_> = std::fs::read_dir(dir.path())
            .expect("read_dir")
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(
            tmp_leftovers.is_empty(),
            "failed atomic fallback must leave no .tmp files: {tmp_leftovers:?}"
        );
    }

    #[test]
    fn backup_corrupt_file_resolves_same_millisecond_collision_with_numeric_suffix() {
        let dir = tempfile::tempdir().expect("tempdir");
        let orig = dir.path().join("paired_devices.json");
        let ts_ms = 1_700_000_000_123u128;

        let first_bytes = b"{corrupt_1}";
        std::fs::write(&orig, first_bytes).expect("write first corrupt");
        let first_backup =
            backup_corrupt_file_at(&orig, first_bytes, ts_ms).expect("first backup");
        assert_eq!(
            first_backup.file_name().and_then(|n| n.to_str()),
            Some("paired_devices.json.corrupt.1700000000123")
        );
        assert!(!orig.exists());
        assert_eq!(std::fs::read(&first_backup).expect("read first"), first_bytes);

        let second_bytes = b"{corrupt_2}";
        std::fs::write(&orig, second_bytes).expect("write second corrupt");
        let second_backup =
            backup_corrupt_file_at(&orig, second_bytes, ts_ms).expect("second backup");
        assert_eq!(
            second_backup.file_name().and_then(|n| n.to_str()),
            Some("paired_devices.json.corrupt.1700000000123.1")
        );
        assert!(!orig.exists());
        assert_eq!(std::fs::read(&first_backup).expect("first untouched"), first_bytes);
        assert_eq!(std::fs::read(&second_backup).expect("read second"), second_bytes);
    }

    #[test]
    fn backup_corrupt_file_preserves_original_when_all_collision_slots_exhausted() {
        let dir = tempfile::tempdir().expect("tempdir");
        let orig = dir.path().join("paired_devices.json");
        let ts_ms = 1_700_000_000_999u128;
        let orig_bytes = b"{corrupt_exhausted_slots}";
        std::fs::write(&orig, orig_bytes).expect("write orig");

        std::fs::write(
            dir.path().join(format!("paired_devices.json.corrupt.{ts_ms}")),
            b"taken",
        )
        .expect("occupy base");
        for suffix in 1..=100u32 {
            std::fs::write(
                dir.path()
                    .join(format!("paired_devices.json.corrupt.{ts_ms}.{suffix}")),
                b"taken",
            )
            .expect("occupy suffix");
        }

        let err = backup_corrupt_file_at(&orig, orig_bytes, ts_ms)
            .expect_err("all 101 slots occupied must fail");
        assert!(err.contains("exhausted"), "unexpected err: {err}");
        assert_eq!(
            std::fs::read(&orig).expect("orig preserved"),
            orig_bytes
        );
    }
}
