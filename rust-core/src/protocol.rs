use std::borrow::Cow;
#[cfg(feature = "host")]
use std::io::Cursor;

use bytes::Bytes;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

/// Single unified LTP v2 QUIC ALPN and DNS-SD service name.
pub const ALPN_LTP_V2: &[u8] = b"luma/v2";
pub const LTP_PROTOCOL_VERSION: u16 = 8;
pub const LUMA_MDNS_SERVICE_NAME: &str = "luma1";

/// Default desktop LAN UDP port and stateless `LUMAUDP2` relay port.
pub const LUMA_LAN_DEFAULT_PORT: u16 = 39410;
pub const LUMA_UDP_RELAY_DEFAULT_PORT: u16 = 39411;

/// Fixed QUIC unidirectional stream priorities (`set_incremental(false)`).
pub const PRIO_CONTROL: i32 = 30;
pub const PRIO_BACKFILL_SEALED: i32 = 25;
pub const PRIO_LIVE_BASE: i32 = 20;
pub const PRIO_LIVE_ENH: i32 = 10;
pub const PRIO_BACKFILL: i32 = 0;

/// 1-byte QUIC uni-stream type preludes.
pub const UNI_STREAM_CONTROL: u8 = 0x01;
pub const UNI_STREAM_LIVE_FRAME: u8 = 0x02;
pub const UNI_STREAM_BACKFILL: u8 = 0x03;

/// Fixed 4-byte `UNI_STREAM_CONTROL` stream header (`[0x01, status: u8, protocol_version: u16 LE]`),
/// parsed and verified BEFORE any `postcard`-encoded control frame is read or written.
pub const CTRL_STREAM_HEADER_LEN: usize = 4;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CtrlStreamStatus {
    Ok = 0x00,
    VersionMismatch = 0x01,
    UntrustedPeer = 0x02,
}

impl CtrlStreamStatus {
    #[inline]
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

impl TryFrom<u8> for CtrlStreamStatus {
    type Error = String;

    #[inline]
    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x00 => Ok(Self::Ok),
            0x01 => Ok(Self::VersionMismatch),
            0x02 => Ok(Self::UntrustedPeer),
            _ => Err(format!("invalid control stream status {value:#04x}")),
        }
    }
}

#[inline]
#[must_use]
pub const fn encode_ctrl_stream_header(
    status: CtrlStreamStatus,
    protocol_version: u16,
) -> [u8; CTRL_STREAM_HEADER_LEN] {
    let ver = protocol_version.to_le_bytes();
    [UNI_STREAM_CONTROL, status.as_u8(), ver[0], ver[1]]
}

#[inline]
pub fn decode_ctrl_stream_header(
    bytes: &[u8; CTRL_STREAM_HEADER_LEN],
) -> Result<(CtrlStreamStatus, u16), String> {
    if bytes[0] != UNI_STREAM_CONTROL {
        return Err(format!(
            "invalid control stream prelude {:#04x} (expected {UNI_STREAM_CONTROL:#04x})",
            bytes[0]
        ));
    }
    let status = CtrlStreamStatus::try_from(bytes[1])?;
    let version = u16::from_le_bytes([bytes[2], bytes[3]]);
    Ok((status, version))
}

#[must_use]
pub fn format_protocol_version_mismatch(
    local_role: &str,
    local_ver: u16,
    remote_role: &str,
    remote_ver: u16,
) -> String {
    format!("协议版本不匹配（{local_role} v{local_ver} / {remote_role} v{remote_ver}），请将两端升级至同一版本")
}

/// Opens a `PRIO_CONTROL` unidirectional QUIC stream and writes the fixed 4-byte control header.
pub async fn open_ctrl_uni(
    conn: &iroh::endpoint::Connection,
    status: CtrlStreamStatus,
) -> Result<iroh::endpoint::SendStream, String> {
    let mut send = conn
        .open_uni()
        .await
        .map_err(|e| format!("open_uni ctrl: {e}"))?;
    send.set_incremental(false)
        .map_err(|e| format!("set_incremental: {e}"))?;
    send.set_priority(PRIO_CONTROL)
        .map_err(|e| format!("set_priority: {e}"))?;
    let hdr = encode_ctrl_stream_header(status, LTP_PROTOCOL_VERSION);
    send.write_all(&hdr)
        .await
        .map_err(|e| format!("write ctrl stream header: {e}"))?;
    Ok(send)
}

/// Sends a zero-payload 4-byte rejection control stream (`VersionMismatch` or `UntrustedPeer`),
/// drains delivery briefly, and closes the QUIC connection.
pub async fn reject_ctrl_uni(
    conn: &iroh::endpoint::Connection,
    status: CtrlStreamStatus,
    close_code: u32,
    close_reason: &[u8],
) {
    if let Ok(mut send) = open_ctrl_uni(conn, status).await {
        let _ = send.finish();
        let _ = tokio::time::timeout(std::time::Duration::from_millis(500), send.stopped()).await;
    }
    conn.close(close_code.into(), close_reason);
}

/// Drains a unidirectional QUIC receive stream to its natural `FIN` without sending
/// `STOP_SENDING`. Closes the connection on protocol-violating streams exceeding `max_bytes`.
pub async fn drain_uni_to_fin_bounded(
    mut uni: iroh::endpoint::RecvStream,
    conn: &iroh::endpoint::Connection,
    max_bytes: usize,
) {
    let mut drained = 0usize;
    let mut scratch = [0u8; 16 * 1024];
    loop {
        match uni.read(&mut scratch).await {
            Ok(Some(0)) => continue,
            Ok(Some(n)) => {
                drained = drained.saturating_add(n);
                if drained > max_bytes {
                    conn.close(2u32.into(), b"uni_frame_oversize");
                    return;
                }
            }
            Ok(None) | Err(_) => return,
        }
    }
}

/// Accepts the `UNI_STREAM_CONTROL` unidirectional QUIC stream on `conn` with a built-in
/// timeout where no media uni streams are permitted (mobile side and unpaired bind handshake).
/// Guarantees `conn.close(...)` executes BEFORE dropping any active `RecvStream` on timeout or
/// error so the receiver strictly emits zero `STOP_SENDING`.
pub async fn accept_ctrl_uni(
    conn: &iroh::endpoint::Connection,
    timeout: std::time::Duration,
) -> Result<(iroh::endpoint::RecvStream, CtrlStreamStatus, u16), String> {
    let mut active_uni: Option<iroh::endpoint::RecvStream> = None;
    let res = tokio::time::timeout(timeout, async {
        loop {
            let uni = conn
                .accept_uni()
                .await
                .map_err(|e| format!("accept_uni ctrl: {e}"))?;
            active_uni = Some(uni);
            let mut kind = [0u8; 1];
            match active_uni.as_mut().expect("active uni").read_exact(&mut kind).await {
                Ok(()) if kind[0] == UNI_STREAM_CONTROL => {
                    let mut tail = [0u8; CTRL_STREAM_HEADER_LEN - 1];
                    if let Err(e) = active_uni
                        .as_mut()
                        .expect("active uni")
                        .read_exact(&mut tail)
                        .await
                    {
                        conn.close(2u32.into(), b"ctrl_header_read_err");
                        active_uni = None;
                        return Err(format!("read ctrl stream header: {e}"));
                    }
                    let hdr = [UNI_STREAM_CONTROL, tail[0], tail[1], tail[2]];
                    match decode_ctrl_stream_header(&hdr) {
                        Ok((status, peer_ver)) => {
                            let uni = active_uni.take().expect("active uni");
                            return Ok((uni, status, peer_ver));
                        }
                        Err(e) => {
                            conn.close(2u32.into(), b"ctrl_header_invalid");
                            active_uni = None;
                            return Err(e);
                        }
                    }
                }
                Err(iroh::endpoint::ReadExactError::FinishedEarly(0)) => {
                    active_uni = None;
                    continue;
                }
                Ok(()) => {
                    let bad_kind = kind[0];
                    conn.close(2u32.into(), b"unexpected_uni_kind");
                    active_uni = None;
                    return Err(format!(
                        "unexpected uni stream kind {bad_kind:#04x} while awaiting control stream"
                    ));
                }
                Err(e) => {
                    conn.close(2u32.into(), b"ctrl_prelude_read_err");
                    active_uni = None;
                    return Err(format!("read uni prelude: {e}"));
                }
            }
        }
    })
    .await;

    match res {
        Ok(Ok(ok)) => Ok(ok),
        Ok(Err(e)) => {
            conn.close(2u32.into(), b"ctrl_accept_err");
            drop(active_uni);
            Err(e)
        }
        Err(_) => {
            conn.close(1u32.into(), b"ctrl_accept_timeout");
            drop(active_uni);
            Err("control stream timeout".to_string())
        }
    }
}

/// Host-side control stream acceptor with built-in timeout, preserving any valid early `0x02`/`0x03`
/// media streams arriving concurrently with the control handshake. Guarantees `conn.close(...)`
/// executes BEFORE dropping any buffered `early_media` or partial `RecvStream` on timeout/error
/// so the receiver strictly emits zero `STOP_SENDING`.
#[cfg(feature = "host")]
pub async fn accept_host_ctrl_uni(
    conn: &iroh::endpoint::Connection,
    timeout: std::time::Duration,
) -> Result<
    (
        iroh::endpoint::RecvStream,
        CtrlStreamStatus,
        u16,
        Vec<(u8, iroh::endpoint::RecvStream)>,
    ),
    String,
> {
    const MAX_EARLY_HOST_MEDIA_UNI: usize = 32;
    let mut early_media: Vec<(u8, iroh::endpoint::RecvStream)> = Vec::new();
    let mut active_uni: Option<iroh::endpoint::RecvStream> = None;
    let res = tokio::time::timeout(timeout, async {
        loop {
            let uni = conn
                .accept_uni()
                .await
                .map_err(|e| format!("accept_uni host ctrl: {e}"))?;
            active_uni = Some(uni);
            let mut kind = [0u8; 1];
            match active_uni.as_mut().expect("active uni").read_exact(&mut kind).await {
                Ok(()) if kind[0] == UNI_STREAM_CONTROL => {
                    let mut tail = [0u8; CTRL_STREAM_HEADER_LEN - 1];
                    if let Err(e) = active_uni
                        .as_mut()
                        .expect("active uni")
                        .read_exact(&mut tail)
                        .await
                    {
                        conn.close(2u32.into(), b"host_ctrl_header_err");
                        active_uni = None;
                        return Err(format!("read host ctrl stream header: {e}"));
                    }
                    let hdr = [UNI_STREAM_CONTROL, tail[0], tail[1], tail[2]];
                    match decode_ctrl_stream_header(&hdr) {
                        Ok((status, peer_ver)) => {
                            let uni = active_uni.take().expect("active uni");
                            return Ok((uni, status, peer_ver));
                        }
                        Err(e) => {
                            conn.close(2u32.into(), b"host_ctrl_header_invalid");
                            active_uni = None;
                            return Err(e);
                        }
                    }
                }
                Ok(()) if kind[0] == UNI_STREAM_LIVE_FRAME || kind[0] == UNI_STREAM_BACKFILL => {
                    if early_media.len() >= MAX_EARLY_HOST_MEDIA_UNI {
                        conn.close(2u32.into(), b"too_many_early_uni_streams");
                        active_uni = None;
                        return Err(
                            "too many early media streams before control header".to_string(),
                        );
                    }
                    let uni = active_uni.take().expect("active uni");
                    early_media.push((kind[0], uni));
                }
                Err(iroh::endpoint::ReadExactError::FinishedEarly(0)) => {
                    active_uni = None;
                    continue;
                }
                Ok(()) => {
                    let bad_kind = kind[0];
                    conn.close(2u32.into(), b"invalid_uni_prelude");
                    active_uni = None;
                    return Err(format!("invalid host uni prelude {bad_kind:#04x}"));
                }
                Err(e) => {
                    conn.close(2u32.into(), b"host_ctrl_prelude_err");
                    active_uni = None;
                    return Err(format!("read host uni prelude: {e}"));
                }
            }
        }
    })
    .await;

    match res {
        Ok(Ok((uni, status, peer_ver))) => Ok((uni, status, peer_ver, early_media)),
        Ok(Err(e)) => {
            conn.close(2u32.into(), b"host_ctrl_accept_err");
            drop(active_uni);
            drop(early_media);
            Err(e)
        }
        Err(_) => {
            conn.close(1u32.into(), b"ctrl_accept_timeout");
            drop(active_uni);
            drop(early_media);
            Err("host control stream timeout".to_string())
        }
    }
}

/// Monotonic process-wide connection generation counter replacing `Connection::stable_id()`.
#[inline]
pub fn next_conn_gen() -> u64 {
    static NEXT_CONN_GEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    NEXT_CONN_GEN.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

/// Mobile hardware capture modes (wire & UniFFI u8 encoding).
pub const MODE_STANDBY: u8 = 0;
pub const MODE_LIVE: u8 = 1;
pub const MODE_RECORD: u8 = 2;

/// Frame flag bits shared by `FrameMeta.flags` and `LtpFrameHeader.flags`.
pub const FLAG_KEYFRAME: u32 = 1 << 0;
pub const LTP_FLAG_IRAP: u8 = 1 << 0;
pub const LTP_FLAG_MIRROR_H: u8 = 1 << 1;
pub const LTP_FLAG_MODE_RECORD: u8 = 1 << 2;
pub const LTP_FLAG_ROTATION_SHIFT: u8 = 3;
pub const LTP_FLAG_ROTATION_MASK: u8 = 0b0001_1000;
pub const LTP_FLAG_TID_SHIFT: u8 = 5;
pub const LTP_FLAG_TID_MASK: u8 = 0b0110_0000;

pub const LTP_FRAME_HEADER_LEN: usize = 32;

/// Exact 32-byte little-endian LTP v2 media frame header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LtpFrameHeader {
    pub epoch: u32,
    pub frame_id: u32,
    pub gop_idr_frame_id: u32,
    pub base_seq: u32,
    pub capture_utc_us: i64,
    pub width: u16,
    pub height: u16,
    pub nominal_fps: u8,
    pub flags: u8,
    pub color_spec: u8,
    pub reserved: u8,
}

impl LtpFrameHeader {
    #[inline]
    pub const fn is_irap(&self) -> bool {
        (self.flags & LTP_FLAG_IRAP) != 0
    }

    #[inline]
    pub const fn is_mirror_h(&self) -> bool {
        (self.flags & LTP_FLAG_MIRROR_H) != 0
    }

    #[inline]
    pub const fn is_mode_record(&self) -> bool {
        (self.flags & LTP_FLAG_MODE_RECORD) != 0
    }

    #[inline]
    pub fn rotation_90(&self) -> Rotation90 {
        let bits = (self.flags & LTP_FLAG_ROTATION_MASK) >> LTP_FLAG_ROTATION_SHIFT;
        Rotation90::try_from(bits).unwrap_or(Rotation90::Deg0)
    }

    #[inline]
    pub const fn tid(&self) -> u8 {
        (self.flags & LTP_FLAG_TID_MASK) >> LTP_FLAG_TID_SHIFT
    }

    #[inline]
    pub fn decoded_color_spec(&self) -> Result<ColorSpec, String> {
        ColorSpec::try_from(self.color_spec)
    }

    #[inline]
    pub fn track_spec(&self) -> Result<TrackSpec, String> {
        Ok(TrackSpec {
            width: self.width,
            height: self.height,
            nominal_fps: u16::from(self.nominal_fps),
            rotation_90: self.rotation_90(),
            mirror_h: self.is_mirror_h(),
            color_spec: self.decoded_color_spec()?,
        })
    }

    #[inline]
    pub const fn build_flags(
        is_irap: bool,
        mirror_h: bool,
        mode_record: bool,
        rotation_90: Rotation90,
        tid: u8,
    ) -> u8 {
        let mut f = 0u8;
        if is_irap {
            f |= LTP_FLAG_IRAP;
        }
        if mirror_h {
            f |= LTP_FLAG_MIRROR_H;
        }
        if mode_record {
            f |= LTP_FLAG_MODE_RECORD;
        }
        f |= (rotation_90.as_u8() & 0x03) << LTP_FLAG_ROTATION_SHIFT;
        let clamped_tid = if tid > 3 { 3 } else { tid };
        f |= (clamped_tid & 0x03) << LTP_FLAG_TID_SHIFT;
        f
    }

    #[inline]
    pub fn encode(&self) -> [u8; LTP_FRAME_HEADER_LEN] {
        let mut buf = [0u8; LTP_FRAME_HEADER_LEN];
        buf[0..4].copy_from_slice(&self.epoch.to_le_bytes());
        buf[4..8].copy_from_slice(&self.frame_id.to_le_bytes());
        buf[8..12].copy_from_slice(&self.gop_idr_frame_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.base_seq.to_le_bytes());
        buf[16..24].copy_from_slice(&self.capture_utc_us.to_le_bytes());
        buf[24..26].copy_from_slice(&self.width.to_le_bytes());
        buf[26..28].copy_from_slice(&self.height.to_le_bytes());
        buf[28] = self.nominal_fps;
        buf[29] = self.flags;
        buf[30] = self.color_spec;
        buf[31] = self.reserved;
        buf
    }

    #[inline]
    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() < LTP_FRAME_HEADER_LEN {
            return Err(format!("LTP frame header too short: {}", bytes.len()));
        }
        let color_spec = bytes[30];
        let _ = ColorSpec::try_from(color_spec)?;
        Ok(Self {
            epoch: u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            frame_id: u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            gop_idr_frame_id: u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
            base_seq: u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
            capture_utc_us: i64::from_le_bytes([
                bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22],
                bytes[23],
            ]),
            width: u16::from_le_bytes([bytes[24], bytes[25]]),
            height: u16::from_le_bytes([bytes[26], bytes[27]]),
            nominal_fps: bytes[28],
            flags: bytes[29],
            color_spec,
            reserved: bytes[31],
        })
    }
}

/// Extracts temporal layer ID (`tid = (nalu_hdr_byte1 & 0x07).saturating_sub(1)`) from the first
/// VCL slice NALU in an HEVC Annex-B access unit.
#[inline]
pub fn extract_hevc_tid(annexb: &[u8]) -> u8 {
    let mut i = 0usize;
    let len = annexb.len();
    while i + 3 < len {
        let sc_len = if annexb[i] == 0 && annexb[i + 1] == 0 {
            if annexb[i + 2] == 1 {
                3
            } else if i + 4 < len && annexb[i + 2] == 0 && annexb[i + 3] == 1 {
                4
            } else {
                i += 1;
                continue;
            }
        } else {
            i += 1;
            continue;
        };
        let hdr_pos = i + sc_len;
        if hdr_pos + 1 >= len {
            break;
        }
        let nal_type = (annexb[hdr_pos] >> 1) & 0x3f;
        if nal_type <= 31 {
            let tid_plus1 = annexb[hdr_pos + 1] & 0x07;
            return tid_plus1.saturating_sub(1).min(3);
        }
        i = hdr_pos + 2;
    }
    0
}

/// Extracts `sps_max_sub_layers_minus1` (ISO/IEC 23008-2 §7.3.2.2.1: bits 3..1 of SPS RBSP byte 0)
/// from the first SPS NALU (NAL type 33) in an HEVC Annex-B buffer.
/// Returns `Some(0)` for single-layer bitstreams where non-zero VCL `tid` must be clamped to `0`.
#[inline]
pub fn extract_hevc_sps_max_sub_layers_minus1(annexb: &[u8]) -> Option<u8> {
    let mut i = 0usize;
    let len = annexb.len();
    while i + 3 < len {
        let sc_len = if annexb[i] == 0 && annexb[i + 1] == 0 {
            if annexb[i + 2] == 1 {
                3
            } else if i + 4 < len && annexb[i + 2] == 0 && annexb[i + 3] == 1 {
                4
            } else {
                i += 1;
                continue;
            }
        } else {
            i += 1;
            continue;
        };
        let hdr_pos = i + sc_len;
        if hdr_pos + 2 >= len {
            break;
        }
        let nal_type = (annexb[hdr_pos] >> 1) & 0x3f;
        if nal_type == 33 {
            // SPS RBSP byte 0 cannot contain an emulation-prevention byte:
            // [7..4] sps_video_parameter_set_id, [3..1] sps_max_sub_layers_minus1, [0] nesting_flag.
            return Some((annexb[hdr_pos + 2] >> 1) & 0x07);
        }
        if nal_type <= 31 {
            break;
        }
        i = hdr_pos + 2;
    }
    None
}

#[cfg_attr(feature = "mobile", derive(uniffi::Enum))]
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum Rotation90 {
    #[default]
    Deg0 = 0,
    Deg90 = 1,
    Deg180 = 2,
    Deg270 = 3,
}

impl Rotation90 {
    #[inline]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    #[inline]
    pub const fn is_quarter_turn(self) -> bool {
        matches!(self, Self::Deg90 | Self::Deg270)
    }
}

impl TryFrom<u8> for Rotation90 {
    type Error = String;

    #[inline]
    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Deg0),
            1 => Ok(Self::Deg90),
            2 => Ok(Self::Deg180),
            3 => Ok(Self::Deg270),
            _ => Err(format!("invalid rotation_90 value {value}; expected 0..=3")),
        }
    }
}

impl From<Rotation90> for u8 {
    #[inline]
    fn from(value: Rotation90) -> Self {
        value as u8
    }
}

#[cfg_attr(feature = "mobile", derive(uniffi::Enum))]
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum ColorMatrix {
    #[default]
    Bt709 = 0,
    Bt601 = 1,
}

#[cfg_attr(feature = "mobile", derive(uniffi::Enum))]
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum ColorRange {
    #[default]
    Limited = 0,
    Full = 1,
}

/// HEVC VUI `chroma_sample_loc_type` siting for 4:2:0 chroma samples:
/// `Left` (0) = (2i, 2j+0.5), `Center` (1) = (2i+0.5, 2j+0.5), `TopLeft` (2) = (2i, 2j).
#[cfg_attr(feature = "mobile", derive(uniffi::Enum))]
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum ChromaSiting {
    #[default]
    Left = 0,
    Center = 1,
    TopLeft = 2,
}

/// Authoritative video colorimetry, range, and 4:2:0 chroma siting packed into
/// `LtpFrameHeader.color_spec` and written to ISO BMFF `colr` (`nclx`) boxes.
#[cfg_attr(feature = "mobile", derive(uniffi::Record))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct ColorSpec {
    pub matrix: ColorMatrix,
    pub range: ColorRange,
    pub siting: ChromaSiting,
}

impl ColorSpec {
    #[inline]
    pub const fn to_u8(self) -> u8 {
        (self.matrix as u8) | ((self.range as u8) << 1) | ((self.siting as u8) << 2)
    }

    /// Returns ISO/IEC 23091-2 (H.273) / ISO BMFF `colr` (`nclx`) tuple:
    /// `(colour_primaries, transfer_characteristics, matrix_coefficients, full_range)`.
    #[inline]
    pub const fn nclx_codes(self) -> (u16, u16, u16, bool) {
        let full = self.full_range();
        match self.matrix {
            ColorMatrix::Bt709 => (1, 1, 1, full),
            ColorMatrix::Bt601 => (6, 6, 6, full),
        }
    }

    #[inline]
    pub const fn full_range(self) -> bool {
        matches!(self.range, ColorRange::Full)
    }

    #[inline]
    pub const fn is_bt601(self) -> bool {
        matches!(self.matrix, ColorMatrix::Bt601)
    }
}

impl TryFrom<u8> for ColorSpec {
    type Error = String;

    #[inline]
    fn try_from(value: u8) -> Result<Self, Self::Error> {
        if value >= 12 {
            return Err(format!(
                "invalid ColorSpec wire code {value}; expected 0..=11"
            ));
        }
        let matrix = if (value & 0b0001) != 0 {
            ColorMatrix::Bt601
        } else {
            ColorMatrix::Bt709
        };
        let range = if (value & 0b0010) != 0 {
            ColorRange::Full
        } else {
            ColorRange::Limited
        };
        let siting = match value >> 2 {
            0 => ChromaSiting::Left,
            1 => ChromaSiting::Center,
            2 => ChromaSiting::TopLeft,
            _ => unreachable!("checked value < 12"),
        };
        Ok(Self {
            matrix,
            range,
            siting,
        })
    }
}

impl From<ColorSpec> for u8 {
    #[inline]
    fn from(value: ColorSpec) -> Self {
        value.to_u8()
    }
}

/// Default timeout (seconds) for mobile first-time binding confirmation dialog.
pub const BIND_CONFIRM_TIMEOUT_SECS: u32 = 30;

/// Minimum required free storage (512 MiB) on mobile `spool_dir` during `MODE_RECORD`.
pub const MIN_SPOOL_FREE_BYTES: u64 = 512 << 20;
/// Mobile `MODE_RECORD` RAM-first ring capacity (192 MiB, contracted to 64 MiB under OS memory pressure).
pub const MOBILE_HOT_TAIL_RING_BYTES: usize = 192 << 20;
/// Mobile `MODE_RECORD` contracted RAM ring capacity under OS memory pressure (64 MiB).
pub const MOBILE_PRESSURE_RING_BYTES: usize = 64 << 20;
/// Mobile `MODE_LIVE` / `MODE_STANDBY` bounded in-memory send queue cap (4 MiB).
pub const LIVE_MOBILE_RAM_BUDGET_BYTES: u64 = 4 << 20;
/// Minimum dynamic encoder target bitrate during `MODE_LIVE` cellular congestion adaptation (350 kbps).
pub const MIN_LIVE_ABR_BITRATE_BPS: u32 = 350_000;
/// Default global host in-memory video session budget (8 GiB; shared dynamically across active tracks, spilling to tempfile only on overflow).
pub const DEFAULT_HOST_RAM_BUDGET_BYTES: usize = 8 * 1024 * 1024 * 1024;
/// Clustered sequential batch size (64 MiB) when host RAM exceeds `DEFAULT_HOST_RAM_BUDGET_BYTES`.
pub const HOST_TEMPFILE_SPILL_CLUSTER_BYTES: usize = 64 << 20;
/// Post-stop backfill in-flight cap during live streaming vs post-stop drain.
pub const BACKFILL_INFLIGHT_STREAMING_MAX_BYTES: usize = 8 << 20;
pub const BACKFILL_INFLIGHT_DRAIN_MAX_BYTES: usize = 32 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum IrohRelayMode {
    #[default]
    Default,
    Custom,
    Disabled,
}

impl IrohRelayMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Custom => "custom",
            Self::Disabled => "disabled",
        }
    }

    pub fn from_config_str(s: &str) -> Option<Self> {
        match s.trim() {
            "default" => Some(Self::Default),
            "custom" => Some(Self::Custom),
            "disabled" => Some(Self::Disabled),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum LumaRoutingMode {
    #[default]
    Auto,
    ForceRelay,
}

impl LumaRoutingMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::ForceRelay => "force_relay",
        }
    }

    pub fn from_config_str(s: &str) -> Option<Self> {
        match s.trim() {
            "auto" => Some(Self::Auto),
            "force_relay" => Some(Self::ForceRelay),
            _ => None,
        }
    }
}

/// Shared relay and routing policy carried across pairing, handshake, and runtime updates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransportPolicy {
    pub iroh_relay_mode: IrohRelayMode,
    pub custom_iroh_relay_urls: Vec<String>,
    pub iroh_relay_token: String,
    pub udp_relay_addr: String,
    pub routing_mode: LumaRoutingMode,
}

impl Default for TransportPolicy {
    fn default() -> Self {
        Self {
            iroh_relay_mode: IrohRelayMode::Default,
            custom_iroh_relay_urls: Vec::new(),
            iroh_relay_token: crate::crypto::default_relay_token(),
            udp_relay_addr: crate::crypto::default_udp_relay_addr(),
            routing_mode: LumaRoutingMode::Auto,
        }
    }
}

#[cfg_attr(feature = "mobile", derive(uniffi::Enum))]
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkPathKind {
    Disconnected = 0,
    Lan = 1,
    DirectP2p = 2,
    IrohRelay = 3,
    UdpRelay = 4,
}

impl LinkPathKind {
    #[inline]
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    #[inline]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Lan,
            2 => Self::DirectP2p,
            3 => Self::IrohRelay,
            4 => Self::UdpRelay,
            _ => Self::Disconnected,
        }
    }
}

#[cfg_attr(feature = "mobile", derive(uniffi::Enum))]
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MobileNetworkKind {
    #[default]
    Unknown = 0,
    Wifi = 1,
    Ethernet = 2,
    Cellular5g = 3,
    Cellular4g = 4,
    Cellular3g = 5,
}

impl MobileNetworkKind {
    #[inline]
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    #[inline]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Wifi,
            2 => Self::Ethernet,
            3 => Self::Cellular5g,
            4 => Self::Cellular4g,
            5 => Self::Cellular3g,
            _ => Self::Unknown,
        }
    }
}

/// Formats the canonical cross-platform link label (e.g. `WiFi LAN`, `5G P2P`, `5G Relay`, `ETH LAN`).
/// Normalizes cellular+LAN (e.g. offline local router Wi-Fi with 5G default data) to `WiFi LAN`.
#[must_use]
pub fn format_link_label(network_kind: MobileNetworkKind, path_kind: LinkPathKind) -> String {
    let path_str = match path_kind {
        LinkPathKind::Lan => "LAN",
        LinkPathKind::DirectP2p => "P2P",
        LinkPathKind::IrohRelay | LinkPathKind::UdpRelay => "Relay",
        LinkPathKind::Disconnected => return "断开".to_string(),
    };
    let effective_net = match (path_kind, network_kind) {
        (
            LinkPathKind::Lan,
            MobileNetworkKind::Cellular5g
            | MobileNetworkKind::Cellular4g
            | MobileNetworkKind::Cellular3g,
        ) => MobileNetworkKind::Wifi,
        _ => network_kind,
    };
    let prefix = match effective_net {
        MobileNetworkKind::Unknown => None,
        MobileNetworkKind::Wifi => Some("WiFi"),
        MobileNetworkKind::Ethernet => Some("ETH"),
        MobileNetworkKind::Cellular5g => Some("5G"),
        MobileNetworkKind::Cellular4g => Some("4G"),
        MobileNetworkKind::Cellular3g => Some("3G"),
    };
    match prefix {
        Some(p) => format!("{p} {path_str}"),
        None => path_str.to_string(),
    }
}

#[cfg_attr(feature = "mobile", derive(uniffi::Enum))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MobileConnState {
    Idle,
    Connecting,
    Connected,
    Reconnecting,
    Unpaired,
}

#[cfg_attr(feature = "mobile", derive(uniffi::Enum))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrackStopReason {
    Normal,
    Preempted,
    StorageFull,
}

#[cfg_attr(feature = "mobile", derive(uniffi::Enum))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AntibandingMode {
    Auto,
    Off,
    Hz50,
    Hz60,
}

#[cfg_attr(feature = "mobile", derive(uniffi::Enum))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExposureMode {
    Auto,
    AntiBlurAutoIso,
    Manual,
}

#[cfg_attr(feature = "mobile", derive(uniffi::Enum))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FocusMode {
    Auto,
    Manual,
}

#[cfg_attr(feature = "mobile", derive(uniffi::Enum))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThermalState {
    Nominal,
    Warm,
    Hot,
}

#[cfg_attr(feature = "mobile", derive(uniffi::Enum))]
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CameraHealth {
    #[default]
    Ok = 0,
    PermissionDenied = 1,
    NoProfile = 2,
    ConfigFailed = 3,
    EncoderError = 4,
}

impl CameraHealth {
    #[inline]
    #[must_use]
    pub const fn alert_label(self) -> Option<&'static str> {
        match self {
            Self::Ok => None,
            Self::PermissionDenied => Some("无相机权限"),
            Self::NoProfile => Some("无可用档位"),
            Self::ConfigFailed => Some("相机异常"),
            Self::EncoderError => Some("编码异常"),
        }
    }
}

#[cfg_attr(feature = "mobile", derive(uniffi::Record))]
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct LensCapability {
    pub lens_id: String,
    pub label: String,
    pub min_zoom_ratio_x100: i32,
    pub max_zoom_ratio_x100: i32,
    pub default_zoom_ratio_x100: i32,
    pub min_exposure_compensation: i32,
    pub max_exposure_compensation: i32,
    pub default_exposure_compensation: i32,
    pub antibanding_modes: Vec<AntibandingMode>,
    pub default_antibanding_mode: AntibandingMode,
    pub manual_sensor_supported: bool,
    pub min_exposure_time_ns: i64,
    pub max_exposure_time_ns: i64,
    pub min_sensitivity_iso: i32,
    pub max_sensitivity_iso: i32,
    pub max_focus_distance_millidiopters: i32,
}

#[cfg_attr(feature = "mobile", derive(uniffi::Record))]
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct MediaProfile {
    pub profile_id: String,
    pub width: i32,
    pub height: i32,
    pub frames_per_second: i32,
    pub bitrate_bps: i32,
    pub lens_id: String,
    pub constrained_high_speed: bool,
    pub is_full_frame: bool,
}

#[cfg_attr(feature = "mobile", derive(uniffi::Record))]
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct MediaSelection {
    pub live_profile_id: String,
    pub live_bitrate_bps: i32,
    pub record_profile_id: String,
    pub record_bitrate_bps: i32,
    pub lens_id: String,
    pub rotation_adjustment_degrees: i32,
    pub zoom_ratio_x100: i32,
    pub exposure_compensation: i32,
    pub antibanding_mode: AntibandingMode,
    pub mirror_horizontal: bool,
    pub exposure_mode: ExposureMode,
    pub exposure_time_ns: i64,
    pub sensitivity_iso: i32,
    pub focus_mode: FocusMode,
    pub focus_distance_millidiopters: i32,
    pub isp_denoise_minimal: bool,
}

impl MediaSelection {
    /// Strips session-scoped manual focus lock so cross-session persistence (`paired_devices.json`)
    /// and subsequent reconnects always restore continuous autofocus (`FocusMode::Auto`).
    #[inline]
    pub fn without_transient_focus(&self) -> Self {
        let mut clean = self.clone();
        clean.focus_mode = FocusMode::Auto;
        clean.focus_distance_millidiopters = 0;
        clean
    }
}

#[cfg(feature = "host")]
pub const PRESET_NATIVE_CLEAR: &str = "native_clear";
#[cfg(feature = "host")]
pub const PRESET_SMART_ANTI_BLUR: &str = "smart_anti_blur";
#[cfg(feature = "host")]
pub const PRESET_BRIGHT_ROOM: &str = "bright_room";
#[cfg(feature = "host")]
pub const PRESET_LOW_LIGHT: &str = "low_light";
#[cfg(feature = "host")]
pub const PRESET_ULTRA_FAST: &str = "ultra_fast";

/// Desktop GPU real-time motion-adaptive temporal denoising, tonal curve, clarity, and poker color parameters.
#[cfg(feature = "host")]
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub struct VideoPostParams {
    pub denoise_strength: u16,
    pub motion_threshold: u16,
    pub trail_guard: u16,
    pub dark_only_denoise: bool,
    pub black_crush: u16,
    pub mid_lift: u16,
    pub highlight_guard: u16,
    pub sharpen: u16,
    pub saturation: u16,
    pub red_suit_boost: u16,
    pub color_temp: i16,
    pub brightness: i16,
}

#[cfg(feature = "host")]
impl Default for VideoPostParams {
    fn default() -> Self {
        Self::native_clear()
    }
}

#[cfg(feature = "host")]
impl VideoPostParams {
    pub const fn native_clear() -> Self {
        Self {
            denoise_strength: 0,
            motion_threshold: 260,
            trail_guard: 300,
            dark_only_denoise: true,
            black_crush: 0,
            mid_lift: 0,
            highlight_guard: 80,
            sharpen: 160,
            saturation: 500,
            red_suit_boost: 0,
            color_temp: 0,
            brightness: 0,
        }
    }

    pub const fn smart_anti_blur() -> Self {
        Self {
            denoise_strength: 300,
            motion_threshold: 260,
            trail_guard: 300,
            dark_only_denoise: true,
            black_crush: 0,
            mid_lift: 0,
            highlight_guard: 100,
            sharpen: 180,
            saturation: 500,
            red_suit_boost: 0,
            color_temp: 0,
            brightness: 0,
        }
    }

    pub const fn bright_room() -> Self {
        Self {
            denoise_strength: 200,
            motion_threshold: 240,
            trail_guard: 280,
            dark_only_denoise: true,
            black_crush: 0,
            mid_lift: 0,
            highlight_guard: 160,
            sharpen: 220,
            saturation: 500,
            red_suit_boost: 0,
            color_temp: 0,
            brightness: 0,
        }
    }

    pub const fn low_light() -> Self {
        Self {
            denoise_strength: 450,
            motion_threshold: 320,
            trail_guard: 320,
            dark_only_denoise: true,
            black_crush: 40,
            mid_lift: 120,
            highlight_guard: 120,
            sharpen: 120,
            saturation: 500,
            red_suit_boost: 0,
            color_temp: 0,
            brightness: 0,
        }
    }

    pub const fn ultra_fast() -> Self {
        Self {
            denoise_strength: 240,
            motion_threshold: 220,
            trail_guard: 260,
            dark_only_denoise: true,
            black_crush: 0,
            mid_lift: 0,
            highlight_guard: 180,
            sharpen: 200,
            saturation: 500,
            red_suit_boost: 0,
            color_temp: 0,
            brightness: 0,
        }
    }

    pub const fn neutral() -> Self {
        Self {
            denoise_strength: 0,
            motion_threshold: 300,
            trail_guard: 350,
            dark_only_denoise: true,
            black_crush: 0,
            mid_lift: 0,
            highlight_guard: 0,
            sharpen: 0,
            saturation: 500,
            red_suit_boost: 0,
            color_temp: 0,
            brightness: 0,
        }
    }

    #[inline]
    pub fn clamped(self) -> Self {
        Self {
            denoise_strength: self.denoise_strength.min(1000),
            motion_threshold: self.motion_threshold.min(1000),
            trail_guard: self.trail_guard.min(1000),
            dark_only_denoise: self.dark_only_denoise,
            black_crush: self.black_crush.min(1000),
            mid_lift: self.mid_lift.min(1000),
            highlight_guard: self.highlight_guard.min(1000),
            sharpen: self.sharpen.min(1000),
            saturation: self.saturation.min(1000),
            red_suit_boost: self.red_suit_boost.min(1000),
            color_temp: self.color_temp.clamp(-500, 500),
            brightness: self.brightness.clamp(-500, 500),
        }
    }
}

#[cfg_attr(feature = "mobile", derive(uniffi::Record))]
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct DeviceCapabilities {
    pub bluetooth_audio: bool,
    pub lenses: Vec<LensCapability>,
    pub live_profiles: Vec<MediaProfile>,
    pub record_profiles: Vec<MediaProfile>,
    pub current_selection: MediaSelection,
    pub local_selection_override: bool,
}

impl DeviceCapabilities {
    pub fn lens_usable(&self, lens_id: &str) -> bool {
        self.live_profiles.iter().any(|p| p.lens_id == lens_id)
            && self.record_profiles.iter().any(|p| p.lens_id == lens_id)
    }
}

/// Mobile-local telemetry polled by the mobile UI and post-stop drain loop via UniFFI.
#[cfg_attr(feature = "mobile", derive(uniffi::Record))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TelemetrySnapshot {
    pub actual_fps_x10: u16,
    pub bitrate_bps: u32,
    pub ram_buffer_bytes: u64,
    pub disk_spill_bytes: u64,
    pub unacked_frames: u32,
    pub dropped_live_frames: u32,
    pub reconnect_count: u32,
    pub srtt_us: u64,
    pub clock_offset_us: i64,
    pub clock_best_rtt_us: u64,
    pub clock_synced: bool,
    pub path_kind: LinkPathKind,
}

/// Compact 4Hz peer telemetry sent over `ClientMsg::Telemetry` and consumed by desktop `DeviceStore`.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerTelemetry {
    pub actual_fps_x10: u16,
    pub bitrate_bps: u32,
    pub network_kind: MobileNetworkKind,
    pub active_path: LinkPathKind,
    pub battery_percent: u8,
    pub bluetooth_audio: bool,
    pub thermal_state: ThermalState,
    pub camera_health: CameraHealth,
    pub srtt_us: u64,
    pub clock_offset_us: i64,
    pub clock_best_rtt_us: u64,
    pub clock_synced: bool,
    pub spool_ram_bytes: u64,
    pub spool_disk_bytes: u64,
    pub unacked_frames: u32,
    pub dropped_live_frames: u32,
    pub reconnect_count: u32,
}

#[cfg_attr(feature = "mobile", derive(uniffi::Record))]
#[derive(Debug, Clone)]
pub struct ClientConfig {
    /// Platform-stable device identity seed (e.g. `"android:<ANDROID_ID>"` or `"ios:<keychain-uuid>"`).
    pub device_seed: String,
    /// App-private backup-excluded directory storing `paired_host.json`, `device_code.json`, and `spool/`.
    pub storage_dir: String,
}

#[cfg_attr(feature = "mobile", derive(uniffi::Record))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrackBeginParams {
    pub mode: u8,
    pub epoch: u32,
    pub width: u16,
    pub height: u16,
    pub nominal_fps: u16,
    pub bitrate_bps: u32,
    pub rotation_90: u8,
    pub mirror_h: bool,
}

#[cfg_attr(feature = "mobile", derive(uniffi::Enum))]
#[derive(Debug, Clone)]
pub enum MobileEvent {
    DeviceCodeUpdated {
        device_code: String,
    },
    ConnectionChanged {
        state: MobileConnState,
        bound_host_id: String,
        path_kind: LinkPathKind,
        srtt_us: u64,
    },
    SetCaptureState {
        hw_mode: u8,
        epoch: u32,
    },
    SetDynamicBitrate {
        bitrate_bps: u32,
    },
    ApplyMediaSelection {
        selection: MediaSelection,
    },
    RebalanceExposure {
        target_exposure_time_ns: i64,
    },
    TriggerPointFocus {
        norm_x_x10000: u16,
        norm_y_x10000: u16,
    },
    RequestKeyframe,
    BindRequestReceived {
        request_id: u64,
        host_name: String,
        timeout_sec: u32,
    },
    BindRequestCancelled {
        request_id: u64,
    },
    Unpaired,
    StorageFull {
        epoch: u32,
    },
    ProtocolVersionMismatch {
        reason: String,
    },
    BackfillDrainStateChanged {
        active: bool,
        remaining_frames: u32,
    },
}

#[cfg_attr(feature = "mobile", uniffi::export(callback_interface))]
pub trait MobileEventListener: Send + Sync {
    fn on_event(&self, event: MobileEvent);
}

#[cfg_attr(feature = "mobile", derive(uniffi::Error))]
#[cfg_attr(feature = "mobile", uniffi(flat_error))]
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),
    #[error("invalid device code: {0}")]
    InvalidDeviceCode(String),
    #[error("bind request rejected: {0}")]
    BindRejected(String),
    #[error("bind request cancelled")]
    BindCancelled,
    #[error("device is not paired")]
    NotPaired,
    #[error("transport failure: {0}")]
    Transport(String),
    #[error("codec error: {0}")]
    Codec(String),
    #[error("io error: {0}")]
    Io(String),
    #[error("invalid state: {0}")]
    InvalidState(String),
}

/// Encodes an internal `iroh::EndpointId` into Luma's canonical 52-char lowercase RFC 4648 Base32 string
/// (used for mDNS `_luma1._udp` instance names, LAN discovery keys, and persisted peer public keys).
pub fn encode_endpoint_id(id: &iroh::EndpointId) -> String {
    data_encoding::BASE32_NOPAD
        .encode(id.as_bytes())
        .to_ascii_lowercase()
}

/// Parses an internal `iroh::EndpointId` (52-char Base32 or 64-char hex, ignoring spaces/hyphens).
pub fn parse_endpoint_id(raw: &str) -> Result<iroh::EndpointId, String> {
    let clean: String = raw
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-' && *c != '_')
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if clean.is_empty() {
        return Err("端点公钥标识不能为空".to_string());
    }
    clean
        .parse::<iroh::EndpointId>()
        .map_err(|e| format!("无效的端点公钥标识: {e}"))
}

/// Strips whitespace/hyphens and validates a user-facing 12-digit numeric device code (first digit `'1'..='9'`).
pub fn normalize_device_code(raw: &str) -> Result<String, String> {
    let clean: String = raw
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect();
    if clean.is_empty() {
        return Err("设备码不能为空".to_string());
    }
    let bytes = clean.as_bytes();
    if bytes.len() != 12 || !bytes.iter().all(u8::is_ascii_digit) || bytes[0] == b'0' {
        return Err("无效的设备码（请输入 12 位纯数字设备码）".to_string());
    }
    Ok(clean)
}

/// Formats a 12-digit device code as `"1234 5678 9012"` for UI display.
#[must_use]
pub fn format_device_code(code: String) -> String {
    if let Ok(c) = normalize_device_code(&code) {
        format!("{} {} {}", &c[0..4], &c[4..8], &c[8..12])
    } else {
        code.trim().to_string()
    }
}

/// Returns `alias.trim()` when non-empty; otherwise returns `format_device_code(device_id)`.
#[must_use]
pub fn format_device_display_name(device_id: &str, alias: &str) -> String {
    let trimmed = alias.trim();
    if !trimmed.is_empty() {
        trimmed.to_string()
    } else {
        format_device_code(device_id.to_string())
    }
}

/// Computes deterministic hardware encoder GOP length in frames:
/// - `MODE_LIVE`: `(nominal_fps * 2).clamp(30, 120)`
/// - `MODE_RECORD`: `nominal_fps.clamp(15, 60)`
#[cfg_attr(feature = "mobile", uniffi::export)]
pub fn compute_gop_frames(mode: u8, nominal_fps: u16) -> u16 {
    match mode {
        MODE_RECORD => nominal_fps.clamp(15, 60),
        _ => nominal_fps.saturating_mul(2).clamp(30, 120),
    }
}

/// Returns `true` for standard ~16:9 widescreen aspect ratios (`[1.70, 1.86]`).
#[must_use]
pub fn is_standard_widescreen(width: i32, height: i32) -> bool {
    let long = width.max(height);
    let short = width.min(height);
    if short <= 0 {
        return false;
    }
    let ratio = (long as f64) / (short as f64);
    (1.70..=1.86).contains(&ratio)
}

/// Returns `true` when `(width, height)` matches the physical sensor's native aspect ratio
/// within 3% tolerance.
#[cfg_attr(feature = "mobile", uniffi::export)]
#[must_use]
pub fn is_full_frame_aspect(
    width: i32,
    height: i32,
    sensor_width: i32,
    sensor_height: i32,
) -> bool {
    let long = width.max(height);
    let short = width.min(height);
    let s_long = sensor_width.max(sensor_height);
    let s_short = sensor_width.min(sensor_height);
    if short <= 0 || s_short <= 0 {
        return false;
    }
    let ratio = (long as f64) / (short as f64);
    let sensor_ratio = (s_long as f64) / (s_short as f64);
    ((ratio - sensor_ratio).abs() / sensor_ratio) <= 0.03
}

/// Single-source-of-truth HEVC bitrate estimator scaling continuously by pixel count and frame rate
/// across all hardware-probed resolutions and frame rates.
#[cfg_attr(feature = "mobile", uniffi::export)]
#[must_use]
pub fn compute_default_bitrate_bps(mode: u8, width: i32, height: i32, fps: i32) -> i32 {
    let pixels = (width.max(1) as f64) * (height.max(1) as f64);
    let fps_f = fps.max(1) as f64;
    let ref_pixels = 921_600.0; // 1280 * 720 reference pixel budget
    let (raw, min_bps, max_bps) = if mode == MODE_RECORD {
        let est = 3_500_000.0 * (pixels / ref_pixels).powf(0.72) * (fps_f / 30.0).powf(0.68);
        (est, 500_000i32, 60_000_000i32)
    } else {
        let est = 3_000_000.0 * (pixels / ref_pixels).powf(0.72) * (fps_f / 30.0).powf(0.68);
        (est, 400_000i32, 40_000_000i32)
    };
    let rounded = ((raw / 100_000.0).round() as i64).saturating_mul(100_000);
    rounded.clamp(min_bps as i64, max_bps as i64) as i32
}

#[inline]
fn near_1080p_tier(p: &MediaProfile) -> u8 {
    let short = p.width.min(p.height).max(0);
    let pixels = (p.width.max(1) as i64) * (p.height.max(1) as i64);
    if short >= 1080 && pixels <= 2_800_000 {
        2
    } else if short >= 720 && pixels <= 2_800_000 {
        1
    } else {
        0
    }
}

/// Canonical ranking key for selecting a brand-new device's default `MODE_RECORD` profile:
/// 1. Near-1080P budget (`short >= 1080 && pixels <= 2.8M` > `short >= 720 && pixels <= 2.8M` > 4K/12MP/tiny)
/// 2. Full-FOV `4:3` sensor aspect (`is_full_frame == true`) beats cropped (`16:9`)
/// 3. Highest supported frame rate (`120fps -> 60fps -> 30fps`)
/// 4. Closest short-side to `1080` (`1440x1080` / `1920x1440`)
/// 5. Regular session (`!constrained_high_speed`) on ties
/// 6. Default bitrate tie-break
#[must_use]
#[inline]
pub fn record_profile_priority_key(p: &MediaProfile) -> (u8, bool, i32, i32, bool, i32) {
    let short = p.width.min(p.height).max(0);
    (
        near_1080p_tier(p),
        p.is_full_frame,
        p.frames_per_second,
        -(short - 1080).abs(),
        !p.constrained_high_speed,
        p.bitrate_bps,
    )
}

/// Canonical ranking key for selecting a brand-new device's default `MODE_LIVE` profile:
/// 1. `frames_per_second <= 60` (prefers `<= 60fps`, never selecting 120/240fps for live preview)
/// 2. Near-1080P budget (`1440x1080` / `1920x1440` over 4K/12MP)
/// 3. Full-FOV `4:3` sensor aspect (`is_full_frame == true`)
/// 4. Highest frame rate within `<= 60fps` (`60fps` over `30fps`)
/// 5. Regular session (`!constrained_high_speed`)
/// 6. Closest short-side to `1080`, then bitrate
#[must_use]
#[inline]
pub fn live_profile_priority_key(p: &MediaProfile) -> (bool, u8, bool, i32, bool, i32, i32) {
    let short = p.width.min(p.height).max(0);
    (
        p.frames_per_second <= 60,
        near_1080p_tier(p),
        p.is_full_frame,
        p.frames_per_second,
        !p.constrained_high_speed,
        -(short - 1080).abs(),
        p.bitrate_bps,
    )
}

#[cfg_attr(feature = "mobile", derive(uniffi::Enum))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExposureAntibanding {
    Off,
    Hz50,
    Hz60,
}

#[cfg_attr(feature = "mobile", derive(uniffi::Record))]
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MatchedExposureParams {
    pub exposure_time_ns: i64,
    pub iso: f32,
}

const SHORT_SHUTTER_HARD_FLOOR_NS: i64 = 2_000_000;
const SHORT_SHUTTER_KNEE_NS: i64 = 4_200_000;
const SHORT_SHUTTER_KNEE_ISO_CAP: f64 = 2_000.0;
const CYCLE1_ANALOG_ISO_CAP: f64 = 4_800.0;

/// Graded flicker-safe anti-blur exposure solver shared identically by Android and iOS:
/// 1. Bright light (`raw_iso < min_iso`): locks `min_iso` and shortens shutter below target.
/// 2. Ultra-fast shutter (`target <= 2.0ms`): holds exact target shutter across `[min_iso, max_iso]`.
/// 3. Ample indoor light (`target <= 4.2ms` and `raw_iso <= min(2000, analog_max_iso * 0.625)`):
///    locks exact target shutter in pure analog gain.
/// 4. Dimmer light:
///    - `Off` (DC lighting): relaxes shutter smoothly at `<= min(4800, analog_max_iso)`.
///    - `Hz50` (`[10ms, 20ms, 30ms]`) / `Hz60` (`[8.333333ms, 16.666667ms, 25ms, 33.333333ms]`):
///      snaps to integer flicker-free half-cycles, using `<= 4800` on cycle 1, up to
///      `analog_max_iso` on later cycles, then `max_iso` on the longest cycle before relaxing
///      shutter up to `max_exposure_ns`.
#[cfg_attr(feature = "mobile", uniffi::export)]
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn solve_matched_exposure_params(
    ae_exposure_ns: f64,
    ae_iso: f64,
    target_exposure_time_ns: i64,
    min_exposure_ns: i64,
    max_exposure_ns: i64,
    min_iso: f32,
    max_iso: f32,
    analog_max_iso: f32,
    antibanding: ExposureAntibanding,
) -> MatchedExposureParams {
    let safe_min_exp = min_exposure_ns.max(1);
    let safe_max_exp = max_exposure_ns.max(safe_min_exp);
    let clamped_target_ns = target_exposure_time_ns.clamp(safe_min_exp, safe_max_exp);

    let safe_min_iso_f32: f32 = if min_iso.is_finite() {
        min_iso.max(1.0)
    } else {
        50.0
    };
    let safe_max_iso_f32: f32 = if max_iso.is_finite() {
        max_iso.max(safe_min_iso_f32)
    } else {
        safe_min_iso_f32.max(3200.0)
    };
    let safe_analog_max_f32: f32 = if analog_max_iso.is_finite() {
        analog_max_iso.clamp(safe_min_iso_f32, safe_max_iso_f32)
    } else {
        safe_max_iso_f32
    };

    let min_iso_d = f64::from(safe_min_iso_f32);
    let max_iso_d = f64::from(safe_max_iso_f32).max(min_iso_d);
    let analog_max_d = f64::from(safe_analog_max_f32).clamp(min_iso_d, max_iso_d);

    let safe_ae_exp_ns = if ae_exposure_ns.is_finite() {
        ae_exposure_ns.max(1.0)
    } else {
        clamped_target_ns as f64
    };
    let safe_ae_iso = if ae_iso.is_finite() {
        ae_iso.max(1.0)
    } else {
        min_iso_d
    };
    let total_ev = safe_ae_exp_ns * safe_ae_iso;
    let raw_iso = total_ev / (clamped_target_ns as f64);

    let clamp_ns = |raw: f64, lo: i64, hi: i64| -> i64 {
        let lo_d = lo as f64;
        let hi_d = hi as f64;
        if raw.is_nan() || raw <= lo_d {
            return lo;
        }
        if raw >= hi_d {
            return hi;
        }
        let rounded = raw.round();
        if rounded >= hi_d {
            hi
        } else if rounded <= lo_d {
            lo
        } else {
            rounded as i64
        }
    };

    let clamp_iso = |raw: f64, hi_f32: f32| -> f32 {
        let hi = hi_f32.max(safe_min_iso_f32);
        if !raw.is_finite() {
            return if raw.is_sign_negative() {
                safe_min_iso_f32
            } else {
                hi
            };
        }
        (raw as f32).clamp(safe_min_iso_f32, hi)
    };

    if raw_iso < min_iso_d {
        let faster_ns = clamp_ns(total_ev / min_iso_d, safe_min_exp, clamped_target_ns);
        return MatchedExposureParams {
            exposure_time_ns: faster_ns,
            iso: safe_min_iso_f32,
        };
    }

    if clamped_target_ns <= SHORT_SHUTTER_HARD_FLOOR_NS {
        return MatchedExposureParams {
            exposure_time_ns: clamped_target_ns,
            iso: clamp_iso(raw_iso, safe_max_iso_f32),
        };
    }

    let short_shutter_knee_iso = (analog_max_d * 0.625)
        .min(SHORT_SHUTTER_KNEE_ISO_CAP)
        .clamp(min_iso_d, analog_max_d);
    if clamped_target_ns <= SHORT_SHUTTER_KNEE_NS && raw_iso <= short_shutter_knee_iso {
        return MatchedExposureParams {
            exposure_time_ns: clamped_target_ns,
            iso: clamp_iso(raw_iso.min(short_shutter_knee_iso), safe_analog_max_f32),
        };
    }

    let cycle1_iso_cap = analog_max_d
        .min(CYCLE1_ANALOG_ISO_CAP)
        .max(short_shutter_knee_iso);
    if antibanding == ExposureAntibanding::Off {
        let dc_shutter_ns = clamp_ns(total_ev / cycle1_iso_cap, clamped_target_ns, safe_max_exp);
        return MatchedExposureParams {
            exposure_time_ns: dc_shutter_ns,
            iso: clamp_iso(total_ev / (dc_shutter_ns as f64), safe_max_iso_f32),
        };
    }

    let raw_cycles: &[i64] = match antibanding {
        ExposureAntibanding::Hz60 => &[8_333_333, 16_666_667, 25_000_000, 33_333_333],
        ExposureAntibanding::Hz50 => &[10_000_000, 20_000_000, 30_000_000],
        ExposureAntibanding::Off => unreachable!("DC Off handled above"),
    };
    let min_cycle_ns = clamped_target_ns.max(raw_cycles[0]);
    let mut cycles = [0i64; 4];
    let mut cycle_count = 0usize;
    for &c in raw_cycles {
        if c >= min_cycle_ns && c <= safe_max_exp {
            cycles[cycle_count] = c;
            cycle_count += 1;
        }
    }
    let cycles = &cycles[..cycle_count];

    if let Some((&first_cycle, rest_cycles)) = cycles.split_first() {
        let iso_at_first = total_ev / (first_cycle as f64);
        if iso_at_first <= cycle1_iso_cap {
            return MatchedExposureParams {
                exposure_time_ns: first_cycle,
                iso: clamp_iso(iso_at_first, cycle1_iso_cap as f32),
            };
        }
        for &cycle_ns in rest_cycles {
            let iso_at_cycle = total_ev / (cycle_ns as f64);
            if iso_at_cycle <= analog_max_d {
                return MatchedExposureParams {
                    exposure_time_ns: cycle_ns,
                    iso: clamp_iso(iso_at_cycle, safe_analog_max_f32),
                };
            }
        }
        let longest_cycle = cycles[cycles.len() - 1];
        let iso_at_longest = total_ev / (longest_cycle as f64);
        if iso_at_longest <= analog_max_d {
            return MatchedExposureParams {
                exposure_time_ns: longest_cycle,
                iso: clamp_iso(iso_at_longest, safe_analog_max_f32),
            };
        }
        if iso_at_longest <= max_iso_d {
            return MatchedExposureParams {
                exposure_time_ns: longest_cycle,
                iso: clamp_iso(iso_at_longest, safe_max_iso_f32),
            };
        }
        let relaxed_ns = clamp_ns(total_ev / max_iso_d, longest_cycle, safe_max_exp);
        return MatchedExposureParams {
            exposure_time_ns: relaxed_ns,
            iso: clamp_iso(total_ev / (relaxed_ns as f64), safe_max_iso_f32),
        };
    }

    let fallback_ns = clamp_ns(total_ev / analog_max_d, clamped_target_ns, safe_max_exp);
    MatchedExposureParams {
        exposure_time_ns: fallback_ns,
        iso: clamp_iso(total_ev / (fallback_ns as f64), safe_max_iso_f32),
    }
}

/// Selects the index of the best default `MODE_RECORD` profile via [`record_profile_priority_key`].
#[cfg_attr(feature = "mobile", uniffi::export)]
#[must_use]
pub fn select_default_record_profile_index(profiles: Vec<MediaProfile>) -> Option<u32> {
    profiles
        .iter()
        .enumerate()
        .max_by(|(idx_a, a), (idx_b, b)| {
            record_profile_priority_key(a)
                .cmp(&record_profile_priority_key(b))
                .then_with(|| idx_b.cmp(idx_a))
        })
        .and_then(|(idx, _)| u32::try_from(idx).ok())
}

/// Selects the index of the best default `MODE_LIVE` profile via [`live_profile_priority_key`].
#[cfg_attr(feature = "mobile", uniffi::export)]
#[must_use]
pub fn select_default_live_profile_index(profiles: Vec<MediaProfile>) -> Option<u32> {
    profiles
        .iter()
        .enumerate()
        .max_by(|(idx_a, a), (idx_b, b)| {
            live_profile_priority_key(a)
                .cmp(&live_profile_priority_key(b))
                .then_with(|| idx_b.cmp(idx_a))
        })
        .and_then(|(idx, _)| u32::try_from(idx).ok())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrackSpec {
    pub width: u16,
    pub height: u16,
    pub nominal_fps: u16,
    pub rotation_90: Rotation90,
    pub mirror_h: bool,
    pub color_spec: ColorSpec,
}

impl TrackSpec {
    /// Returns upright display dimensions `(oriented_width, oriented_height)` after applying `rotation_90`.
    #[inline]
    pub fn oriented_dimensions(&self) -> (u16, u16) {
        if self.rotation_90.is_quarter_turn() {
            (self.height, self.width)
        } else {
            (self.width, self.height)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameMeta {
    pub frame_id: u32,
    pub gop_idr_frame_id: u32,
    pub capture_utc_us: i64,
    pub flags: u32,
}

impl FrameMeta {
    #[inline]
    pub fn is_idr(&self) -> bool {
        (self.flags & FLAG_KEYFRAME) != 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimelineColumn {
    pub col: u16,
    pub frame_count: u16,
}

pub struct EncodedFramePacket<'a> {
    pub meta: FrameMeta,
    pub spec: TrackSpec,
    pub annexb_bytes: Cow<'a, [u8]>,
}

#[cfg(feature = "host")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TrackDrainProgress {
    pub expected_total_frames: Option<u32>,
    pub contiguous_frames: u32,
    pub total_received_frames: u32,
    pub last_progress_mono_ms: u64,
    pub track_finished: bool,
}

/// Zero-hop live video frame payload pushed directly from `LumaHost` to `LiveFrameSink`
/// without traversing any shared event `mpsc` queue.
#[cfg(feature = "host")]
#[derive(Debug, Clone)]
pub struct LiveFramePacket {
    pub device_id: String,
    pub epoch: u32,
    pub spec: TrackSpec,
    pub frame_id: u32,
    pub gop_idr_frame_id: u32,
    pub base_seq: u32,
    pub tid: u8,
    pub is_keyframe: bool,
    pub capture_utc_us: i64,
    pub annexb: Bytes,
}

/// Direct non-blocking callback invoked by `LumaHost` on every live frame so each camera feeds
/// its dedicated GPU decode actor without a shared video bottleneck.
#[cfg(feature = "host")]
pub trait LiveFrameSink: Send + Sync + 'static {
    fn on_live_frame(&self, frame: LiveFramePacket);
}

const MAX_FILENAME_COMPONENT_CHARS: usize = 64;

/// Sanitizes a filename stem segment while preserving UTF-8 CJK/alphanumeric characters,
/// clamping to `MAX_FILENAME_COMPONENT_CHARS` so long remark names never trigger OS path limits.
pub fn sanitize_filename_component(raw: &str) -> String {
    let mapped: String = raw
        .trim()
        .chars()
        .take(MAX_FILENAME_COMPONENT_CHARS)
        .map(|c| {
            if c.is_control() || matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|') {
                '_'
            } else {
                c
            }
        })
        .collect();
    mapped
        .trim_matches(|c: char| c.is_whitespace() || c == '.')
        .to_string()
}

/// Canonical sanitized MP4 filename for an archived camera track:
/// returns `"{safe_alias}_{safe_id}.mp4"` when `alias` is non-empty after sanitization,
/// otherwise `"{safe_id}.mp4"`.
pub fn device_mp4_filename(device_id: &str, alias: &str) -> String {
    let safe_id = {
        let s = sanitize_filename_component(device_id);
        if s.is_empty() {
            "unknown".to_string()
        } else {
            s
        }
    };
    let safe_alias = sanitize_filename_component(alias);
    if safe_alias.is_empty() {
        format!("{safe_id}.mp4")
    } else {
        format!("{safe_alias}_{safe_id}.mp4")
    }
}

/// Authoritative persisted paired-device entry shared by `LumaHost` and `DeviceStore`.
#[cfg(feature = "host")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersistedPairedDevice {
    pub device_id: String,
    pub peer_endpoint_id: String,
    pub alias: String,
    pub saved_selection: Option<MediaSelection>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub mirror_vertical: bool,
    pub active_preset: String,
    pub saved_post: VideoPostParams,
}

/// Named metadata snapshot synced from desktop `DeviceStore` into `LumaHost`.
#[cfg(feature = "host")]
#[derive(Debug, Clone)]
pub struct PeerMetadataUpdate {
    pub device_id: String,
    pub alias: String,
    pub saved_selection: Option<MediaSelection>,
    pub mirror_vertical: bool,
    pub active_preset: String,
    pub saved_post: VideoPostParams,
}

/// Schema version for `state/paired_devices.json`.
/// v5: 12-digit numeric device code clean-break schema (removes `next_cam_seq` and `cam-*` slots).
#[cfg(feature = "host")]
pub const PAIRED_STORE_SCHEMA_VERSION: u32 = 5;

/// Single authoritative persisted paired-device store (`state/paired_devices.json`).
#[cfg(feature = "host")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersistedPairedStore {
    pub schema_version: u32,
    pub devices: Vec<PersistedPairedDevice>,
}

#[cfg(feature = "host")]
impl Default for PersistedPairedStore {
    fn default() -> Self {
        Self {
            schema_version: PAIRED_STORE_SCHEMA_VERSION,
            devices: Vec::new(),
        }
    }
}

/// Startup/recovery status reported by the single authoritative `paired_devices.json` loader.
#[cfg(feature = "host")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PairedStoreAlert {
    LegacySchemaReset {
        found_version: u32,
    },
    CorruptBackedUp {
        backup_path: String,
        reason: String,
    },
    ReadLocked {
        reason: String,
    },
}

#[cfg(feature = "host")]
#[derive(Debug, Clone)]
pub enum NetHostEvent {
    BindSucceeded {
        device_id: String,
        peer_endpoint_id: String,
        alias: String,
    },
    BindFailed {
        reason: String,
    },
    RelayStatusChanged {
        iroh_relay_online: bool,
        udp_relay_connected: bool,
        udp_relay_rtt_ms: Option<u32>,
    },
    DeviceConnected {
        device_id: String,
        alias: String,
        path_kind: LinkPathKind,
        srtt_us: u64,
    },
    DeviceDisconnected {
        device_id: String,
    },
    CapabilitiesUpdated {
        device_id: String,
        capabilities: DeviceCapabilities,
    },
    TelemetryUpdated {
        device_id: String,
        path_kind: LinkPathKind,
        srtt_us: u64,
        telemetry: PeerTelemetry,
    },
    SessionWriteAdvanced {
        session_id: String,
        epoch: u32,
        device_id: String,
        progress: TrackDrainProgress,
    },
    ExclusiveDrainUpdated {
        device_id: String,
        epoch: u32,
        active: bool,
        deadline_mono_ms: Option<u64>,
    },
    StorageFull {
        device_id: String,
        alias: String,
        epoch: u32,
    },
    HostStorageError {
        session_id: String,
        epoch: u32,
        reason: String,
    },
    PairedStoreAlert(PairedStoreAlert),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochSpoolSummary {
    pub epoch: u32,
    pub total_frames: Option<u32>,
}

/// Control plane messages sent from mobile client to desktop host over `PRIO_CONTROL` uni stream.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ClientMsg {
    BindResponse {
        request_id: u64,
        accepted: bool,
        reason: String,
    },
    Hello {
        device_code: String,
        spooled_epochs: Vec<EpochSpoolSummary>,
    },
    Capabilities(DeviceCapabilities),
    TrackEnded {
        epoch: u32,
        total_frames: u32,
        stop_reason: TrackStopReason,
    },
    Telemetry(PeerTelemetry),
    Heartbeat,
    LanPresence {
        device_code: String,
    },
}

/// Control plane messages sent from desktop host to mobile client over `PRIO_CONTROL` uni stream.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum HostMsg {
    BindRequest {
        request_id: u64,
        host_name: String,
        device_code: String,
        policy: TransportPolicy,
    },
    HelloAck {
        host_utc_us: i64,
        policy: TransportPolicy,
    },
    SetCaptureState {
        hw_mode: u8,
        epoch: u32,
    },
    ApplyMediaSelection(MediaSelection),
    RebalanceExposure {
        target_exposure_time_ns: i64,
    },
    TriggerPointFocus {
        norm_x_x10000: u16,
        norm_y_x10000: u16,
    },
    KeyframeRequest,
    ArchiveWatermark {
        epoch: u32,
        contiguous_frames: u32,
        complete: bool,
    },
    ArchiveDrained {
        epoch: u32,
    },
    UpdateTransportPolicy(TransportPolicy),
    Heartbeat,
    Unpair,
}

const MAX_CTRL_FRAME_LEN: usize = 4 * 1024 * 1024;
/// Upper bound on any unauthenticated control frame accepted prior to peer verification.
pub const MAX_PREAUTH_CTRL_FRAME_LEN: usize = 64 * 1024;
const CTRL_FRAME_INIT_CAP: usize = 16 * 1024;

pub fn encode_ctrl_msg<T: Serialize>(msg: &T) -> Result<Vec<u8>, String> {
    let payload = postcard::to_stdvec(msg).map_err(|e| format!("postcard encode: {e}"))?;
    let len = u32::try_from(payload.len()).map_err(|_| "control frame exceeds u32".to_string())?;
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&payload);
    Ok(out)
}

pub async fn write_ctrl_msg<W, T>(writer: &mut W, msg: &T) -> Result<(), String>
where
    W: tokio::io::AsyncWrite + Unpin,
    T: Serialize,
{
    use tokio::io::AsyncWriteExt;
    let bytes = encode_ctrl_msg(msg)?;
    writer
        .write_all(&bytes)
        .await
        .map_err(|e| format!("ctrl write: {e}"))
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CtrlFrameError {
    #[error("{0}")]
    Io(String),
    #[error("{0}")]
    WireFormat(String),
}

impl CtrlFrameError {
    #[inline]
    #[must_use]
    pub const fn is_wire_format(&self) -> bool {
        matches!(self, Self::WireFormat(_))
    }
}

pub async fn read_ctrl_msg_bounded<R, T>(
    reader: &mut R,
    max_len: usize,
) -> Result<Option<T>, CtrlFrameError>
where
    R: tokio::io::AsyncRead + Unpin,
    T: DeserializeOwned,
{
    use tokio::io::AsyncReadExt;
    let mut header = [0u8; 4];
    match reader.read(&mut header[..1]).await {
        Ok(0) => return Ok(None),
        Ok(_) => {}
        Err(e) => return Err(CtrlFrameError::Io(format!("ctrl read header: {e}"))),
    }
    match reader.read_exact(&mut header[1..]).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
            return Err(CtrlFrameError::WireFormat(
                "truncated ctrl length header".to_string(),
            ));
        }
        Err(e) => return Err(CtrlFrameError::Io(format!("ctrl read header: {e}"))),
    }
    let limit = max_len.min(MAX_CTRL_FRAME_LEN);
    let len = u32::from_le_bytes(header) as usize;
    if len == 0 || len > limit {
        return Err(CtrlFrameError::WireFormat(format!(
            "invalid ctrl payload length: {len} (max {limit})"
        )));
    }
    // Read incrementally via `take` so an unauthenticated 4-byte length prefix cannot
    // trigger an upfront multi-megabyte allocation before payload bytes arrive.
    let mut payload = Vec::with_capacity(len.min(CTRL_FRAME_INIT_CAP));
    reader
        .take(len as u64)
        .read_to_end(&mut payload)
        .await
        .map_err(|e| CtrlFrameError::Io(format!("ctrl read payload: {e}")))?;
    if payload.len() != len {
        return Err(CtrlFrameError::Io(format!(
            "ctrl read payload: unexpected eof (got {} of {len} bytes)",
            payload.len()
        )));
    }
    let (msg, rest) = postcard::take_from_bytes::<T>(&payload)
        .map_err(|e| CtrlFrameError::WireFormat(format!("ctrl decode: {e}")))?;
    if !rest.is_empty() {
        return Err(CtrlFrameError::WireFormat(format!(
            "trailing {} bytes in ctrl frame",
            rest.len()
        )));
    }
    Ok(Some(msg))
}

pub async fn read_ctrl_msg<R, T>(reader: &mut R) -> Result<Option<T>, CtrlFrameError>
where
    R: tokio::io::AsyncRead + Unpin,
    T: DeserializeOwned,
{
    read_ctrl_msg_bounded(reader, MAX_CTRL_FRAME_LEN).await
}

/// Checks if Annex-B bytes already contain both SPS (NAL type 33) and PPS (NAL type 34)
/// before the first VCL slice NALU (types 0..=31). Short-circuits in `< 128 B` on keyframes.
#[inline]
pub fn annexb_has_parameter_sets(annexb: &[u8]) -> bool {
    let mut i = 0usize;
    let len = annexb.len();
    let mut has_sps = false;
    let mut has_pps = false;
    while i + 3 < len {
        let sc_len = if annexb[i] == 0 && annexb[i + 1] == 0 {
            if annexb[i + 2] == 1 {
                3
            } else if i + 4 < len && annexb[i + 2] == 0 && annexb[i + 3] == 1 {
                4
            } else {
                i += 1;
                continue;
            }
        } else {
            i += 1;
            continue;
        };
        let hdr_pos = i + sc_len;
        if hdr_pos >= len {
            break;
        }
        let nal_type = (annexb[hdr_pos] >> 1) & 0x3f;
        match nal_type {
            33 => {
                has_sps = true;
                if has_pps {
                    return true;
                }
            }
            34 => {
                has_pps = true;
                if has_sps {
                    return true;
                }
            }
            0..=31 => break,
            _ => {}
        }
        i = hdr_pos + 1;
    }
    has_sps && has_pps
}

/// Pre-validated scan summary of an `hvcC` / `hvc1` length-prefixed access unit.
#[derive(Debug, Clone, Copy)]
pub struct ValidatedHvcc {
    pub nalu_count: usize,
    pub total_nal_bytes: usize,
    pub has_sps_pps: bool,
}

/// Validates length-prefixed HEVC (`hvcC` / `hvc1`) NAL boundaries and reports exact Annex-B sizing.
pub fn validate_hvcc(hvcc_data: &[u8], nal_len_size: u8) -> Result<ValidatedHvcc, String> {
    if !(1..=4).contains(&nal_len_size) {
        return Err(format!("invalid nal_len_size: {nal_len_size}"));
    }
    let len_bytes = nal_len_size as usize;
    let mut offset = 0usize;
    let mut nalu_count = 0usize;
    let mut total_nal_bytes = 0usize;
    let mut has_sps = false;
    let mut has_pps = false;

    while offset < hvcc_data.len() {
        if offset + len_bytes > hvcc_data.len() {
            return Err("truncated hvcc NAL length".to_string());
        }
        let mut nal_len = 0usize;
        for &b in &hvcc_data[offset..offset + len_bytes] {
            nal_len = (nal_len << 8) | (b as usize);
        }
        offset += len_bytes;
        if nal_len > hvcc_data.len() - offset {
            return Err("truncated hvcc NAL payload".to_string());
        }
        if nal_len > 0 {
            nalu_count += 1;
            total_nal_bytes += nal_len;
            let nal_type = (hvcc_data[offset] >> 1) & 0x3f;
            if nal_type == 33 {
                has_sps = true;
            } else if nal_type == 34 {
                has_pps = true;
            }
        }
        offset += nal_len;
    }

    Ok(ValidatedHvcc {
        nalu_count,
        total_nal_bytes,
        has_sps_pps: has_sps && has_pps,
    })
}

/// Single-pass zero-slack converter from length-prefixed HEVC (`hvcC` / `hvc1`) directly into [`Bytes`].
pub fn hvcc_to_annexb_bytes(
    hvcc_data: &[u8],
    nal_len_size: u8,
    annexb_csd: &[u8],
    is_keyframe: bool,
) -> Result<Bytes, String> {
    let info = validate_hvcc(hvcc_data, nal_len_size)?;
    let len_bytes = nal_len_size as usize;
    let prepend_csd = is_keyframe && !annexb_csd.is_empty() && !info.has_sps_pps;
    let csd_len = if prepend_csd { annexb_csd.len() } else { 0 };
    let mut out = bytes::BytesMut::with_capacity(csd_len + info.total_nal_bytes + info.nalu_count * 4);
    if prepend_csd {
        out.extend_from_slice(annexb_csd);
    }

    let mut offset = 0usize;
    while offset < hvcc_data.len() {
        let mut nal_len = 0usize;
        for &b in &hvcc_data[offset..offset + len_bytes] {
            nal_len = (nal_len << 8) | (b as usize);
        }
        offset += len_bytes;
        if nal_len > 0 {
            out.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
            out.extend_from_slice(&hvcc_data[offset..offset + nal_len]);
        }
        offset += nal_len;
    }
    Ok(out.freeze())
}

/// Single-pass converter from length-prefixed HEVC (`hvcC` / `hvc1`) to Annex-B (`0x00000001` start codes).
pub fn hvcc_to_annexb(
    hvcc_data: &[u8],
    nal_len_size: u8,
    annexb_csd: &[u8],
    is_keyframe: bool,
) -> Result<Vec<u8>, String> {
    hvcc_to_annexb_bytes(hvcc_data, nal_len_size, annexb_csd, is_keyframe).map( Vec::from )
}

/// Extracted HEVC parameter sets (raw NAL units without start codes).
#[cfg(feature = "host")]
#[derive(Debug, Clone, Default)]
pub struct HevcParameterSets {
    pub vps: Vec<Vec<u8>>,
    pub sps: Vec<Vec<u8>>,
    pub pps: Vec<Vec<u8>>,
}

/// Converts an Annex-B frame into ISO/IEC 14496-15 compliant MP4 `hvc1` 4-byte big-endian
/// length-prefixed sample bytes inside caller-provided reusable buffer `out`, extracting
/// VPS/SPS/PPS NALUs and stripping them out of the `hvc1` sample payload.
#[cfg(feature = "host")]
pub fn annexb_to_hvc1_sample_into(annexb: &[u8], out: &mut Vec<u8>) -> HevcParameterSets {
    out.clear();
    out.reserve(annexb.len());
    let mut cursor = Cursor::new(annexb);
    let mut ps = HevcParameterSets::default();
    while let Ok(nalu) = kodecs_h265::Nalu::next(&mut cursor, annexb.len()) {
        let raw = nalu.as_ref();
        match nalu.header.type_ {
            kodecs_h265::NaluType::Vps => {
                ps.vps.push(raw.to_vec());
                continue;
            }
            kodecs_h265::NaluType::Sps => {
                ps.sps.push(raw.to_vec());
                continue;
            }
            kodecs_h265::NaluType::Pps => {
                ps.pps.push(raw.to_vec());
                continue;
            }
            _ => {}
        }
        let len = raw.len() as u32;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(raw);
    }
    ps
}

/// Zero-allocation Annex-B to ISO/IEC 14496-15 compliant MP4 `hvc1` 4-byte big-endian
/// length-prefixed sample converter stripping out-of-band VPS/SPS/PPS NALUs.
#[cfg(feature = "host")]
pub fn annexb_to_hvc1_sample_no_ps_into(annexb: &[u8], out: &mut Vec<u8>) {
    out.clear();
    out.reserve(annexb.len());
    let mut cursor = Cursor::new(annexb);
    while let Ok(nalu) = kodecs_h265::Nalu::next(&mut cursor, annexb.len()) {
        if matches!(
            nalu.header.type_,
            kodecs_h265::NaluType::Vps | kodecs_h265::NaluType::Sps | kodecs_h265::NaluType::Pps
        ) {
            continue;
        }
        let raw = nalu.as_ref();
        let len = raw.len() as u32;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(raw);
    }
}

#[cfg(test)]
mod ctrl_framing_tests {
    use super::*;

    #[tokio::test]
    async fn read_ctrl_msg_distinguishes_clean_eof_from_truncated_length_header() {
        let mut empty: &[u8] = &[];
        assert!(
            read_ctrl_msg::<_, HostMsg>(&mut empty)
                .await
                .expect("clean EOF must return Ok(None)")
                .is_none()
        );

        for partial_len in 1..=3 {
            let mut partial: &[u8] = &[0x04, 0x00, 0x00][..partial_len];
            let err = read_ctrl_msg::<_, HostMsg>(&mut partial)
                .await
                .expect_err("truncated 1..=3 byte header must fail as WireFormat");
            assert!(
                matches!(err, CtrlFrameError::WireFormat(_)),
                "expected WireFormat for {partial_len}B header, got {err:?}"
            );
        }
    }

    #[tokio::test]
    async fn read_ctrl_msg_bounded_enforces_limit_and_incremental_eof() {
        let msg = HostMsg::KeyframeRequest;
        let wire = encode_ctrl_msg(&msg).expect("encode");
        let payload_len = wire.len() - 4;

        // Back-to-back messages must both decode cleanly without `take` over-reading.
        let mut two = Vec::with_capacity(wire.len() * 2);
        two.extend_from_slice(&wire);
        two.extend_from_slice(&wire);
        let mut cur = two.as_slice();
        assert!(matches!(
            read_ctrl_msg_bounded::<_, HostMsg>(&mut cur, 64)
                .await
                .expect("first"),
            Some(HostMsg::KeyframeRequest)
        ));
        assert!(matches!(
            read_ctrl_msg_bounded::<_, HostMsg>(&mut cur, 64)
                .await
                .expect("second"),
            Some(HostMsg::KeyframeRequest)
        ));
        assert!(
            read_ctrl_msg_bounded::<_, HostMsg>(&mut cur, 64)
                .await
                .expect("eof")
                .is_none()
        );

        // Length exceeding `max_len` fails immediately with WireFormat.
        let mut too_big = wire.as_slice();
        let err = read_ctrl_msg_bounded::<_, HostMsg>(&mut too_big, payload_len - 1)
            .await
            .expect_err("payload > max_len must fail");
        assert!(matches!(err, CtrlFrameError::WireFormat(_)));

        // Claiming 4 MiB with only 4 truncated bytes fails with Io(EOF) without 4 MiB pre-alloc.
        let mut truncated = (MAX_CTRL_FRAME_LEN as u32).to_le_bytes().to_vec();
        truncated.extend_from_slice(&[1, 2, 3, 4]);
        let mut trunc_cur = truncated.as_slice();
        let err = read_ctrl_msg_bounded::<_, HostMsg>(&mut trunc_cur, MAX_CTRL_FRAME_LEN)
            .await
            .expect_err("truncated payload must fail");
        assert!(matches!(err, CtrlFrameError::Io(_)));
    }

    #[test]
    fn solve_matched_exposure_params_covers_all_inflection_points_and_edge_cases() {
        // 1. Bright light (< min_iso): locks min_iso and shortens shutter below target.
        let bright = solve_matched_exposure_params(
            1_000_000.0,
            100.0,
            4_000_000,
            100_000,
            33_333_333,
            50.0,
            3200.0,
            3200.0,
            ExposureAntibanding::Hz50,
        );
        assert_eq!(bright.exposure_time_ns, 2_000_000);
        assert!((bright.iso - 50.0).abs() < 0.01);

        // Extremely bright light clamps shutter at min_exposure_ns.
        let ultra_bright = solve_matched_exposure_params(
            10_000.0,
            50.0,
            4_000_000,
            100_000,
            33_333_333,
            50.0,
            3200.0,
            3200.0,
            ExposureAntibanding::Hz50,
        );
        assert_eq!(ultra_bright.exposure_time_ns, 100_000);
        assert!((ultra_bright.iso - 50.0).abs() < 0.01);

        // 2. Ultra-fast target <= 2.0ms hard floor holds exact shutter even at high ISO.
        let floor_1ms = solve_matched_exposure_params(
            2_000_000.0,
            1000.0,
            1_000_000,
            100_000,
            33_333_333,
            50.0,
            3200.0,
            3200.0,
            ExposureAntibanding::Hz50,
        );
        assert_eq!(floor_1ms.exposure_time_ns, 1_000_000);
        assert!((floor_1ms.iso - 2000.0).abs() < 0.01);

        let floor_2ms = solve_matched_exposure_params(
            10_000_000.0,
            1000.0,
            2_000_000,
            100_000,
            33_333_333,
            50.0,
            6400.0,
            3200.0,
            ExposureAntibanding::Hz50,
        );
        assert_eq!(floor_2ms.exposure_time_ns, 2_000_000);
        assert!((floor_2ms.iso - 5000.0).abs() < 0.5);

        // 3. <= 4.2ms knee: min(2000, analog_max_iso * 0.625).
        // With analog_max_iso = 6400 -> knee capped at 2000.
        let within_knee = solve_matched_exposure_params(
            4_200_000.0,
            1900.0,
            4_200_000,
            100_000,
            33_333_333,
            50.0,
            12800.0,
            6400.0,
            ExposureAntibanding::Hz50,
        );
        assert_eq!(within_knee.exposure_time_ns, 4_200_000);
        assert!((within_knee.iso - 1900.0).abs() < 0.5);

        // With analog_max_iso = 1600 -> knee = 1600 * 0.625 = 1000.
        // raw_iso = 1200 > 1000 must leave short-shutter knee and snap to 50Hz 10ms cycle.
        let scaled_knee_exceeded = solve_matched_exposure_params(
            4_000_000.0,
            1200.0,
            4_000_000,
            100_000,
            33_333_333,
            50.0,
            3200.0,
            1600.0,
            ExposureAntibanding::Hz50,
        );
        assert_eq!(scaled_knee_exceeded.exposure_time_ns, 10_000_000);
        assert!((scaled_knee_exceeded.iso - 480.0).abs() < 0.5);

        // 4. DC (Off) smooth relaxation at cycle1_iso_cap = min(4800, analog_max_iso).
        let dc_3200 = solve_matched_exposure_params(
            10_000_000.0,
            3000.0,
            3_333_333,
            100_000,
            33_333_333,
            50.0,
            3200.0,
            3200.0,
            ExposureAntibanding::Off,
        );
        assert_eq!(dc_3200.exposure_time_ns, 9_375_000);
        assert!((dc_3200.iso - 3200.0).abs() < 0.5);

        let dc_analog_cap = solve_matched_exposure_params(
            10_000_000.0,
            4800.0,
            3_333_333,
            100_000,
            33_333_333,
            50.0,
            12800.0,
            6400.0,
            ExposureAntibanding::Off,
        );
        assert_eq!(dc_analog_cap.exposure_time_ns, 10_000_000);
        assert!((dc_analog_cap.iso - 4800.0).abs() < 0.5);

        // 5. 50Hz cycles: [10ms, 20ms, 30ms], cycle1 cap 4800, later cycles analog_max, then max_iso, then relax.
        let hz50_c1 = solve_matched_exposure_params(
            5_000_000.0,
            3000.0,
            3_333_333,
            100_000,
            33_333_333,
            50.0,
            12800.0,
            6400.0,
            ExposureAntibanding::Hz50,
        );
        assert_eq!(hz50_c1.exposure_time_ns, 10_000_000);
        assert!((hz50_c1.iso - 1500.0).abs() < 0.5);

        // iso at 10ms = 6000 > 4800 -> steps to 20ms at ISO 3000 (<= analog_max 6400).
        let hz50_c2 = solve_matched_exposure_params(
            10_000_000.0,
            6000.0,
            3_333_333,
            100_000,
            33_333_333,
            50.0,
            12800.0,
            6400.0,
            ExposureAntibanding::Hz50,
        );
        assert_eq!(hz50_c2.exposure_time_ns, 20_000_000);
        assert!((hz50_c2.iso - 3000.0).abs() < 0.5);

        // iso at 20ms = 7500 > analog_max 6400 -> steps to 30ms at ISO 5000 (<= analog_max 6400).
        let hz50_c3_analog = solve_matched_exposure_params(
            15_000_000.0,
            10_000.0,
            3_333_333,
            100_000,
            33_333_333,
            50.0,
            12800.0,
            6400.0,
            ExposureAntibanding::Hz50,
        );
        assert_eq!(hz50_c3_analog.exposure_time_ns, 30_000_000);
        assert!((hz50_c3_analog.iso - 5000.0).abs() < 0.5);

        // iso at 30ms = 9000 in (analog_max 6400, max_iso 12800] -> holds 30ms using digital boost before relaxing shutter.
        let hz50_c3_digital = solve_matched_exposure_params(
            30_000_000.0,
            9_000.0,
            3_333_333,
            100_000,
            33_333_333,
            50.0,
            12800.0,
            6400.0,
            ExposureAntibanding::Hz50,
        );
        assert_eq!(hz50_c3_digital.exposure_time_ns, 30_000_000);
        assert!((hz50_c3_digital.iso - 9000.0).abs() < 0.5);

        // Darker still: exceeds max_iso even at 30ms -> relaxes shutter toward max_exposure_ns.
        let hz50_dark = solve_matched_exposure_params(
            20_000_000.0,
            10_000.0,
            3_333_333,
            100_000,
            33_333_333,
            50.0,
            3200.0,
            3200.0,
            ExposureAntibanding::Hz50,
        );
        assert_eq!(hz50_dark.exposure_time_ns, 33_333_333);
        assert!((hz50_dark.iso - 3200.0).abs() < 0.01);

        // Single-cycle ceiling (e.g. 60fps max_exposure=16.6ms under 50Hz): uses analog_max then max_iso on 10ms before relaxing.
        let hz50_single_cycle = solve_matched_exposure_params(
            10_000_000.0,
            5_500.0,
            3_333_333,
            100_000,
            16_666_667,
            50.0,
            12800.0,
            6400.0,
            ExposureAntibanding::Hz50,
        );
        assert_eq!(hz50_single_cycle.exposure_time_ns, 10_000_000);
        assert!((hz50_single_cycle.iso - 5500.0).abs() < 0.5);

        // 6. 60Hz exact cycles: [8_333_333, 16_666_667, 25_000_000, 33_333_333].
        let hz60_c1 = solve_matched_exposure_params(
            5_000_000.0,
            3000.0,
            3_333_333,
            100_000,
            33_333_333,
            50.0,
            6400.0,
            6400.0,
            ExposureAntibanding::Hz60,
        );
        assert_eq!(hz60_c1.exposure_time_ns, 8_333_333);
        assert!((hz60_c1.iso - 1800.0).abs() < 1.0);

        let hz60_c2 = solve_matched_exposure_params(
            10_000_000.0,
            5000.0,
            3_333_333,
            100_000,
            33_333_333,
            50.0,
            6400.0,
            6400.0,
            ExposureAntibanding::Hz60,
        );
        assert_eq!(hz60_c2.exposure_time_ns, 16_666_667);
        assert!((hz60_c2.iso - 3000.0).abs() < 1.0);

        let hz60_c3 = solve_matched_exposure_params(
            20_000_000.0,
            6000.0,
            3_333_333,
            100_000,
            33_333_333,
            50.0,
            12800.0,
            6400.0,
            ExposureAntibanding::Hz60,
        );
        assert_eq!(hz60_c3.exposure_time_ns, 25_000_000);
        assert!((hz60_c3.iso - 4800.0).abs() < 1.0);

        let hz60_c4 = solve_matched_exposure_params(
            30_000_000.0,
            6000.0,
            3_333_333,
            100_000,
            33_333_333,
            50.0,
            12800.0,
            6400.0,
            ExposureAntibanding::Hz60,
        );
        assert_eq!(hz60_c4.exposure_time_ns, 33_333_333);
        assert!((hz60_c4.iso - 5400.0).abs() < 1.0);

        // 7. No cycle fits (e.g. 120fps max_exposure=8.3ms under 50Hz): relaxes shutter via analog_max first, then boosts ISO.
        let high_fps_fallback = solve_matched_exposure_params(
            8_000_000.0,
            4000.0,
            3_333_333,
            100_000,
            8_333_333,
            50.0,
            12800.0,
            6400.0,
            ExposureAntibanding::Hz50,
        );
        assert_eq!(high_fps_fallback.exposure_time_ns, 5_000_000);
        assert!((high_fps_fallback.iso - 6400.0).abs() < 1.0);

        // 8. NaN / Inf / zero / negative / inverted-bound safety.
        for &(ae_exp, ae_iso, target, min_e, max_e, min_i, max_i, analog_i) in &[
            (f64::NAN, f64::INFINITY, 3_333_333, 0, 33_333_333, f32::NAN, f32::INFINITY, f32::NAN),
            (0.0, 0.0, 0, 0, 0, 0.0, 0.0, 0.0),
            (-100.0, -50.0, -1, 10_000_000, 1_000_000, 800.0, 100.0, 99999.0),
            (1e300, 1e300, 3_333_333, 100_000, 33_333_333, 50.0, 3200.0, f32::NEG_INFINITY),
            (f64::NEG_INFINITY, f64::NAN, 5_000_000, 100_000, 33_333_333, -10.0, f32::NAN, 10.0),
        ] {
            for ab in [
                ExposureAntibanding::Off,
                ExposureAntibanding::Hz50,
                ExposureAntibanding::Hz60,
            ] {
                let res = solve_matched_exposure_params(
                    ae_exp, ae_iso, target, min_e, max_e, min_i, max_i, analog_i, ab,
                );
                let lo = min_e.max(1);
                let hi = max_e.max(lo);
                assert!(
                    (lo..=hi).contains(&res.exposure_time_ns),
                    "out-of-bounds shutter {res:?}"
                );
                assert!(res.iso.is_finite() && res.iso >= 1.0, "non-finite iso {res:?}");
            }
        }
    }

    #[test]
    fn select_default_record_and_live_profile_index_prefers_near_1080p_4_3() {
        assert_eq!(select_default_record_profile_index(Vec::new()), None);
        assert_eq!(select_default_live_profile_index(Vec::new()), None);

        let mk = |id: &str, w: i32, h: i32, fps: i32, hs: bool, ff: bool| MediaProfile {
            profile_id: id.to_string(),
            width: w,
            height: h,
            frames_per_second: fps,
            bitrate_bps: compute_default_bitrate_bps(MODE_RECORD, w, h, fps),
            lens_id: "0".to_string(),
            constrained_high_speed: hs,
            is_full_frame: ff,
        };
        let profiles = vec![
            mk("hs_1920x1080_240", 1920, 1080, 240, true, false),
            mk("reg_4032x3024_60", 4032, 3024, 60, false, true),
            mk("hs_1440x1080_120", 1440, 1080, 120, true, true),
            mk("reg_1440x1080_60", 1440, 1080, 60, false, true),
            mk("reg_1440x1080_30", 1440, 1080, 30, false, true),
            mk("reg_1920x1080_60", 1920, 1080, 60, false, false),
        ];

        assert_eq!(select_default_record_profile_index(profiles.clone()), Some(2));
        assert_eq!(select_default_live_profile_index(profiles), Some(3));

        // Exact ties prefer first occurrence; regular session beats constrained_high_speed at same fps.
        let tie_profiles = vec![
            mk("hs_1440x1080_60", 1440, 1080, 60, true, true),
            mk("reg_1440x1080_60_first", 1440, 1080, 60, false, true),
            mk("reg_1440x1080_60_second", 1440, 1080, 60, false, true),
        ];
        assert_eq!(select_default_record_profile_index(tie_profiles.clone()), Some(1));
        assert_eq!(select_default_live_profile_index(tie_profiles), Some(1));
    }

    #[test]
    fn hvcc_to_annexb_handles_length_prefixes_and_rejects_malformed_bounds() {
        let csd = [
            0, 0, 0, 1, 0x40, 0x01, // VPS
            0, 0, 0, 1, 0x42, 0x01, // SPS
            0, 0, 0, 1, 0x44, 0x01, // PPS
        ];
        let idr = [0x26u8, 0x01, 0xAA, 0xBB];
        let trail = [0x02u8, 0x11, 0x22];
        let large_nal = vec![0x02u8; 300]; // > 255 bytes exercises multi-byte big-endian length

        // 1-byte NALU length prefix (keyframe prepends CSD; non-keyframe omits CSD).
        let mut hvcc1 = vec![idr.len() as u8];
        hvcc1.extend_from_slice(&idr);
        hvcc1.push(trail.len() as u8);
        hvcc1.extend_from_slice(&trail);
        let annexb1_kf = hvcc_to_annexb(&hvcc1, 1, &csd, true).expect("1-byte keyframe");
        let mut expected1_kf = csd.to_vec();
        expected1_kf.extend_from_slice(&[0, 0, 0, 1]);
        expected1_kf.extend_from_slice(&idr);
        expected1_kf.extend_from_slice(&[0, 0, 0, 1]);
        expected1_kf.extend_from_slice(&trail);
        assert_eq!(annexb1_kf, expected1_kf);
        assert_eq!(
            hvcc_to_annexb_bytes(&hvcc1, 1, &csd, true).unwrap().as_ref(),
            expected1_kf.as_slice()
        );
        let annexb1_non_kf = hvcc_to_annexb(&hvcc1, 1, &csd, false).expect("1-byte non-keyframe");
        assert_eq!(annexb1_non_kf, expected1_kf[csd.len()..]);

        // 2-byte NALU length prefix (> 255B NAL + zero-length NAL entry skipped cleanly).
        let mut hvcc2 = Vec::new();
        hvcc2.extend_from_slice(&0u16.to_be_bytes());
        hvcc2.extend_from_slice(&(large_nal.len() as u16).to_be_bytes());
        hvcc2.extend_from_slice(&large_nal);
        let annexb2 = hvcc_to_annexb(&hvcc2, 2, &csd, false).expect("2-byte length prefix");
        assert_eq!(annexb2.len(), 4 + large_nal.len());
        assert_eq!(&annexb2[..4], &[0, 0, 0, 1]);
        assert_eq!(&annexb2[4..], large_nal.as_slice());

        // 4-byte NALU length prefix with inline VPS/SPS/PPS must NOT duplicate CSD on keyframe.
        let mut hvcc4 = Vec::new();
        for nal in [
            &[0x40u8, 0x01][..],
            &[0x42u8, 0x01][..],
            &[0x44u8, 0x01][..],
            &idr[..],
        ] {
            hvcc4.extend_from_slice(&(nal.len() as u32).to_be_bytes());
            hvcc4.extend_from_slice(nal);
        }
        let annexb4 = hvcc_to_annexb(&hvcc4, 4, &csd, true).expect("4-byte inline csd");
        assert_eq!(annexb4.windows(csd.len()).filter(|w| *w == csd).count(), 1);
        assert!(annexb4.ends_with(&[0, 0, 0, 1, 0x26, 0x01, 0xAA, 0xBB]));

        // Empty payload produces empty output for valid length sizes.
        assert!(hvcc_to_annexb(&[], 4, &[], false).expect("empty").is_empty());

        // Invalid `nal_len_size` values must fail cleanly.
        for bad_size in [0u8, 5, u8::MAX] {
            assert!(
                hvcc_to_annexb(&hvcc1, bad_size, &[], false).is_err(),
                "nal_len_size={bad_size} must fail"
            );
        }

        // Malformed / out-of-bounds lengths and truncated length headers must fail cleanly.
        for (payload, len_size) in [
            (&[0xFF, 0x01, 0x02][..], 1u8),
            (&[0x00][..], 2u8),
            (&[0x01, 0x00, 0xAA, 0xBB][..], 2u8),
            (&[0x00, 0x00][..], 4u8),
            (&[0x00, 0x01, 0x00, 0x00, 0xAA][..], 4u8),
            (&[0xFF, 0xFF, 0xFF, 0xFF, 0x01][..], 4u8),
        ] {
            assert!(
                hvcc_to_annexb(payload, len_size, &[], false).is_err(),
                "malformed len_size={len_size} payload={payload:?} must fail"
            );
        }
    }
}
