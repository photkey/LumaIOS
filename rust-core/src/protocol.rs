use std::borrow::Cow;
use std::io::Cursor;
use std::path::Path;
use std::sync::atomic::AtomicBool;

use bytes::Bytes;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

/// Cross-platform ALPNs, MoQ handshake budget, and DNS-SD service name.
pub const ALPN_CTRL: &[u8] = b"luma/ctrl/v1";
pub const ALPN_MOQ: &[u8] = b"moq-lite-07";
pub const MOQ_HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
pub const LUMA_MDNS_SERVICE_NAME: &str = "luma1";

/// Returns the `moq-net` version set naming `moq-lite-07` alone so QUIC ALPN skips
/// the 1-RTT bidirectional SETUP version negotiation stream and tokens stay out of URLs.
#[must_use]
pub fn moq_versions() -> moq_net::Versions {
    moq_net::Version::ALL
        .iter()
        .filter(|v| v.alpn().as_bytes() == ALPN_MOQ)
        .copied()
        .collect::<Vec<_>>()
        .into()
}

/// Derives a deterministic non-zero 53-bit `moq_net::NodeId` from an authenticated `iroh::EndpointId`,
/// attributing routes across reconnects and concurrent direct/relay links to the same peer identity.
#[must_use]
pub fn peer_node_id(id: &iroh::EndpointId) -> moq_net::NodeId {
    let bytes: [u8; 8] = id.as_bytes()[..8]
        .try_into()
        .expect("EndpointId is 32 bytes");
    let value = u64::from_le_bytes(bytes) & ((1u64 << 53) - 1);
    moq_net::NodeId::new(value.max(1)).expect("at least 1")
}

/// Monotonic process-wide connection generation counter replacing `Connection::stable_id()`,
/// preventing heap pointer address reuse races when tracking active control/MoQ sessions.
#[inline]
pub fn next_conn_gen() -> u64 {
    static NEXT_CONN_GEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    NEXT_CONN_GEN.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

/// Mobile hardware capture modes (wire & UniFFI u8 encoding).
pub const MODE_STANDBY: u8 = 0;
pub const MODE_LIVE: u8 = 1;
pub const MODE_RECORD: u8 = 2;

/// Frame flag bits.
pub const FLAG_KEYFRAME: u32 = 1 << 0;
pub const FLAG_MIRROR_H: u32 = 1 << 1;
/// 4-bit `ColorSpec` packed into `Lmf1Header.flags` bits `2..=5`.
pub const FLAG_COLOR_SPEC_SHIFT: u8 = 2;
pub const FLAG_COLOR_SPEC_MASK: u32 = 0b0011_1100;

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
/// `Lmf1Header.flags` bits `2..=5` and written to ISO BMFF `colr` (`nclx`) boxes.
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

    #[inline]
    pub const fn to_lmf1_flags_bits(self) -> u8 {
        self.to_u8() << FLAG_COLOR_SPEC_SHIFT
    }

    #[inline]
    pub fn from_lmf1_flags(flags: u8) -> Result<Self, String> {
        Self::try_from((flags & (FLAG_COLOR_SPEC_MASK as u8)) >> FLAG_COLOR_SPEC_SHIFT)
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

/// `LMF1` wire frame header constants (24-byte plaintext header, zero trailing AEAD tag).
pub const LMF1_MAGIC: [u8; 4] = *b"LMF1";
pub const LMF1_HEADER_LEN: usize = 24;

/// Default timeout (seconds) for mobile first-time binding confirmation dialog.
pub const BIND_CONFIRM_TIMEOUT_SECS: u32 = 30;

/// Default mobile pure-RAM recording pool capacity (512 MiB; ~170s outage buffer at 1080p@240fps, 0 flash writes).
pub const DEFAULT_MOBILE_RAM_BUDGET_BYTES: u64 = 512 << 20;
/// Bounded mobile RAM pool target during `MODE_LIVE` / `MODE_STANDBY` once no recording track is draining (4 MiB).
pub const LIVE_MOBILE_RAM_BUDGET_BYTES: u64 = 4 << 20;
/// Shared Live-mode MoQ group max-age tolerance enforced identically on mobile publisher (`TrackInfo::max_age`)
/// and desktop subscriber (`Start::Live { max }`). Normal healthy links still abort older groups immediately
/// on receiving a newer GOP's IDR (`STOP_SENDING`), adding 0 ms latency while eliminating 0 ms mid-flight
/// `RESET_STREAM(Old)` cascades during transient 5G jitter.
pub const LIVE_GROUP_MAX_AGE: std::time::Duration = std::time::Duration::from_millis(1500);
/// Minimum dynamic encoder target bitrate during `MODE_LIVE` cellular congestion adaptation (350 kbps).
pub const MIN_LIVE_ABR_BITRATE_BPS: u32 = 350_000;
/// Default host RAM slab budget (2 GiB).
pub const DEFAULT_HOST_RAM_BUDGET_BYTES: usize = 2 * 1024 * 1024 * 1024;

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
pub enum MoqRouting {
    #[default]
    Auto,
    ForceRelay,
}

impl MoqRouting {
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

#[cfg_attr(feature = "mobile", derive(uniffi::Enum))]
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkPathKind {
    Disconnected = 0,
    Lan = 1,
    DirectP2p = 2,
    IrohRelay = 3,
    MoqRelay = 4,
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
            4 => Self::MoqRelay,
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
#[cfg_attr(feature = "mobile", uniffi::export)]
#[must_use]
pub fn format_link_label(network_kind: MobileNetworkKind, path_kind: LinkPathKind) -> String {
    let path_str = match path_kind {
        LinkPathKind::Lan => "LAN",
        LinkPathKind::DirectP2p => "P2P",
        LinkPathKind::IrohRelay | LinkPathKind::MoqRelay => "Relay",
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

pub const PRESET_NATIVE_CLEAR: &str = "native_clear";
pub const PRESET_SMART_ANTI_BLUR: &str = "smart_anti_blur";
pub const PRESET_BRIGHT_ROOM: &str = "bright_room";
pub const PRESET_LOW_LIGHT: &str = "low_light";
pub const PRESET_ULTRA_FAST: &str = "ultra_fast";

/// Desktop GPU real-time motion-adaptive temporal denoising, tonal curve, clarity, and poker color parameters.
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

impl Default for VideoPostParams {
    fn default() -> Self {
        Self::native_clear()
    }
}

impl VideoPostParams {
    /// Default out-of-box clarity baseline: zero secondary desktop denoise blur, neutral color,
    /// gentle highlight protection, and light noise-cored CAS clarity restoration.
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
}

impl DeviceCapabilities {
    pub fn lens_usable(&self, lens_id: &str) -> bool {
        self.live_profiles.iter().any(|p| p.lens_id == lens_id)
            && self.record_profiles.iter().any(|p| p.lens_id == lens_id)
    }
}

#[cfg_attr(feature = "mobile", derive(uniffi::Record))]
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct TelemetrySnapshot {
    pub mode: u8,
    pub epoch: u64,
    pub actual_fps_x10: u16,
    pub encoded_frames: u64,
    pub bitrate_bps: u32,
    pub ram_buffer_bytes: u64,
    pub unacked_groups: u32,
    pub srtt_us: u64,
    pub path_kind: LinkPathKind,
    pub network_kind: MobileNetworkKind,
    pub battery_percent: u8,
    pub bluetooth_audio: bool,
    pub thermal_state: ThermalState,
    pub camera_health_code: String,
}

#[cfg_attr(feature = "mobile", derive(uniffi::Record))]
#[derive(Debug, Clone)]
pub struct ClientConfig {
    pub device_model: String,
    pub os: String,
    pub os_version: String,
    pub secret_path: String,
    pub paired_host_path: String,
    pub ram_budget_bytes: u64,
    /// Custom/default `iroh-relay` HTTPS URL. Empty uses `default_iroh_relay_url()` (no relay if unset); `"disabled"` disables relays (loopback tests).
    pub iroh_relay_url: String,
    /// Bearer token for `iroh-relay`. Empty uses `default_relay_token()` when configured.
    pub iroh_relay_token: String,
    /// Primary `luma-relay` MoQ URL (`iroh://<endpoint_id>?addr=...&relay=...`). Empty uses `default_moq_relay_url()`; `"disabled"` disables relay.
    pub moq_relay_url: String,
    /// Bearer token for `luma-relay` MoQ. Empty uses `default_relay_token()` when configured.
    pub moq_relay_token: String,
}

#[cfg_attr(feature = "mobile", derive(uniffi::Record))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrackBeginParams {
    pub mode: u8,
    pub epoch: u64,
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
    ConnectionChanged {
        state: MobileConnState,
        assigned_device_id: String,
        alias: String,
        path_kind: LinkPathKind,
        srtt_us: u64,
    },
    SetCaptureState {
        hw_mode: u8,
        epoch: u64,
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
    RequestKeyframe {
        epoch: u64,
    },
    BindRequestReceived {
        request_id: u64,
        host_name: String,
        host_endpoint_id: String,
        timeout_sec: u32,
    },
    BindRequestCancelled {
        request_id: u64,
        reason: String,
    },
    Unpaired {
        reason: String,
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

/// Encodes an `iroh::EndpointId` into Luma's canonical 52-char lowercase RFC 4648 Base32 device code.
pub fn encode_device_code(id: &iroh::EndpointId) -> String {
    data_encoding::BASE32_NOPAD
        .encode(id.as_bytes())
        .to_ascii_lowercase()
}

/// Formats a full device code for compact mobile/desktop display (e.g. `abcd-efgh ... wxyz`).
#[cfg_attr(feature = "mobile", uniffi::export)]
pub fn format_device_code_short(code: String) -> String {
    let clean: String = code
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if clean.len() <= 14 {
        return clean;
    }
    format!(
        "{}-{} ... {}",
        &clean[..4],
        &clean[4..8],
        &clean[clean.len() - 4..]
    )
}

/// Parses a user-entered/pasted device code (52-char Base32 or 64-char hex, ignoring spaces/hyphens)
/// into a validated Ed25519 `iroh::EndpointId`.
pub fn parse_device_code(raw: &str) -> Result<iroh::EndpointId, String> {
    let clean: String = raw
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-' && *c != '_')
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if clean.is_empty() {
        return Err("设备码不能为空".to_string());
    }
    clean
        .parse::<iroh::EndpointId>()
        .map_err(|e| format!("无效的设备码（需 52 位 Base32 或 64 位 Hex 公钥）: {e}"))
}

#[cfg_attr(feature = "mobile", uniffi::export)]
pub fn compute_gop_frames(mode: u8, nominal_fps: u16) -> u16 {
    match mode {
        MODE_LIVE => nominal_fps.saturating_mul(2).clamp(30, 120),
        MODE_RECORD => {
            if nominal_fps >= 120 {
                60
            } else {
                ((nominal_fps as f32 * 0.5).round() as u16).max(15)
            }
        }
        _ => nominal_fps.saturating_mul(2).clamp(30, 120),
    }
}

/// Returns `true` for standard ~16:9 widescreen aspect ratios (`[1.70, 1.86]`, covering exact 16:9
/// and macroblock-aligned ~16:9 sizes such as 864x480 / 3280x1856 without any resolution whitelist).
#[cfg_attr(feature = "mobile", uniffi::export)]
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
/// within 3% tolerance (covering even/macroblock alignment while rejecting `16:9`/`3:2`/`1:1`
/// crops on a `4:3` sensor).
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
/// across all hardware-probed resolutions (360p..4K+) and frame rates (15..240fps).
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

/// Canonical ranking key for selecting a brand-new device's default `MODE_RECORD` profile:
/// 1. 100% full-sensor Open Gate (`is_full_frame == true`) strictly beats cropped (`16:9`, cropped `120/240fps`)
/// 2. Uncapped maximum pixel area (`width * height`)
/// 3. Highest available frame rate (`frames_per_second`)
/// 4. Regular full-3A/OIS session (`!constrained_high_speed`) beats constrained high-speed on ties
/// 5. Default bitrate tie-break
#[must_use]
#[inline]
pub fn record_profile_priority_key(p: &MediaProfile) -> (bool, i64, i32, bool, i32) {
    let area = (p.width.max(1) as i64) * (p.height.max(1) as i64);
    (
        p.is_full_frame,
        area,
        p.frames_per_second,
        !p.constrained_high_speed,
        p.bitrate_bps,
    )
}

/// Canonical ranking key for selecting a brand-new device's default `MODE_LIVE` profile:
/// identical Open Gate full-frame, uncapped max-resolution, max-fps policy as `MODE_RECORD`.
#[must_use]
#[inline]
pub fn live_profile_priority_key(p: &MediaProfile) -> (bool, i64, i32, bool, i32) {
    record_profile_priority_key(p)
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
        (self.flags & FLAG_KEYFRAME) != 0 || self.frame_id == self.gop_idr_frame_id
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TrackDrainProgress {
    pub received_groups: u32,
    pub expected_total_groups: Option<u32>,
    pub contiguous_frames: u32,
    pub total_received_frames: u32,
    pub last_progress_mono_ms: u64,
    pub track_finished: bool,
}

/// Canonical sanitized MP4 filename (`"{sanitized_device_id}.mp4"`) for an archived camera track.
pub fn device_mp4_filename(device_id: &str) -> String {
    let safe: String = device_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    format!("{safe}.mp4")
}

/// Authoritative persisted paired-device entry shared by `LumaHost` and `DeviceStore`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersistedPairedDevice {
    pub device_id: String,
    pub peer_endpoint_id: String,
    pub alias: String,
    pub saved_selection: Option<MediaSelection>,
    pub active_preset: String,
    pub saved_post: VideoPostParams,
}

/// Schema version for `state/paired_devices.json`.
/// v3: Clean-room v4 schema; incompatible/older schemas reset cleanly and require re-pairing.
pub const PAIRED_STORE_SCHEMA_VERSION: u32 = 3;

/// Single authoritative persisted paired-device store (`state/paired_devices.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersistedPairedStore {
    pub schema_version: u32,
    pub next_cam_seq: u64,
    pub devices: Vec<PersistedPairedDevice>,
}

impl Default for PersistedPairedStore {
    fn default() -> Self {
        Self {
            schema_version: PAIRED_STORE_SCHEMA_VERSION,
            next_cam_seq: 1,
            devices: Vec::new(),
        }
    }
}

pub trait SessionStoreReader: Send + Sync + 'static {
    fn session_id(&self) -> &str;
    fn epoch(&self) -> u64;
    fn device_ids(&self) -> Vec<String>;
    fn track_spec(&self, device_id: &str) -> Option<TrackSpec>;
    fn frame_count(&self, device_id: &str) -> usize;
    fn contiguous_write_head(&self, device_id: &str) -> Option<FrameMeta>;
    fn live_edge_head(&self, device_id: &str) -> Option<FrameMeta>;
    fn capture_bounds(&self, device_id: &str) -> Option<(i64, i64)>;
    fn by_frame_id(&self, device_id: &str, frame_id: u32) -> Option<FrameMeta>;
    fn nearest_utc(&self, device_id: &str, utc_us: i64) -> Option<FrameMeta>;
    fn at_or_before(&self, device_id: &str, utc_us: i64) -> Option<FrameMeta>;
    fn at_or_after(&self, device_id: &str, utc_us: i64) -> Option<FrameMeta>;
    fn neighbor(&self, device_id: &str, frame_id: u32, delta: i32) -> Option<FrameMeta>;
    fn timeline_pixel_columns(
        &self,
        device_id: &str,
        start_utc_us: i64,
        end_utc_us: i64,
        width_px: u16,
    ) -> Vec<TimelineColumn>;
    fn drain_progress(&self, device_id: &str) -> TrackDrainProgress;
    fn hot_ram_bytes(&self) -> usize;
    fn with_encoded_frame<R>(
        &self,
        device_id: &str,
        frame_id: u32,
        f: impl FnOnce(EncodedFramePacket<'_>) -> R,
    ) -> Result<R, String>;
    fn archive_and_hot_swap_to_mmap(
        &self,
        device_id: &str,
        session_dir: &Path,
        cancel: &AtomicBool,
    ) -> Result<(String, usize), String>;
}

#[derive(Debug, Clone)]
pub enum NetHostEvent {
    BindSucceeded {
        device_id: String,
        peer_endpoint_id: String,
        alias: String,
    },
    BindFailed {
        peer_endpoint_id: String,
        reason: String,
    },
    PeerUnpaired {
        device_id: String,
        reason: String,
    },
    RelayStatusChanged {
        iroh_relay_online: bool,
        moq_relay_connected: bool,
        moq_relay_rtt_ms: Option<u32>,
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
        telemetry: TelemetrySnapshot,
    },
    LiveFrameArrived {
        device_id: String,
        spec: TrackSpec,
        frame_id: u32,
        is_keyframe: bool,
        capture_utc_us: i64,
        annexb: Bytes,
    },
    SessionWriteAdvanced {
        session_id: String,
        epoch: u64,
        device_id: String,
        progress: TrackDrainProgress,
    },
    PairedStoreReset {
        reason: String,
    },
}

/// Mobile device identity sent during binding and connection handshakes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileIdentity {
    pub device_model: String,
    pub os: String,
    pub os_version: String,
}

/// Control plane messages sent from mobile client to desktop host.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ClientMsg {
    BindResponse {
        request_id: u64,
        accepted: bool,
        reason: String,
        identity: MobileIdentity,
    },
    Hello {
        protocol_version: u16,
        assigned_device_id: String,
        identity: MobileIdentity,
    },
    HelloAck {
        accepted: bool,
        assigned_device_id: String,
        reason: String,
    },
    Capabilities(DeviceCapabilities),
    TrackStarted {
        epoch: u64,
        spec: TrackSpec,
    },
    TrackFinish {
        epoch: u64,
        total_groups: u32,
    },
    Telemetry(TelemetrySnapshot),
    Heartbeat,
    Unpair {
        reason: String,
    },
    ClockSyncReq {
        seq: u32,
        t1_mono_us: i64,
    },
    LanPresence,
}

/// Control plane messages sent from desktop host to mobile client.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum HostMsg {
    BindRequest {
        request_id: u64,
        host_name: String,
        assigned_device_id: String,
        alias: String,
        host_utc_us: i64,
        iroh_relay_mode: IrohRelayMode,
        custom_iroh_relay_urls: Vec<String>,
        iroh_relay_token: String,
        moq_relay_url: String,
        moq_relay_token: String,
        moq_routing: MoqRouting,
    },
    Hello {
        protocol_version: u16,
        alias: String,
        host_utc_us: i64,
        iroh_relay_mode: IrohRelayMode,
        custom_iroh_relay_urls: Vec<String>,
        iroh_relay_token: String,
        moq_relay_url: String,
        moq_relay_token: String,
        moq_routing: MoqRouting,
    },
    HelloAck {
        accepted: bool,
        alias: String,
        host_utc_us: i64,
        iroh_relay_mode: IrohRelayMode,
        custom_iroh_relay_urls: Vec<String>,
        iroh_relay_token: String,
        moq_relay_url: String,
        moq_relay_token: String,
        moq_routing: MoqRouting,
    },
    SetCaptureState {
        hw_mode: u8,
        epoch: u64,
    },
    ApplyMediaSelection(MediaSelection),
    RebalanceExposure {
        target_exposure_time_ns: i64,
    },
    TriggerPointFocus {
        norm_x_x10000: u16,
        norm_y_x10000: u16,
    },
    RequestKeyframe {
        epoch: u64,
    },
    ArchiveDrained {
        epoch: u64,
    },
    UpdateTransportPolicy {
        iroh_relay_mode: IrohRelayMode,
        custom_iroh_relay_urls: Vec<String>,
        iroh_relay_token: String,
        moq_relay_url: String,
        moq_relay_token: String,
        moq_routing: MoqRouting,
    },
    Heartbeat,
    Unpair {
        reason: String,
    },
    ClockSyncResp {
        seq: u32,
        t1_mono_us: i64,
        t2_host_utc_us: i64,
        t3_host_utc_us: i64,
    },
}

const MAX_CTRL_FRAME_LEN: usize = 4 * 1024 * 1024;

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

pub async fn read_ctrl_msg<R, T>(reader: &mut R) -> Result<Option<T>, String>
where
    R: tokio::io::AsyncRead + Unpin,
    T: DeserializeOwned,
{
    use tokio::io::AsyncReadExt;
    let mut header = [0u8; 4];
    match reader.read_exact(&mut header).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(format!("ctrl read header: {e}")),
    }
    let len = u32::from_le_bytes(header) as usize;
    if len == 0 || len > MAX_CTRL_FRAME_LEN {
        return Err(format!("invalid ctrl payload length: {len}"));
    }
    let mut payload = vec![0u8; len];
    reader
        .read_exact(&mut payload)
        .await
        .map_err(|e| format!("ctrl read payload: {e}"))?;
    let (msg, rest) =
        postcard::take_from_bytes::<T>(&payload).map_err(|e| format!("ctrl decode: {e}"))?;
    if !rest.is_empty() {
        return Err(format!("trailing {} bytes in ctrl frame", rest.len()));
    }
    Ok(Some(msg))
}

/// Computes the 16-lowercase-hex host namespace derived from `host_endpoint_id`'s first 8 bytes.
pub fn host_namespace(host_endpoint_id: &iroh::EndpointId) -> String {
    let bytes = host_endpoint_id.as_bytes();
    let mut host_ns = String::with_capacity(16);
    for b in &bytes[..8] {
        use std::fmt::Write as _;
        let _ = write!(&mut host_ns, "{b:02x}");
    }
    host_ns
}

/// Computes canonical MoQ namespace prefix `luma/{host_ns}` for relay scoping.
pub fn moq_namespace_prefix(host_endpoint_id: &iroh::EndpointId) -> String {
    format!("luma/{}", host_namespace(host_endpoint_id))
}

/// Computes canonical MoQ broadcast path `luma/{host_ns}/cam/{assigned_device_id}`.
pub fn moq_broadcast_path(host_endpoint_id: &iroh::EndpointId, assigned_device_id: &str) -> String {
    format!(
        "{}/cam/{assigned_device_id}",
        moq_namespace_prefix(host_endpoint_id)
    )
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

/// Single-pass converter from length-prefixed HEVC (`hvcC` / `hvc1`) to Annex-B (`0x00000001` start codes).
pub fn hvcc_to_annexb(
    hvcc_data: &[u8],
    nal_len_size: u8,
    annexb_csd: &[u8],
    is_keyframe: bool,
) -> Result<Vec<u8>, String> {
    let info = validate_hvcc(hvcc_data, nal_len_size)?;
    let len_bytes = nal_len_size as usize;
    let prepend_csd = is_keyframe && !annexb_csd.is_empty() && !info.has_sps_pps;
    let csd_len = if prepend_csd { annexb_csd.len() } else { 0 };
    let mut out = Vec::with_capacity(csd_len + info.total_nal_bytes + info.nalu_count * 4);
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
    Ok(out)
}

/// Extracted HEVC parameter sets (raw NAL units without start codes).
#[derive(Debug, Clone, Default)]
pub struct HevcParameterSets {
    pub vps: Vec<Vec<u8>>,
    pub sps: Vec<Vec<u8>>,
    pub pps: Vec<Vec<u8>>,
}

/// Converts an Annex-B frame into MP4 `hvc1` 4-byte big-endian length-prefixed sample bytes
/// inside caller-provided reusable buffer `out`, returning any extracted VPS/SPS/PPS NALUs.
pub fn annexb_to_hvc1_sample_into(annexb: &[u8], out: &mut Vec<u8>) -> HevcParameterSets {
    out.clear();
    out.reserve(annexb.len());
    let mut cursor = Cursor::new(annexb);
    let mut ps = HevcParameterSets::default();
    while let Ok(nalu) = kodecs_h265::Nalu::next(&mut cursor, annexb.len()) {
        let raw = nalu.as_ref();
        match nalu.header.type_ {
            kodecs_h265::NaluType::Vps => ps.vps.push(raw.to_vec()),
            kodecs_h265::NaluType::Sps => ps.sps.push(raw.to_vec()),
            kodecs_h265::NaluType::Pps => ps.pps.push(raw.to_vec()),
            _ => {}
        }
        let len = raw.len() as u32;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(raw);
    }
    ps
}

/// Converts an Annex-B frame into MP4 `hvc1` 4-byte big-endian length-prefixed sample bytes,
/// extracting any VPS/SPS/PPS NALUs for `hvcC`.
pub fn annexb_to_hvc1_sample(annexb: &[u8]) -> (Vec<u8>, HevcParameterSets) {
    let mut sample = Vec::with_capacity(annexb.len());
    let ps = annexb_to_hvc1_sample_into(annexb, &mut sample);
    (sample, ps)
}

/// Converts an MP4 `hvc1` 4-byte BE length-prefixed sample back to Annex-B (`0x00000001` start codes).
pub fn hvc1_sample_to_annexb(
    sample: &[u8],
    csd_annexb: &[u8],
    is_idr: bool,
) -> Result<Vec<u8>, String> {
    hvcc_to_annexb(sample, 4, csd_annexb, is_idr)
}
