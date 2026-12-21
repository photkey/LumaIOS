#![forbid(unsafe_code)]

pub mod ingest;
pub mod session;

use std::sync::Arc;

#[cfg(target_os = "android")]
mod android_jni_bridge {
    use std::sync::{Arc, RwLock, Weak};

    use crate::mobile_client::ingest::MediaIngestEngine;

    static ACTIVE_INGEST: RwLock<Option<Weak<MediaIngestEngine>>> = RwLock::new(None);

    pub(crate) fn register_active_ingest(ingest: &Arc<MediaIngestEngine>) {
        *ACTIVE_INGEST.write().unwrap_or_else(|e| e.into_inner()) = Some(Arc::downgrade(ingest));
    }

    pub(crate) fn unregister_active_ingest(ingest: &Arc<MediaIngestEngine>) {
        let mut guard = ACTIVE_INGEST.write().unwrap_or_else(|e| e.into_inner());
        if let Some(ref weak) = *guard
            && weak.upgrade().is_none_or(|cur| Arc::ptr_eq(&cur, ingest))
        {
            *guard = None;
        }
    }

    pub(crate) fn active_ingest() -> Option<Arc<MediaIngestEngine>> {
        ACTIVE_INGEST
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .and_then(Weak::upgrade)
    }
}

#[cfg(target_os = "android")]
pub(crate) use android_jni_bridge::{
    active_ingest, register_active_ingest, unregister_active_ingest,
};

use crate::protocol::{
    ClientConfig, ClientError, ColorSpec, DeviceCapabilities, MobileEventListener,
    MobileNetworkKind, TelemetrySnapshot, ThermalState, TrackBeginParams,
};
use session::MobileSessionRunner;

#[cfg_attr(feature = "mobile", derive(uniffi::Object))]
pub struct LumaMobileClient {
    runner: MobileSessionRunner,
}

#[cfg_attr(feature = "mobile", uniffi::export)]
impl LumaMobileClient {
    #[cfg_attr(feature = "mobile", uniffi::constructor)]
    pub fn new(
        config: ClientConfig,
        listener: Box<dyn MobileEventListener>,
    ) -> Result<Arc<Self>, ClientError> {
        let runner = MobileSessionRunner::new(config, listener)?;
        Ok(Arc::new(Self { runner }))
    }

    /// Returns Luma's canonical 52-char lowercase Base32 device code derived from the persisted Ed25519 identity.
    pub fn device_code(&self) -> String {
        self.runner.device_code()
    }

    /// Returns a compact display string for the device code (e.g. `ae57-8f2c ... 9k2q`).
    pub fn device_code_short(&self) -> String {
        self.runner.device_code_short()
    }

    pub fn is_paired(&self) -> bool {
        self.runner.is_paired()
    }

    /// Starts the persistent dual-stack `iroh::Endpoint` + `Router`, registers on the domestic `iroh-relay`
    /// to accept incoming PC bind requests or reconnects, and arms active redial if already paired.
    pub fn start(&self, capabilities: DeviceCapabilities) -> Result<(), ClientError> {
        self.runner.start(capabilities)
    }

    /// Delivers the mobile user's decision (`accept = true` for Allow, `false` for Reject)
    /// for a pending first-time `BindRequestReceived` dialog.
    pub fn respond_bind_request(&self, request_id: u64, accept: bool) -> Result<(), ClientError> {
        self.runner.respond_bind_request(request_id, accept)
    }

    pub fn unpair(&self) -> Result<(), ClientError> {
        self.runner.unpair()
    }

    pub fn begin_track(&self, params: TrackBeginParams) -> Result<(), ClientError> {
        self.runner.begin_track(params)
    }

    pub fn update_track_color_spec(&self, color_spec: ColorSpec) {
        self.runner.update_track_color_spec(color_spec);
    }

    pub fn push_annexb_frame(
        &self,
        nal_data: &[u8],
        csd_annexb: &[u8],
        capture_mono_us: i64,
        is_keyframe: bool,
    ) -> Result<(), ClientError> {
        self.runner
            .push_annexb_frame(nal_data, csd_annexb, capture_mono_us, is_keyframe)
    }

    pub fn push_hvcc_frame(
        &self,
        hvcc_data: &[u8],
        csd_annexb: &[u8],
        nal_len_size: u8,
        capture_mono_us: i64,
        is_keyframe: bool,
    ) -> Result<(), ClientError> {
        self.runner.push_hvcc_frame(
            hvcc_data,
            csd_annexb,
            nal_len_size,
            capture_mono_us,
            is_keyframe,
        )
    }

    pub fn end_track(&self) -> Result<(), ClientError> {
        self.runner.end_track()
    }

    pub fn update_capabilities(&self, caps: DeviceCapabilities) {
        self.runner.update_capabilities(caps);
    }

    pub fn update_health(
        &self,
        battery_percent: u8,
        thermal_state: ThermalState,
        bluetooth_audio: bool,
        camera_health_code: String,
    ) {
        self.runner.update_health(
            battery_percent,
            thermal_state,
            bluetooth_audio,
            camera_health_code,
        );
    }

    pub fn set_memory_pressure(&self, under_pressure: bool) {
        self.runner.set_memory_pressure(under_pressure);
    }

    pub fn set_network_kind(&self, network_kind: MobileNetworkKind) {
        self.runner.set_network_kind(network_kind);
    }

    pub fn add_lan_addr(&self, host_endpoint_id: String, socket_addrs_csv: String) {
        self.runner.add_lan_addr(host_endpoint_id, socket_addrs_csv);
    }

    pub fn notify_network_change(&self, clear_lan_addrs: bool) {
        self.runner.notify_network_change(clear_lan_addrs);
    }

    pub fn get_telemetry(&self) -> TelemetrySnapshot {
        self.runner.get_telemetry()
    }

    pub fn disconnect(&self) {
        self.runner.disconnect();
    }
}

impl LumaMobileClient {
    /// Rust-only helper returning the live `EndpointAddr` of the persistent mobile node (for loopback tests).
    pub fn endpoint_addr(&self) -> Option<iroh::EndpointAddr> {
        self.runner.endpoint_addr()
    }
}
