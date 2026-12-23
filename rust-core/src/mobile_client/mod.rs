pub mod session;
pub mod spool;

use std::sync::Arc;

#[cfg(target_os = "android")]
mod android_jni_bridge {
    use std::sync::{Arc, RwLock, Weak};

    use crate::mobile_client::session::MediaIngest;

    static ACTIVE_INGEST: RwLock<Option<Weak<MediaIngest>>> = RwLock::new(None);

    pub(crate) fn register_active_ingest(ingest: &Arc<MediaIngest>) {
        *ACTIVE_INGEST.write().unwrap_or_else(|e| e.into_inner()) = Some(Arc::downgrade(ingest));
    }

    pub(crate) fn unregister_active_ingest(ingest: &Arc<MediaIngest>) {
        let mut guard = ACTIVE_INGEST.write().unwrap_or_else(|e| e.into_inner());
        if let Some(ref weak) = *guard
            && weak.upgrade().is_none_or(|cur| Arc::ptr_eq(&cur, ingest))
        {
            *guard = None;
        }
    }

    pub(crate) fn active_ingest() -> Option<Arc<MediaIngest>> {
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

    /// Returns this mobile's 12-digit numeric device code (empty until acquired or loaded from cache).
    pub fn device_code(&self) -> String {
        self.runner.device_code()
    }

    /// Returns the 12-digit device code formatted as `"1234 5678 9012"` (empty when not yet acquired).
    pub fn device_code_formatted(&self) -> String {
        self.runner.device_code_formatted()
    }

    pub fn is_paired(&self) -> bool {
        self.runner.is_paired()
    }

    pub fn start(&self, capabilities: DeviceCapabilities) -> Result<(), ClientError> {
        self.runner.start(capabilities)
    }

    pub fn respond_bind_request(&self, request_id: u64, accept: bool) -> Result<(), ClientError> {
        self.runner.respond_bind_request(request_id, accept)
    }

    pub fn connect_saved_host(&self) -> Result<(), ClientError> {
        self.runner.connect_saved_host()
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

    /// Sets the Android `Network.networkHandle` (`TRANSPORT_WIFI` / `TRANSPORT_ETHERNET`) used
    /// exclusively by `LUMALAN0` sockets via `android_setsocknetwork`.
    pub fn set_lan_network_handle(&self, handle: i64) {
        self.runner.set_lan_network_handle(handle);
    }

    /// Binds (or unbinds when `target <= 0`) the `LUMAUDP2` UDP relay socket onto the cellular
    /// hot-standby interface (Android `Network.networkHandle` / iOS `if_nametoindex`).
    pub fn set_cellular_backup_interface(&self, target: i64) {
        self.runner.set_cellular_backup_interface(target);
    }

    /// Returns the currently effective `LUMAUDP2` UDP relay socket address (`host:port`),
    /// or empty string when UDP relay is disabled or unconfigured.
    pub fn effective_udp_relay_addr(&self) -> String {
        self.runner.effective_udp_relay_addr()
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
    /// Rust-only helper returning the live `EndpointAddr` of the persistent mobile node.
    pub fn endpoint_addr(&self) -> Option<iroh::EndpointAddr> {
        self.runner.endpoint_addr()
    }

    /// Rust-only test helper overriding available disk space reported to `MobileEpochSpool`.
    pub fn set_free_space_override_for_test(&self, free_bytes: Option<u64>) {
        self.runner.set_free_space_override_for_test(free_bytes);
    }

    /// Rust-only test helper injecting custom transports (e.g. `SimImpairedTransport`).
    pub fn new_with_opts(
        config: ClientConfig,
        listener: Box<dyn MobileEventListener>,
        extra_custom_transports: Vec<Arc<dyn iroh::endpoint::transports::CustomTransport>>,
        clear_ip_transports: bool,
    ) -> Result<Arc<Self>, ClientError> {
        let runner = MobileSessionRunner::new_with_opts(
            config,
            listener,
            extra_custom_transports,
            clear_ip_transports,
        )?;
        Ok(Arc::new(Self { runner }))
    }

    /// Rust-only test helper to trigger an overlapping Make-Before-Break redial immediately.
    pub fn trigger_mbb_redial_for_test(&self) {
        self.runner.trigger_mbb_redial_for_test();
    }

    /// Rust-only test helper seeding a 12-digit numeric device code for offline simulation tests.
    pub fn seed_device_code_for_test(&self, code: &str) {
        self.runner.seed_device_code_for_test(code);
    }
}
