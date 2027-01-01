pub mod clock;
pub mod crypto;
pub mod protocol;
pub mod registry;
pub mod transport_iroh;

#[cfg(any(test, feature = "host", feature = "test-utils"))]
pub mod impairment;
#[cfg(any(test, feature = "host", feature = "test-utils"))]
pub mod lan_proxy;

#[cfg(feature = "host")]
pub mod host;
#[cfg(feature = "host")]
pub mod mp4_archive;
#[cfg(feature = "host")]
pub mod unified_store;

#[cfg(feature = "mobile-core")]
pub mod mobile_client;

#[cfg(target_os = "android")]
mod android_logcat;

#[cfg(any(test, feature = "host", feature = "test-utils"))]
pub use impairment::{
    DirectionalPipeProfile, ImpairmentController, ImpairmentDirection, ImpairmentStatsSnapshot,
    PacketAction, PeerImpairmentRule, PeerPipeStatsSnapshot, PipeCountersSnapshot,
    SIM_TRANSPORT_ID, SawtoothOscillation, SimImpairedNetwork, SimImpairedTransport,
    encode_sim_addr,
};
pub use protocol::*;

#[cfg(feature = "mobile")]
uniffi::setup_scaffolding!();

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_luma_app_LumaApp_nativeInitContext<'local>(
    mut unowned_env: jni::EnvUnowned<'local>,
    _thiz: jni::objects::JObject<'local>,
    context: jni::objects::JObject<'local>,
) {
    use std::sync::atomic::{AtomicBool, Ordering};

    static ANDROID_JNI_INIT: AtomicBool = AtomicBool::new(false);

    let _ = unowned_env
        .with_env(|env| -> jni::errors::Result<()> {
            if !ANDROID_JNI_INIT.swap(true, Ordering::AcqRel) {
                android_logcat::init_once();
                let vm = env.get_java_vm()?;
                let global_ctx = env.new_global_ref(&context)?;
                // SAFETY: `vm.get_raw()` and `global_ctx.into_raw()` remain valid for
                // the process lifetime and are initialized at most once from Application.onCreate.
                unsafe {
                    iroh::dns::install_android_jni_context(
                        vm.get_raw().cast(),
                        global_ctx.into_raw().cast(),
                    );
                }
            }
            Ok(())
        })
        .into_outcome();
}

/// Zero-JNA, zero-ByteBuffer-slice direct JNI entry point for Android `MediaCodec` 240fps hot path.
#[cfg(all(target_os = "android", feature = "mobile-core"))]
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_luma_app_codec_HevcSurfaceEncoder_nativePushAnnexbFrame<'local>(
    mut unowned_env: jni::EnvUnowned<'local>,
    _cls: jni::objects::JClass<'local>,
    buf: jni::objects::JByteBuffer<'local>,
    offset: jni::sys::jint,
    size: jni::sys::jint,
    csd: jni::objects::JByteArray<'local>,
    capture_mono_us: jni::sys::jlong,
    is_keyframe: jni::sys::jboolean,
) -> jni::sys::jboolean {
    let outcome = unowned_env
        .with_env(|env| -> jni::errors::Result<bool> {
            if offset < 0 || size <= 0 {
                return Ok(false);
            }
            let Some(ingest) = crate::mobile_client::active_ingest() else {
                return Ok(false);
            };
            let base_ptr = env.get_direct_buffer_address(&buf)?;
            let capacity = env.get_direct_buffer_capacity(&buf)?;
            let start = offset as usize;
            let len = size as usize;
            let Some(end) = start.checked_add(len) else {
                return Ok(false);
            };
            if base_ptr.is_null() || end > capacity {
                return Ok(false);
            }
            // SAFETY: `buf` is a live MediaCodec output DirectByteBuffer pinned by the caller
            // across this synchronous JNI call, and `start..end` is verified inside `capacity`.
            let nal_slice = unsafe { std::slice::from_raw_parts(base_ptr.add(start), len) };

            if is_keyframe && !csd.is_null() {
                let csd_len = csd.len(env)?;
                if csd_len > 0 {
                    if csd_len <= 512 {
                        let mut stack_csd = [0i8; 512];
                        csd.get_region(env, 0, &mut stack_csd[..csd_len])?;
                        // SAFETY: `i8` and `u8` have identical layout and alignment.
                        let csd_u8 = unsafe {
                            std::slice::from_raw_parts(stack_csd.as_ptr().cast::<u8>(), csd_len)
                        };
                        return Ok(ingest
                            .push_annexb(nal_slice, csd_u8, capture_mono_us, true)
                            .is_ok());
                    }
                    let mut heap_csd = vec![0i8; csd_len];
                    csd.get_region(env, 0, &mut heap_csd)?;
                    // SAFETY: `i8` and `u8` have identical layout and alignment.
                    let csd_u8 = unsafe {
                        std::slice::from_raw_parts(heap_csd.as_ptr().cast::<u8>(), csd_len)
                    };
                    return Ok(ingest
                        .push_annexb(nal_slice, csd_u8, capture_mono_us, true)
                        .is_ok());
                }
            }

            Ok(ingest
                .push_annexb(nal_slice, &[], capture_mono_us, is_keyframe)
                .is_ok())
        })
        .into_outcome();

    matches!(outcome, jni::Outcome::Ok(true))
}

#[cfg(test)]
mod tests {
    use crate::clock::{ClockPong, MasterClock};
    use crate::protocol::{
        LTP_FRAME_HEADER_LEN, LtpFrameHeader, MODE_LIVE, MODE_RECORD, Rotation90,
        compute_gop_frames as compute_gop, device_mp4_filename, encode_endpoint_id,
        extract_hevc_tid, format_device_code, format_device_display_name, normalize_device_code,
        parse_endpoint_id,
    };

    #[test]
    fn zero_copy_ltp_frame_header_roundtrip_and_tid_extraction() {
        for code in 0..=11u8 {
            let spec = crate::protocol::ColorSpec::try_from(code).expect("valid ColorSpec");
            assert_eq!(spec.to_u8(), code);
            let hdr = LtpFrameHeader {
                epoch: 7,
                frame_id: 123,
                gop_idr_frame_id: 120,
                base_seq: 44,
                capture_utc_us: 1_700_000_000_000_000,
                width: 1440,
                height: 1080,
                nominal_fps: 120,
                flags: LtpFrameHeader::build_flags(true, true, true, Rotation90::Deg90, 2),
                color_spec: spec.to_u8(),
                reserved: 0,
            };
            let encoded = hdr.encode();
            assert_eq!(encoded.len(), LTP_FRAME_HEADER_LEN);

            let decoded_hdr = LtpFrameHeader::decode(&encoded).expect("decode");
            assert_eq!(decoded_hdr, hdr);
            assert_eq!(decoded_hdr.decoded_color_spec().expect("spec"), spec);
            assert!(decoded_hdr.is_irap());
            assert!(decoded_hdr.is_mirror_h());
            assert!(decoded_hdr.is_mode_record());
            assert_eq!(decoded_hdr.rotation_90(), Rotation90::Deg90);
            assert_eq!(decoded_hdr.tid(), 2);
        }
        for bad in 12..=15u8 {
            assert!(crate::protocol::ColorSpec::try_from(bad).is_err());
            let mut raw = LtpFrameHeader {
                epoch: 1,
                frame_id: 0,
                gop_idr_frame_id: 0,
                base_seq: 0,
                capture_utc_us: 0,
                width: 1440,
                height: 1080,
                nominal_fps: 60,
                flags: 0,
                color_spec: bad,
                reserved: 0,
            }
            .encode();
            raw[30] = bad;
            assert!(LtpFrameHeader::decode(&raw).is_err());
        }

        // HEVC temporal_id_plus1 extraction: tid = (nalu_hdr_byte1 & 0x07).saturating_sub(1)
        let tid0 = b"\x00\x00\x00\x01\x02\x01\xd0";
        let tid1 = b"\x00\x00\x00\x01\x02\x02\xd0";
        let tid2 = b"\x00\x00\x01\x02\x03\xd0";
        assert_eq!(extract_hevc_tid(tid0), 0);
        assert_eq!(extract_hevc_tid(tid1), 1);
        assert_eq!(extract_hevc_tid(tid2), 2);

        // EndpointId 52-char Base32 roundtrip + 12-digit device code normalization/formatting
        let sk = iroh::SecretKey::from_bytes(&[0x42u8; 32]);
        let pub_id = sk.public();
        let ep_code = encode_endpoint_id(&pub_id);
        assert_eq!(ep_code.len(), 52);
        let parsed = parse_endpoint_id(&format!(" {}-{} ", &ep_code[..8], &ep_code[8..]))
            .expect("parse formatted endpoint id");
        assert_eq!(parsed, pub_id);
        assert_eq!(
            parse_endpoint_id(&pub_id.to_string()).expect("parse 64-char hex"),
            pub_id
        );

        assert_eq!(
            normalize_device_code(" 5829 1047-3621 ").unwrap(),
            "582910473621"
        );
        assert_eq!(
            format_device_code("582910473621".to_string()),
            "5829 1047 3621"
        );
        assert_eq!(
            format_device_display_name("582910473621", ""),
            "5829 1047 3621"
        );
        assert_eq!(
            format_device_display_name("582910473621", " 主视角 "),
            "主视角"
        );
        assert_eq!(
            device_mp4_filename("582910473621", ""),
            "582910473621.mp4"
        );
        assert_eq!(
            device_mp4_filename("582910473621", "主视角"),
            "主视角_582910473621.mp4"
        );
        assert_eq!(
            device_mp4_filename("582910473621", "1号/荷官:位.."),
            "1号_荷官_位_582910473621.mp4"
        );
        for bad in ["", "012345678901", "12345", "12345678901a", "1234567890123"] {
            assert!(normalize_device_code(bad).is_err());
        }
    }

    #[test]
    fn mobile_network_kind_and_link_label_formatting() {
        use crate::protocol::{LinkPathKind, MobileNetworkKind, format_link_label};

        for kind in [
            MobileNetworkKind::Unknown,
            MobileNetworkKind::Wifi,
            MobileNetworkKind::Ethernet,
            MobileNetworkKind::Cellular5g,
            MobileNetworkKind::Cellular4g,
            MobileNetworkKind::Cellular3g,
        ] {
            assert_eq!(MobileNetworkKind::from_u8(kind.to_u8()), kind);
        }
        assert_eq!(MobileNetworkKind::from_u8(99), MobileNetworkKind::Unknown);

        assert_eq!(
            format_link_label(MobileNetworkKind::Wifi, LinkPathKind::Lan),
            "WiFi LAN"
        );
        assert_eq!(
            format_link_label(MobileNetworkKind::Wifi, LinkPathKind::DirectP2p),
            "WiFi P2P"
        );
        assert_eq!(
            format_link_label(MobileNetworkKind::Wifi, LinkPathKind::IrohRelay),
            "WiFi Relay"
        );
        assert_eq!(
            format_link_label(MobileNetworkKind::Cellular5g, LinkPathKind::Lan),
            "WiFi LAN"
        );
        assert_eq!(
            format_link_label(MobileNetworkKind::Cellular4g, LinkPathKind::Lan),
            "WiFi LAN"
        );
        assert_eq!(
            format_link_label(MobileNetworkKind::Cellular3g, LinkPathKind::Lan),
            "WiFi LAN"
        );
        assert_eq!(
            format_link_label(MobileNetworkKind::Cellular5g, LinkPathKind::DirectP2p),
            "5G P2P"
        );
        assert_eq!(
            format_link_label(MobileNetworkKind::Cellular5g, LinkPathKind::UdpRelay),
            "5G Relay"
        );
        assert_eq!(
            format_link_label(MobileNetworkKind::Cellular4g, LinkPathKind::DirectP2p),
            "4G P2P"
        );
        assert_eq!(
            format_link_label(MobileNetworkKind::Cellular3g, LinkPathKind::IrohRelay),
            "3G Relay"
        );
        assert_eq!(
            format_link_label(MobileNetworkKind::Ethernet, LinkPathKind::Lan),
            "ETH LAN"
        );
        assert_eq!(
            format_link_label(MobileNetworkKind::Ethernet, LinkPathKind::DirectP2p),
            "ETH P2P"
        );
        assert_eq!(
            format_link_label(MobileNetworkKind::Unknown, LinkPathKind::Lan),
            "LAN"
        );
        assert_eq!(
            format_link_label(MobileNetworkKind::Unknown, LinkPathKind::DirectP2p),
            "P2P"
        );
        assert_eq!(
            format_link_label(MobileNetworkKind::Cellular5g, LinkPathKind::Disconnected),
            "断开"
        );
    }

    #[test]
    fn compute_gop_frames() {
        assert_eq!(compute_gop(MODE_LIVE, 10), 30);
        assert_eq!(compute_gop(MODE_LIVE, 15), 30);
        assert_eq!(compute_gop(MODE_LIVE, 30), 60);
        assert_eq!(compute_gop(MODE_LIVE, 60), 120);
        assert_eq!(compute_gop(MODE_LIVE, 120), 120);

        assert_eq!(compute_gop(MODE_RECORD, 10), 15);
        assert_eq!(compute_gop(MODE_RECORD, 30), 30);
        assert_eq!(compute_gop(MODE_RECORD, 60), 60);
        assert_eq!(compute_gop(MODE_RECORD, 120), 60);
        assert_eq!(compute_gop(MODE_RECORD, 240), 60);
    }

    #[test]
    fn clock() {
        let mc = MasterClock::new();
        mc.update_sample(
            &ClockPong {
                t1_mono_us: 1_000_000,
                host_utc_us: 10_050_000,
            },
            1_100_000,
        );
        let mono = crate::clock::clock_mono_us();
        mc.update_sample(
            &ClockPong {
                t1_mono_us: mono - 2_000,
                host_utc_us: 1_000_000_000 + mono - 1_000,
            },
            mono,
        );
        let mapped = mc.mono_to_utc_us(mono);
        assert!(mapped > 1_000_000_000);
        assert!(mc.is_synchronized());
    }

    #[cfg(all(feature = "host", feature = "mobile-core"))]
    #[tokio::test]
    async fn next_epoch_preempts_old_backlog() {
        use crate::host::{LumaHost, LumaHostConfig};
        use crate::protocol::{IrohRelayMode, MobileEvent, MobileEventListener, NetHostEvent};
        use std::sync::Arc;

        let cfg = LumaHostConfig {
            iroh_relay_mode: IrohRelayMode::Disabled,
            udp_relay_addr: "disabled".to_string(),
            enable_mdns: false,
            loopback_only: true,
            ..Default::default()
        };

        let host = LumaHost::bind(cfg, None).await.expect("bind host");
        let mut events = host.subscribe_events();
        let tmp = tempfile::tempdir().expect("tempdir");
        let tmp_dir = tmp.path();

        struct AutoApproveCb {
            client: std::sync::OnceLock<Arc<crate::mobile_client::LumaMobileClient>>,
        }
        impl MobileEventListener for AutoApproveCb {
            fn on_event(&self, ev: MobileEvent) {
                if let MobileEvent::BindRequestReceived { request_id, .. } = ev
                    && let Some(c) = self.client.get()
                {
                    let _ = c.respond_bind_request(request_id, true);
                }
            }
        }

        let cb = Arc::new(AutoApproveCb {
            client: std::sync::OnceLock::new(),
        });
        struct CbProxy(Arc<AutoApproveCb>);
        impl MobileEventListener for CbProxy {
            fn on_event(&self, ev: MobileEvent) {
                self.0.on_event(ev);
            }
        }

        let client_cfg = crate::protocol::ClientConfig {
            device_seed: String::new(),
            storage_dir: tmp_dir.to_string_lossy().into_owned(),
        };
        let client = crate::mobile_client::LumaMobileClient::new_with_test_opts(
            client_cfg,
            crate::mobile_client::MobileTestOptions::loopback(),
            Box::new(CbProxy(Arc::clone(&cb))),
        )
        .expect("mobile client");
        let _ = cb.client.set(Arc::clone(&client));

        let caps = crate::protocol::DeviceCapabilities {
            bluetooth_audio: false,
            lenses: vec![],
            live_profiles: vec![],
            record_profiles: vec![],
            current_selection: crate::protocol::MediaSelection {
                live_profile_id: "1440x1080@60".to_string(),
                live_bitrate_bps: 6_000_000,
                record_profile_id: "1440x1080@120".to_string(),
                record_bitrate_bps: 16_000_000,
                lens_id: "main".to_string(),
                rotation_adjustment_degrees: 0,
                zoom_ratio_x100: 100,
                exposure_compensation: 0,
                antibanding_mode: crate::protocol::AntibandingMode::Auto,
                mirror_horizontal: false,
                exposure_mode: crate::protocol::ExposureMode::Auto,
                exposure_time_ns: 0,
                sensitivity_iso: 0,
                focus_mode: crate::protocol::FocusMode::Auto,
                focus_distance_millidiopters: 0,
                isp_denoise_minimal: true,
            },
            local_selection_override: false,
        };

        let client_start = Arc::clone(&client);
        tokio::task::spawn_blocking(move || client_start.start(caps))
            .await
            .unwrap()
            .expect("client start");
        let mob_addr = tokio::task::spawn_blocking({
            let c = Arc::clone(&client);
            move || c.endpoint_addr()
        })
        .await
        .unwrap()
        .expect("mobile endpoint_addr");
        client.seed_device_code_for_test("582910473621");
        host.register_device_code_hint("582910473621", mob_addr);

        let host_addr = host.endpoint().addr();
        let host_ip_csv: String = host_addr
            .ip_addrs()
            .map(|s| s.to_string())
            .collect::<Vec<_>>()
            .join(",");
        client.add_lan_addr(host.host_endpoint_id(), host_ip_csv);

        let bound = host
            .bind_device_by_code(
                &client.device_code(),
                "测试机位",
                Some("TestPC".to_string()),
                tokio_util::sync::CancellationToken::new(),
            )
            .await
            .expect("bind_device_by_code");
        assert_eq!(bound.device_id, "582910473621");
        assert_eq!(bound.alias, "测试机位");

        let mut joined_dev = None;
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        while tokio::time::Instant::now() < deadline {
            if let Ok(Ok(NetHostEvent::DeviceConnected { device_id, .. })) =
                tokio::time::timeout(std::time::Duration::from_millis(200), events.recv()).await
            {
                joined_dev = Some(device_id);
                break;
            }
        }
        let dev = joined_dev.expect("DeviceConnected event");

        client
            .begin_track(crate::protocol::TrackBeginParams {
                mode: MODE_RECORD,
                epoch: 1,
                width: 1440,
                height: 1080,
                nominal_fps: 60,
                bitrate_bps: 10_000_000,
                rotation_90: 0,
                mirror_h: false,
            })
            .expect("begin epoch 1");
        let idr_nal = b"\x00\x00\x00\x01\x40\x01\x0c\x01\xff\xff\x01\x60\x00\x00\x03\x00\x90\x00\x00\x03\x00\x00\x03\x00\x78\x95\x98\x09\x00\x00\x00\x01\x42\x01\x01\x01\x60\x00\x00\x03\x00\x90\x00\x00\x03\x00\x00\x03\x00\x78\xa0\x03\xc0\x80\x10\xe5\x96\x56\x69\x24\xca\xe0\x00\x00\x00\x01\x44\x01\xc1\x73\xc0\x20\x00\x00\x00\x01\x26\x01\xaf\x00";
        client
            .push_annexb_frame(idr_nal, &[], crate::clock::clock_mono_us(), true)
            .expect("push epoch 1 idr");

        // Advance host to epoch 2 -> store swaps & stale epoch 1 frames preempted!
        host.advance_epoch("session-1", 2, MODE_RECORD);
        assert_eq!(host.active_epoch(), 2);
        let store_e2 = host.store();
        assert_eq!(store_e2.frame_count(&dev), 0);

        client
            .begin_track(crate::protocol::TrackBeginParams {
                mode: MODE_RECORD,
                epoch: 2,
                width: 1440,
                height: 1080,
                nominal_fps: 60,
                bitrate_bps: 10_000_000,
                rotation_90: 0,
                mirror_h: false,
            })
            .expect("begin epoch 2");
        client
            .push_annexb_frame(idr_nal, &[], crate::clock::clock_mono_us(), true)
            .expect("push epoch 2 idr");

        let mut got_e2 = false;
        let dl2 = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        while tokio::time::Instant::now() < dl2 {
            if host.store().frame_count(&dev) > 0 {
                got_e2 = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        assert!(got_e2, "epoch 2 frame must be ingested after preemption");

        tokio::task::spawn_blocking(move || drop(client))
            .await
            .unwrap();
        host.shutdown().await;
    }

    #[cfg(feature = "host")]
    #[test]
    fn unified_store_pageout_and_mmap_hotswap_frees_ram() {
        use std::sync::atomic::AtomicBool;

        use crate::protocol::{FLAG_KEYFRAME, TrackSpec};
        use crate::unified_store::{IngestFrame, UnifiedSessionStore};

        let store = UnifiedSessionStore::with_limits("sess-pageout", 1, 128 * 1024);
        let spec = TrackSpec {
            width: 1440,
            height: 1080,
            nominal_fps: 60,
            rotation_90: crate::protocol::Rotation90::Deg90,
            mirror_h: true,
            color_spec: crate::protocol::ColorSpec::default(),
        };
        let device_id = "cam-1";
        store.ensure_track(device_id, spec);

        let mut idr_frame = Vec::with_capacity(32 * 1024);
        idr_frame.extend_from_slice(&[0, 0, 0, 1, 0x40, 0x01, 0x0c, 0x01, 0xff, 0xff]);
        idr_frame.extend_from_slice(&[0, 0, 0, 1, 0x42, 0x01, 0x01, 0x01, 0x60, 0x00]);
        idr_frame.extend_from_slice(&[0, 0, 0, 1, 0x44, 0x01, 0xc1, 0x73, 0xc0, 0x20]);
        idr_frame.extend_from_slice(&[0, 0, 0, 1, 0x26, 0x01]);
        idr_frame.resize(32 * 1024, 0xAB);

        let mut p_frame = vec![0, 0, 0, 1, 0x02, 0x01];
        p_frame.resize(32 * 1024, 0xCD);

        for idx in 0..10u32 {
            let is_idr = idx == 0 || idx == 5;
            let bytes = if is_idr { &idr_frame } else { &p_frame };
            let flags = if is_idr { FLAG_KEYFRAME } else { 0 };
            let gop_idr = if idx < 5 { 0 } else { 5 };
            store
                .append_frame(
                    IngestFrame {
                        device_id,
                        frame_id: idx,
                        gop_idr_frame_id: gop_idr,
                        capture_utc_us: 1_700_000_000_000_000 + (idx as i64) * 16_666,
                        flags,
                        annexb_bytes: bytes::Bytes::copy_from_slice(bytes),
                    },
                    Some(spec),
                )
                .expect("append frame");
        }

        // 10 * 32KB = 320KB with 128KB RAM cap: newest 4 frames (128KB) stay purely in RAM,
        // oldest 6 frames (192KB) lazily spill to tempfile.
        assert_eq!(store.tempfile_bytes(device_id), 6 * 32 * 1024);
        assert!(store.hot_ram_bytes() <= 128 * 1024);
        assert_eq!(store.hot_ram_bytes(), 4 * 32 * 1024);

        let f0_len = store
            .with_encoded_frame(device_id, 0, |pkt| {
                assert_eq!(pkt.meta.frame_id, 0);
                assert_eq!(pkt.annexb_bytes.as_ref(), idr_frame.as_slice());
                pkt.annexb_bytes.len()
            })
            .expect("read paged frame 0");
        assert_eq!(f0_len, idr_frame.len());

        let out_tmp = tempfile::tempdir().expect("tempdir");
        let out_dir = out_tmp.path();
        let cancel = AtomicBool::new(false);
        let (mp4_filename, archived_bytes) = store
            .archive_track_to_mp4(device_id, "", out_dir, &cancel)
            .expect("archive_track_to_mp4");
        assert_eq!(mp4_filename, "cam-1.mp4");
        assert!(archived_bytes > 0);
        assert!(store.hot_ram_bytes() <= 128 * 1024);
        assert_eq!(store.hot_ram_bytes(), 4 * 32 * 1024);
        assert_eq!(store.tempfile_bytes(device_id), 6 * 32 * 1024);
        let mp4_path = out_dir.join(&mp4_filename);
        assert!(mp4_path.is_file());
        assert!(
            std::fs::OpenOptions::new().write(true).open(&mp4_path).is_ok(),
            "exported mp4 must have zero open handle locks"
        );

        store
            .with_encoded_frame(device_id, 0, |pkt| {
                assert!(!pkt.annexb_bytes.is_empty());
                assert!(crate::protocol::annexb_has_parameter_sets(
                    &pkt.annexb_bytes
                ));
            })
            .expect("read spilled frame 0");
        store
            .with_encoded_frame(device_id, 9, |pkt| {
                assert_eq!(pkt.annexb_bytes.as_ref(), p_frame.as_slice());
            })
            .expect("read hot frame 9");

        let cancel_tmp = tempfile::tempdir().expect("cancel tempdir");
        let cancelled = AtomicBool::new(true);
        assert!(
            store
                .archive_track_to_mp4(device_id, "", cancel_tmp.path(), &cancelled)
                .is_err()
        );
        assert!(
            std::fs::read_dir(cancel_tmp.path())
                .unwrap()
                .next()
                .is_none()
        );
    }

    #[test]
    fn video_post_params_and_control_frame_roundtrip() {
        use crate::protocol::{ExposureMode, HostMsg, encode_ctrl_msg};

        #[cfg(feature = "host")]
        {
            use crate::protocol::{
                PRESET_SMART_ANTI_BLUR, PersistedPairedDevice, PersistedPairedStore,
                VideoPostParams,
            };

            let post = VideoPostParams {
                denoise_strength: 1200,
                color_temp: -800,
                brightness: 700,
                ..VideoPostParams::low_light()
            }
            .clamped();
            assert_eq!(post.denoise_strength, 1000);
            assert_eq!(post.color_temp, -500);
            assert_eq!(post.brightness, 500);

            let store = PersistedPairedStore {
                schema_version: crate::protocol::PAIRED_STORE_SCHEMA_VERSION,
                devices: vec![PersistedPairedDevice {
                    device_id: "582910473621".to_string(),
                    peer_endpoint_id: "abc".to_string(),
                    alias: "主视角".to_string(),
                    saved_selection: None,
                    mirror_vertical: false,
                    active_preset: PRESET_SMART_ANTI_BLUR.to_string(),
                    saved_post: VideoPostParams::smart_anti_blur(),
                }],
            };
            assert_eq!(store.schema_version, 5);
            let encoded = serde_json::to_string(&store).expect("encode store");
            let parsed: PersistedPairedStore =
                serde_json::from_str(&encoded).expect("decode store");
            assert_eq!(parsed, store);
        }

        for msg in [
            HostMsg::RebalanceExposure {
                target_exposure_time_ns: 3_333_333,
            },
            HostMsg::TriggerPointFocus {
                norm_x_x10000: 4250,
                norm_y_x10000: 6180,
            },
            HostMsg::ArchiveWatermark {
                epoch: 5,
                contiguous_frames: 120,
                complete: true,
            },
        ] {
            let framed = encode_ctrl_msg(&msg).expect("encode ctrl");
            let (decoded, rest) =
                postcard::take_from_bytes::<HostMsg>(&framed[4..]).expect("decode ctrl");
            assert!(rest.is_empty());
            match (&msg, &decoded) {
                (
                    HostMsg::RebalanceExposure {
                        target_exposure_time_ns: a,
                    },
                    HostMsg::RebalanceExposure {
                        target_exposure_time_ns: b,
                    },
                ) => assert_eq!(a, b),
                (
                    HostMsg::TriggerPointFocus {
                        norm_x_x10000: ax,
                        norm_y_x10000: ay,
                    },
                    HostMsg::TriggerPointFocus {
                        norm_x_x10000: bx,
                        norm_y_x10000: by,
                    },
                ) => assert_eq!((ax, ay), (bx, by)),
                (
                    HostMsg::ArchiveWatermark {
                        epoch: ae,
                        contiguous_frames: ac,
                        complete: ad,
                    },
                    HostMsg::ArchiveWatermark {
                        epoch: be,
                        contiguous_frames: bc,
                        complete: bd,
                    },
                ) => assert_eq!((ae, ac, ad), (be, bc, bd)),
                _ => panic!("mismatched decoded control message"),
            }
        }
        assert_ne!(ExposureMode::AntiBlurAutoIso, ExposureMode::Manual);
    }

    #[test]
    fn decoupled_1080p_portrait_profile_selection_policy() {
        use crate::protocol::{
            MODE_RECORD, MediaProfile, compute_default_bitrate_bps, is_full_frame_aspect,
            is_standard_widescreen, live_profile_priority_key, record_profile_priority_key,
        };

        #[cfg(feature = "host")]
        {
            use crate::protocol::VideoPostParams;
            let def_post = VideoPostParams::default();
            assert_eq!(def_post, VideoPostParams::native_clear());
            assert_eq!(def_post.denoise_strength, 0);
        }

        assert!(is_standard_widescreen(1920, 1080));
        assert!(!is_standard_widescreen(1440, 1080));
        assert!(is_full_frame_aspect(1440, 1080, 4032, 3024));
        assert!(is_full_frame_aspect(1920, 1440, 4032, 3024));
        assert!(!is_full_frame_aspect(1920, 1080, 4032, 3024));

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
        let profiles = [
            mk("hs_1920x1080_240", 1920, 1080, 240, true, false),
            mk("hs_1440x1080_120", 1440, 1080, 120, true, true),
            mk("reg_1440x1080_60", 1440, 1080, 60, false, true),
            mk("reg_1440x1080_30", 1440, 1080, 30, false, true),
            mk("reg_4032x3024_60", 4032, 3024, 60, false, true),
            mk("reg_3840x2160_60", 3840, 2160, 60, false, false),
        ];

        let best_live = profiles
            .iter()
            .max_by_key(|p| live_profile_priority_key(p))
            .unwrap();
        assert_eq!(
            best_live.profile_id, "reg_1440x1080_60",
            "MODE_LIVE must pick ~1080P 4:3 <= 60fps"
        );

        let best_rec = profiles
            .iter()
            .max_by_key(|p| record_profile_priority_key(p))
            .unwrap();
        assert_eq!(
            best_rec.profile_id, "hs_1440x1080_120",
            "MODE_RECORD must pick ~1080P 4:3 highest fps without jumping to 4K/12MP"
        );
    }
}
