pub mod clock;
pub mod crypto;
pub mod protocol;
pub mod relay_link;
pub mod transport_iroh;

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
                // TLS verification across all platforms uses bundled Mozilla `webpki-roots`
                // plus Luma's pinned Root CA (`CaTlsConfig::embedded().with_extra_roots`).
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
    use crate::crypto::Lmf1Header;
    use crate::protocol::{
        FLAG_KEYFRAME, MODE_LIVE, MODE_RECORD, compute_gop_frames as compute_gop,
        encode_device_code, format_device_code_short, parse_device_code,
    };

    #[cfg(feature = "mobile-core")]
    use crate::mobile_client::ingest::MobileRamPool;

    #[test]
    fn zero_copy_lmf1_roundtrip_and_device_code_codec() {
        let hdr = Lmf1Header {
            frame_id: 123,
            gop_idr_frame_id: 120,
            capture_utc_us: 1_700_000_000_000_000,
            rotation_90: crate::protocol::Rotation90::Deg90,
            flags: FLAG_KEYFRAME as u8,
            nominal_fps: 240,
        };
        let annexb = b"\x00\x00\x00\x01\x26\x01\xaf\x88\x99hevc_idr_payload";
        let packet = hdr.pack_frame(annexb);
        assert_eq!(packet.len(), 24 + annexb.len());

        let (decoded_hdr, sliced_payload) = Lmf1Header::unpack_frame(&packet).expect("unpack");
        assert_eq!(decoded_hdr, hdr);
        assert_eq!(sliced_payload.as_ref(), annexb.as_slice());
        // Verify zero-copy pointer identity into `packet`!
        assert_eq!(sliced_payload.as_ptr(), unsafe { packet.as_ptr().add(24) });
        for code in 0..=11u8 {
            let spec = crate::protocol::ColorSpec::try_from(code).expect("valid ColorSpec");
            assert_eq!(spec.to_u8(), code);
            let encoded = hdr.with_color_spec(spec).encode();
            let decoded = Lmf1Header::decode(&encoded).expect("decode ColorSpec header");
            assert_eq!(decoded.color_spec().expect("spec"), spec);
            assert!(decoded.is_keyframe());
        }
        for bad in 12..=15u8 {
            assert!(crate::protocol::ColorSpec::try_from(bad).is_err());
            let mut raw = hdr.encode();
            raw[21] = (FLAG_KEYFRAME as u8) | (bad << crate::protocol::FLAG_COLOR_SPEC_SHIFT);
            assert!(Lmf1Header::decode(&raw).is_err());
        }
        for bad_rot in [4u8, 5, 255] {
            let mut raw = hdr.encode();
            raw[20] = bad_rot;
            assert!(Lmf1Header::decode(&raw).is_err());
        }

        // Device code 52-char Base32 roundtrip + formatting
        let sk = iroh::SecretKey::from_bytes(&[0x42u8; 32]);
        let pub_id = sk.public();
        let code = encode_device_code(&pub_id);
        assert_eq!(code.len(), 52);
        let short = format_device_code_short(code.clone());
        assert!(short.contains("..."));
        let parsed = parse_device_code(&format!(" {}-{} ", &code[..8], &code[8..]))
            .expect("parse formatted device code");
        assert_eq!(parsed, pub_id);
        assert_eq!(
            parse_device_code(&pub_id.to_string()).expect("parse 64-char hex"),
            pub_id
        );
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
            format_link_label(MobileNetworkKind::Cellular5g, LinkPathKind::MoqRelay),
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

        assert_eq!(compute_gop(MODE_RECORD, 20), 15);
        assert_eq!(compute_gop(MODE_RECORD, 60), 30);
        assert_eq!(compute_gop(MODE_RECORD, 120), 60);
        assert_eq!(compute_gop(MODE_RECORD, 240), 60);
    }

    #[test]
    fn clock() {
        let mc = MasterClock::new();
        mc.update_sample(
            &ClockPong {
                seq: 1,
                t1_mono_us: 1_000_000,
                t2_host_utc_us: 10_050_000,
                t3_host_utc_us: 10_050_100,
            },
            1_100_000,
        );
        let mono = crate::clock::clock_mono_us();
        mc.update_sample(
            &ClockPong {
                seq: 2,
                t1_mono_us: mono - 2_000,
                t2_host_utc_us: 1_000_000_000 + mono - 1_000,
                t3_host_utc_us: 1_000_000_000 + mono - 900,
            },
            mono,
        );
        let mapped = mc.mono_to_utc_us(mono);
        assert!(mapped > 1_000_000_000);
        assert!(mc.is_synchronized());
    }

    #[cfg(feature = "mobile-core")]
    #[test]
    fn mobile_ram_pool_budget_and_pressure() {
        let pool = MobileRamPool::new(0);
        // Starts in bounded 4 MiB live tier so MODE_LIVE never leaks 512 MiB of stale groups.
        assert_eq!(crate::protocol::LIVE_MOBILE_RAM_BUDGET_BYTES, 4 << 20);
        assert_eq!(
            pool.pool().capacity(),
            Some(crate::protocol::LIVE_MOBILE_RAM_BUDGET_BYTES)
        );
        assert_eq!(pool.pool().expiry(), None);
        assert_eq!(pool.ram_used_bytes(), 0);

        // Under OS memory pressure in LIVE mode, shrinks down to 2 MiB floor and recovers cleanly.
        pool.set_memory_pressure(true);
        assert_eq!(pool.pool().capacity(), Some(2 << 20));
        pool.set_memory_pressure(false);
        assert_eq!(
            pool.pool().capacity(),
            Some(crate::protocol::LIVE_MOBILE_RAM_BUDGET_BYTES)
        );

        // Expands to 512 MiB during MODE_RECORD and halves reversibly under critical memory pressure.
        pool.set_record_hold(true);
        assert_eq!(
            pool.pool().capacity(),
            Some(crate::protocol::DEFAULT_MOBILE_RAM_BUDGET_BYTES)
        );
        pool.set_memory_pressure(true);
        assert_eq!(
            pool.pool().capacity(),
            Some(crate::protocol::DEFAULT_MOBILE_RAM_BUDGET_BYTES / 2)
        );
        pool.set_memory_pressure(false);
        assert_eq!(
            pool.pool().capacity(),
            Some(crate::protocol::DEFAULT_MOBILE_RAM_BUDGET_BYTES)
        );

        // Shrinks back to 4 MiB immediately once ArchiveDrained releases record hold.
        pool.set_record_hold(false);
        assert_eq!(
            pool.pool().capacity(),
            Some(crate::protocol::LIVE_MOBILE_RAM_BUDGET_BYTES)
        );
    }

    #[cfg(feature = "host")]
    #[tokio::test]
    async fn dual_mode_subscriber_update_zero_reconnect() {
        use bytes::Bytes;
        use moq_net::Timescale;
        use moq_net::Timestamp;
        use moq_net::frame::Frame;
        use moq_net::origin::{Config as OriginConfig, Producer as OriginProducer, RouteOptions};
        use moq_net::track::Info as TrackInfo;

        let (origin, driver) = OriginProducer::new(OriginConfig::default());
        let driver_task = tokio::spawn(async move {
            let _ = moq_net::clock::run(driver).await;
        });

        let route = origin
            .route("luma/s1/cam1", RouteOptions::default())
            .expect("route");
        route.announce().expect("announce");

        let mut info = TrackInfo::default();
        info.timescale = Some(Timescale::MILLI);
        info.max_age = None;
        let producer = route
            .broadcast()
            .create_track("video_e1", info)
            .expect("create track");

        for key in 0..3u64 {
            let g = producer
                .append_group(Frame::new(
                    Timestamp::from_millis(key * 1000).unwrap(),
                    Bytes::from(format!("grp-{key}")),
                ))
                .expect("append");
            g.finish().expect("finish");
        }

        let broadcast = origin
            .consume()
            .request("luma/s1/cam1", None)
            .await
            .expect("request broadcast");
        let consumer = broadcast.track("video_e1").expect("track consumer");
        let mut subscriber = consumer
            .subscribe(crate::host::live_subscription())
            .await
            .expect("subscribe");

        let g3 = producer
            .append_group(Frame::new(
                Timestamp::from_millis(3000).unwrap(),
                Bytes::from_static(b"grp-3"),
            ))
            .expect("append g3");
        g3.finish().expect("finish g3");

        let recv_g3 = kio::wait(|w| subscriber.poll_recv_group(w))
            .await
            .expect("poll")
            .expect("group 3");
        assert_eq!(recv_g3.start, 3000);

        // Hot-switch in-place via Subscriber::update to Dual-Mode (MODE_RECORD) with zero reconnect!
        subscriber
            .update(crate::host::dual_mode_record_subscription(0))
            .expect("hot update subscription");

        let g4 = producer
            .append_group(Frame::new(
                Timestamp::from_millis(4000).unwrap(),
                Bytes::from_static(b"grp-4"),
            ))
            .expect("append g4");
        g4.finish().expect("finish g4");

        let mut received_keys = Vec::new();
        for _ in 0..4 {
            let g = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                kio::wait(|w| subscriber.poll_recv_group(w)),
            )
            .await
            .expect("timeout receiving dual-mode group")
            .expect("poll ok")
            .expect("group present");
            received_keys.push(g.start);
        }
        assert!(
            received_keys.contains(&4000),
            "live group 4000ms must arrive with top priority: {received_keys:?}"
        );
        assert!(
            received_keys.contains(&0) && received_keys.contains(&1000),
            "backfill history must arrive via same subscriber without reconnect: {received_keys:?}"
        );

        drop(route);
        drop(origin);
        driver_task.abort();
    }

    #[cfg(all(feature = "host", feature = "mobile-core"))]
    #[tokio::test]
    async fn next_epoch_preempts_old_backlog() {
        use crate::host::{LumaHost, LumaHostConfig};
        use crate::protocol::{
            IrohRelayMode, MobileEvent, MobileEventListener, NetHostEvent, SessionStoreReader,
        };
        use std::sync::Arc;

        let cfg = LumaHostConfig {
            iroh_relay_mode: IrohRelayMode::Disabled,
            moq_relay_url: "disabled".to_string(),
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
            device_model: "TestPhone".to_string(),
            os: "TestOS".to_string(),
            os_version: "1.0".to_string(),
            secret_path: tmp_dir.join("secret.txt").to_string_lossy().into_owned(),
            paired_host_path: tmp_dir.join("paired.json").to_string_lossy().into_owned(),
            ram_budget_bytes: 16 * 1024 * 1024,
            iroh_relay_url: "disabled".to_string(),
            iroh_relay_token: String::new(),
            moq_relay_url: "disabled".to_string(),
            moq_relay_token: String::new(),
        };
        let client = crate::mobile_client::LumaMobileClient::new(
            client_cfg,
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
                live_profile_id: "1080p60".to_string(),
                live_bitrate_bps: 6_000_000,
                record_profile_id: "1080p120".to_string(),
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
        host.register_addr_hint(mob_addr);

        let host_addr = host.endpoint().addr();
        let host_ip_csv: String = host_addr
            .ip_addrs()
            .map(|s| s.to_string())
            .collect::<Vec<_>>()
            .join(",");
        client.add_lan_addr(host.host_device_code(), host_ip_csv);

        let bound = host
            .bind_device_by_code(
                &client.device_code(),
                Some("TestPC".to_string()),
                tokio_util::sync::CancellationToken::new(),
            )
            .await
            .expect("bind_device_by_code");
        assert_eq!(bound.device_id, "cam-1001");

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
                width: 1920,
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
                width: 1920,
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

        use crate::protocol::{SessionStoreReader, TrackSpec};
        use crate::unified_store::{IngestFrame, UnifiedSessionStore};

        let store = UnifiedSessionStore::with_limits("sess-pageout", 1, 128 * 1024, 64 * 1024);
        let spec = TrackSpec {
            width: 1920,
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
                        group_key: gop_idr as u64,
                        frame_id: idx,
                        gop_idr_frame_id: gop_idr,
                        pts_us: (idx as i64) * 16_666,
                        capture_utc_us: 1_700_000_000_000_000 + (idx as i64) * 16_666,
                        flags,
                        annexb_bytes: bytes,
                    },
                    Some(spec),
                )
                .expect("append frame");
        }

        assert!(
            store.tempfile_bytes(device_id) > 0,
            "excess slabs must page out to anonymous tempfile"
        );
        assert!(
            store.hot_ram_bytes() <= 128 * 1024,
            "hot_ram_bytes {} must stay within budget",
            store.hot_ram_bytes()
        );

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
            .archive_and_hot_swap_to_mmap(device_id, out_dir, &cancel)
            .expect("archive_and_hot_swap_to_mmap");
        assert_eq!(mp4_filename, "cam-1.mp4");
        assert!(archived_bytes > 0);
        assert_eq!(
            store.hot_ram_bytes(),
            0,
            "all RAM slabs must be freed after mmap swap"
        );
        assert!(store.is_mmap_backed(device_id));
        assert!(out_dir.join(&mp4_filename).is_file());

        store
            .with_encoded_frame(device_id, 0, |pkt| {
                assert!(!pkt.annexb_bytes.is_empty());
                assert!(crate::protocol::annexb_has_parameter_sets(
                    &pkt.annexb_bytes
                ));
            })
            .expect("read mmap frame 0");
        store
            .with_encoded_frame(device_id, 9, |pkt| {
                assert_eq!(pkt.annexb_bytes.as_ref(), p_frame.as_slice());
            })
            .expect("read mmap frame 9");

        // Verify pre-cancelled archive creates neither .mp4 nor .mp4.tmp
        let cancel_tmp = tempfile::tempdir().expect("cancel tempdir");
        let cancelled = AtomicBool::new(true);
        assert!(
            store
                .archive_and_hot_swap_to_mmap(device_id, cancel_tmp.path(), &cancelled)
                .is_err()
        );
        assert!(
            std::fs::read_dir(cancel_tmp.path())
                .unwrap()
                .next()
                .is_none()
        );

        drop(store);
    }

    #[test]
    fn video_post_params_and_control_frame_roundtrip() {
        use crate::protocol::{
            ExposureMode, HostMsg, PRESET_SMART_ANTI_BLUR, PersistedPairedDevice,
            PersistedPairedStore, VideoPostParams, encode_ctrl_msg,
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
            next_cam_seq: 2,
            devices: vec![PersistedPairedDevice {
                device_id: "cam-1001".to_string(),
                peer_endpoint_id: "abc".to_string(),
                alias: "Phone".to_string(),
                saved_selection: None,
                active_preset: PRESET_SMART_ANTI_BLUR.to_string(),
                saved_post: VideoPostParams::smart_anti_blur(),
            }],
        };
        let encoded = serde_json::to_string(&store).expect("encode store");
        let parsed: PersistedPairedStore = serde_json::from_str(&encoded).expect("decode store");
        assert_eq!(parsed, store);

        // Verify new control wire variants encode/decode cleanly via postcard
        for msg in [
            HostMsg::RebalanceExposure {
                target_exposure_time_ns: 3_333_333,
            },
            HostMsg::TriggerPointFocus {
                norm_x_x10000: 4250,
                norm_y_x10000: 6180,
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
                _ => panic!("mismatched decoded control message"),
            }
        }
        assert_ne!(ExposureMode::AntiBlurAutoIso, ExposureMode::Manual);
    }

    #[test]
    fn dynamic_bitrate_open_gate_aspect_and_uncapped_profile_policy() {
        use crate::protocol::{
            MODE_LIVE, MODE_RECORD, MediaProfile, VideoPostParams, compute_default_bitrate_bps,
            is_full_frame_aspect, is_standard_widescreen, live_profile_priority_key,
            record_profile_priority_key,
        };

        // 1. Default VideoPostParams has zero desktop secondary blur
        let def_post = VideoPostParams::default();
        assert_eq!(def_post, VideoPostParams::native_clear());
        assert_eq!(def_post.denoise_strength, 0);
        assert_eq!(def_post.saturation, 500);
        assert_eq!(def_post.color_temp, 0);

        // 2. Widescreen predicate covers exact & macroblock-aligned 16:9, excludes 4:3 / 1:1 / 20:9 / 3:2
        for (w, h) in [
            (640, 360),
            (864, 480),
            (1280, 720),
            (1920, 1080),
            (2560, 1440),
            (3280, 1856),
            (3840, 2160),
            (4096, 2304),
        ] {
            assert!(is_standard_widescreen(w, h), "{w}x{h} should be widescreen");
        }
        for (w, h) in [
            (640, 480),
            (720, 480),
            (1080, 1080),
            (1440, 1080),
            (2160, 1080),
            (2412, 1080),
            (4096, 3072),
            (0, 720),
        ] {
            assert!(
                !is_standard_widescreen(w, h),
                "{w}x{h} should be special ratio"
            );
        }

        // 2b. Full-frame sensor aspect ratio check (3% tolerance)
        for (w, h) in [
            (4096, 3072),
            (4032, 3024),
            (4000, 3000),
            (2880, 2160),
            (1440, 1080),
            (1280, 960),
            (640, 480),
            (1440, 1056), // macroblock-aligned within 3% of 4:3
        ] {
            assert!(
                is_full_frame_aspect(w, h, 4032, 3024),
                "{w}x{h} should match 4:3 full sensor"
            );
        }
        for (w, h) in [
            (3840, 2160), // 16:9 crop
            (1920, 1080), // 16:9 crop
            (1280, 720),  // 16:9 crop
            (1620, 1080), // 3:2 crop
            (1080, 1080), // 1:1 crop
            (0, 720),
            (-1280, 960),
            (1280, 960),
        ] {
            let sensor = if (w, h) == (1280, 960) {
                (0, 0)
            } else {
                (4032, 3024)
            };
            assert!(
                !is_full_frame_aspect(w, h, sensor.0, sensor.1),
                "{w}x{h} should not match sensor {sensor:?}"
            );
        }
        assert!(is_full_frame_aspect(3840, 2160, 3840, 2160));
        assert!(!is_full_frame_aspect(4096, 3072, 3840, 2160));

        // 3. Dynamic bitrate scales monotonically across 360p..4K and 15..240fps
        let b_360 = compute_default_bitrate_bps(MODE_LIVE, 640, 360, 30);
        let b_720 = compute_default_bitrate_bps(MODE_LIVE, 1280, 720, 30);
        let b_1080 = compute_default_bitrate_bps(MODE_LIVE, 1920, 1080, 30);
        let b_4k = compute_default_bitrate_bps(MODE_LIVE, 3840, 2160, 30);
        assert_eq!(b_720, 3_000_000);
        assert!(b_360 < b_720 && b_720 < b_1080 && b_1080 < b_4k);
        assert!(b_360 >= 800_000 && b_4k <= 25_000_000);

        let r_720_30 = compute_default_bitrate_bps(MODE_RECORD, 1280, 720, 30);
        let r_1080_60 = compute_default_bitrate_bps(MODE_RECORD, 1920, 1080, 60);
        let r_1080_120 = compute_default_bitrate_bps(MODE_RECORD, 1920, 1080, 120);
        let r_1080_240 = compute_default_bitrate_bps(MODE_RECORD, 1920, 1080, 240);
        assert!(r_720_30 < r_1080_60 && r_1080_60 < r_1080_120 && r_1080_120 < r_1080_240);
        for (w, h, fps) in [
            (640, 360, 30),
            (1280, 720, 30),
            (1920, 1080, 30),
            (1920, 1440, 30),
            (3840, 2160, 30),
            (4032, 3024, 30),
            (4096, 3072, 30),
        ] {
            let live_bps = compute_default_bitrate_bps(MODE_LIVE, w, h, fps);
            let rec_bps = compute_default_bitrate_bps(MODE_RECORD, w, h, fps);
            assert!(
                live_bps < rec_bps,
                "MODE_LIVE bitrate ({live_bps}) must stay strictly below MODE_RECORD ({rec_bps}) at {w}x{h}@{fps}"
            );
        }

        // 4. Open Gate priority (both MODE_RECORD & MODE_LIVE):
        //    is_full_frame > uncapped max area (no 2_400_000 cap) > max fps > !constrained_high_speed > bitrate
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
        let recs = [
            mk("hs_1920x1080_240", 1920, 1080, 240, true, false),
            mk("hs_1920x1080_120", 1920, 1080, 120, true, false),
            mk("reg_3840x2160_60", 3840, 2160, 60, false, false),
            mk("reg_1440x1080_60", 1440, 1080, 60, false, true),
            mk("reg_4032x3024_30", 4032, 3024, 30, false, true),
            mk("reg_4032x3024_60", 4032, 3024, 60, false, true),
            mk("hs_4032x3024_60", 4032, 3024, 60, true, true),
        ];
        let best_rec = recs
            .iter()
            .max_by_key(|p| record_profile_priority_key(p))
            .unwrap();
        assert_eq!(best_rec.profile_id, "reg_4032x3024_60");

        let lives = [
            mk("live_640x360_30", 640, 360, 30, false, false),
            mk("live_1280x720_30", 1280, 720, 30, false, false),
            mk("live_3840x2160_60", 3840, 2160, 60, false, false),
            mk("live_1440x1080_60", 1440, 1080, 60, false, true),
            mk("live_4096x3072_30", 4096, 3072, 30, false, true),
            mk("live_4096x3072_60", 4096, 3072, 60, false, true),
        ];
        let best_live = lives
            .iter()
            .max_by_key(|p| live_profile_priority_key(p))
            .unwrap();
        assert_eq!(best_live.profile_id, "live_4096x3072_60");

        // When no full-frame profile is offered, uncapped area still wins over 2.4M cap / 120fps
        let cropped_only = [
            mk("hs_1920x1080_120", 1920, 1080, 120, true, false),
            mk("reg_3840x2160_60", 3840, 2160, 60, false, false),
        ];
        let best_cropped = cropped_only
            .iter()
            .max_by_key(|p| record_profile_priority_key(p))
            .unwrap();
        assert_eq!(best_cropped.profile_id, "reg_3840x2160_60");
    }
}
