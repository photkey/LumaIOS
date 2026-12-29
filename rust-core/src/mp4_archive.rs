use std::fs::File;
use std::io::{BufWriter, Seek, SeekFrom, Write};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use bytes::Bytes;
use shiguredo_mp4::boxes::{
    Hvc1Box, HvccBox, HvccNalUintArray, SampleEntry, VisualSampleEntryFields,
};
use shiguredo_mp4::mux::{
    Mp4FileMuxer, Mp4FileMuxerOptions, Sample as MuxSample, estimate_maximum_moov_box_size,
};
use shiguredo_mp4::{TrackKind, Uint};

use crate::protocol::{
    FLAG_KEYFRAME, HevcParameterSets, Rotation90, TrackSpec, annexb_to_hvc1_sample_into,
    annexb_to_hvc1_sample_no_ps_into,
};

const MP4_MUX_BUF_WRITER_BYTES: usize = 4 * 1024 * 1024;
/// Upper bound on any single MP4 `stts` frame duration (1 second) so mid-recording clock-sync
/// jumps never freeze playback or corrupt track duration.
const MAX_MP4_FRAME_DURATION_US: i64 = 1_000_000;

#[derive(Debug, Clone, Copy)]
pub struct ArchiveSampleMeta {
    pub frame_id: u32,
    pub flags: u32,
    pub capture_utc_us: i64,
}

pub struct ArchiveResult {
    pub mp4_path: PathBuf,
    pub total_bytes: u64,
}

pub(crate) fn commit_faststart_mp4_tmp(tmp_path: &Path, mp4_path: &Path) -> Result<(), String> {
    crate::crypto::rename_file_with_retry(tmp_path, mp4_path)
}

/// Streams HEVC samples frame-by-frame into a Faststart `.mp4.tmp` using zero-copy `Bytes`
/// borrowing for in-memory frames, a single cold-frame scratch buffer for spilled frames,
/// and a 4 MiB buffered disk writer, closing the file handle immediately upon completion.
pub(crate) fn write_faststart_mp4_streaming_to_tmp<F, P>(
    tmp_path: &Path,
    mp4_path: &Path,
    spec: TrackSpec,
    metas: &[ArchiveSampleMeta],
    read_annexb: F,
    on_progress: P,
    cancel: &AtomicBool,
) -> Result<ArchiveResult, String>
where
    F: FnMut(usize, &mut Vec<u8>) -> Result<Option<Bytes>, String>,
    P: FnMut(u32),
{
    if metas.is_empty() {
        return Err("cannot archive empty track to MP4".to_string());
    }
    if cancel.load(Ordering::Acquire) {
        return Err("archive cancelled".to_string());
    }
    if let Some(parent) = mp4_path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("create archive dir '{}': {e}", parent.display()))?;
    }

    let res = write_faststart_mp4_inner(
        tmp_path,
        mp4_path,
        spec,
        metas,
        read_annexb,
        on_progress,
        cancel,
    );
    if res.is_err() {
        let _ = std::fs::remove_file(tmp_path);
    }
    res
}

fn write_faststart_mp4_inner<F, P>(
    tmp_path: &Path,
    mp4_path: &Path,
    spec: TrackSpec,
    metas: &[ArchiveSampleMeta],
    mut read_annexb: F,
    mut on_progress: P,
    cancel: &AtomicBool,
) -> Result<ArchiveResult, String>
where
    F: FnMut(usize, &mut Vec<u8>) -> Result<Option<Bytes>, String>,
    P: FnMut(u32),
{
    let raw_file = File::create(tmp_path)
        .map_err(|e| format!("create tmp mp4 '{}': {e}", tmp_path.display()))?;
    let mut writer = BufWriter::with_capacity(MP4_MUX_BUF_WRITER_BYTES, raw_file);

    let reserved_moov_box_size = estimate_maximum_moov_box_size(&[metas.len()]) + 2048;
    let options = Mp4FileMuxerOptions {
        reserved_moov_box_size,
        ..Default::default()
    };
    let mut muxer =
        Mp4FileMuxer::with_options(options).map_err(|e| format!("init mp4 muxer: {e}"))?;

    let initial_bytes = muxer.initial_boxes_bytes();
    writer
        .write_all(initial_bytes)
        .map_err(|e| format!("write mp4 initial boxes: {e}"))?;
    let mut cursor_pos = initial_bytes.len() as u64;

    let mut scratch_cold_annexb = Vec::new();
    let mut scratch_hvc1 = Vec::with_capacity(256 * 1024);

    let mut collected_ps = HevcParameterSets::default();
    let mut scanned_keyframes = 0usize;
    for (idx, meta) in metas.iter().enumerate() {
        if (meta.flags & FLAG_KEYFRAME) == 0 {
            continue;
        }
        if cancel.load(Ordering::Acquire) {
            return Err("archive cancelled".to_string());
        }
        let shared = read_annexb(idx, &mut scratch_cold_annexb)?;
        let annexb_slice = shared.as_deref().unwrap_or(&scratch_cold_annexb);
        let ps = annexb_to_hvc1_sample_into(annexb_slice, &mut scratch_hvc1);
        if collected_ps.vps.is_empty() && !ps.vps.is_empty() {
            collected_ps.vps = ps.vps;
        }
        if collected_ps.sps.is_empty() && !ps.sps.is_empty() {
            collected_ps.sps = ps.sps;
        }
        if collected_ps.pps.is_empty() && !ps.pps.is_empty() {
            collected_ps.pps = ps.pps;
        }
        scanned_keyframes += 1;
        let has_sps_pps = !collected_ps.sps.is_empty() && !collected_ps.pps.is_empty();
        if has_sps_pps && (!collected_ps.vps.is_empty() || scanned_keyframes >= 2) {
            break;
        }
    }
    if collected_ps.sps.is_empty() || collected_ps.pps.is_empty() {
        for (idx, meta) in metas.iter().enumerate().take(16) {
            if (meta.flags & FLAG_KEYFRAME) != 0 {
                continue;
            }
            if cancel.load(Ordering::Acquire) {
                return Err("archive cancelled".to_string());
            }
            let shared = read_annexb(idx, &mut scratch_cold_annexb)?;
            let annexb_slice = shared.as_deref().unwrap_or(&scratch_cold_annexb);
            let ps = annexb_to_hvc1_sample_into(annexb_slice, &mut scratch_hvc1);
            if collected_ps.vps.is_empty() && !ps.vps.is_empty() {
                collected_ps.vps = ps.vps;
            }
            if collected_ps.sps.is_empty() && !ps.sps.is_empty() {
                collected_ps.sps = ps.sps;
            }
            if collected_ps.pps.is_empty() && !ps.pps.is_empty() {
                collected_ps.pps = ps.pps;
            }
            if !collected_ps.sps.is_empty() && !collected_ps.pps.is_empty() {
                break;
            }
        }
    }

    if collected_ps.sps.is_empty() || collected_ps.pps.is_empty() {
        return Err(
            "cannot archive MP4: track is missing required HEVC SPS/PPS parameter sets".to_string(),
        );
    }

    let mut active_ps = collected_ps;
    let initial_sample_entry = build_hevc_sample_entry(spec, &active_ps);

    let timescale = NonZeroU32::new(1_000_000).expect("non-zero");
    let default_duration_us: u32 = if spec.nominal_fps > 0 {
        (1_000_000u32 / (spec.nominal_fps as u32)).max(1)
    } else {
        16_666
    };

    let mut reported_frames = 0usize;
    for (idx, s) in metas.iter().enumerate() {
        if cancel.load(Ordering::Acquire) {
            return Err("archive cancelled".to_string());
        }
        let shared = read_annexb(idx, &mut scratch_cold_annexb)?;
        let annexb_slice = shared.as_deref().unwrap_or(&scratch_cold_annexb);
        let sample_entry = if (s.flags & FLAG_KEYFRAME) != 0 {
            let ps = annexb_to_hvc1_sample_into(annexb_slice, &mut scratch_hvc1);
            if idx == 0 {
                Some(initial_sample_entry.clone())
            } else if !ps.sps.is_empty()
                && !ps.pps.is_empty()
                && (ps.sps != active_ps.sps || ps.pps != active_ps.pps)
            {
                if !ps.vps.is_empty() {
                    active_ps.vps = ps.vps;
                }
                active_ps.sps = ps.sps;
                active_ps.pps = ps.pps;
                Some(build_hevc_sample_entry(spec, &active_ps))
            } else {
                None
            }
        } else {
            annexb_to_hvc1_sample_no_ps_into(annexb_slice, &mut scratch_hvc1);
            if idx == 0 {
                Some(initial_sample_entry.clone())
            } else {
                None
            }
        };
        let duration = if idx + 1 < metas.len() {
            let delta = metas[idx + 1]
                .capture_utc_us
                .saturating_sub(s.capture_utc_us);
            if delta > 0 && delta <= MAX_MP4_FRAME_DURATION_US {
                delta as u32
            } else {
                default_duration_us
            }
        } else {
            default_duration_us
        };

        let data_offset = cursor_pos;
        writer
            .write_all(&scratch_hvc1)
            .map_err(|e| format!("write mp4 sample {idx}: {e}"))?;
        cursor_pos += scratch_hvc1.len() as u64;

        let mux_sample = MuxSample {
            track_kind: TrackKind::Video,
            sample_entry,
            keyframe: (s.flags & FLAG_KEYFRAME) != 0,
            timescale,
            duration,
            composition_time_offset: None,
            data_offset,
            data_size: scratch_hvc1.len(),
        };
        muxer
            .append_sample(&mux_sample)
            .map_err(|e| format!("append mp4 sample {idx}: {e}"))?;

        if ((idx + 1) & 63) == 0 || idx + 1 == metas.len() {
            let done_now = idx + 1;
            let delta = (done_now - reported_frames) as u32;
            reported_frames = done_now;
            on_progress(delta);
        }
    }

    if cancel.load(Ordering::Acquire) {
        return Err("archive cancelled".to_string());
    }

    let mut file = writer
        .into_inner()
        .map_err(|e| format!("flush tmp mp4 buffer: {}", e.error()))?;

    let finalized = muxer
        .finalize()
        .map_err(|e| format!("finalize mp4 muxer: {e}"))?;

    let tkhd_matrix = orientation_matrix(spec.rotation_90, spec.mirror_h);
    let mut final_end_bytes = cursor_pos;
    for (offset, bytes) in finalized.offset_and_bytes_pairs() {
        if cancel.load(Ordering::Acquire) {
            return Err("archive cancelled".to_string());
        }
        let mut owned = bytes.to_vec();
        patch_tkhd_matrix_if_present(&mut owned, &tkhd_matrix);
        file.seek(SeekFrom::Start(offset))
            .map_err(|e| format!("seek mp4 finalize patch at {offset}: {e}"))?;
        file.write_all(&owned)
            .map_err(|e| format!("write mp4 finalize patch at {offset}: {e}"))?;
        final_end_bytes = final_end_bytes.max(offset.saturating_add(owned.len() as u64));
    }
    tracing::info!(
        path = %mp4_path.display(),
        rotation_90 = ?spec.rotation_90,
        mirror_h = spec.mirror_h,
        "wrote mp4 tkhd orientation matrix"
    );

    if cancel.load(Ordering::Acquire) {
        return Err("archive cancelled".to_string());
    }

    file.sync_all()
        .map_err(|e| format!("sync tmp mp4 '{}': {e}", tmp_path.display()))?;
    drop(file);

    Ok(ArchiveResult {
        mp4_path: mp4_path.to_path_buf(),
        total_bytes: final_end_bytes,
    })
}

/// Unescapes up to `limit` RBSP payload bytes from an HEVC NAL unit (`raw[2..]`),
/// stripping `0x00, 0x00, 0x03` emulation-prevention bytes.
fn unescape_sps_rbsp_prefix(nal: &[u8], limit: usize) -> Vec<u8> {
    let payload = nal.get(2..).unwrap_or(&[]);
    let mut rbsp = Vec::with_capacity(limit.min(payload.len()));
    let mut zeros = 0u8;
    for &b in payload {
        if zeros >= 2 && b == 0x03 {
            zeros = 0;
            continue;
        }
        rbsp.push(b);
        if rbsp.len() >= limit {
            break;
        }
        zeros = if b == 0 { zeros.saturating_add(1) } else { 0 };
    }
    rbsp
}

fn build_hevc_sample_entry(spec: TrackSpec, ps: &HevcParameterSets) -> SampleEntry {
    let mut nalu_arrays = Vec::new();
    if !ps.vps.is_empty() {
        nalu_arrays.push(HvccNalUintArray {
            array_completeness: Uint::new(1),
            nal_unit_type: Uint::new(32),
            nalus: ps.vps.clone(),
        });
    }
    if !ps.sps.is_empty() {
        nalu_arrays.push(HvccNalUintArray {
            array_completeness: Uint::new(1),
            nal_unit_type: Uint::new(33),
            nalus: ps.sps.clone(),
        });
    }
    if !ps.pps.is_empty() {
        nalu_arrays.push(HvccNalUintArray {
            array_completeness: Uint::new(1),
            nal_unit_type: Uint::new(34),
            nalus: ps.pps.clone(),
        });
    }

    let mut general_profile_space = 0u8;
    let mut general_tier_flag = 0u8;
    let mut general_profile_idc = 1u8;
    let mut general_profile_compatibility_flags = 0x6000_0000u32;
    let mut general_constraint_indicator_flags = 0xb000_0000_0000u64;
    let mut general_level_idc = 120u8;
    let mut min_spatial_segmentation_idc = 0u16;
    let mut chroma_format_idc = 1u8;
    let mut bit_depth_luma_minus8 = 0u8;
    let mut bit_depth_chroma_minus8 = 0u8;
    let mut num_temporal_layers = 1u8;
    let mut temporal_id_nested = 1u8;

    if let Some(sps_raw) = ps.sps.first() {
        let rbsp = unescape_sps_rbsp_prefix(sps_raw, 16);
        if rbsp.len() >= 12 {
            num_temporal_layers = ((rbsp[0] >> 1) & 0x07).saturating_add(1);
            temporal_id_nested = rbsp[0] & 0x01;
            general_constraint_indicator_flags =
                u64::from_be_bytes([0, 0, rbsp[6], rbsp[7], rbsp[8], rbsp[9], rbsp[10], rbsp[11]]);
        }
        if let Ok(sps) = kodecs_h265::Sps::parse(sps_raw, sps_raw.len()) {
            let ptl = &sps.profile_tier_level;
            general_profile_space = ptl.general.profile_space & 0x03;
            general_tier_flag = u8::from(ptl.general.tier_flag);
            general_profile_idc = ptl.general.profile_idc & 0x1f;
            general_profile_compatibility_flags = ptl.general.profile_compatibility_flags();
            general_level_idc = ptl.general_level_idc;
            min_spatial_segmentation_idc =
                sps.vui_parameters.min_spatial_segmentation_idc.min(0x0fff);
            chroma_format_idc = sps.chroma_format_idc & 0x03;
            bit_depth_luma_minus8 = sps.bit_depth_luma_minus8 & 0x07;
            bit_depth_chroma_minus8 = sps.bit_depth_chroma_minus8 & 0x07;
        }
    }

    let hvcc_box = HvccBox {
        general_profile_space: Uint::new(general_profile_space),
        general_tier_flag: Uint::new(general_tier_flag),
        general_profile_idc: Uint::new(general_profile_idc),
        general_profile_compatibility_flags,
        general_constraint_indicator_flags: Uint::new(general_constraint_indicator_flags),
        general_level_idc,
        min_spatial_segmentation_idc: Uint::new(min_spatial_segmentation_idc),
        parallelism_type: Uint::new(0),
        chroma_format_idc: Uint::new(chroma_format_idc),
        bit_depth_luma_minus8: Uint::new(bit_depth_luma_minus8),
        bit_depth_chroma_minus8: Uint::new(bit_depth_chroma_minus8),
        avg_frame_rate: 0,
        constant_frame_rate: Uint::new(0),
        num_temporal_layers: Uint::new(num_temporal_layers),
        temporal_id_nested: Uint::new(temporal_id_nested),
        length_size_minus_one: Uint::new(3),
        nalu_arrays,
    };

    let (colour_primaries, transfer_characteristics, matrix_coefficients, full_range) =
        spec.color_spec.nclx_codes();
    let mut colr_payload = Vec::with_capacity(11);
    colr_payload.extend_from_slice(b"nclx");
    colr_payload.extend_from_slice(&colour_primaries.to_be_bytes());
    colr_payload.extend_from_slice(&transfer_characteristics.to_be_bytes());
    colr_payload.extend_from_slice(&matrix_coefficients.to_be_bytes());
    colr_payload.push(if full_range { 0x80 } else { 0x00 });
    let colr_box = shiguredo_mp4::boxes::UnknownBox {
        box_type: shiguredo_mp4::BoxType::Normal(*b"colr"),
        box_size: shiguredo_mp4::BoxSize::U32(8 + colr_payload.len() as u32),
        payload: colr_payload,
    };

    SampleEntry::Hvc1(Hvc1Box {
        visual: VisualSampleEntryFields {
            data_reference_index: VisualSampleEntryFields::DEFAULT_DATA_REFERENCE_INDEX,
            width: spec.width.max(16),
            height: spec.height.max(16),
            horizresolution: VisualSampleEntryFields::DEFAULT_HORIZRESOLUTION,
            vertresolution: VisualSampleEntryFields::DEFAULT_VERTRESOLUTION,
            frame_count: VisualSampleEntryFields::DEFAULT_FRAME_COUNT,
            compressorname: VisualSampleEntryFields::NULL_COMPRESSORNAME,
            depth: VisualSampleEntryFields::DEFAULT_DEPTH,
        },
        hvcc_box,
        unknown_boxes: vec![colr_box],
    })
}

pub fn orientation_matrix(rotation_90: Rotation90, mirror_h: bool) -> [i32; 9] {
    let mut matrix = match rotation_90 {
        Rotation90::Deg0 => [0x0001_0000, 0, 0, 0, 0x0001_0000, 0, 0, 0, 0x4000_0000],
        Rotation90::Deg90 => [0, 0x0001_0000, 0, -0x0001_0000, 0, 0, 0, 0, 0x4000_0000],
        Rotation90::Deg180 => [-0x0001_0000, 0, 0, 0, -0x0001_0000, 0, 0, 0, 0x4000_0000],
        Rotation90::Deg270 => [0, -0x0001_0000, 0, 0x0001_0000, 0, 0, 0, 0, 0x4000_0000],
    };
    if mirror_h {
        matrix[0] = -matrix[0];
        matrix[3] = -matrix[3];
    }
    matrix
}

fn patch_tkhd_matrix_if_present(buf: &mut [u8], matrix: &[i32; 9]) {
    let mut i = 0usize;
    while i + 12 <= buf.len() {
        if &buf[i + 4..i + 8] == b"tkhd" {
            let box_size =
                u32::from_be_bytes([buf[i], buf[i + 1], buf[i + 2], buf[i + 3]]) as usize;
            let version = buf[i + 8];
            let matrix_rel = if version == 1 {
                8 + 4 + 32 + 16
            } else if version == 0 {
                8 + 4 + 20 + 16
            } else {
                i += 1;
                continue;
            };
            let expected_size = matrix_rel + 36 + 8;
            if box_size == expected_size && i + box_size <= buf.len() {
                let m_start = i + matrix_rel;
                for (k, val) in matrix.iter().enumerate() {
                    let off = m_start + k * 4;
                    buf[off..off + 4].copy_from_slice(&val.to_be_bytes());
                }
                i += box_size;
                continue;
            }
        }
        i += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hvcc_box_extracts_dynamic_sps_level_and_profile() {
        // Real HEVC SPS based on libx265 test vector patched to High Tier, Main 10, Level 5.2 (156).
        let mut sps_nal = vec![
            0x42, 0x01, 0x01, 0x22, 0x20, 0x00, 0x00, 0x03, 0x00, 0x90, 0x00, 0x00, 0x03, 0x00,
            0x00, 0x03, 0x00, 156, 0xa0, 0x20, 0x81, 0x05, 0x96, 0x56, 0x59, 0x24, 0xca, 0xf0,
            0x16, 0x80, 0x80, 0x00, 0x00, 0x03, 0x00, 0x80, 0x00, 0x00, 0x0f, 0x04,
        ];
        // Verify `kodecs_h265::Sps::parse` accepts it cleanly.
        let parsed = kodecs_h265::Sps::parse(&sps_nal, sps_nal.len()).expect("valid HEVC SPS");
        assert_eq!(parsed.profile_tier_level.general_level_idc, 156);
        assert!(parsed.profile_tier_level.general.tier_flag);
        assert_eq!(parsed.profile_tier_level.general.profile_idc, 2);

        let ps = HevcParameterSets {
            vps: Vec::new(),
            sps: vec![std::mem::take(&mut sps_nal)],
            pps: Vec::new(),
        };
        let entry = build_hevc_sample_entry(
            TrackSpec {
                width: 1920,
                height: 1080,
                nominal_fps: 240,
                rotation_90: Rotation90::Deg0,
                mirror_h: false,
                color_spec: crate::protocol::ColorSpec {
                    matrix: crate::protocol::ColorMatrix::Bt601,
                    range: crate::protocol::ColorRange::Full,
                    siting: crate::protocol::ChromaSiting::Center,
                },
            },
            &ps,
        );
        let SampleEntry::Hvc1(hvc1) = entry else {
            panic!("expected Hvc1 sample entry");
        };
        assert_eq!(hvc1.hvcc_box.general_level_idc, 156);
        assert_eq!(hvc1.hvcc_box.general_tier_flag.get(), 1);
        assert_eq!(hvc1.hvcc_box.general_profile_idc.get(), 2);
        assert_eq!(
            hvc1.hvcc_box.general_constraint_indicator_flags.get(),
            0x9000_0000_0000
        );
        let colr = hvc1
            .unknown_boxes
            .iter()
            .find(|b| b.box_type == shiguredo_mp4::BoxType::Normal(*b"colr"))
            .expect("colr nclx box must be attached to hvc1");
        assert_eq!(
            colr.payload,
            vec![b'n', b'c', b'l', b'x', 0, 6, 0, 6, 0, 6, 0x80]
        );
    }

    #[test]
    fn mp4_archive_rejects_missing_sps_pps_strips_inband_ps_and_clamps_clock_jumps() {
        let dir = tempfile::tempdir().expect("tempdir");
        let spec = TrackSpec {
            width: 1920,
            height: 1080,
            nominal_fps: 60,
            rotation_90: Rotation90::Deg0,
            mirror_h: false,
            color_spec: crate::protocol::ColorSpec::default(),
        };
        let cancel = AtomicBool::new(false);

        // 1. Missing SPS/PPS must fail cleanly instead of producing an unplayable empty-hvcC MP4.
        let no_ps_frames = [Bytes::from_static(&[0, 0, 0, 1, 0x26, 0x01, 0xAA, 0xBB])];
        let metas_no_ps = vec![ArchiveSampleMeta {
            frame_id: 0,
            flags: FLAG_KEYFRAME,
            capture_utc_us: 1_000_000,
        }];
        let err = write_faststart_mp4_streaming_to_tmp(
            &dir.path().join("no_ps.mp4.tmp"),
            &dir.path().join("no_ps.mp4"),
            spec,
            &metas_no_ps,
            |i, _| Ok(Some(no_ps_frames[i].clone())),
            |_| {},
            &cancel,
        )
        .err()
        .expect("missing SPS/PPS must return Err");
        assert!(err.contains("SPS/PPS"), "unexpected error: {err}");

        // 2. Valid SPS/PPS + huge 30-minute clock jump clamps stts duration and strips PS from hvc1 samples.
        let idr_with_ps = Bytes::from_static(&[
            0, 0, 0, 1, 0x40, 0x01, 0x0C, // VPS
            0, 0, 0, 1, 0x42, 0x01, 0x01, 0x22, 0x20, 0x00, 0x00, 0x03, 0x00, 0x90, 0x00, 0x00,
            0x03, 0x00, 0x00, 0x03, 0x00, 120, 0xa0, 0x20, 0x81, 0x05, 0x96, 0x56, 0x59, 0x24,
            0xca, 0xf0, 0x16, 0x80, 0x80, 0x00, 0x00, 0x03, 0x00, 0x80, 0x00, 0x00, 0x0f, 0x04, // SPS
            0, 0, 0, 1, 0x44, 0x01, 0xC1, 0x72, // PPS
            0, 0, 0, 1, 0x26, 0x01, 0xDE, 0xAD, // IDR slice
        ]);
        let p_frame = Bytes::from_static(&[0, 0, 0, 1, 0x02, 0x01, 0xBE, 0xEF]);
        let mut hvc1_sample = Vec::new();
        let extracted = annexb_to_hvc1_sample_into(&idr_with_ps, &mut hvc1_sample);
        assert_eq!(extracted.sps.len(), 1);
        assert_eq!(extracted.pps.len(), 1);
        // Only the 4B IDR slice (+ 4B length prefix) remains in hvc1 sample bytes.
        assert_eq!(hvc1_sample, vec![0, 0, 0, 4, 0x26, 0x01, 0xDE, 0xAD]);

        let frames = [idr_with_ps, p_frame];
        let metas_jump = vec![
            ArchiveSampleMeta {
                frame_id: 0,
                flags: FLAG_KEYFRAME,
                capture_utc_us: 1_000_000,
            },
            ArchiveSampleMeta {
                frame_id: 1,
                flags: 0,
                // +30 minutes jump (must clamp to default_duration_us = 16_666us, NOT 1_800_000_000us)
                capture_utc_us: 1_801_000_000,
            },
        ];
        let tmp_p = dir.path().join("jump.mp4.tmp");
        let out_p = dir.path().join("jump.mp4");
        write_faststart_mp4_streaming_to_tmp(
            &tmp_p,
            &out_p,
            spec,
            &metas_jump,
            |i, _| Ok(Some(frames[i].clone())),
            |_| {},
            &cancel,
        )
        .expect("mux with clock jump");
        let raw_mp4 = std::fs::read(&tmp_p).expect("read tmp mp4");
        let mut demux = shiguredo_mp4::demux::Mp4FileDemuxer::new();
        demux.handle_input(shiguredo_mp4::demux::Input {
            position: 0,
            data: &raw_mp4,
        });
        let tracks = demux.tracks().expect("demux tracks");
        assert_eq!(tracks.len(), 1);
        assert!(
            tracks[0].duration <= 100_000,
            "clamped 2-frame duration must stay ~33ms, got {}us",
            tracks[0].duration
        );
    }
}
