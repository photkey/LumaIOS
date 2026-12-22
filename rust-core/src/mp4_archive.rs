use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Seek, SeekFrom, Write};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use memmap2::Mmap;
use shiguredo_mp4::boxes::{
    Hvc1Box, HvccBox, HvccNalUintArray, SampleEntry, VisualSampleEntryFields,
};
use shiguredo_mp4::mux::{
    Mp4FileMuxer, Mp4FileMuxerOptions, Sample as MuxSample, estimate_maximum_moov_box_size,
};
use shiguredo_mp4::{TrackKind, Uint};

use crate::protocol::{
    FLAG_KEYFRAME, HevcParameterSets, Rotation90, TrackSpec, annexb_to_hvc1_sample_into,
    hvc1_sample_to_annexb,
};

pub struct ArchiveSampleInput<'a> {
    pub frame_id: u32,
    pub gop_idr_frame_id: u32,
    pub flags: u32,
    pub pts_us: i64,
    pub annexb: &'a [u8],
}

#[derive(Debug, Clone, Copy)]
pub struct ArchiveSampleMeta {
    pub frame_id: u32,
    pub gop_idr_frame_id: u32,
    pub flags: u32,
    pub pts_us: i64,
}

pub struct ArchiveResult {
    pub mp4_path: PathBuf,
    pub total_bytes: u64,
    pub sample_ranges: Vec<(u64, usize)>,
    pub csd_annexb: Vec<u8>,
}

/// Read-only memory-mapped MP4 track backing hot-swapped archived sessions.
pub struct MmapMp4Track {
    mp4_path: PathBuf,
    mmap: Arc<Mmap>,
    sample_ranges: Vec<(u64, usize)>,
    csd_annexb: Vec<u8>,
}

impl MmapMp4Track {
    pub fn from_ranges(
        mp4_path: &Path,
        sample_ranges: Vec<(u64, usize)>,
        csd_annexb: Vec<u8>,
    ) -> Result<Self, String> {
        let file = open_readonly_with_retry(mp4_path)?;
        // Safety: The MP4 file was written to a staging file, fsynced, and atomically renamed;
        // once archived it is never mutated in-place by luma-net.
        let mmap = unsafe { Mmap::map(&file) }
            .map_err(|e| format!("mmap archived mp4 '{}': {e}", mp4_path.display()))?;
        Ok(Self {
            mp4_path: mp4_path.to_path_buf(),
            mmap: Arc::new(mmap),
            sample_ranges,
            csd_annexb,
        })
    }

    pub(crate) fn reopen_parts(&self) -> (PathBuf, Vec<(u64, usize)>, Vec<u8>) {
        (
            self.mp4_path.clone(),
            self.sample_ranges.clone(),
            self.csd_annexb.clone(),
        )
    }

    pub fn read_frame_annexb(&self, sample_index: usize, is_idr: bool) -> Result<Vec<u8>, String> {
        let &(offset, len) = self
            .sample_ranges
            .get(sample_index)
            .ok_or_else(|| format!("sample_index {sample_index} out of bounds"))?;
        let start =
            usize::try_from(offset).map_err(|_| "mp4 sample offset overflow".to_string())?;
        let end = start
            .checked_add(len)
            .ok_or_else(|| "mp4 sample end overflow".to_string())?;
        let slice = self
            .mmap
            .get(start..end)
            .ok_or_else(|| format!("mp4 sample slice {start}..{end} exceeds mapped file"))?;
        hvc1_sample_to_annexb(slice, &self.csd_annexb, is_idr)
    }

    pub fn byte_len(&self) -> usize {
        self.mmap.len()
    }
}

pub fn archive_hevc_to_faststart_mp4<'a>(
    mp4_path: &Path,
    spec: TrackSpec,
    samples: Vec<ArchiveSampleInput<'a>>,
    cancel: &AtomicBool,
) -> Result<ArchiveResult, String> {
    let tmp_path = mp4_path.with_extension("mp4.tmp");
    let metas: Vec<ArchiveSampleMeta> = samples
        .iter()
        .map(|s| ArchiveSampleMeta {
            frame_id: s.frame_id,
            gop_idr_frame_id: s.gop_idr_frame_id,
            flags: s.flags,
            pts_us: s.pts_us,
        })
        .collect();
    let res = write_faststart_mp4_streaming_to_tmp(
        &tmp_path,
        mp4_path,
        spec,
        &metas,
        |idx, out| {
            out.clear();
            out.extend_from_slice(samples[idx].annexb);
            Ok(())
        },
        cancel,
    )?;
    if cancel.load(Ordering::Acquire) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err("archive cancelled".to_string());
    }
    commit_faststart_mp4_tmp(&tmp_path, mp4_path)?;
    Ok(res)
}

pub(crate) fn commit_faststart_mp4_tmp(tmp_path: &Path, mp4_path: &Path) -> Result<(), String> {
    crate::crypto::rename_file_with_retry(tmp_path, mp4_path)
}

fn open_readonly_with_retry(mp4_path: &Path) -> Result<File, String> {
    let mut last_err = None;
    for attempt in 0..6u64 {
        match OpenOptions::new().read(true).open(mp4_path) {
            Ok(file) => return Ok(file),
            Err(e) if crate::crypto::is_transient_fs_lock_error(&e) && attempt < 5 => {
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
        "open archived mp4 '{}': {}",
        mp4_path.display(),
        last_err.expect("open loop sets error on failure")
    ))
}

/// Streams HEVC samples frame-by-frame into a Faststart `.mp4.tmp` using a single reusable
/// scratch buffer and 256 KiB buffered disk writer (zero whole-session RAM duplication).
pub(crate) fn write_faststart_mp4_streaming_to_tmp<F>(
    tmp_path: &Path,
    mp4_path: &Path,
    spec: TrackSpec,
    metas: &[ArchiveSampleMeta],
    read_annexb: F,
    cancel: &AtomicBool,
) -> Result<ArchiveResult, String>
where
    F: FnMut(usize, &mut Vec<u8>) -> Result<(), String>,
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

    let res = write_faststart_mp4_inner(tmp_path, mp4_path, spec, metas, read_annexb, cancel);
    if res.is_err() {
        let _ = std::fs::remove_file(tmp_path);
    }
    res
}

fn write_faststart_mp4_inner<F>(
    tmp_path: &Path,
    mp4_path: &Path,
    spec: TrackSpec,
    metas: &[ArchiveSampleMeta],
    mut read_annexb: F,
    cancel: &AtomicBool,
) -> Result<ArchiveResult, String>
where
    F: FnMut(usize, &mut Vec<u8>) -> Result<(), String>,
{
    let raw_file = File::create(tmp_path)
        .map_err(|e| format!("create tmp mp4 '{}': {e}", tmp_path.display()))?;
    let mut writer = BufWriter::with_capacity(256 * 1024, raw_file);

    let reserved_moov_box_size = estimate_maximum_moov_box_size(&[metas.len()]) + 256;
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

    let mut scratch_annexb = Vec::with_capacity(128 * 1024);
    let mut scratch_hvc1 = Vec::with_capacity(128 * 1024);

    let mut collected_ps = HevcParameterSets::default();
    let mut scanned_keyframes = 0usize;
    for (idx, meta) in metas.iter().enumerate() {
        if (meta.flags & FLAG_KEYFRAME) == 0 {
            continue;
        }
        if cancel.load(Ordering::Acquire) {
            return Err("archive cancelled".to_string());
        }
        read_annexb(idx, &mut scratch_annexb)?;
        let ps = annexb_to_hvc1_sample_into(&scratch_annexb, &mut scratch_hvc1);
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
            read_annexb(idx, &mut scratch_annexb)?;
            let ps = annexb_to_hvc1_sample_into(&scratch_annexb, &mut scratch_hvc1);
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

    let csd_annexb = parameter_sets_to_annexb(&collected_ps);
    let sample_entry = build_hevc_sample_entry(spec, &collected_ps);

    let timescale = NonZeroU32::new(1_000_000).expect("non-zero");
    let default_duration_us: u32 = if spec.nominal_fps > 0 {
        (1_000_000u32 / (spec.nominal_fps as u32)).max(1)
    } else {
        16_666
    };

    let mut sample_ranges = Vec::with_capacity(metas.len());
    for (idx, s) in metas.iter().enumerate() {
        if cancel.load(Ordering::Acquire) {
            return Err("archive cancelled".to_string());
        }
        read_annexb(idx, &mut scratch_annexb)?;
        let _ = annexb_to_hvc1_sample_into(&scratch_annexb, &mut scratch_hvc1);
        let duration = if idx + 1 < metas.len() {
            let delta = metas[idx + 1].pts_us.saturating_sub(s.pts_us);
            if delta > 0 && delta <= u32::MAX as i64 {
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
        sample_ranges.push((data_offset, scratch_hvc1.len()));

        let mux_sample = MuxSample {
            track_kind: TrackKind::Video,
            sample_entry: if idx == 0 {
                Some(sample_entry.clone())
            } else {
                None
            },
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
    }

    if cancel.load(Ordering::Acquire) {
        return Err("archive cancelled".to_string());
    }

    file.sync_all()
        .map_err(|e| format!("sync tmp mp4 '{}': {e}", tmp_path.display()))?;
    drop(file);

    Ok(ArchiveResult {
        mp4_path: mp4_path.to_path_buf(),
        total_bytes: cursor_pos,
        sample_ranges,
        csd_annexb,
    })
}

fn parameter_sets_to_annexb(ps: &HevcParameterSets) -> Vec<u8> {
    let mut out = Vec::new();
    for nal in ps.vps.iter().chain(&ps.sps).chain(&ps.pps) {
        out.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
        out.extend_from_slice(nal);
    }
    out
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
}
