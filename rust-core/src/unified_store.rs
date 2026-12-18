use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs::File;
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::clock::clock_mono_us;
use crate::mp4_archive::{
    ArchiveSampleMeta, MmapMp4Track, commit_faststart_mp4_tmp, write_faststart_mp4_streaming_to_tmp,
};
use crate::protocol::{
    DEFAULT_HOST_RAM_BUDGET_BYTES, EncodedFramePacket, FrameMeta, SessionStoreReader,
    TimelineColumn, TrackDrainProgress, TrackSpec, device_mp4_filename,
};

pub const DEFAULT_HOT_RAM_LIMIT_BYTES: usize = DEFAULT_HOST_RAM_BUDGET_BYTES;
/// 8 MiB slabs reduce slab allocation & overflow page-out syscalls by 8x at 1080p@240fps.
pub const DEFAULT_SLAB_SIZE_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct IngestFrame<'a> {
    pub device_id: &'a str,
    pub group_key: u64,
    pub frame_id: u32,
    pub gop_idr_frame_id: u32,
    pub pts_us: i64,
    pub capture_utc_us: i64,
    pub flags: u32,
    pub annexb_bytes: &'a [u8],
}

#[derive(Debug, Clone, Copy)]
enum FrameStorage {
    RamSlab {
        slab_id: u64,
        offset: usize,
        len: usize,
    },
    TempFile {
        file_offset: u64,
        len: usize,
    },
    MmapMp4 {
        container_index: usize,
    },
}

struct StoredFrame {
    meta: FrameMeta,
    pts_us: i64,
    storage: FrameStorage,
}

struct RamSlab {
    id: u64,
    data: Vec<u8>,
    frame_ids: Vec<u32>,
}

const CHUNK_CAP: usize = 512;

/// Two-level chunked sorted vector of `frame_id`s avoiding `O(N^2)` shifts during
/// concurrent live + ascending outage backfill (`<= CHUNK_CAP`-element local memmove per insert).
#[derive(Default)]
struct ChunkedFrameIds {
    chunks: Vec<Vec<u32>>,
    total_len: usize,
}

impl ChunkedFrameIds {
    #[inline]
    fn len(&self) -> usize {
        self.total_len
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.total_len == 0
    }

    fn insert(&mut self, frame_id: u32) -> usize {
        if let Some(last_chunk) = self.chunks.last_mut() {
            let last_id = *last_chunk.last().expect("chunk is never empty");
            if frame_id > last_id {
                if last_chunk.len() < CHUNK_CAP {
                    last_chunk.push(frame_id);
                } else {
                    self.chunks.push(vec![frame_id]);
                }
                let idx = self.total_len;
                self.total_len += 1;
                return idx;
            }
        } else {
            self.chunks.push(vec![frame_id]);
            self.total_len = 1;
            return 0;
        }

        let c = self
            .chunks
            .partition_point(|ch| *ch.last().expect("chunk is never empty") < frame_id);
        let base: usize = self.chunks[..c].iter().map(Vec::len).sum();
        match self.chunks[c].binary_search(&frame_id) {
            Ok(pos) => base + pos,
            Err(pos) => {
                if self.chunks[c].len() >= CHUNK_CAP {
                    let mid = CHUNK_CAP / 2;
                    let right = self.chunks[c].split_off(mid);
                    self.chunks.insert(c + 1, right);
                    if pos <= mid {
                        self.chunks[c].insert(pos, frame_id);
                    } else {
                        self.chunks[c + 1].insert(pos - mid, frame_id);
                    }
                } else {
                    self.chunks[c].insert(pos, frame_id);
                }
                self.total_len += 1;
                base + pos
            }
        }
    }

    fn rank(&self, frame_id: u32) -> Option<usize> {
        let c = self
            .chunks
            .partition_point(|ch| *ch.last().expect("chunk is never empty") < frame_id);
        let chunk = self.chunks.get(c)?;
        let pos = chunk.binary_search(&frame_id).ok()?;
        let base: usize = self.chunks[..c].iter().map(Vec::len).sum();
        Some(base + pos)
    }

    fn get(&self, mut idx: usize) -> Option<u32> {
        if idx >= self.total_len {
            return None;
        }
        for chunk in &self.chunks {
            if idx < chunk.len() {
                return Some(chunk[idx]);
            }
            idx -= chunk.len();
        }
        None
    }

    fn iter(&self) -> impl Iterator<Item = u32> + '_ {
        self.chunks.iter().flat_map(|ch| ch.iter().copied())
    }
}

struct DeviceTrack {
    spec: TrackSpec,
    spec_confirmed: bool,
    frames: BTreeMap<u32, StoredFrame>,
    /// Two-level chunked sorted `frame_id`s for O(1) tail / bounded-shift backfill & container_index lookup.
    sorted_frame_ids: ChunkedFrameIds,
    /// Maintained sorted by `(capture_utc_us, frame_id)` for O(log N) backfill & timestamp queries.
    sorted_by_utc: BTreeSet<(i64, u32)>,
    contiguous_next_id: u32,
    received_groups: HashSet<u64>,
    expected_total_groups: Option<u32>,
    last_progress_mono_ms: u64,
    track_finished: bool,
    slabs: VecDeque<RamSlab>,
    next_slab_id: u64,
    temp_file: Option<File>,
    temp_file_len: u64,
    mmap_track: Option<MmapMp4Track>,
}

impl DeviceTrack {
    fn new(spec: TrackSpec) -> Self {
        Self {
            spec,
            spec_confirmed: true,
            frames: BTreeMap::new(),
            sorted_frame_ids: ChunkedFrameIds::default(),
            sorted_by_utc: BTreeSet::new(),
            contiguous_next_id: 0,
            received_groups: HashSet::new(),
            expected_total_groups: None,
            last_progress_mono_ms: (clock_mono_us() / 1000) as u64,
            track_finished: false,
            slabs: VecDeque::new(),
            next_slab_id: 1,
            temp_file: None,
            temp_file_len: 0,
            mmap_track: None,
        }
    }

    fn hot_ram_bytes(&self) -> usize {
        self.slabs.iter().map(|s| s.data.len()).sum()
    }

    fn alloc_in_slab(&mut self, frame_id: u32, bytes: &[u8], slab_target: usize) -> FrameStorage {
        let len = bytes.len();
        if let Some(back) = self.slabs.back_mut()
            && back.data.len() + len <= slab_target.max(back.data.capacity())
        {
            let offset = back.data.len();
            back.data.extend_from_slice(bytes);
            back.frame_ids.push(frame_id);
            return FrameStorage::RamSlab {
                slab_id: back.id,
                offset,
                len,
            };
        }
        let slab_id = self.next_slab_id;
        self.next_slab_id += 1;
        let mut data = Vec::with_capacity(slab_target.max(len));
        data.extend_from_slice(bytes);
        self.slabs.push_back(RamSlab {
            id: slab_id,
            data,
            frame_ids: vec![frame_id],
        });
        FrameStorage::RamSlab {
            slab_id,
            offset: 0,
            len,
        }
    }

    fn page_out_oldest_slab(&mut self) -> Result<usize, String> {
        let Some(slab_len) = self.slabs.front().map(|s| s.data.len()) else {
            return Ok(0);
        };
        if self.temp_file.is_none() {
            let tf = tempfile::tempfile().map_err(|e| format!("create overflow tempfile: {e}"))?;
            self.temp_file = Some(tf);
            self.temp_file_len = 0;
        }
        let base_offset = self.temp_file_len;
        {
            let tf = self.temp_file.as_mut().expect("temp_file initialized");
            let front = self.slabs.front().expect("checked non-empty");
            tf.seek(SeekFrom::Start(base_offset))
                .map_err(|e| format!("seek overflow tempfile: {e}"))?;
            tf.write_all(&front.data)
                .map_err(|e| format!("write overflow slab to tempfile: {e}"))?;
        }
        // Only pop slab after durable write succeeds so I/O failures leave RAM intact.
        let slab = self.slabs.pop_front().expect("checked non-empty");
        self.temp_file_len += slab_len as u64;

        for fid in slab.frame_ids {
            if let Some(stored) = self.frames.get_mut(&fid)
                && let FrameStorage::RamSlab {
                    slab_id,
                    offset,
                    len,
                } = stored.storage
                && slab_id == slab.id
            {
                stored.storage = FrameStorage::TempFile {
                    file_offset: base_offset + offset as u64,
                    len,
                };
            }
        }
        Ok(slab_len)
    }

    fn read_frame_bytes(&self, stored: &StoredFrame) -> Result<Cow<'_, [u8]>, String> {
        match stored.storage {
            FrameStorage::RamSlab {
                slab_id,
                offset,
                len,
            } => {
                let slab = self
                    .slabs
                    .iter()
                    .find(|s| s.id == slab_id)
                    .ok_or_else(|| format!("ram slab {slab_id} missing"))?;
                let slice = slab
                    .data
                    .get(offset..offset + len)
                    .ok_or_else(|| "ram slab slice out of bounds".to_string())?;
                Ok(Cow::Borrowed(slice))
            }
            FrameStorage::TempFile { file_offset, len } => {
                let tf = self
                    .temp_file
                    .as_ref()
                    .ok_or_else(|| "overflow tempfile missing".to_string())?;
                let mut buf = vec![0u8; len];
                read_exact_at(tf, file_offset, &mut buf)?;
                Ok(Cow::Owned(buf))
            }
            FrameStorage::MmapMp4 { container_index } => {
                let mmap = self
                    .mmap_track
                    .as_ref()
                    .ok_or_else(|| "mmap mp4 track missing".to_string())?;
                let annexb = mmap.read_frame_annexb(container_index, stored.meta.is_idr())?;
                Ok(Cow::Owned(annexb))
            }
        }
    }

    fn recompute_contiguous_head(&mut self) {
        while self.frames.contains_key(&self.contiguous_next_id) {
            let Some(next) = self.contiguous_next_id.checked_add(1) else {
                break;
            };
            self.contiguous_next_id = next;
        }
    }

    fn meta_with_index(&self, stored: &StoredFrame) -> FrameMeta {
        let mut meta = stored.meta;
        if let Some(idx) = self.sorted_frame_ids.rank(meta.frame_id) {
            meta.container_index = idx as u32;
        }
        meta
    }

    fn contiguous_head_meta(&self) -> Option<FrameMeta> {
        if self.contiguous_next_id == 0 {
            return None;
        }
        self.frames
            .get(&(self.contiguous_next_id - 1))
            .map(|f| self.meta_with_index(f))
    }

    fn live_edge_meta(&self) -> Option<FrameMeta> {
        self.frames
            .last_key_value()
            .map(|(_, f)| self.meta_with_index(f))
    }

    fn drain_progress_snapshot(&self) -> TrackDrainProgress {
        let total_frames = self.frames.len() as u32;
        let received_groups = if self.mmap_track.is_some() && self.track_finished {
            self.expected_total_groups.unwrap_or(total_frames)
        } else {
            self.received_groups.len() as u32
        };
        TrackDrainProgress {
            received_groups,
            expected_total_groups: self.expected_total_groups,
            contiguous_frames: if self.mmap_track.is_some() && self.track_finished {
                total_frames
            } else {
                self.contiguous_next_id
            },
            total_received_frames: total_frames,
            last_progress_mono_ms: self.last_progress_mono_ms,
            track_finished: self.track_finished,
        }
    }
}

struct StoreInner {
    epoch: u64,
    hot_ram_limit_bytes: usize,
    slab_size_bytes: usize,
    tracks: HashMap<String, DeviceTrack>,
}

impl StoreInner {
    fn total_hot_ram_bytes(&self) -> usize {
        self.tracks.values().map(|t| t.hot_ram_bytes()).sum()
    }

    fn enforce_ram_budget(&mut self, prefer_device: &str) -> Result<(), String> {
        while self.total_hot_ram_bytes() > self.hot_ram_limit_bytes {
            // Pick device with multiple slabs first, or largest hot RAM, preferring other tracks before active one if needed.
            let candidate = self
                .tracks
                .iter()
                .filter(|(_, t)| !t.slabs.is_empty())
                .max_by_key(|(id, t)| {
                    let multi = if t.slabs.len() > 1 { 1usize } else { 0usize };
                    let not_cur = if *id != prefer_device { 1usize } else { 0usize };
                    (multi, t.hot_ram_bytes(), not_cur)
                })
                .map(|(id, _)| id.clone());

            let Some(dev) = candidate else {
                break;
            };
            let track = self.tracks.get_mut(&dev).expect("candidate exists");
            // Never loop forever if single slab has 0 bytes.
            if track.page_out_oldest_slab()? == 0 {
                break;
            }
        }
        Ok(())
    }
}

pub struct UnifiedSessionStore {
    session_id: String,
    inner: RwLock<StoreInner>,
}

impl UnifiedSessionStore {
    pub fn new(session_id: impl Into<String>, epoch: u64) -> Self {
        Self::with_limits(
            session_id,
            epoch,
            DEFAULT_HOT_RAM_LIMIT_BYTES,
            DEFAULT_SLAB_SIZE_BYTES,
        )
    }

    pub fn with_limits(
        session_id: impl Into<String>,
        epoch: u64,
        hot_ram_limit_bytes: usize,
        slab_size_bytes: usize,
    ) -> Self {
        Self {
            session_id: session_id.into(),
            inner: RwLock::new(StoreInner {
                epoch,
                hot_ram_limit_bytes: hot_ram_limit_bytes.max(1024),
                slab_size_bytes: slab_size_bytes.max(1024),
                tracks: HashMap::new(),
            }),
        }
    }

    /// Clears a single device's buffered track (used when a camera reconnects fresh in `MODE_LIVE`).
    pub fn reset_device_track(&self, device_id: &str) {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        guard.tracks.remove(device_id);
    }

    pub fn ensure_track(&self, device_id: &str, spec: TrackSpec) {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let track = guard
            .tracks
            .entry(device_id.to_string())
            .or_insert_with(|| DeviceTrack::new(spec));
        track.spec = spec;
        track.spec_confirmed = true;
    }

    pub fn set_track_progress_hint(
        &self,
        device_id: &str,
        expected_total_groups: Option<u32>,
        track_finished: Option<bool>,
    ) {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let track = if let Some(existing) = guard.tracks.get_mut(device_id) {
            existing
        } else if expected_total_groups.is_some_and(|n| n > 0) {
            // Preserve non-zero TrackFinish group expectations even if the control TLV arrives
            // before the offline camera's first MoQ backfill frame lands in this store.
            guard.tracks.entry(device_id.to_string()).or_insert_with(|| {
                let mut placeholder = DeviceTrack::new(TrackSpec {
                    width: 1920,
                    height: 1080,
                    nominal_fps: 60,
                    rotation_90: 0,
                    mirror_h: false,
                });
                placeholder.spec_confirmed = false;
                placeholder
            })
        } else {
            return;
        };
        if let Some(v) = expected_total_groups {
            track.expected_total_groups = Some(v);
        }
        if let Some(v) = track_finished {
            track.track_finished = v;
        }
        track.last_progress_mono_ms = (clock_mono_us() / 1000) as u64;
    }

    pub fn append_frame(&self, frame: IngestFrame<'_>, spec: Option<TrackSpec>) -> Result<FrameMeta, String> {
        self.append_frame_with_status(frame, spec).map(|(meta, _, _)| meta)
    }

    /// Appends a frame to the store and returns `(meta, inserted, drain_progress)` in a single
    /// write-lock acquisition (`inserted` is `false` on duplicate backfill replay).
    pub fn append_frame_with_status(
        &self,
        frame: IngestFrame<'_>,
        spec: Option<TrackSpec>,
    ) -> Result<(FrameMeta, bool, TrackDrainProgress), String> {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let slab_size = guard.slab_size_bytes;

        let default_spec = spec.unwrap_or(TrackSpec {
            width: 1920,
            height: 1080,
            nominal_fps: 60,
            rotation_90: 0,
            mirror_h: false,
        });
        let track = guard
            .tracks
            .entry(frame.device_id.to_string())
            .or_insert_with(|| {
                let mut t = DeviceTrack::new(default_spec);
                t.spec_confirmed = spec.is_some();
                t
            });
        if let Some(s) = spec {
            track.spec = s;
            track.spec_confirmed = true;
        }

        track.received_groups.insert(frame.group_key);
        track.last_progress_mono_ms = (clock_mono_us() / 1000) as u64;

        if let Some(existing) = track.frames.get(&frame.frame_id) {
            let meta = track.meta_with_index(existing);
            let progress = track.drain_progress_snapshot();
            return Ok((meta, false, progress));
        }

        let storage = track.alloc_in_slab(frame.frame_id, frame.annexb_bytes, slab_size);

        // Insert into sorted_frame_ids and sorted_by_utc without O(N^2) vector shifts
        let container_index = track.sorted_frame_ids.insert(frame.frame_id);
        track.sorted_by_utc.insert((frame.capture_utc_us, frame.frame_id));

        let meta = FrameMeta {
            frame_id: frame.frame_id,
            gop_idr_frame_id: frame.gop_idr_frame_id,
            container_index: container_index as u32,
            capture_utc_us: frame.capture_utc_us,
            flags: frame.flags,
            decodable: true,
        };
        track.frames.insert(
            frame.frame_id,
            StoredFrame {
                meta,
                pts_us: frame.pts_us,
                storage,
            },
        );
        track.recompute_contiguous_head();
        let progress = track.drain_progress_snapshot();

        guard.enforce_ram_budget(frame.device_id)?;
        Ok((meta, true, progress))
    }

    pub fn tempfile_bytes(&self, device_id: &str) -> u64 {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        guard
            .tracks
            .get(device_id)
            .map(|t| t.temp_file_len)
            .unwrap_or(0)
    }

    pub fn is_mmap_backed(&self, device_id: &str) -> bool {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        guard
            .tracks
            .get(device_id)
            .is_some_and(|t| t.mmap_track.is_some())
    }

    /// Reads an encoded frame into an owned `Bytes` buffer and drops `self.inner.read()` BEFORE
    /// returning so GPU/NVDEC decode threads never hold a store read lock across CUDA operations.
    pub fn read_encoded_frame_bytes(
        &self,
        device_id: &str,
        frame_id: u32,
    ) -> Result<(FrameMeta, TrackSpec, bytes::Bytes), String> {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        let track = guard
            .tracks
            .get(device_id)
            .ok_or_else(|| format!("unknown device '{device_id}'"))?;
        let stored = track
            .frames
            .get(&frame_id)
            .ok_or_else(|| format!("unknown frame_id {frame_id} for '{device_id}'"))?;
        let bytes = match track.read_frame_bytes(stored)? {
            Cow::Borrowed(slice) => bytes::Bytes::copy_from_slice(slice),
            Cow::Owned(vec) => bytes::Bytes::from(vec),
        };
        Ok((track.meta_with_index(stored), track.spec, bytes))
    }
}

impl SessionStoreReader for UnifiedSessionStore {
    fn session_id(&self) -> &str {
        &self.session_id
    }

    fn epoch(&self) -> u64 {
        self.inner.read().unwrap_or_else(|e| e.into_inner()).epoch
    }

    fn device_ids(&self) -> Vec<String> {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        let mut ids: Vec<String> = guard.tracks.keys().cloned().collect();
        ids.sort();
        ids
    }

    fn track_spec(&self, device_id: &str) -> Option<TrackSpec> {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        guard
            .tracks
            .get(device_id)
            .filter(|t| t.spec_confirmed || !t.frames.is_empty())
            .map(|t| t.spec)
    }

    fn frame_count(&self, device_id: &str) -> usize {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        guard
            .tracks
            .get(device_id)
            .map(|t| t.frames.len())
            .unwrap_or(0)
    }

    fn contiguous_write_head(&self, device_id: &str) -> Option<FrameMeta> {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        guard
            .tracks
            .get(device_id)
            .and_then(|t| t.contiguous_head_meta())
    }

    fn live_edge_head(&self, device_id: &str) -> Option<FrameMeta> {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        guard.tracks.get(device_id).and_then(|t| t.live_edge_meta())
    }

    fn capture_bounds(&self, device_id: &str) -> Option<(i64, i64)> {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        let track = guard.tracks.get(device_id)?;
        let first = track.sorted_by_utc.first()?.0;
        let last = track.sorted_by_utc.last()?.0;
        Some((first, last))
    }

    fn by_frame_id(&self, device_id: &str, frame_id: u32) -> Option<FrameMeta> {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        guard
            .tracks
            .get(device_id)
            .and_then(|t| t.frames.get(&frame_id).map(|f| t.meta_with_index(f)))
    }

    fn by_container_index(&self, device_id: &str, idx: u32) -> Option<FrameMeta> {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        let track = guard.tracks.get(device_id)?;
        let frame_id = track.sorted_frame_ids.get(idx as usize)?;
        track.frames.get(&frame_id).map(|f| {
            let mut meta = f.meta;
            meta.container_index = idx;
            meta
        })
    }

    fn nearest_utc(&self, device_id: &str, utc_us: i64) -> Option<FrameMeta> {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        let track = guard.tracks.get(device_id)?;
        if track.sorted_by_utc.is_empty() {
            return None;
        }
        let before = track.sorted_by_utc.range(..(utc_us, 0)).next_back().copied();
        let after = track.sorted_by_utc.range((utc_us, 0)..).next().copied();
        let candidate_id = match (before, after) {
            (None, Some((_, id_after))) => id_after,
            (Some((_, id_before)), None) => id_before,
            (Some((t_before, id_before)), Some((t_after, id_after))) => {
                if utc_us.abs_diff(t_before) <= t_after.abs_diff(utc_us) {
                    id_before
                } else {
                    id_after
                }
            }
            (None, None) => return None,
        };
        track
            .frames
            .get(&candidate_id)
            .map(|f| track.meta_with_index(f))
    }

    fn at_or_before(&self, device_id: &str, utc_us: i64) -> Option<FrameMeta> {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        let track = guard.tracks.get(device_id)?;
        let &(_, id) = track.sorted_by_utc.range(..=(utc_us, u32::MAX)).next_back()?;
        track.frames.get(&id).map(|f| track.meta_with_index(f))
    }

    fn at_or_after(&self, device_id: &str, utc_us: i64) -> Option<FrameMeta> {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        let track = guard.tracks.get(device_id)?;
        let &(_, id) = track.sorted_by_utc.range((utc_us, 0)..).next()?;
        track.frames.get(&id).map(|f| track.meta_with_index(f))
    }

    fn neighbor(&self, device_id: &str, frame_id: u32, delta: i32) -> Option<FrameMeta> {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        let track = guard.tracks.get(device_id)?;
        let idx = track.sorted_frame_ids.rank(frame_id)?;
        let target_idx = idx as isize + delta as isize;
        if target_idx < 0 || target_idx >= track.sorted_frame_ids.len() as isize {
            return None;
        }
        let target_id = track.sorted_frame_ids.get(target_idx as usize)?;
        track.frames.get(&target_id).map(|f| {
            let mut meta = f.meta;
            meta.container_index = target_idx as u32;
            meta
        })
    }

    fn timeline_pixel_columns(
        &self,
        device_id: &str,
        start_utc_us: i64,
        end_utc_us: i64,
        width_px: u16,
    ) -> Vec<TimelineColumn> {
        if width_px == 0 || end_utc_us <= start_utc_us {
            return Vec::new();
        }
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        let Some(track) = guard.tracks.get(device_id) else {
            return Vec::new();
        };

        let mut counts = vec![0u16; width_px as usize];
        let span = i128::from(end_utc_us) - i128::from(start_utc_us);
        let w = width_px as i128;

        for &(t, _) in track
            .sorted_by_utc
            .range((start_utc_us, 0)..=(end_utc_us, u32::MAX))
        {
            let rel = i128::from(t) - i128::from(start_utc_us);
            let col = ((rel * w) / span).clamp(0, w - 1) as usize;
            counts[col] = counts[col].saturating_add(1);
        }

        counts
            .into_iter()
            .enumerate()
            .filter(|(_, count)| *count > 0)
            .map(|(col, frame_count)| TimelineColumn {
                col: col as u16,
                frame_count,
            })
            .collect()
    }

    fn drain_progress(&self, device_id: &str) -> TrackDrainProgress {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        guard
            .tracks
            .get(device_id)
            .map(DeviceTrack::drain_progress_snapshot)
            .unwrap_or_default()
    }

    fn hot_ram_bytes(&self) -> usize {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .total_hot_ram_bytes()
    }

    fn with_encoded_frame<R>(
        &self,
        device_id: &str,
        frame_id: u32,
        f: impl FnOnce(EncodedFramePacket<'_>) -> R,
    ) -> Result<R, String> {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        let track = guard
            .tracks
            .get(device_id)
            .ok_or_else(|| format!("unknown device '{device_id}'"))?;
        let stored = track
            .frames
            .get(&frame_id)
            .ok_or_else(|| format!("unknown frame_id {frame_id} for '{device_id}'"))?;
        let annexb_bytes = track.read_frame_bytes(stored)?;
        let pkt = EncodedFramePacket {
            meta: track.meta_with_index(stored),
            spec: track.spec,
            annexb_bytes,
        };
        Ok(f(pkt))
    }

    fn archive_and_hot_swap_to_mmap(
        &self,
        device_id: &str,
        session_dir: &Path,
        cancel: &AtomicBool,
    ) -> Result<(String, usize), String> {
        if cancel.load(Ordering::Acquire) {
            return Err("archive cancelled".to_string());
        }
        // Snapshot only lightweight frame metadata (~20 B/frame) under the read lock, then stream
        // frames one by one into `.mp4.tmp` without holding the write lock or duplicating session RAM.
        let (start_epoch, spec, sample_metas) = {
            let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
            let track = guard
                .tracks
                .get(device_id)
                .ok_or_else(|| format!("unknown device '{device_id}'"))?;
            if track.sorted_frame_ids.is_empty() {
                return Err(format!("track '{device_id}' has 0 frames to archive"));
            }
            let spec = track.spec;
            let mut sample_metas = Vec::with_capacity(track.sorted_frame_ids.len());
            for id in track.sorted_frame_ids.iter() {
                let stored = &track.frames[&id];
                sample_metas.push(ArchiveSampleMeta {
                    frame_id: stored.meta.frame_id,
                    gop_idr_frame_id: stored.meta.gop_idr_frame_id,
                    flags: stored.meta.flags,
                    pts_us: stored.pts_us,
                });
            }
            (guard.epoch, spec, sample_metas)
        };

        let mp4_filename = device_mp4_filename(device_id);
        let mp4_path: PathBuf = session_dir.join(&mp4_filename);
        let tmp_path = mp4_path.with_extension("mp4.tmp");

        let archived = write_faststart_mp4_streaming_to_tmp(
            &tmp_path,
            &mp4_path,
            spec,
            &sample_metas,
            |idx, out| {
                let fid = sample_metas[idx].frame_id;
                let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
                if guard.epoch != start_epoch {
                    return Err("session epoch advanced during archive".to_string());
                }
                let track = guard
                    .tracks
                    .get(device_id)
                    .ok_or_else(|| format!("unknown device '{device_id}'"))?;
                let stored = track
                    .frames
                    .get(&fid)
                    .ok_or_else(|| format!("missing frame_id {fid} for '{device_id}'"))?;
                let bytes = track.read_frame_bytes(stored)?;
                out.clear();
                out.extend_from_slice(bytes.as_ref());
                Ok(())
            },
            cancel,
        )?;

        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if cancel.load(Ordering::Acquire) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err("archive cancelled".to_string());
        }
        if guard.epoch != start_epoch {
            let _ = std::fs::remove_file(&tmp_path);
            return Err("session epoch advanced during archive".to_string());
        }
        let Some(track) = guard.tracks.get_mut(device_id) else {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(format!("unknown device '{device_id}'"));
        };

        // Drop any existing mmap handle before renaming over `mp4_path` (required on Windows),
        // retaining reopen metadata so a failed rename restores previous mmap-backed reads cleanly.
        let prev_mmap_parts = track.mmap_track.take().map(MmapMp4Track::into_reopen_parts);
        if let Err(err) = commit_faststart_mp4_tmp(&tmp_path, &mp4_path) {
            if let Some((old_path, old_ranges, old_csd)) = prev_mmap_parts {
                track.mmap_track = MmapMp4Track::from_ranges(&old_path, old_ranges, old_csd).ok();
            }
            return Err(err);
        }
        let mmap_track = MmapMp4Track::from_ranges(
            &archived.mp4_path,
            archived.sample_ranges,
            archived.csd_annexb,
        )?;
        let mapped_bytes = mmap_track.byte_len();
        if !track.spec_confirmed {
            track.spec = spec;
        }
        for (container_idx, meta) in sample_metas.iter().enumerate() {
            if let Some(stored) = track.frames.get_mut(&meta.frame_id) {
                stored.meta.container_index = container_idx as u32;
                stored.storage = FrameStorage::MmapMp4 {
                    container_index: container_idx,
                };
            }
        }
        track.mmap_track = Some(mmap_track);
        retain_unarchived_backing(track);
        Ok((mp4_filename, mapped_bytes))
    }
}

fn retain_unarchived_backing(track: &mut DeviceTrack) {
    let mut used_slabs = HashSet::new();
    let mut uses_tempfile = false;
    for stored in track.frames.values() {
        match stored.storage {
            FrameStorage::RamSlab { slab_id, .. } => {
                used_slabs.insert(slab_id);
            }
            FrameStorage::TempFile { .. } => {
                uses_tempfile = true;
            }
            FrameStorage::MmapMp4 { .. } => {}
        }
    }
    track.slabs.retain(|s| used_slabs.contains(&s.id));
    if !uses_tempfile {
        track.temp_file = None;
        track.temp_file_len = 0;
    }
}

#[cfg(windows)]
fn read_exact_at(file: &File, mut offset: u64, mut buf: &mut [u8]) -> Result<(), String> {
    use std::os::windows::fs::FileExt;
    while !buf.is_empty() {
        let n = file
            .seek_read(buf, offset)
            .map_err(|e| format!("tempfile seek_read at {offset}: {e}"))?;
        if n == 0 {
            return Err(format!("unexpected EOF reading tempfile at {offset}"));
        }
        offset += n as u64;
        buf = &mut buf[n..];
    }
    Ok(())
}

#[cfg(unix)]
fn read_exact_at(file: &File, mut offset: u64, mut buf: &mut [u8]) -> Result<(), String> {
    use std::os::unix::fs::FileExt;
    while !buf.is_empty() {
        let n = file
            .read_at(buf, offset)
            .map_err(|e| format!("tempfile read_at at {offset}: {e}"))?;
        if n == 0 {
            return Err(format!("unexpected EOF reading tempfile at {offset}"));
        }
        offset += n as u64;
        buf = &mut buf[n..];
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn out_of_order_backfill_reports_current_container_index() {
        let store = UnifiedSessionStore::new("s1", 1);
        let push = |fid: u32, utc: i64| {
            store
                .append_frame_with_status(
                    IngestFrame {
                        device_id: "cam1",
                        frame_id: fid,
                        gop_idr_frame_id: 0,
                        group_key: fid as u64,
                        capture_utc_us: utc,
                        pts_us: utc,
                        flags: 0,
                        annexb_bytes: &[0, 0, 0, 1, fid as u8],
                    },
                    None,
                )
                .unwrap()
        };
        let (m2_initial, _, _) = push(2, 3000);
        assert_eq!(m2_initial.container_index, 0);
        push(0, 1000);
        push(1, 2000);

        for (fid, expected_idx) in [(0, 0), (1, 1), (2, 2)] {
            assert_eq!(
                store.by_frame_id("cam1", fid).unwrap().container_index,
                expected_idx
            );
            let by_idx = store.by_container_index("cam1", expected_idx).unwrap();
            assert_eq!(by_idx.frame_id, fid);
            assert_eq!(by_idx.container_index, expected_idx);
        }
        assert_eq!(store.nearest_utc("cam1", 3000).unwrap().container_index, 2);
        assert_eq!(store.live_edge_head("cam1").unwrap().container_index, 2);
        assert_eq!(store.neighbor("cam1", 1, 1).unwrap().container_index, 2);
        assert_eq!(push(2, 3000).0.container_index, 2);
    }

    #[test]
    fn slab_page_out_preserves_all_frame_bytes_across_slabs() {
        let store = UnifiedSessionStore::with_limits("s2", 1, 2048, 1024);
        for fid in 0..20u32 {
            let payload = vec![fid as u8; 400];
            store
                .append_frame_with_status(
                    IngestFrame {
                        device_id: "cam1",
                        frame_id: fid,
                        gop_idr_frame_id: 0,
                        group_key: fid as u64,
                        capture_utc_us: i64::from(fid) * 1000,
                        pts_us: i64::from(fid) * 1000,
                        flags: 0,
                        annexb_bytes: &payload,
                    },
                    None,
                )
                .expect("append");
        }
        assert!(store.tempfile_bytes("cam1") > 0, "oldest slabs must page out to tempfile");
        assert!(store.hot_ram_bytes() <= 2048);
        for fid in 0..20u32 {
            let bytes = store
                .with_encoded_frame("cam1", fid, |pkt| pkt.annexb_bytes.to_vec())
                .expect("read paged frame");
            assert_eq!(bytes, vec![fid as u8; 400]);
        }
    }

    #[test]
    fn chunked_backfill_across_multiple_splits_preserves_order_and_queries() {
        let store = UnifiedSessionStore::new("s-backfill", 1);
        let push = |fid: u32, utc: i64| {
            store
                .append_frame_with_status(
                    IngestFrame {
                        device_id: "cam1",
                        frame_id: fid,
                        gop_idr_frame_id: (fid / 30) * 30,
                        group_key: u64::from(fid / 30),
                        capture_utc_us: utc,
                        pts_us: utc,
                        flags: u32::from(fid.is_multiple_of(30)),
                        annexb_bytes: &[0, 0, 0, 1, (fid & 0xff) as u8],
                    },
                    None,
                )
                .unwrap()
        };

        // 1. Live tail lands first (frames 3000..3150).
        for fid in 3000..3150u32 {
            let (_, inserted, _) = push(fid, i64::from(fid) * 1000);
            assert!(inserted);
        }

        // 2. Outage backfill arrives in ascending chunks in the middle (0..3000),
        // triggering multiple ChunkedFrameIds splits (> 512 per chunk) + duplicate replays.
        for fid in 0..3000u32 {
            let (_, inserted, _) = push(fid, i64::from(fid) * 1000);
            assert!(inserted);
        }
        for dup in [0u32, 511, 512, 1500, 2999, 3050] {
            let (meta, inserted, _) = push(dup, i64::from(dup) * 1000);
            assert!(!inserted, "duplicate replay of frame {dup} must not re-insert");
            assert_eq!(meta.container_index, dup);
        }

        assert_eq!(store.frame_count("cam1"), 3150);
        assert_eq!(store.capture_bounds("cam1"), Some((0, 3_149_000)));
        assert_eq!(store.contiguous_write_head("cam1").unwrap().frame_id, 3149);
        assert_eq!(store.live_edge_head("cam1").unwrap().frame_id, 3149);

        for probe in [0u32, 255, 256, 511, 512, 1024, 2048, 2999, 3000, 3149] {
            let by_idx = store.by_container_index("cam1", probe).unwrap();
            assert_eq!(by_idx.frame_id, probe);
            assert_eq!(by_idx.container_index, probe);
            assert_eq!(store.by_frame_id("cam1", probe).unwrap().container_index, probe);
        }
        assert!(store.by_container_index("cam1", 3150).is_none());

        assert_eq!(store.neighbor("cam1", 0, -1), None);
        assert_eq!(store.neighbor("cam1", 511, 1).unwrap().frame_id, 512);
        assert_eq!(store.neighbor("cam1", 512, -1).unwrap().frame_id, 511);
        assert_eq!(store.neighbor("cam1", 2999, 1).unwrap().frame_id, 3000);
        assert_eq!(store.neighbor("cam1", 3149, 1), None);

        // Timestamp boundary and tie-break checks (<= favors earlier frame on exact midpoint).
        assert_eq!(store.nearest_utc("cam1", -500).unwrap().frame_id, 0);
        assert_eq!(store.nearest_utc("cam1", 10_500).unwrap().frame_id, 10);
        assert_eq!(store.nearest_utc("cam1", 10_600).unwrap().frame_id, 11);
        assert_eq!(store.nearest_utc("cam1", 9_999_999).unwrap().frame_id, 3149);

        assert_eq!(store.at_or_before("cam1", -1), None);
        assert_eq!(store.at_or_before("cam1", 512_000).unwrap().frame_id, 512);
        assert_eq!(store.at_or_before("cam1", 512_999).unwrap().frame_id, 512);

        assert_eq!(store.at_or_after("cam1", 512_000).unwrap().frame_id, 512);
        assert_eq!(store.at_or_after("cam1", 512_001).unwrap().frame_id, 513);
        assert_eq!(store.at_or_after("cam1", 3_150_000), None);

        let cols = store.timeline_pixel_columns("cam1", 0, 3_150_000, 10);
        let total_in_cols: u32 = cols.iter().map(|c| u32::from(c.frame_count)).sum();
        assert_eq!(cols.len(), 10);
        assert_eq!(total_in_cols, 3150);
    }
}
