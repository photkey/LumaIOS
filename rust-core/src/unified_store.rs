use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, RwLock};
use std::time::Duration;

pub use bytes::Bytes;

use crate::clock::clock_mono_us;
use crate::crypto::{read_exact_at, write_all_at};
use crate::mp4_archive::{
    ArchiveSampleMeta, commit_faststart_mp4_tmp, write_faststart_mp4_streaming_to_tmp,
};
use crate::protocol::{
    ColorSpec, DEFAULT_HOST_RAM_BUDGET_BYTES, EncodedFramePacket, FrameMeta,
    HOST_TEMPFILE_SPILL_CLUSTER_BYTES, TimelineColumn, TrackDrainProgress, TrackSpec,
    device_mp4_filename,
};

pub const DEFAULT_HOT_RAM_LIMIT_BYTES: usize = DEFAULT_HOST_RAM_BUDGET_BYTES;

const FRAME_PAGE_SHIFT: u32 = 10;
const FRAME_PAGE_LEN: usize = 1 << FRAME_PAGE_SHIFT;
/// Dense two-level radix page limit (`16,777,216` frames = ~19.4 hours at 240fps).
/// Frame IDs beyond this ceiling (such as synthetic `u32::MAX` boundary probes) transparently
/// spill into `high_frames` without allocating empty dense page slots.
const MAX_DENSE_FRAME_ID: u32 = 16 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct IngestFrame<'a> {
    pub device_id: &'a str,
    pub frame_id: u32,
    pub gop_idr_frame_id: u32,
    pub capture_utc_us: i64,
    pub flags: u32,
    pub annexb_bytes: Bytes,
}

#[derive(Debug, Clone)]
enum FrameStorage {
    InMemory {
        bytes: Bytes,
    },
    TempFile {
        file_offset: u64,
        len: usize,
    },
}

struct StoredFrame {
    meta: FrameMeta,
    color_spec: ColorSpec,
    storage: FrameStorage,
}

struct FramePage([Option<StoredFrame>; FRAME_PAGE_LEN]);

impl FramePage {
    fn new_boxed() -> Box<Self> {
        Box::new(Self(std::array::from_fn(|_| None)))
    }
}

struct PagedFrameTable {
    dense_pages: Vec<Option<Box<FramePage>>>,
    high_frames: BTreeMap<u32, StoredFrame>,
    len: usize,
    max_frame_id: Option<u32>,
}

impl PagedFrameTable {
    fn new() -> Self {
        Self {
            dense_pages: Vec::new(),
            high_frames: BTreeMap::new(),
            len: 0,
            max_frame_id: None,
        }
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    fn len(&self) -> usize {
        self.len
    }

    #[inline]
    fn max_id(&self) -> Option<u32> {
        self.max_frame_id
    }

    #[inline]
    fn contains_key(&self, frame_id: u32) -> bool {
        self.get(frame_id).is_some()
    }

    #[inline]
    fn get(&self, frame_id: u32) -> Option<&StoredFrame> {
        if frame_id < MAX_DENSE_FRAME_ID {
            let p = (frame_id >> FRAME_PAGE_SHIFT) as usize;
            let s = (frame_id as usize) & (FRAME_PAGE_LEN - 1);
            self.dense_pages.get(p)?.as_ref()?.0[s].as_ref()
        } else {
            self.high_frames.get(&frame_id)
        }
    }

    #[inline]
    fn get_mut(&mut self, frame_id: u32) -> Option<&mut StoredFrame> {
        if frame_id < MAX_DENSE_FRAME_ID {
            let p = (frame_id >> FRAME_PAGE_SHIFT) as usize;
            let s = (frame_id as usize) & (FRAME_PAGE_LEN - 1);
            self.dense_pages.get_mut(p)?.as_mut()?.0[s].as_mut()
        } else {
            self.high_frames.get_mut(&frame_id)
        }
    }

    fn insert(&mut self, frame_id: u32, stored: StoredFrame) {
        let was_empty = if frame_id < MAX_DENSE_FRAME_ID {
            let p = (frame_id >> FRAME_PAGE_SHIFT) as usize;
            let s = (frame_id as usize) & (FRAME_PAGE_LEN - 1);
            if self.dense_pages.len() <= p {
                self.dense_pages.resize_with(p + 1, || None);
            }
            let page = self.dense_pages[p].get_or_insert_with(FramePage::new_boxed);
            page.0[s].replace(stored).is_none()
        } else {
            self.high_frames.insert(frame_id, stored).is_none()
        };
        if was_empty {
            self.len += 1;
            self.max_frame_id = Some(self.max_frame_id.map_or(frame_id, |m| m.max(frame_id)));
        }
    }

    fn for_each_ordered(&self, mut f: impl FnMut(u32, &StoredFrame)) {
        for (p_idx, page_opt) in self.dense_pages.iter().enumerate() {
            let Some(page) = page_opt.as_ref() else {
                continue;
            };
            let base = (p_idx as u32) << FRAME_PAGE_SHIFT;
            for (s_idx, slot) in page.0.iter().enumerate() {
                if let Some(stored) = slot.as_ref() {
                    f(base + (s_idx as u32), stored);
                }
            }
        }
        for (&fid, stored) in &self.high_frames {
            f(fid, stored);
        }
    }

    fn nth_after(&self, frame_id: u32, steps: usize) -> Option<&StoredFrame> {
        if steps == 0
            && let Some(adj) = frame_id.checked_add(1)
            && let Some(hit) = self.get(adj)
        {
            return Some(hit);
        }
        let mut remaining = steps;
        if let Some(start) = frame_id.checked_add(1) {
            if start < MAX_DENSE_FRAME_ID && !self.dense_pages.is_empty() {
                let start_p = (start >> FRAME_PAGE_SHIFT) as usize;
                let start_s = (start as usize) & (FRAME_PAGE_LEN - 1);
                for (p_idx, page_opt) in self.dense_pages.iter().enumerate().skip(start_p) {
                    let Some(page) = page_opt.as_ref() else {
                        continue;
                    };
                    let s_begin = if p_idx == start_p { start_s } else { 0 };
                    for slot in &page.0[s_begin..] {
                        if let Some(stored) = slot.as_ref() {
                            if remaining == 0 {
                                return Some(stored);
                            }
                            remaining -= 1;
                        }
                    }
                }
            }
            let high_start = start.max(MAX_DENSE_FRAME_ID);
            if !self.high_frames.is_empty() {
                return self
                    .high_frames
                    .range(high_start..)
                    .nth(remaining)
                    .map(|(_, f)| f);
            }
        }
        None
    }

    fn nth_before(&self, frame_id: u32, steps: usize) -> Option<&StoredFrame> {
        if frame_id == 0 {
            return None;
        }
        if steps == 0
            && let Some(hit) = self.get(frame_id - 1)
        {
            return Some(hit);
        }
        let mut remaining = steps;
        if frame_id > MAX_DENSE_FRAME_ID && !self.high_frames.is_empty() {
            for (_, stored) in self.high_frames.range(..frame_id).rev() {
                if remaining == 0 {
                    return Some(stored);
                }
                remaining -= 1;
            }
        }
        if !self.dense_pages.is_empty() {
            let last_dense = (frame_id - 1).min(MAX_DENSE_FRAME_ID - 1);
            let max_p = ((last_dense >> FRAME_PAGE_SHIFT) as usize)
                .min(self.dense_pages.len().saturating_sub(1));
            for p_idx in (0..=max_p).rev() {
                let Some(page) = self.dense_pages[p_idx].as_ref() else {
                    continue;
                };
                let s_end = if ((p_idx as u32) << FRAME_PAGE_SHIFT) <= last_dense
                    && p_idx == (last_dense >> FRAME_PAGE_SHIFT) as usize
                {
                    ((last_dense as usize) & (FRAME_PAGE_LEN - 1)) + 1
                } else {
                    FRAME_PAGE_LEN
                };
                for slot in page.0[..s_end].iter().rev() {
                    if let Some(stored) = slot.as_ref() {
                        if remaining == 0 {
                            return Some(stored);
                        }
                        remaining -= 1;
                    }
                }
            }
        }
        None
    }
}

struct TrackIndex {
    spec: TrackSpec,
    frames: PagedFrameTable,
    utc_index: BTreeSet<(i64, u32)>,
    contiguous_next_id: u32,
    expected_total_frames: Option<u32>,
    last_progress_mono_ms: u64,
    track_finished: bool,
    abandoned: bool,
    in_memory_order: VecDeque<u32>,
    in_memory_bytes: usize,
}

impl TrackIndex {
    #[inline]
    fn now_progress_mono_ms() -> u64 {
        ((clock_mono_us().max(0) / 1000) + 1) as u64
    }

    fn new(spec: TrackSpec) -> Self {
        Self {
            spec,
            frames: PagedFrameTable::new(),
            utc_index: BTreeSet::new(),
            contiguous_next_id: 0,
            expected_total_frames: None,
            last_progress_mono_ms: Self::now_progress_mono_ms(),
            track_finished: false,
            abandoned: false,
            in_memory_order: VecDeque::with_capacity(4096),
            in_memory_bytes: 0,
        }
    }

    #[inline]
    fn insert_utc_index(&mut self, capture_utc_us: i64, frame_id: u32) {
        self.utc_index.insert((capture_utc_us, frame_id));
    }

    fn update_spec(
        &mut self,
        incoming: TrackSpec,
        frame_id: Option<u32>,
        session_id: &str,
        device_id: &str,
    ) {
        let prev = self.spec;
        let applied = match frame_id {
            None => {
                if self.frames.is_empty() && prev != incoming {
                    self.spec = incoming;
                    true
                } else {
                    false
                }
            }
            Some(fid) => {
                let max_id = self.frames.max_id();
                if max_id.is_none_or(|m| fid >= m) {
                    if prev != incoming {
                        self.spec = incoming;
                    }
                    true
                } else {
                    false
                }
            }
        };
        if !self.frames.is_empty()
            && (incoming.rotation_90, incoming.mirror_h) != (prev.rotation_90, prev.mirror_h)
        {
            tracing::warn!(
                session_id,
                device_id,
                frame_id = ?frame_id,
                prev_rot = ?prev.rotation_90,
                prev_mirror_h = prev.mirror_h,
                incoming_rot = ?incoming.rotation_90,
                incoming_mirror_h = incoming.mirror_h,
                applied,
                "mid-track orientation mismatch observed"
            );
        }
    }

    fn prune_in_memory_order_front(&mut self) {
        while let Some(&front_id) = self.in_memory_order.front() {
            let still_mem = self
                .frames
                .get(front_id)
                .is_some_and(|f| matches!(f.storage, FrameStorage::InMemory { .. }));
            if still_mem {
                break;
            }
            self.in_memory_order.pop_front();
        }
    }

    fn recompute_contiguous_head(&mut self) {
        while self.frames.contains_key(self.contiguous_next_id) {
            let Some(next) = self.contiguous_next_id.checked_add(1) else {
                break;
            };
            self.contiguous_next_id = next;
        }
    }

    fn contiguous_head_meta(&self) -> Option<FrameMeta> {
        if self.contiguous_next_id == 0 {
            return None;
        }
        self.frames
            .get(self.contiguous_next_id - 1)
            .map(|f| f.meta)
    }

    fn live_edge_meta(&self) -> Option<FrameMeta> {
        self.frames
            .max_id()
            .and_then(|id| self.frames.get(id))
            .map(|f| f.meta)
    }

    fn drain_progress_snapshot(&self) -> TrackDrainProgress {
        TrackDrainProgress {
            expected_total_frames: self.expected_total_frames,
            contiguous_frames: self.contiguous_next_id,
            total_received_frames: self.frames.len() as u32,
            last_progress_mono_ms: self.last_progress_mono_ms,
            track_finished: self.track_finished,
        }
    }
}

enum ReadFramePlan {
    Hot(Bytes),
    TempFile {
        file: Arc<File>,
        file_offset: u64,
        len: usize,
    },
}

impl ReadFramePlan {
    fn execute_to_bytes(self) -> Result<Bytes, String> {
        match self {
            Self::Hot(b) => Ok(b),
            Self::TempFile {
                file,
                file_offset,
                len,
            } => {
                let mut buf = vec![0u8; len];
                read_exact_at(&file, file_offset, &mut buf)
                    .map_err(|e| format!("tempfile read at {file_offset}: {e}"))?;
                Ok(Bytes::from(buf))
            }
        }
    }
}

struct DeviceTrack {
    /// Serializes positional tempfile batch writes & archive commits for this camera while holding
    /// a reusable spill cluster buffer (zero per-spill 64 MiB heap allocation) without holding any
    /// global store lock or `index` lock during OS file I/O.
    write_lock: Mutex<Vec<u8>>,
    temp_file: RwLock<Option<Arc<File>>>,
    temp_file_len: AtomicU64,
    index: RwLock<TrackIndex>,
}

impl DeviceTrack {
    fn new(spec: TrackSpec) -> Self {
        Self {
            write_lock: Mutex::new(Vec::new()),
            temp_file: RwLock::new(None),
            temp_file_len: AtomicU64::new(0),
            index: RwLock::new(TrackIndex::new(spec)),
        }
    }

    fn ensure_temp_file(&self) -> Result<Arc<File>, String> {
        if let Some(tf) = self.temp_file.read().unwrap_or_else(|e| e.into_inner()).as_ref() {
            return Ok(Arc::clone(tf));
        }
        let tf = Arc::new(
            tempfile::tempfile().map_err(|e| format!("create anonymous track tempfile: {e}"))?,
        );
        *self.temp_file.write().unwrap_or_else(|e| e.into_inner()) = Some(Arc::clone(&tf));
        self.temp_file_len.store(0, Ordering::Release);
        Ok(tf)
    }

    /// Snapshots frame metadata and storage handle under a brief read lock, releasing `index`
    /// BEFORE any cold tempfile read executes.
    fn plan_frame_read(
        &self,
        device_id: &str,
        frame_id: u32,
    ) -> Result<(FrameMeta, TrackSpec, ReadFramePlan), String> {
        let idx = self.index.read().unwrap_or_else(|e| e.into_inner());
        let stored = idx
            .frames
            .get(frame_id)
            .ok_or_else(|| format!("unknown frame_id {frame_id} for '{device_id}'"))?;
        let mut spec = idx.spec;
        spec.color_spec = stored.color_spec;
        let meta = stored.meta;
        let plan = match &stored.storage {
            FrameStorage::InMemory { bytes } => ReadFramePlan::Hot(bytes.clone()),
            FrameStorage::TempFile { file_offset, len } => {
                let tf = self
                    .temp_file
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .as_ref()
                    .cloned()
                    .ok_or_else(|| "track tempfile missing".to_string())?;
                ReadFramePlan::TempFile {
                    file: tf,
                    file_offset: *file_offset,
                    len: *len,
                }
            }
        };
        Ok((meta, spec, plan))
    }

    /// Evicts oldest `InMemory` frames down to `target_bytes` in a single clustered positional
    /// `write_all_at` syscall while caller holds `self.write_lock` (passing its reusable
    /// `cluster_buf`) and `self.index` is UNLOCKED.
    fn spill_in_memory_to(
        &self,
        target_bytes: usize,
        cluster_buf: &mut Vec<u8>,
    ) -> Result<usize, String> {
        let (to_spill, total_batch_bytes): (Vec<(u32, Bytes)>, usize) = {
            let idx = self.index.read().unwrap_or_else(|e| e.into_inner());
            if idx.in_memory_bytes <= target_bytes {
                return Ok(0);
            }
            let need_free = idx.in_memory_bytes - target_bytes;
            let mut planned_free = 0usize;
            let mut out = Vec::new();
            for &fid in &idx.in_memory_order {
                if planned_free >= need_free {
                    break;
                }
                if let Some(stored) = idx.frames.get(fid)
                    && let FrameStorage::InMemory { ref bytes } = stored.storage
                {
                    planned_free = planned_free.saturating_add(bytes.len());
                    out.push((fid, bytes.clone()));
                }
            }
            (out, planned_free)
        };

        if to_spill.is_empty() {
            return Ok(0);
        }

        let tf = self.ensure_temp_file()?;
        let base_offset = self.temp_file_len.load(Ordering::Acquire);
        let mut committed = Vec::with_capacity(to_spill.len());

        if to_spill.len() == 1 {
            let (fid, bytes) = &to_spill[0];
            write_all_at(&tf, base_offset, bytes)
                .map_err(|e| format!("tempfile write at {base_offset}: {e}"))?;
            committed.push((*fid, base_offset, bytes.len()));
        } else {
            cluster_buf.clear();
            if cluster_buf.capacity() < total_batch_bytes {
                cluster_buf.reserve(total_batch_bytes - cluster_buf.len());
            }
            let mut rel_off = 0u64;
            for (fid, bytes) in &to_spill {
                let len = bytes.len();
                cluster_buf.extend_from_slice(bytes);
                committed.push((*fid, base_offset + rel_off, len));
                rel_off += len as u64;
            }
            write_all_at(&tf, base_offset, cluster_buf)
                .map_err(|e| format!("tempfile batch write at {base_offset}: {e}"))?;
            cluster_buf.clear();
        }
        self.temp_file_len
            .store(base_offset + total_batch_bytes as u64, Ordering::Release);

        let mut idx = self.index.write().unwrap_or_else(|e| e.into_inner());
        let prev_bytes = idx.in_memory_bytes;
        for (frame_id, file_offset, len) in committed {
            if let Some(stored) = idx.frames.get_mut(frame_id)
                && let FrameStorage::InMemory { ref bytes } = stored.storage
            {
                let freed = bytes.len();
                stored.storage = FrameStorage::TempFile { file_offset, len };
                idx.in_memory_bytes = idx.in_memory_bytes.saturating_sub(freed);
            }
        }
        idx.prune_in_memory_order_front();
        Ok(prev_bytes.saturating_sub(idx.in_memory_bytes))
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct PendingTrackHint {
    expected_total_frames: Option<u32>,
    track_finished: bool,
    abandoned: bool,
    last_progress_mono_ms: u64,
}

pub struct UnifiedSessionStore {
    session_id: String,
    epoch: u32,
    global_hot_ram_limit: usize,
    total_hot_bytes: AtomicUsize,
    tracks: RwLock<HashMap<String, Arc<DeviceTrack>>>,
    pending_hints: Mutex<HashMap<String, PendingTrackHint>>,
    progress_notifier: (Mutex<u64>, Condvar),
}

impl Drop for UnifiedSessionStore {
    fn drop(&mut self) {
        let tracks = std::mem::take(
            self.tracks
                .get_mut()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        if tracks.is_empty() {
            return;
        }
        static DISPOSER: OnceLock<std::sync::mpsc::Sender<HashMap<String, Arc<DeviceTrack>>>> =
            OnceLock::new();
        let tx = DISPOSER.get_or_init(|| {
            let (tx, rx) = std::sync::mpsc::channel::<HashMap<String, Arc<DeviceTrack>>>();
            let _ = std::thread::Builder::new()
                .name("luma-store-drop".to_string())
                .spawn(move || {
                    while let Ok(retired_tracks) = rx.recv() {
                        drop(retired_tracks);
                    }
                });
            tx
        });
        let _ = tx.send(tracks);
    }
}

impl UnifiedSessionStore {
    pub fn new(session_id: impl Into<String>, epoch: u32) -> Self {
        Self::with_limits(session_id, epoch, DEFAULT_HOT_RAM_LIMIT_BYTES)
    }

    pub fn with_limits(
        session_id: impl Into<String>,
        epoch: u32,
        hot_ram_limit_bytes: usize,
    ) -> Self {
        Self {
            session_id: session_id.into(),
            epoch,
            global_hot_ram_limit: hot_ram_limit_bytes,
            total_hot_bytes: AtomicUsize::new(0),
            tracks: RwLock::new(HashMap::new()),
            pending_hints: Mutex::new(HashMap::new()),
            progress_notifier: (Mutex::new(0), Condvar::new()),
        }
    }

    #[inline]
    pub fn progress_seq(&self) -> u64 {
        *self
            .progress_notifier
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    #[inline]
    pub fn notify_progress(&self) {
        let (lock, cvar) = &self.progress_notifier;
        let mut seq = lock.lock().unwrap_or_else(|e| e.into_inner());
        *seq = seq.wrapping_add(1);
        cvar.notify_all();
    }

    /// Blocks the calling worker until `progress_seq` advances past `seen_seq` or `timeout` elapses,
    /// returning the latest observed `progress_seq` (zero CPU polling).
    pub fn wait_for_progress_timeout(&self, seen_seq: u64, timeout: Duration) -> u64 {
        let (lock, cvar) = &self.progress_notifier;
        let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        if *guard != seen_seq || timeout.is_zero() {
            return *guard;
        }
        let (guard, _) = cvar
            .wait_timeout_while(guard, timeout, |seq| *seq == seen_seq)
            .unwrap_or_else(|e| e.into_inner());
        *guard
    }

    #[inline]
    fn try_reserve_hot_bytes(&self, add_bytes: usize) -> bool {
        if add_bytes > self.global_hot_ram_limit {
            return false;
        }
        self.total_hot_bytes
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                cur.checked_add(add_bytes)
                    .filter(|&next| next <= self.global_hot_ram_limit)
            })
            .is_ok()
    }

    #[inline]
    fn release_hot_bytes(&self, sub_bytes: usize) {
        if sub_bytes == 0 {
            return;
        }
        let _ = self
            .total_hot_bytes
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                Some(cur.saturating_sub(sub_bytes))
            });
    }

    fn get_or_create_track(&self, device_id: &str, spec: TrackSpec) -> Arc<DeviceTrack> {
        if let Some(existing) = self
            .tracks
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(device_id)
            .cloned()
        {
            return existing;
        }
        let mut tracks = self.tracks.write().unwrap_or_else(|e| e.into_inner());
        let entry = tracks
            .entry(device_id.to_string())
            .or_insert_with(|| Arc::new(DeviceTrack::new(spec)));
        let pending = self
            .pending_hints
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(device_id);
        {
            let mut idx = entry.index.write().unwrap_or_else(|e| e.into_inner());
            idx.update_spec(spec, None, &self.session_id, device_id);
            if let Some(hint) = pending {
                if let Some(v) = hint.expected_total_frames {
                    idx.expected_total_frames = Some(v);
                }
                if hint.track_finished {
                    idx.track_finished = true;
                }
                if hint.abandoned {
                    idx.abandoned = true;
                }
                if hint.last_progress_mono_ms > idx.last_progress_mono_ms {
                    idx.last_progress_mono_ms = hint.last_progress_mono_ms;
                }
            }
        }
        Arc::clone(entry)
    }

    fn get_track(&self, device_id: &str) -> Option<Arc<DeviceTrack>> {
        self.tracks
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(device_id)
            .cloned()
    }

    pub fn ensure_track(&self, device_id: &str, spec: TrackSpec) {
        let track = self.get_or_create_track(device_id, spec);
        if track.index.read().unwrap_or_else(|e| e.into_inner()).spec != spec {
            let mut idx = track.index.write().unwrap_or_else(|e| e.into_inner());
            idx.update_spec(spec, None, &self.session_id, device_id);
        }
    }

    pub fn set_track_progress_hint(
        &self,
        device_id: &str,
        expected_total_frames: Option<u32>,
        track_finished: Option<bool>,
    ) {
        let now_ms = TrackIndex::now_progress_mono_ms();
        // Acquire `tracks` before `pending_hints` (matching `get_or_create_track` lock order)
        // so hints can never be lost or reordered around track creation.
        let mut updated = false;
        {
            let tracks = self.tracks.read().unwrap_or_else(|e| e.into_inner());
            if let Some(track) = tracks.get(device_id) {
                let mut idx = track.index.write().unwrap_or_else(|e| e.into_inner());
                if !idx.abandoned {
                    if let Some(v) = expected_total_frames {
                        idx.expected_total_frames = Some(v);
                    }
                    if let Some(v) = track_finished {
                        idx.track_finished = v;
                    }
                    idx.last_progress_mono_ms = now_ms;
                    updated = true;
                }
            } else {
                let mut hints = self
                    .pending_hints
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                let entry = hints.entry(device_id.to_string()).or_default();
                if !entry.abandoned {
                    if expected_total_frames.is_some() {
                        entry.expected_total_frames = expected_total_frames;
                    }
                    if let Some(v) = track_finished {
                        entry.track_finished = v;
                    }
                    entry.last_progress_mono_ms = now_ms;
                    updated = true;
                }
            }
        }
        if updated {
            self.notify_progress();
        }
    }

    /// Abandons remaining unreceived frames for `device_id` so archive workers immediately observe
    /// completion while preserving all already-received frames intact for MP4 archiving.
    pub fn mark_track_abandoned(&self, device_id: &str) -> TrackDrainProgress {
        let now_ms = TrackIndex::now_progress_mono_ms();
        // Acquire `tracks` before `pending_hints` (matching `get_or_create_track` lock order).
        let progress = {
            let tracks = self.tracks.read().unwrap_or_else(|e| e.into_inner());
            if let Some(track) = tracks.get(device_id) {
                let mut idx = track.index.write().unwrap_or_else(|e| e.into_inner());
                idx.expected_total_frames = Some(idx.contiguous_next_id);
                idx.track_finished = true;
                idx.abandoned = true;
                idx.last_progress_mono_ms = now_ms;
                idx.drain_progress_snapshot()
            } else {
                let mut hints = self
                    .pending_hints
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                let entry = hints.entry(device_id.to_string()).or_default();
                entry.expected_total_frames = Some(0);
                entry.track_finished = true;
                entry.abandoned = true;
                entry.last_progress_mono_ms = now_ms;
                TrackDrainProgress {
                    expected_total_frames: Some(0),
                    contiguous_frames: 0,
                    total_received_frames: 0,
                    last_progress_mono_ms: now_ms,
                    track_finished: true,
                }
            }
        };
        self.notify_progress();
        progress
    }

    /// Frees oldest cold in-memory frames from whichever track currently holds the most RAM until
    /// `needed` bytes can be reserved in the single shared `global_hot_ram_limit` pool.
    /// Holds at most one `DeviceTrack::write_lock` at a time so cross-track deadlocks are impossible.
    fn evict_cold_ram_for_reservation(&self, needed: usize) -> Result<bool, String> {
        if needed > self.global_hot_ram_limit {
            return Ok(false);
        }
        if self.try_reserve_hot_bytes(needed) {
            return Ok(true);
        }
        let max_rounds = self
            .tracks
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .len()
            .saturating_add(2);
        for _ in 0..max_rounds {
            let victim = {
                let tracks = self.tracks.read().unwrap_or_else(|e| e.into_inner());
                tracks
                    .values()
                    .filter_map(|t| {
                        let mem = t
                            .index
                            .read()
                            .unwrap_or_else(|e| e.into_inner())
                            .in_memory_bytes;
                        (mem > 0).then(|| (mem, Arc::clone(t)))
                    })
                    .max_by_key(|(mem, _)| *mem)
                    .map(|(_, t)| t)
            };
            let Some(victim) = victim else {
                break;
            };
            {
                let mut cluster_buf = victim.write_lock.lock().unwrap_or_else(|e| e.into_inner());
                let cur_mem = victim
                    .index
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .in_memory_bytes;
                let cur_total = self.total_hot_bytes.load(Ordering::Acquire);
                let deficit = cur_total
                    .saturating_add(needed)
                    .saturating_sub(self.global_hot_ram_limit);
                if deficit > 0 && cur_mem > 0 {
                    let cluster = (self.global_hot_ram_limit / 64)
                        .min(HOST_TEMPFILE_SPILL_CLUSTER_BYTES)
                        .max(deficit);
                    let freed = victim
                        .spill_in_memory_to(cur_mem.saturating_sub(cluster), &mut cluster_buf)?;
                    self.release_hot_bytes(freed);
                }
            }
            if self.try_reserve_hot_bytes(needed) {
                return Ok(true);
            }
        }
        Ok(self.try_reserve_hot_bytes(needed))
    }

    fn try_append_track_in_memory_fast(
        &self,
        track: &DeviceTrack,
        frame: &IngestFrame<'_>,
        spec: Option<TrackSpec>,
    ) -> Option<(FrameMeta, bool, TrackDrainProgress)> {
        {
            let idx = track.index.read().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = idx.frames.get(frame.frame_id) {
                return Some((existing.meta, false, idx.drain_progress_snapshot()));
            }
        }

        let len = frame.annexb_bytes.len();
        if len > self.global_hot_ram_limit || !self.try_reserve_hot_bytes(len) {
            return None;
        }

        let mut idx = track.index.write().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = idx.frames.get(frame.frame_id) {
            let snap = (existing.meta, false, idx.drain_progress_snapshot());
            drop(idx);
            self.release_hot_bytes(len);
            return Some(snap);
        }

        idx.last_progress_mono_ms = TrackIndex::now_progress_mono_ms();
        if let Some(s) = spec {
            idx.update_spec(s, Some(frame.frame_id), &self.session_id, frame.device_id);
        }
        let color_spec = spec.map(|s| s.color_spec).unwrap_or(idx.spec.color_spec);
        let meta = FrameMeta {
            frame_id: frame.frame_id,
            gop_idr_frame_id: frame.gop_idr_frame_id,
            capture_utc_us: frame.capture_utc_us,
            flags: frame.flags,
        };
        idx.insert_utc_index(frame.capture_utc_us, frame.frame_id);
        idx.frames.insert(
            frame.frame_id,
            StoredFrame {
                meta,
                color_spec,
                storage: FrameStorage::InMemory {
                    bytes: frame.annexb_bytes.clone(),
                },
            },
        );
        idx.in_memory_order.push_back(frame.frame_id);
        idx.in_memory_bytes = idx.in_memory_bytes.saturating_add(len);
        idx.recompute_contiguous_head();
        let progress = idx.drain_progress_snapshot();
        drop(idx);
        self.notify_progress();
        Some((meta, true, progress))
    }

    /// Zero-disk, sub-microsecond fast path publishing `frame` directly into the shared `8 GiB`
    /// in-memory session pool whenever global RAM headroom permits (no rigid `1/N` per-camera cap).
    /// Returns `None` without mutating state if cold-frame tempfile spilling is required.
    pub fn try_append_frame_in_memory_fast(
        &self,
        frame: IngestFrame<'_>,
        spec: Option<TrackSpec>,
    ) -> Option<(FrameMeta, bool, TrackDrainProgress)> {
        let track = if let Some(s) = spec {
            self.get_or_create_track(frame.device_id, s)
        } else {
            self.get_track(frame.device_id)?
        };
        self.try_append_track_in_memory_fast(&track, &frame, spec)
    }

    pub fn append_frame(
        &self,
        frame: IngestFrame<'_>,
        spec: Option<TrackSpec>,
    ) -> Result<FrameMeta, String> {
        self.append_frame_with_status(frame, spec)
            .map(|(meta, _, _)| meta)
    }

    /// Stores `frame` primarily in the shared `8 GiB` in-memory RAM pool (`0` disk I/O while within
    /// `global_hot_ram_limit`), lazily spilling oldest cold frames from the heaviest RAM track only
    /// when the global RAM budget overflows.
    pub fn append_frame_with_status(
        &self,
        frame: IngestFrame<'_>,
        spec: Option<TrackSpec>,
    ) -> Result<(FrameMeta, bool, TrackDrainProgress), String> {
        let track = if let Some(s) = spec {
            self.get_or_create_track(frame.device_id, s)
        } else {
            self.get_track(frame.device_id)
                .ok_or_else(|| format!("unknown device '{}' without TrackSpec", frame.device_id))?
        };

        if let Some(fast) = self.try_append_track_in_memory_fast(&track, &frame, spec) {
            return Ok(fast);
        }

        let len = frame.annexb_bytes.len();
        let reserved = self.evict_cold_ram_for_reservation(len)?;

        let _write_guard = track.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        {
            let idx = track.index.read().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = idx.frames.get(frame.frame_id) {
                let snap = (existing.meta, false, idx.drain_progress_snapshot());
                drop(idx);
                if reserved {
                    self.release_hot_bytes(len);
                }
                return Ok(snap);
            }
        }

        let storage = if reserved {
            FrameStorage::InMemory {
                bytes: frame.annexb_bytes,
            }
        } else {
            let tf = track.ensure_temp_file()?;
            let file_offset = track.temp_file_len.load(Ordering::Acquire);
            write_all_at(&tf, file_offset, &frame.annexb_bytes)
                .map_err(|e| format!("tempfile write at {file_offset}: {e}"))?;
            track
                .temp_file_len
                .store(file_offset + len as u64, Ordering::Release);
            FrameStorage::TempFile { file_offset, len }
        };

        let mut idx = track.index.write().unwrap_or_else(|e| e.into_inner());
        idx.last_progress_mono_ms = TrackIndex::now_progress_mono_ms();
        if let Some(existing) = idx.frames.get(frame.frame_id) {
            let snap = (existing.meta, false, idx.drain_progress_snapshot());
            let reserved = matches!(storage, FrameStorage::InMemory { .. });
            drop(idx);
            if reserved {
                self.release_hot_bytes(len);
            }
            return Ok(snap);
        }
        if let Some(s) = spec {
            idx.update_spec(s, Some(frame.frame_id), &self.session_id, frame.device_id);
        }

        let color_spec = spec.map(|s| s.color_spec).unwrap_or(idx.spec.color_spec);
        let meta = FrameMeta {
            frame_id: frame.frame_id,
            gop_idr_frame_id: frame.gop_idr_frame_id,
            capture_utc_us: frame.capture_utc_us,
            flags: frame.flags,
        };
        let is_in_mem = matches!(storage, FrameStorage::InMemory { .. });
        idx.insert_utc_index(frame.capture_utc_us, frame.frame_id);
        idx.frames.insert(
            frame.frame_id,
            StoredFrame {
                meta,
                color_spec,
                storage,
            },
        );
        if is_in_mem {
            idx.in_memory_order.push_back(frame.frame_id);
            idx.in_memory_bytes = idx.in_memory_bytes.saturating_add(len);
        }
        idx.recompute_contiguous_head();
        let progress = idx.drain_progress_snapshot();
        drop(idx);
        drop(_write_guard);
        self.notify_progress();
        Ok((meta, true, progress))
    }

    pub fn tempfile_bytes(&self, device_id: &str) -> u64 {
        self.get_track(device_id)
            .map(|t| t.temp_file_len.load(Ordering::Acquire))
            .unwrap_or(0)
    }

    /// Reads an encoded frame into an owned `Bytes` buffer, dropping `TrackIndex` read lock BEFORE
    /// any disk/mmap I/O or GPU/NVDEC decode executes.
    pub fn read_encoded_frame_bytes(
        &self,
        device_id: &str,
        frame_id: u32,
    ) -> Result<(FrameMeta, TrackSpec, Bytes), String> {
        let track = self
            .get_track(device_id)
            .ok_or_else(|| format!("unknown device '{device_id}'"))?;
        let (meta, spec, plan) = track.plan_frame_read(device_id, frame_id)?;
        let bytes = plan.execute_to_bytes()?;
        Ok((meta, spec, bytes))
    }
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    pub fn epoch(&self) -> u32 {
        self.epoch
    }

    pub fn device_ids(&self) -> Vec<String> {
        let tracks = self.tracks.read().unwrap_or_else(|e| e.into_inner());
        let hints = self
            .pending_hints
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut ids = BTreeSet::new();
        for k in tracks.keys() {
            ids.insert(k.clone());
        }
        for k in hints.keys() {
            ids.insert(k.clone());
        }
        ids.into_iter().collect()
    }

    pub fn track_spec(&self, device_id: &str) -> Option<TrackSpec> {
        self.get_track(device_id)
            .map(|t| t.index.read().unwrap_or_else(|e| e.into_inner()).spec)
    }

    pub fn frame_count(&self, device_id: &str) -> usize {
        self.get_track(device_id)
            .map(|t| {
                t.index
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .frames
                    .len()
            })
            .unwrap_or(0)
    }

    pub fn contiguous_write_head(&self, device_id: &str) -> Option<FrameMeta> {
        self.get_track(device_id).and_then(|t| {
            t.index
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .contiguous_head_meta()
        })
    }

    pub fn live_edge_head(&self, device_id: &str) -> Option<FrameMeta> {
        self.get_track(device_id).and_then(|t| {
            t.index
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .live_edge_meta()
        })
    }

    pub fn capture_bounds(&self, device_id: &str) -> Option<(i64, i64)> {
        let track = self.get_track(device_id)?;
        let idx = track.index.read().unwrap_or_else(|e| e.into_inner());
        let first = idx.utc_index.first()?.0;
        let last = idx.utc_index.last()?.0;
        Some((first, last))
    }

    pub fn by_frame_id(&self, device_id: &str, frame_id: u32) -> Option<FrameMeta> {
        let track = self.get_track(device_id)?;
        let idx = track.index.read().unwrap_or_else(|e| e.into_inner());
        idx.frames.get(frame_id).map(|f| f.meta)
    }

    pub fn nearest_utc(&self, device_id: &str, utc_us: i64) -> Option<FrameMeta> {
        let track = self.get_track(device_id)?;
        let idx = track.index.read().unwrap_or_else(|e| e.into_inner());
        let before = idx.utc_index.range(..(utc_us, 0)).next_back().copied();
        let after = idx.utc_index.range((utc_us, 0)..).next().copied();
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
        idx.frames.get(candidate_id).map(|f| f.meta)
    }

    pub fn at_or_before(&self, device_id: &str, utc_us: i64) -> Option<FrameMeta> {
        let track = self.get_track(device_id)?;
        let idx = track.index.read().unwrap_or_else(|e| e.into_inner());
        let &(_, id) = idx.utc_index.range(..=(utc_us, u32::MAX)).next_back()?;
        idx.frames.get(id).map(|f| f.meta)
    }

    pub fn at_or_after(&self, device_id: &str, utc_us: i64) -> Option<FrameMeta> {
        let track = self.get_track(device_id)?;
        let idx = track.index.read().unwrap_or_else(|e| e.into_inner());
        let &(_, id) = idx.utc_index.range((utc_us, 0)..).next()?;
        idx.frames.get(id).map(|f| f.meta)
    }

    pub fn neighbor(&self, device_id: &str, frame_id: u32, delta: i32) -> Option<FrameMeta> {
        let track = self.get_track(device_id)?;
        let idx = track.index.read().unwrap_or_else(|e| e.into_inner());
        let cur = idx.frames.get(frame_id)?;
        if delta == 0 {
            return Some(cur.meta);
        }
        if delta > 0 {
            let steps = (delta - 1) as usize;
            idx.frames.nth_after(frame_id, steps).map(|f| f.meta)
        } else {
            let steps = delta.unsigned_abs() as usize - 1;
            idx.frames.nth_before(frame_id, steps).map(|f| f.meta)
        }
    }

    pub fn timeline_pixel_columns(
        &self,
        device_id: &str,
        start_utc_us: i64,
        end_utc_us: i64,
        width_px: u16,
    ) -> Vec<TimelineColumn> {
        if width_px == 0 || end_utc_us <= start_utc_us {
            return Vec::new();
        }
        let Some(track) = self.get_track(device_id) else {
            return Vec::new();
        };
        let idx = track.index.read().unwrap_or_else(|e| e.into_inner());
        if idx.utc_index.is_empty() {
            return Vec::new();
        }
        let span = i128::from(end_utc_us) - i128::from(start_utc_us);
        let w_usize = width_px as usize;
        let w = width_px as i128;

        let mut counts = vec![0u16; w_usize];
        let mut any = false;
        for &(t, _) in idx
            .utc_index
            .range((start_utc_us, 0)..=(end_utc_us, u32::MAX))
        {
            let rel = i128::from(t) - i128::from(start_utc_us);
            let col = ((rel * w) / span).clamp(0, w - 1) as usize;
            counts[col] = counts[col].saturating_add(1);
            any = true;
        }
        if !any {
            return Vec::new();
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

    pub fn drain_progress(&self, device_id: &str) -> TrackDrainProgress {
        let tracks = self.tracks.read().unwrap_or_else(|e| e.into_inner());
        if let Some(t) = tracks.get(device_id) {
            return t
                .index
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .drain_progress_snapshot();
        }
        let hints = self
            .pending_hints
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(hint) = hints.get(device_id) {
            return TrackDrainProgress {
                expected_total_frames: hint.expected_total_frames,
                contiguous_frames: 0,
                total_received_frames: 0,
                last_progress_mono_ms: hint.last_progress_mono_ms,
                track_finished: hint.track_finished,
            };
        }
        TrackDrainProgress::default()
    }

    pub fn hot_ram_bytes(&self) -> usize {
        self.total_hot_bytes.load(Ordering::Relaxed)
    }

    pub fn with_encoded_frame<R>(
        &self,
        device_id: &str,
        frame_id: u32,
        f: impl FnOnce(EncodedFramePacket<'_>) -> R,
    ) -> Result<R, String> {
        let track = self
            .get_track(device_id)
            .ok_or_else(|| format!("unknown device '{device_id}'"))?;
        let (meta, spec, plan) = track.plan_frame_read(device_id, frame_id)?;
        let bytes = plan.execute_to_bytes()?;
        Ok(f(EncodedFramePacket {
            meta,
            spec,
            annexb_bytes: Cow::Borrowed(bytes.as_ref()),
        }))
    }

    /// Pure streaming Faststart `.mp4` export for external players: borrows in-memory `Bytes`
    /// zero-copy, reads any spilled cold frames from anonymous `tempfile`, atomically renames
    /// `.mp4.tmp` -> `.mp4`, and immediately releases all `.mp4` file handles without mutating
    /// active in-memory/tempfile review state.
    pub fn archive_track_to_mp4(
        &self,
        device_id: &str,
        alias: &str,
        session_dir: &Path,
        cancel: &AtomicBool,
    ) -> Result<(String, usize), String> {
        self.archive_track_to_mp4_with_progress(device_id, alias, session_dir, cancel, |_| {})
    }

    pub fn archive_track_to_mp4_with_progress<P>(
        &self,
        device_id: &str,
        alias: &str,
        session_dir: &Path,
        cancel: &AtomicBool,
        on_progress: P,
    ) -> Result<(String, usize), String>
    where
        P: FnMut(u32),
    {
        self.stage_track_to_mp4_tmp_with_progress(
            device_id,
            alias,
            session_dir,
            cancel,
            on_progress,
        )?
        .commit()
    }

    /// Stages a track into a flushed `.mp4.tmp` file without renaming it to `.mp4` yet.
    /// Dropping the returned `StagedMp4Archive` without calling `commit()` automatically
    /// unlinks `.mp4.tmp`, enabling all-or-nothing multi-camera two-phase commit.
    pub fn stage_track_to_mp4_tmp_with_progress<P>(
        &self,
        device_id: &str,
        alias: &str,
        session_dir: &Path,
        cancel: &AtomicBool,
        on_progress: P,
    ) -> Result<StagedMp4Archive, String>
    where
        P: FnMut(u32),
    {
        if cancel.load(Ordering::Acquire) {
            return Err("archive cancelled".to_string());
        }
        let track = self
            .get_track(device_id)
            .ok_or_else(|| format!("unknown device '{device_id}'"))?;

        let (spec, sample_metas, sample_locs, tf_snapshot) = {
            let idx = track.index.read().unwrap_or_else(|e| e.into_inner());
            if idx.frames.is_empty() {
                return Err(format!("track '{device_id}' has 0 frames to archive"));
            }
            let spec = idx.spec;
            let cap = idx.frames.len();
            let mut sample_metas = Vec::with_capacity(cap);
            let mut sample_locs = Vec::with_capacity(cap);
            idx.frames.for_each_ordered(|_fid, stored| {
                sample_metas.push(ArchiveSampleMeta {
                    frame_id: stored.meta.frame_id,
                    flags: stored.meta.flags,
                    capture_utc_us: stored.meta.capture_utc_us,
                });
                sample_locs.push(stored.storage.clone());
            });
            let tf_snapshot = track
                .temp_file
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            (spec, sample_metas, sample_locs, tf_snapshot)
        };

        let mp4_filename = device_mp4_filename(device_id, alias);
        let mp4_path: PathBuf = session_dir.join(&mp4_filename);
        let tmp_path = mp4_path.with_extension("mp4.tmp");

        let archived = write_faststart_mp4_streaming_to_tmp(
            &tmp_path,
            &mp4_path,
            spec,
            &sample_metas,
            |sample_idx, cold_out| match &sample_locs[sample_idx] {
                FrameStorage::InMemory { bytes } => Ok(Some(bytes.clone())),
                FrameStorage::TempFile { file_offset, len } => {
                    let tf = tf_snapshot
                        .as_ref()
                        .ok_or_else(|| "track tempfile missing during archive".to_string())?;
                    cold_out.resize(*len, 0);
                    read_exact_at(tf, *file_offset, cold_out)
                        .map_err(|e| format!("tempfile read at {file_offset}: {e}"))?;
                    Ok(None)
                }
            },
            on_progress,
            cancel,
        )?;
        drop(tf_snapshot);

        let staged = StagedMp4Archive {
            track,
            mp4_filename,
            tmp_path,
            mp4_path,
            total_bytes: archived.total_bytes as usize,
            committed: false,
        };
        if cancel.load(Ordering::Acquire) {
            return Err("archive cancelled".to_string());
        }
        Ok(staged)
    }
}

pub struct StagedMp4Archive {
    track: Arc<DeviceTrack>,
    mp4_filename: String,
    tmp_path: PathBuf,
    mp4_path: PathBuf,
    total_bytes: usize,
    committed: bool,
}

impl StagedMp4Archive {
    pub fn commit(mut self) -> Result<(String, usize), String> {
        let _write_guard = self
            .track
            .write_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        commit_faststart_mp4_tmp(&self.tmp_path, &self.mp4_path)?;
        self.committed = true;
        Ok((std::mem::take(&mut self.mp4_filename), self.total_bytes))
    }

    #[must_use]
    pub fn mp4_path(&self) -> &Path {
        &self.mp4_path
    }
}

impl Drop for StagedMp4Archive {
    fn drop(&mut self) {
        if !self.committed {
            let _ = std::fs::remove_file(&self.tmp_path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{ChromaSiting, ColorMatrix, ColorRange, FLAG_KEYFRAME, Rotation90};

    fn test_spec() -> TrackSpec {
        TrackSpec {
            width: 1440,
            height: 1080,
            nominal_fps: 60,
            rotation_90: Rotation90::Deg90,
            mirror_h: false,
            color_spec: ColorSpec::default(),
        }
    }

    #[test]
    fn tempfile_backing_enforces_hot_ram_cap_and_preserves_all_frames() {
        let store = UnifiedSessionStore::with_limits("s2", 1, 2048);
        let spec = test_spec();
        store.ensure_track("cam1", spec);
        for fid in 0..20u32 {
            let payload = vec![fid as u8; 400];
            store
                .append_frame_with_status(
                    IngestFrame {
                        device_id: "cam1",
                        frame_id: fid,
                        gop_idr_frame_id: 0,
                        capture_utc_us: i64::from(fid) * 1000,
                        flags: 0,
                        annexb_bytes: Bytes::from(payload),
                    },
                    Some(spec),
                )
                .expect("append");
        }
        // 20 frames * 400B = 8000B with 2048B RAM cap: newest 5 frames (2000B) stay purely in RAM,
        // oldest 15 frames (6000B) lazily spill to tempfile.
        assert_eq!(store.tempfile_bytes("cam1"), 15 * 400);
        assert!(store.hot_ram_bytes() <= 2048);
        assert_eq!(store.hot_ram_bytes(), 5 * 400);
        for fid in 0..20u32 {
            let bytes = store
                .with_encoded_frame("cam1", fid, |pkt| pkt.annexb_bytes.to_vec())
                .expect("read frame");
            assert_eq!(bytes, vec![fid as u8; 400]);
        }
    }

    #[test]
    fn out_of_order_backfill_dedups_and_advances_contiguous_head() {
        let store = UnifiedSessionStore::new("s-backfill", 1);
        let spec = test_spec();
        store.ensure_track("cam1", spec);
        let push = |fid: u32, utc: i64| {
            store
                .append_frame_with_status(
                    IngestFrame {
                        device_id: "cam1",
                        frame_id: fid,
                        gop_idr_frame_id: (fid / 30) * 30,
                        capture_utc_us: utc,
                        flags: u32::from(fid.is_multiple_of(30)),
                        annexb_bytes: Bytes::from(vec![0, 0, 0, 1, (fid & 0xff) as u8]),
                    },
                    Some(spec),
                )
                .unwrap()
        };

        for fid in 3000..3150u32 {
            let (_, inserted, _) = push(fid, i64::from(fid) * 1000);
            assert!(inserted);
        }
        assert_eq!(store.contiguous_write_head("cam1"), None);

        for fid in 0..3000u32 {
            let (_, inserted, _) = push(fid, i64::from(fid) * 1000);
            assert!(inserted);
        }
        for dup in [0u32, 511, 512, 1500, 2999, 3050] {
            let (meta, inserted, _) = push(dup, i64::from(dup) * 1000);
            assert!(!inserted);
            assert_eq!(meta.frame_id, dup);
        }

        assert_eq!(store.frame_count("cam1"), 3150);
        assert_eq!(store.capture_bounds("cam1"), Some((0, 3_149_000)));
        assert_eq!(store.contiguous_write_head("cam1").unwrap().frame_id, 3149);
        assert_eq!(store.live_edge_head("cam1").unwrap().frame_id, 3149);

        assert_eq!(store.neighbor("cam1", 0, -1), None);
        assert_eq!(store.neighbor("cam1", 511, 1).unwrap().frame_id, 512);
        assert_eq!(store.neighbor("cam1", 512, -1).unwrap().frame_id, 511);
        assert_eq!(store.nearest_utc("cam1", 10_500).unwrap().frame_id, 10);
        assert_eq!(store.nearest_utc("cam1", 10_600).unwrap().frame_id, 11);
        assert_eq!(store.at_or_before("cam1", 512_999).unwrap().frame_id, 512);
        assert_eq!(store.at_or_after("cam1", 512_001).unwrap().frame_id, 513);

        let cols = store.timeline_pixel_columns("cam1", 0, 3_150_000, 10);
        let total_in_cols: u32 = cols.iter().map(|c| u32::from(c.frame_count)).sum();
        assert_eq!(cols.len(), 10);
        assert_eq!(total_in_cols, 3150);
    }

    #[test]
    fn per_frame_color_spec_preserved_from_track_spec() {
        let store = UnifiedSessionStore::new("s-color", 1);
        let mut spec = test_spec();
        spec.color_spec = ColorSpec {
            matrix: ColorMatrix::Bt601,
            range: ColorRange::Full,
            siting: ChromaSiting::Center,
        };
        store
            .append_frame(
                IngestFrame {
                    device_id: "cam1",
                    frame_id: 7,
                    gop_idr_frame_id: 7,
                    capture_utc_us: 7_000,
                    flags: FLAG_KEYFRAME,
                    annexb_bytes: Bytes::from_static(&[0, 0, 0, 1, 0x26]),
                },
                Some(spec),
            )
            .expect("append frame");
        let (meta, got_spec, bytes) = store
            .read_encoded_frame_bytes("cam1", 7)
            .expect("read frame");
        assert_eq!(meta.frame_id, 7);
        assert_eq!(got_spec.color_spec, spec.color_spec);
        assert_eq!(bytes.as_ref(), &[0, 0, 0, 1, 0x26]);
    }

    #[test]
    fn early_progress_hint_surfaces_in_device_ids_and_drain_progress() {
        let store = UnifiedSessionStore::new("s-early-hint", 1);
        store.set_track_progress_hint("cam-offline", Some(1), Some(true));

        assert_eq!(store.device_ids(), vec!["cam-offline".to_string()]);
        let early = store.drain_progress("cam-offline");
        assert_eq!(early.expected_total_frames, Some(1));
        assert!(early.track_finished);
        assert_eq!(early.contiguous_frames, 0);
        assert!(early.last_progress_mono_ms > 0);

        // Once frame 0 arrives, hint transitions seamlessly onto the track index without duplication.
        store
            .append_frame(
                IngestFrame {
                    device_id: "cam-offline",
                    frame_id: 0,
                    gop_idr_frame_id: 0,
                    capture_utc_us: 1_000,
                    flags: FLAG_KEYFRAME,
                    annexb_bytes: Bytes::from_static(&[0, 0, 0, 1, 0x26]),
                },
                Some(test_spec()),
            )
            .expect("append frame 0");
        assert_eq!(store.device_ids(), vec!["cam-offline".to_string()]);
        let after = store.drain_progress("cam-offline");
        assert_eq!(after.expected_total_frames, Some(1));
        assert!(after.track_finished);
        assert_eq!(after.contiguous_frames, 1);
        assert_eq!(after.total_received_frames, 1);
    }

    #[test]
    fn streaming_archive_releases_mp4_handle_immediately_and_preserves_spilled_frames() {
        let store = UnifiedSessionStore::with_limits("s-compact", 1, 128 << 10);
        let spec = test_spec();
        let vps_sps_pps_idr: Vec<u8> = vec![
            0, 0, 0, 1, 0x40, 0x01, 0x0c, 0x01, 0xff, 0xff, 0x01, 0x60, 0x00, 0x00, 0x03, 0x00,
            0x90, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x78, 0x95, 0x98, 0x09, 0, 0, 0, 1,
            0x42, 0x01, 0x01, 0x01, 0x60, 0x00, 0x00, 0x03, 0x00, 0x90, 0x00, 0x00, 0x03, 0x00,
            0x00, 0x03, 0x00, 0x78, 0xa0, 0x03, 0xc0, 0x80, 0x10, 0xe5, 0x96, 0x56, 0x69, 0x24,
            0xca, 0xe0, 0, 0, 0, 1, 0x44, 0x01, 0xc1, 0x73, 0xc0, 0x20, 0, 0, 0, 1, 0x26, 0x01,
            0xaf, 0x11,
        ];
        // Append 32 frames (~2 MiB total) with 128 KiB RAM cap so older frames spill to tempfile.
        for fid in 0..32u32 {
            let mut payload = if fid == 0 {
                vps_sps_pps_idr.clone()
            } else {
                vec![0, 0, 0, 1, 0x02, 0x01, fid as u8]
            };
            payload.resize(64 * 1024, (fid & 0xff) as u8);
            store
                .append_frame(
                    IngestFrame {
                        device_id: "cam1",
                        frame_id: fid,
                        gop_idr_frame_id: 0,
                        capture_utc_us: 1_000_000 + i64::from(fid) * 16_666,
                        flags: if fid == 0 { FLAG_KEYFRAME } else { 0 },
                        annexb_bytes: Bytes::from(payload),
                    },
                    Some(spec),
                )
                .unwrap();
        }
        let dir = tempfile::tempdir().unwrap();
        let cancel = AtomicBool::new(false);
        let (name, mp4_bytes) = store
            .archive_track_to_mp4("cam1", "", dir.path(), &cancel)
            .expect("archive");
        assert!(mp4_bytes > 0);
        // Exported .mp4 file must have ZERO open handle locks on Windows while `store` remains active.
        let mp4_path = dir.path().join(&name);
        let moved_path = dir.path().join("moved_external.mp4");
        std::fs::rename(&mp4_path, &moved_path)
            .expect("exported mp4 must not be locked by Mmap or open handles");
        assert!(moved_path.is_file());
        // Active review store preserves both spilled tempfile frames and hot RAM frames untouched.
        assert!(store.hot_ram_bytes() <= 128 << 10);
        assert!(store.hot_ram_bytes() > 0);
        for fid in [0u32, 15, 31] {
            let (_, _, bytes) = store
                .read_encoded_frame_bytes("cam1", fid)
                .expect("read frame after archive");
            assert_eq!(bytes.len(), 64 * 1024);
        }
    }

    #[test]
    fn track_spec_ignores_stale_backfill_and_metadata_only_updates_when_non_empty() {
        let store = UnifiedSessionStore::new("s-stale-spec", 1);
        let latest_spec = TrackSpec {
            width: 1440,
            height: 1080,
            nominal_fps: 120,
            rotation_90: Rotation90::Deg180,
            mirror_h: true,
            color_spec: ColorSpec::default(),
        };
        store
            .append_frame_with_status(
                IngestFrame {
                    device_id: "cam1",
                    frame_id: 10,
                    gop_idr_frame_id: 10,
                    capture_utc_us: 10_000,
                    flags: FLAG_KEYFRAME,
                    annexb_bytes: Bytes::from_static(&[0, 0, 0, 1, 0x26]),
                },
                Some(latest_spec),
            )
            .expect("append frame 10");

        let stale_spec = TrackSpec {
            width: 1440,
            height: 1080,
            nominal_fps: 120,
            rotation_90: Rotation90::Deg0,
            mirror_h: false,
            color_spec: ColorSpec::default(),
        };
        store
            .append_frame_with_status(
                IngestFrame {
                    device_id: "cam1",
                    frame_id: 0,
                    gop_idr_frame_id: 0,
                    capture_utc_us: 1_000,
                    flags: FLAG_KEYFRAME,
                    annexb_bytes: Bytes::from_static(&[0, 0, 0, 1, 0x26]),
                },
                Some(stale_spec),
            )
            .expect("append backfill frame 0");
        assert_eq!(store.track_spec("cam1"), Some(latest_spec));

        store.ensure_track("cam1", stale_spec);
        let _ = store.get_or_create_track("cam1", stale_spec);
        assert_eq!(store.track_spec("cam1"), Some(latest_spec));
    }

    #[test]
    fn track_spec_accepts_newer_frame_hfr_resolution_and_late_join_orientation() {
        let store = UnifiedSessionStore::new("s-newer-spec", 1);
        let initial_spec = TrackSpec {
            width: 1440,
            height: 1080,
            nominal_fps: 120,
            rotation_90: Rotation90::Deg0,
            mirror_h: false,
            color_spec: ColorSpec {
                matrix: ColorMatrix::Bt601,
                range: ColorRange::Full,
                siting: ChromaSiting::Center,
            },
        };
        store
            .append_frame_with_status(
                IngestFrame {
                    device_id: "cam1",
                    frame_id: 0,
                    gop_idr_frame_id: 0,
                    capture_utc_us: 1_000,
                    flags: FLAG_KEYFRAME,
                    annexb_bytes: Bytes::from_static(&[0, 0, 0, 1, 0x26]),
                },
                Some(initial_spec),
            )
            .expect("append frame 0");

        let reconciled_spec = TrackSpec {
            width: 1280,
            height: 960,
            nominal_fps: 60,
            rotation_90: Rotation90::Deg270,
            mirror_h: true,
            color_spec: ColorSpec {
                matrix: ColorMatrix::Bt709,
                range: ColorRange::Limited,
                siting: ChromaSiting::Left,
            },
        };
        store
            .append_frame_with_status(
                IngestFrame {
                    device_id: "cam1",
                    frame_id: 5,
                    gop_idr_frame_id: 5,
                    capture_utc_us: 5_000,
                    flags: FLAG_KEYFRAME,
                    annexb_bytes: Bytes::from_static(&[0, 0, 0, 1, 0x26]),
                },
                Some(reconciled_spec),
            )
            .expect("append frame 5");
        assert_eq!(store.track_spec("cam1"), Some(reconciled_spec));

        // Per-frame color_spec must stay independent between frame 0 and frame 5.
        let (_, spec0, _) = store.read_encoded_frame_bytes("cam1", 0).unwrap();
        let (_, spec5, _) = store.read_encoded_frame_bytes("cam1", 5).unwrap();
        assert_eq!(spec0.color_spec, initial_spec.color_spec);
        assert_eq!(spec5.color_spec, reconciled_spec.color_spec);
    }

    #[test]
    fn archived_gapped_track_preserves_contiguous_watermark_invariant() {
        let store = UnifiedSessionStore::new("s-gapped-archive", 1);
        let spec = test_spec();
        let vps_sps_pps_idr: Vec<u8> = vec![
            0, 0, 0, 1, 0x40, 0x01, 0x0c, 0x01, 0xff, 0xff, 0x01, 0x60, 0x00, 0x00, 0x03, 0x00,
            0x90, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x78, 0x95, 0x98, 0x09, 0, 0, 0, 1,
            0x42, 0x01, 0x01, 0x01, 0x60, 0x00, 0x00, 0x03, 0x00, 0x90, 0x00, 0x00, 0x03, 0x00,
            0x00, 0x03, 0x00, 0x78, 0xa0, 0x03, 0xc0, 0x80, 0x10, 0xe5, 0x96, 0x56, 0x69, 0x24,
            0xca, 0xe0, 0, 0, 0, 1, 0x44, 0x01, 0xc1, 0x73, 0xc0, 0x20, 0, 0, 0, 1, 0x26, 0x01,
            0xaf, 0x11,
        ];
        // Frames 0, 1, 3, 4 present; frame 2 missing (contiguous_next_id == 2, total == 4).
        for fid in [0u32, 1, 3, 4] {
            let payload = if fid == 0 {
                vps_sps_pps_idr.clone()
            } else {
                vec![0, 0, 0, 1, 0x02, 0x01, fid as u8]
            };
            store
                .append_frame(
                    IngestFrame {
                        device_id: "cam1",
                        frame_id: fid,
                        gop_idr_frame_id: 0,
                        capture_utc_us: 1_000_000 + i64::from(fid) * 16_666,
                        flags: if fid == 0 { FLAG_KEYFRAME } else { 0 },
                        annexb_bytes: Bytes::from(payload),
                    },
                    Some(spec),
                )
                .unwrap();
        }
        store.set_track_progress_hint("cam1", Some(5), Some(true));
        let before = store.drain_progress("cam1");
        assert_eq!(before.contiguous_frames, 2);
        assert_eq!(before.total_received_frames, 4);
        assert!(before.track_finished);

        let dir = tempfile::tempdir().unwrap();
        let cancel = AtomicBool::new(false);
        store
            .archive_track_to_mp4("cam1", "", dir.path(), &cancel)
            .expect("archive gapped track");

        // Archiving a gapped track must NEVER lie about contiguous_frames == total_received_frames.
        let after = store.drain_progress("cam1");
        assert_eq!(after.contiguous_frames, 2);
        assert_eq!(after.total_received_frames, 4);
        assert!(after.track_finished);

        // Filling missing frame 2 via late backfill advances contiguous_frames to 5.
        store
            .append_frame(
                IngestFrame {
                    device_id: "cam1",
                    frame_id: 2,
                    gop_idr_frame_id: 0,
                    capture_utc_us: 1_000_000 + 2 * 16_666,
                    flags: 0,
                    annexb_bytes: Bytes::from_static(&[0, 0, 0, 1, 0x02, 0x01, 2]),
                },
                Some(spec),
            )
            .unwrap();
        let filled = store.drain_progress("cam1");
        assert_eq!(filled.contiguous_frames, 5);
        assert_eq!(filled.total_received_frames, 5);
    }

    #[test]
    fn default_2gib_store_keeps_session_purely_in_memory_with_zero_tempfile_io() {
        let store = UnifiedSessionStore::new("s-pure-ram", 1);
        let spec = test_spec();
        let vps_sps_pps_idr: Vec<u8> = vec![
            0, 0, 0, 1, 0x40, 0x01, 0x0c, 0x01, 0xff, 0xff, 0x01, 0x60, 0x00, 0x00, 0x03, 0x00,
            0x90, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x78, 0x95, 0x98, 0x09, 0, 0, 0, 1,
            0x42, 0x01, 0x01, 0x01, 0x60, 0x00, 0x00, 0x03, 0x00, 0x90, 0x00, 0x00, 0x03, 0x00,
            0x00, 0x03, 0x00, 0x78, 0xa0, 0x03, 0xc0, 0x80, 0x10, 0xe5, 0x96, 0x56, 0x69, 0x24,
            0xca, 0xe0, 0, 0, 0, 1, 0x44, 0x01, 0xc1, 0x73, 0xc0, 0x20, 0, 0, 0, 1, 0x26, 0x01,
            0xaf, 0x11,
        ];
        for dev in ["cam1", "cam2"] {
            for fid in 0..8u32 {
                let mut payload = if fid == 0 {
                    vps_sps_pps_idr.clone()
                } else {
                    vec![0, 0, 0, 1, 0x02, 0x01, fid as u8]
                };
                payload.resize(4096, (fid & 0xff) as u8);
                let fast = store.try_append_frame_in_memory_fast(
                    IngestFrame {
                        device_id: dev,
                        frame_id: fid,
                        gop_idr_frame_id: 0,
                        capture_utc_us: 1_000_000 + i64::from(fid) * 16_666,
                        flags: if fid == 0 { FLAG_KEYFRAME } else { 0 },
                        annexb_bytes: Bytes::from(payload),
                    },
                    Some(spec),
                );
                assert!(
                    fast.is_some(),
                    "8 GiB store must accept live frames via in-memory fast path"
                );
            }
            assert_eq!(
                store.tempfile_bytes(dev),
                0,
                "zero tempfile disk writes must occur within 8 GiB budget"
            );
        }
        assert_eq!(store.hot_ram_bytes(), 2 * 8 * 4096);

        let dir = tempfile::tempdir().unwrap();
        let cancel = AtomicBool::new(false);
        for dev in ["cam1", "cam2"] {
            let (_name, written) = store
                .archive_track_to_mp4(dev, "", dir.path(), &cancel)
                .expect("stream RAM directly to faststart MP4");
            assert!(written > 0);
            assert_eq!(store.tempfile_bytes(dev), 0);
        }
        assert_eq!(
            store.hot_ram_bytes(),
            2 * 8 * 4096,
            "active review session retains RAM Annex-B buffers after background MP4 archive"
        );
    }

    #[test]
    fn dynamic_global_ram_pool_shares_asymmetric_cameras_and_evicts_heaviest_track_on_overflow() {
        let pool_limit = 100 * 1024;
        let store = UnifiedSessionStore::with_limits("s-dyn-pool", 1, pool_limit);
        let spec = test_spec();
        let mk_payload = |kb: usize, tag: u8| {
            let mut v = vec![0, 0, 0, 1, 0x02, 0x01, tag];
            v.resize(kb * 1024, tag);
            Bytes::from(v)
        };

        // 4 asymmetric cameras: cam1 uses 80 KiB (80% of pool, > 1/4 static 25 KiB share),
        // while cam2..cam4 use 4 KiB each (total = 92 KiB <= 100 KiB). Zero disk I/O allowed.
        for fid in 0..8u32 {
            assert!(
                store
                    .try_append_frame_in_memory_fast(
                        IngestFrame {
                            device_id: "cam1",
                            frame_id: fid,
                            gop_idr_frame_id: 0,
                            capture_utc_us: 1_000_000 + i64::from(fid) * 10_000,
                            flags: if fid == 0 { FLAG_KEYFRAME } else { 0 },
                            annexb_bytes: mk_payload(10, fid as u8 + 1),
                        },
                        Some(spec),
                    )
                    .is_some()
            );
        }
        for dev in ["cam2", "cam3", "cam4"] {
            assert!(
                store
                    .try_append_frame_in_memory_fast(
                        IngestFrame {
                            device_id: dev,
                            frame_id: 0,
                            gop_idr_frame_id: 0,
                            capture_utc_us: 1_000_000,
                            flags: FLAG_KEYFRAME,
                            annexb_bytes: mk_payload(4, 0x55),
                        },
                        Some(spec),
                    )
                    .is_some()
            );
        }
        // Late camera join while global headroom remains MUST NOT spill cam1.
        assert!(
            store
                .try_append_frame_in_memory_fast(
                    IngestFrame {
                        device_id: "cam5",
                        frame_id: 0,
                        gop_idr_frame_id: 0,
                        capture_utc_us: 1_000_000,
                        flags: FLAG_KEYFRAME,
                        annexb_bytes: mk_payload(4, 0x66),
                    },
                    Some(spec),
                )
                .is_some()
        );
        assert_eq!(store.hot_ram_bytes(), 96 * 1024);
        for dev in ["cam1", "cam2", "cam3", "cam4", "cam5"] {
            assert_eq!(store.tempfile_bytes(dev), 0);
        }

        // Appending 16 KiB on cam2 overflows global 100 KiB pool -> must evict oldest cold frames
        // from cam1 (the 80 KiB heaviest consumer) while keeping cam2 purely in RAM.
        store
            .append_frame(
                IngestFrame {
                    device_id: "cam2",
                    frame_id: 1,
                    gop_idr_frame_id: 0,
                    capture_utc_us: 1_010_000,
                    flags: 0,
                    annexb_bytes: mk_payload(16, 0x77),
                },
                Some(spec),
            )
            .expect("overflow evicts heaviest track");
        assert!(store.hot_ram_bytes() <= pool_limit);
        assert!(store.tempfile_bytes("cam1") >= 12 * 1024);
        assert_eq!(store.tempfile_bytes("cam2"), 0);
        assert_eq!(
            store.read_encoded_frame_bytes("cam1", 0).unwrap().2.len(),
            10 * 1024
        );
        assert_eq!(
            store.read_encoded_frame_bytes("cam2", 1).unwrap().2.len(),
            16 * 1024
        );
    }

    #[test]
    fn mark_track_abandoned_completes_existing_partial_track_and_preserves_frames_for_mp4() {
        let store = Arc::new(UnifiedSessionStore::new("s-abandon-partial", 1));
        let spec = test_spec();
        let vps_sps_pps_idr: Vec<u8> = vec![
            0, 0, 0, 1, 0x40, 0x01, 0x0c, 0x01, 0xff, 0xff, 0x01, 0x60, 0x00, 0x00, 0x03, 0x00,
            0x90, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x78, 0x95, 0x98, 0x09, 0, 0, 0, 1,
            0x42, 0x01, 0x01, 0x01, 0x60, 0x00, 0x00, 0x03, 0x00, 0x90, 0x00, 0x00, 0x03, 0x00,
            0x00, 0x03, 0x00, 0x78, 0xa0, 0x03, 0xc0, 0x80, 0x10, 0xe5, 0x96, 0x56, 0x69, 0x24,
            0xca, 0xe0, 0, 0, 0, 1, 0x44, 0x01, 0xc1, 0x73, 0xc0, 0x20, 0, 0, 0, 1, 0x26, 0x01,
            0xaf, 0x11,
        ];
        // Contiguous frames 0, 1, 2 plus out-of-order frame 5 (frame 3..4 missing), expecting 10 total.
        for fid in [0u32, 1, 2, 5] {
            let payload = if fid == 0 {
                vps_sps_pps_idr.clone()
            } else {
                vec![0, 0, 0, 1, 0x02, 0x01, fid as u8]
            };
            store
                .append_frame(
                    IngestFrame {
                        device_id: "cam1",
                        frame_id: fid,
                        gop_idr_frame_id: 0,
                        capture_utc_us: 1_000_000 + i64::from(fid) * 16_666,
                        flags: if fid == 0 { FLAG_KEYFRAME } else { 0 },
                        annexb_bytes: Bytes::from(payload),
                    },
                    Some(spec),
                )
                .unwrap();
        }
        store.set_track_progress_hint("cam1", Some(10), Some(false));
        let seq_before = store.progress_seq();

        let waiter_store = Arc::clone(&store);
        let waiter = std::thread::spawn(move || {
            waiter_store.wait_for_progress_timeout(seq_before, Duration::from_secs(2))
        });
        std::thread::sleep(Duration::from_millis(20));

        let abandoned = store.mark_track_abandoned("cam1");
        let seq_after = waiter.join().expect("waiter join");
        assert!(
            seq_after > seq_before,
            "mark_track_abandoned must bump progress_seq and wake archive waiters"
        );
        assert_eq!(abandoned.contiguous_frames, 3);
        assert_eq!(abandoned.expected_total_frames, Some(3));
        assert_eq!(abandoned.total_received_frames, 4);
        assert!(abandoned.track_finished);
        assert!(
            abandoned.track_finished
                && abandoned
                    .expected_total_frames
                    .is_some_and(|e| abandoned.contiguous_frames >= e)
        );
        assert_eq!(store.drain_progress("cam1"), abandoned);

        // Late in-flight TrackEnded hint must never un-complete an abandoned track.
        store.set_track_progress_hint("cam1", Some(99), Some(true));
        assert_eq!(store.drain_progress("cam1"), abandoned);

        // Received frames remain intact and archive cleanly to Faststart MP4.
        for fid in [0u32, 1, 2, 5] {
            assert!(store.read_encoded_frame_bytes("cam1", fid).is_ok());
        }
        let dir = tempfile::tempdir().unwrap();
        let cancel = AtomicBool::new(false);
        let (mp4_name, mp4_bytes) = store
            .archive_track_to_mp4("cam1", "", dir.path(), &cancel)
            .expect("abandoned partial track must still archive received frames to MP4");
        assert!(mp4_bytes > 0);
        assert!(dir.path().join(mp4_name).is_file());
    }

    #[test]
    fn mark_track_abandoned_completes_absent_track_via_pending_hints() {
        let store = Arc::new(UnifiedSessionStore::new("s-abandon-absent", 1));
        store.set_track_progress_hint("cam-stale", Some(42), Some(false));

        for dev in ["cam-never-seen", "cam-stale"] {
            let seq_before = store.progress_seq();
            let waiter_store = Arc::clone(&store);
            let waiter = std::thread::spawn(move || {
                waiter_store.wait_for_progress_timeout(seq_before, Duration::from_secs(2))
            });
            std::thread::sleep(Duration::from_millis(20));

            let abandoned = store.mark_track_abandoned(dev);
            let seq_after = waiter.join().expect("waiter join");
            assert!(seq_after > seq_before);
            assert_eq!(abandoned.expected_total_frames, Some(0));
            assert_eq!(abandoned.contiguous_frames, 0);
            assert_eq!(abandoned.total_received_frames, 0);
            assert!(abandoned.track_finished);
            assert!(abandoned.last_progress_mono_ms > 0);
            assert_eq!(store.drain_progress(dev), abandoned);
            store.set_track_progress_hint(dev, Some(50), Some(true));
            assert_eq!(store.drain_progress(dev), abandoned);
        }
        let ids = store.device_ids();
        assert!(ids.contains(&"cam-never-seen".to_string()));
        assert!(ids.contains(&"cam-stale".to_string()));
    }
}
