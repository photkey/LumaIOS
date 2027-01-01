use std::collections::{HashMap, VecDeque};
use std::fs::{File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use bytes::Bytes;
use tracing::warn;

use crate::clock::clock_mono_us;
use crate::crypto::{read_exact_at, write_all_at};
use crate::protocol::{
    EpochSpoolSummary, LTP_FRAME_HEADER_LEN, LtpFrameHeader, MIN_SPOOL_FREE_BYTES,
    MOBILE_HOT_TAIL_RING_BYTES, MOBILE_PRESSURE_RING_BYTES, TrackStopReason,
};

static SPOOL_FILE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Sequential flash spill batch size (2 MiB) used by the background `luma-mobile-spill` thread.
const MOBILE_SPILL_BATCH_BYTES: usize = 2 << 20;

/// Minimum age (ms) an unsealed `MODE_RECORD` frame must sit unacknowledged before backfill
/// retransmits it, giving the host's `ArchiveWatermark` time to confirm healthy live frames
/// and eliminating 2x uplink duplication.
pub const STREAMING_BACKFILL_MIN_AGE_MS: u64 = 400;

#[derive(Debug, Clone)]
pub struct SpooledFrame {
    pub header: LtpFrameHeader,
    pub annexb: Bytes,
    pub appended_mono_ms: u64,
}

#[derive(Debug)]
pub enum BackfillBatchPoll {
    Batch {
        epoch: u32,
        first_frame_id: u32,
        frames: Vec<SpooledFrame>,
    },
    Wait(Duration),
    Idle,
}

struct SpillBatchJob {
    file_seq: u64,
    file: Arc<File>,
    base_offset: u64,
    batch: Vec<(u32, SpooledFrame)>,
}

struct PlannedBackfillBatch {
    epoch: u32,
    first_frame_id: u32,
    plans: Vec<FrameReadPlan>,
    has_disk: bool,
}

#[derive(Debug, Clone, Copy)]
struct DiskFrameEntry {
    file_offset: u64,
    payload_len: u32,
    appended_mono_ms: u64,
}

struct SpoolEntry {
    payload_len: u32,
    appended_mono_ms: u64,
    ram: Option<SpooledFrame>,
    disk_offset: Option<u64>,
}

struct EpochSpool {
    epoch: u32,
    file_seq: u64,
    path: PathBuf,
    file: Arc<File>,
    file_len: u64,
    base_frame_id: u32,
    entries: VecDeque<SpoolEntry>,
    ram_order: VecDeque<u32>,
    hot_tail_bytes: usize,
    disk_spilled_bytes: u64,
    next_spill_id: u32,
    acked_contiguous: u32,
    next_backfill_id: u32,
    sealed_total_frames: Option<u32>,
    stop_reason: TrackStopReason,
}

pub(crate) struct DetachedSpools(Vec<EpochSpool>);

impl Drop for DetachedSpools {
    fn drop(&mut self) {
        self.0.clear();
    }
}

impl EpochSpool {
    fn open(spool_dir: &Path, epoch: u32) -> Result<Self, String> {
        std::fs::create_dir_all(spool_dir)
            .map_err(|e| format!("create spool dir '{}': {e}", spool_dir.display()))?;
        let file_seq = SPOOL_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = spool_dir.join(format!("epoch_{epoch}_{file_seq}.bin"));
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(true)
            .open(&path)
            .map_err(|e| format!("open spool '{}': {e}", path.display()))?;
        Ok(Self {
            epoch,
            file_seq,
            path,
            file: Arc::new(file),
            file_len: 0,
            base_frame_id: 0,
            entries: VecDeque::with_capacity(1024),
            ram_order: VecDeque::with_capacity(1024),
            hot_tail_bytes: 0,
            disk_spilled_bytes: 0,
            next_spill_id: 0,
            acked_contiguous: 0,
            next_backfill_id: 0,
            sealed_total_frames: None,
            stop_reason: TrackStopReason::Normal,
        })
    }

    #[inline]
    fn total_frames(&self) -> u32 {
        self.base_frame_id
            .saturating_add(u32::try_from(self.entries.len()).unwrap_or(u32::MAX))
    }

    #[inline]
    fn entry(&self, fid: u32) -> Option<&SpoolEntry> {
        let idx = fid.checked_sub(self.base_frame_id)? as usize;
        self.entries.get(idx)
    }

    #[inline]
    fn entry_mut(&mut self, fid: u32) -> Option<&mut SpoolEntry> {
        let idx = fid.checked_sub(self.base_frame_id)? as usize;
        self.entries.get_mut(idx)
    }

    /// Trims acknowledged front metadata entries so long recordings stay O(unacked) in RAM.
    fn trim_acked_prefix(&mut self) {
        while self.base_frame_id < self.acked_contiguous {
            let Some(entry) = self.entries.pop_front() else {
                break;
            };
            if entry.disk_offset.is_some() {
                let rec_bytes = (LTP_FRAME_HEADER_LEN + entry.payload_len as usize) as u64;
                self.disk_spilled_bytes = self.disk_spilled_bytes.saturating_sub(rec_bytes);
            }
            if let Some(evicted) = entry.ram {
                self.hot_tail_bytes = self
                    .hot_tail_bytes
                    .saturating_sub(LTP_FRAME_HEADER_LEN + evicted.annexb.len());
            }
            self.base_frame_id = self.base_frame_id.saturating_add(1);
        }
        // `ram_order` is strictly ascending because `append_frame` only pushes contiguous `fid`.
        while self
            .ram_order
            .front()
            .is_some_and(|&fid| fid < self.base_frame_id)
        {
            self.ram_order.pop_front();
        }
    }

    /// Evicts oldest RAM frames that are already acknowledged OR already safely spilled to disk.
    fn evict_reclaimable_ram(&mut self, target_budget: usize) {
        while let Some(&fid) = self.ram_order.front() {
            let is_acked = fid < self.acked_contiguous;
            let over_budget = self.hot_tail_bytes > target_budget;
            if !is_acked && !over_budget {
                break;
            }
            let Some(entry) = self.entry_mut(fid) else {
                self.ram_order.pop_front();
                continue;
            };
            if entry.ram.is_none() {
                self.ram_order.pop_front();
                continue;
            }
            if is_acked || entry.disk_offset.is_some() {
                if let Some(evicted) = entry.ram.take() {
                    self.hot_tail_bytes = self
                        .hot_tail_bytes
                        .saturating_sub(LTP_FRAME_HEADER_LEN + evicted.annexb.len());
                }
                self.ram_order.pop_front();
            } else {
                break;
            }
        }
    }

    /// Collects up to `max_batch_bytes` of unacked, unspilled RAM frames for background disk flush.
    fn collect_spill_batch(&mut self, max_batch_bytes: usize) -> Option<SpillBatchJob> {
        self.next_spill_id = self
            .next_spill_id
            .max(self.acked_contiguous)
            .max(self.base_frame_id);
        let total = self.total_frames();
        let mut batch = Vec::new();
        let mut batch_bytes = 0usize;
        while self.next_spill_id < total {
            let fid = self.next_spill_id;
            self.next_spill_id += 1;
            let Some(entry) = self.entry(fid) else {
                continue;
            };
            if entry.disk_offset.is_some() {
                continue;
            }
            let Some(ref frame) = entry.ram else {
                continue;
            };
            let rec_len = LTP_FRAME_HEADER_LEN + frame.annexb.len();
            batch.push((fid, frame.clone()));
            batch_bytes += rec_len;
            if batch_bytes >= max_batch_bytes {
                break;
            }
        }
        if batch.is_empty() {
            return None;
        }
        let base_offset = self.file_len;
        self.file_len = self.file_len.saturating_add(batch_bytes as u64);
        Some(SpillBatchJob {
            file_seq: self.file_seq,
            file: Arc::clone(&self.file),
            base_offset,
            batch,
        })
    }

    fn plan_read(&self, frame_id: u32) -> Option<FrameReadPlan> {
        let entry = self.entry(frame_id)?;
        if let Some(ref hot) = entry.ram {
            return Some(FrameReadPlan::Hot(hot.clone()));
        }
        let file_offset = entry.disk_offset?;
        Some(FrameReadPlan::Disk {
            file: Arc::clone(&self.file),
            entry: DiskFrameEntry {
                file_offset,
                payload_len: entry.payload_len,
                appended_mono_ms: entry.appended_mono_ms,
            },
        })
    }

    fn unacked_count(&self) -> u32 {
        let total = self
            .sealed_total_frames
            .unwrap_or_else(|| self.total_frames());
        total.saturating_sub(self.acked_contiguous)
    }

    fn summary(&self) -> EpochSpoolSummary {
        EpochSpoolSummary {
            epoch: self.epoch,
            total_frames: self.sealed_total_frames,
        }
    }
}

impl Drop for EpochSpool {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpoolAppendOutcome {
    Appended,
    StorageFull,
}

struct SpoolShared {
    spool_dir: PathBuf,
    base_hot_budget: usize,
    under_pressure: AtomicBool,
    free_space_override: AtomicU64,
    cached_disk_free_bytes: AtomicU64,
    disk_spilled_bytes: AtomicU64,
    shutdown: AtomicBool,
    inner: Mutex<HashMap<u32, EpochSpool>>,
    /// Serializes spool file creation (`begin_epoch`) and orphan cleanup (`cleanup_orphan_files`)
    /// so orphan sweeps never race with newly opened spool files (lock order: `fs_op_lock` -> `inner`;
    /// never acquired on hot-path `append_frame` or `spill_one_batch_toward`).
    fs_op_lock: Mutex<()>,
    spill_wake: (Mutex<u64>, Condvar),
    /// Serializes spill batch selection, flash I/O, and eviction (lock order: always
    /// `spill_op_lock` -> `inner`, never holding `inner` during flash writes) so concurrent
    /// background and sync-assist spills never head-of-line block `evict_reclaimable_ram`.
    spill_op_lock: Mutex<Vec<u8>>,
}

impl SpoolShared {
    #[inline]
    fn sync_disk_spilled_bytes_locked(&self, guard: &HashMap<u32, EpochSpool>) {
        let total: u64 = guard
            .values()
            .fold(0u64, |acc, s| acc.saturating_add(s.disk_spilled_bytes));
        self.disk_spilled_bytes.store(total, Ordering::Release);
    }

    #[inline]
    fn current_hot_budget(&self) -> usize {
        if self.under_pressure.load(Ordering::Acquire) {
            if self.base_hot_budget >= MOBILE_HOT_TAIL_RING_BYTES {
                MOBILE_PRESSURE_RING_BYTES
            } else {
                (self.base_hot_budget / 2).max(1024 * 1024)
            }
        } else {
            self.base_hot_budget
        }
    }

    #[inline]
    fn notify_spill_worker(&self) {
        let (lock, cvar) = &self.spill_wake;
        let mut seq = lock.lock().unwrap_or_else(|e| e.into_inner());
        *seq = seq.wrapping_add(1);
        cvar.notify_all();
    }

    fn refresh_disk_free_cache(&self) {
        if let Some(free) = available_disk_bytes(&self.spool_dir) {
            self.cached_disk_free_bytes.store(free, Ordering::Release);
        }
    }

    #[inline]
    fn fast_has_sufficient_storage(&self) -> bool {
        let ov = self.free_space_override.load(Ordering::Acquire);
        if ov != u64::MAX {
            return ov >= MIN_SPOOL_FREE_BYTES;
        }
        let cached = self.cached_disk_free_bytes.load(Ordering::Acquire);
        cached == u64::MAX || cached >= MIN_SPOOL_FREE_BYTES
    }

    /// Flushes one sequential batch of unspilled frames outside `inner` when RAM exceeds `target_watermark`,
    /// returning `Ok(true)` if progress was made, `Ok(false)` if nothing remained to spill.
    fn spill_one_batch_toward(&self, target_watermark: usize, evict_budget: usize) -> Result<bool, io::Error> {
        let mut write_buf = self
            .spill_op_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let job = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let total_ram: usize = guard.values().map(|s| s.hot_tail_bytes).sum();
            if total_ram <= target_watermark {
                for sp in guard.values_mut() {
                    sp.evict_reclaimable_ram(evict_budget);
                }
                return Ok(false);
            }
            let mut epochs: Vec<u32> = guard.keys().copied().collect();
            epochs.sort_unstable();
            let mut picked = None;
            for ep in epochs {
                if let Some(sp) = guard.get_mut(&ep) {
                    sp.evict_reclaimable_ram(evict_budget);
                    if sp.hot_tail_bytes > 0
                        && let Some(batch) = sp.collect_spill_batch(MOBILE_SPILL_BATCH_BYTES)
                    {
                        picked = Some((ep, batch));
                        break;
                    }
                }
            }
            picked
        };

        let Some((
            epoch,
            SpillBatchJob {
                file_seq,
                file,
                base_offset,
                batch,
            },
        )) = job
        else {
            return Ok(false);
        };

        write_buf.clear();
        let mut offsets = Vec::with_capacity(batch.len());
        let mut cur_off = base_offset;
        for (fid, frame) in &batch {
            let rec_len = LTP_FRAME_HEADER_LEN + frame.annexb.len();
            write_buf.extend_from_slice(&frame.header.encode());
            write_buf.extend_from_slice(&frame.annexb);
            offsets.push((*fid, cur_off));
            cur_off += rec_len as u64;
        }
        let write_res = write_all_at(&file, base_offset, &write_buf);
        write_buf.clear();

        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(sp) = guard.get_mut(&epoch).filter(|s| s.file_seq == file_seq) {
            match write_res {
                Ok(()) => {
                    for (fid, off) in offsets {
                        if let Some(entry) = sp.entry_mut(fid)
                            && entry.disk_offset.is_none()
                        {
                            entry.disk_offset = Some(off);
                            let rec_bytes =
                                (LTP_FRAME_HEADER_LEN + entry.payload_len as usize) as u64;
                            sp.disk_spilled_bytes = sp.disk_spilled_bytes.saturating_add(rec_bytes);
                        }
                    }
                    sp.evict_reclaimable_ram(evict_budget);
                    self.sync_disk_spilled_bytes_locked(&guard);
                }
                Err(err) => {
                    if let Some(&(first_fid, _)) = offsets.first() {
                        sp.next_spill_id = sp.next_spill_id.min(first_fid).max(sp.acked_contiguous);
                    }
                    if sp.file_len == cur_off {
                        sp.file_len = base_offset;
                    }
                    if is_disk_full_error(&err) {
                        self.cached_disk_free_bytes.store(0, Ordering::Release);
                        if sp.sealed_total_frames.is_none() {
                            sp.sealed_total_frames = Some(sp.total_frames());
                            sp.stop_reason = TrackStopReason::StorageFull;
                        }
                    }
                    return Err(err);
                }
            }
        }
        Ok(true)
    }
}

pub struct MobileEpochSpool {
    shared: Arc<SpoolShared>,
    spill_thread: Mutex<Option<JoinHandle<()>>>,
}

impl Drop for MobileEpochSpool {
    fn drop(&mut self) {
        self.shared.shutdown.store(true, Ordering::Release);
        self.shared.notify_spill_worker();
        if let Some(h) = self
            .spill_thread
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            let _ = h.join();
        }
    }
}

fn run_mobile_spill_worker(shared: Arc<SpoolShared>) {
    let mut last_disk_probe = Instant::now();
    let mut seen_seq = 0u64;
    loop {
        if shared.shutdown.load(Ordering::Acquire) {
            break;
        }
        if last_disk_probe.elapsed() >= Duration::from_secs(2) {
            shared.refresh_disk_free_cache();
            last_disk_probe = Instant::now();
        }
        let budget = shared.current_hot_budget();
        let proactive_watermark = (budget / 4) * 3;
        match shared.spill_one_batch_toward(proactive_watermark, budget) {
            Ok(true) => continue,
            Ok(false) => {}
            Err(io_err) => {
                warn!("mobile background flash spill failed: {io_err}");
            }
        }

        let (lock, cvar) = &shared.spill_wake;
        let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        if shared.shutdown.load(Ordering::Acquire) {
            break;
        }
        if *guard != seen_seq {
            seen_seq = *guard;
            continue;
        }
        let (guard, _) = cvar
            .wait_timeout(guard, Duration::from_secs(2))
            .unwrap_or_else(|e| e.into_inner());
        seen_seq = *guard;
    }
}

impl MobileEpochSpool {
    pub fn new(spool_dir: PathBuf, ram_budget_bytes: u64) -> Self {
        let base_hot_budget = if ram_budget_bytes == 0 {
            MOBILE_HOT_TAIL_RING_BYTES
        } else {
            (ram_budget_bytes as usize).min(MOBILE_HOT_TAIL_RING_BYTES)
        }
        .max(1024 * 1024);
        let init_free = available_disk_bytes(&spool_dir).unwrap_or(u64::MAX);
        let shared = Arc::new(SpoolShared {
            spool_dir,
            base_hot_budget,
            under_pressure: AtomicBool::new(false),
            free_space_override: AtomicU64::new(u64::MAX),
            cached_disk_free_bytes: AtomicU64::new(init_free),
            disk_spilled_bytes: AtomicU64::new(0),
            shutdown: AtomicBool::new(false),
            inner: Mutex::new(HashMap::new()),
            fs_op_lock: Mutex::new(()),
            spill_wake: (Mutex::new(0), Condvar::new()),
            spill_op_lock: Mutex::new(Vec::with_capacity(MOBILE_SPILL_BATCH_BYTES + 65_536)),
        });
        let worker_shared = Arc::clone(&shared);
        let handle = std::thread::Builder::new()
            .name("luma-mobile-spill".to_string())
            .spawn(move || run_mobile_spill_worker(worker_shared))
            .ok();
        Self {
            shared,
            spill_thread: Mutex::new(handle),
        }
    }

    pub fn set_memory_pressure(&self, under_pressure: bool) {
        self.shared
            .under_pressure
            .store(under_pressure, Ordering::Release);
        let budget = self.current_hot_budget();
        {
            let mut guard = self.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
            for ep in guard.values_mut() {
                ep.evict_reclaimable_ram(budget);
            }
        }
        // Remaining unspilled RAM over budget drains asynchronously on `luma-mobile-spill`.
        self.shared.notify_spill_worker();
    }

    #[inline]
    pub fn current_hot_budget(&self) -> usize {
        self.shared.current_hot_budget()
    }

    pub fn set_free_space_override(&self, free_bytes: Option<u64>) {
        self.shared
            .free_space_override
            .store(free_bytes.unwrap_or(u64::MAX), Ordering::Release);
        if free_bytes.is_none() {
            self.shared.refresh_disk_free_cache();
        }
    }

    pub fn available_free_bytes(&self) -> Option<u64> {
        let ov = self.shared.free_space_override.load(Ordering::Acquire);
        if ov != u64::MAX {
            return Some(ov);
        }
        let free = available_disk_bytes(&self.shared.spool_dir);
        if let Some(v) = free {
            self.shared.cached_disk_free_bytes.store(v, Ordering::Release);
        }
        free
    }

    pub fn has_sufficient_storage(&self) -> bool {
        self.available_free_bytes()
            .is_none_or(|avail| avail >= MIN_SPOOL_FREE_BYTES)
    }

    /// Removes any orphan `epoch_*.bin` spool files from prior crashes without unlinking active spools.
    pub fn cleanup_orphan_files(&self) {
        let _fs_guard = self
            .shared
            .fs_op_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let Ok(entries) = std::fs::read_dir(&self.shared.spool_dir) else {
            return;
        };
        let candidates: Vec<PathBuf> = entries
            .flatten()
            .filter_map(|entry| {
                let name = entry.file_name();
                let s = name.to_string_lossy();
                (s.starts_with("epoch_") && s.ends_with(".bin")).then(|| entry.path())
            })
            .collect();
        if candidates.is_empty() {
            return;
        }
        let active_paths: Vec<PathBuf> = {
            let guard = self.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.values().map(|sp| sp.path.clone()).collect()
        };
        for path in candidates {
            if !active_paths.iter().any(|p| p == &path) {
                let _ = std::fs::remove_file(path);
            }
        }
    }

    /// Abandons any older unfinished epochs BEFORE checking available free storage, then opens a
    /// fresh recording spool for `epoch`.
    pub fn begin_epoch(&self, epoch: u32) -> Result<bool, String> {
        let abandoned: Vec<EpochSpool> = {
            let mut guard = self.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
            let stale_keys: Vec<u32> = guard.keys().copied().filter(|&ep| ep != epoch).collect();
            let removed = stale_keys
                .into_iter()
                .filter_map(|k| guard.remove(&k))
                .collect();
            self.shared.sync_disk_spilled_bytes_locked(&guard);
            removed
        };
        drop(abandoned);

        if !self.has_sufficient_storage() {
            return Ok(false);
        }
        let prev = {
            let _fs_guard = self
                .shared
                .fs_op_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let spool = EpochSpool::open(&self.shared.spool_dir, epoch)?;
            let mut guard = self.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
            let prev = guard.insert(epoch, spool);
            self.shared.sync_disk_spilled_bytes_locked(&guard);
            prev
        };
        drop(prev);
        Ok(true)
    }

    /// Pure-RAM `< 10µs` hot path on the hardware encoder callback thread: pushes `annexb: Bytes`
    /// into the `192 MiB` RAM ring with zero disk syscalls while within budget, waking the
    /// background `luma-mobile-spill` thread proactively past 75% capacity.
    pub fn append_frame(
        &self,
        epoch: u32,
        header: LtpFrameHeader,
        annexb: Bytes,
    ) -> Result<SpoolAppendOutcome, String> {
        let budget = self.current_hot_budget();
        let proactive_watermark = (budget / 4) * 3;
        let storage_ok = self.shared.fast_has_sufficient_storage();
        let appended_mono_ms = (clock_mono_us() / 1_000).max(0) as u64;
        let entry_bytes = LTP_FRAME_HEADER_LEN + annexb.len();

        let (need_async_wake, need_sync_assist) = {
            let mut guard = self.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
            let Some(sp) = guard.get_mut(&epoch) else {
                return Err(format!("epoch {epoch} spool not active"));
            };
            if sp.sealed_total_frames.is_some() {
                if sp.stop_reason == TrackStopReason::StorageFull {
                    return Ok(SpoolAppendOutcome::StorageFull);
                }
                return Err(format!("epoch {epoch} spool already sealed"));
            }
            if !storage_ok {
                sp.sealed_total_frames = Some(sp.total_frames());
                sp.stop_reason = TrackStopReason::StorageFull;
                return Ok(SpoolAppendOutcome::StorageFull);
            }

            let expected_fid = sp.total_frames();
            if header.frame_id < expected_fid {
                return Ok(SpoolAppendOutcome::Appended);
            }
            if header.frame_id > expected_fid {
                return Err(format!(
                    "epoch {epoch} non-contiguous frame_id {} (expected {expected_fid})",
                    header.frame_id
                ));
            }
            let fid = expected_fid;
            let payload_len = annexb.len() as u32;
            let keep_ram = header.frame_id >= sp.acked_contiguous;
            let ram_frame = keep_ram.then_some(SpooledFrame {
                header,
                annexb,
                appended_mono_ms,
            });
            sp.entries.push_back(SpoolEntry {
                payload_len,
                appended_mono_ms,
                ram: ram_frame,
                disk_offset: None,
            });
            if keep_ram {
                sp.ram_order.push_back(fid);
                sp.hot_tail_bytes = sp.hot_tail_bytes.saturating_add(entry_bytes);
                if sp.hot_tail_bytes > budget {
                    sp.evict_reclaimable_ram(budget);
                }
            } else {
                sp.trim_acked_prefix();
                self.shared.sync_disk_spilled_bytes_locked(&guard);
            }
            let total_ram: usize = guard.values().map(|s| s.hot_tail_bytes).sum();
            (total_ram >= proactive_watermark, total_ram > budget)
        };

        if need_sync_assist {
            while self.hot_ram_bytes() > budget as u64 {
                match self.shared.spill_one_batch_toward(budget, budget) {
                    Ok(true) => {}
                    Ok(false) => break,
                    Err(io_err) if is_disk_full_error(&io_err) => {
                        return Ok(SpoolAppendOutcome::StorageFull);
                    }
                    Err(io_err) => {
                        // Frame is already committed in `sp.entries[fid]` RAM; returning `Err`
                        // here would abort `MediaIngest` counter advancement and shift indices.
                        warn!(
                            epoch,
                            frame_id = header.frame_id,
                            "spool sync-assist flash spill failed (retaining frame in RAM): {io_err}"
                        );
                        self.shared.notify_spill_worker();
                        break;
                    }
                }
            }
        } else if need_async_wake {
            self.shared.notify_spill_worker();
        }

        Ok(SpoolAppendOutcome::Appended)
    }

    pub fn seal_epoch(&self, epoch: u32) -> Option<u32> {
        self.seal_epoch_with_reason(epoch, TrackStopReason::Normal)
    }

    pub fn seal_epoch_with_reason(&self, epoch: u32, reason: TrackStopReason) -> Option<u32> {
        let mut guard = self.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
        let sp = guard.get_mut(&epoch)?;
        let total = sp.total_frames();
        sp.sealed_total_frames = Some(total);
        sp.stop_reason = reason;
        Some(total)
    }

    pub fn update_watermark(&self, epoch: u32, contiguous_frames: u32, complete: bool) -> bool {
        let budget = self.current_hot_budget();
        let removed = {
            let mut guard = self.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
            let Some(sp) = guard.get_mut(&epoch) else {
                return false;
            };
            if contiguous_frames > sp.acked_contiguous {
                sp.acked_contiguous = contiguous_frames;
                sp.evict_reclaimable_ram(budget);
                sp.trim_acked_prefix();
            }
            if sp.next_backfill_id < sp.acked_contiguous {
                sp.next_backfill_id = sp.acked_contiguous;
            }
            if sp.next_spill_id < sp.acked_contiguous {
                sp.next_spill_id = sp.acked_contiguous;
            }
            if complete {
                let removed = guard.remove(&epoch);
                self.shared.sync_disk_spilled_bytes_locked(&guard);
                removed
            } else {
                self.shared.sync_disk_spilled_bytes_locked(&guard);
                None
            }
        };
        if let Some(sp) = removed {
            drop(sp);
            return true;
        }
        false
    }

    pub fn abandon_epoch(&self, epoch: u32) -> bool {
        let removed = {
            let mut guard = self.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
            let removed = guard.remove(&epoch);
            self.shared.sync_disk_spilled_bytes_locked(&guard);
            removed
        };
        let existed = removed.is_some();
        drop(removed);
        existed
    }

    pub(crate) fn detach_all(&self) -> DetachedSpools {
        let removed: Vec<EpochSpool> = {
            let mut guard = self.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
            let out = guard.drain().map(|(_, v)| v).collect();
            self.shared.sync_disk_spilled_bytes_locked(&guard);
            out
        };
        DetachedSpools(removed)
    }

    pub fn abandon_all(&self) {
        let detached = self.detach_all();
        drop(detached);
        self.cleanup_orphan_files();
    }

    fn plan_next_backfill_batch(
        &self,
        now_mono_ms: u64,
        streaming_min_age_ms: u64,
        max_bytes: usize,
        max_frames: usize,
    ) -> (Option<PlannedBackfillBatch>, u64) {
        let mut guard = self.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut epochs: Vec<u32> = guard.keys().copied().collect();
        epochs.sort_unstable();
        let mut min_wait = u64::MAX;
        let max_frames = max_frames.max(1);
        let max_bytes = max_bytes.max(1);

        for ep in epochs {
            let Some(sp) = guard.get_mut(&ep) else {
                continue;
            };
            let start_id = sp
                .next_backfill_id
                .max(sp.acked_contiguous)
                .max(sp.base_frame_id);
            let total = sp.total_frames();
            if start_id >= total {
                continue;
            }
            let unsealed = sp.sealed_total_frames.is_none();
            if unsealed && streaming_min_age_ms > 0 {
                let Some(first_entry) = sp.entry(start_id) else {
                    continue;
                };
                let age_ms = now_mono_ms.saturating_sub(first_entry.appended_mono_ms);
                if age_ms < streaming_min_age_ms {
                    min_wait = min_wait.min(streaming_min_age_ms - age_ms);
                    continue;
                }
            }

            let mut plans = Vec::with_capacity(max_frames.min(32));
            let mut has_disk = false;
            let mut accum_bytes = 0usize;
            let mut cur_id = start_id;
            while cur_id < total && plans.len() < max_frames {
                let Some(entry) = sp.entry(cur_id) else {
                    break;
                };
                if unsealed
                    && streaming_min_age_ms > 0
                    && now_mono_ms.saturating_sub(entry.appended_mono_ms) < streaming_min_age_ms
                {
                    break;
                }
                let rec_bytes = 4 + LTP_FRAME_HEADER_LEN + (entry.payload_len as usize);
                let Some(plan) = sp.plan_read(cur_id) else {
                    break;
                };
                if matches!(plan, FrameReadPlan::Disk { .. }) {
                    has_disk = true;
                }
                plans.push(plan);
                cur_id += 1;
                accum_bytes += rec_bytes;
                if accum_bytes >= max_bytes {
                    break;
                }
            }
            if !plans.is_empty() {
                sp.next_backfill_id = cur_id;
                return (
                    Some(PlannedBackfillBatch {
                        epoch: ep,
                        first_frame_id: start_id,
                        plans,
                        has_disk,
                    }),
                    min_wait,
                );
            }
        }
        (None, min_wait)
    }

    /// Pulls a contiguous chunk of up to `max_bytes` / `max_frames` backfill frames.
    /// Hot in-memory frames resolve inline in 0ns; cold spilled frames execute `pread` via
    /// `tokio::task::spawn_blocking` so Tokio worker threads never block on flash I/O.
    pub async fn next_backfill_batch_async(
        &self,
        now_mono_ms: u64,
        streaming_min_age_ms: u64,
        max_bytes: usize,
        max_frames: usize,
    ) -> Result<BackfillBatchPoll, String> {
        let (planned, min_wait_ms) =
            self.plan_next_backfill_batch(now_mono_ms, streaming_min_age_ms, max_bytes, max_frames);
        match planned {
            Some(PlannedBackfillBatch {
                epoch,
                first_frame_id,
                plans,
                has_disk: false,
            }) => {
                let frames = execute_read_plans(plans)?;
                Ok(BackfillBatchPoll::Batch {
                    epoch,
                    first_frame_id,
                    frames,
                })
            }
            Some(PlannedBackfillBatch {
                epoch,
                first_frame_id,
                plans,
                has_disk: true,
            }) => {
                let res = tokio::task::spawn_blocking(move || execute_read_plans(plans))
                    .await
                    .map_err(|e| format!("backfill disk read join error: {e}"))
                    .and_then(|inner| inner);
                match res {
                    Ok(frames) => Ok(BackfillBatchPoll::Batch {
                        epoch,
                        first_frame_id,
                        frames,
                    }),
                    Err(err) => {
                        let mut guard = self.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
                        if let Some(sp) = guard.get_mut(&epoch) {
                            sp.next_backfill_id = sp
                                .next_backfill_id
                                .min(first_frame_id)
                                .max(sp.acked_contiguous);
                        }
                        Err(err)
                    }
                }
            }
            None if min_wait_ms < u64::MAX => Ok(BackfillBatchPoll::Wait(Duration::from_millis(
                min_wait_ms.max(1),
            ))),
            None => Ok(BackfillBatchPoll::Idle),
        }
    }

    pub fn reset_backfill_cursors_to_ack(&self) {
        let mut guard = self.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
        for sp in guard.values_mut() {
            sp.next_backfill_id = sp.acked_contiguous;
        }
    }

    pub fn read_frame(&self, epoch: u32, frame_id: u32) -> Result<Option<SpooledFrame>, String> {
        let plan = {
            let guard = self.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.get(&epoch).and_then(|sp| sp.plan_read(frame_id))
        };
        match plan {
            Some(p) => Ok(Some(execute_read_plan(p)?)),
            None => Ok(None),
        }
    }

    pub fn unacked_frames(&self) -> u32 {
        let guard = self.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.values().map(EpochSpool::unacked_count).sum()
    }

    pub fn has_sealed_unacked(&self) -> bool {
        let guard = self.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .values()
            .any(|sp| sp.sealed_total_frames.is_some() && sp.unacked_count() > 0)
    }

    pub fn hot_ram_bytes(&self) -> u64 {
        let guard = self.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.values().map(|s| s.hot_tail_bytes as u64).sum()
    }

    /// O(1) lock-free atomic count of bytes currently spilled to disk across active epochs.
    #[inline]
    pub fn disk_spilled_bytes(&self) -> u64 {
        self.shared.disk_spilled_bytes.load(Ordering::Acquire)
    }

    pub fn summaries(&self) -> Vec<EpochSpoolSummary> {
        let guard = self.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<_> = guard.values().map(EpochSpool::summary).collect();
        out.sort_by_key(|s| s.epoch);
        out
    }

    pub fn acked_watermarks(&self) -> Vec<(u32, u32)> {
        let guard = self.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .values()
            .map(|sp| (sp.epoch, sp.acked_contiguous))
            .collect()
    }

    pub fn sealed_pending_stops(&self) -> Vec<(u32, u32, TrackStopReason)> {
        let guard = self.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<_> = guard
            .values()
            .filter_map(|sp| {
                sp.sealed_total_frames
                    .map(|total| (sp.epoch, total, sp.stop_reason))
            })
            .collect();
        out.sort_by_key(|(ep, _, _)| *ep);
        out
    }

    pub fn spool_file_exists(&self, epoch: u32) -> bool {
        let prefix = format!("epoch_{epoch}_");
        let Ok(entries) = std::fs::read_dir(&self.shared.spool_dir) else {
            return false;
        };
        entries.flatten().any(|entry| {
            let name = entry.file_name();
            let s = name.to_string_lossy();
            s.starts_with(&prefix) && s.ends_with(".bin")
        })
    }
}

#[cfg(unix)]
fn available_disk_bytes(dir: &Path) -> Option<u64> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let probe = if dir.exists() {
        dir
    } else {
        dir.parent().filter(|p| p.exists())?
    };
    let c_path = CString::new(probe.as_os_str().as_bytes()).ok()?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    if rc == 0 {
        Some((stat.f_bavail as u64).saturating_mul(stat.f_frsize as u64))
    } else {
        None
    }
}

#[cfg(windows)]
fn available_disk_bytes(dir: &Path) -> Option<u64> {
    use std::os::windows::ffi::OsStrExt;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetDiskFreeSpaceExW(
            lpDirectoryName: *const u16,
            lpFreeBytesAvailableToCaller: *mut u64,
            lpTotalNumberOfBytes: *mut u64,
            lpTotalNumberOfFreeBytes: *mut u64,
        ) -> i32;
    }
    let probe = if dir.exists() {
        dir
    } else {
        dir.parent().filter(|p| p.exists())?
    };
    let mut wide: Vec<u16> = probe.as_os_str().encode_wide().collect();
    wide.push(0);
    let mut free_avail = 0u64;
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &mut free_avail,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    (ok != 0).then_some(free_avail)
}

enum FrameReadPlan {
    Hot(SpooledFrame),
    Disk {
        file: Arc<File>,
        entry: DiskFrameEntry,
    },
}

fn execute_read_plan(plan: FrameReadPlan) -> Result<SpooledFrame, String> {
    match plan {
        FrameReadPlan::Hot(frame) => Ok(frame),
        FrameReadPlan::Disk { file, entry } => {
            let total_len = LTP_FRAME_HEADER_LEN + entry.payload_len as usize;
            let mut buf = vec![0u8; total_len];
            read_exact_at(&file, entry.file_offset, &mut buf)
                .map_err(|e| format!("spool read at {}: {e}", entry.file_offset))?;
            let header = LtpFrameHeader::decode(&buf[..LTP_FRAME_HEADER_LEN])?;
            let annexb = Bytes::from(buf).slice(LTP_FRAME_HEADER_LEN..);
            Ok(SpooledFrame {
                header,
                annexb,
                appended_mono_ms: entry.appended_mono_ms,
            })
        }
    }
}

/// Coalesces consecutive contiguous disk reads on the same spool file into one `pread` + `Bytes::slice`.
fn execute_read_plans(plans: Vec<FrameReadPlan>) -> Result<Vec<SpooledFrame>, String> {
    let mut out = Vec::with_capacity(plans.len());
    let mut iter = plans.into_iter().peekable();
    while let Some(plan) = iter.next() {
        match plan {
            FrameReadPlan::Hot(frame) => out.push(frame),
            FrameReadPlan::Disk { file, entry } => {
                let run_start = entry.file_offset;
                let mut run_bytes = LTP_FRAME_HEADER_LEN + entry.payload_len as usize;
                let mut run_entries = vec![entry];

                while let Some(FrameReadPlan::Disk {
                    file: next_file,
                    entry: next_entry,
                }) = iter.peek()
                {
                    let Some(expected_off) = run_start.checked_add(run_bytes as u64) else {
                        break;
                    };
                    if !Arc::ptr_eq(&file, next_file) || next_entry.file_offset != expected_off {
                        break;
                    }
                    let next_total = LTP_FRAME_HEADER_LEN + next_entry.payload_len as usize;
                    let Some(new_run_bytes) = run_bytes.checked_add(next_total) else {
                        break;
                    };
                    run_bytes = new_run_bytes;
                    if let Some(FrameReadPlan::Disk { entry: next, .. }) = iter.next() {
                        run_entries.push(next);
                    }
                }

                let mut buf = vec![0u8; run_bytes];
                read_exact_at(&file, run_start, &mut buf)
                    .map_err(|e| format!("spool read at {run_start} ({run_bytes}B): {e}"))?;
                let slab = Bytes::from(buf);
                let mut cursor = 0usize;
                for item in run_entries {
                    let hdr_end = cursor + LTP_FRAME_HEADER_LEN;
                    let frame_end = hdr_end + item.payload_len as usize;
                    let header = LtpFrameHeader::decode(&slab[cursor..hdr_end])?;
                    let annexb = slab.slice(hdr_end..frame_end);
                    out.push(SpooledFrame {
                        header,
                        annexb,
                        appended_mono_ms: item.appended_mono_ms,
                    });
                    cursor = frame_end;
                }
            }
        }
    }
    Ok(out)
}

fn is_disk_full_error(err: &io::Error) -> bool {
    if err.kind() == io::ErrorKind::StorageFull {
        return true;
    }
    #[cfg(unix)]
    if matches!(err.raw_os_error(), Some(libc::ENOSPC | libc::EDQUOT)) {
        return true;
    }
    #[cfg(windows)]
    if matches!(err.raw_os_error(), Some(112 | 39)) {
        return true;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{ColorSpec, Rotation90};

    fn mk_hdr(epoch: u32, frame_id: u32) -> LtpFrameHeader {
        LtpFrameHeader {
            epoch,
            frame_id,
            gop_idr_frame_id: 0,
            base_seq: frame_id,
            capture_utc_us: i64::from(frame_id) * 16_666,
            width: 1440,
            height: 1080,
            nominal_fps: 60,
            flags: LtpFrameHeader::build_flags(
                frame_id == 0,
                false,
                true,
                Rotation90::Deg90,
                0,
            ),
            color_spec: ColorSpec::default().to_u8(),
            reserved: 0,
        }
    }

    #[test]
    fn spool_hot_tail_pressure_halving_disk_fallback_and_abandonment() {
        let dir = tempfile::tempdir().expect("tempdir");
        let spool = MobileEpochSpool::new(dir.path().to_path_buf(), 2 << 20);
        assert!(spool.begin_epoch(7).expect("begin"));
        assert!(spool.spool_file_exists(7));

        for fid in 0..32u32 {
            let payload = Bytes::from(vec![(fid & 0xff) as u8; 128 * 1024]);
            let out = spool
                .append_frame(7, mk_hdr(7, fid), payload)
                .expect("append");
            assert_eq!(out, SpoolAppendOutcome::Appended);
        }
        // Hot tail capped at 2 MiB while all 32 frames (~4 MiB) remain readable (hot tail + disk).
        assert!(spool.hot_ram_bytes() <= 2 << 20);
        assert!(
            spool.disk_spilled_bytes() >= (2 << 20),
            "expected >= 2 MiB disk_spilled_bytes after spilling 4 MiB with 2 MiB RAM budget, got {}",
            spool.disk_spilled_bytes()
        );
        assert_eq!(spool.unacked_frames(), 32);

        // Halve budget under memory pressure: reclaimable RAM evicts synchronously, while
        // remaining unspilled RAM drains asynchronously via `luma-mobile-spill`.
        spool.set_memory_pressure(true);
        let deadline = Instant::now() + Duration::from_secs(2);
        while spool.hot_ram_bytes() > (1 << 20) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(
            spool.hot_ram_bytes() <= 1 << 20,
            "async memory-pressure spill did not drain to <= 1 MiB, got {}",
            spool.hot_ram_bytes()
        );

        // Partial watermark trim reduces disk_spilled_bytes accurately.
        let disk_before_trim = spool.disk_spilled_bytes();
        assert!(!spool.update_watermark(7, 8, false));
        assert!(
            spool.disk_spilled_bytes() < disk_before_trim,
            "trimming acked spilled prefix must reduce disk_spilled_bytes"
        );

        // Frame 8 evicted from hot tail -> read from epoch_7.bin seamlessly.
        let f8 = spool.read_frame(7, 8).expect("read 8").expect("present");
        assert_eq!(f8.annexb.len(), 128 * 1024);
        assert_eq!(f8.annexb[0], 8);

        // Frame 31 hits hot tail.
        let f31 = spool.read_frame(7, 31).expect("read 31").expect("present");
        assert_eq!(f31.annexb[0], 31);

        // Watermark complete deletes epoch_7.bin and resets disk_spilled_bytes to 0.
        assert!(spool.update_watermark(7, 32, true));
        assert!(!spool.spool_file_exists(7));
        assert_eq!(spool.unacked_frames(), 0);
        assert_eq!(spool.disk_spilled_bytes(), 0);
    }

    #[test]
    fn spool_storage_full_guard_triggers_under_512_mib() {
        let dir = tempfile::tempdir().expect("tempdir");
        let spool = MobileEpochSpool::new(dir.path().to_path_buf(), 0);
        spool.set_free_space_override(Some(500 << 20));
        assert!(!spool.begin_epoch(9).expect("begin check"));
        assert!(!spool.spool_file_exists(9));

        spool.set_free_space_override(Some(1024 << 20));
        assert!(spool.begin_epoch(10).expect("begin 10"));
        assert_eq!(
            spool
                .append_frame(10, mk_hdr(10, 0), Bytes::from_static(&[1, 2, 3]))
                .expect("append 0"),
            SpoolAppendOutcome::Appended
        );
        spool.set_free_space_override(Some(256 << 20));
        assert_eq!(
            spool
                .append_frame(10, mk_hdr(10, 1), Bytes::from_static(&[4, 5, 6]))
                .expect("append 1"),
            SpoolAppendOutcome::StorageFull
        );
        assert_eq!(
            spool.sealed_pending_stops(),
            vec![(10, 1, TrackStopReason::StorageFull)]
        );
    }

    #[test]
    fn same_epoch_reentry_preserves_inflight_disk_read_handle() {
        let dir = tempfile::tempdir().expect("tempdir");
        let spool = MobileEpochSpool::new(dir.path().to_path_buf(), 1 << 20);
        spool.set_free_space_override(Some(2 << 30));
        assert!(spool.begin_epoch(42).expect("begin first"));
        for fid in 0..16u32 {
            let payload = Bytes::from(vec![(fid as u8).wrapping_add(1); 128 * 1024]);
            assert_eq!(
                spool
                    .append_frame(42, mk_hdr(42, fid), payload)
                    .expect("append"),
                SpoolAppendOutcome::Appended
            );
        }
        // Snapshot a Disk read plan for evicted frame 0 BEFORE re-entering same epoch 42.
        let plan = {
            let guard = spool.shared.inner.lock().unwrap();
            guard.get(&42).unwrap().plan_read(0).expect("plan")
        };
        assert!(matches!(plan, FrameReadPlan::Disk { .. }));

        // Re-entering the same epoch uses a distinct sequence file and never truncates the old handle.
        assert!(spool.begin_epoch(42).expect("begin second"));
        let read_back = execute_read_plan(plan).expect("inflight disk read must succeed");
        assert_eq!(read_back.header.frame_id, 0);
        assert_eq!(read_back.annexb.len(), 128 * 1024);
        assert_eq!(read_back.annexb[0], 1);
    }

    #[test]
    fn spool_enforces_exact_frame_id_index_invariant() {
        let dir = tempfile::tempdir().expect("tempdir");
        let spool = MobileEpochSpool::new(dir.path().to_path_buf(), 2 << 20);
        assert!(spool.begin_epoch(99).expect("begin"));

        // Non-contiguous gap before frame 0 is rejected without mutating entries.
        assert!(
            spool
                .append_frame(99, mk_hdr(99, 2), Bytes::from_static(&[9]))
                .is_err()
        );
        assert_eq!(spool.unacked_frames(), 0);

        // Append frame 0, then verify idempotent duplicate retry of frame 0 does NOT shift index 1.
        assert_eq!(
            spool
                .append_frame(99, mk_hdr(99, 0), Bytes::from_static(&[10]))
                .unwrap(),
            SpoolAppendOutcome::Appended
        );
        assert_eq!(
            spool
                .append_frame(99, mk_hdr(99, 0), Bytes::from_static(&[10]))
                .unwrap(),
            SpoolAppendOutcome::Appended
        );
        assert_eq!(spool.unacked_frames(), 1);

        // Next contiguous frame 1 lands at index 1 cleanly.
        assert_eq!(
            spool
                .append_frame(99, mk_hdr(99, 1), Bytes::from_static(&[20]))
                .unwrap(),
            SpoolAppendOutcome::Appended
        );
        assert_eq!(spool.unacked_frames(), 2);
        assert_eq!(spool.read_frame(99, 0).unwrap().unwrap().annexb.as_ref(), &[10]);
        assert_eq!(spool.read_frame(99, 1).unwrap().unwrap().annexb.as_ref(), &[20]);
    }

    #[tokio::test]
    async fn spool_concurrent_sync_assist_evicts_ram_and_disk_read_error_rewinds_cursor() {
        let dir = tempfile::tempdir().expect("tempdir");
        let budget = 1024 * 1024u64;
        let spool = MobileEpochSpool::new(dir.path().to_path_buf(), budget);
        assert!(spool.begin_epoch(77).expect("begin"));

        // Rapidly push 20 frames (2.5 MiB > 1 MiB budget) exercising concurrent background + sync-assist spill.
        for fid in 0..20u32 {
            let payload = Bytes::from(vec![(fid + 1) as u8; 128 * 1024]);
            assert_eq!(
                spool.append_frame(77, mk_hdr(77, fid), payload).unwrap(),
                SpoolAppendOutcome::Appended
            );
        }
        assert!(
            spool.hot_ram_bytes() <= budget,
            "sync-assist spill must keep hot RAM <= budget, got {}",
            spool.hot_ram_bytes()
        );

        // Drain any proactive spill batches first so the background worker does not re-extend
        // the file after we truncate it to simulate a disk read failure on frame 0.
        while spool
            .shared
            .spill_one_batch_toward(0, budget as usize)
            .unwrap_or(false)
        {}
        {
            let guard = spool.shared.inner.lock().unwrap();
            let sp = guard.get(&77).unwrap();
            assert!(
                matches!(sp.plan_read(0), Some(FrameReadPlan::Disk { .. })),
                "frame 0 must be spilled to disk"
            );
            sp.file.set_len(0).unwrap();
        }
        let err = spool
            .next_backfill_batch_async(u64::MAX, 0, 256 * 1024, 4)
            .await;
        assert!(err.is_err(), "truncated spool file must fail disk read");
        let cursor_after_err = {
            let guard = spool.shared.inner.lock().unwrap();
            guard.get(&77).unwrap().next_backfill_id
        };
        assert_eq!(
            cursor_after_err, 0,
            "failed backfill disk read must rewind next_backfill_id back to first_frame_id"
        );
    }

    #[test]
    fn spool_memory_pressure_evicts_reclaimable_immediately_and_spills_async() {
        let dir = tempfile::tempdir().expect("tempdir");
        let spool = MobileEpochSpool::new(dir.path().to_path_buf(), 2 << 20);
        assert!(spool.begin_epoch(11).expect("begin"));

        // Push 16 frames (~2 MiB). Pre-spill them to disk while keeping RAM hot (evict_budget = 2 MiB),
        // then confirm `set_memory_pressure(true)` evicts the already-spilled frames synchronously
        // even while `spill_op_lock` is held (proving no blocking disk I/O on the caller thread).
        for fid in 0..16u32 {
            let payload = Bytes::from(vec![(fid + 1) as u8; 128 * 1024]);
            assert_eq!(
                spool.append_frame(11, mk_hdr(11, fid), payload).unwrap(),
                SpoolAppendOutcome::Appended
            );
        }
        while spool
            .shared
            .spill_one_batch_toward(0, 2 << 20)
            .unwrap_or(false)
        {}
        assert!(spool.hot_ram_bytes() > (1 << 20));
        {
            let _hold_spill = spool.shared.spill_op_lock.lock().unwrap();
            spool.set_memory_pressure(true);
            assert!(
                spool.hot_ram_bytes() <= (1 << 20),
                "reclaimable already-spilled RAM must evict synchronously without touching spill_op_lock"
            );
        }

        // Now reset pressure, append fresh unspilled frames exceeding 1 MiB, hold spill_op_lock,
        // call set_memory_pressure(true) (must return immediately without deadlocking), then
        // release spill_op_lock and verify background worker drains RAM <= 1 MiB asynchronously.
        spool.set_memory_pressure(false);
        assert!(spool.begin_epoch(12).expect("begin 12"));
        for fid in 0..12u32 {
            let payload = Bytes::from(vec![(fid + 3) as u8; 128 * 1024]);
            assert_eq!(
                spool.append_frame(12, mk_hdr(12, fid), payload).unwrap(),
                SpoolAppendOutcome::Appended
            );
        }
        {
            let _hold_spill = spool.shared.spill_op_lock.lock().unwrap();
            spool.set_memory_pressure(true);
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        while spool.hot_ram_bytes() > (1 << 20) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(
            spool.hot_ram_bytes() <= (1 << 20),
            "background worker must asynchronously drain unspilled RAM to <= 1 MiB"
        );
        for fid in 0..12u32 {
            let f = spool.read_frame(12, fid).unwrap().expect("frame present");
            assert_eq!(f.header.frame_id, fid);
            assert_eq!(f.annexb[0], (fid + 3) as u8);
        }
    }

    #[tokio::test]
    async fn spool_watermark_trims_acked_prefix_across_thousands_of_frames() {
        let dir = tempfile::tempdir().expect("tempdir");
        let spool = MobileEpochSpool::new(dir.path().to_path_buf(), 1 << 20);
        assert!(spool.begin_epoch(55).expect("begin"));

        let total_frames = 2_500u32;
        for fid in 0..total_frames {
            // Mix small & larger frames so both RAM and spilled disk entries get trimmed.
            let len = if fid % 50 == 0 { 64 * 1024 } else { 1024 };
            let payload = Bytes::from(vec![(fid % 251) as u8; len]);
            assert_eq!(
                spool.append_frame(55, mk_hdr(55, fid), payload).unwrap(),
                SpoolAppendOutcome::Appended
            );
            // Periodically advance watermark with out-of-order/duplicate regressions mixed in.
            if fid >= 64 && fid % 100 == 0 {
                let wm = fid - 32;
                assert!(!spool.update_watermark(55, wm, false));
                // Duplicate and regressed watermarks are no-ops.
                assert!(!spool.update_watermark(55, wm, false));
                assert!(!spool.update_watermark(55, wm.saturating_sub(10), false));
                let (base, len_entries, ram_front_ok) = {
                    let guard = spool.shared.inner.lock().unwrap();
                    let sp = guard.get(&55).unwrap();
                    (
                        sp.base_frame_id,
                        sp.entries.len(),
                        sp.ram_order.front().is_none_or(|&id| id >= sp.base_frame_id),
                    )
                };
                assert_eq!(base, wm);
                assert_eq!(len_entries, (fid + 1 - wm) as usize);
                assert!(ram_front_ok, "ram_order must contain no stale ids < base_frame_id");
            }
        }

        // Seal and verify total_frames preserves base_frame_id + entries.len().
        assert_eq!(spool.seal_epoch(55), Some(total_frames));

        // Trim all remaining frames except the last 10, then read them via backfill.
        let keep_from = total_frames - 10;
        assert!(!spool.update_watermark(55, keep_from, false));
        {
            let guard = spool.shared.inner.lock().unwrap();
            let sp = guard.get(&55).unwrap();
            assert_eq!(sp.base_frame_id, keep_from);
            assert_eq!(sp.entries.len(), 10);
            assert!(sp.entry(keep_from - 1).is_none());
        }
        assert_eq!(spool.unacked_frames(), 10);
        assert!(spool.read_frame(55, keep_from - 1).unwrap().is_none());

        let poll = spool
            .next_backfill_batch_async(u64::MAX, 0, 1024 * 1024, 32)
            .await
            .expect("backfill tail");
        match poll {
            BackfillBatchPoll::Batch {
                epoch,
                first_frame_id,
                frames,
            } => {
                assert_eq!(epoch, 55);
                assert_eq!(first_frame_id, keep_from);
                assert_eq!(frames.len(), 10);
                for (i, f) in frames.iter().enumerate() {
                    let expected_fid = keep_from + i as u32;
                    assert_eq!(f.header.frame_id, expected_fid);
                    assert_eq!(f.annexb[0], (expected_fid % 251) as u8);
                }
            }
            other => panic!("expected tail batch, got {other:?}"),
        }

        // Advance watermark to all frames (without complete yet): entries shrinks to 0 cleanly.
        assert!(!spool.update_watermark(55, total_frames + 5, false));
        {
            let guard = spool.shared.inner.lock().unwrap();
            let sp = guard.get(&55).unwrap();
            assert_eq!(sp.base_frame_id, total_frames);
            assert_eq!(sp.entries.len(), 0);
            assert!(sp.ram_order.is_empty());
            assert_eq!(sp.hot_tail_bytes, 0);
        }
        assert_eq!(spool.unacked_frames(), 0);
        assert!(spool.update_watermark(55, total_frames, true));
    }

    #[tokio::test]
    async fn spool_coalesces_adjacent_disk_reads_and_handles_gaps_and_mixed_batches() {
        let dir = tempfile::tempdir().expect("tempdir");
        let spool = MobileEpochSpool::new(dir.path().to_path_buf(), 1 << 20);
        assert!(spool.begin_epoch(88).expect("begin"));

        // Push 16 frames (2 MiB total -> first frames spill contiguously to disk while tail stays hot).
        for fid in 0..16u32 {
            let payload = Bytes::from(vec![(fid as u8).wrapping_mul(7).wrapping_add(3); 128 * 1024]);
            assert_eq!(
                spool.append_frame(88, mk_hdr(88, fid), payload).unwrap(),
                SpoolAppendOutcome::Appended
            );
        }
        while spool
            .shared
            .spill_one_batch_toward(0, 1 << 20)
            .unwrap_or(false)
        {}

        // 1. Contiguous multi-frame disk batch via next_backfill_batch_async:
        //    verify exact headers, timestamps, payloads, AND backing-buffer coalescing.
        let poll = spool
            .next_backfill_batch_async(u64::MAX, 0, 1024 * 1024, 6)
            .await
            .expect("coalesced disk batch");
        let frames = match poll {
            BackfillBatchPoll::Batch {
                epoch: 88,
                first_frame_id: 0,
                frames,
            } => frames,
            other => panic!("expected coalesced batch, got {other:?}"),
        };
        assert_eq!(frames.len(), 6);
        for (idx, f) in frames.iter().enumerate() {
            let fid = idx as u32;
            let expected_hdr = mk_hdr(88, fid);
            assert_eq!(f.header.frame_id, fid);
            assert_eq!(f.header.capture_utc_us, expected_hdr.capture_utc_us);
            assert_eq!(f.annexb.len(), 128 * 1024);
            let expected_byte = (fid as u8).wrapping_mul(7).wrapping_add(3);
            assert!(f.annexb.iter().all(|&b| b == expected_byte));
            if idx > 0 {
                // Consecutive slices from one coalesced Bytes buffer sit exactly header+payload apart.
                let prev_end = frames[idx - 1].annexb.as_ptr() as usize + frames[idx - 1].annexb.len();
                let cur_start = f.annexb.as_ptr() as usize;
                assert_eq!(
                    cur_start,
                    prev_end + LTP_FRAME_HEADER_LEN,
                    "contiguous disk frames must slice one coalesced Bytes buffer"
                );
            }
        }

        // 2. Non-contiguous disk entries + mixed Hot/Disk + cross-file boundary in execute_read_plans.
        assert!(spool.begin_epoch(89).expect("begin 89"));
        for fid in 0..10u32 {
            let payload = Bytes::from(vec![(fid as u8).wrapping_add(0x40); 128 * 1024]);
            assert_eq!(
                spool.append_frame(89, mk_hdr(89, fid), payload).unwrap(),
                SpoolAppendOutcome::Appended
            );
        }
        while spool
            .shared
            .spill_one_batch_toward(0, 1 << 20)
            .unwrap_or(false)
        {}
        // Open a second independent spool file to exercise cross-segment Arc<File> boundary.
        let other_spool = EpochSpool::open(dir.path(), 90).expect("open 90");
        let other_hdr = mk_hdr(90, 0);
        let other_payload = Bytes::from_static(&[0xDE, 0xAD, 0xBE, 0xEF]);
        let mut raw = Vec::with_capacity(LTP_FRAME_HEADER_LEN + other_payload.len());
        raw.extend_from_slice(&other_hdr.encode());
        raw.extend_from_slice(&other_payload);
        write_all_at(&other_spool.file, 0, &raw).expect("write seg 90");

        let mixed_plans = {
            let guard = spool.shared.inner.lock().unwrap();
            let sp = guard.get(&89).unwrap();
            let d0 = sp.plan_read(0).expect("disk 0");
            let d2 = sp.plan_read(2).expect("disk 2 (gap over 1)");
            let hot_tail = sp.plan_read(9).expect("hot 9");
            assert!(matches!(d0, FrameReadPlan::Disk { .. }));
            assert!(matches!(d2, FrameReadPlan::Disk { .. }));
            assert!(matches!(hot_tail, FrameReadPlan::Hot(_)));
            vec![
                d0,
                FrameReadPlan::Disk {
                    file: Arc::clone(&other_spool.file),
                    entry: DiskFrameEntry {
                        file_offset: 0,
                        payload_len: other_payload.len() as u32,
                        appended_mono_ms: 1234,
                    },
                },
                hot_tail,
                d2,
            ]
        };
        let mixed = execute_read_plans(mixed_plans).expect("mixed read plans");
        assert_eq!(mixed.len(), 4);
        assert_eq!(mixed[0].header.epoch, 89);
        assert_eq!(mixed[0].header.frame_id, 0);
        assert_eq!(mixed[0].annexb[0], 0x40);
        assert_eq!(mixed[1].header.epoch, 90);
        assert_eq!(mixed[1].header.frame_id, 0);
        assert_eq!(mixed[1].annexb.as_ref(), &[0xDE, 0xAD, 0xBE, 0xEF]);
        assert_eq!(mixed[1].appended_mono_ms, 1234);
        assert_eq!(mixed[2].header.epoch, 89);
        assert_eq!(mixed[2].header.frame_id, 9);
        assert_eq!(mixed[2].annexb[0], 0x49);
        assert_eq!(mixed[3].header.epoch, 89);
        assert_eq!(mixed[3].header.frame_id, 2);
        assert_eq!(mixed[3].annexb[0], 0x42);
    }
}
