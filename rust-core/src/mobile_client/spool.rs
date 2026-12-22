use std::collections::{HashMap, VecDeque};
use std::fs::{File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;

use crate::clock::clock_mono_us;
use crate::protocol::{
    EpochSpoolSummary, LTP_FRAME_HEADER_LEN, LtpFrameHeader, MIN_SPOOL_FREE_BYTES,
    MOBILE_HOT_TAIL_RING_BYTES, TrackStopReason,
};

static SPOOL_FILE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Minimum age (ms) an unsealed `MODE_RECORD` frame must sit unacknowledged before backfill
/// retransmits it, giving the host's 250ms `ArchiveWatermark` time to confirm healthy live frames
/// and eliminating 2x uplink duplication.
pub const STREAMING_BACKFILL_MIN_AGE_MS: u64 = 400;

#[derive(Debug, Clone)]
pub struct SpooledFrame {
    pub header: LtpFrameHeader,
    pub annexb: Bytes,
    pub appended_mono_ms: u64,
}

#[derive(Debug)]
pub enum BackfillPoll {
    Frame(u64, SpooledFrame),
    Wait(Duration),
    Idle,
}

#[derive(Debug, Clone, Copy)]
struct DiskFrameEntry {
    file_offset: u64,
    payload_len: u32,
    appended_mono_ms: u64,
}

struct EpochSpool {
    epoch: u64,
    file_seq: u64,
    path: PathBuf,
    file: Arc<File>,
    write_buf: Arc<Mutex<Vec<u8>>>,
    file_len: u64,
    entries: Vec<DiskFrameEntry>,
    hot_tail: VecDeque<SpooledFrame>,
    hot_tail_bytes: usize,
    acked_contiguous: u32,
    next_backfill_id: u32,
    sealed_total_frames: Option<u32>,
    stop_reason: TrackStopReason,
    last_space_check: Option<Instant>,
}

impl EpochSpool {
    fn open(spool_dir: &Path, epoch: u64) -> Result<Self, String> {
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
            write_buf: Arc::new(Mutex::new(Vec::with_capacity(64 * 1024))),
            file_len: 0,
            entries: Vec::new(),
            hot_tail: VecDeque::new(),
            hot_tail_bytes: 0,
            acked_contiguous: 0,
            next_backfill_id: 0,
            sealed_total_frames: None,
            stop_reason: TrackStopReason::Normal,
            last_space_check: Some(Instant::now()),
        })
    }

    fn trim_hot_tail(&mut self, budget: usize) {
        while self.hot_tail_bytes > budget {
            let Some(evicted) = self.hot_tail.pop_front() else {
                break;
            };
            self.hot_tail_bytes = self
                .hot_tail_bytes
                .saturating_sub(LTP_FRAME_HEADER_LEN + evicted.annexb.len());
        }
    }

    fn evict_acked_hot_tail(&mut self) {
        while let Some(front) = self.hot_tail.front() {
            if front.header.frame_id < self.acked_contiguous {
                if let Some(evicted) = self.hot_tail.pop_front() {
                    self.hot_tail_bytes = self
                        .hot_tail_bytes
                        .saturating_sub(LTP_FRAME_HEADER_LEN + evicted.annexb.len());
                }
            } else {
                break;
            }
        }
    }

    fn commit_appended(
        &mut self,
        file_offset: u64,
        total_rec_len: u64,
        header: LtpFrameHeader,
        annexb: Bytes,
        appended_mono_ms: u64,
        hot_budget: usize,
    ) {
        self.file_len = file_offset + total_rec_len;
        self.entries.push(DiskFrameEntry {
            file_offset,
            payload_len: annexb.len() as u32,
            appended_mono_ms,
        });

        if header.frame_id < self.acked_contiguous {
            return;
        }
        let entry_bytes = LTP_FRAME_HEADER_LEN + annexb.len();
        if entry_bytes <= hot_budget {
            while self.hot_tail_bytes.saturating_add(entry_bytes) > hot_budget {
                let Some(evicted) = self.hot_tail.pop_front() else {
                    break;
                };
                self.hot_tail_bytes = self
                    .hot_tail_bytes
                    .saturating_sub(LTP_FRAME_HEADER_LEN + evicted.annexb.len());
            }
            self.hot_tail.push_back(SpooledFrame {
                header,
                annexb,
                appended_mono_ms,
            });
            self.hot_tail_bytes += entry_bytes;
        } else {
            self.trim_hot_tail(hot_budget);
        }
    }

    fn plan_read(&self, frame_id: u32) -> Option<FrameReadPlan> {
        if let Some(first_hot) = self.hot_tail.front()
            && frame_id >= first_hot.header.frame_id
        {
            let idx = (frame_id - first_hot.header.frame_id) as usize;
            if let Some(hit) = self.hot_tail.get(idx)
                && hit.header.frame_id == frame_id
            {
                return Some(FrameReadPlan::Hot(hit.clone()));
            }
        }
        let &entry = self.entries.get(frame_id as usize)?;
        Some(FrameReadPlan::Disk {
            file: Arc::clone(&self.file),
            entry,
        })
    }

    fn unacked_count(&self) -> u32 {
        let total = self
            .sealed_total_frames
            .unwrap_or(self.entries.len() as u32);
        total.saturating_sub(self.acked_contiguous)
    }

    fn summary(&self) -> EpochSpoolSummary {
        EpochSpoolSummary {
            epoch: self.epoch,
            total_frames: self.sealed_total_frames,
            received_watermark: self.acked_contiguous,
            complete: false,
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

pub struct MobileEpochSpool {
    spool_dir: PathBuf,
    base_hot_budget: usize,
    under_pressure: AtomicBool,
    free_space_override: AtomicU64,
    inner: Mutex<HashMap<u64, EpochSpool>>,
}

impl MobileEpochSpool {
    pub fn new(spool_dir: PathBuf, ram_budget_bytes: u64) -> Self {
        let base_hot_budget = if ram_budget_bytes == 0 {
            MOBILE_HOT_TAIL_RING_BYTES
        } else {
            (ram_budget_bytes as usize).min(MOBILE_HOT_TAIL_RING_BYTES)
        };
        Self {
            spool_dir,
            base_hot_budget: base_hot_budget.max(1024 * 1024),
            under_pressure: AtomicBool::new(false),
            free_space_override: AtomicU64::new(u64::MAX),
            inner: Mutex::new(HashMap::new()),
        }
    }

    pub fn set_memory_pressure(&self, under_pressure: bool) {
        self.under_pressure.store(under_pressure, Ordering::Release);
        let budget = self.current_hot_budget();
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        for ep in guard.values_mut() {
            ep.trim_hot_tail(budget);
        }
    }

    #[inline]
    pub fn current_hot_budget(&self) -> usize {
        if self.under_pressure.load(Ordering::Acquire) {
            (self.base_hot_budget / 2).max(1024 * 1024)
        } else {
            self.base_hot_budget
        }
    }

    pub fn set_free_space_override(&self, free_bytes: Option<u64>) {
        self.free_space_override
            .store(free_bytes.unwrap_or(u64::MAX), Ordering::Release);
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        for sp in guard.values_mut() {
            sp.last_space_check = None;
        }
    }

    pub fn available_free_bytes(&self) -> Option<u64> {
        let ov = self.free_space_override.load(Ordering::Acquire);
        if ov != u64::MAX {
            return Some(ov);
        }
        available_disk_bytes(&self.spool_dir)
    }

    pub fn has_sufficient_storage(&self) -> bool {
        self.available_free_bytes()
            .is_none_or(|avail| avail >= MIN_SPOOL_FREE_BYTES)
    }

    /// Removes any orphan `epoch_*.bin` spool files from prior crashes.
    pub fn cleanup_orphan_files(&self) {
        let Ok(entries) = std::fs::read_dir(&self.spool_dir) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let s = name.to_string_lossy();
            if s.starts_with("epoch_") && s.ends_with(".bin") {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }

    /// Abandons any older unfinished epochs BEFORE checking available free storage, then opens a
    /// fresh recording spool for `epoch`.
    pub fn begin_epoch(&self, epoch: u64) -> Result<bool, String> {
        // Reclaim flash space from abandoned prior epochs before evaluating the 512 MiB floor.
        let abandoned: Vec<EpochSpool> = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let stale_keys: Vec<u64> = guard.keys().copied().filter(|&ep| ep != epoch).collect();
            stale_keys
                .into_iter()
                .filter_map(|k| guard.remove(&k))
                .collect()
        };
        drop(abandoned);

        if !self.has_sufficient_storage() {
            return Ok(false);
        }
        let spool = EpochSpool::open(&self.spool_dir, epoch)?;
        let prev = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.insert(epoch, spool)
        };
        drop(prev);
        Ok(true)
    }

    /// Appends a single frame using a per-epoch write lock and single-syscall positional write
    /// outside `MobileEpochSpool::inner`, mapping mid-interval `ENOSPC` / `StorageFull` to
    /// `SpoolAppendOutcome::StorageFull`.
    pub fn append_frame(
        &self,
        epoch: u64,
        header: LtpFrameHeader,
        annexb: Bytes,
    ) -> Result<SpoolAppendOutcome, String> {
        let budget = self.current_hot_budget();
        let (file_seq, file, write_buf, need_space_check) = {
            let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let Some(sp) = guard.get(&epoch) else {
                return Err(format!("epoch {epoch} spool not active"));
            };
            if sp.sealed_total_frames.is_some() {
                if sp.stop_reason == TrackStopReason::StorageFull {
                    return Ok(SpoolAppendOutcome::StorageFull);
                }
                return Err(format!("epoch {epoch} spool already sealed"));
            }
            let need_check = sp
                .last_space_check
                .is_none_or(|t| t.elapsed() >= Duration::from_secs(2));
            (
                sp.file_seq,
                Arc::clone(&sp.file),
                Arc::clone(&sp.write_buf),
                need_check,
            )
        };

        if need_space_check && !self.has_sufficient_storage() {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(sp) = guard.get_mut(&epoch)
                && sp.file_seq == file_seq
            {
                sp.last_space_check = Some(Instant::now());
                sp.sealed_total_frames = Some(sp.entries.len() as u32);
                sp.stop_reason = TrackStopReason::StorageFull;
            }
            return Ok(SpoolAppendOutcome::StorageFull);
        }

        // Serialize per-epoch positional writes and reuse one contiguous scratch buffer outside `inner`.
        let mut scratch = write_buf.lock().unwrap_or_else(|e| e.into_inner());
        let file_offset = {
            let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let Some(sp) = guard.get(&epoch).filter(|s| s.file_seq == file_seq) else {
                return Err(format!("epoch {epoch} spool replaced during append"));
            };
            if sp.sealed_total_frames.is_some() {
                if sp.stop_reason == TrackStopReason::StorageFull {
                    return Ok(SpoolAppendOutcome::StorageFull);
                }
                return Err(format!("epoch {epoch} spool sealed during append"));
            }
            sp.file_len
        };

        let total_len = LTP_FRAME_HEADER_LEN + annexb.len();
        scratch.clear();
        scratch.reserve(total_len);
        scratch.extend_from_slice(&header.encode());
        scratch.extend_from_slice(&annexb);

        if let Err(io_err) = write_all_at_io(&file, file_offset, &scratch) {
            if is_disk_full_error(&io_err) {
                let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(sp) = guard.get_mut(&epoch)
                    && sp.file_seq == file_seq
                {
                    sp.sealed_total_frames = Some(sp.entries.len() as u32);
                    sp.stop_reason = TrackStopReason::StorageFull;
                }
                return Ok(SpoolAppendOutcome::StorageFull);
            }
            return Err(format!("spool write at {file_offset}: {io_err}"));
        }

        let appended_mono_ms = (clock_mono_us() / 1_000).max(0) as u64;
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(sp) = guard.get_mut(&epoch).filter(|s| s.file_seq == file_seq) else {
            return Err(format!("epoch {epoch} spool abandoned during append"));
        };
        if need_space_check {
            sp.last_space_check = Some(Instant::now());
        }
        sp.commit_appended(
            file_offset,
            total_len as u64,
            header,
            annexb,
            appended_mono_ms,
            budget,
        );
        Ok(SpoolAppendOutcome::Appended)
    }

    pub fn seal_epoch(&self, epoch: u64) -> Option<u32> {
        self.seal_epoch_with_reason(epoch, TrackStopReason::Normal)
    }

    pub fn seal_epoch_with_reason(&self, epoch: u64, reason: TrackStopReason) -> Option<u32> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let sp = guard.get_mut(&epoch)?;
        let total = sp.entries.len() as u32;
        sp.sealed_total_frames = Some(total);
        sp.stop_reason = reason;
        Some(total)
    }

    pub fn update_watermark(&self, epoch: u64, contiguous_frames: u32, complete: bool) -> bool {
        let removed = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let Some(sp) = guard.get_mut(&epoch) else {
                return false;
            };
            if contiguous_frames > sp.acked_contiguous {
                sp.acked_contiguous = contiguous_frames;
                sp.evict_acked_hot_tail();
            }
            if sp.next_backfill_id < sp.acked_contiguous {
                sp.next_backfill_id = sp.acked_contiguous;
            }
            if complete {
                guard.remove(&epoch)
            } else {
                None
            }
        };
        if let Some(sp) = removed {
            drop(sp);
            return true;
        }
        false
    }

    pub fn abandon_epoch(&self, epoch: u64) -> bool {
        let removed = self
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&epoch);
        let existed = removed.is_some();
        drop(removed);
        existed
    }

    pub fn abandon_all(&self) {
        let removed: Vec<EpochSpool> = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.drain().map(|(_, v)| v).collect()
        };
        drop(removed);
        self.cleanup_orphan_files();
    }

    /// Reads the next eligible backfill frame (`frame_id >= acked_contiguous`) for the earliest
    /// incomplete epoch, advancing its backfill cursor (`next_backfill_id`).
    ///
    /// - Active unsealed `MODE_RECORD` epochs enforce `streaming_min_age_ms` (400ms) so live frames
    ///   acknowledged by the host's 250ms `ArchiveWatermark` are never uploaded a second time.
    /// - Sealed post-stop epochs drain immediately with 0ms age gate.
    /// - Positional disk reads run outside `MobileEpochSpool::inner`.
    pub fn next_backfill_frame(
        &self,
        now_mono_ms: u64,
        streaming_min_age_ms: u64,
    ) -> Result<BackfillPoll, String> {
        let (planned, min_wait_ms) = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let mut epochs: Vec<u64> = guard.keys().copied().collect();
            epochs.sort_unstable();
            let mut found = None;
            let mut min_wait = u64::MAX;
            for ep in epochs {
                let Some(sp) = guard.get_mut(&ep) else {
                    continue;
                };
                let start_id = sp.next_backfill_id.max(sp.acked_contiguous);
                let total = sp.entries.len() as u32;
                if start_id >= total {
                    continue;
                }
                if sp.sealed_total_frames.is_none() && streaming_min_age_ms > 0 {
                    let appended_ms = sp.entries[start_id as usize].appended_mono_ms;
                    let age_ms = now_mono_ms.saturating_sub(appended_ms);
                    if age_ms < streaming_min_age_ms {
                        min_wait = min_wait.min(streaming_min_age_ms - age_ms);
                        continue;
                    }
                }
                let plan = sp.plan_read(start_id);
                sp.next_backfill_id = start_id + 1;
                if let Some(p) = plan {
                    found = Some((ep, p));
                    break;
                }
            }
            (found, min_wait)
        };
        match planned {
            Some((ep, plan)) => Ok(BackfillPoll::Frame(ep, execute_read_plan(plan)?)),
            None if min_wait_ms < u64::MAX => {
                Ok(BackfillPoll::Wait(Duration::from_millis(min_wait_ms.max(1))))
            }
            None => Ok(BackfillPoll::Idle),
        }
    }

    /// Rewinds a single epoch's backfill cursor back to `frame_id` (clamped at `acked_contiguous`)
    /// after an individual backfill write timeout so the frame is cleanly retried on a fresh stream.
    pub fn rewind_backfill_cursor(&self, epoch: u64, frame_id: u32) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(sp) = guard.get_mut(&epoch) {
            sp.next_backfill_id = sp.next_backfill_id.min(frame_id).max(sp.acked_contiguous);
        }
    }

    /// Rewinds the backfill send cursor of incomplete epochs back to `acked_contiguous`
    /// (called on connection replacement / MBB reconnect so unacked gaps retransmit cleanly).
    pub fn reset_backfill_cursors_to_ack(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        for sp in guard.values_mut() {
            sp.next_backfill_id = sp.acked_contiguous;
        }
    }

    pub fn read_frame(&self, epoch: u64, frame_id: u32) -> Result<Option<SpooledFrame>, String> {
        let plan = {
            let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.get(&epoch).and_then(|sp| sp.plan_read(frame_id))
        };
        match plan {
            Some(p) => Ok(Some(execute_read_plan(p)?)),
            None => Ok(None),
        }
    }

    pub fn unacked_frames(&self) -> u32 {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.values().map(EpochSpool::unacked_count).sum()
    }

    pub fn hot_ram_bytes(&self) -> u64 {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.values().map(|s| s.hot_tail_bytes as u64).sum()
    }

    pub fn summaries(&self) -> Vec<EpochSpoolSummary> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<_> = guard.values().map(EpochSpool::summary).collect();
        out.sort_by_key(|s| s.epoch);
        out
    }

    pub fn sealed_pending_stops(&self) -> Vec<(u64, u32, TrackStopReason)> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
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

    pub fn spool_file_exists(&self, epoch: u64) -> bool {
        let prefix = format!("epoch_{epoch}_");
        let Ok(entries) = std::fs::read_dir(&self.spool_dir) else {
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
            read_exact_at(&file, entry.file_offset, &mut buf)?;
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

#[cfg(windows)]
fn write_all_at_io(file: &File, mut offset: u64, mut buf: &[u8]) -> io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !buf.is_empty() {
        let n = file.seek_write(buf, offset)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                format!("short write writing spool at {offset}"),
            ));
        }
        offset += n as u64;
        buf = &buf[n..];
    }
    Ok(())
}

#[cfg(unix)]
fn write_all_at_io(file: &File, mut offset: u64, mut buf: &[u8]) -> io::Result<()> {
    use std::os::unix::fs::FileExt;
    while !buf.is_empty() {
        let n = file.write_at(buf, offset)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                format!("short write writing spool at {offset}"),
            ));
        }
        offset += n as u64;
        buf = &buf[n..];
    }
    Ok(())
}

#[cfg(windows)]
fn read_exact_at(file: &File, mut offset: u64, mut buf: &mut [u8]) -> Result<(), String> {
    use std::os::windows::fs::FileExt;
    while !buf.is_empty() {
        let n = file
            .seek_read(buf, offset)
            .map_err(|e| format!("spool seek_read at {offset}: {e}"))?;
        if n == 0 {
            return Err(format!("unexpected EOF reading spool at {offset}"));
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
            .map_err(|e| format!("spool read_at at {offset}: {e}"))?;
        if n == 0 {
            return Err(format!("unexpected EOF reading spool at {offset}"));
        }
        offset += n as u64;
        buf = &mut buf[n..];
    }
    Ok(())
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
                false,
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
        assert_eq!(spool.unacked_frames(), 32);

        // Halve budget under memory pressure cleanly.
        spool.set_memory_pressure(true);
        assert!(spool.hot_ram_bytes() <= 1 << 20);

        // Frame 0 evicted from hot tail -> read from epoch_7.bin seamlessly.
        let f0 = spool.read_frame(7, 0).expect("read 0").expect("present");
        assert_eq!(f0.annexb.len(), 128 * 1024);
        assert_eq!(f0.annexb[0], 0);

        // Frame 31 hits hot tail.
        let f31 = spool.read_frame(7, 31).expect("read 31").expect("present");
        assert_eq!(f31.annexb[0], 31);

        // Watermark complete deletes epoch_7.bin.
        assert!(spool.update_watermark(7, 32, true));
        assert!(!spool.spool_file_exists(7));
        assert_eq!(spool.unacked_frames(), 0);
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
            let guard = spool.inner.lock().unwrap();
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
}
