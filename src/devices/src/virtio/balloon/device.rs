use std::collections::BTreeSet;
use std::mem::{offset_of, size_of};
use std::sync::{Arc, Mutex};

use utils::eventfd::EventFd;
use vm_memory::{
    Address, ByteValued, Bytes, GuestAddress, GuestMemoryBackend, GuestMemoryMmap,
    GuestMemoryRegion,
};

use super::super::{
    ActivateError, ActivateResult, BalloonError, DescriptorChain, DeviceQueue, DeviceState,
    QueueConfig, VirtioDevice,
};
use super::{FreePageReclaim, defs, defs::uapi};
use crate::virtio::InterruptTransport;

// Inflate queue.
pub(crate) const IFQ_INDEX: usize = 0;
// Deflate queue.
pub(crate) const DFQ_INDEX: usize = 1;
// Stats queue.
pub(crate) const STQ_INDEX: usize = 2;
// Page-hinting queue.
pub(crate) const PHQ_INDEX: usize = 3;
// Free page reporting queue.
pub(crate) const FRQ_INDEX: usize = 4;

/// Virtio balloon page size in bytes (spec: PFNs and config counts always use 4 KiB units).
pub(super) const BALLOON_PAGE_SIZE: u64 = 4096;

/// Upper bound on the number of PFNs accepted from one descriptor chain. This covers the largest
/// target we accept (256 MiB = 65536 pages) while bounding host memory used to read a chain.
pub(super) const MAX_PFNS_PER_CHAIN: usize = 65536;

// Supported features.
pub(crate) const AVAIL_FEATURES: u64 = (1 << uapi::VIRTIO_F_VERSION_1 as u64)
    | (1 << uapi::VIRTIO_BALLOON_F_MUST_TELL_HOST as u64)
    | (1 << uapi::VIRTIO_BALLOON_F_STATS_VQ as u64)
    | (1 << uapi::VIRTIO_BALLOON_F_DEFLATE_ON_OOM as u64)
    | (1 << uapi::VIRTIO_BALLOON_F_FREE_PAGE_HINT as u64)
    | (1 << uapi::VIRTIO_BALLOON_F_REPORTING as u64);

const CONFIG_ACTUAL_OFFSET: u64 = offset_of!(VirtioBalloonConfig, actual) as u64;

/// Features the guest must have negotiated before the device accepts a nonzero target.
/// Inflation discards guest pages, so the guest must promise to wait for host acknowledgement
/// (`MUST_TELL_HOST`), keep its OOM deflation fallback (`DEFLATE_ON_OOM`), and keep free-page
/// reporting negotiated and available while the balloon is used.
const REQUIRED_INFLATION_FEATURES: u64 = (1 << uapi::VIRTIO_BALLOON_F_MUST_TELL_HOST as u64)
    | (1 << uapi::VIRTIO_BALLOON_F_DEFLATE_ON_OOM as u64)
    | (1 << uapi::VIRTIO_BALLOON_F_REPORTING as u64);

#[derive(Copy, Clone, Debug, Default)]
#[repr(C, packed)]
pub struct VirtioBalloonConfig {
    /* Number of pages host wants Guest to give up. */
    num_pages: u32,
    /* Number of pages we've actually got in balloon. */
    actual: u32,
    /* Free page report command id, readonly by guest */
    free_page_report_cmd_id: u32,
    /* Stores PAGE_POISON if page poisoning is in use */
    poison_val: u32,
}

// Safe because it only has data and has no implicit padding.
unsafe impl ByteValued for VirtioBalloonConfig {}

/// How a guest RAM region is backed, which decides how the balloon returns its pages to the
/// host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuestRamBacking {
    /// Private anonymous RAM. Discarding uses `MADV_DONTNEED`.
    PrivateAnonymous,
    /// A shared memfd created by the VMM for vhost-user or zero-copy shared memory.
    /// Discarding uses `MADV_REMOVE` so the pages leave the shmem page cache too.
    SharedMemfd,
}

/// A guest DMA/RAM region as resolved by the VMM.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuestRamRegion {
    pub guest_addr: u64,
    pub size: u64,
    pub backing: GuestRamBacking,
}

/// A guest-address range excluded from balloon inflation (device window, firmware, low memory,
/// or another reservation).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuestMemoryRange {
    pub guest_addr: u64,
    pub size: u64,
}

/// The actual guest memory layout used to decide balloon eligibility.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BalloonMemoryLayout {
    pub page_size: u64,
    pub ram_regions: Vec<GuestRamRegion>,
    pub device_windows: Vec<GuestMemoryRange>,
    pub reserved_ranges: Vec<GuestMemoryRange>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct EligibleRange {
    start: u64,
    end: u64,
}

fn range_eligible(eligible_ranges: &[EligibleRange], guest_addr: u64, len: u64) -> bool {
    let Some(end) = guest_addr.checked_add(len) else {
        return false;
    };
    eligible_ranges
        .iter()
        .any(|range| guest_addr >= range.start && end <= range.end)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BalloonCounters {
    pub inflate_completed: u64,
    pub deflate_completed: u64,
    pub migration_pages: u64,
    pub discard_failures: u64,
    pub protocol_errors: u64,
}

/// Snapshot of the balloon's control and accounting state.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BalloonStatus {
    pub target_pages: u32,
    pub actual_pages: u32,
    pub outstanding_pages: u64,
    pub acked_features: u64,
    pub generation: u64,
    pub config_generation: u32,
    /// True while the device is activated and owns its queues.
    pub active: bool,
    pub eligible: bool,
    pub eligible_bytes: u64,
    pub error: Option<String>,
    pub inflate_completed: u64,
    pub deflate_completed: u64,
    pub migration_pages: u64,
    pub discard_failures: u64,
    pub protocol_errors: u64,
}

#[derive(Clone)]
pub struct BalloonControl {
    inner: Arc<Mutex<Balloon>>,
}

impl BalloonControl {
    pub fn new(inner: Arc<Mutex<Balloon>>) -> Self {
        Self { inner }
    }

    /// Submit an absolute target in 4 KiB pages. The device event loop applies it and signals
    /// a config change. Zero is always accepted as a clear; nonzero targets are refused unless
    /// the device is activated with active inflate/deflate queues, the guest negotiated
    /// `MUST_TELL_HOST`, `DEFLATE_ON_OOM` and free-page reporting, the layout is positively
    /// eligible, and the target is bounded by eligible RAM.
    pub fn set_target_pages(&self, pages: u32) -> Result<(), String> {
        let mut balloon = self
            .inner
            .lock()
            .map_err(|_| "balloon device state is poisoned".to_string())?;
        balloon.request_target(pages)
    }

    pub fn status(&self) -> Result<BalloonStatus, String> {
        let balloon = self
            .inner
            .lock()
            .map_err(|_| "balloon device state is poisoned".to_string())?;
        Ok(balloon.status())
    }

    /// Guest page frames returned by the most recent clear and acknowledged on
    /// the deflate queue. Migration exchanges and ambiguous transitions are
    /// excluded and reported separately. Test-only consumers use this to match
    /// one probe allocation against the final return set; production control
    /// never requests it.
    pub fn last_clear_return(&self) -> Result<(u64, bool, Vec<u32>), String> {
        let balloon = self
            .inner
            .lock()
            .map_err(|_| "balloon device state is poisoned".to_string())?;
        Ok((
            balloon.clear_return_epoch,
            balloon.last_clear_return_ambiguous,
            balloon.last_clear_returned.clone(),
        ))
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct PendingTarget {
    pages: u32,
    generation: u64,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum QueueKind {
    Inflate,
    Deflate,
}

impl QueueKind {
    fn name(self) -> &'static str {
        match self {
            QueueKind::Inflate => "inflate",
            QueueKind::Deflate => "deflate",
        }
    }
}

/// A range of a free page report that is within a single region of guest memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct FreeRange {
    pub(super) guest_addr: GuestAddress,
    /// Where the VMM maps the range.
    pub(super) host_addr: *mut u8,
    pub(super) len: usize,
    pub(super) backing: GuestRamBacking,
}

impl FreeRange {
    /// Returns the range of `len` bytes at `guest_addr`, if it's within a single region of
    /// `mem`.
    pub(super) fn new(mem: &GuestMemoryMmap, guest_addr: GuestAddress, len: usize) -> Option<Self> {
        let slice = mem.get_slice(guest_addr, len).ok()?;
        let region = mem.find_region(guest_addr)?;
        let backing = if region.file_offset().is_none() {
            GuestRamBacking::PrivateAnonymous
        } else {
            GuestRamBacking::SharedMemfd
        };
        Some(Self {
            guest_addr,
            host_addr: slice.ptr_guard_mut().as_ptr(),
            len,
            backing,
        })
    }

    pub(super) fn guest_end(&self) -> GuestAddress {
        GuestAddress(self.guest_addr.0 + self.len as u64)
    }
}

/// Merges the ranges of a report that are adjacent in the same region of guest memory, so that
/// each run of them is released with a single system call.
pub(super) fn coalesce(mem: &GuestMemoryMmap, mut ranges: Vec<FreeRange>) -> Vec<FreeRange> {
    // Linux fills a report from the free lists of its page allocator, which aren't sorted by
    // address.
    ranges.sort_unstable_by_key(|range| range.guest_addr);
    ranges.dedup_by(|next, prev| {
        if prev.guest_end() != next.guest_addr || prev.backing != next.backing {
            return false;
        }
        // Two regions can be adjacent in guest memory without being adjacent in the VMM's.
        let Some(merged) = FreeRange::new(mem, prev.guest_addr, prev.len + next.len) else {
            return false;
        };
        *prev = merged;
        true
    });
    ranges
}

pub struct Balloon {
    pub(crate) queues: Option<Vec<DeviceQueue>>,
    pub(crate) avail_features: u64,
    pub(crate) acked_features: u64,
    pub(crate) activate_evt: EventFd,
    pub(crate) control_evt: EventFd,
    pub(crate) device_state: DeviceState,
    config: VirtioBalloonConfig,
    pub(super) reclaim: FreePageReclaim,
    generation: u64,
    config_generation: u32,
    eligible_ranges: Vec<EligibleRange>,
    eligible: bool,
    eligible_bytes: u64,
    eligibility_error: Option<String>,
    refusal_error: Option<String>,
    operation_error: Option<String>,
    pending_target: Option<PendingTarget>,
    ballooned: BTreeSet<u32>,
    migration_credits: u64,
    last_clear_returned: Vec<u32>,
    last_clear_return_ambiguous: bool,
    migration_candidates: BTreeSet<u32>,
    clear_return_epoch: u64,
    counters: BalloonCounters,
}

impl Balloon {
    pub fn new() -> super::Result<Balloon> {
        let activate_evt =
            EventFd::new(utils::eventfd::EFD_NONBLOCK).map_err(BalloonError::EventFd)?;
        let control_evt =
            EventFd::new(utils::eventfd::EFD_NONBLOCK).map_err(BalloonError::EventFd)?;
        Ok(Balloon {
            queues: None,
            avail_features: AVAIL_FEATURES,
            acked_features: 0,
            activate_evt,
            control_evt,
            device_state: DeviceState::Inactive,
            config: VirtioBalloonConfig::default(),
            reclaim: Default::default(),
            generation: 0,
            config_generation: 0,
            eligible_ranges: Vec::new(),
            eligible: false,
            eligible_bytes: 0,
            eligibility_error: Some("balloon memory eligibility has not been determined".into()),
            refusal_error: None,
            operation_error: None,
            pending_target: None,
            ballooned: BTreeSet::new(),
            migration_credits: 0,
            last_clear_returned: Vec::new(),
            last_clear_return_ambiguous: false,
            migration_candidates: BTreeSet::new(),
            clear_return_epoch: 0,
            counters: BalloonCounters::default(),
        })
    }

    pub fn id(&self) -> &str {
        defs::BALLOON_DEV_ID
    }

    pub fn config_generation(&self) -> u32 {
        self.config_generation
    }

    pub fn target_pages(&self) -> u32 {
        self.config.num_pages
    }

    pub fn actual_pages(&self) -> u32 {
        self.config.actual
    }

    pub fn configure_memory_layout(&mut self, layout: BalloonMemoryLayout) {
        self.eligible_ranges.clear();
        self.eligible = false;
        self.eligible_bytes = 0;
        self.eligibility_error = None;
        self.refusal_error = None;
        self.operation_error = None;
        self.pending_target = None;

        if let Err(err) = self.try_configure_layout(layout) {
            self.eligible_ranges.clear();
            self.eligible_bytes = 0;
            self.eligibility_error = Some(err);
            if self.config.num_pages != 0 {
                self.config.num_pages = 0;
                self.config_generation = self.config_generation.wrapping_add(1);
            }
        }
    }

    fn try_configure_layout(&mut self, layout: BalloonMemoryLayout) -> Result<(), String> {
        if layout.page_size != BALLOON_PAGE_SIZE {
            return Err(format!(
                "guest page size {} is not 4096 bytes",
                layout.page_size
            ));
        }
        #[cfg(target_os = "linux")]
        {
            let host_page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
            if host_page_size != BALLOON_PAGE_SIZE as i64 {
                return Err(format!("host page size {host_page_size} is not 4096 bytes"));
            }
        }
        #[cfg(not(target_os = "linux"))]
        return Err("balloon inflation is only supported on Linux".into());
        if layout.ram_regions.is_empty() {
            return Err("no guest RAM regions were provided".into());
        }

        let mut regions = Vec::with_capacity(layout.ram_regions.len());
        for region in &layout.ram_regions {
            if region.size == 0 {
                return Err(format!(
                    "guest RAM region at 0x{:x} is empty or ambiguous",
                    region.guest_addr
                ));
            }
            if region.guest_addr % BALLOON_PAGE_SIZE != 0 || region.size % BALLOON_PAGE_SIZE != 0 {
                return Err(format!(
                    "guest RAM region 0x{:x}+0x{:x} is not 4096-byte aligned",
                    region.guest_addr, region.size
                ));
            }
            let end = region
                .guest_addr
                .checked_add(region.size)
                .ok_or_else(|| "guest RAM region overflows the address space".to_string())?;
            regions.push(EligibleRange {
                start: region.guest_addr,
                end,
            });
        }
        regions.sort_by_key(|range| range.start);
        for pair in regions.windows(2) {
            if pair[1].start < pair[0].end {
                return Err("guest RAM regions overlap or are ambiguous".into());
            }
        }

        let mut excluded = Vec::new();
        for range in &layout.reserved_ranges {
            if range.size == 0 {
                continue;
            }
            if range.guest_addr % BALLOON_PAGE_SIZE != 0 || range.size % BALLOON_PAGE_SIZE != 0 {
                return Err(format!(
                    "reserved range 0x{:x}+0x{:x} is not 4096-byte aligned",
                    range.guest_addr, range.size
                ));
            }
            let end = range
                .guest_addr
                .checked_add(range.size)
                .ok_or_else(|| "reserved range overflows the address space".to_string())?;
            excluded.push(EligibleRange {
                start: range.guest_addr,
                end,
            });
        }
        for range in &layout.device_windows {
            if range.size == 0 {
                continue;
            }
            if range.guest_addr % BALLOON_PAGE_SIZE != 0 || range.size % BALLOON_PAGE_SIZE != 0 {
                return Err(format!(
                    "device window 0x{:x}+0x{:x} is not 4096-byte aligned",
                    range.guest_addr, range.size
                ));
            }
            let end = range
                .guest_addr
                .checked_add(range.size)
                .ok_or_else(|| "device window overflows the address space".to_string())?;
            if !regions
                .iter()
                .any(|region| range.guest_addr >= region.start && end <= region.end)
            {
                return Err(format!(
                    "device window 0x{:x}+0x{:x} is not inside guest RAM",
                    range.guest_addr, range.size
                ));
            }
            excluded.push(EligibleRange {
                start: range.guest_addr,
                end,
            });
        }
        excluded.sort_by_key(|range| range.start);

        let mut eligible_ranges = Vec::new();
        let mut total = 0u64;
        for region in &regions {
            let mut cursor = region.start;
            for res in &excluded {
                if res.end <= cursor || res.start >= region.end {
                    continue;
                }
                if res.start > cursor {
                    let end = res.start.min(region.end);
                    if end > cursor {
                        eligible_ranges.push(EligibleRange { start: cursor, end });
                        total = total
                            .checked_add(end - cursor)
                            .ok_or_else(|| "eligible RAM size overflows".to_string())?;
                    }
                }
                cursor = cursor.max(res.end);
                if cursor >= region.end {
                    break;
                }
            }
            if cursor < region.end {
                eligible_ranges.push(EligibleRange {
                    start: cursor,
                    end: region.end,
                });
                total = total
                    .checked_add(region.end - cursor)
                    .ok_or_else(|| "eligible RAM size overflows".to_string())?;
            }
        }
        if total == 0 {
            return Err("no eligible guest RAM remains".into());
        }

        self.eligible_ranges = eligible_ranges;
        self.eligible_bytes = total;
        self.eligible = true;
        Ok(())
    }

    fn max_target_pages(&self) -> u32 {
        let pages = self.eligible_bytes / BALLOON_PAGE_SIZE;
        pages.min(u64::from(u32::MAX)) as u32
    }

    pub fn status(&self) -> BalloonStatus {
        BalloonStatus {
            target_pages: self.config.num_pages,
            actual_pages: self.config.actual,
            outstanding_pages: self.ballooned.len() as u64,
            acked_features: self.acked_features,
            generation: self.generation,
            config_generation: self.config_generation,
            active: self.inflation_queues_active(),
            eligible: self.eligible,
            eligible_bytes: self.eligible_bytes,
            error: self
                .eligibility_error
                .clone()
                .or_else(|| self.refusal_error.clone())
                .or_else(|| self.operation_error.clone()),
            inflate_completed: self.counters.inflate_completed,
            deflate_completed: self.counters.deflate_completed,
            migration_pages: self.counters.migration_pages,
            discard_failures: self.counters.discard_failures,
            protocol_errors: self.counters.protocol_errors,
        }
    }

    fn inflation_queues_active(&self) -> bool {
        let DeviceState::Activated(mem, _) = &self.device_state else {
            return false;
        };
        let Some(queues) = self.queues.as_ref() else {
            return false;
        };
        queues.len() == defs::NUM_QUEUES
            && [IFQ_INDEX, DFQ_INDEX]
                .into_iter()
                .all(|idx| queues[idx].queue.ready && queues[idx].queue.is_valid(mem))
    }

    fn readiness_error(&self) -> Option<String> {
        let DeviceState::Activated(mem, _) = &self.device_state else {
            return Some("balloon device is not activated".to_string());
        };
        let Some(queues) = self.queues.as_ref() else {
            return Some("balloon queues are not active".to_string());
        };
        if queues.len() != defs::NUM_QUEUES {
            return Some(format!(
                "balloon expected {} active queues, found {}",
                defs::NUM_QUEUES,
                queues.len()
            ));
        }
        for (idx, name) in [(IFQ_INDEX, "inflate"), (DFQ_INDEX, "deflate")] {
            let queue = &queues[idx].queue;
            if !queue.ready || !queue.is_valid(mem) {
                return Some(format!("balloon {name} queue is not active"));
            }
        }
        let missing = REQUIRED_INFLATION_FEATURES & !self.acked_features;
        if missing != 0 {
            return Some(format!(
                "required balloon features are not negotiated (missing bits 0x{missing:x})"
            ));
        }
        None
    }

    fn validate_target(&self, pages: u32) -> Result<(), String> {
        if pages == 0 {
            return Ok(());
        }
        if let Some(msg) = self.readiness_error() {
            return Err(msg);
        }
        if !self.eligible {
            return Err(self
                .eligibility_error
                .clone()
                .unwrap_or_else(|| "balloon inflation is not eligible".to_string()));
        }
        let max = self.max_target_pages();
        if pages > max {
            return Err(format!(
                "target {pages} pages exceeds the maximum eligible RAM of {max} pages"
            ));
        }
        Ok(())
    }

    fn request_target(&mut self, pages: u32) -> Result<(), String> {
        if let Err(msg) = self.validate_target(pages) {
            self.refusal_error = Some(msg.clone());
            return Err(msg);
        }

        self.refusal_error = None;
        let previous = self.pending_target;
        self.pending_target = Some(PendingTarget {
            pages,
            generation: self.generation,
        });
        match self.control_evt.write(1) {
            Ok(_) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => Ok(()),
            Err(e) => {
                self.pending_target = previous;
                let msg = format!("failed to wake balloon control event: {e}");
                self.operation_error = Some(msg.clone());
                Err(msg)
            }
        }
    }

    pub(crate) fn apply_pending_target(&mut self) {
        let Some(pending) = self.pending_target.take() else {
            return;
        };
        if pending.generation != self.generation {
            return;
        }
        if pending.pages != 0 {
            if let Err(msg) = self.validate_target(pending.pages) {
                self.refusal_error = Some(msg);
                return;
            }
        }
        if self.config.num_pages != pending.pages {
            let was_nonzero = self.config.num_pages != 0;
            self.config.num_pages = pending.pages;
            self.config_generation = self.config_generation.wrapping_add(1);
            self.migration_credits = 0;
            if pending.pages == 0 && was_nonzero {
                self.last_clear_returned.clear();
                self.last_clear_return_ambiguous = false;
                self.clear_return_epoch = self.clear_return_epoch.wrapping_add(1);
            } else if pending.pages != 0 {
                self.last_clear_returned.clear();
                self.last_clear_return_ambiguous = false;
                self.migration_candidates.clear();
            }
            if let DeviceState::Activated(_, interrupt) = &self.device_state {
                interrupt.signal_config_change();
            }
        }
    }

    pub fn process_frq(&mut self) -> bool {
        debug!("balloon: process_frq()");
        let mem = match self.device_state {
            DeviceState::Activated(ref mem, _) => mem,
            // This should never happen, it's been already validated in the event handler.
            DeviceState::Inactive => unreachable!(),
        };

        let queues = self
            .queues
            .as_mut()
            .expect("queues should exist when activated");

        // Reports stay in the queue while too many are still being reclaimed.
        if !self.reclaim.can_take_report() {
            return false;
        }

        let mut have_used = false;
        while let Some(head) = queues[FRQ_INDEX].queue.pop(mem) {
            let index = head.index;
            let mut ranges = Vec::new();
            for desc in head.into_iter() {
                // The range comes from the guest. Releasing one that runs past the end of
                // a guest memory region would discard whatever the VMM has mapped after it.
                let Some(range) = FreeRange::new(mem, desc.addr, desc.len as usize) else {
                    warn!(
                        "balloon: ignoring free page report outside guest memory: guest_addr={:?} len={}",
                        desc.addr, desc.len
                    );
                    continue;
                };
                // When a layout was accepted, keep reports inside its eligible ranges so
                // device windows and reservations are never discarded. A refused layout keeps
                // the previous guest-memory-only reporting path.
                #[cfg(target_os = "linux")]
                if !self.eligible_ranges.is_empty()
                    && !range_eligible(&self.eligible_ranges, desc.addr.0, u64::from(desc.len))
                {
                    warn!(
                        "balloon: ignoring free page report outside eligible guest RAM: guest_addr={:?} len={}",
                        desc.addr, desc.len
                    );
                    continue;
                }
                debug!(
                    "balloon: should release guest_addr={:?} host_addr={:p} len={}",
                    range.guest_addr, range.host_addr, range.len
                );
                ranges.push(range);
            }

            if self.reclaim.release(mem, index, ranges) {
                if !self.reclaim.can_take_report() {
                    break;
                }
                continue;
            }

            have_used = true;
            if let Err(e) = queues[FRQ_INDEX].queue.add_used(mem, index, 0) {
                error!("failed to add used elements to the queue: {e:?}");
                self.operation_error = Some(format!(
                    "device error: failed to complete report queue entry: {e:?}"
                ));
                self.counters.protocol_errors = self.counters.protocol_errors.saturating_add(1);
            }
        }

        have_used
    }

    pub(crate) fn process_ifq(&mut self) -> bool {
        self.process_balloon_queue(IFQ_INDEX, QueueKind::Inflate)
    }

    pub(crate) fn process_dfq(&mut self) -> bool {
        self.process_balloon_queue(DFQ_INDEX, QueueKind::Deflate)
    }

    fn process_balloon_queue(&mut self, idx: usize, kind: QueueKind) -> bool {
        let mem = match &self.device_state {
            DeviceState::Activated(mem, _) => mem.clone(),
            DeviceState::Inactive => return false,
        };
        let Some(mut queues) = self.queues.take() else {
            return false;
        };

        let mut have_used = false;
        let mut completion_failed = false;
        {
            let queue = &mut queues[idx].queue;
            loop {
                let Some(head) = queue.pop(&mem) else {
                    break;
                };
                let head_index = head.index;
                self.process_balloon_chain(&mem, head, kind);
                match queue.add_used(&mem, head_index, 0) {
                    Ok(()) => have_used = true,
                    Err(e) => {
                        completion_failed = true;
                        let msg = format!(
                            "device error: failed to complete balloon {} descriptor {head_index}: {e:?}",
                            kind.name()
                        );
                        error!("balloon: {msg}");
                        self.counters.protocol_errors =
                            self.counters.protocol_errors.saturating_add(1);
                        self.operation_error = Some(msg);
                        break;
                    }
                }
            }
            if !completion_failed && queue.len(&mem) > 0 {
                let msg = format!(
                    "device error: balloon {} queue has an unusable available descriptor head",
                    kind.name()
                );
                error!("balloon: {msg}");
                self.counters.protocol_errors = self.counters.protocol_errors.saturating_add(1);
                self.operation_error = Some(msg);
            }
        }
        self.queues = Some(queues);
        have_used
    }

    fn process_balloon_chain(
        &mut self,
        mem: &GuestMemoryMmap,
        head: DescriptorChain<'_>,
        kind: QueueKind,
    ) {
        let pfns = match self.validate_balloon_chain(mem, head, kind) {
            Ok(pfns) => pfns,
            Err(msg) => {
                self.counters.protocol_errors = self.counters.protocol_errors.saturating_add(1);
                self.operation_error = Some(msg.clone());
                warn!("balloon: refusing {} chain: {msg}", kind.name());
                return;
            }
        };

        match kind {
            QueueKind::Inflate => {
                let mut ranges = Vec::with_capacity(pfns.len());
                for pfn in &pfns {
                    let Some(addr) = u64::from(*pfn)
                        .checked_mul(BALLOON_PAGE_SIZE)
                        .filter(|addr| addr.checked_add(BALLOON_PAGE_SIZE).is_some())
                    else {
                        let msg = format!("PFN {pfn} address arithmetic overflowed");
                        self.counters.protocol_errors =
                            self.counters.protocol_errors.saturating_add(1);
                        self.operation_error = Some(msg);
                        return;
                    };
                    let Some(range) =
                        FreeRange::new(mem, GuestAddress(addr), BALLOON_PAGE_SIZE as usize)
                    else {
                        let msg = format!("PFN {pfn} page is not mapped in guest memory");
                        self.counters.protocol_errors =
                            self.counters.protocol_errors.saturating_add(1);
                        self.operation_error = Some(msg);
                        return;
                    };
                    ranges.push(range);
                }

                let total = pfns.len() as u64;
                #[cfg(target_os = "linux")]
                let (failed_pages, discard_error) = self.reclaim.discard_validated(mem, ranges);
                #[cfg(not(target_os = "linux"))]
                let (failed_pages, discard_error): (u64, Option<String>) = {
                    let _ = ranges;
                    (0, None)
                };
                let failed = failed_pages.min(total);
                self.counters.discard_failures =
                    self.counters.discard_failures.saturating_add(failed);
                self.counters.inflate_completed = self
                    .counters
                    .inflate_completed
                    .saturating_add(total - failed);
                if let Some(err) = discard_error {
                    self.operation_error = Some(format!("discard failure: {err}"));
                }
                self.record_inflate_ownership(&pfns);
            }
            QueueKind::Deflate => {
                let during_clear = self.config.num_pages == 0;
                for pfn in &pfns {
                    if self.ballooned.remove(pfn) {
                        let was_candidate = self.migration_candidates.remove(pfn);
                        let credit_consumed = self.migration_credits > 0;
                        if credit_consumed {
                            self.migration_credits -= 1;
                            self.counters.migration_pages =
                                self.counters.migration_pages.saturating_add(1);
                        }
                        if during_clear && (credit_consumed || was_candidate) {
                            self.last_clear_return_ambiguous = true;
                        } else if during_clear {
                            self.last_clear_returned.push(*pfn);
                        }
                        self.counters.deflate_completed =
                            self.counters.deflate_completed.saturating_add(1);
                    }
                }
            }
        }
    }

    fn record_inflate_ownership(&mut self, pfns: &[u32]) {
        let target = self.config.num_pages as usize;
        for pfn in pfns {
            let before = self.ballooned.len();
            self.ballooned.insert(*pfn);
            // Linux exchanges a balloon page during migration by inflating the replacement
            // before deflating the old page. If the target was already met, the extra page is
            // tracked as a migration candidate and matched when a deflate releases a page.
            if self.config.num_pages > 0 && before > 0 && before >= target {
                self.migration_credits = self.migration_credits.saturating_add(1);
                self.migration_candidates.insert(*pfn);
            }
        }
    }

    fn validate_balloon_chain(
        &self,
        mem: &GuestMemoryMmap,
        head: DescriptorChain<'_>,
        kind: QueueKind,
    ) -> Result<Vec<u32>, String> {
        if !self.eligible {
            return Err(self
                .eligibility_error
                .clone()
                .unwrap_or_else(|| "balloon inflation is not eligible".to_string()));
        }

        let mut pfns = Vec::new();
        let mut seen = BTreeSet::new();
        for desc in head.into_iter() {
            if desc.is_write_only() {
                return Err(format!(
                    "balloon {} descriptor at 0x{:x} is write-only",
                    kind.name(),
                    desc.addr.raw_value()
                ));
            }
            let len = desc.len as usize;
            if len % 4 != 0 {
                return Err(format!(
                    "balloon {} descriptor length {len} is not a multiple of 4",
                    kind.name()
                ));
            }
            let count = len / 4;
            let total = pfns
                .len()
                .checked_add(count)
                .ok_or_else(|| "balloon PFN count overflowed".to_string())?;
            if total > MAX_PFNS_PER_CHAIN {
                return Err(format!(
                    "balloon {} chain has {total} PFNs, exceeding the limit of {MAX_PFNS_PER_CHAIN}",
                    kind.name()
                ));
            }
            let mut buffer = vec![0u8; len];
            if len > 0 {
                mem.read_slice(&mut buffer, desc.addr).map_err(|e| {
                    format!(
                        "failed to read balloon {} descriptor at 0x{:x}: {e:?}",
                        kind.name(),
                        desc.addr.raw_value()
                    )
                })?;
            }
            for chunk in buffer.chunks_exact(4) {
                let pfn = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                if !seen.insert(pfn) {
                    return Err(format!(
                        "duplicate PFN {pfn} in balloon {} chain",
                        kind.name()
                    ));
                }
                let addr = u64::from(pfn)
                    .checked_mul(BALLOON_PAGE_SIZE)
                    .ok_or_else(|| format!("PFN {pfn} address overflows"))?;
                if addr.checked_add(BALLOON_PAGE_SIZE).is_none() {
                    return Err(format!("PFN {pfn} page end overflows"));
                }
                if !range_eligible(&self.eligible_ranges, addr, BALLOON_PAGE_SIZE) {
                    return Err(format!(
                        "PFN {pfn} at guest address 0x{addr:x} is outside eligible guest RAM"
                    ));
                }
                if FreeRange::new(mem, GuestAddress(addr), BALLOON_PAGE_SIZE as usize).is_none() {
                    return Err(format!(
                        "PFN {pfn} at guest address 0x{addr:x} is not mapped in guest memory"
                    ));
                }
                match kind {
                    QueueKind::Inflate => {
                        if self.ballooned.contains(&pfn) {
                            return Err(format!(
                                "PFN {pfn} is already inflated (invalid ownership transition)"
                            ));
                        }
                    }
                    QueueKind::Deflate => {
                        if !self.ballooned.contains(&pfn) {
                            return Err(format!(
                                "PFN {pfn} is not inflated (invalid ownership transition)"
                            ));
                        }
                    }
                }
                pfns.push(pfn);
            }
        }
        Ok(pfns)
    }
}

impl VirtioDevice for Balloon {
    fn avail_features(&self) -> u64 {
        self.avail_features
    }

    fn acked_features(&self) -> u64 {
        self.acked_features
    }

    fn set_acked_features(&mut self, acked_features: u64) {
        self.acked_features = acked_features
    }

    fn device_type(&self) -> u32 {
        uapi::VIRTIO_ID_BALLOON
    }

    fn device_name(&self) -> &str {
        "balloon"
    }

    fn queue_config(&self) -> &[QueueConfig] {
        &defs::QUEUE_CONFIG
    }

    fn config_len(&self) -> Option<u32> {
        Some(size_of::<VirtioBalloonConfig>() as u32)
    }

    fn read_config(&self, offset: u64, data: &mut [u8]) {
        let mut bytes = [0u8; size_of::<VirtioBalloonConfig>()];
        bytes[0..4].copy_from_slice(&self.config.num_pages.to_le_bytes());
        bytes[4..8].copy_from_slice(&self.config.actual.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.config.free_page_report_cmd_id.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.config.poison_val.to_le_bytes());
        let config_len = bytes.len() as u64;
        if offset >= config_len {
            error!("Failed to read config space");
            return;
        }
        let start = offset as usize;
        let count = data.len().min(bytes.len() - start);
        data[..count].copy_from_slice(&bytes[start..start + count]);
        if count < data.len() {
            data[count..].fill(0);
        }
    }

    fn write_config(&mut self, offset: u64, data: &[u8]) {
        if offset == CONFIG_ACTUAL_OFFSET && data.len() == 4 {
            let actual = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
            if self.config.actual != actual {
                self.config.actual = actual;
                self.config_generation = self.config_generation.wrapping_add(1);
            }
            return;
        }
        warn!(
            "balloon: rejecting guest config write (offset={offset:x}, len={:x})",
            data.len()
        );
        self.counters.protocol_errors = self.counters.protocol_errors.saturating_add(1);
        self.operation_error = Some(format!(
            "rejected guest config write at offset 0x{offset:x} with length {}",
            data.len()
        ));
    }

    fn activate(
        &mut self,
        mem: GuestMemoryMmap,
        interrupt: InterruptTransport,
        queues: Vec<DeviceQueue>,
    ) -> ActivateResult {
        if queues.len() != defs::NUM_QUEUES {
            error!(
                "Cannot perform activate. Expected {} queue(s), got {}",
                defs::NUM_QUEUES,
                queues.len()
            );
            return Err(ActivateError::BadActivate);
        }

        if self.activate_evt.write(1).is_err() {
            error!("Cannot write to activate_evt",);
            return Err(ActivateError::BadActivate);
        }

        self.queues = Some(queues);
        self.device_state = DeviceState::Activated(mem, interrupt);

        Ok(())
    }

    fn is_activated(&self) -> bool {
        self.device_state.is_activated()
    }

    fn reset(&mut self) -> bool {
        #[cfg(target_os = "macos")]
        self.reclaim.reset();

        if let Some(queues) = self.queues.take() {
            for queue in queues {
                while queue.event.read().is_ok() {}
            }
        }
        while self.activate_evt.read().is_ok() {}
        while self.control_evt.read().is_ok() {}
        self.acked_features = 0;
        self.device_state = DeviceState::Inactive;
        self.generation = self.generation.wrapping_add(1);
        self.config_generation = self.config_generation.wrapping_add(1);
        self.config = VirtioBalloonConfig::default();
        self.pending_target = None;
        self.ballooned.clear();
        self.migration_credits = 0;
        self.migration_candidates.clear();
        self.last_clear_returned.clear();
        self.last_clear_return_ambiguous = false;
        self.clear_return_epoch = self.clear_return_epoch.wrapping_add(1);
        self.counters = BalloonCounters::default();
        self.refusal_error = None;
        self.operation_error = None;
        true
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use polly::event_manager::EventManager;
    use utils::eventfd::{EFD_NONBLOCK, EventFd};
    use vm_memory::GuestAddress;

    use super::super::test_util::{QueueDevice, TestDevice, UsedQueueSignal, layout_all};
    use super::*;
    use crate::virtio::device::{InterruptHandler, InterruptType};
    use crate::virtio::queue::tests::VirtQueue;
    use crate::virtio::queue::{VIRTQ_DESC_F_NEXT, VIRTQ_DESC_F_WRITE};

    const MIB: u64 = 1 << 20;
    const PAGE: u64 = 4096;
    const TEST_IFQ_ADDR: u64 = 6 * MIB;
    const TEST_DFQ_ADDR: u64 = 7 * MIB;
    const PFN_LIST_ADDR: u64 = 0x10000;

    struct TestInterrupt;

    impl InterruptHandler for TestInterrupt {
        fn try_signal(&self, _interrupt: InterruptType) -> Result<(), crate::Error> {
            Ok(())
        }
    }

    fn queue_events() -> Vec<Arc<EventFd>> {
        (0..defs::NUM_QUEUES)
            .map(|_| Arc::new(EventFd::new(EFD_NONBLOCK).unwrap()))
            .collect()
    }

    fn ready_device_queues(mem: &GuestMemoryMmap, events: &[Arc<EventFd>]) -> Vec<DeviceQueue> {
        events
            .iter()
            .enumerate()
            .map(|(i, event)| {
                let start = GuestAddress(0x10000 + i as u64 * 0x1000);
                let queue = VirtQueue::new(start, mem, 16).create_queue();
                DeviceQueue::new(queue, event.clone())
            })
            .collect()
    }

    fn activate(balloon: &mut Balloon, events: &[Arc<EventFd>]) {
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 1 << 20)]).unwrap();
        let queues = ready_device_queues(&mem, events);
        let interrupt = InterruptTransport::from_handler(Arc::new(TestInterrupt));
        balloon.activate(mem, interrupt, queues).unwrap();
    }

    fn ack_inflation_features(balloon: &mut Balloon) {
        let bits = (1 << uapi::VIRTIO_BALLOON_F_MUST_TELL_HOST)
            | (1 << uapi::VIRTIO_BALLOON_F_DEFLATE_ON_OOM)
            | (1 << uapi::VIRTIO_BALLOON_F_REPORTING);
        balloon.ack_features_by_page(0, bits);
    }

    fn process_event(manager: &mut EventManager) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while manager.run_with_timeout(100).unwrap() == 0 {
            assert!(Instant::now() < deadline, "balloon event was not processed");
        }
    }

    fn new_queue_device<'a>(mem: &'a GuestMemoryMmap) -> QueueDevice<'a> {
        let dev = QueueDevice::new(
            mem,
            GuestAddress(TEST_IFQ_ADDR),
            GuestAddress(TEST_DFQ_ADDR),
        );
        dev.with_balloon(|balloon| {
            balloon.configure_memory_layout(layout_all(mem));
            ack_inflation_features(balloon);
        });
        dev
    }

    fn write_pattern(mem: &GuestMemoryMmap, pfn: u32, byte: u8) {
        mem.write_slice(
            &vec![byte; PAGE as usize],
            GuestAddress(u64::from(pfn) * PAGE),
        )
        .unwrap();
    }

    fn page_contents(mem: &GuestMemoryMmap, pfn: u32) -> Vec<u8> {
        let mut bytes = vec![0u8; PAGE as usize];
        mem.read_slice(&mut bytes, GuestAddress(u64::from(pfn) * PAGE))
            .unwrap();
        bytes
    }

    fn write_pfn_list(mem: &GuestMemoryMmap, addr: u64, pfns: &[u32]) -> u32 {
        let mut bytes = Vec::with_capacity(pfns.len() * 4);
        for pfn in pfns {
            bytes.extend_from_slice(&pfn.to_le_bytes());
        }
        mem.write_slice(&bytes, GuestAddress(addr)).unwrap();
        bytes.len() as u32
    }

    fn submit_ifq_pfns(dev: &mut QueueDevice<'_>, mem: &GuestMemoryMmap, pfns: &[u32]) {
        let len = write_pfn_list(mem, PFN_LIST_ADDR, pfns);
        let head = dev.used_ifq();
        dev.ifq.dtable[usize::from(head)].set(PFN_LIST_ADDR, len, 0, 0);
        dev.offer_ifq(head);
        dev.notify_ifq();
    }

    fn submit_dfq_pfns(dev: &mut QueueDevice<'_>, mem: &GuestMemoryMmap, pfns: &[u32]) {
        let len = write_pfn_list(mem, PFN_LIST_ADDR, pfns);
        let head = dev.used_dfq();
        dev.dfq.dtable[usize::from(head)].set(PFN_LIST_ADDR, len, 0, 0);
        dev.offer_dfq(head);
        dev.notify_dfq();
    }

    #[test]
    fn test_reset_drains_queue_notifications_and_allows_reactivation() {
        let balloon = Arc::new(Mutex::new(Balloon::new().unwrap()));
        let mut manager = EventManager::new().unwrap();
        manager.add_subscriber(balloon.clone()).unwrap();
        let events = queue_events();
        activate(&mut balloon.lock().unwrap(), &events);
        process_event(&mut manager);

        for event in &events {
            event.write(1).unwrap();
            event.write(1).unwrap();
        }
        assert!(balloon.lock().unwrap().reset());
        assert!(!balloon.lock().unwrap().is_activated());
        assert!(balloon.lock().unwrap().queues.is_none());
        assert_eq!(manager.run_with_timeout(0).unwrap(), 0);

        activate(&mut balloon.lock().unwrap(), &events);
        assert_eq!(manager.run_with_timeout(0).unwrap(), 0);
        events[STQ_INDEX].write(1).unwrap();
        process_event(&mut manager);
        assert_eq!(manager.run_with_timeout(0).unwrap(), 0);
    }

    #[test]
    fn test_reset_before_activation_event_drains_notifications() {
        let balloon = Arc::new(Mutex::new(Balloon::new().unwrap()));
        let mut manager = EventManager::new().unwrap();
        manager.add_subscriber(balloon.clone()).unwrap();
        let events = queue_events();
        activate(&mut balloon.lock().unwrap(), &events);
        events[FRQ_INDEX].write(1).unwrap();
        assert!(balloon.lock().unwrap().reset());
        assert_eq!(manager.run_with_timeout(0).unwrap(), 0);
        assert!(balloon.lock().unwrap().reset());

        activate(&mut balloon.lock().unwrap(), &events);
        process_event(&mut manager);
        assert_eq!(manager.run_with_timeout(0).unwrap(), 0);
        events[STQ_INDEX].write(1).unwrap();
        process_event(&mut manager);
        assert_eq!(manager.run_with_timeout(0).unwrap(), 0);
    }

    #[test]
    fn test_reset_clears_negotiated_features() {
        let mut balloon = Balloon::new().unwrap();
        let version_1 = 1 << uapi::VIRTIO_F_VERSION_1;
        balloon.ack_features_by_page(0, 1 << uapi::VIRTIO_BALLOON_F_REPORTING);
        balloon.ack_features_by_page(1, 1);
        activate(&mut balloon, &queue_events());

        assert!(balloon.reset());
        assert_eq!(balloon.acked_features(), 0);
        balloon.ack_features_by_page(0, 0);
        balloon.ack_features_by_page(1, 1);
        assert_eq!(balloon.acked_features(), version_1);
    }

    #[test]
    fn test_balloon_features_include_must_tell_host_deflate_on_oom_and_reporting() {
        let mut balloon = Balloon::new().unwrap();
        let avail = balloon.avail_features();
        for bit in [
            uapi::VIRTIO_BALLOON_F_MUST_TELL_HOST,
            uapi::VIRTIO_BALLOON_F_DEFLATE_ON_OOM,
            uapi::VIRTIO_BALLOON_F_REPORTING,
            uapi::VIRTIO_BALLOON_F_STATS_VQ,
            uapi::VIRTIO_BALLOON_F_FREE_PAGE_HINT,
        ] {
            assert_ne!(avail & (1 << bit), 0, "feature bit {bit} is offered");
        }
        let bits = (1 << uapi::VIRTIO_BALLOON_F_MUST_TELL_HOST)
            | (1 << uapi::VIRTIO_BALLOON_F_DEFLATE_ON_OOM)
            | (1 << uapi::VIRTIO_BALLOON_F_REPORTING);
        balloon.ack_features_by_page(0, bits);
        assert_eq!(balloon.acked_features() & u64::from(bits), u64::from(bits));
        activate(&mut balloon, &queue_events());
        assert!(balloon.reset());
        assert_eq!(balloon.acked_features(), 0);
        assert_eq!(balloon.avail_features(), avail);
    }

    #[test]
    fn test_config_write_accepts_only_le32_actual_at_actual_offset() {
        let mut balloon = Balloon::new().unwrap();
        let gen0 = balloon.config_generation();
        balloon.write_config(0, &7u32.to_le_bytes());
        balloon.write_config(0, &[1, 2, 3, 4, 5, 6, 7, 8]);
        balloon.write_config(8, &9u32.to_le_bytes());
        balloon.write_config(CONFIG_ACTUAL_OFFSET, &[0x34, 0x12]);
        assert_eq!(balloon.target_pages(), 0);
        assert_eq!(balloon.actual_pages(), 0);
        assert_eq!(balloon.config_generation(), gen0);
        assert_eq!(balloon.status().protocol_errors, 4);
        assert!(balloon.status().error.is_some());

        balloon.write_config(CONFIG_ACTUAL_OFFSET, &0x1234_5678u32.to_le_bytes());
        assert_eq!(balloon.actual_pages(), 0x1234_5678);
        assert_ne!(balloon.config_generation(), gen0);
        let mut buf = [0u8; 4];
        balloon.read_config(CONFIG_ACTUAL_OFFSET, &mut buf);
        assert_eq!(u32::from_le_bytes(buf), 0x1234_5678);
        let mut target = [0u8; 4];
        balloon.read_config(0, &mut target);
        assert_eq!(u32::from_le_bytes(target), 0);
        // A read crossing the end of config space stops cleanly and leaves no stale bytes.
        balloon.write_config(CONFIG_ACTUAL_OFFSET, &0x1234_5678u32.to_le_bytes());
        let mut crossing = [0xffu8; 8];
        balloon.read_config(12, &mut crossing);
        assert_eq!(&crossing[..4], &[0, 0, 0, 0]);
        assert_eq!(&crossing[4..], &[0, 0, 0, 0]);
        // Beyond config space, the caller's buffer is left untouched.
        let mut beyond = [0xaau8; 4];
        balloon.read_config(16, &mut beyond);
        assert_eq!(beyond, [0xaa; 4]);
    }

    #[test]
    fn test_eligibility_control_bounds_and_exclusions() {
        let (balloon, control) = {
            let balloon = Arc::new(Mutex::new(Balloon::new().unwrap()));
            let control = BalloonControl::new(balloon.clone());
            (balloon, control)
        };
        control
            .set_target_pages(1)
            .expect_err("unactivated device is not ready for a target");
        balloon
            .lock()
            .unwrap()
            .configure_memory_layout(BalloonMemoryLayout {
                page_size: 4096,
                ram_regions: vec![GuestRamRegion {
                    guest_addr: 0,
                    size: 4 * MIB,
                    backing: GuestRamBacking::PrivateAnonymous,
                }],
                device_windows: Vec::new(),
                reserved_ranges: vec![GuestMemoryRange {
                    guest_addr: 0,
                    size: MIB,
                }],
            });
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), (4 * MIB) as usize)]).unwrap();
        let events = queue_events();
        {
            let mut locked = balloon.lock().unwrap();
            let queues = ready_device_queues(&mem, &events);
            let interrupt = InterruptTransport::from_handler(Arc::new(TestInterrupt));
            locked.activate(mem, interrupt, queues).unwrap();
        }
        let status = control.status().unwrap();
        assert!(status.eligible);
        assert!(status.active);
        assert_eq!(status.acked_features, 0);
        assert_eq!(status.eligible_bytes, 3 * MIB);
        assert_eq!(status.error, None);
        control
            .set_target_pages(1)
            .expect_err("negotiated features are required for nonzero targets");

        ack_inflation_features(&mut balloon.lock().unwrap());
        let max = (3 * MIB / PAGE) as u32;
        control
            .set_target_pages(max + 1)
            .expect_err("target must be bounded by eligible RAM");
        assert!(control.status().unwrap().error.is_some());
        let config_generation = balloon.lock().unwrap().config_generation();
        control.set_target_pages(max).unwrap();
        assert_eq!(control.status().unwrap().target_pages, 0);
        balloon.lock().unwrap().apply_pending_target();
        let status = control.status().unwrap();
        assert_eq!(status.target_pages, max);
        assert_eq!(status.error, None);
        assert_eq!(balloon.lock().unwrap().target_pages(), max);
        assert_ne!(
            balloon.lock().unwrap().config_generation(),
            config_generation
        );

        // Cloned controls share the same device.
        let cloned = control.clone();
        cloned.set_target_pages(0).unwrap();
        balloon.lock().unwrap().apply_pending_target();
        assert_eq!(control.status().unwrap().target_pages, 0);
    }

    #[test]
    fn test_target_requires_activation_and_negotiated_features() {
        let balloon = Arc::new(Mutex::new(Balloon::new().unwrap()));
        let control = BalloonControl::new(balloon.clone());
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), (8 * MIB) as usize)]).unwrap();
        balloon
            .lock()
            .unwrap()
            .configure_memory_layout(layout_all(&mem));
        let events = queue_events();

        // Inactive or unnegotiated devices refuse nonzero targets but accept a clear.
        control
            .set_target_pages(1)
            .expect_err("inactive device refuses targets");
        assert!(control.status().unwrap().error.is_some());
        control.set_target_pages(0).unwrap();
        balloon.lock().unwrap().apply_pending_target();
        let status = control.status().unwrap();
        assert!(!status.active);
        assert_eq!(status.target_pages, 0);
        assert_eq!(status.error, None);

        {
            let mut locked = balloon.lock().unwrap();
            let queues = ready_device_queues(&mem, &events);
            let interrupt = InterruptTransport::from_handler(Arc::new(TestInterrupt));
            locked.activate(mem.clone(), interrupt, queues).unwrap();
        }
        assert!(control.status().unwrap().active);
        control
            .set_target_pages(1)
            .expect_err("unnegotiated features refuse targets");

        // MUST_TELL_HOST and DEFLATE_ON_OOM alone are not enough: free-page reporting
        // must also remain negotiated.
        balloon.lock().unwrap().ack_features_by_page(
            0,
            (1 << uapi::VIRTIO_BALLOON_F_MUST_TELL_HOST)
                | (1 << uapi::VIRTIO_BALLOON_F_DEFLATE_ON_OOM),
        );
        control
            .set_target_pages(1)
            .expect_err("free-page reporting must be negotiated");
        assert_eq!(control.status().unwrap().target_pages, 0);

        ack_inflation_features(&mut balloon.lock().unwrap());
        control.set_target_pages(1).unwrap();
        balloon.lock().unwrap().apply_pending_target();
        assert_eq!(control.status().unwrap().target_pages, 1);

        // Reset clears activation and negotiation; a nonzero target is refused and a
        // clear still applies without replaying the old target.
        balloon.lock().unwrap().reset();
        let status = control.status().unwrap();
        assert!(!status.active);
        assert_eq!(status.acked_features, 0);
        assert_eq!(status.target_pages, 0);
        assert_eq!(status.generation, 1);
        control
            .set_target_pages(2)
            .expect_err("reset device refuses nonzero targets");
        control.set_target_pages(0).unwrap();
        balloon.lock().unwrap().apply_pending_target();
        let status = control.status().unwrap();
        assert_eq!(status.target_pages, 0);
        assert_eq!(status.generation, 1);
    }

    #[test]
    fn test_ineligible_layouts_refuse_targets_and_keep_reporting() {
        let cases = vec![
            (
                BalloonMemoryLayout {
                    page_size: 4096,
                    ram_regions: vec![GuestRamRegion {
                        guest_addr: 0,
                        size: MIB,
                        backing: GuestRamBacking::PrivateAnonymous,
                    }],
                    device_windows: vec![GuestMemoryRange {
                        guest_addr: 2 * MIB,
                        size: PAGE,
                    }],
                    ..Default::default()
                },
                "not inside guest RAM",
            ),
            (
                BalloonMemoryLayout {
                    page_size: 4096,
                    ram_regions: vec![GuestRamRegion {
                        guest_addr: 0,
                        size: 2 * MIB,
                        backing: GuestRamBacking::PrivateAnonymous,
                    }],
                    device_windows: vec![GuestMemoryRange {
                        guest_addr: MIB,
                        size: PAGE + 1,
                    }],
                    ..Default::default()
                },
                "not 4096-byte aligned",
            ),
            (
                BalloonMemoryLayout {
                    page_size: 4096,
                    ram_regions: vec![
                        GuestRamRegion {
                            guest_addr: 0,
                            size: 2 * MIB,
                            backing: GuestRamBacking::PrivateAnonymous,
                        },
                        GuestRamRegion {
                            guest_addr: MIB,
                            size: MIB,
                            backing: GuestRamBacking::PrivateAnonymous,
                        },
                    ],
                    ..Default::default()
                },
                "overlap",
            ),
            (
                BalloonMemoryLayout {
                    page_size: 4096,
                    ram_regions: vec![GuestRamRegion {
                        guest_addr: 0,
                        size: MIB,
                        backing: GuestRamBacking::PrivateAnonymous,
                    }],
                    reserved_ranges: vec![GuestMemoryRange {
                        guest_addr: 0,
                        size: MIB,
                    }],
                    ..Default::default()
                },
                "no eligible",
            ),
            (
                BalloonMemoryLayout {
                    page_size: 4096,
                    ram_regions: vec![GuestRamRegion {
                        guest_addr: u64::MAX & !(PAGE - 1),
                        size: 2 * PAGE,
                        backing: GuestRamBacking::PrivateAnonymous,
                    }],
                    ..Default::default()
                },
                "overflows",
            ),
            (
                BalloonMemoryLayout {
                    page_size: 65536,
                    ram_regions: vec![GuestRamRegion {
                        guest_addr: 0,
                        size: MIB,
                        backing: GuestRamBacking::PrivateAnonymous,
                    }],
                    ..Default::default()
                },
                "page size",
            ),
        ];
        for (layout, expected) in cases {
            let balloon = Arc::new(Mutex::new(Balloon::new().unwrap()));
            let control = BalloonControl::new(balloon.clone());
            balloon.lock().unwrap().configure_memory_layout(layout);
            let status = control.status().unwrap();
            assert!(!status.eligible);
            assert_eq!(status.eligible_bytes, 0);
            assert!(status.error.as_deref().unwrap().contains(expected));
            assert!(control.set_target_pages(1).is_err());
            // Zero is still accepted as a clear.
            control.set_target_pages(0).unwrap();
        }

        // Reporting still completes when the layout is ineligible.
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), (16 * MIB) as usize)]).unwrap();
        let mut dev = TestDevice::new(&mem);
        dev.balloon.configure_memory_layout(BalloonMemoryLayout {
            page_size: 65536,
            ram_regions: layout_all(&mem).ram_regions,
            ..Default::default()
        });
        dev.report(&[(4 * MIB, 0x1000)]);
        dev.notify();
        assert_eq!(dev.used(), 1);
        assert!(dev.signaled());
    }

    #[test]
    fn test_report_is_used_and_signaled() {
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), (16 * MIB) as usize)]).unwrap();
        let mut dev = TestDevice::new(&mem);
        dev.report(&[(4 * MIB, 2 * MIB as u32)]);
        dev.notify();

        assert_eq!(dev.used(), 1);
        assert_eq!(dev.frq.used.ring[0].get().id, 0);
        assert!(dev.signaled());
        assert_eq!(dev.pending(&mem), 0);
    }

    #[test]
    fn test_report_outside_guest_memory_is_still_used() {
        // A hole of 3 MiB between two regions.
        let mem = GuestMemoryMmap::from_ranges(&[
            (GuestAddress(0), MIB as usize),
            (GuestAddress(4 * MIB), MIB as usize),
        ])
        .unwrap();
        let mut dev = TestDevice::new(&mem);
        dev.report(&[
            // Past the end of a region, in the hole, from a hole into a region, and way out.
            (MIB - 0x1000, 0x2000),
            (2 * MIB, 0x1000),
            (4 * MIB - 0x1000, 0x2000),
            (u64::MAX - 0x1000, 0x2000),
        ]);
        dev.notify();

        assert_eq!(dev.used(), 1);
        assert!(dev.signaled());
        assert_eq!(dev.pending(&mem), 0);
    }

    fn ranges(mem: &GuestMemoryMmap, ranges: &[(u64, usize)]) -> Vec<FreeRange> {
        ranges
            .iter()
            .map(|&(addr, len)| FreeRange::new(mem, GuestAddress(addr), len).unwrap())
            .collect()
    }

    fn assert_coalesced(reported: &[(u64, usize)], expected: &[(u64, usize)]) {
        // Two regions that are adjacent in guest memory.
        let mem = GuestMemoryMmap::from_ranges(&[
            (GuestAddress(0), MIB as usize),
            (GuestAddress(MIB), MIB as usize),
        ])
        .unwrap();
        assert_eq!(
            coalesce(&mem, ranges(&mem, reported)),
            ranges(&mem, expected)
        );
    }

    #[test]
    fn test_release_discards_each_run_of_adjacent_ranges_once() {
        // Two regions that are adjacent in guest memory.
        let mem = GuestMemoryMmap::from_ranges(&[
            (GuestAddress(0), MIB as usize),
            (GuestAddress(MIB), MIB as usize),
        ])
        .unwrap();
        let reported = ranges(
            &mem,
            &[
                (0x4000, 0x1000),
                (MIB, 0x1000),
                (0x1000, 0x1000),
                (0x8000, 0x1000),
                (0x2000, 0x2000),
                (MIB - 0x1000, 0x1000),
            ],
        );

        let mut balloon = Balloon::new().unwrap();
        let mut discarded = Vec::new();
        let in_flight = balloon
            .reclaim
            .release_with(&mem, 0, reported, |range| discarded.push(*range));

        assert!(!in_flight);
        assert_eq!(
            discarded,
            ranges(
                &mem,
                &[
                    (0x1000, 0x4000),
                    (0x8000, 0x1000),
                    (MIB - 0x1000, 0x1000),
                    (MIB, 0x1000)
                ]
            )
        );
    }

    #[test]
    fn test_coalesce_adjacent_ranges() {
        assert_coalesced(
            &[(0x1000, 0x1000), (0x2000, 0x2000), (0x4000, 0x1000)],
            &[(0x1000, 0x4000)],
        );
    }

    #[test]
    fn test_coalesce_unsorted_ranges() {
        assert_coalesced(
            &[(0x4000, 0x1000), (0x1000, 0x1000), (0x2000, 0x2000)],
            &[(0x1000, 0x4000)],
        );
    }

    #[test]
    fn test_coalesce_keeps_ranges_with_gaps_apart() {
        assert_coalesced(
            &[
                (0x1000, 0x1000),
                (0x3000, 0x1000),
                (0x5000, 0x1000),
                (0x6000, 0x1000),
            ],
            &[(0x1000, 0x1000), (0x3000, 0x1000), (0x5000, 0x2000)],
        );
    }

    #[test]
    fn test_coalesce_keeps_overlapping_ranges_apart() {
        // Adding up their lengths would release memory that the guest didn't report.
        assert_coalesced(
            &[(0x1000, 0x2000), (0x2000, 0x2000), (0x2000, 0x2000)],
            &[(0x1000, 0x2000), (0x2000, 0x2000), (0x2000, 0x2000)],
        );
    }

    #[test]
    fn test_coalesce_keeps_regions_apart() {
        assert_coalesced(
            &[
                (MIB - 0x2000, 0x1000),
                (MIB - 0x1000, 0x1000),
                (MIB, 0x1000),
                (MIB + 0x1000, 0x1000),
            ],
            &[(MIB - 0x2000, 0x2000), (MIB, 0x2000)],
        );
    }

    #[test]
    fn test_coalesce_empty_report() {
        assert_coalesced(&[], &[]);
    }

    #[test]
    fn test_coalesce_single_range() {
        assert_coalesced(&[(0x1000, 0x1000)], &[(0x1000, 0x1000)]);
    }

    #[test]
    fn test_inflate_validates_whole_chain_and_discards_pages() {
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), (8 * MIB) as usize)]).unwrap();
        let mut dev = new_queue_device(&mem);
        write_pattern(&mem, 0x100, 0xaa);
        write_pattern(&mem, 0x101, 0xbb);
        write_pattern(&mem, 0x200, 0xcc);

        let len0 = write_pfn_list(&mem, PFN_LIST_ADDR, &[0x100]);
        let len1 = write_pfn_list(&mem, PFN_LIST_ADDR + 4, &[0x101]);
        // Two descriptors chained together, both device-readable.
        dev.ifq.dtable[0].set(PFN_LIST_ADDR, len0, VIRTQ_DESC_F_NEXT, 1);
        dev.ifq.dtable[1].set(PFN_LIST_ADDR + 4, len1, 0, 0);
        dev.offer_ifq(0);
        dev.notify_ifq();

        assert_eq!(dev.used_ifq(), 1);
        assert_eq!(dev.ifq.used.ring[0].get().id, 0);
        assert!(dev.signaled());
        assert!(page_contents(&mem, 0x100).iter().all(|&b| b == 0));
        assert!(page_contents(&mem, 0x101).iter().all(|&b| b == 0));
        assert!(page_contents(&mem, 0x200).iter().all(|&b| b == 0xcc));
        let status = dev.control().status().unwrap();
        assert_eq!(status.inflate_completed, 2);
        assert_eq!(status.outstanding_pages, 2);
        assert_eq!(status.protocol_errors, 0);
        assert_eq!(status.error, None);
        assert_eq!(dev.ifq.used.ring[0].get().len, 0);
    }

    #[test]
    fn test_inflate_chain_rejections_and_completion_once() {
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), (8 * MIB) as usize)]).unwrap();
        let mut dev = new_queue_device(&mem);
        write_pattern(&mem, 0x100, 0xaa);
        let page = 0x100u64 * PAGE;
        let data_len = write_pfn_list(&mem, PFN_LIST_ADDR, &[0x100]);

        // Write-only descriptor is rejected.
        dev.ifq.dtable[0].set(PFN_LIST_ADDR, data_len, VIRTQ_DESC_F_WRITE, 0);
        dev.offer_ifq(0);
        dev.notify_ifq();
        assert_eq!(dev.used_ifq(), 1);
        assert!(dev.signaled());
        assert!(page_contents(&mem, 0x100).iter().all(|&b| b == 0xaa));
        let status = dev.control().status().unwrap();
        assert_eq!(status.protocol_errors, 1);
        assert_eq!(status.inflate_completed, 0);
        assert_eq!(status.outstanding_pages, 0);

        // Length not a multiple of four is rejected.
        dev.ifq.dtable[1].set(PFN_LIST_ADDR, data_len + 1, 0, 0);
        dev.offer_ifq(1);
        dev.notify_ifq();
        assert_eq!(dev.used_ifq(), 2);
        assert_eq!(dev.control().status().unwrap().protocol_errors, 2);

        // A chain exceeding the bounded PFN count is rejected before reading.
        dev.ifq.dtable[2].set(PFN_LIST_ADDR, ((MAX_PFNS_PER_CHAIN + 1) * 4) as u32, 0, 0);
        dev.offer_ifq(2);
        dev.notify_ifq();
        assert_eq!(dev.used_ifq(), 3);
        assert_eq!(dev.control().status().unwrap().protocol_errors, 3);

        // Duplicate PFNs are rejected.
        let len = write_pfn_list(&mem, PFN_LIST_ADDR, &[0x100, 0x100]);
        dev.ifq.dtable[3].set(PFN_LIST_ADDR, len, 0, 0);
        dev.offer_ifq(3);
        dev.notify_ifq();
        assert_eq!(dev.used_ifq(), 4);
        assert_eq!(dev.control().status().unwrap().protocol_errors, 4);

        // A page outside eligible RAM is rejected without touching it.
        let len = write_pfn_list(&mem, PFN_LIST_ADDR, &[0x800]);
        dev.ifq.dtable[4].set(PFN_LIST_ADDR, len, 0, 0);
        dev.offer_ifq(4);
        dev.notify_ifq();
        assert_eq!(dev.used_ifq(), 5);
        assert_eq!(dev.control().status().unwrap().protocol_errors, 5);
        assert!(page_contents(&mem, 0x100).iter().all(|&b| b == 0xaa));

        // A valid chain works, and its whole page is exactly page 0x100.
        let len = write_pfn_list(&mem, PFN_LIST_ADDR, &[0x100]);
        dev.ifq.dtable[5].set(PFN_LIST_ADDR, len, 0, 0);
        dev.offer_ifq(5);
        dev.notify_ifq();
        assert_eq!(dev.used_ifq(), 6);
        assert!(page_contents(&mem, 0x100).iter().all(|&b| b == 0));
        let status = dev.control().status().unwrap();
        assert_eq!(status.inflate_completed, 1);
        assert_eq!(status.outstanding_pages, 1);

        // Re-inflating the same page is an invalid ownership transition and must not discard
        // any content written in between.
        mem.write_slice(&vec![0xee; PAGE as usize], GuestAddress(page))
            .unwrap();
        let len = write_pfn_list(&mem, PFN_LIST_ADDR, &[0x100]);
        dev.ifq.dtable[6].set(PFN_LIST_ADDR, len, 0, 0);
        dev.offer_ifq(6);
        dev.notify_ifq();
        assert_eq!(dev.used_ifq(), 7);
        assert!(page_contents(&mem, 0x100).iter().all(|&b| b == 0xee));
        let status = dev.control().status().unwrap();
        assert_eq!(status.inflate_completed, 1);
        assert_eq!(status.outstanding_pages, 1);
        assert_eq!(status.protocol_errors, 6);

        // Deflating a page that is not inflated is refused.
        let len = write_pfn_list(&mem, PFN_LIST_ADDR, &[0x200]);
        dev.dfq.dtable[0].set(PFN_LIST_ADDR, len, 0, 0);
        dev.offer_dfq(0);
        dev.notify_dfq();
        assert_eq!(dev.used_dfq(), 1);
        assert_eq!(dev.control().status().unwrap().protocol_errors, 7);

        // Deflating the inflated page releases ownership without discarding or restoring data.
        let len = write_pfn_list(&mem, PFN_LIST_ADDR, &[0x100]);
        dev.dfq.dtable[1].set(PFN_LIST_ADDR, len, 0, 0);
        dev.offer_dfq(1);
        dev.notify_dfq();
        assert_eq!(dev.used_dfq(), 2);
        assert!(page_contents(&mem, 0x100).iter().all(|&b| b == 0xee));
        let status = dev.control().status().unwrap();
        assert_eq!(status.deflate_completed, 1);
        assert_eq!(status.outstanding_pages, 0);
        assert_eq!(status.protocol_errors, 7);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_discard_failure_is_recorded_and_does_not_count_recovered() {
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), (8 * MIB) as usize)]).unwrap();
        let mut dev = new_queue_device(&mem);
        write_pattern(&mem, 0x100, 0xaa);
        write_pattern(&mem, 0x101, 0xbb);
        #[cfg(target_os = "linux")]
        dev.with_balloon(|balloon| {
            balloon.reclaim.fail_discard = true;
        });

        submit_ifq_pfns(&mut dev, &mem, &[0x100, 0x101]);
        assert_eq!(dev.used_ifq(), 1);
        assert!(dev.signaled());
        assert!(page_contents(&mem, 0x100).iter().all(|&b| b == 0xaa));
        assert!(page_contents(&mem, 0x101).iter().all(|&b| b == 0xbb));
        let status = dev.control().status().unwrap();
        assert_eq!(status.discard_failures, 2);
        assert_eq!(status.inflate_completed, 0);
        assert_eq!(status.outstanding_pages, 2);
        assert!(status.error.as_deref().unwrap().contains("MADV_DONTNEED"));

        // Deflate still releases ownership and never discards.
        mem.write_slice(&vec![0xcc; PAGE as usize], GuestAddress(0x100 * PAGE))
            .unwrap();
        submit_dfq_pfns(&mut dev, &mem, &[0x100, 0x101]);
        assert_eq!(dev.used_dfq(), 1);
        assert!(page_contents(&mem, 0x100).iter().all(|&b| b == 0xcc));
        let status = dev.control().status().unwrap();
        assert_eq!(status.deflate_completed, 2);
        assert_eq!(status.outstanding_pages, 0);
    }

    #[test]
    fn test_reserved_range_excludes_pages_before_discard() {
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), (8 * MIB) as usize)]).unwrap();
        let mut dev = QueueDevice::new(
            &mem,
            GuestAddress(TEST_IFQ_ADDR),
            GuestAddress(TEST_DFQ_ADDR),
        );
        dev.with_balloon(|balloon| {
            balloon.configure_memory_layout(BalloonMemoryLayout {
                page_size: 4096,
                ram_regions: vec![GuestRamRegion {
                    guest_addr: 0,
                    size: 8 * MIB,
                    backing: GuestRamBacking::PrivateAnonymous,
                }],
                device_windows: Vec::new(),
                reserved_ranges: vec![GuestMemoryRange {
                    guest_addr: 2 * MIB,
                    size: PAGE,
                }],
            });
        });
        write_pattern(&mem, 0x200, 0xdd);
        write_pattern(&mem, 0x201, 0xee);

        submit_ifq_pfns(&mut dev, &mem, &[0x200]);
        assert_eq!(dev.used_ifq(), 1);
        assert!(page_contents(&mem, 0x200).iter().all(|&b| b == 0xdd));
        let status = dev.control().status().unwrap();
        assert_eq!(status.inflate_completed, 0);
        assert_eq!(status.outstanding_pages, 0);
        assert_eq!(status.protocol_errors, 1);

        submit_ifq_pfns(&mut dev, &mem, &[0x201]);
        assert_eq!(dev.used_ifq(), 2);
        assert!(page_contents(&mem, 0x201).iter().all(|&b| b == 0));
        assert_eq!(dev.control().status().unwrap().inflate_completed, 1);
    }

    #[test]
    fn test_device_window_excludes_pages_from_inflation_and_reporting() {
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), (8 * MIB) as usize)]).unwrap();
        let layout = BalloonMemoryLayout {
            page_size: 4096,
            ram_regions: vec![GuestRamRegion {
                guest_addr: 0,
                size: 8 * MIB,
                backing: GuestRamBacking::PrivateAnonymous,
            }],
            device_windows: vec![GuestMemoryRange {
                guest_addr: 2 * MIB,
                size: MIB,
            }],
            reserved_ranges: Vec::new(),
        };
        let mut dev = QueueDevice::new(
            &mem,
            GuestAddress(TEST_IFQ_ADDR),
            GuestAddress(TEST_DFQ_ADDR),
        );
        dev.with_balloon(|balloon| {
            balloon.configure_memory_layout(layout.clone());
            ack_inflation_features(balloon);
        });
        let control = dev.control();
        let status = control.status().unwrap();
        assert!(status.eligible);
        assert_eq!(status.eligible_bytes, 7 * MIB);

        write_pattern(&mem, 0x200, 0xdd);
        write_pattern(&mem, 0x300, 0xee);
        submit_ifq_pfns(&mut dev, &mem, &[0x200]);
        assert_eq!(dev.used_ifq(), 1);
        assert!(page_contents(&mem, 0x200).iter().all(|&b| b == 0xdd));
        let status = control.status().unwrap();
        assert_eq!(status.inflate_completed, 0);
        assert_eq!(status.protocol_errors, 1);

        submit_ifq_pfns(&mut dev, &mem, &[0x300]);
        assert_eq!(dev.used_ifq(), 2);
        assert!(page_contents(&mem, 0x300).iter().all(|&b| b == 0));
        assert_eq!(control.status().unwrap().inflate_completed, 1);

        write_pattern(&mem, 0x200, 0xdd);
        write_pattern(&mem, 0x400, 0xaa);
        let mut balloon = Balloon::new().unwrap();
        balloon.configure_memory_layout(layout);
        let mut report_dev = TestDevice::with_balloon(&mem, balloon);
        report_dev.report(&[(2 * MIB, PAGE as u32), (4 * MIB, PAGE as u32)]);
        report_dev.notify();
        assert_eq!(report_dev.used(), 1);
        assert!(page_contents(&mem, 0x200).iter().all(|&b| b == 0xdd));
        assert!(page_contents(&mem, 0x400).iter().all(|&b| b == 0));
    }

    #[test]
    fn test_migration_exchange_and_reset_late_requests() {
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), (8 * MIB) as usize)]).unwrap();
        let mut dev = new_queue_device(&mem);
        let control = dev.control();
        assert!(control.status().unwrap().active);
        control.set_target_pages(1).unwrap();
        dev.with_balloon(|balloon| balloon.apply_pending_target());
        assert_eq!(control.status().unwrap().target_pages, 1);

        write_pattern(&mem, 0x100, 0xaa);
        submit_ifq_pfns(&mut dev, &mem, &[0x100]);
        assert_eq!(control.status().unwrap().outstanding_pages, 1);

        // Linux migration inflates the replacement before deflating the old page.
        write_pattern(&mem, 0x101, 0xbb);
        submit_ifq_pfns(&mut dev, &mem, &[0x101]);
        let status = control.status().unwrap();
        assert_eq!(status.outstanding_pages, 2);
        assert_eq!(status.inflate_completed, 2);
        assert_eq!(status.target_pages, 1);

        submit_dfq_pfns(&mut dev, &mem, &[0x100]);
        let status = control.status().unwrap();
        assert_eq!(status.outstanding_pages, 1);
        assert_eq!(status.deflate_completed, 1);
        assert_eq!(status.migration_pages, 1);
        assert_eq!(status.target_pages, 1);

        dev.with_balloon(|balloon| {
            balloon.write_config(CONFIG_ACTUAL_OFFSET, &3u32.to_le_bytes());
        });
        let status = control.status().unwrap();
        assert_eq!(status.actual_pages, 3);
        assert_eq!(status.generation, 0);

        // A pending target is invalidated by reset and cannot be replayed later.
        control.set_target_pages(2).unwrap();
        dev.with_balloon(|balloon| {
            assert!(balloon.reset());
            assert!(balloon.queues.is_none());
            balloon.handle_control_event();
        });
        let status = control.status().unwrap();
        assert_eq!(status.generation, 1);
        assert!(!status.active);
        assert_eq!(status.target_pages, 0);
        assert_eq!(status.actual_pages, 0);
        assert_eq!(status.outstanding_pages, 0);
        assert_eq!(status.inflate_completed, 0);
        assert_eq!(status.deflate_completed, 0);
        assert_eq!(status.migration_pages, 0);
        assert_eq!(status.acked_features, 0);

        // Reset drops the old authority: neither a target nor a late replay can revive it.
        control
            .set_target_pages(2)
            .expect_err("reset device refuses nonzero targets");
        dev.reactivate(&mem);
        assert!(control.status().unwrap().active);
        control
            .set_target_pages(2)
            .expect_err("reactivated device needs fresh feature negotiation");

        // A fresh request after reset works under the new generation once renegotiated.
        dev.with_balloon(|balloon| ack_inflation_features(balloon));
        control.set_target_pages(2).unwrap();
        dev.handle_control_event();
        let status = control.status().unwrap();
        assert_eq!(status.generation, 1);
        assert_eq!(status.target_pages, 2);
        assert_eq!(status.error, None);
    }

    #[test]
    fn test_last_clear_return_records_final_deflate_and_excludes_migration() {
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), (8 * MIB) as usize)]).unwrap();
        let mut dev = new_queue_device(&mem);
        let control = dev.control();
        control.set_target_pages(2).unwrap();
        dev.with_balloon(|balloon| balloon.apply_pending_target());
        submit_ifq_pfns(&mut dev, &mem, &[0x100, 0x101]);
        control.set_target_pages(0).unwrap();
        dev.with_balloon(|balloon| balloon.apply_pending_target());
        submit_dfq_pfns(&mut dev, &mem, &[0x100, 0x101]);
        let (epoch, ambiguous, pages) = control.last_clear_return().unwrap();
        assert_eq!(epoch, 1);
        assert!(!ambiguous);
        let mut sorted = pages;
        sorted.sort_unstable();
        assert_eq!(sorted, vec![0x100, 0x101]);

        // A migration exchange before the final clear is ambiguous, not a clean return.
        control.set_target_pages(1).unwrap();
        dev.with_balloon(|balloon| balloon.apply_pending_target());
        submit_ifq_pfns(&mut dev, &mem, &[0x102, 0x103]);
        control.set_target_pages(0).unwrap();
        dev.with_balloon(|balloon| balloon.apply_pending_target());
        submit_dfq_pfns(&mut dev, &mem, &[0x103, 0x102]);
        let (epoch, ambiguous, pages) = control.last_clear_return().unwrap();
        assert_eq!(epoch, 2);
        assert!(ambiguous);
        assert_eq!(pages, vec![0x102]);
    }

    #[test]
    fn test_high_pfn_deflate_direction_and_broken_ring_completion() {
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), (8 * MIB) as usize)]).unwrap();
        let mut dev = new_queue_device(&mem);

        submit_ifq_pfns(&mut dev, &mem, &[u32::MAX]);
        assert_eq!(dev.used_ifq(), 1);
        let status = dev.control().status().unwrap();
        assert_eq!(status.inflate_completed, 0);
        assert_eq!(status.outstanding_pages, 0);
        assert_eq!(status.protocol_errors, 1);

        let len = write_pfn_list(&mem, PFN_LIST_ADDR, &[0x100]);
        dev.dfq.dtable[0].set(PFN_LIST_ADDR, len, VIRTQ_DESC_F_WRITE, 0);
        dev.offer_dfq(0);
        dev.notify_dfq();
        assert_eq!(dev.used_dfq(), 1);
        assert_eq!(dev.control().status().unwrap().protocol_errors, 2);

        // An available head outside the descriptor table is a device error, not a success.
        let mut broken = new_queue_device(&mem);
        broken.offer_ifq(16);
        broken.notify_ifq();
        assert_eq!(broken.used_ifq(), 0);
        assert!(!broken.signaled());
        let status = broken.control().status().unwrap();
        assert_eq!(status.protocol_errors, 1);
        assert!(status.error.as_deref().unwrap().contains("device error"));
    }

    #[test]
    fn test_control_event_registered_in_interest_list_signals_config_change() {
        let balloon = Arc::new(Mutex::new(Balloon::new().unwrap()));
        let mut manager = EventManager::new().unwrap();
        manager.add_subscriber(balloon.clone()).unwrap();
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), MIB as usize)]).unwrap();
        let signal = Arc::new(UsedQueueSignal::default());
        let events = queue_events();
        {
            let mut locked = balloon.lock().unwrap();
            locked.configure_memory_layout(BalloonMemoryLayout {
                page_size: 4096,
                ram_regions: vec![GuestRamRegion {
                    guest_addr: 0,
                    size: MIB,
                    backing: GuestRamBacking::PrivateAnonymous,
                }],
                ..Default::default()
            });
            let queues = ready_device_queues(&mem, &events);
            ack_inflation_features(&mut locked);
            locked
                .activate(
                    mem,
                    InterruptTransport::from_handler(signal.clone()),
                    queues,
                )
                .unwrap();
        }
        // Handle the activate event.
        process_event(&mut manager);
        let control = BalloonControl::new(balloon.clone());
        control.set_target_pages(4).unwrap();
        process_event(&mut manager);
        let status = control.status().unwrap();
        assert_eq!(status.target_pages, 4);
        assert_eq!(signal.config_changes(), 1);
    }
}
