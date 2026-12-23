//! Test helpers for the balloon device: free page reporting and inflate/deflate queues.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use utils::epoll::{EpollEvent, EventSet};
use utils::eventfd::{EFD_NONBLOCK, EventFd};
use vm_memory::{Address, GuestAddress, GuestMemoryBackend, GuestMemoryMmap, GuestMemoryRegion};

use super::defs::NUM_QUEUES;
use super::device::{
    Balloon, BalloonControl, BalloonMemoryLayout, DFQ_INDEX, FRQ_INDEX, GuestRamBacking,
    GuestRamRegion, IFQ_INDEX,
};
use crate::virtio::device::{InterruptHandler, InterruptType};
use crate::virtio::queue::tests::VirtQueue;
use crate::virtio::queue::{VIRTQ_DESC_F_NEXT, VIRTQ_DESC_F_WRITE};
use crate::virtio::{DeviceQueue, InterruptTransport, Queue, VirtioDevice};

/// Records used-queue and config-change interrupts.
#[derive(Default)]
pub(super) struct UsedQueueSignal {
    used: AtomicBool,
    config_changes: AtomicUsize,
}

impl UsedQueueSignal {
    pub(super) fn used_signaled(&self) -> bool {
        self.used.load(Ordering::SeqCst)
    }

    pub(super) fn config_changes(&self) -> usize {
        self.config_changes.load(Ordering::SeqCst)
    }
}

impl InterruptHandler for UsedQueueSignal {
    fn try_signal(&self, interrupt: InterruptType) -> std::result::Result<(), crate::Error> {
        match interrupt {
            InterruptType::UsedQueue => self.used.store(true, Ordering::SeqCst),
            InterruptType::ConfigChange => {
                self.config_changes.fetch_add(1, Ordering::SeqCst);
            }
        }
        Ok(())
    }
}

pub(super) struct TestDevice<'a> {
    pub(super) balloon: Balloon,
    pub(super) frq: VirtQueue<'a>,
    used_queue_signal: Arc<UsedQueueSignal>,
}

pub(super) fn layout_all(mem: &GuestMemoryMmap) -> BalloonMemoryLayout {
    BalloonMemoryLayout {
        page_size: 4096,
        ram_regions: mem
            .iter()
            .map(|region| GuestRamRegion {
                guest_addr: region.start_addr().raw_value(),
                size: region.len(),
                backing: if region.file_offset().is_none() {
                    GuestRamBacking::PrivateAnonymous
                } else {
                    GuestRamBacking::SharedMemfd
                },
            })
            .collect(),
        device_windows: Vec::new(),
        reserved_ranges: Vec::new(),
    }
}

impl<'a> TestDevice<'a> {
    /// Attaches and activates a balloon whose free page reporting queue is at the start of `mem`.
    pub(super) fn new(mem: &'a GuestMemoryMmap) -> Self {
        let mut balloon = Balloon::new().unwrap();
        #[cfg(target_os = "linux")]
        balloon.configure_memory_layout(layout_all(mem));
        Self::with_balloon(mem, balloon)
    }

    pub(super) fn with_balloon(mem: &'a GuestMemoryMmap, mut balloon: Balloon) -> Self {
        let frq = VirtQueue::new(GuestAddress(0), mem, 16);
        let queues = (0..NUM_QUEUES)
            .map(|i| {
                let queue = if i == FRQ_INDEX {
                    frq.create_queue()
                } else {
                    Queue::new(16)
                };
                DeviceQueue::new(queue, Arc::new(EventFd::new(EFD_NONBLOCK).unwrap()))
            })
            .collect();
        let used_queue_signal = Arc::new(UsedQueueSignal::default());
        let interrupt = InterruptTransport::from_handler(used_queue_signal.clone());
        balloon.activate(mem.clone(), interrupt, queues).unwrap();

        Self {
            balloon,
            frq,
            used_queue_signal,
        }
    }

    /// Puts a report of free pages in the queue, as the guest does.
    pub(super) fn report(&self, ranges: &[(u64, u32)]) {
        for (i, &(addr, len)) in ranges.iter().enumerate() {
            let next = i + 1 < ranges.len();
            let flags = VIRTQ_DESC_F_WRITE | if next { VIRTQ_DESC_F_NEXT } else { 0 };
            self.frq.dtable[i].set(addr, len, flags, i as u16 + 1);
        }
        let idx = self.frq.avail.idx.get();
        self.frq.avail.ring[usize::from(idx) % self.frq.dtable.len()].set(0);
        self.frq.avail.idx.set(idx + 1);
    }

    /// Notifies the device about the reports in the queue, as the guest does.
    pub(super) fn notify(&mut self) {
        self.balloon.queues.as_ref().unwrap()[FRQ_INDEX]
            .event
            .write(1)
            .unwrap();
        self.balloon
            .handle_frq_event(&EpollEvent::new(EventSet::IN, 0));
    }

    pub(super) fn used(&self) -> u16 {
        self.frq.used.idx.get()
    }

    /// The number of reports that the guest made available and the device didn't take yet.
    pub(super) fn pending(&self, mem: &GuestMemoryMmap) -> u16 {
        self.balloon.queues.as_ref().unwrap()[FRQ_INDEX]
            .queue
            .len(mem)
    }

    pub(super) fn signaled(&self) -> bool {
        self.used_queue_signal.used_signaled()
    }
}

/// A balloon device with active inflate and deflate queues, shared the way the runtime use is.
pub(super) struct QueueDevice<'a> {
    balloon: Arc<Mutex<Balloon>>,
    pub(super) ifq: VirtQueue<'a>,
    pub(super) dfq: VirtQueue<'a>,
    used_queue_signal: Arc<UsedQueueSignal>,
}

impl<'a> QueueDevice<'a> {
    pub(super) fn new(
        mem: &'a GuestMemoryMmap,
        ifq_start: GuestAddress,
        dfq_start: GuestAddress,
    ) -> Self {
        let ifq = VirtQueue::new(ifq_start, mem, 16);
        let dfq = VirtQueue::new(dfq_start, mem, 16);
        let balloon = Arc::new(Mutex::new(Balloon::new().unwrap()));
        let used_queue_signal = Arc::new(UsedQueueSignal::default());
        {
            let mut locked = balloon.lock().unwrap();
            let queues = (0..NUM_QUEUES)
                .map(|i| {
                    let queue = match i {
                        IFQ_INDEX => ifq.create_queue(),
                        DFQ_INDEX => dfq.create_queue(),
                        _ => Queue::new(16),
                    };
                    DeviceQueue::new(queue, Arc::new(EventFd::new(EFD_NONBLOCK).unwrap()))
                })
                .collect();
            locked
                .activate(
                    mem.clone(),
                    InterruptTransport::from_handler(used_queue_signal.clone()),
                    queues,
                )
                .unwrap();
        }
        Self {
            balloon,
            ifq,
            dfq,
            used_queue_signal,
        }
    }

    pub(super) fn with_balloon<R>(&self, f: impl FnOnce(&mut Balloon) -> R) -> R {
        let mut locked = self.balloon.lock().unwrap();
        f(&mut locked)
    }

    pub(super) fn control(&self) -> BalloonControl {
        BalloonControl::new(self.balloon.clone())
    }

    pub(super) fn handle_control_event(&self) {
        self.with_balloon(|balloon| balloon.handle_control_event());
    }

    pub(super) fn reactivate(&mut self, mem: &GuestMemoryMmap) {
        let queues = (0..NUM_QUEUES)
            .map(|i| {
                let queue = match i {
                    IFQ_INDEX => self.ifq.create_queue(),
                    DFQ_INDEX => self.dfq.create_queue(),
                    _ => Queue::new(16),
                };
                DeviceQueue::new(queue, Arc::new(EventFd::new(EFD_NONBLOCK).unwrap()))
            })
            .collect();
        self.with_balloon(|balloon| {
            balloon
                .activate(
                    mem.clone(),
                    InterruptTransport::from_handler(self.used_queue_signal.clone()),
                    queues,
                )
                .unwrap();
        });
    }

    pub(super) fn offer_ifq(&mut self, head: u16) {
        let idx = self.ifq.avail.idx.get();
        self.ifq.avail.ring[usize::from(idx) % self.ifq.dtable.len()].set(head);
        self.ifq.avail.idx.set(idx + 1);
    }

    pub(super) fn offer_dfq(&mut self, head: u16) {
        let idx = self.dfq.avail.idx.get();
        self.dfq.avail.ring[usize::from(idx) % self.dfq.dtable.len()].set(head);
        self.dfq.avail.idx.set(idx + 1);
    }

    pub(super) fn notify_ifq(&mut self) {
        self.with_balloon(|balloon| {
            balloon.queues.as_ref().unwrap()[IFQ_INDEX]
                .event
                .write(1)
                .unwrap();
            balloon.handle_ifq_event(&EpollEvent::new(EventSet::IN, 0));
        });
    }

    pub(super) fn notify_dfq(&mut self) {
        self.with_balloon(|balloon| {
            balloon.queues.as_ref().unwrap()[DFQ_INDEX]
                .event
                .write(1)
                .unwrap();
            balloon.handle_dfq_event(&EpollEvent::new(EventSet::IN, 0));
        });
    }

    pub(super) fn used_ifq(&self) -> u16 {
        self.ifq.used.idx.get()
    }

    pub(super) fn used_dfq(&self) -> u16 {
        self.dfq.used.idx.get()
    }

    pub(super) fn signaled(&self) -> bool {
        self.used_queue_signal.used_signaled()
    }

    #[allow(dead_code)]
    pub(super) fn config_changes(&self) -> usize {
        self.used_queue_signal.config_changes()
    }
}
