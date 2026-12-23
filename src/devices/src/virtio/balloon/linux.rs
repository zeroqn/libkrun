use vm_memory::GuestMemoryMmap;

use super::device::{BALLOON_PAGE_SIZE, FreeRange, GuestRamBacking, coalesce};

/// Gives the pages of free page reports and inflate requests back to the host with
/// madvise(MADV_DONTNEED) for private anonymous RAM and madvise(MADV_REMOVE) for shared memfd RAM.
#[derive(Default)]
pub(super) struct FreePageReclaim {
    /// Test-only fault injection: simulate a failing madvise.
    #[cfg(test)]
    pub(super) fail_discard: bool,
}

impl FreePageReclaim {
    /// Whether another report can be taken from the queue. Reports are released right away, so
    /// it always can.
    pub(super) fn can_take_report(&self) -> bool {
        true
    }

    /// Gives the pages of a report back to the host. That's done right away, so this returns
    /// false: the report can be used right away.
    pub(super) fn release(
        &mut self,
        mem: &GuestMemoryMmap,
        _head: u16,
        ranges: Vec<FreeRange>,
    ) -> bool {
        for range in coalesce(mem, ranges) {
            self.discard_range(&range);
        }
        false
    }

    /// Like [`FreePageReclaim::release`], with `discard` giving back each run of adjacent ranges.
    /// The tests use it to count the calls.
    #[cfg(test)]
    pub(super) fn release_with(
        &mut self,
        mem: &GuestMemoryMmap,
        _head: u16,
        ranges: Vec<FreeRange>,
        mut discard: impl FnMut(&FreeRange),
    ) -> bool {
        for range in coalesce(mem, ranges) {
            discard(&range);
        }
        false
    }

    /// Discards already validated balloon pages synchronously. Returns the number of pages whose
    /// discard failed and the first error, if any.
    pub(super) fn discard_validated(
        &self,
        mem: &GuestMemoryMmap,
        ranges: Vec<FreeRange>,
    ) -> (u64, Option<String>) {
        let mut failed_pages = 0u64;
        let mut first_error = None;
        for range in coalesce(mem, ranges) {
            let rc = self.discard_range(&range);
            if rc != 0 {
                let pages = (range.len as u64) / BALLOON_PAGE_SIZE;
                failed_pages = failed_pages.saturating_add(pages);
                let err = std::io::Error::last_os_error();
                let advice = advice_name(range.backing);
                warn!(
                    "balloon: {advice} failed for guest_addr={:?} len={} rc={} error={:?}",
                    range.guest_addr, range.len, rc, err
                );
                if first_error.is_none() {
                    first_error = Some(format!("{advice} failed (rc={rc}, error={err})"));
                }
            }
        }
        (failed_pages, first_error)
    }

    fn discard_range(&self, range: &FreeRange) -> libc::c_int {
        #[cfg(test)]
        if self.fail_discard {
            return -1;
        }
        // SAFETY: the range was validated to be a whole page inside eligible guest RAM and the
        // guest has given it up.
        unsafe { libc::madvise(range.host_addr.cast(), range.len, advice(range.backing)) }
    }
}

fn advice(backing: GuestRamBacking) -> libc::c_int {
    match backing {
        GuestRamBacking::PrivateAnonymous => libc::MADV_DONTNEED,
        GuestRamBacking::SharedMemfd => libc::MADV_REMOVE,
    }
}

fn advice_name(backing: GuestRamBacking) -> &'static str {
    match backing {
        GuestRamBacking::PrivateAnonymous => "MADV_DONTNEED",
        GuestRamBacking::SharedMemfd => "MADV_REMOVE",
    }
}

#[cfg(test)]
mod tests {
    use vm_memory::{Bytes, GuestAddress, GuestMemoryBackend};

    use super::super::test_util::TestDevice;
    use super::*;

    /// A multiple of the page size of every host.
    const PAGE: usize = 64 << 10;
    const PAGES: usize = 16;

    #[test]
    fn test_released_ranges_read_as_zeroes() {
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), PAGES * PAGE)]).unwrap();
        mem.write_slice(&vec![0xff; PAGES * PAGE], GuestAddress(0))
            .unwrap();

        // (first page, pages)
        let released = [(1, 1), (2, 2), (8, 1), (15, 1)];
        let ranges = released
            .iter()
            .map(|&(page, pages)| {
                FreeRange::new(&mem, GuestAddress((page * PAGE) as u64), pages * PAGE).unwrap()
            })
            .collect();
        assert!(!FreePageReclaim::default().release(&mem, 0, ranges));

        let mut contents = vec![0; PAGES * PAGE];
        mem.read_slice(&mut contents, GuestAddress(0)).unwrap();
        for (page, contents) in contents.chunks(PAGE).enumerate() {
            let is_released = released
                .iter()
                .any(|&(first, pages)| (first..first + pages).contains(&page));
            let expected = if is_released { 0 } else { 0xff };
            assert!(contents.iter().all(|&b| b == expected), "page {page}");
        }
    }

    #[test]
    fn test_process_frq_releases_only_reported_ranges_within_guest_memory() {
        const MIB: usize = 1 << 20;
        // A hole of 3 MiB between two regions.
        let mem = GuestMemoryMmap::from_ranges(&[
            (GuestAddress(0), MIB),
            (GuestAddress(4 * MIB as u64), MIB),
        ])
        .unwrap();
        // The free page reporting queue is at the start of the first region.
        let (first, second) = (8 * PAGE, 4 * MIB);
        mem.write_slice(&vec![0xff; MIB - first], GuestAddress(first as u64))
            .unwrap();
        mem.write_slice(&vec![0xff; MIB], GuestAddress(second as u64))
            .unwrap();

        let mut dev = TestDevice::new(&mem);
        let released = [(9 * PAGE, PAGE), (11 * PAGE, 2 * PAGE)];
        let outside = [
            // Past the end of the first region, in the hole, and from the hole into the second
            // region. Releasing what is within a region would give pages back that the guest
            // didn't report.
            (MIB - PAGE, 2 * PAGE),
            (2 * MIB, PAGE),
            (second - PAGE, 2 * PAGE),
        ];
        let report: Vec<_> = released
            .iter()
            .chain(&outside)
            .map(|&(addr, len)| (addr as u64, len as u32))
            .collect();
        dev.report(&report);
        assert!(dev.balloon.process_frq());
        assert_eq!(dev.used(), 1);
        assert_eq!(dev.pending(&mem), 0);

        for (start, len) in [(first, MIB - first), (second, MIB)] {
            let mut contents = vec![0; len];
            mem.read_slice(&mut contents, GuestAddress(start as u64))
                .unwrap();
            for (page, contents) in contents.chunks(PAGE).enumerate() {
                let addr = start + page * PAGE;
                let is_released = released
                    .iter()
                    .any(|&(first, len)| (first..first + len).contains(&addr));
                let expected = if is_released { 0 } else { 0xff };
                assert!(contents.iter().all(|&b| b == expected), "page at {addr:#x}");
            }
        }
    }

    fn memfd_memory(size: usize) -> GuestMemoryMmap {
        use std::fs::File;
        use std::os::fd::FromRawFd;

        let fd = unsafe {
            libc::memfd_create(
                c"cang-balloon-test".as_ptr(),
                libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
            )
        };
        assert!(
            fd >= 0,
            "memfd_create failed: {}",
            std::io::Error::last_os_error()
        );
        let file = unsafe { File::from_raw_fd(fd) };
        file.set_len(size as u64).unwrap();
        // Match the sealed memfd the zero-copy shared-memory path creates.
        let sealed = unsafe {
            libc::fcntl(
                fd,
                libc::F_ADD_SEALS,
                libc::F_SEAL_GROW | libc::F_SEAL_SHRINK,
            )
        };
        assert_eq!(
            sealed,
            0,
            "fcntl F_ADD_SEALS failed: {}",
            std::io::Error::last_os_error()
        );
        GuestMemoryMmap::from_ranges_with_files(&[(
            GuestAddress(0),
            size,
            Some(vm_memory::FileOffset::new(file, 0)),
        )])
        .unwrap()
    }

    fn resident_pages(addr: *mut u8, len: usize) -> usize {
        let host_page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) as usize };
        let mut vec = vec![0u8; len.div_ceil(host_page)];
        let rc = unsafe { libc::mincore(addr.cast(), len, vec.as_mut_ptr()) };
        assert_eq!(rc, 0, "mincore failed: {}", std::io::Error::last_os_error());
        vec.iter().filter(|&&page| page & 1 != 0).count()
    }

    #[test]
    fn test_shared_memfd_discard_removes_shmem_pages() {
        let size = 4 * PAGE;
        let mem = memfd_memory(size);
        let host = mem.get_host_address(GuestAddress(0)).unwrap();
        mem.write_slice(&vec![0xaa; size], GuestAddress(0)).unwrap();
        assert!(resident_pages(host, size) > 0);

        let range = FreeRange::new(&mem, GuestAddress(0), size).unwrap();
        assert_eq!(range.backing, GuestRamBacking::SharedMemfd);
        let (failed, error) = FreePageReclaim::default().discard_validated(&mem, vec![range]);
        assert_eq!(failed, 0);
        assert_eq!(error, None);
        assert_eq!(resident_pages(host, size), 0);

        let mut contents = vec![0u8; size];
        mem.read_slice(&mut contents, GuestAddress(0)).unwrap();
        assert!(contents.iter().all(|&b| b == 0));
    }

    #[test]
    fn test_process_frq_discards_shared_memfd_pages() {
        let size = 8 * PAGE;
        let mem = memfd_memory(size);
        let start = PAGE;
        let len = size - PAGE;
        let host = mem.get_host_address(GuestAddress(start as u64)).unwrap();
        mem.write_slice(&vec![0xff; len], GuestAddress(start as u64))
            .unwrap();
        assert!(resident_pages(host, len) > 0);

        let mut dev = TestDevice::new(&mem);
        dev.report(&[(start as u64, len as u32)]);
        dev.notify();
        assert_eq!(dev.used(), 1);
        assert_eq!(resident_pages(host, len), 0);

        let mut contents = vec![0u8; len];
        mem.read_slice(&mut contents, GuestAddress(start as u64))
            .unwrap();
        assert!(contents.iter().all(|&b| b == 0));
    }
}
