//! Physical frame allocator.
//!
//! A bitmap covers every 4 KiB frame below `MAX_PHYS`. Frames outside the
//! firmware's available ranges, and frames occupied by the kernel image, are
//! permanently marked used. The allocator only hands out frames that are both
//! available and identity-mapped, so callers may access a frame directly by its
//! physical address.

use crate::memory::multiboot::{MultibootInfo, MMAP_AVAILABLE};
use crate::sync::SpinLock;

pub const FRAME_SIZE: usize = 4096;

/// The bitmap can describe up to 4 GiB of physical memory.
pub const MAX_PHYS: usize = 4 * 1024 * 1024 * 1024;

/// The kernel's direct map covers the first 1 GiB of physical memory. Frames
/// above this limit cannot be addressed until the map grows.
pub const IDENTITY_LIMIT: usize = 1 << 30;

const FRAME_COUNT: usize = MAX_PHYS / FRAME_SIZE;
const WORDS: usize = FRAME_COUNT / 64;

extern "C" {
    static __bss_end: u8;
}

/// The first physical address past the kernel image (including `.bss`).
pub fn kernel_end() -> usize {
    // SAFETY: `__bss_end` is defined by the linker script; taking its address
    // does not read memory.
    crate::memory::virt_to_phys(core::ptr::addr_of!(__bss_end) as usize)
}

fn align_up(value: usize, align: usize) -> usize {
    (value + align - 1) & !(align - 1)
}

struct BitmapAllocator {
    /// One bit per frame: 1 = used, 0 = free.
    bitmap: [u64; WORDS],
    /// Frames that belong to the managed pool (available RAM below the
    /// identity-map limit).
    total: usize,
    /// Frames from the managed pool that are currently used.
    used: usize,
}

impl BitmapAllocator {
    const fn new() -> Self {
        Self {
            bitmap: [0; WORDS],
            total: 0,
            used: 0,
        }
    }

    /// Mark every frame used, then rebuild the pool from the memory map.
    fn reset(&mut self) {
        self.bitmap.fill(u64::MAX);
        self.total = 0;
        self.used = 0;
    }

    fn clear_range(&mut self, start: usize, end: usize) {
        for frame in start..end {
            let word = frame / 64;
            let bit = frame % 64;
            self.bitmap[word] &= !(1u64 << bit);
        }
    }

    fn reserve_range(&mut self, start: usize, end: usize) {
        for frame in start..end {
            let word = frame / 64;
            let bit = frame % 64;
            let mask = 1u64 << bit;
            if self.bitmap[word] & mask == 0 {
                self.bitmap[word] |= mask;
                self.used += 1;
            }
        }
    }

    fn alloc(&mut self) -> Option<usize> {
        for (word_index, word) in self.bitmap.iter_mut().enumerate() {
            if *word == u64::MAX {
                continue;
            }
            let bit = (!*word).trailing_zeros() as usize;
            let frame = word_index * 64 + bit;
            if frame >= FRAME_COUNT {
                return None;
            }
            *word |= 1u64 << bit;
            self.used += 1;
            return Some(frame * FRAME_SIZE);
        }
        None
    }

    fn free(&mut self, addr: usize) {
        if addr % FRAME_SIZE != 0 {
            return;
        }
        let frame = addr / FRAME_SIZE;
        if frame >= FRAME_COUNT {
            return;
        }
        let word = frame / 64;
        let bit = frame % 64;
        let mask = 1u64 << bit;
        // Ignore double frees rather than corrupting the accounting.
        if self.bitmap[word] & mask != 0 {
            self.bitmap[word] &= !mask;
            self.used = self.used.saturating_sub(1);
        }
    }
}

static ALLOCATOR: SpinLock<BitmapAllocator> = SpinLock::new(BitmapAllocator::new());

/// Build the free-frame bitmap from the multiboot memory map.
pub fn init(mbi: &MultibootInfo) {
    let mut alloc = ALLOCATOR.lock();
    alloc.reset();

    for entry in mbi.mmap() {
        if entry.kind != MMAP_AVAILABLE {
            continue;
        }

        let base = entry.base;
        let end = base.saturating_add(entry.length);
        if base >= IDENTITY_LIMIT as u64 {
            continue;
        }

        let mut start = base as usize;
        let mut stop = end.min(IDENTITY_LIMIT as u64) as usize;
        start = align_up(start, FRAME_SIZE);
        stop &= !(FRAME_SIZE - 1);
        if start >= stop {
            continue;
        }

        let first = start / FRAME_SIZE;
        let last = stop / FRAME_SIZE;
        alloc.total += last - first;
        alloc.clear_range(first, last);
    }

    // Reserve everything from address zero through the end of the kernel image:
    // real-mode IVT/BDA, the multiboot info and memory map, stage 1, the
    // payload, and all of the kernel's `.bss` (heap, bitmap, page tables).
    let reserved_end = align_up(kernel_end(), FRAME_SIZE).min(IDENTITY_LIMIT);
    alloc.reserve_range(0, reserved_end / FRAME_SIZE);
}

/// Allocate one zeroed 4 KiB frame. Returns its physical address.
pub fn alloc_frame() -> Option<usize> {
    let addr = ALLOCATOR.lock().alloc()?;
    // SAFETY: the allocator only returns frames below IDENTITY_LIMIT, and the
    // direct map exposes every physical frame below it.
    unsafe {
        core::ptr::write_bytes(crate::memory::phys_to_virt(addr) as *mut u8, 0, FRAME_SIZE);
    }
    Some(addr)
}

/// Return a frame to the allocator.
pub fn free_frame(addr: usize) {
    ALLOCATOR.lock().free(addr);
}

/// Permanently reserve every frame touched by `[start, start + len)`.
///
/// Used for low-memory structures the firmware does not describe, such as the
/// AP bring-up trampoline.
pub fn reserve(start: usize, len: usize) {
    let first = start / FRAME_SIZE;
    let last = (start + len).div_ceil(FRAME_SIZE);
    ALLOCATOR.lock().reserve_range(first, last);
}

pub struct Stats {
    pub total: usize,
    pub used: usize,
    pub free: usize,
}

pub fn stats() -> Stats {
    let alloc = ALLOCATOR.lock();
    let total = alloc.total * FRAME_SIZE;
    let used = alloc.used * FRAME_SIZE;
    Stats {
        total,
        used,
        free: total.saturating_sub(used),
    }
}
