//! Physical frame allocator.
//!
//! Physical memory is a single resource, but the allocator is not a single
//! global lock. The bitmap is the backing store; each CPU keeps a small
//! magazine of frames in front of it. The hot path pops from (or pushes to) the
//! local magazine with only that CPU's lock, and touches the global bitmap once
//! per batch instead of once per frame. A wake or a page fault on one CPU no
//! longer serializes every other CPU's allocation.
//!
//! A bitmap covers every 4 KiB frame below the direct-map limit. Frames outside
//! the firmware's available ranges, and frames occupied by the kernel image, are
//! permanently marked used. The allocator only hands out frames that are both
//! available and directly mapped, so callers may access a frame by its physical
//! address.

use core::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};

use crate::cpu::MAX_CPUS;
use crate::memory::multiboot::{MultibootInfo, MMAP_AVAILABLE};
use crate::sync::SpinLock;

pub const FRAME_SIZE: usize = 4096;

/// Usable memory ranges reported by the firmware, used to reject a device BAR
/// that would alias RAM. A fixed table is enough: firmware maps have a handful
/// of fragments. An overflow fails closed, so an unusual map can refuse device
/// grants but can never let one point at memory.
const MAX_RAM_RANGES: usize = 64;

struct RamRanges {
    ranges: [(u64, u64); MAX_RAM_RANGES],
    count: usize,
    overflow: bool,
}

static RAM_RANGES: SpinLock<RamRanges> = SpinLock::new(RamRanges {
    ranges: [(0, 0); MAX_RAM_RANGES],
    count: 0,
    overflow: false,
});

/// Whether `[base, base + len)` overlaps memory the firmware reported as usable.
///
/// A PCI BAR must describe device registers, never RAM. Firmware or a malicious
/// device can misdecode a BAR onto a RAM range; granting and mapping that range
/// would hand a driver read/write access to kernel or user memory.
pub fn overlaps_usable_ram(base: u64, len: u64) -> bool {
    if len == 0 {
        return false;
    }
    let end = base.saturating_add(len);
    let ranges = RAM_RANGES.lock();
    if ranges.overflow {
        return true;
    }
    ranges.ranges[..ranges.count]
        .iter()
        .any(|&(start, stop)| base < stop && start < end)
}

/// The kernel's direct map covers the first 1 GiB of physical memory. Frames
/// above this limit cannot be addressed until the map grows, so the bitmap only
/// describes this range.
pub const IDENTITY_LIMIT: usize = 1 << 30;

const FRAME_COUNT: usize = IDENTITY_LIMIT / FRAME_SIZE;
const WORDS: usize = FRAME_COUNT / 64;

// Per-frame ownership state. The bitmap says whether a frame is free, but it
// cannot tell "owned by a caller" from "sitting in a magazine": both keep the
// bit set. That distinction is what makes a cross-CPU double free detectable.
//
//   FREE     : in the bitmap and available
//   OWNED    : handed to a caller (or the kernel) and not freed
//   CACHED   : held by exactly one CPU magazine
//   RESERVED : permanently unavailable (kernel image, firmware, trampoline)
//
// Transitions are compare-and-swap, so two CPUs racing to free the same frame
// have exactly one winner. The bitmap remains authoritative for scanning; the
// state array only adds the ownership dimension.
const STATE_FREE: u8 = 0;
const STATE_OWNED: u8 = 1;
const STATE_CACHED: u8 = 2;
const STATE_RESERVED: u8 = 3;

static FRAME_STATE: [AtomicU8; FRAME_COUNT] =
    [const { AtomicU8::new(STATE_RESERVED) }; FRAME_COUNT];

/// The index of a frame, or `None` for an address the allocator does not own.
fn frame_index(addr: usize) -> Option<usize> {
    if addr % FRAME_SIZE != 0 {
        return None;
    }
    let frame = addr / FRAME_SIZE;
    (frame < FRAME_COUNT).then_some(frame)
}

/// Frames a domain may not take. The kernel and the supervisor can always make
/// progress even when a workload is allocating as fast as it can. The reserve
/// is deliberately small; the per-domain hard cap is the primary bound.
pub const RESERVE_FRAMES: usize = 256;

/// Frames pulled from the bitmap in one refill.
const BATCH: usize = 16;
/// Frames a CPU magazine may hold before it flushes half back to the bitmap.
const MAGAZINE_CAP: usize = 64;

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
    /// Frames that belong to the managed pool.
    total: usize,
    /// Word to start the next scan from. Sequential allocations stay in the
    /// same word instead of rescanning from frame zero every time.
    cursor: usize,
}

impl BitmapAllocator {
    const fn new() -> Self {
        Self {
            bitmap: [0; WORDS],
            total: 0,
            cursor: 0,
        }
    }

    /// Mark every frame used, then rebuild the pool from the memory map.
    fn reset(&mut self) {
        self.bitmap.fill(u64::MAX);
        self.total = 0;
        self.cursor = 0;
        for state in &FRAME_STATE {
            state.store(STATE_RESERVED, Ordering::Relaxed);
        }
    }

    /// Clear `[start, end)` and return how many frames became free.
    fn clear_range(&mut self, start: usize, end: usize) -> usize {
        let mut freed = 0;
        for frame in start..end {
            let word = frame / 64;
            let bit = frame % 64;
            let mask = 1u64 << bit;
            if self.bitmap[word] & mask != 0 {
                self.bitmap[word] &= !mask;
                freed += 1;
            }
            FRAME_STATE[frame].store(STATE_FREE, Ordering::Relaxed);
        }
        freed
    }

    /// Set `[start, end)` and return how many frames became used.
    fn reserve_range(&mut self, start: usize, end: usize) -> usize {
        let mut used = 0;
        for frame in start..end {
            let word = frame / 64;
            let bit = frame % 64;
            let mask = 1u64 << bit;
            if self.bitmap[word] & mask == 0 {
                self.bitmap[word] |= mask;
                used += 1;
            }
            FRAME_STATE[frame].store(STATE_RESERVED, Ordering::Relaxed);
        }
        used
    }

    fn alloc(&mut self) -> Option<usize> {
        for offset in 0..WORDS {
            let word_index = (self.cursor + offset) % WORDS;
            let word = self.bitmap[word_index];
            if word == u64::MAX {
                continue;
            }
            let bit = (!word).trailing_zeros() as usize;
            let frame = word_index * 64 + bit;
            if frame >= FRAME_COUNT {
                continue;
            }
            self.bitmap[word_index] |= 1u64 << bit;
            self.cursor = word_index;
            return Some(frame * FRAME_SIZE);
        }
        None
    }

    /// Free one frame. Returns whether the frame was actually in use, so a
    /// double free cannot corrupt the free count.
    fn free(&mut self, addr: usize) -> bool {
        if addr % FRAME_SIZE != 0 {
            return false;
        }
        let frame = addr / FRAME_SIZE;
        if frame >= FRAME_COUNT {
            return false;
        }
        let word = frame / 64;
        let bit = frame % 64;
        let mask = 1u64 << bit;
        if self.bitmap[word] & mask != 0 {
            self.bitmap[word] &= !mask;
            true
        } else {
            false
        }
    }

    fn free_count(&self) -> usize {
        self.bitmap
            .iter()
            .map(|word| word.count_zeros() as usize)
            .sum()
    }
}

static ALLOCATOR: SpinLock<BitmapAllocator> = SpinLock::new(BitmapAllocator::new());

/// Frames the bitmap can hand out right now.
static FREE: AtomicUsize = AtomicUsize::new(0);

/// Frames held in CPU magazines. They are not in the bitmap, but they are
/// allocatable: the owning CPU pops them directly and another CPU can steal
/// them when the bitmap runs dry. Counting them as available keeps the reserve
/// check from failing while frames are merely stranded on another CPU.
static CACHED: AtomicUsize = AtomicUsize::new(0);

/// Whether per-CPU magazines may be used. They need `gs:0`, which only exists
/// after `cpu::init`; before that every allocation goes straight to the bitmap.
static CACHE_READY: AtomicBool = AtomicBool::new(false);

/// A CPU-local stack of free frames.
struct Magazine {
    frames: [usize; MAGAZINE_CAP],
    len: usize,
}

impl Magazine {
    const fn new() -> Self {
        Self {
            frames: [0; MAGAZINE_CAP],
            len: 0,
        }
    }

    fn push(&mut self, addr: usize) {
        if self.len < MAGAZINE_CAP {
            self.frames[self.len] = addr;
            self.len += 1;
        }
    }

    fn pop(&mut self) -> Option<usize> {
        if self.len == 0 {
            None
        } else {
            self.len -= 1;
            Some(self.frames[self.len])
        }
    }
}

static MAGAZINES: [SpinLock<Magazine>; MAX_CPUS] =
    [const { SpinLock::new(Magazine::new()) }; MAX_CPUS];

/// Enable the per-CPU magazines. Called by `cpu::init` once `gs:0` is valid.
pub fn enable_local_cache() {
    CACHE_READY.store(true, Ordering::Release);
}

/// Frames a caller can obtain: bitmap-free plus frames cached in magazines.
pub fn free_frames() -> usize {
    FREE.load(Ordering::Acquire) + CACHED.load(Ordering::Acquire)
}

fn zero_frame(addr: usize) {
    // SAFETY: the allocator only returns frames below IDENTITY_LIMIT, and the
    // direct map exposes every physical frame below it.
    unsafe {
        core::ptr::write_bytes(crate::memory::phys_to_virt(addr) as *mut u8, 0, FRAME_SIZE);
    }
}

/// Move frames out of other CPUs' magazines into `out`. The frames stay CACHED;
/// only the owning magazine changes, so the cached count is unchanged.
///
/// Only one magazine lock is held at a time, and the caller holds none, so two
/// CPUs stealing from each other cannot deadlock.
fn steal_stranded(cpu: usize, out: &mut [usize; BATCH]) -> usize {
    let mut stolen = 0;
    for other in 0..MAX_CPUS {
        if other == cpu {
            continue;
        }
        if stolen == BATCH {
            break;
        }
        let mut magazine = MAGAZINES[other].lock();
        while stolen < BATCH {
            let Some(addr) = magazine.pop() else {
                break;
            };
            out[stolen] = addr;
            stolen += 1;
        }
    }
    stolen
}

/// Take one frame from `cpu`'s magazine, refilling it from the bitmap first if
/// it is empty, then stealing stranded frames from other CPUs if the bitmap is
/// dry too.
fn cached_alloc(cpu: usize) -> Option<usize> {
    let mut magazine = MAGAZINES[cpu].lock();
    loop {
        if let Some(addr) = magazine.pop() {
            let frame = addr / FRAME_SIZE;
            // Claim the frame from the magazine. A frame whose state is no
            // longer CACHED was freed twice or reserved while it sat here; it
            // is not ours to hand out, so drop it instead of double-issuing it.
            if FRAME_STATE[frame]
                .compare_exchange(
                    STATE_CACHED,
                    STATE_OWNED,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
            {
                CACHED.fetch_sub(1, Ordering::AcqRel);
                return Some(addr);
            }
            continue;
        }

        // Refill under the magazine lock so two allocations on the same CPU do
        // not both pull a batch and leave half of it stranded.
        let mut allocator = ALLOCATOR.lock();
        let mut pulled = 0;
        while magazine.len < BATCH {
            let Some(addr) = allocator.alloc() else {
                break;
            };
            FRAME_STATE[addr / FRAME_SIZE].store(STATE_CACHED, Ordering::Relaxed);
            magazine.push(addr);
            pulled += 1;
        }
        if pulled != 0 {
            FREE.fetch_sub(pulled, Ordering::AcqRel);
            CACHED.fetch_add(pulled, Ordering::AcqRel);
        }
        drop(allocator);
        if pulled != 0 {
            continue;
        }

        // The bitmap is dry. Before failing, take frames stranded in other
        // CPUs' magazines. Drop this CPU's lock first; the steal takes one
        // magazine lock at a time.
        drop(magazine);
        let mut stranded = [0usize; BATCH];
        let stolen = steal_stranded(cpu, &mut stranded);
        if stolen == 0 {
            return None;
        }
        magazine = MAGAZINES[cpu].lock();
        for &addr in &stranded[..stolen] {
            magazine.push(addr);
        }
    }
}

/// Return every cached frame to the bitmap. Used before a permanent reservation
/// so a frame cannot be reserved while a magazine still intends to hand it out.
fn flush_magazines() {
    for cpu in 0..MAX_CPUS {
        let mut magazine = MAGAZINES[cpu].lock();
        if magazine.len == 0 {
            continue;
        }
        let mut allocator = ALLOCATOR.lock();
        let mut flushed = 0;
        let mut returned = 0;
        while let Some(addr) = magazine.pop() {
            let frame = addr / FRAME_SIZE;
            if FRAME_STATE[frame]
                .compare_exchange(
                    STATE_CACHED,
                    STATE_FREE,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
            {
                flushed += 1;
                if allocator.free(addr) {
                    returned += 1;
                }
            }
        }
        if flushed != 0 {
            CACHED.fetch_sub(flushed, Ordering::AcqRel);
        }
        if returned != 0 {
            FREE.fetch_add(returned, Ordering::AcqRel);
        }
    }
}

/// Return a frame to the local magazine, flushing half to the bitmap when full.
fn cached_free(cpu: usize, addr: usize) {
    // Claim ownership before touching any allocator state. If the frame is
    // already free or already cached, whether on this CPU or another, the CAS
    // fails and the duplicate free is ignored. This is what makes a cross-CPU
    // double free safe rather than silently duplicating the frame.
    if FRAME_STATE[addr / FRAME_SIZE]
        .compare_exchange(
            STATE_OWNED,
            STATE_CACHED,
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .is_err()
    {
        return;
    }

    let mut magazine = MAGAZINES[cpu].lock();
    if magazine.len < MAGAZINE_CAP {
        magazine.push(addr);
        CACHED.fetch_add(1, Ordering::AcqRel);
        return;
    }

    let mut allocator = ALLOCATOR.lock();
    let mut flushed = 0;
    let mut returned = 0;
    for _ in 0..MAGAZINE_CAP / 2 {
        if let Some(frame_addr) = magazine.pop() {
            let frame = frame_addr / FRAME_SIZE;
            if FRAME_STATE[frame]
                .compare_exchange(
                    STATE_CACHED,
                    STATE_FREE,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
            {
                flushed += 1;
                if allocator.free(frame_addr) {
                    returned += 1;
                }
            }
        }
    }
    if flushed != 0 {
        CACHED.fetch_sub(flushed, Ordering::AcqRel);
    }
    if returned != 0 {
        FREE.fetch_add(returned, Ordering::AcqRel);
    }
    drop(allocator);
    magazine.push(addr);
    CACHED.fetch_add(1, Ordering::AcqRel);
}

/// Build the free-frame bitmap from the multiboot memory map.
pub fn init(mbi: &MultibootInfo) {
    // Record the firmware's usable ranges before the allocator clamps them to
    // the direct-map limit: BAR provenance must see all RAM, not just the part
    // this stage can allocate.
    {
        let mut ranges = RAM_RANGES.lock();
        ranges.count = 0;
        ranges.overflow = false;
        for entry in mbi.mmap() {
            if entry.kind != MMAP_AVAILABLE || entry.length == 0 {
                continue;
            }
            if ranges.count == MAX_RAM_RANGES {
                ranges.overflow = true;
                break;
            }
            let index = ranges.count;
            ranges.ranges[index] = (
                entry.base,
                entry.base.saturating_add(entry.length),
            );
            ranges.count += 1;
        }
    }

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

    FREE.store(alloc.free_count(), Ordering::Release);
    CACHED.store(0, Ordering::Release);
}

/// Allocate one zeroed 4 KiB frame. Returns its physical address.
pub fn alloc_frame() -> Option<usize> {
    let addr = if CACHE_READY.load(Ordering::Acquire) {
        cached_alloc(crate::cpu::current().id.load(Ordering::Relaxed) as usize)?
    } else {
        let addr = ALLOCATOR.lock().alloc()?;
        FRAME_STATE[addr / FRAME_SIZE].store(STATE_OWNED, Ordering::Relaxed);
        FREE.fetch_sub(1, Ordering::AcqRel);
        addr
    };
    zero_frame(addr);
    Some(addr)
}

/// Return a frame to the allocator.
pub fn free_frame(addr: usize) {
    let Some(frame) = frame_index(addr) else {
        return;
    };
    if CACHE_READY.load(Ordering::Acquire) {
        cached_free(crate::cpu::current().id.load(Ordering::Relaxed) as usize, addr);
        return;
    }
    // Claim ownership first: a frame that is already free, cached on another
    // CPU, or reserved is not this caller's to free.
    if FRAME_STATE[frame]
        .compare_exchange(
            STATE_OWNED,
            STATE_FREE,
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .is_err()
    {
        return;
    }
    let freed = ALLOCATOR.lock().free(addr);
    if freed {
        FREE.fetch_add(1, Ordering::AcqRel);
    }
}

/// Permanently reserve every frame touched by `[start, start + len)`.
///
/// Used for low-memory structures the firmware does not describe, such as the
/// AP bring-up trampoline.
pub fn reserve(start: usize, len: usize) {
    // A cached frame would otherwise still be handed out after the bitmap bit
    // was set, so empty every magazine first.
    flush_magazines();

    let first = start / FRAME_SIZE;
    let last = (start + len).div_ceil(FRAME_SIZE);
    let used = ALLOCATOR.lock().reserve_range(first, last);
    if used != 0 {
        FREE.fetch_sub(used, Ordering::AcqRel);
    }
}

/// Exercise the per-CPU magazines once `cpu::init` has enabled them.
///
/// Runs before worker threads and interrupts start, so the calling CPU is the
/// only allocator and the reuse order is deterministic.
pub fn cache_self_test() {
    let mut first = [0usize; 8];
    for slot in &mut first {
        *slot = alloc_frame().expect("frames: magazine alloc");
    }
    for (i, &addr) in first.iter().enumerate() {
        assert!(addr != 0, "frames: magazine returned a null frame");
        for &other in &first[..i] {
            assert_ne!(addr, other, "frames: magazine returned a duplicate");
        }
    }

    for &addr in &first {
        free_frame(addr);
    }

    let mut again = [0usize; 8];
    for slot in &mut again {
        *slot = alloc_frame().expect("frames: magazine reuse");
    }
    for (i, &addr) in again.iter().enumerate() {
        assert!(
            first.contains(&addr),
            "frames: magazine did not reuse a just-freed frame"
        );
        for &other in &again[..i] {
            assert_ne!(addr, other, "frames: magazine reused a frame twice");
        }
    }

    for &addr in &again {
        free_frame(addr);
    }

    // Cross-CPU duplicate free: two CPUs racing to free one frame must have
    // exactly one winner. Drive the second CPU's path directly; the ownership
    // CAS must reject it before it reaches that CPU's magazine.
    let victim = alloc_frame().expect("frames: double-free alloc");
    free_frame(victim);
    let local_after_first = MAGAZINES[0].lock().len;
    free_frame(victim);
    assert_eq!(
        MAGAZINES[0].lock().len,
        local_after_first,
        "frames: same-CPU double free was cached twice"
    );
    let other_before = MAGAZINES[1].lock().len;
    cached_free(1, victim);
    assert_eq!(
        MAGAZINES[1].lock().len,
        other_before,
        "frames: cross-CPU double free was cached"
    );

    println!("    frames : ok (magazines)");
}

pub struct Stats {
    pub total: usize,
    pub used: usize,
    pub free: usize,
}

pub fn stats() -> Stats {
    let total = ALLOCATOR.lock().total * FRAME_SIZE;
    // Cached frames are available through this CPU or by stealing, so report
    // them as free rather than as used.
    let free = free_frames() * FRAME_SIZE;
    Stats {
        total,
        used: total.saturating_sub(free),
        free,
    }
}
