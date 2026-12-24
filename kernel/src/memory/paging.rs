//! 4-level x86_64 paging.
//!
//! The kernel owns a root table in `.bss`. It maps the first 1 GiB of physical
//! memory twice with 2 MiB huge pages: once at the higher-half base
//! (`KERNEL_BASE`) as the direct map, and once as a bootstrap identity map for
//! low-memory structures such as the AP trampoline. The two mappings use
//! separate page directories so the direct map can be non-executable without
//! breaking the trampoline. The kernel image shares the direct map, so its huge
//! pages are split to give `.text` execute-only rights and everything else a
//! no-execute mapping. `map_page` and `unmap_page` split huge pages on demand
//! and allocate page tables from the frame allocator.
//!
//! The same walk also runs against a domain-owned root. A domain root is a
//! physical PML4 address; callers reach it through the direct map. Page-table
//! frames allocated for a domain are charged to it, so a mapping can fail
//! locally instead of draining the system.
//!
//! Page-table entries always hold physical addresses; code reaches the tables
//! through the direct map, so `next_table` converts with `phys_to_virt`.
//!
//! The paging lock disables interrupts, so a timer tick cannot preempt a thread
//! in the middle of a walk. TLB shootdown for other CPUs is still a later
//! concern: the kernel only adds mappings before an AP starts using them.

use crate::arch::x86_64::{invlpg, write_cr3};
use crate::domain::Domain;
use crate::memory::frame;
use crate::memory::{phys_to_virt, virt_to_phys};
use crate::sync::SpinLock;

static PAGING: SpinLock<()> = SpinLock::new(());

pub const PRESENT: u64 = 1 << 0;
pub const WRITABLE: u64 = 1 << 1;
pub const USER: u64 = 1 << 2;
/// Page-level write-through. Together with `PCD` this selects the uncached
/// memory type, which is what a device BAR needs.
pub const PWT: u64 = 1 << 3;
/// Page-level cache disable.
pub const PCD: u64 = 1 << 4;
pub const HUGE: u64 = 1 << 7;
/// No-execute; only meaningful once `EFER.NXE` is set.
pub const NX: u64 = 1 << 63;

const ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;
const FLAG_MASK: u64 = 0xFFF;

#[repr(C, align(4096))]
struct PageTable {
    entries: [u64; 512],
}

impl PageTable {
    const fn zeroed() -> Self {
        Self { entries: [0; 512] }
    }
}

static mut PML4: PageTable = PageTable::zeroed();
static mut PDPT_LO: PageTable = PageTable::zeroed();
static mut PDPT_HI: PageTable = PageTable::zeroed();
static mut PD_LO: PageTable = PageTable::zeroed();
static mut PD_HI: PageTable = PageTable::zeroed();

const HUGE_SIZE: usize = 0x20_0000;

unsafe fn pml4() -> *mut PageTable {
    // SAFETY: taking the address of a static mut does not read or write it.
    core::ptr::addr_of_mut!(PML4)
}

extern "C" {
    static __text_start: u8;
    static __rodata_start: u8;
    static __data_start: u8;
}

/// Install the kernel's own page tables.
///
/// Two independent mappings cover the first 1 GiB:
///
/// - `PML4[0]` is a bootstrap identity map used by the boot stub and the AP
///   trampoline. It is removed once every AP is online.
/// - `PML4[511]` is the higher-half direct map at `KERNEL_BASE`. It is
///   writable but non-executable, so pointers the kernel gets from
///   `phys_to_virt` can never be used to run code.
///
/// The kernel image itself lives inside the higher-half map at
/// `KERNEL_BASE + 1 MiB`. Its huge pages are split so `.text` is read-only and
/// executable while `.rodata`, `.data`, and `.bss` are no-execute. There is no
/// second, writable alias of text, which is what makes the W^X claim real.
pub fn init() {
    unsafe {
        let pml4 = core::ptr::addr_of_mut!(PML4);
        let pdpt_lo = core::ptr::addr_of_mut!(PDPT_LO);
        let pdpt_hi = core::ptr::addr_of_mut!(PDPT_HI);
        let pd_lo = core::ptr::addr_of_mut!(PD_LO);
        let pd_hi = core::ptr::addr_of_mut!(PD_HI);

        let pml4_phys = virt_to_phys(pml4 as usize) as u64;
        let pdpt_lo_phys = virt_to_phys(pdpt_lo as usize) as u64;
        let pdpt_hi_phys = virt_to_phys(pdpt_hi as usize) as u64;
        let pd_lo_phys = virt_to_phys(pd_lo as usize) as u64;
        let pd_hi_phys = virt_to_phys(pd_hi as usize) as u64;

        (*pml4).entries[0] = pdpt_lo_phys | PRESENT | WRITABLE;
        (*pml4).entries[511] = pdpt_hi_phys | PRESENT | WRITABLE;
        (*pdpt_lo).entries[0] = pd_lo_phys | PRESENT | WRITABLE;
        (*pdpt_hi).entries[510] = pd_hi_phys | PRESENT | WRITABLE;

        // The identity map stays executable: the AP trampoline runs from
        // physical 0x7000 until it jumps into the higher half. It is removed
        // before user threads start.
        for i in 0..512 {
            (*pd_lo).entries[i] = (i as u64 * HUGE_SIZE as u64) | PRESENT | WRITABLE | HUGE;
        }

        // The direct map is data-only. Anything reached through `phys_to_virt`
        // is a frame, a page table, or a device structure, never code.
        for i in 0..512 {
            (*pd_hi).entries[i] =
                (i as u64 * HUGE_SIZE as u64) | PRESENT | WRITABLE | HUGE | NX;
        }

        protect_image(pd_hi);

        // Switch to the kernel tables. This also flushes the TLB.
        write_cr3(pml4_phys);
    }
}

/// Replace the image's 2 MiB pages with 4 KiB pages carrying section rights.
///
/// The linker exposes the boundaries already page-aligned, so each page falls
/// in exactly one of: low memory (writable, NX), text (read-only, executable),
/// read-only data (read-only, NX), or writable data/bss (writable, NX).
fn protect_image(pd: *mut PageTable) {
    let text_start = crate::memory::virt_to_phys(core::ptr::addr_of!(__text_start) as usize);
    let rodata_start = crate::memory::virt_to_phys(core::ptr::addr_of!(__rodata_start) as usize);
    let data_start = crate::memory::virt_to_phys(core::ptr::addr_of!(__data_start) as usize);
    let image_end = crate::memory::kernel_end();

    debug_assert!(text_start < rodata_start && rodata_start <= data_start);
    debug_assert!(data_start < image_end);

    let first = text_start / HUGE_SIZE;
    let last = image_end.div_ceil(HUGE_SIZE);

    for index in first..last {
        let base = index * HUGE_SIZE;
        // SAFETY: `pd` is the higher-half page directory under construction and
        // the paging lock is not needed before the tables are installed.
        unsafe {
            if !split_huge(pd, index, crate::memory::phys_to_virt(base), false, None) {
                panic!("protect_image: out of frames");
            }

            let entry = (*pd).entries[index];
            let pt = crate::memory::phys_to_virt((entry & ADDR_MASK) as usize) as *mut PageTable;
            for i in 0..512 {
                let phys = base + i * 4096;
                (*pt).entries[i] = phys as u64 | image_flags(phys, text_start, rodata_start, data_start);
            }
        }
    }
}

/// Permissions for one kernel image page, by owning section.
fn image_flags(phys: usize, text_start: usize, rodata_start: usize, data_start: usize) -> u64 {
    if phys < text_start {
        PRESENT | WRITABLE | NX
    } else if phys < rodata_start {
        // Executable text; `WRITABLE` is clear so CR0.WP rejects writes.
        PRESENT
    } else if phys < data_start {
        PRESENT | NX
    } else {
        PRESENT | WRITABLE | NX
    }
}

/// Allocate a page-table frame, charging it to `domain` when one is given.
fn alloc_table(domain: Option<&Domain>) -> Option<usize> {
    match domain {
        Some(domain) => domain.alloc_table_frame(),
        None => frame::alloc_frame(),
    }
}

unsafe fn next_table(
    table: *mut PageTable,
    index: usize,
    create: bool,
    user: bool,
    domain: Option<&Domain>,
) -> Option<*mut PageTable> {
    // SAFETY: `table` points at a valid page table reached through the direct map.
    unsafe {
        let entry = (*table).entries[index];
        if entry & PRESENT != 0 {
            if entry & HUGE != 0 {
                return None;
            }
            // A user mapping needs the USER bit at every level.
            if user && entry & USER == 0 {
                (*table).entries[index] = entry | USER;
            }
            return Some(phys_to_virt((entry & ADDR_MASK) as usize) as *mut PageTable);
        }
        if !create {
            return None;
        }
        let phys = alloc_table(domain)?;
        let next = phys_to_virt(phys) as *mut PageTable;
        // The frame allocator returns a zeroed frame, so the table is empty.
        let mut flags = PRESENT | WRITABLE;
        if user {
            flags |= USER;
        }
        (*table).entries[index] = phys as u64 | flags;
        Some(next)
    }
}

/// Replace a 2 MiB huge-page entry with a table of 4 KiB entries.
///
/// `virt` is any address inside the huge page; it is used to invalidate the
/// cached huge-page translation. Only this CPU is flushed — callers that map
/// into a table another CPU is using must also shoot it down.
unsafe fn split_huge(
    pd: *mut PageTable,
    index: usize,
    virt: usize,
    user: bool,
    domain: Option<&Domain>,
) -> bool {
    // SAFETY: `pd` is a valid page-directory table.
    unsafe {
        let entry = (*pd).entries[index];
        if entry & HUGE == 0 {
            return true;
        }

        let base = entry & ADDR_MASK;
        let mut flags = entry & FLAG_MASK & !HUGE;
        if user {
            flags |= USER;
        }
        // NX is a leaf property. Preserve it on the new 4 KiB entries but keep
        // it off the page-directory entry, which points at a table.
        let leaf_flags = flags | (entry & NX);
        let Some(frame) = alloc_table(domain) else {
            return false;
        };
        let pt = phys_to_virt(frame) as *mut PageTable;

        for i in 0..512 {
            (*pt).entries[i] = (base + (i as u64) * 4096) | leaf_flags;
        }
        (*pd).entries[index] = frame as u64 | flags;

        // Invalidate the huge-page translation. A full CR3 reload would flush
        // every TLB entry; INVLPG on the affected page is enough.
        invlpg(virt as u64);
        true
    }
}

/// Physical address of the kernel's PML4, for `CR3` and the AP trampoline.
pub fn pml4_phys() -> usize {
    virt_to_phys(core::ptr::addr_of!(PML4) as usize)
}

/// Allocate a zeroed PML4 for a domain, charged to that domain.
pub fn create_root(domain: &Domain) -> Option<usize> {
    domain.alloc_table_frame()
}

/// Copy one PML4 entry from `src` to `dst`.
///
/// Domain roots share the low-half page tables with their user root; after a
/// mapping creates or changes a top-level entry, this propagates it.
pub fn copy_entry(dst: usize, src: usize, index: usize) {
    assert!(index < 512, "copy_entry: index out of range");
    let _guard = PAGING.lock();
    // SAFETY: both roots are valid PML4s reachable through the direct map.
    unsafe {
        let d = phys_to_virt(dst) as *mut PageTable;
        let s = phys_to_virt(src) as *const PageTable;
        (*d).entries[index] = (*s).entries[index];
    }
}

/// Number of 2 MiB pages needed to cover the kernel image and its heap.
fn kernel_image_pages() -> usize {
    let pages = crate::memory::kernel_end().div_ceil(0x20_0000).max(1);
    assert!(pages <= 512, "kernel image exceeds one page directory");
    pages
}

/// Give a user root a supervisor-only view of the kernel image.
///
/// KPTI runs ring 3 with a root that has no direct map. The CPU still needs the
/// entry stub, IDT, GDT, TSS, per-CPU data, and kernel stacks to service an
/// interrupt, so the first few MiB of physical memory are mapped at
/// `KERNEL_BASE` with the USER bit clear. That is the kernel image and the
/// static heap, not the rest of RAM.
///
/// The image's page-directory entries are shared with the kernel root rather
/// than rebuilt as huge pages. The KPTI root therefore carries the same
/// per-section W^X rights (text RX, data NX) for the entry window, and costs
/// only the PDPT and PD frames, which `Domain::destroy` frees. The shared leaf
/// tables are kernel-owned and never modified after boot.
pub fn map_kernel_trampoline(user_root: usize, domain: &Domain) -> bool {
    let _guard = PAGING.lock();

    let Some(pdpt) = domain.alloc_table_frame() else {
        return false;
    };
    let Some(pd) = domain.alloc_table_frame() else {
        return false;
    };

    // SAFETY: the roots and the two fresh tables are reachable through the
    // direct map, and the frames were just allocated to this domain.
    unsafe {
        let root = phys_to_virt(user_root) as *mut PageTable;
        (*root).entries[511] = pdpt as u64 | PRESENT | WRITABLE;

        let pdpt = phys_to_virt(pdpt) as *mut PageTable;
        (*pdpt).entries[510] = pd as u64 | PRESENT | WRITABLE;

        let pd = phys_to_virt(pd) as *mut PageTable;
        let kernel_pd = core::ptr::addr_of!(PD_HI) as *const PageTable;
        for i in 0..kernel_image_pages() {
            (*pd).entries[i] = (*kernel_pd).entries[i];
        }
    }
    true
}

/// Remove the bootstrap identity map (PML4[0]) and flush this CPU's TLB.
///
/// The AP trampoline needs low mappings until it reaches long mode, so this
/// must run only after every AP is online. Other CPUs must reload CR3 through
/// a TLB shootdown.
pub fn drop_identity() {
    let _guard = PAGING.lock();

    // SAFETY: the kernel page tables are valid and the paging lock is held.
    unsafe {
        let root = pml4();
        (*root).entries[0] = 0;
        write_cr3(virt_to_phys(root as usize) as u64);
    }
}

/// Map one 4 KiB page into `root` while the caller holds the paging lock.
///
/// # Safety
/// The paging lock must be held and both addresses must be 4 KiB aligned.
unsafe fn map_page_in_locked(
    root: usize,
    virt: usize,
    phys: usize,
    flags: u64,
    domain: Option<&Domain>,
) -> bool {
    let user = flags & USER != 0;
    // SAFETY: the caller guarantees `root` is a valid PML4.
    unsafe {
        let root = phys_to_virt(root) as *mut PageTable;
        let Some(pdpt) = next_table(root, (virt >> 39) & 0x1FF, true, user, domain) else {
            return false;
        };
        let Some(pd) = next_table(pdpt, (virt >> 30) & 0x1FF, true, user, domain) else {
            return false;
        };

        let pd_index = (virt >> 21) & 0x1FF;
        let pd_entry = (*pd).entries[pd_index];
        if pd_entry & PRESENT != 0 && pd_entry & HUGE != 0 {
            if !split_huge(pd, pd_index, virt, user, domain) {
                return false;
            }
        }

        let Some(pt) = next_table(pd, pd_index, true, user, domain) else {
            return false;
        };
        (*pt).entries[(virt >> 12) & 0x1FF] = phys as u64 | flags | PRESENT;
        invlpg(virt as u64);
        true
    }
}

/// Map one 4 KiB page into `root`. Returns false when a table frame cannot be
/// allocated (for example, the domain is at its hard cap).
pub fn map_page_in(
    root: usize,
    virt: usize,
    phys: usize,
    flags: u64,
    domain: Option<&Domain>,
) -> bool {
    assert_eq!(virt & 0xFFF, 0, "map_page_in: unaligned virtual address");
    assert_eq!(phys & 0xFFF, 0, "map_page_in: unaligned physical address");

    let _guard = PAGING.lock();
    // SAFETY: the lock is held, `root` is a valid PML4, and the addresses were
    // checked.
    unsafe { map_page_in_locked(root, virt, phys, flags, domain) }
}

/// Map one 4 KiB page into the kernel root. `virt` and `phys` must be aligned.
pub fn map_page(virt: usize, phys: usize, flags: u64) {
    assert!(
        map_page_in(pml4_phys(), virt, phys, flags, None),
        "map_page: out of frames"
    );
}

/// Map a list of 4 KiB pages into the kernel root, taking the lock once.
pub fn map_pages(virt: usize, phys: &[usize], flags: u64) {
    assert_eq!(virt & 0xFFF, 0, "map_pages: unaligned virtual address");

    let _guard = PAGING.lock();
    for (i, &page) in phys.iter().enumerate() {
        assert_eq!(page & 0xFFF, 0, "map_pages: unaligned physical address");
        // SAFETY: the lock is held and this page's addresses were checked.
        let ok = unsafe {
            map_page_in_locked(pml4_phys(), virt + i * 4096, page, flags, None)
        };
        assert!(ok, "map_pages: out of frames");
    }
}

/// Whether every entry of a page table is empty.
///
/// # Safety
/// `table` must be a valid table reached through the direct map.
unsafe fn table_empty(table: *const PageTable) -> bool {
    // SAFETY: the caller guarantees `table` is valid.
    unsafe { (*table).entries.iter().all(|entry| entry & PRESENT == 0) }
}

/// Give a reclaimed page-table frame back to the domain that owned it.
///
/// The frame is dropped from `Domain::tables` as well, so `Domain::destroy`
/// does not free it a second time after it has been reallocated.
fn release_table(domain: Option<&Domain>, phys: usize) {
    match domain {
        Some(domain) => domain.release_table_frame(phys),
        None => frame::free_frame(phys),
    }
}

/// Remove a 4 KiB user mapping and reclaim every page-table level that becomes
/// empty.
///
/// `root` is the domain's full root and `user_root` its KPTI root. The low-half
/// tables are shared between the two roots through a copied PML4 entry, so an
/// intermediate table is unlinked once. Only the top-level PML4 entry is copied
/// rather than shared, so it is cleared in both roots before the PDPT is freed.
/// Without this, a long-lived process that maps and unmaps repeatedly would
/// leak a table for every region it ever touched.
pub fn unmap_page_in_domain(
    root: usize,
    user_root: usize,
    virt: usize,
    domain: &Domain,
) -> Option<usize> {
    assert_eq!(virt & 0xFFF, 0, "unmap_page_in_domain: unaligned address");

    let _guard = PAGING.lock();

    // SAFETY: all roots and tables are valid PML4s reachable through the direct
    // map, and the paging lock is held.
    unsafe { walk_user_page(root, user_root, virt, domain, true) }
}

/// Reclaim page-table levels left empty by an earlier leaf clear.
///
/// Exec keeps tables allocated while it can still roll back to the old image.
/// Once the replacement is installed it calls this for the old image's ranges.
/// A table the new image reuses is not empty and stays; a live leaf is never
/// cleared, so calling this for a range the replacement now occupies is
/// harmless.
pub fn prune_empty_tables_in_domain(
    root: usize,
    user_root: usize,
    virt: usize,
    domain: &Domain,
) {
    assert_eq!(
        virt & 0xFFF,
        0,
        "prune_empty_tables_in_domain: unaligned address"
    );

    let _guard = PAGING.lock();

    // SAFETY: all roots and tables are valid PML4s reachable through the direct
    // map, and the paging lock is held.
    unsafe {
        walk_user_page(root, user_root, virt, domain, false);
    }
}

/// Walk to one user leaf, optionally clearing it, and reclaim empty levels.
///
/// # Safety
/// The paging lock must be held and both roots must be valid PML4s reached
/// through the direct map.
unsafe fn walk_user_page(
    root: usize,
    user_root: usize,
    virt: usize,
    domain: &Domain,
    clear_leaf: bool,
) -> Option<usize> {
    // SAFETY: the caller guarantees valid roots and the lock.
    unsafe {
        let root_table = phys_to_virt(root) as *mut PageTable;
        let i4 = (virt >> 39) & 0x1FF;
        let e4 = (*root_table).entries[i4];
        if e4 & PRESENT == 0 {
            return None;
        }
        let pdpt_phys = (e4 & ADDR_MASK) as usize;
        let pdpt = phys_to_virt(pdpt_phys) as *mut PageTable;

        let i3 = (virt >> 30) & 0x1FF;
        let e3 = (*pdpt).entries[i3];
        if e3 & PRESENT == 0 || e3 & HUGE != 0 {
            return None;
        }
        let pd_phys = (e3 & ADDR_MASK) as usize;
        let pd = phys_to_virt(pd_phys) as *mut PageTable;

        let i2 = (virt >> 21) & 0x1FF;
        let e2 = (*pd).entries[i2];
        if e2 & PRESENT == 0 || e2 & HUGE != 0 {
            return None;
        }
        let pt_phys = (e2 & ADDR_MASK) as usize;
        let pt = phys_to_virt(pt_phys) as *mut PageTable;

        let i1 = (virt >> 12) & 0x1FF;
        let entry = (*pt).entries[i1];
        let leaf = entry & PRESENT != 0;
        if clear_leaf {
            // The leaf may already be absent (exec clears it while detaching
            // the old image, then asks for the emptied tables back). Reclaiming
            // empty levels is safe either way.
            if leaf {
                (*pt).entries[i1] = 0;
                invlpg(virt as u64);
            }
        } else if leaf {
            // A live leaf keeps this table non-empty, so there is nothing to
            // reclaim.
            return Some((entry & ADDR_MASK) as usize);
        }

        // Reclaim bottom-up. A table is freed only after its parent entry has
        // been cleared, so another walk can never reach a frame that the
        // allocator may have handed to a new owner.
        if table_empty(pt) {
            (*pd).entries[i2] = 0;
            release_table(Some(domain), pt_phys);

            if table_empty(pd) {
                (*pdpt).entries[i3] = 0;
                release_table(Some(domain), pd_phys);

                if table_empty(pdpt) {
                    (*root_table).entries[i4] = 0;
                    if user_root != root {
                        let kpti = phys_to_virt(user_root) as *mut PageTable;
                        if (*kpti).entries[i4] & ADDR_MASK == e4 & ADDR_MASK {
                            (*kpti).entries[i4] = 0;
                        }
                    }
                    release_table(Some(domain), pdpt_phys);
                }
            }
        }

        Some((entry & ADDR_MASK) as usize)
    }
}

/// Remove a 4 KiB mapping from `root` and return its physical frame.
/// Page-table frames are left in place; use `unmap_page_in_domain` when the
/// domain owns them and the empty tables should be reclaimed.
pub fn unmap_page_in(root: usize, virt: usize) -> Option<usize> {
    assert_eq!(virt & 0xFFF, 0, "unmap_page_in: unaligned address");

    let _guard = PAGING.lock();

    // SAFETY: `root` is a valid PML4 and the paging lock is held.
    unsafe {
        let root = phys_to_virt(root) as *mut PageTable;
        let pdpt = next_table(root, (virt >> 39) & 0x1FF, false, false, None)?;
        let pd = next_table(pdpt, (virt >> 30) & 0x1FF, false, false, None)?;

        let pd_index = (virt >> 21) & 0x1FF;
        let pd_entry = (*pd).entries[pd_index];
        if pd_entry & PRESENT != 0 && pd_entry & HUGE != 0 {
            return None;
        }

        let pt = next_table(pd, pd_index, false, false, None)?;
        let index = (virt >> 12) & 0x1FF;
        let entry = (*pt).entries[index];
        if entry & PRESENT == 0 {
            return None;
        }
        (*pt).entries[index] = 0;
        invlpg(virt as u64);
        Some((entry & ADDR_MASK) as usize)
    }
}

/// Remove a 4 KiB mapping from the kernel root.
pub fn unmap_page(virt: usize) -> Option<usize> {
    unmap_page_in(pml4_phys(), virt)
}

/// Translate `virt` using a root whose `PAGING` lock is already held.
///
/// # Safety
/// The paging lock must be held and `root` must be a valid PML4 reached through
/// the direct map.
unsafe fn translate_flags_locked(root: *const PageTable, virt: usize) -> Option<(usize, u64)> {
    // SAFETY: the caller guarantees `root` is a valid PML4.
    unsafe {
        let e4 = (*root).entries[(virt >> 39) & 0x1FF];
        if e4 & PRESENT == 0 {
            return None;
        }

        let pdpt = phys_to_virt((e4 & ADDR_MASK) as usize) as *const PageTable;
        let e3 = (*pdpt).entries[(virt >> 30) & 0x1FF];
        if e3 & PRESENT == 0 {
            return None;
        }
        if e3 & HUGE != 0 {
            return Some(((e3 & ADDR_MASK) as usize | (virt & 0x3FFF_FFFF), e3));
        }

        let pd = phys_to_virt((e3 & ADDR_MASK) as usize) as *const PageTable;
        let e2 = (*pd).entries[(virt >> 21) & 0x1FF];
        if e2 & PRESENT == 0 {
            return None;
        }
        if e2 & HUGE != 0 {
            return Some(((e2 & ADDR_MASK) as usize | (virt & 0x1F_FFFF), e2));
        }

        let pt = phys_to_virt((e2 & ADDR_MASK) as usize) as *const PageTable;
        let e1 = (*pt).entries[(virt >> 12) & 0x1FF];
        if e1 & PRESENT == 0 {
            return None;
        }
        Some(((e1 & ADDR_MASK) as usize | (virt & 0xFFF), e1))
    }
}

/// Translate a virtual address using `root`, returning the physical address and
/// the leaf entry's flags.
///
/// A huge-page leaf returns the huge entry's flags; callers that need the
/// effective permissions of a 4 KiB page should split it first.
pub fn translate_flags_in(root: usize, virt: usize) -> Option<(usize, u64)> {
    let _guard = PAGING.lock();
    // SAFETY: the lock is held and `root` is a valid PML4.
    unsafe { translate_flags_locked(phys_to_virt(root) as *const PageTable, virt) }
}

/// Whether every page in `[virt, virt + pages * 4096)` is unmapped in `root`.
///
/// One lock is taken for the whole run, so checking a large mapping costs one
/// acquire instead of one per page.
pub fn range_free(root: usize, virt: usize, pages: usize) -> bool {
    if pages == 0 {
        return true;
    }
    let _guard = PAGING.lock();
    // SAFETY: the lock is held and `root` is a valid PML4.
    unsafe {
        let root = phys_to_virt(root) as *const PageTable;
        for i in 0..pages {
            if translate_flags_locked(root, virt + i * 4096).is_some() {
                return false;
            }
        }
    }
    true
}

/// Whether every page in `[start, end)` carries `required` in its leaf entry.
///
/// `start` must be page aligned and `end` exclusive. A single lock covers the
/// whole run, which is the hot path for syscall buffer validation.
pub fn pages_have_flags(root: usize, start: usize, end: usize, required: u64) -> bool {
    if start >= end {
        return true;
    }
    let _guard = PAGING.lock();
    // SAFETY: the lock is held and `root` is a valid PML4.
    unsafe {
        let root = phys_to_virt(root) as *const PageTable;
        let mut page = start;
        while page < end {
            match translate_flags_locked(root, page) {
                Some((_, flags)) if flags & required == required => {}
                _ => return false,
            }
            page += 4096;
        }
    }
    true
}

/// The leaf bits a caller may name when changing a page's permissions.
///
/// The frame address, the accessed and dirty bits, the cache type, and the
/// global bit are not permissions and are never touched.
const PERMISSION_BITS: u64 = WRITABLE | NX | USER;

/// Replace the permission bits of every page in `[virt, virt + pages * 4096)`.
///
/// The frame, the accessed and dirty bits, and the cache type of each leaf
/// are kept: a caller names permissions, not a replacement page. Returns
/// false when any page of the range has no leaf, and writes nothing in that
/// case — a run with a hole in it is refused rather than partly changed, so a
/// program that asked for one permission across a run never silently gets two.
///
/// The KPTI root shares every table below the PML4 with `root`, so one write
/// is visible to both, exactly as it is for `map_page_in`. The local CPU
/// drops its cached translation with `invlpg`; other CPUs need a shootdown,
/// which the caller issues after this returns and the lock is free.
pub fn protect_pages_in(root: usize, virt: usize, pages: usize, flags: u64) -> bool {
    assert_eq!(
        virt & 0xFFF,
        0,
        "protect_pages_in: unaligned virtual address"
    );
    if pages == 0 {
        return true;
    }

    let _guard = PAGING.lock();
    // SAFETY: the lock is held, `root` is a valid PML4, and `virt` is aligned.
    unsafe {
        let table = phys_to_virt(root) as *mut PageTable;
        // Refuse first, so a hole leaves every entry in the run as it was.
        for index in 0..pages {
            if leaf_slot(table, virt + index * 0x1000).is_none() {
                return false;
            }
        }
        for index in 0..pages {
            let addr = virt + index * 0x1000;
            // Checked by the loop above; the lock has not been released.
            let slot = leaf_slot(table, addr).expect("protect_pages_in: leaf");
            let entry = *slot;
            *slot = (entry & !PERMISSION_BITS) | (flags & PERMISSION_BITS) | PRESENT;
            invlpg(addr as u64);
        }
    }
    true
}

/// Walk to the leaf entry slot for `virt`, or `None` when no leaf is present.
///
/// # Safety
/// The paging lock must be held, `root` must be a valid PML4, and `virt` must
/// be 4 KiB aligned. The returned pointer is valid only while the lock is held.
unsafe fn leaf_slot(root: *mut PageTable, virt: usize) -> Option<*mut u64> {
    // SAFETY: the caller guarantees a valid root and the lock.
    unsafe {
        let e4 = (*root).entries[(virt >> 39) & 0x1FF];
        if e4 & PRESENT == 0 {
            return None;
        }
        let pdpt = phys_to_virt((e4 & ADDR_MASK) as usize) as *mut PageTable;
        let e3 = (*pdpt).entries[(virt >> 30) & 0x1FF];
        if e3 & PRESENT == 0 || e3 & HUGE != 0 {
            return None;
        }
        let pd = phys_to_virt((e3 & ADDR_MASK) as usize) as *mut PageTable;
        let e2 = (*pd).entries[(virt >> 21) & 0x1FF];
        if e2 & PRESENT == 0 || e2 & HUGE != 0 {
            return None;
        }
        let pt = phys_to_virt((e2 & ADDR_MASK) as usize) as *mut PageTable;
        let slot = &mut (*pt).entries[(virt >> 12) & 0x1FF];
        if *slot & PRESENT == 0 {
            return None;
        }
        Some(slot)
    }
}

/// Run `body` while every page in `[start, end)` is mapped with `required`.
///
/// The paging lock is the pin. `unmap_page_in_domain`, `prune_revoked_mappings`,
/// reclaim, and `Domain::destroy` all take it before clearing a PTE, so no
/// other CPU can tear the validated range down while `body` touches it. This is
/// what makes a user-buffer copy safe against a remote revocation; disabling
/// local interrupts alone cannot.
///
/// `body` must not take the paging lock itself. `start` is page aligned and
/// `end` exclusive; an empty range runs `body` without the pin.
pub fn with_mapped_pages<R>(
    root: usize,
    start: usize,
    end: usize,
    required: u64,
    body: impl FnOnce() -> R,
) -> Option<R> {
    if start >= end {
        return Some(body());
    }
    assert_eq!(start & 0xFFF, 0, "with_mapped_pages: unaligned start");

    let _guard = PAGING.lock();
    // SAFETY: the lock is held and `root` is a valid PML4.
    unsafe {
        let root = phys_to_virt(root) as *const PageTable;
        let mut page = start;
        while page < end {
            match translate_flags_locked(root, page) {
                Some((_, flags)) if flags & required == required => {}
                _ => return None,
            }
            page += 4096;
        }
    }
    Some(body())
}

/// Translate a virtual address using `root`.
pub fn translate_in(root: usize, virt: usize) -> Option<usize> {
    translate_flags_in(root, virt).map(|(phys, _)| phys)
}

/// Translate a virtual address using the kernel root.
pub fn translate(virt: usize) -> Option<usize> {
    translate_in(pml4_phys(), virt)
}
