//! 4-level x86_64 paging.
//!
//! The kernel owns a small root table in `.bss`. It maps the first 1 GiB of
//! physical memory twice with 2 MiB huge pages: once at the higher-half base
//! (`KERNEL_BASE`) where the kernel image is linked, and once as a bootstrap
//! identity map for low-memory structures such as the AP trampoline. Both
//! mappings share one page directory. `map_page` and `unmap_page` split huge
//! pages on demand and allocate page tables from the frame allocator.
//!
//! Page-table entries always hold physical addresses; code reaches the tables
//! through the direct map, so `next_table` converts with `phys_to_virt`.
//!
//! The paging lock disables interrupts, so a timer tick cannot preempt a thread
//! in the middle of a walk. TLB shootdown for other CPUs is still a later
//! concern: the kernel only adds mappings before an AP starts using them.

use crate::arch::x86_64::{invlpg, write_cr3};
use crate::memory::frame;
use crate::memory::{phys_to_virt, virt_to_phys};
use crate::sync::SpinLock;

static PAGING: SpinLock<()> = SpinLock::new(());

pub const PRESENT: u64 = 1 << 0;
pub const WRITABLE: u64 = 1 << 1;
pub const USER: u64 = 1 << 2;
pub const HUGE: u64 = 1 << 7;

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
static mut PD: PageTable = PageTable::zeroed();

unsafe fn pml4() -> *mut PageTable {
    // SAFETY: taking the address of a static mut does not read or write it.
    core::ptr::addr_of_mut!(PML4)
}

/// Install the kernel's own page tables.
///
/// PML4[511] is the higher-half kernel/direct map; PML4[0] keeps a bootstrap
/// identity map for low memory. Both PDPTs point at the same 1 GiB page
/// directory, so splitting a huge page updates both aliases consistently.
pub fn init() {
    unsafe {
        let pml4 = core::ptr::addr_of_mut!(PML4);
        let pdpt_lo = core::ptr::addr_of_mut!(PDPT_LO);
        let pdpt_hi = core::ptr::addr_of_mut!(PDPT_HI);
        let pd = core::ptr::addr_of_mut!(PD);

        let pml4_phys = virt_to_phys(pml4 as usize) as u64;
        let pdpt_lo_phys = virt_to_phys(pdpt_lo as usize) as u64;
        let pdpt_hi_phys = virt_to_phys(pdpt_hi as usize) as u64;
        let pd_phys = virt_to_phys(pd as usize) as u64;

        (*pml4).entries[0] = pdpt_lo_phys | PRESENT | WRITABLE;
        (*pml4).entries[511] = pdpt_hi_phys | PRESENT | WRITABLE;
        (*pdpt_lo).entries[0] = pd_phys | PRESENT | WRITABLE;
        (*pdpt_hi).entries[510] = pd_phys | PRESENT | WRITABLE;

        for i in 0..512 {
            (*pd).entries[i] = (i as u64 * 0x20_0000) | PRESENT | WRITABLE | HUGE;
        }

        // Switch to the kernel tables. This also flushes the TLB.
        write_cr3(pml4_phys);
    }
}

unsafe fn next_table(
    table: *mut PageTable,
    index: usize,
    create: bool,
    user: bool,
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
        let frame = frame::alloc_frame()?;
        let next = phys_to_virt(frame) as *mut PageTable;
        // `alloc_frame` returns a zeroed frame, so the table starts empty.
        let mut flags = PRESENT | WRITABLE;
        if user {
            flags |= USER;
        }
        (*table).entries[index] = frame as u64 | flags;
        Some(next)
    }
}

/// Replace a 2 MiB huge-page entry with a table of 4 KiB entries.
///
/// `virt` is any address inside the huge page; it is used to invalidate the
/// cached huge-page translation. Only this CPU is flushed — callers that map
/// into a table another CPU is using must also shoot it down.
unsafe fn split_huge(pd: *mut PageTable, index: usize, virt: usize, user: bool) {
    // SAFETY: `pd` is a valid page-directory table.
    unsafe {
        let entry = (*pd).entries[index];
        if entry & HUGE == 0 {
            return;
        }

        let base = entry & ADDR_MASK;
        let mut flags = entry & FLAG_MASK & !HUGE;
        if user {
            flags |= USER;
        }
        let frame = frame::alloc_frame().expect("out of frames while splitting a huge page");
        let pt = phys_to_virt(frame) as *mut PageTable;

        for i in 0..512 {
            (*pt).entries[i] = (base + (i as u64) * 4096) | flags;
        }
        (*pd).entries[index] = frame as u64 | flags;

        // Invalidate the huge-page translation. A full CR3 reload would flush
        // every TLB entry; INVLPG on the affected page is enough.
        invlpg(virt as u64);
    }
}

/// Physical address of the kernel's PML4, for `CR3` and the AP trampoline.
pub fn pml4_phys() -> usize {
    virt_to_phys(core::ptr::addr_of!(PML4) as usize)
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

/// Map one 4 KiB page while the caller holds the paging lock.
///
/// # Safety
/// The paging lock must be held and both addresses must be 4 KiB aligned.
unsafe fn map_page_locked(virt: usize, phys: usize, flags: u64) {
    let user = flags & USER != 0;
    // SAFETY: the kernel page tables are valid and the paging lock is held.
    unsafe {
        let root = pml4();
        let pdpt = next_table(root, (virt >> 39) & 0x1FF, true, user)
            .expect("out of frames for a PDPT");
        let pd = next_table(pdpt, (virt >> 30) & 0x1FF, true, user)
            .expect("out of frames for a PD");

        let pd_index = (virt >> 21) & 0x1FF;
        let pd_entry = (*pd).entries[pd_index];
        if pd_entry & PRESENT != 0 && pd_entry & HUGE != 0 {
            split_huge(pd, pd_index, virt, user);
        }

        let pt = next_table(pd, pd_index, true, user).expect("out of frames for a PT");
        (*pt).entries[(virt >> 12) & 0x1FF] = phys as u64 | flags | PRESENT;
        invlpg(virt as u64);
    }
}

/// Map one 4 KiB page. `virt` and `phys` must be 4 KiB aligned.
pub fn map_page(virt: usize, phys: usize, flags: u64) {
    assert_eq!(virt & 0xFFF, 0, "map_page: unaligned virtual address");
    assert_eq!(phys & 0xFFF, 0, "map_page: unaligned physical address");

    let _guard = PAGING.lock();
    // SAFETY: the lock is held and the addresses were checked.
    unsafe { map_page_locked(virt, phys, flags) };
}

/// Map a list of 4 KiB pages starting at `virt`, taking the paging lock once.
///
/// `phys` may be non-contiguous. The pages are mapped in order:
/// `virt + i * 4096 -> phys[i]`.
pub fn map_pages(virt: usize, phys: &[usize], flags: u64) {
    assert_eq!(virt & 0xFFF, 0, "map_pages: unaligned virtual address");

    let _guard = PAGING.lock();
    for (i, &page) in phys.iter().enumerate() {
        assert_eq!(page & 0xFFF, 0, "map_pages: unaligned physical address");
        // SAFETY: the lock is held and this page's addresses were checked.
        unsafe { map_page_locked(virt + i * 4096, page, flags) };
    }
}

/// Remove a 4 KiB mapping and return the physical frame it pointed at.
pub fn unmap_page(virt: usize) -> Option<usize> {
    assert_eq!(virt & 0xFFF, 0, "unmap_page: unaligned virtual address");

    let _guard = PAGING.lock();

    // SAFETY: the kernel page tables are valid and the paging lock is held.
    unsafe {
        let root = pml4();
        let pdpt = next_table(root, (virt >> 39) & 0x1FF, false, false)?;
        let pd = next_table(pdpt, (virt >> 30) & 0x1FF, false, false)?;

        let pd_index = (virt >> 21) & 0x1FF;
        let pd_entry = (*pd).entries[pd_index];
        if pd_entry & PRESENT != 0 && pd_entry & HUGE != 0 {
            split_huge(pd, pd_index, virt, false);
        }

        let pt = next_table(pd, pd_index, false, false)?;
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

/// Translate a virtual address using the kernel page tables.
pub fn translate(virt: usize) -> Option<usize> {
    let _guard = PAGING.lock();

    // SAFETY: the kernel page tables are valid and the paging lock is held.
    unsafe {
        let root = pml4();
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
            return Some((e3 & ADDR_MASK) as usize | (virt & 0x3FFF_FFFF));
        }

        let pd = phys_to_virt((e3 & ADDR_MASK) as usize) as *const PageTable;
        let e2 = (*pd).entries[(virt >> 21) & 0x1FF];
        if e2 & PRESENT == 0 {
            return None;
        }
        if e2 & HUGE != 0 {
            return Some((e2 & ADDR_MASK) as usize | (virt & 0x1F_FFFF));
        }

        let pt = phys_to_virt((e2 & ADDR_MASK) as usize) as *const PageTable;
        let e1 = (*pt).entries[(virt >> 12) & 0x1FF];
        if e1 & PRESENT == 0 {
            return None;
        }
        Some((e1 & ADDR_MASK) as usize | (virt & 0xFFF))
    }
}
