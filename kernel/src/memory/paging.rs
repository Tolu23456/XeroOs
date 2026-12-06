//! 4-level x86_64 paging.
//!
//! The kernel owns a small root table in `.bss` that identity-maps the first
//! 1 GiB with 2 MiB huge pages. `map_page` and `unmap_page` split huge pages on
//! demand and allocate page tables from the frame allocator.
//!
//! Because the kernel still runs on its identity map, every table frame is
//! directly addressable at its physical address.
//!
//! M3 serialises page-table walks with a spinlock. The lock also disables
//! interrupts, so a timer tick cannot preempt a thread in the middle of a walk.
//! TLB shootdown for other CPUs is still a later concern: M3 only adds mappings
//! before an AP starts using them.

static PAGING: SpinLock<()> = SpinLock::new(());

use crate::arch::x86_64::{invlpg, read_cr3, write_cr3};
use crate::memory::frame;
use crate::sync::SpinLock;

pub const PRESENT: u64 = 1 << 0;
pub const WRITABLE: u64 = 1 << 1;
#[allow(dead_code)]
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
static mut PDPT: PageTable = PageTable::zeroed();
static mut PD: PageTable = PageTable::zeroed();

unsafe fn pml4() -> *mut PageTable {
    // SAFETY: taking the address of a static mut does not read or write it.
    core::ptr::addr_of_mut!(PML4)
}

/// Install the kernel's own page tables.
pub fn init() {
    unsafe {
        let pml4 = core::ptr::addr_of_mut!(PML4);
        let pdpt = core::ptr::addr_of_mut!(PDPT);
        let pd = core::ptr::addr_of_mut!(PD);

        (*pml4).entries[0] = pdpt as u64 | PRESENT | WRITABLE;
        (*pdpt).entries[0] = pd as u64 | PRESENT | WRITABLE;

        for i in 0..512 {
            (*pd).entries[i] = (i as u64 * 0x20_0000) | PRESENT | WRITABLE | HUGE;
        }

        // Switch to the kernel tables. This also flushes the TLB.
        write_cr3(pml4 as u64);
    }
}

unsafe fn next_table(
    table: *mut PageTable,
    index: usize,
    create: bool,
) -> Option<*mut PageTable> {
    // SAFETY: `table` points at a valid page table in identity-mapped memory.
    unsafe {
        let entry = (*table).entries[index];
        if entry & PRESENT != 0 {
            if entry & HUGE != 0 {
                return None;
            }
            return Some((entry & ADDR_MASK) as *mut PageTable);
        }
        if !create {
            return None;
        }
        let frame = frame::alloc_frame()?;
        let next = frame as *mut PageTable;
        // `alloc_frame` returns a zeroed frame, so the table starts empty.
        (*table).entries[index] = frame as u64 | PRESENT | WRITABLE;
        Some(next)
    }
}

/// Replace a 2 MiB huge-page entry with a table of 4 KiB entries.
unsafe fn split_huge(pd: *mut PageTable, index: usize) {
    // SAFETY: `pd` is a valid page-directory table.
    unsafe {
        let entry = (*pd).entries[index];
        if entry & HUGE == 0 {
            return;
        }

        let base = entry & ADDR_MASK;
        let flags = entry & FLAG_MASK & !HUGE;
        let frame = frame::alloc_frame().expect("out of frames while splitting a huge page");
        let pt = frame as *mut PageTable;

        for i in 0..512 {
            (*pt).entries[i] = (base + (i as u64) * 4096) | flags;
        }
        (*pd).entries[index] = frame as u64 | flags;

        // The CPU may hold a cached huge-page translation for this region.
        write_cr3(read_cr3());
    }
}

/// Physical address of the kernel's PML4. The kernel is identity mapped, so
/// this is also the virtual address of the table.
pub fn pml4_phys() -> usize {
    core::ptr::addr_of!(PML4) as usize
}

/// Map one 4 KiB page. `virt` and `phys` must be 4 KiB aligned.
pub fn map_page(virt: usize, phys: usize, flags: u64) {
    assert_eq!(virt & 0xFFF, 0, "map_page: unaligned virtual address");
    assert_eq!(phys & 0xFFF, 0, "map_page: unaligned physical address");

    let _guard = PAGING.lock();

    // SAFETY: the kernel page tables are valid and the paging lock is held.
    unsafe {
        let root = pml4();
        let pdpt = next_table(root, (virt >> 39) & 0x1FF, true)
            .expect("out of frames for a PDPT");
        let pd = next_table(pdpt, (virt >> 30) & 0x1FF, true)
            .expect("out of frames for a PD");

        let pd_index = (virt >> 21) & 0x1FF;
        let pd_entry = (*pd).entries[pd_index];
        if pd_entry & PRESENT != 0 && pd_entry & HUGE != 0 {
            split_huge(pd, pd_index);
        }

        let pt = next_table(pd, pd_index, true).expect("out of frames for a PT");
        (*pt).entries[(virt >> 12) & 0x1FF] = phys as u64 | flags | PRESENT;
        invlpg(virt as u64);
    }
}

/// Remove a 4 KiB mapping and return the physical frame it pointed at.
pub fn unmap_page(virt: usize) -> Option<usize> {
    assert_eq!(virt & 0xFFF, 0, "unmap_page: unaligned virtual address");

    let _guard = PAGING.lock();

    // SAFETY: the kernel page tables are valid and the paging lock is held.
    unsafe {
        let root = pml4();
        let pdpt = next_table(root, (virt >> 39) & 0x1FF, false)?;
        let pd = next_table(pdpt, (virt >> 30) & 0x1FF, false)?;

        let pd_index = (virt >> 21) & 0x1FF;
        let pd_entry = (*pd).entries[pd_index];
        if pd_entry & PRESENT != 0 && pd_entry & HUGE != 0 {
            split_huge(pd, pd_index);
        }

        let pt = next_table(pd, pd_index, false)?;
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

        let pdpt = (e4 & ADDR_MASK) as *const PageTable;
        let e3 = (*pdpt).entries[(virt >> 30) & 0x1FF];
        if e3 & PRESENT == 0 {
            return None;
        }
        if e3 & HUGE != 0 {
            return Some((e3 & ADDR_MASK) as usize | (virt & 0x3FFF_FFFF));
        }

        let pd = (e3 & ADDR_MASK) as *const PageTable;
        let e2 = (*pd).entries[(virt >> 21) & 0x1FF];
        if e2 & PRESENT == 0 {
            return None;
        }
        if e2 & HUGE != 0 {
            return Some((e2 & ADDR_MASK) as usize | (virt & 0x1F_FFFF));
        }

        let pt = (e2 & ADDR_MASK) as *const PageTable;
        let e1 = (*pt).entries[(virt >> 12) & 0x1FF];
        if e1 & PRESENT == 0 {
            return None;
        }
        Some((e1 & ADDR_MASK) as usize | (virt & 0xFFF))
    }
}
