//! Memory subsystem: physical frames, paging, and the kernel heap.

pub mod multiboot;

mod frame;
mod heap;
mod paging;

pub use frame::{
    alloc_frame, cache_self_test, enable_local_cache, free_frame, free_frames, kernel_end,
    overlaps_usable_ram, reserve, stats, RESERVE_FRAMES,
};
pub use paging::{
    copy_entry, create_root, drop_identity, map_kernel_trampoline, map_page, map_page_in,
    map_pages, pages_have_flags, protect_pages_in, pml4_phys, prune_empty_tables_in_domain,
    range_free, translate, translate_flags_in, translate_in, unmap_page, unmap_page_in,
    unmap_page_in_domain, with_mapped_pages, NX, PRESENT, PCD, PWT, USER, WRITABLE,
};

use multiboot::MultibootInfo;

/// Placeholder in writable data for the W^X self-test. Its address must resolve
/// to a writable, no-execute page.
static WX_PROBE: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Base of the kernel's higher-half direct map. Physical address `p` is also
/// visible at `KERNEL_BASE + p`, and the kernel image is linked at
/// `KERNEL_BASE + 1 MiB`.
pub const KERNEL_BASE: usize = 0xFFFF_FFFF_8000_0000;

/// Map a physical address into the kernel's direct map.
pub const fn phys_to_virt(phys: usize) -> usize {
    KERNEL_BASE + phys
}

/// Recover the physical address of a direct-map (or kernel-image) pointer.
pub const fn virt_to_phys(virt: usize) -> usize {
    virt - KERNEL_BASE
}

/// Bring up memory, in dependency order, then prove it works.
pub fn init(mbi_addr: u32) {
    // SAFETY: the boot stub hands us the multiboot info pointer it received.
    let mbi = unsafe { MultibootInfo::from_addr(mbi_addr) };

    frame::init(mbi);
    paging::init();
    heap::init();

    report();
    self_test();
}

fn report() {
    let stats = frame::stats();
    const MIB: usize = 1024 * 1024;
    let total_mib = stats.total / MIB;
    let used_mib = stats.used.div_ceil(MIB);
    let free_mib = stats.free / MIB;
    println!("  kernel end      : {:#010x}", kernel_end());
    println!(
        "  physical memory : {} MiB total, {} MiB used, {} MiB free",
        total_mib, used_mib, free_mib,
    );
}

fn self_test() {
    println!("  memory self-tests:");

    // Frames: two distinct zeroed frames, then reuse after free.
    let a = alloc_frame().expect("frame self-test: alloc a");
    let b = alloc_frame().expect("frame self-test: alloc b");
    assert_ne!(a, b, "frame self-test: duplicate frame");
    // SAFETY: both frames are reachable through the direct map and owned by us.
    let a_virt = phys_to_virt(a) as *mut u64;
    unsafe {
        assert_eq!(core::ptr::read_volatile(a_virt), 0);
        core::ptr::write_volatile(a_virt, 0xDEAD_BEEF_DEAD_BEEF);
        assert_eq!(core::ptr::read_volatile(a_virt), 0xDEAD_BEEF_DEAD_BEEF);
    }
    free_frame(a);
    free_frame(b);
    let c = alloc_frame().expect("frame self-test: alloc c");
    assert!(c == a || c == b, "frame self-test: freed frame not reused");
    free_frame(c);
    println!("    frames : ok");

    // Paging: map a fresh frame at a virtual address outside the identity map.
    let phys = alloc_frame().expect("paging self-test: alloc frame");
    let virt = 0x4000_0000; // exactly 1 GiB
    assert_eq!(translate(virt), None);
    map_page(virt, phys, WRITABLE | NX);
    assert_eq!(translate(virt), Some(phys));
    // SAFETY: `virt` now maps `phys`, which we own.
    unsafe {
        core::ptr::write_volatile(virt as *mut u32, 0xDEAD_BEEF);
        assert_eq!(core::ptr::read_volatile(virt as *const u32), 0xDEAD_BEEF);
    }
    assert_eq!(unmap_page(virt), Some(phys));
    assert_eq!(translate(virt), None);
    free_frame(phys);
    println!("    paging : ok");

    // Splitting a 2 MiB identity-map page must preserve the rest of it.
    let phys = alloc_frame().expect("split self-test: alloc frame");
    let virt = 0x3FF0_0000; // inside the last 2 MiB of the identity map
    map_page(virt, phys, WRITABLE | NX);
    // SAFETY: `virt` now maps `phys`, which we own.
    unsafe {
        core::ptr::write_volatile(virt as *mut u32, 0x1234_5678);
        assert_eq!(core::ptr::read_volatile(virt as *const u32), 0x1234_5678);
    }
    assert_eq!(unmap_page(virt), Some(phys));
    assert_eq!(translate(virt), None);
    free_frame(phys);
    println!("    split  : ok");

    // Range mapping: several non-contiguous frames under one lock.
    let virt = 0x5000_0000; // 1.25 GiB
    let frames = [
        alloc_frame().expect("range self-test: alloc 0"),
        alloc_frame().expect("range self-test: alloc 1"),
        alloc_frame().expect("range self-test: alloc 2"),
    ];
    map_pages(virt, &frames, WRITABLE);
    for (i, &frame) in frames.iter().enumerate() {
        let page = virt + i * 4096;
        assert_eq!(translate(page), Some(frame));
        // SAFETY: `page` maps `frame`, which we own.
        unsafe {
            core::ptr::write_volatile(page as *mut u32, 0xABCD_0000 | i as u32);
            assert_eq!(
                core::ptr::read_volatile(page as *const u32),
                0xABCD_0000 | i as u32
            );
        }
    }
    for (i, &frame) in frames.iter().enumerate() {
        assert_eq!(unmap_page(virt + i * 4096), Some(frame));
        free_frame(frame);
    }
    println!("    range  : ok");

    // Heap: dynamic allocation through the global allocator.
    let mut values = alloc::vec::Vec::new();
    for i in 0..1024u32 {
        values.push(i);
    }
    assert_eq!(values.len(), 1024);
    assert_eq!(values[512], 512);
    drop(values);
    println!("    heap   : ok");

    // Kernel W^X: the image carries per-section permissions, and the direct map
    // is writable but never executable. These are the bits CR0.WP and EFER.NXE
    // act on, so checking the leaf entries proves the mapping policy.
    let root = pml4_phys();
    let (_, text) = translate_flags_in(root, self_test as *const () as usize)
        .expect("wx self-test: text is unmapped");
    assert_eq!(text & WRITABLE, 0, "wx self-test: text is writable");
    assert_eq!(text & NX, 0, "wx self-test: text is non-executable");

    let (_, data) = translate_flags_in(root, core::ptr::addr_of!(WX_PROBE) as usize)
        .expect("wx self-test: data is unmapped");
    assert_ne!(data & WRITABLE, 0, "wx self-test: data is read-only");
    assert_ne!(data & NX, 0, "wx self-test: data is executable");

    let frame = alloc_frame().expect("wx self-test: alloc frame");
    let (_, direct) = translate_flags_in(root, phys_to_virt(frame))
        .expect("wx self-test: direct map is missing");
    assert_ne!(direct & WRITABLE, 0, "wx self-test: direct map is read-only");
    assert_ne!(direct & NX, 0, "wx self-test: direct map is executable");
    free_frame(frame);
    println!("    wx     : ok (text RX, data and direct map NX)");
}
