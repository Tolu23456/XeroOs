//! Kernel GDT, per-CPU TSS, and the double-fault IST stack.
//!
//! The boot stub and the AP trampoline each install a temporary GDT in low
//! memory. Once the kernel runs from the higher half it installs this GDT, so
//! interrupt delivery and segment reloads no longer depend on the identity map.
//!
//! The GDT also carries one 64-bit TSS descriptor per CPU. The TSS supplies
//! `RSP0`, the kernel stack the CPU switches to on a ring-3 interrupt, and an
//! IST entry for `#DF` so a corrupt kernel stack still has a known-good stack.

use core::arch::{asm, global_asm};

use crate::cpu::MAX_CPUS;

/// 0x00 null, 0x08 kernel code, 0x10 kernel data, 0x18 user data (0x1B),
/// 0x20 user code (0x23), then two slots per CPU for its TSS.
const FIRST_TSS: usize = 5;
const GDT_ENTRIES: usize = FIRST_TSS + 2 * MAX_CPUS;
const GDT_LIMIT: u16 = (GDT_ENTRIES * 8 - 1) as u16;

/// 64-bit TSS layout (Intel SDM 7.2.1). 104 bytes; `RSP0` sits at offset 4.
const TSS_SIZE: usize = 104;
const TSS_RSP0: usize = 4;
const TSS_IST1: usize = 36;
const TSS_IOMAP: usize = 102;

static mut GDT: [u64; GDT_ENTRIES] = {
    let mut gdt = [0u64; GDT_ENTRIES];
    gdt[1] = 0x00AF_9A00_0000_FFFF; // 0x08: kernel 64-bit code (DPL0)
    gdt[2] = 0x00CF_9200_0000_FFFF; // 0x10: kernel data (DPL0)
    gdt[3] = 0x00CF_F200_0000_FFFF; // 0x18: user data (DPL3), selector 0x1B
    gdt[4] = 0x00AF_FA00_0000_FFFF; // 0x20: user 64-bit code (DPL3), selector 0x23
    gdt
};

#[repr(C, align(16))]
struct Tss([u8; TSS_SIZE]);

impl Tss {
    const fn zeroed() -> Self {
        Self([0; TSS_SIZE])
    }
}

static mut TSS: [Tss; MAX_CPUS] = [const { Tss::zeroed() }; MAX_CPUS];

#[repr(C, align(16))]
struct Stack([u8; 8192]);

static mut DF_STACKS: [Stack; MAX_CPUS] = [const { Stack([0; 8192]) }; MAX_CPUS];

#[repr(C, packed)]
struct Pointer {
    limit: u16,
    base: u64,
}

// Reload CS through a far return so the new GDT's code descriptor is actually
// in effect. A far return is the only way to load CS from CPL0; `ljmp` cannot
// take a 64-bit absolute target. The helper preserves the caller's stack: it
// pushes a return target, far-returns to it, and that target does a plain
// `ret` back to the caller.
global_asm!(
    ".pushsection .text",
    ".global xero_reload_cs",
    ".type xero_reload_cs, @function",
    "xero_reload_cs:",
    "push 0x08",
    "lea rax, [rip + 1f]",
    "push rax",
    "retfq",
    "1:",
    "ret",
    ".size xero_reload_cs, . - xero_reload_cs",
    ".popsection",
);

extern "C" {
    fn xero_reload_cs();
}

fn tss_base(cpu: usize) -> u64 {
    // SAFETY: taking the address of a static mut does not read or write it.
    unsafe { (core::ptr::addr_of_mut!(TSS) as *mut Tss).add(cpu) as u64 }
}

fn df_stack_top(cpu: usize) -> u64 {
    // SAFETY: taking the address of a static mut does not read or write it.
    unsafe {
        let base = (core::ptr::addr_of_mut!(DF_STACKS) as *mut Stack).add(cpu) as usize;
        (base + core::mem::size_of::<Stack>()) as u64
    }
}

unsafe fn write_u64(base: *mut u8, offset: usize, value: u64) {
    // SAFETY: the caller guarantees `base + offset` is inside the TSS block.
    unsafe { core::ptr::write_unaligned(base.add(offset) as *mut u64, value) };
}

unsafe fn write_u16(base: *mut u8, offset: usize, value: u16) {
    // SAFETY: the caller guarantees `base + offset` is inside the TSS block.
    unsafe { core::ptr::write_unaligned(base.add(offset) as *mut u16, value) };
}

/// 64-bit TSS descriptor: present, DPL0, type 9 (available 64-bit TSS).
fn tss_descriptor(base: u64) -> (u64, u64) {
    let limit = TSS_SIZE as u64 - 1;
    let low = (limit & 0xFFFF)
        | ((base & 0xFFFF) << 16)
        | (((base >> 16) & 0xFF) << 32)
        | (0x89u64 << 40)
        | (((limit >> 16) & 0x0F) << 48)
        | (((base >> 24) & 0xFF) << 56);
    (low, base >> 32)
}

/// Build the per-CPU TSS blocks and their GDT descriptors. Runs once on the
/// BSP before any AP starts; the APs only read the finished GDT.
pub fn init() {
    for cpu in 0..MAX_CPUS {
        let base = tss_base(cpu);
        // SAFETY: boot-time initialization of static TSS/stack storage.
        unsafe {
            let p = base as *mut u8;
            core::ptr::write_bytes(p, 0, TSS_SIZE);
            write_u64(p, TSS_IST1, df_stack_top(cpu));
            write_u16(p, TSS_IOMAP, TSS_SIZE as u16);

            let (low, high) = tss_descriptor(base);
            let gdt = core::ptr::addr_of_mut!(GDT) as *mut u64;
            *gdt.add(FIRST_TSS + 2 * cpu) = low;
            *gdt.add(FIRST_TSS + 2 * cpu + 1) = high;
        }
    }
}

/// Install the higher-half GDT on this CPU and load its TSS. Call before
/// enabling interrupts and before setting the GS base (loading the data
/// segments clears FS/GS bases).
pub fn load(cpu: usize) {
    let pointer = Pointer {
        limit: GDT_LIMIT,
        base: core::ptr::addr_of!(GDT) as u64,
    };
    let selector = (FIRST_TSS as u16 + cpu as u16 * 2) * 8;

    // SAFETY: `pointer` describes the static GDT, the reloaded selectors are
    // defined in it, and the TSS descriptor for `cpu` was built by `init`.
    unsafe {
        asm!(
            "lgdt [{}]",
            in(reg) &pointer,
            options(readonly, nostack, preserves_flags)
        );
        xero_reload_cs();
        asm!(
            "mov ax, 0x10",
            "mov ds, ax",
            "mov es, ax",
            "mov ss, ax",
            "mov fs, ax",
            "mov gs, ax",
            out("ax") _,
            options(nostack, preserves_flags)
        );
        asm!(
            "ltr {0:x}",
            in(reg) selector,
            options(nostack, preserves_flags)
        );
    }
}

/// Set this CPU's ring-0 stack for the next user-mode entry.
pub fn set_rsp0(cpu: usize, rsp0: u64) {
    // SAFETY: `cpu` names a TSS block built by `init`.
    unsafe { write_u64(tss_base(cpu) as *mut u8, TSS_RSP0, rsp0) };
}
