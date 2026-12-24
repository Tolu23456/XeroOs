pub mod apic;
pub mod context;
pub mod gdt;
pub mod interrupts;
pub mod ioapic;
pub mod port;

use core::arch::asm;

/// Halt the CPU until the next interrupt, forever.
pub fn halt_loop() -> ! {
    loop {
        // SAFETY: `hlt` is always valid at CPL0; it cannot corrupt state.
        unsafe {
            asm!("hlt", options(nomem, nostack, preserves_flags));
        }
    }
}

/// `IA32_EFER`: extended feature enable register.
const IA32_EFER: u32 = 0xC000_0080;
const EFER_NXE: u64 = 1 << 11;
const EFER_SCE: u64 = 1 << 0;

/// `IA32_STAR`: ring-3/ring-0 selectors for `syscall`/`sysret`.
const IA32_STAR: u32 = 0xC000_0081;
/// `IA32_LSTAR`: `syscall` entry point.
const IA32_LSTAR: u32 = 0xC000_0082;
/// `IA32_FMASK`: RFLAGS bits cleared on `syscall` entry.
const IA32_FMASK: u32 = 0xC000_0084;

/// `IA32_FS_BASE`: the base `%fs` addresses from in ring 3.
///
/// The kernel reads no `FS`-relative state, so the register belongs entirely
/// to user code: the scheduler installs the running thread's value on every
/// switch, and the Linux personality's `arch_prctl` writes it.
pub const IA32_FS_BASE: u32 = 0xC000_0100;

/// RFLAGS cleared by `IA32_FMASK`: TF, IF, DF, IOPL, NT, and AC.
pub const SYSCALL_FMASK: u64 = 0x0000_0000_0004_7700;

/// Enable `syscall`/`sysret` on this CPU and point it at `entry`.
///
/// STAR is set so `syscall` loads kernel CS `0x08`/SS `0x10`, and `sysret`
/// loads user CS `0x20`/SS `0x18` (with RPL 3). The GDT emits those selectors.
pub fn enable_syscall(entry: u64) {
    // SAFETY: these MSRs are architectural and the values name live selectors
    // and a mapped kernel entry point.
    unsafe {
        let efer = rdmsr(IA32_EFER);
        wrmsr(IA32_EFER, efer | EFER_SCE);
        // STAR[47:32] = kernel CS, STAR[63:48] = user CS base.
        wrmsr(IA32_STAR, (0x10u64 << 48) | (0x08u64 << 32));
        wrmsr(IA32_LSTAR, entry);
        wrmsr(IA32_FMASK, SYSCALL_FMASK);
    }
}

/// Read CR0.
pub fn read_cr0() -> u64 {
    let value: u64;
    // SAFETY: reading a control register has no side effects.
    unsafe {
        asm!("mov {}, cr0", out(reg) value, options(nomem, nostack, preserves_flags));
    }
    value
}

/// Write CR0.
///
/// # Safety
/// `value` must keep paging, protected mode, and the required arithmetic
/// features enabled.
pub unsafe fn write_cr0(value: u64) {
    // SAFETY: guaranteed by the caller.
    unsafe {
        asm!("mov cr0, {}", in(reg) value, options(nomem, nostack, preserves_flags));
    }
}

/// Read CR4.
pub fn read_cr4() -> u64 {
    let value: u64;
    // SAFETY: reading a control register has no side effects.
    unsafe {
        asm!("mov {}, cr4", out(reg) value, options(nomem, nostack, preserves_flags));
    }
    value
}

/// Write CR4.
///
/// # Safety
/// `value` must keep the features the kernel depends on (PAE, SSE state) and
/// may only set bits the CPU reports in CPUID.
pub unsafe fn write_cr4(value: u64) {
    // SAFETY: guaranteed by the caller.
    unsafe {
        asm!("mov cr4, {}", in(reg) value, options(nomem, nostack, preserves_flags));
    }
}

/// Whether SMAP is active on this CPU.
pub fn smap_enabled() -> bool {
    read_cr4() & (1 << 21) != 0
}

/// Allow supervisor access to user pages until `clac`.
///
/// # Safety
/// SMAP must be enabled; the caller must balance this with `clac` and must not
/// leave the AC flag set across a context switch.
pub unsafe fn stac() {
    // SAFETY: guaranteed by the caller.
    unsafe {
        asm!("stac", options(nomem, nostack, preserves_flags));
    }
}

/// Revoke supervisor access to user pages granted by `stac`.
///
/// # Safety
/// SMAP must be enabled.
pub unsafe fn clac() {
    // SAFETY: guaranteed by the caller.
    unsafe {
        asm!("clac", options(nomem, nostack, preserves_flags));
    }
}

/// Write one cache line back and invalidate it.
///
/// VT-d page tables are in normal cacheable RAM. When the remapping unit does
/// not advertise coherent walks, software must flush a table or context entry
/// after writing it and before the hardware may read it.
pub fn clflush(addr: usize) {
    // SAFETY: `clflush` accepts any linear address; an invalid address would
    // fault exactly as an ordinary load from it would.
    unsafe {
        asm!("clflush [{}]", in(reg) addr, options(nostack, preserves_flags));
    }
}

/// Flush a byte range one cache line at a time.
pub fn clflush_range(start: usize, len: usize) {
    let mut line = start & !63;
    let end = start.saturating_add(len);
    while line < end {
        clflush(line);
        line += 64;
    }
}

/// CPUID leaf/subleaf. Returns `(EAX, EBX, ECX, EDX)`.
pub fn cpuid(leaf: u32, subleaf: u32) -> (u32, u32, u32, u32) {
    let eax: u32;
    let ebx: u32;
    let ecx: u32;
    let edx: u32;
    // SAFETY: CPUID is always available on x86_64. RBX is saved and restored
    // around the instruction because LLVM may use it for its own purposes.
    unsafe {
        asm!(
            "mov r8, rbx",
            "cpuid",
            "xchg r8, rbx",
            "mov {out_ebx:e}, r8d",
            out_ebx = out(reg) ebx,
            inout("eax") leaf => eax,
            inout("ecx") subleaf => ecx,
            out("edx") edx,
            out("r8") _,
            options(nostack, preserves_flags)
        );
    }
    (eax, ebx, ecx, edx)
}

/// Optional protection features this CPU supports.
#[derive(Clone, Copy)]
pub struct Features {
    pub nx: bool,
    pub smep: bool,
    pub smap: bool,
}

/// Query NX, SMEP, and SMAP support.
pub fn features() -> Features {
    let (max_basic, _, _, _) = cpuid(0, 0);
    let (max_extended, _, _, _) = cpuid(0x8000_0000, 0);

    let nx = max_extended >= 0x8000_0001 && (cpuid(0x8000_0001, 0).3 >> 20) & 1 != 0;

    let (smep, smap) = if max_basic >= 7 {
        let ebx = cpuid(7, 0).1;
        (((ebx >> 7) & 1) != 0, ((ebx >> 20) & 1) != 0)
    } else {
        (false, false)
    };

    Features { nx, smep, smap }
}

/// Enable the two page-table features the kernel's own mappings depend on.
///
/// This runs before `memory::init` so `paging::init` may install a no-execute
/// direct map and a read-only text section. `CR0.WP` makes supervisor writes
/// honour read-only PTEs, and `EFER.NXE` gives bit 63 its no-execute meaning;
/// setting NX bits while `EFER.NXE` is clear would be a reserved-bit fault.
///
/// SMEP/SMAP are deliberately left to `enable_hardening`: the boot self-tests
/// read user pages from ring 0 to prove the CR3 switch.
pub fn enable_nx() -> Features {
    let features = features();
    assert!(features.nx, "kernel requires NX support");

    // SAFETY: CPUID reported NX, and setting WP/NXE does not change existing
    // mappings until a PTE opts in.
    unsafe {
        let efer = rdmsr(IA32_EFER);
        wrmsr(IA32_EFER, efer | EFER_NXE);
        let cr0 = read_cr0();
        write_cr0(cr0 | (1 << 16)); // WP

        assert_eq!(
            rdmsr(IA32_EFER) & EFER_NXE,
            EFER_NXE,
            "EFER.NXE did not stick"
        );
        assert_eq!(read_cr0() & (1 << 16), 1 << 16, "CR0.WP did not stick");
    }

    features
}

/// Turn on the protection features this CPU supports.
///
/// `CR0.WP` makes supervisor writes respect read-only PTEs, `EFER.NXE` makes
/// bit 63 a no-execute bit, and `CR4.SMEP`/`CR4.SMAP` stop the kernel from
/// executing or reading user pages. SMEP and SMAP are optional; the caller gets
/// the supported set back so it can report it.
pub fn enable_hardening() -> Features {
    let features = features();

    // SAFETY: every bit set here was reported by CPUID, and WP/NXE do not
    // change the existing mappings' meaning until a page opts in.
    unsafe {
        let cr0 = read_cr0();
        write_cr0(cr0 | (1 << 16)); // WP

        if features.nx {
            let efer = rdmsr(IA32_EFER);
            wrmsr(IA32_EFER, efer | EFER_NXE);
        }

        let mut cr4 = read_cr4();
        if features.smep {
            cr4 |= 1 << 20;
        }
        if features.smap {
            cr4 |= 1 << 21;
        }
        write_cr4(cr4);

        assert_eq!(read_cr0() & (1 << 16), 1 << 16, "CR0.WP did not stick");
        if features.nx {
            assert_eq!(
                rdmsr(IA32_EFER) & EFER_NXE,
                EFER_NXE,
                "EFER.NXE did not stick"
            );
        }
        if features.smep {
            assert!(read_cr4() & (1 << 20) != 0, "CR4.SMEP did not stick");
        }
        if features.smap {
            assert!(read_cr4() & (1 << 21) != 0, "CR4.SMAP did not stick");
        }
    }

    features
}

/// Read the current page-table root (CR3).
pub fn read_cr3() -> u64 {
    let value: u64;
    // SAFETY: reading a control register has no side effects.
    unsafe {
        asm!("mov {}, cr3", out(reg) value, options(nomem, nostack, preserves_flags));
    }
    value
}

/// Install a new page-table root.
///
/// # Safety
/// `value` must be the physical address of a valid, 4 KiB-aligned PML4 that
/// maps the currently executing code and stack.
pub unsafe fn write_cr3(value: u64) {
    // SAFETY: the caller guarantees the new table is usable.
    unsafe {
        asm!("mov cr3, {}", in(reg) value, options(nomem, nostack, preserves_flags));
    }
}

/// Flush non-global TLB entries by reloading CR3.
pub fn reload_cr3() {
    // SAFETY: reloading the current root only invalidates TLB entries.
    unsafe {
        write_cr3(read_cr3());
    }
}

/// Invalidate the TLB entry for one page.
pub fn invlpg(virt: u64) {
    // SAFETY: invalidating a TLB entry is always valid at CPL0.
    unsafe {
        asm!("invlpg [{}]", in(reg) virt, options(nomem, nostack, preserves_flags));
    }
}

/// Read the time-stamp counter. Not serializing; use it around long intervals.
pub fn rdtsc() -> u64 {
    let lo: u32;
    let hi: u32;
    // SAFETY: `rdtsc` is always available on x86_64 and has no side effects.
    unsafe {
        asm!(
            "rdtsc",
            out("eax") lo,
            out("edx") hi,
            options(nomem, nostack, preserves_flags)
        );
    }
    ((hi as u64) << 32) | lo as u64
}

/// Read the faulting address of the most recent page fault.
pub fn read_cr2() -> u64 {
    let value: u64;
    // SAFETY: reading a control register has no side effects.
    unsafe {
        asm!("mov {}, cr2", out(reg) value, options(nomem, nostack, preserves_flags));
    }
    value
}

/// Read RFLAGS and disable maskable interrupts. The returned value can be
/// handed to `restore_interrupts`.
#[must_use]
pub fn save_and_disable_interrupts() -> u64 {
    let flags: u64;
    // SAFETY: pushing and popping RFLAGS is balanced, and clearing IF at CPL0
    // is always legal.
    unsafe {
        asm!("pushfq", "pop {}", "cli", out(reg) flags, options(nomem));
    }
    flags
}

/// Restore RFLAGS saved by `save_and_disable_interrupts`.
///
/// # Safety
/// `flags` must come from a previous `save_and_disable_interrupts` on the same
/// CPU and the caller must not be in a context where re-enabling interrupts is
/// unsafe (for example, inside an interrupt gate before `iretq`).
pub unsafe fn restore_interrupts(flags: u64) {
    // SAFETY: guaranteed by the caller.
    unsafe {
        asm!("push {}", "popfq", in(reg) flags, options(nomem));
    }
}

/// Enable maskable interrupts.
pub fn enable_interrupts() {
    // SAFETY: the IDT must be loaded before this is called.
    unsafe {
        asm!("sti", options(nomem, nostack, preserves_flags));
    }
}

/// Disable maskable interrupts.
pub fn disable_interrupts() {
    // SAFETY: clearing IF is always valid at CPL0.
    unsafe {
        asm!("cli", options(nomem, nostack, preserves_flags));
    }
}

/// Read a model-specific register.
///
/// # Safety
/// The caller must know that `msr` is valid on this CPU and safe to read.
pub unsafe fn rdmsr(msr: u32) -> u64 {
    let lo: u32;
    let hi: u32;
    // SAFETY: guaranteed by the caller.
    unsafe {
        asm!(
            "rdmsr",
            in("ecx") msr,
            out("eax") lo,
            out("edx") hi,
            options(nomem, nostack, preserves_flags)
        );
    }
    ((hi as u64) << 32) | lo as u64
}

/// Write a model-specific register.
///
/// # Safety
/// The caller must know that `msr` is valid on this CPU and that `value` is a
/// legal value for it.
pub unsafe fn wrmsr(msr: u32, value: u64) {
    // SAFETY: guaranteed by the caller.
    unsafe {
        asm!(
            "wrmsr",
            in("ecx") msr,
            in("eax") value as u32,
            in("edx") (value >> 32) as u32,
            options(nomem, nostack, preserves_flags)
        );
    }
}
