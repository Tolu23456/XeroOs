//! Interrupt descriptor table, stubs, and the common dispatcher.
//!
//! `build.rs` generates one assembly stub per vector. Stubs for exceptions
//! that push a CPU error code leave it in place; every other stub pushes a
//! dummy zero. All stubs then push their vector number and jump to
//! `isr_common`, which saves the general-purpose registers and calls
//! `interrupt_dispatch` with a pointer to the saved frame.

use core::arch::asm;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// The register state saved by `isr_common`, in increasing stack address.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct InterruptFrame {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rbp: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rdx: u64,
    pub rcx: u64,
    pub rbx: u64,
    pub rax: u64,
    pub vector: u64,
    pub error_code: u64,
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct IdtEntry {
    offset_low: u16,
    selector: u16,
    ist: u8,
    type_attr: u8,
    offset_mid: u16,
    offset_high: u32,
    zero: u32,
}

impl IdtEntry {
    const fn zeroed() -> Self {
        Self {
            offset_low: 0,
            selector: 0,
            ist: 0,
            type_attr: 0,
            offset_mid: 0,
            offset_high: 0,
            zero: 0,
        }
    }

    fn new(handler: u64, selector: u16, type_attr: u8, ist: u8) -> Self {
        Self {
            offset_low: (handler & 0xFFFF) as u16,
            selector,
            ist,
            type_attr,
            offset_mid: ((handler >> 16) & 0xFFFF) as u16,
            offset_high: (handler >> 32) as u32,
            zero: 0,
        }
    }
}

#[repr(C, packed)]
struct IdtPointer {
    limit: u16,
    base: u64,
}

static mut IDT: [IdtEntry; 256] = [IdtEntry::zeroed(); 256];
static mut IDT_POINTER: IdtPointer = IdtPointer { limit: 0, base: 0 };
static BREAKPOINT_HIT: AtomicBool = AtomicBool::new(false);
static USER_FAULTS: AtomicU64 = AtomicU64::new(0);
static NX_FAULTS: AtomicU64 = AtomicU64::new(0);

/// Faults taken from ring 3 and resolved by killing the faulting thread.
pub fn user_faults() -> u64 {
    USER_FAULTS.load(Ordering::Relaxed)
}

/// Ring-3 faults caused by an instruction fetch from a present, no-execute
/// page. This is the NX proof; a fetch from an unmapped page has P=0.
pub fn nx_faults() -> u64 {
    NX_FAULTS.load(Ordering::Relaxed)
}

extern "C" {
    static isr_table: [u64; 256];
}

/// Load the IDT on this CPU and verify that a software breakpoint reaches the
/// dispatcher. Called once on the boot CPU.
pub fn init() {
    load();
    self_test();
}

/// Load the shared IDT on this CPU. The boot CPU must have run `init` first.
pub fn load() {
    // SAFETY: the table is the generated stub table; the IDT and pointer are
    // writable statics.
    unsafe {
        let table = &isr_table;
        let idt = core::ptr::addr_of_mut!(IDT);
        for vector in 0..256 {
            // #DF runs on IST1 so a bad kernel stack cannot triple-fault.
            let ist = if vector == 8 { 1 } else { 0 };
            // The legacy syscall vector is callable from ring 3.
            let type_attr = if vector == 0x80 { 0xEE } else { 0x8E };
            (*idt)[vector] = IdtEntry::new(table[vector], 0x08, type_attr, ist);
        }

        let pointer = core::ptr::addr_of_mut!(IDT_POINTER);
        (*pointer).limit = (core::mem::size_of::<[IdtEntry; 256]>() - 1) as u16;
        (*pointer).base = idt as u64;
        asm!(
            "lidt [{}]",
            in(reg) pointer,
            options(readonly, nostack, preserves_flags)
        );
    }
}

fn self_test() {
    BREAKPOINT_HIT.store(false, Ordering::SeqCst);
    // SAFETY: the IDT is loaded and vector 3 is an interrupt gate.
    unsafe {
        asm!("int3", options(nostack));
    }
    assert!(
        BREAKPOINT_HIT.load(Ordering::SeqCst),
        "IDT self-test: int3 was not delivered"
    );
    println!("    idt    : ok");
}

#[no_mangle]
pub extern "C" fn interrupt_dispatch(frame: *mut InterruptFrame) {
    // SAFETY: `isr_common` passes a pointer to the frame it just built.
    let frame = unsafe { &mut *frame };

    match frame.vector {
        3 => BREAKPOINT_HIT.store(true, Ordering::SeqCst),
        0x40 => crate::time::on_timer_tick(),
        // TLB shootdown: drop stale translations, then acknowledge.
        0x41 => {
            crate::arch::x86_64::reload_cr3();
            crate::arch::x86_64::apic::tlb_ack();
            crate::arch::x86_64::apic::eoi();
        }
        // Reschedule IPI: a thread was made ready on this CPU.
        0x42 => {
            crate::cpu::current()
                .resched_pending
                .store(false, Ordering::Release);
            crate::arch::x86_64::apic::eoi();
            crate::thread::schedule();
        }
        // Device vectors routed through an IRQ capability.
        0x50..=0x5F => crate::irq::dispatch(frame.vector),
        // Legacy syscall entry.
        0x80 => crate::sys::dispatch(frame),
        // The LAPIC spurious vector needs no EOI and no action.
        0xFF => {}
        vector @ 0..=31 => {
            // A ring-3 fault becomes a signal when the domain installed a
            // catchable handler. Everything else keeps the fatal path.
            if !crate::signal::deliver(frame, vector) {
                fatal_exception(frame, vector);
            }
        }
        vector => {
            crate::console::force_print(format_args!(
                "xero: unexpected interrupt {vector}\n"
            ));
            crate::arch::x86_64::halt_loop();
        }
    }

    // Return-to-user boundary for asynchronous signals. Exceptions ran the
    // fault path above; a ring-0 continuation (exit or a kernel thread) is
    // skipped by the CS check inside.
    if frame.vector > 31 && frame.cs & 3 == 3 {
        crate::signal::deliver_pending(frame);
    }
}

fn fatal_exception(frame: &InterruptFrame, vector: u64) -> ! {
    let name = match vector {
        0 => "divide error",
        6 => "invalid opcode",
        8 => "double fault",
        13 => "general protection fault",
        14 => "page fault",
        _ => "exception",
    };

    // A fault from ring 3 kills only the offending thread. The rest of the
    // system keeps running; the scheduler reaps the dead thread's stack.
    if frame.cs & 3 == 3 {
        USER_FAULTS.fetch_add(1, Ordering::Relaxed);
        // P=1 and I/D=1: a fetch from a present page whose NX bit is set.
        if vector == 14 && frame.error_code & 0x11 == 0x11 {
            NX_FAULTS.fetch_add(1, Ordering::Relaxed);
        }
        let cr2 = crate::arch::x86_64::read_cr2();
        crate::console::force_print(format_args!(
            "xero: user fault: {name} (vector {vector}) at rip={:#x} cr2={:#x}, killing thread\n",
            frame.rip, cr2,
        ));
        // A supervised child reports the fault as a nonzero status so its
        // parent can distinguish a crash from a clean exit and restart it.
        crate::process::exit_current(crate::process::FAULT_STATUS_BASE + vector);
        crate::thread::exit();
    }

    if vector == 14 {
        crate::console::force_print(format_args!(
            "xero: FATAL: {name} at rip={:#x} error={:#x} cr2={:#x}\n",
            frame.rip,
            frame.error_code,
            crate::arch::x86_64::read_cr2(),
        ));
    } else {
        crate::console::force_print(format_args!(
            "xero: FATAL: {name} (vector {vector}) at rip={:#x} error={:#x}\n",
            frame.rip,
            frame.error_code,
        ));
    }

    crate::arch::x86_64::halt_loop()
}
