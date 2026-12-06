//! Syscall entry and the ring-3 smoke test.
//!
//! The first ABI is the legacy `int 0x80` gate. It needs no MSRs and works
//! from ring 3 once the TSS supplies a kernel stack. A `syscall`/`sysret` fast
//! path can be added later behind the same dispatch function.

use core::arch::{asm, global_asm};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::arch::x86_64::interrupts::InterruptFrame;

/// No-op syscall used to prove the entry path.
pub const SYS_PING: u64 = 0;
/// Leave user mode and return to the kernel continuation.
pub const SYS_EXIT: u64 = 1;

const CODE_VIRT: usize = 0x40_0000;
const STACK_VIRT: usize = 0x80_0000;

static PINGS: AtomicU64 = AtomicU64::new(0);
static RING3_OK: AtomicBool = AtomicBool::new(false);

#[repr(C, align(16))]
struct KernelStack([u8; 16 * 1024]);

static mut RING3_KSTACK: KernelStack = KernelStack([0; 16 * 1024]);

// Reached by `iretq` after SYS_EXIT changed the frame to a ring-0 return. The
// stack is the top of the dedicated kernel stack, so align it before calling
// Rust.
global_asm!(
    ".pushsection .text",
    ".global ring3_done_entry",
    ".type ring3_done_entry, @function",
    "ring3_done_entry:",
    "and rsp, -16",
    "call ring3_done",
    "ud2",
    ".size ring3_done_entry, . - ring3_done_entry",
    ".popsection",
);

extern "C" {
    fn ring3_done_entry();
}

fn kstack_top() -> usize {
    core::ptr::addr_of_mut!(RING3_KSTACK) as usize + core::mem::size_of::<KernelStack>()
}

/// Handle a syscall frame. The return value goes back in `rax`.
pub fn dispatch(frame: &mut InterruptFrame) {
    match frame.rax {
        SYS_PING => {
            PINGS.fetch_add(1, Ordering::Relaxed);
            frame.rax = 0;
        }
        SYS_EXIT => {
            RING3_OK.store(true, Ordering::Release);
            // Return to ring 0 instead of back to user. CS=0x08 makes the ISR
            // epilogue skip `swapgs`, leaving GS on the kernel base.
            //
            // The frame was pushed for a CPL3 return, so it also carries the
            // user SS:RSP. Rewrite that pair for ring 0: whichever way the
            // CPU resolves the privilege change, the return lands on the
            // dedicated kernel stack and never touches a user selector.
            frame.cs = 0x08;
            frame.rip = ring3_done_entry as *const () as usize as u64;
            frame.rflags = 0x2; // IF=0
            frame.rax = 0;
            // SAFETY: a CPL3 interrupt frame extends past `rflags` with the
            // saved RSP and SS; both slots are inside `isr_common`'s frame.
            unsafe {
                let raw = frame as *mut InterruptFrame as *mut u64;
                raw.add(20).write(kstack_top() as u64);
                raw.add(21).write(0x10);
            }
        }
        _ => frame.rax = u64::MAX,
    }
}

/// Prove the vector reaches the dispatcher. This runs in ring 0, so it checks
/// the IDT/DPL plumbing but not the TSS stack switch.
pub fn self_test() {
    let result: u64;
    // SAFETY: the IDT is loaded and vector 0x80 is a DPL3 interrupt gate.
    unsafe {
        asm!(
            "int 0x80",
            inlateout("rax") SYS_PING => result,
            options(preserves_flags)
        );
    }
    assert_eq!(result, 0, "int 0x80 self-test: bad return value");
    assert!(
        PINGS.load(Ordering::Relaxed) >= 1,
        "int 0x80 self-test: handler did not run"
    );
    println!("    syscall: ok");
}

/// Enter ring 3, run a nine-byte program that calls SYS_EXIT, and never return.
pub extern "C" fn ring3_test(_arg: usize) -> ! {
    let code = crate::memory::alloc_frame().expect("ring3: code frame");
    let stack = crate::memory::alloc_frame().expect("ring3: stack frame");

    let program: [u8; 9] = [
        0xB8,
        SYS_EXIT as u8,
        0x00,
        0x00,
        0x00, // mov eax, SYS_EXIT
        0xCD,
        0x80, // int 0x80
        0xEB,
        0xFE, // jmp $
    ];
    // SAFETY: both frames are owned and reachable through the direct map.
    unsafe {
        let dst = crate::memory::phys_to_virt(code) as *mut u8;
        core::ptr::copy_nonoverlapping(program.as_ptr(), dst, program.len());
    }

    crate::memory::map_page(CODE_VIRT, code, crate::memory::USER);
    crate::memory::map_page(
        STACK_VIRT,
        stack,
        crate::memory::USER | crate::memory::WRITABLE,
    );

    let cpu = crate::cpu::current().id.load(Ordering::Relaxed) as usize;
    let top = kstack_top();
    crate::arch::x86_64::gdt::set_rsp0(cpu, top as u64);

    // iretq frame, low to high: rip, cs, rflags, rsp, ss.
    let frame = (top - 64) as *mut u64;
    // SAFETY: the dedicated stack is writable and large enough for the frame.
    unsafe {
        frame.add(0).write(CODE_VIRT as u64);
        frame.add(1).write(0x23); // user code selector
        frame.add(2).write(0x202); // IF=1, reserved bit set
        frame.add(3).write((STACK_VIRT + 4096 - 16) as u64);
        frame.add(4).write(0x1B); // user data selector
    }

    // Park the kernel GS base in KERNEL_GS_BASE and give user mode a zero base.
    // Interrupts stay off until `iretq` restores the user flags.
    crate::arch::x86_64::disable_interrupts();
    // SAFETY: the user pages are mapped, the frame is built, and this never
    // returns to the kernel thread that called it.
    unsafe {
        asm!(
            "swapgs",
            "mov rsp, {frame}",
            "iretq",
            frame = in(reg) frame,
            options(noreturn)
        );
    }
}

/// Enter ring 3 at an unmapped address. The first instruction fetch faults, and
/// the fault handler must kill this thread without disturbing the rest of the
/// system. No user frames are allocated, so nothing leaks.
pub extern "C" fn ring3_fault(_arg: usize) -> ! {
    const UNMAPPED: usize = 0x50_0000;

    let cpu = crate::cpu::current().id.load(Ordering::Relaxed) as usize;
    let top = kstack_top();
    crate::arch::x86_64::gdt::set_rsp0(cpu, top as u64);

    let frame = (top - 64) as *mut u64;
    // SAFETY: the dedicated stack is writable and large enough for the frame.
    unsafe {
        frame.add(0).write(UNMAPPED as u64);
        frame.add(1).write(0x23); // user code selector
        frame.add(2).write(0x202); // IF=1
        frame.add(3).write(UNMAPPED as u64); // user RSP, also unmapped
        frame.add(4).write(0x1B); // user data selector
    }

    crate::arch::x86_64::disable_interrupts();
    // SAFETY: the frame is built and this never returns to the kernel thread.
    unsafe {
        asm!(
            "swapgs",
            "mov rsp, {frame}",
            "iretq",
            frame = in(reg) frame,
            options(noreturn)
        );
    }
}

#[no_mangle]
extern "C" fn ring3_done() -> ! {
    // SAFETY: the user pages are no longer executing.
    if let Some(phys) = crate::memory::unmap_page(CODE_VIRT) {
        crate::memory::free_frame(phys);
    }
    if let Some(phys) = crate::memory::unmap_page(STACK_VIRT) {
        crate::memory::free_frame(phys);
    }
    assert!(
        RING3_OK.load(Ordering::Acquire),
        "ring3: SYS_EXIT was not delivered"
    );
    println!("    ring3  : ok");
    crate::thread::exit()
}
