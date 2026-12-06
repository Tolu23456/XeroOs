//! Syscall entry and the ring-3 smoke tests.
//!
//! The first ABI is the legacy `int 0x80` gate. It needs no MSRs and works
//! from ring 3 once the TSS supplies a kernel stack. A `syscall`/`sysret` fast
//! path can be added later behind the same dispatch function.
//!
//! The tests run in their own domains: code and stack live in that domain's
//! address space, and ring 3 executes on the domain's KPTI root, which has no
//! direct map. A fault or an exit returns through the full root.

use core::arch::{asm, global_asm};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::arch::x86_64::interrupts::InterruptFrame;

/// No-op syscall used to prove the entry path.
pub const SYS_PING: u64 = 0;
/// Leave user mode and return to the kernel continuation.
pub const SYS_EXIT: u64 = 1;
/// Write `rdi`/`rsi` (user pointer and length) to the console.
pub const SYS_WRITE: u64 = 2;

const CODE_VIRT: usize = 0x40_0000;
const STACK_VIRT: usize = 0x80_0000;

/// The first real user program, linked at `CODE_VIRT`.
static INIT_IMAGE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/init.bin"));

static PINGS: AtomicU64 = AtomicU64::new(0);
static RING3_OK: AtomicBool = AtomicBool::new(false);
static INIT_DONE: AtomicBool = AtomicBool::new(false);

/// Whether the ring-3 init program has exited.
pub fn init_done() -> bool {
    INIT_DONE.load(Ordering::Acquire)
}

// Reached by `iretq` after SYS_EXIT changed the frame to a ring-0 return. The
// stack is the top of the thread's kernel stack, so align it before calling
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

/// Handle a syscall frame. The return value goes back in `rax`.
pub fn dispatch(frame: &mut InterruptFrame) {
    match frame.rax {
        SYS_PING => {
            PINGS.fetch_add(1, Ordering::Relaxed);
            frame.rax = 0;
        }
        SYS_WRITE => {
            let mut buf = [0u8; 256];
            frame.rax =
                match crate::user::copy_from_user(frame.rdi as usize, frame.rsi as usize, &mut buf) {
                    Ok(n) => {
                        crate::console::write_bytes(&buf[..n]);
                        n as u64
                    }
                    Err(code) => code,
                };
        }
        SYS_EXIT => {
            RING3_OK.store(true, Ordering::Release);
            // SAFETY: the current thread owns its domain for its lifetime.
            if unsafe { (*crate::thread::current_domain_ptr()).name } == "init" {
                INIT_DONE.store(true, Ordering::Release);
            }
            // Return to ring 0 instead of back to user. CS=0x08 makes the ISR
            // epilogue skip the CR3 switch and `swapgs`, leaving CR3 on the
            // full root and GS on the kernel base.
            //
            // The frame was pushed for a CPL3 return, so it also carries the
            // user SS:RSP. Rewrite that pair for ring 0: whichever way the
            // CPU resolves the privilege change, the return lands on this
            // thread's kernel stack and never touches a user selector.
            frame.cs = 0x08;
            frame.rip = ring3_done_entry as *const () as usize as u64;
            frame.rflags = 0x2; // IF=0
            frame.rax = 0;
            // SAFETY: a CPL3 interrupt frame extends past `rflags` with the
            // saved RSP and SS; both slots are inside `isr_common`'s frame.
            unsafe {
                let raw = frame as *mut InterruptFrame as *mut u64;
                raw.add(20).write(crate::thread::current_stack_top() as u64);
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

/// Build a ring-3 frame on the current thread's kernel stack and drop to CPL3
/// through this thread's KPTI root. Never returns.
///
/// `rip` and `rsp` are user virtual addresses. The kernel image, including this
/// stack, is mapped supervisor-only in the KPTI root, so the switch is safe
/// until `iretq`.
fn enter_user(rip: usize, rsp: usize) -> ! {
    let cpu = crate::cpu::current().id.load(Ordering::Relaxed) as usize;
    let top = crate::thread::current_stack_top();
    assert!(top != 0, "ring3: no kernel stack");
    crate::arch::x86_64::gdt::set_rsp0(cpu, top as u64);

    let domain = crate::thread::current_domain_ptr();
    // SAFETY: the current thread owns this domain for its whole lifetime.
    let user_root = unsafe { (*domain).user_root() };
    assert!(
        user_root != crate::memory::pml4_phys(),
        "ring3: thread is not running in its own domain"
    );

    // iretq frame, low to high: rip, cs, rflags, rsp, ss.
    let frame = (top - 64) as *mut u64;
    // SAFETY: the kernel stack is writable and large enough for the frame.
    unsafe {
        frame.add(0).write(rip as u64);
        frame.add(1).write(0x23); // user code selector
        frame.add(2).write(0x202); // IF=1, reserved bit set
        frame.add(3).write(rsp as u64);
        frame.add(4).write(0x1B); // user data selector
    }

    // Interrupts stay off until `iretq` restores the user flags.
    crate::arch::x86_64::disable_interrupts();
    // SAFETY: the KPTI root maps the kernel image (this code and stack) and the
    // user pages; the frame is built. This never returns.
    unsafe {
        crate::arch::x86_64::write_cr3(user_root as u64);
        asm!(
            "swapgs",
            "mov rsp, {frame}",
            "iretq",
            frame = in(reg) frame,
            options(noreturn)
        );
    }
}

/// Enter ring 3 in this thread's domain and run a nine-byte program that calls
/// SYS_EXIT. Never returns.
pub extern "C" fn ring3_test(_arg: usize) -> ! {
    let domain = crate::thread::current_domain_ptr();
    // SAFETY: the current thread owns this domain for its whole lifetime.
    let domain = unsafe { &*domain };

    let code = domain
        .map_region(CODE_VIRT, 1, 0, true)
        .expect("ring3: code frame")[0];
    domain
        .map_region(
            STACK_VIRT,
            1,
            crate::memory::WRITABLE | crate::memory::NX,
            true,
        )
        .expect("ring3: stack frame");

    // mov eax, SYS_PING; int 0x80; mov eax, SYS_EXIT; int 0x80; jmp $
    let program: [u8; 16] = [
        0xB8,
        SYS_PING as u8,
        0x00,
        0x00,
        0x00, // mov eax, SYS_PING
        0xCD,
        0x80, // int 0x80 — must return to user mode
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
    // SAFETY: the code frame belongs to this domain and is reachable through
    // the direct map while this kernel thread still runs on the full root.
    unsafe {
        let dst = crate::memory::phys_to_virt(code) as *mut u8;
        core::ptr::copy_nonoverlapping(program.as_ptr(), dst, program.len());
    }

    enter_user(CODE_VIRT, STACK_VIRT + 4096 - 16)
}

/// Enter ring 3 at an unmapped address in this thread's domain. The first
/// instruction fetch faults, and the fault handler must kill this thread
/// without disturbing the rest of the system. No user frames are mapped.
pub extern "C" fn ring3_fault(_arg: usize) -> ! {
    const UNMAPPED: usize = 0x50_0000;
    enter_user(UNMAPPED, UNMAPPED)
}

/// Enter ring 3 with an executable code page and a no-execute stack, then jump
/// to the stack. The instruction fetch must fault and kill the thread.
pub extern "C" fn ring3_nx(_arg: usize) -> ! {
    let domain = crate::thread::current_domain_ptr();
    // SAFETY: the current thread owns this domain for its whole lifetime.
    let domain = unsafe { &*domain };

    let code = domain
        .map_region(CODE_VIRT, 1, 0, true)
        .expect("nx: code frame")[0];
    domain
        .map_region(
            STACK_VIRT,
            1,
            crate::memory::WRITABLE | crate::memory::NX,
            true,
        )
        .expect("nx: stack frame");

    // jmp rsp
    let program: [u8; 2] = [0xFF, 0xE4];
    // SAFETY: the code frame belongs to this domain and is reachable through
    // the direct map while this kernel thread still runs on the full root.
    unsafe {
        let dst = crate::memory::phys_to_virt(code) as *mut u8;
        core::ptr::copy_nonoverlapping(program.as_ptr(), dst, program.len());
    }

    enter_user(CODE_VIRT, STACK_VIRT + 4096 - 16)
}

/// Load the embedded init image into this thread's domain and run it in ring 3.
pub extern "C" fn user_init(_arg: usize) -> ! {
    let domain = crate::thread::current_domain_ptr();
    // SAFETY: the current thread owns this domain for its whole lifetime.
    let domain = unsafe { &*domain };

    assert!(!INIT_IMAGE.is_empty(), "init: empty image");
    let pages = INIT_IMAGE.len().div_ceil(4096);
    let frames = domain
        .map_region(CODE_VIRT, pages, 0, true)
        .expect("init: image frames");
    for (i, &frame) in frames.iter().enumerate() {
        let start = i * 4096;
        let end = (start + 4096).min(INIT_IMAGE.len());
        if start >= end {
            break;
        }
        // SAFETY: the frame belongs to this domain and is reachable through the
        // direct map while this kernel thread still runs on the full root.
        unsafe {
            core::ptr::copy_nonoverlapping(
                INIT_IMAGE.as_ptr().add(start),
                crate::memory::phys_to_virt(frame) as *mut u8,
                end - start,
            );
        }
    }

    domain
        .map_region(
            STACK_VIRT,
            2,
            crate::memory::WRITABLE | crate::memory::NX,
            true,
        )
        .expect("init: stack");

    enter_user(CODE_VIRT, STACK_VIRT + 2 * 4096 - 16)
}

#[no_mangle]
extern "C" fn ring3_done() -> ! {
    // The domain and its user pages are freed when this thread is reaped.
    assert!(
        RING3_OK.load(Ordering::Acquire),
        "ring3: SYS_EXIT was not delivered"
    );

    let domain = crate::thread::current_domain_ptr();
    // SAFETY: the current thread owns this domain for its whole lifetime.
    let name = unsafe { (*domain).name };
    if name != "init" {
        assert!(
            PINGS.load(Ordering::Relaxed) >= 2,
            "ring3: SYS_PING did not return to user mode"
        );
        println!("    ring3  : ok");
    }

    crate::thread::exit()
}
