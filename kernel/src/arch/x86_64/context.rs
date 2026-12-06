//! Kernel thread context switching.
//!
//! `switch_context` saves the callee-saved registers, stack pointer, and flags
//! of the old thread, restores the new thread's, and returns into the new
//! thread. A brand-new thread starts at `thread_start_trampoline`, which pops
//! its entry point, enables interrupts, and calls it.

use core::arch::global_asm;

/// The saved state of a thread. Field order and offsets are shared with the
/// assembly below.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Context {
    pub rbx: u64,
    pub rbp: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rsp: u64,
    pub rflags: u64,
}

impl Context {
    pub const fn zeroed() -> Self {
        Self {
            rbx: 0,
            rbp: 0,
            r12: 0,
            r13: 0,
            r14: 0,
            r15: 0,
            rsp: 0,
            rflags: 0,
        }
    }

    /// Build the context for a brand-new kernel thread.
    ///
    /// `stack_top` must be the exclusive top of a writable stack. The trampoline
    /// pops the entry point, moves `arg` from `r12` into `rdi`, enables
    /// interrupts, and calls the entry function.
    pub fn for_thread(entry: usize, arg: usize, stack_top: usize) -> Self {
        // The trampoline is reached by `ret`, so the initial stack holds the
        // trampoline address followed by the entry point. Keeping `rsp`
        // 16-byte aligned makes the `call` inside the trampoline ABI-correct.
        let mut sp = stack_top & !15;
        sp -= core::mem::size_of::<u64>();
        // SAFETY: the caller guarantees `stack_top` is writable stack memory.
        unsafe { (sp as *mut u64).write(entry as u64) };
        sp -= core::mem::size_of::<u64>();
        // SAFETY: as above; this slot holds the initial `ret` target.
        unsafe {
            (sp as *mut u64).write(thread_start_trampoline as *const () as usize as u64);
        }

        Self {
            rbx: 0,
            rbp: 0,
            r12: arg as u64,
            r13: 0,
            r14: 0,
            r15: 0,
            rsp: sp as u64,
            // Interrupts stay off until the trampoline executes `sti`.
            rflags: 0x002,
        }
    }
}

global_asm!(
    r#"
    .section .text

    .global switch_context
    .type switch_context, @function
switch_context:
    mov [rdi + 0], rbx
    mov [rdi + 8], rbp
    mov [rdi + 16], r12
    mov [rdi + 24], r13
    mov [rdi + 32], r14
    mov [rdi + 40], r15
    mov [rdi + 48], rsp
    pushfq
    pop rax
    mov [rdi + 56], rax

    mov rbx, [rsi + 0]
    mov rbp, [rsi + 8]
    mov r12, [rsi + 16]
    mov r13, [rsi + 24]
    mov r14, [rsi + 32]
    mov r15, [rsi + 40]
    mov rsp, [rsi + 48]
    push qword ptr [rsi + 56]
    popfq
    ret

    .global thread_start_trampoline
    .type thread_start_trampoline, @function
thread_start_trampoline:
    pop rax
    mov rdi, r12
    sti
    call rax
    call thread_exit
    ud2
    "#
);

extern "C" {
    /// Save `old` and resume `new`. Both pointers must be valid and the caller
    /// must hold no spinlock across the switch.
    pub fn switch_context(old: *mut Context, new: *const Context);

    /// The initial instruction of a new thread.
    pub fn thread_start_trampoline();
}
