/*
 * xero 64-bit entry.
 *
 * Reached by the 32-bit multiboot stub after it has enabled long mode and
 * installed both a low identity map and the higher-half kernel map. The stub
 * jumps to the payload's physical alias at 0x100000; the first thing this code
 * does is jump to its linked higher-half address so every later absolute
 * reference and return address is a kernel address.
 */

.intel_syntax noprefix

.section .entry, "ax"
.code64
.global _start
_start:
    cli

    /* preserve the multiboot handoff across bootstrap work */
    mov r12d, edi
    mov r13d, esi

    /* Move the instruction pointer from the physical alias to the linked
       higher-half address. `offset` emits a 64-bit immediate, so this works
       even though the two addresses are more than 2 GiB apart. */
    mov rax, offset .Lhigher
    jmp rax

.Lhigher:
    /* the stub's 64-bit GDT is still loaded */
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov fs, ax
    mov gs, ax
    mov ss, ax

    /* temporary stack lives in .bss; RIP-relative keeps it correct once the
       kernel runs from the higher half */
    lea rsp, [rip + boot_stack_top]
    xor ebp, ebp

    /* zero .bss (stack, Rust statics) */
    lea rdi, [rip + __bss_start]
    lea rcx, [rip + __bss_end]
    sub rcx, rdi
    xor eax, eax
    rep stosb

    /* enable SSE: CR0.EM=0, CR0.MP=1, CR4.OSFXSR|OSXMMEXCPT */
    mov rax, cr0
    and rax, -5
    or rax, 0x2
    mov cr0, rax
    mov rax, cr4
    or rax, 0x600
    mov cr4, rax

    mov edi, r12d
    mov esi, r13d
    call kernel_main

.Lxero_halt:
    cli
    hlt
    jmp .Lxero_halt

.section .bss
.align 16
boot_stack:
    .skip 131072
boot_stack_top:
