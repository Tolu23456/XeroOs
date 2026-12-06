/*
 * xero 64-bit entry.
 *
 * Reached by the 32-bit multiboot stub after it has enabled long mode and
 * installed an identity map for the first 1 GiB. The stub jumps to 0x100000
 * (the start of this payload) with the multiboot handoff in edi/esi.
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

    /* the stub's 64-bit GDT is still loaded */
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov fs, ax
    mov gs, ax
    mov ss, ax

    /* temporary stack lives in .bss */
    mov esp, offset boot_stack_top
    xor ebp, ebp

    /* zero .bss (stack, Rust statics) */
    mov edi, offset __bss_start
    mov ecx, offset __bss_end
    sub ecx, edi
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
