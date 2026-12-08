/*
 * AP (application processor) bring-up trampoline.
 *
 * The BSP copies this blob to physical 0x7000 and sends INIT-SIPI-SIPI to the
 * AP. The AP starts in real mode at CS:IP = 0x7000:0, walks through protected
 * mode and long mode using the kernel's existing page tables, and jumps to the
 * Rust entry point patched into `ap_entry`.
 *
 * Everything here is position-dependent: internal addresses are written as
 * `TRAMP_BASE + (label - ap_trampoline_start)` so the blob works from its copy
 * at 0x7000, not from its link-time address in the kernel image.
 */

.intel_syntax noprefix

.set TRAMP_BASE, 0x7000

.section .rodata
.align 4096
.global ap_trampoline_start
ap_trampoline_start:
    .code16
    cli
    cld

    xor ax, ax
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov sp, 0x8000

    mov bx, TRAMP_BASE
    lgdt [bx + (ap_gdt_ptr - ap_trampoline_start)]

    /* enter protected mode */
    mov eax, cr0
    or eax, 1
    mov cr0, eax

    /* far jump to the 32-bit code selector */
    .byte 0x66, 0xEA
    .long TRAMP_BASE + (ap_protected - ap_trampoline_start)
    .word 0x18

    .code32
ap_protected:
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov ss, ax

    /* enable PAE and SSE (OSFXSR | OSXMMEXCPT) */
    mov eax, cr4
    or eax, 0x620
    mov cr4, eax

    /* clear CR0.EM/TS and set CR0.MP so SSE instructions are legal */
    mov eax, cr0
    and eax, 0xFFFFFFF3
    or eax, 0x2
    mov cr0, eax

    /* load the kernel PML4 */
    mov ebx, TRAMP_BASE
    mov eax, dword ptr [ebx + (ap_pml4 - ap_trampoline_start)]
    mov cr3, eax

    /* EFER.LME = 1 and EFER.NXE = 1. NXE must be on before paging is enabled:
       the kernel PML4 carries NX bits, so with NXE clear the first fetch or
       stack write after CR0.PG would be a reserved-bit fault. Loading CR3
       itself is safe while paging is off. The BSP already proved NX. */
    mov ecx, 0xC0000080
    rdmsr
    or eax, 0x900
    wrmsr

    /* enable paging and protection */
    mov eax, cr0
    or eax, 0x80000001
    mov cr0, eax

    /* far jump to the 64-bit code selector */
    .byte 0xEA
    .long TRAMP_BASE + (ap_long - ap_trampoline_start)
    .word 0x08

    .code64
ap_long:
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov fs, ax
    mov gs, ax

    mov ebx, TRAMP_BASE
    mov edi, dword ptr [ebx + (ap_cpu_id - ap_trampoline_start)]
    mov rsp, qword ptr [ebx + (ap_stack_top - ap_trampoline_start)]
    /* Simulate the return address a `call` would push so the SysV ABI
       alignment (rsp % 16 == 8 at entry) holds. */
    sub rsp, 8
    mov rax, qword ptr [ebx + (ap_entry - ap_trampoline_start)]
    jmp rax

    .align 8
ap_gdt:
    .quad 0
    .quad 0x00AF9A000000FFFF   /* 0x08: 64-bit code (matches the IDT) */
    .quad 0x00CF92000000FFFF   /* 0x10: data */
    .quad 0x00CF9A000000FFFF   /* 0x18: 32-bit code (bring-up only) */
ap_gdt_end:
ap_gdt_ptr:
    .word ap_gdt_end - ap_gdt - 1
    .long TRAMP_BASE + (ap_gdt - ap_trampoline_start)

    .align 8
.global ap_trampoline_pml4
ap_trampoline_pml4:
ap_pml4:
    .quad 0

.global ap_trampoline_stack
ap_trampoline_stack:
ap_stack_top:
    .quad 0

.global ap_trampoline_entry
ap_trampoline_entry:
ap_entry:
    .quad 0

.global ap_trampoline_cpu
ap_trampoline_cpu:
ap_cpu_id:
    .quad 0

.global ap_trampoline_end
ap_trampoline_end:
