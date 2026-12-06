/*
 * xero stage 1: 32-bit multiboot stub.
 *
 * QEMU (and multiboot v1 in general) will only hand a 32-bit machine to a
 * 32-bit ELF. This stub builds the initial page tables, enters long mode, and
 * jumps to the 64-bit kernel payload embedded at 1 MiB.
 */

.intel_syntax noprefix

.set MB_MAGIC,    0x1BADB002
.set MB_FLAGS,    0x00000003
.set MB_CHECKSUM, -(MB_MAGIC + MB_FLAGS)

/* ------------------------------------------------------------------ */
/* Multiboot header                                                    */
/* ------------------------------------------------------------------ */
.section .boot, "a"
.align 4
multiboot_header:
    .long MB_MAGIC
    .long MB_FLAGS
    .long MB_CHECKSUM

/* ------------------------------------------------------------------ */
/* 32-bit entry (loaded at 0x10000)                                    */
/* ------------------------------------------------------------------ */
.section .text, "ax"
.code32
.global _start
_start:
    cli
    cld

    /* preserve the multiboot handoff: eax = magic, ebx = info */
    mov ebp, eax

    /* copy the embedded 64-bit payload to 1 MiB */
    mov esi, offset payload_start
    mov edi, 0x100000
    mov ecx, offset payload_end
    sub ecx, offset payload_start
    rep movsb

    /* zero stage-1 .bss (stack + page tables) */
    mov edi, offset __bss_start
    mov ecx, offset __bss_end
    sub ecx, edi
    xor eax, eax
    rep stosb

    mov esp, offset boot_stack_top

    /* PML4[0] -> PDPT */
    mov eax, offset boot_pdpt
    or eax, 0x3
    mov dword ptr [boot_pml4], eax
    mov dword ptr [boot_pml4 + 4], 0

    /* PDPT[0] -> PD */
    mov eax, offset boot_pd
    or eax, 0x3
    mov dword ptr [boot_pdpt], eax
    mov dword ptr [boot_pdpt + 4], 0

    /* PD[i] = i * 2 MiB | present | writable | huge  (identity map 0..1 GiB) */
    xor ecx, ecx
.Lxero_pd_loop:
    mov eax, ecx
    shl eax, 21
    or eax, 0x83
    mov dword ptr [boot_pd + ecx * 8], eax
    mov dword ptr [boot_pd + ecx * 8 + 4], 0
    inc ecx
    cmp ecx, 512
    jb .Lxero_pd_loop

    /* PML4[511] -> high PDPT; high PDPT[510] -> high PD.
     * This maps physical 0..1 GiB at 0xFFFFFFFF80000000, where the kernel is
     * linked. The identity map stays so the stub can reach the payload at
     * 0x100000 and the AP trampoline can start in low memory. */
    mov eax, offset boot_pdpt_hi
    or eax, 0x3
    mov dword ptr [boot_pml4 + 511 * 8], eax
    mov dword ptr [boot_pml4 + 511 * 8 + 4], 0

    mov eax, offset boot_pd_hi
    or eax, 0x3
    mov dword ptr [boot_pdpt_hi + 510 * 8], eax
    mov dword ptr [boot_pdpt_hi + 510 * 8 + 4], 0

    /* PD_HI[i] = i * 2 MiB | present | writable | huge */
    xor ecx, ecx
.Lxero_pd_hi_loop:
    mov eax, ecx
    shl eax, 21
    or eax, 0x83
    mov dword ptr [boot_pd_hi + ecx * 8], eax
    mov dword ptr [boot_pd_hi + ecx * 8 + 4], 0
    inc ecx
    cmp ecx, 512
    jb .Lxero_pd_hi_loop

    /* load the 64-bit GDT (base fits in 32 bits; lgdt here reads 6 bytes) */
    lgdt [gdt64_ptr]

    /* enable PAE */
    mov eax, cr4
    or eax, 0x20
    mov cr4, eax

    /* install the new PML4 */
    mov eax, offset boot_pml4
    mov cr3, eax

    /* EFER.LME = 1 */
    mov ecx, 0xC0000080
    rdmsr
    or eax, 0x100
    wrmsr

    /* CR0.PG | CR0.PE */
    mov eax, cr0
    or eax, 0x80000001
    mov cr0, eax

    /* pass the handoff to the 64-bit entry through the SysV argument regs */
    mov edi, ebp
    mov esi, ebx

    /* far jump to the payload: opcode EA, offset 0x00100000, selector 0x08 */
    .byte 0xEA
    .long 0x00100000
    .word 0x08

/* ------------------------------------------------------------------ */
/* Data                                                                */
/* ------------------------------------------------------------------ */
.section .rodata
.align 8
gdt64:
    .quad 0
    .quad 0x00AF9A000000FFFF   /* 0x08: 64-bit code */
    .quad 0x00CF92000000FFFF   /* 0x10: data */
gdt64_end:
gdt64_ptr:
    .word gdt64_end - gdt64 - 1
    .long gdt64

.section .bss
.align 16
boot_stack:
    .skip 16384
boot_stack_top:

.align 4096
boot_pml4:
    .skip 4096
boot_pdpt:
    .skip 4096
boot_pd:
    .skip 4096
boot_pdpt_hi:
    .skip 4096
boot_pd_hi:
    .skip 4096

/* ------------------------------------------------------------------ */
/* 64-bit payload (flat binary, linked at 1 MiB)                       */
/* ------------------------------------------------------------------ */
.section .payload, "a"
.align 16
.global payload_start
payload_start:
.incbin "kernel64.bin"
.global payload_end
payload_end:
