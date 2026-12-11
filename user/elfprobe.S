/*
 * ELF64 loader probe.
 *
 * The kernel must load a real static executable, not merely accept bytes that
 * happen to look like a program. This probe runs outside the loader and proves
 * four things from ring 3:
 *
 *   1. a linked ELF64 image is loaded at its own virtual addresses, runs, and
 *      exits with status 0;
 *   2. the payload's `.bss` word is zero end to end (the payload exits
 *      nonzero if it is not). Fresh frames are zeroed by the allocator and the
 *      loader also zeroes the `p_memsz - p_filesz` tail, so this proves the
 *      contract a program relies on rather than the mechanism alone;
 *   3. a truncated header and a garbage header are refused with EINVAL, not
 *      accepted and not a kernel crash;
 *   4. the same real image with a writable-executable LOAD segment is refused
 *      with EACCES, proving the loader rejects a W^X image before mapping it.
 *      Runtime write protection of text and NX data is a separate property of
 *      the per-segment flags and is not exercised by this refusal test.
 *
 * A failure prints `xero: elf FAIL <stage>` and exits nonzero. Success prints
 * nothing; the monitor owns the verdict.
 */

.intel_syntax noprefix

.section .text
.global _start
_start:
    sub rsp, 16

    /* 1. Load and wait for the real ELF payload. */
    lea rdi, [rip + elf_image]
    mov esi, elf_image_end - elf_image
    xor edx, edx                /* caller's job */
    xor r10d, r10d              /* no argument block */
    mov eax, 40                 /* SYS_SPAWN_ELF */
    syscall
    test rax, rax
    jle fail1
    mov r12, rax

    mov rdi, r12
    mov rsi, rsp
    mov edx, 2000
    mov eax, 15                 /* SYS_WAIT */
    syscall
    test rax, rax
    jne fail2
    mov rax, [rsp]
    test rax, rax
    jne fail3                   /* nonzero status: entry, write, or BSS failed */

    mov rdi, r12
    mov eax, 6                  /* SYS_CLOSE */
    syscall

    /* 2. A header cut before `e_phoff` must be EINVAL, not a crash. */
    lea rdi, [rip + elf_image]
    mov esi, 16
    xor edx, edx
    xor r10d, r10d
    mov eax, 40
    syscall
    cmp rax, -2                 /* EINVAL */
    jne fail4

    /* 3. A correctly sized, wrongly identified image must also be EINVAL. */
    lea rdi, [rip + garbage]
    mov esi, garbage_end - garbage
    xor edx, edx
    xor r10d, r10d
    mov eax, 40
    syscall
    cmp rax, -2
    jne fail5

    /* 4. A structurally valid ELF with PF_W|PF_X must hit the W^X rule. */
    lea rdi, [rip + wx_elf_image]
    mov esi, wx_elf_image_end - wx_elf_image
    xor edx, edx
    xor r10d, r10d
    mov eax, 40
    syscall
    cmp rax, -4                 /* EACCES */
    jne fail6

    xor edi, edi
    mov eax, 1                  /* SYS_EXIT */
    syscall

fail1:
    mov bl, '1'
    jmp fail
fail2:
    mov bl, '2'
    jmp fail
fail3:
    mov bl, '3'
    jmp fail
fail4:
    mov bl, '4'
    jmp fail
fail5:
    mov bl, '5'
    jmp fail
fail6:
    mov bl, '6'
fail:
    mov byte ptr [rsp + 8], bl
    mov byte ptr [rsp + 9], 10
    lea rdi, [rip + bad]
    mov esi, bad_end - bad
    mov eax, 2                  /* SYS_WRITE */
    syscall
    lea rdi, [rsp + 8]
    mov esi, 2
    mov eax, 2
    syscall
    mov edi, 1
    mov eax, 1                  /* SYS_EXIT */
    syscall

.section .rodata
bad:
    .ascii "xero: elf FAIL "
bad_end:

.balign 16
garbage:
    .fill 64, 1, 0x41
garbage_end:

.balign 16
elf_image:
.incbin ELF_BIN
elf_image_end:

.balign 16
wx_elf_image:
.incbin WX_ELF_BIN
wx_elf_image_end:
