/*
 * Rust userland probe.
 *
 * This is the old, boring part: a flat assembly program that only loads and
 * waits. The interesting part is the embedded ELF64 image, which was compiled
 * from Rust against libxero.
 *
 * Two loads prove two paths:
 *
 *   1. SYS_SPAWN_ELF runs the image with no inherited handles. It must load at
 *      its own entry point and exit 0; this is the plain "Rust static ELF"
 *      proof.
 *   2. SYS_SPAWN_FDS runs the same image with the seeded read-only directory
 *      handle the kernel gave this probe. The Rust program opens `hello`,
 *      reads it, seeks, reads again, closes it, prints
 *      `xero: rust userland ok`, and exits 0.
 *
 * A failure prints `xero: rust FAIL <stage>` and exits nonzero. Success says
 * nothing; the monitor owns the verdict and the host asserts the marker line.
 *
 * Layout: [rsp+0] handle array (one entry), [rsp+8] wait status,
 * [rsp+16] stage byte.
 */

.intel_syntax noprefix

.section .text
.global _start
_start:
    sub rsp, 32
    mov rbx, rdi                /* seeded read-only directory handle */

    /* 1. Plain SYS_SPAWN_ELF: load the Rust ELF without inherited handles. */
    lea rdi, [rip + rust_image]
    mov esi, rust_image_end - rust_image
    xor edx, edx                /* caller's job */
    xor r10d, r10d              /* no argument block */
    mov eax, 40                 /* SYS_SPAWN_ELF */
    syscall
    test rax, rax
    jle fail1
    mov r12, rax

    mov rdi, r12
    lea rsi, [rsp + 8]
    mov edx, 2000
    mov eax, 15                 /* SYS_WAIT */
    syscall
    test rax, rax
    jne fail2
    cmp qword ptr [rsp + 8], 0
    jne fail3

    mov rdi, r12
    mov eax, 6                  /* SYS_CLOSE */
    syscall

    /* 2. SYS_SPAWN_FDS: the same ELF with the seeded directory handle. */
    mov qword ptr [rsp], rbx
    lea rdi, [rip + rust_image]
    mov esi, rust_image_end - rust_image
    xor edx, edx                /* caller's job */
    lea r10, [rsp]
    mov r8d, 1
    xor r9d, r9d                /* no argument block */
    mov eax, 42                 /* SYS_SPAWN_FDS */
    syscall
    test rax, rax
    jle fail4
    mov r12, rax

    mov rdi, r12
    lea rsi, [rsp + 8]
    mov edx, 2000
    mov eax, 15                 /* SYS_WAIT */
    syscall
    test rax, rax
    jne fail5
    cmp qword ptr [rsp + 8], 0
    jne fail6

    mov rdi, r12
    mov eax, 6                  /* SYS_CLOSE */
    syscall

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
    mov byte ptr [rsp + 16], bl
    mov byte ptr [rsp + 17], 10
    lea rdi, [rip + bad]
    mov esi, bad_end - bad
    mov eax, 2                  /* SYS_WRITE */
    syscall
    lea rdi, [rsp + 16]
    mov esi, 2
    mov eax, 2
    syscall
    mov edi, 1
    mov eax, 1                  /* SYS_EXIT */
    syscall

.section .rodata
bad:
    .ascii "xero: rust FAIL "
bad_end:

.balign 16
rust_image:
.incbin RUST_ELF
rust_image_end:
