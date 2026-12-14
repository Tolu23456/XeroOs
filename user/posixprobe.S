/*
 * Loader for the M10 POSIX-layer probe.
 *
 * The kernel enters this flat image with `rdi` holding one writable directory
 * handle. It loads the embedded Rust ELF through `SYS_SPAWN_FDS` with that
 * handle, waits for its status, and exits with the same verdict. The Rust
 * program owns every file operation; this stub only carries the authority.
 *
 * Layout: [rsp+0] inherited handle, [rsp+8] wait status, [rsp+16] stage byte.
 */

.intel_syntax noprefix

.section .text
.global _start
_start:
    sub rsp, 32
    mov qword ptr [rsp], rdi    /* writable directory handle */

    lea rdi, [rip + posix_image]
    mov esi, posix_image_end - posix_image
    xor edx, edx                /* caller's job */
    lea r10, [rsp]
    mov r8d, 1
    xor r9d, r9d                /* no argument block */
    mov eax, 42                 /* SYS_SPAWN_FDS */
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
    .ascii "xero: posix FAIL "
bad_end:

.balign 16
posix_image:
.incbin POSIX_ELF
posix_image_end:
