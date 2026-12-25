/*
 * Shell probe.
 *
 * This flat program receives one read-only directory handle. It spawns the
 * embedded `xsh` ELF through SYS_SPAWN_FDS with the directory handle and the
 * arguments `["xsh", "script", "boot.sh"]`, waits for status 0, then prints
 * `xero: shell ok`.
 *
 * The Rust shell reads the seeded script, executes `echo`, `cat`, `run`, and
 * `linux`: the run child prints its own argc/argv marker, and the Linux child
 * reaches the pinned busybox shell through `/bin/xh` and prints its own
 * markers. A failure prints `xero: shell FAIL <stage>` and exits nonzero.
 *
 * Layout: [rsp+0] inherited handle, [rsp+16] wait status, [rsp+24] fail byte,
 * [rsp+64] argument block (count plus two pointer/length pairs).
 */

.intel_syntax noprefix

.section .text
.global _start
_start:
    sub rsp, 128
    mov rbx, rdi                /* seeded read-only directory handle */

    /* Argument block: 3 entries, "xsh", "script", and "boot.sh". */
    mov qword ptr [rsp + 64], 3
    lea rax, [rip + arg_xsh]
    mov qword ptr [rsp + 72], rax
    mov qword ptr [rsp + 80], 3
    lea rax, [rip + arg_script]
    mov qword ptr [rsp + 88], rax
    mov qword ptr [rsp + 96], 6
    lea rax, [rip + arg_file]
    mov qword ptr [rsp + 104], rax
    mov qword ptr [rsp + 112], 7

    mov qword ptr [rsp], rbx    /* inherited handle */
    mov qword ptr [rsp + 16], 0 /* wait status */

    lea rdi, [rip + xsh_image]
    mov esi, xsh_image_end - xsh_image
    xor edx, edx                /* caller's job */
    lea r10, [rsp]              /* one inherited handle */
    mov r8d, 1
    lea r9, [rsp + 64]          /* arguments */
    mov eax, 42                 /* SYS_SPAWN_FDS */
    syscall
    test rax, rax
    jle fail_spawn
    mov r12, rax

    mov rdi, r12
    lea rsi, [rsp + 16]
    mov edx, 4000
    mov eax, 15                 /* SYS_WAIT */
    syscall
    test rax, rax
    jne fail_wait
    cmp qword ptr [rsp + 16], 0
    jne fail_status

    mov rdi, r12
    mov eax, 6                  /* SYS_CLOSE */
    syscall

    lea rdi, [rip + ok]
    mov esi, ok_end - ok
    mov eax, 2                  /* SYS_WRITE */
    syscall

    xor edi, edi
    mov eax, 1                  /* SYS_EXIT */
    syscall

fail_spawn:
    mov bl, '1'
    jmp fail
fail_wait:
    mov bl, '2'
    jmp fail
fail_status:
    mov bl, '3'
fail:
    mov byte ptr [rsp + 24], bl
    mov byte ptr [rsp + 25], 10
    lea rdi, [rip + bad]
    mov esi, bad_end - bad
    mov eax, 2
    syscall
    lea rdi, [rsp + 24]
    mov esi, 2
    mov eax, 2
    syscall
    mov edi, 1
    mov eax, 1
    syscall

.section .rodata
arg_xsh:
    .ascii "xsh"
arg_script:
    .ascii "script"
arg_file:
    .ascii "boot.sh"
ok:
    .ascii "xero: shell ok\n"
ok_end:
bad:
    .ascii "xero: shell FAIL "
bad_end:

.balign 16
xsh_image:
.incbin XSH_ELF
xsh_image_end:
