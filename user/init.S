/*
 * First ring-3 program.
 *
 * The kernel loads this flat image at 0x400000 and enters `_start` with the
 * syscall ABI: rax selects the call, rdi/rsi carry arguments. It writes a
 * message through a validated user pointer, proves two invalid pointers are
 * rejected, pings (so a syscall returns to user mode), then exits.
 */

.intel_syntax noprefix

.section .text
.global _start
_start:
    /* write(message, message_end - message) */
    lea rdi, [rip + message]
    mov esi, message_end - message
    mov eax, 2                  /* SYS_WRITE */
    int 0x80

    /* A kernel pointer must be rejected with EFAULT (-1). */
    movabs rdi, 0xffffffff80000000
    mov esi, 16
    mov eax, 2
    int 0x80
    cmp rax, -1
    jne fail

    /* An unmapped user pointer must be rejected too. */
    mov edi, 0x500000
    mov esi, 16
    mov eax, 2
    int 0x80
    cmp rax, -1
    jne fail

    lea rdi, [rip + checked]
    mov esi, checked_end - checked
    mov eax, 2
    int 0x80
    jmp ping

fail:
    lea rdi, [rip + failed]
    mov esi, failed_end - failed
    mov eax, 2
    int 0x80

ping:
    /* ping() */
    mov eax, 0                  /* SYS_PING */
    int 0x80

    /* exit(0) */
    xor edi, edi
    mov eax, 1                  /* SYS_EXIT */
    int 0x80

1:
    jmp 1b

.section .rodata
message:
    .ascii "xero: hello from ring 3\n"
message_end:
checked:
    .ascii "xero: user-pointer checks passed\n"
checked_end:
failed:
    .ascii "xero: user-pointer check FAILED\n"
failed_end:
