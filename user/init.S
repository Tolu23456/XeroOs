/*
 * First ring-3 program.
 *
 * The kernel loads this flat image at 0x400000 and enters `_start` with the
 * syscall ABI: rax selects the call, rdi/rsi carry arguments. It writes a
 * message through a validated user pointer, proves two invalid pointers are
 * rejected, creates and closes an endpoint handle, pings (so a syscall returns
 * to user mode), then exits.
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

    /* An endpoint handle can be created and closed. */
    mov eax, 3                  /* SYS_ENDPOINT_CREATE */
    int 0x80
    test rax, rax
    jle fail
    mov rdi, rax
    mov eax, 6                  /* SYS_CLOSE */
    int 0x80
    test rax, rax
    jne fail
    /* A closed handle is no longer valid. */
    mov eax, 6
    int 0x80
    cmp rax, -3                 /* EBADF */
    jne fail

    lea rdi, [rip + handle_ok]
    mov esi, handle_ok_end - handle_ok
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
handle_ok:
    .ascii "xero: endpoint handle ok\n"
handle_ok_end:
failed:
    .ascii "xero: user-pointer check FAILED\n"
failed_end:
