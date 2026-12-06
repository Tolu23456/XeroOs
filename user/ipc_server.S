/*
 * IPC server: receives one message on the handle the kernel put in rdi and
 * checks its tag. It writes a line through SYS_WRITE so the monitor can see
 * that the message crossed a domain boundary, then exits.
 */

.intel_syntax noprefix

.section .text
.global _start
_start:
    mov r12, rdi                /* receive handle */

    /* receive(handle, &message) */
    sub rsp, 32
    mov rdi, r12
    mov rsi, rsp
    mov eax, 5                  /* SYS_RECV */
    int 0x80
    test rax, rax
    jne fail

    /* The first word must be the tag the client sends. */
    movabs rax, 0x1122334455667788
    cmp qword ptr [rsp], rax
    jne fail

    /* The handle is receive-only: sending through it must be denied. */
    mov rdi, r12
    xor esi, esi
    xor edx, edx
    xor r10d, r10d
    xor r8d, r8d
    mov eax, 4                  /* SYS_SEND */
    int 0x80
    cmp rax, -4                 /* EACCES */
    jne fail

    lea rdi, [rip + ok]
    mov esi, ok_end - ok
    mov eax, 2                  /* SYS_WRITE */
    int 0x80
    jmp exit

fail:
    lea rdi, [rip + bad]
    mov esi, bad_end - bad
    mov eax, 2
    int 0x80

exit:
    xor edi, edi
    mov eax, 1                  /* SYS_EXIT */
    int 0x80
1:
    jmp 1b

.section .rodata
ok:
    .ascii "xero: ipc server received\n"
ok_end:
bad:
    .ascii "xero: ipc server got a bad message\n"
bad_end:
