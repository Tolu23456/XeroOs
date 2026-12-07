/*
 * IPC server: receives a tagged message, a capability to the client's
 * endpoint, a memory object, and a ring notification. It uses the transferred
 * endpoint to send and receive, maps the memory object at a different address to
 * prove the pages are shared zero-copy, drains the user-space ring the client
 * filled, and proves its own handle is still receive-only.
 *
 * The kernel puts the bootstrap receive handle in rdi. `SYS_RECV` writes five
 * words: the transferred handle (or zero) followed by the four message words.
 */

.intel_syntax noprefix

.section .text
.global _start
_start:
    mov r12, rdi                /* bootstrap receive handle */
    sub rsp, 40

    /* First message: plain data, no capability. */
    mov rdi, r12
    mov rsi, rsp
    xor edx, edx                /* no timeout */
    mov eax, 5                  /* SYS_RECV */
    int 0x80
    test rax, rax
    jne fail
    movabs rax, 0x1122334455667788
    cmp qword ptr [rsp + 8], rax
    jne fail
    cmp qword ptr [rsp], 0      /* no capability on this message */
    jne fail

    /* Second message: carries a capability to the client's endpoint. */
    mov rdi, r12
    mov rsi, rsp
    xor edx, edx                /* no timeout */
    mov eax, 5
    int 0x80
    test rax, rax
    jne fail
    movabs rax, 0x8877665544332211
    cmp qword ptr [rsp + 8], rax
    jne fail
    mov r13, qword ptr [rsp]    /* transferred handle */
    test r13, r13
    je fail

    /* Use the transferred handle: send one message. */
    mov rdi, r13
    movabs rsi, 0xABCD
    xor edx, edx
    xor r10d, r10d
    xor r8d, r8d
    xor r9d, r9d                /* no timeout */
    mov eax, 4                  /* SYS_SEND */
    int 0x80
    test rax, rax
    jne fail

    /* And receive it back, proving the handle kept SEND and RECV. */
    mov rdi, r13
    mov rsi, rsp
    xor edx, edx                /* no timeout */
    mov eax, 5                  /* SYS_RECV */
    int 0x80
    test rax, rax
    jne fail
    movabs rax, 0xABCD
    cmp qword ptr [rsp + 8], rax
    jne fail

    lea rdi, [rip + ok]
    mov esi, ok_end - ok
    mov eax, 2                  /* SYS_WRITE */
    int 0x80

    lea rdi, [rip + transferred]
    mov esi, transferred_end - transferred
    mov eax, 2
    int 0x80

    /* Third message: carries a memory object holding the client's tag. */
    mov rdi, r12
    mov rsi, rsp
    xor edx, edx                /* no timeout */
    mov eax, 5                  /* SYS_RECV */
    int 0x80
    test rax, rax
    jne fail
    movabs rax, 0x55AA55AA55AA55AA
    cmp qword ptr [rsp + 8], rax
    jne fail
    mov r14, qword ptr [rsp]    /* memory handle */
    test r14, r14
    je fail

    /* Map it read-only at a different address and read the shared tag. */
    mov rdi, r14
    mov esi, 0x2000000          /* different address in the server */
    xor edx, edx                /* read-only */
    mov eax, 9                  /* SYS_MAP */
    int 0x80
    test rax, rax
    jne fail
    movabs rax, 0x55AA55AA55AA55AA
    cmp qword ptr [0x2000000], rax
    jne fail

    lea rdi, [rip + shared]
    mov esi, shared_end - shared
    mov eax, 2                  /* SYS_WRITE */
    int 0x80

    /*
     * Fourth message: the ring notification. The payload travelled through the
     * shared page; this message only says how many records to drain.
     */
    mov rdi, r12
    mov rsi, rsp
    xor edx, edx                /* no timeout */
    mov eax, 5                  /* SYS_RECV */
    int 0x80
    test rax, rax
    jne fail
    movabs rax, 0xC0FFEE
    cmp qword ptr [rsp + 8], rax
    jne fail
    mov r15, qword ptr [rsp + 16]   /* record count */

    /* The producer's head must cover the count and the tail must be empty. */
    mov rax, qword ptr [0x2000008]
    cmp rax, r15
    jne fail
    cmp qword ptr [0x2000010], 0
    jne fail

    /* Drain the ring and check every record the producer wrote. */
    xor ecx, ecx
    lea rdi, [0x2000020]
2:
    cmp qword ptr [rdi], rcx
    jne fail
    lea rax, [rcx + 1]
    cmp qword ptr [rdi + 8], rax
    jne fail
    lea rax, [rcx + rcx]
    cmp qword ptr [rdi + 16], rax
    jne fail
    movabs rax, 0xDEAD0000
    add rax, rcx
    cmp qword ptr [rdi + 24], rax
    jne fail
    add rdi, 32
    inc rcx
    cmp rcx, 4
    jb 2b

    lea rdi, [rip + channel]
    mov esi, channel_end - channel
    mov eax, 2                  /* SYS_WRITE */
    int 0x80

    /* The bootstrap handle is receive-only: sending must be denied. */
    mov rdi, r12
    xor esi, esi
    xor edx, edx
    xor r10d, r10d
    xor r8d, r8d
    xor r9d, r9d                /* no timeout */
    mov eax, 4                  /* SYS_SEND */
    int 0x80
    cmp rax, -4                 /* EACCES */
    jne fail
    jmp exit

fail:
    lea rdi, [rip + bad]
    mov esi, bad_end - bad
    mov eax, 2
    int 0x80
    mov edi, 1
    mov eax, 1                  /* SYS_EXIT, nonzero status */
    int 0x80
fail_halt:
    jmp fail_halt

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
transferred:
    .ascii "xero: ipc capability transferred\n"
transferred_end:
shared:
    .ascii "xero: shared memory ok\n"
shared_end:
channel:
    .ascii "xero: channel ok (4 records)\n"
channel_end:
bad:
    .ascii "xero: ipc server test failed\n"
bad_end:
