/*
 * IPC client: sends a tagged message, then creates an endpoint and transfers
 * its handle to the server through the bootstrap endpoint. The handle is moved:
 * the client must no longer be able to use it. The client also fills a
 * user-space ring in the shared page, notifies the consumer with one small
 * message, proves its bootstrap handle is send-only, and proves a receive
 * deadline expires on an idle endpoint.
 *
 * The kernel puts the bootstrap send handle in rdi.
 */

.intel_syntax noprefix

.section .text
.global _start
_start:
    mov r12, rdi                /* bootstrap send handle */

    /* A plain tagged message. */
    movabs rsi, 0x1122334455667788
    xor edx, edx
    xor r10d, r10d
    xor r8d, r8d
    xor r9d, r9d                /* no timeout */
    mov eax, 4                  /* SYS_SEND */
    int 0x80
    test rax, rax
    jne fail

    /* Create an endpoint and remember its handle. */
    mov eax, 3                  /* SYS_ENDPOINT_CREATE */
    int 0x80
    test rax, rax
    jle fail
    mov r13, rax

    /* Transfer the handle to the server with a tagged message. */
    mov rdi, r12
    mov rsi, r13
    movabs rdx, 0x8877665544332211
    xor r10d, r10d
    xor r8d, r8d
    xor r9d, r9d
    mov eax, 7                  /* SYS_SEND_CAP */
    int 0x80
    test rax, rax
    jne fail

    /* The handle was moved: using it now must fail with EBADF. */
    mov rdi, r13
    xor esi, esi
    xor edx, edx
    xor r10d, r10d
    xor r8d, r8d
    xor r9d, r9d                /* no timeout */
    mov eax, 4                  /* SYS_SEND */
    int 0x80
    cmp rax, -3                 /* EBADF */
    jne fail

    lea rdi, [rip + moved]
    mov esi, moved_end - moved
    mov eax, 2                  /* SYS_WRITE */
    int 0x80

    /* Create one shared page, map it writable, and write a tag. */
    mov edi, 1
    mov eax, 8                  /* SYS_MEMORY_CREATE */
    int 0x80
    test rax, rax
    jle fail
    mov r14, rax                /* memory handle */

    mov rdi, r14
    mov esi, 0x1000000          /* shared page in the client */
    mov edx, 1                  /* writable */
    mov eax, 9                  /* SYS_MAP */
    int 0x80
    test rax, rax
    jne fail
    movabs rax, 0x55AA55AA55AA55AA
    mov qword ptr [0x1000000], rax

    /*
     * Fill a user-space ring in the same page. Layout: tag at 0, head at 8,
     * tail at 16, then 4 records of 4 words. The producer writes records and
     * publishes the head; no kernel copy is involved.
     */
    mov qword ptr [0x1000008], 0    /* head */
    mov qword ptr [0x1000010], 0    /* tail */
    xor ecx, ecx                    /* record index */
    lea rdi, [0x1000020]            /* record base */
1:
    mov qword ptr [rdi], rcx
    lea rax, [rcx + 1]
    mov qword ptr [rdi + 8], rax
    lea rax, [rcx + rcx]
    mov qword ptr [rdi + 16], rax
    movabs rax, 0xDEAD0000
    add rax, rcx
    mov qword ptr [rdi + 24], rax
    add rdi, 32
    inc rcx
    cmp rcx, 4
    jb 1b
    mov qword ptr [0x1000008], 4    /* publish head after the records */

    /* Transfer the memory handle; the client's mapping stays valid. */
    mov rdi, r12
    mov rsi, r14
    movabs rdx, 0x55AA55AA55AA55AA
    xor r10d, r10d
    xor r8d, r8d
    xor r9d, r9d
    mov eax, 7                  /* SYS_SEND_CAP */
    int 0x80
    test rax, rax
    jne fail

    /* The moved handle must be gone. */
    mov rdi, r14
    xor esi, esi
    xor edx, edx
    mov eax, 9                  /* SYS_MAP */
    int 0x80
    cmp rax, -3                 /* EBADF */
    jne fail

    /* Notify the consumer that the ring has four records to drain. */
    mov rdi, r12
    movabs rsi, 0xC0FFEE
    mov edx, 4                  /* record count */
    xor r10d, r10d
    xor r8d, r8d
    xor r9d, r9d                /* no timeout */
    mov eax, 4                  /* SYS_SEND */
    int 0x80
    test rax, rax
    jne fail

    /* A receive with a deadline on an idle endpoint must time out, not hang. */
    mov eax, 3                  /* SYS_ENDPOINT_CREATE */
    int 0x80
    test rax, rax
    jle fail
    mov r15, rax
    sub rsp, 40
    mov rdi, r15
    mov rsi, rsp
    mov edx, 20                 /* 20 ms deadline */
    mov eax, 5                  /* SYS_RECV */
    int 0x80
    add rsp, 40
    cmp rax, -6                 /* ETIMEDOUT */
    jne fail
    mov rdi, r15
    mov eax, 6                  /* SYS_CLOSE */
    int 0x80

    lea rdi, [rip + timeout]
    mov esi, timeout_end - timeout
    mov eax, 2                  /* SYS_WRITE */
    int 0x80

    /* The bootstrap handle is send-only: receiving must be denied. */
    sub rsp, 40
    mov rdi, r12
    mov rsi, rsp
    xor edx, edx                /* no timeout */
    mov eax, 5                  /* SYS_RECV */
    int 0x80
    add rsp, 40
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
moved:
    .ascii "xero: ipc capability moved\n"
moved_end:
timeout:
    .ascii "xero: ipc timeout ok\n"
timeout_end:
bad:
    .ascii "xero: ipc client test failed\n"
bad_end:
