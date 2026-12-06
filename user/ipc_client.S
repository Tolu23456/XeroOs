/*
 * IPC client: sends a tagged message, then creates an endpoint and transfers
 * its handle to the server through the bootstrap endpoint. The handle is moved:
 * the client must no longer be able to use it. The client also proves its
 * bootstrap handle is send-only.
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

    /* The bootstrap handle is send-only: receiving must be denied. */
    sub rsp, 40
    mov rdi, r12
    mov rsi, rsp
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
bad:
    .ascii "xero: ipc client test failed\n"
bad_end:
