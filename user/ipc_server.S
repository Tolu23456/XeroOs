/*
 * IPC server: receives a tagged message, a capability to the client's
 * endpoint, and a memory object. It uses the transferred endpoint to send and
 * receive, maps the memory object at a different address to prove the pages are
 * shared zero-copy, and proves its own handle is still receive-only.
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
    mov eax, 4                  /* SYS_SEND */
    int 0x80
    test rax, rax
    jne fail

    /* And receive it back, proving the handle kept SEND and RECV. */
    mov rdi, r13
    mov rsi, rsp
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

    /* The bootstrap handle is receive-only: sending must be denied. */
    mov rdi, r12
    xor esi, esi
    xor edx, edx
    xor r10d, r10d
    xor r8d, r8d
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
bad:
    .ascii "xero: ipc server test failed\n"
bad_end:
