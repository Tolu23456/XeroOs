/*
 * IPC client: sends one tagged message on the handle the kernel put in rdi,
 * writes a line when the send succeeds, and exits. The tag is shared with the
 * server, which checks it before reporting success.
 */

.intel_syntax noprefix

.section .text
.global _start
_start:
    /* send(handle, tag, 0, 0, 0) */
    movabs rsi, 0x1122334455667788
    xor edx, edx
    xor r10d, r10d
    xor r8d, r8d
    mov eax, 4                  /* SYS_SEND */
    int 0x80
    test rax, rax
    jne fail

    /* The handle is send-only: receiving through it must be denied. */
    sub rsp, 32
    mov rsi, rsp
    mov eax, 5                  /* SYS_RECV */
    int 0x80
    add rsp, 32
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
    .ascii "xero: ipc client sent\n"
ok_end:
bad:
    .ascii "xero: ipc client send failed\n"
bad_end:
