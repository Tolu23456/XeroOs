/*
 * First ring-3 program.
 *
 * The kernel loads this flat image at 0x400000 and enters `_start` with the
 * syscall ABI: rax selects the call, rdi/rsi carry arguments. It writes a
 * message through a validated user pointer, proves two invalid pointers are
 * rejected, creates and closes an endpoint handle, binds an endpoint under a
 * name in a namespace, resolves it back to a fresh handle, proves a bad receive
 * buffer does not consume the queued message, pings (so a syscall returns to
 * user mode), then exits with status 0. Every `fail` path exits nonzero.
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

    /* Create a namespace and an endpoint to register in it. */
    mov eax, 11                 /* SYS_NAMESPACE_CREATE */
    int 0x80
    test rax, rax
    jle fail
    mov r12, rax                /* namespace handle */

    mov eax, 3                  /* SYS_ENDPOINT_CREATE */
    int 0x80
    test rax, rax
    jle fail
    mov r13, rax                /* endpoint handle */

    /* Bind the endpoint under "echo". The capability moves into the namespace. */
    mov rdi, r12
    lea rsi, [rip + service_name]
    mov edx, service_name_end - service_name
    mov r10, r13
    mov eax, 12                 /* SYS_BIND */
    int 0x80
    test rax, rax
    jne fail

    /* Binding moved the handle: our old one must be dead. */
    mov rdi, r13
    xor esi, esi
    xor edx, edx
    xor r10d, r10d
    xor r8d, r8d
    xor r9d, r9d
    mov eax, 4                  /* SYS_SEND */
    int 0x80
    cmp rax, -3                 /* EBADF */
    jne fail

    /* Resolve "echo" back to a fresh handle. */
    mov rdi, r12
    lea rsi, [rip + service_name]
    mov edx, service_name_end - service_name
    mov eax, 13                 /* SYS_LOOKUP */
    int 0x80
    test rax, rax
    jle fail
    mov r14, rax                /* resolved endpoint handle */

    /* The resolved handle works: send to ourselves, then receive it back. */
    mov rdi, r14
    movabs rsi, 0x5150
    xor edx, edx
    xor r10d, r10d
    xor r8d, r8d
    xor r9d, r9d
    mov eax, 4                  /* SYS_SEND */
    int 0x80
    test rax, rax
    jne fail

    /* A bad destination must be rejected before the queued message is
     * consumed; the next receive must still see it. */
    mov rdi, r14
    mov esi, 0x500000           /* unmapped user address */
    xor edx, edx
    mov eax, 5                  /* SYS_RECV */
    int 0x80
    cmp rax, -1                 /* EFAULT */
    jne fail

    sub rsp, 40
    mov rdi, r14
    mov rsi, rsp
    xor edx, edx
    mov eax, 5                  /* SYS_RECV */
    int 0x80
    test rax, rax
    jne fail
    movabs rax, 0x5150
    cmp qword ptr [rsp + 8], rax
    jne fail
    add rsp, 40

    lea rdi, [rip + namespace_ok]
    mov esi, namespace_ok_end - namespace_ok
    mov eax, 2
    int 0x80

    /* Supervisor: start a worker that crashes, wait for it, and require a
     * nonzero status. The fault must kill only that process. */
    lea rdi, [rip + crash_image]
    mov esi, crash_image_end - crash_image
    mov eax, 14                 /* SYS_SPAWN */
    int 0x80
    test rax, rax
    jle fail
    mov r15, rax

    sub rsp, 8
    mov rdi, r15
    mov rsi, rsp
    mov edx, 1000               /* one-second deadline */
    mov eax, 15                 /* SYS_WAIT */
    int 0x80
    test rax, rax
    jne fail
    cmp qword ptr [rsp], 0
    je fail                     /* a crash must not report success */
    add rsp, 8

    /* Restart: a fresh process with the same code path runs to completion. */
    lea rdi, [rip + ok_image]
    mov esi, ok_image_end - ok_image
    mov eax, 14                 /* SYS_SPAWN */
    int 0x80
    test rax, rax
    jle fail
    mov r15, rax

    sub rsp, 8
    mov rdi, r15
    mov rsi, rsp
    mov edx, 1000
    mov eax, 15                 /* SYS_WAIT */
    int 0x80
    test rax, rax
    jne fail
    cmp qword ptr [rsp], 0
    jne fail                    /* clean exit must report zero */
    add rsp, 8

    lea rdi, [rip + supervisor_ok]
    mov esi, supervisor_ok_end - supervisor_ok
    mov eax, 2
    int 0x80
    jmp ping

fail:
    lea rdi, [rip + failed]
    mov esi, failed_end - failed
    mov eax, 2
    int 0x80
    /* Exit with a nonzero status so the monitor cannot call this a pass. */
    mov edi, 1
    mov eax, 1
    int 0x80
fail_halt:
    jmp fail_halt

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
service_name:
    .ascii "echo"
service_name_end:
namespace_ok:
    .ascii "xero: namespace ok\n"
namespace_ok_end:
supervisor_ok:
    .ascii "xero: supervisor ok (crash observed, worker restarted)\n"
supervisor_ok_end:
failed:
    .ascii "xero: user-pointer check FAILED\n"
failed_end:

/* Flat images passed to SYS_SPAWN. Each private copy runs in its own domain. */
crash_image:
    .byte 0x48, 0x8B, 0x04, 0x25, 0x00, 0x00, 0x00, 0x00  /* mov rax, [0] */
    .byte 0xEB, 0xFE                                      /* jmp $ */
crash_image_end:
ok_image:
    .byte 0x31, 0xFF                                      /* xor edi, edi */
    .byte 0xB8, 0x01, 0x00, 0x00, 0x00                    /* mov eax, 1 */
    .byte 0xCD, 0x80                                      /* int 0x80 */
    .byte 0xEB, 0xFE                                      /* jmp $ */
ok_image_end:
