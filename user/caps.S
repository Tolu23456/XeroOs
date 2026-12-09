/*
 * Capability attenuation and revocation test.
 *
 * Proves the kernel enforces Order III from ring 3, not just in a kernel
 * self-test:
 *
 *   - attenuating a broad handle to SEND yields a handle that cannot RECV;
 *   - an attenuation request that widens rights is refused with EACCES;
 *   - reserved rights bits and an empty mask are refused with EINVAL;
 *   - revoking the original grant invalidates the parent and the child at once;
 *   - revoking a mapped memory object tears down the live PTE: a fresh object
 *     can be mapped at the revoked object's old address;
 *   - replacing a namespace entry revokes the stored lineage and removes the
 *     PTE a resolved copy installed, not only future lookups;
 *   - a capability edge that would close a strong-reference cycle is refused,
 *     so repeating the attempt cannot exhaust the kernel heap;
 *   - a handle without CONTROL cannot revoke.
 *
 * Every `fail` path exits nonzero.
 */

.intel_syntax noprefix

.section .text
.global _start
_start:
    /* Create an endpoint: SEND|RECV|GRANT|CONTROL. */
    mov eax, 3                  /* SYS_ENDPOINT_CREATE */
    syscall
    test rax, rax
    jle fail
    mov r12, rax                /* original handle */

    /* Attenuate to SEND only. */
    mov rdi, r12
    mov esi, 1                  /* Rights::SEND */
    mov eax, 17                 /* SYS_ATTENUATE */
    syscall
    test rax, rax
    jle fail
    mov r13, rax                /* send-only handle */
    cmp r13, r12
    je fail                     /* attenuation must produce a new handle */

    /* The child may not RECV. */
    sub rsp, 40
    mov rdi, r13
    mov rsi, rsp
    xor edx, edx
    mov eax, 5                  /* SYS_RECV */
    syscall
    add rsp, 40
    cmp rax, -4                 /* EACCES */
    jne fail

    /* Attenuation cannot widen: asking for RECV from a SEND-only handle. */
    mov rdi, r13
    mov esi, 2                  /* Rights::RECV */
    mov eax, 17
    syscall
    cmp rax, -4                 /* EACCES */
    jne fail

    /* Reserved rights bits are rejected outright. */
    mov rdi, r12
    mov esi, 0x100000           /* bit 20, undefined */
    mov eax, 17
    syscall
    cmp rax, -2                 /* EINVAL */
    jne fail

    /* An empty mask grants nothing and is rejected. */
    mov rdi, r12
    xor esi, esi
    mov eax, 17
    syscall
    cmp rax, -2                 /* EINVAL */
    jne fail

    /* A SEND-only handle cannot revoke. */
    mov rdi, r13
    mov eax, 18                 /* SYS_REVOKE */
    syscall
    cmp rax, -4                 /* EACCES */
    jne fail

    /* Revoke the original grant: parent and child both stop working. */
    mov rdi, r12
    mov eax, 18                 /* SYS_REVOKE */
    syscall
    test rax, rax
    jne fail

    mov rdi, r12
    xor esi, esi
    xor edx, edx
    xor r10d, r10d
    xor r8d, r8d
    xor r9d, r9d
    mov eax, 4                  /* SYS_SEND on the revoked parent */
    syscall
    cmp rax, -4                 /* EACCES */
    jne fail

    mov rdi, r13
    xor esi, esi
    xor edx, edx
    xor r10d, r10d
    xor r8d, r8d
    xor r9d, r9d
    mov eax, 4                  /* SYS_SEND on the revoked child */
    syscall
    cmp rax, -4                 /* EACCES */
    jne fail

    /*
     * Revocation must also tear down a mapping that was installed before the
     * revoke. Prove it from ring 3 without faulting: map a page, revoke it,
     * then map a fresh page at the same address. The second map succeeds only
     * if the kernel removed the first PTE; a stale mapping would collide and
     * return EINVAL.
     */
    mov edi, 1
    mov eax, 8                  /* SYS_MEMORY_CREATE */
    syscall
    test rax, rax
    jle fail
    mov r14, rax                /* mapped memory handle */

    mov rdi, r14
    mov esi, 0x3000000
    mov edx, 1                  /* writable */
    mov eax, 9                  /* SYS_MAP */
    syscall
    test rax, rax
    jne fail
    mov qword ptr [0x3000000], 0x11223344

    mov rdi, r14
    mov eax, 18                 /* SYS_REVOKE */
    syscall
    test rax, rax
    jne fail

    /* The revoked handle can no longer install mappings. */
    mov rdi, r14
    mov esi, 0x3100000
    mov edx, 1
    mov eax, 9
    syscall
    cmp rax, -4                 /* EACCES */
    jne fail

    /* A fresh object must be mappable at the revoked object's old address. */
    mov edi, 1
    mov eax, 8                  /* SYS_MEMORY_CREATE */
    syscall
    test rax, rax
    jle fail
    mov r15, rax

    mov rdi, r15
    mov esi, 0x3000000
    mov edx, 1
    mov eax, 9
    syscall
    test rax, rax
    jne fail

    /* The replacement page really is the new frame. */
    mov qword ptr [0x3000000], 0x55667788
    mov rax, qword ptr [0x3000000]
    cmp rax, 0x55667788
    jne fail

    /*
     * A namespace rebind must revoke the lineage stored under the replaced
     * name, not only stop new lookups. A copy resolved before the rebind
     * shares that lineage and may already have installed a PTE. Prove the
     * teardown without faulting: after the rebind, map a fresh object at the
     * copy's old address. It succeeds only if the old PTE was removed.
     */
    mov eax, 11                 /* SYS_NAMESPACE_CREATE */
    syscall
    test rax, rax
    jle fail
    mov r12, rax                /* namespace handle */

    mov edi, 1
    mov eax, 8                  /* SYS_MEMORY_CREATE */
    syscall
    test rax, rax
    jle fail
    mov r13, rax                /* memory handle, moved into the namespace */

    mov rdi, r12
    lea rsi, [rip + svc]
    mov edx, 3
    mov r10, r13
    mov eax, 12                 /* SYS_BIND "svc" <- memory */
    syscall
    test rax, rax
    jne fail

    mov rdi, r12
    lea rsi, [rip + svc]
    mov edx, 3
    mov eax, 13                 /* SYS_LOOKUP "svc" */
    syscall
    test rax, rax
    jle fail
    mov r14, rax                /* resolved copy shares the stored lineage */

    mov rdi, r14
    mov esi, 0x3200000
    mov edx, 1
    mov eax, 9                  /* SYS_MAP from the resolved capability */
    syscall
    test rax, rax
    jne fail

    mov eax, 3                  /* replacement capability */
    syscall
    test rax, rax
    jle fail
    mov r13, rax

    mov rdi, r12
    lea rsi, [rip + svc]
    mov edx, 3
    mov r10, r13
    mov eax, 12                 /* SYS_BIND replaces the name */
    syscall
    test rax, rax
    jne fail

    mov edi, 1
    mov eax, 8                  /* SYS_MEMORY_CREATE: fresh object */
    syscall
    test rax, rax
    jle fail
    mov r13, rax

    mov rdi, r13
    mov esi, 0x3200000
    mov edx, 1
    mov eax, 9                  /* must reuse the rebind-revoked address */
    syscall
    test rax, rax
    jne fail

    /* The resolved copy is dead as well, not merely blocked on lookup. */
    mov rdi, r14
    mov esi, 0x3300000
    mov edx, 1
    mov eax, 9
    syscall
    cmp rax, -4                 /* EACCES */
    jne fail

    /*
     * Strong-reference cycles. An endpoint holding a namespace must not then
     * be sent through that namespace, and a namespace holding an endpoint must
     * not then receive that endpoint. Either edge would make the pair
     * unreachable from the handle table and impossible to collect. Repeat the
     * attempt many times: if the second edge were admitted, the fixed heap
     * would fill and the next allocation would fail (or panic).
     */
    lea rdi, [rip + cyclemsg]
    mov esi, cyclemsg_end - cyclemsg
    mov eax, 2
    syscall

    mov r12d, 2000
cycle_loop:
    mov eax, 3                  /* SYS_ENDPOINT_CREATE */
    syscall
    test rax, rax
    jle fail
    mov r13, rax

    mov eax, 11                 /* SYS_NAMESPACE_CREATE */
    syscall
    test rax, rax
    jle fail
    mov r14, rax

    mov rdi, r14
    lea rsi, [rip + svc]
    mov edx, 3
    mov r10, r13                /* namespace <- endpoint */
    mov eax, 12                 /* SYS_BIND */
    syscall
    test rax, rax
    jne fail

    mov rdi, r14
    lea rsi, [rip + svc]
    mov edx, 3
    mov eax, 13                 /* SYS_LOOKUP: clone of the endpoint */
    syscall
    test rax, rax
    jle fail
    mov r15, rax

    mov rdi, r15
    mov rsi, r14                /* endpoint <- namespace would close a cycle */
    xor edx, edx
    xor r10d, r10d
    xor r8d, r8d
    xor r9d, r9d
    mov eax, 7                  /* SYS_SEND_CAP */
    syscall
    cmp rax, -4                 /* EACCES: cycle refused */
    jne fail

    /* Close in reverse order so every object can be freed. */
    mov rdi, r15
    mov eax, 6                  /* SYS_CLOSE */
    syscall
    test rax, rax
    jne fail
    mov rdi, r14
    mov eax, 6
    syscall
    test rax, rax
    jne fail

    dec r12d
    jnz cycle_loop

    lea rdi, [rip + cycledone]
    mov esi, cycledone_end - cycledone
    mov eax, 2
    syscall

    lea rdi, [rip + ok]
    mov esi, ok_end - ok
    mov eax, 2                  /* SYS_WRITE */
    syscall

    /* Two pings so the shared ring-3 completion check sees the fast path. */
    mov eax, 0
    syscall
    mov eax, 0
    syscall
    jmp exit

fail:
    lea rdi, [rip + bad]
    mov esi, bad_end - bad
    mov eax, 2
    syscall
    mov edi, 1
    mov eax, 1                  /* SYS_EXIT, nonzero status */
    syscall
1:
    jmp 1b

exit:
    xor edi, edi
    mov eax, 1                  /* SYS_EXIT */
    syscall
1:
    jmp 1b

.section .rodata
ok:
    .ascii "xero: caps attenuation ok\n"
ok_end:
bad:
    .ascii "xero: caps test failed\n"
bad_end:
cyclemsg:
    .ascii "xero: cycle probe start\n"
cyclemsg_end:
cycledone:
    .ascii "xero: cycle probe done\n"
cycledone_end:
svc:
    .ascii "svc"
