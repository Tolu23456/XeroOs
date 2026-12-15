/*
 * DMA capability test.
 *
 * The kernel installs a synthetic device grant with its own VT-d domain in
 * rdi and a four-page memory object in rsi. This program:
 *
 *   - maps the object writable at 0x3000000 and uses its first page as a
 *     handshake with the boot monitor;
 *   - installs two live mappings through SYS_DMA_MAP, one writable range and
 *     one read-only range;
 *   - releases the monitor, which walks the second-level table and proves the
 *     leaves point at the object's frames; it writes the verdict into the
 *     shared page;
 *   - refuses an unmapped device address, an out-of-range page run, an empty
 *     run, writable DMA through a read-only memory handle, writable DMA
 *     through a device handle without WRITE, and unmapping a writable window
 *     with a device handle that lacks WRITE;
 *   - revokes the memory grant and proves the device window it authorized is
 *     already gone, then revokes the device grant and proves new DMA and
 *     unmapping the old range fail because the context left with the
 *     capability.
 *
 * Every `fail` path exits nonzero.
 */

.intel_syntax noprefix

.section .text
.global _start
_start:
    mov r12, rdi                /* device handle */
    mov r13, rsi                /* shared memory handle */

    /* Map the shared object writable so the handshake is visible. */
    mov rdi, r13
    mov esi, 0x3000000
    mov edx, 1                  /* writable */
    mov eax, 9                  /* SYS_MAP */
    syscall
    test rax, rax
    jne fail

    mov qword ptr [0x3000000], 0

    /* A: pages 0..1 writable, contiguous in device space. */
    mov rdi, r12
    mov rsi, r13
    xor edx, edx                /* first page */
    mov r10d, 2                 /* pages */
    mov r8d, 1                  /* device may write */
    mov eax, 20                 /* SYS_DMA_MAP */
    syscall
    test rax, rax
    jle fail
    mov r14, rax
    mov qword ptr [0x3000008], rax

    /* B: page 2 read-only. */
    mov rdi, r12
    mov rsi, r13
    mov edx, 2
    mov r10d, 1
    xor r8d, r8d
    mov eax, 20
    syscall
    test rax, rax
    jle fail
    mov r15, rax
    mov qword ptr [0x3000010], rax

    /* Publish the live mappings and wait (bounded) for the monitor. */
    mov qword ptr [0x3000000], 1
    mov ebx, 0x40000000
wait:
    mov rax, qword ptr [0x3000000]
    cmp rax, 1
    jne wait_done
    dec ebx
    jnz wait
    jmp fail
wait_done:
    cmp rax, 2
    jne fail
    cmp qword ptr [0x3000018], 1
    jne fail

    /* Unmap B, then prove the same range is no longer known. */
    mov rdi, r12
    mov rsi, r15
    mov edx, 1
    mov eax, 21                 /* SYS_DMA_UNMAP */
    syscall
    test rax, rax
    jne fail

    mov rdi, r12
    mov rsi, r15
    mov edx, 1
    mov eax, 21
    syscall
    cmp rax, -2                 /* EINVAL: unmapped device address */
    jne fail

    /* A run beyond the object is refused. */
    mov rdi, r12
    mov rsi, r13
    mov edx, 4
    mov r10d, 1
    mov r8d, 1
    mov eax, 20
    syscall
    cmp rax, -2                 /* EINVAL */
    jne fail

    /* An empty run is not a mapping. */
    mov rdi, r12
    mov rsi, r13
    xor edx, edx
    xor r10d, r10d
    mov r8d, 1
    mov eax, 20
    syscall
    cmp rax, -2                 /* EINVAL */
    jne fail

    /* A read-only memory handle cannot authorize bus writes. */
    mov rdi, r13
    mov esi, 0xBC               /* MEMORY without WRITE */
    mov eax, 17                 /* SYS_ATTENUATE */
    syscall
    test rax, rax
    jle fail
    mov rbp, rax

    mov rdi, r12
    mov rsi, rbp
    mov edx, 3
    mov r10d, 1
    mov r8d, 1
    mov eax, 20
    syscall
    cmp rax, -4                 /* EACCES */
    jne fail

    /* A device handle without WRITE cannot authorize bus writes either. */
    mov rdi, r12
    mov esi, 0x43C              /* DEVICE without WRITE */
    mov eax, 17
    syscall
    test rax, rax
    jle fail
    mov rbx, rax

    mov rdi, rbx
    mov rsi, r13
    mov edx, 3
    mov r10d, 1
    mov r8d, 1
    mov eax, 20
    syscall
    cmp rax, -4                 /* EACCES */
    jne fail

    /* The same handle still carries read-only DMA. */
    mov rdi, rbx
    mov rsi, r13
    mov edx, 3
    mov r10d, 1
    xor r8d, r8d
    mov eax, 20
    syscall
    test rax, rax
    jle fail
    mov r15, rax

    mov rdi, rbx
    mov rsi, r15
    mov edx, 1
    mov eax, 21
    syscall
    test rax, rax
    jne fail

    /* A read-only device handle cannot withdraw a writable window. */
    mov rdi, rbx
    mov rsi, r14
    mov edx, 2
    mov eax, 21
    syscall
    cmp rax, -4                 /* EACCES: no WRITE on the device handle */
    jne fail

    /* Revoking the memory lineage must also withdraw A from the device, not
       merely make the handle unusable. Publish the final stage first: the CPU
       mapping at 0x3000000 shares that lineage and is pruned by the same
       call. */
    mov qword ptr [0x3000000], 3
    mov rdi, r13
    mov eax, 18                 /* SYS_REVOKE */
    syscall
    test rax, rax
    jne fail

    mov rdi, r12
    mov rsi, r14
    mov edx, 2
    mov eax, 21                 /* SYS_DMA_UNMAP */
    syscall
    cmp rax, -2                 /* EINVAL: A was pruned with the memory cap */
    jne fail

    /* Revoke the device: the context entry leaves with it. */
    mov rdi, r12
    mov eax, 18                 /* SYS_REVOKE */
    syscall
    test rax, rax
    jne fail

    mov rdi, r12
    mov rsi, r13
    mov edx, 3
    mov r10d, 1
    mov r8d, 1
    mov eax, 20
    syscall
    cmp rax, -4                 /* EACCES: revoked lineage */
    jne fail

    mov rdi, rbx
    mov rsi, r13
    mov edx, 3
    mov r10d, 1
    mov r8d, 1
    mov eax, 20
    syscall
    cmp rax, -4                 /* EACCES: derived handle is dead too */
    jne fail

    mov rdi, r12
    mov rsi, r14
    mov edx, 2
    mov eax, 21
    syscall
    cmp rax, -4                 /* EACCES: A is unreachable after revoke */
    jne fail

    lea rdi, [rip + ok]
    mov esi, ok_end - ok
    mov eax, 2                  /* SYS_WRITE */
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
    .ascii "xero: dma mapping ok\n"
ok_end:
bad:
    .ascii "xero: dma test failed\n"
bad_end:
