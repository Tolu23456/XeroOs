/*
 * Asynchronous catchable signal probe (M10 B6b).
 *
 * Proves from ring 3 that a job owner can post a signal across processes:
 *
 *   - a child ELF spawned into a job inherits a shared page, installs
 *     SIGUSR1, and loops in SYS_PING;
 *   - SYS_JOB_CONTROL action 3 posts SIGUSR1 and the child's handler writes a
 *     magic word, proving delivery at a return-to-user boundary;
 *   - with SIGUSR1 masked, the same post leaves the magic absent across many
 *     boundaries, then unblocking delivers the still-pending request;
 *   - mask set/get round-trips and an unsupported bit is EINVAL;
 *   - a blocked SYS_RECV returns EINTR only when the handler ran during that
 *     call, proving the syscall return path enters the handler first;
 *   - an uncaught SIGTERM terminates the child with SIGNAL_STATUS_BASE + 15,
 *     which the parent observes through SYS_WAIT.
 *
 * A failure prints a stage byte and `xero: signals-async FAIL`, then exits 1.
 * Layout: [rsp+0..127] scratch, [rsp+128] stage byte.
 */

.intel_syntax noprefix

.section .text
.global _start
_start:
    sub rsp, 160
    cld
    mov byte ptr [rsp + 128], '0'

    /* 0. shared memory object, one page. */
    mov edi, 1
    mov eax, 8                  /* SYS_MEMORY_CREATE */
    syscall
    test rax, rax
    js fail0
    mov r12, rax                /* memory handle */

    mov rdi, r12
    mov esi, 0x60000000
    mov edx, 1                  /* writable */
    mov eax, 9                  /* SYS_MAP */
    syscall
    test rax, rax
    jne fail0

    xor eax, eax
    mov rdi, 0x60000000
    mov ecx, 512
    rep stosq

    /* 1. create the job the child is charged to. */
    lea rdi, [rip + job_name]
    mov esi, 9
    mov edx, 256                /* frame ceiling */
    mov r10d, 2                 /* thread ceiling */
    mov r8d, 2                  /* child-job ceiling */
    mov eax, 22                 /* SYS_JOB_CREATE */
    syscall
    test rax, rax
    js fail1
    mov r13, rax                /* job handle */

    /* 2. spawn the child with the shared page inherited. */
    lea rdi, [rip + child_elf]
    mov rsi, child_elf_end - child_elf
    mov rdx, r13
    lea r10, [rsp + 64]
    mov qword ptr [r10], r12
    mov r8d, 1
    xor r9d, r9d
    mov eax, 42                 /* SYS_SPAWN_FDS */
    syscall
    test rax, rax
    js fail2
    mov r14, rax                /* process handle */

    /* 3. wait until the child has installed its handler and is running. */
    mov ebx, 0x2000000
wait_boot:
    mov rax, qword ptr [0x60000008]
    test rax, rax
    jnz booted
    dec ebx
    jnz wait_boot
    jmp fail3
booted:

    /* 4. post SIGUSR1 to the job and expect the handler's magic. */
    mov rdi, r13
    mov esi, 3                  /* action: post signal */
    mov edx, 10                 /* SIGUSR1 */
    mov eax, 23                 /* SYS_JOB_CONTROL */
    syscall
    test rax, rax
    jne fail4

    mov ebx, 0x2000000
wait_magic:
    mov rax, qword ptr [0x60000000]
    cmp rax, 0x5157
    je got_magic
    dec ebx
    jnz wait_magic
    jmp fail4
got_magic:

    /* 5. mask SIGUSR1 in the child, then post while it is masked. */
    mov qword ptr [0x60000000], 0
    mov qword ptr [0x60000018], 0
    mov qword ptr [0x60000010], 1   /* command: mask */
    mov ebx, 0x2000000
wait_mask:
    mov rax, qword ptr [0x60000018]
    cmp rax, 1
    je masked
    dec ebx
    jnz wait_mask
    jmp fail5
masked:

    /* Post while the mask is installed, then require 2000 more loop
     * iterations: the request must stay pending across every one. */
    mov rdi, r13
    mov esi, 3
    mov edx, 10
    mov eax, 23
    syscall
    test rax, rax
    jne fail5

    mov rbx, qword ptr [0x60000008]
    add rbx, 2000
wait_heartbeat:
    mov rax, qword ptr [0x60000008]
    cmp rax, rbx
    jae still_masked
    cmp qword ptr [0x60000000], 0
    jne fail5
    jmp wait_heartbeat
still_masked:

    /* 6. unblock; the still-pending signal must now reach the handler. */
    mov qword ptr [0x60000010], 2   /* command: unmask */
    mov ebx, 0x2000000
wait_unmask:
    mov rax, qword ptr [0x60000000]
    cmp rax, 0x5157
    je unmasked
    dec ebx
    jnz wait_unmask
    jmp fail6
unmasked:

    /* 7. mask set/get round-trip, and a bad bit refused. */
    mov rdi, 2
    xor esi, esi
    mov edx, 1 << 10
    xor r8d, r8d
    mov eax, 37                 /* SYS_SIGNAL set mask */
    syscall
    test rax, rax
    jne fail7

    mov rdi, 3
    xor esi, esi
    xor edx, edx
    xor r8d, r8d
    mov eax, 37                 /* SYS_SIGNAL get mask */
    syscall
    cmp rax, 1 << 10
    jne fail7

    mov rdi, 2
    xor esi, esi
    xor edx, edx
    xor r8d, r8d
    mov eax, 37
    syscall
    test rax, rax
    jne fail7

    mov rdi, 2
    xor esi, esi
    mov edx, 1 << 5             /* SIGTRAP is not catchable in B6b */
    xor r8d, r8d
    mov eax, 37
    syscall
    cmp rax, -2                 /* EINVAL */
    jne fail7

    /* 8. interrupt a blocked receive. */
    mov qword ptr [0x60000018], 0
    mov qword ptr [0x60000020], 0
    mov qword ptr [0x60000010], 4   /* command: interruptible receive */

    mov ebx, 0x2000000
wait_waiting:
    mov rax, qword ptr [0x60000018]
    cmp rax, 3
    je posting
    dec ebx
    jnz wait_waiting
    jmp fail8
posting:
    /* Keep posting until one signal lands while the child is in SYS_RECV. */
    mov ebx, 0x100000
post_loop:
    mov rdi, r13
    mov esi, 3
    mov edx, 10
    mov eax, 23
    syscall
    mov rax, qword ptr [0x60000018]
    cmp rax, 4
    je eintr_ok
    cmp rax, 3
    jne fail8
    dec ebx
    jnz post_loop
    jmp fail8
eintr_ok:

    lea rdi, [rip + eintr_text]
    mov esi, eintr_text_end - eintr_text
    mov eax, 2                  /* SYS_WRITE */
    syscall

    /* 9. an uncaught SIGTERM takes the default action. */
    mov rdi, r13
    mov esi, 3
    mov edx, 15                 /* SIGTERM */
    mov eax, 23
    syscall
    test rax, rax
    jne fail9

    mov rdi, r14
    lea rsi, [rsp + 72]
    xor edx, edx                /* bounded default */
    mov eax, 15                 /* SYS_WAIT */
    syscall
    test rax, rax
    jne fail9
    mov rax, qword ptr [rsp + 72]
    mov rcx, 0x516E0000
    add rcx, 15
    cmp rax, rcx
    jne fail9

    /* 10. report success and exit 0. */
    lea rdi, [rip + ok_text]
    mov esi, ok_text_end - ok_text
    mov eax, 2
    syscall
    xor edi, edi
    mov eax, 1                  /* SYS_EXIT */
    syscall
    ud2

fail0:
    mov bl, '0'
    jmp fail
fail1:
    mov bl, '1'
    jmp fail
fail2:
    mov bl, '2'
    jmp fail
fail3:
    mov bl, '3'
    jmp fail
fail4:
    mov bl, '4'
    jmp fail
fail5:
    mov bl, '5'
    jmp fail
fail6:
    mov bl, '6'
    jmp fail
fail7:
    mov bl, '7'
    jmp fail
fail8:
    mov bl, '8'
    jmp fail
fail9:
    mov bl, '9'
    jmp fail
fail:
    mov byte ptr [rsp + 128], bl
    mov byte ptr [rsp + 129], 10
    lea rdi, [rsp + 128]
    mov esi, 2
    mov eax, 2
    syscall
    lea rdi, [rip + fail_text]
    mov esi, fail_text_end - fail_text
    mov eax, 2
    syscall
    mov edi, 1
    mov eax, 1
    syscall
    ud2

.section .rodata
job_name:
    .ascii "signaljob"
child_elf:
    .incbin ASYNC_CHILD_ELF
child_elf_end:
ok_text:
    .ascii "signals-async: ok (post, delivery, mask)\n"
ok_text_end:
eintr_text:
    .ascii "signals-eintr: ok (blocked wait interrupted)\n"
eintr_text_end:
fail_text:
    .ascii "xero: signals-async FAIL\n"
fail_text_end:
