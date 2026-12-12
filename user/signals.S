/*
 * Synchronous fault-signal probe (M10 B6a).
 *
 * The probe proves from ring 3 that:
 *
 *   - `SYS_SIGNAL` reports the default action and rejects an unsupported
 *     signal, the "ignore" action, a missing restorer, and an unknown flag;
 *   - installing SIGSEGV makes it queryable;
 *   - a store to an unmapped page enters the handler with `rdi = SIGSEGV` and
 *     `rsi` equal to the faulting address;
 *   - the handler allocates and maps a page at that address, and
 *     `SYS_SIGRETURN` restores the interrupted context so the store retries
 *     and succeeds;
 *   - a second, independent fault is delivered too, which proves the blocked
 *     mask and the saved-context stack were restored by the first return;
 *   - clearing the action restores the default.
 *
 * A failure prints `xero: signals FAIL <stage>` and exits nonzero.
 *
 * Layout: [rsp+0..47] spare, [rsp+48] stage byte.
 */

.intel_syntax noprefix

.section .text
.global _start
_start:
    sub rsp, 64
    cld
    mov byte ptr [rsp + 48], '0'

    /* 0. sigreturn outside a handler is EINVAL */
    mov eax, 38                 /* SYS_SIGRETURN */
    syscall
    cmp rax, -2
    jne fail0

    /* 1. the default action is zero */
    mov rdi, 1                  /* query */
    mov esi, 11                 /* SIGSEGV */
    xor r8d, r8d
    mov eax, 37                 /* SYS_SIGNAL */
    syscall
    test rax, rax
    jne fail1

    /* 2. an unsupported signal is EINVAL */
    mov rdi, 0
    mov esi, 9                  /* SIGKILL: not catchable here */
    lea rdx, [rip + handler]
    lea r10, [rip + restorer]
    mov eax, 37
    syscall
    cmp rax, -2                 /* EINVAL */
    jne fail2

    /* 3. "ignore" (handler == 1) is refused for a fault */
    mov rdi, 0
    mov esi, 11
    mov edx, 1
    lea r10, [rip + restorer]
    mov eax, 37
    syscall
    cmp rax, -2
    jne fail3

    /* 4. a handler without a restorer is refused */
    mov rdi, 0
    mov esi, 11
    lea rdx, [rip + handler]
    xor r10d, r10d
    mov eax, 37
    syscall
    cmp rax, -2
    jne fail4

    /* 5. an unknown flag bit is refused */
    mov rdi, 0
    mov esi, 11
    lea rdx, [rip + handler]
    lea r10, [rip + restorer]
    mov r8d, 2
    mov eax, 37
    syscall
    cmp rax, -2
    jne fail5

    /* 6. install the handler */
    xor r8d, r8d
    mov eax, 37
    syscall
    test rax, rax
    jne fail6

    /* 7. query returns the installed address */
    mov rdi, 1
    mov esi, 11
    mov eax, 37
    syscall
    lea rcx, [rip + handler]
    cmp rax, rcx
    jne fail7

    /* 8. store to an unmapped page; the handler maps it and the store
     * retries */
    mov rax, 0x50000000
    mov byte ptr [rax], 0xAA

    mov rax, 0x50000000
    movzx eax, byte ptr [rax]
    cmp al, 0xAA
    jne fail8

    /* 9. an independent second fault proves the context and mask were
     * restored by the first sigreturn */
    mov rax, 0x50001000
    mov byte ptr [rax], 0xBB

    mov rax, 0x50001000
    movzx eax, byte ptr [rax]
    cmp al, 0xBB
    jne fail9

    /* 10. clearing the action restores the default */
    mov rdi, 0
    mov esi, 11
    xor edx, edx
    xor r10d, r10d
    mov eax, 37
    syscall
    test rax, rax
    jne fail10

    mov rdi, 1
    mov esi, 11
    xor r8d, r8d
    mov eax, 37
    syscall
    test rax, rax
    jne fail10

    /* 11. a kernel-space handler is refused */
    mov rdi, 0
    mov esi, 11
    mov rdx, 0x0000800000000000  /* USER_TOP */
    lea r10, [rip + restorer]
    xor r8d, r8d
    mov eax, 37
    syscall
    cmp rax, -2
    jne fail11

    /* 12. report success and exit 0 */
    lea rdi, [rip + ok_text]
    mov esi, ok_text_end - ok_text
    mov eax, 2                  /* SYS_WRITE */
    syscall
    xor edi, edi
    mov eax, 1                  /* SYS_EXIT */
    syscall
    ud2

/* Entered with rdi = signal, rsi = fault address. Maps one fresh page at the
 * fault address so the interrupted instruction can retry. */
handler:
    cmp rdi, 11
    jne bad
    test rsi, rsi
    je bad

    mov edi, 1                  /* one page */
    mov eax, 8                  /* SYS_MEMORY_CREATE */
    syscall
    test rax, rax
    js bad

    mov rdi, rax
    mov edx, 1                  /* writable */
    mov eax, 9                  /* SYS_MAP */
    syscall
    test rax, rax
    jne bad

    ret                         /* to the restorer below the interrupted stack */

bad:
    mov edi, 2
    mov eax, 1                  /* SYS_EXIT */
    syscall
    ud2

/* The kernel pushed this address on the handler's stack. Its `ret` lands here,
 * and SYS_SIGRETURN resumes the faulting instruction. */
restorer:
    mov eax, 38                 /* SYS_SIGRETURN */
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
fail10:
    mov bl, 'a'
    jmp fail
fail11:
    mov bl, 'b'
    jmp fail
fail:
    /* Print the stage first: another probe may interleave console lines, and
     * the stage is the part that identifies the failure. */
    mov byte ptr [rsp + 48], bl
    mov byte ptr [rsp + 49], 10
    lea rdi, [rsp + 48]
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
ok_text:
    .ascii "xero: signals ok\n"
ok_text_end:
fail_text:
    .ascii "xero: signals FAIL "
fail_text_end:
