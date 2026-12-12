/*
 * Alternate signal stack probe (M10 B6c).
 *
 * Proves from ring 3 that:
 *
 *   - a mapped memory object can be registered with `SYS_SIGNAL` op 4 and read
 *     back with op 5;
 *   - a `SIGSEGV` handler installed with the `SIG_ONSTACK` flag runs inside the
 *     registered range, maps the faulting page, and the store retries;
 *   - a handler that clears its own mask can take a second fault; delivery
 *     ignores `SIG_ONSTACK` while already on the alternate stack, so the outer
 *     frame's restorer slot survives and the nested handler runs lower;
 *   - clearing the registration makes the next delivery fall back to the
 *     interrupted stack;
 *   - a half-zero pair, an unaligned base, an out-of-range size, a range past
 *     `USER_TOP`, and a non-zero `rsi` are `EINVAL`, and a bad op-5 output
 *     pointer is `EFAULT`.
 *
 * State lives in a mapped page at 0x60000000:
 *   0x00 outer seen     0x08 outer rsp      0x10 nested seen
 *   0x18 nested rsp     0x20 cleared rsp    0x28 on-alternate flag
 *   0x38 base out       0x40 size out
 *
 * A failure prints a stage byte and `xero: signals-altstack FAIL`, then exits 1.
 */

.intel_syntax noprefix

.section .text
.global _start
_start:
    sub rsp, 64
    cld

    /* State page. */
    mov edi, 1
    mov eax, 8                  /* SYS_MEMORY_CREATE */
    syscall
    test rax, rax
    js fail0
    mov rdi, rax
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

    /* Four-page alternate stack at 0x70000000. */
    mov edi, 4
    mov eax, 8
    syscall
    test rax, rax
    js fail1
    mov rdi, rax
    mov esi, 0x70000000
    mov edx, 1
    mov eax, 9
    syscall
    test rax, rax
    jne fail1

    /* 2. bad registrations before the real one. */
    mov rdi, 4                  /* set alternate stack */
    xor esi, esi
    xor edx, edx                /* base 0, size 0x4000 */
    mov r10d, 0x4000
    xor r8d, r8d
    mov eax, 37
    syscall
    cmp rax, -2
    jne fail2

    mov rdi, 4
    xor esi, esi
    mov edx, 0x70000000         /* base only */
    xor r10d, r10d
    mov eax, 37
    syscall
    cmp rax, -2
    jne fail2

    mov rdi, 4
    xor esi, esi
    mov edx, 0x70000800         /* unaligned base */
    mov r10d, 0x4000
    mov eax, 37
    syscall
    cmp rax, -2
    jne fail2

    mov rdi, 4
    xor esi, esi
    mov edx, 0x70000000
    mov r10d, 0x800              /* below the minimum */
    mov eax, 37
    syscall
    cmp rax, -2
    jne fail2

    mov rdi, 4
    xor esi, esi
    mov edx, 0x70000000
    mov r10d, 0x200000          /* above the maximum */
    mov eax, 37
    syscall
    cmp rax, -2
    jne fail2

    mov rdi, 4
    xor esi, esi
    mov rdx, 0x7FFFFFFFE000     /* end past USER_TOP */
    mov r10d, 0x4000
    mov eax, 37
    syscall
    cmp rax, -2
    jne fail2

    mov rdi, 4
    mov esi, 1                  /* reserved register must be zero */
    mov edx, 0x70000000
    mov r10d, 0x4000
    mov eax, 37
    syscall
    cmp rax, -2
    jne fail2

    mov rdi, 5                  /* get into an unmapped pointer */
    xor esi, esi
    mov edx, 0x1000
    mov eax, 37
    syscall
    cmp rax, -1                 /* EFAULT, like every user copy */
    jne fail2

    /* 3. register and read back. */
    mov rdi, 4
    xor esi, esi
    mov edx, 0x70000000
    mov r10d, 0x4000
    mov eax, 37
    syscall
    test rax, rax
    jne fail3

    mov rdi, 5
    xor esi, esi
    mov edx, 0x60000038
    mov eax, 37
    syscall
    test rax, rax
    jne fail3
    mov rax, qword ptr [0x60000038]
    cmp rax, 0x70000000
    jne fail3
    mov rax, qword ptr [0x60000040]
    cmp rax, 0x4000
    jne fail3

    /* 4. install SIGSEGV with SIG_ONSTACK. */
    mov rdi, 0
    mov esi, 11
    lea rdx, [rip + handler]
    lea r10, [rip + restorer]
    mov r8d, 1
    mov eax, 37
    syscall
    test rax, rax
    jne fail4

    /* 5. the outer fault, its nested fault, and the retried stores. */
    mov rax, 0x80000000
    mov byte ptr [rax], 0xAA

    mov rax, qword ptr [0x60000000]   /* outer ran */
    cmp rax, 1
    jne fail5
    mov rax, qword ptr [0x60000028]   /* outer was on the alternate stack */
    cmp rax, 1
    jne fail5
    mov rax, qword ptr [0x60000010]   /* nested ran */
    cmp rax, 1
    jne fail5

    mov rax, qword ptr [0x60000008]   /* outer rsp */
    cmp rax, 0x70000000
    jb fail5
    cmp rax, 0x70004000
    jae fail5
    mov rcx, qword ptr [0x60000018]   /* nested rsp is lower */
    cmp rcx, rax
    jae fail5

    mov rcx, 0x80000000
    movzx eax, byte ptr [rcx]
    cmp al, 0xAA
    jne fail5
    mov rcx, 0x90000000
    movzx eax, byte ptr [rcx]
    cmp al, 0x55
    jne fail5

    /* 6. clear the registration and read it back as absent. */
    mov rdi, 4
    xor esi, esi
    xor edx, edx
    xor r10d, r10d
    xor r8d, r8d
    mov eax, 37
    syscall
    test rax, rax
    jne fail6

    mov rdi, 5
    xor esi, esi
    mov edx, 0x60000038
    mov eax, 37
    syscall
    test rax, rax
    jne fail6
    mov rax, qword ptr [0x60000038]
    or rax, qword ptr [0x60000040]
    jne fail6

    /* 7. the next fault uses the interrupted stack. */
    mov rax, 0xA0000000
    mov byte ptr [rax], 0xCC

    mov rax, qword ptr [0x60000020]   /* cleared-case rsp */
    test rax, rax
    jz fail7
    cmp rax, 0x70000000
    jb cleared_off
    cmp rax, 0x70004000
    jb fail7
cleared_off:
    mov rcx, 0xA0000000
    movzx eax, byte ptr [rcx]
    cmp al, 0xCC
    jne fail7

    /* 8. report success. */
    lea rdi, [rip + ok_text]
    mov esi, ok_text_end - ok_text
    mov eax, 2
    syscall
    xor edi, edi
    mov eax, 1
    syscall
    ud2

/* rdi = signal, rsi = fault address. The alternate stack is already in use for
 * the outer and nested entries; the kernel wrote the restorer below the
 * selected stack pointer. */
handler:
    cmp rdi, 11
    jne bad_rdi
    test rsi, rsi
    je bad_rsi
    mov rbx, rsi                /* survives syscalls and a nested delivery */

    mov rax, 0x80000000
    cmp rsi, rax
    je outer
    mov rax, 0x90000000
    cmp rsi, rax
    je nested
    mov rax, 0xA0000000
    cmp rsi, rax
    je cleared
    jmp bad_class

outer:
    mov qword ptr [0x60000008], rsp
    mov qword ptr [0x60000000], 1
    /* Record whether the kernel chose the alternate stack. */
    mov rcx, 0x70000000
    cmp rsp, rcx
    jb outer_mask
    mov rcx, 0x70004000
    cmp rsp, rcx
    jae outer_mask
    mov qword ptr [0x60000028], 1
outer_mask:
    /* The kernel blocks the delivered signal while its handler runs, so a
     * second delivery needs the handler to clear the mask itself. */
    mov rdi, 2
    xor esi, esi
    xor edx, edx
    mov eax, 37
    syscall
    test rax, rax
    jne bad
    /* Fault again from inside the handler; delivery must not reset the stack
     * pointer to the top of the alternate stack. */
    mov rax, 0x90000000
    mov byte ptr [rax], 0x55
    jmp map_page

nested:
    mov qword ptr [0x60000010], 1
    mov qword ptr [0x60000018], rsp
    /* Inside the alternate range and strictly below the outer frame. */
    mov rcx, 0x70000000
    cmp rsp, rcx
    jb bad_low
    mov rcx, 0x70004000
    cmp rsp, rcx
    jae bad_high
    mov rax, qword ptr [0x60000008]
    cmp rsp, rax
    jae bad_order
    jmp map_page

cleared:
    mov qword ptr [0x60000020], rsp

map_page:
    /* Map one fresh page at the fault address so the store retries. */
    mov rdi, 1
    mov eax, 8                  /* SYS_MEMORY_CREATE */
    syscall
    test rax, rax
    js bad_create
    mov rdi, rax
    mov rsi, rbx
    mov edx, 1                  /* writable */
    mov eax, 9                  /* SYS_MAP */
    syscall
    test rax, rax
    jne bad_map
    ret

bad_rdi:    mov bl, 'i'
    jmp fail
bad_rsi:    mov bl, 'j'
    jmp fail
bad_class:  mov bl, 'k'
    jmp fail
bad_low:    mov bl, 'l'
    jmp fail
bad_high:   mov bl, 'm'
    jmp fail
bad_order:  mov bl, 'n'
    jmp fail
bad_create: mov bl, 'p'
    jmp fail
bad_map:    mov bl, 'q'
    jmp fail
bad:
    mov bl, 'h'
    jmp fail

restorer:
    mov eax, 38                 /* SYS_SIGRETURN */
    syscall
    ud2

fail0:
    lea rdi, [rip + fail_text0]
    mov esi, fail_text0_end - fail_text0
    jmp fail_print
fail1:
    lea rdi, [rip + fail_text1]
    mov esi, fail_text1_end - fail_text1
    jmp fail_print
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
fail:
    mov byte ptr [0x60000048], bl
    mov byte ptr [0x60000049], 10
    lea rdi, [0x60000048]
    mov esi, 2
    mov eax, 2
    syscall
    lea rdi, [rip + fail_text]
    mov esi, fail_text_end - fail_text
    mov eax, 2
    syscall
    jmp fail_exit
fail_print:
    mov eax, 2
    syscall
fail_exit:
    mov edi, 1
    mov eax, 1
    syscall
    ud2

.section .rodata
ok_text:
    .ascii "signals-altstack: ok (onstack, nesting, clear)\n"
ok_text_end:
fail_text:
    .ascii "xero: signals-altstack FAIL\n"
fail_text_end:
fail_text0:
    .ascii "xero: signals-altstack FAIL 0\n"
fail_text0_end:
fail_text1:
    .ascii "xero: signals-altstack FAIL 1\n"
fail_text1_end:
