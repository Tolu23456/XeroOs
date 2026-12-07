/*
 * Ring-3 syscall benchmark.
 *
 * Measures the round-trip cost of the legacy `int 0x80` gate against the
 * `syscall`/`sysret` fast path. Both paths enter the same Rust dispatcher and
 * return to the same user stack, so the difference is the entry/exit stub and
 * the CPU's privilege transition.
 *
 * The system is busy, and a timer tick can land inside any single run, so the
 * program times many short rounds and reports the best one. The minimum is the
 * run that was not interrupted; it is the honest cost of the call itself.
 *
 * The loop counter lives in r12 and the two results in r14/r15: the dispatcher
 * restores every general register from the saved frame, so only the ABI-defined
 * `rcx`/`r11` (and the `rax` result) change across a call. The program prints
 * its own numbers through SYS_WRITE and exits with zero.
 */

.intel_syntax noprefix

.equ BENCH_CALLS, 256
.equ BENCH_ROUNDS, 32

.section .text
.global _start
_start:
    /* Warm both paths so the first, cold call does not skew the measurement. */
    mov r12d, 64
1:
    mov eax, 0                      /* SYS_PING */
    int 0x80
    dec r12d
    jnz 1b

    mov r12d, 64
2:
    mov eax, 0
    syscall
    dec r12d
    jnz 2b

    /*
     * Legacy gate: best of BENCH_ROUNDS runs of BENCH_CALLS SYS_PINGs.
     * rbx holds the minimum, r10 the rounds left, r13 the round start.
     */
    mov rbx, -1
    mov r10d, BENCH_ROUNDS
3:
    lfence
    rdtsc
    shl rdx, 32
    or rax, rdx
    mov r13, rax
    mov r12d, BENCH_CALLS
4:
    mov eax, 0
    int 0x80
    dec r12d
    jnz 4b
    lfence
    rdtsc
    shl rdx, 32
    or rax, rdx
    sub rax, r13
    cmp rax, rbx
    cmovb rbx, rax
    dec r10d
    jnz 3b
    mov rax, rbx
    xor edx, edx
    mov ecx, BENCH_CALLS
    div rcx
    mov r14, rax                    /* cycles per int 0x80 call */

    /* Fast path: the same rounds through syscall/sysret. */
    mov rbx, -1
    mov r10d, BENCH_ROUNDS
5:
    lfence
    rdtsc
    shl rdx, 32
    or rax, rdx
    mov r13, rax
    mov r12d, BENCH_CALLS
6:
    mov eax, 0
    syscall
    dec r12d
    jnz 6b
    lfence
    rdtsc
    shl rdx, 32
    or rax, rdx
    sub rax, r13
    cmp rax, rbx
    cmovb rbx, rax
    dec r10d
    jnz 5b
    mov rax, rbx
    xor edx, edx
    mov ecx, BENCH_CALLS
    div rcx
    mov r15, rax                    /* cycles per syscall call */

    lea rdi, [rip + header]
    mov esi, header_end - header
    call print

    lea rdi, [rip + legacy]
    mov esi, legacy_end - legacy
    call print
    mov rdi, r14
    call print_u64
    lea rdi, [rip + per_call]
    mov esi, per_call_end - per_call
    call print

    lea rdi, [rip + fast]
    mov esi, fast_end - fast
    call print
    mov rdi, r15
    call print_u64
    lea rdi, [rip + per_call]
    mov esi, per_call_end - per_call
    call print

    xor edi, edi
    mov eax, 1                      /* SYS_EXIT */
    syscall
7:
    jmp 7b

/* write(rdi, rsi) through the fast path. */
print:
    mov eax, 2                      /* SYS_WRITE */
    syscall
    ret

/* Print the unsigned value in rdi in decimal. */
print_u64:
    sub rsp, 40
    lea r8, [rsp + 32]
    mov rax, rdi
    mov r9, 10
8:
    xor edx, edx
    div r9
    add dl, 48
    dec r8
    mov byte ptr [r8], dl
    test rax, rax
    jnz 8b
    lea rsi, [rsp + 32]
    sub rsi, r8
    mov rdi, r8
    mov eax, 2
    syscall
    add rsp, 40
    ret

.section .rodata
header:
    .ascii "xero: syscall benchmark (best of 32 rounds x 256 calls)\n"
header_end:
legacy:
    .ascii "  int 0x80 : "
legacy_end:
fast:
    .ascii "  syscall  : "
fast_end:
per_call:
    .ascii " cycles/call\n"
per_call_end:
