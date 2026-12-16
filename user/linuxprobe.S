/*
 * Linux-ABI probe.
 *
 * This is an ordinary static ELF64 executable: the kernel loads it exactly as
 * it loads any other image, but the domain it runs in was created with
 * `PERSONALITY_LINUX`, so every number in `rax` means what the Linux x86-64 ABI
 * says it means. The probe is written in assembly on purpose: a libc would hide
 * the two things being proved.
 *
 *   1. The initial stack is the Linux layout: `rsp` holds `argc`, `argv`
 *      follows, `envp` follows that, and the auxiliary vector follows `envp`.
 *      The entries a libc needs before `main` are all present and consistent
 *      (`AT_PAGESZ`, `AT_PHDR`, `AT_PHNUM`, `AT_RANDOM`, `AT_ENTRY`).
 *   2. Linux syscall numbers reach Linux handlers. `write` prints through the
 *      console, `brk` grows and shrinks a zero-filled heap, anonymous `mmap`
 *      returns usable memory, `munmap` releases it, and a writable-executable
 *      mapping is refused. An undefined number is `-ENOSYS`, not a native call.
 *
 * On failure the probe exits with the stage number; the supervisor prints it.
 * On success it prints one marker and exits 0.
 */

.intel_syntax noprefix

.section .text
.global _start
_start:
    /* rsp points at argc. Keep it in rbp: nothing here calls. */
    mov rbp, rsp

    mov r12, [rbp]                  /* argc */
    cmp r12, 1
    jb stage1                       /* no argv[0] */

    lea r13, [rbp + 8]              /* argv */
    mov rax, [r13]
    test rax, rax
    jz stage2                       /* argv[0] is null */
    cmp byte ptr [rax], 0
    je stage2                       /* argv[0] is empty */

    /* envp = argv + 8*(argc+1): past the pointers and the terminating null. */
    lea r14, [r13 + r12*8 + 8]

    /* Walk envp to its null terminator; the auxiliary vector follows. */
    mov rbx, r14
1:  mov rax, [rbx]
    test rax, rax
    jz 2f
    add rbx, 8
    jmp 1b
2:  add rbx, 8                      /* rbx = auxv */

    /* Required entries: PAGESZ(6), PHDR(3), PHNUM(5), RANDOM(25), ENTRY(9). */
    xor r15, r15
3:  mov rax, [rbx]                  /* type */
    test rax, rax
    jz 4f
    mov rcx, [rbx + 8]              /* value */
    cmp rax, 6
    jne 30f
    cmp rcx, 0x1000
    jne stage3                      /* wrong page size */
    or r15, 1
    jmp 31f
30: cmp rax, 3
    jne 32f
    test rcx, rcx
    jz stage3
    or r15, 2
    jmp 31f
32: cmp rax, 5
    jne 33f
    test rcx, rcx
    jz stage3
    or r15, 4
    jmp 31f
33: cmp rax, 25
    jne 34f
    test rcx, rcx
    jz stage3
    /* AT_RANDOM must name sixteen readable bytes. */
    mov rdx, [rcx]
    mov rdx, [rcx + 8]
    or r15, 8
    jmp 31f
34: cmp rax, 9
    jne 31f
    /* AT_ENTRY must be this program's entry point. */
    lea rdx, [rip + _start]
    cmp rcx, rdx
    jne stage4
    or r15, 16
31: add rbx, 16
    jmp 3b
4:  cmp r15, 31
    jne stage3                      /* a required entry was missing */

    /* 1. Linux `write` reaches the console. */
    mov edi, 1
    lea rsi, [rip + hello]
    mov edx, hello_end - hello
    mov eax, 1
    syscall
    cmp rax, hello_end - hello
    jne stage5

    /* 2. An undefined number is ENOSYS, not a native call. */
    mov eax, 999
    syscall
    cmp rax, -38
    jne stage6

    /* 3. brk(0) reports a heap base without mapping it; growing by two pages
       maps them zero-filled and reports the requested break. */
    xor edi, edi
    mov eax, 12
    syscall
    test rax, rax
    jz stage7
    mov r13, rax                    /* heap base, still unmapped */

    lea rdi, [r13 + 0x2000]
    mov eax, 12
    syscall
    lea rcx, [r13 + 0x2000]
    cmp rax, rcx
    jne stage7
    cmp byte ptr [r13], 0
    jne stage7                      /* fresh heap must be zero */
    mov byte ptr [r13], 0x5A
    cmp byte ptr [r13], 0x5A
    jne stage7
    cmp byte ptr [r13 + 0x1000], 0
    jne stage7
    mov byte ptr [r13 + 0x1000], 0x11
    cmp byte ptr [r13 + 0x1000], 0x11
    jne stage7

    /* Shrink back and check the report. */
    mov rdi, r13
    mov eax, 12
    syscall
    cmp rax, r13
    jne stage7

    /* 4. Anonymous mmap, then munmap. */
    xor edi, edi
    mov esi, 0x1000
    mov edx, 3                      /* PROT_READ|PROT_WRITE */
    mov r10d, 0x22                  /* MAP_PRIVATE|MAP_ANONYMOUS */
    mov r8, -1
    xor r9d, r9d
    mov eax, 9
    syscall
    cmp rax, -4095                  /* unsigned: any errno is "greater" */
    ja stage8
    test rax, rax
    jz stage8
    mov rbx, rax
    cmp byte ptr [rbx], 0
    jne stage8
    mov byte ptr [rbx], 0x77
    cmp byte ptr [rbx], 0x77
    jne stage8

    mov rdi, rbx
    mov esi, 0x1000
    mov eax, 11
    syscall
    test rax, rax
    jne stage9

    /* 5. W^X: a writable and executable mapping is refused with EACCES. */
    xor edi, edi
    mov esi, 0x1000
    mov edx, 6                      /* PROT_WRITE|PROT_EXEC */
    mov r10d, 0x22
    mov r8, -1
    xor r9d, r9d
    mov eax, 9
    syscall
    cmp rax, -13
    jne stage10

    mov edi, 1
    lea rsi, [rip + done]
    mov edx, done_end - done
    mov eax, 1
    syscall

    xor edi, edi
    mov eax, 60                     /* exit */
    syscall
    ud2

stage1:  mov edi, 1
         jmp fail
stage2:  mov edi, 2
         jmp fail
stage3:  mov edi, 3
         jmp fail
stage4:  mov edi, 4
         jmp fail
stage5:  mov edi, 5
         jmp fail
stage6:  mov edi, 6
         jmp fail
stage7:  mov edi, 7
         jmp fail
stage8:  mov edi, 8
         jmp fail
stage9:  mov edi, 9
         jmp fail
stage10: mov edi, 10
fail:
    mov eax, 60
    syscall
    ud2

.section .rodata
hello:
    .ascii "linux-abi: hello from ring 3\n"
hello_end:
done:
    .ascii "linux-abi: syscalls ok (stack, write, brk, mmap, munmap, W^X)\n"
done_end:
