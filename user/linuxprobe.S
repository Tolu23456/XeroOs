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
 *   3. The descriptor table and filesystem syscalls work against the single
 *      root capability the supervisor installed: open/openat/read/write/close,
 *      lseek/fstat/newfstatat/stat, getdents64, mkdir/unlink/rmdir/rename and
 *      their *at forms, dup/dup2/dup3/fcntl, pipe/pipe2, and the errno values
 *      for containment, type, and undefined-descriptor refusals.
 *
 * On failure the probe exits with the stage number; the supervisor prints it.
 * On success it prints two markers and exits 0.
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

    /* ------------------------------------------------------------------
       Linux filesystem and descriptor syscalls. The root capability the
       supervisor installed is the only filesystem authority this process
       has: every path below is resolved against it, `..` is refused, and
       descriptors are indexes into the per-domain table.
       ------------------------------------------------------------------ */
    cld
    sub rsp, 1024

    /* 6. open/read/fstat/lseek/newfstatat on the seeded read-only file. */
    lea rdi, [rip + path_hello]
    xor esi, esi                    /* O_RDONLY */
    xor edx, edx
    mov eax, 2                      /* open */
    syscall
    test rax, rax
    js stage11
    cmp rax, 3                      /* not stdin/stdout/stderr */
    jl stage11
    mov r12, rax

    mov rdi, r12
    lea rsi, [rsp]
    mov edx, 32
    xor eax, eax                    /* read */
    syscall
    cmp rax, 17
    jne stage11
    lea rdi, [rsp]
    lea rsi, [rip + file_hello]
    mov ecx, 17
    repe cmpsb
    jne stage11

    mov rdi, r12
    lea rsi, [rsp + 256]
    mov eax, 5                      /* fstat */
    syscall
    test rax, rax
    jne stage11
    mov eax, dword ptr [rsp + 256 + 24]
    and eax, 0xf000
    cmp eax, 0x8000                 /* S_IFREG */
    jne stage11
    cmp qword ptr [rsp + 256 + 48], 17
    jne stage11

    mov rdi, r12
    mov esi, 6
    xor edx, edx                    /* SEEK_SET */
    mov eax, 8                      /* lseek */
    syscall
    cmp rax, 6
    jne stage12
    mov rdi, r12
    lea rsi, [rsp]
    mov edx, 11
    xor eax, eax
    syscall
    cmp rax, 11
    jne stage12
    lea rdi, [rsp]
    lea rsi, [rip + file_tail]
    mov ecx, 11
    repe cmpsb
    jne stage12
    mov rdi, r12
    mov eax, 3                      /* close */
    syscall
    test rax, rax
    jne stage12

    mov rdi, -100                   /* AT_FDCWD */
    lea rsi, [rip + path_hello]
    lea rdx, [rsp + 256]
    xor r10d, r10d
    mov eax, 262                    /* newfstatat */
    syscall
    test rax, rax
    jne stage12
    cmp qword ptr [rsp + 256 + 48], 17
    jne stage12
    mov eax, dword ptr [rsp + 256 + 24]
    and eax, 0xf000
    cmp eax, 0x8000
    jne stage12

    /* 7. Read-only/type refusals. */
    lea rdi, [rip + path_hello]
    mov esi, 1                      /* O_WRONLY */
    xor edx, edx
    mov eax, 2
    syscall
    cmp rax, -13                    /* EACCES */
    jne stage13

    lea rdi, [rip + path_hello]
    xor esi, esi
    xor edx, edx
    mov eax, 2
    syscall
    test rax, rax
    js stage13
    cmp rax, 3
    jl stage13
    mov r12, rax
    mov rdi, r12
    lea rsi, [rip + one_byte]
    mov edx, 1
    mov eax, 1                      /* write on O_RDONLY fd */
    syscall
    cmp rax, -9                     /* EBADF */
    jne stage13
    mov rdi, r12
    mov eax, 3
    syscall
    test rax, rax
    jne stage13

    lea rdi, [rip + path_tmp]
    mov esi, 1                      /* O_WRONLY on a directory */
    xor edx, edx
    mov eax, 2
    syscall
    cmp rax, -21                    /* EISDIR */
    jne stage13

    lea rdi, [rip + path_hello]
    mov esi, 0x10000                /* O_DIRECTORY on a file */
    xor edx, edx
    mov eax, 2
    syscall
    cmp rax, -20                    /* ENOTDIR */
    jne stage13

    lea rdi, [rip + path_hello_slash]
    xor esi, esi
    xor edx, edx
    mov eax, 2
    syscall
    cmp rax, -20
    jne stage13

    /* 8. openat relative to a directory fd, containment, getcwd. */
    lea rdi, [rip + path_tmp]
    mov esi, 0x10000                /* O_RDONLY|O_DIRECTORY */
    xor edx, edx
    mov eax, 2
    syscall
    test rax, rax
    js stage14
    cmp rax, 3
    jl stage14
    mov r12, rax

    mov rdi, r12
    lea rsi, [rip + name_keep]
    mov edx, 0x10000
    xor r10d, r10d
    mov eax, 257                    /* openat */
    syscall
    test rax, rax
    js stage14
    cmp rax, 3
    jl stage14
    mov r13, rax
    mov rdi, r13
    mov eax, 3
    syscall
    test rax, rax
    jne stage14

    mov rdi, r12
    lea rsi, [rip + name_dotdot]
    mov edx, 0x10000
    xor r10d, r10d
    mov eax, 257
    syscall
    cmp rax, -13                    /* `..` refused */
    jne stage14

    mov rdi, r12
    lea rsi, [rip + name_missing]
    xor edx, edx
    xor r10d, r10d
    mov eax, 257
    syscall
    cmp rax, -2                     /* ENOENT */
    jne stage14
    mov rdi, r12
    mov eax, 3
    syscall
    test rax, rax
    jne stage14

    lea rdi, [rip + path_escape_tmp]
    xor esi, esi
    xor edx, edx
    mov eax, 2
    syscall
    cmp rax, -13
    jne stage14

    mov rdi, 59                     /* closed directory fd */
    lea rsi, [rip + name_missing]
    xor edx, edx
    xor r10d, r10d
    mov eax, 257
    syscall
    cmp rax, -9                     /* EBADF */
    jne stage14

    lea rdi, [rsp]
    mov esi, 16
    mov eax, 79                     /* getcwd */
    syscall
    cmp rax, 2
    jne stage14
    cmp byte ptr [rsp], '/'
    jne stage14
    cmp byte ptr [rsp + 1], 0
    jne stage14

    /* 9. Create, write, rewind, and read a file in /tmp. */
    lea rdi, [rip + path_probe]
    mov esi, 0xc2                   /* O_RDWR|O_CREAT|O_EXCL */
    mov edx, 0x180
    mov eax, 2
    syscall
    test rax, rax
    js stage15
    cmp rax, 3
    jl stage15
    mov r12, rax
    mov rdi, r12
    lea rsi, [rip + text_alpha]
    mov edx, 5
    mov eax, 1
    syscall
    cmp rax, 5
    jne stage15
    mov rdi, r12
    xor esi, esi
    xor edx, edx
    mov eax, 8
    syscall
    test rax, rax
    jne stage15
    mov rdi, r12
    lea rsi, [rsp]
    mov edx, 5
    xor eax, eax
    syscall
    cmp rax, 5
    jne stage15
    lea rdi, [rsp]
    lea rsi, [rip + text_alpha]
    mov ecx, 5
    repe cmpsb
    jne stage15
    mov rdi, r12
    mov eax, 3
    syscall
    test rax, rax
    jne stage15

    /* 10. stat, O_TRUNC, O_APPEND, and O_EXCL on the same file. */
    mov rdi, -100
    lea rsi, [rip + path_probe]
    lea rdx, [rsp + 256]
    xor r10d, r10d
    mov eax, 262
    syscall
    test rax, rax
    jne stage16
    cmp qword ptr [rsp + 256 + 48], 5
    jne stage16

    lea rdi, [rip + path_probe]
    mov esi, 0x202                  /* O_RDWR|O_TRUNC */
    mov edx, 0x180
    mov eax, 2
    syscall
    test rax, rax
    js stage16
    cmp rax, 3
    jl stage16
    mov r12, rax
    mov rdi, r12
    lea rsi, [rsp + 256]
    mov eax, 5
    syscall
    test rax, rax
    jne stage16
    cmp qword ptr [rsp + 256 + 48], 0
    jne stage16

    mov rdi, r12
    lea rsi, [rip + text_beta]
    mov edx, 4
    mov eax, 1
    syscall
    cmp rax, 4
    jne stage16

    lea rdi, [rip + path_probe]
    mov esi, 0x401                  /* O_WRONLY|O_APPEND */
    mov edx, 0x180
    mov eax, 2
    syscall
    test rax, rax
    js stage16
    cmp rax, 3
    jl stage16
    mov r13, rax
    mov rdi, r13
    lea rsi, [rip + text_bang]
    mov edx, 1
    mov eax, 1
    syscall
    cmp rax, 1
    jne stage16

    mov rdi, r12
    xor esi, esi
    xor edx, edx
    mov eax, 8
    syscall
    test rax, rax
    jne stage16
    mov rdi, r12
    lea rsi, [rsp]
    mov edx, 8
    xor eax, eax
    syscall
    cmp rax, 5
    jne stage16
    lea rdi, [rsp]
    lea rsi, [rip + text_beta_bang]
    mov ecx, 5
    repe cmpsb
    jne stage16
    mov rdi, r12
    lea rsi, [rsp + 256]
    mov eax, 5
    syscall
    test rax, rax
    jne stage16
    cmp qword ptr [rsp + 256 + 48], 5
    jne stage16
    mov rdi, r12
    mov eax, 3
    syscall
    test rax, rax
    jne stage16
    mov rdi, r13
    mov eax, 3
    syscall
    test rax, rax
    jne stage16

    lea rdi, [rip + path_probe]
    mov esi, 0xc0                   /* O_RDONLY|O_CREAT|O_EXCL */
    mov edx, 0x180
    mov eax, 2
    syscall
    cmp rax, -17                    /* EEXIST */
    jne stage16

    /* 11. mkdir, getdents64, and the directory metadata. */
    lea rdi, [rip + path_dir1]
    mov esi, 0x1ed
    mov eax, 83                     /* mkdir */
    syscall
    test rax, rax
    jne stage17
    lea rdi, [rip + path_dir1]
    mov esi, 0x1ed
    mov eax, 83
    syscall
    cmp rax, -17
    jne stage17

    mov rdi, -100
    lea rsi, [rip + path_dir1]
    lea rdx, [rsp + 256]
    xor r10d, r10d
    mov eax, 262
    syscall
    test rax, rax
    jne stage17
    mov eax, dword ptr [rsp + 256 + 24]
    and eax, 0xf000
    cmp eax, 0x4000                 /* S_IFDIR */
    jne stage17

    lea rdi, [rip + path_dir1_sub]
    mov esi, 0x1ed
    mov eax, 83
    syscall
    test rax, rax
    jne stage17

    lea rdi, [rip + path_sub_f]
    mov esi, 0xc1                   /* O_WRONLY|O_CREAT|O_EXCL */
    mov edx, 0x180
    mov eax, 2
    syscall
    test rax, rax
    js stage17
    cmp rax, 3
    jl stage17
    mov r12, rax
    mov rdi, r12
    lea rsi, [rip + text_z]
    mov edx, 1
    mov eax, 1
    syscall
    cmp rax, 1
    jne stage17
    mov rdi, r12
    mov eax, 3
    syscall
    test rax, rax
    jne stage17

    lea rdi, [rip + path_dir1]
    mov esi, 0x10000                /* O_RDONLY|O_DIRECTORY */
    xor edx, edx
    mov eax, 2
    syscall
    test rax, rax
    js stage17
    cmp rax, 3
    jl stage17
    mov r12, rax
    mov rdi, r12
    lea rsi, [rsp + 400]
    mov edx, 128
    mov eax, 217                    /* getdents64 */
    syscall
    test rax, rax
    jle stage17
    mov r13, rax
    lea r14, [rsp + 400]
    xor r15d, r15d
scan17_loop:
    test r13, r13
    jle scan17_done
    movzx eax, word ptr [r14 + 16]
    test eax, eax
    jz stage17
    cmp rax, 24
    jb stage17
    cmp rax, r13
    ja stage17
    lea rdi, [r14 + 19]
    lea rsi, [rip + name_sub]
    mov ecx, 3
    repe cmpsb
    jne scan17_next
    cmp byte ptr [r14 + 22], 0
    jne scan17_next
    cmp byte ptr [r14 + 18], 4      /* DT_DIR */
    jne stage17
    mov r15d, 1
scan17_next:
    movzx eax, word ptr [r14 + 16]
    add r14, rax
    sub r13, rax
    jmp scan17_loop
scan17_done:
    test r15d, r15d
    jz stage17
    mov rdi, r12
    lea rsi, [rsp + 400]
    mov edx, 128
    mov eax, 217
    syscall
    test rax, rax                   /* end of directory */
    jne stage17
    mov rdi, r12
    mov eax, 3
    syscall
    test rax, rax
    jne stage17

    /* 12. rename, unlink, rmdir and their refusals. */
    lea rdi, [rip + path_sub_f]
    lea rsi, [rip + path_sub_g]
    mov eax, 82                     /* rename */
    syscall
    test rax, rax
    jne stage18
    mov rdi, -100
    lea rsi, [rip + path_sub_f]
    lea rdx, [rsp + 256]
    xor r10d, r10d
    mov eax, 262
    syscall
    cmp rax, -2
    jne stage18
    mov rdi, -100
    lea rsi, [rip + path_sub_g]
    lea rdx, [rsp + 256]
    xor r10d, r10d
    mov eax, 262
    syscall
    test rax, rax
    jne stage18
    cmp qword ptr [rsp + 256 + 48], 1
    jne stage18

    lea rdi, [rip + path_dir1_sub]
    mov eax, 84                     /* rmdir nonempty */
    syscall
    cmp rax, -39                    /* ENOTEMPTY */
    jne stage18
    lea rdi, [rip + path_sub_g]
    mov eax, 87                     /* unlink */
    syscall
    test rax, rax
    jne stage18
    lea rdi, [rip + path_dir1_sub]
    mov eax, 87                     /* unlink a directory */
    syscall
    cmp rax, -21                    /* EISDIR */
    jne stage18
    lea rdi, [rip + path_dir1_sub]
    mov eax, 84
    syscall
    test rax, rax
    jne stage18
    lea rdi, [rip + path_dir1]
    mov eax, 84
    syscall
    test rax, rax
    jne stage18

    lea rdi, [rip + path_probe]
    mov eax, 87
    syscall
    test rax, rax
    jne stage18
    mov rdi, -100
    lea rsi, [rip + path_probe]
    lea rdx, [rsp + 256]
    xor r10d, r10d
    mov eax, 262
    syscall
    cmp rax, -2
    jne stage18
    lea rdi, [rip + path_probe]
    mov eax, 87
    syscall
    cmp rax, -2
    jne stage18

    /* 13. The *at forms: mkdirat, unlinkat, renameat. */
    lea rdi, [rip + path_tmp]
    mov esi, 0x10000
    xor edx, edx
    mov eax, 2
    syscall
    test rax, rax
    js stage19
    cmp rax, 3
    jl stage19
    mov r12, rax
    mov rdi, r12
    lea rsi, [rip + name_d2]
    mov edx, 0x1ed
    mov eax, 258                    /* mkdirat */
    syscall
    test rax, rax
    jne stage19
    mov rdi, r12
    lea rsi, [rip + name_d2]
    mov edx, 0x10000
    xor r10d, r10d
    mov eax, 257
    syscall
    test rax, rax
    js stage19
    cmp rax, 3
    jl stage19
    mov r13, rax
    mov rdi, r13
    mov eax, 3
    syscall
    test rax, rax
    jne stage19
    mov rdi, r12
    lea rsi, [rip + name_d2]
    mov edx, 0x200                  /* AT_REMOVEDIR */
    mov eax, 263                    /* unlinkat */
    syscall
    test rax, rax
    jne stage19

    mov rdi, r12
    lea rsi, [rip + name_a]
    mov edx, 0xc1                   /* O_WRONLY|O_CREAT|O_EXCL */
    mov r10d, 0x180
    mov eax, 257
    syscall
    test rax, rax
    js stage19
    cmp rax, 3
    jl stage19
    mov r13, rax
    mov rdi, r13
    lea rsi, [rip + text_q]
    mov edx, 1
    mov eax, 1
    syscall
    cmp rax, 1
    jne stage19
    mov rdi, r13
    mov eax, 3
    syscall
    test rax, rax
    jne stage19

    mov rdi, r12
    lea rsi, [rip + name_a]
    mov rdx, r12
    lea r10, [rip + name_b]
    mov eax, 264                    /* renameat */
    syscall
    test rax, rax
    jne stage19
    mov rdi, r12
    lea rsi, [rip + name_a]
    lea rdx, [rsp + 256]
    xor r10d, r10d
    mov eax, 262
    syscall
    cmp rax, -2
    jne stage19
    mov rdi, r12
    lea rsi, [rip + name_b]
    lea rdx, [rsp + 256]
    xor r10d, r10d
    mov eax, 262
    syscall
    test rax, rax
    jne stage19
    cmp qword ptr [rsp + 256 + 48], 1
    jne stage19
    mov rdi, r12
    lea rsi, [rip + name_b]
    xor edx, edx
    mov eax, 263
    syscall
    test rax, rax
    jne stage19
    mov rdi, r12
    mov eax, 3
    syscall
    test rax, rax
    jne stage19

    /* 14. dup shares the cursor; fcntl reports and sets descriptor flags. */
    lea rdi, [rip + path_hello]
    xor esi, esi
    xor edx, edx
    mov eax, 2
    syscall
    test rax, rax
    js stage20
    cmp rax, 3
    jl stage20
    mov r12, rax
    mov rdi, r12
    lea rsi, [rsp]
    mov edx, 5
    xor eax, eax
    syscall
    cmp rax, 5
    jne stage20
    lea rdi, [rsp]
    lea rsi, [rip + file_hello]
    mov ecx, 5
    repe cmpsb
    jne stage20
    mov rdi, r12
    mov eax, 32                     /* dup */
    syscall
    test rax, rax
    js stage20
    cmp rax, 3
    jl stage20
    mov r13, rax
    mov rdi, r13
    lea rsi, [rsp]
    mov edx, 5
    xor eax, eax
    syscall
    cmp rax, 5
    jne stage20
    lea rdi, [rsp]
    lea rsi, [rip + file_tail5]
    mov ecx, 5
    repe cmpsb
    jne stage20
    mov rdi, r12
    xor esi, esi
    mov edx, 1                      /* SEEK_CUR */
    mov eax, 8
    syscall
    cmp rax, 10                     /* shared offset is 10 */
    jne stage20

    mov rdi, r13
    mov esi, 2                      /* F_SETFD */
    mov edx, 1                      /* FD_CLOEXEC */
    mov eax, 72
    syscall
    test rax, rax
    jne stage20
    mov rdi, r13
    mov esi, 1                      /* F_GETFD */
    xor edx, edx
    mov eax, 72
    syscall
    cmp rax, 1
    jne stage20
    mov rdi, r12
    mov esi, 1                      /* F_GETFD on the original */
    xor edx, edx
    mov eax, 72
    syscall
    test rax, rax
    jne stage20
    mov rdi, r12
    mov esi, 3                      /* F_GETFL */
    xor edx, edx
    mov eax, 72
    syscall
    test rax, rax
    jne stage20
    mov rdi, r12
    mov esi, 4                      /* F_SETFL */
    mov edx, 0x800                  /* O_NONBLOCK */
    mov eax, 72
    syscall
    test rax, rax
    jne stage20
    mov rdi, r12
    mov esi, 3
    xor edx, edx
    mov eax, 72
    syscall
    cmp rax, 0x800
    jne stage20

    mov rdi, r12
    mov esi, 0                      /* F_DUPFD */
    mov edx, 10
    mov eax, 72
    syscall
    test rax, rax
    js stage20
    cmp rax, 10
    jl stage20
    mov r14, rax
    mov rdi, r14
    mov esi, 1
    xor edx, edx
    mov eax, 72
    syscall
    test rax, rax
    jne stage20
    mov rdi, r14
    mov eax, 3
    syscall
    test rax, rax
    jne stage20

    mov rdi, r12
    mov esi, 1030                   /* F_DUPFD_CLOEXEC */
    mov edx, 12
    mov eax, 72
    syscall
    test rax, rax
    js stage20
    cmp rax, 12
    jl stage20
    mov r14, rax
    mov rdi, r14
    mov esi, 1
    xor edx, edx
    mov eax, 72
    syscall
    cmp rax, 1
    jne stage20
    mov rdi, r14
    mov eax, 3
    syscall
    test rax, rax
    jne stage20
    mov rdi, r13
    mov eax, 3
    syscall
    test rax, rax
    jne stage20
    mov rdi, r12
    mov eax, 3
    syscall
    test rax, rax
    jne stage20

    /* 15. dup2 and dup3. */
    lea rdi, [rip + path_hello]
    xor esi, esi
    xor edx, edx
    mov eax, 2
    syscall
    test rax, rax
    js stage21
    cmp rax, 3
    jl stage21
    mov r12, rax
    mov rdi, r12
    mov esi, 20
    mov eax, 33                     /* dup2 */
    syscall
    cmp rax, 20
    jne stage21
    mov rdi, 20
    lea rsi, [rsp]
    mov edx, 5
    xor eax, eax
    syscall
    cmp rax, 5
    jne stage21
    lea rdi, [rsp]
    lea rsi, [rip + file_hello]
    mov ecx, 5
    repe cmpsb
    jne stage21
    mov rdi, r12
    xor esi, esi
    mov edx, 1
    mov eax, 8
    syscall
    cmp rax, 5
    jne stage21
    mov rdi, 20
    mov eax, 3
    syscall
    test rax, rax
    jne stage21
    mov rdi, 20
    lea rsi, [rsp]
    mov edx, 1
    xor eax, eax
    syscall
    cmp rax, -9
    jne stage21
    mov rdi, r12
    mov rsi, r12
    mov eax, 33                     /* dup2(fd, fd) succeeds */
    syscall
    cmp rax, r12
    jne stage21
    mov rdi, r12
    mov esi, 21
    mov edx, 0x80000                /* O_CLOEXEC */
    mov eax, 292                    /* dup3 */
    syscall
    cmp rax, 21
    jne stage21
    mov rdi, 21
    mov esi, 1
    xor edx, edx
    mov eax, 72
    syscall
    cmp rax, 1
    jne stage21
    mov rdi, 21
    mov eax, 3
    syscall
    test rax, rax
    jne stage21
    mov rdi, r12
    mov rsi, r12
    xor edx, edx
    mov eax, 292                    /* dup3(fd, fd) is EINVAL */
    syscall
    cmp rax, -22
    jne stage21
    mov rdi, r12
    mov esi, 22
    mov edx, 1                      /* invalid dup3 flag */
    mov eax, 292
    syscall
    cmp rax, -22
    jne stage21
    mov rdi, r12
    mov eax, 3
    syscall
    test rax, rax
    jne stage21

    /* 16. pipe: transfer, EOF, and ESPIPE. */
    lea rdi, [rsp + 528]
    mov eax, 22                     /* pipe */
    syscall
    test rax, rax
    jne stage22
    mov r12d, dword ptr [rsp + 528]
    mov r13d, dword ptr [rsp + 532]
    mov rdi, r12
    xor esi, esi
    xor edx, edx
    mov eax, 8
    syscall
    cmp rax, -29                    /* ESPIPE */
    jne stage22
    mov rdi, r13
    lea rsi, [rip + text_pipe]
    mov edx, 5
    mov eax, 1
    syscall
    cmp rax, 5
    jne stage22
    mov rdi, r12
    lea rsi, [rsp]
    mov edx, 8
    xor eax, eax
    syscall
    cmp rax, 5
    jne stage22
    lea rdi, [rsp]
    lea rsi, [rip + text_pipe]
    mov ecx, 5
    repe cmpsb
    jne stage22
    mov rdi, r13
    lea rsi, [rip + text_more]
    mov edx, 4
    mov eax, 1
    syscall
    cmp rax, 4
    jne stage22
    mov rdi, r13
    mov eax, 3
    syscall
    test rax, rax
    jne stage22
    mov rdi, r12
    lea rsi, [rsp]
    mov edx, 8
    xor eax, eax
    syscall
    cmp rax, 4
    jne stage22
    lea rdi, [rsp]
    lea rsi, [rip + text_more]
    mov ecx, 4
    repe cmpsb
    jne stage22
    mov rdi, r12
    lea rsi, [rsp]
    mov edx, 8
    xor eax, eax
    syscall
    test rax, rax                   /* EOF after the writer closed */
    jne stage22
    mov rdi, r12
    mov eax, 3
    syscall
    test rax, rax
    jne stage22

    /* 17. pipe2: CLOEXEC, nonblocking, EAGAIN, and EPIPE. */
    lea rdi, [rsp + 528]
    mov esi, 0x80800                /* O_CLOEXEC|O_NONBLOCK */
    mov eax, 293
    syscall
    test rax, rax
    jne stage23
    mov r12d, dword ptr [rsp + 528]
    mov r13d, dword ptr [rsp + 532]
    mov rdi, r12
    mov esi, 1
    xor edx, edx
    mov eax, 72
    syscall
    cmp rax, 1
    jne stage23
    mov rdi, r13
    mov esi, 1
    xor edx, edx
    mov eax, 72
    syscall
    cmp rax, 1
    jne stage23
    mov rdi, r12
    mov esi, 3
    xor edx, edx
    mov eax, 72
    syscall
    cmp rax, 0x800
    jne stage23
    mov rdi, r12
    lea rsi, [rsp]
    mov edx, 1
    xor eax, eax
    syscall
    cmp rax, -11                    /* EAGAIN */
    jne stage23
    mov rdi, r12
    mov eax, 3
    syscall
    test rax, rax
    jne stage23
    mov rdi, r13
    lea rsi, [rip + one_byte]
    mov edx, 1
    mov eax, 1
    syscall
    cmp rax, -32                    /* EPIPE */
    jne stage23
    mov rdi, r13
    mov eax, 3
    syscall
    test rax, rax
    jne stage23

    /* 18. A dup of a pipe end keeps it alive until the last descriptor. */
    lea rdi, [rsp + 528]
    mov eax, 22
    syscall
    test rax, rax
    jne stage24
    mov r12d, dword ptr [rsp + 528]
    mov r13d, dword ptr [rsp + 532]
    mov rdi, r13
    mov eax, 32
    syscall
    test rax, rax
    js stage24
    cmp rax, 3
    jl stage24
    mov r14, rax
    mov rdi, r13
    mov eax, 3
    syscall
    test rax, rax
    jne stage24
    mov rdi, r14
    lea rsi, [rip + text_pipe]
    mov edx, 5
    mov eax, 1
    syscall
    cmp rax, 5
    jne stage24
    mov rdi, r12
    lea rsi, [rsp]
    mov edx, 8
    xor eax, eax
    syscall
    cmp rax, 5
    jne stage24
    lea rdi, [rsp]
    lea rsi, [rip + text_pipe]
    mov ecx, 5
    repe cmpsb
    jne stage24
    mov rdi, r14
    mov eax, 3
    syscall
    test rax, rax
    jne stage24
    mov rdi, r12
    lea rsi, [rsp]
    mov edx, 8
    xor eax, eax
    syscall
    test rax, rax
    jne stage24
    mov rdi, r12
    mov eax, 3
    syscall
    test rax, rax
    jne stage24

    /* 19. Undefined descriptors, non-directory getdents, console metadata. */
    mov rdi, 999
    lea rsi, [rsp]
    mov edx, 1
    xor eax, eax
    syscall
    cmp rax, -9
    jne stage25
    mov rdi, 999
    lea rsi, [rip + one_byte]
    mov edx, 1
    mov eax, 1
    syscall
    cmp rax, -9
    jne stage25
    mov rdi, 999
    mov eax, 3
    syscall
    cmp rax, -9
    jne stage25
    mov rdi, 999
    lea rsi, [rsp + 256]
    mov eax, 5
    syscall
    cmp rax, -9
    jne stage25
    mov rdi, 999
    xor esi, esi
    xor edx, edx
    mov eax, 8
    syscall
    cmp rax, -9
    jne stage25
    mov rdi, 999
    mov esi, 1
    xor edx, edx
    mov eax, 72
    syscall
    cmp rax, -9
    jne stage25
    mov rdi, 999
    mov eax, 32
    syscall
    cmp rax, -9
    jne stage25
    mov rdi, 999
    lea rsi, [rip + name_missing]
    xor edx, edx
    xor r10d, r10d
    mov eax, 257
    syscall
    cmp rax, -9
    jne stage25

    lea rdi, [rip + path_hello]
    xor esi, esi
    xor edx, edx
    mov eax, 2
    syscall
    test rax, rax
    js stage25
    cmp rax, 3
    jl stage25
    mov r12, rax
    mov rdi, r12
    lea rsi, [rsp + 400]
    mov edx, 128
    mov eax, 217
    syscall
    cmp rax, -20                    /* ENOTDIR */
    jne stage25
    mov rdi, r12
    mov eax, 3
    syscall
    test rax, rax
    jne stage25

    xor edi, edi                    /* console stdin returns EOF */
    lea rsi, [rsp]
    mov edx, 1
    xor eax, eax
    syscall
    test rax, rax
    jne stage25
    mov rdi, 1
    lea rsi, [rsp + 256]
    mov eax, 5
    syscall
    test rax, rax
    jne stage25
    mov eax, dword ptr [rsp + 256 + 24]
    and eax, 0xf000
    cmp eax, 0x2000                 /* S_IFCHR */
    jne stage25

    lea rdi, [rsp + 528]
    mov eax, 22
    syscall
    test rax, rax
    jne stage25
    mov r12d, dword ptr [rsp + 528]
    mov r13d, dword ptr [rsp + 532]
    mov rdi, r12
    lea rsi, [rsp + 256]
    mov eax, 5
    syscall
    test rax, rax
    jne stage25
    mov eax, dword ptr [rsp + 256 + 24]
    and eax, 0xf000
    cmp eax, 0x1000                 /* S_IFIFO */
    jne stage25
    mov rdi, r12
    mov eax, 3
    syscall
    test rax, rax
    jne stage25
    mov rdi, r13
    mov eax, 3
    syscall
    test rax, rax
    jne stage25

    /* 20. readlink/readlinkat are only EINVAL on a non-symlink. */
    lea rdi, [rip + path_hello]
    lea rsi, [rsp]
    mov edx, 32
    mov eax, 89                     /* readlink */
    syscall
    cmp rax, -22
    jne stage26
    lea rdi, [rip + path_missing_abs]
    lea rsi, [rsp]
    mov edx, 32
    mov eax, 89
    syscall
    cmp rax, -2
    jne stage26

    lea rdi, [rip + path_tmp]
    mov esi, 0x10000
    xor edx, edx
    mov eax, 2
    syscall
    test rax, rax
    js stage26
    cmp rax, 3
    jl stage26
    mov r12, rax
    mov rdi, r12
    lea rsi, [rip + name_keep]
    lea rdx, [rsp]
    mov r10d, 32
    mov eax, 267                    /* readlinkat */
    syscall
    cmp rax, -22
    jne stage26
    mov rdi, r12
    lea rsi, [rip + name_missing]
    lea rdx, [rsp]
    mov r10d, 32
    mov eax, 267
    syscall
    cmp rax, -2
    jne stage26
    mov rdi, r12
    mov eax, 3
    syscall
    test rax, rax
    jne stage26

    add rsp, 1024
    mov edi, 1
    lea rsi, [rip + files_done]
    mov edx, files_done_end - files_done
    mov eax, 1
    syscall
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
         jmp fail
stage11: mov edi, 11
         jmp fail
stage12: mov edi, 12
         jmp fail
stage13: mov edi, 13
         jmp fail
stage14: mov edi, 14
         jmp fail
stage15: mov edi, 15
         jmp fail
stage16: mov edi, 16
         jmp fail
stage17: mov edi, 17
         jmp fail
stage18: mov edi, 18
         jmp fail
stage19: mov edi, 19
         jmp fail
stage20: mov edi, 20
         jmp fail
stage21: mov edi, 21
         jmp fail
stage22: mov edi, 22
         jmp fail
stage23: mov edi, 23
         jmp fail
stage24: mov edi, 24
         jmp fail
stage25: mov edi, 25
         jmp fail
stage26: mov edi, 26
fail:
    mov eax, 60
    syscall
    ud2

.section .rodata
hello:
    .ascii "linux-abi: hello from ring 3\n"
hello_end:
files_done:
    .ascii "linux-abi: files ok (open, openat, read, write, stat, getdents64, pipe)\n"
files_done_end:
done:
    .ascii "linux-abi: syscalls ok (stack, write, brk, mmap, munmap, W^X)\n"
done_end:
file_hello:
    .ascii "hello from tmpfs\n"
file_tail:
    .ascii "from tmpfs\n"
file_tail5:
    .ascii " from"
one_byte:
    .byte 0x21
text_alpha:
    .ascii "alpha"
text_beta:
    .ascii "beta"
text_bang:
    .ascii "!"
text_beta_bang:
    .ascii "beta!"
text_z:
    .ascii "z"
text_q:
    .ascii "q"
text_pipe:
    .ascii "pipe!"
text_more:
    .ascii "more"
path_hello:
    .asciz "/base/hello"
path_hello_slash:
    .asciz "/base/hello/"
path_tmp:
    .asciz "/tmp"
path_probe:
    .asciz "/tmp/probe.txt"
path_dir1:
    .asciz "/tmp/dir1"
path_dir1_sub:
    .asciz "/tmp/dir1/sub"
path_sub_f:
    .asciz "/tmp/dir1/sub/f"
path_sub_g:
    .asciz "/tmp/dir1/sub/g"
path_escape_tmp:
    .asciz "/tmp/../base/hello"
path_missing_abs:
    .asciz "/missing"
name_keep:
    .asciz "keep"
name_dotdot:
    .asciz ".."
name_missing:
    .asciz "missing"
name_sub:
    .asciz "sub"
name_d2:
    .asciz "d2"
name_a:
    .asciz "a"
name_b:
    .asciz "b"
