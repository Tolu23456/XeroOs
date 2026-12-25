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
 *   4. The process lifecycle works: `fork` and the process form of `clone`
 *      copy the address space and resume the child at the instruction after
 *      the syscall, `wait4` reports the child's exit status, `execve`
 *      replaces an image in place while keeping its descriptors (a pid
 *      crosses the boundary through an inherited pipe), `kill` reaches a pid
 *      and ends this process with SIGKILL, and `getpid` is stable. The image
 *      that `execve` starts recognises itself and reports back, so the same
 *      bytes run once as the parent and once as the replacement.
 *   5. The calls a static libc makes before `main` are implemented and behave:
 *      the identity and resource queries, `/dev/null` and `/dev/tty`,
 *      `pread64` reading at an offset without moving the position,
 *      `readv`/`writev` gathering and scattering segments over a pipe,
 *      `mprotect` changing what a page is really mapped with — including the
 *      `W^X` refusal `mmap` makes — and `rt_sigprocmask`, where a signal
 *      blocked across a `kill` stays pending and is delivered at the boundary
 *      that unblocks it.
 *   6. A real static musl binary runs: the pinned busybox is exec'd through
 *      `/bin/xh` as `xh -c`, which PATH-searches and execs `ls` and `cat`
 *      through the redirector ELFs, pipes one listing into `cat`, and writes
 *      one script straight to the console. The probe reads the piped output
 *      back and compares it byte for byte, so the marker means the applets
 *      ran and printed, not merely that the shell exited.
 *
 * On failure the probe exits with the stage's fail code; the supervisor
 * prints it. On success it prints six markers and exits 0.
 */

.intel_syntax noprefix

.section .text
.global _start
_start:
    /* rsp points at argc. Keep it in rbp: nothing here calls. */
    mov rbp, rsp

    /* An image reached through `execve` recognises itself from the argv its
       parent built: the original image was started with a single argument,
       and only the replacement carries the tag. What it then owes its parent
       it reports through the pipe descriptor the child moved to fixed fd 9
       before the exec, because Linux clears the general registers on the way
       in. */
    cld
    mov rsi, [rbp + 16]             /* argv[1] */
    test rsi, rsi
    jz .Lnot_exec
    lea rdi, [rip + exec_tag]
    mov ecx, 11                     /* "exec-child" plus its terminator */
    repe cmpsb
    jne .Lnot_exec
    test r12, r12                   /* the old image's registers must be gone */
    jnz stage34
    test r15, r15
    jnz stage34
    mov rdi, [rbp + 8]              /* argv[0]: the path it was started from */
    xor esi, esi                    /* O_RDONLY */
    xor edx, edx
    mov eax, 2                      /* open */
    syscall
    test rax, rax
    js .Lnot_exec
    mov edi, eax
    mov eax, 3                      /* close: the open itself was the proof */
    syscall
    mov edi, 1                      /* stdout */
    lea rsi, [rip + exec_hello]
    mov edx, exec_hello_end - exec_hello
    mov eax, 1                      /* write */
    syscall
    mov eax, 39                     /* getpid */
    syscall
    mov dword ptr [rsp - 4], eax    /* below the fresh stack pointer */
    mov edi, 9                      /* the inherited pipe write end at fd 9 */
    lea rsi, [rsp - 4]
    mov edx, 4
    mov eax, 1                      /* write */
    syscall
    xor edi, edi
    mov eax, 60                     /* exit(0) */
    syscall
    ud2

.Lnot_exec:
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

    /* A length near the top of the address space must be refused instead of
       wrapping the page count and mapping a tiny region. */
    xor edi, edi
    mov rsi, -1
    mov edx, 3
    mov r10d, 0x22
    mov r8, -1
    xor r9d, r9d
    mov eax, 9
    syscall
    cmp rax, -12                    /* ENOMEM */
    jne stage8
    /* munmap with a wrapping length is refused and leaves `rbx` mapped. */
    mov rdi, rbx
    mov rsi, -1
    mov eax, 11
    syscall
    cmp rax, -22                    /* EINVAL */
    jne stage9
    cmp byte ptr [rbx], 0x77
    jne stage9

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

    /* ------------------------------------------------------------------
       Process lifecycle: fork, clone, execve, wait4, kill, getpid. Every
       argument array lives in the scratch region below `rbp`, whose 16-byte
       alignment the parent still holds, because `execve` reads argv and envp
       back from exactly these addresses.
       ------------------------------------------------------------------ */

    /* 27. `fork` returns 0 in the child and the child's pid in the parent,
          and the parent's `wait4` reports the status the child exited with. */
    mov eax, 57                     /* fork */
    syscall
    test rax, rax
    js stage27
    jz .Lchild27
    mov r12, rax                    /* the child's pid */
    mov rdi, r12
    lea rsi, [rsp + 8]              /* status */
    xor edx, edx                    /* no options: block until it exits */
    xor r10, r10                    /* no rusage */
    xor r8, r8
    mov eax, 61                     /* wait4 */
    syscall
    cmp rax, r12
    jne stage27
    cmp dword ptr [rsp + 8], 0      /* the child exited cleanly */
    jne stage27
    jmp .Lafter27

.Lchild27:
    xor edi, edi
    mov eax, 60                     /* exit(0) */
    syscall
    ud2

.Lafter27:
    /* 28. `clone` with no sharing flags is `fork`, and its child goes
          through the same `wait4`. */
    xor edi, edi                    /* flags: no CLONE_* bits, exit signal 0 */
    xor esi, esi                    /* child_stack: its own copy of the stack */
    xor edx, edx
    xor r10, r10
    xor r8, r8
    xor r9, r9
    mov eax, 56                     /* clone */
    syscall
    test rax, rax
    js stage28
    jz .Lchild28
    mov r12, rax
    mov rdi, r12
    lea rsi, [rsp + 8]              /* status */
    xor edx, edx                    /* no options */
    xor r10, r10                    /* no rusage */
    xor r8, r8
    mov eax, 61                     /* wait4 */
    syscall
    cmp rax, r12
    jne stage28
    cmp dword ptr [rsp + 8], 0
    jne stage28
    jmp .Lafter28

.Lchild28:
    xor edi, edi
    mov eax, 60                     /* exit(0) */
    syscall
    ud2

.Lafter28:
    /* 29. A `clone` that asks to share the address space is refused: this
          kernel builds processes, not threads. */
    mov edi, 0x100                  /* CLONE_VM */
    xor esi, esi
    mov eax, 56
    syscall
    cmp rax, -22
    jne stage29

    /* argv = {path, tag, NULL} and envp = {NULL}: the vectors `execve` reads
       back for the three attempts below. The tag is what lets the replacement
       tell itself apart from the image it replaced. */
    lea rax, [rip + path_exec]
    mov qword ptr [rsp + 128], rax
    lea rax, [rip + exec_tag]
    mov qword ptr [rsp + 136], rax
    mov qword ptr [rsp + 144], 0
    mov qword ptr [rsp + 256], 0

    /* 30. `execve` of a name that is not there is ENOENT, and the calling
          image keeps running when it fails. */
    lea rdi, [rip + path_missing_abs]
    lea rsi, [rsp + 128]
    lea rdx, [rsp + 256]
    mov eax, 59
    syscall
    cmp rax, -2
    jne stage30

    /* 31. A file that is not an ELF image is ENOEXEC, not a crash. */
    lea rdi, [rip + path_hello]
    lea rsi, [rsp + 128]
    lea rdx, [rsp + 256]
    mov eax, 59
    syscall
    cmp rax, -8
    jne stage31

    /* 32. `kill` on a pid that does not exist is ESRCH. */
    mov edi, 0x7ffff000
    xor esi, esi
    mov eax, 62
    syscall
    cmp rax, -3
    jne stage32

    /* 33. `getpid` is stable and positive. */
    mov eax, 39
    syscall
    test rax, rax
    jle stage33

    /* 34. A descriptor survives `execve`: the child's pid crosses the
          boundary through a pipe the parent handed it before the fork, moved
          to fixed fd 9 because the exec also clears the general registers. */
    lea rdi, [rsp + 32]             /* [read, write] */
    mov eax, 22                     /* pipe */
    syscall
    test rax, rax
    js stage34
    mov r13d, dword ptr [rsp + 32]  /* the read end */
    mov r14d, dword ptr [rsp + 36]  /* the write end */
    mov eax, 57                     /* fork */
    syscall
    test rax, rax
    js stage34
    jz .Lchild34
    mov r12, rax
    mov edi, r14d                   /* the parent keeps the read end alone:
                                       the write end dies with the child */
    mov eax, 3                      /* close */
    syscall
    test rax, rax
    jne stage34
    mov rdi, r12
    lea rsi, [rsp + 8]              /* status */
    xor edx, edx                    /* no options */
    xor r10, r10                    /* no rusage */
    xor r8, r8
    mov eax, 61                     /* wait4 */
    syscall
    cmp rax, r12
    jne stage34
    cmp dword ptr [rsp + 8], 0
    jne stage34
    mov edi, r13d                   /* the pid the exec'd image wrote */
    lea rsi, [rsp + 64]
    mov edx, 4
    xor eax, eax                    /* read */
    syscall
    cmp rax, 4
    jne stage34
    mov eax, dword ptr [rsp + 64]
    cmp rax, r12
    jne stage34
    mov edi, r13d
    mov eax, 3                      /* close */
    syscall
    test rax, rax
    jne stage34
    jmp .Lafter34

.Lchild34:
    mov edi, r13d                   /* the read end must not outlive the fork */
    mov eax, 3
    syscall
    mov edi, r14d                   /* put the write end at fixed fd 9 so it
                                       survives the exec that clears registers */
    mov esi, 9
    mov eax, 33                     /* dup2 */
    syscall
    cmp rax, 9
    jne stage34
    mov r12, 0xfeedface             /* must read as zero after execve */
    mov r15, 0x12345678
    lea rdi, [rip + path_exec]
    lea rsi, [rsp + 128]
    lea rdx, [rsp + 256]
    mov eax, 59                     /* execve */
    syscall
    cmp rax, -2
    jne stage34
    ud2                             /* execve returned: nothing was replaced */

.Lafter34:
    /* 35. `kill` with SIGKILL ends the target at the next delivery boundary:
          the child never returns from the syscall, and the parent's `wait4`
          reports the signal rather than an exit code. */
    mov eax, 57                     /* fork */
    syscall
    test rax, rax
    js stage35
    jz .Lchild35
    mov r12, rax
    mov rdi, r12
    lea rsi, [rsp + 8]              /* status */
    xor edx, edx                    /* no options */
    xor r10, r10                    /* no rusage */
    xor r8, r8
    mov eax, 61                     /* wait4 */
    syscall
    cmp rax, r12
    jne stage35
    mov eax, dword ptr [rsp + 8]
    cmp eax, 9                      /* SIGKILL, not an exit code */
    je .Lstage36
    cmp eax, 4                      /* SIGILL: `kill` returned, nothing delivered */
    mov edi, 36
    je fail
    cmp eax, 0x2b00                 /* the child's `kill` said ESRCH (43 << 8) */
    mov edi, 37
    je fail
    cmp eax, 0x2a00                 /* the child's `kill` said EPERM (42 << 8) */
    mov edi, 38
    je fail
    jmp stage35

.Lchild35:
    mov eax, 39                     /* getpid */
    syscall
    mov edi, eax
    mov esi, 9                      /* SIGKILL */
    mov eax, 62
    syscall
    /* A delivered SIGKILL does not come back. A value that does come back
       is a failed `kill`, and the child reports its errno as an exit code
       the parent can tell apart from the trap a surviving image hits. */
    neg eax
    add eax, 40                     /* 43 = ESRCH, 42 = EPERM, 44 = EINVAL */
    mov edi, eax
    mov eax, 60
    syscall
    ud2

.Lstage36:
    /* 36. `arch_prctl` gives this thread an FS base it can address through:
          ARCH_SET_FS installs it, `fs:` reads reach the memory it names,
          ARCH_GET_FS reads the same value back, and a base outside user
          space is refused with EPERM. */
    mov rax, 0x1234567890abcdef
    mov qword ptr [rsp + 128], rax
    lea rsi, [rsp + 128]
    mov rdi, 0x1002                    /* ARCH_SET_FS */
    mov eax, 158
    syscall
    test rax, rax
    jnz stage36
    mov rax, qword ptr fs:[0]
    mov rdx, 0x1234567890abcdef
    cmp rax, rdx
    jne stage36
    lea rsi, [rsp + 136]
    mov rdi, 0x1003                    /* ARCH_GET_FS */
    mov eax, 158
    syscall
    test rax, rax
    jnz stage36
    lea rax, [rsp + 128]
    cmp qword ptr [rsp + 136], rax
    jne stage36
    mov rdi, 0x1002
    mov rsi, 0x0000800000000000        /* USER_TOP: refused with EPERM */
    mov eax, 158
    syscall
    cmp rax, -1
    jne stage36
    mov rdi, 0x1002
    mov rsi, 0x1000                    /* unmapped low address: also EPERM */
    mov eax, 158
    syscall
    cmp rax, -1
    jne stage36

.Lstage37:
    /* 37. `rt_sigaction` installs a handler with its restorer; `kill`
          delivers it at the return-to-user boundary; the handler observes
          the signal number; `rt_sigreturn` resumes the interrupted kill
          with every other register — and the FS base — intact. `SIG_IGN`
          then drops a request without entering anything. */
    mov qword ptr [rip + sig_hits], 0
    lea rax, [rip + .Lsig_handler]
    mov qword ptr [rsp + 160], rax        /* sa_handler */
    mov qword ptr [rsp + 168], 0x04000000 /* SA_RESTORER */
    lea rax, [rip + .Lsig_restorer]
    mov qword ptr [rsp + 176], rax        /* sa_restorer */
    mov qword ptr [rsp + 184], 0x81200    /* sa_mask: SIGUSR2 | SIGKILL | SIGSTOP */
    mov rdi, 10                           /* SIGUSR1 */
    lea rsi, [rsp + 160]
    xor edx, edx                          /* no oldact */
    mov r10, 8                            /* sizeof(sigset_t) */
    mov eax, 13                           /* rt_sigaction */
    syscall
    test rax, rax
    jnz stage37
    /* Read the disposition back through the same call. */
    mov rdi, 10
    xor esi, esi                          /* act = NULL */
    lea rdx, [rsp + 192]
    mov r10, 8
    mov eax, 13
    syscall
    test rax, rax
    jnz stage37
    lea rax, [rip + .Lsig_handler]
    cmp qword ptr [rsp + 192], rax
    jne stage37
    test qword ptr [rsp + 200], 0x04000000 /* SA_RESTORER reported back */
    jz stage37
    lea rax, [rip + .Lsig_restorer]
    cmp qword ptr [rsp + 208], rax
    jne stage37
    cmp qword ptr [rsp + 216], 0x1000     /* mask stored; KILL/STOP stripped */
    jne stage37
    /* Deliver it to ourselves. */
    mov r12, 0x1122334455667788           /* must survive the round trip */
    mov eax, 39                           /* getpid */
    syscall
    mov rdi, rax
    mov esi, 10                           /* SIGUSR1 */
    mov eax, 62                           /* kill */
    syscall
    test rax, rax
    jnz stage37
    cmp qword ptr [rip + sig_hits], 10
    jne stage37b
    mov rax, 0x1122334455667788
    cmp r12, rax
    jne stage37c
    mov rax, qword ptr fs:[0]
    mov rdx, 0x1234567890abcdef
    cmp rax, rdx
    jne stage37c
    /* SIG_IGN: the request is dropped at the boundary, nothing is entered. */
    mov qword ptr [rip + sig_hits], 0
    mov qword ptr [rsp + 160], 1          /* SIG_IGN */
    mov qword ptr [rsp + 168], 0
    mov qword ptr [rsp + 176], 0
    mov qword ptr [rsp + 184], 0
    mov rdi, 12                           /* SIGUSR2 */
    lea rsi, [rsp + 160]
    xor edx, edx
    mov r10, 8
    mov eax, 13
    syscall
    test rax, rax
    jnz stage37d
    mov eax, 39
    syscall
    mov rdi, rax
    mov esi, 12
    mov eax, 62
    syscall
    test rax, rax
    jnz stage37d
    cmp qword ptr [rip + sig_hits], 0
    jne stage37d

.Lstage38:
    /* 38. The forked child inherits this thread's FS base — carried in the
          spawn entry and installed before its first user instruction — and
          the signal dispositions copied with the address space. */
    mov eax, 57                         /* fork */
    syscall
    test rax, rax
    js stage38
    jz .Lchild38
    mov r12, rax
    mov rdi, r12
    lea rsi, [rsp + 8]                  /* status */
    xor edx, edx                        /* no options */
    xor r10, r10                        /* no rusage */
    xor r8, r8
    mov eax, 61                         /* wait4 */
    syscall
    cmp rax, r12
    jne stage38
    mov eax, dword ptr [rsp + 8]
    test eax, eax
    jz .Lstage39                        /* child exited 0: all inherited */
    shr eax, 8                          /* otherwise its exit code names it */
    test eax, eax
    jz stage38x                         /* signal death: no exit code */
    mov edi, eax
    jmp fail

.Lchild38:
    lea rsi, [rsp + 136]
    mov rdi, 0x1003                    /* ARCH_GET_FS */
    mov eax, 158
    syscall
    test rax, rax
    jnz .Lchild38fs
    lea rax, [rsp + 128]               /* the address the parent set */
    cmp qword ptr [rsp + 136], rax
    jne .Lchild38fs
    mov rax, qword ptr fs:[0]          /* and the block it points at */
    mov rdx, 0x1234567890abcdef
    cmp rax, rdx
    jne .Lchild38fs
    mov rdi, 10                        /* the disposition came along too */
    xor esi, esi
    lea rdx, [rsp + 192]
    mov r10, 8
    mov eax, 13
    syscall
    test rax, rax
    jnz .Lchild38sig
    lea rax, [rip + .Lsig_handler]
    cmp qword ptr [rsp + 192], rax
    jne .Lchild38sig
    xor edi, edi
    mov eax, 60                        /* exit(0) */
    syscall
    ud2
.Lchild38fs:
    mov edi, 46
    mov eax, 60
    syscall
    ud2
.Lchild38sig:
    mov edi, 47
    mov eax, 60
    syscall
    ud2

    /* ------------------------------------------------------------------
       M11e: the calls a static libc makes before `main`, the two devices
       this personality provides, a positional read, a permission change,
       and the thread's signal mask. Each stage falls through to the next,
       so the success markers below are printed only when all of them
       passed.
       ------------------------------------------------------------------ */
.Lstage39:
    /* 39. Identity and startup: every user and group id is 0, `getppid`
           answers a pid rather than `-ENOSYS`, the thread names its tid,
           the robust list is accepted, `rseq` reports the one error a libc
           reads as "not available", `prlimit64` reads and lowers the
           descriptor ceiling, and `getrandom` fills a buffer. */
    mov eax, 102                        /* getuid */
    syscall
    test rax, rax
    jnz stage39
    mov eax, 104                        /* getgid */
    syscall
    test rax, rax
    jnz stage39
    mov eax, 107                        /* geteuid */
    syscall
    test rax, rax
    jnz stage39
    mov eax, 108                        /* getegid */
    syscall
    test rax, rax
    jnz stage39
    mov eax, 110                        /* getppid: a pid, never negative */
    syscall
    test rax, rax
    js stage39b
    lea rdi, [rsp + 512]                /* where a tid would be reported */
    mov eax, 218                        /* set_tid_address */
    syscall
    test rax, rax
    jle stage39c                        /* a tid is positive; an errno is not */
    lea rdi, [rsp + 512]
    mov esi, 24                         /* sizeof(struct robust_list_head) */
    mov eax, 273                        /* set_robust_list */
    syscall
    test rax, rax
    jnz stage39c
    lea rdi, [rsp + 512]
    mov esi, 0x20                       /* sizeof(struct rseq) */
    xor edx, edx
    xor r10, r10
    mov eax, 334                        /* rseq */
    syscall
    cmp rax, -38                        /* ENOSYS: no restartable sequences */
    jne stage39c
    /* `prlimit64`: read the ceiling, lower it, read the new value back, and
       put it back before anything opens a descriptor. The fourth argument
       travels in `r10`, like every other syscall's fourth argument. */
    mov qword ptr [rsp + 512], 16
    mov qword ptr [rsp + 520], 64
    xor edi, edi                        /* pid 0: this process */
    mov esi, 7                          /* RLIMIT_NOFILE */
    lea rdx, [rsp + 512]                /* new limit */
    lea r10, [rsp + 528]                /* old limit */
    mov eax, 302                        /* prlimit64 */
    syscall
    test rax, rax
    jnz stage39d
    cmp qword ptr [rsp + 528], 64       /* the soft limit was the ceiling */
    jne stage39d
    xor edx, edx                        /* read only: no new limit */
    lea r10, [rsp + 528]
    xor edi, edi
    mov esi, 7
    mov eax, 302
    syscall
    test rax, rax
    jnz stage39d
    cmp qword ptr [rsp + 528], 16       /* the lowered value took effect */
    jne stage39d
    mov qword ptr [rsp + 512], 64
    mov qword ptr [rsp + 520], 64
    xor edi, edi
    mov esi, 7
    lea rdx, [rsp + 512]
    xor r10, r10
    mov eax, 302
    syscall
    test rax, rax
    jnz stage39d
    lea rdi, [rsp + 544]
    mov esi, 16
    xor edx, edx
    mov eax, 318                        /* getrandom */
    syscall
    cmp rax, 16
    jne stage39e

.Lstage40:
    /* 40. `/dev/null` is the sink it claims to be: `access` finds it and
           misses a path that is not there, a write to it accepts every byte
           and a read reports end of file, and `pread64` reads at an offset
           without moving the descriptor's own position. The file it reads
           is removed again, so the directory the earlier stages inspected
           is left as they left it. */
    lea rdi, [rip + path_dev_null]
    xor esi, esi                        /* F_OK */
    mov eax, 21                         /* access */
    syscall
    test rax, rax
    jnz stage40
    lea rdi, [rip + path_dev_tty]
    xor esi, esi
    mov eax, 21
    syscall
    test rax, rax
    jnz stage40
    lea rdi, [rip + path_missing_abs]
    xor esi, esi
    mov eax, 21
    syscall
    cmp rax, -2                         /* ENOENT, not success and not EACCES */
    jne stage40b
    lea rdi, [rip + path_dev_null]
    mov esi, 2                          /* O_RDWR */
    xor edx, edx
    mov eax, 2                          /* open */
    syscall
    test rax, rax
    js stage40c
    mov r15, rax
    mov rdi, r15
    lea rsi, [rip + text_alpha]
    mov edx, 5
    mov eax, 1                          /* write: every byte is accepted */
    syscall
    cmp rax, 5
    jne stage40c
    mov rdi, r15
    lea rsi, [rsp + 512]
    mov edx, 16
    xor eax, eax                        /* read: end of file, no byte touched */
    syscall
    test rax, rax
    jne stage40c
    mov rdi, r15
    mov eax, 3                          /* close */
    syscall
    test rax, rax
    jne stage40c
    /* A file to read at an offset. */
    lea rdi, [rip + path_pread]
    mov esi, 0x42                       /* O_CREAT|O_RDWR */
    mov edx, 0x1a4                      /* 0644 */
    mov eax, 2
    syscall
    test rax, rax
    js stage40d
    mov r15, rax
    mov rdi, r15
    lea rsi, [rip + text_digits]
    mov edx, 10
    mov eax, 1
    syscall
    cmp rax, 10
    jne stage40d
    mov dword ptr [rsp + 512], 0        /* so the fourth byte is known */
    mov rdi, r15
    lea rsi, [rsp + 512]
    mov edx, 3
    mov r10, 5                          /* offset, not position */
    mov eax, 17                         /* pread64 */
    syscall
    cmp rax, 3
    jne stage40d
    cmp dword ptr [rsp + 512], 0x373635 /* "567" */
    jne stage40d
    /* The position never moved: reading now starts where the write ended. */
    mov rdi, r15
    lea rsi, [rsp + 512]
    mov edx, 4
    xor eax, eax
    syscall
    test rax, rax
    jne stage40d
    /* And offset zero still sees the whole file. */
    mov rdi, r15
    lea rsi, [rsp + 512]
    mov edx, 10
    xor r10, r10
    mov eax, 17
    syscall
    cmp rax, 10
    jne stage40d
    mov rdx, 0x3736353433323130        /* "0123456789" little-endian */
    cmp qword ptr [rsp + 512], rdx
    jne stage40d
    mov rdi, r15
    mov eax, 3
    syscall
    test rax, rax
    jne stage40d
    lea rdi, [rip + path_pread]
    mov eax, 87                         /* unlink: leave the tree as it was */
    syscall
    test rax, rax
    jne stage40e

.Lstage41:
    /* 41. `mprotect` changes the permissions a page is really mapped with:
           a writable page becomes read-only and writable again with its
           contents intact, write and execute together is refused with
           `EACCES` exactly as `mmap` refuses it, an unaligned start is
           `EINVAL`, and a range with a hole in it is `ENOMEM`. */
    xor edi, edi
    mov esi, 0x1000
    mov edx, 3                          /* PROT_READ|PROT_WRITE */
    mov r10d, 0x22                      /* MAP_PRIVATE|MAP_ANONYMOUS */
    mov r8, -1
    xor r9d, r9d
    mov eax, 9                          /* mmap */
    syscall
    cmp rax, -4095
    ja stage41
    test rax, rax
    jz stage41
    mov r15, rax
    mov rax, 0x1122334455667788
    mov qword ptr [r15], rax
    mov rdi, r15
    mov esi, 0x1000
    mov edx, 1                          /* PROT_READ: no longer writable */
    mov eax, 10                         /* mprotect */
    syscall
    test rax, rax
    jnz stage41
    mov rax, qword ptr [r15]            /* still readable, contents intact */
    mov rdx, 0x1122334455667788
    cmp rax, rdx
    jne stage41b
    /* MAP_FIXED_NOREPLACE on an occupied range is EEXIST, never relocated. */
    mov rdi, r15
    mov esi, 0x1000
    mov edx, 3
    mov r10d, 0x100022                  /* NOREPLACE | PRIVATE | ANONYMOUS */
    mov r8, -1
    xor r9d, r9d
    mov eax, 9
    syscall
    cmp rax, -17                        /* EEXIST */
    jne stage41b
    mov rdi, r15
    mov esi, 0x1000
    mov edx, 3                          /* writable again */
    mov eax, 10
    syscall
    test rax, rax
    jnz stage41b
    mov rax, 0x5566778811223344
    mov qword ptr [r15], rax
    mov rax, qword ptr [r15]
    mov rdx, 0x5566778811223344
    cmp rax, rdx
    jne stage41b
    mov rdi, r15
    mov esi, 0x1000
    mov edx, 6                          /* PROT_WRITE|PROT_EXEC */
    mov eax, 10
    syscall
    cmp rax, -13                        /* EACCES: W^X holds here too */
    jne stage41c
    lea rdi, [r15 + 1]                  /* an unaligned start */
    mov esi, 0x1000
    mov edx, 1
    mov eax, 10
    syscall
    cmp rax, -22                        /* EINVAL */
    jne stage41c
    mov rdi, r15
    mov esi, 0x2000                     /* the second page was never mapped */
    mov edx, 1
    mov eax, 10
    syscall
    cmp rax, -12                        /* ENOMEM: no hole to skip */
    jne stage41c
    mov rdi, r15
    mov rsi, -1                         /* huge length refused, no wrap */
    mov edx, 1
    mov eax, 10
    syscall
    cmp rax, -12                        /* ENOMEM */
    jne stage41c
    mov rdi, r15
    mov esi, 0x1000
    mov eax, 11                         /* munmap */
    syscall
    test rax, rax
    jne stage41c

.Lstage42:
    /* 42. `rt_sigprocmask` is the thread's own mask: the old value comes
           back, a signal blocked across a `kill` stays pending instead of
           entering the handler, and unblocking delivers it at the
           return-to-user boundary of the call that unblocked it. The
           mask refuses the two signals no mask may hold. */
    mov qword ptr [rip + sig_hits], 0
    mov qword ptr [rsp + 512], 0x400    /* SIGUSR1 = 1 << 10 */
    lea rsi, [rsp + 512]
    lea rdx, [rsp + 520]                /* old mask */
    mov r10, 8
    xor edi, edi                        /* SIG_BLOCK */
    mov eax, 14                         /* rt_sigprocmask */
    syscall
    test rax, rax
    jnz stage42
    cmp qword ptr [rsp + 520], 0        /* nothing was blocked before */
    jne stage42b
    /* Asking to block everything still cannot hold SIGKILL or SIGSTOP. */
    mov rax, 0x80600                    /* SIGKILL | SIGSTOP | SIGUSR1 */
    mov qword ptr [rsp + 512], rax
    lea rsi, [rsp + 512]
    lea rdx, [rsp + 520]
    mov r10, 8
    mov edi, 2                          /* SIG_SETMASK */
    mov eax, 14
    syscall
    test rax, rax
    jnz stage42b
    mov qword ptr [rsp + 512], 0
    lea rsi, [rsp + 512]
    lea rdx, [rsp + 520]
    mov r10, 8
    xor edi, edi                        /* SIG_BLOCK with an empty set: query */
    mov eax, 14
    syscall
    test rax, rax
    jnz stage42b
    cmp qword ptr [rsp + 520], 0x400    /* only SIGUSR1 survived the strip */
    jne stage42b
    /* A request for a blocked signal is accepted and stays pending. */
    mov eax, 39                         /* getpid */
    syscall
    mov rdi, rax
    mov esi, 10                         /* SIGUSR1 */
    mov eax, 62                         /* kill */
    syscall
    test rax, rax
    jnz stage42c
    cmp qword ptr [rip + sig_hits], 0   /* blocked: the handler was not entered */
    jne stage42c
    /* Unblocking delivers it before the instruction after this syscall. */
    mov qword ptr [rsp + 512], 0x400
    lea rsi, [rsp + 512]
    lea rdx, [rsp + 520]
    mov r10, 8
    mov edi, 1                          /* SIG_UNBLOCK */
    mov eax, 14
    syscall
    test rax, rax
    jnz stage42c
    cmp qword ptr [rip + sig_hits], 10  /* delivered at the boundary */
    jne stage42c

.Lstage43:
    /* 43. The pinned busybox runs as a real process. `xh -c` reaches the
           shell through the redirector, the shell execs `cat` the same
           way, and the output returns through a pipe the probe reads
           after `wait4`. The content is compared byte for byte, so a
           shell that ran but printed nothing still fails. */
    lea rax, [rip + path_xh]
    mov qword ptr [rsp + 0], rax
    lea rax, [rip + arg_dash_c]
    mov qword ptr [rsp + 8], rax
    lea rax, [rip + script_cat]
    mov qword ptr [rsp + 16], rax
    mov qword ptr [rsp + 24], 0         /* argv = {xh, -c, script, NULL} */
    mov qword ptr [rsp + 32], 0         /* envp = {NULL}: ash supplies PATH */
    lea rdi, [rsp + 40]
    mov eax, 22                         /* pipe */
    syscall
    test rax, rax
    jnz stage43
    mov r13d, dword ptr [rsp + 40]      /* the read end */
    mov r14d, dword ptr [rsp + 44]      /* the write end */
    mov eax, 57                         /* fork */
    syscall
    test rax, rax
    js stage43
    jz .Lchild43
    mov r12, rax
    mov edi, r14d                       /* the parent reads alone: the write
                                           end dies with the child */
    mov eax, 3                          /* close */
    syscall
    test rax, rax
    jnz stage43
    mov rdi, r12
    lea rsi, [rsp + 48]                 /* status */
    xor edx, edx                        /* no options */
    xor r10, r10                        /* no rusage */
    xor r8, r8
    mov eax, 61                         /* wait4 */
    syscall
    cmp rax, r12
    jne stage43
    cmp dword ptr [rsp + 48], 0         /* `xh -c ...` exited successfully */
    jne stage43
    xor r15, r15
.Lread43:
    mov edi, r13d
    lea rsi, [rsp + 64]
    add rsi, r15
    mov edx, 256
    sub rdx, r15
    jz .Lcheck43
    xor eax, eax                        /* read */
    syscall
    test rax, rax
    js stage43
    jz .Lcheck43                        /* EOF: every write end is gone */
    add r15, rax
    jmp .Lread43
.Lcheck43:
    cmp r15, 11
    jne .Ldump43
    lea rdi, [rsp + 64]
    lea rsi, [rip + exp_cat]
    mov ecx, 11
    repe cmpsb
    jne .Ldump43
    jmp .Lafter43
.Ldump43:
    /* Whatever came back goes to the console, so a mismatch shows up as
       a diff in the boot log instead of a bare exit code. */
    mov edi, 1
    lea rsi, [rsp + 64]
    mov rdx, r15
    mov eax, 1
    syscall
    jmp stage43b
.Lchild43:
    mov edi, r13d                       /* the child reads nothing */
    mov eax, 3                          /* close */
    syscall
    mov edi, r14d
    mov esi, 1                          /* stdout becomes the pipe */
    mov eax, 33                         /* dup2 */
    syscall
    test rax, rax
    js stage43
    mov edi, r14d                       /* the original end would hold EOF open */
    mov eax, 3                          /* close */
    syscall
    lea rdi, [rip + path_xh]
    lea rsi, [rsp + 0]
    lea rdx, [rsp + 32]
    mov eax, 59                         /* execve */
    syscall
    jmp stage43                         /* execve returned: nothing ran */
.Lafter43:

.Lstage44:
    /* 44. The same chain for `ls`: the shell's PATH search execs the
           redirector under the name it found, busybox dispatches on that
           name, and the listing comes back newline-terminated. The applet
           prints through musl stdio, so on a pipe the bytes only leave at
           exit, through `writev` — this stage covers that flush as well as
           the directory read. The directory read is replicated first, the
           sequence musl's opendir/readdir issues — an anonymous mapping
           for the 2048-byte buffer, the open with O_CLOEXEC — so a failure
           to read /bin is reported by its own code instead of looking like
           a shell or pipe problem. */
    xor edi, edi
    mov esi, 0x1000
    mov edx, 3                         /* PROT_READ|PROT_WRITE */
    mov r10, 0x22                      /* MAP_PRIVATE|MAP_ANONYMOUS */
    mov r8, -1
    xor r9, r9
    mov eax, 9                         /* mmap */
    syscall
    cmp rax, -4096
    ja stage44c
    mov r15, rax                       /* where musl's heap buffer would be */
    lea rdi, [rip + path_bin]
    mov esi, 0x90000                   /* O_RDONLY|O_DIRECTORY|O_CLOEXEC */
    xor edx, edx
    mov eax, 2                         /* open */
    syscall
    test rax, rax
    js stage44d
    mov r12, rax
    mov rdi, r12
    mov rsi, r15
    mov edx, 2048
    mov eax, 217                       /* getdents64 */
    syscall
    test rax, rax
    jns .Lpre44
    /* The raw return goes to the console first: as two's complement it
       names the errno the kernel answered with. */
    mov qword ptr [rsp + 96], rax
    mov edi, 1
    lea rsi, [rsp + 96]
    mov edx, 8
    mov eax, 1
    syscall
    jmp stage44e
.Lpre44:
    jz stage44f                        /* no entries at all */
    cmp rax, 152                       /* . .. busybox xh ls cat, seeded order */
    jne stage44g
    mov rdi, r12
    mov eax, 3                         /* close */
    syscall
    mov rdi, r15
    mov esi, 0x1000
    mov eax, 11                        /* munmap */
    syscall
    lea rax, [rip + path_xh]
    mov qword ptr [rsp + 0], rax
    lea rax, [rip + arg_dash_c]
    mov qword ptr [rsp + 8], rax
    lea rax, [rip + script_ls]
    mov qword ptr [rsp + 16], rax
    mov qword ptr [rsp + 24], 0
    mov qword ptr [rsp + 32], 0
    lea rdi, [rsp + 40]
    mov eax, 22                         /* pipe */
    syscall
    test rax, rax
    jnz stage44
    mov r13d, dword ptr [rsp + 40]
    mov r14d, dword ptr [rsp + 44]
    mov eax, 57                         /* fork */
    syscall
    test rax, rax
    js stage44
    jz .Lchild44
    mov r12, rax
    mov edi, r14d
    mov eax, 3                          /* close */
    syscall
    test rax, rax
    jnz stage44
    mov rdi, r12
    lea rsi, [rsp + 48]
    xor edx, edx
    xor r10, r10
    xor r8, r8
    mov eax, 61                         /* wait4 */
    syscall
    cmp rax, r12
    jne stage44
    cmp dword ptr [rsp + 48], 0
    jne stage44
    xor r15, r15
.Lread44:
    mov edi, r13d
    lea rsi, [rsp + 64]
    add rsi, r15
    mov edx, 256
    sub rdx, r15
    jz .Lcheck44
    xor eax, eax                        /* read */
    syscall
    test rax, rax
    js stage44
    jz .Lcheck44
    add r15, rax
    jmp .Lread44
.Lcheck44:
    cmp r15, 18
    jne .Ldump44
    lea rdi, [rsp + 64]
    lea rsi, [rip + exp_ls]
    mov ecx, 18
    repe cmpsb
    jne .Ldump44
    jmp .Lafter44
.Ldump44:
    mov edi, 1
    lea rsi, [rsp + 64]
    mov rdx, r15
    mov eax, 1
    syscall
    jmp stage44b
.Lchild44:
    mov edi, r13d
    mov eax, 3                          /* close */
    syscall
    mov edi, r14d
    mov esi, 1
    mov eax, 33                         /* dup2 */
    syscall
    test rax, rax
    js stage44
    mov edi, r14d
    mov eax, 3                          /* close */
    syscall
    lea rdi, [rip + path_xh]
    lea rsi, [rsp + 0]
    lea rdx, [rsp + 32]
    mov eax, 59                         /* execve */
    syscall
    jmp stage44
.Lafter44:

.Lstage45:
    /* 45. A pipeline through the same chain: `ls /bin | cat` makes the
           shell fork twice more, wire its own pipe, and wait on both
           sides before the outer `wait4` sees the status. The output
           must be the same bytes as the unpiped listing. */
    lea rax, [rip + path_xh]
    mov qword ptr [rsp + 0], rax
    lea rax, [rip + arg_dash_c]
    mov qword ptr [rsp + 8], rax
    lea rax, [rip + script_pipe]
    mov qword ptr [rsp + 16], rax
    mov qword ptr [rsp + 24], 0
    mov qword ptr [rsp + 32], 0
    lea rdi, [rsp + 40]
    mov eax, 22                         /* pipe */
    syscall
    test rax, rax
    jnz stage45
    mov r13d, dword ptr [rsp + 40]
    mov r14d, dword ptr [rsp + 44]
    mov eax, 57                         /* fork */
    syscall
    test rax, rax
    js stage45
    jz .Lchild45
    mov r12, rax
    mov edi, r14d
    mov eax, 3                          /* close */
    syscall
    test rax, rax
    jnz stage45
    mov rdi, r12
    lea rsi, [rsp + 48]
    xor edx, edx
    xor r10, r10
    xor r8, r8
    mov eax, 61                         /* wait4 */
    syscall
    cmp rax, r12
    jne stage45
    cmp dword ptr [rsp + 48], 0
    jne stage45
    xor r15, r15
.Lread45:
    mov edi, r13d
    lea rsi, [rsp + 64]
    add rsi, r15
    mov edx, 256
    sub rdx, r15
    jz .Lcheck45
    xor eax, eax                        /* read */
    syscall
    test rax, rax
    js stage45
    jz .Lcheck45
    add r15, rax
    jmp .Lread45
.Lcheck45:
    cmp r15, 18
    jne .Ldump45
    lea rdi, [rsp + 64]
    lea rsi, [rip + exp_ls]
    mov ecx, 18
    repe cmpsb
    jne .Ldump45
    jmp .Lafter45
.Ldump45:
    mov edi, 1
    lea rsi, [rsp + 64]
    mov rdx, r15
    mov eax, 1
    syscall
    jmp stage45b
.Lchild45:
    mov edi, r13d
    mov eax, 3                          /* close */
    syscall
    mov edi, r14d
    mov esi, 1
    mov eax, 33                         /* dup2 */
    syscall
    test rax, rax
    js stage45
    mov edi, r14d
    mov eax, 3                          /* close */
    syscall
    lea rdi, [rip + path_xh]
    lea rsi, [rsp + 0]
    lea rdx, [rsp + 32]
    mov eax, 59                         /* execve */
    syscall
    jmp stage45
.Lafter45:

.Lstage46:
    /* 46. The `ls` chain with stdout left on the console: whatever the
           listing is, the boot log captures it between here and the
           markers, which is the console stdio the milestone bar asks
           for — and it shows directly whether the shell's `ls` printed
           anything at all. The probe still waits on the status, so a
           silent shell fails even though text appeared. */
    lea rax, [rip + path_xh]
    mov qword ptr [rsp + 0], rax
    lea rax, [rip + arg_dash_c]
    mov qword ptr [rsp + 8], rax
    lea rax, [rip + script_ls]
    mov qword ptr [rsp + 16], rax
    mov qword ptr [rsp + 24], 0
    mov qword ptr [rsp + 32], 0
    mov eax, 57                         /* fork */
    syscall
    test rax, rax
    js stage46
    jz .Lchild46
    mov r12, rax
    mov rdi, r12
    lea rsi, [rsp + 48]                 /* status */
    xor edx, edx
    xor r10, r10
    xor r8, r8
    mov eax, 61                         /* wait4 */
    syscall
    cmp rax, r12
    jne stage46
    cmp dword ptr [rsp + 48], 0
    jne stage46
    jmp .Lstage47                       /* the vector roundtrip, then markers */
.Lchild46:
    lea rdi, [rip + path_xh]
    lea rsi, [rsp + 0]
    lea rdx, [rsp + 32]
    mov eax, 59                         /* execve */
    syscall
    jmp stage46

.Lstage47:
    /* 47. `writev` and `readv` on a pipe: two segments gather in order and
           scatter back into separate buffers, with the totals added across
           segments. musl stdio flushes through `writev` (the `ls` stages
           above), so this pins the vector contract directly. */
    lea rdi, [rsp + 40]
    mov eax, 22                         /* pipe */
    syscall
    test rax, rax
    jnz stage47
    mov r13d, dword ptr [rsp + 40]      /* read end */
    mov r14d, dword ptr [rsp + 44]      /* write end */

    lea rax, [rip + vec_ab]
    mov qword ptr [rsp + 0], rax
    mov qword ptr [rsp + 8], 2
    lea rax, [rip + vec_cde]
    mov qword ptr [rsp + 16], rax
    mov qword ptr [rsp + 24], 3
    mov edi, r14d
    lea rsi, [rsp + 0]
    mov edx, 2
    mov eax, 20                         /* writev */
    syscall
    cmp rax, 5
    jne stage47b

    lea rax, [rsp + 128]
    mov qword ptr [rsp + 32], rax
    mov qword ptr [rsp + 40], 2
    lea rax, [rsp + 160]
    mov qword ptr [rsp + 48], rax
    mov qword ptr [rsp + 56], 3
    mov edi, r13d
    lea rsi, [rsp + 32]
    mov edx, 2
    mov eax, 19                         /* readv */
    syscall
    cmp rax, 5
    jne stage47c

    lea rdi, [rsp + 128]
    lea rsi, [rip + vec_ab]
    mov ecx, 2
    repe cmpsb
    jne stage47d
    lea rdi, [rsp + 160]
    lea rsi, [rip + vec_cde]
    mov ecx, 3
    repe cmpsb
    jne stage47d

    mov edi, r13d
    mov eax, 3                          /* close */
    syscall
    mov edi, r14d
    mov eax, 3                          /* close */
    syscall
    jmp .Lafter35                       /* every stage passed: markers follow */

.Lafter35:
    add rsp, 1024
    mov edi, 1
    lea rsi, [rip + files_done]
    mov edx, files_done_end - files_done
    mov eax, 1
    syscall
    mov edi, 1
    lea rsi, [rip + procs_done]
    mov edx, procs_done_end - procs_done
    mov eax, 1
    syscall
    mov edi, 1
    lea rsi, [rip + sig_done]
    mov edx, sig_done_end - sig_done
    mov eax, 1
    syscall
    mov edi, 1
    lea rsi, [rip + misc_done]
    mov edx, misc_done_end - misc_done
    mov eax, 1
    syscall
    mov edi, 1
    lea rsi, [rip + busybox_done]
    mov edx, busybox_done_end - busybox_done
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
         jmp fail
stage27: mov edi, 27
         jmp fail
stage28: mov edi, 28
         jmp fail
stage29: mov edi, 29
         jmp fail
stage30: mov edi, 30
         jmp fail
stage31: mov edi, 31
         jmp fail
stage32: mov edi, 32
         jmp fail
stage33: mov edi, 33
         jmp fail
stage34: mov edi, 34
         jmp fail
stage35: mov edi, 35
fail:
    mov eax, 60
    syscall
    ud2

/* Fail codes for stages 36-38. Codes 1-38 are taken: 36-38 are stage 35's
   kill diagnostics, so the new stages start at 39. */
stage36: mov edi, 39
         jmp fail
stage37: mov edi, 40
         jmp fail
stage37b: mov edi, 41
          jmp fail
stage37c: mov edi, 42
          jmp fail
stage37d: mov edi, 43
          jmp fail
stage38: mov edi, 44
         jmp fail
stage38x: mov edi, 45
          jmp fail

/* Fail codes for stages 39-42. Codes 1-47 are taken: 1-35 are the stage
   numbers themselves, 36-38 are stage 35's kill diagnostics under the codes
   39-45, and 46-47 are the child of stage 38 reporting which inheritance
   failed. The new stages therefore start at 48, and each diagnostic inside
   one takes the next code. */
stage39:  mov edi, 48
          jmp fail
stage39b: mov edi, 49
          jmp fail
stage39c: mov edi, 50
          jmp fail
stage39d: mov edi, 51
          jmp fail
stage39e: mov edi, 52
          jmp fail
stage40:  mov edi, 53
          jmp fail
stage40b: mov edi, 54
          jmp fail
stage40c: mov edi, 55
          jmp fail
stage40d: mov edi, 56
          jmp fail
stage40e: mov edi, 57
          jmp fail
stage41:  mov edi, 58
          jmp fail
stage41b: mov edi, 59
          jmp fail
stage41c: mov edi, 60
          jmp fail
stage42:  mov edi, 61
          jmp fail
stage42b: mov edi, 62
          jmp fail
stage42c: mov edi, 63
          jmp fail

/* Fail codes for stages 43-47. Codes 1-63 are taken: 1-35 are the stage
   numbers themselves, 36-45 are stage 35's kill diagnostics, 46-47 are the
   child of stage 38 reporting which inheritance failed, and 48-63 are the
   stages 39-42 diagnostics. The busybox stages therefore start at 64: the
   plain code in each is a syscall or exit-status refusal, and the `b` label
   is a content mismatch, taken only after the dump above printed what
   actually arrived on the pipe. */
stage43:  mov edi, 64
          jmp fail
stage43b: mov edi, 65
          jmp fail
stage44:  mov edi, 66
          jmp fail
stage44b: mov edi, 67
          jmp fail
stage45:  mov edi, 68
          jmp fail
stage45b: mov edi, 69
          jmp fail
/* The directory-read prelude in stage 44: 71 is its mmap, 72 the open that
   opendir would do, 73 a getdents64 error (the raw return was printed to
   the console just before), 74 a listing with no entries, 75 a byte count
   that is not the six-entry 152 the host build answers with. */
stage44c: mov edi, 71
          jmp fail
stage44d: mov edi, 72
          jmp fail
stage44e: mov edi, 73
          jmp fail
stage44f: mov edi, 74
          jmp fail
stage44g: mov edi, 75
          jmp fail
stage46:  mov edi, 70
          jmp fail
/* Stage 47's vector roundtrip: 76 the pipe, 77 the writev total, 78 the
   readv total, 79 the scattered bytes. */
stage47:  mov edi, 76
          jmp fail
stage47b: mov edi, 77
          jmp fail
stage47c: mov edi, 78
          jmp fail
stage47d: mov edi, 79
          jmp fail

/* The handler pair. The kernel pushes the restorer as the handler's return
   address, so a plain `ret` reaches it, and `rt_sigreturn` takes the
   interrupted context back off the kernel. `rdi` carries the signal number. */
.Lsig_handler:
    mov qword ptr [rip + sig_hits], rdi
    ret
.Lsig_restorer:
    mov eax, 15                        /* rt_sigreturn */
    syscall
    ud2

.section .rodata
hello:
    .ascii "linux-abi: hello from ring 3\n"
hello_end:
files_done:
    .ascii "linux-abi: files ok (open, openat, read, write, stat, getdents64, pipe)\n"
files_done_end:
procs_done:
    .ascii "linux-abi: procs ok (fork, clone, execve, wait4, kill, getpid)\n"
procs_done_end:
sig_done:
    .ascii "linux-abi: sig ok (arch_prctl, rt_sigaction, rt_sigreturn)\n"
sig_done_end:
misc_done:
    .ascii "linux-abi: misc ok (ids, prlimit, getrandom, dev/null, pread64, mprotect, sigprocmask)\n"
misc_done_end:
busybox_done:
    .ascii "linux-abi: busybox ok (xh -c, ls, cat, pipes, console)\n"
busybox_done_end:
exec_hello:
    .ascii "linux-abi: exec-child\n"
exec_hello_end:
exec_tag:
    .asciz "exec-child"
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
text_digits:
    .ascii "0123456789"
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
path_exec:
    .asciz "/tmp/exec.elf"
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
path_dev_null:
    .asciz "/dev/null"
path_dev_tty:
    .asciz "/dev/tty"
path_pread:
    .asciz "/tmp/pread.txt"
path_xh:
    .asciz "/bin/xh"
path_bin:
    .asciz "/bin"
arg_dash_c:
    .asciz "-c"
script_cat:
    .asciz "cat /base/docs/readme"
script_ls:
    .asciz "ls /bin"
script_pipe:
    .asciz "ls /bin | cat"
exp_cat:
    .ascii "xero tmpfs\n"
/* busybox ls prepends each entry while scanning, so the listing is the
   reverse of the directory's readdir order; /bin is seeded busybox, xh,
   ls, cat and a non-tty stdout gets one name per line. */
exp_ls:
    .ascii "cat\nls\nxh\nbusybox\n"
vec_ab:
    .ascii "ab"
vec_cde:
    .ascii "cde"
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

/* The handler's observation slot: the handler stores the signal number it
   was entered with, and the stage checks it after the round trip. Lives in
   a writable segment because every other slot the probe uses is on the
   stack, and the handler's stack frame is below the interrupted one. */
.section .data
.align 8
sig_hits:
    .quad 0
