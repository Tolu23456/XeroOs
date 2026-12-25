/*
 * Shell redirector for the pinned busybox (M11).
 *
 * Symlinks are outside this milestone, so xero's busybox shell is exposed as
 * `/bin/xh` rather than `/bin/sh`: this tiny ELF re-execs the one embedded
 * busybox with the shell applet name in `argv[0]`. busybox selects its applet
 * from `basename(argv[0])` and its pinned table knows `sh`, not `xh`, so the
 * caller passes `/bin/xh` (or PATH-searches `xh`) and this stub replaces the
 * `argv[0]` pointer on the initial stack with "sh" before the exec. The rest
 * of `argv` and `envp` passes through unchanged, and the descriptor table
 * survives `execve`, so a pipe wired before the hop is still wired when the
 * shell runs.
 *
 * If the exec fails, the program exits 127 — the status a shell reads as
 * "command not found", which is what a missing busybox would have produced.
 */

.intel_syntax noprefix

.section .text
.global _start
_start:
    /* The Linux initial stack: [rsp] holds argc, argv follows it, and
       envp follows argv's NULL terminator. Compute envp before replacing
       argv[0]; `argc` itself does not change. */
    mov rcx, [rsp]                  /* argc */
    lea rdx, [rsp + rcx*8 + 16]     /* envp, just past argv's NULL */
    lea rax, [rip + applet]
    mov [rsp + 8], rax              /* argv[0] = "sh" for busybox */
    lea rdi, [rip + path]           /* the single busybox copy */
    lea rsi, [rsp + 8]              /* argv with the replaced name */
    mov eax, 59                     /* execve */
    syscall
    mov edi, 127                    /* "not found" is what a shell expects */
    mov eax, 60                     /* exit */
    syscall
    ud2

path:
    .asciz "/bin/busybox"
applet:
    .asciz "sh"
