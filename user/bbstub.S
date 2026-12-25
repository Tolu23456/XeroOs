/*
 * Redirector for the pinned busybox (M11).
 *
 * Symlinks are outside this milestone, so `/bin/xh`, `/bin/ls`, and
 * `/bin/cat` are redirector ELFs instead. This one serves `/bin/ls` and
 * `/bin/cat`: a handful of instructions that exec the one embedded copy of
 * busybox with `argv` untouched. busybox selects its applet from
 * `basename(argv[0])`, so the name the caller looked up (`/bin/ls`) picks the
 * same applet a symlink to the busybox binary would have picked. (`/bin/xh`
 * uses `xhstub.S` instead, because busybox's applet table knows `sh`, not
 * `xh`.) `envp` passes through unchanged, and the descriptor table survives
 * `execve`, so a pipe wired before the first hop is still wired when the
 * applet runs.
 *
 * If the exec fails, the program exits 127 — the status a shell reads as
 * "command not found", which is what a missing busybox would have
 * produced. Nothing else is attempted: there is no PATH search of its own
 * to get wrong.
 */

.intel_syntax noprefix

.section .text
.global _start
_start:
    /* The Linux initial stack: [rsp] holds argc, argv follows it, and
       envp follows argv's NULL terminator. */
    lea rdi, [rip + path]           /* the single busybox copy */
    lea rsi, [rsp + 8]              /* argv, verbatim: argv[0] is the name */
    mov rax, [rsp]                  /* argc */
    lea rdx, [rsp + rax*8 + 16]     /* envp, just past argv's NULL */
    mov eax, 59                     /* execve */
    syscall
    mov edi, 127                    /* "not found" is what a shell expects */
    mov eax, 60                     /* exit */
    syscall
    ud2

path:
    .asciz "/bin/busybox"
