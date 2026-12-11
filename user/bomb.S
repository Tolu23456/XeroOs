/*
 * A fork bomb, for the job-budget probe.
 *
 * The kernel copies this image to 0x400000 and starts it with no handles. It
 * spawns a copy of itself into its own job forever, ignoring every failure, and
 * never exits. It is only harmless because the job it was started in has a
 * thread ceiling; once that is spent, SYS_SPAWN returns ENOMEM and this loop is
 * just a syscall ping-pong that the scheduler can still preempt.
 *
 * The image is linked at 0x400000, so it can name itself without a handle.
 */

.intel_syntax noprefix

.section .text
.global _start
_start:
    mov edi, 0x400000           /* this image, in the child's address space */
    mov esi, offset bomb_length
    xor edx, edx                /* spawn into the caller's own job */
    mov eax, 14                 /* SYS_SPAWN */
    syscall

    /* Return through the kernel once per round so a kill is observed promptly
     * and the timer can preempt this loop. */
    mov eax, 0                  /* SYS_PING */
    syscall
    jmp _start

.set bomb_length, . - _start
