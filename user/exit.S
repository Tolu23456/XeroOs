/*
 * A child that exits immediately with status 0.
 *
 * The job probe spawns this into a frozen job. Its thread is admitted and made
 * ready, but it must not run until the job is thawed, so the parent can observe
 * the freeze deterministically: `SYS_WAIT` times out while frozen, then returns
 * status 0 after the thaw. A freeze that only stopped preemption (and not
 * selection) would let this child exit during the pause and fail the probe.
 */

.intel_syntax noprefix

.section .text
.global _start
_start:
    xor edi, edi
    mov eax, 1                  /* SYS_EXIT */
    syscall
    jmp _start
