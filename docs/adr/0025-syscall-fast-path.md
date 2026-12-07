# ADR-0025: `syscall`/`sysret` fast path

- **Status:** accepted
- **Date:** 2026-12-07

## Context

Every ring-3 call went through the legacy `int 0x80` gate: an IDT dispatch,
an interrupt-frame build, and an `iretq` return. M8 adds drivers and M9 adds a
VFS, so the number of calls per workload is about to grow. The gate is also the
only entry that can be exercised from ring 0, which makes it useful for a
pre-scheduling self-test, but it is not the path a real program should take.

The hardware offers `syscall`/`sysret`: fixed selectors from `IA32_STAR`, a
fixed entry from `IA32_LSTAR`, and a flag mask from `IA32_FMASK`. It does not
switch stacks, so the kernel must do that itself.

## Decision

- **Program the MSRs per CPU.** `enable_syscall` sets `EFER.SCE`, `STAR` (kernel
  CS `0x08`, user CS base `0x10`), `LSTAR`, and `FMASK`. The BSP calls it after
  the IDT is loaded, and every AP calls it during bring-up.
- **Build the same frame the ISR path uses.** The entry stub swaps `GS`, parks
  the user `RSP` in the per-CPU scratch slot, loads the running thread's kernel
  stack top from `PerCpu`, and pushes the 15 general registers plus
  vector/error/RIP/CS/RFLAGS/RSP/SS. The Rust dispatcher is unchanged.
- **Track the kernel stack on every switch.** `PerCpu::syscall_rsp` is written by
  the scheduler whenever it installs a thread, so the stub never has to read a
  thread record or trust user state to find a stack.
- **Return with `sysretq`, except when the frame says ring 0.** `SYS_EXIT`
  rewrites the saved CS to `0x08` and the RIP to a ring-0 continuation, exactly
  as it did for the interrupt path; the stub checks CS and uses `iretq` for that
  case. Everything else returns through `sysretq`.
- **Mask at entry, sanitize at exit.** `FMASK` clears TF, IF, DF, IOPL, NT, and
  AC, so user flags cannot leak into kernel mode. Before `sysret`, the stub
  keeps the user's arithmetic flags, clears the dangerous bits again, and forces
  IF, so a user cannot return with interrupts disabled.
- **Keep `int 0x80`.** It remains a compatibility entry and the only way the
  ring-0 self-test can prove the dispatcher before user threads exist.

The ABI is the x86-64 `syscall` convention: `rax` is the number and the result;
`rdi`, `rsi`, `rdx`, `r10`, `r8`, `r9` carry arguments; `rcx` and `r11` are
clobbered by the instruction. User code must not keep live values there across
a call.

## Consequences

- The real ring-3 programs (`init`, the IPC pair, the supervisor images) and the
  benchmark use `syscall`; only the ring-0 self-test still enters through
  `int 0x80`.
- The ring-3 benchmark times best-of-32 rounds of 256 `SYS_PING` calls. On
  QEMU/KVM it measures about 1127 cycles/call through `int 0x80` and 818
  through `syscall` (roughly 27% less). Under TCG the same comparison is 23764
  against 18928 cycles/call (about 20% less). The minimum filters out rounds
  that a timer tick interrupted.
- Two per-CPU fields and one scheduler store are the only steady-state cost;
  the stub itself is the cost of a switch, not a scheduler decision.
- The return RIP comes from the CPU's own `RCX` at `syscall` time, so it is
  canonical. A future signal or `exec` path that restores a saved user context
  into the frame must validate that RIP before `sysret`; `syscall_dispatch`
  carries a debug assertion for that invariant.
- Next steps for this path: skip the redundant CR3 write when the kernel root is
  already installed, use PCID to keep TLB entries across the KPTI switch, and
  collapse an IPC send/receive pair into one call.
