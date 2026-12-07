# ADR-0006: Kernel threads and SMP bring-up

- **Status:** accepted
- **Date:** 2026-12-06

## Context

M2 ended with a single CPU running a timer that did nothing but count. M3 needs
preemptive kernel threads, per-CPU scheduling, and the second QEMU vCPU online.
The kernel still runs on its identity map, has no TSS/IST, and has no user mode
or address-space switching. The scheduler therefore has to work inside the
existing interrupt path without assuming a separate kernel stack.

## Decision

- **One `PerCpu` per CPU.** A fixed `[PerCpu; MAX_CPUS]` holds the current
  thread, idle thread, run queue, tick/switch counters, APIC ID, and online
  flag. `IA32_GS_BASE` points at the active entry, so `current()` is a single
  `rdmsr` and is safe from interrupt context. Fields written during bring-up
  are atomics; the run queue has its own spinlock.
- **Interrupt-safe spinlocks.** Acquiring a lock saves RFLAGS and clears IF;
  dropping it restores RFLAGS. This prevents the timer from preempting a thread
  that owns a kernel lock, which would let a second thread spin forever on the
  same lock. Nested locks save and restore the state that was active at each
  acquisition.
- **Threads.** A `Thread` owns a saved `Context` (callee-saved registers, RSP,
  RFLAGS), an ID, a name, a state, and a 16 KiB kernel stack from the heap. A
  new thread's initial stack holds the trampoline address followed by its entry
  point; `r12` carries the argument. The trampoline moves `r12` to `rdi`, runs
  `sti`, and calls the entry. Returning from the entry terminates the thread.
- **Round-robin, per-CPU.** Each CPU has its own run queue and idle thread. The
  timer handler requeues the running thread, pops the next ready one, and calls
  `switch_context`. A thread can give up the CPU with `yield_now`. Threads are
  pinned to the CPU that created them in M3.
- **Preemption inside the interrupt.** `schedule` runs with interrupts disabled
  from the timer vector. The preempted thread's interrupt frame remains on its
  kernel stack; switching back resumes inside the handler, and `iretq` returns
  to the interrupted code. No TSS or separate interrupt stack is needed while
  everything runs at CPL0.
- **The boot stack is a thread.** The BSP registers its initial context as a
  real `Thread` before enabling interrupts, so the timer can safely preempt
  boot code. After spawning the workers, the boot thread marks itself dead and
  enters the idle thread.
- **AP bring-up.** The BSP copies a real-mode trampoline to physical `0x7000`,
  patches in the kernel PML4, an AP stack, `ap_entry`, and the CPU index, then
  sends INIT-SIPI-SIPI to the next local APIC. The AP walks real → protected →
  long mode, loads the shared IDT, enables its LAPIC timer, installs its
  per-CPU state, spawns one worker, signals online, and enters its idle thread.
- **AP GDT matches the IDT.** The trampoline GDT uses `0x08` for 64-bit code,
  `0x10` for data, and `0x18` for the temporary 32-bit code segment. The IDT
  hard-codes selector `0x08`, so the AP's GDT must agree; otherwise the first
  timer interrupt enters a 32-bit code segment and the AP triple-faults.
- **SSE is enabled in the trampoline.** The AP resets with CR4.OSFXSR and
  OSXMMEXCPT clear. Rust emits `xorps`/`movups` for ordinary struct
  initialization, so the AP must enable SSE before entering Rust. The
  trampoline sets CR4.PAE | OSFXSR | OSXMMEXCPT and clears CR0.EM/TS.
- **Benchmarks.** Three CPU-bound workers (two BSP, one AP) prove preemption and
  SMP progress. Two yielder threads measure a scheduler round trip; the last
  one reports nanoseconds per switch and prints `xero: alive`.

## Consequences

- Threads are pinned; there is no load balancing or work stealing yet.
- Exited threads leak their `Thread` and stack. Reclamation needs a safe point
  and a stack arena, so it is deferred.
- There is no TSS/IST and no user mode. A double fault still uses the current
  stack.
- The APIC ID map is assumed to be `0` for the BSP and `1` for the AP. (M8
  replaced this with MADT discovery; see ADR-0024.)
- There is no TLB shootdown. The AP is started only after the APIC mapping and
  trampoline page are final, so it never observes a stale mapping. (ADR-0007
  later added a global broadcast shootdown to remove the identity map; a ranged
  variant is still future work.)
- The timer period is approximate: the measured tick is closer to 13 ms than
  the requested 10 ms, and the PM-timer calibration varies between runs. A TSC
  deadline queue and a better calibration replace it when sleeping arrives.
- The scheduler switch path is a few hundred nanoseconds per switch on
  QEMU/KVM, comfortably inside the 1–3 µs context-switch target. A later
  hot-path pass (GS-relative `current()`, `lock_no_irq`, no CR3 reload when
  splitting a huge page) brought it to roughly 150–220 ns.
