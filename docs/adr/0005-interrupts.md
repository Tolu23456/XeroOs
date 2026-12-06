# ADR-0005: Interrupts and the one-shot timer

- **Status:** accepted
- **Date:** 2026-12-06

## Context

M2 needs a working IDT, a way to diagnose CPU exceptions, and a timer that can
drive future scheduling. The kernel is single-CPU at this point, still runs on
its identity map, and has no TSS or per-domain address spaces. (ADR-0007 moved
the kernel, GDT, and APIC out of low memory.)

## Decision

- **Generated stubs.** `build.rs` emits one assembly stub per vector into
  `OUT_DIR` and assembles it. Vectors that push a CPU error code (8, 10–14, 17,
  21, 29, 30) leave it in place; every other stub pushes a zero, then the
  vector. A common stub saves the general-purpose registers, aligns the stack
  for the SysV call, calls `interrupt_dispatch`, restores the registers, and
  `iretq`s. Generating the table avoids a hand-maintained 256-entry file.
- **Interrupt gates.** IDT entries use selector `0x08` (the boot GDT's 64-bit
  code segment) and type `0x8E` (present, DPL0, 64-bit interrupt gate).
- **Exceptions are fatal.** The dispatcher prints the vector, RIP, error code,
  and CR2 for page faults, then halts. `int3` is the exception self-test: it
  must reach the dispatcher and return.
- **LAPIC, not the PIC.** The legacy 8259 is masked. The APIC page is mapped
  uncached at `0x4000_0000` (ADR-0007 moved it to `KERNEL_BASE + 0x4000_0000`),
  the APIC is enabled through MSR `0x1B`, and the spurious vector is `0xFF`.
- **Calibration.** The LAPIC timer is calibrated against the ACPI PM timer
  (3.579545 MHz, q35 port `0x608`) over 10 ms. If the PM timer appears stuck,
  calibration falls back to a nominal 100 MHz.
- **One-shot, re-armed.** The timer vector is `0x40`, divide-by-1, one-shot.
  Each expiry increments a tick, sends EOI, and re-arms for 100 ms. This is the
  tickless skeleton: the handler chooses the next deadline; a deadline queue
  replaces the fixed interval when scheduling arrives.

## Consequences

- The PM timer port is a q35 assumption. FADT parsing will replace it; the
  fallback keeps the kernel alive if the port is wrong.
- There is no TSS or IST yet, so a double fault uses the current stack. A TSS
  with an IST stack is required before user mode.
- The stubs save the general-purpose registers but not XMM state. That is safe
  while only the kernel runs; it must be fixed before threads.
- Interrupt handlers run with IF cleared (interrupt gates), so the timer handler
  cannot nest and does not print.
- The timer keeps firing after the boot self-test; the idle loop is `hlt`, so
  the CPU sleeps between ticks.
