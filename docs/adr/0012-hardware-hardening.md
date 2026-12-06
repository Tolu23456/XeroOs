# ADR-0012: Hardware hardening bits

- **Status:** accepted
- **Date:** 2026-12-06

## Context

Per-domain roots and KPTI separate address spaces, but the CPU is not yet asked
to enforce write-or-execute or supervisor/user access rules. Without those
bits, a read-only user mapping is still writable from ring 0, a user data page
is executable, and the kernel can fetch from or read a user page by accident.
M4's syscall surface needs the hardware to back up the software boundary.

## Decision

- **`CR0.WP`** is set on every CPU, so supervisor writes respect read-only PTEs.
  Kernel page tables and the direct map are writable, so nothing the kernel
  legitimately writes is affected.
- **`EFER.NXE`** is set and page bit 63 becomes `NX`. User stacks and data are
  mapped `WRITABLE | NX`; user code is mapped without `NX`. The kernel direct
  map stays executable for now because it is built from 2 MiB huge pages and
  the kernel image is reached through the same mapping.
- **`CR4.SMEP` and `CR4.SMAP`** are enabled when CPUID reports them. SMEP stops
  ring 0 from executing user pages; SMAP stops ring 0 from reading or writing
  them without `STAC`. Both are optional on x86_64, so the kernel records what
  the CPU supports instead of requiring them.
- **Feature detection.** `cpuid` reads the maximum basic and extended leaves,
  then checks extended leaf `0x8000_0001` for NX and leaf `7` for SMEP/SMAP.
  `enable_hardening` writes the control registers and asserts that each bit it
  set actually stuck.
- **Where it runs.** The BSP enables hardening after the memory and domain
  self-tests, because those tests read user pages from ring 0 to prove the CR3
  switch and would fault under SMAP. Every AP enables the same bits in
  `ap_entry` before it loads the IDT or starts its scheduler.
- **NX proof.** A third ring-3 test maps an executable code page and an NX
  stack, then jumps to the stack. The fetch faults with `P=1` and `I/D=1`; the
  handler counts it separately from the unmapped-page test, where `P=0`. The
  monitor reports `nx: ok`.

## Consequences

- The kernel must not dereference user virtual addresses directly. Any future
  syscall that copies user data needs a validated range plus `STAC`/`CLAC`
  around the access; SMAP turns an accidental direct access into a fault.
- NX is treated as required for the target hardware. Boot asserts that CPUID
  reports it.
- SMEP and SMAP are best-effort. On a CPU without them the kernel still runs,
  but the corresponding isolation is absent.
- The direct map remains executable. Marking kernel data NX means splitting the
  2 MiB direct-map pages or introducing a separate data mapping; that is
  deferred.
- The AP trampoline loads the kernel root before it sets `EFER.NXE`, so the
  kernel root must not contain NX PTEs. Only domain roots use `NX` today.
