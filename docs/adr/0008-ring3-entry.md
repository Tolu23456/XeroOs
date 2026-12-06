# ADR-0008: Ring-3 entry, TSS, and syscall plumbing

- **Status:** accepted
- **Date:** 2026-12-06

## Context

M4 needs a kernel that can host a user thread and survive it. Before
per-domain page tables land, the CPU-side prerequisites are: a place for the
CPU to find a kernel stack on a privilege change, a way to switch the GS base
between user and kernel, user-reachable page mappings, and a syscall entry that
does not depend on MSRs. Getting these wrong shows up as a triple fault, so
they are proven with a ring-3 smoke test first.

## Decision

- **Per-CPU TSS.** The GDT holds one 64-bit TSS descriptor per CPU. `init`
  builds the TSS blocks and descriptors once on the BSP; each CPU runs `ltr`
  with its own selector in `gdt::load`. The TSS sets `RSP0` to the kernel stack
  used for ring-3 entry and IST1 to a dedicated 8 KiB double-fault stack, so a
  corrupt kernel stack still produces a report. The I/O map base points past
  the TSS limit, which denies port I/O from ring 3.
- **User segments.** The GDT carries DPL3 user data at `0x18` (selector `0x1B`)
  and DPL3 64-bit user code at `0x20` (selector `0x23`). Kernel selectors stay
  at `0x08`/`0x10`.
- **Privilege-aware entry.** The generated stub tests the saved CS before it
  touches per-CPU state. A ring-3 entry executes `swapgs`, so `gs:[0]` resolves
  to the kernel `PerCpu`; the epilogue swaps back only when returning to ring
  3. Kernel entries leave the GS base alone.
- **Syscall ABI.** The first entry is the legacy `int 0x80` gate, a DPL3
  interrupt gate. It needs no MSRs and works as soon as the TSS supplies a
  stack. The syscall number and return value travel in `rax` through
  `sys::dispatch`. A `syscall`/`sysret` fast path can be added behind the same
  dispatcher without changing callers.
- **User page bits.** `map_page`/`map_pages` set the `USER` bit at every level
  of the walk when the leaf is a user mapping, including when a huge page is
  split. Without that, ring 3 faults on a page the kernel can see.
- **Smoke test.** A kernel thread allocates one code frame and one stack frame,
  maps them with `USER`, sets `RSP0`, and `iretq`s into a nine-byte program
  (`mov eax, SYS_EXIT; int 0x80`). `SYS_EXIT` rewrites the saved frame to a
  ring-0 return on the dedicated kernel stack, including a ring-0 SS:RSP pair,
  because the frame was pushed in the CPL3 shape. The thread then frees the
  user frames and exits. This exercises the TSS stack switch, `swapgs`, the
  DPL3 gate, and the user page-table bits end to end.

## Consequences

- `RSP0` is set per CPU and currently points at a single static kernel stack
  for the smoke test. Per-thread kernel stacks arrive with per-domain address
  spaces and thread teardown.
- `int 0x80` is slower than `syscall`/`sysret` but needs no STAR/LSTAR setup;
  it is the correctness baseline, not the final fast path.
- The smoke test still runs on the kernel page tables, with user pages added to
  the shared PML4. Per-domain PML4s and NX/SMEP/SMAP follow in M4.
- `#DF` now has a known-good stack, so a double fault reports instead of
  silently triple-faulting.
