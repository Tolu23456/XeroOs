# ADR-0011: Per-domain address spaces and KPTI

- **Status:** accepted
- **Date:** 2026-12-06

## Context

Frame quotas bound how much a domain can allocate, but they do not stop one
domain from reading another's memory. M4 needs a real address-space boundary:
each domain must have its own page tables, and ring 3 must not run with the
kernel's direct map or the full physical-memory view.

The kernel already runs from the higher half (`KERNEL_BASE`) and reaches
physical memory through a 1 GiB direct map. Ring-3 entry, `swapgs`, and the
per-CPU TSS are in place. What is missing is a root per domain and a safe way
for an interrupt taken in ring 3 to get back to the kernel's full view.

## Decision

- **Roots are explicit.** `map_page_in`, `unmap_page_in`, and `translate_in`
  take a physical PML4 address and walk it through the direct map. Kernel
  wrappers keep using the kernel PML4. Page-table frames allocated for a domain
  are charged to it, so a mapping can fail at the domain's hard cap instead of
  draining the system.
- **Two roots per user domain.** The **full root** copies the kernel's
  `PML4[511]` entry, so ring 0 sees the kernel image and the 1 GiB direct map.
  The **KPTI root** maps only the kernel image (physical `0..kernel_end`) at
  `KERNEL_BASE` with supervisor permissions and has no direct map. Ring 3 runs
  on the KPTI root; every entry switches to the full root.
- **Shared low-half tables.** A user page is mapped into the full root first.
  Its top-level entry is then copied into the KPTI root, so both roots share
  the same PDPT/PD/PT chain for that region. Unmapping a page from either root
  therefore removes it from both.
- **Per-CPU CR3 slots.** `PerCpu` holds `kcr3` at `gs:8` and `ucr3` at `gs:16`
  (checked with `offset_of!`). The scheduler writes them when it installs a
  thread. The generated `isr_common` stub reads the saved CS: a ring-3 entry
  does `swapgs`, loads `kcr3`, and continues in the kernel; the exit path loads
  `ucr3` and `swapgs` before `iretq`. A ring-0 interrupt skips both.
- **Threads own domains.** `Thread` carries an `Arc<Domain>`. The scheduler
  installs the next thread's roots and its `RSP0`. When a dead thread is
  reaped, dropping the `Arc` destroys the domain and frees its regions and
  page-table frames. The reaper runs on a different root, so no CPU frees the
  tables it is currently using.
- **Tests run in domains.** Both ring-3 smoke tests are spawned with their own
  address space. `enter_user` asserts that the KPTI root is not the kernel
  root, maps the user code/stack into the domain, and switches CR3 immediately
  before `iretq`. The fault test enters an unmapped address in an otherwise
  empty domain.
- **Teardown is checked.** A boot self-test creates a domain, maps a region,
  drops the last `Arc`, and asserts that the global free-frame count returns to
  its starting value. This runs before threads and interrupts start, so the
  count is deterministic.

## Consequences

- A domain switch reloads CR3 and flushes non-global TLB entries. PCIDs are the
  obvious follow-up; correctness does not depend on them.
- The kernel image is mapped supervisor-only in every KPTI root. It currently
  covers the first 4 MiB (two 2 MiB pages), so the image, heap, thread stacks,
  IDT, GDT, TSS, and per-CPU state must stay below that boundary. Growing the
  image grows every user root's supervisor mapping.
- The low-half tables are shared between a domain's two roots. This keeps
  mappings consistent without a second walk, but any future operation that
  changes a low-half table must consider both roots (they are the same table).
- There is still no NX, SMEP, SMAP, or `CR0.WP`. The direct map is supervisor
  only, but the kernel can read and write user pages until SMAP and explicit
  user-pointer validation arrive.
- Domains are single-threaded for now. Multiple threads sharing one root will
  need a shared `Arc<Domain>` and a rule for when the last thread may free it.
- TLB shootdown for a domain mapping is still local. Mappings are created
  before the owning thread runs, so no other CPU has a stale translation yet.
