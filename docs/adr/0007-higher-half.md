# ADR-0007: Higher-half kernel

- **Status:** accepted
- **Date:** 2026-12-06

## Context

The kernel was linked at 1 MiB and ran on the boot identity map. That made
every physical frame directly addressable, but it tied the kernel to low
memory and would force every per-domain address space to mirror the identity
map. M4 needs a kernel that lives at a fixed high address and reaches physical
memory through an explicit direct map.

## Decision

- **Layout.** `KERNEL_BASE = 0xFFFF_FFFF_8000_0000`; the image is linked at
  `KERNEL_BASE + 1 MiB = 0xFFFF_FFFF_8010_0000`. Physical address `p` is also
  visible at `KERNEL_BASE + p` for the first 1 GiB.
- **Two mappings, one directory.** The kernel PML4 maps the first 1 GiB at
  `KERNEL_BASE` (PML4[511] → PDPT_HI[510]) and keeps a bootstrap identity map
  at PML4[0] → PDPT_LO[0]. Both PDPTs point at the same 512-entry page
  directory of 2 MiB huge pages, so splitting a page updates both aliases.
- **Entry.** Stage 1 builds both maps before enabling paging, then far-jumps
  to the payload's physical alias at `0x100000`. `entry64.S` immediately jumps
  to its linked address with a 64-bit `mov`, then uses RIP-relative `lea` for
  the stack and `.bss`. `kernel_main` asserts that it is running above
  `KERNEL_BASE`.
- **Code model.** The target uses LLVM's `kernel` code model, so static
  addresses are emitted as sign-extended 32-bit relocations (`R_X86_64_32S`),
  which cover the top 2 GiB.
- **Address translation.** Page-table entries always store physical addresses.
  `next_table`, `split_huge`, and `translate` convert entries with
  `phys_to_virt`; `pml4_phys` converts the root with `virt_to_phys`. The frame
  allocator zeroes frames through the direct map.
- **Temporary identity map.** The AP trampoline executes at physical `0x7000`
  in real/protected mode and loads CR3 before reaching long mode, so it needs
  low identity mappings. Once the AP is online, `smp::drop_identity` clears
  PML4[0], reloads CR3, and broadcasts a TLB-shootdown IPI; the AP reloads CR3
  and acknowledges. From then on the identity map does not exist.
- **Higher-half GDT.** Interrupt delivery reads the GDT to load the code
  segment, so a low GDT would page-fault at its own physical address after the
  identity map is gone. The kernel installs a static GDT above `KERNEL_BASE` on
  the BSP (before the scheduler and GS base) and again at the start of
  `ap_entry`, replacing the trampoline's low GDT.
- **APIC high.** The LAPIC page is mapped uncached at `KERNEL_BASE +
  0x4000_0000`, outside the direct map, so it survives the identity-map
  removal.

## Consequences

- The kernel no longer depends on being linked at 1 MiB; `_start` and all
  statics live in the top 2 GiB.
- The direct map is still 1 GiB, matching `IDENTITY_LIMIT`; growing it means
  filling more page-directory entries.
- The low identity map exists only during AP bring-up; it is not part of the
  future per-domain address space.
- Device mappings such as the local APIC live in the higher half, above the
  direct map, and do not depend on low memory.
- The TLB shootdown is a single global broadcast; M4 will need a ranged
  variant for per-domain mappings.
- `objcopy -O binary` still emits a small flat payload because `.bss` is zeroed
  at runtime; the image and `.bss` remain below the reserved physical boundary.
- A future AP handoff that does not start in real mode could skip the identity
  map altogether, but the current path still needs it until the AP reaches long
  mode.
