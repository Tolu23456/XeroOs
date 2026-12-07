# ADR-0024: ACPI discovery for CPUs and the I/O APIC

- **Status:** accepted
- **Date:** 2026-12-07

## Context

M3 assumed the QEMU convention: the BSP is APIC ID 0, the AP is APIC ID 1, and
only one AP is started. M8 also hard-coded the I/O APIC at `0xFEC00000`. Both
assumptions break on a real machine, on QEMU with more than two CPUs, and on any
firmware that assigns different APIC IDs. The scheduler and interrupt controller
need the topology the firmware actually describes.

## Decision

- **Find the RSDP exactly as the firmware expects.** Use the multiboot
  `config_table` pointer when it names a valid RSDP; otherwise scan the EBDA
  (via the BIOS data area at `0x40:0x0E`) and the `0xE0000..0x100000` ROM area in
  16-byte steps for `"RSD PTR "`.
- **Read tables through a scratch window.** The kernel's direct map covers only
  the first 1 GiB, while firmware tables can sit higher. `acpi` maps the pages it
  needs into `KERNEL_BASE + 0x5000_0000` (an unused region above the APIC
  mappings), reads them, and unmaps them. The mapping is serialized by a lock
  because the window is a single address range.
- **Walk RSDT or XSDT.** On ACPI 2.0+ use the XSDT and its 64-bit entries when
  its extended checksum validates; otherwise fall back to the RSDT. Find the
  first table with the `APIC` signature (the MADT).
- **Parse the MADT.** Record every enabled processor-local APIC entry (type 0)
  and x2APIC entry (type 9), up to `MAX_CPUS`. Record the first I/O APIC entry
  (type 1): its MMIO address and first GSI.
- **Start APs serially.** `smp::init` iterates the discovered APIC IDs, skipping
  the BSP. Each AP gets its own bootstrap stack, its own CPU id patched into the
  trampoline, and a full INIT-SIPI-SIPI sequence; the next AP is not started
  until the previous one reports online, so the single real-mode landing page is
  never used by two processors at once.
- **Fall back only when ACPI is absent.** If no MADT is found, keep the QEMU
  convention of one AP at APIC ID 1. The fallback is visible in the boot log
  (`acpi: not present`), not silently mixed with discovered topology.

## Consequences

- `make test` still boots two CPUs, and the same image starts four CPUs
  correctly on `-smp 4`; the boot log lists every CPU and its APIC ID.
- The I/O APIC route now subtracts the MADT GSI base instead of assuming the
  controller starts at GSI 0.
- `MAX_CPUS` remains 8. More CPUs need a larger per-CPU array and a rework of
  the single global TLB shootdown acknowledgement counter.
- Interrupt source overrides (MADT type 2) are not yet applied; ISA lines that
  are active-low or level-triggered will need them before a real driver.
- The local APIC address is still taken from `IA32_APIC_BASE` rather than the
  MADT's local-APIC address field, which is correct for xAPIC on all supported
  machines.
