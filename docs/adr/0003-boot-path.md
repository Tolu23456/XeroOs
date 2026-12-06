# ADR-0003: Two-stage boot (32-bit stub + 64-bit payload)

- **Status:** accepted
- **Date:** 2026-12-06

## Context

QEMU's `-kernel` multiboot path has two constraints that surfaced immediately:

1. It refuses a 64-bit ELF ("Cannot load x86-64 image, give a 32bit one").
2. It scans only a short prefix of the file for the multiboot magic, and it
   copies the ELF image as a single contiguous blob from the lowest to the
   highest loaded address (`rom_copy` over `elf_high - elf_low`). A hole of
   ~1 MiB between a low stub and a payload at 1 MiB makes the load fail with
   no diagnostic on the serial port.

## Options

**A. Use a third-party bootloader.** GRUB, Limine, or the rust-osdev
`bootloader` crate. More moving parts, extra tooling, and the transition into
long mode is hidden.

**B. 32-bit ELF stub with the 64-bit kernel linked low but relocated at
runtime.** Requires a relocator because the Rust kernel is linked at its final
address.

**C. 32-bit stub that embeds a flat 64-bit payload, copied to 1 MiB at boot.**
The stub is contiguous with the payload, so QEMU's blob copy succeeds. The
payload is already linked at its final address, so no relocation is needed.

## Decision

Adopt **C**.

- Stage 1 (`boot/boot32.S`) is a 32-bit multiboot ELF loaded at `0x10000`.
  Its first section is just past the ELF headers so the magic sits at file
  offset ~0x94.
- The 64-bit kernel is built as an ELF linked at `0x100000`, converted to a
  flat binary, and embedded contiguously in stage 1 (`.incbin`).
- Stage 1 copies the payload to `0x100000`, builds a 1 GiB identity map of
  2 MiB pages, enters long mode, and jumps to `0x100000` with the multiboot
  handoff in `edi`/`esi`.
- `kernel/entry64.S` sets up segments and stack, clears the kernel `.bss`,
  enables SSE, and calls `kernel_main`.

## Consequences

- The kernel was originally linked at 1 MiB and ran on its identity map.
  ADR-0007 completes the higher-half move with the same hand-rolled stub: a
  linker-script change, an extra bootstrap mapping, and an early jump to the
  linked address.
- `make build` is a small pipeline: `cargo build` → `objcopy` → assemble stage 1
  → link stage 1.
- The boot path is fully visible and debuggable; no hidden firmware magic.
