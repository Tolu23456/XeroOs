# xero

A capability-based microkernel operating system in Rust.

Internals only: no UI. The goal is a system where a crash costs exactly one
component, nothing touches what it was not granted, and the resources of one
job can never take the machine down.

Start here:

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — the design and its invariants
- [`docs/adr/`](docs/adr) — architecture decision records
- [`docs/MILESTONES.md`](docs/MILESTONES.md) — the build order

## Requirements

- Rust nightly with `rust-src` (pinned by `rust-toolchain.toml`)
- `gcc` (assembles the boot stub and drives the linker)
- QEMU with KVM (`qemu-system-x86`)

## Build and run

```sh
make build   # compile the kernel
make run     # boot it in QEMU (KVM if available)
make test    # boot headless, assert on serial output
```

## Current state

**M1 — memory.** Multiboot v1 → 32-bit protected mode → long mode, identity map
of the first 1 GiB, serial console, panic handler, bitmap frame allocator,
4-level paging with huge-page splitting, a 1 MiB kernel heap, and boot
self-tests for all three.
