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

**M3 — threads and SMP, plus the higher-half kernel.** Multiboot v1 → long
mode, higher-half paging with a 1 GiB direct map, bitmap frame allocator, 1 MiB
kernel heap, 256-entry IDT, local APIC, one-shot timer, preemptive kernel
threads with per-CPU round-robin run queues, and a second CPU brought online
through an INIT-SIPI trampoline. The kernel is linked at
`0xFFFFFFFF80100000`, installs a higher-half GDT, and drops the bootstrap
identity map once the AP is online (with a TLB-shootdown IPI). Boot self-tests
cover memory, `int3`, timer delivery, preemption, SMP progress, a higher-half
address check, identity-map removal, and a context-switch benchmark.
