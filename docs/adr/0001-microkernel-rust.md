# ADR-0001: A pure microkernel, written in Rust

- **Status:** accepted
- **Date:** 2026-12-06

## Context

xero must satisfy four hard requirements:

1. A crashing component kills only itself.
2. Nothing can affect anything it was not explicitly given.
3. Isolated components still compose into one coherent system.
4. It must be efficient at CPU, memory, I/O, and IPC.

A monolithic kernel with in-kernel drivers cannot satisfy (1): one bad pointer in
a driver panics the machine. Rust cannot fix that either, because the fault is
architectural, not a language bug.

## Options

**A. Monolithic (Linux-like).** Best raw I/O performance, simplest data paths.
Any driver bug is a system bug. Rejected.

**B. Hybrid (XNU-like).** Mach IPC plus in-kernel BSD and drivers. Good
performance, but still one address space for the trusted core. Rejected as the
default.

**C. Pure microkernel.** Kernel contains objects, capabilities, IPC, memory, and
scheduling. Drivers, filesystems, and network stacks are user-space services.
A crash is a process death. Cost: IPC on the I/O path.

**D. Pure microkernel + opt-in co-location.** As C, but a service may request to
share an address space with a trusted peer through an explicit trust boundary.

## Decision

Adopt **D**: pure microkernel by default, with opt-in co-location as a
deliberate, auditable escape hatch.

Use **Rust everywhere**. In a microkernel most code lives in user space — the
exact code most likely to crash. Rust makes that code memory-safe *and* the
microkernel keeps it isolated: two independent safety nets. `unsafe` is confined
to `xero-arch` and explicitly marked hardware-boundary modules, each with a
`// SAFETY:` justification and `#![deny(unsafe_op_in_unsafe_fn)]`.

## Consequences

- The kernel ABI must be defined in a `no_std`, `#[repr(C)]`-only crate shared
  by kernel and user space (`xero-abi`).
- No Rust types with implementation-defined layout may cross the boundary.
- I/O performance depends on zero-copy channels and a fast IPC path; these are
  first-class from M5–M6, not later optimisations.
- The boot path is hand-rolled (multiboot v1 → long mode) so the transition is
  transparent and debuggable.
