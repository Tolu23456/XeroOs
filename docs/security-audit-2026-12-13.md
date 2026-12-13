# xeroOS security audit — 2026-12-13

## Result

The audit found one residual kernel denial-of-service issue. User-triggerable blocking paths append raw thread pointers to kernel `Vec`s with infallible `push` calls. If the fixed kernel heap cannot satisfy one of those allocations, the global allocation handler panics and halts the OS instead of returning a bounded error.

The package tool passed the hostile-input probes in this audit. No package-tool vulnerability was reproduced.

## Finding 1 — Blocking a thread can panic the kernel on allocation failure

**Severity:** Medium  
**Order:** Bound and Yield  
**Status:** Open  
**Affected paths:**

- `kernel/src/thread.rs:483` and `kernel/src/thread.rs:516`
- `kernel/src/process.rs:53` and `kernel/src/process.rs:104`
- `kernel/src/irq.rs:101` and `kernel/src/irq.rs:229`
- `kernel/src/main.rs:505`

`thread::block_until` appends the current thread to the global `BLOCKED: SpinLock<Vec<usize>>` with `push`. `Process::wait` appends to its process wait list with `state.waiters.push(current)`. `irq::wait` appends to an IRQ wait list with `waiters.push(current)`. These pushes are not fallible and have no pre-reservation or `ENOMEM` path.

The kernel's allocation handler calls `panic!` when allocation fails. A ring-3 workload can reach these paths through process wait, IPC blocking, or an IRQ wait. A heap-pressure condition can therefore turn an ordinary blocking request into a kernel-wide halt. The lists are bounded indirectly by the thread cap, but their capacity growth still happens through allocator calls and the failure path is fatal.

### Recommended fix

Reserve wait-list capacity at admission, or replace the lists with fixed-capacity storage sized to the maximum live-thread count. If admission or reservation cannot succeed, return `ENOMEM` before changing the thread state. Keep list removal allocation-free. Add a test that exhausts the kernel heap before a ring-3 block and verifies an error return instead of the panic handler.

## Tests performed

The xpm package tool was compiled directly with the host Rust standard library because the repository's Cargo configuration requires an unavailable pinned sysroot dependency.

The following probes passed:

- Normal package creation.
- Dangling output symlink rejection.
- Hard-linked package input acceptance without redirecting output.
- Oversized manifest rejection at 65,537 bytes.
- Oversized package-file rejection at 64 MiB plus one byte.
- Symlinked store-component rejection during `store gc`.
- Preservation of an outside symlink target.
- 1,500 malformed bundle inputs handled without a signal crash.

## Verification limits

`make build` could not run because the sandbox's AArch64 GCC does not support `-m32`. The package sources list no `gcc-multilib` candidate. QEMU is also unavailable, so the documented boot, SMP, fault-containment, and ring-3 probes were not executed.

`cargo test --manifest-path tools/xpm/Cargo.toml --offline` stopped before compilation because the pinned Rust sysroot is missing `rustc-literal-escaper`. Direct `rustc` compilation of `tools/xpm/src/main.rs` succeeded and was used for the package probes.

The kernel finding is source-confirmed. A runtime out-of-memory injection was not possible in this sandbox.

## Reproduction reference

The relevant pattern is:

```rust
BLOCKED.lock().push(thread as usize);
state.waiters.push(current);
waiters.push(current);
```

Each call can allocate. Allocation failure reaches:

```rust
#[alloc_error_handler]
fn alloc_error(layout: Layout) -> ! {
    panic!("allocation failed: {layout:?}");
}
```
