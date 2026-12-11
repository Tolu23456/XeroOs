# ADR-0042: A Rust `no_std` userland toolchain

- **Status:** accepted
- **Date:** 2026-12-11

## Context

Every ring-3 program before this increment was hand-written assembly. M10 B1–B3
gave the kernel a static ELF64 loader, in-place exec, and explicit descriptor
inheritance; the next shell and the M9 filesystem server need to be written in a
language that can express more than a syscall sequence. They also need a single
place where the syscall ABI is declared, so a wrapper cannot silently disagree
with the kernel.

The build has one hard constraint: the kernel is built by cargo, and a build
script must not start a second cargo while the first holds the workspace lock.
The user environment also has no network at build time and no pre-installed
`x86_64-unknown-none` target: only the nightly toolchain, `rust-src`, and `gcc`
are guaranteed.

## Decision

### Build shape

The userland is a **separate cargo workspace** in `user/`, with two crates:
`libxero` (the runtime and syscall wrappers) and `rust_hello` (the demo
program). The root workspace still contains only the kernel.

```text
make build
  ├─ user/.cargo/config.toml        custom target + link flags
  ├─ cd user && cargo build         produces user/target/.../rust_hello
  ├─ objcopy --strip-debug          build/rust_hello.elf
  ├─ XERO_RUST_HELLO_ELF=<abs path> cargo build   (kernel)
  │    └─ kernel/build.rs copies the ELF to OUT_DIR
  └─ rustprobe.S .incbin's that copy
```

The Makefile builds the user workspace *before* it invokes the kernel's cargo.
`kernel/build.rs` receives the finished path in `XERO_RUST_HELLO_ELF` and only
copies it for `include_bytes!`; it never runs cargo or rustc. A direct
`cargo build` in the kernel after `make build` still works because the copy is
cached in `OUT_DIR`, and build.rs falls back to `build/rust_hello.elf` if the
environment variable is absent. A build from `cargo clean` plus `rm -rf build`
therefore works with only the pinned nightly, `rust-src`, `gcc`, and
`objcopy`; nothing is downloaded.

`-Zbuild-std=core` compiles `core` and the compiler intrinsics from the pinned
`rust-src`. That is a *build-std* toolchain, not the host core: the target is
`x86_64-xero-user.json`, so the resulting objects use the user target's layout
and code model. The cost is that the first build compiles `core`; later builds
reuse it in the user workspace's own target directory.

### Target and relocation model

`x86_64-xero-user.json` is an `x86_64-unknown-none` derivative with:

- `relocation-model: static` and both PIE flags false, so the image is
  `ET_EXEC`, not a position-independent object that needs a dynamic loader;
- `code-model: small`, because a program's code, data, and stack are all below
  `USER_TOP` and within 2 GiB of zero (the kernel keeps its own `kernel` code
  model for the higher half);
- `panic-strategy: abort` and `disable-redzone: true`, matching the kernel's
  freestanding assumptions;
- no `std` and no `alloc` in its metadata.

The link is still driven by `gcc` with `-nostdlib -static -no-pie
-Wl,-e,_start -Wl,-Ttext=0x400000`. GCC places a small read-only headers
`PT_LOAD` at `0x3ff000` and the text at `0x400000`, exactly as the existing
assembly user images do; `e_entry` and all code are based at `0x400000`. There
is no interpreter, no relocation table, and no TLS.

### `libxero` boundary

`libxero` is `#![no_std]` and contains only:

- one `syscall` primitive with `// SAFETY:` on the assembly boundary;
- typed wrappers for `exit`, `write`, `open`, `read`, `file_write`, `seek`,
  `create`, `unlink`, `close`, `spawn_elf`, `exec`, `spawn_fds`, `wait`,
  `namespace_create`, `bind`, `lookup`, `map`, and `unmap`;
- `_start`, the panic handler, and `memcpy`/`memmove`/`memset`/`memcmp`/`bcmp`
  glue for the bare-metal link;
- `print!`/`println!` formatted through `SYS_WRITE`.

A wrapper returns `Result<u64, i64>` (`Err` is the kernel's negative errno) or
`Result<usize, i64>` for byte counts. It never panics on an invalid handle, a
bad path, or a short read. Slices carry the buffer pointer, so no program
dereferences a raw user pointer outside the wrappers. `wait` is the one wrapper
that writes through a pointer; it owns the `u64` it passes.

`_start` is a two-instruction shim: it reads the first bootstrap handle (the
kernel puts `[rsp]` at the base of the inherited-handle array), aligns the stack
for the SysV call, and calls the program's `xero_main(u64)`. A plain
`SYS_SPAWN_ELF` child has a zeroed stack there and receives zero. There is no
hidden `argc`/`argv` ABI; a program that expects more handles agrees with its
spawner on the layout, as the assembly probes already do.

### Why no `std` and no `alloc`

A user program is a fixed static image. There is no dynamic loader, no writable
base image, and no demand paging for file-backed data. `std` would bring an OS
assumption (files, threads, a heap, unwinding) that this kernel does not
provide. `alloc` would need a global allocator and an out-of-memory policy
inside every program; a shell and a filesystem server can keep their working
state in fixed buffers or a granted `MemoryObject`, which is also the object
the kernel charges and revokes. The demo uses only stack buffers.

### What is still ambient

`SYS_WRITE` remains an ambient kernel-console debug path: it needs no
capability, and every ring-3 program can write to the serial console. It is
documented in `libxero::write` as such, not as a general output transport. Real
service output should go through a console capability; the kernel console is
only the pre-capability boot/debug channel.

Nothing else is ambient: `open` needs a directory handle, `read`/`seek`/`close`
need the file handle, `spawn_fds` needs `GRANT` on each inherited handle, and
the namespace and memory calls need their respective handles. There is still no
global filesystem root or process namespace.

### How the ELF is loaded

`rust_hello` is built and stripped, then `user/rustprobe.S` embeds it with
`.incbin`. The probe is a flat assembly loader, so the thing under test is the
real Rust binary, not a Rust loader:

1. `SYS_SPAWN_ELF` loads the embedded ELF with no inherited handles; the child
   must reach `e_entry` and exit 0.
2. `SYS_SPAWN_FDS` loads the same ELF with the probe's seeded read-only
   directory handle. The Rust program opens `hello`, reads 17 bytes, seeks to
   offset 6, reads the 11-byte tail, closes the description, prints
   `xero: rust userland ok`, and exits 0.

The kernel's existing M10 loader does the mapping: `PT_LOAD` segments at their
linked addresses with exact R/W/X rights, `.bss` zeroed, a two-page NX stack,
and no W^X segment. No kernel ABI changed for this increment.

## Proof

The probe runs in its own domain, id 19, named `rustprobe`. The monitor waits
for it and prints exactly:

```text
    rust   : ok (libxero, static ELF)
```

`make test` also requires the program's marker line. The existing `files`,
`elf`, `fds`, `exec`, and benchmark ordering is unchanged.

## Non-goals

- A dynamic loader, PIE, relocations, or `dlopen`.
- `std`, `alloc`, a heap, or unwinding.
- A general `argc`/`argv`/auxv entry ABI and a libc.
- A second kernel build system. The kernel is still built only by the existing
  cargo workspace; the user workspace is a separate product built by the same
  Makefile.

## Consequences

- A new Rust program only needs `libxero` and the same target; it does not need
  a new kernel syscall.
- The syscall numbers live in one Rust module, so the shell and filesystem
  server can share the ABI instead of re-encoding registers.
- The user workspace must be built before the kernel's build script runs. The
  Makefile enforces that order; a bare `cargo build` from an empty tree reports
  the missing `build/rust_hello.elf` instead of silently embedding a stale
  image.
- The embedded image is stripped of debug sections so it stays well below the
  kernel's 64 KiB image cap; the cargo build directory keeps the full debug
  info for inspection.
