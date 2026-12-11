# ADR-0045: Arguments in the bootstrap ABI

- **Status:** accepted
- **Date:** 2026-12-11

## Context

M10 B4 gave xero a Rust userland and a fixed handle array at the top of every
ELF child's stack. There was still no way to pass a string to a program and no
`SYS_FORK`, so a shell could only choose behavior from code that was compiled
in. The next M9 step, a filesystem server, also needs to receive a mount or
proxy identity at startup instead of guessing it.

The syscall ABI is fixed: numbers 0–30 and 40–42 exist, and a handoff must not
invent another. So the argument channel had to extend the existing spawn
calls, not add one.

Two properties matter more than convenience:

1. **No ambient authority.** Arguments are data, not handles. A program that
   gets `argv` still cannot open anything it did not receive a capability for.
2. **Validation before creation.** A caller must not be able to change or
   unmap an argument after the kernel has checked it, and a malformed argument
   block must fail the spawn before a child exists.

## Decision

### Bootstrap v2

Every ELF child gets the same fixed area at `STACK_TOP - 2048`, and `rsp`
points at its first word. The layout is:

```text
offset 0   magic       "xeroboot" little-endian
offset 8   argc        number of arguments
offset 16  argv        user virtual address of the pointer array
offset 24  envp        zero; no environment ABI yet
offset 32  handles     inherited handle count
offset 40  handle[0]
...
           argv[argc]  (NUL terminator)
           argv[argc-1] ... argv[0]   pointers into the strings
           strings, each NUL-terminated
```

The area is the upper 2 KiB of the top stack page, so it needs no extra
mapping. The kernel refuses a spawn whose handles or arguments would not fit
(`ENOMEM`) and never truncates. `argc` and the handle count are bounded by
`MAX_ARGS` (8), `MAX_ARG_BYTES` (128) and the domain's handle table (64).

`envp` is present and zero so adding an environment later does not move any
other field or change the magic.

### Passing the arguments

The existing spawn calls already use every argument register they need for the
image, the job, and the handle list. Each gains one pointer to a user argument
block:

| Syscall | Number | Block pointer |
|---|---|---|
| `SYS_SPAWN_ELF` | 40 | `r10` |
| `SYS_EXEC` | 41 | `rdx` |
| `SYS_SPAWN_FDS` | 42 | `r9` |

A block is:

```text
count: u64
count × (pointer: u64, length: u64)
```

The kernel copies every string into kernel memory before it creates or
detaches anything. It rejects a length above `MAX_ARG_BYTES`, a pointer that is
not readable, and any string containing NUL, because the bootstrap strings are
NUL-terminated. An absent block is the null pointer; the caller's register must
be zero. This is an explicit ABI, not a sentinel: a probe that leaves a register
uninitialized now fails the spawn with `EFAULT`, which is why the existing
assembly probes were updated to zero the register.

`SYS_EXEC` keeps its rollback: the argument block is validated before the old
image is detached, and a rejected exec leaves the caller running with its old
`argv`.

### Library shape

`libxero` exposes the layout as `BootInfo`, built from the incoming `rsp`:

- `valid()` checks the magic;
- `argc()`, `arg(n)`, and `args()` read `argv`;
- `handle(n)`, `handles()`, and `handle_count()` read the inherited authority;
- `env()` is an empty iterator until an environment exists.

`ArgBlock` builds the `(pointer, length)` array on the caller's stack, and
`spawn_elf_args`, `spawn_fds_args`, and `exec_args` take `&[&[u8]]`. The
existing `spawn_elf`, `spawn_fds`, and `exec` are the same calls with an empty
argument list, so no program needs two entry points.

A program's signature is now `xero_main(&BootInfo) -> i32`. Reading the first
handle is `boot.handle(0)`.

### The first shell

`user/xsh` is a small script shell (`xsh` is the xero shell, not the BSD
remote shell). There is no ring-3 console input yet, so it
runs a script file named by `argv` instead of reading typed commands. Built-ins
are `echo`, `cat`, and `run`:

- `run <file> [args...]` reads a static ELF into a granted `MemoryObject` of
  16 pages, spawns it with the shell's directory handle and the requested
  `argv`, waits, and reports the status.
- File I/O is split into 1 KiB chunks because the kernel refuses a single read
  larger than `MAX_FILE_IO` (1024). The script buffer and the mapped image are
  both fixed bounds.

The flat `shellprobe` in domain 20 passes `["xsh", "script", "boot.sh"]`
through `SYS_SPAWN_FDS`, so both the handle and the argument list cross the
same bootstrap area. `user/xsh_child` prints `argc` and every argument on one
`SYS_WRITE`, which proves the child received the list and not just its name.

This is a shell, not a job-control or login facility: no environment, no pipes,
no redirection, no interactive prompt, and no ambient filesystem root. Every
command path starts from the directory capability the probe seeded.

## Proof

`make test` requires, on both KVM and TCG:

```text
xero: shell argv ok
xsh-child: argc=3 argv: child alpha beta
xero: shell ok
    shell  : ok (argv, exec child)
```

The first line is the script's `echo`; the second is the spawned child reading
its `argv` from the bootstrap; the third is the shell waiting on status 0. The
existing `rust`, `elf`, `fds`, and `exec` evidence is unchanged, which shows the
new bootstrap is shared by every ELF path rather than only the shell.

## Non-goals

- `SYS_FORK`, a process table, or implicit authority duplication.
- An environment (`envp` contents), `auxv`, a dynamic loader, or a libc.
- String quoting, escapes, globbing, pipes, redirection, or job control.
- Ring-3 console input.
- Changing the syscall numbers.

## Consequences

- A caller must zero the argument register when it has no arguments; an
  uninitialized register is an `EFAULT`, not silently "no arguments".
- The bootstrap area grew from 512 bytes of handles to 2 KiB, still inside the
  existing top stack page, so no mapping or charge changed.
- Arguments are copied twice (user to kernel, kernel to the child's stack), but
  both copies are bounded and happen before the child can run.
- The shell's `run` needs a mapped image buffer, so it consumes a memory object
  and 16 pages; the child remains a separate domain with its own budget.
