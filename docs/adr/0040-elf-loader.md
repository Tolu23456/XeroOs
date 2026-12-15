# ADR-0040: A static ELF64 loader

- **Status:** accepted
- **Date:** 2026-12-11

## Context

`SYS_SPAWN` loads a flat image: the bytes are copied to `0x400000` and the
child starts there. That is enough for the assembly probes, but M10's first real
program has to be a static executable with its own segment layout, entry point,
and zero-filled data. A loader is also where the kernel has to decide which
executables it is willing to run. If that decision lives in user space, a
service can bypass it; the refusal has to be a kernel property.

The first step is deliberately narrow: a static, non-PIE executable. Dynamic
linking, relocation, and program arguments are later increments with their own
ABIs, and adding them now would enlarge the trusted parser before anything needs
them.

## Decision

- **A new syscall, not a change to `SYS_SPAWN`.** `SYS_SPAWN_ELF` is 40. `rdi`
  is the user image pointer, `rsi` the byte length, and `rdx` a job handle. Zero
  means the caller's own job, matching `SYS_SPAWN`; a nonzero handle requires
  `Rights::SPAWN` on the job. It returns a process handle carrying the same
  rights as `SYS_SPAWN`, so `SYS_WAIT` and supervision work unchanged.
- **Validate and copy before parsing.** The handler rejects an empty or
  oversized request with `EINVAL`, copies the range with
  `user::copy_from_user` into a bounded kernel buffer, and parses only that
  copy. No raw user pointer reaches the parser, and a concurrent unmap cannot
  change the bytes under it.
- **Accept exactly one shape.** ELF64, little-endian, System V ABI, `ET_EXEC`,
  `EM_X86_64`, version 1, a 64-byte header, 56-byte program headers, and
  1–16 headers. A `PT_LOAD` segment must be readable (`PF_R`). File ranges must
  lie inside the image, `p_filesz <= p_memsz`, `p_align` must be zero or a
  power of two with `p_vaddr` and `p_offset` congruent, and each virtual page
  range must be inside the user half and disjoint from every other segment.
  Anything else is `EINVAL`.
- **W^X is a loader rule.** A segment with `PF_W | PF_X` is refused with
  `EACCES`, before any frame is allocated. The loader maps a segment with
  exactly its declared rights: `READ` is implicit in the present bit, `WRITE`
  comes from `PF_W`, and `EXEC` comes from `PF_X` (every other segment is
  mapped `NX`). It never adds a right the header did not request, so an image
  that was read-only or non-executable in the file is not mapped writable.
- **Bounded work.** The file is capped at 64 KiB (`MAX_IMAGE_BYTES`, shared
  with `SYS_SPAWN`; raised to 96 KiB by ADR-0067 while keeping the same
  64-page mapped cap), at most 64 pages may be mapped including `.bss`, and at
  most 8 `PT_LOAD` segments are accepted. `p_filesz` bytes are copied to the
  segment's frames and the `p_memsz - p_filesz` tail is explicitly zeroed
  through the direct map.
- **The entry point is part of the ABI.** `e_entry` must lie inside an
  executable segment. The loader maps a two-page, non-executable stack just
  below `USER_TOP`, passes `e_entry` to the child thread, and the child enters
  ring 3 with the stack top in `rsp`.
- **Same lifecycle as `SYS_SPAWN`.** The child domain is created with
  `Domain::with_job` and charged to the selected job; a killed job returns
  `EKILLED`. The kernel installs a `Process` handle in the caller before the
  thread is enqueued, so a full handle table returns `ENOMEM` and never leaves
  an unwaitable child. A mapping failure closes the handle and returns
  `ENOMEM`.
- **Proof from ring 3.** The `elfprobe` probe embeds a real linked ELF64
  payload (built by `kernel/build.rs`), spawns it, waits for status 0, and
  closes it. The payload checks a word in its `.bss` and exits nonzero if it is
  not zero, writes through `SYS_WRITE`, and exits 0. The probe then feeds a
  truncated header and a garbage header and requires `EINVAL`, and feeds the
  same real image with its executable `PT_LOAD` marked writable and requires
  `EACCES`. That refusal proves the loader rejects a W^X image before mapping
  it; it does not by itself exercise runtime PTE write protection. The monitor
  reports `elf    : ok (entry, w^x, bad header)`.

## Smallest useful ABI

An image is a file whose header names an entry point and whose `PT_LOAD`
segments name page-congruent virtual ranges with `PF_R`, optional `PF_W`, and
optional `PF_X`. The kernel maps and zero-fills those ranges and jumps to
`e_entry`. No interpreter, no relocations, no dynamic symbol table, and no
auxiliary vector are consulted. This is enough to run position-dependent
assembly or C binaries linked at `0x400000`, which is the first target.

## Non-goals (for now)

- `PT_INTERP` and `ld.so`; dynamic linking is a later POSIX-layer milestone.
- PIE and `ET_DYN`; relocations are not applied.
- `PT_GNU_STACK`; the loader always provides a non-executable stack.
- `PT_DYNAMIC`, symbol resolution, and shared objects.
- Program arguments, environment, and an auxiliary vector.
- Demand paging or file-backed mappings; each segment is copied into fresh
  frames.
- Architectures other than x86_64.

## Consequences

- A malformed or hostile executable fails in the kernel with a distinct code
  rather than reaching ring 3. `EACCES` specifically means the image violated
  W^X; `EINVAL` means the file is not a supported static ELF64.
- The image is copied, not mapped from a file, so a parent cannot rewrite a
  child's code after the spawn. The cost is one copy per segment.
- Segment page ranges must not overlap even when their rights agree. A linker
  that packs two differently privileged sections into one page is refused
  rather than silently given the union of their rights.
- A future dynamic loader can reuse the parser and add `PT_INTERP` handling
  without changing `SYS_SPAWN_ELF`'s job and process semantics.
