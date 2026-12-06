# ADR-0013: Validated user pointers and the first init

- **Status:** accepted
- **Date:** 2026-12-06

## Context

SMAP is now on, so a direct dereference of a user pointer from ring 0 is a
fault, not a silent read. The kernel needs one path that proves a range belongs
to the calling domain before touching it. At the same time the ring-3 tests are
still hand-built byte arrays; M4 should run a real user image through the
syscall surface.

## Decision

- **One validator.** `user::validate_in` checks a range against a domain:
  non-zero length, `ptr >= 0x1000`, `ptr + len` does not wrap, the end is at or
  below `USER_TOP = 0x0000_8000_0000_0000`, and every page in the range is
  present with the `USER` bit in that domain's full root. A write also requires
  `WRITABLE`. `validate` applies the same check to the calling thread's domain.
- **One copy path.** `copy_from_user` validates first, then disables
  interrupts, raises `AC` with `STAC` when SMAP is active, copies into a kernel
  buffer, clears `AC` with `CLAC`, and restores the saved flags. Interrupts are
  off only for the copy, so a timer tick cannot inherit `AC`.
- **No AC leak from user mode.** The ISR stub clears the AC bit on every ring-3
  entry before it switches CR3. The saved interrupt frame still carries the
  user's RFLAGS, so `iretq` restores the user's own AC state.
- **`SYS_WRITE`.** `rax = 2`, `rdi = user pointer`, `rsi = length`. The handler
  copies at most 256 bytes into a kernel stack buffer and writes it to the
  console; larger requests fail with `EINVAL`. A faulting or non-user range
  returns `EFAULT` (`u64::MAX`).
- **A real image.** `user/init.S` is assembled and linked at `0x400000` by
  `kernel/build.rs`, flattened with `objcopy`, and embedded with
  `include_bytes!`. The loader maps the image pages read-only and a two-page NX
  stack, copies the image through the direct map, and enters ring 3 at
  `0x400000`.
- **What init proves.** It writes `xero: hello from ring 3`, then calls
  `SYS_WRITE` with a kernel pointer and with an unmapped user pointer and
  checks that both return `-1`. Only then does it print
  `xero: user-pointer checks passed`, ping, and exit. The monitor reports
  `init: ok` when the exit arrives, so the whole path is a runtime test, not
  just a unit test.
- **Deterministic checks.** `user::self_test` maps a page in a temporary
  domain and proves the validator accepts a mapped read/write range and rejects
  an unmapped page, a range that crosses into one, the null page, a kernel
  address, and a wrapping range.

## Consequences

- `SYS_WRITE` is console-only and capped at 256 bytes. File descriptors,
  chunked copies, and a real output object come with the filesystem/services
  milestones.
- Validation assumes a domain is single-threaded for the duration of the
  syscall. Multi-threaded domains will need a lock or a stable mapping
  guarantee across the copy.
- The init image is a fixed-address flat binary, not an ELF. The ELF loader and
  a user-space runtime arrive with the programs milestone.
- A user can still set AC, but it is cleared on entry and restored only on
  return, so kernel code never runs with user-granted SMAP access.
- `STAC`/`CLAC` are only executed when CR4.SMAP is set, so the kernel still
  runs on CPUs without SMAP.
