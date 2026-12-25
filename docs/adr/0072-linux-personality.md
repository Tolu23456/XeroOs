# ADR-0072: the Linux syscall personality

- **Status:** implemented (M11a–M11f; the pinned static busybox runs standalone and through `xsh`)
- **Date:** 2026-12-25
- **Builds on:** ADR-0025, ADR-0039, ADR-0040, ADR-0041, ADR-0054, ADR-0055, ADR-0061, ADR-0063
- **Adds:** `PERSONALITY_LINUX` on `SYS_SPAWN_ELF` (40) and `SYS_EXEC` (41), `SYS_PERSONALITY` (43), and the Linux number space under the same `syscall` entry

## Context

xero's own ABI is a capability ABI: a handle names an object and a syscall
number only names an operation. A Linux program has no handles to name. It
expects `rax` to be a Linux number, `rdi`/`rsi`/`rdx`/`r10`/`r8`/`r9` to carry
Linux arguments, an fd to index a small per-process table where 0, 1, and 2 are
the console, and failure to arrive as `-errno`.

The alternative — a second trap gate, a second entry stub, a second set of
registers — doubles the attack surface of the one path every domain crosses.
The alternative to *that* is a compatibility library, which is not a syscall
personality at all: it would need the program rebuilt against it, and the
stated goal is running an unmodified static musl binary.

So the personality is a property of the *domain*, chosen when the domain is
created and inherited across `fork` and `exec`, and read before `rax` is
interpreted. That reading order is the whole security argument, and it is
stated again below because it is the only thing keeping two number spaces from
colliding.

## Decision

### 1. One trap, one dispatch, a flag read before the number

`SYS_SPAWN_ELF` and `SYS_EXEC` take personality flags in `r8`; bit 63 is
`PERSONALITY_LINUX`. Bit 63 is out of range for every flag these calls already
defined, and a fresh image starts with `r8` zero, so a program that only uses
`r8` as a scratch argument never sets it by accident. `SYS_PERSONALITY` (43)
reports the value and has no set operation: a program cannot choose its own
personality any more than it can choose its domain.

The syscall entry checks `frame.cs & 3 == 3` and the domain's personality, and
calls `linux::dispatch` instead of the native dispatch. Because the check
happens before `rax` is read as a number, the two spaces never overlap: a Linux
program cannot reach a native syscall by guessing its number, and a native
program cannot reach a Linux one. The personality is a `u8` on the domain so
the decision is a single atomic load on the hot path.

A Linux personality does not gain authority. It gains a different *spelling*
for the authority the domain already holds: the same `Cap` values, with the
same rights and the same revocation lineage, indexed by a small integer
instead of a 64-bit handle. Nothing in this ADR grants a capability.

### 2. Errors are translated, never leaked

xero numbers its errors from `-1` downward; Linux already uses `-1` for
`EPERM`, so the two ranges are incompatible. `linux::errno` maps each
kernel-internal code the personality can produce to its Linux value, and
`to_linux` negates the result for `rax`. A code the table does not know
becomes `EIO`, never a kernel-internal value: a Linux program must never see a
number whose meaning only xero defines. The `self_test` asserts the table and
the unknown-code fallback.

### 3. An unimplemented number is `-ENOSYS`, not a silent zero

The dispatch match ends in `ENOSYS`. This is deliberate and testable: a
program that probes for a facility gets a definite "no", and a bug that
forgets to add a handler fails loudly at the first call instead of succeeding
with a fabricated result. The M11 bar is a defined set of numbers; everything
else is `-ENOSYS` until a milestone adds it.

### 4. The descriptor table is a capability table with Linux-shaped names

`kernel/src/linux/fd.rs` holds one `Option<Fd>` per slot, bounded by
`MAX_FDS` (64) and allocated only for a Linux domain — a native domain never
pays for it. A slot holds the console, `/dev/null`, a `Cap` on an open file or
directory, or one end of a pipe. `root` is the directory an absolute path, or a
relative path through `AT_FDCWD`, resolves against; it is installed at spawn
and survives `exec`.

The bound is enforced in `find_free`, `install`, and `dup_to`, so `prlimit64`
lowering `RLIMIT_NOFILE` and a flood of `dup` calls hit the same ceiling. An
fd never outlives the authority it names: closing the last descriptor drops
the `Cap` and the revocation lineage with it.

Descriptors marked close-on-exec are drained after a successful `exec`, one at
a time outside the table lock, so the path matches `close` exactly.

### 5. The initial stack is the Linux contract, written page by page

`kernel/src/linux/start.rs` writes `argc`, `argv`, `envp`, and the auxiliary
vector at `rsp`, with the strings above them and a null terminator at the end
of each array. The initial `rsp` is 16-byte aligned, which is what `_start` in
musl and glibc assume before aligning for their own call. The block is written
through the direct map one stack page at a time because the stack's frames are
not physically contiguous.

The Linux personality gets sixteen stack pages (`LINUX_STACK_PAGES`) rather
than the native four: a static libc spends the stack on `stdio` buffers, the
`alloca` path in `vfork`/`exec`, and a signal frame on top of whatever the
program was doing. The layout keeps the heap growing up from the image and
anonymous mappings growing down from the stack, with `MMAP_TOP` one page below
the stack base, so neither can reach the other without exhausting the domain's
frames first.

Arguments and environment are bounded (`MAX_ARGS`, `MAX_ARG_BYTES`, `MAX_ENV`,
`MAX_ENV_BYTES`) so a hostile spawn cannot turn the stack writer into an
unbounded loop.

### 6. Signals speak the Linux shapes

`rt_sigaction` takes the 32-byte Linux `struct sigaction` with `SA_RESTORER`;
delivery runs at the return-to-user boundary, the handler observes the signal
in `rdi`, and `rt_sigreturn` resumes the interrupted context with registers
and mask intact. `SIG_IGN` drops a pending signal without entering anything.

`rt_sigprocmask` (14) takes an 8-byte set in `rdi`/`rsi`/`rdx` with the size
argument in `r10`, which must be exactly 8; `how` is `BLOCK`/`UNBLOCK`/
`SETMASK` and anything else is `EINVAL`. `SIGKILL` and `SIGSTOP` bits are
stripped from every mask, because no mask may hold them. The old mask is
written back *before* the new one applies, so a caller that reads `oldset` and
then faults sees a consistent value.

`SUPPORTED_MASK`, `ASYNC_MASK`, and `DELIVERABLE_MASK` were widened to include
`SIGINT`, `SIGQUIT`, and `SIGCHLD`, because a shell installs handlers for the
first two and must survive a child exiting under the third. `SIGCHLD`'s
default is to be dropped silently rather than routed through the terminating
default path.

### 7. The startup calls musl makes are answered honestly

| Call | Answer | Why |
|---|---|---|
| `getuid`/`getgid`/`geteuid`/`getegid` | `0` | one user, no namespaces; there is no other id to report |
| `getppid` | the parent's pid, `0` when it is gone | the parent reference is weak; this kernel does not reparent to an init it does not have |
| `set_tid_address` | the tid, stores nothing | there is no thread-group wakeup to schedule; returning the tid is what a libc reads as "yes" |
| `set_robust_list` | `0` | accepted and ignored; robust lists are futex-based and there are no futexes |
| `rseq` | `-ENOSYS` | musl reads one specific error as "no restartable sequences available" and continues |
| `prlimit64` | `RLIMIT_NOFILE` real, the rest `RLIM_INFINITY` | the descriptor ceiling is enforced through `Table::set_nofile` (clamped to `MAX_FDS`); the others are reported as unbounded rather than faked as enforced |
| `getrandom` | timer-and-address bytes | there is no entropy pool yet; the bytes come from the same derivation `AT_RANDOM` uses, bounded to 1 MiB, with `GRND_NONBLOCK` never reporting `EAGAIN` |

Each of these is a deliberate choice between lying and reporting a bound that
does not exist. Reporting `RLIM_INFINITY` for an unenforced limit is the
honest direction: a program that sizes a buffer from it gets a number the
kernel does not contradict, and no claim of enforcement is made.

### 8. `mprotect` rewrites permissions in place, with W^X intact

`mprotect(addr, len, prot)` requires a page-aligned, non-empty range and
recognized `PROT_*` bits, else `EINVAL`; `PROT_WRITE` with `PROT_EXEC` is
`EACCES`, exactly as `mmap` refuses it; a range larger than `MAX_MAP_PAGES` is
`ENOMEM`.

`paging::protect_pages_in` walks to each leaf slot under one paging-lock
acquisition, verifies **every** page is present before writing any of them,
then rewrites the permission bits of each leaf and issues `invlpg`. A hole in
the middle of a run is refused as a whole rather than partly changed, because
a program that asked for one permission across a run must never silently get
two. The rewrite keeps the frame address, the accessed and dirty bits, and the
cache type: a caller names permissions, not a replacement page. The KPTI root
shares every table below the PML4 with the domain root, so one write is
visible to both, exactly as it is for `map_page_in`.

`Domain::protect_region` then records the new flags for regions and mappings
the range covers **completely**, and issues `smp::tlb_shootdown` *outside*
the paging lock, retried, because a remote CPU waiting for the global paging
lock while holding the shootdown gate would time out. A run only partly
covered keeps its record: regions are whole runs of frames and `brk`/`munmap`
match on an exact `(virt, pages)` pair, so splitting one would break the
matching that releases it. The page tables are already right for every page in
the range; what the partial case loses is that a later `fork` re-installs the
uncovered pages of that run with the run's original flags.

One permission cannot be taken away on this hardware: there is no read-disable
bit below supervisor level. `PROT_NONE` therefore degrades to read-only plus
no-execute, which is the same thing this kernel's `mmap(PROT_NONE)` already
yields. A program using `PROT_NONE` as a guard still faults on a write to it.

### 9. `/dev/null` and `/dev/tty` are matched before resolution

There is no `dev` directory in the root to resolve through — a device would
have to name a descriptor object rather than an inode — so `device()` matches
the two exact absolute paths in `open_path`, `access`, and `stat` *after* the
root capability is asked and *before* ordinary resolution. Everything else
under `/dev` falls through and reports `ENOENT`. A domain with no filesystem
authority therefore finds no devices either: the capability is asked first.

`/dev/null` is `FdObject::Null`. A read reports end of file without touching
the caller's buffer (which is what Linux does, and what makes a program that
reads-then-checks-`errno` safe); a write validates the range and discards the
bytes; `lseek` returns the offset it was given because the position never
moves; `fstat` reports a character device. Access-mode violations are `EBADF`
like any other descriptor. `/dev/tty` maps to the existing console object.

### 10. `pread64` reads at an offset without moving the position

The offset arrives in `r10` (the fourth syscall argument) and must be
non-negative, else `EINVAL`. On a file it calls `read_at`, which handles both
the in-kernel tmpfs and the server-proxy backend without disturbing the open
description's cursor — so a positional read and a sequential read of the same
descriptor do not interfere, which is the entire point of the call. On a
directory it is `EISDIR`, on a pipe `ESPIPE`, and on the console or `/dev/null`
end of file.

### 11. `access` predicts the open, not the uid

`access(pathname, mode)` takes the path in `rdi` and the mode in `rsi`, with no
descriptor of its own; the lookup starts at `AT_FDCWD`. Only `F_OK`/`R_OK`/
`W_OK`/`X_OK` are accepted, else `EINVAL`. `W_OK` consults the node's own
writability bit — the same test the open makes — and `R_OK`/`X_OK` are
satisfied by a path that resolves, because this filesystem keeps no read or
execute bit. Being permissive in the direction the filesystem cannot contradict
is safe: a check cannot grant anything the open it predicts would not grant.

### 12. `readv`/`writev` gather and scatter across the same descriptors

`writev` and `readv` copy at most 1024 sixteen-byte `struct iovec` records out
of user memory first, validate the record array as one readable range, and
then apply the same per-descriptor operations `write` and `read` use to each
non-empty segment in order. A short transfer ends the call, and an error after
the first byte moved returns the count already transferred rather than
discarding it, matching Linux's partial-result rule. The vectors are needed by
the runtime, not optional polish: musl stdio flushes buffered output with
`writev(2)`, so without it busybox `ls` printed nothing while still exiting 0.

### 13. The pinned busybox is seeded behind three redirector ELFs

The Linux probe's root carries one fixed copy of the pinned static busybox at
`/bin/busybox` and three small redirector images at `/bin/xh`, `/bin/ls`, and
`/bin/cat`. Symlinks are outside this milestone, so the names are ELF
redirectors in front of the shared copy. The `/bin/xh` redirector
(`user/xhstub.S`) replaces `argv[0]` with `"sh"` before exec'ing
`/bin/busybox`, so xero's name for the shell still reaches busybox's `sh`
applet even though the pinned applet table knows only `sh`/`ash`. The `ls` and
`cat` redirectors (`user/bbstub.S`) re-exec it with `argv` and `envp` untouched,
because busybox dispatches on `basename(argv[0])` and those names match the
applets directly. All three exit 127 if the re-exec fails. Seeded files and
directories are charged to a separate boot-seed quota (`MAX_SEED_FS_BYTES` =
256 KiB) with its own ceiling, while ring-3 creations stay on the job's 64 KiB
share, and `MAX_TMPFS_BYTES` rises to 512 KiB to hold the seeds plus user
headroom. The image cap `MAX_IMAGE_BYTES` rises to 192 KiB because the whole
pinned busybox (165,664 bytes) is copied into the loader buffer at `execve`;
the mapped-page ceiling (`MAX_IMAGE_PAGES` = 64 pages) is unchanged and
busybox maps 43 pages.

### 14. `SYS_SPAWN_ELF` can install a caller-held directory as the Linux root

Bit 62 of the `SYS_SPAWN_ELF` flag word is `PERSONALITY_LINUX_ROOT`. It is
valid only together with `PERSONALITY_LINUX` (bit 63); without the personality
it is rejected with `EINVAL` rather than ignored. When set, `r9` is a handle
the caller already holds with `LOOKUP`, and the object it names must be a
directory capability. The kernel resolves that handle before copying the image,
and installs a clone of the same capability as the child's Linux root, so
absolute paths in the new process resolve inside that subtree and nowhere else.
No ambient root is created and the caller's authority is not widened: the
child receives exactly the directory subtree the caller could already name.
When bit 62 is clear, `r9` is ignored as before; `SYS_EXEC` masks bit 62 off
before decoding `r8`, because an existing Linux process keeps the root it was
spawned with and only bit 63 selects the personality.

`user/xsh` exposes this as its `linux <file> [args...]` built-in. Its shared
`run` loader maps a fixed 192 KiB / 48-page image buffer, reads up to the
kernel's `MAX_IMAGE_BYTES` ceiling, probes one byte past a full buffer so an
over-sized file is refused instead of truncated, and releases the mapping and
job on every failure path. Native `run` keeps its original semantics and
spawns with the shell directory handle; `linux` uses
`libxero::spawn_elf_linux_args` (bit 63 plus bit 62 and the shell directory
handle in `r9`). The shell therefore runs the seeded `/bin/xh` redirector and
the pinned busybox with only the shell's own subtree as root. The shell probe's
seeded tree adds `bin/busybox`, `bin/xh`, `bin/ls`, `bin/cat`, `bb.sh`, and
`busybox.txt`; its script runs `linux bin/xh bb.sh`, which prints
`xero: shell busybox ok` and `xero: shell busybox cat ok` through busybox's
`sh` and `cat` applets.

### 15. Audit hardening in the Linux boundary

The security audit found no verified ring-3 escape, but closed every
overflow and validation gap it reached from the Linux ABI:

- **Memory:** `mmap` rejects a length above the 16,384-page cap before rounding
  so `len + 0xFFF` cannot wrap, and checks fixed-address spans with
  `checked_add`; `MAP_FIXED_NOREPLACE` is honored and returns `EEXIST` on an
  occupied range instead of replacing it. `munmap` and `mprotect` bound their
  lengths and checked address spans before walking, `brk` checks both rounding
  and its window, and `Domain::protect_region` checks its page span.
- **ELF:** `parse` rejects any segment whose page range starts below
  `MMAP_FLOOR`, ends above `USER_TOP`, or overlaps the 16-page Linux stack
  region, before a child or exec detach can touch the address space.
- **Execution and signals:** `exec` clears every general-purpose register in
  the replacement frame, not only `rip`/`rsp`; the probe moves its pipe write
  end to fixed fd 9 across `execve` and checks old registers are zero. The
  action's `sa_mask` is stored alongside the handler (with `SIGKILL` and
  `SIGSTOP` stripped), applied while the handler runs, returned by
  `rt_sigaction` readback, copied by `fork`, and cleared with the action.
  `arch_prctl(ARCH_SET_FS)` returns `EPERM` for a base at or above `USER_TOP`
  or one that is not mapped in the calling domain, while still accepting an
  in-page TLS offset.
- **Metadata and ABI:** `st_ino` is a stable monotonic node identity (monotonic
  high block plus node counter) or a proxy-tagged authority identity, never a
  kernel heap pointer; console, null, and pipe ends have fixed synthetic inode
  values 1, 3, 5, and 6. Defined-but-undispatched Linux numbers are annotated in
  `abi` as returning `ENOSYS`, and a pipe write that transfers a partial count
  documents that Linux-shaped partial result rather than dropping it silently.
- **Build pin:** `kernel/build.rs` verifies the embedded busybox is exactly
  165,664 bytes with the pinned SHA-256 before copying it into the kernel
  image, so an environment override or stale path cannot substitute another
  binary. Pinning the host compiler and source hashes inside
  `tools/busybox/build.sh` remains the kilo-owned supply-chain follow-up.

## Verification

`user/linuxprobe.S` is a static assembly ELF spawned by a native supervisor
with `PERSONALITY_LINUX`, so the personality is proved to be a property of the
child's domain rather than of the kernel's boot path. It is written in
assembly on purpose: a libc would hide the two things being proved.

Stages 1–38 (fail codes 1–47) cover the Linux initial stack and auxv, the
number space, `brk`/`mmap`/`munmap` with W^X refusal and overflow probes, the
descriptor table and filesystem syscalls, pipes, `fork`/`clone`/`execve`/
`wait4`/`kill`, and `arch_prctl`/`rt_sigaction`/`rt_sigreturn` including the
stored `sa_mask` readback, `SIGKILL`/`SIGSTOP` stripping, and zeroed registers
after `execve`.

Stages 39–42 (fail codes 48–63) cover this ADR's additions:

- **39** — every id returns `0`, `getppid` returns a pid rather than `-ENOSYS`,
  `set_tid_address` returns a positive tid, `set_robust_list` returns `0`,
  `rseq` returns `-ENOSYS`, `prlimit64` reads the ceiling, lowers it, reads the
  lowered value back, and restores it, and `getrandom` fills a buffer.
- **40** — `access` finds `/dev/null` and `/dev/tty` and misses a path that is
  not there with `ENOENT`; a write to `/dev/null` accepts every byte and a read
  reports end of file; `pread64` reads `"567"` at offset 5, leaves the
  sequential position where the write ended, and still sees the whole file at
  offset 0. The file is unlinked afterwards.
- **41** — `mprotect` makes a writable page read-only with its contents
  intact and writable again; `PROT_WRITE|PROT_EXEC` is `EACCES`; an unaligned
  start is `EINVAL`; a range with a hole is `ENOMEM`; an overflowing length is
  refused; and `MAP_FIXED_NOREPLACE` on an occupied page is `EEXIST`.
- **42** — `rt_sigprocmask` returns the old mask, a `SIG_SETMASK` asking for
  `SIGKILL|SIGSTOP|SIGUSR1` keeps only `SIGUSR1`, a `kill` while that signal
  is blocked leaves the handler unentered, and unblocking delivers it at the
  return-to-user boundary of the call that unblocked it.

Stages 43–47 (fail codes 64–79) run the pinned static busybox:

- **43** — `xh -c 'cat /base/docs/readme'` through the redirectors, compared
  byte for byte over a pipe.
- **44** — first a raw musl-shaped `open`/`getdents64(…, 2048)` on `/bin`
  checking the six-record size, then `xh -c 'ls /bin'` over a pipe compared
  byte for byte; this also exercises musl stdio's `writev` flush.
- **45** — `xh -c 'ls /bin | cat'`, a shell-built pipeline, with the same
  expected bytes.
- **46** — `xh -c 'ls /bin'` with stdout left on the console, so the listing
  appears in the boot log.
- **47** — direct `writev`/`readv` roundtrip over a pipe: two segments written
  and scattered back into two buffers.

The monitor prints `linux-abi: misc ok (ids, prlimit, getrandom, dev/null,
pread64, mprotect, sigprocmask)` when stages 39–42 pass and `linux-abi:
busybox ok (xh -c, ls, cat, pipes, console)` when stages 43–47 pass, and
`make test` requires both markers on every boot. The kernel self-test asserts
the errno table, the unknown-code fallback, and the personality encoding.

## Limits

- No `clone3`, `epoll`, `futex`, `io_uring`, `signalfd`, `mount`, `/proc`, or
  symlinks. An unimplemented number is `-ENOSYS`.
- No stopped state, so `SIGSTOP` cannot be delivered and no mask may hold it.
- No reparenting to init: a dead parent leaves `getppid` reporting `0`.
- No process groups: `wait4` with `pid <= 0` means "any child" and cannot
  select a group; this is the documented reason pid 0 and negative pids
  collapse.
- No entropy pool: `getrandom` bytes are deterministic per boot within the
  derivation, and are not a secret from anything running on the machine.
- `PROT_NONE` cannot revoke read. `RLIMIT_*` other than `RLIMIT_NOFILE` are
  reported unbounded and unenforced.
- A partially covered `mprotect` does not update the recorded flags of a run
  it only partly covers, so a later `fork` re-installs the uncovered pages of
  that run with the run's original flags.
- The image is capped at `MAX_IMAGE_BYTES` (192 KiB). The pinned busybox is
  165,664 bytes and is copied whole at `execve`; the 64-page mapped ceiling
  (`MAX_IMAGE_PAGES`) is unchanged and busybox maps 43 pages. Seeded files are
  charged to a separate `MAX_SEED_FS_BYTES` (256 KiB) quota and tmpfs is capped
  at `MAX_TMPFS_BYTES` (512 KiB).
