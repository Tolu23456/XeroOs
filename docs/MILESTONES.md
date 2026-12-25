# Milestones

Each milestone is independently bootable and testable. No milestone is a
promise; it is an artifact.

| # | Milestone | Done when |
|---|-----------|-----------|
| M0 | Boot to Rust | Long mode reached, serial prints, `make test` passes |
| M1 | Memory | Frame allocator, paging API, kernel heap, boot self-tests pass |
| M2 | Interrupts | IDT, exception dispatch, LAPIC, one-shot timer, self-tests pass |
| M3 | Threads & SMP | Context switch, per-CPU run queues, second vCPU online, benchmarks |
| M4 | Domains | Per-domain page tables, syscall entry, address-space switching |
| M5 | Capabilities & IPC | Handle tables, rights, endpoints, fastpath send/receive |
| M6 | Zero-copy | Memory objects, shared channels, handle transfer |
| M7 | Family | `init`, namespace, supervisor, first service, crash-and-restart demo |
| M8 | Devices | IRQ routing, virtio console and block as user-space drivers |
| M9 | Files | RPC protocol, VFS server, tmpfs, file handles |
| M10 | Programs | POSIX layer, ELF loader, first real static binary |
| M11 | Linux | Linux syscall personality, run busybox |
| M12 | Network | virtio-net driver, TCP/IP server, sockets |

**Status:** M0–M11 are complete. M11's Linux syscall personality runs the
pinned static musl busybox from ring 3 — `xh -c`, `ls`, `cat`, piping,
fork/exec/wait, and console stdio — proved by `user/linuxprobe.S` (the image
cap is 192 KiB for the 165,664-byte busybox). `xsh` also runs Linux ELFs such
as `/bin/xh` through `SYS_SPAWN_ELF`'s `PERSONALITY_LINUX_ROOT` flag, and the
host `xpm` packer/store preserves executable static ELF records and round-trips
the pinned busybox. Memory objects map zero-copy
into several domains, capability handles transfer over endpoints, blocked IPC has
deadlines, and a user-space ring over a shared page carries bulk records with
only a small notification through the kernel. A kernel `Channel` object and
page-fault demand mapping are deferred until a service needs them.

M10 implemented the POSIX file surface in `libxero::posix`, the ELF loader,
and the first real static binaries. `libxero::posix::Fs` provides an
allocation-free descriptor table and path resolution inside a root capability,
supporting `open`, `read`, `write`, `lseek`, `fstat`, `fsync`, `readdir`,
`mkdir`, `rmdir`, `unlink`, `rename`, and `stat`. Stdio descriptors 1 and 2
map to the ambient kernel console. The ring-3 `posix` probe proves the
descriptor table, path resolution, metadata, and directory iteration over a
writable tmpfs subtree. M10 also added `SYS_MMAP` 39 for private file
mappings across both backends, and an extended `SYS_SPAWN_IN` form that gives
flat children arguments and inherited handles.
See [ADR-0040](adr/0040-elf-loader.md), [ADR-0041](adr/0041-exec-and-fd-inheritance.md),
[ADR-0062](adr/0062-private-file-mapping-and-flat-spawn.md), and
[ADR-0063](adr/0063-server-read-at-and-posix-layer.md).

M9 built the kernel half first: the kernel has open file descriptions and a
bounded tmpfs addressed through directory capabilities. `SYS_OPEN`, `SYS_READ`,
`SYS_FILE_WRITE`, `SYS_SEEK`, and `SYS_CREATE` work on relative paths inside a
granted subtree, `..` is refused rather than clamped, and a read-only file or a
read-only handle cannot be written. File bytes are charged to the mount-wide
ceiling and to the job that created the node, with a 64 KiB per-job share, so a
shared writable subtree cannot let one workload starve every sibling. The
ring-3 `files` probe proves open, read,
EOF, seek, short read, create, `EEXIST`, `ENOENT`, containment, the read-only
rules, and `EBADF` after close, while a sibling subtree is unnameable. A
per-domain namespace then binds the subtree under a name and resolves a fresh
handle, so the mount view is names-to-capabilities; unlinking a file leaves an
open description readable, and removing a non-empty directory is refused.

The filesystem now runs as a ring-3 server, so M9 is complete. `SYS_FS_MOUNT`
35 and `SYS_FS_ATTACH` 36 publish live mounts over one-way request and reply
rings; a boot-installed `FsManager` held only by `init` carries the distinct
`MOUNT` right, and setup validates the operation, manager identity, timeout
bounds, restart root, live server process, and bootstrap endpoint while attach
validates the handle, `LOOKUP`, the trusted backend tag, and the timeout. A
per-mount epoch makes a restarted server stale with `ESTALE`, and the proxy
authority chain revokes a mount subtree without touching siblings. The kernel
proxy dispatches `SYS_OPEN` through `SYS_SYNC` to the server when a `Dir` carries
the proxy tag; the tmpfs stays the default backend for handles that do not.
Mount setup uses a kernel-internal attenuated transfer that strips `GRANT`, so
one client cannot hand another the right to re-grant a mount. The supervisor
proves mount, attach, read/write, multi-attach, restart, stale epoch,
revocation, concurrent attach, forged widening refusal, and in-flight close from
ring 3.

Phase C fills in the metadata operations: `SYS_RENAME` 31, `SYS_STAT` 32,
`SYS_ENUMERATE` 33, and `SYS_SYNC` 34 work on both backends. Rename proves both
parents share a mount, replaces a destination file under both directory locks,
and refuses directories and cross-mount moves with `EXDEV`; stat returns a fixed
32-byte record; enumerate returns 48-byte records from a caller-held cursor; and
sync reports committed sequence 0 for the volatile tmpfs and server, or the new
commit generation for a durable mount.
`SYS_CREATE` 29 and `SYS_UNLINK` 30 also read a mode word from `r10`: bit 0
creates an empty directory or removes one, any other bit is `EINVAL`, and a
non-empty directory is refused. Because a writable subtree can now nest, the
tmpfs also bounds node count: 512 nodes across the mount and 128 per job, so
empty directories cannot pin unbounded heap. The server table is bounded but
recycled (32 nodes, 16 entries per directory, 4032-byte files, 16 open
descriptions), with a node freed only after its name is gone and its last open
description closes, and directory tokens carrying a generation so a stale handle
cannot name a recycled slot. `SYS_MMAP` 39 maps a file as a copy in fresh
frames, non-executable unless a flag asks for more (ADR-0068, ADR-0069), and
the extended `SYS_SPAWN_IN` form gives
a flat image the `xeroboot` header, up to eight inherited handles, and up to
eight arguments. The boot suite asserts
`fs-phasec: ok (rename, stat, enumerate, sync)`
from a ring-3 tmpfs probe and `fs-phasec: proxy ok (...)` from the supervisor
over live rings, including mkdir/rmdir and 40 create/write/unlink cycles over a
six-node seed.
See [ADR-0053](adr/0053-mount-attach-abi.md), ADR-0058, ADR-0061, and
[ADR-0062](adr/0062-private-file-mapping-and-flat-spawn.md).

Durable storage is now served over the virtio block function. A ring-3 driver
owns the device and keeps the boot DMA proof, while each durable-capable mount
registers a two-page window through a private request/reply endpoint pair. The
driver installs the window in the device's VT-d domain, so sectors move between
the server and the device without a copy in the driver. `SYS_SYNC` on a durable
mount appends a delta group to a log that follows two double-buffered snapshot
slots: only the node records whose encoding changed since the last commit are
written, then a 512-byte header naming, sizing, and hashing them, and the
records are flushed before the header so a crash leaves an unreachable group
that the next commit overwrites. A fresh image, or a log with no room before
the end of the 1 MiB image, instead check-points by writing the whole tree into
the slot the newest snapshot does not occupy and restarting the log; a
volatile mount still returns 0. Recovery picks the newest superblock whose slot
still checks out, then replays only the groups whose generation follows the
previous one and whose records match the header hash, stopping at the first
absent, torn, stale, or out-of-order group and making that sector the next
append point. A group is hashed in full before any of its records is decoded,
so a torn tail is dropped whole. The supervisor writes `tmp/durable`, syncs
it, restarts mount A, reattaches, reads the file back from the recovered
snapshot and log, syncs again, and asserts
`fs-durable: ok (snapshot, restart)`. The host then boots the same disk image a
second time; that boot recovers the committed generation, re-reads the file,
proves an unlinked name stays gone, recommits a higher generation, and asserts
`fs-reboot: ok (durable tree survived a reboot)`. The host then tears the first
record of the newest log group and corrupts a record in the spare snapshot slot
before a third boot; the group hash rejects the group whole, the spare slot is
never considered, recovery falls back to the previous generation, and the
supervisor re-reads the file and recommits over the torn group. A recovery that
applied half a group would have accepted the newer sequence, so the test fails
on the sequence rather than on a decode error.
A dirty tree is also committed when the server request loop is idle for 100 ms:
the first boot writes `tmp/lazy` without syncing, the host finds it in the disk
image, and the reboot boot asserts `fs-reboot: unsynced write survived`. A
restart retires the old server before the replacement recovers so two servers
cannot publish the same generation. See [ADR-0064](adr/0064-durable-block-filesystem.md),
[ADR-0067](adr/0067-background-writeback.md), and
[ADR-0070](adr/0070-log-structured-commit.md).

`MMAP_SHARED` is writeback, not coherence: it maps a private copy and copies
the mapped prefix back to the file at `SYS_UNMAP`, through a server wire
`WRITE_AT` operation that leaves the description cursor alone. The probe proves
the file is untouched while the mapping is live, holds the mapped bytes after
`munmap`, and the reboot boot re-reads them from the durable snapshot. See
[ADR-0068](adr/0068-map-shared-writeback.md).

`MMAP_EXEC` maps the same copy without `NX`, so ring 3 can execute the bytes.
It excludes write (and therefore shared writeback), and the fresh mapping object
is claimed executable, so W^X stays an object property. The probe writes a
`mov eax, 42; ret` stub to a server file, maps it executable, calls it, and
requires `42`; exec combined with write is refused with `EINVAL`. See
[ADR-0069](adr/0069-executable-file-mappings.md).

A per-domain namespace is also a mount view: `SYS_OPEN` and `SYS_STAT` accept a
namespace handle and an absolute path whose first component names a mount, so
one handle reaches several server mounts without a kernel path table. The entry
is resolved through the capability the namespace stores, the remainder is opened
by the mount's own backend, and `..` still cannot climb out of the mount the
path entered. `user/files.S` proves the path form on the tmpfs and the
`fs-supervisor` proves it across two server mounts. See
[ADR-0071](adr/0071-namespace-path-resolution.md).

Deferred beyond the milestone: coherent shared mappings, demand paging, and log
compaction (a full log check-points by rewriting the whole snapshot).

M8 is complete: device vectors `0x50..=0x5F` route through an `IrqLine`
capability, `SYS_IRQ_WAIT` blocks a driver on the line with deadline semantics,
and the I/O APIC is mapped and programmed (probe plus a masked read-back). The
self-test uses a self-IPI on the same vector path. ACPI discovery now parses the
RSDP, RSDT/XSDT, and MADT: SMP starts every enabled CPU the firmware reports, up
to `MAX_CPUS`, and the I/O APIC address and GSI base come from the same table.
PCIe discovery reads the MCFG ECAM region and walks the bus hierarchy, so the
boot log lists the host bridge, storage, network, and virtio functions actually
present. Each function's BARs are sized by the all-ones probe, and a decoded
`DeviceGrant` can be installed as a capability; `SYS_MMIO_MAP` maps a granted BAR
into the owning domain as uncached, non-executable memory. The grant also owns
the function's routed interrupt line: discovery programs it masked, the first
`SYS_IRQ_WAIT` arms it, and revoking the device capability masks it again. A
ring-3 probe maps a synthetic grant, reads a kernel seed, writes a tag the
monitor verifies through the direct map, waits on the grant's interrupt line, and
is refused for a bad BAR, a kernel address, and a clash.

Restricted DMA is in place. ACPI DMAR discovery names the first VT-d unit and
the PCI functions it covers; the kernel enables translation with an empty root
table, so an unassigned function faults instead of reaching memory. Each
`DeviceGrant` owns one second-level domain and context entry. `SYS_DMA_MAP`
installs only the named memory object's frames, at a device address distinct
from the physical address, and requires `WRITE` on both handles for a writable
mapping. Revocation clears the context, invalidates the domain with
read/write drain, and frees the tables. The ring-3 `dma` probe installs live
mappings while the monitor walks the second-level table and proves each leaf
matches the object's frame; it then proves unmapped, out-of-range, empty,
read-only-memory, and read-only-device requests are refused, revokes the grant,
and confirms new DMA and the old unmap fail. A real bus master then closes the
gap the synthetic probes leave: QEMU's `edu` function gets its own grant and
domain, copies through three mapped regions, and is pointed at a kernel frame's
physical address for both a read and a write. VT-d faults both while the
legitimate copy arrives, proving isolation against hardware rather than only
against the kernel's own bookkeeping. It also unmaps a live range, overwrites
the frame from the CPU, and proves the device cannot read it, so a stale
translation does not outlive an unmap. Unmapped device ranges now return to a
coalescing free list and are reused first-fit, and a mapping keeps its object's
frames alive until its invalidation completes. That probe also exposed two
latent programming errors the synthetic tests could not: the root table had
been written with 8-byte instead of 16-byte entries, and the context entry had
been programmed as pass-through (`10b`) instead of a second-level walk (`00b`).

The first real driver now runs in ring 3. Discovery parses the modern virtio
capability list and validates the common, notify, ISR, and device-config regions
against the BAR they name. The kernel writes that layout into a shared page and
gives a console domain one device grant plus a nine-page memory object. The
driver maps the control BAR, negotiates `VIRTIO_F_VERSION_1` (and
`ACCESS_PLATFORM` when offered), installs receive and transmit descriptor
tables, available rings, used rings, and payload pages in the device's VT-d
domain, posts a receive buffer, and transmits a line. The console is a
bidirectional pipe: a host peer waits for the transmitted line, then writes
`XERO-CONSOLE-RX` back. The boot test requires the host-side line, and the
monitor requires the host-only receive signature in the device-written payload,
so both directions are proven by the device. The rig runs the function with
`iommu_platform=on`, because otherwise QEMU's virtio uses the system address
space and bypasses the IOMMU.

A second real driver drives virtio block. It enables the request queue, reads
sector zero, writes and flushes a pattern to sector 1, and reads that sector
back through header/data/status descriptor chains in the same five-page DMA
object and layout. The disk image's first sector begins with
`XERO-BLK-SECTOR0`, a signature that is not in the user image; the kernel monitor
requires it in a proof slot, and the host independently greps sector 1 of the
disk image after QEMU exits, so both DMA directions are proven outside the
driver's own bookkeeping. The driver requires `VIRTIO_BLK_F_FLUSH` so a cached
write cannot masquerade as persistent. See
[`docs/adr/0036-ring3-virtio-block.md`](docs/adr/0036-ring3-virtio-block.md).

Both drivers now complete through the device's interrupt rather than polling.
Each blocks in `SYS_IRQ_WAIT` after `DRIVER_OK`, drains the virtio ISR on each
wake, and accepts a used-ring entry only after a queue interrupt was observed.
PCI lines are routed level-triggered, the dispatcher masks after EOI and the next
wait unmasks, so an assertion that lands between waits is re-evaluated instead of
lost; a wake from a shared GSI is filtered by the driver's own ISR and queue
state. Waits are bounded, so a missing route fails the probe rather than hanging
the boot. See
[`docs/adr/0037-interrupt-driven-virtio.md`](docs/adr/0037-interrupt-driven-virtio.md).

M8's acceptance is met: IRQ routing plus virtio console and block drivers in
ring 3. The next device increments are tracked separately: MSI/MSI-X and
interrupt remapping, ACPI `_PRT` polarity/trigger parsing, a concurrent block
service with reset recovery, and the console control/multiport queues.

Job budgets and kill are now the containment layer above domains. Every domain
belongs to exactly one job, and every thread inherits it: frames, thread
records, and child jobs are charged against per-job ceilings, and a child's
ceiling is clamped to what its parent has left. A job is a tree, so killing it
kills its descendant jobs without the supervisor knowing what the application
spawned. Kill is terminal and enforced in four places — frame allocation,
thread admission, blocking syscalls (`EKILLED`), and the scheduler, which reaps
a killed running thread with `KILLED_STATUS` within one round. Freeze is the
reversible step: a distinct `Parked` thread state holds ready work off the CPU
until a thaw, including a child spawned after the freeze. The ring-3 `jobs`
probe fills a six-thread job with a self-spawning bomb until the kernel refuses
with `ENOMEM` while the probe keeps running, then proves a frozen child does not
exit during a one-tick wait and does exit after the thaw, proves killing a
frozen job reclaims a parked child with the kill status instead of letting it
run, and finally proves the kill drops every child with the kill status and
refuses new work with `EKILLED`.
The monitor also requires the scheduler's killed-thread counter, so the proof
does not rest on syscall return codes alone. See
[`docs/adr/0038-jobs-budgets-and-kill.md`](docs/adr/0038-jobs-budgets-and-kill.md).

An adversarial audit then attacked the capability model from ring 3 and found
two real holes. A process could build an endpoint/namespace reference cycle that
was unreachable from any handle table and therefore never collected; repeating
it exhausted the fixed heap and panicked the kernel. Replacing a namespace entry
also revoked lookups but not the PTEs a resolved copy had already installed, so
a re-registration left the old authority live. The kernel now refuses any
endpoint or bind edge that would close a strong-reference cycle, and caps the
number of live objects: creation returns `ENOMEM` at the bound instead of
panicking. Every revocation path, including a rebind, runs the same
`Cap::revoke`, which prunes the lineage's mappings after releasing the namespace
lock; the prune's TLB shootdown must not run under a lock another CPU can spin
on. The audit also found two fail-open paths: clearing a grant never cleared the
PCI bus-master bit, and DMA teardown freed frames even when the IOTLB
invalidation failed. The bus-master bit is now cleared explicitly, and a failed
invalidation leaks the mapping, DID, tables, and frames rather than returning
them for reuse behind a stale translation. The ring-3 `caps` probe now maps
through a resolved namespace entry, rebinds the name, and reuses the old
address; it then attempts the cycle 2000 times and requires `EACCES`, proving a
refused cycle cannot drain the heap. See ADR-0034.

The same audit's two remaining findings are now closed too. Discovery records
every DRHD in the DMAR, not just the first, and understands type-2
sub-hierarchy scopes: a bridge claims every function below it, found by walking
the parent links recorded during PCI enumeration. Each unit on segment zero is
brought up with its own register window, root table, and invalidation ring, and
a grant attaches to the unit that actually names its function. QEMU cannot
emulate two vIOMMUs on x86, so the multi-unit parser and the bridge walk are
deterministic boot self-tests; the single-unit translation path is still proven
by the ring-3 `dma` and `edu` probes. The map/revoke race is closed by
re-checking the authorizing lineage after the PTEs are recorded: a revoke that
landed during the install makes the syscall prune the run and report failure,
so a successful map can never leave a dead capability's PTE live. Non-zero PCI
segments and a ring-3 proof of the race still need a multi-segment scanner or a
multi-threaded domain. See ADR-0035.

A security increment closed the gaps that were reachable from ring 3 before the
device work continues. Revocation now walks live domains and removes PTEs whose
capability lineage was revoked, with a bounded TLB shootdown, so a revoked
driver cannot keep touching a BAR it had already mapped; a revoked lineage also
cannot remap. `SYS_MAP` enforces W^X. Live threads are capped at 40 with a
CAS-based admission point and `SYS_SPAWN` reports `ENOMEM` instead of letting a
fork bomb exhaust the heap and panic the kernel. Heap size arithmetic is
checked, and user-pointer validation walks a range under one paging lock. The
ring-3 `caps` probe proves revocation removes a live mapping by remapping a
fresh object at the revoked object's old address (ADR-0029). A follow-up
(ADR-0030) split the identity map from the higher-half direct map, made the
direct map `NX`, and gave the image per-section rights so `.text` is read-only
and everything else is no-execute; a boot `wx` self-test checks the leaf
entries. Zero wait timeouts are now bounded at 60 s, and a device grant drops
any BAR that overlaps firmware-reported RAM.

The ring-3 entry is now `syscall`/`sysret`, with `int 0x80` kept for
compatibility and the ring-0 self-test. The `init` and IPC programs use the fast
path, and a ring-3 benchmark reports 818 cycles/call against 1127 through the
legacy gate on QEMU/KVM (best of 32 rounds, timer ticks filtered).

M7 so far: the frame allocator is per-CPU rather than one global lock, with a
reserve the kernel and supervisor keep and a per-frame ownership state that
makes a double free safe on any CPU. A capability namespace object lets a
domain bind a capability under a name and resolve it back to a fresh handle, and
`init` proves create/bind/lookup plus the moved-handle `EBADF`. Capabilities now
carry a shared revocation lineage: `SYS_ATTENUATE` installs a kernel-verified
subset of a handle's rights, `SYS_REVOKE` invalidates the original grant and
every derived handle at once, and handle generations are 47 bits so reuse
cannot resurrect a stale handle. A process object
now carries a child domain and an exit status: `SYS_SPAWN` loads a flat image
into a fresh domain, `SYS_WAIT` blocks for the status, and a ring-3 fault is
reported as a nonzero status. `init` proves the supervisor loop by starting a
worker that crashes, observing the failure, and restarting it. Job control now
closes the kill path (ADR-0038). Still open for M7: a service registry with
restart policy limits, and mounting the first long-running service in the
namespace.

M10's first stage (B1) is complete: a bounded ELF64 static loader.
`SYS_SPAWN_ELF` (40) validates and copies the user image into a kernel buffer
and accepts only ELF64 `ET_EXEC`/`EM_X86_64` with bounded `PT_LOAD` segments.
Each segment is mapped into a fresh job-charged domain with exactly its header
rights, `p_filesz` is copied, and the `.bss` tail is zeroed; a `PF_W | PF_X`
segment is refused with `EACCES` before a frame is allocated, and every
malformed field with `EINVAL`. The child gets a two-page NX stack and starts at
`e_entry`, with a process handle installed in the parent. The ring-3 `elfprobe`
embeds a real static binary, requires status 0 and a zero `.bss`, and proves the
loader refuses truncated and garbage headers and a writable-executable variant.
The monitor reports `elf    : ok (entry, w^x, bad header)`. See
[ADR-0040](adr/0040-elf-loader.md).

M10 stages B2 and B3 are complete: in-place exec and explicit file-description
inheritance. `SYS_EXEC` (41) parses the new image with the same `elf::parse`,
detaches the caller's private regions without freeing their frames, maps the
replacement into the same domain, and rewrites the return frame to resume at the
new `e_entry` on a fresh NX stack, passing the caller's live handles in a
bootstrap array at the top of that stack. The domain, job, and handle table
survive, so a handle valid before exec is valid after it with the same rights
and revocation lineage. A malformed or writable-executable image, or one whose
segments collide with a surviving shared mapping, is refused
(`EINVAL`/`EACCES`) before anything is unmapped, and a mapping failure releases
the partial new regions, restores the old frames, and returns `ENOMEM` with the
old image runnable. On success the old image's frames are returned to the
allocator; the exec path records the number released and checks
`charged() == owned_frames()`.

`SYS_SPAWN_FDS` (42) spawns a static ELF child with `rdi` image pointer, `rsi`
length, `rdx` job handle, `r10` a handle array, and `r8` a count of 0–8. Every
handle is resolved with `Rights::GRANT` before the child exists and cloned into
the child in list order with the same rights and shared revocation cell; a bad
or ungrantable handle fails the whole spawn with `EBADF`/`EACCES` and leaves no
child, no process handle, and no partial child table. The child handle numbers
are written after the bootstrap header, at `[rsp + 40]`, `[rsp + 48]`, ... on
the child's initial stack. B5 replaces the old handle-only array with a fixed
header (`magic`, `argc`, `argv`, `envp`, handle count) and adds arguments; see
[ADR-0045](adr/0045-bootstrap-arguments.md). The
ring-3 `execprobe` spawns a child that reads an inherited description and writes
through another, observes the shared offset and a fresh descriptor's independent
offset, proves an attenuated handle without `GRANT` is refused, proves a
writable-executable exec image is refused while the caller stays alive, and then
execs a second static ELF that reopens `hello` through the inherited directory
handle and prints `xero: exec ok`. The monitor reports
`fds    : ok (child reads, parent sees write)` and
`exec   : ok (image replaced, handles kept)`. `SYS_FORK` is deliberately not
implemented; explicit handle lists plus exec cover the shell use case without
implicit authority duplication. See
[ADR-0041](adr/0041-exec-and-fd-inheritance.md).

M10 B4 makes Rust the normal way to write a user program. `user/` is a separate
`no_std` cargo workspace with `libxero` (the syscall wrappers, `_start`, panic
handler, and `mem*` glue) and the first real Rust program, `rust_hello`. The
Makefile builds that workspace first and passes the finished static ELF to
`kernel/build.rs`, so no cargo runs while the kernel's cargo holds its
workspace lock and no network or pre-installed target is needed. The target is
static, non-PIE, and linked at `0x400000`. A flat assembly probe in domain 19
embeds the ELF, loads it through `SYS_SPAWN_ELF` and again through
`SYS_SPAWN_FDS` with a seeded directory handle; the Rust program opens `hello`,
reads, seeks, reads again, closes, prints `xero: rust userland ok`, and exits 0.
The monitor reports `rust   : ok (libxero, static ELF)`. `SYS_WRITE` remains an
ambient console debug path, not a capability. See
[ADR-0042](adr/0042-rust-userland.md).

M10 B5 completes the process entry ABI. Every ELF child now starts at a fixed
bootstrap header (`magic`, `argc`, `argv`, `envp`, handle count) in the top
stack page, with inherited handles and NUL-terminated arguments after it.
`SYS_SPAWN_ELF`, `SYS_EXEC`, and `SYS_SPAWN_FDS` gain an argument-block pointer
in `r10`, `rdx`, and `r9`; the kernel copies and validates every string before
it creates or replaces anything. `libxero` exposes `BootInfo`, `args()`,
`handle(n)`, `ArgBlock`, and `spawn_elf_args`/`spawn_fds_args`/`exec_args`.
Domain 20 runs `xsh`, a script shell whose `run` built-in loads a seeded child
ELF, passes it three arguments, waits, and prints `xsh: child exit 0`. The
child prints `xsh-child: argc=3 argv: child alpha beta`, proving the argument
list and the inherited directory capability cross the same ABI. The monitor
reports `shell  : ok (argv, exec child)`. There is still no `SYS_FORK`, no
environment, and no ring-3 console input, so the shell is scripted. See
[ADR-0045](adr/0045-bootstrap-arguments.md).

M10 B6a adds synchronous fault signals. `SYS_SIGNAL` 37 installs, clears, or
queries a handler for `SIGILL`, `SIGBUS`, `SIGFPE`, or `SIGSEGV`; the table is
per domain and the saved context, blocked mask, and depth are per thread.
`SYS_SIGRETURN` 38 restores the interrupted ring-3 frame, so a handler that
maps the faulting page makes the faulting instruction retry and succeed. The
kernel forces the ring-3 selectors and sanitizes the saved flags, keeps the
per-thread context stack bounded to four, and kills a handler that repeats the
same fault more than three times. Domain 21 faults on two unmapped pages,
allocates and maps each page in the handler, returns through `SYS_SIGRETURN`,
and verifies both stores complete. The monitor reports
`signals: ok (handler, page repair, sigreturn)`. There is no asynchronous send,
user mask, `EINTR`, alternate stack, or context rewriting; those are B6b. See
[ADR-0054](adr/0054-fault-signals.md).

M10 B6b adds asynchronous catchable signals, a per-thread mask, and `EINTR`.
`SIGUSR1`, `SIGUSR2`, and `SIGTERM` are postable only through
`SYS_JOB_CONTROL` action 3, so the sender must hold `KILL` on the target job and
the signal reaches that job's members without a new syscall number. Pending
state is one atomic bitmask per thread: a second identical post coalesces, the
mask is not inherited across `SYS_EXEC`, and only async bits can be posted.
`SYS_SIGNAL` operations 2 and 3 set and read the mask, refusing a bit outside
the supported set with `EINVAL`. Delivery picks the lowest pending bit that is
not masked at each return-to-user boundary, whether it is a syscall return or
an interrupt; the B6a handler entry and `SYS_SIGRETURN` path are reused, a
failed entry leaves the bit pending, and an uncaught async signal terminates the
thread with status `0x516E0000 + signo`. Process wait, both IPC directions, and
IRQ wait return `EINTR` (`u64::MAX - 10`) when a deliverable signal is pending,
and there is no `SA_RESTART`, so a retried wait sees the handler's effect. A
`SeqCst` pending/state protocol closes the post-versus-block race. Domain 22
spawns a child ELF into a job with an inherited shared page, posts `SIGUSR1`,
observes the handler magic, proves a masked request stays pending across 2000
scheduler boundaries and then delivers, checks the mask round-trip and `EINVAL`,
proves a blocked `SYS_RECV` returns `EINTR` only after the handler ran, and sees
`SIGTERM` terminate the child with the encoded status. The monitor reports
`signals-async: ok (post, delivery, mask)` and
`signals-eintr: ok (blocked wait interrupted)`. There is still no alternate
stack, no per-signal `sigaction` flags, and no `SIGKILL`. See
[ADR-0055](adr/0055-async-signals.md).

M10 B6c adds alternate signal stacks. `SYS_SIGNAL` operations 4 and 5 set and
read a per-thread `[base, size)` registration, and `r8` bit 0 on the install
operation is `SIG_ONSTACK`, so a handler can ask to run away from a broken
interrupted stack. The kernel validates only the range and alignment; the
restorer write still goes through the fault-checked user copy, so a registered
but unmapped stack falls back to the interrupted stack instead of dropping the
signal. While a handler runs on the alternate stack the thread records it, so a
second delivery keeps using the current stack and cannot overwrite the outer
frame's restorer slot; `SYS_SIGRETURN` restores both the interrupted `RSP` and
that state. `SYS_EXEC` clears the registration with the mask and pending bits.
Domain 24 registers a four-page stack, takes a `SIGSEGV` on it, clears its own
mask to let a nested fault arrive, proves the nested handler runs lower on the
same stack, clears the registration, and proves the next handler runs on the
interrupted stack, with `EINVAL` for every malformed registration and `EFAULT`
for a bad read-out pointer. The monitor reports
`signals-altstack: ok (onstack, nesting, clear)`. There is still no
`sigaction` struct, `SA_RESTART`, `SA_NODEFER`, or `SIGKILL`. See
[ADR-0056](adr/0056-alternate-signal-stacks.md).

M11 gives a domain a second ABI under the same trap. A `PERSONALITY_LINUX` bit
on `SYS_SPAWN_ELF` and `SYS_EXEC` selects it, `SYS_PERSONALITY` reports it with
no way to set it, and the dispatcher reads it before it reads `rax`, so a Linux
program cannot reach a native syscall by guessing its number and a native
program cannot reach a Linux one. Failure arrives as `-errno` through a table
that maps every kernel-internal code the personality can produce and falls back
to `EIO` for one it does not know; an unimplemented number is `-ENOSYS`, never
a silent zero. The `xero-abi` crate holds the numbers, errno values, and
structure layouts so the kernel and the program read one definition. The
initial stack is the Linux contract — `argc`, `argv`, `envp`, auxiliary vector,
16-byte-aligned `rsp` — written one stack page at a time, and a Linux process
gets sixteen stack pages because a static libc spends more than the native four
on `stdio` buffers and a signal frame. See [ADR-0072](adr/0072-linux-personality.md).

M11b adds the descriptor table: a bounded (64-slot) per-domain table allocated
only for a Linux domain, where each slot holds the console, `/dev/null`, a
capability on an open file or directory, or one end of a pipe, and `root` is
what an absolute path resolves against. An fd grants no authority the domain
did not already receive, and closing the last descriptor drops the capability
and its revocation lineage with it. On top of it sit the filesystem syscalls
(`open`/`openat`, `read`, `write`, `close`, `lseek`, `stat`/`fstat`/`lstat`,
`newfstatat`, `getdents64`, `mkdir`/`rmdir`, `unlink`, `rename`, `readlink`,
`getcwd`, `fcntl`, `dup`/`dup2`/`dup3`) and anonymous pipes, where EOF and
`EPIPE` are decided by the number of live ends rather than by who wrote last.
The `linux-abi: files ok` marker proves open, read, write, stat, directory
iteration, and a pipe from ring 3.

M11c adds the process lifecycle: `fork`, `vfork`, and `clone` build a child
domain that inherits the personality, the descriptor table, and the installed
root; `execve` replaces the image in place while keeping descriptors except
those marked close-on-exec; `wait4` reports an exit status or a signal death;
`kill` reaches a pid; and `getpid` is stable across all of it. The probe proves
a pid crossing a pipe into an `exec`'d image and back, so the same bytes run
once as the parent and once as the replacement.

M11d adds per-thread TLS and Linux signal delivery. `arch_prctl`
(`ARCH_SET_FS`/`ARCH_GET_FS`) records an FS base that the scheduler installs
into `IA32_FS_BASE` on every switch, that `fork` carries into the child entry,
and that `execve` clears for the new image. `rt_sigaction` takes the 32-byte
Linux struct with `SA_RESTORER`; delivery runs at the return-to-user boundary,
the handler observes the signal in `rdi`, and `rt_sigreturn` resumes the
interrupted context with registers and mask intact. `SIG_IGN` drops a pending
signal without entering anything.

M11e closes the gap a static musl libc shows in a strace. Identity calls
report the one user this system has; `getppid` reads a weak parent and reports
`0` when it is gone rather than reparenting to an init this kernel does not
have; `rt_sigprocmask` takes an 8-byte set with the size in `r10`, strips
`SIGKILL` and `SIGSTOP`, and writes the old mask back before applying the new
one; `set_tid_address` returns the tid and stores nothing, `set_robust_list`
succeeds, and `rseq` reports `-ENOSYS`, which musl reads as "no restartable
sequences"; `prlimit64` enforces `RLIMIT_NOFILE` through the same 64-slot
ceiling and reports every other limit as unbounded rather than faking
enforcement; `getrandom` returns timer-and-address bytes because there is no
entropy pool yet. `/dev/null` and `/dev/tty` are matched as exact absolute
paths before ordinary resolution, after the root capability is asked, so a
domain with no filesystem authority finds no devices either. `access` predicts
the open against that same capability, `pread64` reads at an offset in `r10`
without moving the descriptor's position, and `mprotect` rewrites the
permission bits of every page in a range under one paging-lock acquisition —
refusing a run with a hole rather than changing it halfway, keeping frame,
accessed, dirty, and cache bits, enforcing `W^X` exactly as `mmap` does, and
issuing the TLB shootdown outside the lock. It cannot revoke read: `PROT_NONE`
degrades to read-only plus no-execute, the same thing `mmap(PROT_NONE)` already
yields. Probe stages 39–42 print
`linux-abi: misc ok (ids, prlimit, getrandom, dev/null, pread64, mprotect,
sigprocmask)`.

M11e's final step embeds the pinned static musl busybox. `/bin/busybox` is
that one fixed image and `/bin/xh`, `/bin/ls`, and `/bin/cat` are three tiny
redirector ELFs. `/bin/xh` (`user/xhstub.S`) replaces `argv[0]` with busybox's
`sh` applet name before re-execing `/bin/busybox`, so xero exposes the shell as
`xh` without symlinks and without changing the pinned applet table; `/bin/ls`
and `/bin/cat` (`user/bbstub.S`) pass `argv` through so busybox dispatches on
the PATH-searched name. The busybox image is 165,664 bytes, so
`MAX_IMAGE_BYTES` rises from 96 KiB to 192 KiB for the whole copy `execve`
makes; the 64-page mapping ceiling is unchanged (busybox maps 43 pages). Seed
files and dirs are charged to a separate `MAX_SEED_FS_BYTES` (256 KiB) ceiling
and `MAX_TMPFS_BYTES` rises to 512 KiB, so ring-3 jobs keep their own 64 KiB
share. `writev`/`readv` gather and scatter iovec segments over the existing
descriptors, because musl stdio flushes buffered output with `writev(2)` —
without it `ls` exited 0 with its listing still in userspace. Probe stages
43–47 prove `xh -c`, `cat`, `ls` over a pipe, an `ls | cat` pipeline, the
listing on the console, and a direct `writev`/`readv` roundtrip, printing
`linux-abi: busybox ok (xh -c, ls, cat, pipes, console)`.

M11f makes the busybox shell available through `xsh` and packages. `xsh` adds
a `linux <file> [args...]` built-in alongside native `run`: both share one
loader that maps a fixed 192 KiB / 48-page image range, reads through the
kernel's `MAX_IMAGE_BYTES` ceiling with a one-byte overflow probe, and releases
the image and job on every refusal. `linux` spawns the child with
`PERSONALITY_LINUX | PERSONALITY_LINUX_ROOT` and `r9` set to the shell's
directory capability, so absolute paths such as `/bin/xh` resolve inside the
same subtree and nowhere else. The kernel validates bit 62 only with bit 63
(and validates the `LOOKUP` directory capability) before installing it as the
child's Linux root; `SYS_EXEC` masks bit 62 off because exec keeps its root.
The shell probe seeds `bin/busybox`, `bin/xh`, `bin/ls`, `bin/cat`, `bb.sh`, and
`busybox.txt`, runs `linux bin/xh bb.sh`, and prints
`xero: shell busybox ok` and `xero: shell busybox cat ok`.

`xpm` format version 1 gains record mode 3 for executable regular files while
keeping modes 1 and 2 unchanged. On Unix packing classifies any execute-bit
file as mode 3 and validates it as the static ELF64 x86-64 image the kernel
accepts (192 KiB, bounded headers/segments/pages, W^X, address floor, stack
non-overlap); inspect prints `exec`, verify/store/export preserve it, and export
recreates it with mode `0755`. Store export now writes through directory
handles opened from the bound destination with `O_DIRECTORY | O_NOFOLLOW` and
creates files with `O_CREAT | O_EXCL | O_NOFOLLOW`, removing the check-then-
write symlink race; tests cover the 165,664-byte busybox-sized record and
symlink swaps.

The security-audit follow-up fixes the Linux boundary findings: checked
arithmetic in `mmap`/`munmap`/`brk`/`mprotect`, `MAP_FIXED_NOREPLACE`, ELF
image-floor and Linux-stack overlap rejection, `sa_mask` storage/blocking/
readback with `SIGKILL`/`SIGSTOP` stripping, `arch_prctl` address validation,
zeroed general registers on `exec`, stable monotonic/proxy-tagged `st_ino`
values, ABI `ENOSYS` annotations, and explicit pipe partial-write semantics.
The probe checks these from ring 3; `user/linuxprobe.S` and `user/shellprobe.S`
markers are required by `make test`.

After M12: SMP scaling, interrupt remapping, live service upgrade, snapshots, Linux ABI
coverage, and performance hardening.
