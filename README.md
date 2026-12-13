# xero

A capability-based microkernel operating system in Rust.

Internals only: no UI. The goal is a system where a crash costs exactly one
component, nothing touches what it was not granted, and the resources of one
job can never take the machine down.

Start here:

- [`AGENTS.md`](AGENTS.md) — rules for contributors and parallel agents
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — the design and its invariants
- [`docs/adr/`](docs/adr) — architecture decision records
- [`docs/MILESTONES.md`](docs/MILESTONES.md) — the build order
- [`docs/TASKS.md`](docs/TASKS.md) — parallel-safe work packages

## Requirements

- Rust nightly with `rust-src` (pinned by `rust-toolchain.toml`)
- `gcc` (assembles the boot stub and the user probes, and drives the linker)
- `objcopy` (flattens user images and strips the embedded Rust ELF)
- QEMU with KVM (`qemu-system-x86`)

## Build and run

```sh
make build   # compile the kernel and the Rust userland
make run     # boot it in QEMU (KVM if available)
make test    # boot headless, assert on serial output
```

The userland is a separate `no_std` cargo workspace under `user/`. The Makefile
builds it before the kernel, using `-Zbuild-std=core` from the pinned
`rust-src`; no target or crate is downloaded.

## Current state

**M4 domains, M5 capabilities and IPC, M6 zero-copy, M7 family, and M8 devices
are complete.** Multiboot
v1 → long mode, higher-half paging with a 1 GiB direct map, bitmap frame
allocator, 1 MiB kernel heap, 256-entry IDT, local APIC, one-shot timer,
preemptive kernel threads with per-CPU round-robin run queues, and a second CPU
brought online through an INIT-SIPI trampoline. The kernel is linked at
`0xFFFFFFFF80100000`, installs a higher-half GDT, and drops the bootstrap
identity map once the AP is online (with a TLB-shootdown IPI).

Each domain now owns a full PML4 and a KPTI PML4, page-table frames are charged
to the domain, and the scheduler installs the next thread's roots on every
switch. Ring 3 runs on the user-only root; the ISR stub switches back to the
full root. `CR0.WP`, `EFER.NXE`, and `CR4.SMEP`/`CR4.SMAP` are enabled where
supported, user stacks are NX, and syscalls validate user pointers before
copying. A real `init` image runs in ring 3, writes through `SYS_WRITE`, proves
invalid pointers are rejected, and exits.

Processes are now supervised: `SYS_SPAWN` loads a flat image into a fresh
domain and returns a process handle, `SYS_WAIT` blocks for an exit status, and
a ring-3 fault is reported as a nonzero status instead of only killing a
thread. `init` uses this to start a worker that crashes, observe the failure,
and restart it.

Containment is now budgeted per job. Every domain belongs to one job and every
thread inherits it; frames, thread records, and child jobs are charged against
per-job ceilings, and a child cannot be granted more than its parent has left.
A job is a tree, so `SYS_JOB_CONTROL` can freeze, thaw, or kill an application
and everything it started. Kill is terminal and enforced in frame allocation,
thread admission, blocking syscalls (`EKILLED`), and the scheduler; freeze parks
ready work in a distinct thread state until a thaw. A ring-3 probe fills a
six-thread job with a self-spawning fork bomb until the kernel refuses with
`ENOMEM` while the probe keeps running, proves a child spawned into a frozen job
does not run until the thaw, proves a killed frozen job reclaims parked work
without running it, then proves the kill drops every child with `KILLED_STATUS`
and refuses new work with `EKILLED`. See ADR-0038.

Files are now capabilities, not a global namespace. A `Dir` handle names a
subtree and a `File` handle is an open description with its own offset, so
`SYS_OPEN`/`SYS_READ`/`SYS_FILE_WRITE`/`SYS_SEEK`/`SYS_CREATE` work only inside
the subtree a domain was granted. `..` is refused rather than clamped, the open
flags decide whether the handle carries `READ`, `WRITE`, or both, and a
read-only node refuses a write open as well as a write through a read-only
handle. A ring-3 probe proves open, read, EOF, seek, short read, create,
`EEXIST`, `ENOENT`, containment, the read-only rules, and `EBADF` after close,
while a sibling subtree is unnameable. File bytes are bounded per file, across
the whole tmpfs, and per job, so one workload cannot spend the mount allowance
through a shared writable subtree; the probe also proves unlink-while-open and
the namespace mount view. See ADR-0039 and ADR-0057.

M10 has begun with a real ELF64 loader. `SYS_SPAWN_ELF` validates a static
`ET_EXEC` image, maps each `PT_LOAD` segment with exactly its header rights,
copies the file bytes, zeroes the `.bss` tail, and starts the child at
`e_entry`. A writable-executable segment is refused with `EACCES` before any
frame is allocated, and malformed headers are refused with `EINVAL`. The
ring-3 probe runs a real linked binary, requires status 0 and a zeroed BSS, and
proves both refusals. `SYS_EXEC` (41) replaces that image in place while keeping
the domain, job, and handle table, with a pre-detach parse and frame-preserving
rollback; `SYS_SPAWN_FDS` (42) passes an explicit, `GRANT`-checked list of
descriptions to a child, which finds them in a bootstrap array on its initial
stack. The ring-3 `execprobe` proves both, and `SYS_FORK` is deliberately
absent so authority is never duplicated implicitly. See ADR-0040 and ADR-0041.

M10 B4 adds a Rust userland. `user/libxero` is a `no_std`, allocation-free
runtime with one syscall primitive and wrappers for the native ABI, plus
`_start`, a panic handler, and the `mem*` glue a static link needs.
`user/rust_hello` is the first Rust program: the flat `rustprobe` loader embeds
its static ELF, loads it with `SYS_SPAWN_ELF` and again with `SYS_SPAWN_FDS`
and a seeded directory handle, and the Rust program opens `hello`, reads,
seeks, reads again, closes, prints `xero: rust userland ok`, and exits 0. The
Makefile builds the user workspace before the kernel and passes the ELF path to
`kernel/build.rs`, so no cargo is nested inside the kernel's workspace lock.
The monitor reports `rust   : ok (libxero, static ELF)`. See ADR-0042.

M10 B5 completes the process entry ABI. Every ELF child now starts at a fixed
bootstrap header — `magic`, `argc`, `argv`, `envp`, handle count — and then its
inherited handles and NUL-terminated arguments. `SYS_SPAWN_ELF`, `SYS_EXEC`, and
`SYS_SPAWN_FDS` take an argument-block pointer in `r10`, `rdx`, and `r9`; the
kernel copies and validates every string before creating or replacing a
process. `libxero` gains `BootInfo`, `args()`, `handle(n)`, `ArgBlock`, and the
`*_args` spawn/exec wrappers. Domain 20 runs `xsh`, a script shell whose `run`
built-in loads a seeded child ELF, passes it `child alpha beta`, waits, and
reports the status; the child prints
`xsh-child: argc=3 argv: child alpha beta`. The monitor reports
`shell  : ok (argv, exec child)`. There is still no `SYS_FORK`, environment, or
ring-3 console input. See ADR-0045.

Signals are now part of the native ABI. `SYS_SIGNAL` (37) installs, clears, or
queries a handler and manages a per-thread mask, and `SYS_SIGRETURN` (38)
restores the interrupted frame, so a handler that maps a faulting page makes the
store retry and succeed. `SIGILL`, `SIGBUS`, `SIGFPE`, and `SIGSEGV` cover
synchronous faults; a job owner holding `KILL` posts `SIGUSR1`, `SIGUSR2`, or
`SIGTERM` to the job's members through `SYS_JOB_CONTROL` action 3, with no new
number and no pid lookup. Pending state is one atomic bitmask per thread that
coalesces repeats and is never inherited across `SYS_EXEC`; a masked request
stays pending until it is unmasked, delivery happens at a return-to-user
boundary, and an uncaught async signal exits with an encoded status. Process
wait, IPC, and IRQ wait return `EINTR` when a deliverable signal is pending, and
there is no `SA_RESTART`. An alternate signal stack can be registered per
thread with `SYS_SIGNAL` ops 4/5, and a handler installed with the `SIG_ONSTACK`
flag runs there; a nested delivery keeps the current stack so the outer frame
is not overwritten, and an unmapped registration falls back to the interrupted
stack. The ring-3 probe posts across processes, proves a masked request survives
2000 boundaries then delivers, observes `EINTR` and `SIGTERM`, and proves the
alternate-stack entry, nesting, and clear. See ADR-0054, ADR-0055, and
ADR-0056.

The filesystem runs as a restarted ring-3 server. `SYS_FS_MOUNT` (35) and
`SYS_FS_ATTACH` (36) validate a boot-installed `FsManager` capability, timeout
bounds, a restart root, a live server process, and a bootstrap endpoint, then
publish a mount over one-way request and reply rings. The kernel proxy
dispatches `SYS_OPEN` through `SYS_SYNC` to the server when a `Dir` carries the
trusted proxy tag, while the tmpfs stays the default backend. Directories carry
a kernel-owned tmpfs-or-proxy tag, `ESTALE` marks an old mount epoch, and a
proxy authority chain with weak parent links supports descendant revocation
that spares siblings. Mount setup uses a kernel-internal attenuated transfer
that strips `GRANT`, leaving the public transfer calls unchanged. `SYS_RENAME`
(31), `SYS_STAT` (32), `SYS_ENUMERATE` (33), and `SYS_SYNC` (34) work on both
backends: rename is same-mount and files-only (cross-mount returns `EXDEV`),
stat returns a 32-byte metadata record, enumerate returns 48-byte records from
a caller-held cursor, and sync reports sequence 0 for the volatile backends.
See ADR-0053, ADR-0058, and ADR-0061.

M8 is complete with interrupt routing: device vectors are delivered to an
`IrqLine`, `SYS_IRQ_WAIT` blocks a driver on the line, and the I/O APIC is mapped
and programmed. ACPI discovery parses the RSDP, RSDT/XSDT, and MADT, so SMP
starts every enabled CPU the firmware reports and the I/O APIC address comes
from the firmware instead of a constant. The ring-3 entry is now
`syscall`/`sysret`; the legacy `int 0x80` gate remains, and a ring-3 benchmark
reports about 818 cycles/call against 1127 for the gate on QEMU/KVM. The
self-test proves the dispatcher and wake path with a self-IPI. PCIe discovery
parses the MCFG ECAM region, follows bridges, and records vendor/device/class,
raw BARs, and IRQ routing for each function. A BAR is sized with the all-ones
probe, and a decoded device grant can be installed as a capability;
`SYS_MMIO_MAP` maps a granted BAR into the owning domain as uncached,
non-executable memory. The grant also owns the function's interrupt line, so one
device handle carries both pieces of authority: discovery routes it masked, the
first `SYS_IRQ_WAIT` unmasks it, and revocation masks it again. A ring-3 probe
maps a synthetic grant, reads a kernel seed, writes a tag the monitor checks
through the direct map, waits on the grant's interrupt, and is refused for a bad
BAR, a kernel address, and a clashing mapping.

Restricted DMA now rides on the same device handle. The kernel parses the ACPI
DMAR, enables Intel VT-d with an empty root table, and gives each `DeviceGrant`
its own second-level domain and context entry. `SYS_DMA_MAP` installs only the
pages of a memory object the caller names, at a device address that is not the
physical address; a writable mapping needs `WRITE` on both the device and the
memory handle. Revoking the device clears its context, invalidates the domain
with read/write drain, and frees the tables, so a revoked driver cannot keep
bus-mastering into an old buffer. A ring-3 probe installs live mappings, has the
monitor walk the second-level table and match every leaf to the object's frames,
proves unmapped and out-of-range requests are refused, then revokes and confirms
new DMA and the old unmap both fail. A second ring-3 probe grants QEMU's real
`edu` PCI function and has it copy through mapped buffers, then point the device
at a kernel frame's physical address for a read and a write; VT-d faults both,
while the legitimate copy still arrives. The probe then unmaps a live range,
overwrites its frame from the CPU, and shows the device can no longer read it.
The synthetic probes validate the kernel's tables; the `edu` probe proves a real
bus master is bounded by them and loses access when a mapping is returned.
Bus mastering is enabled only after a function has a DMA domain, and clearing a
grant explicitly clears the bit. See
[`docs/adr/0032-restricted-dma-vt-d.md`](docs/adr/0032-restricted-dma-vt-d.md).

The first real driver is a ring-3 virtio console. Discovery parses the modern
virtio capability list and validates the common, notify, ISR, and device-config
regions against the BAR they name. The kernel gives the console domain one
device grant and a nine-page memory object, with the parsed layout in the first
page. The driver maps the control BAR, negotiates `VIRTIO_F_VERSION_1` and
`ACCESS_PLATFORM`, installs receive and transmit split virtqueues in the
device's VT-d domain, posts a receive buffer, and transmits a line. A host peer
answers only after that line appears; `make test` requires the host to have
received it and the monitor requires the host-only signature in the
device-written receive payload, so both directions are device-proven. See
[`docs/adr/0033-ring3-virtio-console.md`](docs/adr/0033-ring3-virtio-console.md).

A second ring-3 driver drives virtio block. It negotiates the modern function,
enables the request queue, reads sector zero, writes and flushes a pattern to
sector 1, and reads it back through header/data/status descriptor chains in the
device's VT-d domain. The test disk's first sector carries a signature that
never appears in the user image; the kernel monitor checks a device-written
proof slot and requires it, and the host independently greps sector 1 after
QEMU exits, so the block probe proves both translated DMA directions. See
[`docs/adr/0036-ring3-virtio-block.md`](docs/adr/0036-ring3-virtio-block.md).

Both drivers now take the device's interrupt instead of polling. Device lines
are routed level-triggered; `irq::dispatch` masks after EOI and each
`SYS_IRQ_WAIT` unmasks again, so an assertion that arrives between waits is
re-evaluated rather than lost. A driver drains its own ISR, filters wakes from a
shared GSI by the used ring, and accepts completion only after a queue interrupt
was observed. The waits are bounded, so a missing route fails the probe instead
of hanging the boot. See
[`docs/adr/0037-interrupt-driven-virtio.md`](docs/adr/0037-interrupt-driven-virtio.md).

An adversarial audit then found and closed two ring-3 holes. A process could
build an endpoint/namespace reference cycle that no handle table could reach, so
it was never collected; repeating it exhausted the fixed kernel heap and
panicked. The kernel now refuses an endpoint or bind edge that would close a
strong-reference cycle, and bounds live objects so creation returns `ENOMEM`
instead of panicking. The same audit found that a namespace rebind revoked
lookups but left a resolved client's PTE alive; every revocation path now prunes
the lineage's mappings. A failed IOTLB invalidation also no longer frees frames
for reuse behind a stale translation. The ring-3 `caps` probe proves the rebind
teardown and attempts the cycle 2000 times, requiring `EACCES` each time. See
[`docs/adr/0034-bounded-capability-graph.md`](docs/adr/0034-bounded-capability-graph.md).

A follow-up closed the other two audit findings. Every DRHD in the DMAR is
parsed and every segment-zero unit is brought up, each function attaches to the
unit that names it, and type-2 sub-hierarchy scopes reach the functions below a
bridge by walking the recorded PCI topology. A successful `SYS_MAP` also
re-checks its lineage after installing the PTE, so a revoke that raced the
install cannot leave a live mapping behind. See
[`docs/adr/0035-multi-unit-dmar-and-map-race.md`](docs/adr/0035-multi-unit-dmar-and-map-race.md).

A security pass hardened the boundaries before the next device step.
`SYS_REVOKE` now tears down mappings the revoked lineage had already installed
in any live domain, then flushes the other CPUs with a bounded TLB shootdown, so
a revoked driver loses a BAR it had mapped rather than keeping a live PTE.
`SYS_MAP` enforces W^X: writable-and-executable requests are refused, and the
first writable or executable mapping fixes the `MemoryObject`'s role, so a
writable alias and an executable alias cannot coexist across domains
(ADR-0043). Live
threads are capped at 40 with a CAS-based admission point, and `SYS_SPAWN`
returns `ENOMEM` at the cap instead of letting a ring-3 fork bomb exhaust the
kernel heap and panic. The heap's size arithmetic is checked, and user-pointer
validation walks a whole range under one paging lock. The ring-3 `caps` probe
now proves revocation removes a live mapping without faulting: it revokes a
mapped memory object and maps a fresh page at the same address, which can only
succeed if the old PTE was removed.

Kernel W^X is now enforced too. The identity map and the higher-half direct map
use separate page directories, so the direct map is `NX` while the AP
trampoline keeps its executable low mapping. The image's huge pages are split
and given per-section rights: `.text` is read-only and executable, `.rodata` is
read-only and `NX`, and `.data`/`.bss` are writable and `NX`; there is no
writable alias of text. A `wx` self-test reads the leaf entries back, and a
zero wait timeout is now bounded rather than infinite. BARs that overlap
firmware RAM are refused when a device grant is built. See
[`docs/adr/0030-kernel-wx-and-provenance.md`](docs/adr/0030-kernel-wx-and-provenance.md).

Domains now hold generation-tagged capability handles with per-handle rights.
Two user domains share an endpoint through attenuated capabilities — the server
gets receive only, the client send only — and a blocked `recv` is woken by the
client's `send`. The client also creates an endpoint and transfers its handle
to the server; the sender's handle stops working and the server uses the new
one. Each side then attempts the operation it was not granted and must see
`EACCES`.

Handle generations are 47 bits, so a reused slot cannot resurrect an old
handle. A capability can be narrowed with `SYS_ATTENUATE`: the kernel refuses a
mask with undefined bits, an empty mask, or any right the source does not hold,
and installs only the requested subset. Attenuated handles share their parent's
revocation cell, so `SYS_REVOKE` (which requires `CONTROL`) invalidates the
original and every derived handle at once, including copies transferred to
another domain or resolved from a namespace. A ring-3 `caps` probe exercises
attenuation, widening rejection, reserved bits, and revocation of parent and
child together.

Domains can also create refcounted memory objects. The client creates a page,
maps it writable, writes a tag, and transfers the handle; the server maps the
same object read-only at a different address and reads the tag, so the page is
shared zero-copy. Frames are charged to the creator, and teardown unmaps without
freeing while any handle remains.

On top of that page, the client writes a four-record ring and publishes its
head, then sends one notification over the endpoint; the server maps the page
read-only, drains the records, and reports `channel ok`. The records never pass
through the kernel. Blocking `send`/`recv` now accept a millisecond deadline and
return `ETIMEDOUT`, so a stuck peer cannot park a domain forever, and a wake on
another CPU sends a reschedule IPI instead of waiting for the next tick.

The frame allocator keeps a per-CPU magazine in front of the bitmap, so the
per-frame path takes no global lock and refills a batch at a time. A per-frame
ownership state makes freeing the same frame twice safe on any CPU, and
allocation steals frames stranded on another CPU before it reports exhaustion.
A reserve of frames is off-limits to user domains, so the kernel and supervisor
can still act when a workload is consuming memory as fast as it can. A shared
mapping pins its memory object until the PTEs are gone, so closing the last
handle cannot free a page that is still mapped.

A namespace object maps a name to a capability. Binding moves the capability into
the table; looking the name up clones it into a fresh handle. `init` creates a
namespace, binds an endpoint as `echo`, proves the bound handle now returns
`EBADF`, resolves the name, and exchanges a message through the resolved handle.

Boot self-tests cover memory, quotas, domain isolation and teardown, user
pointer validation, endpoint queue accounting, `int3`, timer delivery,
preemption, SMP progress, ring-3 entry, NX, fault containment, reaping,
namespace bind/lookup/replace, and a context-switch benchmark.
