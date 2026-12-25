# xero architecture

xero is a capability-based microkernel operating system written in Rust.
It borrows the parts of Linux and macOS that are worth borrowing — Linux's
"everything is a file" surface and POSIX/Linux compatibility, macOS's Mach
ports, launchd-style service supervision, and user-space drivers — and
rejects the parts that make a crash take the whole machine down.

## The three orders

These are constitutional invariants, not goals. Every subsystem is judged by
whether it preserves them.

| Order | Name | The rule | Enforced by |
|-------|------|----------|-------------|
| I | **Yield** | Nothing may refuse to be stopped or detached. | Preemptible kernel, bounded teardown, job trees |
| II | **Bound** | Nothing may take more than its share. | Job budgets, region quotas, reserved system pool |
| III | **Consent** | Nothing may touch what it was not given. | Capability handles, rights, revocation |

They are load-bearing for each other:

- Yield without Bound fails: a process that exhausted memory cannot be killed,
  because the killer needs memory too.
- Bound without Consent fails: a process can tamper with another's accounting.
- Consent without Yield fails: a process can hold a granted resource forever.

### Order I — Yield

1. **Bounded kill:** any process terminates within `T_kill = 250 ms`,
   regardless of what it is doing. Waits accept an explicit millisecond
   deadline and return `ETIMEDOUT`; a zero deadline is bounded to 60 s, so a
   blocked thread parks only itself and never stops the scheduler. Job control
   (ADR-0038) makes the kill a tree operation: kill a job, and its descendants
   die with it.
2. **Bounded detach:** the window close action is a control-plane operation
   handled by the supervisor. It works even when the application's event loop
   is frozen.
3. **Tree semantics:** kill targets a *job* (application + children), never a
   lone pid. Orphans cannot outlive their tree's budget.
4. **Escalation ladder:** ask (grace) → freeze (stop CPU, keep memory) → kill
   (reclaim everything) → force (kernel reclaims without cooperation).
5. **Preallocated teardown:** the kill path needs no allocation. A reserved
   pool guarantees the supervisor can always act.

### Order II — Bound

- Every process lives in a **Region**: an address space, a declared size
  (min/soft/hard), a trust label, and its handles.
- Every process belongs to exactly one **Job**: the budget unit. A job is a tree
  of regions (an application).
- Every page, handle, thread, and I/O operation is charged to its job.
- The **reserved system pool** (kernel, supervisor, compositor, input, storage)
  cannot be consumed by user jobs.
- **Latency classes:** input and compositor are deadline-scheduled; drivers are
  bounded-work real-time; applications are weighted fair-share.
- **Pressure ladder:** normal → warn → critical → emergency. Drop clean caches,
  drop discardable pages, throttle, kill the largest reclaimable region in the
  offending job, then the job itself as a last resort.
- **Victim policy:** least-recently-focused region in the job that caused the
  pressure. Deterministic and logged.

### Order III — Consent

- No ambient authority: no global pid scan, no `/proc/<pid>/mem`, no ptrace by
  default, no device access without a handle.
- Sharing is a handshake: request → grant of an *attenuated* handle
  (read-only, time-limited, revocable) → handle transfer → shared memory object.
- You may pass a weaker subset of your rights, never a stronger set.
- Revocation is immediate; every grant is logged and visible.

## Kernel objects

The kernel implements a small set of object types. Everything else is a
user-space service.

| Object | Purpose |
|--------|---------|
| `AddressSpace` | A page table root |
| `Thread` | A schedulable execution context |
| `Endpoint` | A message queue with rights (Mach-style port) |
| `MemoryObject` | Refcounted physical pages that can be mapped zero-copy |
| `Channel` | Paired shared-memory rings for bulk data |
| `Timer` | One-shot or periodic deadline |
| `Device` | An MMIO/IRQ/DMA grant |
| `Dir` | A directory subtree; the unit of path authority |
| `File` | An open file description: shared node, private offset |
| `Job` | A budget tree: frame/thread/child ceilings, freeze and kill scope |
| `Domain` | An isolated component: address space + handles + namespace |

Objects are referenced only through **handles** in a per-domain table. A handle
is `generation:47 | index:16` over a 64-entry table; the generation changes
whenever a slot is reused, so a stale handle fails instead of aliasing the new
object. Rights are a bitflag set. There is no global name for an object other
than the namespace entry that a service chooses to publish.

## Boot path

1. QEMU's multiboot loader enters the 32-bit stage-1 image
   (`boot/boot32.S`) at 0x10000 with paging off. QEMU's multiboot loader
   flattens the ELF's address range into one low-memory blob, so the stub is a
   separate small ELF and the flat 64-bit payload is placed at 1 MiB with a
   `loader` device. The stub therefore stays below the VGA window no matter how
   large the kernel grows.
2. Stage 1 builds two mappings of the first 1 GiB with 2 MiB pages: a bootstrap
   identity map and the higher-half kernel map at `0xFFFFFFFF80000000`. It
   enables PAE + long mode + paging, loads a 64-bit GDT, and jumps to the
   payload's physical entry at `0x100000`.
3. `kernel/entry64.S` immediately jumps to its linked higher-half address,
   loads the flat data segments, switches to its own stack with RIP-relative
   addressing, clears `.bss`, enables SSE, and calls the Rust `kernel_main`.
4. `kernel_main` proves it is running high, installs a higher-half GDT, then
   brings up serial, memory, the IDT, the scheduler, the timer, and the second
   CPU.
5. After the AP is online, the bootstrap identity map is removed and a TLB
   shootdown makes the AP drop its stale low mappings. From then on the kernel
   reaches physical memory only through the higher-half direct map.
6. Later: ACPI parsing, IPC, and the first real user-space `init`.

## Memory (M1)

- **Frames:** a bitmap over 4 KiB frames covers the 1 GiB direct map, the only
  range the kernel can address. Frames outside the firmware's available ranges,
  and everything below the physical end of the kernel image (stage 1, multiboot
  info, heap, bitmap, page tables), are reserved at boot. Every allocated frame
  is zeroed through the direct map before it is returned.
- **Per-CPU magazines:** each CPU keeps a small stack of free frames in front of
  the bitmap. Allocation pops from the local magazine and touches the global
  lock only to refill a batch; a full magazine flushes half back. This removes
  the single global allocator lock from the per-frame hot path, so a fault or a
  wake on one CPU does not serialize another CPU's allocation. Before `cpu::init`
  installs `gs:0`, every allocation goes straight to the bitmap.
- **Global reserve:** `RESERVE_FRAMES` frames are off-limits to user domains.
  `Domain::alloc_frame` refuses once the available count is at or below the
  reserve, so the kernel and the supervisor can always allocate even when a
  workload is consuming frames as fast as it can. The per-domain hard cap
  remains the primary bound.
- **Ownership state:** a byte per frame records `FREE`, `OWNED`, `CACHED`, or
  `RESERVED`. Allocating and freeing are compare-and-swap transitions, so two
  CPUs racing to free the same frame have one winner and the duplicate is
  ignored. A cached frame is counted as available; if the bitmap is dry,
  allocation steals from other CPUs' magazines before failing.
- **Paging:** four-level x86_64 tables. The kernel root lives in `.bss`;
  PML4[511] maps the first 1 GiB at `KERNEL_BASE = 0xFFFFFFFF80000000` with
  2 MiB pages. PML4[0] starts with a bootstrap identity map for the AP
  trampoline, sharing the same page directory, and is cleared once the AP is
  online. `map_page_in`/`unmap_page_in`/`translate_in` walk an explicit root
  physical address, so a domain can own its own PML4; the kernel wrappers keep
  using the kernel root. Page-table frames for a domain are charged to it.
  `map_page` and `unmap_page` split huge pages on demand and allocate page
  tables from the frame allocator. Entries store physical addresses;
  `phys_to_virt`/`virt_to_phys` bridge to the direct map. `invlpg` keeps the
  TLB coherent; splitting a huge page invalidates only the affected page
  instead of reloading CR3. `map_pages` maps a list of frames under one lock for
  bulk mappings.
- **Higher half:** the kernel is linked at `0xFFFFFFFF80100000`. The 64-bit
  entry starts at its physical alias, then jumps to the linked address before
  touching absolute data. The target uses LLVM's `kernel` code model, so static
  addresses are sign-extended 32-bit relocations covering the top 2 GiB.
- **Heap:** a 2 MiB first-fit free list over a static arena, behind a spinlock
  and exposed as `#[global_allocator]`, so `alloc`, `Vec`, and `Box` work in the
  kernel.
- **Boot self-tests:** distinct zeroed frames and reuse after free; map/unmap a
  fresh frame at 1 GiB; split the last 2 MiB of the low mapping and remap one
  4 KiB page; `Vec` push/read through the heap; assert `kernel_main` runs above
  `KERNEL_BASE`.

### Domains and quotas

A `Domain` owns an address space and an accounting budget. Every user domain
has a **soft** fair share and a **hard** cap, measured in 4 KiB frames. Frames are charged when allocated and uncharged when freed, so an
over-quota domain fails its own allocation and never drains another domain's
memory.

The soft share is enforced by reclaiming the domain's own memory. Frames are
grouped into **regions** with a monotonic focus stamp. Before a domain crosses
its soft share, `ensure_capacity` reclaims the least-recently-focused unpinned
region. Pinned regions (code, stacks, page tables) are never reclaimed. If no
region can be reclaimed, the domain may grow up to its hard cap; at the hard cap
`alloc_frame` returns `None`. This is ADR-0002's policy applied per domain:
under pressure, reclaim the least-recently-focused region of the job that caused
the pressure, never another job's memory.

The kernel domain is unlimited and is not charged. The boot self-test proves the
hard cap (pinned regions make allocation fail) and the soft reclaim order (the
colder region is freed, the warmer one survives).

Each user domain has two page-table roots. The **full root** copies the
kernel's `PML4[511]`, so ring 0 runs with the kernel image and the 1 GiB direct
map. The **KPTI root** maps only the kernel image (`0..kernel_end`) at
`KERNEL_BASE` with supervisor permissions and has no direct map; ring 3 runs on
it. It shares the kernel image's per-section page tables, so the entry window
inherits the same text-RX/data-NX rights. User pages are mapped into the full
root first and their PML4 entries are propagated to the KPTI root, so the two
roots share the low-half tables.
`Domain::with_address_space` creates the pair, `map_region` allocates, maps, and
records a pinned or reclaimable run, and dropping the last reference frees every
region and page-table frame.

`Thread` holds an `Arc<Domain>`. The scheduler installs the next thread's roots
and `RSP0`; reaping a dead thread drops the `Arc` and destroys the domain. The
low identity map is gone by the end of boot: it exists only until the AP has
left the real-mode trampoline. The kernel GDT and the APIC mapping both live
above `KERNEL_BASE`, so interrupt delivery no longer depends on low memory.

### Hardware hardening

Before `memory::init`, the BSP turns on `CR0.WP` and `EFER.NXE` (`enable_nx`),
because the mappings installed during memory bring-up carry read-only and
no-execute bits. After the memory and domain self-tests, `enable_hardening`
adds `CR4.SMEP`/`CR4.SMAP`. Each AP sets `EFER.NXE` in the real-mode trampoline
before it enables paging, then runs `enable_hardening` in `ap_entry`. Both
entry points assert that every bit they set actually stuck.

The direct map is built from 2 MiB `RW|NX` huge pages, so a pointer obtained
from `phys_to_virt` can never be executed. The kernel image shares that map, so
`paging::init` splits the image's huge pages and installs 4 KiB entries:
`.text` is `PRESENT` (read-only, executable), `.rodata` is `PRESENT | NX`, and
`.data`/`.bss` are `PRESENT | WRITABLE | NX`. There is no second, writable
alias of text. A `wx` self-test reads the leaf entries back during boot.

`NX` (bit 63) is also set on user stacks and data and cleared on user code. A
ring-3 test jumps to its NX stack; the page fault has `P=1` and `I/D=1`, which
the handler counts separately from the unmapped-page fault (`P=0`).

SMEP and SMAP are optional and only enabled when CPUID reports them. With SMAP
on, the kernel must not dereference user virtual addresses directly; a future
syscall layer needs range validation plus `STAC`/`CLAC`. The boot self-tests
that read user pages from ring 0 run before hardening for exactly this reason.

## Interrupts and time (M2)

- **IDT:** 256 entries, each pointing at a generated assembly stub. Vectors
  that push a CPU error code (8, 10–14, 17, 21, 29, 30) leave it in place;
  every other stub pushes a zero. A common stub saves the general-purpose
  registers, aligns the stack for the SysV call, invokes `interrupt_dispatch`,
  restores the registers, and executes `iretq`. Vector `0x80` is a DPL3
  interrupt gate so ring 3 can call it; `#DF` runs on IST1.
- **Privilege-aware frame:** the stub saves the general-purpose registers
  first, then checks the saved CS. A ring-3 entry executes `swapgs` so `gs:[0]`
  names the kernel `PerCpu`, then loads `kcr3` from `gs:8` so the handler runs
  with the full root. The epilogue loads `ucr3` from `gs:16` and swaps back
  only when returning to ring 3; a ring-0 interrupt does neither. The saved
  frame carries the extra RSP and SS slots that hardware pushes on a privilege
  change.
- **TSS and IST:** each CPU has a 64-bit TSS descriptor in the GDT. `RSP0`
  points at the kernel stack for the next ring-3 entry; IST1 points at a
  dedicated 8 KiB stack so a corrupt kernel stack still lets `#DF` report.
  Loading the GDT also runs `ltr` for the local CPU.
- **Exceptions:** fatal exceptions print the vector, RIP, error code, and CR2
  (page fault) over the panic serial path, then halt. `int3` is the boot
  self-test: it must reach the dispatcher and return.
- **LAPIC:** the APIC page is mapped uncached at `KERNEL_BASE + 0x4000_0000`;
  the legacy 8259 PIC is masked. The timer is calibrated against the ACPI PM
  timer (3.579545 MHz, q35 port `0x608`) over a 10 ms window.
- **Timer:** vector `0x40`, one-shot, divide by 1. Each expiry sends EOI,
  re-arms for 10 ms, advances the global clock from the ACPI PM timer, and asks
  the scheduler for a new thread. Any CPU may advance the clock: the PM reading
  is taken under the clock lock and a late CPU adds every elapsed tick, so the
  BSP is not a single point of failure for deadlines. A deadline wheel is a
  scalability improvement, not a correctness requirement.

- **Device interrupts:** vectors `0x50..=0x5F` dispatch to `irq::dispatch`.
  An `IrqLine` stores the GSI, vector, an interrupt counter, and a waiter list.
  A `DeviceGrant` owns its function's line, so the device handle carries the
  `WAIT` right and `SYS_IRQ_WAIT` resolves the grant's line. Discovery programs
  the I/O APIC entry masked; the first wait unmasks it, and revoking the device
  capability masks it again. The I/O APIC address and GSI base come from the
  ACPI MADT; the controller is mapped uncached one page past the local APIC and
  programmed with a masked-write-unmask sequence that is read back. The
  self-test routes a masked GSI and then uses a local self-IPI to prove the wake
  path; a ring-3 probe waits on the interrupt of the same grant it maps.
- **ACPI discovery:** early boot locates the RSDP through the multiboot config
  table or by scanning the EBDA and BIOS ROM, walks the RSDT/XSDT, and parses the
  MADT. The enabled local APIC IDs drive SMP bring-up (each AP is started
  serially with its own bootstrap stack), and the first I/O APIC supplies the
  controller address and GSI base. Tables above the 1 GiB direct map are read
  through a temporary scratch mapping.
- **PCIe discovery:** the MCFG table supplies the ECAM base and bus range. Each
  function's 4 KiB configuration page is mapped into a fixed kernel window
  (`KERNEL_BASE + 0x5100_0000`) for the read, serialized by a lock. The scan
  walks the root bus, follows PCI-to-PCI bridges to their secondary buses, and
  records the vendor/device/class, raw BARs, and IRQ line/pin for up to 32
  functions. The MCFG allocation array starts at offset 44, after the standard
  36-byte header and eight reserved bytes.
- **BAR sizing:** each function's memory decode is disabled, all ones are
  written to every BAR, and the mask is read back to recover the size. The
  original command register and BAR contents are restored before the scan
  continues. A 32-bit BAR is sized in 32 bits; a 64-bit BAR pairs with the next
  slot. Only a page-aligned power of two with an assigned non-zero base is
  considered grantable, so a mis-decoded BAR cannot become a giant mapping.
- **Device grant:** the scan produces an immutable `DeviceGrant` (identity,
  decoded BARs, IRQ pin/line). It is wrapped in `Object::Device` and installed
  as a capability carrying `DEVICE` rights (`MAP`, `READ`, `WRITE`, `GRANT`,
  `CONTROL`). `SYS_MMIO_MAP` requires `MAP|READ`, checks `WRITE` when the caller
  asks for a writable mapping, and maps the selected BAR at a user virtual
  address as `USER|NX|PCD|PWT`. The PCD/PWT pair selects the uncached memory
  type; `NX` means a BAR can never be executed. Only the owning domain can name
  the range, because the physical address is reachable only through the handle.
- **DMA remapping:** the ACPI DMAR names the remapping units and the PCI
  functions each covers. Discovery records every DRHD and both direct endpoint
  and type-2 sub-hierarchy scopes; `iommu::init` brings up every unit on PCI
  segment zero, mapping each register page uncached, requiring queued
  invalidation, preferring 39-bit second-level tables (three levels) with 48-bit
  as the fallback, and enabling translation with an empty root table. A function
  with no context entry cannot DMA at all, so the default is closed. A grant is
  attached to the unit whose direct or sub-hierarchy scope names its function,
  and a type-2 scope reaches every bus below the named bridge by walking the
  parent links recorded during PCI discovery (ADR-0035). Each `DeviceGrant`
  covers its function with one DID and one second-level page table; the context
  entry is present, fault-enabling, uses translation type `00b` (second-level
  walk, never pass-through), and points at an empty table until the owner maps a
  buffer.
- **DMA authority:** the same device handle carries DMA. `SYS_DMA_MAP` takes a
  device handle, a `MemoryObject` handle, first page, page count, and a
  write flag. It requires `MAP|READ` on the device (plus `WRITE` when the
  device may write) and `MAP|READ` on the object (plus `WRITE`). Only the object's frames
  are installed; device addresses start at `0x1_0000_0000` and are deliberately
  not physical addresses. `SYS_DMA_UNMAP` requires the exact range a previous
  map returned, and a writable range additionally requires `WRITE` on the
  device handle. A grant without a domain returns `EBADF`.
- **DMA revocation:** revoking the device lineage clears the function's context
  entry, submits a device-selective context invalidation and a domain IOTLB
  invalidation (with read/write drain when the unit advertises it), frees the
  second-level tables, and returns the DID. Revoking the *memory* lineage also
  removes every DMA window that lineage authorized: each mapping records the
  memory capability's revocation state, and grants register weakly so
  revocation can reach their domains. A revoked driver cannot keep
  bus-mastering into buffers it mapped before the revoke. If the unit does not
  confirm an invalidation, `unmap` keeps the mapping and its IOVA reserved and
  `detach` leaks the DID, tables, and frames instead of returning them for
  reuse behind a possibly stale translation. A wedged IOMMU costs memory, not
  isolation (ADR-0034, ADR-0065).
- **Coherence:** page tables and context tables are normal cached RAM. The
  driver writes them and `clflush`es each touched line before publishing the
  invalidation. QEMU does not advertise `ECAP.Coherent`, so this is required;
  the code takes the same path on every unit.
- **Proof:** a kernel self-test maps frames, checks a read-only leaf rejects a
  writable query, unmaps, and confirms the stale mapping is gone; it also maps a
  window under a fresh lineage, revokes the lineage, and proves the translation
  was pruned. A ring-3 `dma` probe maps two live ranges through `SYS_DMA_MAP`
  and waits while the monitor walks the second-level table and proves each leaf
  points at the memory object's frame. The probe then proves an unmapped device
  address, an out-of-range run, an empty run, writable DMA through a read-only
  memory handle, writable DMA through a device handle without `WRITE`, and
  unmapping a writable window with a read-only device handle are refused;
  revoking the memory grant leaves the device window already pruned (`EINVAL`
  on unmap), and revoking the device makes new maps and the old unmap fail with
  `EACCES`.
- **Real bus-master proof:** the synthetic probes validate the kernel's own
  tables, so the test rig also grants QEMU's `edu` function, a real PCI device
  with a 64-bit DMA mask. A ring-3 probe maps the grant's BAR and a four-page
  object, installs three live mappings, and has the device copy source ->
  internal buffer -> destination; the monitor requires that copy to arrive. The
  probe then points the device at the physical address of a kernel frame the
  driver was never handed, for both a read and a write. VT-d faults both, so a
  second destination never receives the secret and the kernel frame is
  unchanged. It then unmaps a live range, overwrites the frame from the CPU,
  and confirms the device can no longer read it. This turns the bound from "the
  bookkeeping says so" into a real device being refused by hardware translation
  and losing access after an unmap.
- **Bus mastering follows translation:** a grant enables memory decoding in the
  function's command register, but `pci::set_enabled(address, false)` clears
  the bus-master bit and it is set only after a DMA domain exists. A covered
  function therefore masters through its second-level table; an uncovered one
  cannot initiate DMA at all, even if firmware left the bit set.
- **MMIO proof:** a kernel self-test maps a fresh frame through a synthetic
  grant and checks the user mapping, while a ring-3 `mmio` probe maps the page,
  reads the kernel's seed, writes a tag, and has the monitor verify the tag
  through the direct map. The same probe waits on the grant's interrupt line,
  proving the device handle carries both MMIO and IRQ authority. It also proves
  a bad BAR index, a kernel address, and a clashing mapping are refused.

- **Ring-3 virtio console:** modern virtio-pci publishes its register regions
  through the PCI capability list, so discovery parses and validates the
  common, notify, ISR, and device-config capabilities against the BAR each
  names. The kernel writes that layout into a shared page and gives the console
  domain a device grant and a nine-page memory object. The driver maps the
  control BAR, negotiates `VIRTIO_F_VERSION_1` and, when offered,
  `ACCESS_PLATFORM`, installs receive and transmit split virtqueues in the
  device's VT-d domain, posts a receive buffer, and transmits a line. A host
  peer answers only after the transmitted line appears, and the monitor checks
  the device-written receive payload against a host-only signature, so both
  directions are proven by the device. The test rig enables
  `iommu_platform=on`; without it QEMU's virtio uses the system address space
  and bypasses the IOMMU.

- **Ring-3 virtio block:** the same parsed layout and five-page object drive a
  modern block function. The driver enables the request queue, reads sector
  zero, writes and flushes a pattern to sector 1, and reads it back with
  header/data/status descriptor chains. The test disk's sector zero carries
  `XERO-BLK-SECTOR0`, which is not in the user image; the monitor requires it in
  a proof slot, and the host greps sector 1 after QEMU exits, so both DMA
  directions and a real translated device write are proven. The driver does not
  exit after the proof: it publishes a stage word and serves bounded read,
  write, and flush requests from the filesystem servers. Each durable mount
  registers a two-page window that the driver installs in the device's VT-d
  domain, so sector bytes move between the server's mapping and the device
  without a driver copy. Only this process holds the device grant. See
  ADR-0064.

- **Interrupt-driven virtio:** device vectors route through the I/O APIC with
  the level bit set. The dispatcher masks after EOI and wakes every waiter; each
  `SYS_IRQ_WAIT` unmasks again, so an assertion between waits is re-evaluated.
  Both virtio drivers block on the grant's line, drain their own ISR, and accept
  the used ring only after a queue interrupt was observed. A shared GSI wakes
  every waiter, which filters by its ISR and queue state.

Still to come: XMM save/restore in the stubs, FADT parsing to replace the
hard-coded PM timer port, a deadline queue, interrupt remapping and ATS,
MSI/MSI-X and ACPI `_PRT`, a concurrent block service with reset recovery, and
the console control/multiport queues.

## Ring 3 and syscall entry

- **Segments:** the GDT holds kernel code/data at `0x08`/`0x10` and user
  code/data at `0x20`/`0x18` (selectors `0x23`/`0x1B`, DPL3). The TSS supplies
  the kernel stack on the privilege change.
- **Syscall ABI:** `syscall` is the normal entry. `IA32_STAR`, `IA32_LSTAR`, and
  `IA32_FMASK` are programmed on every CPU; an assembly stub switches to the
  running thread's kernel stack (tracked in `PerCpu`), builds the same frame the
  ISR path uses, and calls the shared `dispatch`. It returns with `sysretq`,
  except when `SYS_EXIT` has rewritten the frame for a ring-0 continuation, in
  which case it uses `iretq`. `FMASK` clears TF/IF/DF/IOPL/NT/AC on entry and
  the stub sanitizes the saved RFLAGS before returning. The legacy `int 0x80`
  gate remains for compatibility and for the ring-0 self-test. `SYS_PING`
  proves the path and `SYS_EXIT` ends the smoke test.
- **Fault signals:** an eligible ring-3 fault (`#DE`, `#UD`, `#GP`, `#PF`,
  `#AC`) selects the domain's handler and saves the complete interrupt frame,
  the user `RSP`/`SS`, and the blocked mask in the thread. Delivery writes a
  user restorer address below the interrupted stack, forces the ring-3
  selectors and safe flags, and enters the handler with `(signo, value)`.
  `SYS_SIGRETURN` restores the saved frame through the syscall path, so the
  faulting instruction retries. A default action keeps the fatal path.
  See `kernel/src/signal.rs` and ADR-0054.
- **Async signals:** `SIGUSR1`, `SIGUSR2`, and `SIGTERM` are posted to a job's
  members by `SYS_JOB_CONTROL` action 3 under the sender's `KILL` right. Each
  thread holds one atomic pending bitmask that coalesces repeats and is never
  inherited across `SYS_EXEC`; `SYS_SIGNAL` ops 2/3 set and get a mask whose
  bits outside the supported set are `EINVAL`. `deliver_pending` runs at every
  return-to-user boundary, syscall or interrupt, and takes the lowest pending
  unmasked bit, so a fault bit that is masked still uses the B6a fatal path
  rather than being queued. `post_signal` and `block_until` share a `SeqCst`
  pending/state protocol so a post racing a block cannot miss the wake, and
  process wait, IPC send/receive, and IRQ wait return `EINTR` when a signal is
  deliverable. Uncaught async signals terminate with status
  `0x516E0000 + signo`. See ADR-0055.
- **Alternate stacks:** `SYS_SIGNAL` ops 4 and 5 register and read a per-thread
  `[base, size)` alternate stack, and `SIG_ONSTACK` (bit 0 of the install
  flags) selects it for one handler. The restorer write uses the same
  fault-checked user copy as every other write, so an unmapped registration
  falls back to the interrupted stack instead of losing the signal. The thread
  records while it is on the alternate stack, so a nested delivery keeps the
  current stack and cannot overwrite the outer restorer slot; `SYS_SIGRETURN`
  restores the previous state. The range is bounded to 4 KiB–1 MiB below
  `USER_TOP`, and `SYS_EXEC` clears it. See ADR-0056.
- **User mappings:** `map_page`/`map_pages` propagate the `USER` bit through
  every level of the page-table walk, so a leaf mapping is reachable from ring
  3. `Domain::map_region` does the same in a domain root and propagates the
  top-level entry to the KPTI root. `USER` is not yet exposed to untrusted
  code; the first user threads run fixed programs in domain-owned frames.
- **Smoke test:** each ring-3 test is spawned with its own address space. The
  thread maps one code page and one NX stack page into that domain, sets
  `RSP0`, builds a ring-3 `iretq` frame on its kernel stack, switches CR3 to the
  KPTI root, and enters user mode. The program calls `SYS_PING` (which must
  return to user mode), then `SYS_EXIT`; the handler rewrites the frame to a
  ring-0 return on the same kernel stack, and the thread exits. The domain,
  including its user pages and page tables, is freed when the thread is reaped.
  This exercises the TSS stack switch, `swapgs`, the CR3 pair, the DPL3 gate,
  and the user page-table bits end to end.
- **Faults kill the thread, not the kernel:** an exception whose saved CS says
  ring 3 increments a user-fault counter and calls `thread::exit` instead of
  halting. The rest of the system keeps running and the scheduler reaps the
  dead thread. Kernel-mode faults still halt. A second smoke test enters ring 3
  at an unmapped address in its own, otherwise empty domain and proves the kill
  path; the monitor waits for the counter and reports `userfault: ok`. A third
  test jumps to an NX stack and is counted separately, so `nx: ok` proves the
  no-execute bit is live.
- **User pointers:** the kernel never dereferences a raw user pointer.
  `user::validate_in` proves that every page in a range is below `USER_TOP`,
  present, and has the `USER` bit in the caller's domain; a write also needs
  `WRITABLE`. The whole range is walked under one paging-lock acquisition
  (`pages_have_flags`), so a 40-byte message or a syscall string does not take
  the lock once per page. `copy_from_user` then disables interrupts, raises
  `AC` with `STAC`, copies into a kernel buffer, clears `AC` with `CLAC`, and
  restores the flags. The ISR stub clears `AC` on every ring-3 entry, so a user
  cannot leave SMAP disabled for the kernel.
- **`SYS_WRITE`:** `rax=2`, `rdi` is a user pointer, `rsi` is the length. The
  handler copies at most 256 bytes to the console and returns `EFAULT` for a
  rejected range or `EINVAL` for an oversized request.
- **First init:** `user/init.S` is linked at `0x400000`, flattened by the build
  script, and embedded in the kernel. The loader maps the image read-only and a
  four-page NX stack, copies the bytes through the direct map, and enters ring 3.
  Init writes a message, proves a kernel pointer and an unmapped pointer are
  both rejected, pings, and exits. The monitor reports `init: ok`.
- **Reaper test:** the monitor spawns four threads that exit immediately and
  waits for the live-thread count to fall back, so the teardown path is
  exercised at runtime rather than only in the deterministic free-path check.

## Capabilities and IPC (M5)

- **Handles:** a domain owns a fixed 64-entry table. A handle is
  `generation:47 | index:16` with a 1-based index; each entry pairs an
  `Arc<Object>` with a `Rights` mask (`SEND`, `RECV`, `GRANT`, `CONTROL`, and
  the memory/namespace/process rights) and the generation it was issued with.
  Installing or closing a slot bumps its 47-bit generation, so a stale handle
  returns `EBADF` instead of naming a reused slot; a slot would have to be
  reused 2^47 times before an old handle could alias. A live handle without the
  requested right returns `EACCES`. There is no global object name.
- **Attenuation:** `SYS_ATTENUATE` (17) takes a handle and a rights mask. The
  kernel rejects undefined bits and an empty mask with `EINVAL`, rejects a
  request that is not a subset of the handle's own rights with `EACCES`, and
  installs a new handle carrying only the requested subset. A caller can never
  use this to add authority it did not already hold.
- **Revocation:** every capability created by `install_cap` opens a revocation
  lineage, and attenuation shares that lineage rather than forking a new one.
  `SYS_REVOKE` (18) requires `CONTROL` and marks the whole lineage revoked, so
  the caller's own handle, every attenuated child, every handle a receiver
  installed from a transfer, and every handle resolved from a namespace entry
  all stop working at once. Revocation is checked in `Cap::allows`, which is
  the single gateway every syscall and lookup uses, so a revoked handle cannot
  slip through a path that forgot to check it. The same `Cap::revoke` path used
  by `SYS_REVOKE` also runs for a namespace rebind, so no revocation can stop
  lookups while leaving a page-table entry alive (ADR-0034).
- **Mappings follow revocation:** a mapping records the lineage that created
  it. `SYS_REVOKE` also walks a registry of live domains and removes every
  mapping whose lineage is revoked, then flushes the other CPUs with a bounded
  TLB shootdown. A revoked lineage cannot install a new mapping even if a stale
  handle reaches the path. Revoking a driver therefore removes the BAR it had
  already mapped, instead of leaving a live PTE behind (ADR-0029).
- **Reclaim waits for an acknowledged generation:** a pruned mapping is
  quarantined, not freed. Its frames and object stay pinned until a
  generation-tagged shootdown is acknowledged, and a mapping registered while
  one is active waits for a later generation, so a delayed or missing
  acknowledgement can never let a frame be reused behind a stale translation.
  The `tlbm` boot self-test proves the single-initiator gate refuses an
  overlapping shootdown, that generations advance, and that quarantined frames
  survive until their own generation is acknowledged.
- **No success after a racing revoke:** `map_object` and `map_mmio` record the
  run and then re-check the lineage that authorized it. If a revoke landed
  while the PTEs were being installed, the call prunes the revoked run and
  returns failure; a revoke that records the mapping first removes it from the
  other side. The re-check runs without the mappings lock held, because the
  prune can shoot down remote TLBs (ADR-0035).
- **W^X at the object boundary:** `SYS_MAP` refuses a request that is both
  writable and executable with `EACCES`, and the first writable or executable
  mapping fixes the `MemoryObject`'s role for the rest of its life. A second
  mapping may be read-only or the same role, never the opposite, so one object
  cannot be writable in one domain and executable in another. Loaded code stays
  read-only and executable, data and stacks stay writable and `NX` (ADR-0043).
- **Object lifetime:** closing a handle clears its slot. The object is freed
  when the last `Arc` goes away, which happens when every holding domain has
  closed it or been destroyed. Objects a domain can name are created through
  `Object::try_arc`, which charges a global budget of 512 live objects and
  returns `ENOMEM` at the limit; `Drop` returns the charge. Before a namespace
  entry or a queued capability adds a strong edge, `cap::reaches` walks the
  graph and refuses an edge that would close a cycle. Repeated cycles therefore
  cost at most the budget, not the kernel heap (ADR-0034).
- **Endpoint:** a bounded queue (default eight messages) of four `u64` words.
  If a receiver is blocked, `send` hands the message directly to that thread and
  wakes it; otherwise it appends to the queue. A full queue blocks the sender,
  and `recv` wakes a blocked sender when it drains one. An empty queue blocks
  the receiver.
- **Blocking:** `send`/`recv` register the calling thread on the endpoint and
  call `yield_now`, which saves and restores the caller's interrupt state around
  `schedule`. A `Blocked` thread stays out of the run queue until a wake
  transitions it back to `Ready` and pushes it onto its pinned CPU. The endpoint
  lock covers the queue and both wait lists; a blocked syscall still holds the
  endpoint `Arc`, so the object outlives the wait.
- **Deadlines:** a blocked call may carry a timeout in milliseconds (`0` blocks
  forever). The thread's absolute deadline is published in a global blocked
  list before its state flips to `Blocked`. Every CPU's timer scans that list
  and claims `Blocked -> Ready` with a compare-and-swap, so exactly one wake
  wins and a real delivery is not reported as a timeout. The woken call removes
  itself from the endpoint wait list before returning, so a peer cannot hand a
  message to a call that has already given up.
- **Cross-CPU wakeups:** waking a thread parked on another CPU pushes it onto
  that CPU's run queue and sends a reschedule IPI (vector `0x42`). The target
  clears a coalescing flag, acknowledges the APIC, and runs the scheduler, so a
  woken thread does not wait for the next timer tick. Repeated wakeups while an
  IPI is in flight collapse into one.
- **Syscalls:** `SYS_ENDPOINT_CREATE` (3), `SYS_SEND` (4), `SYS_RECV` (5),
  `SYS_CLOSE` (6), and `SYS_SEND_CAP` (7). `SYS_SEND` takes four words in
  registers plus a timeout in `r9`. `SYS_RECV` takes a timeout in `rdx` and
  copies five words to a validated user pointer: the new handle for a
  transferred capability (or zero), then the four message words.
- **Transfer:** `SYS_SEND_CAP` moves a capability out of the sender's table
  (requiring `GRANT`) into the message; the sender's handle stops working. The
  receiver's `SYS_RECV` installs it under a fresh handle with the same rights.
  A full receiver table returns `ENOMEM` before the message is consumed, so the
  capability stays queued.
- **Bootstrap:** the kernel installs `RECV|GRANT` in the server domain and
  `SEND|GRANT` in the client domain, then passes each handle in `rdi`. The
  client sends a tagged message, creates an endpoint, and transfers its handle;
  the server receives a new handle and uses it. Both then attempt the operation
  they were not granted and must see `EACCES`, so the monitor's `ipc: ok` proves
  the rights split, not just message delivery. The client also proves the moved
  handle returns `EBADF`.
- **Init check:** `init` creates an endpoint, closes it, and checks that the
  closed handle returns `EBADF`; the monitor reports `endpoint handle ok`.
- **Blocking proof:** a kernel sender and receiver share a one-slot endpoint.
  The sender's second message blocks until the receiver drains the first, so
  `ipc: ok (blocking)` exercises the wake path independently of the user test.

## Processes and supervision (M7)

- **Spawn:** `SYS_SPAWN` copies a flat image from a validated user range into
  fresh code frames in a new domain, maps a four-page NX stack, installs an
  `Object::Process` handle in the parent, and starts the child at `CODE_VIRT`.
  A full handle table fails before the child is enqueued.
- **Exit and wait:** the first `SYS_EXIT` or ring-3 fault records the status on
  the process and wakes every waiter; later exits are ignored. A fault status
  carries `FAULT_STATUS_BASE + vector`. `SYS_WAIT` validates its status
  destination, registers under the process lock, and blocks with the usual
  deadline rules.
- **Supervisor demo:** `init` spawns a worker that faults, requires a nonzero
  status, then spawns a clean worker and requires zero. The monitor reports
  `xero: supervisor ok`, proving creation, crash containment, status delivery,
  and restart entirely from ring 3.
- **IRQ wait:** `SYS_IRQ_WAIT` takes a device handle (or a standalone IRQ
  handle) and a timeout, and returns the line's interrupt count. The kernel
  self-test routes a vector and uses a self-IPI to wake a blocked waiter; the
  ring-3 `mmio` probe does the same through its device grant.

## ELF loading (M10)

- **Syscall:** `SYS_SPAWN_ELF` is 40. `rdi` is the image pointer, `rsi` the
  byte length, and `rdx` a job handle (0 selects the caller's job, otherwise
  `SPAWN` is required). The kernel copies the range with `copy_from_user` into
  a bounded buffer and parses the kernel copy; no user pointer is dereferenced.
- **Accepted image:** ELF64, little-endian, `ET_EXEC`, `EM_X86_64`, 1–16
  program headers, at most 8 `PT_LOAD` segments, and at most 64 mapped pages
  including `.bss`. The file is capped at 192 KiB (`MAX_IMAGE_BYTES`), the
  same as the flat spawn path — raised for the 165,664-byte pinned busybox;
  the 64-page mapping ceiling is unchanged and busybox maps 43 pages. File ranges must be inside the image, page-congruent,
  and `p_filesz <= p_memsz`; segment page ranges must not overlap. A
  segment's page range must start at or above `MMAP_FLOOR`, end at or below
  `USER_TOP`, and stay out of both the native stack and the 16-page Linux
  stack region.
- **Rights:** each segment is mapped with exactly its header rights. x86 has no
  per-page read bit, so `PF_R` is required; `PF_W` selects a writable mapping;
  a segment without `PF_X` is mapped `NX`. A `PF_W | PF_X` segment is refused
  with `EACCES` before any frame is allocated. The loader cannot upgrade a
  read-only or non-executable segment.
- **Layout:** the loader copies `p_filesz` bytes into fresh frames and zeroes
  the `p_memsz - p_filesz` tail through the direct map. `e_entry` must lie in
  an executable segment. A four-page NX stack is mapped just below `USER_TOP`,
  and the child enters ring 3 at `e_entry` with that stack.
- **Lifecycle:** the child domain is created with `Domain::with_job`, charged
  to the selected job. A killed job returns `EKILLED`; a full handle table or a
  frame-allocation failure returns `ENOMEM` and does not leave a live child.
- **Proof:** the ring-3 `elfprobe` loads a real linked payload built by
  `kernel/build.rs`, requires status 0, and the payload proves its `.bss` is
  zero and writes through `SYS_WRITE`. The probe also requires `EINVAL` for a
  truncated and a garbage header, and `EACCES` for the same image with its
  executable `PT_LOAD` marked writable. The monitor reports
  `elf    : ok (entry, w^x, bad header)`.
- **Deferred:** `PT_INTERP`/`ld.so`, PIE and relocations, `PT_GNU_STACK`,
  program arguments, and file-backed demand paging. See ADR-0040.

## Exec and inherited handles (M10 B2/B3, ADR-0041)

- **`SYS_EXEC` (41):** `rdi` is the image pointer and `rsi` the byte length.
  The image is copied into a bounded kernel buffer and parsed by the same
  `elf::parse` used by spawn. The calling process keeps its domain, job, and
  entire handle table; only the private image regions change. Old regions are
  detached (PTEs cleared, frames retained) before the new image is mapped so a
  refusal can restore them. On success the old frames are freed and the return
  frame is rewritten to resume at the new `e_entry` with a fresh four-page NX
  stack and no inherited general registers.
- **Rollback:** `EINVAL` (malformed image or a segment/stack collision with a
  surviving shared mapping) and `EACCES` come before any detach. If mapping the
  replacement or writing its bootstrap fails, the partial new regions are
  released, the detached old frames are remapped, and the syscall returns
  `ENOMEM` with the old image still runnable. Detach and the partial-release
  path clear leaf entries with `unmap_page_in`, which keeps the page tables
  allocated, so restoring the old image writes into tables that already exist
  and needs no frame allocation. If a concurrent revocation nevertheless makes
  the restore fail, exec returns an internal `EROLLBACK` and the process is
  killed with a fault status rather than resumed on a partial image. The
  `exec-rb` boot self-test arms a one-shot failure of the second replacement
  segment, proves the first segment was released, and checks that the old image
  comes back in its original frames with the domain accounting balanced.
- **Bootstrap header:** a fresh stack reserves the top 2048 bytes. `rsp` points
  at a five-word header — magic, `argc`, `argv`, `envp`, handle count. The
  inherited handle numbers follow at offset 40, then the `argv` pointer array and
  NUL-terminated strings. ELF, exec, and the extended flat-spawn path all use
  this layout.
- **`SYS_SPAWN_FDS` (42):** `rdi`/`rsi` image, `rdx` job handle (0 selects the
  caller's job), `r10` handle-array pointer, `r8` count in `0..=8`. Every handle
  is resolved with `Rights::GRANT` before the child is created and cloned with
  `Cap::clone` in list order, preserving rights and the shared revocation cell
  (no fresh lineage). A bad or ungrantable handle returns `EBADF`/`EACCES` and
  creates no child, no process handle, and no partial child table.
- **Extended `SYS_SPAWN_IN` (24):** bit 63 of `rdx` selects a 48-byte
  `spawn_in_extra` block in `r9`; the low 63 bits stay the job handle, and `0`
  selects the caller's job. The block carries a magic/version, up to eight
  handles, and up to eight arguments. Version 1 has no environment ABI, so both
  envp fields must be zero. Every field and handle is validated before a child
  exists. The extended child gets the ELF stack layout and `xeroboot` header;
  legacy callers keep the old flat entry layout because their `r8`/`r9`/`r10`
  are still ignored. See ADR-0062.
- **Frame accounting:** `Domain::detach_regions`/`restore_regions`/
  `release_detached` move frames without dropping them until a successful exec.
  `Domain::owned_frames` (region frames plus page tables) and
  `Domain::accounting_balanced` prove `charged() == owned_frames()` after exec;
  the monitor only reports success when the old image released frames and the
  charge did not grow.
- **Proof:** the ring-3 `execprobe` spawns `fds_child` with two descriptions,
  checks the child read and write, the shared offset and a fresh descriptor's
  independent offset, `EACCES` for an attenuated handle without `GRANT`, and
  `EACCES` for a writable-executable exec image while the caller keeps running;
  it then execs `exec_elf`, which opens `hello` through the inherited directory
  handle and prints `xero: exec ok`. Monitor lines:
  `fds    : ok (child reads, parent sees write)` and
  `exec   : ok (image replaced, handles kept)`.
- **Not implemented:** `SYS_FORK`. Implicit authority duplication would copy the
  address space and every handle without an explicit grant; the handle list plus
  exec covers the shell use case. `argv` arrived in B5; `envp`, close-on-exec,
  and descriptor renumbering are still deferred. See ADR-0041 and ADR-0045.

## Rust userland (M10 B4, ADR-0042)

- **Build:** `user/` is a separate cargo workspace with `libxero` and
  `rust_hello`. The Makefile builds it before the kernel and passes the finished
  ELF to `kernel/build.rs` as `XERO_RUST_HELLO_ELF`; build.rs copies the file
  for `include_bytes!` and never invokes cargo, so the kernel's workspace lock
  is never re-entered. `-Zbuild-std=core` builds `core` from the pinned
  `rust-src`; no target or crate is downloaded.
- **Target:** `x86_64-xero-user.json` is static, non-PIE, `code-model: small`,
  panic-abort, and red-zone-disabled. GCC links with
  `-nostdlib -static -no-pie -Wl,-e,_start -Wl,-Ttext=0x400000`, producing the
  same `ET_EXEC` shape as the assembly user images: code at `0x400000`, no
  interpreter, no relocations, no TLS.
- **Library boundary:** `libxero` is `#![no_std]`, has no `alloc`, and exposes
  one syscall primitive plus wrappers for `exit`, `write`, `open`, `read`,
  `file_write`, `seek`, `create`, `unlink`, `close`, `spawn_elf`,
  `spawn_elf_args`, `exec`, `exec_args`, `spawn_fds`, `spawn_fds_args`,
  `spawn_in_fds`, `spawn_in_fds_args`, `mmap`, `munmap`, `wait`,
  `namespace_create`, `bind`, `lookup`, `memory_create`, `map`, and `unmap`.
  Wrappers return `Result<T, i64>` with the kernel's negative errno and never
  panic on a bad handle or path. `_start`, the panic handler, and the `mem*`
  glue live in the library; the demo contains no assembly.
- **Entry:** `_start` passes the incoming `rsp` to Rust as `BootInfo::base`
  (B5, ADR-0045). `BootInfo` reads the fixed header — `magic`, `argc`, `argv`,
  `envp`, handle count — and then the handles and NUL-terminated arguments that
  follow it in the top stack page. `boot.handle(0)` is the first inherited
  handle, `boot.arg(n)` is one argument, and `boot.args()` iterates. A plain
  `SYS_SPAWN_ELF` child still has a valid header with `argc = 0` and no handles.
- **Ambient path:** `SYS_WRITE` is still an ambient console debug channel, not a
  capability, and `libxero::write` documents that. Every other wrapper needs the
  handle its operation requires; there is no global filesystem root or process
  namespace.
- **Proof:** the flat `rustprobe` assembly image embeds the stripped Rust ELF.
  It loads it once with `SYS_SPAWN_ELF` (no handles) and once with
  `SYS_SPAWN_FDS` (the seeded read-only directory). The second run opens
  `hello`, reads, seeks, reads again, closes, prints `xero: rust userland ok`,
  and exits 0. The monitor reports `rust   : ok (libxero, static ELF)` in
  domain 19. See ADR-0042.

## Process arguments and the shell (M10 B5, ADR-0045)

- **Bootstrap header:** `STACK_BOOTSTRAP_BASE` is `STACK_TOP - 2048`, inside
  the existing top stack page. Five words are `magic` (`xeroboot`), `argc`,
  `argv`, `envp` (zero for now), and the inherited handle count. Handles start
  at `rsp + 40`; `argv` points at a NUL-terminated pointer array followed by
  NUL-terminated strings. The kernel refuses a spawn whose handles or arguments
  do not fit instead of truncating.
- **Argument block:** a user pointer names `count` followed by
  `(pointer, length)` pairs. `SYS_SPAWN_ELF` receives it in `r10`, `SYS_EXEC` in
  `rdx`, and `SYS_SPAWN_FDS` in `r9`. The kernel copies and validates every
  string before it creates a child or detaches the old image. A null pointer
  means no arguments; callers must zero the register.
- **Bounds:** at most 8 arguments, 128 bytes each, no embedded NUL, and no read
  outside the caller's mapped pages. `SYS_EXEC` validates arguments before its
  detach, so a refused exec leaves the caller with its old `argv` and image.
- **Library:** `BootInfo`, `ArgBlock`, `spawn_elf_args`, `spawn_fds_args`, and
  `exec_args`. The no-argument wrappers call the same paths with an empty list.
- **Shell:** `user/xsh` runs a script file because there is no ring-3 console
  input. Built-ins are `echo`, `cat`, `run`, and `linux`; `run` and `linux`
  share one loader that maps a fixed 192 KiB / 48-page image range, reads a
  static ELF through the kernel's `MAX_IMAGE_BYTES` ceiling with a one-byte
  overflow probe, spawns it with the shell directory handle and `argv`, waits,
  and reports the status. `run` keeps native spawn semantics; `linux` spawns
  with `PERSONALITY_LINUX | PERSONALITY_LINUX_ROOT` and passes the shell's
  directory handle in `r9` as the child's Linux root. Domain 20's `shellprobe`
  passes `["xsh", "script", "boot.sh"]`; the script executes `echo`, `cat
  hello`, `run child alpha beta`, and `linux bin/xh bb.sh`, so the native child
  prints `xsh-child: argc=3 argv: child alpha beta` and busybox prints
  `xero: shell busybox ok` and `xero: shell busybox cat ok`. Monitor line:
  `shell  : ok (argv, exec child)`.
- **Still absent:** `SYS_FORK`, an environment, quoting/pipes/redirection, and
  interactive input. Arguments carry data, not authority; `spawn_fds` remains
  the only way to give a child a handle.

## Linux syscall personality (M11, ADR-0072)

- **Selection:** `PERSONALITY_LINUX` (bit 63 of `r8`) on `SYS_SPAWN_ELF` (40)
  and `SYS_EXEC` (41) marks the domain; `SYS_PERSONALITY` (43) reads it back
  and has no set operation. A fresh image starts with `r8` zero, so the bit is
  only ever set by a caller that asks for it. The personality is a `u8` on the
  domain, inherited by `fork` and kept by `exec`. `PERSONALITY_LINUX_ROOT`
  (bit 62) on `SYS_SPAWN_ELF` names a caller-held `LOOKUP` directory handle in
  `r9` that is installed as the Linux child's root; it is rejected with
  `EINVAL` without bit 63 or for a non-directory handle, and `SYS_EXEC` masks
  bit 62 off because exec keeps the installed root.
- **One trap:** the syscall entry checks ring 3 and the personality, then calls
  `linux::dispatch` instead of the native dispatch. Because the check precedes
  the read of `rax`, the two number spaces cannot collide: a Linux program
  cannot reach a native syscall by number, nor a native program a Linux one.
  An unimplemented number returns `-ENOSYS`, never a silent zero.
- **Errors:** `linux::errno` maps each kernel-internal code the personality can
  produce to its Linux value and falls back to `EIO`, so a Linux program never
  sees a number only xero defines. `abi::errno::fail` negates it for `rax`.
- **Authority:** the descriptor table (`kernel/src/linux/fd.rs`) is bounded to
  64 slots and allocated only for a Linux domain. A slot holds the console,
  `/dev/null`, a `Cap` on an open file or directory, or one end of a pipe;
  `root` is the directory absolute paths resolve against and survives `exec`
  except for close-on-exec slots. An fd grants no authority the domain did not
  already hold, and the last close drops the capability with it. `xsh`'s
  `linux` built-in binds the child's root to the shell's own directory
  capability, so `/bin/xh` and its sibling redirectors resolve inside that
  seeded subtree only.
- **Initial stack:** `kernel/src/linux/start.rs` writes `argc`, `argv`, `envp`,
  and the auxiliary vector at a 16-byte-aligned `rsp`, one stack page at a
  time, with `AT_PAGESZ`, `AT_PHDR`, `AT_PHNUM`, `AT_RANDOM`, and `AT_ENTRY`
  present. A Linux process gets sixteen stack pages (`LINUX_STACK_PAGES`)
  instead of four, and anonymous mappings stop one page below the stack base
  (`MMAP_TOP`) so heap and mappings cannot meet without exhausting frames.
- **Files and pipes:** `open`/`openat`, `read`, `write`, `readv`/`writev`,
  `close`, `lseek`, `stat`/`fstat`/`lstat`/`newfstatat`, `getdents64`,
  `mkdir`/`rmdir`, `unlink`, `rename`, `readlink`, `getcwd`, `fcntl`,
  `dup`/`dup2`/`dup3`, `access`, and `pread64` run against the same
  capabilities the native ABI uses. Pipes are a
  bounded 4 KiB ring whose EOF and `EPIPE` follow the live end counts.
  `/dev/null` and `/dev/tty` are matched as exact absolute paths after the
  root capability is asked and before ordinary resolution, so a domain with no
  filesystem authority finds no devices either. `st_ino` reports a stable
  monotonic node identity or a proxy-tagged authority identity, never a heap
  pointer; console, null, and pipe ends use fixed synthetic inode values.
- **Processes:** `fork`, `vfork`, and `clone` inherit the personality, the
  descriptor table, and the root; `execve` replaces the image in place and
  drains close-on-exec slots; `wait4` reports status or signal death; `kill`
  reaches a pid; `getpid` is stable.
- **Busybox proof:** the probe root seeds `/bin/busybox` (the pinned
  165,664-byte static musl build) plus redirector ELFs at `/bin/xh`, `/bin/ls`,
  and `/bin/cat`. `/bin/xh` rewrites `argv[0]` to `sh` so busybox's shell applet
  runs under xero's name; `/bin/ls` and `/bin/cat` re-exec with `argv` untouched
  so busybox dispatches on the PATH-searched name. Seeds are charged to a
  separate `MAX_SEED_FS_BYTES` (256 KiB) ceiling with `MAX_TMPFS_BYTES` at
  512 KiB; ring-3 creations stay on the job's 64 KiB share. `writev`/`readv`
  gather and scatter iovec segments (musl stdio flushes through `writev(2)`).
- **Signals and TLS:** `arch_prctl` records a per-thread FS base the scheduler
  installs on every switch, `fork` carries into the child, and `execve` clears;
  `ARCH_SET_FS` rejects a base at or above `USER_TOP` or unmapped in the calling
  domain with `EPERM`. `rt_sigaction` takes the 32-byte Linux struct with
  `SA_RESTORER` and stores `sa_mask` alongside the action (with
  `SIGKILL`/`SIGSTOP` stripped), returning it on readback; delivery applies
  that mask while the handler runs, and `rt_sigreturn` restores the context,
  including on a `fork`ed child. `exec` clears every general-purpose register
  in the replacement frame. `rt_sigprocmask` takes an 8-byte set in `r10`,
  strips `SIGKILL`/`SIGSTOP`, and writes the old mask back before applying the
  new one. Delivery is at the return-to-user boundary.
- **Startup calls:** `getuid`/`getgid`/`geteuid`/`getegid` return `0`;
  `getppid` reports a weak parent or `0`; `set_tid_address` returns the tid and
  stores nothing; `set_robust_list` returns `0`; `rseq` returns `-ENOSYS`;
  `prlimit64` enforces `RLIMIT_NOFILE` and reports other limits as
  `RLIM_INFINITY`; `getrandom` returns bounded timer-and-address bytes because
  there is no entropy pool.
- **`mprotect`:** `paging::protect_pages_in` verifies every page of the range
  is present before writing any of them, then rewrites only the permission bits
  of each leaf under one paging-lock acquisition, keeping frame, A/D, and cache
  bits, and issuing `invlpg` per page. A hole refuses the whole run. The TLB
  shootdown happens outside the lock. `W^X` is enforced as in `mmap`; `PROT_NONE`
  degrades to read-only plus no-execute because x86 has no read-disable bit
  below supervisor level. `mmap`, `munmap`, `brk`, and `mprotect` check lengths
  and address spans with overflow-safe arithmetic before rounding or walking,
  and `MAP_FIXED_NOREPLACE` refuses an occupied range with `EEXIST`.
- **Proof:** `user/linuxprobe.S`, spawned by a native supervisor with
  `PERSONALITY_LINUX`, runs 47 stages (fail codes 1–79) covering the stack,
  number space, descriptors, files, pipes, processes, signals, TLS, the
  startup calls, the pinned static busybox (`xh -c`, `ls`, `cat`, pipelines,
  console output), and `writev`/`readv`; it prints `linux-abi: misc ok (...)`
  and `linux-abi: busybox ok (...)`, and `make test` requires every marker on
  every boot.

## Host package tooling (xpm)

`tools/xpm` packs immutable native bundles (`xero-1`) and manages the host
store. Record mode 3 marks an executable static ELF64 x86-64 image; packing
validates the kernel loader's bounds (192 KiB, 16 program headers, 8 load
segments, 64 mapped pages, W^X, address floor, stack non-overlap), and export
restores `0755`. Mode 1 (regular file) and mode 2 (directory) remain
compatible in format version 1. On Linux, packing walks opened directory
handles and checks regular-file type, hard-link count, and executable
classification on the opened descriptor, and export writes through directory
handles created from the bound destination with
`O_DIRECTORY | O_NOFOLLOW` and files with `O_CREAT | O_EXCL | O_NOFOLLOW`, so a
symlink swap cannot redirect an exported record. The pinned 165,664-byte
busybox packs, verifies, imports, activates, exports, and store-verifies as a
mode 3 record byte for byte.

## Jobs, budgets, and kill (ADR-0038)

- **Attribution:** every `Domain` is constructed with exactly one `Arc<Job>`,
  and every `Thread` inherits it. Boot domains and the kernel live in the
  unlimited root job; `SYS_SPAWN` keeps a child in the caller's job, and
  `SYS_SPAWN_IN` moves it into an explicit job handle.
- **Budgets:** a job counts frames, thread records, and child jobs. Charges are
  CAS admissions taken before the resource and released when it is freed; a
  child's requested ceilings are clamped to what the parent has left. A domain
  under its own hard cap still fails when the job has spent everything.
- **Tree:** a job holds its children weakly and a child holds its parent weakly,
  so handles and domains own lifetime, not the tree. `MAX_JOBS` (64) caps
  admission. `kill`, `freeze`, and `thaw` walk the live children.
- **Lifecycle:** `kill` is terminal. `freeze` holds CPU work without releasing
  memory; the scheduler parks the running thread and any ready candidate from a
  frozen job in a distinct `Parked` state, and `thaw` unparks those threads.
  A global frozen-job counter reduces the selection check to one relaxed load
  while nothing is frozen.
- **Enforcement:** frame allocation and thread admission check the job ceiling;
  `block_until` returns `EKILLED` for a killed job; the scheduler reaps a killed
  running thread with `KILLED_STATUS` and reclaims a killed ready thread before
  it runs; the syscall fast path stops a thread woken by a kill before it
  returns to ring 3. `send`, `recv`, `irq::wait`, and `Process::wait` remove
  their own wait-list entry after a kill wake, so a reaped record cannot be
  woken later.
- **Syscalls:** `SYS_JOB_CREATE` (22), `SYS_JOB_CONTROL` (23), and
  `SYS_SPAWN_IN` (24); rights `SPAWN` (1 << 11) and `KILL` (1 << 12).
- **Proof:** the ring-3 `jobs` probe fills a six-thread job with a
  self-spawning bomb until `ENOMEM` while it keeps running, proves a child
  spawned into a frozen job does not exit until the thaw, and proves a killed
  job drops every child with `KILLED_STATUS` and refuses new work with
  `EKILLED`. The monitor also requires the scheduler's killed-thread counter.

## Memory objects and zero-copy (M6)

- **Object:** a `MemoryObject` owns a list of zeroed physical frames and a
  `Weak<Domain>` back to the domain that paid for them. The weak link avoids a
  cycle when a domain holds a handle to its own object. The last reference
  frees the frames through the owner, or through the global allocator if the
  owner was already destroyed.
- **Accounting:** the creator is charged for every frame, so a memory object is
  subject to the same soft and hard quota as a normal allocation. Mapping
  domains pay only for any page-table frames they need.
- **Mapping:** `Domain::map_object` writes PTEs for the object's frames and
  records the range in a separate `Mapping` list. Teardown and explicit
  `SYS_UNMAP` clear those entries without freeing the frames; the object frees
  them. A map fails if the range is zero, unaligned, or already mapped, so a
  caller cannot shadow code or another object, and it fails if the object's
  fixed write/execute role conflicts with the request.
- **Rights:** `MAP` and `READ` are required to map. A writable map also requires
  `WRITE`; an executable map requires `EXEC`. Non-executable mappings set `NX`.
- **Syscalls:** `SYS_MEMORY_CREATE` (8) allocates up to 1024 pages and returns a
  handle; `SYS_MAP` (9) maps it at a user address with write/execute flags;
  `SYS_UNMAP` (10) removes a recorded mapping.
- **Proof:** a kernel self-test maps one object into two roots, writes through
  one, reads through the other, and checks both translate to the same physical
  frame. The user IPC test transfers a memory handle; the server maps it at a
  different address and reads the tag the client wrote, reported as
  `xero: shared memory ok`.
- **User-space channels:** bulk data does not need a kernel object. The client
  lays out a ring in the shared page (tag, head, tail, then fixed-size records),
  writes four records, publishes the head, and sends one notification over the
  bootstrap endpoint. The server maps the same page read-only, drains the ring
  by comparing each record against what the producer wrote, and reports
  `xero: channel ok (4 records)`. The kernel only moved a handle and carried a
  notification; the records never pass through it. The ring protocol, and any
  backpressure policy, live entirely in user space.

## Namespaces and the family (M7)

- **Namespace object:** a `Namespace` maps a fixed 32-byte name to a capability.
  It owns a strong reference to every entry, so a name outlives the domain that
  bound it; a lookup installs a clone of the stored capability under a fresh
  handle, sharing its revocation lineage. Entries are capped at 64 so one
  binder cannot grow the table without bound.
- **Rights:** `BIND` adds or replaces a name; `LOOKUP` resolves one. A bind must
  also hold `GRANT` on the capability, because binding *moves* it into the
  namespace; the binder's handle stops working. A failed bind hands the
  capability back instead of dropping it.
- **Cycles:** a strong edge that would make a namespace reachable from itself
  is refused with `EACCES`. The check is a bounded reachability walk over
  namespace entries and queued endpoint capabilities, not only a direct
  namespace-contains-namespace test, so an endpoint holding the namespace
  cannot then be bound into it. An allocation failure during the walk is also
  refused, and the global live-object budget bounds any cycle the walk cannot
  see.
- **Syscalls:** `SYS_NAMESPACE_CREATE` (11) returns a handle carrying
  `NAMESPACE` rights; `SYS_BIND` (12) takes a namespace handle, name pointer and
  length, and a capability handle; `SYS_LOOKUP` (13) takes the same name and
  returns a fresh handle, or `ENOENT`.
- **Mount view:** `SYS_OPEN` (25) and `SYS_STAT` (32) also accept a namespace
  handle. An absolute path is split into a leading mount name and a remainder:
  the name is resolved through the entry's stored capability and the remainder
  is opened or stat'ed by that entry's backend, so one handle reaches several
  mounts and every result intersects the entry's rights. A name is one path
  component — bind rejects `/`, `.`, and `..` — an empty remainder hands out the
  entry capability for a directory, and a non-directory entry opened by path is
  `EINVAL` because an open description owns one cursor. `..` stays the backend's
  containment rule, so a path cannot climb out of the mount it entered. See
  ADR-0071.
- **Proof:** `init` creates a namespace, binds an endpoint as `echo`, proves the
  bound handle now returns `EBADF`, resolves the name, and sends and receives on
  the resolved handle. The monitor reports `xero: namespace ok`. A kernel
  self-test covers bind, lookup, replace, miss, failed-bind hand-back, cycle
  rejection, and the live-object budget.
- **Revocation:** replacing a name removes the old capability under the entry
  lock and revokes its lineage after releasing the lock. `Cap::revoke` prunes
  the mappings that lineage installed, so a client that already mapped a
  resolved copy loses the PTE, not just future lookups. `lookup` skips revoked
  entries, so a service re-registration is a real revocation point rather than
  a silent second copy.
- **Proof of attenuation:** a ring-3 `caps` probe creates an endpoint,
  attenuates it to `SEND`, checks that `RECV` is denied, checks that widening,
  reserved bits, and an empty mask are refused, then revokes the original grant
  and checks that both the parent and the attenuated child fail. It also maps a
  memory page, revokes the object, proves the revoked handle cannot map again,
  and maps a fresh object at the same address; that last map succeeds only if
  the first PTE was actually removed. It then resolves a namespace entry, maps
  through the resolved copy, rebinds the name, and reuses the old address,
  proving the rebind removed the PTE. Finally it attempts an
  endpoint/namespace cycle 2000 times and requires `EACCES` every time, so a
  refused cycle cannot drain the heap. The monitor reports
  `caps : ok (attenuation and revocation)`.
- **Not yet:** names are flat — one namespace has no nested namespaces and no
  directory of mounts — and lookup does not attenuate per requester beyond the
  rights the entry already holds. A path below a name belongs to the mount's own
  backend, not to the namespace.

## Threads and SMP (M3)

- **Threads:** a `Thread` owns a saved `Context` (callee-saved registers, stack
  pointer, RFLAGS), an ID, a name, a state, and a 16 KiB heap-allocated kernel
  stack. A new thread starts at an assembly trampoline that pops its entry
  point, moves its argument from `r12` to `rdi`, enables interrupts, and calls
  it. Returning from an entry terminates the thread.
- **Admission:** `MAX_THREADS` (40) bounds live thread records. A CAS on the
  live counter reserves a slot before the stack is allocated, so concurrent
  spawns cannot overshoot, and 40 stacks fit the 1 MiB heap with room for
  metadata. A second CAS charges the thread to its job, which has its own
  ceiling, so a fork bomb stops at its job's budget rather than at the global
  one. `SYS_SPAWN` uses a fallible spawn and returns `ENOMEM` at either limit;
  a ring-3 fork bomb can no longer exhaust the heap and panic the kernel
  (ADR-0029, ADR-0038).
- **Scheduling:** each CPU has its own run queue and idle thread. The timer
  handler calls `schedule`, which requeues the running thread, pops the next
  ready one, and switches. A thread can also call `yield_now`. Threads are
  pinned to the CPU that created them in M3. A killed running thread is reaped
  with `KILLED_STATUS`; a frozen one is parked until a thaw (ADR-0038).
- **Preemption:** `schedule` runs inside the timer interrupt. The preempted
  thread's entire interrupt frame stays on its kernel stack; switching back
  resumes inside the handler and `iretq` returns to the interrupted code.
- **Locks:** a spinlock disables local interrupts while held and restores the
  saved RFLAGS on drop, so a timer tick cannot preempt a thread that owns a
  kernel lock. Nested locks restore the state that was active when each lock
  was taken. `lock_no_irq` skips the RFLAGS save for callers that already
  disabled interrupts (the scheduler's run queue).
- **Per-CPU state:** one `PerCpu` per CPU in a fixed array; `IA32_GS_BASE`
  points at the active entry and a self-pointer at offset 0 makes `current()`
  a single `gs:[0]` load instead of an `rdmsr`. Run queues, tick counts, switch
  counts, and the current/idle thread pointers are per-CPU.
- **Teardown:** a thread that exits marks itself dead and parks its record on
  the per-CPU `reap` slot, then switches away. The next thread to run on that
  CPU frees the dead thread's heap stack and record, so a thread never frees
  the stack it is standing on. Threads are pinned, so the reaper runs on the
  same CPU that ran the dead thread. The boot context is parked the same way
  when `start_cpu` hands the BSP to idle.
- **Boot context:** the BSP's initial stack is registered as a real thread, so
  the timer can preempt it before the scheduler starts. Once the boot thread
  has spawned the workers, it abandons itself and enters the idle thread.
- **AP bring-up:** the BSP copies a real-mode trampoline to physical `0x7000`,
  patches in the kernel PML4, an AP stack, the Rust entry point, and the CPU
  index, then sends INIT-SIPI-SIPI to the next local APIC. The AP walks
  real → protected → long mode, swaps the trampoline's low GDT for the shared
  higher-half GDT, installs its per-CPU state and the shared IDT, starts its
  LAPIC timer, and runs its own scheduler.
- **Identity-map removal:** after the AP is online the BSP clears PML4[0],
  reloads CR3, and broadcasts a TLB-shootdown IPI (vector `0x41`). The AP
  reloads CR3 and acknowledges, so no CPU keeps a low mapping. The GDT must be
  higher-half first: interrupt delivery reads it, and a low GDT would fault at
  its own physical address.
- **Benchmarks:** three CPU-bound workers (two on the BSP, one on the AP) prove
  preemption and SMP progress; two yielder threads measure a scheduler round
  trip, reported in both nanoseconds and TSC cycles. On QEMU/KVM the round trip
  is roughly 150–220 ns after the hot-path pass (down from 250–450 ns).

The M3 limits are deliberate: threads are pinned, the TLB shootdown is one
global broadcast with no address range, and the timer period is approximate.
SMP bring-up now uses the MADT to start every enabled CPU (bounded by
`MAX_CPUS`); load balancing, ranged shootdowns, and a deadline queue come
later.

## Isolation invariants (tested, not promised)

Each invariant has a negative test in the boot harness:

1. A domain cannot map memory without a `MAP` right on a `MemoryObject`.
2. A domain cannot send to an endpoint without `SEND`.
3. A domain cannot exceed its memory quota; allocation fails inside the
   offender, never elsewhere.
4. A domain cannot starve another; the scheduler enforces quotas.
5. The kernel never dereferences an unvalidated user pointer.
6. Device MMIO is mapped only into the owning driver domain.
7. A device can DMA only into frames its grant mapped, and revocation closes the
   context instead of leaving a translated range behind.

## Service model

User space is a supervisor tree. `init` owns the manifest and the namespace
root; services are started on demand and restarted on failure. Services are
**crash-only**: there is no graceful shutdown path, only kill-and-restart.
State that must survive lives in a memory object or a journal, never in a
shutdown hook.

## Files, integrity, and "everything is a file"

- **Interface uniformity:** `open/read/write/ioctl/seek/mmap` work on files,
  devices, services, and memory objects alike.
- **No ambient reachability:** names resolve through a per-process namespace to
  handles, and the owning server enforces rights.
- **System integrity:** the base image is read-only and signed. Updates are
  atomic A/B with rollback. The running system cannot be mutated, only
  superseded.
- **User data is reversible:** the filesystem is copy-on-write, versioned, and
  snapshotted. Deleting a name does not destroy content until garbage
  collection.

The first increment of this design is implemented (ADR-0039). A `Dir` handle
names a subtree, not a global root, and a `File` handle is an open file
description that shares its node but owns its offset. `SYS_OPEN` resolves a
relative path one component at a time; `..` returns `EACCES` rather than
climbing, so a domain that holds one subtree cannot name a sibling. The installed
handle carries exactly the directions the open flags asked for, `SYS_READ`
validates its destination before it moves the offset, and both the directory
size and the file size are bounded so a ring-3 loop cannot grow the kernel heap
without limit. Bytes are charged to the mount-wide ceiling and to the job that
created the node, with a 64 KiB per-job share, so a shared writable subtree
cannot let one workload consume the allowance every other job needs; a node
keeps that owner until its last reference drops. Because a writable directory
can now nest, node count is bounded too: 512 nodes across the mount and 128 per
job, charged on creation and refunded when the last reference drops. A
per-domain namespace binds a
subtree under a name and resolves
it to a fresh handle, so the mount view is a name-to-capability table inside the
domain rather than a kernel path table. `SYS_OPEN` and `SYS_STAT` accept that
namespace handle plus an absolute path whose first component names a mount, so
one handle crosses into any published subtree while the entry's rights still cap
the result. Unlinking a file drops the name while an
open description keeps the bytes alive; removing a non-empty directory needs a
recursive policy that does not exist yet, so it is refused. `SYS_CREATE` (29)
and `SYS_UNLINK` (30) read a mode word from `r10`: bit 0 creates an empty
directory or removes an empty one, every other bit is `EINVAL`, and both need
`CREATE` on the parent, so a directory can be made and removed only through the
same authority that could create a file. The storage now runs in a ring-3
server: `SYS_FS_MOUNT` (35) and `SYS_FS_ATTACH` (36) publish live mounts over
one-way request and reply rings, the kernel proxy dispatches `SYS_OPEN` through
`SYS_SYNC` to it, and a per-mount epoch makes a restarted server stale. The
control boundary is a boot-installed `FsManager` object owned by `init` with a
distinct `MOUNT` right; setup checks the operation, manager identity, timeout
bounds, restart root, live server process, and bootstrap endpoint, and attach
checks the handle, `LOOKUP`, the trusted backend tag, and the timeout, refusing
tmpfs with `EINVAL`. Directories carry a kernel-owned `DirBackend` tag that no
user buffer can set, `ESTALE` marks an old epoch, and a proxy authority chain
with weak parent links lets a mount-root revocation reach descendants without
revoking siblings or keeping an unreachable object alive. Mount setup uses a
kernel-internal attenuated capability transfer that strips `GRANT`; the public
transfer syscalls keep their preserve-rights behavior.

`SYS_RENAME` (31) requires `CREATE` on both parents, proves they share a mount,
moves only files, and replaces a destination file under both directory locks;
`SYS_STAT` (32) writes a 32-byte `{size, is_dir, writable, children}` record;
`SYS_ENUMERATE` (33) writes 48-byte records from a caller-held cursor;
`SYS_SYNC` (34) validates a durability level and returns the backend's commit
sequence: 0 for the volatile tmpfs and server, or the new commit generation
for a durable mount. The server table is
bounded but recycled: 32 nodes, 16 entries per directory, 4032-byte files, and
16 open descriptions, with a node freed only after its name is gone and its last
description closes, and directory tokens carrying a generation so a stale handle
cannot name a recycled slot. The boot suite proves the tmpfs path from a flat
ring-3 probe and the proxy path through the T6 supervisor, including mount,
restart, stale epoch, revocation, in-flight close, mkdir/rmdir, and 40
create/write/unlink cycles over a six-node seed. `make test` then boots the
same disk image again; the recovery boot reads the committed file back, proves
an unlinked name stays gone, recommits a higher generation, and asserts
`fs-reboot: ok (durable tree survived a reboot)`. A third boot runs after the
host tears the newest log group and corrupts a record in the spare snapshot
slot: the group hash rejects the whole group, the spare slot is not considered,
recovery falls back to the previous generation, and the supervisor re-reads and
recommits over the torn group. A dirty durable tree is also committed when the
server's request loop has been idle for 100 ms, after the reply was delivered;
the first boot writes `tmp/lazy` without syncing, the host greps it out of the
disk image, and the recovery boot asserts
`fs-reboot: unsynced write survived`. A restart retires the old server before
the replacement recovers, so two servers cannot publish the same generation.
See ADR-0067.

A commit no longer rewrites the tree. Two snapshot slots remain at sectors 16
and 304, and sector 592 starts an append-only log. The server hashes every
node's encoding and writes only the records that changed, in node order, then a
512-byte group header naming, sizing, and hashing them; the records are
flushed before the header, and the header before the append point moves, so a
crash leaves an unreachable group that the next commit overwrites. Recovery
loads the newest valid snapshot, replays only groups whose generation follows
and whose records match the header hash, and stops at the first absent, torn,
stale, or out-of-order group, which becomes the next append point. A group is
hashed in full before any record is decoded, so a torn tail is dropped whole. A
fresh image, or a log with no room before the end of the 1 MiB image,
check-points by writing a full snapshot into the other slot and restarting the
log; stale groups left there carry older generations, so replay stops before
them. See [ADR-0070](adr/0070-log-structured-commit.md).

`SYS_MMAP` (39) maps a file's bytes as a copy: `rdi` is the file handle and
must carry `READ`, `rsi` is a page-aligned hint or 0, `rdx` the length, `r10`
the page-aligned file offset, and `r8` bit 0 selects a writable mapping. The kernel copies into fresh frames before installing the mapping,
charges them to the caller's domain and job, zero-fills past EOF, and refuses
overlap, reserved flags, bad alignment, and more than 64 pages. A private
write never reaches the file, and `SYS_UNMAP` releases the mapping through the
existing mapping list. The in-kernel tmpfs and the server proxy both support
it; the proxy uses a wire `READ_AT` operation that does not disturb the shared
description's cursor.

`r8` bit 1 is `MMAP_SHARED`: it requires bit 0 and `WRITE` on the handle, and
makes `SYS_UNMAP` copy the mapped prefix back through a wire `WRITE_AT`
operation before the frames are released. This is writeback, not coherence: the
mapping is still a private copy, two mappings do not observe each other, and
the whole mapped prefix is written back last-unmap-wins. Mapping past EOF never
extends the file, and revocation or process teardown discards a mapping without
I/O. A failed writeback removes the mapping and returns `EIO`. The `files` and
`fs-mmap` probes prove the contents, zero-fill, overlap/flag/alignment
refusals, unmap, that a private write does not reach the file, and that a shared
unmap does; the reboot boot re-reads the shared file. See ADR-0062, ADR-0063,
and ADR-0068.

`r8` bit 2 is `MMAP_EXEC`: the same copy is installed without `NX`, so ring 3
may execute it. It excludes bit 0 (and therefore bit 1, which requires write),
so a request that would make one page writable and executable is `EINVAL`; the
fresh mapping object is claimed executable, which keeps W^X an object property
rather than a call-site check. The handle still needs only `READ`, because
readable bytes can already be spawned through `SYS_SPAWN_ELF` or `SYS_EXEC`; a
separate file `EXEC` right would add ceremony, not enforcement. The `fs-mmap`
probe maps a `mov eax, 42; ret` stub, calls it, and requires `42`, then checks
that exec combined with write is refused. See ADR-0043 and ADR-0069.

Still open past M10: log compaction (a full log check-points by rewriting the
whole snapshot) and demand paging for executable mappings (they copy the whole
range at map time). See
`kernel/src/fsproxy.rs`, ADR-0053, ADR-0058, ADR-0061, ADR-0062, ADR-0063,
[ADR-0064](adr/0064-durable-block-filesystem.md),
[ADR-0067](adr/0067-background-writeback.md),
[ADR-0068](adr/0068-map-shared-writeback.md),
[ADR-0069](adr/0069-executable-file-mappings.md),
[ADR-0070](adr/0070-log-structured-commit.md), and
[ADR-0071](adr/0071-namespace-path-resolution.md).

## Efficiency targets

| Path | Target |
|------|--------|
| syscall | 50–150 ns |
| IPC round-trip | 0.5–1 µs |
| context switch | 1–3 µs |
| page fault | 1–2 µs |
| small open+read+close | 5–10 µs |

Measured against Linux on the same VM from M3 onward. No benchmark, no claim.

M3's yield benchmark measures roughly 0.2–0.6 µs per context switch on
QEMU/KVM. That is a scheduler round trip, not a full user/kernel switch.
The ring-3 syscall benchmark measures about 818 cycles per `SYS_PING` through
`syscall`/`sysret` on QEMU/KVM, against 1127 through `int 0x80` (best of 32
rounds of 256 calls, so timer ticks are filtered out).

## Compatibility roadmap

1. Native xero ABI (fastest).
2. POSIX library layer (`libxero::posix`, implemented in M10). It provides a
   per-process descriptor table, path resolution inside a root capability,
   and standard `open/read/write/close` semantics.
3. Linux syscall personality for real Linux ELF binaries — implemented in M11
   for the static-musl surface a shell needs ([ADR-0072](adr/0072-linux-personality.md)).
   `clone3`, `epoll`, `futex`, `io_uring`, `signalfd`, `mount`, `/proc`, and
   symlinks are still `-ENOSYS`.

## Non-goals (for now)

A desktop UI, GPU acceleration, audio, printing, and multi-user accounts.
The compositor is a later service, not part of the kernel.
