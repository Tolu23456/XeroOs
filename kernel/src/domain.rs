//! Domains: the unit of isolation and resource accounting.
//!
//! A domain owns a bounded set of physical frames. Frames are charged to the
//! domain that allocated them, so an over-quota domain fails its own allocation
//! instead of starving the rest of the system. That is Order II: nothing may
//! take more than its share.
//!
//! The quota is deliberately soft. A domain may grow past its fair share, but
//! before it does the allocator reclaims the least-recently-focused region the
//! domain itself owns. A hard cap still bounds it. This is the ADR-0002 policy:
//! under pressure, reclaim the least-recently-focused region of the job that
//! caused the pressure, never another job's memory.
//!
//! Regions are the reclaim unit. A region is a run of frames with a focus stamp;
//! pinned regions (code, stacks, page tables) are never reclaimed. The UI or
//! compositor reports focus, which moves a region to the front of the order.

use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};

use crate::cap::{Cap, MemoryObject, Revocation, Rights, EACCES, EBADF};

/// Domain IDs handed to processes created after boot. The early test domains
/// use small IDs, so starting at 100 keeps a spawned service unambiguous.
static NEXT_DOMAIN_ID: AtomicU64 = AtomicU64::new(100);

/// Allocate a domain ID for a new process.
pub fn next_id() -> u64 {
    NEXT_DOMAIN_ID.fetch_add(1, Ordering::Relaxed)
}
use crate::memory::{
    alloc_frame, copy_entry, create_root, free_frame, map_kernel_trampoline, map_page_in,
    pml4_phys, protect_pages_in, prune_empty_tables_in_domain, translate_in, unmap_page_in,
    unmap_page_in_domain, NX, PCD, PWT, USER, WRITABLE,
};
use crate::sync::SpinLock;

/// A run of frames owned by a domain.
#[derive(Clone)]
pub struct Region {
    /// Physical frames in the run, in order.
    pub frames: Vec<usize>,
    /// Monotonic focus stamp. Lower is colder and reclaimed first.
    pub focus: u64,
    /// Pinned regions are never reclaimed.
    pub pinned: bool,
    /// Virtual base when the run is mapped into this domain.
    pub virt: Option<usize>,
    /// Page flags used for the mapping, so a detached image can be restored.
    pub flags: u64,
}

/// A shared `MemoryObject` mapped into this domain, or a device BAR.
///
/// The object owns the frames, so teardown only clears the page-table entries;
/// it never frees them here. The object frees them when its last handle goes
/// away.
///
/// What keeps a user mapping valid.
///
/// A shared memory mapping pins its `MemoryObject` so the frames outlive the
/// PTEs. A device mapping pins the grant for the same reason: the description
/// of the BAR must not disappear while a driver still has it mapped.
///
/// `Clone` is what lets a fork re-install a shared mapping in the child: the
/// clone takes another pin on the same object, so both address spaces keep the
/// frames alive for as long as either maps them.
#[derive(Clone)]
enum MappingOwner {
    Memory {
        object: Arc<MemoryObject>,
        lineage: Option<Arc<Revocation>>,
    },
    Device {
        _grant: Arc<crate::device::DeviceGrant>,
        lineage: Option<Arc<Revocation>>,
    },
}

impl MappingOwner {
    /// Whether the capability lineage that created this mapping has been
    /// revoked. A mapping without a lineage (kernel-internal test mapping) is
    /// never revoked.
    fn is_revoked(&self) -> bool {
        let lineage = match self {
            MappingOwner::Memory { lineage, .. } | MappingOwner::Device { lineage, .. } => lineage,
        };
        lineage.as_ref().is_some_and(|lineage| lineage.is_revoked())
    }
}

/// A file range a `MAP_SHARED` mapping copies back when it is unmapped.
///
/// The mapping itself is still a private copy: the kernel has no page cache
/// shared with the filesystem server, so "shared" means the bytes are written
/// back through the same open description at `SYS_UNMAP`. The file handle is
/// held for the mapping's lifetime, which is also why no capability needs to
/// stay in the caller's table.
#[derive(Clone)]
pub struct FileWriteback {
    file: Arc<crate::fs::File>,
    offset: u64,
    len: usize,
}

impl FileWriteback {
    pub fn new(file: Arc<crate::fs::File>, offset: u64, len: usize) -> Self {
        Self { file, offset, len }
    }
}

#[derive(Clone)]
struct Mapping {
    virt: usize,
    pages: usize,
    _owner: MappingOwner,
    /// Page-table flags the mapping was installed with.
    ///
    /// They are the record a fork needs to re-install the mapping with the
    /// same rights: `WRITABLE` says whether it may be written and the absence
    /// of `NX` says whether it may be executed.
    flags: u64,
    /// Present for a `MAP_SHARED` file mapping; absent for private and device
    /// mappings.
    writeback: Option<FileWriteback>,
    /// Revoked mappings remain here until all remote CR3 reloads acknowledge.
    quarantined: bool,
    /// Earliest generation whose acknowledgement can safely reclaim this map.
    quarantine_generation: u64,
}

/// Size of a domain's capability table.
pub const MAX_HANDLES: usize = 64;
pub const MAX_MAPPINGS: usize = 1024;

/// Handles are `generation:47 | index:16` with bit 63 clear, so a handle stays
/// a positive integer for user code that treats it as signed.
const HANDLE_INDEX_MASK: u64 = 0xFFFF;
const HANDLE_GENERATION_SHIFT: u32 = 16;
/// Generations stay in the low 47 bits after the shift. A slot would have to be
/// reused 2^47 times before an old handle could alias, which is beyond the
/// lifetime of any process this kernel can create.
const HANDLE_GENERATION_MASK: u64 = (1 << 47) - 1;

struct HandleSlot {
    cap: Option<Cap>,
    /// Bumped whenever the slot is installed or cleared, so a stale handle
    /// cannot alias the next object that reuses the slot.
    generation: u64,
}

impl HandleSlot {
    const fn empty() -> Self {
        Self {
            cap: None,
            generation: 0,
        }
    }

    fn bump(&mut self) -> u64 {
        let next = self.generation.wrapping_add(1) & HANDLE_GENERATION_MASK;
        self.generation = if next == 0 { 1 } else { next };
        self.generation
    }
}

/// A resource-accounting domain.
///
/// The kernel domain is special: it is unlimited, is never reclaimed, and does
/// not pay for its frames. User domains pay for every frame they allocate.
pub struct Domain {
    pub id: u64,
    pub name: &'static str,
    /// The budget and lifecycle this domain is charged to.
    ///
    /// Immutable after construction: a domain never changes job, so the frame
    /// and scheduler hot paths read this without a lock.
    job: Arc<crate::job::Job>,
    /// Fair share, in 4 KiB frames.
    pub soft_limit: usize,
    /// Absolute cap, in 4 KiB frames.
    pub hard_limit: usize,
    charged: AtomicUsize,
    regions: SpinLock<Vec<Region>>,
    /// Page-table frames (including both roots) owned by this domain.
    tables: SpinLock<Vec<usize>>,
    /// Full PML4: kernel higher half plus this domain's user mappings.
    root: AtomicUsize,
    /// KPTI root used in ring 3: user mappings plus the kernel trampoline.
    user_root: AtomicUsize,
    /// Capability handles. Index 0 in the table is handle 1; zero is invalid.
    handles: SpinLock<Vec<HandleSlot>>,
    /// `MemoryObject` mappings. The frames belong to the object, not the domain.
    mappings: SpinLock<Vec<Mapping>>,
    /// Fault-signal handler and restorer addresses, indexed by signal number.
    ///
    /// Handlers are per domain; the saved context, blocked mask, and handler
    /// depth are per thread. B6a has no asynchronous sender, so only the
    /// faulting thread reads this table on its own behalf.
    signal_handlers: [AtomicU64; crate::signal::SIGNAL_SLOTS],
    signal_restorers: [AtomicU64; crate::signal::SIGNAL_SLOTS],
    signal_flags: [AtomicU64; crate::signal::SIGNAL_SLOTS],
    /// Per-action blocked mask (`sa_mask`), indexed by signal number.
    signal_masks: [AtomicU64; crate::signal::SIGNAL_SLOTS],
    focus_seq: AtomicU64,
    reclaimed: AtomicUsize,
    /// Accounting evidence from this domain's last successful `SYS_EXEC`.
    ///
    /// It is per domain on purpose: a boot probe's evidence must not be
    /// overwritten by a sibling process that execs while the monitor is still
    /// waiting to read it.
    exec_before: AtomicUsize,
    exec_after: AtomicUsize,
    exec_released: AtomicUsize,
    exec_balanced: AtomicBool,
    /// The syscall ABI this domain's threads speak.
    ///
    /// Fixed when the domain is created: a spawn chooses it and exec inherits
    /// it. The dispatcher reads it before it looks at `rax`, so the two number
    /// spaces never overlap for a running program.
    personality: AtomicU8,
    /// Linux-personality process state: program break and anonymous-mapping
    /// floor. A native domain never touches it.
    linux: SpinLock<crate::linux::State>,
    /// Linux-personality descriptor table and root directory. Empty until a
    /// domain is given the Linux personality, so native domains pay nothing.
    linux_fds: SpinLock<crate::linux::fd::Table>,
    /// The `rsp` a freshly spawned image starts with.
    ///
    /// Native images start at the bootstrap header; a Linux image starts at the
    /// `argc` word the loader laid out. Exec sets the user frame directly and
    /// never reads this, so it is only the spawn entry point's input.
    initial_rsp: AtomicUsize,
    kernel: bool,
    /// Set while [`Domain::destroy`] owns teardown. Mappers check it before
    /// installing PTEs and again under the mappings lock, so a destroy that
    /// wins the race rolls the in-progress install back instead of leaving
    /// entries in tables that teardown is about to free.
    destroying: AtomicBool,
}

/// Domains whose stale translations were not acknowledged. Their mapping owners
/// stay in `mappings`, and this strong reference keeps their page tables alive.
static TLB_QUARANTINE: SpinLock<Vec<Arc<Domain>>> = SpinLock::new(Vec::new());

impl Domain {
    /// Create a user domain with a soft fair share and a hard cap.
    pub fn new(id: u64, name: &'static str, soft_limit: usize, hard_limit: usize) -> Self {
        assert!(
            soft_limit <= hard_limit,
            "domain {name}: soft limit above hard limit"
        );
        Self {
            id,
            name,
            job: crate::job::Job::root(),
            soft_limit,
            hard_limit,
            charged: AtomicUsize::new(0),
            regions: SpinLock::new(Vec::new()),
            tables: SpinLock::new(Vec::new()),
            root: AtomicUsize::new(0),
            user_root: AtomicUsize::new(0),
            handles: SpinLock::new((0..MAX_HANDLES).map(|_| HandleSlot::empty()).collect()),
            mappings: SpinLock::new(Vec::new()),
            signal_handlers: core::array::from_fn(|_| AtomicU64::new(0)),
            signal_restorers: core::array::from_fn(|_| AtomicU64::new(0)),
            signal_flags: core::array::from_fn(|_| AtomicU64::new(0)),
            signal_masks: core::array::from_fn(|_| AtomicU64::new(0)),
            focus_seq: AtomicU64::new(1),
            reclaimed: AtomicUsize::new(0),
            exec_before: AtomicUsize::new(0),
            exec_after: AtomicUsize::new(0),
            exec_released: AtomicUsize::new(0),
            exec_balanced: AtomicBool::new(false),
            personality: AtomicU8::new(crate::linux::Personality::Native.as_byte()),
            linux: SpinLock::new(crate::linux::State::new(0)),
            linux_fds: SpinLock::new(crate::linux::fd::Table::new()),
            initial_rsp: AtomicUsize::new(crate::elf::STACK_BOOTSTRAP_BASE),
            kernel: false,
            destroying: AtomicBool::new(false),
        }
    }

    /// The syscall ABI this domain's threads speak.
    pub fn personality(&self) -> crate::linux::Personality {
        crate::linux::Personality::from_byte(self.personality.load(Ordering::Acquire))
            .unwrap_or(crate::linux::Personality::Native)
    }

    /// Choose the syscall ABI for this domain.
    ///
    /// Only a spawn path calls this, before the domain's first thread is
    /// enqueued, so no thread can observe a partial switch.
    pub fn set_personality(&self, personality: crate::linux::Personality) {
        self.personality
            .store(personality.as_byte(), Ordering::Release);
    }

    /// Borrow the Linux-personality state.
    pub fn linux_state(&self) -> crate::sync::SpinLockGuard<'_, crate::linux::State> {
        self.linux.lock()
    }

    /// Borrow the Linux descriptor table and root directory.
    pub fn linux_fds(&self) -> crate::sync::SpinLockGuard<'_, crate::linux::fd::Table> {
        self.linux_fds.lock()
    }

    /// Install the standard descriptors and root for a freshly spawned Linux
    /// image. Returns false when the small table allocation fails.
    pub fn install_linux_fds(&self, root: Option<Cap>) -> bool {
        self.linux_fds.lock().install_standard(root)
    }

    /// The `rsp` a spawned image must start with.
    pub fn initial_rsp(&self) -> usize {
        self.initial_rsp.load(Ordering::Acquire)
    }

    /// Record the `rsp` a spawned image must start with.
    pub fn set_initial_rsp(&self, rsp: usize) {
        self.initial_rsp.store(rsp, Ordering::Release);
    }

    /// Reset the Linux address-space state for a replacement image.
    ///
    /// Called by `exec`, which keeps the descriptor table and everything else
    /// a Linux program expects to survive, but replaces the image and therefore
    /// the heap and the anonymous-mapping floor.
    pub fn reset_linux_address_space(&self, image_end: usize) {
        *self.linux.lock() = crate::linux::State::new(image_end);
    }

    /// The kernel's own domain: unlimited and never reclaimed.
    #[allow(dead_code)] // Wired into the thread model by the address-space change.
    pub fn kernel() -> Self {
        Self {
            id: 0,
            name: "kernel",
            job: crate::job::Job::root(),
            soft_limit: usize::MAX,
            hard_limit: usize::MAX,
            charged: AtomicUsize::new(0),
            regions: SpinLock::new(Vec::new()),
            tables: SpinLock::new(Vec::new()),
            root: AtomicUsize::new(pml4_phys()),
            user_root: AtomicUsize::new(pml4_phys()),
            handles: SpinLock::new((0..MAX_HANDLES).map(|_| HandleSlot::empty()).collect()),
            mappings: SpinLock::new(Vec::new()),
            signal_handlers: core::array::from_fn(|_| AtomicU64::new(0)),
            signal_restorers: core::array::from_fn(|_| AtomicU64::new(0)),
            signal_flags: core::array::from_fn(|_| AtomicU64::new(0)),
            signal_masks: core::array::from_fn(|_| AtomicU64::new(0)),
            focus_seq: AtomicU64::new(1),
            reclaimed: AtomicUsize::new(0),
            exec_before: AtomicUsize::new(0),
            exec_after: AtomicUsize::new(0),
            exec_released: AtomicUsize::new(0),
            exec_balanced: AtomicBool::new(false),
            personality: AtomicU8::new(crate::linux::Personality::Native.as_byte()),
            linux: SpinLock::new(crate::linux::State::new(0)),
            linux_fds: SpinLock::new(crate::linux::fd::Table::new()),
            initial_rsp: AtomicUsize::new(crate::elf::STACK_BOOTSTRAP_BASE),
            kernel: true,
            destroying: AtomicBool::new(false),
        }
    }

    /// Frames currently charged to this domain.
    pub fn charged(&self) -> usize {
        self.charged.load(Ordering::Acquire)
    }

    /// Install the handler and restorer for `signal`, or clear it when
    /// `handler` is zero.
    ///
    /// Returns `EINVAL` for a signal B6a does not catch, the "ignore" action,
    /// or an address that is not user code. The pair is written restorer-first
    /// so a concurrent fault never observes a new handler with a stale
    /// restorer; the fault path checks `handler != 0` last.
    pub fn set_signal_action(
        &self,
        signal: u64,
        handler: u64,
        restorer: u64,
        flags: u64,
        mask: u64,
    ) -> Result<(), u64> {
        if !crate::signal::supported(signal) {
            return Err(crate::user::EINVAL);
        }
        if flags & !crate::signal::SIG_ONSTACK != 0 {
            return Err(crate::user::EINVAL);
        }
        if handler == 0 {
            self.signal_handlers[signal as usize].store(0, Ordering::Release);
            self.signal_restorers[signal as usize].store(0, Ordering::Release);
            self.signal_flags[signal as usize].store(0, Ordering::Release);
            self.signal_masks[signal as usize].store(0, Ordering::Release);
            return Ok(());
        }
        // `1` is the conventional "ignore" action. A fault signal cannot be
        // ignored: the fault would either be lost or retried forever.
        if handler == 1 {
            return Err(crate::user::EINVAL);
        }
        if !crate::signal::valid_address(handler) || !crate::signal::valid_address(restorer) {
            return Err(crate::user::EINVAL);
        }
        // `SIGKILL` and `SIGSTOP` cannot be blocked by a handler mask.
        // Signal 19 is Linux `SIGSTOP`.
        let mask = mask & !((1u64 << crate::signal::SIGKILL) | (1u64 << 19));
        self.signal_restorers[signal as usize].store(restorer, Ordering::Release);
        self.signal_flags[signal as usize].store(flags, Ordering::Release);
        self.signal_masks[signal as usize].store(mask, Ordering::Release);
        self.signal_handlers[signal as usize].store(handler, Ordering::Release);
        Ok(())
    }

    /// Record `signal` as ignored: a posted request for it is dropped at the
    /// next boundary instead of being delivered or treated as fatal.
    ///
    /// Linux spells this `SIG_IGN` (`1`), which is not a handler address, so
    /// the slot keeps the conventional value and `deliver_pending` checks it
    /// before the handler lookup. A fault signal stored this way still takes
    /// the fault path's rule that a fault cannot be ignored: the fault path
    /// reads the pair, finds no restorer, and kills.
    pub fn set_signal_ignored(&self, signal: u64) -> Result<(), u64> {
        if !crate::signal::supported(signal) {
            return Err(crate::user::EINVAL);
        }
        self.signal_restorers[signal as usize].store(0, Ordering::Release);
        self.signal_flags[signal as usize].store(0, Ordering::Release);
        self.signal_masks[signal as usize].store(0, Ordering::Release);
        self.signal_handlers[signal as usize].store(1, Ordering::Release);
        Ok(())
    }

    /// The `sa_mask` stored with `signal`'s installed handler.
    pub fn signal_mask(&self, signal: u64) -> u64 {
        self.signal_masks[signal as usize].load(Ordering::Acquire)
    }

    /// The installed handler for `signal`, or zero for the default action.
    pub fn signal_handler(&self, signal: u64) -> u64 {
        self.signal_handlers[signal as usize].load(Ordering::Acquire)
    }

    /// The handler, restorer, and flags for `signal`, or `None` when it is not
    /// caught.
    pub fn signal_action(&self, signal: u64) -> Option<(u64, u64, u64)> {
        let handler = self.signal_handlers[signal as usize].load(Ordering::Acquire);
        if handler == 0 {
            return None;
        }
        let restorer = self.signal_restorers[signal as usize].load(Ordering::Acquire);
        if restorer == 0 {
            return None;
        }
        let flags = self.signal_flags[signal as usize].load(Ordering::Acquire);
        Some((handler, restorer, flags))
    }

    /// Drop every handler. Used by `exec`: the new image has not installed
    /// anything, and an inherited handler address would point into the old
    /// image.
    pub fn clear_signal_actions(&self) {
        for slot in &self.signal_handlers {
            slot.store(0, Ordering::Release);
        }
        for slot in &self.signal_restorers {
            slot.store(0, Ordering::Release);
        }
        for slot in &self.signal_flags {
            slot.store(0, Ordering::Release);
        }
        for slot in &self.signal_masks {
            slot.store(0, Ordering::Release);
        }
    }

    /// The job this domain spends from.
    pub fn job(&self) -> &Arc<crate::job::Job> {
        &self.job
    }

    /// Frames returned to the allocator by soft-quota reclaim.
    pub fn reclaimed(&self) -> usize {
        self.reclaimed.load(Ordering::Relaxed)
    }

    /// Number of live regions.
    pub fn region_count(&self) -> usize {
        self.regions.lock().len()
    }

    /// Full PML4 physical address (kernel + user), used in ring 0.
    pub fn root(&self) -> usize {
        self.root.load(Ordering::Acquire)
    }

    /// KPTI PML4 physical address (user + trampoline), used in ring 3.
    pub fn user_root(&self) -> usize {
        self.user_root.load(Ordering::Acquire)
    }

    /// Split a handle into its 1-based index and generation, or `None` if it
    /// cannot name a slot.
    fn decode_handle(handle: u64) -> Option<(usize, u64)> {
        if handle >> 63 != 0 {
            return None;
        }
        let index = (handle & HANDLE_INDEX_MASK) as usize;
        if index == 0 || index > MAX_HANDLES {
            return None;
        }
        Some((index - 1, handle >> HANDLE_GENERATION_SHIFT))
    }

    /// Put `object` in the first free handle slot with `rights`.
    ///
    /// Returns the handle, or `None` when the table is full.
    pub fn install_cap(&self, object: Arc<crate::cap::Object>, rights: Rights) -> Option<u64> {
        self.install(Cap::new(object, rights))
    }

    /// Put an existing capability in the first free handle slot.
    ///
    /// The capability keeps its revocation lineage, so a transferred or
    /// namespace-resolved handle is invalidated by revoking the original grant.
    /// A revoked capability is never installed.
    pub fn install(&self, cap: Cap) -> Option<u64> {
        if !cap.allows(Rights::NONE) {
            return None;
        }
        let mut table = self.handles.lock();
        let index = table.iter().position(|slot| slot.cap.is_none())?;
        let slot = &mut table[index];
        let generation = slot.bump();
        slot.cap = Some(cap);
        let handle = (generation << HANDLE_GENERATION_SHIFT) | (index as u64 + 1);
        Some(handle)
    }

    /// Look up a handle and require `required` rights.
    pub fn cap(&self, handle: u64, required: Rights) -> Result<Cap, u64> {
        let (index, generation) = Self::decode_handle(handle).ok_or(EBADF)?;
        let table = self.handles.lock();
        let slot = table.get(index).ok_or(EBADF)?;
        let cap = slot.cap.as_ref().ok_or(EBADF)?;
        if slot.generation != generation {
            return Err(EBADF);
        }
        if !cap.allows(required) {
            return Err(EACCES);
        }
        Ok(cap.clone())
    }

    /// Whether at least one handle slot is free.
    pub fn has_free_handle(&self) -> bool {
        self.handles.lock().iter().any(|slot| slot.cap.is_none())
    }

    /// Copy the live handle numbers into `out`, in table order.
    ///
    /// A fresh image inherits authority by handle number, so this is what an
    /// exec puts on the new stack. Revoked capabilities are skipped: they no
    /// longer name anything a ring-3 program could use.
    pub fn live_handles(&self, out: &mut [u64]) -> usize {
        let table = self.handles.lock();
        let mut count = 0;
        for (index, slot) in table.iter().enumerate() {
            if count == out.len() {
                break;
            }
            if slot
                .cap
                .as_ref()
                .is_some_and(|cap| cap.allows(Rights::NONE))
            {
                out[count] = (slot.generation << HANDLE_GENERATION_SHIFT) | (index as u64 + 1);
                count += 1;
            }
        }
        count
    }

    /// Remove a capability from the table and return it, requiring `required`.
    ///
    /// This is the sender side of handle transfer: the handle stops working in
    /// this domain before the capability is put into a message.
    pub fn take_cap(&self, handle: u64, required: Rights) -> Result<Cap, u64> {
        let (index, generation) = Self::decode_handle(handle).ok_or(EBADF)?;
        let mut table = self.handles.lock();
        let slot = table.get_mut(index).ok_or(EBADF)?;
        if slot.cap.is_none() || slot.generation != generation {
            return Err(EBADF);
        }
        if !slot.cap.as_ref().expect("checked above").allows(required) {
            return Err(EACCES);
        }
        let cap = slot.cap.take().expect("checked above");
        slot.bump();
        Ok(cap)
    }

    /// Put a capability back into the exact slot `handle` named, without
    /// bumping the slot generation.
    ///
    /// A syscall that moves a capability out of the caller's table and then
    /// fails before committing the transfer uses this so the caller's handle
    /// keeps working. Re-installing through `install` would renumber it.
    pub fn restore_cap(&self, handle: u64, cap: Cap) -> Result<(), Cap> {
        let Some((index, generation)) = Self::decode_handle(handle) else {
            return Err(cap);
        };
        let mut table = self.handles.lock();
        let Some(slot) = table.get_mut(index) else {
            return Err(cap);
        };
        // `take_cap` bumps the generation once. Accept exactly that single
        // bump: if another install or close touched the slot first, its
        // generation differs and the capability is installed normally.
        let after_take = if generation == HANDLE_GENERATION_MASK {
            1
        } else {
            generation + 1
        };
        if slot.cap.is_some() || slot.generation != after_take {
            return Err(cap);
        }
        slot.generation = generation;
        slot.cap = Some(cap);
        Ok(())
    }

    /// Drop a handle. Returns whether it named a live capability.
    pub fn close_cap(&self, handle: u64) -> bool {
        let Some((index, generation)) = Self::decode_handle(handle) else {
            return false;
        };
        let mut table = self.handles.lock();
        let Some(slot) = table.get_mut(index) else {
            return false;
        };
        if slot.cap.is_none() || slot.generation != generation {
            return false;
        }
        slot.cap = None;
        slot.bump();
        true
    }

    /// Allocate a page-table frame and remember it for teardown.
    pub fn alloc_table_frame(&self) -> Option<usize> {
        let frame = self.alloc_frame()?;
        self.tables.lock().push(frame);
        Some(frame)
    }

    /// Release a page-table frame that was reclaimed on unmap.
    ///
    /// Removing it from `tables` is what keeps teardown from freeing a frame
    /// that the allocator may already have given to someone else.
    pub fn release_table_frame(&self, addr: usize) {
        let mut tables = self.tables.lock();
        if let Some(index) = tables.iter().position(|&frame| frame == addr) {
            tables.swap_remove(index);
        }
        drop(tables);
        self.free_frame(addr);
    }

    /// Unmap one user page and reclaim any page-table levels it emptied.
    fn unmap_user_page(&self, virt: usize) {
        unmap_page_in_domain(self.root(), self.user_root(), virt, self);
    }

    /// Clear one user page's leaf entry but keep its page tables allocated.
    ///
    /// Exec uses this for the old image and for a partially installed
    /// replacement: the empty intermediate tables stay charged to the domain,
    /// so remapping the old image needs no page-table allocation and does not
    /// fail for lack of memory. `destroy` still frees them. Only the leaf is
    /// cleared; the KPTI root shares the low-half tables, so it sees the same
    /// entry.
    fn clear_user_page(&self, virt: usize) {
        unmap_page_in(self.root(), virt);
    }

    /// Create a domain with its own full and KPTI page-table roots.
    pub fn with_address_space(
        id: u64,
        name: &'static str,
        soft_limit: usize,
        hard_limit: usize,
    ) -> Option<Self> {
        Self::with_job(id, name, soft_limit, hard_limit, crate::job::Job::root())
    }

    /// As `with_address_space`, charged to `job` instead of the root job.
    pub fn with_job(
        id: u64,
        name: &'static str,
        soft_limit: usize,
        hard_limit: usize,
        job: Arc<crate::job::Job>,
    ) -> Option<Self> {
        let mut domain = Self::new(id, name, soft_limit, hard_limit);
        domain.job = job;

        let root = create_root(&domain)?;
        domain.root.store(root, Ordering::Release);

        let user_root = create_root(&domain)?;
        domain.user_root.store(user_root, Ordering::Release);
        if !map_kernel_trampoline(user_root, &domain) {
            domain.destroy();
            return None;
        }

        // The full root keeps the kernel's higher-half direct map.
        copy_entry(root, pml4_phys(), 511);
        Some(domain)
    }

    /// Map one user page into this domain and its KPTI root.
    pub fn map_user_page(&self, virt: usize, phys: usize, flags: u64) -> bool {
        let flags = flags | USER;
        if !map_page_in(self.root(), virt, phys, flags, Some(self)) {
            return false;
        }
        // The user root shares the low-half tables; propagate the PML4 entry.
        copy_entry(self.user_root(), self.root(), (virt >> 39) & 0x1FF);
        true
    }

    /// Map a shared `MemoryObject` at `virt`.
    ///
    /// The frames stay owned by the object; this domain only gains page-table
    /// entries. Refuses to overwrite an existing mapping, so a caller cannot
    /// shadow code or another object. Returns false on a bad address, a clash,
    /// or a page-table allocation failure.
    pub fn map_object(
        self: &Arc<Self>,
        object: &Arc<MemoryObject>,
        virt: usize,
        writable: bool,
        executable: bool,
        lineage: Option<Arc<Revocation>>,
    ) -> bool {
        self.map_object_backed(object, virt, writable, executable, lineage, None)
    }

    /// As [`map_object`](Self::map_object), with an optional file writeback.
    ///
    /// `SYS_MMAP` `MAP_SHARED` uses this: the mapping records the file range it
    /// must copy back, while the frames and page tables are exactly the private
    /// path's.
    pub fn map_object_backed(
        self: &Arc<Self>,
        object: &Arc<MemoryObject>,
        virt: usize,
        writable: bool,
        executable: bool,
        lineage: Option<Arc<Revocation>>,
        writeback: Option<FileWriteback>,
    ) -> bool {
        if virt & 0xFFF != 0 || virt == 0 || object.pages() == 0 {
            return false;
        }
        // Teardown owns the tables once it sets this; do not install into them.
        if self.destroying.load(Ordering::Acquire) {
            return false;
        }
        if lineage.as_ref().is_some_and(|lineage| lineage.is_revoked()) {
            return false;
        }
        // The whole run must stay inside the user half, so a caller cannot
        // install a user page over a kernel address or wrap the range.
        let Some(len) = object.pages().checked_mul(4096) else {
            return false;
        };
        let Some(end) = virt.checked_add(len) else {
            return false;
        };
        if virt < 0x1000 || end > crate::user::USER_TOP {
            return false;
        }
        if !crate::memory::range_free(self.root(), virt, object.pages()) {
            return false;
        }
        // W^X is an object property, not a call property: two domains could
        // otherwise install one writable and one executable mapping of the
        // same frames. This must run before any PTE is installed.
        if !object.claim(writable, executable) {
            return false;
        }

        let mut flags = 0;
        if writable {
            flags |= WRITABLE;
        }
        if !executable {
            flags |= NX;
        }

        for i in 0..object.pages() {
            let Some(phys) = object.frame(i) else {
                break;
            };
            if !self.map_user_page(virt + i * 4096, phys, flags) {
                for j in 0..i {
                    self.unmap_user_page(virt + j * 4096);
                }
                return false;
            }
        }

        let check = lineage.clone();
        let mut mappings = self.mappings.lock();
        if mappings.len() >= MAX_MAPPINGS
            || mappings.try_reserve(1).is_err()
            || self.destroying.load(Ordering::Acquire)
        {
            drop(mappings);
            for i in 0..object.pages() {
                self.unmap_user_page(virt + i * 4096);
            }
            return false;
        }
        mappings.push(Mapping {
            virt,
            pages: object.pages(),
            _owner: MappingOwner::Memory {
                object: object.clone(),
                lineage,
            },
            flags,
            writeback,
            quarantined: false,
            quarantine_generation: 0,
        });
        drop(mappings);
        // Close the map/revoke race: the rights check in the syscall and the
        // pre-check above are not atomic with installing the PTE. If the
        // lineage was revoked while this run was being installed, remove the
        // run before returning, so a successful `SYS_MAP` cannot leave a live
        // PTE for a capability that was revoked. A concurrent revoke that
        // records the mapping first removes it from the other side instead.
        if check.is_some_and(|lineage| lineage.is_revoked()) {
            finish_mapping_revoke(self);
            return false;
        }
        true
    }

    /// Map one device BAR into this domain as uncached, non-executable memory.
    ///
    /// The mapping is user-accessible, so ring 3 touches the registers
    /// directly. `PCD|PWT` selects the uncached memory type; `NX` keeps a BAR
    /// from ever being executed. The whole BAR must be page-aligned and power
    /// of two, which PCI sizing guarantees. Returns false on a bad BAR, an
    /// address outside the user half, or a clash with an existing mapping.
    pub fn map_mmio(
        self: &Arc<Self>,
        grant: &Arc<crate::device::DeviceGrant>,
        index: usize,
        virt: usize,
        writable: bool,
        lineage: Option<Arc<Revocation>>,
    ) -> bool {
        let Some(bar) = grant.bar(index) else {
            return false;
        };
        if !bar.is_mmio() {
            return false;
        }
        if self.destroying.load(Ordering::Acquire) {
            return false;
        }
        if lineage.as_ref().is_some_and(|lineage| lineage.is_revoked()) {
            return false;
        }
        let size = bar.size as usize;
        if size == 0 || size & 0xFFF != 0 || bar.base & 0xFFF != 0 {
            return false;
        }
        let pages = size / 4096;
        if virt & 0xFFF != 0 || virt < 0x1000 {
            return false;
        }
        let Some(end) = virt.checked_add(size) else {
            return false;
        };
        if end > crate::user::USER_TOP {
            return false;
        }
        // A BAR is a physical range; it must not wrap the address space.
        if (bar.base as usize).checked_add(size).is_none() {
            return false;
        }
        if !crate::memory::range_free(self.root(), virt, pages) {
            return false;
        }

        let mut flags = NX | PCD | PWT;
        if writable {
            flags |= WRITABLE;
        }
        let phys = bar.base as usize;
        for i in 0..pages {
            if !self.map_user_page(virt + i * 4096, phys + i * 4096, flags) {
                for j in 0..i {
                    self.unmap_user_page(virt + j * 4096);
                }
                return false;
            }
        }

        let check = lineage.clone();
        {
            let mut mappings = self.mappings.lock();
            // MMIO is ring-3-reachable too: cap the record vector and reserve
            // before pushing, or allocator exhaustion panics with the lock held.
            if mappings.len() >= MAX_MAPPINGS
                || mappings.try_reserve(1).is_err()
                || self.destroying.load(Ordering::Acquire)
            {
                drop(mappings);
                for i in 0..pages {
                    self.unmap_user_page(virt + i * 4096);
                }
                return false;
            }
            mappings.push(Mapping {
                virt,
                pages,
                _owner: MappingOwner::Device {
                    _grant: grant.clone(),
                    lineage,
                },
                flags,
                writeback: None,
                quarantined: false,
                quarantine_generation: 0,
            });
        }
        // See `map_object`: a revoke that raced the install must not leave a
        // device BAR mapped after `SYS_MMIO_MAP` returns success.
        if check.is_some_and(|lineage| lineage.is_revoked()) {
            finish_mapping_revoke(self);
            return false;
        }
        true
    }

    /// Remove a shared mapping recorded by `map_object`.
    ///
    /// A `MAP_SHARED` file mapping copies its bytes back before the frames are
    /// released. The page tables are torn down either way; a writeback failure
    /// is reported as `EIO` and the mapping is gone, so the caller cannot retry
    /// by unmapping again.
    pub fn unmap_object(&self, virt: usize, pages: usize) -> Result<(), u64> {
        if virt & 0xFFF != 0 || pages == 0 {
            return Err(crate::user::EINVAL);
        }
        let mut mappings = self.mappings.lock();
        let Some(index) = mappings
            .iter()
            .position(|mapping| {
                !mapping.quarantined && mapping.virt == virt && mapping.pages == pages
            })
        else {
            return Err(crate::user::EINVAL);
        };
        // Hold the pin until the PTEs are gone, then release it. Dropping it
        // first could free the frames while a stale translation still exists.
        let mapping = mappings.remove(index);
        drop(mappings);

        // Writeback runs while the mapping still owns its frames, so dropping
        // the object cannot free them mid-copy. Access that races an unmap is
        // undefined at the syscall boundary, exactly as a private unmap is.
        let outcome = self.writeback_mapping(&mapping);
        for i in 0..pages {
            self.unmap_user_page(virt + i * 4096);
        }
        drop(mapping);
        outcome
    }

    /// Copy a `MAP_SHARED` mapping's bytes back through its file description.
    ///
    /// The loop reads from the object's own frames through the direct map, so
    /// the user cannot have remapped or freed them, and writes in chunks that
    /// fit the proxy's inline slot. Only an explicit unmap reaches here:
    /// revocation and teardown deliberately drop mappings without I/O.
    fn writeback_mapping(&self, mapping: &Mapping) -> Result<(), u64> {
        let Some(backing) = &mapping.writeback else {
            return Ok(());
        };
        let MappingOwner::Memory { object, .. } = &mapping._owner else {
            return Ok(());
        };
        let mut buffer = [0u8; 512];
        let mut done = 0usize;
        while done < backing.len {
            let chunk = (backing.len - done).min(buffer.len());
            let mut copied = 0usize;
            while copied < chunk {
                let index = (done + copied) / 0x1000;
                let in_page = (done + copied) % 0x1000;
                let span = (0x1000 - in_page).min(chunk - copied);
                let Some(frame) = object.frame(index) else {
                    return Err(crate::cap::EIO);
                };
                let source = crate::memory::phys_to_virt(frame) as *const u8;
                // SAFETY: `frame` belongs to the object this mapping pins, the
                // direct map makes it readable in ring 0, and `in_page + span`
                // stays inside that 4 KiB page while `copied + span` stays
                // inside `buffer`.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        source.add(in_page),
                        buffer.as_mut_ptr().add(copied),
                        span,
                    );
                }
                copied += span;
            }
            match backing
                .file
                .write_at(backing.offset + done as u64, &buffer[..chunk])
            {
                Ok(count) if count == chunk => {}
                _ => return Err(crate::cap::EIO),
            }
            done += chunk;
        }
        Ok(())
    }

    /// Remove one private region and free its frames.
    ///
    /// Used by exec to discard a replacement it is abandoning. The page tables
    /// are kept so [`restore_regions`](Self::restore_regions) can rebuild the
    /// old image without allocating. Returns false when no region starts at
    /// `virt` with exactly `pages` frames, which lets a caller clean up every
    /// segment after a partially successful mapping attempt.
    pub fn release_region(&self, virt: usize, pages: usize) -> bool {
        let region = {
            let mut regions = self.regions.lock();
            let Some(index) = regions
                .iter()
                .position(|region| region.virt == Some(virt) && region.frames.len() == pages)
            else {
                return false;
            };
            regions.remove(index)
        };

        // Clear the PTEs first; dropping the frames after keeps a stale
        // translation from ever pointing at a freed frame.
        for i in 0..pages {
            self.clear_user_page(virt + i * 4096);
        }
        for &frame in &region.frames {
            self.free_frame(frame);
        }
        true
    }

    /// Detach every private region from the domain without freeing its frames.
    ///
    /// The mappings are unmapped but the frame list survives, so an exec that
    /// cannot install its replacement can put the old image back. The leaf
    /// entries are cleared without reclaiming the now-empty page tables, which
    /// is what makes that restore allocation-free. The caller must either
    /// [`restore_regions`](Self::restore_regions) or
    /// [`release_detached`](Self::release_detached) the result.
    pub fn detach_regions(&self) -> Vec<Region> {
        let regions = {
            let mut regions = self.regions.lock();
            core::mem::take(&mut *regions)
        };
        for region in &regions {
            if let Some(virt) = region.virt {
                for i in 0..region.frames.len() {
                    self.clear_user_page(virt + i * 4096);
                }
            }
        }
        regions
    }

    /// Remap detached regions and put them back into the reclaim list.
    ///
    /// [`detach_regions`](Self::detach_regions) and the exec cleanup path keep
    /// the old page tables allocated, so rebuilding the old image writes leaf
    /// entries into tables that already exist and needs no frame allocation.
    /// Failure is still handled defensively (only a concurrent revocation that
    /// reclaims a table could reach it): a region whose remap fails is
    /// unlinked and its frames are freed so the domain's accounting stays
    /// balanced, and exec refuses to resume the image.
    pub fn restore_regions(&self, regions: Vec<Region>) -> bool {
        let mut restored = true;
        for region in regions {
            let Some(virt) = region.virt else {
                self.regions.lock().push(region);
                continue;
            };
            let mut mapped = 0;
            for (i, &frame) in region.frames.iter().enumerate() {
                if !self.map_user_page(virt + i * 4096, frame, region.flags) {
                    break;
                }
                mapped += 1;
            }
            if mapped == region.frames.len() {
                self.regions.lock().push(region);
            } else {
                // Clear only leaves: later regions in this rollback may still
                // need these tables, and reclaiming one here would make their
                // restore allocate. This path should be unreachable now, but
                // it must not make a bad rollback worse.
                for i in 0..mapped {
                    self.clear_user_page(virt + i * 4096);
                }
                for &frame in &region.frames {
                    self.free_frame(frame);
                }
                restored = false;
            }
        }
        restored
    }

    /// Free the frames of regions returned by [`detach_regions`](Self::detach_regions).
    ///
    /// A successful exec never rolls back, so this also reclaims the page-table
    /// levels that detaching left empty. A level the replacement image reuses
    /// is not empty and stays. Without this, every exec that moved the image
    /// would leave an empty table charged to the domain.
    pub fn release_detached(&self, regions: Vec<Region>) {
        for region in &regions {
            if let Some(virt) = region.virt {
                for i in 0..region.frames.len() {
                    prune_empty_tables_in_domain(
                        self.root(),
                        self.user_root(),
                        virt + i * 4096,
                        self,
                    );
                }
            }
        }
        for region in regions {
            for &frame in &region.frames {
                self.free_frame(frame);
            }
        }
    }

    /// Frames represented by the live regions and page tables.
    pub fn owned_frames(&self) -> usize {
        let regions: usize = self
            .regions
            .lock()
            .iter()
            .map(|region| region.frames.len())
            .sum();
        regions + self.tables.lock().len()
    }

    /// Record the accounting evidence of a successful exec in this domain.
    pub fn record_exec_evidence(
        &self,
        before: usize,
        after: usize,
        released: usize,
        balanced: bool,
    ) {
        self.exec_before.store(before, Ordering::Release);
        self.exec_after.store(after, Ordering::Release);
        self.exec_released.store(released, Ordering::Release);
        self.exec_balanced.store(balanced, Ordering::Release);
    }

    /// The last successful exec in this domain: before, after, released, balanced.
    pub fn exec_evidence(&self) -> (usize, usize, usize, bool) {
        (
            self.exec_before.load(Ordering::Acquire),
            self.exec_after.load(Ordering::Acquire),
            self.exec_released.load(Ordering::Acquire),
            self.exec_balanced.load(Ordering::Acquire),
        )
    }

    /// Whether a shared or device mapping overlaps this page range.
    ///
    /// Exec keeps shared mappings (and their handles) alive, so a replacement
    /// image must not be installed on top of one. The check runs before any
    /// mapping is touched, which lets exec refuse without disturbing the old
    /// image.
    pub fn mapping_overlaps(&self, virt: usize, pages: usize) -> bool {
        let Some(len) = pages.checked_mul(0x1000) else {
            return true;
        };
        let Some(end) = virt.checked_add(len) else {
            return true;
        };
        self.mappings.lock().iter().any(|mapping| {
            let Some(mapping_len) = mapping.pages.checked_mul(0x1000) else {
                return true;
            };
            let Some(mapping_end) = mapping.virt.checked_add(mapping_len) else {
                return true;
            };
            virt < mapping_end && mapping.virt < end
        })
    }

    /// Whether every charged frame is still represented by a region or table.
    ///
    /// Exec uses this as a post-condition: it proves the old image's frames
    /// were actually returned rather than merely unmapped.
    pub fn accounting_balanced(&self) -> bool {
        self.kernel || self.charged() == self.owned_frames()
    }

    /// Remove the PTEs for revoked mappings but retain their owners in-place
    /// until a generation-specific shootdown succeeds.
    ///
    /// The mapping lock is released before taking the paging lock. If any remote
    /// CPU misses the acknowledgement deadline, these entries continue to pin
    /// their objects/grants and the domain can be retained in quarantine.
    pub fn prune_revoked_mappings(&self) -> usize {
        let mut removed = 0;
        loop {
            let pending = {
                let mut mappings = self.mappings.lock();
                if let Some(mapping) = mappings
                    .iter_mut()
                    .find(|mapping| !mapping.quarantined && mapping._owner.is_revoked())
                {
                    mapping.quarantined = true;
                    Some((mapping.virt, mapping.pages))
                } else {
                    None
                }
            };
            let Some((virt, pages)) = pending else {
                break;
            };
            for page in 0..pages {
                self.unmap_user_page(virt + page * 4096);
            }
            removed += pages;
        }
        removed
    }

    fn has_quarantined_mappings(&self) -> bool {
        self.mappings
            .lock()
            .iter()
            .any(|mapping| mapping.quarantined)
    }

    fn tag_quarantined_mappings(&self, generation: u64) {
        let mut mappings = self.mappings.lock();
        for mapping in mappings.iter_mut().filter(|mapping| mapping.quarantined) {
            if mapping.quarantine_generation == 0 || mapping.quarantine_generation < generation {
                mapping.quarantine_generation = generation;
            }
        }
    }

    fn reclaim_quarantined_mappings(&self, generation: u64) {
        loop {
            let mapping = {
                let mut mappings = self.mappings.lock();
                mappings
                    .iter()
                    .position(|mapping| {
                        mapping.quarantined
                            && mapping.quarantine_generation != 0
                            && mapping.quarantine_generation <= generation
                    })
                    .map(|index| mappings.swap_remove(index))
            };
            let Some(mapping) = mapping else {
                break;
            };
            drop(mapping);
        }
    }

    /// Allocate, map, and record a run of `pages` user pages at `virt`.
    pub fn map_region(
        &self,
        virt: usize,
        pages: usize,
        flags: u64,
        pinned: bool,
    ) -> Option<Vec<usize>> {
        self.map_region_inner(virt, pages, flags, pinned, false)
    }

    /// As [`map_region`](Self::map_region), but keep the page tables of a
    /// partial mapping attempt allocated on failure.
    ///
    /// Exec uses this for a replacement image: the old image's tables are still
    /// allocated, and reclaiming an emptied one here would force the rollback
    /// path to allocate a frame to restore the old image.
    pub fn map_region_keeping_tables(
        &self,
        virt: usize,
        pages: usize,
        flags: u64,
        pinned: bool,
    ) -> Option<Vec<usize>> {
        self.map_region_inner(virt, pages, flags, pinned, true)
    }

    /// Replace the permissions of every mapped page in `virt..virt + pages`.
    ///
    /// Returns `ENOMEM` when any page of the range is not mapped: a hole in
    /// the middle of a run is refused rather than skipped, because a program
    /// that asked for one permission across a run must not silently get two.
    ///
    /// The local CPU drops its cached translations inside the paging lock, and
    /// the other CPUs are asked to reload `CR3` afterwards — outside that
    /// lock, so a remote CPU waiting for the lock cannot delay the
    /// acknowledgement. The shootdown is retried because a concurrent
    /// initiator holds the gate closed only for as long as its own request.
    pub fn protect_region(&self, virt: usize, pages: usize, flags: u64) -> Result<(), u64> {
        if pages == 0 {
            return Ok(());
        }
        let Some(span) = pages.checked_mul(0x1000) else {
            return Err(crate::cap::ENOMEM);
        };
        let Some(end) = virt.checked_add(span) else {
            return Err(crate::cap::ENOMEM);
        };
        if end > crate::user::USER_TOP {
            return Err(crate::cap::ENOMEM);
        }
        if !protect_pages_in(self.root(), virt, pages, flags | USER) {
            return Err(crate::cap::ENOMEM);
        }
        self.record_protected_flags(virt, pages, flags | USER);
        for _ in 0..3 {
            if crate::smp::tlb_shootdown().is_some() {
                break;
            }
        }
        Ok(())
    }

    /// Record the new page-table flags for the runs a permission change
    /// covers completely.
    ///
    /// A region is a whole run of frames and `brk` and `munmap` match on an
    /// exact `(virt, pages)` pair, so a run that is only partly covered keeps
    /// its record: splitting one would break that matching, and a run that
    /// could no longer be named exactly could never be released. The page
    /// tables are already right for every page in the range; what the partial
    /// case loses is that a later `fork` re-installs the uncovered pages of
    /// that run with the run's original flags.
    fn record_protected_flags(&self, virt: usize, pages: usize, flags: u64) {
        let start = virt;
        let end = virt + pages * 0x1000;
        {
            let mut regions = self.regions.lock();
            for region in regions.iter_mut() {
                let Some(base) = region.virt else {
                    continue;
                };
                let len = region.frames.len() * 0x1000;
                if base >= start && base + len <= end {
                    region.flags = flags;
                }
            }
        }
        let mut mappings = self.mappings.lock();
        for mapping in mappings.iter_mut() {
            let len = mapping.pages * 0x1000;
            if mapping.virt >= start && mapping.virt + len <= end {
                mapping.flags = flags;
            }
        }
    }

    /// Duplicate this address space into `child`, for a Linux `fork`.
    ///
    /// Every private region is copied page by page into a fresh frame at the
    /// same virtual address with the same flags, pinning, focus, and contents,
    /// so the child resumes on byte-identical memory. A shared mapping is
    /// re-installed against the same `MemoryObject`, which is what makes it
    /// shared: both halves map the same frames.
    ///
    /// Nothing the child could not safely inherit is copied. A revoked or
    /// quarantined mapping, or a device BAR that has no metadata to duplicate,
    /// fails the call before a frame is allocated; a failure part way through
    /// releases everything already copied, so `child` is left either a complete
    /// copy or empty.
    ///
    /// The descriptor table, the program break, the personality, and the signal
    /// dispositions are process state rather than address-space state, and are
    /// copied here too: a fork without them would be a different process.
    pub fn fork_into(&self, child: &Arc<Domain>) -> Result<(), u64> {
        // Refuse first. Checking under the mappings lock means a revoke that
        // lands during the copy is the only race left, and each mapping is
        // re-checked against its own lineage as it is installed.
        {
            let mappings = self.mappings.lock();
            for mapping in mappings.iter() {
                if mapping.quarantined {
                    return Err(crate::cap::ESTALE);
                }
                if mapping._owner.is_revoked() {
                    return Err(crate::cap::EACCES);
                }
                if matches!(mapping._owner, MappingOwner::Device { .. }) {
                    return Err(crate::user::EPERM);
                }
            }
        }

        // The parent's regions are snapshotted under their lock so a frame is
        // never read after this domain could reclaim it. Nothing else runs on
        // this domain while `fork` holds the CPU, so the snapshot is stable
        // from here on.
        let regions = self.regions.lock().clone();
        let mut copied: Vec<(usize, usize)> = Vec::new();
        for region in regions.iter() {
            let Some(virt) = region.virt else {
                // A detached region has no mapping to duplicate: its frames
                // belong to an exec in flight, not to the address space a
                // running program sees.
                continue;
            };
            match fork_region(child, region, virt) {
                Ok(entry) => copied.push(entry),
                Err(code) => {
                    fork_rollback(child, &copied, &[]);
                    return Err(code);
                }
            }
        }

        let mappings = self.mappings.lock().clone();
        let mut shared: Vec<(usize, usize)> = Vec::new();
        for mapping in mappings.iter() {
            let MappingOwner::Memory { object, lineage } = &mapping._owner else {
                continue; // a device mapping was refused above
            };
            if mapping.quarantined || lineage.as_ref().is_some_and(|lineage| lineage.is_revoked()) {
                fork_rollback(child, &copied, &shared);
                return Err(crate::cap::ESTALE);
            }
            let writable = mapping.flags & WRITABLE != 0;
            let executable = mapping.flags & NX == 0;
            if !child.map_object_backed(
                object,
                mapping.virt,
                writable,
                executable,
                lineage.clone(),
                mapping.writeback.clone(),
            ) {
                fork_rollback(child, &copied, &shared);
                return Err(crate::cap::ENOMEM);
            }
            shared.push((mapping.virt, mapping.pages));
        }

        // Focus stamps order reclamation. The child keeps the parent's, and
        // its own counter moves past them so a later allocation in the child
        // is not mistaken for the coldest region in the address space.
        child.focus_seq.fetch_max(self.focus_seq.load(Ordering::Relaxed), Ordering::Relaxed);

        child.set_personality(self.personality());
        let state = self.linux.lock().clone();
        *child.linux.lock() = state;
        {
            let parent_fds = self.linux_fds.lock();
            let mut child_fds = child.linux_fds.lock();
            child_fds.root = parent_fds.root.clone();
            child_fds.fds = parent_fds.fds.clone();
        }
        // Dispositions are per domain, so the child inherits every handler the
        // parent installed. The per-thread half (pending bits, blocked mask,
        // handler depth) stays with the thread and starts fresh.
        for slot in 0..crate::signal::SIGNAL_SLOTS {
            child.signal_handlers[slot].store(
                self.signal_handlers[slot].load(Ordering::Relaxed),
                Ordering::Relaxed,
            );
            child.signal_restorers[slot].store(
                self.signal_restorers[slot].load(Ordering::Relaxed),
                Ordering::Relaxed,
            );
            child.signal_flags[slot].store(
                self.signal_flags[slot].load(Ordering::Relaxed),
                Ordering::Relaxed,
            );
            child.signal_masks[slot].store(
                self.signal_masks[slot].load(Ordering::Relaxed),
                Ordering::Relaxed,
            );
        }
        Ok(())
    }

    fn map_region_inner(
        &self,
        virt: usize,
        pages: usize,
        flags: u64,
        pinned: bool,
        keep_tables: bool,
    ) -> Option<Vec<usize>> {
        self.ensure_capacity(pages);

        let mut frames = Vec::with_capacity(pages);
        for _ in 0..pages {
            match self.alloc_frame() {
                Some(frame) => frames.push(frame),
                None => {
                    for &frame in &frames {
                        self.free_frame(frame);
                    }
                    return None;
                }
            }
        }

        for (i, &phys) in frames.iter().enumerate() {
            if !self.map_user_page(virt + i * 4096, phys, flags) {
                for j in 0..i {
                    if keep_tables {
                        self.clear_user_page(virt + j * 4096);
                    } else {
                        self.unmap_user_page(virt + j * 4096);
                    }
                }
                for &frame in &frames {
                    self.free_frame(frame);
                }
                return None;
            }
        }

        let focus = self.focus_seq.fetch_add(1, Ordering::Relaxed);
        self.regions.lock().push(Region {
            frames: frames.clone(),
            focus,
            pinned,
            virt: Some(virt),
            flags,
        });
        Some(frames)
    }

    /// Translate `virt` in this domain's full root.
    pub fn translate(&self, virt: usize) -> Option<usize> {
        translate_in(self.root(), virt)
    }

    /// Charge and allocate one frame.
    ///
    /// Returns `None` at the hard cap or when the global allocator is empty.
    /// This path never reclaims, because callers may hold the paging lock while
    /// allocating a page table; reclaim happens in `ensure_capacity`.
    pub fn alloc_frame(&self) -> Option<usize> {
        if self.kernel {
            return alloc_frame();
        }

        // Keep a small global reserve for the kernel and the supervisor. A
        // domain that has drained every other frame fails here instead of
        // starving the machinery that would reclaim it.
        if crate::memory::free_frames() <= crate::memory::RESERVE_FRAMES {
            return None;
        }

        // Reserve the charge first so concurrent allocators cannot overshoot
        // the hard cap between the check and the increment.
        loop {
            let current = self.charged.load(Ordering::Relaxed);
            if current >= self.hard_limit {
                return None;
            }
            if self
                .charged
                .compare_exchange_weak(
                    current,
                    current + 1,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
            {
                break;
            }
        }

        // The job's ceiling is a second, aggregate bound: a domain under its
        // own hard cap still fails when its job has spent everything.
        if !self.job.budget().reserve_frame() {
            self.charged.fetch_sub(1, Ordering::AcqRel);
            return None;
        }

        match alloc_frame() {
            Some(addr) => Some(addr),
            None => {
                self.charged.fetch_sub(1, Ordering::AcqRel);
                self.job.budget().release_frames(1);
                None
            }
        }
    }

    /// Free one frame and drop its charge.
    pub fn free_frame(&self, addr: usize) {
        free_frame(addr);
        if !self.kernel {
            self.charged.fetch_sub(1, Ordering::AcqRel);
            self.job.budget().release_frames(1);
        }
    }

    /// Allocate `pages` frames as a reclaimable region.
    ///
    /// Colder regions are reclaimed first if the request would cross the soft
    /// share. Returns the physical frames, or `None` at the hard cap.
    pub fn alloc_region(&self, pages: usize, pinned: bool) -> Option<Vec<usize>> {
        self.ensure_capacity(pages);

        let mut frames = Vec::with_capacity(pages);
        for _ in 0..pages {
            match self.alloc_frame() {
                Some(addr) => frames.push(addr),
                None => {
                    for &addr in &frames {
                        self.free_frame(addr);
                    }
                    return None;
                }
            }
        }

        let focus = self.focus_seq.fetch_add(1, Ordering::Relaxed);
        self.regions.lock().push(Region {
            frames: frames.clone(),
            focus,
            pinned,
            virt: None,
            flags: 0,
        });
        Some(frames)
    }

    /// Reclaim colder regions until `extra` more frames fit under the soft
    /// share, or nothing reclaimable remains.
    pub fn ensure_capacity(&self, extra: usize) {
        if self.kernel {
            return;
        }
        while self.charged().saturating_add(extra) > self.soft_limit {
            if self.reclaim_lru() == 0 {
                break;
            }
        }
    }

    /// Free the least-recently-focused unpinned region.
    ///
    /// Returns the number of frames freed, or 0 if every region is pinned.
    pub fn reclaim_lru(&self) -> usize {
        if self.kernel {
            return 0;
        }

        let region = {
            let mut regions = self.regions.lock();
            let mut victim: Option<(usize, u64)> = None;
            for (index, region) in regions.iter().enumerate() {
                if region.pinned {
                    continue;
                }
                if victim.is_none_or(|(_, focus)| region.focus < focus) {
                    victim = Some((index, region.focus));
                }
            }
            match victim {
                Some((index, _)) => regions.remove(index),
                None => return 0,
            }
        };

        let freed = region.frames.len();
        if let Some(virt) = region.virt {
            for i in 0..freed {
                self.unmap_user_page(virt + i * 4096);
            }
        }
        for &addr in &region.frames {
            free_frame(addr);
        }
        self.charged.fetch_sub(freed, Ordering::AcqRel);
        self.job.budget().release_frames(freed);
        self.reclaimed.fetch_add(freed, Ordering::Relaxed);
        freed
    }

    /// Move a region to the front of the recency order.
    ///
    /// The compositor calls this when focus lands on a region. Matching is by
    /// frame set, which is enough while regions are unique runs.
    pub fn focus_region(&self, frames: &[usize]) {
        let stamp = self.focus_seq.fetch_add(1, Ordering::Relaxed);
        let mut regions = self.regions.lock();
        for region in regions.iter_mut() {
            if region.frames.as_slice() == frames {
                region.focus = stamp;
                return;
            }
        }
    }

    /// Free every region and page-table frame this domain still owns.
    pub fn destroy(&self) {
        if self.kernel {
            return;
        }
        // Claim teardown. `Domain::drop` and an explicit destroy can race; only
        // one may take and free the vectors. The flag also tells a mapper that
        // the tables are going away.
        if self.destroying.swap(true, Ordering::AcqRel) {
            return;
        }
        // Snapshot the mappings under their own lock and re-check quarantine
        // there. A concurrent revoke that quarantines a mapping between a
        // standalone check and the snapshot would otherwise lose its remote
        // acknowledgement protection, and a revoked-but-unpruned owner would be
        // just as unsafe: dropping its pin could free frames a live remote
        // translation still reaches.
        let mappings = {
            let mut mappings = self.mappings.lock();
            if mappings
                .iter()
                .any(|mapping| mapping.quarantined || mapping._owner.is_revoked())
            {
                drop(mappings);
                // Not our teardown to finish; a later revoke/reaper retries.
                self.destroying.store(false, Ordering::Release);
                return;
            }
            core::mem::take(&mut *mappings)
        };

        let regions = {
            let mut regions = self.regions.lock();
            core::mem::take(&mut *regions)
        };
        let tables = {
            let mut tables = self.tables.lock();
            core::mem::take(&mut *tables)
        };
        // Dropping the capabilities may release the last reference to an
        // endpoint or another object this domain held.
        let caps = {
            let mut handles = self.handles.lock();
            core::mem::take(&mut *handles)
        };

        // Descriptors and the root capability are also domain authority. Drop
        // them here so teardown releases pipe ends and file descriptions at
        // the same point the handle table is released.
        let linux_fds = {
            let mut table = self.linux_fds.lock();
            core::mem::take(&mut *table)
        };
        drop(linux_fds);

        let mut freed = 0;
        // Shared mappings are only page-table entries; the memory object owns
        // the frames. Unmap first, then let the mapping's pin drop so the
        // object is never released while these PTEs still point at its frames.
        for mapping in mappings {
            for i in 0..mapping.pages {
                unmap_page_in(self.root(), mapping.virt + i * 4096);
            }
            drop(mapping);
        }
        drop(caps);
        for region in regions {
            freed += region.frames.len();
            for addr in region.frames {
                free_frame(addr);
            }
        }
        for addr in tables {
            freed += 1;
            free_frame(addr);
        }
        if freed > 0 {
            self.charged.fetch_sub(freed, Ordering::AcqRel);
            self.job.budget().release_frames(freed);
        }
    }
}

impl Drop for Domain {
    fn drop(&mut self) {
        self.destroy();
    }
}

/// The kernel's own domain. Created once, after paging is up.
static KERNEL: SpinLock<Option<Arc<Domain>>> = SpinLock::new(None);

/// Create the kernel domain. Must run after `memory::init`.
pub fn init() {
    let kernel = Arc::new(Domain::kernel());
    register(&kernel);
    *KERNEL.lock() = Some(kernel);
}

/// The kernel domain. Every kernel thread holds a reference.
pub fn kernel() -> Arc<Domain> {
    KERNEL
        .lock()
        .as_ref()
        .expect("domain::init has not run")
        .clone()
}

/// Live domains, held weakly so a registry scan never keeps an address space
/// alive. A domain is registered before its first thread can run.
fn finish_mapping_revoke(domain: &Arc<Domain>) {
    let removed = domain.prune_revoked_mappings();
    if removed == 0 && !domain.has_quarantined_mappings() {
        return;
    }
    quarantine_domain(domain);
    if let Some(generation) = crate::smp::tlb_shootdown() {
        reclaim_tlb_quarantine(generation);
    }
}

fn quarantine_domain(domain: &Arc<Domain>) {
    if !domain.has_quarantined_mappings() {
        return;
    }
    let required = crate::smp::quarantine_after_generation();
    domain.tag_quarantined_mappings(required);
    let mut quarantine = TLB_QUARANTINE.lock();
    if quarantine
        .iter()
        .any(|entry| Arc::ptr_eq(entry, domain))
    {
        return;
    }
    if quarantine.try_reserve(1).is_ok() {
        quarantine.push(domain.clone());
    } else {
        // If even quarantine metadata cannot grow, leak one strong reference
        // without allocating so the page tables and pinned owners remain alive.
        let _retained = Arc::into_raw(domain.clone());
    }
}

/// Bind all quarantines already published to the next shootdown. A concurrent
/// quarantine observes the active generation and requires the following one.
pub(crate) fn tag_tlb_quarantine(generation: u64) {
    let quarantine = TLB_QUARANTINE.lock();
    for domain in quarantine.iter() {
        domain.tag_quarantined_mappings(generation);
    }
}

fn reclaim_tlb_quarantine(generation: u64) {
    let mut quarantine = TLB_QUARANTINE.lock();
    for domain in quarantine.iter() {
        domain.reclaim_quarantined_mappings(generation);
    }
    quarantine.retain(|domain| domain.has_quarantined_mappings());
}

/// Copy one private region of a parent into `child` at the same address.
///
/// Returns the `(virt, pages)` entry the caller records for rollback, or the
/// kernel error that stopped the copy. Every frame this allocates is either
/// mapped and recorded in the child's region list or released before the error
/// is returned, so a failed copy never leaves a charged frame behind.
fn fork_region(child: &Arc<Domain>, region: &Region, virt: usize) -> Result<(usize, usize), u64> {
    let pages = region.frames.len();
    let mut frames: Vec<usize> = Vec::new();
    if frames.try_reserve_exact(pages).is_err() {
        return Err(crate::cap::ENOMEM);
    }
    // Deliberately not `ensure_capacity`: reclaiming the child's own regions
    // while they are being copied would free frames this loop is about to read
    // from, and the soft share is a fairness target, not a fork ceiling.
    for _ in 0..pages {
        match child.alloc_frame() {
            Some(frame) => frames.push(frame),
            None => {
                for &frame in &frames {
                    child.free_frame(frame);
                }
                return Err(crate::cap::ENOMEM);
            }
        }
    }
    for (index, &frame) in frames.iter().enumerate() {
        if !child.map_user_page(virt + index * 0x1000, frame, region.flags) {
            for &frame in &frames {
                child.free_frame(frame);
            }
            return Err(crate::cap::ENOMEM);
        }
    }
    for (index, &frame) in frames.iter().enumerate() {
        // SAFETY: both frames are allocated and page-aligned, each belongs to
        // the domain that maps it, and the direct map covers physical memory
        // in ring 0. The ranges are exactly one page and cannot overlap.
        unsafe {
            core::ptr::copy_nonoverlapping(
                crate::memory::phys_to_virt(region.frames[index]) as *const u8,
                crate::memory::phys_to_virt(frame) as *mut u8,
                0x1000,
            );
        }
    }
    child.regions.lock().push(Region {
        frames,
        focus: region.focus,
        pinned: region.pinned,
        virt: Some(virt),
        flags: region.flags,
    });
    Ok((virt, pages))
}

/// Undo a partial `fork_into`: release the private regions and unmap the
/// shared mappings the child already received.
///
/// The caller drops the child domain after this, so nothing here has to be
/// exhaustive about the page tables; it only has to return every frame that
/// was charged for the copy.
fn fork_rollback(child: &Domain, regions: &[(usize, usize)], shared: &[(usize, usize)]) {
    for &(virt, pages) in regions {
        child.release_region(virt, pages);
    }
    for &(virt, pages) in shared {
        let _ = child.unmap_object(virt, pages);
    }
}

static DOMAINS: SpinLock<Vec<Weak<Domain>>> = SpinLock::new(Vec::new());

/// Add `domain` to the registry used by revocation.
///
/// Duplicate registration is harmless because entries are deduplicated by
/// pointer; dead entries are dropped on the next registration or scan.
pub fn register(domain: &Arc<Domain>) {
    let pointer = Arc::as_ptr(domain);
    let mut domains = DOMAINS.lock();
    domains.retain(|entry| entry.strong_count() > 0);
    if !domains
        .iter()
        .any(|entry| core::ptr::eq(entry.as_ptr(), pointer))
    {
        domains.push(Arc::downgrade(domain));
    }
}

/// Tear down live mappings whose capability was revoked, in every domain.
///
/// Returns the number of pages removed. The caller has already flipped the
/// revocation cell; this walks the registry and drops the PTEs. A TLB shootdown
/// follows because the affected domain may have run on another CPU.
pub fn revoke_mappings() -> usize {
    let domains: Vec<Arc<Domain>> = {
        let domains = DOMAINS.lock();
        domains.iter().filter_map(Weak::upgrade).collect()
    };

    let mut removed = 0;
    for domain in &domains {
        let pages = domain.prune_revoked_mappings();
        removed += pages;
        if pages != 0 {
            quarantine_domain(domain);
        }
    }
    if removed != 0 || !TLB_QUARANTINE.lock().is_empty() {
        if let Some(generation) = crate::smp::tlb_shootdown() {
            reclaim_tlb_quarantine(generation);
        }
    }
    removed
}

/// Deterministic boot-time check of the accounting and reclaim paths.
pub fn self_test() {
    // Hard cap: pinned regions cannot be reclaimed, so allocation fails.
    let hard = Domain::new(1, "quota-hard", 3, 6);
    assert_eq!(hard.id, 1, "quota: id");
    assert_eq!(hard.name, "quota-hard", "quota: name");
    let pinned = hard.alloc_region(6, true).expect("quota: pinned region");
    assert_eq!(hard.charged(), 6, "quota: charge mismatch");
    assert_eq!(pinned.len(), 6, "quota: frame count");
    assert!(
        hard.alloc_region(1, false).is_none(),
        "quota: hard cap not enforced"
    );
    hard.destroy();
    assert_eq!(hard.charged(), 0, "quota: destroy did not uncharge");
    println!("    quota  : ok (hard cap)");

    // Soft quota: the least-recently-focused region is reclaimed first.
    let soft = Domain::new(2, "quota-soft", 3, 16);
    let cold = soft.alloc_region(2, false).expect("quota: cold region");
    let warm = soft.alloc_region(1, false).expect("quota: warm region");
    assert_eq!(soft.charged(), 3, "quota: soft charge");
    // Report focus on the older region; the colder one must still be the victim.
    soft.focus_region(&warm);

    // A 2-frame request crosses the soft share and forces a reclaim.
    let fresh = soft.alloc_region(2, false).expect("quota: fresh region");
    assert_eq!(soft.charged(), 3, "quota: soft reclaim did not balance");
    assert_eq!(soft.reclaimed(), 2, "quota: wrong region reclaimed");
    assert_eq!(soft.region_count(), 2, "quota: region count");
    assert_eq!(cold.len(), 2, "quota: cold region size");
    assert_eq!(warm.len(), 1, "quota: warm region size");
    assert_eq!(fresh.len(), 2, "quota: fresh region size");

    // The reclaimed frames are free again: a fresh 2-frame region can use them
    // without crossing the hard cap.
    soft.destroy();
    assert_eq!(soft.charged(), 0, "quota: soft destroy did not uncharge");
    println!("    quota  : ok (soft reclaim)");

    // Address spaces: two domains map the same virtual page to different
    // frames, and the KPTI root drops the direct map.
    let a = Domain::with_address_space(10, "as-a", 64, 128).expect("domain: address space a");
    let b = Domain::with_address_space(11, "as-b", 64, 128).expect("domain: address space b");
    const V: usize = 0x4000_0000;
    let fa = a.map_region(V, 1, WRITABLE, true).expect("domain: map a")[0];
    let fb = b.map_region(V, 1, WRITABLE, true).expect("domain: map b")[0];
    // SAFETY: both frames are owned by these domains and reachable through the
    // direct map.
    unsafe {
        (crate::memory::phys_to_virt(fa) as *mut u8).write(b'A');
        (crate::memory::phys_to_virt(fb) as *mut u8).write(b'B');
    }
    assert_eq!(a.translate(V), Some(fa), "domain: a root mapping");
    assert_eq!(b.translate(V), Some(fb), "domain: b root mapping");
    assert_eq!(
        translate_in(a.user_root(), V),
        Some(fa),
        "domain: a KPTI low half"
    );
    // The KPTI root keeps the kernel image but not the direct map.
    assert_eq!(
        translate_in(a.user_root(), crate::memory::KERNEL_BASE + 0x10_0000),
        Some(0x10_0000),
        "domain: kernel image missing from KPTI root"
    );
    // The image's page tables are shared with the kernel root, so the entry
    // window carries the same W^X rights rather than a writable huge page.
    match crate::memory::translate_flags_in(
        a.user_root(),
        crate::memory::KERNEL_BASE + 0x10_0000,
    ) {
        Some((_, flags)) => {
            assert_eq!(flags & WRITABLE, 0, "domain: KPTI text is writable");
            assert_eq!(flags & NX, 0, "domain: KPTI text is non-executable");
        }
        None => panic!("domain: KPTI text is unmapped"),
    }
    assert_eq!(
        translate_in(a.user_root(), crate::memory::phys_to_virt(0x2000_0000)),
        None,
        "domain: direct map leaked into KPTI root"
    );

    // Live read through each root proves the switch, then restore the kernel.
    let kernel = pml4_phys();
    // SAFETY: both roots map the current kernel stack and code.
    unsafe {
        crate::arch::x86_64::write_cr3(a.root() as u64);
    }
    // SAFETY: V is mapped in a's root.
    assert_eq!(unsafe { (V as *const u8).read() }, b'A', "domain: a live read");
    // SAFETY: as above for b.
    unsafe {
        crate::arch::x86_64::write_cr3(b.root() as u64);
    }
    assert_eq!(unsafe { (V as *const u8).read() }, b'B', "domain: b live read");
    // SAFETY: the kernel root is always valid.
    unsafe {
        crate::arch::x86_64::write_cr3(kernel as u64);
    }

    // Dropping a domain must return every frame it charged, including page
    // tables. Frame counts are deterministic here: this runs before threads and
    // interrupts start.
    let before = crate::memory::stats().free;
    let temp = Arc::new(
        Domain::with_address_space(12, "as-drop", 64, 128)
            .expect("domain: temporary address space"),
    );
    temp.map_region(0x6000_0000, 2, WRITABLE, true)
        .expect("domain: temporary region");
    assert!(
        crate::memory::stats().free < before,
        "domain: frames were not charged"
    );
    drop(temp);
    assert_eq!(
        crate::memory::stats().free,
        before,
        "domain: teardown leaked frames"
    );

    // Unmapping a region must return its page tables too. A long-running
    // supervisor that maps and unmaps repeatedly would otherwise leak one
    // table per region it ever touched.
    let reclaim = Domain::with_address_space(14, "as-reclaim", 64, 128)
        .expect("domain: reclaim address space");
    let baseline = crate::memory::stats().free;
    reclaim
        .map_region(0x8000_0000, 2, WRITABLE, false)
        .expect("domain: reclaim region");
    assert!(
        crate::memory::stats().free < baseline,
        "domain: reclaim region was not charged"
    );
    assert!(
        reclaim.reclaim_lru() >= 2,
        "domain: reclaim freed too few frames"
    );
    assert_eq!(
        crate::memory::stats().free,
        baseline,
        "domain: unmap leaked page tables"
    );
    drop(reclaim);

    // Handles: a stale handle must not alias the next object that reuses the
    // slot, and a live handle must still enforce its rights mask.
    let handles = Domain::new(13, "handles", 8, 8);
    let object = crate::cap::Object::try_arc(|| {
        crate::cap::Object::Endpoint(crate::ipc::Endpoint::new(1))
    })
    .expect("handles: object budget");
    let first = handles
        .install_cap(object.clone(), Rights::SEND)
        .expect("handles: install");
    assert_eq!(first & HANDLE_INDEX_MASK, 1, "handles: first index");
    assert!(handles.cap(first, Rights::SEND).is_ok(), "handles: lookup");
    assert_eq!(
        handles.cap(first, Rights::RECV).err(),
        Some(EACCES),
        "handles: rights were not enforced"
    );
    assert!(handles.close_cap(first), "handles: close");
    assert_eq!(
        handles.cap(first, Rights::SEND).err(),
        Some(EBADF),
        "handles: closed handle still valid"
    );
    let second = handles
        .install_cap(object.clone(), Rights::RECV)
        .expect("handles: reinstall");
    assert_eq!(second & HANDLE_INDEX_MASK, 1, "handles: slot was not reused");
    assert_ne!(first, second, "handles: generation did not change");
    assert_eq!(
        handles.cap(first, Rights::SEND).err(),
        Some(EBADF),
        "handles: stale handle aliased a reused slot"
    );
    assert!(
        handles.cap(second, Rights::RECV).is_ok(),
        "handles: new handle rejected"
    );

    // Transfer: taking requires GRANT, removes the handle, and invalidates it.
    let third = handles
        .install_cap(object, Rights::GRANT)
        .expect("handles: grant handle");
    assert_eq!(
        handles.take_cap(second, Rights::GRANT).err(),
        Some(EACCES),
        "handles: take ignored missing GRANT"
    );
    let taken = handles
        .take_cap(third, Rights::GRANT)
        .expect("handles: take failed");
    assert!(taken.allows(Rights::GRANT), "handles: took wrong rights");
    assert_eq!(
        handles.cap(third, Rights::GRANT).err(),
        Some(EBADF),
        "handles: taken handle still valid"
    );

    handles.destroy();
    println!("    handles: ok");

    // Memory objects: one physical page mapped into two address spaces, so a
    // write through one root is visible through the other. Teardown unmaps but
    // the object keeps the frame until its last reference goes away. The test
    // runs before `enable_hardening`, so the NX bit is ignored and the pages
    // stay executable until EFER.NXE is on; the object is nevertheless claimed
    // data-only by its writable mapping.
    let owner = Arc::new(
        Domain::with_address_space(14, "mem-owner", 64, 128).expect("memobj: owner address space"),
    );
    let mapper = Arc::new(
        Domain::with_address_space(15, "mem-mapper", 64, 128)
            .expect("memobj: mapper address space"),
    );
    let shared = Arc::new(MemoryObject::new(1, &owner).expect("memobj: allocate"));
    const SHARED_A: usize = 0x3000_0000;
    const SHARED_B: usize = 0x3800_0000;
    assert!(
        owner.map_object(&shared, SHARED_A, true, false, None),
        "memobj: owner map"
    );
    assert!(
        mapper.map_object(&shared, SHARED_B, false, false, None),
        "memobj: mapper map"
    );
    assert!(
        !mapper.map_object(&shared, SHARED_B, false, false, None),
        "memobj: overwrote an existing mapping"
    );
    // A writable object can never gain an executable alias. This is what makes
    // the per-request W^X check in SYS_MAP hold across domains.
    assert!(
        !mapper.map_object(&shared, 0x3A00_0000, false, true, None),
        "memobj: writable object became executable"
    );
    assert_eq!(
        owner.translate(SHARED_A),
        mapper.translate(SHARED_B),
        "memobj: mappings do not share a frame"
    );

    let kernel_root = pml4_phys();
    // SAFETY: both roots map the current kernel stack and code, and the pages
    // were just mapped. Hardening (SMAP) is not enabled during self-tests.
    unsafe {
        crate::arch::x86_64::write_cr3(owner.root() as u64);
        (SHARED_A as *mut u8).write(b'Z');
        crate::arch::x86_64::write_cr3(mapper.root() as u64);
        assert_eq!(
            (SHARED_B as *const u8).read(),
            b'Z',
            "memobj: shared write was not visible"
        );
        crate::arch::x86_64::write_cr3(kernel_root as u64);
    }

    // The mapping itself must keep the object alive. Drop the last handle while
    // the mapping is installed, then read through the mapping: the frames must
    // not have been freed by the object's drop.
    const PIN_TEST: usize = 0x4000_0000;
    let pinned = Arc::new(MemoryObject::new(1, &owner).expect("memobj: pinned object"));
    assert!(
        mapper.map_object(&pinned, PIN_TEST, true, false, None),
        "memobj: pin map"
    );
    drop(pinned);
    // SAFETY: the mapping is live and the mapper root is this domain's; the
    // self-test runs before hardening, so the user page is directly writable.
    unsafe {
        crate::arch::x86_64::write_cr3(mapper.root() as u64);
        (PIN_TEST as *mut u8).write(b'P');
        assert_eq!(
            (PIN_TEST as *const u8).read(),
            b'P',
            "memobj: mapping did not pin the object"
        );
        crate::arch::x86_64::write_cr3(kernel_root as u64);
    }
    assert!(
        mapper.unmap_object(PIN_TEST, 1).is_ok(),
        "memobj: pin unmap"
    );

    // A handle without MAP must be refused before any page-table work.
    let read_only_object = crate::cap::Object::try_arc(|| {
        crate::cap::Object::Memory(Arc::new(
            MemoryObject::new(1, &owner).expect("memobj: rights object"),
        ))
    })
    .expect("memobj: object budget");
    let read_only = owner
        .install_cap(read_only_object, Rights::READ)
        .expect("memobj: rights handle");
    assert_eq!(
        owner.cap(read_only, Rights::MAP | Rights::READ).err(),
        Some(EACCES),
        "memobj: mapped without MAP"
    );
    assert!(owner.close_cap(read_only), "memobj: close rights handle");

    owner.destroy();
    mapper.destroy();
    assert_eq!(owner.charged(), 1, "memobj: teardown freed object frames");
    drop(shared);
    assert_eq!(owner.charged(), 0, "memobj: object drop did not uncharge");
    println!("    memobj : ok (zero-copy)");

    // Revocation quarantine: a revoked mapping's PTEs are cleared, but its
    // mapping record and object stay pinned until a generation-tagged shootdown
    // acknowledges the flush. A quarantine registered after a generation is
    // published waits for a later one, so a stale or missing acknowledgement
    // can never release frames that a remote CPU might still translate.
    let q1 = Arc::new(
        Domain::with_address_space(20, "tlb-q1", 64, 128).expect("tlbm: q1 address space"),
    );
    let q2 = Arc::new(
        Domain::with_address_space(21, "tlb-q2", 64, 128).expect("tlbm: q2 address space"),
    );
    const Q1_VIRT: usize = 0x4800_0000;
    const Q2_VIRT: usize = 0x5000_0000;

    let lineage1 = Arc::new(Revocation::new());
    let object1 = Arc::new(MemoryObject::new(1, &q1).expect("tlbm: object 1"));
    assert!(
        q1.map_object(&object1, Q1_VIRT, false, false, Some(lineage1.clone())),
        "tlbm: map 1"
    );
    lineage1.revoke();
    assert_eq!(q1.prune_revoked_mappings(), 1, "tlbm: prune 1");
    assert!(
        q1.translate(Q1_VIRT).is_none(),
        "tlbm: stale PTE after prune"
    );
    assert_eq!(
        Arc::strong_count(&object1),
        2,
        "tlbm: object dropped before acknowledgement"
    );
    quarantine_domain(&q1);
    tag_tlb_quarantine(7);
    reclaim_tlb_quarantine(6);
    assert_eq!(
        Arc::strong_count(&object1),
        2,
        "tlbm: reclaimed before its generation"
    );
    assert!(
        q1.has_quarantined_mappings(),
        "tlbm: q1 left quarantine early"
    );

    // Registering a second quarantine after generation 7 is published must not
    // let generation 7's acknowledgement release it.
    let lineage2 = Arc::new(Revocation::new());
    let object2 = Arc::new(MemoryObject::new(1, &q2).expect("tlbm: object 2"));
    assert!(
        q2.map_object(&object2, Q2_VIRT, false, false, Some(lineage2.clone())),
        "tlbm: map 2"
    );
    lineage2.revoke();
    assert_eq!(q2.prune_revoked_mappings(), 1, "tlbm: prune 2");
    quarantine_domain(&q2);
    tag_tlb_quarantine(8);
    reclaim_tlb_quarantine(7);
    assert_eq!(
        Arc::strong_count(&object1),
        2,
        "tlbm: q1 reclaimed by a later generation"
    );
    assert_eq!(
        Arc::strong_count(&object2),
        2,
        "tlbm: q2 reclaimed before its own generation"
    );
    reclaim_tlb_quarantine(8);
    assert_eq!(
        Arc::strong_count(&object1),
        1,
        "tlbm: q1 frames retained after acknowledgement"
    );
    assert_eq!(
        Arc::strong_count(&object2),
        1,
        "tlbm: q2 frames retained after acknowledgement"
    );
    assert!(
        !q1.has_quarantined_mappings() && !q2.has_quarantined_mappings(),
        "tlbm: acknowledged quarantine not reclaimed"
    );
    drop(object1);
    drop(object2);
    q1.destroy();
    q2.destroy();
    assert_eq!(q1.charged(), 0, "tlbm: q1 frames not returned");
    assert_eq!(q2.charged(), 0, "tlbm: q2 frames not returned");
    println!("    tlbm   : ok (revoke quarantine generations)");

    a.destroy();
    b.destroy();
    println!("    domain : ok (isolation)");
    println!("    domain : ok (teardown)");
}
