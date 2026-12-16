//! Capability handles.
//!
//! A domain never names a kernel object directly. It holds an index into its
//! own handle table, and the entry pairs a shared reference to the object with
//! the rights the domain was granted on it. That is Order III: a domain can
//! only touch what its table actually contains.
//!
//! Handles are 1-based so that zero is never a valid capability. A handle is
//! only meaningful in the domain that owns the table; the same index in another
//! domain means nothing.

use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

use crate::domain::Domain;
use crate::ipc::Endpoint;
use crate::memory::free_frame;
use crate::sync::SpinLock;

/// Invalid handle.
pub const EBADF: u64 = u64::MAX - 2;
/// The handle exists but does not carry the requested right.
pub const EACCES: u64 = u64::MAX - 3;
/// The domain's handle table is full.
pub const ENOMEM: u64 = u64::MAX - 4;
/// A blocking IPC operation hit its deadline.
pub const ETIMEDOUT: u64 = u64::MAX - 5;
/// A namespace has no entry with that name.
pub const ENOENT: u64 = u64::MAX - 6;
/// A validated operation cannot reach a server in the F1 slice.
#[allow(dead_code)] // Used when F2 starts dispatching to a server proxy.
pub const EIO: u64 = crate::fsproxy::EIO;
/// A proxy belongs to an earlier mount epoch.
#[allow(dead_code)] // Used when F2 starts rejecting stale proxies.
pub const ESTALE: u64 = crate::fsproxy::ESTALE;

/// Longest name a namespace stores, in bytes.
pub const NAME_MAX: usize = 32;
/// Most entries one namespace may hold, so a binder cannot grow it without
/// bound.
pub const NAMESPACE_CAPACITY: usize = 64;

/// Serializes strong-reference graph checks with edge commits in namespaces and
/// endpoint queues. Callers must release it before any operation can block.
static GRAPH_TRANSACTION: SpinLock<()> = SpinLock::new(());

pub fn graph_transaction() -> crate::sync::SpinLockGuard<'static, ()> {
    GRAPH_TRANSACTION.lock()
}

/// A set of permissions on an object.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Rights(u32);

impl Rights {
    pub const SEND: Self = Self(1 << 0);
    pub const RECV: Self = Self(1 << 1);
    /// May be moved into another domain through handle transfer.
    pub const GRANT: Self = Self(1 << 2);
    pub const CONTROL: Self = Self(1 << 3);
    /// May map a `MemoryObject` into an address space.
    pub const MAP: Self = Self(1 << 4);
    pub const READ: Self = Self(1 << 5);
    pub const WRITE: Self = Self(1 << 6);
    pub const EXEC: Self = Self(1 << 7);
    /// May add or replace an entry in a `Namespace`.
    pub const BIND: Self = Self(1 << 8);
    /// May resolve an entry in a `Namespace`.
    pub const LOOKUP: Self = Self(1 << 9);
    /// May wait for a `Process` to exit and read its status.
    pub const WAIT: Self = Self(1 << 10);
    /// May start a child process charged to a `Job`.
    pub const SPAWN: Self = Self(1 << 11);
    /// May freeze, thaw, or kill a `Job` and its descendants.
    pub const KILL: Self = Self(1 << 12);
    /// May create or remove a name in a `Dir`.
    pub const CREATE: Self = Self(1 << 13);
    /// May create or restart a filesystem mount through the boot manager.
    pub const MOUNT: Self = Self(1 << 14);

    /// No rights. Useful for a liveness check on an existing handle.
    pub const NONE: Self = Self(0);

    /// Every right the kernel defines. A mask with any other bit is rejected.
    pub const ALL: Self = Self((1 << 15) - 1);

    /// Everything an endpoint handle can carry.
    pub const ENDPOINT: Self = Self::SEND
        .union(Self::RECV)
        .union(Self::GRANT)
        .union(Self::CONTROL);

    /// Everything a memory object handle can carry.
    pub const MEMORY: Self = Self::MAP
        .union(Self::READ)
        .union(Self::WRITE)
        .union(Self::EXEC)
        .union(Self::GRANT)
        .union(Self::CONTROL);

    /// Everything a namespace handle can carry.
    pub const NAMESPACE: Self = Self::BIND
        .union(Self::LOOKUP)
        .union(Self::GRANT)
        .union(Self::CONTROL);

    /// Everything a process handle can carry.
    pub const PROCESS: Self = Self::WAIT.union(Self::GRANT).union(Self::CONTROL);

    /// Everything a device MMIO grant can carry. Executable is deliberately
    /// absent: a BAR is configuration registers, never code. `WAIT` covers the
    /// interrupt line the grant owns.
    pub const DEVICE: Self = Self::MAP
        .union(Self::READ)
        .union(Self::WRITE)
        .union(Self::WAIT)
        .union(Self::GRANT)
        .union(Self::CONTROL);

    /// Everything an IRQ line handle can carry. Device discovery installs these.
    #[allow(dead_code)]
    pub const IRQ: Self = Self::WAIT.union(Self::GRANT).union(Self::CONTROL);

    /// Everything a job handle can carry: start children in it, control it, and
    /// pass it on.
    pub const JOB: Self = Self::SPAWN
        .union(Self::KILL)
        .union(Self::GRANT)
        .union(Self::CONTROL);

    /// Everything a directory handle can carry: resolve and create names, and
    /// pass the subtree on. A read-only directory simply lacks `CREATE`.
    pub const DIR: Self = Self::LOOKUP
        .union(Self::CREATE)
        .union(Self::GRANT)
        .union(Self::CONTROL);

    /// Everything an open file handle can carry. The open flags decide whether
    /// `READ` or `WRITE` (or both) are installed.
    pub const FILE: Self = Self::READ
        .union(Self::WRITE)
        .union(Self::GRANT)
        .union(Self::CONTROL);

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// The rights present in both sets.
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    /// The rights in `self` except those present in `other`.
    pub const fn without(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    pub const fn contains(self, required: Self) -> bool {
        self.0 & required.0 == required.0
    }

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// The raw bitmask, for wire records that carry a rights set.
    pub const fn mask(self) -> u32 {
        self.0
    }

    /// Build a rights set from a user-supplied mask.
    ///
    /// Returns `None` for a mask with bits the kernel does not define, so an
    /// attenuate request can never smuggle in authority by setting a reserved
    /// bit and hoping a future kernel interprets it.
    pub fn from_mask(mask: u64) -> Option<Self> {
        if mask > u32::MAX as u64 {
            return None;
        }
        let rights = Self(mask as u32);
        if !Self::ALL.contains(rights) {
            return None;
        }
        Some(rights)
    }
}

impl core::ops::BitOr for Rights {
    type Output = Self;

    fn bitor(self, other: Self) -> Self {
        self.union(other)
    }
}

/// Most kernel objects that may exist at once.
///
/// Every object a domain can name is created through [`Object::try_arc`]. The
/// budget turns a reference-cycle leak into a bounded amount of memory and an
/// `ENOMEM` from the creating syscall, instead of unbounded growth until the
/// kernel heap's allocation-failure panic. Boot creates a few dozen objects, so
/// this leaves ample room for real services while keeping the worst case below
/// a fraction of the 1 MiB heap.
pub const MAX_LIVE_OBJECTS: usize = 512;

static LIVE_OBJECTS: AtomicUsize = AtomicUsize::new(0);

/// A kernel object a capability can name.
///
/// One enum keeps the handle table fixed-size and lets the match in a syscall
/// stay exhaustive as objects are added.
pub enum Object {
    Endpoint(Endpoint),
    /// The memory object is shared by reference so a mapping can pin it. A
    /// mapping that kept only the page-table entries would outlive the object
    /// when the last handle closed, leaving user PTEs pointing at freed frames.
    Memory(Arc<MemoryObject>),
    Namespace(Namespace),
    /// A running or finished child process. The parent uses `SYS_WAIT` on it.
    Process(Arc<crate::process::Process>),
    /// A routed hardware interrupt line. A driver waits on it with `SYS_IRQ_WAIT`.
    /// Device discovery will construct this; the syscall path already handles it.
    #[allow(dead_code)]
    Irq(Arc<crate::irq::IrqLine>),
    /// The authority to map a PCI function's memory BARs. The grant holds only
    /// decoded geometry; no physical page is mapped until `SYS_MMIO_MAP`.
    Device(Arc<crate::device::DeviceGrant>),
    /// The budget and lifecycle authority over a subtree of processes.
    Job(Arc<crate::job::Job>),
    /// A directory subtree, reachable only through this handle.
    Dir(Arc<crate::fs::Dir>),
    /// An open file description: a shared node plus a private offset.
    File(Arc<crate::fs::File>),
    /// The one boot-installed authority for filesystem mount setup.
    FsManager(crate::fsproxy::FsManager),
}

impl Object {
    /// The endpoint behind this object, if it is one.
    pub fn endpoint(&self) -> Option<&Endpoint> {
        match self {
            Object::Endpoint(endpoint) => Some(endpoint),
            _ => None,
        }
    }

    /// The memory object behind this object, if it is one.
    pub fn memory(&self) -> Option<&Arc<MemoryObject>> {
        match self {
            Object::Memory(memory) => Some(memory),
            _ => None,
        }
    }

    /// The namespace behind this object, if it is one.
    pub fn namespace(&self) -> Option<&Namespace> {
        match self {
            Object::Namespace(namespace) => Some(namespace),
            _ => None,
        }
    }

    /// The process behind this object, if it is one.
    pub fn process(&self) -> Option<&Arc<crate::process::Process>> {
        match self {
            Object::Process(process) => Some(process),
            _ => None,
        }
    }

    /// The IRQ line behind this object, if it is one.
    pub fn irq(&self) -> Option<&Arc<crate::irq::IrqLine>> {
        match self {
            Object::Irq(line) => Some(line),
            _ => None,
        }
    }

    /// The device grant behind this object, if it is one.
    pub fn device(&self) -> Option<&Arc<crate::device::DeviceGrant>> {
        match self {
            Object::Device(grant) => Some(grant),
            _ => None,
        }
    }

    /// The job behind this object, if it is one.
    pub fn job(&self) -> Option<&Arc<crate::job::Job>> {
        match self {
            Object::Job(job) => Some(job),
            _ => None,
        }
    }

    /// The directory behind this object, if it is one.
    pub fn dir(&self) -> Option<&Arc<crate::fs::Dir>> {
        match self {
            Object::Dir(dir) => Some(dir),
            _ => None,
        }
    }

    /// The open file description behind this object, if it is one.
    pub fn file(&self) -> Option<&Arc<crate::fs::File>> {
        match self {
            Object::File(file) => Some(file),
            _ => None,
        }
    }

    /// The filesystem mount manager behind this object, if it is one.
    pub fn fs_manager(&self) -> Option<&crate::fsproxy::FsManager> {
        match self {
            Object::FsManager(manager) => Some(manager),
            _ => None,
        }
    }

    /// Allocate a counted object, or refuse when the live-object budget is full.
    ///
    /// The count is charged before `make` runs, so two CPUs cannot both pass
    /// the limit check and a refused caller never constructs (and therefore
    /// never has to destroy) an object. The count is returned in `Drop`.
    pub fn try_arc(make: impl FnOnce() -> Object) -> Option<Arc<Self>> {
        let mut live = LIVE_OBJECTS.load(Ordering::Relaxed);
        loop {
            if live >= MAX_LIVE_OBJECTS {
                return None;
            }
            match LIVE_OBJECTS.compare_exchange_weak(
                live,
                live + 1,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Some(Arc::new(make())),
                Err(current) => live = current,
            }
        }
    }

    /// Number of live kernel objects, for tests and diagnostics.
    pub fn live_count() -> usize {
        LIVE_OBJECTS.load(Ordering::Acquire)
    }
}

impl Drop for Object {
    fn drop(&mut self) {
        LIVE_OBJECTS.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Whether `target` is reachable from `from` by following strong references.
///
/// Used before adding a strong edge: if the object about to be stored can
/// already reach the container, the edge would close a cycle and the pair
/// would never be freed. The walk snapshots each object's edges under its own
/// lock and releases it before descending, so it cannot invert lock order.
/// Allocation failure makes the walk conservative: it reports a cycle rather
/// than allowing an unchecked edge.
pub fn reaches(from: &Arc<Object>, target: &Arc<Object>) -> bool {
    let mut stack: Vec<Arc<Object>> = Vec::new();
    let mut seen: Vec<Arc<Object>> = Vec::new();
    if stack.try_reserve(8).is_err() || seen.try_reserve(8).is_err() {
        return true;
    }
    stack.push(from.clone());

    while let Some(object) = stack.pop() {
        if Arc::ptr_eq(&object, target) {
            return true;
        }
        if seen.iter().any(|entry| Arc::ptr_eq(entry, &object)) {
            continue;
        }
        if seen.len() >= MAX_LIVE_OBJECTS {
            return true;
        }

        let mut edges: Vec<Arc<Object>> = Vec::new();
        if edges.try_reserve(4).is_err() {
            return true;
        }
        // Proxy authority is a parent chain rather than a strong Arc edge.
        // Treat an authority descendant as reachable for cycle checks while
        // retaining weak parent links so revocation cannot leak objects.
        if let (Some(from), Some(to)) = (
            object.dir().and_then(|dir| dir.authority()),
            target.dir().and_then(|dir| dir.authority()),
        ) {
            if from.descends_from(to) {
                return true;
            }
        }
        let ok = match &*object {
            Object::Endpoint(endpoint) => endpoint.strong_edges(&mut edges).is_some(),
            Object::Namespace(namespace) => namespace.strong_edges(&mut edges),
            _ => true,
        };
        if !ok {
            return true;
        }

        seen.push(object);
        for edge in edges {
            if stack.try_reserve(1).is_err() {
                return true;
            }
            stack.push(edge);
        }
    }
    false
}

/// A name-to-capability table.
///
/// The namespace owns a strong reference to every capability it holds, so a
/// name outlives the domain that bound it. Looking a name up clones the stored
/// capability into the caller's table; the namespace keeps its own reference.
pub struct Namespace {
    entries: SpinLock<Vec<NamespaceEntry>>,
}

struct NamespaceEntry {
    name: [u8; NAME_MAX],
    len: usize,
    cap: Cap,
}

impl Namespace {
    pub fn new() -> Self {
        Self {
            entries: SpinLock::new(Vec::new()),
        }
    }

    /// Add or replace `name`.
    ///
    /// On failure the capability is handed back so the caller can keep it; a
    /// failed bind must never silently drop authority the caller still owns.
    pub fn bind(&self, name: &[u8], cap: Cap) -> Result<(), (u64, Cap)> {
        let transaction = graph_transaction();
        let replaced = match self.bind_in_graph(name, cap) {
            Ok(replaced) => replaced,
            Err(error) => return Err(error),
        };
        drop(transaction);
        if let Some(old) = replaced {
            old.revoke();
        }
        Ok(())
    }

    /// Commit a namespace edge while the caller holds `graph_transaction()`.
    /// The replaced capability is returned so its potentially blocking revoke
    /// runs only after the graph lock is released.
    pub(crate) fn bind_in_graph(
        &self,
        name: &[u8],
        cap: Cap,
    ) -> Result<Option<Cap>, (u64, Cap)> {
        // A name is one path component. Rejecting separators keeps every
        // entry reachable by the same path form `SYS_OPEN` resolves, and
        // refusing `.` and `..` keeps those from naming a mount at all.
        if name.is_empty()
            || name.len() > NAME_MAX
            || name.contains(&b'/')
            || name == b"."
            || name == b".."
        {
            return Err((crate::user::EINVAL, cap));
        }

        let mut entries = self.entries.lock();
        if let Some(entry) = entries
            .iter_mut()
            .find(|entry| &entry.name[..entry.len] == name)
        {
            return Ok(Some(core::mem::replace(&mut entry.cap, cap)));
        }
        if entries.len() >= NAMESPACE_CAPACITY {
            return Err((ENOMEM, cap));
        }
        let mut stored = [0u8; NAME_MAX];
        stored[..name.len()].copy_from_slice(name);
        entries.push(NamespaceEntry {
            name: stored,
            len: name.len(),
            cap,
        });
        Ok(None)
    }

    /// Clone the objects this namespace strongly references, for cycle checks.
    pub fn strong_edges(&self, out: &mut Vec<Arc<Object>>) -> bool {
        let entries = self.entries.lock();
        if out.try_reserve(entries.len()).is_err() {
            return false;
        }
        for entry in entries.iter() {
            out.push(entry.cap.object.clone());
        }
        true
    }

    /// Clone the capability stored under `name`.
    pub fn lookup(&self, name: &[u8]) -> Option<Cap> {
        if name.is_empty() || name.len() > NAME_MAX {
            return None;
        }
        let entries = self.entries.lock();
        entries
            .iter()
            .find(|entry| &entry.name[..entry.len] == name)
            .filter(|entry| entry.cap.allows(Rights::NONE))
            .map(|entry| entry.cap.clone())
    }

    /// Number of names currently bound.
    pub fn len(&self) -> usize {
        self.entries.lock().len()
    }
}

impl Default for Namespace {
    fn default() -> Self {
        Self::new()
    }
}

/// Deterministic namespace checks: bind, lookup, replace, and miss.
pub fn self_test() {
    // A narrowed capability shares its parent's revocation cell. Revoking the
    // parent must invalidate the child, and an attenuation request that adds a
    // right must be refused.
    let broad = Cap::new(
        Object::try_arc(|| Object::Endpoint(Endpoint::new(1))).expect("caps: object budget"),
        Rights::SEND | Rights::RECV | Rights::CONTROL,
    );
    let narrow = broad
        .attenuate(Rights::SEND)
        .expect("caps: attenuation failed");
    assert!(narrow.allows(Rights::SEND), "caps: narrowed SEND");
    assert!(!narrow.allows(Rights::RECV), "caps: attenuation widened rights");
    assert!(
        broad.attenuate(Rights::MAP).is_none(),
        "caps: attenuation added a right"
    );
    narrow.revoke();
    assert!(
        !broad.allows(Rights::NONE),
        "caps: child revocation missed the parent"
    );
    assert!(
        !narrow.allows(Rights::SEND),
        "caps: revoked handle still allowed a call"
    );
    assert!(Rights::ALL.contains(Rights::MOUNT), "caps: MOUNT missing from ALL");
    assert!(Rights::from_mask(1u64 << 31).is_none(), "caps: unknown right accepted");
    println!("    caps   : ok");

    let namespace = Namespace::new();
    let endpoint = Object::try_arc(|| Object::Endpoint(Endpoint::new(1)))
        .expect("caps: object budget");

    assert!(
        namespace
            .bind(b"service", Cap::new(endpoint.clone(), Rights::SEND))
            .is_ok(),
        "names: bind"
    );
    assert_eq!(namespace.len(), 1, "names: length after bind");

    let found = namespace.lookup(b"service").expect("names: lookup");
    assert!(found.allows(Rights::SEND), "names: stored rights");

    assert!(
        namespace.lookup(b"missing").is_none(),
        "names: missing name resolved"
    );

    // Replacing a name swaps the capability instead of adding a second entry.
    assert!(
        namespace
            .bind(b"service", Cap::new(endpoint, Rights::RECV))
            .is_ok(),
        "names: replace"
    );
    assert_eq!(namespace.len(), 1, "names: length after replace");
    assert!(
        namespace
            .lookup(b"service")
            .expect("names: relookup")
            .allows(Rights::RECV),
        "names: replaced rights"
    );
    assert!(
        !found.allows(Rights::NONE),
        "names: handle survived entry replacement"
    );

    // A failed bind must hand the capability back, not drop it.
    let oversized = [b'x'; NAME_MAX + 1];
    match namespace.bind(
        &oversized,
        Cap::new(
            Object::try_arc(|| Object::Endpoint(Endpoint::new(1)))
                .expect("caps: object budget"),
            Rights::SEND,
        ),
    ) {
        Err((_, cap)) => assert!(cap.allows(Rights::SEND), "names: lost cap on failed bind"),
        Ok(()) => panic!("names: oversized name accepted"),
    }

    // A mount name is one path component: a separator, `.`, `..`, or an empty
    // name would be split differently by the path form, so it is refused and
    // the capability comes back.
    for name in [&b"a/b"[..], &b"."[..], &b".."[..], &b""[..]] {
        match namespace.bind(
            name,
            Cap::new(
                Object::try_arc(|| Object::Endpoint(Endpoint::new(1)))
                    .expect("caps: object budget"),
                Rights::SEND,
            ),
        ) {
            Err((crate::user::EINVAL, cap)) => {
                assert!(cap.allows(Rights::SEND), "names: lost cap on split name")
            }
            Err(_) => panic!("names: split name refused with the wrong code"),
            Ok(()) => panic!("names: split name accepted"),
        }
    }

    // Reachability rejects the classic cycle: an endpoint that already holds a
    // namespace must not then be bound into that namespace. The direct
    // self-reference is the same rule with the object equal to its container.
    let held_endpoint = Object::try_arc(|| Object::Endpoint(Endpoint::new(1)))
        .expect("caps: object budget");
    let cycle_namespace = Object::try_arc(|| Object::Namespace(Namespace::new()))
        .expect("caps: object budget");
    assert!(
        cycle_namespace
            .namespace()
            .expect("caps: namespace")
            .bind(b"endpoint", Cap::new(held_endpoint.clone(), Rights::SEND))
            .is_ok(),
        "caps: cycle setup"
    );
    assert!(
        reaches(&cycle_namespace, &held_endpoint),
        "caps: missed namespace-to-endpoint edge"
    );
    assert!(
        !reaches(&held_endpoint, &cycle_namespace),
        "caps: invented an endpoint-to-namespace edge"
    );
    assert!(
        reaches(&cycle_namespace, &cycle_namespace),
        "caps: an object must reach itself"
    );

    // The live-object budget is a hard bound, not a hint: creation fails with
    // `None` at the limit and the count returns to its baseline after the
    // objects are dropped. This is what turns a leaked cycle into `ENOMEM`
    // instead of an allocation-failure panic.
    let baseline = Object::live_count();
    let mut held: Vec<Arc<Object>> = Vec::new();
    while let Some(object) = Object::try_arc(|| Object::Namespace(Namespace::new())) {
        held.push(object);
        assert!(
            held.len() <= MAX_LIVE_OBJECTS,
            "caps: budget admitted too many objects"
        );
    }
    assert_eq!(
        Object::live_count(),
        MAX_LIVE_OBJECTS,
        "caps: budget count mismatch"
    );
    drop(held);
    assert_eq!(
        Object::live_count(),
        baseline,
        "caps: budget did not return on drop"
    );

    println!("    names  : ok");
}

/// Refcounted physical pages that can be mapped zero-copy into many domains.
///
/// The frames are charged to the domain that created the object, not to the
/// domains that map it. A mapping only writes page-table entries; the object
/// stays the sole owner of the frames. The owner link is weak so a domain that
/// holds a handle to its own object does not keep itself alive.
pub struct MemoryObject {
    pages: usize,
    frames: Vec<usize>,
    owner: Weak<Domain>,
    /// W^X role fixed by the first writable or executable mapping.
    mode: AtomicU32,
}

/// The object has been mapped writable at least once.
const MODE_WRITE: u32 = 1;
/// The object has been mapped executable at least once.
const MODE_EXEC: u32 = 2;

impl MemoryObject {
    /// Allocate `pages` zeroed frames charged to `owner`.
    pub fn new(pages: usize, owner: &Arc<Domain>) -> Option<Self> {
        if pages == 0 {
            return None;
        }
        owner.ensure_capacity(pages);
        let mut frames = Vec::with_capacity(pages);
        for _ in 0..pages {
            match owner.alloc_frame() {
                Some(frame) => frames.push(frame),
                None => {
                    for &frame in &frames {
                        owner.free_frame(frame);
                    }
                    return None;
                }
            }
        }
        Some(Self {
            pages,
            frames,
            owner: Arc::downgrade(owner),
            mode: AtomicU32::new(0),
        })
    }

    /// Fix the object's W^X role for a mapping about to be installed.
    ///
    /// A shared object may be mapped many times and into many domains, so the
    /// per-call check in `SYS_MAP` is not enough: without this, one writable
    /// mapping and one executable mapping could coexist and defeat W^X. The
    /// first writable or executable mapping claims the object for that role;
    /// later mappings may be read-only or the same role, never the opposite.
    /// The claim is permanent, so a buffer cannot later become code.
    pub fn claim(&self, writable: bool, executable: bool) -> bool {
        if writable && executable {
            return false;
        }
        if !writable && !executable {
            return true;
        }
        let (bit, other) = if writable {
            (MODE_WRITE, MODE_EXEC)
        } else {
            (MODE_EXEC, MODE_WRITE)
        };
        let mut mode = self.mode.load(Ordering::Relaxed);
        loop {
            if mode & other != 0 {
                return false;
            }
            match self.mode.compare_exchange_weak(
                mode,
                mode | bit,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(current) => mode = current,
            }
        }
    }

    /// Number of pages in the object.
    pub fn pages(&self) -> usize {
        self.pages
    }

    /// Physical frame backing page `index`.
    pub fn frame(&self, index: usize) -> Option<usize> {
        self.frames.get(index).copied()
    }
}

impl Drop for MemoryObject {
    fn drop(&mut self) {
        match self.owner.upgrade() {
            Some(owner) => {
                for &frame in &self.frames {
                    owner.free_frame(frame);
                }
            }
            None => {
                for &frame in &self.frames {
                    free_frame(frame);
                }
            }
        }
    }
}

/// Shared revocation state for one grant lineage.
///
/// Handles derived by attenuation share the revocation cell. Revoking any one
/// of them invalidates every handle and future operation in the lineage; the
/// handles remain in their tables until closed, but `Cap::allows` refuses them.
pub struct Revocation {
    revoked: AtomicBool,
}

impl Revocation {
    pub(crate) fn new() -> Self {
        Self {
            revoked: AtomicBool::new(false),
        }
    }

    pub(crate) fn revoke(&self) {
        self.revoked.store(true, Ordering::Release);
    }

    /// Whether this lineage has been revoked.
    ///
    /// A mapping records its lineage, so revocation can tear down page-table
    /// entries that would otherwise keep working after the handle stopped.
    pub fn is_revoked(&self) -> bool {
        self.revoked.load(Ordering::Acquire)
    }
}

/// One entry in a domain's handle table.
#[derive(Clone)]
pub struct Cap {
    pub object: Arc<Object>,
    pub rights: Rights,
    revocation: Arc<Revocation>,
}

impl Cap {
    /// Create a capability with a fresh revocation lineage.
    pub fn new(object: Arc<Object>, rights: Rights) -> Self {
        Self {
            object,
            rights,
            revocation: Arc::new(Revocation::new()),
        }
    }

    /// Whether this capability currently carries every right in `required`.
    ///
    /// A revoked capability allows nothing, including `Rights::NONE`, so the
    /// same check serves as a liveness test.
    pub fn allows(&self, required: Rights) -> bool {
        !self.revocation.is_revoked() && self.rights.contains(required)
    }

    /// A narrower capability that shares this grant's revocation state.
    ///
    /// Returns `None` when the request is not a subset of the current rights or
    /// the capability has already been revoked.
    pub fn attenuate(&self, requested: Rights) -> Option<Self> {
        if !self.allows(requested) {
            return None;
        }
        Some(Self {
            object: self.object.clone(),
            rights: requested,
            revocation: self.revocation.clone(),
        })
    }

    /// Invalidate every handle derived from this grant and prune the mappings
    /// that lineage installed.
    ///
    /// A device grant also owns an interrupt line; mask it here so revocation
    /// stops delivery as well as lookup. A later legitimate holder can re-arm
    /// it with `SYS_IRQ_WAIT`. Returns the number of user pages removed, so a
    /// caller can assert that revocation reached the page tables.
    ///
    /// Every revocation path goes through here, including a namespace rebind,
    /// so no caller can revoke a name and leave its PTE alive. Callers must not
    /// hold a lock that another CPU can spin on with interrupts disabled: the
    /// prune performs a TLB shootdown.
    pub fn revoke(&self) -> usize {
        self.revocation.revoke();
        if let Some(dir) = self.object.dir() {
            if let Some(node) = dir.authority() {
                crate::fsproxy::ProxyNode::revoke(node);
            }
        }
        if let Some(grant) = self.object.device() {
            if let Some(line) = grant.irq() {
                crate::irq::disarm(line);
            }
            // Drop the DMA domain as well: clearing the context entry stops
            // new translations, and the domain invalidation drains what the
            // unit already accepted.
            grant.revoke_dma();
        }
        let removed = crate::domain::revoke_mappings();
        // A memory lineage also authorizes DMA windows. Reach every attached
        // device domain and remove the ones this revocation covered; otherwise
        // the device keeps reading (and writing) frames whose CPU authority the
        // caller just withdrew.
        crate::device::prune_revoked_dma();
        removed
    }

    /// The shared revocation state of this grant lineage.
    ///
    /// A mapping keeps this so a later `SYS_REVOKE` can find and remove the
    /// pages it installed, rather than leaving authority alive in a PTE.
    pub fn lineage(&self) -> Arc<Revocation> {
        self.revocation.clone()
    }
}
