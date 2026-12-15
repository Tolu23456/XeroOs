//! Intel VT-d DMA remapping.
//!
//! Device grants carry DMA authority as well as MMIO and interrupt authority.
//! A grant that discovery attached to the remapping unit gets its own second
//! level page table and domain id. Until a driver installs a buffer, every DMA
//! request from that function faults: the context entry exists but the page
//! table has no leaf for the address.
//!
//! The kernel programs the units itself rather than trusting firmware tables.
//! Every DRHD in the DMAR is brought up, in table order, and a function is
//! attached to the unit its DMAR scopes name. Both direct endpoint scopes
//! (type 1) and PCI sub-hierarchy scopes (type 2) are understood; a type-2
//! scope covers every function below the named bridge, found by walking the
//! bridge topology recorded during PCI discovery. Only PCI segment zero is
//! enumerated, so a unit on another segment is left disabled. Queued
//! invalidation is required: modern units advertise it, and it gives one
//! completion handshake for context and IOTLB changes.
//!
//! Each unit is enabled with an empty root table, which blocks unassigned
//! functions instead of leaving them in pass-through mode. A unit that cannot
//! be brought up is skipped; functions it covers therefore get no DMA domain,
//! bus mastering stays clear, and they fail closed rather than bypassing
//! translation.
//!
//! Page tables hold physical addresses and live in normal cached RAM, so every
//! table write is followed by `clflush` before the invalidation is published.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use crate::arch::x86_64::{clflush, clflush_range};
use crate::cap::{MemoryObject, Revocation, EACCES, ENOMEM};
use crate::memory::{alloc_frame, free_frame, map_page, phys_to_virt, virt_to_phys, NX, PCD, PWT, WRITABLE};
use crate::sync::SpinLock;
use crate::user::EINVAL;

/// Kernel window for a unit's 4 KiB register page. Each DRHD gets its own page,
/// so unit `i` lives at `REG_WINDOW + i * 0x1000`. Neighbours are the ACPI
/// window at `+0x5000_0000` and the PCI window at `+0x5100_0000`.
const REG_WINDOW: usize = crate::memory::KERNEL_BASE + 0x5200_0000;

const CAP_REG: usize = 0x08;
const ECAP_REG: usize = 0x10;
const GCMD_REG: usize = 0x18;
const GSTS_REG: usize = 0x1c;
const RTADDR_REG: usize = 0x20;
const FSTS_REG: usize = 0x34;
const IQT_REG: usize = 0x88;
const IQA_REG: usize = 0x90;

const GCMD_TE: u32 = 1 << 31;
const GCMD_SRTP: u32 = 1 << 30;
const GCMD_QIE: u32 = 1 << 26;

const GSTS_TES: u32 = 1 << 31;
const GSTS_RTPS: u32 = 1 << 30;
const GSTS_QIES: u32 = 1 << 26;

const FSTS_IQE: u32 = 1 << 4;
const FSTS_ICE: u32 = 1 << 5;
const FSTS_ITE: u32 = 1 << 6;
const FSTS_ERRORS: u32 = FSTS_IQE | FSTS_ICE | FSTS_ITE;

const CAP_SAGAW_SHIFT: u8 = 8;
const CAP_ND_MASK: u64 = 0x7;

const ECAP_COHERENT: u64 = 1 << 0;
const ECAP_QI: u64 = 1 << 1;

/// One 4 KiB table has 512 entries, but the root and context tables are sized
/// in 16-byte entries: 256 buses and 256 functions.
const BUS_ENTRIES: usize = 256;

const ENTRY_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

/// VT-d leaf and non-leaf permission bits.
const PTE_READ: u64 = 1 << 0;
const PTE_WRITE: u64 = 1 << 1;
const PTE_LARGE: u64 = 1 << 7;

/// First IOVA handed to a driver. Device addresses are deliberately not equal
/// to physical addresses: a driver learns only the ranges the kernel mapped.
const IOVA_START: usize = 0x1_0000_0000;

/// A second-level domain can address 512 GiB at 39 bits. Keep allocations below
/// that even if the unit advertises a wider AGAW.
const IOVA_LIMIT: usize = 1 << 39;
/// Per-device limits keep user-controlled DMA metadata and table growth bounded.
const MAX_DMA_MAPPINGS: usize = 256;
const MAX_DMA_PAGES: usize = 1024;
/// Bound root frames and DIDs leaked after unprovable attach cleanup, per unit.
const MAX_ATTACH_QUARANTINE: u8 = 32;

/// Invalidation descriptors are 16 bytes and the queue holds 256 of them.
const QI_ENTRIES: usize = 256;

const QI_CC_TYPE: u64 = 0x1;
const QI_IOTLB_TYPE: u64 = 0x2;
const QI_IWD_TYPE: u64 = 0x5;
const QI_IWD_STATUS_WRITE: u64 = 1 << 5;
const QI_DONE: u32 = 2;

const QI_CC_DEVICE: u64 = (3 << 61) >> 57; // device-selective context invalidation
const QI_IOTLB_DOMAIN: u64 = (2 << 60) >> 56;

/// Completion word written by the last descriptor of a batch.
static QI_STATUS: AtomicU32 = AtomicU32::new(0);

struct Unit {
    /// DRHD ordinal in the DMAR, so a domain can find the unit that covers it.
    index: usize,
    regs: usize,
    cap: u64,
    levels: u8,
    max_domains: u32,
    root: usize,
    qi: usize,
    qi_tail: usize,
    gcmd: u32,
    coherent: bool,
    dids: [u64; 1024],
    /// Failed attach cleanups whose hardware references could not be disproven.
    quarantined_attaches: u8,
    /// Context table physical address for each PCI bus, or zero.
    context: [usize; BUS_ENTRIES],
}

impl Unit {
    fn read32(&self, offset: usize) -> u32 {
        // SAFETY: the register page is mapped uncached and `offset` is one of
        // the unit's documented registers.
        unsafe { core::ptr::read_volatile((self.regs + offset) as *const u32) }
    }

    fn write32(&self, offset: usize, value: u32) {
        // SAFETY: as above; the register page is mapped uncached.
        unsafe { core::ptr::write_volatile((self.regs + offset) as *mut u32, value) }
    }

    fn write64(&self, offset: usize, value: u64) {
        // SAFETY: as above; 64-bit register pairs are naturally aligned.
        unsafe { core::ptr::write_volatile((self.regs + offset) as *mut u64, value) }
    }

    fn wait_status(&self, mask: u32, want_set: bool, spins: u64) -> bool {
        let mut left = spins;
        loop {
            let set = self.read32(GSTS_REG) & mask != 0;
            if set == want_set {
                return true;
            }
            if left == 0 {
                return false;
            }
            left -= 1;
            core::hint::spin_loop();
        }
    }

    /// Publish the root table, enable queued invalidation, then translation.
    fn enable(&mut self) -> bool {
        // Root table address must be page aligned and visible to the unit.
        self.write64(RTADDR_REG, self.root as u64);
        self.gcmd |= GCMD_SRTP;
        self.write32(GCMD_REG, self.gcmd);
        if !self.wait_status(GSTS_RTPS, true, 1_000_000) {
            return false;
        }

        self.write32(IQT_REG, 0);
        self.write64(IQA_REG, self.qi as u64);
        self.gcmd |= GCMD_QIE;
        self.write32(GCMD_REG, self.gcmd);
        if !self.wait_status(GSTS_QIES, true, 1_000_000) {
            return false;
        }

        self.gcmd |= GCMD_TE;
        self.write32(GCMD_REG, self.gcmd);
        self.wait_status(GSTS_TES, true, 1_000_000)
    }

    /// Disable translation and queued invalidation after a partial enable.
    /// Callers may free root/queue frames only when both active status bits clear.
    fn disable(&mut self) -> bool {
        self.gcmd &= !(GCMD_TE | GCMD_QIE);
        self.write32(GCMD_REG, self.gcmd);
        self.wait_status(GSTS_TES, false, 1_000_000)
            && self.wait_status(GSTS_QIES, false, 1_000_000)
    }

    fn alloc_did(&mut self) -> Option<u16> {
        for did in 1..self.max_domains as usize {
            let word = did / 64;
            let bit = did % 64;
            if self.dids[word] & (1u64 << bit) == 0 {
                self.dids[word] |= 1u64 << bit;
                return Some(did as u16);
            }
        }
        None
    }

    fn free_did(&mut self, did: u16) {
        let did = did as usize;
        if did != 0 && did < self.max_domains as usize {
            self.dids[did / 64] &= !(1u64 << (did % 64));
        }
    }

    /// Physical context table for `bus`, allocated on first use.
    fn context_table(&mut self, bus: u8) -> Option<usize> {
        let existing = self.context[bus as usize];
        if existing != 0 {
            return Some(existing);
        }
        let table = alloc_frame()?;
        let root = phys_to_virt(self.root) as *mut u64;
        let index = bus as usize * 2;
        // SAFETY: the root table is a page owned by this unit and `bus` is in
        // range. Each root entry is 16 bytes: the context-table pointer and
        // present bit in the low word, the reserved high word left zero.
        unsafe {
            core::ptr::write_volatile(root.add(index), table as u64 | 1);
            core::ptr::write_volatile(root.add(index + 1), 0);
        }
        clflush_range(phys_to_virt(self.root + index * 8), 16);
        clflush_range(phys_to_virt(table), 4096);
        self.context[bus as usize] = table;
        Some(table)
    }

    /// Submit a batch of invalidation descriptors followed by a completion
    /// wait. The batch is synchronous: no other thread can be using the queue
    /// because the unit lock is held.
    fn submit(&mut self, descs: &[[u64; 4]]) -> bool {
        if descs.is_empty() || descs.len() + 1 > QI_ENTRIES {
            return false;
        }
        let queue = phys_to_virt(self.qi);
        let start = self.qi_tail;

        for (i, desc) in descs.iter().enumerate() {
            let index = (start + i) & (QI_ENTRIES - 1);
            let entry = queue + index * 16;
            // SAFETY: `entry` addresses one descriptor slot in the queue.
            unsafe {
                for (word, value) in desc.iter().enumerate() {
                    core::ptr::write_volatile((entry + word * 8) as *mut u64, *value);
                }
            }
            clflush_range(entry, 16);
        }

        let wait_index = (start + descs.len()) & (QI_ENTRIES - 1);
        let wait_entry = queue + wait_index * 16;
        QI_STATUS.store(0, Ordering::Relaxed);
        clflush(core::ptr::addr_of!(QI_STATUS) as usize);
        let status_phys = virt_to_phys(core::ptr::addr_of!(QI_STATUS) as usize) as u64;
        let wait = [
            QI_IWD_TYPE | QI_IWD_STATUS_WRITE | ((QI_DONE as u64) << 32),
            status_phys,
            0,
            0,
        ];
        // SAFETY: as above, `wait_entry` is one descriptor slot.
        unsafe {
            for (word, value) in wait.iter().enumerate() {
                core::ptr::write_volatile((wait_entry + word * 8) as *mut u64, *value);
            }
        }
        clflush_range(wait_entry, 16);

        self.qi_tail = (start + descs.len() + 1) & (QI_ENTRIES - 1);
        self.write32(IQT_REG, (self.qi_tail * 16) as u32);

        let start = crate::arch::x86_64::apic::pm_ticks();
        // Bound each hardware completion wait to 50 ms. On timeout, callers
        // retain the DID, IOVA, and tables; they never reclaim on an uncertain
        // invalidation. The PM timer provides a wall-clock bound independent of
        // host CPU speed, unlike an iteration count.
        let timeout = (crate::arch::x86_64::apic::PM_FREQ / 20) as u32;
        loop {
            if QI_STATUS.load(Ordering::Acquire) == QI_DONE {
                return true;
            }
            if self.read32(FSTS_REG) & FSTS_ERRORS != 0 {
                return false;
            }
            if crate::arch::x86_64::apic::pm_elapsed(start) >= timeout {
                return false;
            }
            core::hint::spin_loop();
        }
    }

    fn invalidate_context_device(&mut self, sid: u16, did: u16) -> bool {
        let desc = [
            QI_CC_TYPE | QI_CC_DEVICE | ((sid as u64) << 32) | ((did as u64) << 16),
            0,
            0,
            0,
        ];
        self.submit(&[desc])
    }

    fn invalidate_domain(&mut self, did: u16) -> bool {
        let mut word = QI_IOTLB_TYPE | QI_IOTLB_DOMAIN | ((did as u64) << 16);
        // Drain in-flight requests when the unit supports it. This makes
        // revocation wait for older DMA instead of only stopping new lookups.
        const CAP_READ_DRAIN: u64 = 1 << 55;
        const CAP_WRITE_DRAIN: u64 = 1 << 54;
        if self.cap & CAP_READ_DRAIN != 0 {
            word |= 1 << 7;
        }
        if self.cap & CAP_WRITE_DRAIN != 0 {
            word |= 1 << 6;
        }
        self.submit(&[[word, 0, 0, 0]])
    }

    fn translate(&self, root: usize, levels: u8, iova: usize, writable: bool) -> bool {
        let mut table = root;
        for level in (2..=levels).rev() {
            let index = (iova >> (12 + 9 * (level as usize - 1))) & 0x1FF;
            let entry = read_entry(table, index);
            if entry & (PTE_READ | PTE_WRITE) == 0 {
                return false;
            }
            if entry & PTE_LARGE != 0 {
                return false;
            }
            table = (entry & ENTRY_ADDR_MASK) as usize;
        }
        let index = (iova >> 12) & 0x1FF;
        let entry = read_entry(table, index);
        let present = entry & (PTE_READ | PTE_WRITE) != 0;
        // A writable query must be refused by a read-only leaf. The unit faults
        // such a write, so the kernel's view must agree.
        let write_ok = !writable || entry & PTE_WRITE != 0;
        present && write_ok
    }
}

static UNITS: SpinLock<Vec<Unit>> = SpinLock::new(Vec::new());

fn read_entry(table: usize, index: usize) -> u64 {
    // SAFETY: callers pass a page table frame owned by the unit and an index
    // inside its 512 entries.
    unsafe { core::ptr::read_volatile((phys_to_virt(table) + index * 8) as *const u64) }
}

fn write_entry(table: usize, index: usize, value: u64) {
    let address = phys_to_virt(table) + index * 8;
    // SAFETY: as above.
    unsafe {
        core::ptr::write_volatile(address as *mut u64, value);
    }
    clflush(address);
}

/// Bring up every remapping unit the DMAR describes on PCI segment zero.
///
/// Returns false when the firmware has no usable DMAR, no unit has the required
/// capability, or no register page can be mapped. A unit that fails is skipped,
/// leaving its functions uncovered and therefore unable to master; a false
/// result leaves DMA the way it was before the call.
pub fn init() -> bool {
    let mut units: Vec<Unit> = Vec::new();
    for index in 0..crate::acpi::dmar_unit_count() {
        let Some((base, segment, _)) = crate::acpi::dmar_unit(index) else {
            continue;
        };
        if segment != 0 || base & 0xFFF != 0 {
            continue;
        }
        let window = REG_WINDOW + index * 0x1000;

        // The unit's register page must not be cacheable, and it holds control
        // registers, so the window is writable.
        map_page(window, base, WRITABLE | NX | PCD | PWT);

        let cap: u64 = unsafe { core::ptr::read_volatile((window + CAP_REG) as *const u64) };
        let ecap: u64 = unsafe { core::ptr::read_volatile((window + ECAP_REG) as *const u64) };

        // Queued invalidation is the only invalidation interface this driver
        // uses.
        if ecap & ECAP_QI == 0 {
            continue;
        }

        let sagaw = ((cap >> CAP_SAGAW_SHIFT) & 0x1F) as u8;
        // Prefer 39-bit second-level tables (three levels). Fall back to 48-bit
        // when the unit does not advertise 39.
        let levels = if sagaw & 0b10 != 0 {
            3
        } else if sagaw & 0b100 != 0 {
            4
        } else {
            continue;
        };
        let max_domains = (1u32 << (4 + 2 * (cap & CAP_ND_MASK) as u32)).min(65535);
        let coherent = ecap & ECAP_COHERENT != 0;

        let Some(root) = alloc_frame() else {
            continue;
        };
        let Some(qi) = alloc_frame() else {
            free_frame(root);
            continue;
        };
        clflush_range(phys_to_virt(root), 4096);
        clflush_range(phys_to_virt(qi), 4096);

        let mut unit = Unit {
            index,
            regs: window,
            cap,
            levels,
            max_domains,
            root,
            qi,
            qi_tail: 0,
            gcmd: 0,
            coherent,
            dids: [0; 1024],
            quarantined_attaches: 0,
            context: [0; BUS_ENTRIES],
        };

        // Clear stale fault bits (write-one-to-clear) before the first
        // invalidation.
        let faults = unit.read32(FSTS_REG);
        if faults & (FSTS_ERRORS | 0x3) != 0 {
            unit.write32(FSTS_REG, faults);
        }

        if !unit.enable() {
            if unit.disable() {
                free_frame(root);
                free_frame(qi);
            } else {
                // The unit may still reference either frame. Keep bus mastering
                // disabled globally and quarantine the hardware-visible tables
                // when disable completion cannot be proven.
            }
            continue;
        }

        units.push(unit);
    }

    if units.is_empty() {
        return false;
    }
    *UNITS.lock() = units;
    true
}

/// A short description for the boot log: (levels, maximum domains, coherent).
pub fn summary() -> Option<(u8, u32, bool)> {
    UNITS
        .lock()
        .first()
        .map(|unit| (unit.levels, unit.max_domains, unit.coherent))
}

/// Number of remapping units that came up.
pub fn unit_count() -> usize {
    UNITS.lock().len()
}

/// A function that is safe to use for a temporary context: a device scope, or
/// a made-up function on an include-all unit. `index` selects among the scopes
/// so two independent test grants do not share one function's context entry.
/// Only units that came up are considered. Returns `None` when there is no unit
/// to attach to.
pub fn test_scope(index: usize) -> Option<(u8, u8)> {
    let units = UNITS.lock();
    for unit in units.iter() {
        let count = crate::acpi::dmar_scope_count(unit.index);
        if count != 0 {
            let scope = crate::acpi::dmar_scope(unit.index, index % count)?;
            return Some((scope.bus, scope.devfn));
        }
        if crate::acpi::dmar_unit(unit.index).is_some_and(|(_, segment, include_all)| {
            segment == 0 && include_all
        }) {
            return Some((0, 0xE0 + (index & 0x0F) as u8));
        }
    }
    None
}

/// One device's DMA domain: a second-level page table and its context entry.
pub struct DmaDomain {
    /// DRHD ordinal of the unit that translates this function.
    unit: usize,
    bus: u8,
    devfn: u8,
    did: u16,
    levels: u8,
    root: usize,
    next_iova: usize,
    /// Freed IOVA runs, sorted by start address and coalesced when adjacent.
    /// A range is returned here only after its IOTLB invalidation completed.
    free: Vec<(usize, usize)>,
    tables: Vec<usize>,
    mappings: Vec<DmaMapping>,
    mapped_pages: usize,
    attached: bool,
}

struct DmaMapping {
    iova: usize,
    pages: usize,
    /// Keeps the object's frames alive for as long as the leaves can reach
    /// them. Raw-frame mappings (the self-test) have no object.
    _object: Option<Arc<MemoryObject>>,
    /// The memory capability lineage that authorized this mapping. Revoking
    /// that lineage prunes the mapping, exactly like a CPU PTE.
    lineage: Option<Arc<Revocation>>,
    writable: bool,
    /// A mapping whose invalidation could not be confirmed is retained (and
    /// never reused) instead of being reported as gone.
    quarantined: bool,
}

impl DmaDomain {
    /// Attach one function to a fresh domain.
    ///
    /// The context entry is present but its page table is empty, so the device
    /// can no longer reach any address until the owner maps a buffer.
    pub fn attach(bus: u8, devfn: u8) -> Option<Self> {
        // The function must be named by a DMAR unit that actually came up.
        let index = crate::acpi::dmar_unit_for(bus, devfn)?;
        let mut guard = UNITS.lock();
        let unit = guard.iter_mut().find(|unit| unit.index == index)?;
        if unit.quarantined_attaches >= MAX_ATTACH_QUARANTINE {
            return None;
        }
        let context_table = unit.context_table(bus)?;
        let root = alloc_frame()?;
        clflush_range(phys_to_virt(root), 4096);

        let Some(did) = unit.alloc_did() else {
            free_frame(root);
            return None;
        };

        let context = phys_to_virt(context_table) + devfn as usize * 16;
        // Present, fault processing enabled (FPD clear), translation type 00b
        // (second-level walk). Pass-through (10b) would ignore the table.
        let low = root as u64 | 0x1;
        let high = ((did as u64) << 8) | (unit.levels as u64 - 2);
        // SAFETY: `context` is this function's 16-byte entry in a page the
        // unit owns. Present is written last by the flush and invalidation.
        unsafe {
            core::ptr::write_volatile(context as *mut u64, low);
            core::ptr::write_volatile((context + 8) as *mut u64, high);
        }
        clflush_range(context, 16);

        let sid = (bus as u16) << 8 | devfn as u16;
        let context_ok = unit.invalidate_context_device(sid, did);
        let domain_ok = unit.invalidate_domain(did);
        if !context_ok || !domain_ok {
            // Fail closed: withdraw the context and prove that both cached
            // requester state and translations are gone before reusing the DID
            // or root frame. If cleanup cannot be confirmed, intentionally
            // retain both resources; the caller will keep bus mastering off.
            // SAFETY: this is the owned 16-byte context entry installed above.
            unsafe {
                core::ptr::write_volatile(context as *mut u64, 0);
                core::ptr::write_volatile((context + 8) as *mut u64, 0);
            }
            clflush_range(context, 16);
            let cleanup_context = unit.invalidate_context_device(sid, did);
            let cleanup_domain = unit.invalidate_domain(did);
            if cleanup_context && cleanup_domain {
                unit.free_did(did);
                free_frame(root);
            } else {
                // The root frame and DID remain hardware-visible. Count this
                // permanent quarantine so later attaches fail before allocating
                // another root; the per-unit cap bounds the leak.
                unit.quarantined_attaches += 1;
            }
            return None;
        }

        Some(Self {
            unit: index,
            bus,
            devfn,
            did,
            levels: unit.levels,
            root,
            next_iova: IOVA_START,
            free: Vec::new(),
            tables: alloc::vec![root],
            mappings: Vec::new(),
            mapped_pages: 0,
            attached: true,
        })
    }

    /// A readable DMA address for `pages` bytes of `object` starting at page
    /// `offset`. Pages may be physically scattered; the returned range is
    /// contiguous in device address space.
    pub fn map(
        &mut self,
        object: &Arc<MemoryObject>,
        offset: usize,
        pages: usize,
        writable: bool,
        lineage: Option<Arc<Revocation>>,
    ) -> Result<usize, u64> {
        if pages == 0 {
            return Err(EINVAL);
        }
        let Some(end) = offset.checked_add(pages) else {
            return Err(EINVAL);
        };
        if end > object.pages() {
            return Err(EINVAL);
        }
        if lineage.as_ref().is_some_and(|lineage| lineage.is_revoked()) {
            return Err(EACCES);
        }
        let mut frames = Vec::new();
        frames.try_reserve_exact(pages).map_err(|_| ENOMEM)?;
        for page in 0..pages {
            let Some(phys) = object.frame(offset + page) else {
                return Err(EINVAL);
            };
            frames.push(phys);
        }
        let iova = self.map_frames(&frames, writable, Some(object), lineage.clone())?;
        // A revoke that landed between the rights check and the leaf install
        // must not leave the device able to reach the buffer after the syscall
        // reports success.
        if lineage.as_ref().is_some_and(|lineage| lineage.is_revoked()) {
            self.unmap(iova, pages);
            return Err(EACCES);
        }
        Ok(iova)
    }

    /// Map a run of physical frames at a fresh contiguous IOVA range and record
    /// it for a later `unmap`.
    fn map_frames(
        &mut self,
        frames: &[usize],
        writable: bool,
        object: Option<&Arc<MemoryObject>>,
        lineage: Option<Arc<Revocation>>,
    ) -> Result<usize, u64> {
        let pages = frames.len();
        if pages == 0 {
            return Err(EINVAL);
        }
        if self.mappings.len() >= MAX_DMA_MAPPINGS
            || self
                .mapped_pages
                .checked_add(pages)
                .is_none_or(|total| total > MAX_DMA_PAGES)
        {
            return Err(ENOMEM);
        }
        self.mappings.try_reserve(1).map_err(|_| ENOMEM)?;
        let table_budget = pages
            .checked_mul(self.levels as usize - 1)
            .ok_or(ENOMEM)?;
        self.tables.try_reserve(table_budget).map_err(|_| ENOMEM)?;
        let iova = self.alloc_iova(pages)?;

        for (page, &phys) in frames.iter().enumerate() {
            if phys & 0xFFF != 0 || !self.map_page(iova + page * 4096, phys, writable) {
                // Leave no half-authorized run behind. Remove the leaves, wait
                // for the invalidation, then hand the address range back.
                for done in 0..page {
                    self.clear_page(iova + done * 4096);
                }
                if self.flush() {
                    self.release_iova(iova, pages);
                } else {
                    // A stale translation may still reach any frame in the
                    // requested object. Retain its reference and permanently
                    // quarantine the IOVA rather than allowing reuse.
                    self.mappings.push(DmaMapping {
                        iova,
                        pages,
                        _object: object.cloned(),
                        lineage: lineage.clone(),
                        writable,
                        quarantined: true,
                    });
                    self.mapped_pages += pages;
                }
                return Err(ENOMEM);
            }
        }

        self.mappings.push(DmaMapping {
            iova,
            pages,
            _object: object.cloned(),
            lineage,
            writable,
            quarantined: false,
        });
        self.mapped_pages += pages;
        self.flush();
        Ok(iova)
    }

    /// Reserve `pages` contiguous device addresses, reusing a freed run when one
    /// fits and otherwise extending the monotonic frontier.
    fn alloc_iova(&mut self, pages: usize) -> Result<usize, u64> {
        let Some(length) = pages.checked_mul(4096) else {
            return Err(EINVAL);
        };
        // First fit over the sorted free list. Coalescing keeps it small and
        // makes a whole unmapped region reusable again.
        for index in 0..self.free.len() {
            let (start, available) = self.free[index];
            if available >= pages {
                if available == pages {
                    self.free.remove(index);
                } else {
                    self.free[index] = (start + length, available - pages);
                }
                return Ok(start);
            }
        }

        let Some(end) = self.next_iova.checked_add(length) else {
            return Err(ENOMEM);
        };
        if end > IOVA_LIMIT {
            return Err(ENOMEM);
        }
        let start = self.next_iova;
        self.next_iova = end;
        Ok(start)
    }

    /// Return a range to the free list and coalesce it with adjacent runs.
    ///
    /// Callers must have invalidated the IOTLB first: the next map may reuse
    /// these addresses immediately.
    fn release_iova(&mut self, start: usize, pages: usize) {
        self.free.push((start, pages));
        self.free.sort_unstable();
        let mut merged: Vec<(usize, usize)> = Vec::with_capacity(self.free.len());
        for (run_start, run_pages) in self.free.drain(..) {
            if let Some(last) = merged.last_mut() {
                let last_end = last
                    .0
                    .checked_add(last.1.saturating_mul(4096));
                if last_end == Some(run_start) {
                    last.1 += run_pages;
                    continue;
                }
            }
            merged.push((run_start, run_pages));
        }
        self.free = merged;
    }

    /// Remove one mapping installed by `map`. The exact range must match, so a
    /// caller cannot use unmap to probe or clear another mapping.
    pub fn unmap(&mut self, iova: usize, pages: usize) -> bool {
        let Some(index) = self.mappings.iter().position(|mapping| {
            !mapping.quarantined && mapping.iova == iova && mapping.pages == pages
        }) else {
            return false;
        };
        for page in 0..pages {
            self.clear_page(iova + page * 4096);
        }
        // Invalidate while the mapping still owns the object's frames. Dropping
        // the Arc first could free them for reuse before the device's cached
        // translation is gone, letting a stale DMA write into a new owner.
        if !self.flush() {
            // Fail closed: the unit did not confirm the invalidation, so a
            // cached translation may still point at these frames. Keep the
            // mapping, its frames, and its IOVA reserved. The caller sees the
            // failure; the range is deliberately leaked rather than reused
            // behind a translation the kernel cannot revoke.
            self.mappings[index].quarantined = true;
            return false;
        }
        self.mappings.swap_remove(index);
        self.mapped_pages = self.mapped_pages.saturating_sub(pages);
        self.release_iova(iova, pages);
        true
    }

    /// Whether the live mapping covering exactly `iova..iova+pages` is
    /// writable, or `None` when no such mapping exists.
    pub fn mapping_writable(&self, iova: usize, pages: usize) -> Option<bool> {
        self.mappings
            .iter()
            .find(|mapping| !mapping.quarantined && mapping.iova == iova && mapping.pages == pages)
            .map(|mapping| mapping.writable)
    }

    /// Remove every mapping whose authorizing memory lineage was revoked.
    ///
    /// A device must lose access when the memory capability that authorized the
    /// window is revoked, exactly as a CPU mapping loses its PTE. The mapping's
    /// frame reference and IOVA are retained when invalidation cannot be
    /// confirmed. Returns the number of pages actually removed.
    pub fn prune_revoked(&mut self) -> usize {
        let mut removed = 0;
        let mut index = 0;
        while index < self.mappings.len() {
            let revoked = !self.mappings[index].quarantined
                && self.mappings[index]
                    .lineage
                    .as_ref()
                    .is_some_and(|lineage| lineage.is_revoked());
            if !revoked {
                index += 1;
                continue;
            }
            let mapping = self.mappings.remove(index);
            for page in 0..mapping.pages {
                self.clear_page(mapping.iova + page * 4096);
            }
            if !self.flush() {
                // Keep the leaves' owner and the IOVA reserved; the range is
                // never handed out again while a cached translation can reach
                // it. `mapped_pages` stays charged for the same reason.
                self.mappings.push(DmaMapping {
                    quarantined: true,
                    ..mapping
                });
                continue;
            }
            self.mapped_pages = self.mapped_pages.saturating_sub(mapping.pages);
            self.release_iova(mapping.iova, mapping.pages);
            removed += mapping.pages;
            // Dropping `mapping` releases the object pin only after the
            // invalidation completed.
        }
        removed
    }

    /// Drain this domain's IOTLB. Returns whether the unit confirmed the
    /// invalidation; with no unit there is no cache to drain.
    fn flush(&mut self) -> bool {
        let mut guard = UNITS.lock();
        match guard.iter_mut().find(|unit| unit.index == self.unit) {
            Some(unit) => unit.invalidate_domain(self.did),
            None => true,
        }
    }

    fn map_page(&mut self, iova: usize, phys: usize, writable: bool) -> bool {
        let mut table = self.root;
        for level in (2..=self.levels).rev() {
            let index = (iova >> (12 + 9 * (level as usize - 1))) & 0x1FF;
            let entry = read_entry(table, index);
            if entry & (PTE_READ | PTE_WRITE) == 0 {
                let Some(next) = alloc_frame() else {
                    return false;
                };
                clflush_range(phys_to_virt(next), 4096);
                // Non-leaf entries need read and write access for the walk.
                write_entry(table, index, next as u64 | PTE_READ | PTE_WRITE);
                self.tables.push(next);
                table = next;
            } else {
                if entry & PTE_LARGE != 0 {
                    return false;
                }
                table = (entry & ENTRY_ADDR_MASK) as usize;
            }
        }
        let index = (iova >> 12) & 0x1FF;
        let mut flags = PTE_READ;
        if writable {
            flags |= PTE_WRITE;
        }
        write_entry(table, index, phys as u64 | flags);
        true
    }

    fn clear_page(&mut self, iova: usize) -> bool {
        let mut table = self.root;
        for level in (2..=self.levels).rev() {
            let index = (iova >> (12 + 9 * (level as usize - 1))) & 0x1FF;
            let entry = read_entry(table, index);
            if entry & (PTE_READ | PTE_WRITE) == 0 || entry & PTE_LARGE != 0 {
                return false;
            }
            table = (entry & ENTRY_ADDR_MASK) as usize;
        }
        let index = (iova >> 12) & 0x1FF;
        write_entry(table, index, 0);
        true
    }

    /// Whether `iova` currently translates, and writable if requested.
    pub fn translates(&self, iova: usize, writable: bool) -> bool {
        UNITS
            .lock()
            .iter()
            .find(|unit| unit.index == self.unit)
            .is_some_and(|unit| unit.translate(self.root, self.levels, iova, writable))
    }

    /// Physical frame behind `iova`, if this domain currently maps it.
    ///
    /// The monitor uses this to prove that a mapping installed through the
    /// syscall really points at the memory object's frame, not merely at some
    /// present leaf.
    pub fn translate_phys(&self, iova: usize) -> Option<usize> {
        let mut table = self.root;
        for level in (2..=self.levels).rev() {
            let index = (iova >> (12 + 9 * (level as usize - 1))) & 0x1FF;
            let entry = read_entry(table, index);
            if entry & (PTE_READ | PTE_WRITE) == 0 || entry & PTE_LARGE != 0 {
                return None;
            }
            table = (entry & ENTRY_ADDR_MASK) as usize;
        }
        let index = (iova >> 12) & 0x1FF;
        let entry = read_entry(table, index);
        (entry & PTE_READ != 0).then_some((entry & ENTRY_ADDR_MASK) as usize)
    }

    /// Tear down the context entry, drain the domain, then free its tables.
    fn detach(&mut self) {
        if !self.attached {
            return;
        }
        self.attached = false;

        let mut invalidated = true;
        let mut guard = UNITS.lock();
        if let Some(unit) = guard.iter_mut().find(|unit| unit.index == self.unit) {
            if let Some(table) = unit.context.get(self.bus as usize).copied() {
                if table != 0 {
                    let context = phys_to_virt(table) + self.devfn as usize * 16;
                    // Clear present first, flush, then invalidate. The DID is
                    // not reusable until this finishes.
                    // SAFETY: the context entry is owned by the unit.
                    unsafe {
                        core::ptr::write_volatile(context as *mut u64, 0);
                        core::ptr::write_volatile((context + 8) as *mut u64, 0);
                    }
                    clflush_range(context, 16);
                }
            }
            let sid = (self.bus as u16) << 8 | self.devfn as u16;
            let context_ok = unit.invalidate_context_device(sid, self.did);
            let domain_ok = unit.invalidate_domain(self.did);
            if context_ok && domain_ok {
                unit.free_did(self.did);
            } else {
                // Keep the DID allocated too: reusing it for another domain
                // could alias a stale cache entry from this one.
                invalidated = false;
            }
        }
        drop(guard);

        if !invalidated {
            // Fail closed: the unit did not confirm that the function's cached
            // translations are gone. Do not free the frames or tables those
            // translations can still reach. Leaking them is the only safe
            // outcome when revocation cannot be proven.
            core::mem::forget(core::mem::take(&mut self.mappings));
            core::mem::forget(core::mem::take(&mut self.tables));
            self.free.clear();
            return;
        }

        // The domain is drained; now it is safe to release the objects whose
        // frames the leaves reached.
        self.mappings.clear();
        self.mapped_pages = 0;
        self.free.clear();
        for table in self.tables.drain(..) {
            free_frame(table);
        }
    }
}

impl Drop for DmaDomain {
    fn drop(&mut self) {
        self.detach();
    }
}

/// Prove the mapping path against the real unit: attach a temporary domain,
/// map two frames, check both leaves, unmap, prove the freed range is reused,
/// then detach. This exercises the same tables and invalidation a driver uses.
pub fn self_test() -> Result<(), &'static str> {
    let (bus, devfn) = test_scope(0).ok_or("scope")?;
    let mut domain = DmaDomain::attach(bus, devfn).ok_or("attach")?;
    let first = alloc_frame().ok_or("frame")?;
    let second = alloc_frame().ok_or("frame")?;
    let third = alloc_frame().ok_or("frame")?;

    let result = (|| {
        let iova = domain.map_frames(&[first, second], true, None, None).map_err(|_| "map")?;
        if !domain.translates(iova, true) {
            return Err("first page");
        }
        if !domain.translates(iova + 4096, true) {
            return Err("second page");
        }
        if domain.translates(iova + 8192, false) {
            return Err("outside range");
        }
        // A read-only leaf must still translate for reads but reject a
        // writable query, matching what the unit does to a bus write.
        let ro = domain.map_frames(&[third], false, None, None).map_err(|_| "map ro")?;
        if !domain.translates(ro, false) {
            return Err("read-only read");
        }
        if domain.translates(ro, true) {
            return Err("read-only write");
        }
        if !domain.unmap(ro, 1) {
            return Err("unmap ro");
        }
        if !domain.unmap(iova, 2) {
            return Err("unmap");
        }
        if domain.translates(iova, false) {
            return Err("stale mapping");
        }
        // Both ranges are free and adjacent, so the next single-page map must
        // reuse the low end of the coalesced run instead of extending the
        // monotonic frontier.
        let reused = domain
            .map_frames(&[third], false, None, None)
            .map_err(|_| "reuse map")?;
        if reused != iova {
            return Err("reuse address");
        }
        if !domain.unmap(reused, 1) {
            return Err("unmap reuse");
        }
        // A revoked memory lineage must remove the DMA window it authorized,
        // exactly as it removes a CPU PTE. The frames are the same real frames,
        // so this exercises the leaf clear, invalidation, and record removal.
        let lineage = Arc::new(Revocation::new());
        let live = domain
            .map_frames(&[third], true, None, Some(lineage.clone()))
            .map_err(|_| "revoke map")?;
        if !domain.translates(live, true) {
            return Err("revoke pre");
        }
        lineage.revoke();
        if domain.prune_revoked() != 1 {
            return Err("revoke prune");
        }
        if domain.translates(live, false) {
            return Err("revoke stale");
        }
        Ok(())
    })();

    drop(domain);
    free_frame(first);
    free_frame(second);
    free_frame(third);
    result
}
