//! Device grants: the authority to map one PCI function's MMIO.
//!
//! A `DeviceGrant` is an immutable description of a function's decoded BARs and
//! interrupt routing. It is wrapped in a capability, so a driver domain that
//! was not given the handle cannot name the physical range. Mapping goes
//! through `SYS_MMIO_MAP`, which checks the handle's rights and the requested
//! BAR before installing an uncached, non-executable user mapping.
//!
//! The grant deliberately does not encode a user virtual address. The same
//! device can be mapped at different addresses in different domains, and a
//! driver chooses where inside its own address space the BAR appears.

use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;

use crate::cap::{MemoryObject, Revocation, EACCES, EBADF};
use crate::user::EINVAL;
use crate::irq::IrqLine;
use crate::pci::{Bar, Device};
use crate::sync::SpinLock;

/// Live grants, held weakly.
///
/// Revoking a memory capability must be able to find the DMA windows that
/// lineage authorized. The grant owns its `DmaDomain`, so the registry gives
/// revocation a way to reach every attached domain without keeping a grant (or
/// its device) alive.
static GRANTS: SpinLock<Vec<Weak<DeviceGrant>>> = SpinLock::new(Vec::new());

fn register(grant: &Arc<DeviceGrant>) {
    let mut grants = GRANTS.lock();
    // Best-effort: a grant that cannot be recorded still works, but memory
    // revocation would not be able to reach its windows. The device count is
    // small, and a `Vec` of weak references is capped by the PCI scan.
    if grants.try_reserve(1).is_err() {
        return;
    }
    grants.push(Arc::downgrade(grant));
}

/// Remove every DMA window whose authorizing memory capability was revoked.
///
/// Called from `Cap::revoke` after the lineage is marked, so a device cannot
/// keep reaching frames whose CPU authority the caller just withdrew. Returns
/// the number of pages removed.
pub fn prune_revoked_dma() -> usize {
    let mut removed = 0;
    let mut grants = GRANTS.lock();
    grants.retain(|grant| grant.strong_count() != 0);
    for grant in grants.iter() {
        let Some(grant) = grant.upgrade() else {
            continue;
        };
        let mut dma = grant.dma.lock();
        if let Some(domain) = dma.as_mut() {
            removed += domain.prune_revoked();
        }
    }
    removed
}

/// One PCI function a driver may own.
pub struct DeviceGrant {
    pub address: u16,
    pub vendor: u16,
    pub id: u16,
    pub class: u32,
    pub bars: [Bar; 6],
    pub irq_line: u8,
    pub irq_pin: u8,
    /// The routed interrupt line for this function, if discovery could claim
    /// one. The handle that carries authority for the BARs also carries the
    /// authority to wait on the device's interrupt.
    irq: Option<Arc<IrqLine>>,
    /// The DMA domain this function was attached to, if the IOMMU covers it.
    /// While present, the device can reach only buffers the owner mapped with
    /// `SYS_DMA_MAP`; revocation takes the domain out and faults the context.
    dma: SpinLock<Option<crate::iommu::DmaDomain>>,
    /// True only for a kernel-built grant over a frame it already owns. A real
    /// grant must never name firmware-described RAM.
    synthetic: bool,
}

impl DeviceGrant {
    /// Describe a function recorded by the PCI scan.
    pub fn from_pci(device: &Device) -> Arc<Self> {
        let mut bars = device.mmio;
        for bar in &mut bars {
            if bar.is_mmio() && crate::memory::overlaps_usable_ram(bar.base, bar.size) {
                // Fail closed: a BAR decoded onto RAM is not a device range.
                *bar = Bar::EMPTY;
            }
        }
        let irq = if device.irq_line != 0 && device.irq_line != 0xFF && device.irq_pin != 0 {
            // The line is programmed masked; the driver's first wait arms it.
            crate::irq::route_device(device.irq_line as u32)
        } else {
            None
        };
        // The IOMMU gives this function its own second-level domain. A device
        // the DMAR does not cover keeps no DMA domain, and translation stays
        // closed for anything it did not map.
        let dma = crate::iommu::DmaDomain::attach(device.bus(), (device.address & 0xFF) as u8);
        // Enable decoding only after the context exists. Bus mastering is
        // granted only to a function that has a DMA domain; without one the
        // master bit stays clear.
        if device.vendor != 0 && device.address != 0 {
            crate::pci::set_enabled(device.address, dma.is_some());
        }
        let grant = Arc::new(Self {
            address: device.address,
            vendor: device.vendor,
            id: device.id,
            class: device.class,
            bars,
            irq_line: device.irq_line,
            irq_pin: device.irq_pin,
            irq,
            dma: SpinLock::new(dma),
            synthetic: false,
        });
        register(&grant);
        grant
    }

    /// The grantable memory BAR at `index`, if there is one.
    pub fn bar(&self, index: usize) -> Option<Bar> {
        self.bars
            .get(index)
            .copied()
            .filter(Bar::is_mmio)
            .filter(|bar| {
                self.synthetic || !crate::memory::overlaps_usable_ram(bar.base, bar.size)
            })
    }

    /// A one-BAR grant over an arbitrary physical range.
    ///
    /// Used by the boot self-test with a frame the kernel owns, so the mapping
    /// path is exercised even on a machine with no virtio function. The frame
    /// is RAM by construction, so the grant is marked trusted and bypasses the
    /// BAR/RAM provenance filter.
    pub fn synthetic(base: usize, size: usize) -> Arc<Self> {
        Self::synthetic_inner(base, size, None, None)
    }

    /// A synthetic grant that also owns `irq`. Used by the ring-3 probe so the
    /// same handle proves both the BAR mapping and the interrupt wait.
    pub fn synthetic_with_irq(base: usize, size: usize, irq: Arc<IrqLine>) -> Arc<Self> {
        Self::synthetic_inner(base, size, Some(irq), None)
    }

    /// A synthetic grant with a DMA domain attached to DMAR scope `index`.
    /// Used by the ring-3 DMA probe; no real driver owns that context.
    pub fn synthetic_with_dma(base: usize, size: usize, index: usize) -> Arc<Self> {
        Self::synthetic_inner(base, size, None, Some(index))
    }

    fn synthetic_inner(
        base: usize,
        size: usize,
        irq: Option<Arc<IrqLine>>,
        dma_scope: Option<usize>,
    ) -> Arc<Self> {
        let mut bars = [Bar::EMPTY; 6];
        bars[0] = Bar {
            base: base as u64,
            size: size as u64,
            is_io: false,
            is_64: false,
            prefetchable: false,
        };
        // A grant that asks for DMA borrows a function the DMAR names. Grants
        // that only test MMIO or interrupts leave the unit untouched.
        let dma = dma_scope
            .and_then(crate::iommu::test_scope)
            .and_then(|(bus, devfn)| crate::iommu::DmaDomain::attach(bus, devfn));
        let grant = Arc::new(Self {
            address: 0,
            vendor: 0,
            id: 0,
            class: 0,
            bars,
            irq_line: 0,
            irq_pin: 0,
            irq,
            dma: SpinLock::new(dma),
            synthetic: true,
        });
        register(&grant);
        grant
    }

    /// The interrupt line this grant owns, if discovery routed one.
    pub fn irq(&self) -> Option<&Arc<IrqLine>> {
        self.irq.as_ref()
    }

    /// Map `pages` pages of `object` into this device's DMA domain.
    ///
    /// Returns a device address, not a physical address. A grant without a
    /// DMA domain cannot authorize DMA at all.
    pub fn dma_map(
        &self,
        object: &Arc<MemoryObject>,
        offset: usize,
        pages: usize,
        writable: bool,
        lineage: Option<Arc<Revocation>>,
    ) -> Result<usize, u64> {
        match self.dma.lock().as_mut() {
            Some(domain) => domain.map(object, offset, pages, writable, lineage),
            None => Err(EBADF),
        }
    }

    /// Remove a mapping previously returned by `dma_map`.
    ///
    /// `writable_authority` says whether the caller's device handle carries
    /// `WRITE`; without it an unmapper cannot withdraw a writable window that
    /// another holder installed.
    pub fn dma_unmap(
        &self,
        iova: usize,
        pages: usize,
        writable_authority: bool,
    ) -> Result<(), u64> {
        match self.dma.lock().as_mut() {
            Some(domain) => {
                if !writable_authority && domain.mapping_writable(iova, pages) == Some(true) {
                    return Err(EACCES);
                }
                if domain.unmap(iova, pages) {
                    Ok(())
                } else {
                    Err(EINVAL)
                }
            }
            None => Err(EBADF),
        }
    }

    /// Whether this grant has a DMA domain attached.
    pub fn dma_ready(&self) -> bool {
        self.dma.lock().is_some()
    }

    /// Whether `iova` currently translates for this device, and writable if
    /// requested. The boot monitor checks a mapping the ring-3 probe installed.
    pub fn dma_translates(&self, iova: usize, writable: bool) -> bool {
        self.dma
            .lock()
            .as_ref()
            .is_some_and(|domain| domain.translates(iova, writable))
    }

    /// Physical frame behind a device address, if the domain maps it.
    pub fn dma_phys(&self, iova: usize) -> Option<usize> {
        self.dma
            .lock()
            .as_ref()
            .and_then(|domain| domain.translate_phys(iova))
    }

    /// Drop the DMA domain, clearing its context entry and freeing its tables.
    /// Called by revocation so a revoked driver cannot keep bus-mastering into
    /// buffers it mapped before the revoke.
    pub fn revoke_dma(&self) {
        if !self.synthetic && self.vendor != 0 && self.address != 0 {
            // Stop new bus transactions before waiting for IOMMU teardown. If
            // invalidation times out, detach deliberately leaks the hardware-
            // visible tables and mappings, while the device remains quiesced.
            crate::pci::set_enabled(self.address, false);
        }
        let removed = { self.dma.lock().take() };
        drop(removed);
    }
}

impl Drop for DeviceGrant {
    fn drop(&mut self) {
        if !self.synthetic && self.vendor != 0 && self.address != 0 {
            crate::pci::set_enabled(self.address, false);
        }
    }
}

/// Prove the mapping path, its page flags, and revocation without needing a
/// real device.
///
/// A synthetic grant points at a fresh frame. The check maps it writable and
/// read-only and inspects the leaf PTE: it must be present, user, uncached
/// (`PCD|PWT`), and non-executable, and only the writable request may set
/// `WRITABLE`. Invalid BAR indices and kernel addresses must be refused.
///
/// The same grant is then mapped into two other domains and revoked. Both
/// mappings must disappear, because a revoked capability must not leave a live
/// PTE behind.
pub fn self_test() -> bool {
    use crate::cap::{Cap, Object, Rights};
    use crate::memory::{alloc_frame, free_frame, translate_flags_in, NX, PCD, PWT, PRESENT, USER, WRITABLE};

    let Some(phys) = alloc_frame() else {
        return false;
    };
    let grant = DeviceGrant::synthetic(phys, 4096);
    let Some(object) = Object::try_arc(|| Object::Device(grant.clone())) else {
        free_frame(phys);
        return false;
    };
    let cap = Cap::new(object, Rights::DEVICE);

    // A real grant must not expose a BAR decoded onto usable RAM. Build one
    // whose BAR points at the frame we just allocated.
    let mut probe = crate::pci::Device::EMPTY;
    probe.mmio[0] = Bar {
        base: phys as u64,
        size: 4096,
        is_io: false,
        is_64: false,
        prefetchable: false,
    };
    let real = DeviceGrant::from_pci(&probe);
    let mut ok = real.bar(0).is_none();

    let virt = 0x200_0000;
    let Some(domain) = crate::domain::Domain::with_address_space(14, "mmio-selftest", 32, 64)
        .map(Arc::new)
    else {
        free_frame(phys);
        return false;
    };
    crate::domain::register(&domain);

    ok &= domain.map_mmio(&grant, 0, virt, true, Some(cap.lineage()));
    match translate_flags_in(domain.root(), virt) {
        Some((mapped, flags)) => {
            let want = PRESENT | USER | WRITABLE | NX | PCD | PWT;
            ok &= mapped == phys && flags & want == want;
        }
        None => ok = false,
    }

    // Re-map read-only and confirm WRITABLE is the only bit that changed.
    ok &= domain.unmap_object(virt, 1).is_ok();
    ok &= domain.map_mmio(&grant, 0, virt, false, Some(cap.lineage()));
    match translate_flags_in(domain.root(), virt) {
        Some((mapped, flags)) => {
            let want = PRESENT | USER | NX | PCD | PWT;
            ok &= mapped == phys && flags & (want | WRITABLE) == want;
        }
        None => ok = false,
    }

    // A missing BAR and a kernel address must both be refused.
    ok &= !domain.map_mmio(&grant, 5, 0x210_0000, true, Some(cap.lineage()));
    ok &= !domain.map_mmio(
        &grant,
        0,
        crate::memory::KERNEL_BASE,
        true,
        Some(cap.lineage()),
    );

    // Two more domains map the same grant; revocation must unmap both.
    let Some(first) = crate::domain::Domain::with_address_space(15, "mmio-revoke-a", 32, 64)
    else {
        free_frame(phys);
        return false;
    };
    let Some(second) = crate::domain::Domain::with_address_space(16, "mmio-revoke-b", 32, 64)
    else {
        free_frame(phys);
        return false;
    };
    let first = Arc::new(first);
    let second = Arc::new(second);
    crate::domain::register(&first);
    crate::domain::register(&second);
    const FIRST_VIRT: usize = 0x220_0000;
    const SECOND_VIRT: usize = 0x240_0000;
    ok &= first.map_mmio(&grant, 0, FIRST_VIRT, true, Some(cap.lineage()));
    ok &= second.map_mmio(&grant, 0, SECOND_VIRT, true, Some(cap.lineage()));
    ok &= first.translate(FIRST_VIRT).is_some();
    ok &= second.translate(SECOND_VIRT).is_some();

    let removed = cap.revoke();
    ok &= removed >= 3; // the read-only mapping plus the two new domains
    ok &= domain.translate(virt).is_none();
    ok &= first.translate(FIRST_VIRT).is_none();
    ok &= second.translate(SECOND_VIRT).is_none();

    // A revoked lineage cannot install a new mapping, even if a stale handle
    // somehow reached the mapping path.
    ok &= !first.map_mmio(&grant, 0, FIRST_VIRT, true, Some(cap.lineage()));

    drop(first);
    drop(second);
    drop(domain);
    free_frame(phys);
    ok
}
