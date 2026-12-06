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

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use crate::memory::{alloc_frame, free_frame};
use crate::sync::SpinLock;

/// A run of frames owned by a domain.
pub struct Region {
    /// Physical frames in the run, in order.
    pub frames: Vec<usize>,
    /// Monotonic focus stamp. Lower is colder and reclaimed first.
    pub focus: u64,
    /// Pinned regions are never reclaimed.
    pub pinned: bool,
}

/// A resource-accounting domain.
///
/// The kernel domain is special: it is unlimited, is never reclaimed, and does
/// not pay for its frames. User domains pay for every frame they allocate.
pub struct Domain {
    pub id: u64,
    pub name: &'static str,
    /// Fair share, in 4 KiB frames.
    pub soft_limit: usize,
    /// Absolute cap, in 4 KiB frames.
    pub hard_limit: usize,
    charged: AtomicUsize,
    regions: SpinLock<Vec<Region>>,
    focus_seq: AtomicU64,
    reclaimed: AtomicUsize,
    kernel: bool,
}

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
            soft_limit,
            hard_limit,
            charged: AtomicUsize::new(0),
            regions: SpinLock::new(Vec::new()),
            focus_seq: AtomicU64::new(1),
            reclaimed: AtomicUsize::new(0),
            kernel: false,
        }
    }

    /// The kernel's own domain: unlimited and never reclaimed.
    #[allow(dead_code)] // Wired into the thread model by the address-space change.
    pub fn kernel() -> Self {
        Self {
            id: 0,
            name: "kernel",
            soft_limit: usize::MAX,
            hard_limit: usize::MAX,
            charged: AtomicUsize::new(0),
            regions: SpinLock::new(Vec::new()),
            focus_seq: AtomicU64::new(1),
            reclaimed: AtomicUsize::new(0),
            kernel: true,
        }
    }

    /// Frames currently charged to this domain.
    pub fn charged(&self) -> usize {
        self.charged.load(Ordering::Acquire)
    }

    /// Frames returned to the allocator by soft-quota reclaim.
    pub fn reclaimed(&self) -> usize {
        self.reclaimed.load(Ordering::Relaxed)
    }

    /// Number of live regions.
    pub fn region_count(&self) -> usize {
        self.regions.lock().len()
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

        match alloc_frame() {
            Some(addr) => Some(addr),
            None => {
                self.charged.fetch_sub(1, Ordering::AcqRel);
                None
            }
        }
    }

    /// Free one frame and drop its charge.
    pub fn free_frame(&self, addr: usize) {
        free_frame(addr);
        if !self.kernel {
            self.charged.fetch_sub(1, Ordering::AcqRel);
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
        for &addr in &region.frames {
            free_frame(addr);
        }
        self.charged.fetch_sub(freed, Ordering::AcqRel);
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

    /// Free every region this domain still owns.
    pub fn destroy(&self) {
        let regions = {
            let mut regions = self.regions.lock();
            core::mem::take(&mut *regions)
        };

        let mut freed = 0;
        for region in regions {
            freed += region.frames.len();
            for addr in region.frames {
                free_frame(addr);
            }
        }
        if !self.kernel && freed > 0 {
            self.charged.fetch_sub(freed, Ordering::AcqRel);
        }
    }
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
}
