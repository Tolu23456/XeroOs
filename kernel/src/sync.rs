use core::cell::UnsafeCell;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, Ordering};

/// Minimal spinlock. Correct for SMP; no fairness guarantees.
///
/// Holding the lock disables maskable interrupts on the local CPU. That keeps
/// the timer from preempting a thread that owns a kernel lock, which would let
/// a second thread spin forever on the same lock. Nested locks restore the
/// interrupt state that was active when each lock was taken.
pub struct SpinLock<T> {
    locked: AtomicBool,
    value: UnsafeCell<T>,
}

// SAFETY: access to `value` is serialized by `locked`.
unsafe impl<T: Send> Sync for SpinLock<T> {}

pub struct SpinLockGuard<'a, T> {
    lock: &'a SpinLock<T>,
    flags: u64,
    restore: bool,
}

impl<T> SpinLock<T> {
    pub const fn new(value: T) -> Self {
        Self {
            locked: AtomicBool::new(false),
            value: UnsafeCell::new(value),
        }
    }

    pub fn lock(&self) -> SpinLockGuard<'_, T> {
        let flags = crate::arch::x86_64::save_and_disable_interrupts();
        self.acquire();
        SpinLockGuard {
            lock: self,
            flags,
            restore: true,
        }
    }

    /// Lock when the caller has already disabled interrupts.
    ///
    /// This skips the `pushfq`/`cli` and `popfq` around the acquire, which is
    /// measurable on the scheduler's hot path. The caller is responsible for
    /// leaving interrupts disabled for as long as the guard lives.
    pub fn lock_no_irq(&self) -> SpinLockGuard<'_, T> {
        self.acquire();
        SpinLockGuard {
            lock: self,
            flags: 0,
            restore: false,
        }
    }

    fn acquire(&self) {
        while self.locked.swap(true, Ordering::Acquire) {
            core::hint::spin_loop();
        }
    }
}

impl<T> Deref for SpinLockGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        // SAFETY: the guard proves exclusive access.
        unsafe { &*self.lock.value.get() }
    }
}

impl<T> DerefMut for SpinLockGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: the guard proves exclusive access.
        unsafe { &mut *self.lock.value.get() }
    }
}

impl<T> Drop for SpinLockGuard<'_, T> {
    fn drop(&mut self) {
        self.lock.locked.store(false, Ordering::Release);
        if self.restore {
            // SAFETY: `flags` came from `save_and_disable_interrupts` on this CPU.
            unsafe { crate::arch::x86_64::restore_interrupts(self.flags) };
        }
    }
}
