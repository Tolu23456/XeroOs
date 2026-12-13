//! Local APIC and its one-shot timer.
//!
//! The APIC page is mapped in the higher half at `APIC_VIRT` (uncached) and the
//! timer is calibrated against the ACPI PM timer. Each expiry re-arms one shot;
//! the kernel decides the next deadline, which is the skeleton a real tickless
//! scheduler will use.

use core::sync::atomic::{AtomicU64, Ordering};

use crate::arch::x86_64::port::{inl, outb};
use crate::arch::x86_64::{rdmsr, wrmsr};
use crate::memory::{map_page, KERNEL_BASE, WRITABLE, NX};

const APIC_BASE_MSR: u32 = 0x1B;
const APIC_ENABLE: u64 = 1 << 11;
/// Bit 10 of the APIC base MSR selects the x2APIC MSR interface.
const APIC_X2APIC_ENABLE: u64 = 1 << 10;
const APIC_BASE_MASK: u64 = 0x0000_000F_FFFF_F000;

/// The APIC page lives just past the 1 GiB direct map, so it gets a dedicated
/// mapping that survives dropping the low identity map.
const APIC_VIRT: usize = KERNEL_BASE + 0x4000_0000;
const PAGE_CACHE_DISABLE: u64 = 1 << 4;

const REG_ID: usize = 0x020;
const REG_EOI: usize = 0x0B0;
const REG_SVR: usize = 0x0F0;
const REG_ICR_LOW: usize = 0x300;
const REG_ICR_HIGH: usize = 0x310;
const REG_LVT_TIMER: usize = 0x320;
const REG_TIMER_INIT: usize = 0x380;
const REG_TIMER_CURRENT: usize = 0x390;
const REG_TIMER_DIVIDE: usize = 0x3E0;

const TIMER_VECTOR: u32 = 0x40;
/// IPI vector asking a CPU to reload CR3 after a page-table change.
pub const TLB_VECTOR: u32 = 0x41;
/// IPI vector asking a CPU to run the scheduler now.
pub const RESCHED_VECTOR: u32 = 0x42;
const SPURIOUS_VECTOR: u32 = 0xFF;

/// ACPI PM timer: 3.579545 MHz, 24-bit, at the q35 PM base + 8.
pub(crate) const PM_FREQ: u64 = 3_579_545;
const PM_TIMER_PORT: u16 = 0x608;

/// Re-arm interval. A real scheduler will replace this with a deadline queue.
pub const TICK_MS: u64 = 10;

/// ACPI PM ticks in one scheduler tick. The PM timer is global, so every CPU
/// can use it to advance the wall clock without agreeing on who owns it.
pub fn pm_per_tick() -> u32 {
    ((PM_FREQ * TICK_MS) / 1000).max(1) as u32
}

static TICKS_PER_MS: AtomicU64 = AtomicU64::new(0);
static TLB_GENERATION: AtomicU64 = AtomicU64::new(0);
static TLB_ACK_GENERATIONS: [AtomicU64; 256] = [const { AtomicU64::new(0) }; 256];

fn read(offset: usize) -> u32 {
    // SAFETY: `offset` is a valid APIC register and the page is mapped.
    unsafe { core::ptr::read_volatile((APIC_VIRT + offset) as *const u32) }
}

fn write(offset: usize, value: u32) {
    // SAFETY: `offset` is a valid APIC register and the page is mapped.
    unsafe { core::ptr::write_volatile((APIC_VIRT + offset) as *mut u32, value) }
}

pub(crate) fn pm_ticks() -> u32 {
    // SAFETY: the ACPI PM timer is a read-only I/O port on q35.
    unsafe { inl(PM_TIMER_PORT) & 0x00FF_FFFF }
}

/// Ticks elapsed on the 24-bit ACPI PM timer since `start`, wrap-safe.
pub(crate) fn pm_elapsed(start: u32) -> u32 {
    pm_ticks().wrapping_sub(start) & 0x00FF_FFFF
}

/// This CPU's local APIC ID.
pub fn id() -> u32 {
    read(REG_ID) >> 24
}

/// Send an INIT IPI to `dest`.
pub fn send_init(dest: u32) {
    send_ipi(dest, 0x0000_4500);
}

/// Send a startup IPI that begins the target at `vector << 12`.
pub fn send_sipi(dest: u32, vector: u8) {
    send_ipi(dest, 0x0000_4600 | vector as u32);
}

/// Put this CPU's local APIC in xAPIC mode and return its MMIO base.
///
/// This driver reads and writes the xAPIC MMIO page and places 8-bit
/// destination IDs in the ICR. In x2APIC mode that page is inactive and
/// destinations are 32 bits wide, so a firmware handoff that leaves the CPU
/// there must be corrected before the first register access. Clearing the mode
/// bit is architecturally defined on every CPU that implements x2APIC and the
/// bit is reserved (and therefore zero) otherwise. CPUs whose MADT ID does not
/// fit xAPIC's 8-bit destination field are not published by
/// `acpi::parse_madt`, so no destination used here is truncated.
fn bind_xapic() -> usize {
    // SAFETY: MSR 0x1B is the architectural APIC base MSR.
    let mut base = unsafe { rdmsr(APIC_BASE_MSR) };
    base &= !APIC_X2APIC_ENABLE;
    base |= APIC_ENABLE;
    // SAFETY: the control bits are architectural and the address field is
    // preserved from the value that was read.
    unsafe { wrmsr(APIC_BASE_MSR, base) };
    (base & APIC_BASE_MASK) as usize
}

fn send_ipi(dest: u32, low: u32) {
    // The xAPIC destination field is 8 bits wide. Refuse a wider ID instead of
    // truncating it onto a different CPU; discovery already excludes those
    // processors, so this is a failsafe rather than a normal path.
    if dest > u8::MAX as u32 {
        return;
    }
    write(REG_ICR_HIGH, dest << 24);
    write(REG_ICR_LOW, low);

    // Wait for the delivery-status bit to clear. The APIC clears it when the
    // IPI has been handed to the bus.
    let mut spins = 0u32;
    while read(REG_ICR_LOW) & (1 << 12) != 0 {
        core::hint::spin_loop();
        spins = spins.wrapping_add(1);
        if spins == 1_000_000 {
            break;
        }
    }
}

/// Ask every other online CPU to reload CR3 for `generation`.
pub fn broadcast_tlb_shootdown(generation: u64) {
    TLB_GENERATION.store(generation, Ordering::Release);
    // Fixed delivery, all-excluding-self destination shorthand.
    send_ipi(0, 0x000C_0000 | TLB_VECTOR);
}

/// Acknowledge this CPU's active generation after the handler reloads CR3.
pub fn tlb_ack() {
    let apic_id = id() as usize;
    if apic_id < TLB_ACK_GENERATIONS.len() {
        TLB_ACK_GENERATIONS[apic_id].store(TLB_GENERATION.load(Ordering::Acquire), Ordering::Release);
    }
}

/// Generation last flushed by the CPU with APIC ID `id`.
pub fn tlb_ack_generation(id: u32) -> u64 {
    TLB_ACK_GENERATIONS
        .get(id as usize)
        .map(|generation| generation.load(Ordering::Acquire))
        .unwrap_or(0)
}

/// Ask `dest` to reschedule. The target's handler runs the scheduler.
pub fn send_resched(dest: u32) {
    send_ipi(dest, RESCHED_VECTOR);
}

/// Deliver `vector` to this CPU through the local APIC.
///
/// Used by the IRQ self-test so the vector path is exercised without a
/// device. The 0x40000 field selects the self destination shorthand.
pub fn send_self(vector: u32) {
    write(REG_ICR_LOW, 0x0004_0000 | vector);
    let mut spins = 0u32;
    while read(REG_ICR_LOW) & (1 << 12) != 0 {
        core::hint::spin_loop();
        spins = spins.wrapping_add(1);
        if spins == 1_000_000 {
            break;
        }
    }
}

/// Enable the LAPIC, calibrate the timer, and start the first one-shot.
pub fn init() {
    // Mask the legacy 8259 PIC: this kernel uses the LAPIC timer.
    // SAFETY: the PIC I/O ports are fixed and no other driver owns them.
    unsafe {
        outb(0x21, 0xFF);
        outb(0xA1, 0xFF);
    }

    // Force the LAPIC into xAPIC mode before touching the MMIO page: firmware
    // or a previous boot stage may have left x2APIC enabled.
    let phys = bind_xapic();

    map_page(APIC_VIRT, phys, WRITABLE | PAGE_CACHE_DISABLE | NX);

    // Enable the LAPIC and give it a spurious vector.
    write(REG_SVR, 0x100 | SPURIOUS_VECTOR);

    // Divide by 1 and keep the timer masked while calibrating.
    write(REG_TIMER_DIVIDE, 0xB);
    write(REG_LVT_TIMER, TIMER_VECTOR | (1 << 16));

    calibrate();
    start_one_shot_ms(TICK_MS);

    println!("  lapic id        : {}", id());
    println!(
        "  timer           : {} ticks/ms, one-shot {} ms",
        TICKS_PER_MS.load(Ordering::Relaxed),
        TICK_MS,
    );
}

/// Bring up the local APIC on a non-boot CPU. The BSP has already mapped the
/// APIC page and calibrated `TICKS_PER_MS`.
pub fn init_ap() {
    // Each logical processor has its own APIC base MSR. Match the BSP's xAPIC
    // mode before the first register access on this CPU.
    bind_xapic();

    // The APIC page is already mapped by the BSP in the shared page tables.
    write(REG_SVR, 0x100 | SPURIOUS_VECTOR);
    write(REG_TIMER_DIVIDE, 0xB);
    write(REG_LVT_TIMER, TIMER_VECTOR | (1 << 16)); // masked while arming
    start_one_shot_ms(TICK_MS);
}

fn calibrate() {
    write(REG_TIMER_INIT, u32::MAX);
    let start_pm = pm_ticks();
    let start_lapic = read(REG_TIMER_CURRENT);
    let target = (PM_FREQ / 100) as u32; // 10 ms of PM time

    let mut spins = 0u64;
    while pm_ticks().wrapping_sub(start_pm) < target {
        core::hint::spin_loop();
        spins += 1;
        if spins > 1_000_000 {
            // PM timer is unavailable; assume a nominal 100 MHz LAPIC timer.
            TICKS_PER_MS.store(100_000, Ordering::Relaxed);
            return;
        }
    }

    let end_lapic = read(REG_TIMER_CURRENT);
    let elapsed = start_lapic.wrapping_sub(end_lapic) as u64;
    TICKS_PER_MS.store((elapsed / 10).max(1), Ordering::Relaxed);
}

/// Program the next one-shot expiry.
pub fn start_one_shot_ms(ms: u64) {
    let ticks = TICKS_PER_MS
        .load(Ordering::Relaxed)
        .saturating_mul(ms)
        .min(u32::MAX as u64) as u32;
    write(REG_TIMER_INIT, ticks);
    write(REG_LVT_TIMER, TIMER_VECTOR); // one-shot, unmasked
}

/// Acknowledge the in-service interrupt.
pub fn eoi() {
    write(REG_EOI, 0);
}
