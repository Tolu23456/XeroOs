//! Application-processor bring-up.
//!
//! The BSP copies a small real-mode trampoline to physical `0x7000`, patches in
//! the kernel PML4, an AP stack, and the Rust entry point, then sends
//! INIT-SIPI-SIPI to each application processor the ACPI MADT describes. The AP
//! walks real → protected → long mode and enters `ap_entry`, which installs its
//! per-CPU state and starts its own scheduler.
//!
//! APs are started one at a time. Each gets its own bootstrap stack and CPU id,
//! and the trampoline is repatched only after the previous AP has left it, so
//! the single real-mode landing page is never shared. When no MADT is present
//! the BSP falls back to the QEMU convention of one AP at APIC ID 1.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::arch::x86_64::apic;
use crate::cpu::MAX_CPUS;
use crate::memory;
use crate::thread;

/// Exactly one CPU may initiate a broadcast at a time. Contenders fail
/// immediately and quarantine their mappings; this gate never disables IRQs.
static TLB_SHOOTDOWN_ACTIVE: AtomicBool = AtomicBool::new(false);
static NEXT_TLB_GENERATION: AtomicU64 = AtomicU64::new(1);
static ACTIVE_TLB_GENERATION: AtomicU64 = AtomicU64::new(0);

const TRAMP_BASE: usize = 0x7000;
const TRAMP_VECTOR: u8 = (TRAMP_BASE >> 12) as u8;
const AP_STACK_SIZE: usize = 16 * 1024;

#[repr(C, align(16))]
struct Stack([u8; AP_STACK_SIZE]);

/// Bootstrap stack for each AP. It is used only until `start_cpu` switches to
/// the AP's idle thread, so one stack per CPU id is enough for a serial
/// bring-up.
static mut AP_STACKS: [Stack; MAX_CPUS] = [const { Stack([0; AP_STACK_SIZE]) }; MAX_CPUS];

extern "C" {
    static ap_trampoline_start: u8;
    static ap_trampoline_end: u8;
    static ap_trampoline_pml4: u8;
    static ap_trampoline_stack: u8;
    static ap_trampoline_entry: u8;
    static ap_trampoline_cpu: u8;
}

/// First Rust code to run on an AP, in long mode on its bootstrap stack.
#[no_mangle]
pub extern "C" fn ap_entry(cpu_id: u32) -> ! {
    let id = cpu_id as usize;
    // The trampoline's GDT lives at 0x7000. Swap it for the higher-half GDT
    // before anything can take an interrupt, and before `cpu::init` sets GS.
    crate::arch::x86_64::gdt::load(id);
    crate::arch::x86_64::enable_hardening();
    crate::cpu::init(id);
    crate::arch::x86_64::interrupts::load();
    apic::init_ap();
    crate::sys::init();
    crate::cpu::by_id(id)
        .apic_id
        .store(apic::id(), Ordering::Relaxed);

    thread::init_cpu(id);
    // Give the AP one CPU-bound thread so SMP progress is observable.
    thread::spawn("ap-worker", crate::bench::worker, 2);

    crate::cpu::by_id(id).online.store(true, Ordering::Release);

    // Abandon the bootstrap stack and run the AP's idle thread, which enables
    // interrupts and halts between timer ticks.
    thread::start_cpu()
}

/// Write a 64-bit value into a trampoline symbol in the copied blob.
///
/// `start` is the link-time address of the blob, used to turn the symbol into
/// an offset from `TRAMP_BASE`.
fn patch(symbol: usize, start: usize, value: u64) {
    let offset = symbol - start;
    // SAFETY: `symbol` is inside the blob copied to `TRAMP_BASE`, and the blob
    // is mapped writable during bring-up.
    unsafe {
        core::ptr::write_volatile((TRAMP_BASE + offset) as *mut u64, value);
    }
}

/// Start every AP the firmware describes. Runs on the BSP with interrupts
/// disabled.
pub fn init() {
    // SAFETY: the trampoline symbols delimit a read-only blob in the kernel
    // image; 0x7000 is reserved below and identity mapped.
    let start = unsafe {
        let start = core::ptr::addr_of!(ap_trampoline_start) as usize;
        let end = core::ptr::addr_of!(ap_trampoline_end) as usize;
        let len = end - start;
        assert!(len <= 4096, "AP trampoline is larger than one page");

        core::ptr::copy_nonoverlapping(start as *const u8, TRAMP_BASE as *mut u8, len);
        memory::reserve(TRAMP_BASE, 4096);
        start
    };

    // Fields that do not change between APs.
    patch(
        core::ptr::addr_of!(ap_trampoline_pml4) as usize,
        start,
        memory::pml4_phys() as u64,
    );
    patch(
        core::ptr::addr_of!(ap_trampoline_entry) as usize,
        start,
        ap_entry as *const () as usize as u64,
    );

    let bsp = apic::id();
    crate::cpu::by_id(0).apic_id.store(bsp, Ordering::Relaxed);

    // Collect the APIC IDs of every enabled CPU except the BSP.
    let mut targets = [0u32; MAX_CPUS];
    let mut count = 0usize;
    for index in 0..crate::acpi::cpu_count() {
        let Some(id) = crate::acpi::cpu_apic_id(index) else {
            continue;
        };
        if id != bsp && count < MAX_CPUS - 1 {
            targets[count] = id;
            count += 1;
        }
    }
    if count == 0 && crate::acpi::cpu_count() == 0 {
        // No MADT: keep the old single-AP convention so a minimal machine still
        // boots. On QEMU the APIC IDs are 0 and 1.
        targets[0] = if bsp == 0 { 1 } else { 0 };
        count = 1;
    }

    print!("  apic ids        : bsp {bsp}");
    for &target in &targets[..count] {
        print!(", {target}");
    }
    println!();

    for (index, &target) in targets[..count].iter().enumerate() {
        let cpu_id = index + 1;
        start_ap(cpu_id, target, start);
        if crate::cpu::by_id(cpu_id).online.load(Ordering::Acquire) {
            println!("  smp             : cpu {cpu_id} online (apic {target})");
        } else {
            println!("  smp             : apic {target} did not come online");
        }
    }
}

/// Patch the per-AP fields, send INIT-SIPI-SIPI, and wait for the AP to report
/// itself online. The trampoline is reused only after the previous AP has left
/// it, so this is serialized by the caller.
fn start_ap(cpu_id: usize, target: u32, start: usize) {
    let stack_top = {
        // SAFETY: `AP_STACKS[cpu_id]` is a distinct static array element and
        // `cpu_id` is below `MAX_CPUS`.
        let stacks = core::ptr::addr_of_mut!(AP_STACKS) as *mut Stack;
        unsafe { stacks.add(cpu_id) as usize + AP_STACK_SIZE }
    };
    patch(
        core::ptr::addr_of!(ap_trampoline_stack) as usize,
        start,
        stack_top as u64,
    );
    patch(
        core::ptr::addr_of!(ap_trampoline_cpu) as usize,
        start,
        cpu_id as u64,
    );

    // Make the patched blob visible before the AP can fetch it.
    core::sync::atomic::fence(Ordering::SeqCst);

    apic::send_init(target);
    wait_ms(10);
    apic::send_sipi(target, TRAMP_VECTOR);
    wait_us(200);
    apic::send_sipi(target, TRAMP_VECTOR);

    let started = apic::pm_ticks();
    let timeout = apic::PM_FREQ as u32 * 2;
    while !crate::cpu::by_id(cpu_id).online.load(Ordering::Acquire) {
        if apic::pm_elapsed(started) > timeout {
            return;
        }
        core::hint::spin_loop();
    }
}

/// Remove the low identity map after every AP is online and make the other
/// CPUs drop their stale translations.
///
/// Runs on the BSP with interrupts disabled. From this point on the kernel
/// reaches physical memory only through the higher-half direct map.
pub fn drop_identity() {
    crate::memory::drop_identity();
    if tlb_shootdown().is_none() {
        println!("  identity map    : shootdown unavailable; low mappings retained remotely");
        return;
    }

    assert_eq!(
        crate::memory::translate(0x1000),
        None,
        "identity map still present"
    );
    println!("  identity map    : dropped");
}

/// Flush stale translations on every other online CPU and return the
/// acknowledged generation. The initiator gate is atomic and nonblocking: a
/// concurrent caller fails closed without holding an IRQ-disabling lock.
pub fn tlb_shootdown() -> Option<u64> {
    if TLB_SHOOTDOWN_ACTIVE
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return None;
    }

    let generation = NEXT_TLB_GENERATION.fetch_add(1, Ordering::AcqRel);
    if generation == 0 || generation == u64::MAX {
        TLB_SHOOTDOWN_ACTIVE.store(false, Ordering::Release);
        return None;
    }
    ACTIVE_TLB_GENERATION.store(generation, Ordering::Release);

    // Collect online CPUs before touching the local APIC: boot-time revocations
    // run before `time::init` maps the APIC page, and no remote CPU exists yet.
    let mut online = [0u32; MAX_CPUS];
    let mut online_count = 0usize;
    for id in 0..MAX_CPUS {
        let cpu = crate::cpu::by_id(id);
        if cpu.online.load(Ordering::Acquire) && online_count < MAX_CPUS {
            online[online_count] = cpu.apic_id.load(Ordering::Acquire);
            online_count += 1;
        }
    }
    crate::domain::tag_tlb_quarantine(generation);
    if online_count == 0 {
        TLB_SHOOTDOWN_ACTIVE.store(false, Ordering::Release);
        return Some(generation);
    }

    let sender = apic::id();
    let mut targets = [0u32; MAX_CPUS];
    let mut target_count = 0;
    for &apic_id in &online[..online_count] {
        if apic_id != sender {
            targets[target_count] = apic_id;
            target_count += 1;
        }
    }
    if target_count == 0 {
        TLB_SHOOTDOWN_ACTIVE.store(false, Ordering::Release);
        return Some(generation);
    }

    apic::broadcast_tlb_shootdown(generation);
    let start = apic::pm_ticks();
    loop {
        let complete = targets[..target_count]
            .iter()
            .all(|&target| apic::tlb_ack_generation(target) >= generation);
        if complete {
            TLB_SHOOTDOWN_ACTIVE.store(false, Ordering::Release);
            return Some(generation);
        }
        if apic::pm_elapsed(start) > (apic::PM_FREQ / 10) as u32 {
            TLB_SHOOTDOWN_ACTIVE.store(false, Ordering::Release);
            return None;
        }
        core::hint::spin_loop();
    }
}

/// Generation that a mapping quarantined during an active request must wait
/// beyond. Zero means no request is currently active.
pub fn quarantine_after_generation() -> u64 {
    if TLB_SHOOTDOWN_ACTIVE.load(Ordering::Acquire) {
        ACTIVE_TLB_GENERATION
            .load(Ordering::Acquire)
            .saturating_add(1)
    } else {
        0
    }
}

/// Deterministic boot-time check of the shootdown gate and generation tags.
///
/// Runs after AP bring-up, so the real shootdown broadcasts and waits for
/// acknowledgements. The in-flight case is injected because the gate is only
/// held during a broadcast: it proves a second caller fails closed instead of
/// sharing a generation, and that a mapping quarantined at that instant is
/// tagged with the following generation.
pub fn self_test() {
    TLB_SHOOTDOWN_ACTIVE.store(true, Ordering::Release);
    assert!(
        tlb_shootdown().is_none(),
        "tlbm: overlapping shootdown admitted"
    );
    let in_flight = ACTIVE_TLB_GENERATION.load(Ordering::Acquire);
    assert_eq!(
        quarantine_after_generation(),
        in_flight.saturating_add(1),
        "tlbm: wrong quarantine tag during an active generation"
    );
    TLB_SHOOTDOWN_ACTIVE.store(false, Ordering::Release);
    assert_eq!(
        quarantine_after_generation(),
        0,
        "tlbm: quarantine tag while idle"
    );

    let first = tlb_shootdown().expect("tlbm: shootdown");
    let second = tlb_shootdown().expect("tlbm: second shootdown");
    assert!(second > first, "tlbm: generation did not advance");
    println!("    tlbm   : ok (generation ack, quarantine, overlap)");
}

fn wait_pm(ticks: u32) {
    let start = apic::pm_ticks();
    while apic::pm_elapsed(start) < ticks {
        core::hint::spin_loop();
    }
}

fn wait_ms(ms: u32) {
    wait_pm(((apic::PM_FREQ / 1000) as u32).saturating_mul(ms).max(1));
}

fn wait_us(us: u32) {
    wait_pm(((apic::PM_FREQ / 1_000_000) as u32).saturating_mul(us).max(1));
}
