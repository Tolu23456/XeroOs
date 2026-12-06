//! Application-processor bring-up.
//!
//! The BSP copies a small real-mode trampoline to physical `0x7000`, patches in
//! the kernel PML4, an AP stack, and the Rust entry point, then sends
//! INIT-SIPI-SIPI to the next local APIC. The AP walks real → protected → long
//! mode and enters `ap_entry`, which installs its per-CPU state and starts its
//! own scheduler.
//!
//! M3 assumes QEMU's default APIC IDs (0 for the BSP, 1 for the AP) and starts a
//! single AP. MADT parsing and a full APIC-ID map come with device discovery.

use core::sync::atomic::Ordering;

use crate::arch::x86_64::apic;
use crate::memory;
use crate::thread;

const TRAMP_BASE: usize = 0x7000;
const TRAMP_VECTOR: u8 = (TRAMP_BASE >> 12) as u8;
const AP_CPU: usize = 1;
const AP_STACK_SIZE: usize = 16 * 1024;

#[repr(C, align(16))]
struct Stack([u8; AP_STACK_SIZE]);

/// Bootstrap stack for the AP. It is used only until `start_cpu` switches to
/// the AP's idle thread.
static mut AP_STACK: Stack = Stack([0; AP_STACK_SIZE]);

extern "C" {
    static ap_trampoline_start: u8;
    static ap_trampoline_end: u8;
    static ap_trampoline_pml4: u8;
    static ap_trampoline_stack: u8;
    static ap_trampoline_entry: u8;
    static ap_trampoline_cpu: u8;
}

/// First Rust code to run on an AP, in long mode on `AP_STACK`.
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

/// Start the second CPU. Runs on the BSP with interrupts disabled.
pub fn init() {
    // SAFETY: the trampoline symbols delimit a read-only blob in the kernel
    // image; 0x7000 is reserved below and identity mapped.
    unsafe {
        let start = core::ptr::addr_of!(ap_trampoline_start) as usize;
        let end = core::ptr::addr_of!(ap_trampoline_end) as usize;
        let len = end - start;
        assert!(len <= 4096, "AP trampoline is larger than one page");

        core::ptr::copy_nonoverlapping(start as *const u8, TRAMP_BASE as *mut u8, len);
        memory::reserve(TRAMP_BASE, 4096);

        let patch = |symbol: usize, value: u64| {
            let offset = symbol - start;
            core::ptr::write_volatile((TRAMP_BASE + offset) as *mut u64, value);
        };

        let stack_top = core::ptr::addr_of!(AP_STACK) as usize + AP_STACK_SIZE;
        patch(
            core::ptr::addr_of!(ap_trampoline_pml4) as usize,
            memory::pml4_phys() as u64,
        );
        patch(
            core::ptr::addr_of!(ap_trampoline_stack) as usize,
            stack_top as u64,
        );
        patch(
            core::ptr::addr_of!(ap_trampoline_entry) as usize,
            ap_entry as *const () as usize as u64,
        );
        patch(
            core::ptr::addr_of!(ap_trampoline_cpu) as usize,
            AP_CPU as u64,
        );
    }

    // Make the patched blob visible before the AP can fetch it.
    core::sync::atomic::fence(Ordering::SeqCst);

    let bsp = apic::id();
    crate::cpu::by_id(0).apic_id.store(bsp, Ordering::Relaxed);
    let target = if bsp == 0 { 1 } else { 0 };
    println!("  apic ids        : bsp {}, ap {}", bsp, target);

    apic::send_init(target);
    wait_ms(10);
    apic::send_sipi(target, TRAMP_VECTOR);
    wait_us(200);
    apic::send_sipi(target, TRAMP_VECTOR);

    let start = apic::pm_ticks();
    let timeout = apic::PM_FREQ as u32 * 2;
    while !crate::cpu::by_id(AP_CPU).online.load(Ordering::Acquire) {
        if apic::pm_elapsed(start) > timeout {
            println!("  smp             : ap did not come online");
            return;
        }
        core::hint::spin_loop();
    }
    println!("  smp             : ap {} online", AP_CPU);
}

/// Remove the low identity map after every AP is online and make the other
/// CPUs drop their stale translations.
///
/// Runs on the BSP with interrupts disabled. From this point on the kernel
/// reaches physical memory only through the higher-half direct map.
pub fn drop_identity() {
    crate::memory::drop_identity();
    apic::broadcast_tlb_shootdown();

    let expected = crate::cpu::online_count().saturating_sub(1) as u32;
    let start = apic::pm_ticks();
    while apic::tlb_acks() < expected {
        if apic::pm_elapsed(start) > apic::PM_FREQ as u32 {
            println!("  identity map    : shootdown timeout");
            return;
        }
        core::hint::spin_loop();
    }

    assert_eq!(
        crate::memory::translate(0x1000),
        None,
        "identity map still present"
    );
    println!("  identity map    : dropped");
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
