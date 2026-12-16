#![no_std]
#![no_main]
#![feature(alloc_error_handler)]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use alloc::sync::Arc;

#[macro_use]
mod macros;

mod acpi;
mod arch;
mod bench;
mod cap;
mod console;
mod cpu;
mod device;
mod domain;
mod elf;
mod fs;
mod fsproxy;
mod ipc;
mod iommu;
mod irq;
mod job;
mod linux;
mod memory;
mod pci;
mod process;
mod signal;
mod smp;
mod sync;
mod sys;
mod thread;
mod time;
mod user;

use core::panic::PanicInfo;

/// First Rust code to run, called from the 64-bit boot stub.
///
/// `magic` and `mbi` are the multiboot v1 handoff values.
#[no_mangle]
pub extern "C" fn kernel_main(magic: u32, mbi: u32) -> ! {
    console::init();

    println!();
    println!("xero: M3 -- threads & SMP");
    println!("  multiboot magic : {magic:#010x}");
    println!("  multiboot info  : {mbi:#010x}");
    println!("  cpu mode        : x86_64 long mode");

    if magic != 0x2BAD_B002 {
        panic!("bad multiboot magic: {magic:#010x}");
    }

    // The 64-bit entry jumps from its physical alias to the linked higher-half
    // address. If this fails, every later absolute reference would be suspect.
    let here = kernel_main as *const () as usize;
    assert!(
        here >= memory::KERNEL_BASE,
        "kernel is not running from the higher half"
    );
    println!("  kernel base     : {:#018x}", memory::KERNEL_BASE);
    println!("  running at      : {here:#018x}");

    // Replace the boot stub's low GDT. Interrupt delivery reads the GDT, so it
    // must live above KERNEL_BASE before the identity map is dropped. This must
    // precede `thread::init`, which installs the GS base.
    arch::x86_64::gdt::init();
    arch::x86_64::gdt::load(0);

    // The kernel image is mapped with per-section permissions during
    // `memory::init`, so NX and WP must be enabled before that runs.
    arch::x86_64::enable_nx();
    memory::init(mbi);
    if acpi::init(mbi) {
        print!("  acpi            : ok ({} cpus", acpi::cpu_count());
        for index in 0..acpi::cpu_count() {
            print!(", apic {}", acpi::cpu_apic_id(index).unwrap_or(0));
        }
        match acpi::ioapic_address() {
            Some(address) => println!(", ioapic {address:#x})"),
            None => println!(", no ioapic)"),
        }
    } else {
        println!("  acpi            : not present");
    }
    // The multi-unit DMAR parser is deterministic, so it is checked on every
    // boot, including a machine that supplied no DMAR table at all.
    assert!(acpi::dmar_parser_test(), "acpi: DMAR multi-unit parser");
    if pci::init() {
        pci::self_test();
    } else {
        println!("  pci             : not present");
    }
    if iommu::init() {
        match iommu::summary() {
            Some((levels, domains, coherent)) => println!(
                "  iommu           : ok ({} unit(s), vt-d {levels}-level, {domains} domains, coherent={coherent})",
                iommu::unit_count()
            ),
            None => println!("  iommu           : ok"),
        }
        match iommu::self_test() {
            Ok(()) => println!("  iommu dma       : ok (context, fault, reuse, revoke, lineage)"),
            Err(stage) => println!("  iommu dma       : FAIL ({stage})"),
        }
    } else {
        println!("  iommu           : not present");
    }
    domain::init();
    domain::self_test();
    elf::self_test();
    cap::self_test();
    fsproxy::self_test();
    fs::self_test();
    process::self_test();
    job::self_test();
    user::self_test();
    linux::self_test();

    // Turn on WP, NX, and (where available) SMEP/SMAP before any user mapping
    // exists. The self-tests above run without SMAP so they can read user pages
    // from ring 0 to prove the CR3 switch.
    let features = arch::x86_64::enable_hardening();
    assert!(features.nx, "hardening: CPU lacks NX support");
    println!(
        "  hardening       : wp, nx, smep={}, smap={}",
        features.smep, features.smap
    );

    // NX and WP are on now, so the device self-test can validate the MMIO page
    // flags -- including NX -- against the same mechanism a driver will use.
    if device::self_test() {
        println!("  dev             : ok (uncached, non-executable mmio)");
    } else {
        println!("  dev             : FAIL");
    }

    // Interrupts stay disabled through scheduler and AP bring-up. The timer is
    // armed before the AP starts but is not delivered until `time::start`.
    arch::x86_64::interrupts::init();
    sys::init();
    sys::self_test();
    thread::init();
    memory::cache_self_test();
    thread::self_test();
    ipc::self_test();
    time::init();
    if irq::init() {
        println!("  ioapic          : ok ({} gsis)", crate::arch::x86_64::ioapic::max_gsi() + 1);
    } else {
        println!("  ioapic          : not present");
    }
    smp::init();
    // The AP trampoline is finished; from here the kernel reaches physical
    // memory only through the higher-half direct map.
    smp::drop_identity();
    smp::self_test();
    time::start();

    thread::spawn("worker-a", bench::worker, 0);
    thread::spawn("worker-b", bench::worker, 1);
    assert!(
        fs::concurrent_read_transaction_self_test(),
        "fs read transaction concurrency test failed"
    );

    // Each ring-3 test gets its own address space and KPTI root. The thread
    // owns the domain, so reaping it frees the user pages and page tables.
    let ring3 = Arc::new(
        domain::Domain::with_address_space(1, "ring3", 64, 128)
            .expect("ring3: address space"),
    );
    let ring3_fault = Arc::new(
        domain::Domain::with_address_space(2, "ring3-fault", 64, 128)
            .expect("ring3-fault: address space"),
    );
    let ring3_nx = Arc::new(
        domain::Domain::with_address_space(3, "ring3-nx", 64, 128)
            .expect("ring3-nx: address space"),
    );
    let init = Arc::new(
        domain::Domain::with_address_space(4, "init", 64, 128).expect("init: address space"),
    );
    // Exactly one manager is kernel-created and boot-installed in init.
    let manager = cap::Object::try_arc(|| cap::Object::FsManager(fsproxy::FsManager::new(init.id)))
        .expect("init: fs manager object budget");
    init.install_cap(manager, cap::Rights::MOUNT).expect("init: fs manager handle");
    let sysbench = Arc::new(
        domain::Domain::with_address_space(7, "sysbench", 64, 128).expect("sysbench: address space"),
    );
    let caps = Arc::new(
        domain::Domain::with_address_space(8, "caps", 64, 128).expect("caps: address space"),
    );
    thread::spawn_in(ring3, "ring3", sys::ring3_test, 0);
    thread::spawn_in(ring3_fault, "ring3-fault", sys::ring3_fault, 0);
    thread::spawn_in(ring3_nx, "ring3-nx", sys::ring3_nx, 0);
    thread::spawn_in(init.clone(), "init", sys::user_init, 0);
    thread::spawn_in(init, "fs-supervisor", sys::fs_supervisor, 0);
    thread::spawn_in(sysbench, "sysbench", sys::sysbench, 0);
    thread::spawn_in(caps, "caps", sys::caps, 0);

    // MMIO capability: a synthetic one-page device grant over a frame the
    // kernel owns. The ring-3 probe maps it uncached, reads the kernel's seed,
    // and writes a tag the monitor checks through the direct map. This proves
    // the syscall and mapping path without requiring a virtio function to be
    // attached to the test machine.
    let mmio = Arc::new(
        domain::Domain::with_address_space(9, "mmio", 64, 128).expect("mmio: address space"),
    );
    if let Some(phys) = memory::alloc_frame() {
        sys::mmio_prepare(phys);
        // The grant owns the device's interrupt as well as its BAR. The probe
        // maps the BAR and then waits on the same handle, proving the IRQ
        // authority travels with the device capability.
        let grant =
            device::DeviceGrant::synthetic_with_irq(phys, 4096, irq::grant_test_line());
        let object = cap::Object::try_arc(|| cap::Object::Device(grant))
            .expect("mmio: object budget");
        if let Some(handle) = mmio.install_cap(object, cap::Rights::DEVICE) {
            thread::spawn_in(mmio, "mmio", sys::mmio, handle as usize);
            irq::spawn_grant_firer();
        }
    }

    // DMA capability: the grant owns its own VT-d domain. The ring-3 probe
    // installs mappings through SYS_DMA_MAP and leaves one live while the
    // monitor walks the second-level table, then revokes the grant and proves
    // the context is gone. Without a remapping unit the grant has no domain,
    // so the probe is skipped and the monitor reports `not present`.
    let dma = Arc::new(
        domain::Domain::with_address_space(10, "dma", 64, 128).expect("dma: address space"),
    );
    let grant = device::DeviceGrant::synthetic_with_dma(0, 4096, 1);
    if grant.dma_ready() {
        if let Some(memory) = cap::MemoryObject::new(4, &dma) {
            let memory = Arc::new(memory);
            let device_handle = dma.install_cap(
                cap::Object::try_arc(|| cap::Object::Device(grant.clone()))
                    .expect("dma: device object budget"),
                cap::Rights::DEVICE,
            );
            let memory_handle = dma.install_cap(
                cap::Object::try_arc(|| cap::Object::Memory(memory.clone()))
                    .expect("dma: memory object budget"),
                cap::Rights::MEMORY,
            );
            if let (Some(device_handle), Some(memory_handle)) = (device_handle, memory_handle) {
                sys::dma_prepare(memory, grant.clone(), device_handle, memory_handle);
                thread::spawn_in(dma.clone(), "dma", sys::dma, 0);
            }
        }
    }

    // Real bus-mastering probe: QEMU's edu function is a genuine PCI function
    // with its own VT-d context. The kernel seeds a frame the driver is never
    // given and tells the probe its physical address; the probe points the
    // device at it. Translation must refuse both the read and the write, while
    // the legitimate copy through mapped buffers still arrives.
    if let Some(found) = pci::find(0x1234, 0x11e8) {
        let grant = device::DeviceGrant::from_pci(&found);
        if grant.dma_ready() && grant.bar(0).is_some() {
            if let Some(secret) = memory::alloc_frame() {
                let edu = Arc::new(
                    domain::Domain::with_address_space(11, "edu", 64, 128)
                        .expect("edu: address space"),
                );
                if let Some(object) = cap::MemoryObject::new(4, &edu) {
                    let object = Arc::new(object);
                    let device_handle = edu.install_cap(
                        cap::Object::try_arc(|| cap::Object::Device(grant.clone()))
                            .expect("edu: device object budget"),
                        cap::Rights::DEVICE,
                    );
                    let memory_handle = edu.install_cap(
                        cap::Object::try_arc(|| cap::Object::Memory(object.clone()))
                            .expect("edu: memory object budget"),
                        cap::Rights::MEMORY,
                    );
                    if let (Some(device_handle), Some(memory_handle)) =
                        (device_handle, memory_handle)
                    {
                        sys::edu_prepare(object, secret, device_handle, memory_handle);
                        thread::spawn_in(edu, "edu", sys::edu, 0);
                    } else {
                        memory::free_frame(secret);
                    }
                } else {
                    memory::free_frame(secret);
                }
            }
        }
    }

    // First real driver: a modern virtio console. Discovery parsed the
    // function's capability list; the kernel writes the register layout into a
    // shared page and hands ring 3 one grant carrying the BAR, the interrupt
    // line, and a private DMA domain. The driver builds a split virtqueue in
    // DMA memory and transmits a line the host writes to its chardev.
    if let Some(found) = pci::find(0x1AF4, 0x1043) {
        if let Some(caps) = pci::virtio_caps(found.address) {
            let grant = device::DeviceGrant::from_pci(&found);
            if grant.dma_ready() && caps.find(pci::VIRTIO_CAP_COMMON).is_some() {
                let domain = Arc::new(
                    domain::Domain::with_address_space(13, "virtio-console", 96, 192)
                        .expect("virtio-console: address space"),
                );
                if let Some(object) = cap::MemoryObject::new(9, &domain) {
                    let object = Arc::new(object);
                    let device_handle = domain.install_cap(
                        cap::Object::try_arc(|| cap::Object::Device(grant.clone()))
                            .expect("virtio-console: device object budget"),
                        cap::Rights::DEVICE,
                    );
                    let memory_handle = domain.install_cap(
                        cap::Object::try_arc(|| cap::Object::Memory(object.clone()))
                            .expect("virtio-console: memory object budget"),
                        cap::Rights::MEMORY,
                    );
                    if let (Some(device_handle), Some(memory_handle)) =
                        (device_handle, memory_handle)
                    {
                        if sys::console_prepare(object, caps, device_handle, memory_handle) {
                            thread::spawn_in(domain, "virtio-console", sys::console, 0);
                        }
                    }
                }
            }
        }
    }

    // Second real driver: a modern virtio block function. The driver reads
    // sector 0, whose first bytes the host writes into the disk image. The
    // monitor checks the DMA buffer directly against that signature, so success
    // proves a real device transaction, not just driver bookkeeping.
    if let Some(found) = pci::find(0x1AF4, 0x1042) {
        if let Some(caps) = pci::virtio_caps(found.address) {
            let grant = device::DeviceGrant::from_pci(&found);
            if grant.dma_ready() && caps.find(pci::VIRTIO_CAP_COMMON).is_some() {
                let domain = Arc::new(
                    domain::Domain::with_address_space(14, "virtio-block", 96, 192)
                        .expect("virtio-block: address space"),
                );
                if let Some(object) = cap::MemoryObject::new(5, &domain) {
                    let object = Arc::new(object);
                    let device_handle = domain.install_cap(
                        cap::Object::try_arc(|| cap::Object::Device(grant.clone()))
                            .expect("virtio-block: device object budget"),
                        cap::Rights::DEVICE,
                    );
                    let memory_handle = domain.install_cap(
                        cap::Object::try_arc(|| cap::Object::Memory(object.clone()))
                            .expect("virtio-block: memory object budget"),
                        cap::Rights::MEMORY,
                    );
                    if let (Some(device_handle), Some(memory_handle)) =
                        (device_handle, memory_handle)
                    {
                        if sys::block_prepare(
                            object,
                            caps,
                            device_handle,
                            memory_handle,
                            &domain,
                        ) {
                            thread::spawn_in(domain, "virtio-block", sys::block, 0);
                        }
                    }
                }
            }
        }
    }

    // Job budgets and kill: a ring-3 fork bomb is admitted only up to its job's
    // ceiling, cannot stop the probe that created it, and dies when the job is
    // killed.
    let jobs_domain = Arc::new(
        domain::Domain::with_address_space(15, "jobs", 64, 128).expect("jobs: address space"),
    );
    thread::spawn_in(jobs_domain, "jobs", sys::jobs, 0);

    // Files: a tmpfs reached only through directory capabilities. The probe
    // gets one read-only and one writable subtree, never the root.
    let files_domain = Arc::new(
        domain::Domain::with_address_space(16, "files", 64, 128).expect("files: address space"),
    );
    thread::spawn_in(files_domain, "files", sys::files, 0);

    // Fault signals: a ring-3 handler maps the page that faulted and returns
    // through SYS_SIGRETURN, so the faulting store retries and succeeds.
    let signals_domain = Arc::new(
        domain::Domain::with_address_space(21, "signals", 64, 128)
            .expect("signals: address space"),
    );
    thread::spawn_in(signals_domain, "signals", sys::signals, 0);

    // Asynchronous signals: a job owner posts SIGUSR1 to a child ELF, which
    // receives it at a return-to-user boundary, and a blocked wait returns
    // EINTR before the handler runs.
    let signals_async_domain = Arc::new(
        domain::Domain::with_address_space(22, "signals-async", 64, 128)
            .expect("signals-async: address space"),
    );
    thread::spawn_in(
        signals_async_domain,
        "signals-async",
        sys::signals_async,
        0,
    );

    // Alternate signal stacks: a handler runs inside a registered stack, a
    // fault inside it keeps the outer frame intact, and clearing the
    // registration falls back to the interrupted stack.
    let signals_altstack_domain = Arc::new(
        domain::Domain::with_address_space(24, "signals-altstack", 64, 128)
            .expect("signals-altstack: address space"),
    );
    thread::spawn_in(
        signals_altstack_domain,
        "signals-altstack",
        sys::signals_altstack,
        0,
    );

    // ELF64 loader: a ring-3 probe loads a real static executable, requires
    // status 0, and proves the loader rejects a bad header and a W^X segment.
    let elf_domain = Arc::new(
        domain::Domain::with_address_space(17, "elfprobe", 64, 128)
            .expect("elfprobe: address space"),
    );
    thread::spawn_in(elf_domain, "elfprobe", sys::elfprobe, 0);

    // Exec and inherited handles: the probe passes file descriptions to a
    // static ELF child, then replaces its own image and keeps its directory
    // handle across the exec.
    let exec_domain = Arc::new(
        domain::Domain::with_address_space(18, "execprobe", 64, 128)
            .expect("execprobe: address space"),
    );
    thread::spawn_in(exec_domain, "execprobe", sys::execprobe, 0);

    // Rust userland: a ring-3 assembly loader embeds a real Rust ELF built
    // against libxero, loads it through SYS_SPAWN_ELF and SYS_SPAWN_FDS, and
    // waits for status 0. The Rust program proves file I/O and the marker.
    let rust_domain = Arc::new(
        domain::Domain::with_address_space(19, "rustprobe", 64, 128)
            .expect("rustprobe: address space"),
    );
    thread::spawn_in(rust_domain, "rustprobe", sys::rustprobe, 0);

    // M11 Linux personality: a static ELF built for the Linux x86-64 ABI is
    // spawned with `PERSONALITY_LINUX`, runs its own syscall numbers, and exits
    // through the Linux `exit`.
    let linux_domain = Arc::new(
        domain::Domain::with_address_space(26, "linux", 64, 128)
            .expect("linux: address space"),
    );
    thread::spawn_in(linux_domain, "linux", sys::linuxprobe, 0);

    // M10 POSIX layer: a Rust program drives a descriptor table and path
    // operations over a writable tmpfs subtree from ring 3.
    let posix_domain = Arc::new(
        domain::Domain::with_address_space(25, "posixprobe", 64, 128)
            .expect("posixprobe: address space"),
    );
    thread::spawn_in(posix_domain, "posixprobe", sys::posixprobe, 0);

    // Scripted shell: a Rust `xsh` runs a seeded script, spawns a child with
    // arguments, waits, and reports its exit. There is no console input yet,
    // so the script stands in for typed commands.
    let shell_domain = Arc::new(
        domain::Domain::with_address_space(20, "shell", 64, 128)
            .expect("shell: address space"),
    );
    thread::spawn_in(shell_domain, "shell", sys::shell, 0);
    let mountprobe_domain = Arc::new(
        domain::Domain::with_address_space(23, "mountprobe", 64, 128)
            .expect("mountprobe: address space"),
    );
    thread::spawn_in(mountprobe_domain, "mountprobe", sys::mountprobe, 0);
    let fsphasec_domain = Arc::new(
        domain::Domain::with_address_space(24, "fsphasec", 64, 128)
            .expect("fsphasec: address space"),
    );
    thread::spawn_in(fsphasec_domain, "fsphasec", sys::fsphasec, 0);

    // Two domains share one endpoint through different capabilities: the
    // server gets RECV, the client gets SEND. Neither can do the other's job.
    let endpoint = cap::Object::try_arc(|| {
        cap::Object::Endpoint(ipc::Endpoint::new(ipc::DEFAULT_CAPACITY))
    })
    .expect("ipc: object budget");
    let ipc_server = Arc::new(
        domain::Domain::with_address_space(5, "ipc-server", 64, 128)
            .expect("ipc-server: address space"),
    );
    let ipc_client = Arc::new(
        domain::Domain::with_address_space(6, "ipc-client", 64, 128)
            .expect("ipc-client: address space"),
    );
    let server_handle = ipc_server
        .install_cap(endpoint.clone(), cap::Rights::RECV | cap::Rights::GRANT)
        .expect("ipc-server: receive handle");
    let client_handle = ipc_client
        .install_cap(endpoint, cap::Rights::SEND | cap::Rights::GRANT)
        .expect("ipc-client: send handle");
    thread::spawn_in(ipc_server, "ipc-server", sys::ipc_server, server_handle as usize);
    thread::spawn_in(ipc_client, "ipc-client", sys::ipc_client, client_handle as usize);

    // A kernel-side test forces the full-queue path so blocking is proven even
    // when the user programs happen to use the fast path.
    ipc::spawn_blocking_test();
    // First M8 step: a routed vector wakes a blocked driver thread.
    irq::spawn_self_test();

    // Spawn the monitor last. It waits for the probes, so queueing it after
    // every probe removes the window where it could start before the DMA
    // test thread exists and burn its verification deadline.
    thread::spawn("monitor", bench::monitor, 0);

    // The boot context is finished; idle takes over and the timer rotates the
    // workers. The monitor prints the final probes and `xero: alive`.
    thread::start_cpu()
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    // Panic may fire while the console lock is held, so use an unlocked path.
    console::force_print(format_args!("xero: PANIC: {info}\n"));
    arch::x86_64::disable_interrupts();
    arch::halt_loop()
}

#[alloc_error_handler]
fn alloc_error(layout: core::alloc::Layout) -> ! {
    panic!("allocation failed: {layout:?}");
}
