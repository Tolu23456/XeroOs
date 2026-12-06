#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

#[macro_use]
mod macros;

mod arch;
mod console;
mod sync;

use core::panic::PanicInfo;

/// First Rust code to run, called from the 64-bit boot stub.
///
/// `magic` and `mbi` are the multiboot v1 handoff values.
#[no_mangle]
pub extern "C" fn kernel_main(magic: u32, mbi: u32) -> ! {
    console::init();

    println!();
    println!("xero: M0 -- booting");
    println!("  multiboot magic : {magic:#010x}");
    println!("  multiboot info  : {mbi:#010x}");
    println!("  cpu mode        : x86_64 long mode");
    println!("xero: alive");
    println!();

    arch::halt_loop()
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    // Panic may fire while the console lock is held, so use an unlocked path.
    console::force_print(format_args!("xero: PANIC: {info}\n"));
    arch::halt_loop()
}
