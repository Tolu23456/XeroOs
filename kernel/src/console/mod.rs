use crate::sync::SpinLock;

mod serial;

use serial::Serial;

static SERIAL: SpinLock<Serial> = SpinLock::new(Serial::new());

/// A second, unlocked writer reserved for the panic path. It is initialised
/// alongside the main console, but never takes the lock.
static mut PANIC_SERIAL: Serial = Serial::new();

pub fn init() {
    SERIAL.lock().init();
    // SAFETY: called once during single-threaded boot before any panic can race.
    unsafe { (&mut *core::ptr::addr_of_mut!(PANIC_SERIAL)).init() };
}

pub fn _print(args: core::fmt::Arguments<'_>) {
    use core::fmt::Write;
    let _ = SERIAL.lock().write_fmt(args);
}

/// Write raw bytes, translating newlines to CRLF.
pub fn write_bytes(bytes: &[u8]) {
    SERIAL.lock().write_bytes(bytes);
}

pub fn force_print(args: core::fmt::Arguments<'_>) {
    use core::fmt::Write;
    // SAFETY: best-effort panic output; racing with _print is acceptable here
    // and strictly better than deadlocking on the console lock.
    unsafe {
        let serial = &mut *core::ptr::addr_of_mut!(PANIC_SERIAL);
        let _ = serial.write_fmt(args);
    }
}
