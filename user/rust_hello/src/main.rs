//! The first Rust user program.
//!
//! When loaded with an inherited directory handle it opens `hello`, reads it,
//! seeks to the middle, reads the rest, and closes it. It then prints exactly
//! `xero: rust userland ok` and exits 0. The same image is also loaded by the
//! plain `SYS_SPAWN_ELF` path, which has no inherited handle; that run only has
//! to load and exit 0.
//!
//! Failure stages are distinct exit statuses so a failed boot is diagnosable
//! without printing anything extra.

#![no_std]
#![no_main]

use libxero::{close, open, read, seek, write, BootInfo};

/// Length of `hello from tmpfs\n`, the seeded file the probe inherits.
const HELLO_LEN: usize = 17;
const HELLO: &[u8] = b"hello from tmpfs\n";
const HELLO_TAIL: &[u8] = b"from tmpfs\n";
const MARKER: &[u8] = b"xero: rust userland ok\n";

const O_READ: u64 = 1;

#[no_mangle]
pub extern "C" fn xero_main(boot: &BootInfo) -> i32 {
    let Some(dir) = boot.handle(0) else {
        // Plain SYS_SPAWN_ELF: there is no namespace or directory to open.
        return 0;
    };
    match demo(dir) {
        Ok(()) => {
            let _ = write(MARKER);
            0
        }
        Err(stage) => stage,
    }
}

/// Open, read, seek, read, close. Each error maps to its stage number.
fn demo(dir: u64) -> Result<(), i32> {
    let file = open(dir, b"hello", O_READ).map_err(|_| 1)?;
    let mut buf = [0u8; 32];

    let count = read(file, &mut buf).map_err(|_| 2)?;
    if count != HELLO_LEN || buf[..HELLO_LEN] != *HELLO {
        let _ = close(file);
        return Err(3);
    }

    if seek(file, 6, 0).map_err(|_| 4)? != 6 {
        let _ = close(file);
        return Err(5);
    }

    let count = read(file, &mut buf).map_err(|_| 6)?;
    if count != HELLO_TAIL.len() || buf[..count] != *HELLO_TAIL {
        let _ = close(file);
        return Err(7);
    }

    // A closed description must stop working; the demo only needs the close
    // itself to succeed here.
    close(file).map_err(|_| 8)?;
    Ok(())
}
