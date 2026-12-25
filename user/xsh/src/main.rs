#![no_std]
#![no_main]

//! A small script shell for the first Rust userland.
//!
//! There is no ring-3 console input yet, so `xsh` takes a script file name or
//! one command from `argv`. Built-ins:
//!
//! ```text
//! echo <words...>
//! cat <file...>
//! run <file> [args...]
//! linux <file> [args...]
//! ```
//!
//! `run` loads a native static ELF into a mapped memory object, spawns it with
//! the shell's directory handle and the requested `argv`, waits, and reports
//! the exit status. `linux` loads a Linux-personality executable the same way
//! and passes the shell's directory handle as the child's root capability, so
//! the pinned busybox (`bin/xh`) and any other Linux ELF run without gaining
//! authority beyond the shell's subtree. The image buffer is a fixed 192 KiB
//! (the kernel's own spawn ceiling), so a larger or empty file is refused
//! rather than truncated. The script buffer is fixed too, so a script cannot
//! grow without a bound.

use libxero::{
    close, job_create, job_kill, map, memory_create, open, print, println, read,
    spawn_elf_linux_args, spawn_fds_args_in, unmap, wait, write, BootInfo, MAX_ARGS,
};

const O_READ: u64 = 1;
const SCRIPT_MAX: usize = 2048;
/// The kernel refuses one file I/O larger than this.
const IO_CHUNK: usize = 1024;
/// The kernel's `MAX_IMAGE_BYTES` ceiling. The pinned busybox is 165,664
/// bytes, so 64 KiB was not enough; 192 KiB is the largest image `SYS_SPAWN_ELF`
/// accepts and 48 pages cover it exactly.
const IMAGE_BYTES: usize = 192 * 1024;
const IMAGE_PAGES: u64 = 48;
/// A free address between the static image (`0x400000`) and the stack.
const IMAGE_ADDR: u64 = 0x0100_0000;
const EMPTY: &[u8] = b"";
const SCRIPT: &[u8] = b"script";

#[no_mangle]
pub extern "C" fn xero_main(boot: &BootInfo) -> i32 {
    let Some(dir) = boot.handle(0) else {
        let _ = write(b"xsh: no directory handle\n");
        return 2;
    };
    if boot.argc() < 2 {
        usage();
        return 2;
    }

    if boot.arg(1) == Some(SCRIPT) {
        let Some(name) = boot.arg(2) else {
            usage();
            return 2;
        };
        return run_script(dir, name);
    }

    let mut tokens: [&[u8]; MAX_ARGS] = [EMPTY; MAX_ARGS];
    let mut count = 0;
    for arg in boot.args().skip(1) {
        if count == MAX_ARGS {
            let _ = write(b"xsh: too many arguments\n");
            return 2;
        }
        tokens[count] = arg;
        count += 1;
    }
    dispatch(dir, &tokens[..count])
}

/// Execute one tokenized command.
fn dispatch(dir: u64, tokens: &[&[u8]]) -> i32 {
    let Some(command) = tokens.first() else {
        return 0;
    };
    if *command == b"echo" {
        echo(&tokens[1..])
    } else if *command == b"cat" {
        cat(dir, &tokens[1..])
    } else if *command == b"run" {
        run(dir, &tokens[1..])
    } else if *command == b"linux" {
        linux(dir, &tokens[1..])
    } else {
        let _ = write(b"xsh: unknown command ");
        let _ = write(command);
        let _ = write(b"\n");
        127
    }
}

fn echo(args: &[&[u8]]) -> i32 {
    // Build one line so concurrent domains cannot interleave a partial word
    // into the marker the boot test looks for.
    let mut line = [0u8; 256];
    let mut len = 0;
    for (index, arg) in args.iter().enumerate() {
        if index != 0 {
            push(&mut line, &mut len, b" ");
        }
        push(&mut line, &mut len, arg);
    }
    push(&mut line, &mut len, b"\n");
    let _ = write(&line[..len]);
    0
}

/// Append `bytes`, stopping at the end of `line`.
fn push(line: &mut [u8], len: &mut usize, bytes: &[u8]) {
    let end = (*len + bytes.len()).min(line.len());
    let start = *len;
    if start < end {
        line[start..end].copy_from_slice(&bytes[..end - start]);
        *len = end;
    }
}

fn cat(dir: u64, args: &[&[u8]]) -> i32 {
    if args.is_empty() {
        usage();
        return 2;
    }
    let mut buf = [0u8; 256];
    for name in args {
        let file = match open(dir, name, O_READ) {
            Ok(file) => file,
            Err(_) => {
                let _ = write(b"xsh: cat: open failed\n");
                return 1;
            }
        };
        loop {
            match read(file, &mut buf) {
                Ok(0) => break,
                Ok(count) => {
                    if write(&buf[..count]).is_err() {
                        let _ = close(file);
                        return 1;
                    }
                }
                Err(_) => {
                    let _ = close(file);
                    return 1;
                }
            }
        }
        if close(file).is_err() {
            return 1;
        }
    }
    0
}

fn run(dir: u64, args: &[&[u8]]) -> i32 {
    run_loaded(dir, args, false)
}

fn linux(dir: u64, args: &[&[u8]]) -> i32 {
    run_loaded(dir, args, true)
}

fn run_loaded(dir: u64, args: &[&[u8]], linux: bool) -> i32 {
    if args.is_empty() {
        usage();
        return 2;
    }
    let memory = match memory_create(IMAGE_PAGES) {
        Ok(memory) => memory,
        Err(_) => {
            let _ = write(b"xsh: run: memory\n");
            return 1;
        }
    };
    if map(memory, IMAGE_ADDR, true, false).is_err() {
        let _ = close(memory);
        let _ = write(b"xsh: run: map\n");
        return 1;
    }

    // SAFETY: the kernel just mapped `IMAGE_PAGES` writable pages at
    // `IMAGE_ADDR`, and this program is the only user of that range.
    let image = unsafe {
        core::slice::from_raw_parts_mut(IMAGE_ADDR as *mut u8, IMAGE_BYTES)
    };
    let file = match open(dir, args[0], O_READ) {
        Ok(file) => file,
        Err(_) => {
            release_image(memory);
            let _ = write(b"xsh: run: open failed\n");
            return 1;
        }
    };
    let mut len = 0;
    let mut too_large = false;
    loop {
        if len == IMAGE_BYTES {
            // The buffer is exactly full. A file that ends here is valid; one
            // with another byte waiting is over the kernel's image cap and is
            // refused instead of silently truncated.
            let mut probe = [0u8; 1];
            match read(file, &mut probe) {
                Ok(0) => break,
                Ok(_) => {
                    too_large = true;
                    break;
                }
                Err(_) => {
                    let _ = close(file);
                    release_image(memory);
                    return 1;
                }
            }
        }
        let want = core::cmp::min(IMAGE_BYTES - len, IO_CHUNK);
        match read(file, &mut image[len..len + want]) {
            Ok(0) => break,
            Ok(count) => len += count,
            Err(_) => {
                let _ = close(file);
                release_image(memory);
                return 1;
            }
        }
    }
    let _ = close(file);
    if too_large {
        release_image(memory);
        let _ = write(b"xsh: run: image too large\n");
        return 1;
    }

    if len == 0 {
        release_image(memory);
        let _ = write(b"xsh: run: empty image\n");
        return 1;
    }

    // Run the command in its own job. The child and every process it starts
    // are then charged together, so a runaway application cannot spend the
    // shell's share or the boot job's CPU. The limits are requests; the kernel
    // clamps them to what this job has left and to the per-job ring-3 ceiling.
    let job = match job_create(b"xsh-run", u64::MAX, u64::MAX, u64::MAX) {
        Ok(job) => job,
        Err(code) => {
            release_image(memory);
            print!("xsh: run: job failed ({})\n", code);
            return 1;
        }
    };

    let spawned = if linux {
        // `dir` is the shell's only filesystem capability. The kernel installs
        // it as the Linux child's root, so absolute paths such as `/bin/xh`
        // resolve inside the same subtree and nowhere else.
        spawn_elf_linux_args(&image[..len], job, dir, args)
    } else {
        spawn_fds_args_in(&image[..len], job, &[dir], args)
    };
    let process = match spawned {
        Ok(process) => process,
        Err(code) => {
            let _ = close(job);
            release_image(memory);
            print!("xsh: run: spawn failed ({})\n", code);
            return 1;
        }
    };
    let _ = write(b"xsh: run: isolated job\n");
    let status = wait(process, 0);
    // A command's descendants do not outlive the command. Killing the whole
    // job also reclaims anything the image spawned and never waited for.
    let _ = job_kill(job);
    let _ = close(process);
    let _ = close(job);
    release_image(memory);
    match status {
        Ok(code) => {
            println!("xsh: child exit {}", code);
            if code == 0 {
                0
            } else {
                1
            }
        }
        Err(code) => {
            print!("xsh: wait failed ({})\n", code);
            1
        }
    }
}

fn release_image(memory: u64) {
    let _ = unmap(IMAGE_ADDR, IMAGE_PAGES);
    let _ = close(memory);
}

fn run_script(dir: u64, name: &[u8]) -> i32 {
    let mut source = [0u8; SCRIPT_MAX];
    let file = match open(dir, name, O_READ) {
        Ok(file) => file,
        Err(_) => {
            let _ = write(b"xsh: script: open failed\n");
            return 1;
        }
    };
    let mut len = 0;
    loop {
        if len == SCRIPT_MAX {
            // The buffer is full. A file that ends exactly here is valid; only
            // a byte still waiting past the limit makes the script too long.
            let mut probe = [0u8; 1];
            match read(file, &mut probe) {
                Ok(0) => break,
                Ok(_) => {
                    let _ = close(file);
                    let _ = write(b"xsh: script: too long\n");
                    return 1;
                }
                Err(_) => {
                    let _ = close(file);
                    return 1;
                }
            }
        }
        let want = core::cmp::min(SCRIPT_MAX - len, IO_CHUNK);
        match read(file, &mut source[len..len + want]) {
            Ok(0) => break,
            Ok(count) => len += count,
            Err(_) => {
                let _ = close(file);
                return 1;
            }
        }
    }
    let _ = close(file);

    let mut status = 0;
    for line in source[..len].split(|&byte| byte == b'\n') {
        let line = trim(line);
        if line.is_empty() || line[0] == b'#' {
            continue;
        }

        let mut tokens: [&[u8]; MAX_ARGS] = [EMPTY; MAX_ARGS];
        let mut count = 0;
        let mut overflow = false;
        for token in line.split(|&byte| byte == b' ' || byte == b'\t') {
            if token.is_empty() {
                continue;
            }
            if count == MAX_ARGS {
                // Do not run the prefix of a line that overflowed: the user
                // asked for more arguments than the shell can pass, so the
                // command is rejected as a whole rather than truncated.
                let _ = write(b"xsh: too many arguments\n");
                status = 2;
                overflow = true;
                break;
            }
            tokens[count] = token;
            count += 1;
        }
        if count == 0 || overflow {
            continue;
        }
        let code = dispatch(dir, &tokens[..count]);
        if code != 0 {
            status = code;
        }
    }
    status
}

fn trim(mut line: &[u8]) -> &[u8] {
    while let [first, rest @ ..] = line {
        if first.is_ascii_whitespace() {
            line = rest;
        } else {
            break;
        }
    }
    while let [rest @ .., last] = line {
        if last.is_ascii_whitespace() {
            line = rest;
        } else {
            break;
        }
    }
    line
}

fn usage() {
    let _ = write(b"xsh: usage: xsh script <file> | echo <words> | cat <file> | run <file> [args] | linux <file> [args]\n");
}
