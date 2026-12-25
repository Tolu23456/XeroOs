use std::{env, fs, path::PathBuf, process::Command};

fn main() {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    let cc = env::var("CC").unwrap_or_else(|_| "gcc".into());

    // 64-bit entry stub.
    assemble(
        &cc,
        &manifest.join("entry64.S"),
        &out.join("entry64.o"),
        "entry64.S",
    );

    // AP bring-up trampoline (copied to low memory at runtime).
    assemble(
        &cc,
        &manifest.join("ap_trampoline.S"),
        &out.join("ap_trampoline.o"),
        "ap_trampoline.S",
    );

    // User programs: flat images linked at the domain's code base.
    // The bomb image is embedded in the jobs probe, so it is built first and
    // handed to the assembler as an absolute path.
    build_user_image(&cc, &manifest, &out, "bomb", &[]);
    build_user_image(&cc, &manifest, &out, "exit", &[]);
    build_user_image(&cc, &manifest, &out, "spawnin_child", &[]);
    // The ELF loader needs a real ELF64 executable, not a flat image. The probe
    // embeds this one, plus a copy whose executable LOAD segment is also
    // marked writable, to prove the kernel's W^X refusal.
    let hello = link_user_elf(&cc, &manifest, &out, "hello_elf", &[]);
    let wx = out.join("hello_elf_wx.elf");
    let hello_bytes = fs::read(&hello).expect("read hello ELF");
    fs::write(&wx, mark_segment_writable(&hello_bytes)).expect("failed to write the W^X ELF");

    // Exec and inherited handles need two more real ELF64 programs. The child
    // reads the file descriptions the loader puts on its stack; the exec payload
    // reopens a file through the directory handle that survived the exec.
    let child = link_user_elf(&cc, &manifest, &out, "fds_child", &[]);
    let exec = link_user_elf(&cc, &manifest, &out, "exec_elf", &[]);
    let exec_wx = out.join("exec_elf_wx.elf");
    let exec_bytes = fs::read(&exec).expect("read exec ELF");
    fs::write(&exec_wx, mark_segment_writable(&exec_bytes))
        .expect("failed to write the W^X exec ELF");

    // The asynchronous-signal probe embeds a second ELF that inherits one
    // shared memory object through `SYS_SPAWN_FDS`.
    let async_child = link_user_elf(&cc, &manifest, &out, "signals_async_child", &[]);

    // The Linux-personality probe is a static ELF that calls Linux syscall
    // numbers. It is never linked into a flat image: it has to arrive through
    // the same loader a real Linux executable does.
    link_user_elf(&cc, &manifest, &out, "linuxprobe", &[]);

    // The redirectors the Linux probe seeds as `/bin/xh`, `/bin/ls`, and
    // `/bin/cat`, plus the pinned busybox they re-exec (TASK-001). Symlinks
    // are outside M11, so the names are tiny redirector ELFs in front of one
    // shared copy of busybox. `xhstub` presents the `sh` applet name to
    // busybox; `bbstub` passes argv through for `ls` and `cat`.
    link_user_elf(&cc, &manifest, &out, "bbstub", &[]);
    link_user_elf(&cc, &manifest, &out, "xhstub", &[]);
    copy_pinned_busybox(&manifest, &out);

    // The Rust user images are built by the Makefile's separate user workspace,
    // before cargo takes the kernel workspace lock. Build.rs only copies the
    // finished ELFs so `include_bytes!` can embed them; it never invokes cargo.
    let rust_hello = copy_user_elf(&manifest, &out, "XERO_RUST_HELLO_ELF", "rust_hello.elf");
    let posixprobe = copy_user_elf(&manifest, &out, "XERO_POSIXPROBE_ELF", "posixprobe.elf");
    copy_user_elf(&manifest, &out, "XERO_BLKDRIVER_ELF", "blkdriver.elf");
    let xsh = copy_user_elf(&manifest, &out, "XERO_XSH_ELF", "xsh.elf");
    // The shell embeds the child ELF into the tmpfs; sys.rs includes this copy.
    copy_user_elf(&manifest, &out, "XERO_XSH_CHILD_ELF", "xsh_child.elf");
    // T6: the kernel spawns the filesystem servers and execs the supervisor.
    copy_user_elf(&manifest, &out, "XERO_FSSERVER_ELF", "fsserver.elf");
    copy_user_elf(&manifest, &out, "XERO_FSSUPERVISOR_ELF", "fssupervisor.elf");
    copy_user_elf(&manifest, &out, "XERO_FSCLIENT_ELF", "fsclient.elf");
    copy_user_elf(&manifest, &out, "XERO_FSTHREADBOMB_ELF", "fsthreadbomb.elf");
    copy_user_elf(&manifest, &out, "XERO_FSREADER_ELF", "fsreader.elf");

    for name in [
        "init",
        "ipc_server",
        "ipc_client",
        "sysbench",
        "caps",
        "mmio",
        "dma",
        "edu",
        "virtio_console",
        "jobs",
        "files",
        "elfprobe",
        "execprobe",
        "rustprobe",
        "posixprobe",
        "shellprobe",
        "signals",
        "signals_async",
        "signals_altstack",
        "mountprobe",
        "fsphasec",
    ] {
        let extra = match name {
            "jobs" => vec![
                format!("-DBOMB_BIN=\"{}\"", out.join("bomb.bin").display()),
                format!("-DEXIT_BIN=\"{}\"", out.join("exit.bin").display()),
                format!(
                    "-DSPAWNIN_BIN=\"{}\"",
                    out.join("spawnin_child.bin").display()
                ),
            ],
            "elfprobe" => vec![
                format!("-DELF_BIN=\"{}\"", hello.display()),
                format!("-DWX_ELF_BIN=\"{}\"", wx.display()),
            ],
            "execprobe" => vec![
                format!("-DCHILD_ELF=\"{}\"", child.display()),
                format!("-DEXEC_ELF=\"{}\"", exec.display()),
                format!("-DWX_EXEC_ELF=\"{}\"", exec_wx.display()),
            ],
            "rustprobe" => vec![format!("-DRUST_ELF=\"{}\"", rust_hello.display())],
            "posixprobe" => vec![format!("-DPOSIX_ELF=\"{}\"", posixprobe.display())],
            "shellprobe" => vec![format!("-DXSH_ELF=\"{}\"", xsh.display())],
            "signals_async" => vec![format!(
                "-DASYNC_CHILD_ELF=\"{}\"",
                async_child.display()
            )],
            _ => Vec::new(),
        };
        build_user_image(&cc, &manifest, &out, name, &extra);
    }

    // Generate one interrupt stub per vector. Vectors that push an error code
    // on the CPU's behalf must not push a dummy one.
    let isr_src = out.join("interrupts.S");
    let mut asm = String::new();
    asm.push_str(".intel_syntax noprefix\n.section .text\n");
    asm.push_str(".global isr_common\n.type isr_common, @function\nisr_common:\n");
    // Save the general-purpose registers first; the kernel stack is mapped in
    // both the full and the KPTI root, so these pushes are safe either way.
    for reg in [
        "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "r8", "r9", "r10", "r11", "r12",
        "r13", "r14", "r15",
    ] {
        asm.push_str(&format!("    push {reg}\n"));
    }
    // Keep the SysV 16-byte alignment across the call, and remember the frame
    // pointer in a callee-saved register. After 15 pushes the saved CS sits at
    // [r12 + 144].
    asm.push_str("    mov r12, rsp\n    and rsp, -16\n");
    // A ring-3 entry runs on the KPTI root, which has no direct map. Swap to the
    // kernel GS base and the full root before calling into Rust.
    asm.push_str("    test byte ptr [r12 + 144], 3\n    jz 1f\n");
    asm.push_str("    swapgs\n");
    // A user can set AC before the syscall. Clear it so SMAP protects the
    // kernel; the saved frame keeps the user's RFLAGS for `iretq`.
    asm.push_str("    pushfq\n");
    asm.push_str("    btr qword ptr [rsp], 18\n");
    asm.push_str("    popfq\n");
    asm.push_str("    mov rax, qword ptr gs:[8]\n    mov cr3, rax\n");
    asm.push_str("1:\n    mov rdi, r12\n");
    asm.push_str("    call interrupt_dispatch\n");
    // Returning to ring 3: switch back to the user root, then park the kernel
    // GS base. The kernel image is mapped supervisor-only in that root.
    asm.push_str("    test byte ptr [r12 + 144], 3\n    jz 2f\n");
    asm.push_str("    mov rax, qword ptr gs:[16]\n    mov cr3, rax\n");
    asm.push_str("    swapgs\n");
    asm.push_str("2:\n    mov rsp, r12\n");
    for reg in [
        "r15", "r14", "r13", "r12", "r11", "r10", "r9", "r8", "rbp", "rdi", "rsi", "rdx",
        "rcx", "rbx", "rax",
    ] {
        asm.push_str(&format!("    pop {reg}\n"));
    }
    asm.push_str("    add rsp, 16\n    iretq\n");

    for vector in 0..256 {
        let has_error = matches!(vector, 8 | 10 | 11 | 12 | 13 | 14 | 17 | 21 | 29 | 30);
        asm.push_str(&format!(
            ".global isr{vector}\n.type isr{vector}, @function\nisr{vector}:\n"
        ));
        if has_error {
            asm.push_str(&format!("    push {vector}\n"));
        } else {
            asm.push_str(&format!("    push 0\n    push {vector}\n"));
        }
        asm.push_str("    jmp isr_common\n");
    }

    asm.push_str(
        ".section .rodata\n.align 8\n.global isr_table\n.type isr_table, @object\nisr_table:\n",
    );
    for vector in 0..256 {
        asm.push_str(&format!("    .quad isr{vector}\n"));
    }

    fs::write(&isr_src, asm).expect("failed to write interrupts.S");
    assemble(&cc, &isr_src, &out.join("interrupts.o"), "interrupts.S");

    println!(
        "cargo:rustc-link-arg=-T{}",
        manifest.join("kernel.ld").display()
    );
    println!("cargo:rerun-if-changed=entry64.S");
    println!("cargo:rerun-if-changed=ap_trampoline.S");
    println!("cargo:rerun-if-changed=../user/init.S");
    println!("cargo:rerun-if-changed=../user/ipc_server.S");
    println!("cargo:rerun-if-changed=../user/ipc_client.S");
    println!("cargo:rerun-if-changed=../user/sysbench.S");
    println!("cargo:rerun-if-changed=../user/caps.S");
    println!("cargo:rerun-if-changed=../user/mmio.S");
    println!("cargo:rerun-if-changed=../user/dma.S");
    println!("cargo:rerun-if-changed=../user/edu.S");
    println!("cargo:rerun-if-changed=../user/virtio_console.S");
    println!("cargo:rerun-if-changed=../user/bomb.S");
    println!("cargo:rerun-if-changed=../user/exit.S");
    println!("cargo:rerun-if-changed=../user/spawnin_child.S");
    println!("cargo:rerun-if-changed=../user/posixprobe.S");
    println!("cargo:rerun-if-changed=../user/posixprobe/src/main.rs");
    println!("cargo:rerun-if-changed=../user/jobs.S");
    println!("cargo:rerun-if-changed=../user/files.S");
    println!("cargo:rerun-if-changed=../user/signals.S");
    println!("cargo:rerun-if-changed=../user/signals_async.S");
    println!("cargo:rerun-if-changed=../user/signals_async_child.S");
    println!("cargo:rerun-if-changed=../user/signals_altstack.S");
    println!("cargo:rerun-if-changed=../user/mountprobe.S");
    println!("cargo:rerun-if-changed=../user/fsphasec.S");
    println!("cargo:rerun-if-changed=../user/hello_elf.S");
    println!("cargo:rerun-if-changed=../user/elfprobe.S");
    println!("cargo:rerun-if-changed=../user/fds_child.S");
    println!("cargo:rerun-if-changed=../user/exec_elf.S");
    println!("cargo:rerun-if-changed=../user/execprobe.S");
    println!("cargo:rerun-if-changed=../user/rustprobe.S");
    println!("cargo:rerun-if-changed=../user/linuxprobe.S");
    println!("cargo:rerun-if-changed=../user/bbstub.S");
    println!("cargo:rerun-if-changed=../user/xhstub.S");
    println!("cargo:rerun-if-changed=../user/shellprobe.S");
    println!("cargo:rerun-if-changed=../user/xsh/src/main.rs");
    println!("cargo:rerun-if-changed=../user/xsh_child/src/main.rs");
    println!("cargo:rerun-if-changed=../user/libxero/src/lib.rs");
    println!("cargo:rerun-if-changed=../user/libxero/src/posix.rs");
    println!("cargo:rerun-if-changed=kernel.ld");
}

/// Copy one Rust user ELF built by the Makefile into `OUT_DIR` for
/// `include_bytes!`. The path is passed explicitly so this script never runs
/// cargo while the kernel's cargo holds the workspace lock.
fn copy_user_elf(
    manifest: &std::path::Path,
    out: &std::path::Path,
    env_var: &str,
    file: &str,
) -> PathBuf {
    let source = env::var_os(env_var)
        .map(PathBuf::from)
        .unwrap_or_else(|| manifest.join("../build").join(file));
    assert!(
        source.is_file(),
        "missing Rust user ELF {}; run `make build` (or build user/ first)",
        source.display()
    );

    let dest = out.join(file);
    fs::copy(&source, &dest).expect("failed to copy the Rust user ELF");
    println!("cargo:rerun-if-env-changed={env_var}");
    println!("cargo:rerun-if-changed={}", source.display());
    dest
}

/// Copy the pinned busybox binary (TASK-001) into `OUT_DIR` for
/// `include_bytes!`.
///
/// Unlike the Rust user ELFs this is not rebuilt by the Makefile: the pin is
/// `tools/busybox/` itself (its `.config` and `build.sh`), so the kernel build
/// embeds whatever binary that pin produced and reruns when it changes.
fn copy_pinned_busybox(manifest: &std::path::Path, out: &std::path::Path) -> PathBuf {
    let source = env::var_os("XERO_BUSYBOX_ELF")
        .map(PathBuf::from)
        .unwrap_or_else(|| manifest.join("../tools/busybox/busybox"));
    assert!(
        source.is_file(),
        "missing pinned busybox {}; run tools/busybox/build.sh",
        source.display()
    );

    let dest = out.join("busybox");
    fs::copy(&source, &dest).expect("failed to copy the pinned busybox");
    println!("cargo:rerun-if-env-changed=XERO_BUSYBOX_ELF");
    println!("cargo:rerun-if-changed={}", source.display());
    dest
}

/// Assemble and link `user/<name>.S` into a flat binary at 0x400000, then copy
/// the loadable bytes into `OUT_DIR` for `include_bytes!`.
fn build_user_image(
    cc: &str,
    manifest: &std::path::Path,
    out: &std::path::Path,
    name: &str,
    extra: &[String],
) {
    let elf = link_user_elf(cc, manifest, out, name, extra);
    let bin = out.join(format!("{name}.bin"));

    let objcopy = env::var("OBJCOPY").unwrap_or_else(|_| "objcopy".into());
    let status = Command::new(objcopy)
        .args([
            "-O",
            "binary",
            elf.to_str().unwrap(),
            bin.to_str().unwrap(),
        ])
        .status()
        .unwrap_or_else(|_| panic!("failed to spawn objcopy for user/{name}.elf"));
    assert!(status.success(), "objcopy failed for user/{name}.elf");
}

/// Link `user/<name>.S` as a static non-PIE ELF at 0x400000 and return its path.
fn link_user_elf(
    cc: &str,
    manifest: &std::path::Path,
    out: &std::path::Path,
    name: &str,
    extra: &[String],
) -> PathBuf {
    let src = manifest.join(format!("../user/{name}.S"));
    let elf = out.join(format!("{name}.elf"));

    let status = Command::new(cc)
        .args([
            "-nostdlib",
            "-static",
            "-no-pie",
            "-Wl,-Ttext=0x400000",
            "-Wl,-e,_start",
            "-Wl,--build-id=none",
            "-o",
            elf.to_str().unwrap(),
            src.to_str().unwrap(),
        ])
        .args(extra)
        .status()
        .unwrap_or_else(|_| panic!("failed to spawn linker for user/{name}.S"));
    assert!(status.success(), "gcc failed to link user/{name}.S");
    elf
}

/// Mark the first executable `PT_LOAD` segment writable, producing an image
/// that is structurally valid except for the W^X violation the loader must
/// refuse.
fn mark_segment_writable(elf: &[u8]) -> Vec<u8> {
    let mut bytes = elf.to_vec();
    let word = |at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
    let phoff = word(0x20) as usize;
    let phentsize = u16::from_le_bytes(bytes[0x36..0x38].try_into().unwrap()) as usize;
    let phnum = u16::from_le_bytes(bytes[0x38..0x3A].try_into().unwrap()) as usize;
    for index in 0..phnum {
        let header = phoff + index * phentsize;
        let p_type = u32::from_le_bytes(bytes[header..header + 4].try_into().unwrap());
        let flags = u32::from_le_bytes(bytes[header + 4..header + 8].try_into().unwrap());
        if p_type == 1 && flags & 1 != 0 {
            bytes[header + 4..header + 8].copy_from_slice(&(flags | 2).to_le_bytes());
            return bytes;
        }
    }
    panic!("hello ELF has no executable segment to mark writable");
}

fn assemble(cc: &str, src: &std::path::Path, obj: &std::path::Path, label: &str) {
    let status = Command::new(cc)
        .args(["-c", src.to_str().unwrap(), "-o", obj.to_str().unwrap()])
        .status()
        .unwrap_or_else(|_| panic!("failed to spawn assembler for {label}"));
    assert!(status.success(), "gcc failed to assemble {label}");
    println!("cargo:rustc-link-arg={}", obj.display());
}
