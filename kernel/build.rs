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

/// SHA-256 of the pinned busybox artifact (TASK-001). The kernel embeds this
/// exact image, so the build refuses any other bytes instead of trusting the
/// source path or an environment override.
const PINNED_BUSYBOX_SHA256: &str =
    "ae4633e6a2c011e7f95c2115feb38b946d0e73ad65f69ca83124807ef209cef3";
const PINNED_BUSYBOX_BYTES: usize = 165_664;

/// Copy the pinned busybox binary (TASK-001) into `OUT_DIR` for
/// `include_bytes!`.
///
/// Unlike the Rust user ELFs this is not rebuilt by the Makefile: the pin is
/// `tools/busybox/` itself (its `.config` and `build.sh`), so the kernel build
/// checks the embedded artifact against the pinned hash and reruns when it
/// changes. `tools/busybox/build.sh` still has to pin its own compiler and
/// source inputs; this check closes the kernel-side artifact substitution.
fn copy_pinned_busybox(manifest: &std::path::Path, out: &std::path::Path) -> PathBuf {
    let source = env::var_os("XERO_BUSYBOX_ELF")
        .map(PathBuf::from)
        .unwrap_or_else(|| manifest.join("../tools/busybox/busybox"));
    assert!(
        source.is_file(),
        "missing pinned busybox {}; run tools/busybox/build.sh",
        source.display()
    );
    let bytes = fs::read(&source).expect("failed to read pinned busybox");
    assert_eq!(
        bytes.len(),
        PINNED_BUSYBOX_BYTES,
        "pinned busybox {} has size {}, expected {}",
        source.display(),
        bytes.len(),
        PINNED_BUSYBOX_BYTES
    );
    let digest: String = sha256(&bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert_eq!(
        digest,
        PINNED_BUSYBOX_SHA256,
        "pinned busybox {} has sha256 {}, expected {}",
        source.display(),
        digest,
        PINNED_BUSYBOX_SHA256
    );

    let dest = out.join("busybox");
    fs::write(&dest, &bytes).expect("failed to write the pinned busybox");
    println!("cargo:rerun-if-env-changed=XERO_BUSYBOX_ELF");
    println!("cargo:rerun-if-changed={}", source.display());
    dest
}

/// SHA-256 used to verify the build's pinned artifact; no host tool is trusted
/// for the check.
fn sha256(input: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut padded = input.to_vec();
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (i, word) in chunk.chunks_exact(4).take(16).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut output = [0; 32];
    for (i, word) in h.iter().enumerate() {
        output[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    output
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
