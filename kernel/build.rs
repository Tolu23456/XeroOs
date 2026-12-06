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

    // Generate one interrupt stub per vector. Vectors that push an error code
    // on the CPU's behalf must not push a dummy one.
    let isr_src = out.join("interrupts.S");
    let mut asm = String::new();
    asm.push_str(".intel_syntax noprefix\n.section .text\n");
    asm.push_str(".global isr_common\n.type isr_common, @function\nisr_common:\n");
    // At entry the frame is [vector][error][rip][cs][rflags]. If CS says ring 3,
    // swap to the kernel GS base before any per-CPU access.
    asm.push_str("    test byte ptr [rsp + 24], 3\n    jz 1f\n    swapgs\n1:\n");
    for reg in [
        "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "r8", "r9", "r10", "r11", "r12",
        "r13", "r14", "r15",
    ] {
        asm.push_str(&format!("    push {reg}\n"));
    }
    // Keep the SysV 16-byte alignment across the call, and remember the frame
    // pointer in a callee-saved register.
    asm.push_str("    mov r12, rsp\n    and rsp, -16\n    mov rdi, r12\n");
    asm.push_str("    call interrupt_dispatch\n    mov rsp, r12\n");
    for reg in [
        "r15", "r14", "r13", "r12", "r11", "r10", "r9", "r8", "rbp", "rdi", "rsi", "rdx",
        "rcx", "rbx", "rax",
    ] {
        asm.push_str(&format!("    pop {reg}\n"));
    }
    // Returning to ring 3: park the kernel GS base again before `iretq`.
    asm.push_str("    test byte ptr [rsp + 24], 3\n    jz 2f\n    swapgs\n2:\n");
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
    println!("cargo:rerun-if-changed=kernel.ld");
}

fn assemble(cc: &str, src: &std::path::Path, obj: &std::path::Path, label: &str) {
    let status = Command::new(cc)
        .args(["-c", src.to_str().unwrap(), "-o", obj.to_str().unwrap()])
        .status()
        .unwrap_or_else(|_| panic!("failed to spawn assembler for {label}"));
    assert!(status.success(), "gcc failed to assemble {label}");
    println!("cargo:rustc-link-arg={}", obj.display());
}
