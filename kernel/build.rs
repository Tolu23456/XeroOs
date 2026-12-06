use std::{env, path::PathBuf, process::Command};

fn main() {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    let src = manifest.join("entry64.S");
    let obj = out.join("entry64.o");

    let cc = env::var("CC").unwrap_or_else(|_| "gcc".into());
    let status = Command::new(&cc)
        .args(["-c", src.to_str().unwrap(), "-o", obj.to_str().unwrap()])
        .status()
        .expect("failed to spawn assembler (gcc)");
    assert!(status.success(), "gcc failed to assemble entry64.S");

    println!("cargo:rustc-link-arg={}", obj.display());
    println!(
        "cargo:rustc-link-arg=-T{}",
        manifest.join("kernel.ld").display()
    );
    println!("cargo:rerun-if-changed=entry64.S");
    println!("cargo:rerun-if-changed=kernel.ld");
}
