//! Compile the Secure Enclave shim on macOS. Other targets need no build step.

use std::env;
use std::process::Command;

// Runs only when building on macOS: Apple's Swift compiler builds the shim.
#[allow(clippy::disallowed_methods)]
fn main() {
    println!("cargo::rerun-if-changed=src/enclave.swift");
    println!("cargo::rerun-if-env-changed=MACOSX_DEPLOYMENT_TARGET");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos") {
        return;
    }
    let out = env::var("OUT_DIR").expect("cargo sets OUT_DIR");
    let arch = match env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("aarch64") => "arm64",
        _ => "x86_64",
    };
    // The shim guards its ML-DSA calls with an availability check (macOS 26).
    let minimum = env::var("MACOSX_DEPLOYMENT_TARGET").unwrap_or_else(|_| "11.0".into());
    let status = Command::new("swiftc")
        .args(["-emit-library", "-static", "-parse-as-library", "-O"])
        .args(["-module-name", "tm_enclave"])
        .arg("-target")
        .arg(format!("{arch}-apple-macosx{minimum}"))
        .arg("-o")
        .arg(format!("{out}/libtm_enclave.a"))
        .arg("src/enclave.swift")
        .status()
        .expect("swiftc, from the Xcode command line tools, is required on macOS");
    assert!(
        status.success(),
        "swiftc could not compile src/enclave.swift"
    );
    let find = |arguments: &[&str]| {
        let output = Command::new("xcrun")
            .args(arguments)
            .output()
            .expect("xcrun is required on macOS");
        String::from_utf8(output.stdout)
            .expect("tool paths are UTF-8")
            .trim()
            .to_owned()
    };
    let sdk = find(&["--sdk", "macosx", "--show-sdk-path"]);
    // `<toolchain>/usr/bin/swiftc` keeps its libraries in `<toolchain>/usr/lib`.
    let swiftc = std::path::PathBuf::from(find(&["--find", "swiftc"]));
    let toolchain = swiftc.ancestors().nth(2).expect("swiftc is under usr/bin");
    println!("cargo::rustc-link-search=native={out}");
    println!("cargo::rustc-link-lib=static=tm_enclave");
    // The Swift runtime is part of macOS; the SDK has the stubs to link against,
    // and the toolchain the shims for older releases.
    println!("cargo::rustc-link-search=native={sdk}/usr/lib/swift");
    println!(
        "cargo::rustc-link-search=native={}/lib/swift/macosx",
        toolchain.display()
    );
}
