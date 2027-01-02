//! `tools/pin-guest-files.sh` rewrites the pins the way the next release needs.

use std::{fs, path::Path, process::Command};

#[test]
fn a_release_replaces_the_guest_pins_and_empties_the_waiting_list() {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join("pin-guest-files");
    let _ = fs::remove_dir_all(&root);
    let path = |name: &str| root.join(name);
    for dir in ["tools/guest/aarch64", "tools/guest/x86_64", "out", "source"] {
        fs::create_dir_all(path(dir)).unwrap();
    }
    fs::write(
        path("tools/pins.txt"),
        "linux 1\nguest/old guest-a sha256:00 1\nguest/older guest-a sha256:00 1\n# end\n",
    )
    .unwrap();
    fs::write(path("tools/guest/unpublished"), "aa  guest-init.c\n").unwrap();
    for arch in ["aarch64", "x86_64"] {
        for name in ["boot", "image-boot"] {
            fs::write(path(&format!("out/{name}.provenance-{arch}")), "abc").unwrap();
        }
        fs::write(
            path(&format!("source/firecracker.provenance-{arch}")),
            "vmm",
        )
        .unwrap();
    }
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tools/pin-guest-files.sh");
    let status = Command::new("bash")
        .arg(script)
        .args(["guest-b", "out", "source"])
        .current_dir(&root)
        .status()
        .unwrap();
    assert!(status.success());

    // SHA-256 of "abc".
    let pin = "guest-b sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad 3";
    let expected = format!(
        "linux 1\nguest/boot.provenance-aarch64 {pin}\nguest/boot.provenance-x86_64 {pin}\n\
         guest/image-boot.provenance-aarch64 {pin}\nguest/image-boot.provenance-x86_64 {pin}\n\
         # end\n"
    );
    let read = |name: &str| fs::read_to_string(path(name)).unwrap();
    assert_eq!(read("tools/pins.txt"), expected);
    assert_eq!(read("tools/guest/unpublished"), "");
    assert_eq!(read("tools/guest/x86_64/image-boot.provenance"), "abc");
    assert_eq!(read("tools/guest/aarch64/firecracker.provenance"), "vmm");
}
