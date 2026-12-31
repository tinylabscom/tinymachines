//! Public preflight must not execute an operator-supplied program, including on
//! a host that can create the production sandbox. No VM or kernel boot here.
#![cfg(target_os = "linux")]

#[path = "support/image.rs"]
mod image;

use std::fs::{self, DirBuilder};
use std::os::unix::fs::DirBuilderExt;

use tm_vmm::backends::Firecracker;
use tm_vmm::{BootInputs, BootProtocol, VmBackend};

#[test]
fn preflight_probes_confinement_without_executing_operator_code() {
    let root = std::env::temp_dir().join(format!("tm-fc-preflight-{}", std::process::id()));
    DirBuilder::new().mode(0o700).create(&root).expect("root");
    let backend = Firecracker::new(b"#!/bin/sh\ntouch ../ran\n".to_vec(), root.clone());
    let mut header = [0; 64];
    if cfg!(target_arch = "x86_64") {
        header[..6].copy_from_slice(b"\x7fELF\x02\x01");
        header[18] = 62;
    } else {
        header[56..60].copy_from_slice(b"ARM\x64");
    }
    let kernel = image::boot_image(header);
    for protocol in [BootProtocol::Mailbox, BootProtocol::Mailbox] {
        let preflight = backend.preflight(BootInputs {
            protocol,
            kernel: &kernel,
            initramfs: &kernel,
            application: b"app",
            application_digest: &[0; 48],
            software_disks: [None; 4],
            memory_mib: 128,
        });
        assert!(
            preflight.is_err(),
            "a script must never be accepted as the VMM"
        );
        assert_eq!(fs::read_dir(&root).expect("read root").count(), 0);
    }
    fs::remove_dir(root).expect("empty root");
}
