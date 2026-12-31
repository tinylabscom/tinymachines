//! Real HVF exit handling and device transport against assembled guests.

#![cfg(all(
    feature = "native-witness",
    target_os = "macos",
    target_arch = "aarch64"
))]

#[path = "support/guest.rs"]
mod guest;
#[path = "support/image.rs"]
mod image;

use std::fs::File;
use std::time::{Duration, Instant};

use guest::*;
use image::boot_image;
use tm_vmm::backends::{
    BuilderBoot, BuilderScratch, Hvf, HvfVm, MailboxProgress, builder_boot_probe,
    builder_job_exchange, builder_scratch_probe, builder_seed_run,
};
use tm_vmm::{
    BootImage, BootInputs, BootProtocol, ProbeError, RunningVm, Stop, Stopped, VmBackend,
    probe_hvf_linux,
};

const APP: &[u8] = b"app";
const DIGEST: [u8; 48] = [7; 48];

fn refusal<T>(result: Result<T, ProbeError>) -> String {
    result.map(|_| ()).expect_err("must refuse").to_string()
}

fn guest(script: impl FnOnce(&mut Guest)) -> Guest {
    let mut guest = Guest::new();
    script(&mut guest);
    guest
}

/// Open the stream and report `ready`, as a booted init would.
fn handshake(guest: &mut Guest, ready: &[u8]) {
    guest.open_vsock();
    guest.send(REQUEST, 0, b"");
    guest.send(RW, 0, ready);
}

fn linux(script: impl FnOnce(&mut Guest)) -> Result<(), ProbeError> {
    let guest = guest(script);
    probe_hvf_linux(&guest.image(), &guest.shared, &device_tree())
}

fn application(script: impl FnOnce(&mut Guest)) -> Result<(), ProbeError> {
    let guest = guest(script);
    let (image, shared) = images(&guest);
    let prepared = Hvf.preflight(inputs(BootProtocol::Mailbox, &image, &shared))?;
    Hvf.start(prepared)?.wait_ready()
}

fn images(guest: &Guest) -> (BootImage, BootImage) {
    (boot_image(guest.image()), boot_image(&guest.shared[..]))
}

fn inputs<'a>(
    protocol: BootProtocol,
    kernel: &'a BootImage,
    initramfs: &'a BootImage,
) -> BootInputs<'a> {
    BootInputs {
        protocol,
        kernel,
        initramfs,
        application: APP,
        application_digest: &DIGEST,
        software_disks: [None; 4],
        memory_mib: 128,
    }
}

#[test]
fn hosts_without_the_entitlement_are_refused_before_a_vm_exists() {
    let guest = guest(Guest::power_off);
    let (image, shared) = images(&guest);
    let prepared = Hvf
        .preflight(inputs(BootProtocol::Mailbox, &image, &shared))
        .expect("a worker may be the one that is entitled");
    let status = refusal(Hvf.start(prepared));
    assert!(
        status.starts_with("create HVF VM: HVF status 0x"),
        "{status}"
    );
    assert_eq!(
        refusal(builder_boot_probe(&image, &guest.shared, &[0; 512])),
        "missing_entitlement"
    );
    assert_eq!(
        refusal(probe_hvf_linux(b"short", &guest.shared, &device_tree())),
        "truncated arm64 Image"
    );
    let status = refusal(tm_vmm::probe_hvf());
    assert!(
        status.starts_with("create HVF VM: HVF status 0x"),
        "{status}"
    );
    let status = refusal(linux(Guest::power_off));
    assert!(
        status.starts_with("create HVF VM: HVF status 0x"),
        "{status}"
    );
}

#[test]
fn guest_exits_are_handled_or_end_the_boot() {
    if !entitled_child("guest_exits_are_handled_or_end_the_boot") {
        return;
    }
    linux(|g| {
        g.call_expecting(PSCI_VERSION, 0, 0x1_0000);
        for supported in [PSCI_VERSION, PSCI_FEATURES, SYSTEM_OFF] {
            g.call_expecting(PSCI_FEATURES, supported, 0);
        }
        g.call_expecting(PSCI_FEATURES, SYSTEM_RESET, u64::MAX);
        g.call_expecting(0x1234, 0, u64::MAX);
        g.raw(0xd510_109f); // msr oslar_el1, xzr
        g.raw(0xd510_139f); // msr osdlr_el1, xzr
        g.power_off();
    })
    .expect("answered PSCI and debug-lock exits");
    for (expected, script) in [
        (
            "diagnostic Linux requested failure reboot",
            (|g| g.call(SYSTEM_RESET, 0)) as fn(&mut Guest),
        ),
        ("unconfigured virtio-MMIO device", |g| g.write(VSOCK, 0)),
        ("no builder block device attached", |g| {
            g.write(BASE_DISK, 0)
        }),
        ("unsupported access width for virtio-MMIO", |g| {
            g.write_byte(VSOCK, 0)
        }),
        ("unexpected native Linux probe exit", Guest::fault),
        // The console exists only for builder boots.
        ("unexpected native Linux probe exit", |g| g.write(UART, 0)),
        ("diagnostic Linux exit limit exceeded", |g| {
            g.call(PSCI_VERSION, 0);
            g.raw(0x17ff_fff7); // branch back to the call, forever
        }),
        ("diagnostic Linux power-off deadline exceeded", Guest::hang),
    ] {
        assert_eq!(refusal(linux(script)), expected);
    }
}

#[test]
fn the_boot_stream_requires_readiness_and_a_clean_power_off() {
    if !entitled_child("the_boot_stream_requires_readiness_and_a_clean_power_off") {
        return;
    }
    application(|g| handshake(g, b"TMREADY2")).expect("complete boot exchange");
    assert_eq!(
        refusal(application(Guest::power_off)),
        "guest stopped before application readiness"
    );
    assert_eq!(
        refusal(application(|g| g.write(VSOCK + 0x1f0, 0))),
        "unexpected virtio-MMIO write"
    );
}

#[test]
fn cold_vms_report_a_graceful_stop_only_when_the_guest_powers_off() {
    if !entitled_child("cold_vms_report_a_graceful_stop_only_when_the_guest_powers_off") {
        return;
    }
    let boot = |authorization| {
        let guest = guest(|g| handshake(g, b"TMREADY2"));
        let (image, shared) = images(&guest);
        let prepared = Hvf
            .preflight(inputs(BootProtocol::Mailbox, &image, &shared))
            .expect("preflight");
        let mut vm = Hvf.start(prepared).expect("start");
        assert!(vm.vtimer_offset().is_ok());
        vm.wait_ready().expect("ready");
        vm.wait_ready().expect("readiness is observed once");
        vm.stop(authorization).expect("destroyed")
    };
    // A guest that was never asked over its mailbox has not powered off.
    assert_eq!(boot(Stop::AcknowledgeReady), Stopped::HostDestroyed);
    assert_eq!(boot(Stop::Abort), Stopped::HostDestroyed);

    // The process owns one VM at a time.
    let ready = guest(|g| handshake(g, b"TMREADY2"));
    let (ready_image, ready_shared) = images(&ready);
    let prepare = || {
        Hvf.preflight(inputs(BootProtocol::Mailbox, &ready_image, &ready_shared))
            .expect("preflight")
    };
    let first = Hvf.start(prepare()).expect("start");
    assert_eq!(
        refusal(Hvf.start(prepare())),
        "process HVF VM slot unavailable"
    );
    drop(first);

    // Preflight refuses what the layout or the device model cannot hold.
    let guest = guest(Guest::power_off);
    let (image, shared) = images(&guest);
    let good = inputs(BootProtocol::Mailbox, &image, &shared);
    // Larger than the guest RAM; zeroed pages that are never touched.
    let oversize = boot_image(vec![0; 1 << 30]);
    let empty = File::open("/dev/null").expect("device");
    for (expected, bad) in [
        (
            "builder probe is not a workload boot protocol",
            BootInputs {
                protocol: BootProtocol::BuilderJob,
                ..good
            },
        ),
        (
            "truncated arm64 Image",
            BootInputs {
                kernel: &boot_image(*b"short"),
                ..good
            },
        ),
        (
            "kernel and initramfs do not fit the guest RAM",
            BootInputs {
                initramfs: &boot_image([]),
                ..good
            },
        ),
        (
            "kernel and initramfs do not fit the guest RAM",
            BootInputs {
                initramfs: &oversize,
                ..good
            },
        ),
        (
            "application does not fit the boot stream",
            BootInputs {
                application: b"",
                ..good
            },
        ),
        (
            "software disk must contain bounded complete blocks and one hash per block",
            BootInputs {
                software_disks: disks([tm_vmm::SoftwareDisk {
                    name: "empty",
                    file: &empty,
                    offset: 0,
                    len: 0,
                    leaves: &[],
                    root: &[0; 48],
                    hash: tm_vmm::SoftwareDiskHash::new(sample_hash),
                }]),
                ..good
            },
        ),
    ] {
        assert_eq!(
            Hvf.preflight(bad)
                .map(|_| ())
                .expect_err("refuse")
                .to_string(),
            expected
        );
    }
}

// A stand-in for SHA-384: the device only compares what the caller's function returns.
fn sample_hash(bytes: &[u8]) -> [u8; 48] {
    let mut out = [0; 48];
    for (index, byte) in bytes.iter().enumerate() {
        out[index % 48] ^= byte.wrapping_add(index as u8);
    }
    out
}

/// Fill the first slots, as a launch does.
fn disks<'a, const N: usize>(list: [tm_vmm::SoftwareDisk<'a>; N]) -> tm_vmm::SoftwareDisks<'a> {
    let mut slots = [None; tm_vmm::MAX_SOFTWARE_DISKS];
    for (slot, disk) in slots.iter_mut().zip(list) {
        *slot = Some(disk);
    }
    slots
}

fn anonymous_disk(name: &str, bytes: &[u8]) -> File {
    let path = std::env::temp_dir().join(format!("tm-guest-{name}-{}", std::process::id()));
    std::fs::write(&path, bytes).expect("disk");
    let disk = File::open(&path).expect("disk");
    std::fs::remove_file(&path).expect("anonymous");
    disk
}

#[test]
fn each_software_disk_is_its_own_read_only_block_device() {
    if !entitled_child("each_software_disk_is_its_own_read_only_block_device") {
        return;
    }
    let first = anonymous_disk("first", &[0x42; 4096]);
    let second = anonymous_disk("second", &[0x17; 8192]);
    // One leaf per 4096-byte block.
    let first_leaves = sample_hash(&[0x42; 4096]);
    let second_leaves = sample_hash(&[0x17; 4096]).repeat(2);
    let disk = |name, file, len, leaves| tm_vmm::SoftwareDisk {
        name,
        file,
        offset: 0,
        len,
        leaves,
        root: &[0; 48],
        hash: tm_vmm::SoftwareDiskHash::new(sample_hash),
    };
    let guest = guest(|g| {
        // Each device reports its own capacity and serves its own blocks.
        g.expect_read(BASE_DISK + 0x100, 8);
        g.expect_read(SCRATCH_DISK + 0x100, 16);
        g.read_only_request(BASE_DISK);
        g.read_only_request(SCRATCH_DISK);
        handshake(g, b"TMREADY2");
        g.power_off();
    });
    let (image, shared) = images(&guest);
    let backend = Hvf;
    assert_eq!(
        backend.software_profile().expect("software").memory_mib,
        512
    );
    let boot = |software_disks| BootInputs {
        software_disks,
        ..inputs(BootProtocol::Mailbox, &image, &shared)
    };
    for names in [["python", "python"], ["python", "a b"], ["python", ""]] {
        let refused = backend.preflight(boot(disks([
            disk(names[0], &first, 4096, &first_leaves),
            disk(names[1], &second, 8192, &second_leaves),
        ])));
        assert_eq!(
            refused.map(|_| ()).expect_err("refuse").to_string(),
            "software disk names must be unique and plain"
        );
    }
    let prepared = backend
        .preflight(boot(disks([
            disk("claude", &first, 4096, &first_leaves),
            disk("python", &second, 8192, &second_leaves),
        ])))
        .expect("preflight");
    let mut vm = backend.start(prepared).expect("start");
    vm.wait_ready().expect("ready");
    // No disk refused a request, or this would say so.
    assert_eq!(vm.stop(Stop::Abort).expect("stop"), Stopped::HostDestroyed);
}

fn mailbox(script: impl FnOnce(&mut Guest), host: impl FnOnce(HvfVm<'_>)) {
    let guest = guest(|g| {
        handshake(g, b"TMREADY2");
        script(g);
    });
    let (image, shared) = images(&guest);
    let prepared = Hvf
        .preflight(inputs(BootProtocol::Mailbox, &image, &shared))
        .expect("preflight");
    let mut vm = Hvf.start(prepared).expect("start");
    vm.wait_ready().expect("ready");
    vm.begin_mailbox().expect("mailbox");
    host(vm);
}

/// Run slices until `done` accepts one, failing rather than spinning forever.
fn slices_until(vm: &mut HvfVm<'_>, mut done: impl FnMut(&mut HvfVm<'_>, MailboxProgress) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let progress = vm.run_mailbox_slice().expect("slice");
        if done(vm, progress) {
            return;
        }
        assert!(Instant::now() < deadline, "guest made no progress");
    }
}

#[test]
fn mailbox_slices_report_input_close_and_power_off() {
    if !entitled_child("mailbox_slices_report_input_close_and_power_off") {
        return;
    }
    mailbox(
        |g| {
            // Longer than one slice, so the watchdog pauses a running guest.
            g.delay(1 << 20);
            g.send(RW, 0, b"reply");
            g.send(SHUTDOWN, 3, b"");
            // More exits than one slice allows.
            for _ in 0..200 {
                g.call(PSCI_VERSION, 0);
            }
            g.delay(1 << 20);
            g.power_off();
        },
        |mut vm| {
            assert_eq!(vm.queue_mailbox_tx(b"request").expect("queued"), 7);
            let mut reply = [0; 5];
            slices_until(&mut vm, |vm, _| {
                vm.read_mailbox_rx(&mut reply[..1]).expect("read") != 0
            });
            // Input still buffered pauses the guest until the host drains it.
            assert_eq!(
                vm.run_mailbox_slice().expect("paused"),
                MailboxProgress::Running
            );
            assert_eq!(vm.read_mailbox_rx(&mut reply[1..]).expect("read"), 4);
            assert_eq!(&reply, b"reply");
            slices_until(&mut vm, |_, progress| {
                progress == MailboxProgress::PeerClosed
            });
            slices_until(&mut vm, |_, progress| {
                progress == MailboxProgress::GuestPoweredOff
            });
            assert_eq!(
                vm.run_mailbox_slice().expect("already off"),
                MailboxProgress::GuestPoweredOff
            );
            assert_eq!(vm.read_mailbox_rx(&mut reply).expect("drained"), 0);
            assert_eq!(
                refusal(vm.queue_mailbox_tx(b"late")),
                "mailbox is not running"
            );
            assert_eq!(
                vm.stop(Stop::Abort).expect("stop"),
                Stopped::GuestPoweredOff
            );
        },
    );
    mailbox(
        |g| g.call(SYSTEM_RESET, 0),
        |mut vm| {
            assert_eq!(
                refusal(vm.run_mailbox_slice()),
                "diagnostic Linux requested failure reboot"
            );
            assert_eq!(refusal(vm.run_mailbox_slice()), "mailbox is not running");
            assert_eq!(
                refusal(vm.read_mailbox_rx(&mut [0])),
                "mailbox is not available"
            );
            assert_eq!(
                vm.stop(Stop::AcknowledgeReady).expect("stop"),
                Stopped::HostDestroyed
            );
        },
    );
}

/// A builder that returns `result`, then runs `after` once acknowledged.
fn builder(result: &'static [u8], after: fn(&mut Guest)) -> Guest {
    guest(|g| {
        g.open_vsock();
        g.send(REQUEST, 0, b"");
        g.send(RW, 0, result);
        g.send(SHUTDOWN, 2, b"");
        after(g);
    })
}

fn exchange(guest: &Guest, accept: bool) -> Result<Vec<u8>, ProbeError> {
    let image = guest.image();
    let disk = [0; 512];
    let boot = BuilderBoot {
        kernel: &image,
        payload: &guest.shared,
        base: &disk,
        scratch: None,
    };
    builder_job_exchange(boot, b"request", &DIGEST, 64, |result| {
        if accept {
            Ok(result.to_vec())
        } else {
            Err(ProbeError::new("refused by verifier"))
        }
    })
}

#[test]
fn builder_results_are_returned_only_after_verification_and_power_off() {
    if !entitled_child("builder_results_are_returned_only_after_verification_and_power_off") {
        return;
    }
    let done = builder(b"artifact", Guest::power_off);
    assert_eq!(exchange(&done, true).expect("verified"), b"artifact");
    assert_eq!(refusal(exchange(&done, false)), "refused by verifier");
    let crashed = builder(b"artifact", |g| g.call(SYSTEM_RESET, 0));
    assert_eq!(
        refusal(exchange(&crashed, true)),
        "diagnostic Linux requested failure reboot"
    );

    let image = done.image();
    let boot = |kernel, payload, base| {
        builder_job_exchange(
            BuilderBoot {
                kernel,
                payload,
                base,
                scratch: None,
            },
            b"request",
            &DIGEST,
            64,
            |_| Ok(()),
        )
    };
    let disk = [0; 512];
    assert_eq!(
        refusal(boot(b"short", &done.shared, &disk)),
        "truncated arm64 Image"
    );
    assert_eq!(
        refusal(boot(&image, b"", &disk)),
        "kernel and initramfs do not fit the guest RAM"
    );
    assert_eq!(
        refusal(boot(&image, &done.shared, &disk[1..])),
        "builder disk must contain complete sectors"
    );
}

#[test]
fn builder_console_is_bounded_and_refuses_undecodable_accesses() {
    if !entitled_child("builder_console_is_bounded_and_refuses_undecodable_accesses") {
        return;
    }
    let probe = |script: fn(&mut Guest)| {
        let guest = guest(script);
        builder_boot_probe(&guest.image(), &guest.shared, &[0; 512])
    };
    // PL011 flags read as idle, other registers as zero; output past 16 KiB is dropped.
    let chatty = |g: &mut Guest| {
        g.expect_read(UART + 0x18, 0x90);
        g.expect_read(UART + 0x30, 0);
        g.write(UART, u32::from(b'k'));
        g.raw(0xb900_003f); // str wzr, [x1]
        g.write(UART + 4, 0);
        for _ in 0..16 * 1024 + 1 {
            g.raw(0xb900_0022); // str w2, [x1]
        }
        g.power_off();
    };
    // The refusal carries what the guest printed, with its control bytes escaped.
    assert_eq!(
        refusal(probe(chatty)),
        "guest stopped before application readiness\nbuilder console:\nk\\u{0}"
    );
    assert_eq!(
        refusal(probe(|g| {
            g.write(UART, 0);
            g.raw(0x2900_0822); // stp w2, w2, [x1]
        })),
        "unsupported builder console access\nbuilder console:\n\\u{0}"
    );
    probe(|g| {
        handshake(g, b"TMBLDOK2");
        g.power_off();
    })
    .expect("a completed builder probe");
}

#[test]
fn the_seed_runs_to_power_off_and_keeps_the_end_of_its_console() {
    if !entitled_child("the_seed_runs_to_power_off_and_keeps_the_end_of_its_console") {
        return;
    }
    let run = |script: fn(&mut Guest), scratch| {
        let guest = guest(script);
        builder_seed_run(
            BuilderBoot {
                kernel: &guest.image(),
                payload: &guest.shared,
                base: &[0; 512],
                scratch,
            },
            512 << 20,
        )
    };
    let long = |g: &mut Guest| {
        g.write(UART, u32::from(b'a'));
        for _ in 0..16 * 1024 {
            g.write(UART, u32::from(b'k'));
        }
        g.write(UART, u32::from(b'z'));
        g.power_off();
    };
    let path = std::env::temp_dir().join(format!("tm-seed-scratch-{}", std::process::id()));
    let disk = BuilderScratch::create(&path, 4096).expect("scratch");
    let console = run(long, Some(&disk)).expect("powered off");
    assert!(console.len() <= 16 * 1024);
    assert_eq!(console.first(), Some(&b'k'));
    assert_eq!(console.last(), Some(&b'z'));
    assert_eq!(
        refusal(run(|g| g.call(SYSTEM_RESET, 0), None)),
        "diagnostic Linux requested failure reboot"
    );
}

#[test]
fn builder_scratch_writes_survive_teardown_and_the_base_stays_read_only() {
    if !entitled_child("builder_scratch_writes_survive_teardown_and_the_base_stays_read_only") {
        return;
    }
    let path = std::env::temp_dir().join(format!("tm-guest-scratch-{}", std::process::id()));
    let scratch = BuilderScratch::create(&path, 4096).expect("scratch");
    let guest = guest(|g| {
        g.expect_read(BASE_DISK, 0x7472_6976);
        g.block_request(BASE_DISK, 0, 0);
        g.block_request(SCRATCH_DISK, 1, 0x5a);
        handshake(g, b"TMBLDOK2");
        g.power_off();
    });
    let image = guest.image();
    let base = [0x42; 512];
    builder_scratch_probe(BuilderBoot {
        kernel: &image,
        payload: &guest.shared,
        base: &base,
        scratch: Some(&scratch),
    })
    .expect("scratch probe");
    let writes_base = self::guest(|g| g.block_request(BASE_DISK, 1, 0x11));
    assert_eq!(
        refusal(builder_boot_probe(
            &writes_base.image(),
            &writes_base.shared,
            &base
        )),
        "virtqueue chain exceeds the packet limit"
    );
    let mut sector = [0; 512];
    scratch.read_sector(0, &mut sector).expect("sector");
    assert_eq!(sector, [0x5a; 512]);
    assert_eq!(base, [0x42; 512]);
    assert_eq!(
        refusal(builder_scratch_probe(BuilderBoot {
            kernel: &image,
            payload: &guest.shared,
            base: &base,
            scratch: None,
        })),
        "builder scratch is required for this probe"
    );
}
