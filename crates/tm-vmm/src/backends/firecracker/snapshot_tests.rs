//! Refusals that need no VM. The native tests save and restore a real guest.

use std::os::unix::net::UnixListener;
use std::process::Command;
use std::thread;

use super::super::tests::boot_image;
use super::*;
use crate::{RunningVm, Stop, Stopped};

const HASHED: [u8; 48] = [7; 48];

fn hash(bytes: &[u8]) -> [u8; 48] {
    if bytes == b"changed" { [0; 48] } else { HASHED }
}

#[test]
fn an_unusable_snapshot_or_sandbox_never_starts_a_vmm() -> std::io::Result<()> {
    let root = StateDir::create(&std::env::temp_dir())?;
    let path = root.path.join("saved");
    let refusal = |sandbox, bytes: &[u8]| {
        fs::write(&path, bytes).expect("saved");
        let file = File::open(&path).expect("saved");
        let snapshot = Snapshot {
            file: &file,
            digest: &HASHED,
            hash,
        };
        Firecracker::new(Vec::new(), root.path.clone())
            .with_sandbox(sandbox)
            .wait_from(BootProtocol::Mailbox, None, 128, &snapshot)
            .err()
            .expect("refusal")
            .to_string()
    };
    let namespaces = FirecrackerSandbox::Namespaces;
    assert_eq!(
        refusal(namespaces, b"changed"),
        "snapshot does not match its digest"
    );
    assert_eq!(refusal(namespaces, b"short"), "snapshot is incomplete");
    let unsupported = "the built-in sandbox cannot save or restore a VM";
    assert_eq!(refusal(FirecrackerSandbox::Builtin, b"short"), unsupported);

    let image = boot_image([1]);
    let inputs = BootInputs {
        protocol: BootProtocol::Mailbox,
        kernel: &image,
        initramfs: &image,
        application: b"app",
        application_digest: &HASHED,
        software_disks: [None; 4],
        memory_mib: 128,
    };
    let file = File::create(&path)?;
    let builtin =
        Firecracker::new(Vec::new(), root.path.clone()).with_sandbox(FirecrackerSandbox::Builtin);
    let refused = builtin.save(inputs, &file, hash).expect_err("refusal");
    assert_eq!(refused.to_string(), unsupported);
    // Only the file made here is left.
    assert_eq!(fs::read_dir(&root.path)?.count(), 1);
    Ok(())
}

#[test]
fn only_a_finished_request_counts() -> std::io::Result<()> {
    let root = StateDir::create(&std::env::temp_dir())?;
    let path = root.path.join("api");
    let listener = UnixListener::bind(&path)?;
    for (answer, expected) in [
        (&b"HTTP/1.1 204 \r\n"[..], None),
        (
            b"HTTP/1.1 400 \r\n\r\nno such VM",
            Some("Firecracker refused /x: no such VM"),
        ),
        (b"HTTP/1.1", Some("Firecracker did not answer a request")),
    ] {
        thread::scope(|scope| {
            scope.spawn(|| {
                let (mut peer, _) = listener.accept().expect("host");
                let mut sent = [0; 512];
                let length = peer.read(&mut sent).expect("request");
                assert!(sent[..length].starts_with(b"PUT /x HTTP/1.1\r\n"));
                assert!(sent[..length].ends_with(b"Content-Length: 2\r\n\r\n{}"));
                peer.write_all(answer).expect("answer");
            });
            let result = request(&path, "PUT", "/x", "{}");
            assert_eq!(
                result.err().map(|error| error.to_string()).as_deref(),
                expected
            );
        });
    }
    Ok(())
}

#[test]
fn a_waiting_vm_resumes_once_and_then_has_no_api() -> std::io::Result<()> {
    for (answer, resumes) in [
        (&b"HTTP/1.1 204 \r\n"[..], true),
        (b"HTTP/1.1 400 \r\n", false),
    ] {
        let state = StateDir::for_boot(&std::env::temp_dir())?;
        let (root, api) = (state.path.clone(), state.path.join(API));
        let listener = UnixListener::bind(&api)?;
        let waiting = WaitingFirecracker {
            process: Process {
                launcher: Command::new("sleep").arg("60").spawn()?,
                guardian: None,
                namespace_init: None,
                payload: None,
                supervisor: None,
            },
            state,
            protocol: BootProtocol::Mailbox,
        };
        thread::scope(|scope| {
            scope.spawn(|| {
                let (mut peer, _) = listener.accept().expect("host");
                let mut sent = [0; 512];
                let length = peer.read(&mut sent).expect("request");
                assert!(sent[..length].starts_with(b"PATCH /vm HTTP/1.1\r\n"));
                assert!(sent[..length].ends_with(br#"{"state":"Resumed"}"#));
                peer.write_all(answer).expect("answer");
            });
            let vm = waiting.start(b"app", &HASHED);
            assert_eq!(vm.is_ok(), resumes);
            if let Ok(vm) = vm {
                assert!(!api.exists());
                let stopped = RunningVm::stop(vm, Stop::Abort).expect("stop");
                assert_eq!(stopped, Stopped::HostDestroyed);
            }
        });
        assert!(!root.exists());
    }
    Ok(())
}

#[test]
fn a_program_that_is_no_vmm_neither_saves_nor_restores_a_guest() -> std::io::Result<()> {
    let root = StateDir::create(&std::env::temp_dir())?;
    let path = root.path.join("saved");
    let mut elf = [0; 64];
    elf[..6].copy_from_slice(b"\x7fELF\x02\x01");
    elf[18] = 62;
    elf[56..60].copy_from_slice(b"ARM\x64");
    let kernel = boot_image(elf);
    let inputs = BootInputs {
        protocol: BootProtocol::Mailbox,
        kernel: &kernel,
        initramfs: &kernel,
        application: b"app",
        application_digest: &HASHED,
        software_disks: [None; 4],
        memory_mib: 128,
    };
    let vmm = Firecracker::new(b"not a program".to_vec(), root.path.clone()).with_setup_program(
        crate::backends::firecracker::confine::namespace_tests::setup_program(),
    );
    let file = File::options()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&path)?;
    assert!(vmm.save(inputs, &file, hash).is_err());
    assert_eq!(file.metadata()?.len(), 0, "something was saved");
    // All of a small guest's memory, and one byte of device state.
    file.set_len(128 * 1024 * 1024 + 1)?;
    let snapshot = Snapshot {
        file: &file,
        digest: &HASHED,
        hash,
    };
    assert!(
        vmm.wait_from(BootProtocol::Mailbox, None, 128, &snapshot)
            .is_err()
    );
    // Neither attempt left its private files behind.
    assert_eq!(fs::read_dir(&root.path)?.count(), 1);
    Ok(())
}

#[test]
fn a_saved_guests_zeros_read_back_but_take_no_room() -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let root = StateDir::create(&std::env::temp_dir())?;
    let path = root.path.join("sparse");
    // Zeros first, in the middle and last, and an end that is not a whole block.
    let mut bytes = vec![0; 8 * 1024 * 1024 + 5];
    bytes[1024 * 1024] = 1;
    bytes[5 * 1024 * 1024 - 1] = 2;
    write_sparse(&File::create(&path)?, &bytes)?;
    assert!(fs::read(&path)? == bytes);
    assert!(fs::metadata(&path)?.blocks() * 512 < 1024 * 1024);

    *bytes.last_mut().expect("a byte") = 3;
    write_sparse(&File::create(&path)?, &bytes)?;
    assert!(fs::read(&path)? == bytes);
    Ok(())
}

#[test]
fn only_saving_a_guest_may_take_as_long_as_the_drive_needs() {
    assert_eq!(api_timeout("/snapshot/create"), None);
    for path in ["/vm", "/snapshot/load"] {
        assert_eq!(api_timeout(path), Some(API_TIMEOUT));
    }
}

#[test]
fn a_copy_of_an_unverified_vmm_is_never_resumed() -> std::io::Result<()> {
    let mut state = StateDir::for_boot(&std::env::temp_dir())?;
    state.saveable = true;
    let listener = UnixListener::bind(state.path.join(API))?;
    listener.set_nonblocking(true)?;
    let waiting = WaitingFirecracker {
        process: Process {
            launcher: Command::new("sleep").arg("60").spawn()?,
            guardian: None,
            namespace_init: None,
            payload: None,
            supervisor: None,
        },
        state,
        protocol: BootProtocol::Mailbox,
    };
    let refused = waiting.carry_on().err().expect("refusal").to_string();
    assert!(refused.contains("filters not verified"), "{refused}");
    let asked = listener.accept().expect_err("the VMM was asked something");
    assert_eq!(asked.kind(), io::ErrorKind::WouldBlock);
    Ok(())
}

#[test]
fn only_a_guest_of_the_size_given_is_copied_out() -> std::io::Result<()> {
    let mut state = StateDir::for_boot(&std::env::temp_dir())?;
    state.memory_mib = 1;
    let root = StateDir::create(&std::env::temp_dir())?;
    let file = File::create(root.path.join("saved"))?;
    let [memory, devices] = SAVED.map(|name| state.path.join(name));
    let copied = |memory_bytes: u64, device_bytes: u64| {
        for (path, length) in [(&memory, memory_bytes), (&devices, device_bytes)] {
            File::create(path)
                .expect("made")
                .set_len(length)
                .expect("sized");
        }
        copy_out(&state, &file, hash).is_ok()
    };
    assert!(copied(1 << 20, MAX_STATE_BYTES));
    assert!(!copied((1 << 20) + 1, 1));
    assert!(!copied((1 << 20) - 1, 1));
    assert!(!copied(1 << 20, MAX_STATE_BYTES + 1));
    // The VMM can write that folder, so a link in it is not followed.
    let target = root.path.join("elsewhere");
    File::create(&target)?.set_len(1 << 20)?;
    fs::remove_file(&memory)?;
    std::os::unix::fs::symlink(&target, &memory)?;
    assert!(copy_out(&state, &file, hash).is_err());
    fs::remove_file(&memory)?;
    fs::remove_file(&devices)
}
