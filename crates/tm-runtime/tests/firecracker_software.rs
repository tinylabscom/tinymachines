//! Software disks under Firecracker, end to end: the guest kernel builds the
//! verity devices from the roots the host passes and refuses a changed block,
//! whether it changed before boot or under the running guest. The ordinary app
//! also checks the process-only procfs and concealed guest metadata view.
//!
//! `TM_FIRECRACKER` names a trusted Firecracker executable and
//! `TM_FIRECRACKER_GUEST_DIR` holds `kernel` and the `build-initramfs.sh`
//! output. Needs `cc` with a static libc and `mke2fs`.
#![cfg(target_os = "linux")]

#[path = "../../../tests/support/native_input.rs"]
mod native_input;
#[allow(unused_imports)]
use native_input::native_input;
#[path = "../../tm-vmm/tests/support/run_app.rs"]
mod run_app;

use std::error::Error;
use std::fs::{self, DirBuilder, File, Permissions};
use std::os::unix::fs::{DirBuilderExt, FileExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

use aws_lc_rs::digest::{SHA384, digest};
use run_app::run_app;
use tm_runtime::disk::{Tree, VerifiedDisk, hash, member_len};
use tm_vmm::backends::{Firecracker, FirecrackerSandbox};
use tm_vmm::{
    BootImage, BootInputs, BootProtocol, ImageHash, RunningVm, Snapshot, Stop, Stopped, VmBackend,
};

struct Sha384;

impl ImageHash for Sha384 {
    fn hash(bytes: &[u8]) -> [u8; 48] {
        hash(bytes)
    }
}

#[expect(
    clippy::disallowed_methods,
    reason = "test images are pinned to themselves"
)]
fn image(path: PathBuf) -> Result<BootImage, Box<dyn Error>> {
    let bytes = fs::read(path)?;
    let pin = hash(&bytes);
    Ok(BootImage::check::<Sha384>(bytes, &pin)?)
}

/// The test app in `source`, built with `flags`, and its digest.
fn compile(
    out: &Path,
    source: &str,
    flags: &[&str],
) -> Result<(Vec<u8>, [u8; 48]), Box<dyn Error>> {
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join(source);
    let built = Command::new("cc")
        .args(["-static", "-Os", "-s", "-Wall", "-Wextra", "-Werror"])
        .args(flags)
        .arg("-o")
        .args([out.as_os_str(), source.as_os_str()])
        .status()?;
    assert!(built.success(), "compile the test app");
    let app = fs::read(out)?;
    let app_digest = digest(&SHA384, &app).as_ref().try_into()?;
    Ok((app, app_digest))
}

/// The sandbox this run of the tests is for.
fn test_sandbox() -> FirecrackerSandbox {
    match std::env::var("TM_TEST_SANDBOX").as_deref() {
        Ok("builtin") => FirecrackerSandbox::Builtin,
        _ => FirecrackerSandbox::Namespaces,
    }
}

#[test]
#[ignore = "needs KVM, Firecracker, a built guest, cc and mke2fs"]
fn native_guest_checks_its_software_disks() -> Result<(), Box<dyn Error>> {
    let program = std::env::var_os("TM_FIRECRACKER").ok_or("set TM_FIRECRACKER")?;
    let guest = PathBuf::from(
        std::env::var_os("TM_FIRECRACKER_GUEST_DIR").ok_or("set TM_FIRECRACKER_GUEST_DIR")?,
    );
    let sandbox = test_sandbox();
    let root = std::env::temp_dir().join(format!("tm-fcs-{}", std::process::id()));
    DirBuilder::new().mode(0o700).create(&root)?;
    let state = root.join("state");
    DirBuilder::new().mode(0o700).create(&state)?;

    let source = "tests/support/software-app.c";
    let app = compile(&root.join("app"), source, &[])?;
    let watcher = compile(&root.join("watcher"), source, &["-DWATCH"])?;
    // Succeeds only if the guest has no interface but `lo` and no route out.
    let source = "../../tests/features/projects/isolated/app.c";
    let isolated = compile(&root.join("isolated"), source, &[])?;

    // Two disks in one file, laid out as a machine file lays them out.
    let mut machine = vec![0; 4096];
    let mut members = Vec::new();
    for (name, fill) in [("first", b'a'), ("second", b'b')] {
        let files = root.join(name);
        fs::create_dir(&files)?;
        fs::write(files.join("data"), vec![fill; 700_000])?;
        // The guest runs the app as another user, whatever this host's umask.
        fs::set_permissions(files.join("data"), Permissions::from_mode(0o644))?;
        fs::set_permissions(&files, Permissions::from_mode(0o755))?;
        let ext4 = root.join(format!("{name}.ext4"));
        let made = Command::new("mke2fs")
            .args([
                "-q",
                "-F",
                "-t",
                "ext4",
                // The verity device's block size: ext4 cannot use a smaller one.
                "-b",
                "4096",
                "-m",
                "0",
                "-O",
                "^has_journal",
                "-d",
            ])
            .args([files.as_os_str(), ext4.as_os_str(), "2M".as_ref()])
            .status()?;
        assert!(made.success(), "make the disk");
        let bytes = fs::read(ext4)?;
        let tree = Tree::of(&bytes[..], bytes.len() as u64)?;
        members.push((name, machine.len() as u64, bytes.len() as u64, tree.root()));
        machine.extend_from_slice(&bytes);
        machine.extend_from_slice(tree.hashes());
        assert_eq!(
            machine.len() as u64,
            members.last().map_or(0, |m| m.1 + member_len(m.2))
        );
    }
    let path = root.join("machine");
    fs::write(&path, &machine)?;

    let backend = Firecracker::new(fs::read(program)?, state.clone())
        .with_sandbox(sandbox)
        .with_setup_program(run_app::setup_program()?);
    let kernel = image(guest.join("kernel"))?;
    let initramfs = image(guest.join("initramfs.cpio"))?;
    // A guest is booted, or saved once and carried on from after that.
    let saved = root.join("saved");
    let mut pin = None;
    // `mounted` runs once, while a guest that has mounted its disks runs.
    let mut boot = |(app, app_digest): &(Vec<u8>, [u8; 48]),
                    save: bool,
                    mounted: &(dyn Fn() -> std::io::Result<()> + Sync)|
     -> Result<(bool, Stopped), Box<dyn Error>> {
        let file = File::open(&path)?;
        let disks: Vec<_> = members
            .iter()
            .map(|&(name, offset, len, root)| {
                Ok::<_, std::io::Error>((
                    name,
                    VerifiedDisk::open(file.try_clone()?, offset, len, root)?,
                ))
            })
            .collect::<Result<_, _>>()?;
        let mut software_disks = [None; tm_vmm::MAX_SOFTWARE_DISKS];
        for (slot, (name, disk)) in software_disks.iter_mut().zip(&disks) {
            *slot = Some(disk.vmm(name));
        }
        let inputs = BootInputs {
            protocol: BootProtocol::Mailbox,
            kernel: &kernel,
            initramfs: &initramfs,
            application: app,
            application_digest: app_digest,
            software_disks,
            memory_mib: 512,
        };
        let mut vm = if save {
            let digest = match pin {
                Some(digest) => digest,
                None => *pin.insert(backend.snapshot(inputs, &File::create(&saved)?, hash)?),
            };
            let snapshot = Snapshot {
                file: &File::open(&saved)?,
                digest: &digest,
                hash,
            };
            let waiting = backend.wait_from(BootProtocol::Mailbox, Some(file), 512, &snapshot)?;
            // The saved guest had already mounted its disks.
            mounted()?;
            waiting.start(app, app_digest)?
        } else {
            backend.start(backend.preflight(inputs)?)?
        };
        let ready = std::thread::scope(|threads| {
            // A booting guest answers only after mounting, and its staged files
            // stay until then. A failed boot removes them too.
            let after = (!save).then(|| {
                threads.spawn(|| {
                    while fs::read_dir(&state)?.next().is_some() {
                        std::thread::yield_now();
                    }
                    mounted()
                })
            });
            let ready = vm.wait_ready();
            if let Some(after) = after {
                after.join().expect("join")?;
            }
            Ok::<_, std::io::Error>(ready)
        })?;
        ready?;
        let passed = run_app(&mut vm)?;
        let stop = if passed {
            Stop::AcknowledgeReady
        } else {
            Stop::Abort
        };
        Ok((passed, vm.stop(stop)?))
    };
    let saves = !matches!(sandbox, FirecrackerSandbox::Builtin);
    let unchanged = || Ok(());
    // One byte of the second disk's file data, after the roots were signed.
    let (first, last) = (
        members[1].1 as usize,
        members[1].1 as usize + members[1].2 as usize,
    );
    // Whole blocks only: a `b` ending the block before the file would otherwise
    // put the change outside it.
    let at = first
        + 4096
            * machine[first..last]
                .as_chunks::<4096>()
                .0
                .iter()
                .position(|block| block.iter().all(|&b| b == b'b'))
                .ok_or("no file data found")?;
    let write = |byte: u8| {
        File::options()
            .write(true)
            .open(&path)?
            .write_all_at(&[byte], at as u64)
    };
    let change = || write(b'X');

    for save in [false, true] {
        if save && !saves {
            continue;
        }
        write(b'b')?;
        assert_eq!(
            boot(&isolated, save, &unchanged)?,
            (true, Stopped::GuestPoweredOff)
        );
        assert_eq!(
            boot(&app, save, &unchanged)?,
            (true, Stopped::GuestPoweredOff)
        );
        // Changed under a running guest: its next read of that block is refused.
        assert_eq!(
            boot(&watcher, save, &change)?,
            (true, Stopped::GuestPoweredOff)
        );
        // The changed file no longer runs an app that reads it.
        assert_eq!(
            boot(&app, save, &unchanged)?,
            (false, Stopped::HostDestroyed)
        );
    }

    assert_eq!(fs::read_dir(&state)?.count(), 0);
    fs::remove_dir_all(root)?;
    Ok(())
}

/// Real software from a disk: CPython computes and the guest is ready only if
/// its exact output comes back. `TM_PYTHON_FIXTURE_DIR` holds the
/// `software.ext4` of `tools/seed/python-fixture.sh` for this architecture.
/// Without it there is nothing to run, as in the Mac pack tests.
#[test]
#[ignore = "needs KVM, Firecracker, a built guest, cc and the Python disk"]
fn native_guest_runs_python_from_a_software_disk() -> Result<(), Box<dyn Error>> {
    let Some(fixture) = native_input("TM_PYTHON_FIXTURE_DIR") else {
        return Ok(());
    };
    let var = |name| std::env::var_os(name).ok_or(format!("set {name}"));
    let guest = PathBuf::from(var("TM_FIRECRACKER_GUEST_DIR")?);
    let root = std::env::temp_dir().join(format!("tm-fcpy-{}", std::process::id()));
    DirBuilder::new().mode(0o700).create(&root)?;
    let state = root.join("state");
    DirBuilder::new().mode(0o700).create(&state)?;
    let python = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/support/python-app.h"
    );
    let (app, app_digest) = compile(
        &root.join("app"),
        "../../tests/support/claude-startup-app.c",
        // `run_app` sends no input.
        &["-include", python, "-DTM_NO_INPUT"],
    )?;

    let bytes = fs::read(Path::new(&fixture).join("software.ext4"))?;
    let tree = Tree::of(&bytes[..], bytes.len() as u64)?;
    let path = root.join("machine");
    fs::write(&path, [&[0; 4096][..], &bytes, tree.hashes()].concat())?;
    let file = File::open(&path)?;
    let disk = VerifiedDisk::open(file, 4096, bytes.len() as u64, tree.root())?;

    let backend = Firecracker::new(fs::read(var("TM_FIRECRACKER")?)?, state.clone())
        .with_sandbox(test_sandbox())
        .with_setup_program(run_app::setup_program()?);
    let mut software_disks = [None; tm_vmm::MAX_SOFTWARE_DISKS];
    software_disks[0] = Some(disk.vmm("python"));
    let kernel = image(guest.join("kernel"))?;
    let initramfs = image(guest.join("initramfs.cpio"))?;
    let mut vm = backend.start(backend.preflight(BootInputs {
        protocol: BootProtocol::Mailbox,
        kernel: &kernel,
        initramfs: &initramfs,
        application: &app,
        application_digest: &app_digest,
        software_disks,
        memory_mib: 512,
    })?)?;
    vm.wait_ready()?;
    assert!(run_app(&mut vm)?, "Python did not compute what it should");
    assert_eq!(vm.stop(Stop::AcknowledgeReady)?, Stopped::GuestPoweredOff);
    assert_eq!(fs::read_dir(&state)?.count(), 0);
    fs::remove_dir_all(root)?;
    Ok(())
}
