//! Run the HVF probe in an explicitly entitled copy of this test process.

#![cfg(all(
    feature = "native-witness",
    target_os = "macos",
    target_arch = "aarch64"
))]

#[path = "../../../tests/support/native_input.rs"]
mod native_input;
#[allow(unused_imports)]
use native_input::native_input;
use std::fs::{self, DirBuilder};
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

#[path = "support/image.rs"]
mod image;
#[path = "support/run_app.rs"]
mod run_app;

const CHILD: &str = "TM_VMM_NATIVE_PROBE_CHILD";

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn native_vcpu_runs_and_tears_down() -> Result<(), Box<dyn std::error::Error>> {
    if std::env::var_os(CHILD).is_some() {
        tm_vmm::probe_hvf()?;
        if let Some(dir) = native_input("TM_HVF_LINUX_PROBE_DIR") {
            let dir = PathBuf::from(dir);
            tm_vmm::probe_hvf_linux(
                &fs::read(dir.join("Image"))?,
                &fs::read(dir.join("initrd"))?,
                &fs::read(dir.join("guest.dtb"))?,
            )?;
        }
        if let Some(dir) = native_input("TM_SLICE4_SIGNED_FIXTURE_DIR") {
            let dir = PathBuf::from(dir);
            let image = fs::read(dir.join("Image"))?;
            let initramfs = fs::read(dir.join("initramfs.cpio"))?;
            let app = fs::read(dir.join("fixture-app"))?;
            let digest = fixture_digest(&dir)?;
            restore_a_guest_that_is_waiting_for_its_app(&image, &initramfs, &app, &digest)?;
            save_a_guest_while_it_runs(&image, &initramfs, &app, &digest)?;
        }
        return Ok(());
    }
    signed_child("native_vcpu_runs_and_tears_down")
}

#[test]
fn native_fixture_replies_and_changed_app_is_refused() -> Result<(), Box<dyn std::error::Error>> {
    let dir = PathBuf::from(
        std::env::var_os("TM_SLICE4_SIGNED_FIXTURE_DIR")
            .ok_or("set TM_SLICE4_SIGNED_FIXTURE_DIR to a provisioned native boot fixture")?,
    );
    if std::env::var_os(CHILD).is_none() {
        return signed_child("native_fixture_replies_and_changed_app_is_refused");
    }
    use tm_vmm::backends::Hvf;
    use tm_vmm::{BootInputs, BootProtocol, RunningVm, Stop, Stopped, VmBackend};

    let image = fs::read(dir.join("Image"))?;
    let initramfs = fs::read(dir.join("initramfs.cpio"))?;
    let app = fs::read(dir.join("fixture-app"))?;
    let digest = fixture_digest(&dir)?;
    let kernel = image::boot_image(image.clone());
    let initramfs_image = image::boot_image(initramfs.clone());
    let inputs = BootInputs {
        protocol: BootProtocol::Mailbox,
        kernel: &kernel,
        initramfs: &initramfs_image,
        application: &app,
        application_digest: &digest,
        software_disks: Default::default(),
        memory_mib: 128,
    };
    // These are the actual bytes supplied to the native backend, not merely manifest names.
    assert_eq!(&kernel[..], image.as_slice());
    assert_eq!(&initramfs_image[..], initramfs.as_slice());
    assert_eq!(inputs.application, fs::read(dir.join("fixture-app"))?);
    let mut vm = Hvf.start(Hvf.preflight(inputs)?)?;
    vm.wait_ready()?;
    assert_eq!(run_app::call_app(&mut vm, &[2])?, b"follow complete\n");
    assert_eq!(vm.stop(Stop::Abort)?, Stopped::HostDestroyed);

    let mut changed = app.clone();
    changed.push(0);
    let mut vm = Hvf.start(Hvf.preflight(BootInputs {
        application: &changed,
        ..inputs
    })?)?;
    vm.wait_ready()
        .expect_err("changed application bytes must not reach the mailbox");
    assert_eq!(vm.stop(Stop::Abort)?, Stopped::HostDestroyed);
    Ok(())
}

fn signed_child(name: &str) -> Result<(), Box<dyn std::error::Error>> {
    let id = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    // The clock ticks in microseconds, so the two tests can read the same time.
    let dir = std::env::temp_dir().join(format!("tm-hvf-{}-{name}-{id}", std::process::id()));
    DirBuilder::new().mode(0o700).create(&dir)?;
    let scratch = Scratch(dir);
    let child = scratch.0.join("native_hvf");
    fs::copy(std::env::current_exe()?, &child)?;
    let entitlements = concat!(env!("CARGO_MANIFEST_DIR"), "/examples/hvf.entitlements");
    let signed = Command::new("/usr/bin/codesign")
        .args(["--force", "--sign", "-", "--entitlements", entitlements])
        .arg(&child)
        .output()?;
    assert!(
        signed.status.success(),
        "could not entitle HVF test: {signed:?}"
    );
    let ran = Command::new(child)
        .args(["--exact", name])
        .env(CHILD, "1")
        .output()?;
    assert!(ran.status.success(), "native HVF probe failed: {ran:?}");
    Ok(())
}

// This crate has no hash of its own. Enough to notice a changed byte.
fn hash(bytes: &[u8]) -> [u8; 48] {
    let mut lanes = [0xcbf2_9ce4_8422_2325_u64; 6];
    for chunk in bytes.chunks(48) {
        for (lane, word) in lanes.iter_mut().zip(chunk.chunks(8)) {
            let mut padded = [0; 8];
            padded[..word.len()].copy_from_slice(word);
            *lane = (*lane ^ u64::from_le_bytes(padded)).wrapping_mul(0x100_0000_01b3);
        }
    }
    let mut out = [0; 48];
    for (out, lane) in out.chunks_mut(8).zip(lanes) {
        out.copy_from_slice(&lane.to_le_bytes());
    }
    out
}

fn restore_a_guest_that_is_waiting_for_its_app(
    image: &[u8],
    initramfs: &[u8],
    app: &[u8],
    digest: &[u8; 48],
) -> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::FileExt;
    use std::time::Instant;
    use tm_vmm::backends::Hvf;
    use tm_vmm::{BootInputs, BootProtocol, RunningVm, Snapshot, Stop, Stopped, VmBackend};

    // The parent test removes the directory this copy runs from.
    let exe = std::env::current_exe()?;
    let path = exe
        .parent()
        .ok_or("test copy has no directory")?
        .join("saved");
    let writer = fs::File::options()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&path)?;
    let file = fs::File::open(&path)?;
    let (kernel, initramfs) = (
        image::boot_image(image.to_vec()),
        image::boot_image(initramfs.to_vec()),
    );
    let inputs = BootInputs {
        protocol: BootProtocol::Mailbox,
        kernel: &kernel,
        initramfs: &initramfs,
        application: app,
        application_digest: digest,
        software_disks: Default::default(),
        memory_mib: 128,
    };
    let saved = Hvf.snapshot(inputs, &writer, hash)?;
    let snapshot = Snapshot {
        file: &file,
        digest: &saved,
        hash,
    };
    for _ in 0..2 {
        // This checks the digest, so it also shows that no guest wrote to the file.
        let mut vm = Hvf.start(Hvf.restore(inputs, snapshot)?)?;
        let resumed = Instant::now();
        vm.wait_ready()?;
        // Without a seed it accepts, this kernel takes seconds to offer any bytes.
        let ready = resumed.elapsed();
        assert!(ready.as_secs() < 1, "guest was not reseeded: {ready:?}");
        assert!(run_app::run_app(&mut vm)?, "the restored app failed");
        assert_eq!(vm.stop(Stop::Abort)?, Stopped::HostDestroyed);
    }

    let mut altered = *digest;
    altered[0] ^= 1;
    let altered = BootInputs {
        application_digest: &altered,
        ..inputs
    };
    let mut vm = Hvf.start(Hvf.restore(altered, snapshot)?)?;
    vm.wait_ready()
        .expect_err("a restored guest must still check its app");
    vm.stop(Stop::Abort)?;

    // Nor does a waiting guest carry on: it has no app to carry on with.
    let carried = tm_vmm::backends::CheckedSnapshot::open(&snapshot, 0, 128)?
        .carry_on(Default::default())
        .err()
        .map(|error| error.to_string());
    assert_eq!(carried.as_deref(), Some("snapshot is of a waiting guest"));

    let refusal = |snapshot| {
        Hvf.restore(inputs, snapshot)
            .err()
            .map(|error| error.to_string())
    };
    // The VM is there before the launch asks for it, and goes if none ever does.
    let waiting = Hvf.restore(inputs, snapshot)?;
    let taken = Some("process HVF VM slot unavailable");
    assert_eq!(refusal(snapshot).as_deref(), taken);
    drop(waiting);

    let changed = Some("snapshot does not match its digest".to_owned());
    // One byte of its memory, then one of its registers.
    for offset in [4096, 128 << 20] {
        let mut byte = [0];
        writer.read_exact_at(&mut byte, offset)?;
        writer.write_all_at(&[byte[0] ^ 1], offset)?;
        assert_eq!(refusal(snapshot), changed);
        writer.write_all_at(&byte, offset)?;
    }
    assert_eq!(refusal(snapshot), None);
    writer.set_len(128 << 20)?;
    assert_eq!(refusal(snapshot).as_deref(), Some("snapshot is too short"));
    Ok(())
}

fn fixture_digest(dir: &std::path::Path) -> Result<[u8; 48], Box<dyn std::error::Error>> {
    let hex = fs::read_to_string(dir.join("fixture-app.sha384"))?;
    let hex = hex.trim();
    if !hex.is_ascii() || hex.len() != 96 {
        return Err("expected app payload hex digest".into());
    }
    let mut digest = [0; 48];
    for (i, byte) in digest.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)?;
    }
    Ok(digest)
}

fn save_a_guest_while_it_runs(
    image: &[u8],
    initramfs: &[u8],
    app: &[u8],
    digest: &[u8; 48],
) -> Result<(), Box<dyn std::error::Error>> {
    use tm_vmm::backends::{CheckedSnapshot, Hvf, HvfVm};
    use tm_vmm::{BootInputs, BootProtocol, RunningVm, Snapshot, Stop, VmBackend};

    // 12 is the fixture app's `keep_note`; "s" also leaves a process running.
    fn note(
        vm: &mut HvfVm<'_>,
        sequence: u64,
        byte: u8,
    ) -> Result<String, Box<dyn std::error::Error>> {
        let (printed, status) = run_app::submit(vm, sequence, &[12, byte])?;
        assert_eq!(status, 0, "{printed}");
        Ok(printed)
    }
    fn parts(reply: &str) -> (&str, &str, &str) {
        let (random, rest) = reply.split_once(' ').expect("random bytes");
        let (notes, woken) = rest.split_once('|').expect("notes");
        (random, notes, woken)
    }

    // The parent test removes the directory this copy runs from.
    let exe = std::env::current_exe()?;
    let dir = exe.parent().ok_or("test copy has no directory")?;
    let create = |name: &str| {
        fs::File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .open(dir.join(name))
    };
    let (kernel, initramfs) = (
        image::boot_image(image.to_vec()),
        image::boot_image(initramfs.to_vec()),
    );
    let inputs = BootInputs {
        protocol: BootProtocol::Mailbox,
        kernel: &kernel,
        initramfs: &initramfs,
        application: app,
        application_digest: digest,
        software_disks: Default::default(),
        memory_mib: 128,
    };
    // A process has one VM at a time, so each goes before its copy runs.
    let copy_of = |file: &fs::File, digest: &[u8; 48]| {
        let snapshot = Snapshot { file, digest, hash };
        let mut copy = CheckedSnapshot::open(&snapshot, 0, 128)?.carry_on(Default::default())?;
        // A machine's owner starts a copy as it starts any VM.
        copy.wait_ready()?;
        copy.begin_mailbox()?;
        Ok::<_, tm_vmm::ProbeError>(copy)
    };

    let mut original = Hvf.start(Hvf.preflight(inputs)?)?;
    original.wait_ready()?;
    original.begin_mailbox()?;
    assert_eq!(parts(&note(&mut original, 1, b's')?).1, "s");
    let first = create("first")?;
    let started = std::time::Instant::now();
    // As a machine's owner saves it.
    let saved = tm_vmm::RunningVm::save(&mut original, &first, hash)?;
    println!("paused and saved in {} ms", started.elapsed().as_millis());
    let after = note(&mut original, 2, b'b')?;
    original.stop(Stop::Abort)?;

    let mut copy = copy_of(&first, &saved)?;
    let copied = note(&mut copy, 2, b'c')?;
    let ((random, kept, woken), (copy_random, copy_kept, copy_woken)) =
        (parts(&after), parts(&copied));
    // The copy has what was written before the save, and nothing after it.
    assert_eq!((kept, copy_kept), ("sb", "sc"));
    assert_ne!(random, copy_random, "both drew the same random bytes");
    // The process left behind was continued in both, with different random state.
    assert_eq!(
        (woken.len(), copy_woken.len()),
        (32, 32),
        "{after} {copied}"
    );
    assert_ne!(woken, copy_woken, "it drew the same bytes in both");

    // A copy can be saved in turn.
    let second = create("second")?;
    let saved_again = copy.save(&second, hash)?;
    assert_eq!(parts(&note(&mut copy, 3, b'e')?).1, "sce");
    copy.stop(Stop::Abort)?;
    let mut again = copy_of(&second, &saved_again)?;
    assert_eq!(parts(&note(&mut again, 3, b'd')?).1, "scd");
    again.stop(Stop::Abort)?;

    // A warm launch would give a running guest its app a second time.
    let snapshot = Snapshot {
        file: &first,
        digest: &saved,
        hash,
    };
    let refused = Hvf.restore(inputs, snapshot).err().map(|e| e.to_string());
    assert_eq!(refused.as_deref(), Some("snapshot is of a running guest"));
    Ok(())
}
