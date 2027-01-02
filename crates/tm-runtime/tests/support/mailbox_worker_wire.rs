//! What the HVF worker refuses before it starts anything.

use super::*;

/// The memory size every launch frame carries after its disk count.
const MEMORY: [u8; 4] = 128_u32.to_be_bytes();

#[test]
fn malformed_worker_launch_frames_do_not_reach_native_start() {
    for input in [
        b"badmagic".to_vec(),
        HELLO.to_vec(),
        [HELLO.as_slice(), &[2]].concat(),
        [HELLO.as_slice(), &[1, 2]].concat(),
    ] {
        let mut out = Vec::new();
        assert!(run_session(input.as_slice(), &mut out, |_, _| panic!("unexpected file")).is_err());
        assert!(out.is_empty());
    }
    let mut input = [HELLO.as_slice(), &[0; 102]].concat();
    input[HELLO.len()] = 1; // the protocol byte
    write_count(&mut input, MAX_MEMBER_BYTES + 1).unwrap();
    let mut out = Vec::new();
    assert_eq!(
        run_session(input.as_slice(), &mut out, |_, _| panic!("unexpected file"))
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidData
    );
    assert!(out.is_empty());
}

#[test]
fn a_worker_refuses_an_image_that_does_not_match_its_digest() -> io::Result<()> {
    let digest = crate::disk::hash(b"checked");
    for changed in 0..2 {
        let mut frame = [HELLO.as_slice(), &[0; 54]].concat();
        frame[HELLO.len()] = 1; // the protocol byte
        for image in 0..2 {
            frame.extend_from_slice(&digest);
            write_field(
                &mut frame,
                if image == changed {
                    b"changed"
                } else {
                    b"checked"
                },
            )?;
        }
        write_field(&mut frame, b"app")?;
        let mut output = Vec::new();
        let error = run_session(frame.as_slice(), &mut output, |_, _| {
            panic!("unexpected file")
        })
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            "boot image does not match its expected digest"
        );
        assert!(
            output.is_empty(),
            "the worker answered as if it had started"
        );
    }
    Ok(())
}

#[test]
fn declared_disk_missing_from_worker_refuses_before_native_start() -> io::Result<()> {
    let mut frame = [HELLO.as_slice(), &[1, 1], &MEMORY, &[0; 48]].concat();
    for _ in 0..2 {
        frame.extend_from_slice(&crate::disk::hash(b"x"));
        write_field(&mut frame, b"x")?;
    }
    write_field(&mut frame, b"x")?;
    // The disk's offset, length and signed root follow the members.
    frame.extend_from_slice(&[0; 64]);
    let mut output = Vec::new();
    let error = run_session(frame.as_slice(), &mut output, |_, _| {
        Err(io::ErrorKind::NotFound.into())
    })
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    assert!(output.is_empty());
    Ok(())
}

#[test]
fn a_worker_refuses_disks_whose_roots_were_swapped() -> io::Result<()> {
    // Two disks and their block hashes back to back, as in a machine file.
    let disks = [[0x42_u8; 4096], [0x17; 4096]];
    let mut file = Vec::new();
    let mut entries = Vec::new();
    for disk in &disks {
        let tree = crate::disk::Tree::of(&disk[..], 4096)?;
        entries.push((file.len() as u64, tree.root()));
        file.extend_from_slice(disk);
        file.extend_from_slice(tree.leaves());
    }
    let path = std::env::temp_dir().join(format!("tmw-swap-{}", std::process::id()));
    std::fs::write(&path, &file)?;
    let mut frame = [HELLO.as_slice(), &[1, 2], &MEMORY, &[0; 48]].concat();
    for _ in 0..2 {
        frame.extend_from_slice(&crate::disk::hash(b"x"));
        write_field(&mut frame, b"x")?;
    }
    write_field(&mut frame, b"app")?;
    // Each offset is sent with the other disk's root.
    for (name, (offset, _), (_, root)) in [
        ("claude", entries[0], entries[1]),
        ("python", entries[1], entries[0]),
    ] {
        write_field(&mut frame, name.as_bytes())?;
        frame.extend_from_slice(&offset.to_be_bytes());
        frame.extend_from_slice(&512_u64.to_be_bytes());
        frame.extend_from_slice(root.as_bytes());
    }
    let mut output = Vec::new();
    let error = run_session(frame.as_slice(), &mut output, |_, _| {
        std::fs::File::open(&path)
    });
    std::fs::remove_file(&path)?;
    assert_eq!(
        error.unwrap_err().to_string(),
        "software disk hashes do not match the signed root"
    );
    assert!(output.is_empty());
    Ok(())
}

#[test]
fn a_damaged_snapshot_or_an_unknown_session_never_reaches_native_start() -> io::Result<()> {
    let refused = |frame: &[u8], file: &dyn Fn() -> io::Result<File>| {
        let frame = [HELLO.as_slice(), frame].concat();
        let mut output = Vec::new();
        let error = run_session(frame.as_slice(), &mut output, |_, _| file())
            .expect_err("a frame no parent sends");
        assert!(output.is_empty());
        error
    };
    let no_file = || panic!("unexpected file");
    for frame in [&[255][..], &[0, 255], &[SNAPSHOT, 255], &[BUILD, 255]] {
        assert_eq!(refused(frame, &no_file).kind(), io::ErrorKind::InvalidData);
    }
    // Saved with one digest, offered with another.
    let path = std::env::temp_dir().join(format!("tmw-saved-{}", std::process::id()));
    std::fs::write(&path, [7; 4096])?;
    let mut frame = [&[RESTORE, 0, 0][..], &MEMORY].concat();
    frame.extend_from_slice(&crate::disk::hash(b"what was saved"));
    frame.extend_from_slice(&crate::disk::hash(b"app"));
    refused(&frame, &|| File::open(&path));
    // The same for a copy of a running guest, which is sent no app.
    let mut frame = [&[COPY, 0, 0][..], &MEMORY].concat();
    frame.extend_from_slice(&crate::disk::hash(b"what was saved"));
    refused(&frame, &|| File::open(&path));
    std::fs::remove_file(&path)
}

#[test]
fn a_builder_guest_or_a_missing_worker_program_is_refused() {
    let image = |bytes: &[u8]| {
        let mut sent = crate::disk::hash(bytes).to_vec();
        write_field(&mut sent, bytes).expect("frame");
        read_image(&mut sent.as_slice()).expect("image")
    };
    let (kernel, initramfs) = (image(b"kernel"), image(b"initramfs"));
    let inputs = |protocol| BootInputs {
        protocol,
        kernel: &kernel,
        initramfs: &initramfs,
        application: b"app",
        application_digest: &[0; 48],
        software_disks: Default::default(),
        memory_mib: 128,
    };
    let mut frame = Vec::new();
    assert!(write_guest(&mut frame, &inputs(BootProtocol::BuilderJob)).is_err());
    assert!(frame.is_empty());
    let missing = Path::new("/nonexistent/tinymachine");
    assert!(Worker::ready_for(missing, &inputs(BootProtocol::Mailbox)).is_err());
}

#[test]
fn a_builder_job_with_unusable_scratch_or_a_short_frame_never_starts() -> io::Result<()> {
    let path = std::env::temp_dir().join(format!("tmw-scratch-{}", std::process::id()));
    let scratch = File::options()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&path)?;
    std::fs::remove_file(&path)?;
    let mut refusals = Vec::new();
    // Not whole sectors, then a usable size. The job itself never follows.
    for len in [513, 1 << 20] {
        scratch.set_len(len)?;
        let mut output = Vec::new();
        let frame = [HELLO.as_slice(), &[BUILD, 1]].concat();
        let refused = run_session(frame.as_slice(), &mut output, |_, _| scratch.try_clone());
        assert!(output.is_empty());
        refusals.push(refused.expect_err("no job").kind());
    }
    assert_eq!(refusals[1], io::ErrorKind::UnexpectedEof);
    assert_ne!(refusals[0], refusals[1]);
    Ok(())
}

#[test]
fn a_workers_words_cannot_drive_the_terminal() {
    assert_eq!(super::printable(b"no\n\t\x1b[2J\r"), "no\n\t\\u{1b}[2J\\r");
}
