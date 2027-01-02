//! Large signed-member custody without storing payload bytes in host heap.

#![cfg(unix)]

#[path = "../../../tests/support/native_input.rs"]
mod native_input;
#[allow(unused_imports)]
use native_input::native_input;
use std::fs::{self, File};
use std::io::{self, Cursor, Read, Write};
use std::os::unix::fs::{DirBuilderExt, FileExt};
use std::path::PathBuf;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use tm_package::PackageDigest;
use tm_runtime::input::VerifiedFile;

struct Staging(PathBuf);

impl Staging {
    fn new() -> io::Result<Self> {
        let mut nonce = [0; 16];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| io::Error::other("test entropy unavailable"))?;
        let path =
            std::env::temp_dir().join(format!("tm-custody-{:032x}", u128::from_ne_bytes(nonce)));
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }
}

impl Drop for Staging {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// What a publisher signs for a software disk: the root of its block hashes.
fn root(bytes: &[u8]) -> PackageDigest {
    tm_runtime::disk::Tree::of(bytes, bytes.len() as u64)
        .expect("tree")
        .root()
}

#[test]
fn retains_exact_read_only_bytes_and_leaves_next_member_unread() -> io::Result<()> {
    let staging = Staging::new()?;
    let payload = vec![0xab; 132 * 1024];
    let mut input = Cursor::new(payload.as_slice()).chain(b"next".as_slice());
    let retained = VerifiedFile::capture(
        &mut input,
        payload.len() as u64,
        256 * 1024,
        root(&payload),
        &staging.0,
    )?;
    let mut next = [0; 4];
    input.read_exact(&mut next)?;
    assert_eq!(&next, b"next");
    let mut tail = [0; 512];
    retained
        .file()
        .read_exact_at(&mut tail, payload.len() as u64 - 512)?;
    assert_eq!(tail, [0xab; 512]);
    assert!(retained.file().write_all(b"patch").is_err());
    assert!(fs::read_dir(&staging.0)?.next().is_none());
    Ok(())
}

#[test]
fn refuses_invalid_custody_without_retaining_a_file() -> io::Result<()> {
    let staging = Staging::new()?;
    let valid = [0x11; 4096];
    let altered = [0x22; 4096];
    let expected = root(&valid);
    for (input, length, limit, kind) in [
        (&valid[..], 0, 4096, io::ErrorKind::InvalidData),
        (&valid[..], 4096, 4095, io::ErrorKind::InvalidData),
        // A software disk is whole 4096-byte blocks.
        (&valid[..], 512, 4096, io::ErrorKind::InvalidData),
        (&valid[..4095], 4096, 4096, io::ErrorKind::UnexpectedEof),
        (&altered[..], 4096, 4096, io::ErrorKind::InvalidData),
    ] {
        let error = VerifiedFile::capture(input, length, limit, expected, &staging.0).unwrap_err();
        assert_eq!(error.kind(), kind);
        assert!(fs::read_dir(&staging.0)?.next().is_none());
    }
    Ok(())
}

#[test]
fn captures_real_claude_binary_when_provisioned() -> Result<(), Box<dyn std::error::Error>> {
    let Some(binary) = native_input("TM_CLAUDE_ARM64_CUSTODY_FIXTURE") else {
        return Ok(());
    };
    let staging = Staging::new()?;
    let original = File::open(binary)?;
    let binary_bytes = 350_676_552;
    assert_eq!(original.metadata()?.len(), binary_bytes);
    // Padded to whole blocks, as it would be inside a disk image.
    let bytes = binary_bytes.next_multiple_of(4096);
    let padded = || (&original).chain(io::repeat(0).take(bytes - binary_bytes));
    let digest = tm_runtime::disk::Tree::of(padded(), bytes)?.root();
    std::io::Seek::rewind(&mut &original)?;
    let retained = VerifiedFile::capture(padded(), bytes, 448 << 20, digest, &staging.0)?;
    assert_eq!(retained.file().metadata()?.len(), bytes);
    let mut header = [0; 4];
    retained.file().read_exact_at(&mut header, 0)?;
    assert_eq!(&header, b"\x7fELF");
    assert!(fs::read_dir(&staging.0)?.next().is_none());
    Ok(())
}

#[test]
fn refuses_to_stage_in_a_directory_others_could_swap_files_in() -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let staging = Staging::new()?;
    fs::set_permissions(&staging.0, fs::Permissions::from_mode(0o777))?;
    let valid = [0x11; 4096];
    let error =
        VerifiedFile::capture(&valid[..], 4096, 4096, root(&valid), &staging.0).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(fs::read_dir(&staging.0)?.next().is_none());
    Ok(())
}
