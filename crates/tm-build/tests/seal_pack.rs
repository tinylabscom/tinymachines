//! A signed pack passes the checks `build` makes; unusable contents are never signed.

use std::fs;
use std::io::Write;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};

use aws_lc_rs::signature::{KeyPair, ML_DSA_87_SIGNING, PqdsaKeyPair};
use tm_build::rootfs::RootfsError;
use tm_build::{BuildEvidenceError, PackContents, PackSeal, seal_pack};
use tm_package::pack::{MailboxBodyType, MailboxContract, PackResources};
use tm_package::{Error, GuestArch, GuestTarget, PackageDigest};
use tm_runtime::input::{PackPayload, VerifiedPackInput};
use tm_runtime::launch::TrustSource;

struct Scratch {
    dir: PathBuf,
    key: Vec<u8>,
    public: Vec<u8>,
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

impl Scratch {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("tm-seal-pack-{name}-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("directory");
        let pair = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).expect("key");
        let public = pair.public_key().as_ref().to_vec();
        let hex: String = public.iter().map(|byte| format!("{byte:02x}")).collect();
        fs::write(
            dir.join("trust.toml"),
            format!(
                "version = 1\nsuite = 'tm-dev-mldsa87-sha384-v1'\ngeneration = 1\n\
                 valid_from = 1\nvalid_until = 99999999999\npublisher = 'tools'\n\
                 public_key = '{hex}'\nrevoked_keys = []\nrevoked_manifests = []\n"
            ),
        )
        .expect("trust");
        let key = pair.to_pkcs8v1().expect("pkcs8").as_ref().to_vec();
        Self { dir, key, public }
    }

    fn file(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.dir.join(name);
        fs::write(&path, bytes).expect("file");
        path
    }

    /// Read a written pack back exactly as `build` does.
    fn capture(&self, pack: &Path, pin: PackageDigest) -> VerifiedPackInput {
        self.try_capture(pack, pin)
            .expect("a build accepts the pack")
    }

    fn try_capture(&self, pack: &Path, pin: PackageDigest) -> std::io::Result<VerifiedPackInput> {
        VerifiedPackInput::capture(
            pack,
            pin,
            &TrustSource {
                snapshot: &self.dir.join("trust.toml"),
                publisher: "tools",
                minimum_generation: 1,
            },
            &GuestTarget::fixture(GuestArch::Aarch64),
            &std::env::temp_dir(),
        )
    }
}

fn seal(contents: PackContents<'_>) -> PackSeal<'_> {
    PackSeal {
        name: "tools",
        publisher: "tools",
        arch: tm_package::GuestArch::Aarch64,
        contents,
        resources: PackResources::default(),
        mailbox: None,
        applications: &[],
        version: "1",
    }
}

fn newc(entries: &[(&str, u32, &[u8])]) -> Vec<u8> {
    let mut output = Vec::new();
    for &(name, mode, data) in entries.iter().chain(&[("TRAILER!!!", 0, b"".as_slice())]) {
        let mut header = String::from("070701");
        let (size, name_len) = (data.len() as u32, name.len() as u32 + 1);
        for field in [0, mode, 0, 0, 1, 0, size, 0, 0, 0, 0, name_len, 0] {
            header.push_str(&format!("{field:08x}"));
        }
        output.extend(header.bytes().chain(name.bytes()).chain([0]));
        output.resize(output.len().next_multiple_of(4), 0);
        output.extend_from_slice(data);
        output.resize(output.len().next_multiple_of(4), 0);
    }
    output
}

fn tools() -> Vec<u8> {
    newc(&[
        ("opt", 0o040_755, b""),
        ("opt/tinymachine", 0o040_755, b""),
        ("opt/tinymachine/tool", 0o100_755, b"tool"),
    ])
}

#[test]
fn a_rootfs_pack_carries_its_declarations_to_a_build() {
    let scratch = Scratch::new("rootfs");
    let rootfs = scratch.file("tools.cpio", &tools());
    let contract = MailboxContract {
        input: MailboxBodyType::Empty,
        reply: MailboxBodyType::Utf8,
    };
    let mut sealed = seal_pack(
        &PackSeal {
            resources: PackResources {
                default_memory_mib: NonZeroU32::new(128),
                minimum_memory_mib: NonZeroU32::new(64),
            },
            mailbox: Some(contract),
            ..seal(PackContents::Rootfs(&rootfs))
        },
        &scratch.key,
    )
    .expect("sealed");
    assert_eq!(sealed.key_id, PackageDigest::of(&scratch.public));
    let mut bytes = Vec::new();
    let pin = sealed.write(&mut bytes).expect("written");
    assert_eq!(pin, PackageDigest::of(&bytes));

    let pack = scratch.file("tools.tinypack", &bytes);
    let input = scratch.capture(&pack, pin);
    let declared = input.declaration();
    assert_eq!(declared.mailbox(), Some(contract));
    assert_eq!(
        declared.resources().default_memory_mib,
        NonZeroU32::new(128)
    );
    assert_eq!(declared.resources().minimum_memory_mib, NonZeroU32::new(64));
    assert!(matches!(input.payload(), PackPayload::Rootfs(found) if *found == tools()));

    // Even under a pin that matches them, extra bytes are not part of a pack.
    bytes.push(0);
    let longer = scratch.file("longer.tinypack", &bytes);
    let refused = scratch.try_capture(&longer, PackageDigest::of(&bytes));
    assert!(refused.is_err());
}

/// Bytes that pass for an ext4 disk with blocks of `1024 << log_block_size`.
fn ext4_like(len: usize, log_block_size: u8) -> Vec<u8> {
    let mut image: Vec<u8> = (0..len).map(|n| (n % 251) as u8).collect();
    image[1048..1052].copy_from_slice(&[log_block_size, 0, 0, 0]);
    image[1080..1082].copy_from_slice(&[0x53, 0xef]);
    image
}

#[cfg(unix)]
#[test]
fn a_disk_pack_is_accepted_and_a_disk_that_changes_while_sealing_is_not() {
    let scratch = Scratch::new("disk");
    // More than one hash block, so every block is copied and checked.
    let image = ext4_like(200 * 512, 2);
    let disk = scratch.file("tools.img", &image);
    let request = PackSeal {
        ..seal(PackContents::SoftwareDisk(&disk))
    };
    let mut sealed = seal_pack(&request, &scratch.key).expect("sealed");
    let mut bytes = Vec::new();
    let pin = sealed.write(&mut bytes).expect("written");
    assert!(bytes.ends_with(&image));
    let pack = scratch.file("tools.tinypack", &bytes);
    let input = scratch.capture(&pack, pin);
    assert!(matches!(
        input.payload(),
        PackPayload::Software(found, _) if found.len.get() == image.len() as u64
    ));

    let mut changed = fs::OpenOptions::new()
        .write(true)
        .open(&disk)
        .expect("open disk");
    changed.write_all(b"changed").expect("change disk");
    let error = sealed.write(Vec::new()).expect_err("changed disk");
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
}

#[test]
fn contents_and_declarations_no_build_accepts_are_never_signed() {
    let scratch = Scratch::new("refusals");
    let rootfs = scratch.file("tools.cpio", &tools());
    let good = seal(PackContents::Rootfs(&rootfs));
    let refusal = |request: &PackSeal<'_>| match seal_pack(request, &scratch.key) {
        Ok(_) => panic!("signed {request:?}"),
        Err(error) => error,
    };

    let init = scratch.file("init.cpio", &newc(&[("init", 0o100_755, b"init")]));
    assert!(matches!(
        refusal(&seal(PackContents::Rootfs(&init))),
        BuildEvidenceError::Rootfs(RootfsError::Entry)
    ));
    for (name, bytes, expected) in [
        ("empty.img", &b""[..], Error::Format),
        ("partial.img", &[0; 513], Error::Limit),
    ] {
        let disk = scratch.file(name, bytes);
        assert!(
            matches!(
                refusal(&seal(PackContents::SoftwareDisk(&disk))),
                BuildEvidenceError::ArtifactTrust(error) if error == expected
            ),
            "{name}"
        );
    }
    let mut unmarked = ext4_like(8192, 2);
    unmarked[1080] = 0;
    for (name, bytes) in [
        ("small-blocks.img", ext4_like(8192, 0)),
        ("not-ext4.img", unmarked),
    ] {
        let disk = scratch.file(name, &bytes);
        assert!(
            matches!(
                refusal(&seal(PackContents::SoftwareDisk(&disk))),
                BuildEvidenceError::DiskFilesystem
            ),
            "{name}"
        );
    }
    let missing = scratch.dir.join("missing");
    assert!(matches!(
        refusal(&seal(PackContents::SoftwareDisk(&missing))),
        BuildEvidenceError::Io(_)
    ));

    for (request, expected) in [
        (
            PackSeal {
                name: "Bad Name",
                ..good
            },
            Error::Manifest,
        ),
        (
            PackSeal {
                publisher: "",
                ..good
            },
            Error::Manifest,
        ),
        (
            PackSeal {
                resources: PackResources {
                    default_memory_mib: NonZeroU32::new(64),
                    minimum_memory_mib: NonZeroU32::new(128),
                },
                ..good
            },
            Error::Manifest,
        ),
    ] {
        assert!(
            matches!(
                refusal(&request),
                BuildEvidenceError::ArtifactTrust(error) if error == expected
            ),
            "{request:?}"
        );
    }
    assert!(matches!(
        seal_pack(&good, b"not a key"),
        Err(BuildEvidenceError::ArtifactTrust(Error::Signing))
    ));
}

#[cfg(unix)]
#[test]
fn a_disk_that_shrinks_after_it_was_signed_is_not_sealed() {
    let scratch = Scratch::new("shrunk");
    let disk = scratch.file("tools.img", &ext4_like(8192, 2));
    let mut sealed =
        seal_pack(&seal(PackContents::SoftwareDisk(&disk)), &scratch.key).expect("sealed");
    fs::OpenOptions::new()
        .write(true)
        .open(&disk)
        .and_then(|file| file.set_len(4096))
        .expect("shrink disk");
    assert!(sealed.write(Vec::new()).is_err());
}
