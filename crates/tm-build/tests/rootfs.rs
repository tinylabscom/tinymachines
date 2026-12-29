//! Rootfs contributions are untrusted builder output: every archive the host
//! cannot read unambiguously, or that reaches outside its subtree, is refused.

use aws_lc_rs::signature::{KeyPair, ML_DSA_87_SIGNING, PqdsaKeyPair};
use tm_build::rootfs::{MAX_ROOTFS_BYTES, RootfsError, prepare_rootfs};
use tm_build::{BuildEvidenceError, BuildProvenance, CandidateImage};
use tm_contract::builder_job::{BuildTarget, OutputKind};
use tm_contract::workload::BuilderKind;
use tm_package::{GuestArch, GuestTarget, PackageDigest, TrustEvidence};
use tm_runtime::boot::{self, VerifiedBootBundle};

const FILE: u32 = 0o100_644;
const DIR: u32 = 0o040_755;

// Header field positions after the magic.
const MODE: usize = 1;
const UID: usize = 2;
const GID: usize = 3;
const LINKS: usize = 4;
const SIZE: usize = 6;
const MAJOR: usize = 9;
const MINOR: usize = 10;
const NAME_LEN: usize = 11;
const CHECKSUM: usize = 12;

fn member(name: &str, mode: u32, data: &[u8]) -> Vec<u8> {
    let mut header = String::from("070701");
    let (size, name_len) = (data.len() as u32, name.len() as u32 + 1);
    for field in [0, mode, 0, 0, 1, 0, size, 0, 0, 0, 0, name_len, 0] {
        header.push_str(&format!("{field:08x}"));
    }
    let mut output: Vec<u8> = header.bytes().chain(name.bytes()).chain([0]).collect();
    output.resize(output.len().next_multiple_of(4), 0);
    output.extend_from_slice(data);
    output.resize(output.len().next_multiple_of(4), 0);
    output
}

fn archive(members: &[Vec<u8>]) -> Vec<u8> {
    let mut output = members.concat();
    output.extend(member("TRAILER!!!", 0, b""));
    output
}

fn tree(last: Vec<u8>) -> Vec<u8> {
    archive(&[
        member("opt", DIR, b""),
        member("opt/tinymachine", DIR, b""),
        last,
    ])
}

fn good() -> Vec<u8> {
    tree(member("opt/tinymachine/data", FILE, b"data"))
}

/// Overwrite one eight-digit field of the first member header.
fn patch(mut bytes: Vec<u8>, field: usize, text: &[u8; 8]) -> Vec<u8> {
    bytes[6 + field * 8..14 + field * 8].copy_from_slice(text);
    bytes
}

fn judge(bytes: Vec<u8>) -> Result<CandidateImage, BuildEvidenceError> {
    let digest = PackageDigest::of(&bytes);
    CandidateImage::verify(
        bytes,
        digest.as_bytes(),
        BuildProvenance {
            builder: BuilderKind::Nix,
            output: OutputKind::Rootfs,
            id: [1; 16],
            target: BuildTarget::Aarch64Linux,
            source: [0; 48],
            lock: [0; 48],
            toolchain: [0; 48],
        },
    )
}

fn refusal(bytes: Vec<u8>) -> RootfsError {
    match judge(bytes) {
        Err(BuildEvidenceError::Rootfs(error)) => error,
        other => panic!("not a rootfs refusal: {other:?}"),
    }
}

#[test]
fn a_well_formed_contribution_is_a_rootfs_and_not_an_entrypoint() {
    let candidate = judge(good()).expect("accepted");
    assert_eq!(candidate.rootfs(), Some(good().as_slice()));
    assert!(candidate.entrypoint().is_none());
}

#[test]
fn ambiguous_or_truncated_newc_is_refused() {
    let first = member("opt", DIR, b"");
    let name_end = 110 + 4;
    let mut cases: Vec<(&str, Vec<u8>)> = vec![
        ("empty", Vec::new()),
        ("short header", first[..109].to_vec()),
        ("no trailer", first.clone()),
        ("truncated name", first[..name_end - 1].to_vec()),
        ("magic", {
            let mut bytes = good();
            bytes[5] = b'2';
            bytes
        }),
        (
            "sign accepted by integer parsing",
            patch(good(), MODE, b"+00041ed"),
        ),
        ("non-hex", patch(good(), MODE, b"zzzzzzzz")),
        ("non-utf8 digits", patch(good(), MODE, &[0xff; 8])),
        ("checksum", patch(good(), CHECKSUM, b"00000001")),
        ("empty name", patch(good(), NAME_LEN, b"00000000")),
        (
            "path past the limit",
            tree(member(&"a".repeat(256), FILE, b"x")),
        ),
        ("long name", patch(good(), NAME_LEN, b"00000200")),
        ("unterminated name", patch(good(), NAME_LEN, b"00000003")),
        ("data past the end", patch(good(), SIZE, b"ffffffff")),
        ("trailer with data", {
            let mut bytes = member("TRAILER!!!", 0, b"x");
            bytes.extend([0; 4]);
            bytes
        }),
        ("bytes after the trailer", {
            let mut bytes = good();
            bytes.push(1);
            bytes
        }),
        ("name padding", {
            let mut bytes = archive(&[member("op", DIR, b"")]);
            bytes[113] = 1;
            bytes
        }),
        ("data padding", {
            let mut bytes = tree(member("opt/tinymachine/f", FILE, b"x"));
            let at = bytes
                .windows(4)
                .position(|w| w == b"x\0\0\0")
                .expect("data");
            bytes[at + 1] = 1;
            bytes
        }),
        ("missing data padding", {
            let bytes = member("opt", FILE, b"x");
            bytes[..bytes.len() - 3].to_vec()
        }),
    ];
    for (name, byte) in [("embedded NUL", 0_u8), ("non-utf8 name", 0xff)] {
        let mut bytes = good();
        bytes[111] = byte;
        cases.push((name, bytes));
    }
    for (name, bytes) in cases {
        let error = refusal(bytes);
        assert!(matches!(error, RootfsError::Format), "{name}: {error}");
    }
}

#[test]
fn entries_outside_the_data_subtree_or_with_authority_are_refused() {
    let file = |name| tree(member(name, FILE, b"x"));
    let mut cases = vec![
        ("replaces init", file("init")),
        ("absolute", file("/opt/tinymachine/x")),
        ("traversal", file("opt/tinymachine/../x")),
        ("dot", file("opt/tinymachine/./x")),
        ("empty component", file("opt/tinymachine//x")),
        ("space", file("opt/tinymachine/a b")),
        ("setuid", tree(member("opt/tinymachine/x", 0o104_755, b"x"))),
        (
            "symlink",
            tree(member("opt/tinymachine/x", 0o120_777, b"x")),
        ),
        (
            "directory with data",
            tree(member("opt/tinymachine/d", DIR, b"x")),
        ),
        ("orphan", file("opt/tinymachine/missing/x")),
        (
            "only directories",
            tree(member("opt/tinymachine/d", DIR, b"")),
        ),
        (
            "duplicate",
            archive(&[member("opt", DIR, b""), member("opt", DIR, b"")]),
        ),
    ];
    // The header of the file itself, past the two directory members.
    let at =
        good().len() - member("opt/tinymachine/data", FILE, b"data").len() - archive(&[]).len();
    for (name, field, value) in [
        ("owner", UID, b"00000001"),
        ("group", GID, b"00000001"),
        ("major", MAJOR, b"00000001"),
        ("minor", MINOR, b"00000001"),
        ("hard link", LINKS, b"00000002"),
    ] {
        let mut bytes = good();
        bytes[at + 6 + field * 8..at + 14 + field * 8].copy_from_slice(value);
        cases.push((name, bytes));
    }
    cases.push(("unlinked directory", patch(good(), LINKS, b"00000000")));
    for (name, bytes) in cases {
        let error = refusal(bytes);
        assert!(matches!(error, RootfsError::Entry), "{name}: {error}");
    }
}

#[test]
fn the_member_count_is_bounded() {
    let mut members = vec![member("opt", DIR, b""), member("opt/tinymachine", DIR, b"")];
    members.extend((0..1023).map(|i| member(&format!("opt/tinymachine/{i}"), FILE, b"")));
    assert!(matches!(refusal(archive(&members)), RootfsError::Limit));
    members.pop();
    assert!(judge(archive(&members)).is_ok());
}

struct Signer {
    key: Vec<u8>,
    public: String,
}

fn signer() -> Signer {
    let pair = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).expect("key");
    Signer {
        key: pair.to_pkcs8v1().expect("pkcs8").as_ref().to_vec(),
        public: pair
            .public_key()
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect(),
    }
}

fn verified(signer: &Signer, archive: Vec<u8>) -> VerifiedBootBundle {
    verified_for(signer, archive, GuestArch::Aarch64)
}

fn verified_for(signer: &Signer, archive: Vec<u8>, arch: GuestArch) -> VerifiedBootBundle {
    let trust = TrustEvidence::parse(
        format!(
            "version = 1\nsuite = 'tm-dev-mldsa87-sha384-v1'\ngeneration = 1\n\
             valid_from = 1\nvalid_until = 10\npublisher = 'boot-fixture'\npublic_key = '{}'\n\
             revoked_keys = []\nrevoked_manifests = []\n",
            signer.public
        )
        .as_bytes(),
    )
    .expect("trust");
    boot::verify(
        &archive,
        &trust,
        "boot-fixture",
        &GuestTarget::fixture(arch),
        5,
        1,
    )
    .expect("verified")
}

fn base(signer: &Signer, initramfs: &[u8]) -> VerifiedBootBundle {
    let sealed = boot::seal_fixture_for(
        GuestArch::Aarch64,
        b"kernel",
        initramfs,
        PackageDigest::of(b"base"),
        &signer.key,
    )
    .expect("sealed");
    verified(signer, sealed)
}

#[test]
fn composition_pins_both_inputs_and_reseals_a_new_base() {
    let signer = signer();
    let init = archive(&[member("init", 0o100_755, b"init")]);
    let parent = base(&signer, &init);
    let rootfs = good();
    let pin = PackageDigest::of(&rootfs);
    let prepared =
        prepare_rootfs(&parent, parent.digest(), &rootfs, pin, &signer.key).expect("composed");
    assert_eq!(prepared.input_base, parent.digest());
    assert_eq!(prepared.rootfs, pin);
    assert_eq!(
        prepared.digest,
        boot::digest(&prepared.archive).expect("framed")
    );
    let composed = verified(&signer, prepared.archive);
    assert!(composed.initramfs().starts_with(&init));
    assert!(composed.initramfs().ends_with(&rootfs));

    let compose = |parent: &VerifiedBootBundle, base_pin, rootfs: &[u8], key: &[u8]| {
        prepare_rootfs(parent, base_pin, rootfs, PackageDigest::of(rootfs), key)
            .expect_err("refused")
    };
    for (base_pin, rootfs_pin) in [(pin, pin), (parent.digest(), parent.digest())] {
        assert!(matches!(
            prepare_rootfs(&parent, base_pin, &rootfs, rootfs_pin, &signer.key),
            Err(RootfsError::Pin)
        ));
    }
    assert!(matches!(
        compose(
            &parent,
            parent.digest(),
            &vec![0; MAX_ROOTFS_BYTES + 1],
            &signer.key
        ),
        RootfsError::Limit
    ));
    assert!(matches!(
        compose(&parent, parent.digest(), &rootfs, b"not a key"),
        RootfsError::Package(_)
    ));
    for initramfs in [
        b"not an archive".to_vec(),
        archive(&[]),
        archive(&[member("init", DIR, b"x")]),
        archive(&[member("init", 0o100_755, b"")]),
        archive(&[member("other", 0o100_755, b"x")]),
    ] {
        let parent = base(&signer, &initramfs);
        assert!(matches!(
            compose(&parent, parent.digest(), &rootfs, &signer.key),
            RootfsError::BaseLayout
        ));
    }
    // An x86_64 base composes too, and the new base stays x86_64.
    let sealed = boot::seal_fixture_for(
        GuestArch::X86_64,
        b"kernel",
        &init,
        PackageDigest::of(b"base"),
        &signer.key,
    )
    .expect("sealed");
    let other = verified_for(&signer, sealed, GuestArch::X86_64);
    let composed = prepare_rootfs(
        &other,
        other.digest(),
        &rootfs,
        PackageDigest::of(&rootfs),
        &signer.key,
    )
    .expect("x86_64 composes");
    let composed = verified_for(&signer, composed.archive, GuestArch::X86_64);
    assert_eq!(composed.target(), &GuestTarget::fixture(GuestArch::X86_64));
}

/// The smallest static arm64 program the host accepts.
fn static_elf() -> [u8; 121] {
    let mut bytes = [0; 121];
    bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    bytes[16] = 2;
    bytes[18] = 183;
    bytes[20] = 1;
    bytes[24..32].copy_from_slice(&0x1000_u64.to_le_bytes());
    bytes[32] = 64;
    bytes[52..58].copy_from_slice(&[64, 0, 56, 0, 1, 0]);
    bytes[64] = 1;
    bytes[68] = 5;
    bytes[72] = 120;
    bytes[80..88].copy_from_slice(&0x1000_u64.to_le_bytes());
    bytes[96] = 1;
    bytes[104] = 1;
    bytes
}

#[test]
fn a_built_init_is_one_static_program_at_slash_init_and_nothing_else() {
    const INIT: u32 = 0o100_755;
    let judge = |bytes: Vec<u8>| {
        let digest = PackageDigest::of(&bytes);
        CandidateImage::verify(
            bytes,
            digest.as_bytes(),
            BuildProvenance {
                builder: BuilderKind::Nix,
                output: OutputKind::Init,
                id: [1; 16],
                target: BuildTarget::Aarch64Linux,
                source: [0; 48],
                lock: [0; 48],
                toolchain: [0; 48],
            },
        )
    };
    let elf = static_elf();
    let good = archive(&[member("init", INIT, &elf)]);
    let built = judge(good.clone()).expect("init");
    assert_eq!(built.init(), Some(good.as_slice()));
    assert!(built.rootfs().is_none() && built.entrypoint().is_none());

    let patched = |field, value: &[u8; 8]| patch(good.clone(), field, value);
    for (name, bytes) in [
        ("empty", archive(&[])),
        ("another name", archive(&[member("sbin", INIT, &elf)])),
        ("not executable", archive(&[member("init", FILE, &elf)])),
        (
            "not a program",
            archive(&[member("init", INIT, b"#!/bin/sh")]),
        ),
        (
            "a second member",
            archive(&[member("init", INIT, &elf), member("init2", INIT, &elf)]),
        ),
        ("owner", patched(UID, b"00000001")),
        ("group", patched(GID, b"00000001")),
        ("hard link", patched(LINKS, b"00000002")),
        ("device major", patched(MAJOR, b"00000001")),
        ("device minor", patched(MINOR, b"00000001")),
    ] {
        assert!(
            matches!(
                judge(bytes),
                Err(BuildEvidenceError::Rootfs(RootfsError::Entry))
            ),
            "{name}"
        );
    }
    assert!(matches!(
        judge(b"not an archive".to_vec()),
        Err(BuildEvidenceError::Rootfs(RootfsError::Format))
    ));
}
