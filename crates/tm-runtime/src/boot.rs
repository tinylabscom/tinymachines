//! Separately signed boot bundles for the host runtime.

use std::fmt;
use std::io::Read;
use std::ops::Deref;

use serde::{Deserialize, Serialize};

pub use tm_package::pack::{PackDisk, SoftwareDisk};
use tm_package::{
    Error, GuestArch, GuestTarget, MAX_MEMBER_BYTES, PackageDigest, PublisherIdentity,
    TrustEvidence,
};
use tm_vmm::{BootImage, ImageHash};

/// The last byte is the version. Version 1 was identified by the digest of the
/// whole archive, version 2 by the digest of its head.
const MAGIC: &[u8; 8] = b"TINYBOT\x02";
const DOMAIN: &[u8] = b"tinymachines/boot/manifest\0";
const SUITE: &str = "tm-dev-mldsa87-sha384-v1";
const HEADER: usize = MAGIC.len() + size_of::<u32>();
const MAX_MANIFEST: usize = 64 * 1024;
use tm_keys::SIGNATURE_LEN;

/// Maximum size of the signed development boot bundle.
pub const MAX_BOOT_BUNDLE_BYTES: usize = HEADER + MAX_MANIFEST + SIGNATURE_LEN + MAX_MEMBER_BYTES;

/// Guest architecture of the default local backend, Hypervisor.framework.
///
/// Launch takes the architecture from the operator's backend selection instead.
pub const LOCAL_GUEST_ARCH: GuestArch = GuestArch::Aarch64;

/// Independently selected guest ABI and architecture for the Slice 4 fixture.
pub fn dev_guest_target() -> GuestTarget {
    GuestTarget::fixture(LOCAL_GUEST_ARCH)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    version: u32,
    suite: String,
    publisher: PublisherIdentity,
    target: GuestTarget,
    provenance: PackageDigest,
    kernel: BootMember,
    initramfs: BootMember,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    software: Vec<PackDisk>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    software_mount: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BootMember {
    len: usize,
    digest: PackageDigest,
}

impl BootMember {
    fn of(bytes: &[u8]) -> Self {
        Self {
            len: bytes.len(),
            digest: PackageDigest::of(bytes),
        }
    }
}

/// The signed head of a boot bundle, verified under separate trust. It names the
/// digest of each image, so it fixes their bytes, but nobody has read them yet.
pub struct VerifiedBootHead {
    /// The archive up to its payload, which is the kernel then the initramfs.
    bytes: Vec<u8>,
    digest: PackageDigest,
    manifest: Manifest,
}

/// A verified head and the images that it names, with no execution authority.
pub struct VerifiedBootBundle {
    head: VerifiedBootHead,
    kernel: BootImage,
    initramfs: BootImage,
}

impl fmt::Debug for VerifiedBootBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedBootBundle")
            .field("digest", &self.head.digest)
            .finish_non_exhaustive()
    }
}

impl VerifiedBootHead {
    /// What identifies the bundle: the digest of its head, including the signature.
    pub fn digest(&self) -> PackageDigest {
        self.digest
    }

    /// Fingerprint of the separately enrolled base signing key.
    pub fn signer(&self) -> PackageDigest {
        self.manifest.publisher.key_id
    }

    /// Verified signed target of this boot bundle.
    pub fn target(&self) -> &GuestTarget {
        &self.manifest.target
    }

    /// Signed identities of the required software disks, in order; not verified
    /// disk custody.
    pub fn software_disks(&self) -> &[PackDisk] {
        &self.manifest.software
    }

    /// Whether the boot signer declares that this base can mount a software disk.
    pub fn mounts_software(&self) -> bool {
        self.manifest.software_mount
    }

    /// Length of the images that follow this head.
    pub(crate) fn payload_len(&self) -> usize {
        self.manifest.kernel.len + self.manifest.initramfs.len
    }

    /// Length of the whole archive that this head begins.
    pub(crate) fn archive_len(&self) -> usize {
        self.bytes.len() + self.payload_len()
    }

    /// The exact signed bytes.
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Take the images this head names. Nothing else makes a bundle to boot.
    ///
    /// # Errors
    /// Refuses any other images.
    pub(crate) fn with_images(
        self,
        kernel: BootImage,
        initramfs: BootImage,
    ) -> Result<VerifiedBootBundle, Error> {
        if *kernel.digest() != *self.manifest.kernel.digest.as_bytes()
            || *initramfs.digest() != *self.manifest.initramfs.digest.as_bytes()
        {
            return Err(Error::Integrity);
        }
        Ok(VerifiedBootBundle {
            head: self,
            kernel,
            initramfs,
        })
    }
}

/// A bundle answers everything its head does.
impl Deref for VerifiedBootBundle {
    type Target = VerifiedBootHead;

    fn deref(&self) -> &VerifiedBootHead {
        &self.head
    }
}

impl VerifiedBootBundle {
    /// Exact signed transport bytes examined by the verifier.
    pub fn archive(&self) -> Vec<u8> {
        [&self.head.bytes[..], &self.kernel, &self.initramfs].concat()
    }

    /// Exact kernel image to load, without reopening the distribution file.
    pub fn kernel(&self) -> &BootImage {
        &self.kernel
    }

    /// Exact initramfs image to load, without reopening the distribution file.
    pub fn initramfs(&self) -> &BootImage {
        &self.initramfs
    }
}

/// Seal the exact arm64 boot bytes and a build provenance digest.
///
/// The caller supplies a separate offline base signing key. This does not
/// validate the build or qualify the Linux image for boot.
///
/// # Errors
/// Refuses empty or oversized inputs and unusable signing keys.
pub fn seal_fixture(
    kernel: &[u8],
    initramfs: &[u8],
    provenance: PackageDigest,
    signing_key: &[u8],
) -> Result<Vec<u8>, Error> {
    seal_fixture_for(
        GuestArch::Aarch64,
        kernel,
        initramfs,
        provenance,
        signing_key,
    )
}

/// Seal exact boot bytes for an explicitly selected architecture.
///
/// This labels the bytes; it does not check that the kernel matches `arch`.
///
/// # Errors
/// Refuses empty or oversized inputs and unusable signing keys.
pub fn seal_fixture_for(
    arch: GuestArch,
    kernel: &[u8],
    initramfs: &[u8],
    provenance: PackageDigest,
    signing_key: &[u8],
) -> Result<Vec<u8>, Error> {
    seal(
        arch,
        kernel,
        initramfs,
        provenance,
        signing_key,
        Software::None,
    )
}

/// Seal a development parent whose trusted init can mount one software disk.
///
/// # Errors
/// Refuses invalid boot member sizes and signing keys. This does not qualify init.
pub fn seal_fixture_with_software_mount(
    arch: GuestArch,
    kernel: &[u8],
    initramfs: &[u8],
    provenance: PackageDigest,
    signing_key: &[u8],
) -> Result<Vec<u8>, Error> {
    seal(
        arch,
        kernel,
        initramfs,
        provenance,
        signing_key,
        Software::Mount,
    )
}

enum Software<'a> {
    None,
    Mount,
    Disks(&'a [PackDisk]),
}

/// Seal a development base requiring these exact read-only software disks.
///
/// # Errors
/// Refuses invalid member sizes or signing keys. The caller independently verifies inputs.
pub fn seal_fixture_with_software(
    arch: GuestArch,
    kernel: &[u8],
    initramfs: &[u8],
    provenance: PackageDigest,
    signing_key: &[u8],
    software: &[PackDisk],
) -> Result<Vec<u8>, Error> {
    if software.is_empty() {
        return Err(Error::Manifest);
    }
    PackDisk::validate_all(software)?;
    seal(
        arch,
        kernel,
        initramfs,
        provenance,
        signing_key,
        Software::Disks(software),
    )
}

fn seal(
    arch: GuestArch,
    kernel: &[u8],
    initramfs: &[u8],
    provenance: PackageDigest,
    signing_key: &[u8],
    software: Software<'_>,
) -> Result<Vec<u8>, Error> {
    let total = payload_len(kernel.len(), initramfs.len())?;
    let key = tm_keys::Signer::load(signing_key).map_err(|_| Error::Signing)?;
    let manifest = Manifest {
        version: 1,
        suite: SUITE.into(),
        publisher: PublisherIdentity {
            name: "boot-fixture".into(),
            key_id: PackageDigest::of(key.public_key()),
        },
        target: GuestTarget::fixture(arch),
        provenance,
        kernel: BootMember::of(kernel),
        initramfs: BootMember::of(initramfs),
        software: match software {
            Software::Disks(disks) => disks.to_vec(),
            _ => Vec::new(),
        },
        software_mount: matches!(software, Software::Mount),
    };
    let encoded = toml::to_string(&manifest).map_err(|_| Error::Manifest)?;
    let len = u32::try_from(encoded.len())
        .ok()
        .filter(|_| encoded.len() <= MAX_MANIFEST)
        .ok_or(Error::Limit)?;
    let mut archive = Vec::with_capacity(HEADER + encoded.len() + SIGNATURE_LEN + total);
    archive.extend_from_slice(MAGIC);
    archive.extend_from_slice(&len.to_be_bytes());
    archive.extend_from_slice(encoded.as_bytes());
    let statement = [DOMAIN, &archive].concat();
    let signature = key.sign(&statement).map_err(|_| Error::Signing)?;
    archive.extend_from_slice(&signature);
    archive.extend_from_slice(kernel);
    archive.extend_from_slice(initramfs);
    Ok(archive)
}

/// The length of the head that `archive` begins with.
fn head_len(archive: &[u8]) -> Result<usize, Error> {
    let (header, _) = archive.split_first_chunk::<HEADER>().ok_or(Error::Format)?;
    if header[..MAGIC.len() - 1] != MAGIC[..MAGIC.len() - 1] {
        return Err(Error::Format);
    }
    if header[MAGIC.len() - 1] != MAGIC[MAGIC.len() - 1] {
        return Err(Error::Version);
    }
    let len = u32::from_be_bytes(
        header[MAGIC.len()..]
            .try_into()
            .map_err(|_| Error::Format)?,
    ) as usize;
    if len > MAX_MANIFEST {
        return Err(Error::Limit);
    }
    Ok(HEADER + len + SIGNATURE_LEN)
}

/// What identifies the bundle in `archive`, which this does not verify.
///
/// # Errors
/// Refuses bytes that are not framed as a boot bundle of this version.
pub fn digest(archive: &[u8]) -> Result<PackageDigest, Error> {
    let head = archive.get(..head_len(archive)?).ok_or(Error::Format)?;
    Ok(PackageDigest::of(head))
}

fn read_vec(input: &mut impl Read, len: usize) -> Result<Vec<u8>, Error> {
    let mut bytes = vec![0; len];
    input.read_exact(&mut bytes).map_err(|_| Error::Format)?;
    Ok(bytes)
}

/// Read the head that `input` begins with, and nothing after it.
pub(crate) fn read_head(input: &mut impl Read) -> Result<Vec<u8>, Error> {
    let mut head = read_vec(input, HEADER)?;
    let rest = head_len(&head)? - HEADER;
    head.append(&mut read_vec(input, rest)?);
    Ok(head)
}

/// Read and hash the images that `head` names from `payload`, which starts where
/// the head ended. The head need not be verified yet: only
/// [`VerifiedBootHead::with_images`] makes these bootable.
pub(crate) fn read_images(
    head: &[u8],
    payload: &mut impl Read,
) -> Result<(BootImage, BootImage), Error> {
    let (signed, _) = head
        .split_last_chunk::<SIGNATURE_LEN>()
        .ok_or(Error::Format)?;
    let manifest = parse(signed)?;
    payload_len(manifest.kernel.len, manifest.initramfs.len)?;
    let kernel = read_vec(payload, manifest.kernel.len)?;
    let kernel = boot_image(kernel, manifest.kernel.digest)?;
    let initramfs = read_vec(payload, manifest.initramfs.len)?;
    Ok((kernel, boot_image(initramfs, manifest.initramfs.digest)?))
}

/// The manifest in the signed part of a head, which this does not verify.
fn parse(signed: &[u8]) -> Result<Manifest, Error> {
    let encoded = signed.get(HEADER..).ok_or(Error::Format)?;
    let manifest: Manifest =
        toml::from_str(std::str::from_utf8(encoded).map_err(|_| Error::Manifest)?)
            .map_err(|_| Error::Manifest)?;
    if manifest.version != 1 || manifest.suite != SUITE {
        return Err(Error::Format);
    }
    Ok(manifest)
}

/// Verify a boot bundle under independently supplied trust and retain its bytes.
///
/// # Errors
/// Refuses incompatible, untrusted, oversized, or corrupt boot inputs.
pub fn verify(
    archive: &[u8],
    evidence: &TrustEvidence,
    expected_publisher: &str,
    target: &GuestTarget,
    now: u64,
    minimum_generation: u64,
) -> Result<VerifiedBootBundle, Error> {
    let (head, payload) = archive
        .split_at_checked(head_len(archive)?)
        .ok_or(Error::Format)?;
    let head = verify_head(
        head.to_vec(),
        evidence,
        expected_publisher,
        target,
        now,
        minimum_generation,
    )?;
    if archive.len() != head.archive_len() {
        return Err(Error::Format);
    }
    let (kernel, initramfs) = payload.split_at(head.manifest.kernel.len);
    let kernel = boot_image(kernel.to_vec(), head.manifest.kernel.digest)?;
    let initramfs = boot_image(initramfs.to_vec(), head.manifest.initramfs.digest)?;
    head.with_images(kernel, initramfs)
}

/// Verify the head of a boot bundle under independently supplied trust.
///
/// # Errors
/// Refuses an incompatible, untrusted or corrupt head, and anything after it.
pub fn verify_head(
    bytes: Vec<u8>,
    evidence: &TrustEvidence,
    expected_publisher: &str,
    target: &GuestTarget,
    now: u64,
    minimum_generation: u64,
) -> Result<VerifiedBootHead, Error> {
    if bytes.len() != head_len(&bytes)? {
        return Err(Error::Format);
    }
    let (signed, signature) = bytes.split_at(bytes.len() - SIGNATURE_LEN);
    let manifest = parse(signed)?;
    let statement = [DOMAIN, signed].concat();
    evidence.verify_statement(
        &manifest.publisher,
        expected_publisher,
        &statement,
        signature,
        now,
        minimum_generation,
    )?;
    manifest.target.expect(target)?;
    PackDisk::validate_all(&manifest.software)?;
    payload_len(manifest.kernel.len, manifest.initramfs.len)?;
    Ok(VerifiedBootHead {
        digest: PackageDigest::of(&bytes),
        bytes,
        manifest,
    })
}

/// The digest boot manifests name.
pub(crate) struct Sha384;

impl ImageHash for Sha384 {
    fn hash(bytes: &[u8]) -> [u8; 48] {
        *PackageDigest::of(bytes).as_bytes()
    }
}

#[expect(
    clippy::disallowed_methods,
    reason = "`with_images` releases these only under a verified head that names the digest"
)]
fn boot_image(bytes: Vec<u8>, expected: PackageDigest) -> Result<BootImage, Error> {
    BootImage::check::<Sha384>(bytes, expected.as_bytes()).map_err(|_| Error::Integrity)
}

fn payload_len(kernel: usize, initramfs: usize) -> Result<usize, Error> {
    if kernel == 0 || initramfs == 0 {
        return Err(Error::Manifest);
    }
    kernel
        .checked_add(initramfs)
        .filter(|len| *len <= MAX_MEMBER_BYTES)
        .ok_or(Error::Limit)
}
