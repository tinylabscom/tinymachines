//! Verification of signed publisher statements and bounded `.tinypack` framing.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::num::{NonZeroU32, NonZeroU64};

use crate::{
    Error, GuestTarget, PackageDigest, PublisherIdentity, SUITE, TrustEvidence, identifier,
};

const DOMAIN: &[u8] = b"tinymachines/pack/manifest/v1\0";
const MAGIC: &[u8; 8] = b"TINYPK1\0";
const HEADER: usize = MAGIC.len() + size_of::<u32>();
/// Byte length of the fixed pack framing header.
pub const HEADER_BYTES: usize = HEADER;
/// Maximum size of the original manifest before parsing.
pub const MAX_MANIFEST_BYTES: usize = 64 * 1024;
/// Byte length of the detached fixed-width development signature.
pub const SIGNATURE_BYTES: usize = tm_keys::SIGNATURE_LEN;
/// Maximum exact bytes of a pack's uncompressed rootfs contribution.
pub const MAX_CONTRIBUTION_BYTES: usize = 4 << 20;
/// Maximum capacity of one raw, read-only pack software disk.
pub const MAX_SOFTWARE_DISK_BYTES: u64 = 512 << 20;
/// Maximum pack evidence pairs in a development application inventory.
pub const MAX_PACKS: usize = 4;
/// Maximum complete `.tinypack` byte length.
pub const MAX_PACK_BYTES: usize =
    HEADER + MAX_MANIFEST_BYTES + SIGNATURE_BYTES + MAX_CONTRIBUTION_BYTES;

/// Original publisher evidence borrowed from an input pack or sealed machine.
#[derive(Clone, Copy)]
pub struct PackEvidence<'bytes> {
    /// Exact original manifest, without normalization or reserialization.
    pub manifest: &'bytes [u8],
    /// Detached fixed-width development signature.
    pub signature: &'bytes [u8],
}

/// Borrowed pack members. Framing alone does not authenticate their contents.
#[derive(Clone, Copy)]
pub struct PackMembers<'bytes> {
    /// Original publisher statement and signature.
    pub evidence: PackEvidence<'bytes>,
    /// Exact uncompressed rootfs contribution.
    pub contribution: &'bytes [u8],
}

impl<'bytes> PackMembers<'bytes> {
    /// Read bounded members without interpreting or copying their contents.
    ///
    /// # Errors
    /// Refuses unknown framing, truncation, and empty or oversized members.
    pub fn read(bytes: &'bytes [u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_PACK_BYTES {
            return Err(Error::Limit);
        }
        let (header, body) = bytes.split_first_chunk::<HEADER>().ok_or(Error::Format)?;
        let length = manifest_length(header)?;
        let (manifest, rest) = body.split_at_checked(length).ok_or(Error::Format)?;
        let (signature, contribution) = rest
            .split_first_chunk::<SIGNATURE_BYTES>()
            .ok_or(Error::Format)?;
        let members = Self {
            evidence: PackEvidence {
                manifest,
                signature,
            },
            contribution,
        };
        members.check_lengths()?;
        Ok(members)
    }

    /// Frame exact publisher-signed bytes without changing their signature.
    ///
    /// # Errors
    /// Refuses empty or oversized members and invalid signature lengths.
    pub fn encode(self) -> Result<Vec<u8>, Error> {
        self.check_lengths()?;
        let mut bytes = self.evidence.prefix();
        bytes.extend_from_slice(self.contribution);
        Ok(bytes)
    }

    fn check_lengths(self) -> Result<(), Error> {
        if self.evidence.manifest.len() > MAX_MANIFEST_BYTES
            || self.contribution.len() > MAX_CONTRIBUTION_BYTES
        {
            return Err(Error::Limit);
        }
        if self.evidence.manifest.is_empty()
            || self.contribution.is_empty()
            || self.evidence.signature.len() != SIGNATURE_BYTES
        {
            return Err(Error::Format);
        }
        Ok(())
    }
}

/// Parse the header shared by the buffered and streaming pack readers.
///
/// # Errors
/// Refuses invalid magic and empty or oversized manifests.
pub fn manifest_length(header: &[u8; HEADER_BYTES]) -> Result<usize, Error> {
    if !header.starts_with(MAGIC) {
        return Err(Error::Format);
    }
    let [.., a, b, c, d] = *header;
    match u32::from_be_bytes([a, b, c, d]) as usize {
        0 => Err(Error::Format),
        n if n > MAX_MANIFEST_BYTES => Err(Error::Limit),
        n => Ok(n),
    }
}

/// An identifier that may also hold dots, as upstream versions do.
fn version(value: &str) -> bool {
    !value.starts_with('.') && identifier(&value.replace('.', "_"))
}

/// A program a software-disk pack offers by name.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Application {
    /// The word a user runs it by.
    pub name: String,
    /// Path of the program, relative to the disk's root.
    pub program: String,
    /// Arguments always passed first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    /// Whether the user may add arguments.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub takes_args: bool,
    /// Environment names the user may give values for.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env: Vec<String>,
    /// Environment the publisher always sets. Last, as TOML puts tables.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub set: BTreeMap<String, String>,
}

impl Application {
    fn usable(&self) -> bool {
        let variable = |name: &str| !name.is_empty() && !name.contains(['=', '\0']);
        identifier(&self.name)
            && !self.program.contains('\0')
            && self
                .program
                .split('/')
                .all(|part| !matches!(part, "" | "." | ".."))
            && self.args.iter().all(|arg| !arg.contains('\0'))
            // A loader variable from the user would replace the publisher's code.
            && self
                .env
                .iter()
                .all(|name| variable(name) && !name.starts_with("LD_"))
            && self.set.iter().all(|(name, value)| {
                variable(name) && !value.contains('\0') && !self.env.contains(name)
            })
    }
}

/// Exact identity of a raw, separately framed read-only software disk.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SoftwareDisk {
    /// Exact bytes including filesystem metadata and unused sectors.
    pub len: NonZeroU64,
    /// Root of the disk's dm-verity tree: SHA-384, 4 KiB blocks, no salt
    /// (`tm_runtime::disk::Tree`).
    pub digest: PackageDigest,
}

/// A software disk a machine carries, under the pack name the guest mounts it at.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PackDisk {
    /// The signed pack name.
    pub name: String,
    /// Exact disk bytes.
    pub len: NonZeroU64,
    /// Root of the disk's block-hash tree, as in [`SoftwareDisk`].
    pub digest: PackageDigest,
}

impl PackDisk {
    /// The disk without its name.
    pub fn disk(&self) -> SoftwareDisk {
        SoftwareDisk {
            len: self.len,
            digest: self.digest,
        }
    }

    /// Check the disks of one machine, in the order the guest gets them.
    ///
    /// # Errors
    /// Refuses more disks than packs, an unusable or repeated name, and a disk
    /// over the size limit.
    pub fn validate_all(disks: &[Self]) -> Result<(), Error> {
        if disks.len() > MAX_PACKS {
            return Err(Error::Limit);
        }
        for (index, disk) in disks.iter().enumerate() {
            if !crate::identifier(&disk.name)
                || disks[..index].iter().any(|other| other.name == disk.name)
            {
                return Err(Error::Manifest);
            }
            disk.disk().validate()?;
        }
        Ok(())
    }
}

impl SoftwareDisk {
    /// Validate capacity and complete blocks without reading payload bytes.
    ///
    /// # Errors
    /// Refuses a disk larger than the software limit or ending in a partial 4096-byte block.
    pub fn validate(self) -> Result<(), Error> {
        if self.len.get() > MAX_SOFTWARE_DISK_BYTES || !self.len.get().is_multiple_of(4096) {
            return Err(Error::Limit);
        }
        Ok(())
    }
}

#[derive(Debug, Default, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum ContributionKind {
    #[default]
    Rootfs,
    SoftwareDisk,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    version: u32,
    suite: String,
    publisher: PublisherIdentity,
    name: String,
    // Optional only so that an older pack gets a refusal that says what to do.
    public_key: Option<String>,
    // Optional for the same reason. `version` above is this manifest's format.
    pack_version: Option<String>,
    target: GuestTarget,
    #[serde(default)]
    contribution_kind: ContributionKind,
    contribution_len: NonZeroU64,
    contribution_digest: PackageDigest,
    #[serde(default)]
    resources: PackResources,
    #[serde(skip_serializing_if = "Option::is_none")]
    mailbox: Option<MailboxContract>,
    #[serde(default, rename = "application", skip_serializing_if = "Vec::is_empty")]
    applications: Vec<Application>,
}

impl Manifest {
    fn software_disk(&self) -> Option<SoftwareDisk> {
        (self.contribution_kind == ContributionKind::SoftwareDisk).then_some(SoftwareDisk {
            len: self.contribution_len,
            digest: self.contribution_digest,
        })
    }

    /// The version and names are printed from unverified claims, so this also
    /// guards those.
    fn check_printed(&self) -> Result<(), Error> {
        let unique = |index: usize, name: &str| {
            !self.applications[..index]
                .iter()
                .any(|other| other.name == name)
        };
        let usable = self
            .applications
            .iter()
            .enumerate()
            .all(|(index, app)| app.usable() && unique(index, &app.name));
        let on_a_disk = self.contribution_kind == ContributionKind::SoftwareDisk;
        let versioned = self.pack_version.as_deref().is_some_and(version);
        if versioned && usable && (on_a_disk || self.applications.is_empty()) {
            Ok(())
        } else {
            Err(Error::Manifest)
        }
    }

    /// Declarations every pack must satisfy, whoever signed it.
    fn check(&self) -> Result<(), Error> {
        self.check_printed()?;
        if self.mailbox.is_some()
            && !crate::GuestArch::ALL
                .iter()
                .any(|arch| self.target == crate::GuestTarget::fixture(*arch))
        {
            return Err(Error::Target);
        }
        match self.contribution_kind {
            ContributionKind::SoftwareDisk => SoftwareDisk {
                len: self.contribution_len,
                digest: self.contribution_digest,
            }
            .validate(),
            ContributionKind::Rootfs
                if self.contribution_len.get() > MAX_CONTRIBUTION_BYTES as u64 =>
            {
                Err(Error::Limit)
            }
            ContributionKind::Rootfs => Ok(()),
        }
    }
}

/// The exact contents a publisher signs for.
#[derive(Clone, Copy, Debug)]
pub enum Contribution {
    /// A rootfs contribution's byte length and digest.
    Rootfs(usize, PackageDigest),
    /// A raw software disk, identified by its block-hash root.
    SoftwareDisk(SoftwareDisk),
}

impl Contribution {
    /// Identify exact rootfs contribution bytes, without validating their layout.
    pub fn rootfs(bytes: &[u8]) -> Self {
        Self::Rootfs(bytes.len(), PackageDigest::of(bytes))
    }
}

/// What a publisher declares about one pack before signing it.
#[derive(Debug)]
pub struct PackDeclaration<'a> {
    /// Pack name.
    pub name: &'a str,
    /// Publisher name an operator enrolls independently.
    pub publisher: &'a str,
    /// Guest the contents were built for.
    pub target: GuestTarget,
    /// The exact contents.
    pub contribution: Contribution,
    /// Memory default and minimum.
    pub resources: PackResources,
    /// Call contract; mailbox targets only.
    pub mailbox: Option<MailboxContract>,
    /// Programs offered by name; software disks only.
    pub applications: &'a [Application],
    /// The publisher's version of this pack.
    pub version: &'a str,
}

/// Signed evidence, framed so that only the contribution has to follow it.
#[derive(Debug)]
pub struct SignedPack {
    /// Every `.tinypack` byte before the contribution.
    pub prefix: Vec<u8>,
    /// Digest of the exact manifest.
    pub manifest: PackageDigest,
    /// Fingerprint of the signing key.
    pub key_id: PackageDigest,
}

impl PackDeclaration<'_> {
    /// Sign this declaration with a development publisher key.
    ///
    /// # Errors
    /// Refuses whatever [`PackEvidence::verify`] would refuse for any trust, a
    /// memory default below the pack's own minimum, and an unusable key.
    pub fn sign(self, key: &[u8]) -> Result<SignedPack, Error> {
        let signer = tm_keys::Signer::load(key).map_err(|_| Error::Signing)?;
        let key_id = PackageDigest::of(signer.public_key());
        let (contribution_kind, contribution_len, contribution_digest) = match self.contribution {
            Contribution::Rootfs(len, digest) => (
                ContributionKind::Rootfs,
                NonZeroU64::new(len as u64).ok_or(Error::Format)?,
                digest,
            ),
            Contribution::SoftwareDisk(disk) => {
                (ContributionKind::SoftwareDisk, disk.len, disk.digest)
            }
        };
        let default = self.resources.default_memory_mib;
        if !identifier(self.name)
            || !identifier(self.publisher)
            || (default.is_some() && !self.resources.allows_memory(default))
        {
            return Err(Error::Manifest);
        }
        let manifest = Manifest {
            version: 1,
            suite: SUITE.into(),
            publisher: PublisherIdentity {
                name: self.publisher.into(),
                key_id,
            },
            name: self.name.into(),
            public_key: Some(
                signer
                    .public_key()
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect(),
            ),
            target: self.target,
            contribution_kind,
            contribution_len,
            contribution_digest,
            resources: self.resources,
            mailbox: self.mailbox,
            applications: self.applications.to_vec(),
            pack_version: Some(self.version.into()),
        };
        manifest.check()?;
        let manifest = toml::to_string(&manifest).map_err(|_| Error::Manifest)?;
        let signature = signer
            .sign(&[DOMAIN, manifest.as_bytes()].concat())
            .map_err(|_| Error::Signing)?;
        Ok(SignedPack {
            prefix: PackEvidence {
                manifest: manifest.as_bytes(),
                signature: signature.as_ref(),
            }
            .encode_prefix()?,
            manifest: PackageDigest::of(manifest.as_bytes()),
            key_id,
        })
    }
}

/// Supported application payload types; the transport's byte limits still apply.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MailboxBodyType {
    /// Exactly zero bytes.
    Empty,
    /// Nonempty UTF-8 text.
    Utf8,
}

impl MailboxBodyType {
    /// Validate application bytes without retaining or reporting their content.
    pub fn accepts(self, bytes: &[u8]) -> bool {
        match self {
            Self::Empty => bytes.is_empty(),
            Self::Utf8 => !bytes.is_empty() && std::str::from_utf8(bytes).is_ok(),
        }
    }
}

impl std::fmt::Display for MailboxBodyType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Empty => "empty",
            Self::Utf8 => "utf8",
        })
    }
}

/// A publisher-signed Call contract, not authority to submit or observe a Call.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct MailboxContract {
    /// Required type of the Call input.
    pub input: MailboxBodyType,
    /// Required type of a successful reply.
    pub reply: MailboxBodyType,
}

/// Combine declarations without letting order replace a hard requirement.
///
/// # Errors
/// Refuses different signed Call contracts in one composition.
pub fn merge_mailbox_contract(
    current: Option<MailboxContract>,
    next: Option<MailboxContract>,
) -> Result<Option<MailboxContract>, Error> {
    if current.is_some() && next.is_some() && current != next {
        return Err(Error::Manifest);
    }
    Ok(current.or(next))
}

/// Bounded resource intent signed by the publisher, not an allocation or grant.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PackResources {
    /// Overridable memory request used when the author is silent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_memory_mib: Option<NonZeroU32>,
    /// Minimum required memory; author overrides cannot remove it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub minimum_memory_mib: Option<NonZeroU32>,
}

impl PackResources {
    /// Check that a resolved setting satisfies this publisher's minimum.
    pub fn allows_memory(self, resolved: Option<NonZeroU32>) -> bool {
        self.minimum_memory_mib
            .is_none_or(|minimum| resolved.is_some_and(|memory| memory >= minimum))
    }
}

/// What a pack says about itself, for choosing the trust to verify it under.
#[derive(Debug)]
pub struct PackClaims {
    /// Pack name.
    pub name: String,
    /// The version it says it is.
    pub version: String,
    /// Who it says signed it.
    pub publisher: PublisherIdentity,
    /// The key it says signed it, which has the publisher's key ID.
    pub public_key: Vec<u8>,
    /// The software disk it says it holds, if any.
    pub software_disk: Option<SoftwareDisk>,
    /// The guest it says it was made for.
    pub target: GuestTarget,
    /// The programs it says it offers.
    pub applications: Vec<Application>,
}

/// Authenticated declaration for one contribution, not permission to use it.
#[derive(Debug)]
pub struct VerifiedPack {
    manifest: Manifest,
}

impl VerifiedPack {
    /// Exact signed size of the rootfs or software contribution.
    pub fn contribution_len(&self) -> u64 {
        self.manifest.contribution_len.get()
    }

    /// The signed disk and name when this contribution is a raw software image.
    pub fn pack_disk(&self) -> Option<PackDisk> {
        self.software_disk().map(|disk| PackDisk {
            name: self.manifest.name.clone(),
            len: disk.len,
            digest: disk.digest,
        })
    }

    /// Signed disk identity when this contribution is a raw software image.
    pub fn software_disk(&self) -> Option<SoftwareDisk> {
        self.manifest.software_disk()
    }

    /// Read the authenticated Call contract, when present.
    pub fn mailbox(&self) -> Option<MailboxContract> {
        self.manifest.mailbox
    }

    /// Read the authenticated programs.
    pub fn applications(&self) -> &[Application] {
        &self.manifest.applications
    }

    /// Read the authenticated memory default and requirement.
    pub fn resources(&self) -> PackResources {
        self.manifest.resources
    }

    /// Check the exact preparation input before passing it to the rootfs validator.
    ///
    /// # Errors
    /// Refuses bytes that do not match the publisher's signed length and digest.
    pub fn verify_contribution(&self, bytes: &[u8]) -> Result<(), Error> {
        if self.software_disk().is_some() {
            return Err(Error::Manifest);
        }
        if bytes.len() as u64 != self.manifest.contribution_len.get()
            || PackageDigest::of(bytes) != self.manifest.contribution_digest
        {
            return Err(Error::Integrity);
        }
        Ok(())
    }
}

impl PackEvidence<'_> {
    /// Frame the original signed evidence, ready for the contribution bytes to follow.
    ///
    /// # Errors
    /// Refuses invalid manifest and signature lengths; this does not authenticate them.
    pub fn encode_prefix(self) -> Result<Vec<u8>, Error> {
        if self.manifest.len() > MAX_MANIFEST_BYTES {
            return Err(Error::Limit);
        }
        if self.manifest.is_empty() || self.signature.len() != SIGNATURE_BYTES {
            return Err(Error::Format);
        }
        Ok(self.prefix())
    }

    // Callers have checked that the manifest is at most `MAX_MANIFEST_BYTES`.
    fn prefix(self) -> Vec<u8> {
        let length = self.manifest.len() as u32;
        [
            MAGIC,
            &length.to_be_bytes()[..],
            self.manifest,
            self.signature,
        ]
        .concat()
    }

    /// Verify original publisher evidence under independently provisioned trust.
    ///
    /// This development format supports memory settings and bounded Call contracts.
    /// Unknown declarations refuse rather than being silently ignored.
    ///
    /// # Errors
    /// Refuses invalid or unsupported declarations, a wrong target, and unacceptable
    /// trust or signatures.
    pub fn verify(
        self,
        trust: &TrustEvidence,
        publisher: &str,
        target: &GuestTarget,
        now: u64,
        minimum_generation: u64,
    ) -> Result<VerifiedPack, Error> {
        if self.signature.len() != SIGNATURE_BYTES {
            return Err(Error::Signature);
        }
        let (manifest, _) = self.parse()?;
        let statement = [DOMAIN, self.manifest].concat();
        trust.verify_statement(
            &manifest.publisher,
            publisher,
            &statement,
            self.signature,
            now,
            minimum_generation,
        )?;
        manifest.target.expect(target)?;
        manifest.check()?;
        Ok(VerifiedPack { manifest })
    }

    /// Read the pack's claims without verifying any of them.
    ///
    /// # Errors
    /// Refuses a manifest of another format and unsafe names.
    pub fn claims(self) -> Result<PackClaims, Error> {
        let (manifest, public_key) = self.parse()?;
        if !identifier(&manifest.publisher.name) {
            return Err(Error::Manifest);
        }
        manifest.check_printed()?;
        Ok(PackClaims {
            software_disk: manifest.software_disk(),
            name: manifest.name,
            // `parse` refused a manifest without one.
            version: manifest.pack_version.unwrap_or_default(),
            public_key,
            publisher: manifest.publisher,
            target: manifest.target,
            applications: manifest.applications,
        })
    }

    fn parse(self) -> Result<(Manifest, Vec<u8>), Error> {
        if self.manifest.len() > MAX_MANIFEST_BYTES {
            return Err(Error::Limit);
        }
        let text = std::str::from_utf8(self.manifest).map_err(|_| Error::Manifest)?;
        let manifest: Manifest = toml::from_str(text).map_err(|_| Error::Manifest)?;
        if manifest.version != 1 || manifest.suite != SUITE {
            return Err(Error::Format);
        }
        // Printed from unverified claims, so no field may hold a control character.
        if ![&manifest.name, &manifest.target.arch, &manifest.target.abi]
            .into_iter()
            .all(|field| identifier(field))
        {
            return Err(Error::Manifest);
        }
        let public_key = manifest.public_key.as_deref().ok_or(Error::OlderPack)?;
        if manifest.pack_version.is_none() {
            return Err(Error::OlderPack);
        }
        let public_key = crate::decode_hex::<{ tm_keys::PUBLIC_KEY_LEN }>(public_key)
            .filter(|key| PackageDigest::of(key) == manifest.publisher.key_id)
            .ok_or(Error::Manifest)?;
        Ok((manifest, public_key.to_vec()))
    }
}
