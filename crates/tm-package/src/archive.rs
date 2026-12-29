//! Exact development archive framing and the authenticate-before-expand boundary.

use std::collections::BTreeSet;

use miniz_oxide::inflate::stream::{InflateState, inflate};
use miniz_oxide::{DataFormat, MZFlush, MZStatus};

use super::{
    Encoding, Error, GuestArch, GuestTarget, MAX_ARCHIVE_BYTES, MAX_MEMBER_BYTES, Member,
    PackageDigest, PackageManifest, Provenance, PublisherIdentity, Role, SUITE, TrustEvidence,
    VerifiedPackage, identifier,
};

const MAGIC: &[u8; 8] = b"TINYMAC\x01";
const DOMAIN: &[u8] = b"tinymachines/package/manifest\0";
const HEADER: usize = MAGIC.len() + size_of::<u32>();
use tm_keys::SIGNATURE_LEN;
pub(super) const OVERHEAD: usize = HEADER + SIGNATURE_LEN;
pub(super) const MAX_MANIFEST: usize = 64 * 1024;
const MAX_MEMBERS: usize = 16;
const MAX_METADATA_ITEMS: usize = 16;

/// Seal one arm64 development fixture. The base digest is a pin, not verified by the writer.
///
/// The input is the fixture application, not an assembled filesystem. Use a disposable
/// P-256 PKCS#8 key; this writer is not intended for release signing.
///
/// # Errors
/// Refuses oversized inputs and unusable development signing keys.
pub fn seal_fixture(
    app: &[u8],
    base_digest: PackageDigest,
    signing_key: &[u8],
) -> Result<Vec<u8>, Error> {
    seal_fixture_for(GuestArch::Aarch64, app, base_digest, signing_key)
}

/// Seal a development fixture for the explicitly selected guest architecture.
///
/// The selected target and exact base pin are signed, not established by the
/// application's own claims. The sealer does not qualify the executable.
///
/// # Errors
/// Refuses oversized inputs and unusable development signing keys.
pub fn seal_fixture_for(
    arch: GuestArch,
    app: &[u8],
    base_digest: PackageDigest,
    signing_key: &[u8],
) -> Result<Vec<u8>, Error> {
    seal_fixture_with_packs(arch, app, base_digest, signing_key, &[], None)
}

/// Seal a development app binding its exact base and original pack evidence.
///
/// Preparation must verify the pack and compose its verified contribution first.
///
/// # Errors
/// Refuses oversized inputs, invalid evidence framing, or an unusable signing key.
pub fn seal_fixture_with_packs(
    arch: GuestArch,
    app: &[u8],
    base_digest: PackageDigest,
    signing_key: &[u8],
    evidence: &[crate::pack::PackEvidence<'_>],
    memory_mib: Option<std::num::NonZeroU32>,
) -> Result<Vec<u8>, Error> {
    let span = tracing::debug_span!("package.seal");
    span.in_scope(|| {
        if app.len() > MAX_MEMBER_BYTES || evidence.len() > crate::pack::MAX_PACKS {
            return Err(Error::Limit);
        }
        let key = tm_keys::Signer::load(signing_key).map_err(|_| Error::Signing)?;
        let input_digest = PackageDigest::of(app);
        let mut manifest = PackageManifest {
            version: 1,
            suite: SUITE.into(),
            publisher: PublisherIdentity {
                name: "fixture".into(),
                key_id: PackageDigest::of(key.public_key()),
            },
            target: GuestTarget::fixture(arch),
            base_digest,
            required_capabilities: vec!["vsock".into()],
            memory_mib,
            entrypoint: "app".into(),
            provenance: Provenance {
                source: "fixture-input-v1".into(),
                input_digest,
            },
            members: vec![Member {
                name: "app".into(),
                role: Role::Application,
                // Unpacking a compressed app costs every launch more than reading it whole.
                encoding: Encoding::Identity,
                stored_len: app.len(),
                stored_digest: input_digest,
                decoded_len: app.len(),
                decoded_digest: input_digest,
            }],
        };
        for (index, evidence) in evidence.iter().enumerate() {
            for (name, role, bytes) in [
                ("pack-manifest", Role::PackManifest, evidence.manifest),
                ("pack-signature", Role::PackSignature, evidence.signature),
            ] {
                let digest = PackageDigest::of(bytes);
                manifest.members.push(Member {
                    name: format!("{name}-{index}"),
                    role,
                    encoding: Encoding::Identity,
                    stored_len: bytes.len(),
                    stored_digest: digest,
                    decoded_len: bytes.len(),
                    decoded_digest: digest,
                });
            }
        }
        let payload_len = validate_inventory(&manifest)?;
        let encoded = toml::to_string(&manifest).map_err(|_| Error::Manifest)?;
        // At most nine fixed-shape members, so far below `MAX_MANIFEST`.
        let len = encoded.len() as u32;
        let mut archive = Vec::with_capacity(OVERHEAD + encoded.len() + payload_len);
        archive.extend_from_slice(MAGIC);
        archive.extend_from_slice(&len.to_be_bytes());
        archive.extend_from_slice(encoded.as_bytes());
        let signature = key
            .sign(&signature_input(&archive))
            .map_err(|_| Error::Signing)?;
        archive.extend_from_slice(signature.as_ref());
        archive.extend_from_slice(app);
        for evidence in evidence {
            archive.extend_from_slice(evidence.manifest);
            archive.extend_from_slice(evidence.signature);
        }
        Ok(archive)
    })
}

/// Authenticate a bounded archive snapshot, then verify and retain decoded application bytes.
///
/// `now` is trusted Unix time in seconds; `minimum_generation` comes from independent local
/// policy. Reading a file into `archive` must separately enforce [`MAX_ARCHIVE_BYTES`].
/// A successful result does not validate the base or admit a launch.
///
/// # Errors
/// Refuses bad framing or declarations, missing trust evidence, incompatible targets,
/// invalid signatures, and stored or decoded bytes that do not match the manifest.
pub fn verify(
    archive: &[u8],
    evidence: &TrustEvidence,
    expected_publisher: &str,
    target: &GuestTarget,
    now: u64,
    minimum_generation: u64,
) -> Result<VerifiedPackage, Error> {
    let span = tracing::debug_span!("package.verify", archive_bytes = archive.len());
    let authenticated = span.in_scope(|| {
        let result = authenticate(
            archive,
            evidence,
            expected_publisher,
            target,
            now,
            minimum_generation,
        );
        tracing::debug!(reason = ?result.as_ref().err(), "package verification outcome");
        result
    })?;
    let span = tracing::debug_span!(
        "package.materialize",
        members = authenticated.manifest.members.len()
    );
    span.in_scope(|| {
        let result = materialize(authenticated);
        tracing::debug!(reason = ?result.as_ref().err(), "package materialization outcome");
        result
    })
}

struct Authenticated<'a> {
    manifest: PackageManifest,
    digest: PackageDigest,
    stored: Vec<&'a [u8]>,
}

fn authenticate<'a>(
    archive: &'a [u8],
    evidence: &TrustEvidence,
    expected_publisher: &str,
    target: &GuestTarget,
    now: u64,
    minimum_generation: u64,
) -> Result<Authenticated<'a>, Error> {
    if archive.len() > MAX_ARCHIVE_BYTES {
        return Err(Error::Limit);
    }
    let rem = archive.strip_prefix(MAGIC).ok_or(Error::Format)?;
    let (len, rem) = rem.split_first_chunk::<4>().ok_or(Error::Format)?;
    let len = u32::from_be_bytes(*len) as usize;
    if len > MAX_MANIFEST {
        return Err(Error::Limit);
    }
    let (manifest, rem) = rem.split_at_checked(len).ok_or(Error::Format)?;
    let (signature, payload) = rem
        .split_first_chunk::<SIGNATURE_LEN>()
        .ok_or(Error::Format)?;
    let text = std::str::from_utf8(manifest).map_err(|_| Error::Manifest)?;
    let manifest: PackageManifest = toml::from_str(text).map_err(|_| Error::Manifest)?;
    if manifest.version != 1 || manifest.suite != SUITE {
        return Err(Error::Format);
    }
    let statement = signature_input(&archive[..HEADER + len]);
    evidence.verify_statement(
        &manifest.publisher,
        expected_publisher,
        &statement,
        signature,
        now,
        minimum_generation,
    )?;
    manifest.target.expect(target)?;
    let total = validate_inventory(&manifest)?;
    if total != payload.len() {
        return Err(Error::Format);
    }
    let mut remaining = payload;
    let mut stored = Vec::with_capacity(manifest.members.len());
    for member in &manifest.members {
        let (bytes, rest) = remaining.split_at(member.stored_len);
        if PackageDigest::of(bytes) != member.stored_digest {
            return Err(Error::Integrity);
        }
        stored.push(bytes);
        remaining = rest;
    }
    Ok(Authenticated {
        manifest,
        digest: PackageDigest::of(archive),
        stored,
    })
}

fn signature_input(head: &[u8]) -> Vec<u8> {
    [DOMAIN, head].concat()
}

fn validate_inventory(manifest: &PackageManifest) -> Result<usize, Error> {
    if manifest.members.len() > MAX_MEMBERS
        || manifest.required_capabilities.len() > MAX_METADATA_ITEMS
    {
        return Err(Error::Limit);
    }
    let supported_target = manifest
        .target
        .arch
        .parse::<GuestArch>()
        .is_ok_and(|arch| manifest.target == GuestTarget::fixture(arch));
    if !supported_target
        || !identifier(&manifest.provenance.source)
        || !manifest
            .required_capabilities
            .iter()
            .all(|name| identifier(name))
        || manifest
            .required_capabilities
            .iter()
            .collect::<BTreeSet<_>>()
            .len()
            != manifest.required_capabilities.len()
    {
        return Err(Error::Manifest);
    }
    let mut names = BTreeSet::new();
    let (mut stored, mut decoded) = (0, 0);
    let mut app = None;
    let mut pack_members = 0;
    for member in &manifest.members {
        if !identifier(&member.name) || !names.insert(&member.name) {
            return Err(Error::Name);
        }
        stored = add_bounded(stored, member.stored_len)?;
        decoded = add_bounded(decoded, member.decoded_len)?;
        if member.role == Role::Application && app.replace(member).is_some() {
            return Err(Error::Manifest);
        }
        if matches!(member.role, Role::PackManifest | Role::PackSignature) {
            let index = pack_members / 2;
            let (name, role, valid_length) = if pack_members % 2 == 0 {
                (
                    "pack-manifest",
                    Role::PackManifest,
                    (1..=crate::pack::MAX_MANIFEST_BYTES).contains(&member.decoded_len),
                )
            } else {
                (
                    "pack-signature",
                    Role::PackSignature,
                    member.decoded_len == crate::pack::SIGNATURE_BYTES,
                )
            };
            if member.name != format!("{name}-{index}")
                || member.role != role
                || member.encoding != Encoding::Identity
                || !valid_length
            {
                return Err(Error::Manifest);
            }
            pack_members += 1;
        }
    }
    if pack_members % 2 != 0 || pack_members / 2 > crate::pack::MAX_PACKS {
        return Err(Error::Manifest);
    }
    if app.is_none_or(|member| {
        member.name != manifest.entrypoint
            || member.decoded_digest != manifest.provenance.input_digest
    }) {
        return Err(Error::Manifest);
    }
    Ok(stored)
}

fn add_bounded(total: usize, len: usize) -> Result<usize, Error> {
    total
        .checked_add(len)
        .filter(|&sum| sum <= MAX_MEMBER_BYTES)
        .ok_or(Error::Limit)
}

fn materialize(authenticated: Authenticated<'_>) -> Result<VerifiedPackage, Error> {
    let artifacts = authenticated
        .manifest
        .members
        .iter()
        .zip(authenticated.stored)
        .map(|(member, encoded)| {
            let (decoded, digest) = match member.encoding {
                // `authenticate` checked these same bytes against their stored digest.
                Encoding::Identity => (encoded.into(), member.stored_digest),
                Encoding::Zlib => {
                    let decoded = decode_zlib(encoded, member.decoded_len)?;
                    let digest = PackageDigest::of(&decoded);
                    (decoded, digest)
                }
            };
            if decoded.len() != member.decoded_len || digest != member.decoded_digest {
                return Err(Error::Integrity);
            }
            Ok(decoded)
        })
        .collect::<Result<_, _>>()?;
    Ok(VerifiedPackage {
        manifest: authenticated.manifest,
        digest: authenticated.digest,
        artifacts,
    })
}

fn decode_zlib(encoded: &[u8], size: usize) -> Result<Box<[u8]>, Error> {
    // The spare byte gives the inflater room to finish and detects excess output.
    let mut decoded = vec![0; size + 1];
    let mut state = InflateState::new_boxed(DataFormat::Zlib);
    let result = inflate(&mut state, encoded, &mut decoded, MZFlush::Finish);
    if result.bytes_written > size {
        return Err(Error::Limit);
    }
    if result.status != Ok(MZStatus::StreamEnd)
        || result.bytes_consumed != encoded.len()
        || result.bytes_written != size
    {
        return Err(Error::Encoding);
    }
    decoded.truncate(size);
    Ok(decoded.into_boxed_slice())
}
