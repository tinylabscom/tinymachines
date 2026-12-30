//! Stable diagnostics for package verification and sealing.

use std::fmt;

/// Stable refusal reasons; never include input bytes or key material in diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Invalid SHA-384 digest encoding.
    Digest,
    /// The artifact was sealed for the removed cold guest ABI.
    ColdModeRemoved,
    /// Unsupported version or suite, truncation, or trailing bytes.
    Format,
    /// Framed by another version of this software.
    Version,
    /// Invalid or unsupported manifest fields.
    Manifest,
    /// A pack signed before packs carried their publisher's key and version.
    OlderPack,
    /// Invalid, missing, stale or revoking trust evidence.
    TrustEvidence,
    /// Trust older than this host has already accepted from the publisher.
    TrustRolledBack,
    /// A different key under the generation this host already accepted.
    TrustKeyChanged,
    /// Trust expired only by a later time this host once saw.
    ClockBehind,
    /// Unexpected or unenrolled publisher or key.
    Publisher,
    /// Invalid manifest signature.
    Signature,
    /// Mismatched guest architecture or ABI.
    Target,
    /// Unsafe or duplicate member name.
    Name,
    /// Declared or observed input or expansion exceeds bounds.
    Limit,
    /// More arguments and environment than Linux passes to a program.
    ArgumentsTooLong,
    /// Stored or decoded bytes do not match the signed inventory.
    Integrity,
    /// Invalid, incomplete, or non-single zlib stream.
    Encoding,
    /// Failed to load the fixture signing key or sign.
    Signing,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Digest => "invalid SHA-384 digest",
            Self::ColdModeRemoved => "rebuild this machine: cold mode was removed",
            Self::Format => "invalid or unsupported package framing or suite",
            Self::Version => "made by another version of TinyMachines; build it again",
            Self::Manifest => "invalid package manifest",
            Self::OlderPack => "this pack was sealed by an older tinymachine; seal it again",
            Self::TrustEvidence => "missing or unacceptable offline trust evidence",
            Self::TrustRolledBack => "trust evidence is older than this host already accepted",
            Self::TrustKeyChanged => "trust evidence changes the key without a newer generation",
            Self::ClockBehind => "host clock is behind a time this host already saw",
            Self::Publisher => "unexpected or unenrolled publisher",
            Self::Signature => "invalid package signature",
            Self::Target => "incompatible guest target",
            Self::Name => "unsafe or duplicate package member name",
            Self::Limit => "package size limit exceeded",
            Self::ArgumentsTooLong => {
                "too long for Linux: arguments and environment take at most 2 MiB in all, and under 128 KiB each"
            }
            Self::Integrity => "package artifact integrity mismatch",
            Self::Encoding => "invalid package member compression",
            Self::Signing => "development package signing failed",
        })
    }
}

impl std::error::Error for Error {}
