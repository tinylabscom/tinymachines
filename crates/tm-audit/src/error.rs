//! Stable failures for recording and verifying audit evidence.

use std::{fmt, io};

/// A required audit operation did not produce valid evidence.
#[derive(Debug)]
pub enum Error {
    /// Evidence is malformed, has an unsupported version, or exceeds its bound.
    Format,
    /// The independently enrolled key did not authenticate a signed object.
    Signature,
    /// Record linkage, position, or commitments do not match.
    Integrity,
    /// The scope did not close cleanly or required records were missing.
    Incomplete,
    /// The evidence provider could not sign.
    Signing,
    /// A required local filesystem operation failed.
    Io(io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Format => "invalid or unsupported audit encoding",
            Self::Signature => "invalid audit signature",
            Self::Integrity => "audit history or commitment mismatch",
            Self::Incomplete => "audit scope incomplete",
            Self::Signing => "audit signer unavailable",
            Self::Io(_) => "could not durably access audit evidence",
        })
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}
