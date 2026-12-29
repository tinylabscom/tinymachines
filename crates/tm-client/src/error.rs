//! File and package verification failures surfaced by the local client.

use std::{fmt, io};

/// A product operation did not complete.
#[derive(Debug)]
pub enum Error {
    /// Artifact could not be read.
    Io(io::Error),
    /// The package verifier refused the input.
    Package(tm_package::Error),
    /// A pinned rootfs contribution could not be prepared.
    Rootfs(tm_build::rootfs::RootfsError),
    /// Host time was unavailable for a fresh trust decision.
    Clock,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => error.fmt(f),
            Self::Package(error) => error.fmt(f),
            Self::Rootfs(error) => error.fmt(f),
            Self::Clock => f.write_str("trusted clock unavailable"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Package(error) => Some(error),
            Self::Rootfs(error) => Some(error),
            Self::Clock => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<tm_package::Error> for Error {
    fn from(error: tm_package::Error) -> Self {
        Self::Package(error)
    }
}
