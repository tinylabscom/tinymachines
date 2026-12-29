//! Errors reported by this module.

use std::{fmt, path::PathBuf};

use tm_contract::workload::Endpoint;

/// An authored request had no grant from the owner and was not already denied.
#[derive(Debug, PartialEq, Eq)]
pub struct UngrantedEgress {
    /// The requested endpoint.
    pub endpoint: Endpoint,
    /// The file that asked for it.
    pub requested_by: PathBuf,
}

impl fmt::Display for UngrantedEgress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}: permissions.egress requests {} without an owner grant",
            self.requested_by.display(),
            self.endpoint
        )
    }
}

impl std::error::Error for UngrantedEgress {}
