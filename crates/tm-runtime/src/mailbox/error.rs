use std::fmt;

/// A mailbox frame inconsistent with the owned guest session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProtocolError {
    /// The bounded stream frame was invalid, incomplete, or oversized.
    Carrier,
    /// The typed envelope was invalid.
    Envelope,
    /// A frame did not belong to the dispatched invocation.
    Correlation,
    /// An event was duplicated, out of order, or incompatible with the invocation kind.
    Transition,
    /// A live output chunk had a gap, duplicate, or exhausted sequence.
    Sequence,
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Carrier => "invalid guest mailbox carrier frame",
            Self::Envelope => "invalid guest mailbox envelope",
            Self::Correlation => "guest mailbox correlation mismatch",
            Self::Transition => "invalid guest mailbox transition",
            Self::Sequence => "invalid guest mailbox output sequence",
        })
    }
}

impl std::error::Error for ProtocolError {}
