use std::fmt;

/// A failure to encode, decode, or address a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The message or frame exceeds its size budget.
    TooLarge,
    /// The frame header names an unsupported version.
    UnsupportedVersion,
    /// The header or compressed stream is invalid or incomplete.
    InvalidFrame,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooLarge => "message or frame exceeds its size limit",
            Self::UnsupportedVersion => "unsupported frame version",
            Self::InvalidFrame => "invalid or incomplete frame",
        })
    }
}

impl std::error::Error for Error {}

/// An invalid mailbox envelope or value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum MailboxError {
    /// The message exceeds its wire budget.
    TooLarge,
    /// The type, correlation header, or body is invalid.
    Invalid,
}

impl fmt::Display for MailboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooLarge => "mailbox message exceeds its size limit",
            Self::Invalid => "invalid mailbox message",
        })
    }
}

impl std::error::Error for MailboxError {}

/// The endpoint is not an exact DNS name and nonzero port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidEndpoint;

impl fmt::Display for InvalidEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("expected an exact DNS name and nonzero port (host:port)")
    }
}

impl std::error::Error for InvalidEndpoint {}

/// Failure to interpret one complete builder header.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JobFrameError {
    /// Unknown version, builder, target, or invalid correlation.
    Invalid,
    /// Empty body or length beyond the permitted bound.
    InvalidLength,
}

impl fmt::Display for JobFrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Invalid => "invalid or uncorrelated builder header",
            Self::InvalidLength => "builder body exceeds its bounds or is empty",
        })
    }
}

impl std::error::Error for JobFrameError {}
