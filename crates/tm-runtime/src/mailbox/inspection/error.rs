use std::fmt;

/// A refusal to inspect or release output; never carries input or configured values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InspectionError {
    /// More than 32 literal values were configured.
    TooManyLiterals,
    /// A literal was empty or larger than 256 UTF-8 bytes.
    InvalidLiteralLength,
    /// Output was not UTF-8, including an unfinished code point at EOF.
    InvalidUtf8,
}

impl fmt::Display for InspectionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooManyLiterals => "too many inspection literals",
            Self::InvalidLiteralLength => "invalid inspection literal length",
            Self::InvalidUtf8 => "output is not valid UTF-8",
        })
    }
}

impl std::error::Error for InspectionError {}
