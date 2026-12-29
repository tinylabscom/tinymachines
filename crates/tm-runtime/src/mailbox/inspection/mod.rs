//! Inspect guest output under one host-owned policy before persistence or release.
//!
//! Replace exact host-known UTF-8 values; no normalization, schema interpretation,
//! or sensitive-data detection. Uninspectable output is never released raw.

mod error;
#[cfg(test)]
#[path = "../../../tests/support/mailbox_inspection.rs"]
mod tests;

use std::{fmt, str};

pub use error::InspectionError;

const MASK: &str = "[REDACTED]";
const MAX_LITERALS: usize = 32;
const MAX_LITERAL_BYTES: usize = 256;
const BLOCK_BYTES: usize = 4096;

/// Text cleared by the exact-value filter, not a guarantee of secret absence.
pub struct InspectedText(String);

impl InspectedText {
    /// Borrow the text cleared for release, which may be empty.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Take ownership of the text cleared for release.
    pub fn into_string(self) -> String {
        self.0
    }
}

impl fmt::Debug for InspectedText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InspectedText").finish_non_exhaustive()
    }
}

/// Immutable policy shared by one-shot inspection and independent stream states.
pub struct OutputInspector {
    literals: Vec<String>,
}

impl fmt::Debug for OutputInspector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OutputInspector").finish_non_exhaustive()
    }
}

impl OutputInspector {
    /// Configure host-known values to replace with `[REDACTED]` on every route.
    ///
    /// Each union of overlapping matches is replaced once; replacement text is
    /// not rescanned. Adjacent, non-overlapping matches receive separate masks.
    ///
    /// # Errors
    ///
    /// Rejects more than 32 literals or any literal outside 1–256 UTF-8 bytes.
    pub fn new(literals: &[&str]) -> Result<Self, InspectionError> {
        if literals.len() > MAX_LITERALS {
            return Err(InspectionError::TooManyLiterals);
        }
        if literals
            .iter()
            .any(|literal| literal.is_empty() || literal.len() > MAX_LITERAL_BYTES)
        {
            return Err(InspectionError::InvalidLiteralLength);
        }
        Ok(Self {
            literals: literals.iter().map(|&literal| literal.to_owned()).collect(),
        })
    }

    /// Inspect a complete reply or text value; never return partial output.
    ///
    /// # Errors
    ///
    /// Rejects invalid UTF-8.
    pub fn inspect_text(&self, bytes: &[u8]) -> Result<InspectedText, InspectionError> {
        let mut stream = self.stream();
        let mut output = stream.push(bytes)?;
        stream.flush(true, &mut output.0)?;
        Ok(output)
    }

    /// Start one source; create separate instances for stdout and stderr.
    pub fn stream(&self) -> StreamInspector<'_> {
        StreamInspector {
            policy: self,
            pending: Vec::new(),
            mask_remaining: 0,
            failure: None,
        }
    }

    // A result is final at this start position only once every literal can decide.
    fn match_len(&self, rest: &[u8], eof: bool) -> Option<usize> {
        let mut longest = 0;
        for literal in &self.literals {
            let literal = literal.as_bytes();
            if rest.starts_with(literal) {
                longest = longest.max(literal.len());
            } else if !eof && literal.starts_with(rest) {
                return None;
            }
        }
        Some(longest)
    }
}

/// Incremental inspection state for a single source under an immutable policy.
///
/// Between pushes, at most 255 bytes of undecided text and three bytes of an
/// unfinished code point are retained.
/// Processing uses bounded scratch space; returned output scales with the
/// supplied chunk. The broker should bound its own input and output queues.
pub struct StreamInspector<'a> {
    policy: &'a OutputInspector,
    pending: Vec<u8>,
    mask_remaining: usize,
    failure: Option<InspectionError>,
}

impl fmt::Debug for StreamInspector<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamInspector").finish_non_exhaustive()
    }
}

impl StreamInspector<'_> {
    /// Return only the prefix safe to release now; keep undecided bytes private.
    ///
    /// # Errors
    ///
    /// Invalid UTF-8 yields no output from this call, discards
    /// withheld bytes, and permanently fails this stream. The broker must mark
    /// the stream incomplete; already returned output cannot be withdrawn.
    pub fn push(&mut self, bytes: &[u8]) -> Result<InspectedText, InspectionError> {
        if let Some(error) = self.failure {
            return Err(error);
        }
        let mut output = String::new();
        for block in bytes.chunks(BLOCK_BYTES) {
            self.pending.extend_from_slice(block);
            if let Err(error) = self.flush(false, &mut output) {
                self.pending.clear();
                self.failure = Some(error);
                return Err(error);
            }
        }
        Ok(InspectedText(output))
    }

    /// Signal EOF and return the final inspected text. Drop instead to abandon.
    ///
    /// # Errors
    ///
    /// Returns the prior failure or rejects a truncated code point at EOF.
    /// No withheld bytes are returned on error.
    pub fn finish(mut self) -> Result<InspectedText, InspectionError> {
        if let Some(error) = self.failure {
            return Err(error);
        }
        let mut output = String::new();
        self.flush(true, &mut output)?;
        Ok(InspectedText(output))
    }

    fn flush(&mut self, eof: bool, output: &mut String) -> Result<(), InspectionError> {
        let valid = match str::from_utf8(&self.pending) {
            Ok(text) => text,
            Err(error) if !eof && error.error_len().is_none() => {
                str::from_utf8(&self.pending[..error.valid_up_to()])
                    .map_err(|_| InspectionError::InvalidUtf8)?
            }
            Err(_) => return Err(InspectionError::InvalidUtf8),
        };

        let mut consumed = 0;
        for (start, ch) in valid.char_indices() {
            let rest = &valid.as_bytes()[start..];
            let Some(len) = self.policy.match_len(rest, eof) else {
                break;
            };
            // Still inspect starts inside masked text: overlaps can extend it.
            if self.mask_remaining == 0 && len > 0 {
                output.push_str(MASK);
            }
            self.mask_remaining = self.mask_remaining.max(len);
            if self.mask_remaining == 0 {
                output.push(ch);
            }
            self.mask_remaining = self.mask_remaining.saturating_sub(ch.len_utf8());
            consumed = start + ch.len_utf8();
        }
        self.pending.drain(..consumed);
        Ok(())
    }
}
