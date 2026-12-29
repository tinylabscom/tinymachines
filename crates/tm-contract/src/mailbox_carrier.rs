//! Frame boundaries for a vsock byte stream, independent of mailbox message semantics.
//!
//! Each record is a four-byte big-endian length followed by exactly that many
//! bytes of [`frame`] data. The length includes the inner frame header, but not
//! the prefix. Transport or read-chunk boundaries have no wire meaning.

use std::io::{self, Read};
use std::mem;

use crate::frame::{self, Error, HEADER_LEN, MAX_FRAME_LEN};

const PREFIX_LEN: usize = size_of::<u32>();

/// Encode a message as one length-prefixed frame.
///
/// # Errors
/// Returns [`Error::TooLarge`] if the message or frame exceeds its limit.
pub fn encode(message: &[u8]) -> Result<Vec<u8>, Error> {
    let frame = frame::encode(message)?;
    let len = frame.len() as u32; // `frame::encode` bounds it by MAX_FRAME_LEN
    let mut packet = Vec::with_capacity(PREFIX_LEN + frame.len());
    packet.extend_from_slice(&len.to_be_bytes());
    packet.extend_from_slice(&frame);
    Ok(packet)
}

/// Read and decode one frame without reading any bytes of the next frame.
///
/// Returns `Ok(None)` only at EOF between frames.
///
/// # Errors
/// Returns `UnexpectedEof` for a partial frame and `InvalidData` (wrapping a
/// [`frame::Error`]) for invalid framing. I/O errors other than `Interrupted`
/// are returned without retrying; after an error, discard the stream.
pub fn read_frame(reader: &mut impl Read) -> io::Result<Option<Vec<u8>>> {
    let mut decoder = Decoder::new();
    loop {
        let count = match reader.read(decoder.pending()) {
            Ok(0) => {
                return decoder
                    .finish()
                    .map(|()| None)
                    .map_err(|err| io::Error::new(io::ErrorKind::UnexpectedEof, err));
            }
            Ok(count) => count,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        };
        if let Some(message) = decoder.advance(count).map_err(invalid_data)? {
            return Ok(Some(message));
        }
    }
}

fn invalid_data(err: Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, err)
}

/// Incrementally decode a stream, buffering at most one encoded frame.
#[derive(Debug, Default)]
pub struct Decoder {
    stage: Stage,
    filled: usize,
}

#[derive(Debug)]
enum Stage {
    Prefix([u8; PREFIX_LEN]),
    Header {
        len: usize,
        bytes: [u8; HEADER_LEN],
    },
    /// An empty buffer marks a failed decoder: no real frame is shorter than its header.
    Frame(Vec<u8>),
}

impl Default for Stage {
    fn default() -> Self {
        Self::Prefix([0; PREFIX_LEN])
    }
}

impl Decoder {
    /// Start parsing at a frame boundary.
    pub fn new() -> Self {
        Self::default()
    }

    /// Consume available bytes until one message is decoded or the input runs out.
    ///
    /// Advances `input` only over bytes consumed. Call again with the remaining
    /// slice to decode another message, or with later chunks after `Ok(None)`.
    ///
    /// # Errors
    /// Rejects invalid frames. After an error, discard the decoder and stream.
    pub fn push(&mut self, input: &mut &[u8]) -> Result<Option<Vec<u8>>, Error> {
        loop {
            let pending = self.pending();
            if pending.is_empty() {
                return Err(Error::InvalidFrame);
            }
            if input.is_empty() {
                return Ok(None);
            }
            let count = pending.len().min(input.len());
            let (chunk, rest) = input.split_at(count);
            pending[..count].copy_from_slice(chunk);
            *input = rest;
            if let Some(message) = self.advance(count)? {
                return Ok(Some(message));
            }
        }
    }

    /// Check for a clean frame boundary at end of stream.
    ///
    /// # Errors
    /// Returns [`Error::InvalidFrame`] if the stream ended mid-frame or decoding failed.
    pub fn finish(self) -> Result<(), Error> {
        match self.stage {
            Stage::Prefix(_) if self.filled == 0 => Ok(()),
            _ => Err(Error::InvalidFrame),
        }
    }

    fn pending(&mut self) -> &mut [u8] {
        let bytes: &mut [u8] = match &mut self.stage {
            Stage::Prefix(bytes) => bytes,
            Stage::Header { bytes, .. } => bytes,
            Stage::Frame(bytes) => bytes,
        };
        &mut bytes[self.filled..]
    }

    fn advance(&mut self, count: usize) -> Result<Option<Vec<u8>>, Error> {
        self.filled += count;
        if !self.pending().is_empty() {
            return Ok(None);
        }
        self.filled = 0;
        self.stage = match mem::replace(&mut self.stage, Stage::Frame(Vec::new())) {
            Stage::Prefix(bytes) => {
                let len = u32::from_be_bytes(bytes) as usize;
                if len > MAX_FRAME_LEN {
                    return Err(Error::TooLarge);
                }
                if len < HEADER_LEN {
                    return Err(Error::InvalidFrame);
                }
                Stage::Header {
                    len,
                    bytes: [0; HEADER_LEN],
                }
            }
            Stage::Header { len, bytes } => {
                frame::decoded_len(&bytes, frame::MAX_MESSAGE_LEN)?;
                if len == HEADER_LEN {
                    return Err(Error::InvalidFrame);
                }
                let mut frame = vec![0; len];
                frame[..HEADER_LEN].copy_from_slice(&bytes);
                self.filled = HEADER_LEN;
                Stage::Frame(frame)
            }
            Stage::Frame(bytes) => {
                let message = frame::decode(&bytes)?;
                self.stage = Stage::default();
                return Ok(Some(message));
            }
        };
        Ok(None)
    }
}
