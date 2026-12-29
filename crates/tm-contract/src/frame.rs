//! Encode, decode, and address one bounded binary message at a time.

use miniz_oxide::deflate::compress_to_vec_zlib;
use miniz_oxide::inflate::stream::{InflateState, inflate};
use miniz_oxide::{DataFormat, MZFlush, MZStatus};
use sha2::{Digest, Sha384};

pub use crate::error::Error;

const VERSION: u8 = 1;
pub(crate) const HEADER_LEN: usize = 5;
const DOMAIN: &[u8] = b"tinymachine/message/v1\0";

/// Maximum decoded message size in bytes.
pub const MAX_MESSAGE_LEN: usize = 64 * 1024;
/// Maximum complete frame size in bytes, including the header.
pub const MAX_FRAME_LEN: usize = HEADER_LEN + MAX_MESSAGE_LEN + 1024;

/// Compress one message into a versioned binary frame.
///
/// # Errors
/// Returns [`Error::TooLarge`] if the message or encoded frame exceeds its limit.
pub fn encode(message: &[u8]) -> Result<Vec<u8>, Error> {
    encode_within(message, MAX_MESSAGE_LEN)
}

/// [`encode`] for a carrier whose messages may be as long as `max` bytes.
///
/// # Errors
/// Returns [`Error::TooLarge`] if the message or encoded frame exceeds `max`.
pub fn encode_within(message: &[u8], max: usize) -> Result<Vec<u8>, Error> {
    let len = check_message_len(message.len(), max)?;
    let compressed = compress_to_vec_zlib(message, 1);
    let frame_len = HEADER_LEN + compressed.len();
    if frame_len > frame_limit(max) {
        return Err(Error::TooLarge);
    }
    let mut frame = Vec::with_capacity(frame_len);
    frame.push(VERSION);
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(&compressed);
    Ok(frame)
}

/// Decode exactly one frame. The carrier must bound reads before buffering a frame.
///
/// # Errors
/// Refuses unsupported versions, out-of-budget lengths, invalid compression,
/// trailing bytes, and decoded lengths that differ from the header.
pub fn decode(frame: &[u8]) -> Result<Vec<u8>, Error> {
    decode_within(frame, MAX_MESSAGE_LEN)
}

/// [`decode`] for a carrier whose messages may be as long as `max` bytes.
///
/// # Errors
/// As [`decode`], with `max` as the limit.
pub fn decode_within(frame: &[u8], max: usize) -> Result<Vec<u8>, Error> {
    if frame.len() > frame_limit(max) {
        return Err(Error::TooLarge);
    }
    let Some((header, compressed)) = frame.split_first_chunk::<HEADER_LEN>() else {
        return Err(Error::InvalidFrame);
    };
    let len = decoded_len(header, max)?;

    // The spare byte lets inflate finish even for an empty message, and detects expansion.
    let mut message = vec![0; len + 1];
    let mut state = InflateState::new_boxed(DataFormat::Zlib);
    let result = inflate(&mut state, compressed, &mut message, MZFlush::Finish);
    if result.status != Ok(MZStatus::StreamEnd)
        || result.bytes_consumed != compressed.len()
        || result.bytes_written != len
    {
        return Err(Error::InvalidFrame);
    }
    message.truncate(len);
    Ok(message)
}

pub(crate) fn decoded_len(
    &[version, a, b, c, d]: &[u8; HEADER_LEN],
    max: usize,
) -> Result<usize, Error> {
    if version != VERSION {
        return Err(Error::UnsupportedVersion);
    }
    let len = u32::from_be_bytes([a, b, c, d]) as usize;
    check_message_len(len, max)?;
    Ok(len)
}

/// Compute the UOR-ADDR SHA-384 label for a message, independent of compression.
///
/// The label identifies content only; it does not authenticate a sender or
/// identify a particular dispatch or delivery of the message.
///
/// # Errors
/// Returns [`Error::TooLarge`] if the message exceeds its size limit.
pub fn content_address(message: &[u8]) -> Result<String, Error> {
    let len = check_message_len(message.len(), MAX_MESSAGE_LEN)? + DOMAIN.len() as u32;
    let [a, b, c, d] = len.to_be_bytes();
    let mut hash = Sha384::new();
    // Encode only a definite CBOR byte string, with the shortest length form.
    match len {
        0..=23 => hash.update([0x40 | d]),
        24..=255 => hash.update([0x58, d]),
        256..=65_535 => hash.update([0x59, c, d]),
        65_536.. => hash.update([0x5a, a, b, c, d]),
    }
    hash.update(DOMAIN);
    hash.update(message);
    Ok(format!("sha384:{:x}", hash.finalize()))
}

fn frame_limit(max: usize) -> usize {
    HEADER_LEN + max + 1024
}

fn check_message_len(len: usize, max: usize) -> Result<u32, Error> {
    u32::try_from(len)
        .ok()
        .filter(|_| len <= max)
        .ok_or(Error::TooLarge)
}
