//! Conformance cases for the public binary frame API.

use tm_contract::frame::{
    Error, MAX_FRAME_LEN, MAX_MESSAGE_LEN, content_address, decode, decode_within, encode,
    encode_within,
};

// Independent RFC 1950 fixtures: Python zlib levels 6 and 0 over bytes 00 ff.
const COMPRESSED: &[u8] = b"\x01\0\0\0\x02\x78\x9c\x63\xf8\x0f\x00\x01\x01\x01\x00";
const STORED: &[u8] = b"\x01\0\0\0\x02\x78\x01\x01\x02\x00\xfd\xff\x00\xff\x01\x01\x01\x00";

#[test]
fn two_wire_encodings_have_one_uor_identity() -> Result<(), Error> {
    for frame in [COMPRESSED, STORED] {
        let message = decode(frame)?;
        assert_eq!(message, [0, 255]);
        assert_eq!(
            content_address(&message)?,
            "sha384:557a146b2819bf19bf77af16c745c83513ef5e584c08fd2fcbfa7c2878e377512c5a220b701fda68c6066924c956f6db",
        );
    }
    assert_ne!(content_address(&[0, 255])?, content_address(&[255, 0])?);
    Ok(())
}

#[test]
fn round_trips_empty_and_maximum_size_messages() -> Result<(), Error> {
    let mut state = 1_u32;
    let max: Vec<u8> = (0..MAX_MESSAGE_LEN)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state.to_le_bytes()[0]
        })
        .collect();
    for message in [b"".as_slice(), &max] {
        assert_eq!(decode(&encode(message)?)?, message);
        assert!(content_address(message)?.starts_with("sha384:"));
    }
    Ok(())
}

#[test]
fn refuses_size_limits_and_unsupported_version() {
    let oversized = vec![0; MAX_MESSAGE_LEN + 1];
    assert_eq!(encode(&oversized), Err(Error::TooLarge));
    assert_eq!(content_address(&oversized), Err(Error::TooLarge));
    assert_eq!(decode(&vec![0; MAX_FRAME_LEN + 1]), Err(Error::TooLarge));
    assert_eq!(decode(b"\x01\xff\xff\xff\xff"), Err(Error::TooLarge));
    assert_eq!(decode(b"\x02\0\0\0\0"), Err(Error::UnsupportedVersion));
}

#[test]
fn refuses_truncation_trailing_data_and_bad_checksum() {
    for end in 0..COMPRESSED.len() {
        assert_eq!(decode(&COMPRESSED[..end]), Err(Error::InvalidFrame));
    }
    let mut frame = COMPRESSED.to_vec();
    frame.extend_from_slice(&STORED[5..]);
    assert_eq!(decode(&frame), Err(Error::InvalidFrame));

    let mut frame = COMPRESSED.to_vec();
    if let Some(last) = frame.last_mut() {
        *last ^= 1;
    }
    assert_eq!(decode(&frame), Err(Error::InvalidFrame));
}

#[test]
fn refuses_decoded_length_mismatches() -> Result<(), Error> {
    let mut frame = encode(&vec![0; MAX_MESSAGE_LEN])?;
    frame[1..5].copy_from_slice(&1_u32.to_be_bytes());
    assert_eq!(decode(&frame), Err(Error::InvalidFrame));

    let mut frame = COMPRESSED.to_vec();
    frame[4] = 3;
    assert_eq!(decode(&frame), Err(Error::InvalidFrame));
    Ok(())
}

#[test]
fn content_address_uses_the_shortest_cbor_length_at_every_boundary() -> Result<(), Error> {
    use sha2::{Digest, Sha384};
    const DOMAIN: &[u8] = b"tinymachine/message/v1\0";
    for (length, head) in [
        (0, &[0x57][..]),
        (1, &[0x58, 24]),
        (232, &[0x58, 0xff]),
        (233, &[0x59, 1, 0]),
        (65_512, &[0x59, 0xff, 0xff]),
        (65_513, &[0x5a, 0, 1, 0, 0]),
    ] {
        let message = vec![7; length];
        let expected = Sha384::digest([head, DOMAIN, &message].concat());
        assert_eq!(content_address(&message)?, format!("sha384:{expected:x}"));
    }
    Ok(())
}

#[test]
fn errors_name_the_refusal_without_input_bytes() {
    for (error, text) in [
        (Error::TooLarge, "message or frame exceeds its size limit"),
        (Error::UnsupportedVersion, "unsupported frame version"),
        (Error::InvalidFrame, "invalid or incomplete frame"),
    ] {
        assert_eq!(error.to_string(), text);
    }
}

#[test]
fn a_carrier_chooses_its_own_message_limit() -> Result<(), Error> {
    // Incompressible bytes, longer than the default limit.
    let message: Vec<u8> = (0..MAX_MESSAGE_LEN * 2)
        .map(|index| (index.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect();
    assert_eq!(encode(&message), Err(Error::TooLarge));
    let frame = encode_within(&message, message.len())?;
    assert_eq!(decode(&frame), Err(Error::TooLarge));
    assert_eq!(decode_within(&frame, message.len())?, message);
    // The limit binds in both directions.
    assert_eq!(
        encode_within(&message, message.len() - 1),
        Err(Error::TooLarge)
    );
    assert_eq!(decode_within(&frame, MAX_MESSAGE_LEN), Err(Error::TooLarge));
    Ok(())
}

#[test]
fn an_incompressible_message_over_the_frame_allowance_is_refused() {
    // Deflate adds a few bytes to every block of noise, past 1 KiB at this size.
    let max = 8 << 20;
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let noise: Vec<u8> = (0..max)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .collect();
    assert!(tm_contract::frame::encode_within(&noise, max).is_err());
}
