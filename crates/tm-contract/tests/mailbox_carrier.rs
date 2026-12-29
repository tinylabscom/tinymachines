//! Stream conformance cases for the portable mailbox carrier.

use std::io::{self, Read};

use tm_contract::frame::{self, Error, MAX_FRAME_LEN, MAX_MESSAGE_LEN};
use tm_contract::mailbox_carrier::{Decoder, encode, read_frame};

#[test]
fn reads_wire_fixture_then_next_frame_without_reading_ahead() {
    // Independent zlib fixture for [0, 255], with a four-byte length prefix.
    const WIRE: &[u8] = b"\0\0\0\x0f\x01\0\0\0\x02\x78\x9c\x63\xf8\x0f\x00\x01\x01\x01\x00";
    let next = encode(b"next").unwrap();
    assert_eq!(&next[4..], frame::encode(b"next").unwrap());
    let wire = [WIRE, &next].concat();
    let mut stream = wire.as_slice();
    assert_eq!(read_frame(&mut stream).unwrap(), Some(vec![0, 255]));
    assert_eq!(stream, next);
    assert_eq!(
        read_frame(&mut stream).unwrap().as_deref(),
        Some(&b"next"[..])
    );
    assert_eq!(read_frame(&mut stream).unwrap(), None);
}

#[test]
fn decodes_byte_fragments_and_multiple_frames_in_one_chunk() {
    let first = encode(b"fragmented").unwrap();
    let second = encode(b"").unwrap();
    let mut decoder = Decoder::new();
    for fragment in &first[..first.len() - 1] {
        assert_eq!(decoder.push(&mut std::slice::from_ref(fragment)), Ok(None));
    }
    let chunk = [&first[first.len() - 1..], &second].concat();
    let mut input = chunk.as_slice();
    assert_eq!(
        decoder.push(&mut input).unwrap().as_deref(),
        Some(&b"fragmented"[..])
    );
    assert_eq!(input, second);
    assert_eq!(decoder.push(&mut input), Ok(Some(vec![])));
    assert_eq!(input, b"");
    assert_eq!(decoder.finish(), Ok(()));
}

// Panics on any read that would touch bytes after the specified header stage.
struct Guarded<'a>(&'a [u8]);

impl Read for Guarded<'_> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        assert!(
            !output.is_empty() && output.len() <= self.0.len(),
            "attempted a read beyond the rejection boundary",
        );
        self.0.read(output)
    }
}

#[test]
fn refuses_bad_headers_before_reading_a_body() {
    let oversized_outer = u32::try_from(MAX_FRAME_LEN + 1).unwrap().to_be_bytes();
    let oversized_inner = [
        b"\0\0\0\x0f\x01",
        &(u32::try_from(MAX_MESSAGE_LEN + 1).unwrap()).to_be_bytes()[..],
    ]
    .concat();
    for (headers, expected) in [
        (oversized_outer.as_slice(), Error::TooLarge),
        (b"\0\0\0\x04".as_slice(), Error::InvalidFrame),
        (&oversized_inner, Error::TooLarge),
        // A header that leaves no room for a compressed stream.
        (b"\0\0\0\x05\x01\0\0\0\0", Error::InvalidFrame),
        (b"\0\0\0\x0f\x02\0\0\0\0", Error::UnsupportedVersion),
    ] {
        let mut reader = Guarded(headers);
        let err = read_frame(&mut reader).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(
            err.get_ref().and_then(|err| err.downcast_ref()),
            Some(&expected)
        );
        assert!(reader.0.is_empty());

        let chunk = [headers, b"unread"].concat();
        let mut input = chunk.as_slice();
        assert_eq!(Decoder::new().push(&mut input), Err(expected));
        assert_eq!(input, b"unread");
    }
}

#[test]
fn accepts_inclusive_outer_and_inner_limits() {
    assert_eq!(encode(&vec![0; MAX_MESSAGE_LEN + 1]), Err(Error::TooLarge));
    // RFC 1950 wrapper with 203 empty stored deflate blocks, then a final
    // stored block of 65,534 zeros. This reaches the exact outer length limit.
    let mut frame = b"\x01\0\0\xff\xfe\x78\x01".to_vec();
    for _ in 0..203 {
        frame.extend_from_slice(b"\0\0\0\xff\xff");
    }
    frame.extend_from_slice(b"\x01\xfe\xff\x01\0");
    frame.resize(frame.len() + 65_534, 0);
    frame.extend_from_slice(b"\0\x0d\0\x01"); // Adler-32 of 65,534 zero bytes.
    assert_eq!(frame.len(), MAX_FRAME_LEN);
    let wire = with_prefix(&frame);
    assert_eq!(
        read_frame(&mut wire.as_slice()).unwrap(),
        Some(vec![0; 65_534])
    );

    let max_message = vec![0; MAX_MESSAGE_LEN];
    let wire = encode(&max_message).unwrap();
    assert_eq!(read_frame(&mut wire.as_slice()).unwrap(), Some(max_message));
}

#[test]
fn refuses_every_truncation_and_trailing_partial_prefix() {
    let wire = encode(b"test").unwrap();
    for end in 1..wire.len() {
        let mut stream = &wire[..end];
        assert_eq!(
            read_frame(&mut stream).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
        let mut decoder = Decoder::new();
        assert_eq!(decoder.push(&mut &wire[..end]), Ok(None));
        assert_eq!(decoder.finish(), Err(Error::InvalidFrame), "length {end}");
    }

    let with_trailing = [wire.as_slice(), b"\0"].concat();
    let mut stream = with_trailing.as_slice();
    assert_eq!(
        read_frame(&mut stream).unwrap().as_deref(),
        Some(&b"test"[..])
    );
    assert_eq!(
        read_frame(&mut stream).unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );
}

#[test]
fn rejects_trailing_compressed_bytes_inside_the_declared_frame() {
    let frame = frame::encode(b"test").unwrap();
    let second = frame::encode(b"another zlib stream").unwrap();
    let following = encode(b"untouched").unwrap();
    for suffix in [b"\0".as_slice(), &second[5..]] {
        let invalid = with_prefix(&[frame.as_slice(), suffix].concat());
        let wire = [invalid, following.clone()].concat();
        let mut stream = wire.as_slice();
        assert_eq!(
            read_frame(&mut stream).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(stream, following);
    }
}

fn with_prefix(frame: &[u8]) -> Vec<u8> {
    let len = u32::try_from(frame.len()).unwrap().to_be_bytes();
    [len.as_slice(), frame].concat()
}

#[test]
fn a_failed_decoder_refuses_all_further_input() {
    let mut decoder = Decoder::new();
    assert_eq!(
        decoder.push(&mut &b"\0\0\0\x04"[..]),
        Err(Error::InvalidFrame)
    );
    let valid = encode(b"later").unwrap();
    let mut input = valid.as_slice();
    assert_eq!(decoder.push(&mut input), Err(Error::InvalidFrame));
    assert_eq!(input, valid);
    assert_eq!(decoder.finish(), Err(Error::InvalidFrame));
}

#[test]
fn retries_interruptions_but_returns_other_read_failures() {
    struct Flaky<'a>(Vec<io::ErrorKind>, &'a [u8]);
    impl Read for Flaky<'_> {
        fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
            match self.0.pop() {
                Some(kind) => Err(kind.into()),
                None => self.1.read(output),
            }
        }
    }
    let wire = encode(b"test").unwrap();
    let mut reader = Flaky(vec![io::ErrorKind::Interrupted], &wire);
    assert_eq!(
        read_frame(&mut reader).unwrap().as_deref(),
        Some(&b"test"[..])
    );
    let mut reader = Flaky(vec![io::ErrorKind::ConnectionReset], &wire);
    assert_eq!(
        read_frame(&mut reader).unwrap_err().kind(),
        io::ErrorKind::ConnectionReset
    );
    assert_eq!(reader.1, wire);
}
