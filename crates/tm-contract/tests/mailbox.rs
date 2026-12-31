//! Acceptance vectors for the portable mailbox envelope.

use std::num::NonZeroU64;

use tm_contract::frame::MAX_MESSAGE_LEN;
use tm_contract::mailbox::{
    Body, Call, Cast, Correlation, DomainEvent, DomainResult, Envelope, Epoch, Error, MAX_BODY_LEN,
    MAX_OUTPUT_LEN, MAX_PEER_BODY_LEN, Message, MessageId, ModelEnd, PeerAddress, PeerInvocation,
    PeerRequest, PeerResult, Reply, Run, Source, WorkloadId,
};

const HEADER: [u8; 41] = [
    1, 0xa1, 0xa1, 0xa1, 0xa1, 0xa1, 0xa1, 0xa1, 0xa1, 0xa1, 0xa1, 0xa1, 0xa1, 0xa1, 0xa1, 0xa1,
    0xa1, 0, 0, 0, 0, 0, 0, 0, 1, 0xcb, 0xcb, 0xcb, 0xcb, 0xcb, 0xcb, 0xcb, 0xcb, 0xcb, 0xcb, 0xcb,
    0xcb, 0xcb, 0xcb, 0xcb, 0xcb,
];

const CORRELATION: Correlation = Correlation {
    workload: WorkloadId([0xa1; 16]),
    epoch: Epoch(NonZeroU64::MIN),
    message: MessageId([0xcb; 16]),
};

#[test]
fn domain_frame_preserves_opaque_bytes_but_refuses_invalid_lengths() -> Result<(), Error> {
    let task = b"0123456789abcdef0123456789abcdef";
    let event = DomainEvent::new(7, b"s\0", b"\xff\0")?;
    assert_eq!(
        event.collector_frame(task),
        [b"TME1".as_slice(), task, b"\0\x02s\0\xff\0"].concat()
    );
    let envelope = Envelope {
        correlation: CORRELATION,
        message: Message::DomainEvent(event),
    };
    let mut wire = envelope.encode()?;
    assert_eq!(wire[0], 17);
    assert_eq!(&wire[HEADER.len()..], b"\x07\0\x02s\0\xff\0");
    assert_eq!(Envelope::decode(&wire)?, envelope);
    wire[HEADER.len() + 2] = 5;
    assert_eq!(Envelope::decode(&wire), Err(Error::Invalid));
    assert_eq!(DomainEvent::new(1, b"", b""), Err(Error::Invalid));
    assert_eq!(DomainEvent::new(1, &[0; 256], b""), Err(Error::TooLarge));
    assert_eq!(DomainEvent::new(1, b"s", &[0; 2000]), Err(Error::TooLarge));
    assert!(DomainEvent::new(1, b"s", &[0; 1999]).is_ok());
    Ok(())
}

#[test]
fn binary_vector_binds_kind_workload_epoch_and_message() -> Result<(), Error> {
    let expected = Envelope {
        correlation: CORRELATION,
        message: Message::Call(Call(Body::from_slice(&[0, 42, 255])?)),
    };
    let bytes = [&HEADER[..], &[0, 42, 255]].concat();
    assert_eq!(expected.encode()?, bytes);
    assert_eq!(Envelope::decode(&bytes)?, expected);
    Ok(())
}

#[test]
fn peer_requests_keep_source_and_destination_separate() -> Result<(), Error> {
    let target = PeerAddress {
        workload: WorkloadId([0xd2; 16]),
        epoch: Epoch(NonZeroU64::new(3).ok_or(Error::Invalid)?),
    };
    let body = Body::from_slice(&vec![0x42; MAX_PEER_BODY_LEN])?;
    for (tag, invocation) in [
        (11, PeerInvocation::Call(Call(body.clone()))),
        (12, PeerInvocation::Cast(Cast(body))),
    ] {
        let envelope = Envelope {
            correlation: CORRELATION,
            message: Message::PeerRequest(PeerRequest {
                destination: target,
                invocation,
            }),
        };
        let mut bytes = envelope.encode()?;
        assert_eq!(bytes.len(), MAX_MESSAGE_LEN);
        assert_eq!(bytes[0], tag);
        assert_eq!(&bytes[1..41], &HEADER[1..]);
        assert_eq!(&bytes[41..57], &[0xd2; 16]);
        assert_eq!(&bytes[57..65], &3_u64.to_be_bytes());
        assert_eq!(Envelope::decode(&bytes)?, envelope);
        assert_eq!(Envelope::decode(&bytes[..64]), Err(Error::Invalid));
        bytes[64] = 0;
        assert_eq!(Envelope::decode(&bytes), Err(Error::Invalid));
    }
    let oversized = Envelope {
        correlation: CORRELATION,
        message: Message::PeerRequest(PeerRequest {
            destination: target,
            invocation: PeerInvocation::Call(Call(Body::from_slice(&vec![
                0;
                MAX_PEER_BODY_LEN + 1
            ])?)),
        }),
    };
    assert_eq!(oversized.encode(), Err(Error::TooLarge));
    Ok(())
}

#[test]
fn peer_acceptance_refusal_and_application_reply_are_different_wire_values() -> Result<(), Error> {
    for (code, result) in [
        (0, PeerResult::Accepted),
        (1, PeerResult::Denied),
        (2, PeerResult::StaleEpoch),
        (3, PeerResult::QueueFull),
        (4, PeerResult::Failed),
        (5, PeerResult::Unknown),
    ] {
        let envelope = Envelope {
            correlation: CORRELATION,
            message: Message::PeerResult(result),
        };
        let bytes = envelope.encode()?;
        assert_eq!(bytes[0], 14);
        assert_eq!(&bytes[41..], &[code]);
        assert_eq!(Envelope::decode(&bytes)?, envelope);
    }
    let replied = Envelope {
        correlation: CORRELATION,
        message: Message::PeerResult(PeerResult::Replied(Reply(Body::from_slice(
            b"private reply",
        )?))),
    };
    let bytes = replied.encode()?;
    assert_eq!(bytes[0], 13);
    assert_eq!(Envelope::decode(&bytes)?, replied);
    let mut header = HEADER;
    header[0] = 14;
    for invalid_body in [&[][..], &[6], &[1, 0]] {
        assert_eq!(
            Envelope::decode(&[&header[..], invalid_body].concat()),
            Err(Error::Invalid)
        );
    }
    Ok(())
}

#[test]
fn round_trips_distinct_submissions_and_guest_events() -> Result<(), Error> {
    let body = Body::from_slice(b"private body")?;
    for message in [
        Message::Cast(Cast(body.clone())),
        Message::Run(Run(body.clone())),
        Message::Delivered,
        Message::Acknowledged,
        Message::Reply(Reply(body.clone())),
        Message::Output {
            source: Source::Stdout,
            sequence: 0,
            body: body.clone(),
        },
        Message::Output {
            source: Source::Stderr,
            sequence: 17,
            body,
        },
        Message::OutputEnd(Source::Stdout),
        Message::OutputEnd(Source::Stderr),
        Message::Exited { status: -9 },
    ] {
        let envelope = Envelope {
            correlation: CORRELATION,
            message,
        };
        assert_eq!(Envelope::decode(&envelope.encode()?)?, envelope);
        assert!(!format!("{envelope:?}").contains("private body"));
    }
    Ok(())
}

#[test]
fn bounds_whole_body_and_shorter_output_chunks() -> Result<(), Error> {
    assert_eq!(
        Body::from_slice(&vec![0; MAX_BODY_LEN + 1]),
        Err(Error::TooLarge)
    );
    let maximum = Envelope {
        correlation: CORRELATION,
        message: Message::Reply(Reply(Body::from_slice(&vec![0; MAX_BODY_LEN])?)),
    };
    let bytes = maximum.encode()?;
    assert_eq!(bytes.len(), MAX_MESSAGE_LEN);
    assert_eq!(Envelope::decode(&bytes)?, maximum);
    let oversize = [&bytes[..], &[0]].concat();
    assert_eq!(Envelope::decode(&oversize), Err(Error::TooLarge));

    let output = Envelope {
        correlation: CORRELATION,
        message: Message::Output {
            source: Source::Stdout,
            sequence: 0,
            body: Body::from_slice(&vec![0; MAX_OUTPUT_LEN + 1])?,
        },
    };
    assert_eq!(output.encode(), Err(Error::TooLarge));
    let mut forged_output = [&HEADER[..], &[0; 8], &vec![0; MAX_OUTPUT_LEN + 1]].concat();
    forged_output[0] = 7;
    assert_eq!(Envelope::decode(&forged_output), Err(Error::TooLarge));
    Ok(())
}

#[test]
fn rejects_invalid_fixed_length_events_and_zero_epoch() {
    assert_eq!(Envelope::decode(&HEADER[..40]), Err(Error::Invalid));
    let mut header = HEADER;
    header[24] = 0;
    assert_eq!(Envelope::decode(&header), Err(Error::Invalid));
    header[24] = 1;
    for invalid in [0, 3, 4, 6, 7, 8, 9, 10, 255] {
        header[0] = invalid;
        let with_trailing_byte = [&header[..], &[0]].concat();
        assert_eq!(Envelope::decode(&with_trailing_byte), Err(Error::Invalid));
    }
}

#[test]
fn task_references_and_domain_results_have_exact_wire_forms() -> Result<(), Error> {
    for (message, tag, body) in [
        (Message::TaskRefRequest, 15, vec![]),
        (Message::TaskRef([9; 32]), 16, vec![9; 32]),
        (Message::DomainResult(DomainResult::Queued), 18, vec![0]),
        (Message::DomainResult(DomainResult::Denied), 18, vec![1]),
        (
            Message::DomainResult(DomainResult::Unavailable),
            18,
            vec![2],
        ),
    ] {
        let envelope = Envelope {
            correlation: CORRELATION,
            message,
        };
        let wire = envelope.encode()?;
        assert_eq!(wire[0], tag);
        assert_eq!(&wire[HEADER.len()..], body);
        assert_eq!(Envelope::decode(&wire)?, envelope);
    }
    assert_eq!(DomainEvent::new(7, b"s", b"")?.route(), 7);
    Ok(())
}

#[test]
fn model_turn_messages_have_exact_wire_forms() -> Result<(), Error> {
    let body = |bytes: &[u8]| Body::from_slice(bytes);
    for (message, tag, wire_body) in [
        (
            Message::ModelRequest(body(b"POST /")?),
            19,
            b"POST /".to_vec(),
        ),
        (Message::ModelRequest(body(b"")?), 19, vec![]),
        (
            Message::ModelData(body(b"data: {}\n")?),
            20,
            b"data: {}\n".to_vec(),
        ),
        (Message::ModelEnd(ModelEnd::Complete), 21, vec![0]),
        (Message::ModelEnd(ModelEnd::Refused), 21, vec![1]),
        (Message::ModelEnd(ModelEnd::Failed), 21, vec![2]),
    ] {
        let envelope = Envelope {
            correlation: CORRELATION,
            message,
        };
        let wire = envelope.encode()?;
        assert_eq!(wire[0], tag);
        assert_eq!(&wire[HEADER.len()..], wire_body);
        assert_eq!(Envelope::decode(&wire)?, envelope);
    }
    // Response pieces are output-sized and never empty; requests may be large.
    for bad in [vec![], vec![0; MAX_OUTPUT_LEN + 1]] {
        let piece = Envelope {
            correlation: CORRELATION,
            message: Message::ModelData(Body::try_from(bad.clone())?),
        };
        assert!(piece.encode().is_err());
        let mut header = HEADER;
        header[0] = 20;
        assert!(Envelope::decode(&[&header[..], &bad].concat()).is_err());
    }
    let mut header = HEADER;
    header[0] = 21;
    for body in [&[][..], &[3], &[0, 0]] {
        assert_eq!(
            Envelope::decode(&[&header[..], body].concat()),
            Err(Error::Invalid)
        );
    }
    Ok(())
}

#[test]
fn refuses_malformed_guest_proposals_and_empty_output() -> Result<(), Error> {
    let mut header = HEADER;
    for (tag, body) in [
        (11, &[][..]),
        (15, &[0]),
        (16, &[0; 31]),
        (16, &[0; 33]),
        (17, &[]),
        (17, &[1]),
        (17, &[1, 0]),
        (18, &[]),
        (18, &[3]),
    ] {
        header[0] = tag;
        let wire = [&header[..], body].concat();
        assert_eq!(
            Envelope::decode(&wire),
            Err(Error::Invalid),
            "{tag} {body:?}"
        );
    }
    let empty = Envelope {
        correlation: CORRELATION,
        message: Message::Output {
            source: Source::Stderr,
            sequence: 0,
            body: Body::try_from(Vec::new())?,
        },
    };
    assert_eq!(empty.encode(), Err(Error::Invalid));
    header[0] = 8;
    let wire = [&header[..], &[0; 8]].concat();
    assert_eq!(Envelope::decode(&wire), Err(Error::Invalid));
    // Every cut inside the correlation header is refused.
    for end in 0..HEADER.len() {
        assert_eq!(Envelope::decode(&HEADER[..end]), Err(Error::Invalid));
    }
    assert_eq!(
        Body::try_from(vec![0; MAX_BODY_LEN + 1]),
        Err(Error::TooLarge)
    );
    assert_eq!(
        Error::TooLarge.to_string(),
        "mailbox message exceeds its size limit"
    );
    assert_eq!(Error::Invalid.to_string(), "invalid mailbox message");
    Ok(())
}

#[test]
fn a_signed_header_has_one_encoding() {
    use tm_contract::mailbox::{SIGNED_HEADER_LEN, SignedHeader, SignedOperation};

    let header = SignedHeader {
        operation: SignedOperation::Run,
        host: [1; 48],
        run: [2; 16],
        workload: [3; 16],
        epoch: 0x0405,
        message: [6; 16],
        expiry: 0x0708,
        commitment: [9; 48],
    };
    let wire = header.encode();
    assert_eq!(
        wire.as_slice(),
        [
            b"tinymachine/mailbox-message/v1\0".as_slice(),
            &[1, 7],
            &[1; 48],
            &[2; 16],
            &[3; 16],
            &[0, 0, 0, 0, 0, 0, 4, 5],
            &[6; 16],
            &[0, 0, 0, 0, 0, 0, 7, 8],
            &[9; 48],
        ]
        .concat()
    );
    assert_eq!(wire.len(), SIGNED_HEADER_LEN);
    assert_eq!(SignedHeader::decode(&wire), Some(header));
    for (at, byte) in [(0, b'x'), (31, 2), (32, 0), (32, 8)] {
        let mut other = wire;
        other[at] = byte;
        assert_eq!(SignedHeader::decode(&other), None, "byte {at} = {byte}");
    }
    assert_eq!(SignedHeader::decode(&wire[..wire.len() - 1]), None);
    // No run has incarnation zero.
    let zero = SignedHeader { epoch: 0, ..header };
    assert_eq!(SignedHeader::decode(&zero.encode()), None);
}

#[test]
fn a_run_names_its_own_nonzero_epoch() {
    let mut run = [0; 16];
    assert_eq!(tm_contract::mailbox::run_epoch(run), NonZeroU64::MIN);
    run[..8].copy_from_slice(&0x0102_0304_0506_0708_u64.to_be_bytes());
    assert_eq!(
        tm_contract::mailbox::run_epoch(run).get(),
        0x0102_0304_0506_0708
    );
}

#[test]
fn bodies_admit_their_limit_and_never_print_their_bytes() {
    use tm_contract::mailbox::{Body, MAX_BODY_LEN};
    assert!(Body::try_from(vec![0; MAX_BODY_LEN]).is_ok());
    assert!(Body::try_from(vec![0; MAX_BODY_LEN + 1]).is_err());
    let secret = Body::from_slice(b"secret").unwrap();
    assert_eq!(format!("{secret:?}"), "Body { .. }");
}

#[test]
fn output_of_exactly_the_largest_chunk_is_accepted() -> Result<(), Error> {
    let envelope = Envelope {
        correlation: CORRELATION,
        message: Message::Output {
            source: Source::Stdout,
            sequence: 0,
            body: Body::from_slice(&vec![0; MAX_OUTPUT_LEN])?,
        },
    };
    envelope.encode().map(drop)
}
