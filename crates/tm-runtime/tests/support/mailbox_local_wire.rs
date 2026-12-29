use std::io::Cursor;

use tm_audit::MailboxReason;

use super::unix::{META_LIMIT, read_cast_result, read_result, write_field};
use super::*;
use tm_contract::mailbox::MAX_BODY_LEN;

const ID: &str = "00112233445566778899aabbccddeeff";

fn signer() -> tm_keys::Signer {
    use aws_lc_rs::signature::{ML_DSA_87_SIGNING, PqdsaKeyPair};
    let pair = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).unwrap();
    tm_keys::Signer::load(pair.to_pkcs8v1().unwrap().as_ref()).unwrap()
}

fn endpoint<'a>(socket: &'a Path, signer: &'a tm_keys::Signer) -> LocalEndpoint<'a> {
    LocalEndpoint {
        socket,
        signer,
        host: tm_package::PackageDigest::from_bytes([1; 48]),
        run_id: ID,
        application: tm_package::PackageDigest::from_bytes([2; 48]),
    }
}

fn result(meta: &[u8], body: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    write_field(&mut bytes, meta).unwrap();
    write_field(&mut bytes, body).unwrap();
    bytes
}

fn metadata(id: &str, outcome: MailboxOutcome) -> String {
    toml::to_string(&Metadata {
        attempt_id: id.into(),
        outcome,
        exit: None,
        output_complete: None,
    })
    .unwrap()
}

#[test]
fn cancellation_confirmation_must_name_the_requested_invocation() {
    use super::unix::read_cancel;
    let signer = signer();
    let endpoint = endpoint(Path::new(""), &signer);
    assert_eq!(
        cancel_local(&endpoint, "../other").unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    assert!(read_cancel(&mut Cursor::new([]), ID).is_err());
    assert_eq!(
        read_cancel(&mut Cursor::new([3]), ID).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    for (id, outcome) in [
        (&"1".repeat(32)[..], MailboxOutcome::Cancelled),
        (ID, MailboxOutcome::Replied),
    ] {
        let mut wrong = vec![2];
        write_field(&mut wrong, metadata(id, outcome).as_bytes()).unwrap();
        assert_eq!(
            read_cancel(&mut Cursor::new(wrong), ID).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}

#[test]
fn local_result_rejects_unframed_or_uninspected_output() {
    let valid = metadata(ID, MailboxOutcome::Replied);
    let unknown = metadata(ID, MailboxOutcome::Unknown(MailboxReason::DeliveryUnknown));
    let bad_id = metadata("../evidence", MailboxOutcome::Replied);
    let nonhex_id = metadata(&"z".repeat(32), MailboxOutcome::Replied);
    for bytes in [
        result(b"\xff", b""),
        result(b"not metadata", b""),
        result(bad_id.as_bytes(), b""),
        result(nonhex_id.as_bytes(), b""),
        result(valid.as_bytes(), b"\xff"),
        result(unknown.as_bytes(), b"unsolicited"),
        ((META_LIMIT + 1) as u32).to_be_bytes().to_vec(),
    ] {
        assert_eq!(
            read_result(&mut Cursor::new(bytes)).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
    let classified = read_result(&mut Cursor::new(result(unknown.as_bytes(), b""))).unwrap();
    assert_eq!(
        classified.outcome(),
        MailboxOutcome::Unknown(MailboxReason::DeliveryUnknown)
    );
    assert!(classified.reply().is_none());
    let reply = read_result(&mut Cursor::new(result(
        valid.as_bytes(),
        b"application output",
    )))
    .unwrap();
    assert_eq!(reply.reply(), Some("application output"));
    assert!(!format!("{reply:?}").contains("application output"));
}

#[test]
fn refuses_oversize_before_connecting() {
    let signer = signer();
    let endpoint = endpoint(Path::new(""), &signer);
    assert_eq!(
        call_local(&endpoint, &vec![0; MAX_BODY_LEN + 1])
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidData
    );
    assert!(call_local(&endpoint, b"input").is_err());
}

#[test]
fn foreground_residency_never_accepts_an_unbounded_submission_limit() {
    assert_eq!(SubmissionLimit::ONE.get(), 1);
    assert_eq!(SubmissionLimit::new(1024).unwrap().get(), 1024);
    for outside_limit in [0, 1025, u16::MAX] {
        assert_eq!(
            SubmissionLimit::new(outside_limit).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }
}

#[test]
fn cast_client_does_not_treat_malformed_ids_or_replies_as_accepted_work() {
    for invalid in [[0xff; 32], [b'Z'; 32]] {
        assert_eq!(
            read_cast_result(&mut Cursor::new(invalid), 3)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
    }
    assert_eq!(
        read_cast_result(&mut Cursor::new([]), 3)
            .unwrap_err()
            .kind(),
        io::ErrorKind::UnexpectedEof
    );
    let fake_reply = result(
        metadata(ID, MailboxOutcome::Replied).as_bytes(),
        b"not a Cast reply",
    );
    assert_eq!(
        read_cast_result(&mut Cursor::new(fake_reply), 2)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidData
    );
    assert_eq!(
        read_cast_result(&mut Cursor::new([]), 0xff)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidData
    );
}

#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
#[test]
fn a_request_with_an_unknown_operation_or_cut_short_is_not_read() {
    use super::unix::{Sealed, read_presented};
    let signer = signer();
    let endpoint = endpoint(Path::new(""), &signer);
    let sealed = Sealed::new(&endpoint, tm_contract::mailbox::SignedOperation::Stop, b"").unwrap();
    let mut frame = sealed.preamble.clone();
    let read = |frame: &[u8]| read_presented(&mut Cursor::new(frame.to_vec())).map(|_| ());
    assert!(read(&frame).is_ok());
    assert_eq!(
        read(&frame[..100]).unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );
    // The operation follows the key ID, the domain and the suite.
    frame[48 + 32] = 0xff;
    assert_eq!(read(&frame).unwrap_err().kind(), io::ErrorKind::InvalidData);
}

fn started_bytes() -> Vec<u8> {
    [
        &[4u8][..],
        ID.as_bytes(),
        &7u64.to_be_bytes(),
        &8u64.to_be_bytes(),
    ]
    .concat()
}

#[test]
fn watcher_treats_socket_loss_as_incomplete_not_terminal() {
    use super::unix::read_watch;
    assert!(matches!(
        read_watch(&mut Cursor::new([]), ID, |_| Ok(())).unwrap(),
        AttachResult::Incomplete
    ));
    let mut wire = started_bytes();
    wire.push(5); // Short stdout header followed by EOF.
    let mut events = Vec::new();
    let end = read_watch(&mut Cursor::new(wire), ID, |event| {
        events.push(event);
        Ok(())
    })
    .unwrap();
    assert!(matches!(end, AttachResult::Incomplete));
    assert!(matches!(
        events.as_slice(),
        [LiveEvent::Started {
            stdout: 7,
            stderr: 8,
            ..
        }]
    ));
}

#[test]
fn watcher_rejects_gaps_and_other_invocations_and_hides_output_in_debug() {
    use super::unix::read_watch;
    let mut gap = started_bytes();
    gap.push(6);
    gap.extend_from_slice(&9u64.to_be_bytes());
    assert_eq!(
        read_watch(&mut Cursor::new(gap), ID, |_| Ok(()))
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidData
    );
    let mut wrong_end = started_bytes();
    wrong_end.extend_from_slice(&[7, 1]);
    write_field(
        &mut wrong_end,
        metadata(&"f".repeat(32), MailboxOutcome::Exited).as_bytes(),
    )
    .unwrap();
    assert_eq!(
        read_watch(&mut Cursor::new(wrong_end), ID, |_| Ok(()))
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidData
    );
    let mut wire = started_bytes();
    wire.push(6);
    wire.extend_from_slice(&8u64.to_be_bytes());
    write_field(&mut wire, b"private output fixture").unwrap();
    wire.extend_from_slice(&[7, 0]);
    write_field(&mut wire, metadata(ID, MailboxOutcome::Exited).as_bytes()).unwrap();
    let mut received = false;
    let result = read_watch(&mut Cursor::new(wire), ID, |event| {
        assert!(!format!("{event:?}").contains("private output fixture"));
        received |= matches!(
            event,
            LiveEvent::Chunk {
                source: Source::Stderr,
                sequence: 8,
                ..
            }
        );
        Ok(())
    })
    .unwrap();
    assert!(received);
    assert!(matches!(
        result,
        AttachResult::Ended {
            complete: false,
            outcome: MailboxOutcome::Exited
        }
    ));
}

#[test]
fn watch_client_rejects_oversize_and_invalid_protocol_before_emitting_output() {
    use super::unix::read_watch;

    let mut bad_length = started_bytes();
    bad_length.push(5);
    bad_length.extend_from_slice(&7u64.to_be_bytes());
    bad_length.extend_from_slice(&u32::MAX.to_be_bytes());
    let mut non_utf8 = started_bytes();
    non_utf8.push(5);
    non_utf8.extend_from_slice(&7u64.to_be_bytes());
    write_field(&mut non_utf8, &[0xff]).unwrap();
    let mut bad_terminal = started_bytes();
    bad_terminal.extend_from_slice(&[7, 2]);
    let mut exhausted = [
        &[4u8][..],
        ID.as_bytes(),
        &u64::MAX.to_be_bytes(),
        &0u64.to_be_bytes(),
    ]
    .concat();
    exhausted.push(5);
    exhausted.extend_from_slice(&u64::MAX.to_be_bytes());
    for wire in [vec![0xff], bad_length, non_utf8, bad_terminal, exhausted] {
        let error = read_watch(&mut Cursor::new(wire), ID, |event| {
            assert!(matches!(event, LiveEvent::Started { .. }));
            Ok(())
        })
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }
}

#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
#[test]
fn observation_request_ids_and_writer_limits_are_checked() {
    use super::{read_attempt, send_chunk};
    let mut valid = Cursor::new(ID.as_bytes());
    assert_eq!(read_attempt(&mut valid).unwrap()[0], 0x00);
    for invalid in [[0xff; 32], [b'z'; 32]] {
        assert_eq!(
            read_attempt(&mut Cursor::new(invalid)).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
    let mut bytes = Vec::new();
    assert_eq!(
        send_chunk(&mut bytes, Source::Stdout, 0, &"x".repeat(65537))
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidData,
    );
    assert!(bytes.is_empty());
}

#[test]
fn attach_timeout_and_partial_handshake_report_incomplete() {
    struct ReadError(io::ErrorKind);
    impl io::Read for ReadError {
        fn read(&mut self, _output: &mut [u8]) -> io::Result<usize> {
            Err(self.0.into())
        }
    }
    use super::unix::read_watch;
    use std::io::Read as _;

    let mut truncated = Cursor::new([4, 0, 0]);
    assert!(matches!(
        read_watch(&mut truncated, ID, |_| panic!(
            "partial handshake emits no events"
        ))
        .unwrap(),
        AttachResult::Incomplete
    ));
    for loss in [
        io::ErrorKind::TimedOut,
        io::ErrorKind::ConnectionReset,
        io::ErrorKind::WouldBlock,
    ] {
        let mut interrupted = Cursor::new(started_bytes()).chain(ReadError(loss));
        assert!(matches!(
            read_watch(&mut interrupted, ID, |_| Ok(())).unwrap(),
            AttachResult::Incomplete
        ));
    }
    let mut bad_pipe = Cursor::new(started_bytes()).chain(ReadError(io::ErrorKind::BrokenPipe));
    assert_eq!(
        read_watch(&mut bad_pipe, ID, |_| Ok(()))
            .unwrap_err()
            .kind(),
        io::ErrorKind::BrokenPipe
    );
    assert!(matches!(
        read_watch(&mut Cursor::new([2]), ID, |_| panic!(
            "partial refusal is not output"
        ))
        .unwrap(),
        AttachResult::Incomplete
    ));
    let mut claimed_reply = vec![2];
    write_field(
        &mut claimed_reply,
        metadata(ID, MailboxOutcome::Replied).as_bytes(),
    )
    .unwrap();
    assert_eq!(
        read_watch(&mut Cursor::new(claimed_reply), ID, |_| Ok(()))
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidData
    );
}

#[test]
fn invalid_attachment_id_is_rejected_before_connecting() {
    let signer = signer();
    let endpoint = endpoint(Path::new(""), &signer);
    for id in [
        "../evidence".to_owned(),
        ID.to_uppercase(),
        "0".repeat(31),
        "0".repeat(33),
        format!("../{}", "0".repeat(29)),
    ] {
        assert_eq!(
            attach_local(&endpoint, &id, |_| Ok(())).unwrap_err().kind(),
            io::ErrorKind::InvalidData,
            "{id:?}"
        );
    }
    assert!(attach_local(&endpoint, ID, |_| panic!("no endpoint produced output")).is_err());
}

#[test]
fn stop_client_requires_a_complete_confirmation_or_typed_refusal() {
    use super::unix::read_stop;
    for bytes in [vec![], vec![8], vec![2]] {
        assert!(matches!(
            read_stop(&mut Cursor::new(bytes)).unwrap(),
            StopResult::Unconfirmed
        ));
    }
    let mut invalid_id = vec![8];
    write_field(&mut invalid_id, &[b'z'; 32]).unwrap();
    let mut non_utf8 = vec![8];
    write_field(&mut non_utf8, &[0xff; 32]).unwrap();
    let mut fake_refusal = vec![2];
    write_field(
        &mut fake_refusal,
        metadata(ID, MailboxOutcome::Replied).as_bytes(),
    )
    .unwrap();
    for bytes in [invalid_id, non_utf8, fake_refusal, vec![0xff]] {
        assert_eq!(
            read_stop(&mut Cursor::new(bytes)).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}

/// Answer one connection with fixed bytes, whatever the client sends.
#[cfg(unix)]
fn hostile_owner<T>(response: &[u8], client: impl FnOnce(&LocalEndpoint<'_>) -> T) -> (T, Vec<u8>) {
    use std::io::{Read, Write};
    let mut nonce = [0; 6];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut nonce).unwrap();
    let name: String = nonce.iter().map(|byte| format!("{byte:02x}")).collect();
    let dir = std::env::temp_dir().join(format!("tmw-{name}"));
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let path = dir.join("s");
    let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    let signer = signer();
    let result = std::thread::scope(|threads| {
        let server = threads.spawn(|| {
            let (mut stream, _) = listener.accept().unwrap();
            stream.write_all(response).unwrap();
            // macOS reports a client that has already closed as not connected.
            if let Err(error) = stream.shutdown(std::net::Shutdown::Write) {
                assert_eq!(error.kind(), std::io::ErrorKind::NotConnected, "{error}");
            }
            let mut sent = Vec::new();
            let _ = stream.read_to_end(&mut sent);
            sent
        });
        let result = client(&endpoint(&path, &signer));
        (result, server.join().unwrap())
    });
    std::fs::remove_file(path).unwrap();
    std::fs::remove_dir(dir).unwrap();
    result
}

#[cfg(unix)]
#[test]
fn a_hostile_owner_cannot_forge_a_call_or_streaming_result() {
    let (error, sent) = hostile_owner(&[3], |endpoint| call_local(endpoint, b"input").unwrap_err());
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    // The body is released only after the owner asks for it.
    assert!(!sent.ends_with(b"input"));

    let (error, _) = hostile_owner(&[3], |endpoint| run_local(endpoint, b"input").unwrap_err());
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);

    let stream = |response: &[u8]| {
        hostile_owner(response, |endpoint| {
            stream_call_local(endpoint, b"input", |_| Ok(()))
        })
        .0
    };
    assert_eq!(stream(&[9]).unwrap_err().kind(), io::ErrorKind::InvalidData);
    // The body is requested, and then the owner disappears.
    assert!(matches!(stream(&[1]), Ok(StreamCallResult::Incomplete)));
    let refusal = metadata(ID, MailboxOutcome::Refused(MailboxReason::QueueFull));
    let mut before_start = vec![1, 2];
    write_field(&mut before_start, refusal.as_bytes()).unwrap();
    assert!(matches!(
        stream(&before_start),
        Ok(StreamCallResult::Incomplete)
    ));
    write_field(&mut before_start, b"").unwrap();
    assert!(matches!(
        stream(&before_start),
        Ok(StreamCallResult::Ended { complete: false, result })
            if result.outcome() == MailboxOutcome::Refused(MailboxReason::QueueFull)
    ));
}

#[test]
fn live_start_and_chunk_framing_name_one_exact_invocation() {
    use super::unix::read_watch;
    let watch =
        |wire: Vec<u8>, expected: &str| read_watch(&mut Cursor::new(wire), expected, |_| Ok(()));
    assert_eq!(
        watch(started_bytes(), &"f".repeat(32)).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    let mut bad_id = started_bytes();
    bad_id[1] = b'Z';
    assert_eq!(
        watch(bad_id, ID).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    let mut unknown_event = started_bytes();
    unknown_event.push(0);
    assert_eq!(
        watch(unknown_event, ID).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    // A start frame cut inside its positions is a lost stream.
    assert!(matches!(
        watch(started_bytes()[..40].to_vec(), ID),
        Ok(AttachResult::Incomplete)
    ));
}

#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
#[test]
fn the_owner_never_writes_a_reply_beyond_the_inspected_limit() {
    let oversized = "x".repeat(MAX_BODY_LEN * 10 + 1);
    let mut bytes = Vec::new();
    for error in [
        super::send_result(
            &mut bytes,
            ID.into(),
            MailboxOutcome::Replied,
            Some(&oversized),
            None,
        )
        .unwrap_err(),
        super::send_stream_reply(&mut bytes, &oversized).unwrap_err(),
    ] {
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }
    assert!(bytes.is_empty());
}
