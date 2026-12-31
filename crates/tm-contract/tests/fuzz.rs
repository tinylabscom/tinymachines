//! Mutated frames and messages must never panic or grow past their bounds.

#[path = "../../../tests/support/fuzz.rs"]
mod mutate;

use mutate::fuzz;
use tm_contract::{builder_job, frame, mailbox, mailbox_carrier};

#[test]
fn mutated_frames_never_panic_or_expand_past_the_limit() {
    let message = b"a message that compresses compresses compresses";
    let seed = frame::encode(message).expect("frame");
    fuzz(&seed, |bytes| {
        if let Ok(decoded) = frame::decode(bytes) {
            assert!(decoded.len() <= frame::MAX_MESSAGE_LEN);
        }
    });
}

#[test]
fn mutated_carrier_streams_never_panic() {
    let one = mailbox_carrier::encode(b"hello mailbox").expect("carrier");
    let seed = [one.clone(), one].concat();
    fuzz(&seed, |mut bytes| {
        let _ = mailbox_carrier::read_frame(&mut &*bytes);
        // The same bytes fed in two pieces reach the incremental decoder.
        let mut decoder = mailbox_carrier::Decoder::new();
        let (mut first, second) = bytes.split_at(bytes.len() / 2);
        for part in [&mut first, &mut &*second] {
            // Bounded, so a decoder that stops consuming fails the tests and cannot hang them.
            for _ in 0..=part.len() {
                if !matches!(decoder.push(part), Ok(Some(_))) {
                    break;
                }
            }
        }
        let _ = decoder.finish();
        let _ = mailbox::Envelope::decode(std::mem::take(&mut bytes));
    });
}

#[test]
fn mutated_builder_frames_never_panic() {
    let mut seed = vec![0; builder_job::REQUEST_LEN.max(builder_job::RESULT_LEN)];
    seed[..8].copy_from_slice(b"TMBUILD\x01");
    fuzz(&seed, |bytes| {
        if let Some(request) = bytes.first_chunk() {
            let _ = builder_job::PinnedSourceJob::decode(request);
        }
        if let Some(result) = bytes.first_chunk() {
            let _ = builder_job::ArtifactHeader::decode(result, [0; 16]);
        }
    });
}
