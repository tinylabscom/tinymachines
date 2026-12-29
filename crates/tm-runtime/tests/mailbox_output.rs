//! Correlated guest output validation before any downstream delivery.

use std::num::NonZeroU64;

use tm_contract::mailbox::{
    Body, Call, Correlation, DomainEvent, DomainResult, Envelope, Epoch, MAX_DOMAIN_EVENTS,
    Message, MessageId, PeerAddress, PeerInvocation, PeerRequest, PeerResult, Reply, Source,
    WorkloadId,
};
use tm_contract::mailbox_carrier;
use tm_runtime::mailbox::{
    GuestOutput, Observation, OutputInspector, ProtocolError, SubmissionKind,
};

const CORRELATION: Correlation = Correlation {
    workload: WorkloadId([1; 16]),
    epoch: Epoch(NonZeroU64::MIN),
    message: MessageId([2; 16]),
};

type Check = Result<(), Box<dyn std::error::Error>>;

fn frame(correlation: Correlation, message: Message) -> Vec<u8> {
    let envelope = Envelope {
        correlation,
        message,
    }
    .encode()
    .expect("test envelope is valid");
    mailbox_carrier::encode(&envelope).expect("test envelope fits the carrier")
}

fn deliver(receiver: &mut GuestOutput<'_>, message: Message) -> Result<Observation, ProtocolError> {
    let packet = frame(CORRELATION, message);
    let mut input = packet.as_slice();
    receiver.receive(&mut input).map(|event| {
        assert!(input.is_empty());
        event.expect("test sent a complete frame")
    })
}

fn begin(receiver: &mut GuestOutput<'_>) -> Check {
    assert!(matches!(
        deliver(receiver, Message::Delivered)?,
        Observation::Delivered
    ));
    assert!(matches!(
        deliver(receiver, Message::Acknowledged)?,
        Observation::Acknowledged
    ));
    Ok(())
}

#[test]
fn a_plain_program_may_propose_once_delivered_but_never_acknowledge_or_reply() -> Check {
    let policy = OutputInspector::new(&[])?;
    let delivered = |kind| -> Result<GuestOutput<'_>, Box<dyn std::error::Error>> {
        let mut receiver = GuestOutput::new(CORRELATION, kind, &policy);
        deliver(&mut receiver, Message::Delivered)?;
        Ok(receiver)
    };
    assert!(matches!(
        deliver(
            &mut delivered(SubmissionKind::Run)?,
            Message::TaskRefRequest
        )?,
        Observation::TaskRefRequest
    ));
    for refused in [
        Message::Acknowledged,
        Message::Reply(Reply(Body::from_slice(b"reply")?)),
    ] {
        assert!(matches!(
            deliver(&mut delivered(SubmissionKind::Run)?, refused),
            Err(ProtocolError::Transition)
        ));
    }
    // A call still has to acknowledge first.
    assert!(matches!(
        deliver(
            &mut delivered(SubmissionKind::Call)?,
            Message::TaskRefRequest
        ),
        Err(ProtocolError::Transition)
    ));
    Ok(())
}

#[test]
fn peer_proposals_require_the_live_acknowledged_source_and_are_not_replayed() -> Check {
    let policy = OutputInspector::new(&[])?;
    let request = Message::PeerRequest(PeerRequest {
        destination: PeerAddress {
            workload: WorkloadId([9; 16]),
            epoch: Epoch(NonZeroU64::MIN),
        },
        invocation: PeerInvocation::Call(Call(Body::from_slice(b"private peer input")?)),
    });
    let receiver = || GuestOutput::new(CORRELATION, SubmissionKind::Call, &policy);
    assert!(matches!(
        deliver(&mut receiver(), request.clone()),
        Err(ProtocolError::Transition)
    ));
    let mut forged = receiver();
    begin(&mut forged)?;
    let stale = Correlation {
        epoch: Epoch(NonZeroU64::new(2).ok_or("invalid test epoch")?),
        ..CORRELATION
    };
    let packet = frame(stale, request.clone());
    assert!(matches!(
        forged.receive(&mut packet.as_slice()),
        Err(ProtocolError::Correlation)
    ));
    let mut legitimate = receiver();
    begin(&mut legitimate)?;
    assert!(matches!(
        deliver(&mut legitimate, request.clone())?,
        Observation::PeerRequest(_)
    ));
    assert!(matches!(
        deliver(&mut legitimate, request),
        Err(ProtocolError::Transition)
    ));
    let mut reverse = receiver();
    begin(&mut reverse)?;
    assert!(matches!(
        deliver(&mut reverse, Message::PeerResult(PeerResult::Accepted)),
        Err(ProtocolError::Transition)
    ));
    Ok(())
}

#[test]
fn domain_requests_are_directional_correlated_and_bounded_per_invocation() -> Check {
    let policy = OutputInspector::new(&[])?;
    let receiver = || GuestOutput::new(CORRELATION, SubmissionKind::Call, &policy);
    let request = Message::DomainEvent(DomainEvent::new(1, b"arbitrary", b"\0\xff")?);
    assert!(matches!(
        deliver(&mut receiver(), request.clone()),
        Err(ProtocolError::Transition)
    ));
    let mut valid = receiver();
    begin(&mut valid)?;
    assert!(matches!(
        deliver(&mut valid, Message::TaskRefRequest)?,
        Observation::TaskRefRequest
    ));
    for _ in 0..MAX_DOMAIN_EVENTS {
        assert!(matches!(
            deliver(&mut valid, request.clone())?,
            Observation::DomainEvent(_)
        ));
    }
    assert!(matches!(
        deliver(&mut valid, request.clone()),
        Err(ProtocolError::Transition)
    ));
    let mut reverse = receiver();
    begin(&mut reverse)?;
    assert!(matches!(
        deliver(&mut reverse, Message::DomainResult(DomainResult::Queued)),
        Err(ProtocolError::Transition)
    ));
    let mut forged = receiver();
    begin(&mut forged)?;
    let packet = frame(
        Correlation {
            message: MessageId([3; 16]),
            ..CORRELATION
        },
        request,
    );
    assert!(matches!(
        forged.receive(&mut packet.as_slice()),
        Err(ProtocolError::Correlation)
    ));
    Ok(())
}

#[test]
fn filters_split_streams_and_reply_under_one_policy() -> Check {
    let policy = OutputInspector::new(&["fixture-secret", "other-secret"])?;
    let mut receiver = GuestOutput::new(CORRELATION, SubmissionKind::Call, &policy);
    begin(&mut receiver)?;
    let mut output = [String::new(), String::new()];
    for (index, source, parts) in [
        (0, Source::Stdout, ["seen fixture-", "secret\n"]),
        (1, Source::Stderr, ["seen other-", "secret\n"]),
    ] {
        for (sequence, part) in parts.into_iter().zip([0, 1]).map(|(p, i)| (i, p)) {
            let Observation::Output {
                text,
                source: observed,
            } = deliver(
                &mut receiver,
                Message::Output {
                    source,
                    sequence,
                    body: Body::from_slice(part.as_bytes())?,
                },
            )?
            else {
                panic!("expected inspected output");
            };
            assert_eq!(observed, source);
            if sequence == 0 {
                assert_eq!(text.as_str(), "seen ", "withhold the partial literal");
            }
            output[index].push_str(text.as_str());
        }
        match deliver(&mut receiver, Message::OutputEnd(source))? {
            Observation::Output { text, .. } => output[index].push_str(text.as_str()),
            Observation::OutputEnd(observed) => assert_eq!(observed, source),
            other => panic!("unexpected observation: {other:?}"),
        }
    }
    assert_eq!(output, ["seen [REDACTED]\n", "seen [REDACTED]\n"]);
    let Observation::Reply(text) = deliver(
        &mut receiver,
        Message::Reply(Reply(Body::from_slice(b"done fixture-secret")?)),
    )?
    else {
        panic!("expected inspected reply");
    };
    assert_eq!(text.as_str(), "done [REDACTED]");
    assert!(matches!(
        deliver(&mut receiver, Message::Exited { status: 0 })?,
        Observation::Exited {
            status: 0,
            output_complete: true
        }
    ));
    Ok(())
}

#[test]
fn withholds_unsupported_reply_and_output_but_observes_exit() -> Check {
    let policy = OutputInspector::new(&["fixture-secret"])?;
    let mut receiver = GuestOutput::new(CORRELATION, SubmissionKind::Call, &policy);
    begin(&mut receiver)?;
    assert!(matches!(
        deliver(
            &mut receiver,
            Message::Reply(Reply(Body::from_slice(b"invalid \xff")?))
        )?,
        Observation::ReplyWithheld
    ));
    assert!(matches!(
        deliver(
            &mut receiver,
            Message::Output {
                source: Source::Stdout,
                sequence: 0,
                body: Body::from_slice(b"fixture-\xff")?,
            }
        )?,
        Observation::OutputWithheld(Source::Stdout)
    ));
    assert!(matches!(
        deliver(&mut receiver, Message::OutputEnd(Source::Stdout))?,
        Observation::OutputWithheld(Source::Stdout)
    ));
    deliver(&mut receiver, Message::OutputEnd(Source::Stderr))?;
    assert!(matches!(
        deliver(&mut receiver, Message::Exited { status: 7 })?,
        Observation::Exited {
            status: 7,
            output_complete: false
        }
    ));
    Ok(())
}

#[test]
fn rejects_stale_correlation_and_cast_reply() -> Check {
    let policy = OutputInspector::new(&[])?;
    let mut receiver = GuestOutput::new(CORRELATION, SubmissionKind::Cast, &policy);
    let stale = frame(
        Correlation {
            epoch: Epoch(NonZeroU64::MIN.saturating_add(1)),
            ..CORRELATION
        },
        Message::Delivered,
    );
    assert!(matches!(
        receiver.receive(&mut stale.as_slice()),
        Err(ProtocolError::Correlation)
    ));
    assert!(matches!(
        deliver(&mut receiver, Message::Delivered),
        Err(ProtocolError::Transition)
    ));

    let mut receiver = GuestOutput::new(CORRELATION, SubmissionKind::Cast, &policy);
    begin(&mut receiver)?;
    assert!(matches!(
        deliver(
            &mut receiver,
            Message::Reply(Reply(Body::from_slice(b"not a cast result")?))
        ),
        Err(ProtocolError::Transition)
    ));
    Ok(())
}

#[test]
fn refuses_gaps_and_frames_after_exit() -> Check {
    let policy = OutputInspector::new(&[])?;
    let mut receiver = GuestOutput::new(CORRELATION, SubmissionKind::Cast, &policy);
    begin(&mut receiver)?;
    assert!(matches!(
        deliver(
            &mut receiver,
            Message::Output {
                source: Source::Stdout,
                sequence: 1,
                body: Body::from_slice(b"gap")?,
            }
        ),
        Err(ProtocolError::Sequence)
    ));
    let mut receiver = GuestOutput::new(CORRELATION, SubmissionKind::Cast, &policy);
    begin(&mut receiver)?;
    deliver(&mut receiver, Message::Exited { status: 0 })?;
    assert!(matches!(
        deliver(&mut receiver, Message::OutputEnd(Source::Stdout)),
        Err(ProtocolError::Transition)
    ));
    Ok(())
}

#[test]
fn fragments_and_coalesced_frames_keep_bounded_observation_order() -> Check {
    let policy = OutputInspector::new(&[])?;
    let mut receiver = GuestOutput::new(CORRELATION, SubmissionKind::Cast, &policy);
    let first = frame(CORRELATION, Message::Delivered);
    let second = frame(CORRELATION, Message::Exited { status: 0 });
    let (prefix, rest) = first.split_at(6);
    assert!(receiver.receive(&mut &prefix[..])?.is_none());
    let together = [rest, &second].concat();
    let mut input = together.as_slice();
    assert!(matches!(
        receiver.receive(&mut input)?,
        Some(Observation::Delivered)
    ));
    assert_eq!(input, second);
    assert!(matches!(
        receiver.receive(&mut input)?,
        Some(Observation::Exited { .. })
    ));
    assert!(input.is_empty());
    receiver.finish()?;
    Ok(())
}

#[test]
fn truncated_and_oversized_carriers_cannot_finish_an_exchange() -> Check {
    let policy = OutputInspector::new(&[])?;
    let mut receiver = GuestOutput::new(CORRELATION, SubmissionKind::Cast, &policy);
    let bytes = frame(CORRELATION, Message::Delivered);
    let (prefix, _) = bytes.split_at(bytes.len() - 1);
    assert!(receiver.receive(&mut &prefix[..])?.is_none());
    assert_eq!(receiver.finish(), Err(ProtocolError::Carrier));

    let mut receiver = GuestOutput::new(CORRELATION, SubmissionKind::Cast, &policy);
    let forged = 66_566u32.to_be_bytes();
    assert!(matches!(
        receiver.receive(&mut forged.as_slice()),
        Err(ProtocolError::Carrier)
    ));
    assert!(matches!(
        deliver(&mut receiver, Message::Delivered),
        Err(ProtocolError::Transition)
    ));
    Ok(())
}
