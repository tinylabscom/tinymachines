use super::*;
use crate::mailbox::OutputInspector;
use std::io::Write;

const HEX: &str = "0123456789abcdef0123456789abcdef";

#[test]
fn slow_or_disconnected_viewer_never_keeps_the_single_view_slot() -> io::Result<()> {
    let live = Live::default();
    let id = local::read_attempt(&mut HEX.as_bytes())?;
    assert_eq!(
        live.offer(id),
        ObservationDecision::Refused(MailboxReason::Unavailable)
    );
    live.begin(HEX, None)?;
    let (closed, peer) = UnixStream::pair()?;
    drop(peer);
    live.attach(id, closed);
    assert_eq!(
        live.offer(id),
        ObservationDecision::Authorized,
        "a failed start must not reserve the slot"
    );
    let (viewer, silent) = UnixStream::pair()?;
    assert_eq!(live.offer(id), ObservationDecision::Authorized);
    live.attach(id, viewer);
    assert_eq!(
        live.offer(id),
        ObservationDecision::Refused(MailboxReason::QueueFull)
    );
    assert_eq!(
        live.offer([0; 16]),
        ObservationDecision::Refused(MailboxReason::Unavailable)
    );
    let policy = OutputInspector::new(&[]).unwrap();
    let chunk = [b'x'; 4096];
    // The peer deliberately never reads. A blocking vCPU write would hang;
    // a bounded writer releases the viewer instead of buffering unboundedly.
    for _ in 0..2048 {
        live.observe(Observation::Output {
            source: Source::Stdout,
            text: policy.inspect_text(&chunk).unwrap(),
        });
        if live.offer(id) == ObservationDecision::Authorized {
            break;
        }
    }
    assert_eq!(live.offer(id), ObservationDecision::Authorized);
    drop(silent);
    let (replacement, mut reader) = UnixStream::pair()?;
    live.attach(id, replacement);
    let mut start = [0; 49];
    reader.read_exact(&mut start)?;
    assert_eq!(start[0], 4);
    assert!(u64::from_be_bytes(start[33..41].try_into().unwrap()) > 0);
    // The channel has no input semantics. An unexpected write only detaches it.
    reader.write_all(b"not guest input")?;
    assert_eq!(live.offer(id), ObservationDecision::Authorized);
    live.finish(None);
    assert_eq!(
        live.offer(id),
        ObservationDecision::Refused(MailboxReason::Unavailable)
    );
    Ok(())
}

#[test]
fn terminal_state_clears_closed_viewer_without_rebinding_it_to_a_later_invocation() -> io::Result<()>
{
    let live = Live::default();
    let id = local::read_attempt(&mut HEX.as_bytes())?;
    assert!(live.begin("invalid ID", None).is_err());
    live.begin(HEX, None)?;
    let (viewer, peer) = UnixStream::pair()?;
    live.attach(id, viewer);
    drop(peer);
    // A disconnected peer cannot prevent closing the live state or starting another job.
    live.finish(Some((HEX, MailboxOutcome::Exited, true, None)));
    let (late_viewer, mut late_peer) = UnixStream::pair()?;
    live.attach(id, late_viewer);
    assert_eq!(
        late_peer.read(&mut [0; 1])?,
        0,
        "closed invocation cannot accept a viewer"
    );
    live.begin("00000000000000000000000000000000", None)?;
    assert_eq!(
        live.offer(id),
        ObservationDecision::Refused(MailboxReason::Unavailable)
    );
    live.finish(None);
    live.observe(Observation::OutputEnd(Source::Stdout));
    Ok(())
}

#[test]
fn poisoned_viewer_state_refuses_new_access_without_panicking_the_dispatcher() -> io::Result<()> {
    let live = Live::default();
    let interrupted = std::panic::catch_unwind(|| {
        let _guard = live.0.lock().expect("fixture state");
        panic!("simulate interrupted viewer state update");
    });
    assert!(interrupted.is_err());
    assert_eq!(
        live.offer([0; 16]),
        ObservationDecision::Refused(MailboxReason::Unavailable)
    );
    assert!(live.begin(HEX, None).is_err());
    let (viewer, mut peer) = UnixStream::pair()?;
    live.attach([0; 16], viewer);
    assert_eq!(
        peer.read(&mut [0])?,
        0,
        "no output is exposed from unavailable state"
    );
    live.observe(Observation::OutputEnd(Source::Stdout));
    live.finish(None);
    Ok(())
}
