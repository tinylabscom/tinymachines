//! One live-only viewer, with no output retention or blocking writes on the vCPU thread.

#[cfg(test)]
#[path = "../../../tests/support/mailbox_live_output.rs"]
mod tests;

use std::io::{self, Read};
use std::os::unix::net::UnixStream;
use std::sync::{Mutex, MutexGuard};

use tm_audit::{MailboxOutcome, MailboxReason, ObservationDecision};
use tm_contract::mailbox::Source;

use super::super::{Observation, local};

#[derive(Default)]
pub(super) struct Live(Mutex<Option<Running>>);

struct Running {
    id: [u8; 16],
    attempt: String,
    positions: [u64; 2],
    viewer: Option<Viewer>,
}

struct Viewer {
    stream: UnixStream,
    mode: ViewerMode,
}

enum ViewerMode {
    Observer,
    InitiatingCall,
}

impl Viewer {
    fn start(
        mut stream: UnixStream,
        attempt: &str,
        positions: [u64; 2],
        mode: ViewerMode,
    ) -> io::Result<Self> {
        stream.set_nonblocking(true)?;
        local::send_attach_start(&mut stream, attempt, positions)?;
        Ok(Self { stream, mode })
    }
}

impl Live {
    fn state(&self) -> io::Result<MutexGuard<'_, Option<Running>>> {
        self.0
            .lock()
            .map_err(|_| io::Error::other("live mailbox state unavailable"))
    }

    pub(super) fn begin(&self, attempt: &str, initial: Option<UnixStream>) -> io::Result<()> {
        let id = local::read_attempt(&mut attempt.as_bytes())?;
        let viewer = initial
            .and_then(|stream| start_viewer(stream, attempt, [0; 2], ViewerMode::InitiatingCall));
        *self.state()? = Some(Running {
            id,
            attempt: attempt.to_owned(),
            positions: [0; 2],
            viewer,
        });
        Ok(())
    }

    pub(super) fn offer(&self, id: [u8; 16]) -> ObservationDecision {
        let Ok(mut state) = self.state() else {
            return ObservationDecision::Refused(MailboxReason::Unavailable);
        };
        let Some(running) = state.as_mut().filter(|running| running.id == id) else {
            return ObservationDecision::Refused(MailboxReason::Unavailable);
        };
        // The observe protocol is output-only. EOF or any unexpected client
        // input drops that viewer, never the invocation.
        if let Some(viewer) = &mut running.viewer
            && !matches!(viewer.stream.read(&mut [0]), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
        {
            running.viewer = None;
        }
        if running.viewer.is_some() {
            ObservationDecision::Refused(MailboxReason::QueueFull)
        } else {
            ObservationDecision::Authorized
        }
    }

    pub(super) fn attach(&self, id: [u8; 16], viewer: UnixStream) {
        let Ok(mut state) = self.state() else { return };
        // The invocation may have ended while the authorization record committed.
        if let Some(running) = state.as_mut().filter(|running| running.id == id) {
            running.viewer = start_viewer(
                viewer,
                &running.attempt,
                running.positions,
                ViewerMode::Observer,
            );
        }
    }

    pub(super) fn observe(&self, event: Observation) {
        let Ok(mut state) = self.state() else { return };
        let Some(running) = state.as_mut() else {
            return;
        };
        match event {
            Observation::Output { source, text } if !text.as_str().is_empty() => {
                let index = usize::from(source == Source::Stderr);
                let sequence = running.positions[index];
                running.positions[index] += 1;
                if let Some(viewer) = &mut running.viewer
                    && local::send_chunk(&mut viewer.stream, source, sequence, text.as_str())
                        .is_err()
                {
                    // A partial write or saturated kernel buffer closes the stream.
                    // The client reports loss rather than a successful terminal event.
                    running.viewer = None;
                }
            }
            _ => (),
        }
    }

    pub(super) fn finish(&self, result: Option<(&str, MailboxOutcome, bool, Option<&str>)>) {
        let state = match self.state() {
            Ok(mut state) => state.take(),
            Err(error) => {
                tracing::debug!(kind = ?error.kind(), "could not close live viewer");
                return;
            }
        };
        if let (
            Some(Running {
                viewer: Some(mut viewer),
                ..
            }),
            Some((id, outcome, complete, reply)),
        ) = (state, result)
            && let Err(error) = viewer.end(id, outcome, complete, reply)
        {
            tracing::debug!(kind = ?error.kind(), "live viewer did not receive the terminal event");
        }
    }
}

impl Viewer {
    fn end(
        &mut self,
        id: &str,
        outcome: MailboxOutcome,
        complete: bool,
        reply: Option<&str>,
    ) -> io::Result<()> {
        local::send_attach_end(&mut self.stream, id.to_owned(), outcome, complete)?;
        if matches!(self.mode, ViewerMode::InitiatingCall) {
            local::send_stream_reply(&mut self.stream, reply.unwrap_or_default())?;
        }
        Ok(())
    }
}

fn start_viewer(
    stream: UnixStream,
    attempt: &str,
    positions: [u64; 2],
    mode: ViewerMode,
) -> Option<Viewer> {
    match Viewer::start(stream, attempt, positions, mode) {
        Ok(viewer) => Some(viewer),
        Err(error) => {
            tracing::debug!(kind = ?error.kind(), "could not start live viewer");
            None
        }
    }
}
