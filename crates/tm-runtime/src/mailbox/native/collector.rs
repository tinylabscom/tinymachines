//! One operator-owned, nonblocking Unix datagram route for the primary workload.

use std::io;
use std::os::unix::net::UnixDatagram;
use std::path::Path;

use tm_audit::{Error, MailboxEvent};
use tm_contract::mailbox::{DomainEvent, DomainResult, TASK_REF_LEN};

use super::super::FencedSubmission;

pub(super) const ROUTE: u8 = 1;

pub(crate) struct Collector(UnixDatagram);

impl Collector {
    pub(crate) fn connect(path: &Path) -> io::Result<Self> {
        if !path.is_absolute() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let socket = UnixDatagram::unbound()?;
        socket.set_nonblocking(true)?;
        socket.connect(path)?;
        Ok(Self(socket))
    }

    fn send(&self, frame: &[u8]) -> DomainResult {
        match self.0.send(frame) {
            Ok(sent) if sent == frame.len() => DomainResult::Queued,
            _ => DomainResult::Unavailable,
        }
    }

    pub(super) fn export(
        collector: Option<&Self>,
        attempt: &mut FencedSubmission,
        task: &[u8; TASK_REF_LEN],
        event: DomainEvent,
    ) -> Result<DomainResult, Error> {
        let Some(collector) = collector.filter(|_| event.route() == ROUTE) else {
            attempt.record(MailboxEvent::DomainExportDenied)?;
            return Ok(DomainResult::Denied);
        };
        let frame = event.collector_frame(task);
        attempt.record(MailboxEvent::DomainExportFenced)?;
        let result = collector.send(&frame);
        let event = if result == DomainResult::Queued {
            MailboxEvent::DomainExportQueued
        } else {
            MailboxEvent::DomainExportUnavailable
        };
        attempt.record(event)?;
        Ok(result)
    }
}

#[cfg(test)]
#[path = "../../../tests/support/mailbox_collector.rs"]
mod tests;
