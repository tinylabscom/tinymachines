//! Per-attempt durable audit and offline-verifiable execution receipts.

mod chunk;
mod diagnosis;
mod error;
mod event;
mod journal;
mod mailbox;
mod merkle;
mod operations;
mod receipt;
mod wire;
mod zlib;

pub use chunk::{Chunk, Direction};
pub use diagnosis::{Diagnosis, Stage};
pub use error::Error;
pub use event::{
    Backend, Event, Machine, MailboxControlDecision, ObservationDecision, Outcome, Reason, Scope,
};
pub use journal::{
    AuditJournal, MailboxPhase, OpenMailbox, Recovery, certify_attempt, inspect_journal,
    inspect_open_mailbox, remove_reserved_log, reserve_log,
};
pub use mailbox::{
    Actor, InvocationKind, MailboxEvent, MailboxOutcome, MailboxOutput, MailboxReason,
    MailboxRequest, Sender, SignedBy,
};
pub use operations::{
    Operation, OperationLog, Operations, order_key_creation, order_operation, read_operations,
    record_operation, record_senders, recorded_senders,
};
pub use receipt::{
    ExecutionReceipt, StreamTotal, VerifiedCheckpoint, VerifiedReceipt, verify_checkpoint,
    verify_receipt, verify_receipt_from,
};

/// Check attempt-ID syntax: exactly 32 lower-case hexadecimal ASCII bytes.
///
/// A valid ID does not authorize access or establish that an attempt exists.
#[must_use]
pub fn valid_attempt_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Commit one typed audit observation at its owning boundary.
///
/// Returns the writer's result. A caller must check it before granting an
/// effect or reporting success; this macro does not emit diagnostic traces.
#[macro_export]
macro_rules! audit {
    ($journal:expr, $event:expr, $scope:expr $(,)?) => {
        $journal.append($event, $scope)
    };
}

/// A builder for directories only their owner can use. Windows inherits that
/// from the access list of the parent, normally the user's profile.
#[must_use]
pub fn private_dir_builder() -> std::fs::DirBuilder {
    let builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    let builder = {
        let mut builder = builder;
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder
    };
    builder
}

/// Keep what `file` holds ahead of anything written after this returns, without
/// waiting for the drive to store it. It is not durability: a later `sync_all`
/// or [`sync_directory`] is, and nothing may be acted on before one.
///
/// macOS has a cheaper barrier for this. Elsewhere, and on a filesystem that
/// refuses the barrier, it is a full `sync_all`.
///
/// # Errors
/// Reports a file that could not be synced.
#[cfg_attr(target_os = "macos", allow(unsafe_code))]
pub fn sync_ordered(file: &std::fs::File) -> std::io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        use std::os::fd::AsRawFd;
        // SAFETY: the descriptor stays open for the call, which takes no pointer.
        if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_BARRIERFSYNC) } != -1 {
            return Ok(());
        }
    }
    file.sync_all()
}

/// [`sync_ordered`] for the entries of `dir`.
///
/// # Errors
/// Reports a directory that could not be synced.
pub fn order_directory(dir: &std::path::Path) -> std::io::Result<()> {
    #[cfg(unix)]
    sync_ordered(&std::fs::File::open(dir)?)?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

/// Make the entries of `dir` durable. Windows cannot open a directory this way
/// and journals its metadata itself.
///
/// # Errors
/// Reports a directory that could not be synced.
pub fn sync_directory(dir: &std::path::Path) -> std::io::Result<()> {
    #[cfg(unix)]
    std::fs::File::open(dir)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

#[cfg(all(test, unix))]
#[test]
fn ordering_syncs_files_and_directories_and_reports_what_cannot_be_synced() {
    let dir = std::env::temp_dir();
    order_directory(&dir).expect("a directory takes the barrier");
    assert!(order_directory(&dir.join("tm-audit-missing")).is_err());
    // A device refuses both the barrier and a full sync.
    let device = std::fs::File::open("/dev/null").expect("device");
    assert_eq!(sync_ordered(&device).is_err(), device.sync_all().is_err());
}

#[cfg(test)]
#[path = "../../../tests/support/fuzz.rs"]
mod fuzz_support;
