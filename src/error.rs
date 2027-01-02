//! Error type for the executable command boundary.

use std::fmt;
use std::io::{self, IsTerminal};
use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use tm_client::{ColdRunError, FirecrackerSandbox, ReadinessRefusal, VerifyLaunchError};

use crate::output::Held;
use crate::output::style::{Palette, Status};

pub(crate) type Error = Box<dyn std::error::Error>;

/// A failure whose `--json` report also carries what the command already knew.
/// Text mode has said it by then, and reports the error alone.
#[derive(Debug)]
pub(crate) struct WithFields {
    pub(crate) error: Error,
    pub(crate) fields: Value,
    /// A failed run's output, too large to be a field.
    pub(crate) held: Option<Held>,
}

impl WithFields {
    /// A program's own exit is not a failure to report, so it passes unwrapped.
    pub(crate) fn wrap(error: Error, fields: Value) -> Error {
        if error.is::<ProgramExit>() {
            return error;
        }
        Box::new(Self {
            error,
            fields,
            held: None,
        })
    }
}

impl fmt::Display for WithFields {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.error.fmt(f)
    }
}

impl std::error::Error for WithFields {}

/// A transient Call failed, but its VM stop was independently confirmed.
#[derive(Debug)]
pub(crate) struct MailboxRunFailure {
    message: String,
    attempt: String,
    receipt: PathBuf,
}

impl MailboxRunFailure {
    pub(crate) fn new(message: String, attempt: String, evidence: &Path) -> Self {
        let receipt = evidence.join(&attempt).join("audit/execution.receipt");
        Self {
            message,
            attempt,
            receipt,
        }
    }

    pub(crate) fn json(&self) -> Value {
        json!({
            "status": "error", "reason": "mailbox_call_incomplete",
            "error": self.message, "vm_stop": "confirmed", "attempt_id": self.attempt,
            "execution_receipt": self.receipt.display().to_string(),
        })
    }
}

impl fmt::Display for MailboxRunFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}\nattempt: {}\nVM stopped; execution receipt: {}",
            self.message,
            self.attempt,
            self.receipt.display()
        )
    }
}

impl std::error::Error for MailboxRunFailure {}

/// Preserve the execution evidence location without exposing native handles.
#[derive(Debug)]
pub(crate) struct RunFailure {
    error: ColdRunError,
    receipt: Option<PathBuf>,
    /// Why this command ended the run, when it did.
    cut: Option<String>,
}

impl RunFailure {
    /// Ending a program that is still running can leave a teardown that is not
    /// a clean stop. Report why it was ended ahead of that.
    pub(crate) fn after(mut self, cut: Option<String>) -> Self {
        self.cut = cut;
        self
    }

    pub(crate) fn new(error: ColdRunError, evidence: &Path) -> Self {
        let receipt = match &error {
            ColdRunError::Verification(VerifyLaunchError::Refused { attempt_id, .. })
            | ColdRunError::Attempt {
                attempt_id,
                receipt: Some(_),
                ..
            } => Some(evidence.join(attempt_id).join("audit/execution.receipt")),
            _ => None,
        };
        Self {
            error,
            receipt,
            cut: None,
        }
    }

    pub(crate) fn receipt_path(&self) -> Option<&Path> {
        self.receipt.as_deref()
    }

    pub(crate) fn json(&self) -> Value {
        let message = self.to_string();
        let receipt = self.receipt_path().map(|path| path.display().to_string());
        match &self.error {
            ColdRunError::UnsupportedLocalTransport => json!({"status": "error", "error": message,
                "reason": "unsupported_local_transport", "execution_receipt": null}),
            ColdRunError::Verification(VerifyLaunchError::Refused {
                attempt_id, reason, ..
            }) => json!({"status": "refused", "error": message, "attempt_id": attempt_id,
                    "reason": reason, "execution_receipt": receipt}),
            ColdRunError::Attempt {
                attempt_id, reason, ..
            } => json!({"status": "error", "error": message, "attempt_id": attempt_id,
                    "reason": reason, "execution_receipt": receipt}),
            ColdRunError::Verification(VerifyLaunchError::EvidenceUnavailable { attempt_id }) => {
                json!({"status": "error", "error": message, "attempt_id": attempt_id,
                    "reason": "evidence_unavailable", "execution_receipt": null})
            }
        }
    }
}

impl fmt::Display for RunFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(cut) = &self.cut {
            write!(f, "{cut}; then ")?;
        }
        self.error.fmt(f)
    }
}

impl std::error::Error for RunFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

#[derive(Debug)]
pub(crate) struct DoctorRefused(pub(crate) ReadinessRefusal, pub(crate) FirecrackerSandbox);

impl DoctorRefused {
    pub(crate) fn json(&self) -> Value {
        let mut report = json!({
            "status": "refused", "reason": self.0.code(), "message": self.0.advice(),
        });
        if matches!(self.0, ReadinessRefusal::FirecrackerUnavailable(_)) {
            report["firecracker_sandbox"] = self.1.as_str().into();
        }
        report
    }
}

impl fmt::Display for DoctorRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use ReadinessRefusal::{
            EntitlementUnchecked, FirecrackerUnavailable, HvfUnavailable, MissingEntitlement,
            UnsupportedBackend, UnsupportedHost,
        };
        let palette = Palette::terminal(io::stderr().is_terminal());
        let pass = palette.label(Status::Pass);
        let info = palette.label(Status::Info);
        let fail = palette.label(Status::Fail);
        let skip = palette.label(Status::Skip);
        let advice = self.0.advice();
        let (checks, passed, skipped) = match &self.0 {
            UnsupportedBackend | UnsupportedHost => {
                (format!("{fail}  Backend       {advice}"), 0, 0)
            }
            FirecrackerUnavailable(_) => (
                format!(
                    "{info}  Backend       Firecracker on Linux\n{fail}  Host probe    {advice}"
                ),
                0,
                0,
            ),
            MissingEntitlement | EntitlementUnchecked => (
                format!(
                    "{pass}  Backend       HVF on Apple Silicon macOS\n\
                     {fail}  Entitlement   {advice}\n\
                     {skip}  Hypervisor    Readiness prerequisite failed"
                ),
                1,
                1,
            ),
            HvfUnavailable => (
                format!(
                    "{pass}  Backend       HVF on Apple Silicon macOS\n\
                     {pass}  Entitlement   com.apple.security.hypervisor\n\
                     {fail}  Hypervisor    {advice}"
                ),
                2,
                0,
            ),
        };
        write!(
            f,
            "tinymachine {}\n{checks}\n\n{passed} passed, {skipped} skipped, 1 failed ({})",
            env!("CARGO_PKG_VERSION"),
            self.0.code()
        )
    }
}

impl std::error::Error for DoctorRefused {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_readiness_refusal_accounts_for_its_checks() {
        use ReadinessRefusal::*;
        for (reason, counts, failed) in [
            (UnsupportedBackend, "0 passed, 0 skipped", "Backend "),
            (UnsupportedHost, "0 passed, 0 skipped", "Backend "),
            (
                FirecrackerUnavailable("probe failed".into()),
                "0 passed, 0 skipped",
                "Host probe ",
            ),
            (MissingEntitlement, "1 passed, 1 skipped", "Entitlement "),
            (EntitlementUnchecked, "1 passed, 1 skipped", "Entitlement "),
            (HvfUnavailable, "2 passed, 0 skipped", "Hypervisor "),
        ] {
            let text = DoctorRefused(reason.clone(), FirecrackerSandbox::Namespaces).to_string();
            let end = format!("\n\n{counts}, 1 failed ({})", reason.code());
            assert!(text.ends_with(&end), "{text}");
            let checks: Vec<_> = text.lines().skip(1).take(3).collect();
            let fail = checks.iter().find(|line| line.contains("FAIL"));
            assert!(
                fail.is_some_and(|line| line.contains(failed) && line.ends_with(reason.advice())),
                "{text}"
            );
            for (word, count) in [("PASS", 0), ("SKIP", 1)] {
                let claimed = counts
                    .split(", ")
                    .nth(count)
                    .and_then(|c| c.split(' ').next());
                let shown = checks.iter().filter(|line| line.contains(word)).count();
                assert_eq!(claimed, Some(shown.to_string().as_str()), "{text}");
            }
        }
    }

    #[test]
    fn failures_without_a_receipt_never_name_one() {
        let evidence = Path::new("/evidence");
        let unsupported =
            RunFailure::new(ColdRunError::UnsupportedLocalTransport, Path::new("unused"));
        assert_eq!(unsupported.json()["reason"], "unsupported_local_transport");
        let unavailable = RunFailure::new(
            ColdRunError::Verification(VerifyLaunchError::EvidenceUnavailable {
                attempt_id: Some("attempt".into()),
            }),
            evidence,
        );
        assert_eq!(unavailable.json()["reason"], "evidence_unavailable");
        assert_eq!(unavailable.json()["attempt_id"], "attempt");
        for failure in [unsupported, unavailable] {
            assert!(failure.receipt_path().is_none());
            assert!(failure.json()["execution_receipt"].is_null());
            assert!(std::error::Error::source(&failure).is_some());
        }
    }

    #[test]
    fn a_run_this_command_ended_says_why_before_how_it_stopped() {
        let failure =
            super::RunFailure::new(ColdRunError::UnsupportedLocalTransport, Path::new("unused"));
        let stop = failure.to_string();
        let failure = failure.after(Some("output passed the cap".into()));
        let both = format!("output passed the cap; then {stop}");
        assert_eq!(failure.to_string(), both);
        assert_eq!(failure.json()["error"], both);
    }

    #[test]
    fn a_signalled_program_reads_as_a_shell_reports_it() {
        assert_eq!(
            super::ProgramExit::from_status(-9).to_string(),
            "the machine's program exited with status 137"
        );
    }
}

/// The machine's program ran and ended with this exit status, or its reader
/// went away, or the command has already written its own failure report.
/// Nothing more is reported.
#[derive(Debug)]
pub(crate) struct ProgramExit(pub(crate) u8);

impl ProgramExit {
    /// The shell's convention: a signal `n` reads as `128 + n`.
    pub(crate) fn from_status(status: i32) -> Self {
        let code = if status < 0 { 128 - status } else { status };
        Self(u8::try_from(code).unwrap_or(u8::MAX))
    }
}

impl fmt::Display for ProgramExit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the machine's program exited with status {}", self.0)
    }
}

impl std::error::Error for ProgramExit {}
