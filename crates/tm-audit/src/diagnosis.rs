//! What a failed attempt's own records establish, and nothing more.

use serde::Serialize;

use crate::{Event, MailboxEvent, MailboxOutcome, MailboxReason, Outcome, Reason};

/// Where an attempt stopped short.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    /// Verification or policy, before any VM.
    Admission,
    /// Native start, before the guest was ready.
    Boot,
    /// A ready VM or its teardown.
    Run,
    /// An invocation refused before durable acceptance.
    Submission,
    /// An accepted invocation that never crossed the dispatch fence.
    Queue,
    /// A dispatched invocation.
    Execution,
    /// A refused observe, stop or cancel request.
    Control,
}

/// A failed attempt, explained from its verified events.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct Diagnosis {
    /// Where it failed.
    pub stage: Stage,
    /// False only when the records show the work never reached a guest.
    pub guest_may_have_run: bool,
    /// A safe next action, when one is known.
    pub next: Option<&'static str>,
}

/// Explain `outcome`, or return `None` when the attempt did what was asked.
pub(crate) fn diagnose(outcome: Outcome, events: &[Event]) -> Option<Diagnosis> {
    use Stage::{Admission, Boot, Control, Execution, Queue, Run, Submission};
    let launch = if events.contains(&Event::Ready) {
        Run
    } else {
        Boot
    };
    let fenced = events.contains(&Event::Mailbox(MailboxEvent::DispatchFenced));
    let (stage, guest_may_have_run, next) = match outcome {
        Outcome::Refused(reason) => (Admission, false, admission_advice(reason)),
        Outcome::Failed(_) => (
            launch,
            events
                .iter()
                .any(|event| matches!(event, Event::Started(_))),
            None,
        ),
        Outcome::Unknown(_) => (
            launch,
            true,
            Some("check that the VM process has ended before relying on its teardown"),
        ),
        Outcome::Mailbox(MailboxOutcome::Refused(reason)) => {
            (Submission, false, mailbox_advice(reason))
        }
        Outcome::Mailbox(MailboxOutcome::Failed(_)) if !fenced => (Queue, false, None),
        Outcome::Mailbox(MailboxOutcome::Failed(_) | MailboxOutcome::Unknown(_)) => (
            Execution,
            true,
            Some("check the workload's effects before submitting this work again"),
        ),
        Outcome::MailboxObservation(crate::ObservationDecision::Refused(reason))
        | Outcome::MailboxStop(crate::MailboxControlDecision::Refused(reason))
        | Outcome::MailboxCancel(crate::MailboxControlDecision::Refused(reason)) => {
            (Control, false, mailbox_advice(reason))
        }
        Outcome::ConfirmedStop
        | Outcome::Mailbox(
            MailboxOutcome::Replied | MailboxOutcome::Exited | MailboxOutcome::Cancelled,
        )
        | Outcome::MailboxObservation(_)
        | Outcome::MailboxStop(_)
        | Outcome::MailboxCancel(_) => return None,
    };
    Some(Diagnosis {
        stage,
        guest_may_have_run,
        next,
    })
}

fn admission_advice(reason: Reason) -> Option<&'static str> {
    Some(match reason {
        Reason::ApplicationDigestMismatch => {
            "compare the owner's expected application pin with the archive"
        }
        Reason::BootBundleDigestMismatch => {
            "compare the application's base pin with the boot bundle"
        }
        Reason::ApplicationTrustUnavailable
        | Reason::ApplicationUnverified
        | Reason::BootTrustUnavailable
        | Reason::BootBundleUnverified => {
            "check the publisher trust snapshot, its validity period and revocations"
        }
        Reason::BootBundleIncompatible => {
            "build the machine again for this host, with this version of TinyMachines"
        }
        Reason::TrustRolledBack => {
            "install a trust snapshot at least as new as the one this host accepted"
        }
        Reason::TrustKeyChanged => {
            "raise the generation of the snapshot with the new key, or keep it in its own file"
        }
        Reason::ClockBehind => {
            "correct the host clock; if it is right and was once ahead, run `tinymachine trust reset-clock`"
        }
        Reason::ResourceCeiling => "raise the owner ceiling or lower the machine's request",
        Reason::SlotUnavailable => "stop the run holding the launch slot, or wait for it",
        Reason::NoWarmVm => {
            "start `tinymachine machine warm` for this machine and wait until it is ready, or drop --require-warm"
        }
        Reason::UnsupportedHost => "run on a supported host; `tinymachine doctor` reports why",
        _ => return None,
    })
}

fn mailbox_advice(reason: MailboxReason) -> Option<&'static str> {
    Some(match reason {
        MailboxReason::WrongCaller => "use a key enrolled for this operation",
        MailboxReason::Expired => "send the message again",
        MailboxReason::QueueFull => "submit again after an outstanding invocation finishes",
        MailboxReason::Oversized | MailboxReason::InvalidProtocol => "correct the input",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dispatch_decides_whether_guest_work_may_have_run() {
        let failed = Outcome::Mailbox(MailboxOutcome::Failed(MailboxReason::GuestFailed));
        let queued = diagnose(failed, &[]).expect("failure");
        assert_eq!(
            (queued.stage, queued.guest_may_have_run),
            (Stage::Queue, false)
        );
        let fenced = [Event::Mailbox(MailboxEvent::DispatchFenced)];
        let ran = diagnose(failed, &fenced).expect("failure");
        assert_eq!(
            (ran.stage, ran.guest_may_have_run),
            (Stage::Execution, true)
        );
        let unknown = Outcome::Mailbox(MailboxOutcome::Unknown(MailboxReason::Interrupted));
        assert!(
            diagnose(unknown, &fenced)
                .expect("unknown")
                .guest_may_have_run
        );
        assert_eq!(diagnose(Outcome::ConfirmedStop, &[]), None);
        // A new publisher name in the same file is still refused.
        let key = diagnose(Outcome::Refused(Reason::TrustKeyChanged), &[]).expect("refusal");
        assert!(key.next.is_some_and(|next| !next.contains("name")));
        let pin = Outcome::Refused(Reason::ApplicationDigestMismatch);
        let refused = diagnose(pin, &[]).expect("refusal");
        assert!(!refused.guest_may_have_run && refused.next.is_some());
    }

    #[test]
    fn each_failure_names_its_stage_and_only_known_advice() {
        use crate::{Backend, Machine, MailboxControlDecision};
        let machine = Machine {
            snapshot: None,
            vcpus: 1,
            memory_mib: 128,
            backend: Backend::MacosArm64Hvf,
            guest_checks_disks: false,
        };
        let started = [Event::Started(machine)];
        let ready = [Event::Started(machine), Event::Ready];
        let failed = Outcome::Failed(Reason::StopFailed);
        let boot = diagnose(failed, &started).expect("failed");
        assert_eq!((boot.stage, boot.guest_may_have_run), (Stage::Boot, true));
        assert_eq!(diagnose(failed, &ready).expect("failed").stage, Stage::Run);
        let unknown = diagnose(Outcome::Unknown(Reason::StartUnconfirmed), &[]).expect("unknown");
        assert!(unknown.guest_may_have_run && unknown.next.is_some());
        for (reason, advised) in [
            (Reason::BootBundleDigestMismatch, true),
            (Reason::BootBundleUnverified, true),
            (Reason::TrustRolledBack, true),
            (Reason::TrustKeyChanged, true),
            (Reason::ClockBehind, true),
            (Reason::ResourceCeiling, true),
            (Reason::SlotUnavailable, true),
            (Reason::NoWarmVm, true),
            (Reason::UnsupportedHost, true),
            (Reason::ClockUnavailable, false),
        ] {
            let refused = diagnose(Outcome::Refused(reason), &[]).expect("refused");
            assert_eq!(refused.next.is_some(), advised, "{reason:?}");
        }
        for (reason, advised) in [
            (MailboxReason::WrongCaller, true),
            (MailboxReason::QueueFull, true),
            (MailboxReason::Oversized, true),
            (MailboxReason::Unavailable, false),
        ] {
            let denied = MailboxControlDecision::Refused(reason);
            for (outcome, stage) in [
                (
                    Outcome::Mailbox(MailboxOutcome::Refused(reason)),
                    Stage::Submission,
                ),
                (Outcome::MailboxStop(denied), Stage::Control),
            ] {
                let why = diagnose(outcome, &[]).expect("refused");
                assert_eq!((why.stage, why.next.is_some()), (stage, advised));
                assert!(!why.guest_may_have_run);
            }
        }
    }
}
