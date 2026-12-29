//! Print authorized launch evidence without opening the evidence writer.

use std::fmt::Write as _;
use std::path::PathBuf;

use serde_json::json;
#[cfg(unix)]
use tm_client::valid_attempt_id;
use tm_client::{AttemptEvidence, Client, RunMessages, read_bounded};

use crate::{error::Error, local, output::Output};

#[derive(clap::Args)]
pub(super) struct Args {
    /// A machine's name or run ID, or the attempt ID a call printed.
    attempt_id: String,
    /// Private evidence root (defaults to the installed local evidence store).
    #[arg(long, requires = "trust")]
    evidence_root: Option<PathBuf>,
    /// Independently provisioned evidence verification key, as raw ML-DSA-87 bytes.
    #[arg(long, requires = "evidence_root")]
    trust: Option<PathBuf>,
}

impl Args {
    pub(super) fn run(self, output: Output) -> Result<(), Error> {
        let id = self.attempt_id;
        // Anything but an attempt ID is a machine's name.
        #[cfg(unix)]
        let id = if valid_attempt_id(&id) {
            id
        } else {
            let runs = local::runs_root()?;
            Client::local().open_run(&runs, &id)?.run_id().to_owned()
        };
        let (root, key) = if let (Some(root), Some(key)) = (self.evidence_root, self.trust) {
            (root, key)
        } else {
            let state = local::local_root(local::LocalTree::State)?;
            (state.join("evidence"), state.join("keys/evidence.public"))
        };
        let trust = read_bounded(&key, tm_client::MAX_KEY_BYTES)
            .map_err(|_| "evidence verification key unavailable")?;
        let client = Client::local();
        let evidence = client.inspect_attempt(&root, &id, &trust)?;
        // Messages to a run are attempts of their own, found by what they signed.
        let sent = client.run_messages(&root, &id, &trust)?;
        match evidence {
            AttemptEvidence::Incomplete => output.summary(
                format_args!(
                    "attempt {id}: incomplete evidence; no verified terminal outcome\n\
                     It may still be running; do not submit its work again.{}",
                    listing(&sent)
                ),
                || {
                    json!({"attempt_id": id, "status": "incomplete", "outcome": null,
                        "messages": sent.messages, "unverified_attempts": sent.unverified})
                },
            ),
            AttemptEvidence::Closed(receipt) => {
                let outcome = receipt.outcome();
                let diagnosis = receipt.diagnosis();
                match output {
                    Output::Text => {
                        let text = receipt
                            .readable_records()
                            .collect::<Result<Vec<_>, _>>()?
                            .join("\n");
                        let why = diagnosis.map_or_else(String::new, |why| {
                            let ran = if why.guest_may_have_run { "yes" } else { "no" };
                            let next = why
                                .next
                                .map_or_else(String::new, |next| format!("\nnext: {next}"));
                            format!(
                                "\nfailed at: {:?}\nguest work may have run: {ran}{next}",
                                why.stage
                            )
                        });
                        Output::write_text(format_args!(
                            "attempt {id}: {outcome:?}{why}\n\n{text}{}",
                            listing(&sent)
                        ))
                    }
                    Output::Json => {
                        let records = receipt
                            .structured_records()
                            .collect::<Result<Vec<_>, _>>()?;
                        Output::write_json(
                            &json!({"attempt_id": id, "status": "closed", "outcome": outcome,
                                "diagnosis": diagnosis, "records": records,
                                "messages": sent.messages, "unverified_attempts": sent.unverified}),
                        )
                    }
                }
            }
        }
    }
}

/// The run's messages, oldest first: when, who, what, and how each ended.
fn listing(sent: &RunMessages) -> String {
    let mut text = String::new();
    if !sent.messages.is_empty() {
        text.push_str("\n\nmessages:");
    }
    for message in &sent.messages {
        let time = message
            .unix_seconds
            .map_or_else(|| "-".to_owned(), |time| time.to_string());
        let outcome = message.outcome.map_or_else(
            || "in progress".to_owned(),
            |outcome| format!("{outcome:?}"),
        );
        let _ = write!(
            text,
            "\n{time}  {}  {}  {outcome}  {}",
            message.sender.as_deref().unwrap_or("unverified"),
            message.command,
            message.attempt_id
        );
    }
    if sent.unverified > 0 {
        let _ = write!(
            text,
            "\n{} attempts in the store did not verify and are not listed, \
             as messages recorded by an earlier version do not",
            sent.unverified
        );
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use tm_client::RunMessage;

    #[test]
    fn the_listing_says_what_is_unfinished_unsigned_and_unreadable() {
        let sent = RunMessages {
            messages: vec![RunMessage {
                attempt_id: "a".repeat(32),
                unix_seconds: None,
                sender: None,
                command: "call",
                outcome: None,
            }],
            unverified: 2,
        };
        assert_eq!(
            listing(&sent),
            format!(
                "\n\nmessages:\n-  unverified  call  in progress  {}\n\
                 2 attempts in the store did not verify and are not listed, \
                 as messages recorded by an earlier version do not",
                "a".repeat(32)
            )
        );
        let none = RunMessages {
            messages: Vec::new(),
            unverified: 0,
        };
        assert_eq!(listing(&none), "");
    }
}
