//! Offline verification of a complete execution receipt.

use std::io::{self, Write};
use std::path::{Path, PathBuf};

use clap::Subcommand;
use serde_json::json;
use tm_client::{Client, PUBLIC_KEY_LEN, open_regular, read_bounded, read_operations};

use crate::{error::Error, local, output::Output};

#[derive(clap::Args)]
pub(super) struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Verify and list this host's signed log of seals, builds, keys and trust.
    Operations {
        /// Private evidence root (defaults to the installed local evidence store).
        #[arg(long, requires = "trust_key")]
        evidence_root: Option<PathBuf>,
        /// Independently provisioned evidence verification key.
        #[arg(long, requires = "evidence_root")]
        trust_key: Option<PathBuf>,
    },
    /// Verify an execution receipt and its full attached audit scope offline.
    Verify {
        /// Independently enrolled raw ML-DSA-87 public key.
        #[arg(long)]
        trust_key: PathBuf,
        /// Earlier signed checkpoint obtained independently for this attempt.
        #[arg(long)]
        prior_checkpoint: Option<PathBuf>,
        /// Print verified audit records in sequence order with hexadecimal digests.
        #[arg(long)]
        show_log: bool,
        /// Complete execution receipt file.
        receipt: PathBuf,
    },
}

impl Args {
    pub(super) fn run(self, output: Output) -> Result<(), Error> {
        let (trust_key, prior_checkpoint, show_log, receipt) = match self.command {
            Command::Operations {
                evidence_root,
                trust_key,
            } => return operations(evidence_root, trust_key, output),
            Command::Verify {
                trust_key,
                prior_checkpoint,
                show_log,
                receipt,
            } => (trust_key, prior_checkpoint, show_log, receipt),
        };
        let key = public_key(&trust_key)?;
        let client = Client::local();
        let checkpoint = prior_checkpoint
            .map(|path| {
                let bytes = read_bounded(&path, 64 * 1024)?;
                Ok::<_, Error>(client.verify_audit_checkpoint(&bytes, &key)?)
            })
            .transpose()?;
        let (receipt, _) = open_regular(&receipt, u64::MAX)?;
        let verified = client.verify_execution_receipt(receipt, &key, checkpoint.as_ref())?;
        if matches!(output, Output::Json) {
            let mut result = json!({
                "status": "verified",
                "attempt_id": verified.attempt_id(),
                "outcome": verified.outcome(),
                "record_count": verified.events().len(),
                "unsigned_tail": verified.unsigned_tail(),
                "sender": verified.mailbox_sender().map(|sender| &sender.name),
            });
            if show_log {
                let records = verified
                    .structured_records()
                    .collect::<Result<Vec<_>, _>>()?;
                result["records"] = serde_json::to_value(records)?;
            }
            return Output::write_json(&result);
        }
        let mut out = io::stdout().lock();
        writeln!(
            out,
            "attempt {}: {:?}; {} scoped audit records verified",
            verified.attempt_id(),
            verified.outcome(),
            verified.events().len()
        )?;
        if let Some(sender) = verified.mailbox_sender() {
            writeln!(out, "signed by {}", sender.name)?;
        }
        if verified.unsigned_tail() > 0 {
            writeln!(
                out,
                "the host was interrupted: its last {} stream chunks were never signed",
                verified.unsigned_tail()
            )?;
        }
        if show_log {
            for (position, body) in verified.readable_records().enumerate() {
                writeln!(out, "\n--- audit record {position} ---\n{}", body?)?;
            }
        }
        Ok(())
    }
}

fn operations(root: Option<PathBuf>, trust: Option<PathBuf>, output: Output) -> Result<(), Error> {
    let (root, trust) = match root.zip(trust) {
        Some(explicit) => explicit,
        None => {
            let state = local::local_root(local::LocalTree::State)?;
            (state.join("evidence"), state.join("keys/evidence.public"))
        }
    };
    let key = public_key(&trust)?;
    let log = read_operations(&root, &key)?;
    let head = log.head.map(|head| head.to_string());
    if matches!(output, Output::Json) {
        let entries: Vec<_> = log
            .entries
            .iter()
            .map(|(time, operation)| json!({"unix_seconds": time, "operation": operation}))
            .collect();
        return Output::write_json(
            &json!({"status": "verified", "head": head, "operations": entries}),
        );
    }
    let mut out = io::stdout().lock();
    for (time, operation) in &log.entries {
        let time = time.map_or_else(|| "-".to_owned(), |time| time.to_string());
        writeln!(out, "{time}  {operation:?}")?;
    }
    writeln!(
        out,
        "{} operations verified; head {}",
        log.entries.len(),
        head.as_deref().unwrap_or("none")
    )?;
    Ok(())
}

fn public_key(path: &Path) -> Result<Vec<u8>, Error> {
    let key = read_bounded(path, PUBLIC_KEY_LEN)?;
    if key.len() == PUBLIC_KEY_LEN {
        Ok(key)
    } else {
        Err("expected a raw ML-DSA-87 public key".into())
    }
}
