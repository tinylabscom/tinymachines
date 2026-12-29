//! What this host holds about publisher trust, changed only on request.

use std::io::{self, Write};
use std::path::PathBuf;

use clap::Subcommand;
use serde_json::json;
use tm_client::read_bounded;

use crate::{error::Error, local, output::Output};

#[derive(clap::Args)]
pub(super) struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Trust this machine's own application signer, to run files you packaged
    /// yourself. Running a project folder does this for you. Delete
    /// `keys/app.trust` in the state directory to withdraw it.
    #[cfg(unix)]
    Enroll,
    /// Judge expiry by the host clock again after it was once ahead. Keeps
    /// every publisher's generation and revocations, and is logged.
    ResetClock {
        /// Private evidence root (defaults to the installed local evidence store).
        #[arg(long, requires = "evidence_key")]
        evidence_root: Option<PathBuf>,
        /// Private key that signs that root's operation log.
        #[arg(long, requires = "evidence_root")]
        evidence_key: Option<PathBuf>,
    },
}

impl Args {
    pub(super) fn run(self, output: Output) -> Result<(), Error> {
        let (evidence_root, evidence_key) = match self.command {
            #[cfg(unix)]
            Command::Enroll => return enroll(output),
            Command::ResetClock {
                evidence_root,
                evidence_key,
            } => (evidence_root, evidence_key),
        };
        let (root, key) = match evidence_root.zip(evidence_key) {
            Some((root, key)) => (root, read_bounded(&key, tm_client::MAX_KEY_BYTES)?),
            None => {
                let evidence = local::Evidence::open()?;
                (evidence.root, evidence.key)
            }
        };
        let held = tm_client::reset_clock(&root, &key)?;
        if matches!(output, Output::Json) {
            return Output::write_json(&json!({
                "status": if held.is_some() { "reset" } else { "unchanged" },
                "held_before": held,
            }));
        }
        let mut out = io::stdout().lock();
        match held {
            Some(held) => writeln!(out, "clock reset; the time held before was {held}")?,
            None => writeln!(out, "unchanged; the host clock is not behind the held time")?,
        }
        Ok(())
    }
}

#[cfg(unix)]
fn enroll(output: Output) -> Result<(), Error> {
    let (_, enrolled) = local::enroll_developer()?;
    output.summary(
        format_args!(
            "{}",
            if enrolled {
                "developer signer enrolled"
            } else {
                "developer signer already enrolled"
            }
        ),
        || json!({"status": if enrolled { "enrolled" } else { "already_enrolled" }}),
    )
}
