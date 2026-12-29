//! Workload definition commands.

use std::path::PathBuf;

use clap::Subcommand;
use serde_json::json;
use tm_client::Client;

use crate::{error::Error, output::Output};

#[derive(clap::Args)]
#[command(disable_help_subcommand = true)]
pub(super) struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Validate a workload definition without building, admitting, or running a VM.
    Check {
        /// Definition file or directory containing tinymachine.toml.
        #[arg(value_name = "PATH", default_value = ".")]
        path: PathBuf,
    },
}

impl Args {
    pub(super) fn run(self, output: Output) -> Result<(), Error> {
        match self.command {
            Command::Check { path } => {
                Client::local().load_workload(&path)?;
                output.summary(
                    format_args!("configuration is valid"),
                    || json!({"status": "valid"}),
                )
            }
        }
    }
}
