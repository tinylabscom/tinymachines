//! CLI command definitions and dispatch. Host rules stay in the library.

mod audit;
mod base;
mod build;
mod config;
pub(super) mod doctor;
mod init;
mod inspect;
#[cfg(unix)]
mod key;
pub(super) mod machine;
mod package;
#[cfg(unix)]
mod project;
pub(super) mod reply;
mod run;
mod trust;
#[cfg(unix)]
mod volume;
mod warm;

use clap::{CommandFactory, FromArgMatches, Parser, Subcommand};

use crate::{error::Error, output::Output};

/// Hidden from the command list so that it shows only everyday commands.
const ADVANCED: &str = "\
Advanced commands:
  audit    Verify receipts and this host's operation log
  base     Build and sign boot bases and builders
  config   Check a workload definition
  key      Make signing keys
  package  List, verify and sign application archives
  trust    Manage what this host remembers about publisher trust

Run `tinymachine <COMMAND> --help` for a command's options.";

/// The installer tells a FIPS install by this suffix.
const VERSION: &str = if cfg!(feature = "fips") {
    concat!(env!("CARGO_PKG_VERSION"), " (fips)")
} else {
    env!("CARGO_PKG_VERSION")
};

#[derive(Parser)]
#[command(
    version = VERSION,
    about = "Build, run and check signed machines",
    after_help = ADVANCED,
    disable_help_subcommand = true
)]
pub(crate) struct Cli {
    /// Print structured JSON: one result, or one line per event for `call --stream`.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
// Parsed once per process, so its size does not matter.
#[expect(clippy::large_enum_variant)]
enum Command {
    /// Create a starter project.
    Init(init::Args),
    /// Build a project into one signed `.tinymachine` file.
    Build(build::Args),
    /// Run, inspect and communicate with machines.
    Machine(machine::Args),
    /// Create, list and remove volumes that outlive a machine.
    #[cfg(unix)]
    Volume(volume::Args),
    /// Check native backend prerequisites without launching a VM.
    Doctor(doctor::Args),
    /// Verify receipts and this host's operation log.
    #[command(hide = true)]
    Audit(audit::Args),
    /// Build and sign boot bases and builders.
    #[command(hide = true)]
    Base(base::Args),
    /// Check a workload definition.
    #[command(hide = true)]
    Config(config::Args),
    /// Make signing keys.
    #[cfg(unix)]
    #[command(hide = true)]
    Key(key::Args),
    /// List, verify and sign application archives. Never starts a VM.
    #[command(hide = true)]
    Package(package::Args),
    /// Manage what this host remembers about publisher trust.
    #[command(hide = true)]
    Trust(trust::Args),
}

impl Cli {
    /// This process's command line, and the name of its subcommand.
    pub(crate) fn from_process() -> (Self, String) {
        let matches = Self::command().get_matches();
        let name = matches
            .subcommand()
            .map(|(name, matches)| match matches.subcommand_name() {
                Some(subcommand) if name == "machine" => format!("machine.{subcommand}"),
                _ => name.to_owned(),
            })
            .unwrap_or_default();
        let cli = Self::from_arg_matches(&matches).unwrap_or_else(|error| error.exit());
        (cli, name)
    }

    pub(crate) fn output(&self) -> Output {
        if self.json {
            Output::Json
        } else {
            Output::Text
        }
    }

    pub(crate) fn run(self, name: &str) -> Result<(), Error> {
        let output = self.output();
        // Every command is traced here, once. Names only: never arguments.
        let span = tracing::info_span!(
            "cli.command",
            command = name,
            operation_id = tm_telemetry::next_operation_id()
        );
        let _entered = span.enter();
        let result = match self.command {
            Command::Audit(args) => args.run(output),
            Command::Config(args) => args.run(output),
            Command::Base(args) => args.run(output),
            Command::Build(args) => args.run(output),
            Command::Doctor(args) => args.run(output),
            Command::Init(args) => args.run(output),
            #[cfg(unix)]
            Command::Key(args) => args.run(output),
            Command::Machine(args) => args.run(output),
            Command::Package(args) => args.run(output),
            Command::Trust(args) => args.run(output),
            #[cfg(unix)]
            Command::Volume(args) => args.run(output),
        };
        tracing::info!(ok = result.is_ok(), "command outcome");
        result
    }
}

#[cfg(test)]
mod tests {

    use super::*;

    /// A hidden command must still be listed, once, under the advanced heading.
    #[test]
    fn help_lists_every_command_once() {
        let cli = Cli::command();
        for command in cli.get_subcommands() {
            let name = command.get_name();
            let listed = ADVANCED
                .lines()
                .any(|line| line.split_whitespace().next() == Some(name));
            let advanced = command.is_hide_set();
            assert_eq!(listed, advanced, "{name}");
        }
    }
}
