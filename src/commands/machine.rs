//! CLI translation for machine lifecycle and communication.

use std::fmt;
use std::path::PathBuf;

use clap::Subcommand;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{inspect, run, warm};
use crate::{error::Error, local::run_config::Settings, output::Output};

#[derive(clap::Args)]
pub(super) struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
pub(super) enum Command {
    /// Run a project folder or a signed `.tinymachine` file.
    Run(run::Args),
    /// Keep a VM ready, so that `run` starts this machine faster.
    Warm(warm::Args),
    /// List background machines that have not ended, and their states.
    #[command(visible_alias = "ls")]
    Ps {
        /// Also list the ones that stopped or failed.
        #[arg(short, long)]
        all: bool,
    },
    /// Send input to a background machine and print its reply.
    Call(Call),
    /// Send input to a background machine without waiting for a reply.
    Send(Cast),
    /// Print the workload's inspected output so far.
    Logs(Reference),
    /// Block until a run ends; fails unless its VM stop was confirmed.
    Wait(Reference),
    /// Stop a run's VM and wait for its receipt.
    Stop(Reference),
    /// Explain what happened in a run or message, from its signed evidence.
    Inspect(inspect::Args),
    /// Own one run in this process, reading its request from stdin.
    #[command(hide = true)]
    Supervise,
}

#[derive(clap::Args)]
pub(super) struct Call {
    /// Its name or run ID, as printed by `run --detach` and `ps`.
    machine: String,
    /// File to send, or `-`. Data piped to this command is used without it.
    #[arg(long)]
    input: Option<PathBuf>,
    /// Display live stdout and stderr before the reply.
    #[arg(long)]
    stream: bool,
}

#[derive(clap::Args)]
pub(super) struct Cast {
    /// Its name or run ID, as printed by `run --detach` and `ps`.
    machine: String,
    /// File to send, or `-`. Data piped to this command is used without it.
    #[arg(long)]
    input: Option<PathBuf>,
}

#[derive(clap::Args, Serialize, Deserialize)]
pub(super) struct Launch {
    /// Signed mailbox `.tinymachine` application.
    pub(super) application: PathBuf,
    /// Use explicit operator TOML instead of the installed configuration.
    #[arg(long)]
    pub(super) config: Option<PathBuf>,
    #[command(flatten)]
    pub(super) settings: Settings,
    /// Call the machine this instead of a generated name.
    #[arg(long)]
    pub(super) name: Option<String>,
}

#[derive(clap::Args)]
pub(super) struct Reference {
    /// Its name or run ID, as printed by `run --detach` and `ps`.
    machine: String,
}

/// The background owner's own error report, relayed unchanged to the caller.
#[derive(Debug)]
pub(crate) struct StartFailed(pub(crate) Value);

impl fmt::Display for StartFailed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(receipt) = self.0["execution_receipt"].as_str() {
            writeln!(f, "execution receipt: {receipt}")?;
        }
        f.write_str(self.0["error"].as_str().unwrap_or("run did not start"))
    }
}

impl std::error::Error for StartFailed {}

impl Args {
    pub(super) fn run(self, output: Output) -> Result<(), Error> {
        self.command.run(output)
    }
}

#[cfg(unix)]
pub(super) fn start(launch: Launch, output: Output) -> Result<(), Error> {
    unix::start(&launch, output)
}

#[cfg(not(unix))]
pub(super) fn start(_launch: Launch, _output: Output) -> Result<(), Error> {
    Err("managed runs are only supported on Unix".into())
}

impl Command {
    #[cfg(not(unix))]
    pub(super) fn run(self, output: Output) -> Result<(), Error> {
        match self {
            Self::Run(args) => args.run(output),
            Self::Warm(args) => args.run(output),
            Self::Inspect(args) => args.run(output),
            _ => Err("managed runs are only supported on Unix".into()),
        }
    }

    #[cfg(unix)]
    pub(super) fn run(self, output: Output) -> Result<(), Error> {
        unix::run(self, output)
    }
}

#[cfg(unix)]
mod unix {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::process::CommandExt;
    use std::path::Path;
    use std::process::{Command as Process, Stdio};

    use serde_json::{Value, json};
    use tm_client::{
        CastResult, Client, LaunchRequest, LocalRun, ManagedRunError, RunHandle, RunState,
        RunSummary, StopResult, StreamCallResult,
    };

    use tm_client::MailboxOutcome;

    use super::{Call, Cast, Command, Launch, Reference, StartFailed};
    use crate::commands::reply::{
        CallFailure, IncompleteView, UnconfirmedStop, display_live, read_input, show_reply,
        terminal_text,
    };
    use crate::commands::run::piped_input;
    use crate::{
        error::{Error, ProgramExit, RunFailure, WithFields},
        local,
        output::Output,
    };

    pub(super) fn run(command: Command, output: Output) -> Result<(), Error> {
        match command {
            Command::Run(args) => return args.run(output),
            Command::Warm(args) => return args.run(output),
            Command::Inspect(args) => return args.run(output),
            _ => {}
        }
        let client = Client::local();
        let runs = local::runs_root()?;
        let open = |machine: &str| client.open_run(&runs, machine);
        match command {
            Command::Supervise => supervise(serde_json::from_reader(std::io::stdin())?, &runs),
            Command::Ps { all } => list(client.list_runs(&runs)?, all, output),
            Command::Call(args) => call(&open(&args.machine)?, args, output),
            Command::Send(args) => cast(&open(&args.machine)?, args, output),
            Command::Logs(Reference { machine }) => {
                let handle = open(&machine)?;
                let (signer, listed) = local::sender()?;
                let mut stdout = std::io::stdout().lock();
                match output {
                    Output::Json => {
                        // Nothing is written until the key is accepted.
                        let mut opened = false;
                        let read = handle.logs(&signer, &listed, |chunk| {
                            let separator = if std::mem::replace(&mut opened, true) {
                                ","
                            } else {
                                "{\"output\":["
                            };
                            stdout.write_all(separator.as_bytes())?;
                            serde_json::to_writer(&mut stdout, &chunk)?;
                            Ok(())
                        });
                        if !opened {
                            // Nothing written yet: the usual error report will do.
                            if read.is_err() {
                                return Ok(read?);
                            }
                            write!(stdout, "{{\"output\":[")?;
                        }
                        write!(stdout, "],\"run_id\":{}", json!(handle.run_id()))?;
                        if let Err(error) = read {
                            // Close the document that is already open, so it stays one.
                            let error = json!(error.to_string());
                            writeln!(stdout, ",\"status\":\"error\",\"error\":{error}}}")?;
                            return Err(Box::new(ProgramExit(1)));
                        }
                        writeln!(stdout, "}}")?;
                        Ok(())
                    }
                    Output::Text => {
                        handle.logs(&signer, &listed, |chunk| {
                            write!(stdout, "{}: {}", chunk.source, terminal_text(&chunk.text))
                        })?;
                        Ok(())
                    }
                }
            }
            Command::Wait(Reference { machine }) => {
                let handle = open(&machine)?;
                let (signer, listed) = local::sender()?;
                ended(handle.wait(&signer, &listed)?, output)
            }
            Command::Stop(Reference { machine }) => stop(&open(&machine)?, output),
            Command::Run(_) | Command::Warm(_) | Command::Inspect(_) => unreachable!(),
        }
    }

    /// Spawn the owner outside this terminal's process group and relay its first report.
    pub(super) fn start(launch: &Launch, output: Output) -> Result<(), Error> {
        let mut owner = Process::new(std::env::current_exe()?)
            .args(["--json", "machine", "supervise"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()?;
        // Dropping the pipe after writing ends the request.
        serde_json::to_writer(owner.stdin.take().ok_or("run owner has no input")?, launch)?;
        let mut line = String::new();
        BufReader::new(owner.stdout.take().ok_or("run owner has no report")?)
            .read_line(&mut line)?;
        let Ok(report) = serde_json::from_str::<Value>(&line) else {
            return Err(format!("run owner exited before reporting: {}", owner.wait()?).into());
        };
        match (
            report["status"].as_str(),
            report["run_id"].as_str(),
            report["name"].as_str(),
        ) {
            (Some("running"), Some(run_id), Some(name)) => output.summary(
                format_args!(
                    "run {run_id}: running, named {name}\nStop it with: tinymachine machine stop {name}"
                ),
                || report.clone(),
            ),
            _ => {
                owner.wait()?;
                Err(Box::new(StartFailed(report)))
            }
        }
    }

    fn supervise(launch: Launch, runs: &Path) -> Result<(), Error> {
        let serve = |request: LaunchRequest<'_>, owner: LocalRun<'_>| -> Result<(), Error> {
            let signer = local::launch_signer(owner.evidence_root, owner.evidence_key)?;
            let started = |run_id: &str, name: &str| {
                // The caller may already be gone; the run does not depend on it.
                let _ = Output::write_json(
                    &json!({"status": "running", "run_id": run_id, "name": name}),
                );
            };
            Client::local()
                .serve_run(
                    &request,
                    &owner,
                    signer.public_key(),
                    &local::local_root(local::LocalTree::Config)?,
                    runs,
                    launch.name.as_deref(),
                    &started,
                )
                .map_err(|error| -> Error {
                    match error {
                        ManagedRunError::Launch(error) => {
                            Box::new(RunFailure::new(error, owner.evidence_root))
                        }
                        ManagedRunError::Setup(error) => Box::new(error),
                    }
                })?;
            Ok(())
        };
        crate::commands::run::with_launch_config(
            &launch.application,
            (launch.config.as_deref(), launch.settings),
            Default::default(),
            serve,
        )
    }

    fn list(mut runs: Vec<RunSummary>, all: bool, output: Output) -> Result<(), Error> {
        let recorded = !runs.is_empty();
        if !all {
            // A lost run stays: nothing confirmed that its VM stopped.
            runs.retain(|run| matches!(run.state, RunState::Running | RunState::Lost));
        }
        match output {
            Output::Json => Output::write_json(&json!({"runs": runs})),
            Output::Text if runs.is_empty() => Output::write_text(format_args!(
                "{}",
                if recorded {
                    "no running machines; `ps --all` lists ended ones"
                } else {
                    "no runs"
                }
            )),
            Output::Text => {
                for run in runs {
                    let failure = match &run.state {
                        RunState::Failed { error } => {
                            format!("  error {}", terminal_text(error).replace('\n', " "))
                        }
                        _ => String::new(),
                    };
                    Output::write_text(format_args!(
                        "{}  {}  {}  {}  started {}  receipt {}{failure}",
                        run.run_id,
                        run.name.as_deref().unwrap_or("-"),
                        run.state.name(),
                        run.application,
                        run.started_unix_secs,
                        run.execution_receipt.display()
                    ))?;
                }
                Ok(())
            }
        }
    }

    fn ended(summary: RunSummary, output: Output) -> Result<(), Error> {
        // A failed `--json` report keeps the success report's fields.
        let fields = json!(summary);
        let result: Result<(), Error> = match &summary.state {
            RunState::Stopped => output.summary(
                format_args!(
                    "run {}: confirmed VM stop\nexecution receipt: {}",
                    summary.run_id,
                    summary.execution_receipt.display()
                ),
                || json!(summary),
            ),
            RunState::Failed { error } => Err(format!(
                "run {} failed: {error}\nexecution receipt: {}",
                summary.run_id,
                summary.execution_receipt.display()
            )
            .into()),
            state => Err(format!("run {}: {}", summary.run_id, state.name()).into()),
        };
        result.map_err(|error| WithFields::wrap(error, fields))
    }

    /// The message: `--input`, or else what was piped in, as for `run`.
    fn given_or_piped(input: Option<&Path>) -> Result<Vec<u8>, Error> {
        match input {
            Some(path) => read_input(path),
            None => piped_input(),
        }
    }

    fn call(handle: &RunHandle, args: Call, output: Output) -> Result<(), Error> {
        let Call {
            machine: _,
            input,
            stream,
        } = args;
        let (signer, _) = local::sender()?;
        let endpoint = handle.endpoint(&signer)?;
        let input = given_or_piped(input.as_deref())?;
        let client = Client::local();
        if !stream {
            return show_reply(output, client.call_mailbox(&endpoint, &input)?, None);
        }
        let mut attempt = None;
        match client.stream_mailbox_call(&endpoint, &input, |event| {
            display_live(output, &mut attempt, event)
        })? {
            StreamCallResult::Ended { complete, result } => {
                show_reply(output, result, Some(complete))
            }
            StreamCallResult::Incomplete => Err(Box::new(IncompleteView(attempt))),
        }
    }

    fn cast(handle: &RunHandle, args: Cast, output: Output) -> Result<(), Error> {
        let (signer, _) = local::sender()?;
        let endpoint = handle.endpoint(&signer)?;
        let input = given_or_piped(args.input.as_deref())?;
        match Client::local().cast_mailbox(&endpoint, &input)? {
            CastResult::Accepted { attempt_id } => output.summary(
                format_args!("message {attempt_id}: accepted"),
                || json!({"status": "accepted", "durable": true, "attempt_id": attempt_id}),
            ),
            CastResult::Refused { attempt_id, reason } => Err(Box::new(CallFailure {
                attempt_id,
                outcome: MailboxOutcome::Refused(reason),
            })),
        }
    }

    fn stop(handle: &RunHandle, output: Output) -> Result<(), Error> {
        let (signer, listed) = local::sender()?;
        let endpoint = handle.endpoint(&signer)?;
        match Client::local().stop_mailbox(&endpoint)? {
            StopResult::Confirmed { .. } => {
                // The owner records the result just after confirming the stop.
                ended(handle.wait(&signer, &listed)?, output)
            }
            StopResult::Refused { attempt_id, reason } => Err(Box::new(CallFailure {
                attempt_id,
                outcome: MailboxOutcome::Refused(reason),
            })),
            StopResult::Unconfirmed => Err(Box::new(UnconfirmedStop)),
        }
    }
}
