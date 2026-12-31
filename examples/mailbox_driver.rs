//! Test driver: serve a machine on a chosen socket with chosen keys, and act
//! as its client. Only the native tests use it; the product serves a machine
//! through `run --detach`. Set `TM_DRIVER_CLI` to the signed `tinymachine`
//! executable that runs the private VM worker.

#[cfg(unix)]
#[path = "../src/local/run_config.rs"]
mod run_config;

mod error {
    pub(crate) type Error = Box<dyn std::error::Error>;
}

use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use serde_json::{Value, json};
use tm_client::{
    AttachResult, CallResult, CastResult, Client, ColdRunError, Enrolled, LiveEvent,
    LocalBrokerOptions, LocalEndpoint, MAX_BODY_LEN, MailboxOutcome, MailboxPeer, OutputSource,
    PackageDigest, Rights, Signer, StopResult, StreamCallResult, SubmissionLimit,
    VerifyLaunchError, read_bounded,
};

use error::Error;

#[derive(Parser)]
struct Cli {
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
// Parsed once per process, so its size does not matter.
#[expect(clippy::large_enum_variant)]
enum Command {
    /// Admit a mailbox workload for a bounded number of submissions.
    Serve {
        /// Signed mailbox application package.
        application: PathBuf,
        /// Trusted local launch configuration.
        #[arg(long)]
        config: PathBuf,
        /// Accepted submissions before the owner stops the VM (1–1024).
        #[arg(long, default_value_t = 1)]
        submissions: u16,
        /// Key file that may watch live output.
        #[arg(long)]
        observe_credential: Option<PathBuf>,
        /// Key file that may both submit and watch, as `call --stream` needs.
        #[arg(long)]
        stream_credential: Option<PathBuf>,
        /// Key file that may stop the VM.
        #[arg(long)]
        stop_credential: Option<PathBuf>,
        /// Close a crashed, fenced attempt as unknown before serving, without replay.
        #[arg(long, value_name = "ATTEMPT_ID")]
        reconcile_fenced: Option<String>,
        /// Resume one committed, never-dispatched attempt under the current submit grant.
        #[arg(long, value_name = "ATTEMPT_ID")]
        resume_pending: Option<String>,
        /// Admit this second signed workload alongside the primary.
        #[arg(long, requires = "peer_config")]
        peer_application: Option<PathBuf>,
        /// Trusted launch configuration for the second workload.
        #[arg(long, requires = "peer_application")]
        peer_config: Option<PathBuf>,
        /// Grant the primary workload a one-way mailbox route to the configured peer.
        #[arg(long, requires = "peer_application")]
        allow_peer_messages: bool,
        /// Grant the primary workload domain event route 1 to this local datagram collector.
        #[arg(long, value_name = "ABSOLUTE_PATH")]
        domain_event_socket: Option<PathBuf>,
        #[command(flatten)]
        local: Local,
    },
    /// Request confirmed native VM stop.
    Stop {
        #[command(flatten)]
        local: Local,
    },
    /// Cancel a pending invocation before it crosses the durable dispatch fence.
    Cancel {
        /// Attempt ID returned by submission.
        attempt_id: String,
        #[command(flatten)]
        local: Local,
    },
    /// Send typed bytes to the admitted entrypoint and wait for its reply.
    Call {
        /// File to send, or `-` for standard input.
        #[arg(long)]
        input: PathBuf,
        /// Display live output before the reply. `-it` is output-only shorthand.
        #[arg(long, short = 't')]
        stream: bool,
        /// Only accepted with `-t`; does not attach stdin or a terminal.
        #[arg(short = 'i', requires = "stream")]
        terminal_view: bool,
        #[command(flatten)]
        local: Local,
    },
    /// Observe live output for an existing invocation without attaching stdin.
    Attach {
        /// Attempt ID returned by submission.
        attempt_id: String,
        #[command(flatten)]
        local: Local,
    },
    /// Durably submit typed input without waiting for application completion.
    Cast {
        /// File to send, or `-` for standard input.
        #[arg(long)]
        input: PathBuf,
        #[command(flatten)]
        local: Local,
    },
}

#[derive(clap::Args)]
struct Local {
    /// Private Unix socket; its parent directory must be owner-only.
    #[arg(long)]
    socket: PathBuf,
    /// PKCS#8 ML-DSA-87 key file: what `serve` lets submit, and what signs otherwise.
    #[arg(long)]
    credential: PathBuf,
}

/// A failed command: what `--json` prints, and what plain text says.
#[derive(Debug)]
struct Failed {
    report: Value,
    text: String,
}

impl std::fmt::Display for Failed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

impl std::error::Error for Failed {}

fn failed(report: Value, text: impl Into<String>) -> Error {
    Box::new(Failed {
        report,
        text: text.into(),
    })
}

fn main() -> ExitCode {
    // A program that launches machines sets up their sandbox itself.
    #[cfg(target_os = "linux")]
    {
        let mut args = std::env::args_os().skip(1);
        if args
            .next()
            .is_some_and(|arg| arg == tm_client::SANDBOX_SETUP_ARG)
        {
            return ExitCode::from(tm_client::run_sandbox_setup(args));
        }
    }
    let cli = Cli::parse();
    let json = cli.json;
    // Traces as the CLI does: the timing tests read them from standard error.
    let result = tm_telemetry::init()
        .map_err(Error::from)
        .and_then(|telemetry| {
            let result = run(cli.command, json);
            telemetry.finish();
            result
        });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            if json {
                let report = error.downcast_ref::<Failed>().map_or_else(
                    || json!({"status": "error", "error": error.to_string()}),
                    |failed| failed.report.clone(),
                );
                println!("{report}");
            } else {
                eprintln!("{error}");
            }
            ExitCode::FAILURE
        }
    }
}

fn say(json: bool, text: String, report: Value) -> Result<(), Error> {
    let mut out = io::stdout().lock();
    if json {
        writeln!(out, "{report}")?;
    } else {
        writeln!(out, "{text}")?;
    }
    Ok(())
}

fn call_failure(attempt_id: &str, outcome: MailboxOutcome) -> Error {
    let status = match outcome {
        MailboxOutcome::Refused(_) => "refused",
        MailboxOutcome::Unknown(_) => "unknown",
        MailboxOutcome::Cancelled => "cancelled",
        _ => "failed",
    };
    failed(
        json!({"status": status, "attempt_id": attempt_id, "outcome": outcome}),
        format!("mailbox attempt {attempt_id}: {outcome:?}"),
    )
}

fn launch_failure(error: ColdRunError, evidence: &Path) -> Error {
    let (status, attempt, reason, sealed) = match &error {
        ColdRunError::Verification(VerifyLaunchError::Refused {
            attempt_id, reason, ..
        }) => ("refused", Some(attempt_id), json!(reason), true),
        ColdRunError::Attempt {
            attempt_id,
            reason,
            receipt,
            ..
        } => ("error", Some(attempt_id), json!(reason), receipt.is_some()),
        ColdRunError::UnsupportedLocalTransport => {
            ("error", None, json!("unsupported_local_transport"), false)
        }
        _ => ("error", None, Value::Null, false),
    };
    let receipt = attempt.filter(|_| sealed).map(|id| {
        evidence
            .join(id)
            .join("audit/execution.receipt")
            .display()
            .to_string()
    });
    failed(
        json!({"status": status, "error": error.to_string(), "attempt_id": attempt,
            "reason": reason, "execution_receipt": receipt}),
        error.to_string(),
    )
}

#[cfg(not(unix))]
fn run(_command: Command, _json: bool) -> Result<(), Error> {
    Err("the driver needs Unix sockets".into())
}

#[cfg(unix)]
fn run(command: Command, json: bool) -> Result<(), Error> {
    use run_config::{Config, Settings};

    fn with_run_config<T>(
        application: &Path,
        config: &Path,
        run: impl FnOnce(tm_client::LaunchRequest<'_>, tm_client::LocalRun<'_>) -> Result<T, Error>,
    ) -> Result<T, Error> {
        Settings::default()
            .resolve(application, Some(Config::load(config)?))?
            .launch(application, Default::default(), Default::default(), run)
    }

    let client = Client::local();
    match command {
        Command::Serve {
            application,
            config,
            submissions,
            observe_credential,
            stream_credential,
            stop_credential,
            reconcile_fenced,
            resume_pending,
            peer_application,
            peer_config,
            allow_peer_messages,
            domain_event_socket,
            local,
        } => {
            // Each key file holds one right; one file named twice holds both.
            let mut enrolled: Vec<(PackageDigest, Enrolled)> = Vec::new();
            let none = Rights {
                submit: false,
                observe: false,
                stop: false,
            };
            for (path, rights) in [
                (
                    Some(&local.credential),
                    Rights {
                        submit: true,
                        ..none
                    },
                ),
                (
                    observe_credential.as_ref(),
                    Rights {
                        observe: true,
                        ..none
                    },
                ),
                (
                    stream_credential.as_ref(),
                    Rights {
                        submit: true,
                        observe: true,
                        ..none
                    },
                ),
                (stop_credential.as_ref(), Rights { stop: true, ..none }),
            ] {
                let Some(path) = path else { continue };
                let public_key = key(path)?.public_key().to_vec();
                let name = path.display().to_string();
                enrolled.push((
                    PackageDigest::of(&public_key),
                    Enrolled {
                        name,
                        public_key,
                        rights,
                    },
                ));
            }
            let senders = |id: &PackageDigest| {
                enrolled
                    .iter()
                    .find(|(known, _)| known == id)
                    .map(|(_, sender)| sender.clone())
            };
            let address = local.socket.with_extension("endpoint");
            let _ = std::fs::remove_file(&address);
            let limit = SubmissionLimit::new(submissions)?;
            let worker = std::env::var_os("TM_DRIVER_CLI")
                .map(PathBuf::from)
                .ok_or("set TM_DRIVER_CLI to the tinymachine executable")?;
            with_run_config(&application, &config, |request, owner| {
                let owner = tm_client::LocalRun {
                    worker: &worker,
                    ..owner
                };
                let application_digest = owner.trust.expected_application;
                // Signed messages name the run, so say which one this is.
                let listening = |run_id: &str, host: PackageDigest| {
                    let body = json!({"run_id": run_id, "host": host,
                        "application": application_digest});
                    let partial = address.with_extension("partial");
                    std::fs::write(&partial, body.to_string())?;
                    std::fs::rename(&partial, &address)
                };
                let options = LocalBrokerOptions::new(limit)
                    .senders(Some(&senders))
                    .on_listening(Some(&listening))
                    .reconcile_fenced(reconcile_fenced.as_deref())
                    .resume_pending(resume_pending.as_deref())
                    .domain_event_socket(domain_event_socket.as_deref());
                let stopped = if let Some((application, config)) =
                    peer_application.as_deref().zip(peer_config.as_deref())
                {
                    with_run_config(application, config, |peer_request, peer_owner| {
                        if peer_owner.model.is_some() {
                            return Err("a peer cannot use a model credential".into());
                        }
                        let options = options.peer(Some(MailboxPeer {
                            request: peer_request,
                            trust: peer_owner.trust,
                            policy: peer_owner.policy,
                            allow_from_primary: allow_peer_messages,
                        }));
                        client
                            .serve_mailbox(&request, &owner, &local.socket, options)
                            .map_err(|error| launch_failure(error, owner.evidence_root))
                    })?
                } else {
                    client
                        .serve_mailbox(&request, &owner, &local.socket, options)
                        .map_err(|error| launch_failure(error, owner.evidence_root))?
                };
                let receipt = |id: &str| {
                    owner
                        .evidence_root
                        .join(id)
                        .join("audit/execution.receipt")
                        .display()
                        .to_string()
                };
                let mut report = json!({
                    "status": "confirmed_stop", "attempt_id": stopped.attempt_id,
                    "execution_receipt": receipt(&stopped.attempt_id),
                });
                if let Some(id) = &stopped.peer_attempt_id {
                    report["peer"] = json!({"attempt_id": id, "execution_receipt": receipt(id)});
                }
                say(
                    json,
                    format!(
                        "confirmed VM stop; execution receipt: {}",
                        receipt(&stopped.attempt_id)
                    ),
                    report,
                )
            })
        }
        Command::Cancel { attempt_id, local } => {
            let signer = key(&local.credential)?;
            let address = Address::of(&local.socket)?;
            let endpoint = address.endpoint(&local.socket, &signer);
            match client.cancel_mailbox(&endpoint, &attempt_id)? {
                tm_client::CancelResult::Cancelled => say(
                    json,
                    format!("mailbox attempt {attempt_id}: cancelled before dispatch"),
                    json!({"status": "cancelled", "attempt_id": attempt_id}),
                ),
                tm_client::CancelResult::Refused { attempt_id, reason } => {
                    Err(call_failure(&attempt_id, MailboxOutcome::Refused(reason)))
                }
            }
        }
        Command::Stop { local } => {
            let signer = key(&local.credential)?;
            let address = Address::of(&local.socket)?;
            let endpoint = address.endpoint(&local.socket, &signer);
            match client.stop_mailbox(&endpoint)? {
                StopResult::Confirmed { attempt_id } => say(
                    json,
                    format!("mailbox launch {attempt_id}: confirmed VM stop"),
                    json!({"status": "confirmed_stop", "attempt_id": attempt_id}),
                ),
                StopResult::Refused { attempt_id, reason } => {
                    Err(call_failure(&attempt_id, MailboxOutcome::Refused(reason)))
                }
                StopResult::Unconfirmed => Err(failed(
                    json!({"status": "unconfirmed_stop"}),
                    "native VM stop was not confirmed",
                )),
            }
        }
        Command::Attach { attempt_id, local } => {
            let signer = key(&local.credential)?;
            let address = Address::of(&local.socket)?;
            let endpoint = address.endpoint(&local.socket, &signer);
            let mut viewed = None;
            match client.attach_mailbox(&endpoint, &attempt_id, |event| {
                display_live(json, &mut viewed, event)
            })? {
                AttachResult::Ended { complete, outcome } => say(
                    json,
                    format!(
                        "mailbox attempt {attempt_id}: {outcome:?} (output {})",
                        if complete { "complete" } else { "incomplete" }
                    ),
                    json!({"status": "ended", "attempt_id": attempt_id,
                        "output_complete": complete, "outcome": outcome}),
                ),
                AttachResult::Refused { attempt_id, reason } => {
                    Err(call_failure(&attempt_id, MailboxOutcome::Refused(reason)))
                }
                AttachResult::Incomplete => Err(incomplete(Some(attempt_id))),
            }
        }
        Command::Cast { input, local } => {
            let signer = key(&local.credential)?;
            let address = Address::of(&local.socket)?;
            let endpoint = address.endpoint(&local.socket, &signer);
            let input = read_input(&input)?;
            match client.cast_mailbox(&endpoint, &input)? {
                CastResult::Accepted { attempt_id } => say(
                    json,
                    format!("mailbox attempt {attempt_id}: durably accepted"),
                    json!({"status": "accepted", "durable": true, "attempt_id": attempt_id}),
                ),
                CastResult::Refused { attempt_id, reason } => {
                    Err(call_failure(&attempt_id, MailboxOutcome::Refused(reason)))
                }
            }
        }
        Command::Call {
            input,
            stream,
            terminal_view: _,
            local,
        } => {
            let signer = key(&local.credential)?;
            let address = Address::of(&local.socket)?;
            let endpoint = address.endpoint(&local.socket, &signer);
            let input = read_input(&input)?;
            if !stream {
                return show_reply(json, client.call_mailbox(&endpoint, &input)?, None);
            }
            let mut viewed = None;
            match client.stream_mailbox_call(&endpoint, &input, |event| {
                display_live(json, &mut viewed, event)
            })? {
                StreamCallResult::Ended { complete, result } => {
                    show_reply(json, result, Some(complete))
                }
                StreamCallResult::Incomplete => Err(incomplete(viewed)),
            }
        }
    }
}

fn incomplete(attempt: Option<String>) -> Error {
    failed(
        json!({"status": "incomplete", "attempt_id": attempt, "output_complete": false}),
        match attempt {
            Some(id) => format!("mailbox attempt {id}: output incomplete"),
            None => "mailbox output incomplete before the invocation ID was received".into(),
        },
    )
}

fn show_reply(json: bool, result: CallResult, complete: Option<bool>) -> Result<(), Error> {
    let attempt_id = result.attempt_id();
    let Some(reply) = result.reply() else {
        return Err(call_failure(attempt_id, result.outcome()));
    };
    let note = if complete == Some(false) {
        "\nLive output incomplete"
    } else {
        ""
    };
    let mut report = json!({"status": "replied", "attempt_id": attempt_id, "reply": reply});
    if let Some(complete) = complete {
        report["output_complete"] = json!(complete);
    }
    say(json, format!("{}{note}", terminal_text(reply)), report)
}

fn display_live(json: bool, attempt: &mut Option<String>, event: LiveEvent) -> io::Result<()> {
    let mut out = io::stdout().lock();
    match event {
        LiveEvent::Started {
            attempt_id,
            stdout,
            stderr,
        } => {
            let attempt = attempt.insert(attempt_id);
            if json {
                writeln!(
                    out,
                    "{}",
                    json!({"status": "attached", "attempt_id": attempt,
                        "stdout_next": stdout, "stderr_next": stderr})
                )
            } else {
                writeln!(out, "attached at stdout {stdout}, stderr {stderr}")
            }
        }
        LiveEvent::Chunk {
            source,
            sequence,
            text,
        } => {
            let source = match source {
                OutputSource::Stdout => "stdout",
                OutputSource::Stderr => "stderr",
            };
            if json {
                writeln!(
                    out,
                    "{}",
                    json!({"status": "output", "attempt_id": attempt, "source": source,
                        "sequence": sequence, "text": text})
                )
            } else {
                write!(out, "{source}: {}", terminal_text(&text))
            }
        }
    }
}

fn key(path: &Path) -> Result<Signer, Error> {
    let bytes = read_bounded(path, 8 * 1024).map_err(|_| "mailbox key unavailable")?;
    Ok(Signer::load(&bytes)?)
}

/// What `serve` published for the clients of its socket.
#[cfg(unix)]
#[derive(serde::Deserialize)]
struct Address {
    run_id: String,
    host: PackageDigest,
    application: PackageDigest,
}

#[cfg(unix)]
impl Address {
    fn of(socket: &Path) -> Result<Self, Error> {
        let path = socket.with_extension("endpoint");
        Ok(serde_json::from_slice(&read_bounded(&path, 4096)?)?)
    }

    fn endpoint<'a>(&'a self, socket: &'a Path, signer: &'a Signer) -> LocalEndpoint<'a> {
        LocalEndpoint {
            socket,
            signer,
            host: self.host,
            run_id: &self.run_id,
            application: self.application,
        }
    }
}

fn read_input(path: &Path) -> Result<Vec<u8>, Error> {
    if path != Path::new("-") {
        return Ok(read_bounded(path, MAX_BODY_LEN)?);
    }
    let mut input = Vec::new();
    io::stdin()
        .lock()
        .take(MAX_BODY_LEN as u64 + 1)
        .read_to_end(&mut input)?;
    if input.len() > MAX_BODY_LEN {
        return Err("input exceeds its byte limit".into());
    }
    Ok(input)
}

fn terminal_text(text: &str) -> String {
    let mut rendered = String::with_capacity(text.len());
    for ch in text.chars() {
        if ch.is_control() && !matches!(ch, '\n' | '\t') {
            rendered.extend(ch.escape_default());
        } else {
            rendered.push(ch);
        }
    }
    rendered
}
