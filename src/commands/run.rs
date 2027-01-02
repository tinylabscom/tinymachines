//! CLI translation for admitted local execution.

use std::ffi::OsString;
use std::io::{self, IsTerminal as _, Write as _};
use std::path::{Path, PathBuf};

use serde_json::json;
use tm_client::{
    Client, ColdRun, LaunchRequest, LocalRun, MailboxOutcome, MailboxReason, OutputSource,
    ReadAhead, TransientMailboxError, WarmStart,
};

use super::{
    machine,
    reply::{read_input, terminal_text},
};
use crate::{
    error::{Error, MailboxRunFailure, ProgramExit, RunFailure, WithFields},
    local::run_config::{Config, Settings},
    output::Output,
};

#[derive(clap::Args)]
pub(super) struct Args {
    /// A project folder (or its `tinymachine.toml`) to build and run, a signed
    /// `.tinymachine` file to verify and run, or, if neither has that name, a
    /// public container image, such as `alpine:3.21`, whose own command to run.
    target: Option<PathBuf>,
    /// For a folder, a script or an image, the builder's `owner-build.toml`; for a file,
    /// a run configuration naming any of the launch settings below. Each replaces the
    /// one installed on this machine.
    #[arg(long)]
    config: Option<PathBuf>,
    /// A pack for a script or a folder: a `.tinypack` file, or an installed
    /// pack's name. Repeat to set composition order.
    #[arg(long = "pack", value_name = "FILE or NAME")]
    packs: Vec<String>,
    /// A publisher's public key file; its packs are trusted without asking.
    #[arg(long = "key", value_name = "FILE", requires = "packs")]
    keys: Vec<PathBuf>,
    /// After `--`: an application a `--pack` declares, or a `#!` script to seal
    /// with the packs and run, then its arguments. A script sharing an
    /// application's name is written `./NAME`. Anyone holding the built machine
    /// can read the arguments.
    #[arg(last = true, value_name = "APPLICATION or SCRIPT")]
    words: Vec<OsString>,
    /// A value for the script, or one the application accepts. Anyone holding
    /// the built machine can read it, so never a credential.
    #[arg(long = "env", value_name = "NAME=VALUE", requires = "words")]
    env: Vec<String>,
    /// How much memory a machine with a pack's software disk gets, when
    /// building one; 512 unless the project or a pack says otherwise.
    #[arg(long)]
    memory_mib: Option<std::num::NonZeroU32>,
    /// Give the program this file, or `-`, as its standard input. Data piped
    /// to this command is used without it.
    #[arg(long)]
    input: Option<PathBuf>,
    /// Keep a mailbox machine running in the background and print its name.
    #[arg(long, short, conflicts_with = "input")]
    detach: bool,
    /// With `--detach`, call the machine this instead of a generated name.
    #[arg(long, requires = "detach")]
    name: Option<String>,
    /// Refuse to run unless `tinymachine machine warm` has a VM waiting.
    #[arg(long, conflicts_with = "detach")]
    require_warm: bool,
    /// Ask the registry what the image's name leads to now, instead of running
    /// the image that was pulled under it before.
    #[arg(long)]
    pull: bool,
    #[command(flatten)]
    settings: Settings,
}

impl Args {
    pub(super) fn run(self, output: Output) -> Result<(), Error> {
        if !self.words.is_empty() && self.target.is_some() {
            return Err(if self.target.as_deref().and_then(image_name).is_some() {
                "an image runs its own command: it takes no arguments after --, \
                 and what follows -- names no other target"
            } else {
                "what follows -- names no other target"
            }
            .into());
        }
        let target = self.target.unwrap_or_else(|| ".".into());
        // A `.tinymachine` name always means a signed file: a directory wearing
        // one must not be built and signed here instead of verified.
        let folder = match target.extension().and_then(|name| name.to_str()) {
            Some("tinymachine") => false,
            Some("toml") => true,
            _ => target.is_dir(),
        };
        let builds = folder || !self.words.is_empty();
        let image = image_name(&target).filter(|_| !builds);
        if self.pull && image.is_none() {
            return Err("--pull takes the name of a public image".into());
        }
        if let Some(image) = image
            && (self.detach || self.require_warm)
        {
            let option = if self.detach {
                "--detach"
            } else {
                "--require-warm"
            };
            return Err(format!(
                "{option} takes a built .tinymachine file, and there is no file {image}; \
                 an image runs only without it"
            )
            .into());
        }
        // A pack run takes a model key; every other setting is still for a built file.
        let mut others = self.settings.clone();
        if builds && !self.packs.is_empty() {
            others.model_credential = None;
        }
        if (builds || image.is_some()) && others != Settings::default() {
            return Err(
                "the launch settings take a built .tinymachine file; a folder, a script or an \
                 image takes them from owner-build.toml"
                    .into(),
            );
        }
        if !builds && self.memory_mib.is_some() {
            return Err("a built machine already holds its memory size: \
                 --memory-mib applies when building from a folder or a script"
                .into());
        }
        if builds && self.detach {
            return Err(
                "--detach takes a built file: run `tinymachine build`, then run that".into(),
            );
        }
        if builds && self.require_warm {
            return Err(
                "--require-warm takes a built file: run `tinymachine build`, then keep that warm"
                    .into(),
            );
        }
        if builds {
            #[cfg(unix)]
            {
                let packs = super::project::Packs {
                    packs: self.packs,
                    keys: self.keys,
                };
                let input = self.input.as_deref();
                let key = self.settings.model_credential;
                return if self.words.is_empty() {
                    let memory = self.memory_mib;
                    super::project::run(&target, self.config, &packs, memory, key, input, output)
                } else {
                    let program = (self.words.as_slice(), self.env.as_slice());
                    let memory = self.memory_mib;
                    super::project::run_words(
                        program,
                        self.config,
                        &packs,
                        memory,
                        key,
                        input,
                        output,
                    )
                };
            }
            #[cfg(not(unix))]
            return Err("managed builds require Apple Silicon macOS".into());
        }
        if !self.packs.is_empty() {
            return Err(if target.extension() == Some("tinymachine".as_ref()) {
                "a .tinymachine already holds its packs; build it again: \
                 tinymachine machine run --pack … -- <application or script>"
            } else {
                "--pack takes a project folder, or an application or script after --: \
                 tinymachine machine run --pack … -- <application or script>"
            }
            .into());
        }
        if let Some(image) = image {
            #[cfg(unix)]
            return super::project::run_image(
                image,
                self.pull,
                self.config,
                self.input.as_deref(),
                output,
            );
            #[cfg(not(unix))]
            return Err(format!("there is no file {image}, and images need macOS or Linux").into());
        }
        if self.detach {
            return machine::start(
                machine::Launch {
                    application: target,
                    config: self.config,
                    settings: self.settings,
                    name: self.name,
                },
                output,
            );
        }
        #[cfg(target_os = "linux")]
        tm_client::use_fast_cores();
        let run = |request: LaunchRequest<'_>, owner: LocalRun<'_>| {
            let input = match self.input.as_deref() {
                Some(path) => read_input(path)?,
                None => piped_input()?,
            };
            let ahead = owner.ahead.boot(&owner.policy.backend, &owner.warm);
            launch(
                &request,
                &LocalRun { ahead, ..owner },
                &input,
                output,
                false,
            )
        };
        let mut warm = warm_start(&target);
        if self.require_warm {
            warm = warm.require();
        }
        with_launch_config(&target, (self.config.as_deref(), self.settings), warm, run)
    }
}

/// `target` as the name of an image: no file has that name, and it is not
/// written as a path or as a file `run` takes.
fn image_name(target: &Path) -> Option<&str> {
    let name = target.to_str()?;
    let file = matches!(
        target.extension().and_then(|name| name.to_str()),
        Some("tinymachine" | "toml")
    );
    let path = name.starts_with(['.', '/', '~']) || name.ends_with('/');
    let missing = target
        .symlink_metadata()
        .is_err_and(|error| error.kind() == io::ErrorKind::NotFound);
    (!file && !path && missing).then_some(name)
}

/// The VM waiting for this machine, if any. Any other launch boots one.
fn warm_start(machine: &Path) -> WarmStart {
    #[cfg(unix)]
    if let Some(socket) = crate::local::warm_name(machine).and_then(|name| name.read_link().ok()) {
        return WarmStart::claim(&socket);
    }
    let _ = machine;
    WarmStart::default()
}

#[test]
fn a_waiting_vm_does_not_replace_the_callers_configuration() {
    // A regular file used as a parent cannot name a readable configuration.
    let missing = std::env::current_exe().unwrap().join("operator.toml");
    for warm in [WarmStart::default(), WarmStart::default().require()] {
        let error = with_launch_config(
            Path::new("test.tinymachine"),
            (Some(&missing), Settings::default()),
            warm,
            |_, _| -> Result<(), Error> { panic!("launched without the caller's configuration") },
        )
        .unwrap_err();
        assert_eq!(error.to_string(), "run configuration unavailable");
    }
}

/// How a run got its VM.
fn source(run: &ColdRun) -> &'static str {
    match run.plan.machine().snapshot {
        Some(_) => "warm",
        None => "cold",
    }
}

/// Run with `warm` and the settings these flags, then `--config` or else the installed
/// profile, then the environment name, and this machine's own for the rest.
pub(super) fn with_launch_config<T>(
    application: &Path,
    (config, flags): (Option<&Path>, Settings),
    warm: WarmStart,
    run: impl FnOnce(LaunchRequest<'_>, LocalRun<'_>) -> Result<T, Error>,
) -> Result<T, Error> {
    if let Some(config) = config {
        let settings = flags.resolve(application, Some(Config::load(config)?))?;
        return settings.launch(application, warm, Default::default(), run);
    }
    if !cfg!(any(
        all(target_os = "macos", target_arch = "aarch64"),
        all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )
    )) {
        return Err("installed launch requires a supported native VM backend".into());
    }
    if application.extension() != Some("tinymachine".as_ref()) {
        return Err("installed run takes a .tinymachine archive path".into());
    }
    // Loading the evidence key is slow, so the machine is read meanwhile.
    let ahead = ReadAhead::start(application, &warm);
    #[cfg(unix)]
    let installed = crate::local::installed::load()?;
    #[cfg(not(unix))]
    let installed = None;
    let settings = flags.resolve(application, installed)?;
    settings.launch(application, warm, ahead, run)
}

/// What was piped or redirected to this command; from a terminal, nothing.
pub(super) fn piped_input() -> Result<Vec<u8>, Error> {
    if io::stdin().is_terminal() {
        return Ok(Vec::new());
    }
    read_input(Path::new("-"))
}

/// Run the machine's program on `input`. Folders and files both end here, so
/// there is one way to run a machine.
///
/// The program's stdout and stderr become this command's, and so does its exit
/// status. Everything TinyMachines says goes to stderr.
pub(super) fn launch(
    request: &LaunchRequest<'_>,
    owner: &LocalRun<'_>,
    input: &[u8],
    output: Output,
    signer_enrolled: bool,
) -> Result<(), Error> {
    let evidence = owner.evidence_root;
    let load = || crate::local::launch_signer(evidence, owner.evidence_key);
    // Only a new key is worth another thread: loading one there slows a warm launch.
    let kept = crate::local::has_sender_key().then(load).transpose()?;
    // Why no key could be made to sign the input with, if none could.
    let mut unsigned = None;
    let signer = || {
        // Beside the launch: holding its log open shares the certificate made for it, or
        // recording a new key takes the hardware another.
        let _log = kept
            .is_none()
            .then(|| tm_client::OperationLog::open(evidence, owner.evidence_key));
        kept.map_or_else(load, Ok).map_err(|error| {
            let error = error.to_string();
            unsigned = Some(error.clone());
            io::Error::other(error)
        })
    };
    let (mut stdout, mut stderr) = (String::new(), String::new());
    // Why delivery ended the run, if it did.
    let mut cut = None;
    let mut deliver = |source, text: &str| {
        let held = stdout.len() + stderr.len();
        let delivered = match (output, source) {
            (Output::Json, OutputSource::Stdout) => hold(&mut stdout, held, text),
            (Output::Json, OutputSource::Stderr) => hold(&mut stderr, held, text),
            (Output::Text, OutputSource::Stdout) => write_output(io::stdout().lock(), text),
            (Output::Text, OutputSource::Stderr) => write_output(io::stderr().lock(), text),
        };
        delivered.inspect_err(|error| cut = Some(error.to_string()))
    };
    let result = match Client::local().run(request, owner, signer, input, &mut deliver) {
        Ok(result) => result,
        Err(TransientMailboxError::Launch(error)) => {
            let failure = Box::new(RunFailure::new(error, evidence).after(unsigned.or(cut)));
            return Err(with_delivered(failure, &stdout, &stderr, None));
        }
        Err(TransientMailboxError::Setup(error)) => return Err(Box::new(error)),
        // As a shell reports a writer whose reader left, such as `| head`.
        Err(TransientMailboxError::Exchange { source, .. })
            if source.kind() == io::ErrorKind::BrokenPipe =>
        {
            return Err(Box::new(ProgramExit(141)));
        }
        Err(TransientMailboxError::Exchange { source, stopped }) => {
            let failure = Box::new(MailboxRunFailure::new(
                source.to_string(),
                stopped.attempt_id,
                evidence,
            ));
            return Err(with_delivered(failure, &stdout, &stderr, None));
        }
    };
    let invocation = &result.invocation;
    let exit_status = invocation.exit_status();
    let (Some(status), Some(true)) = (exit_status, invocation.output_complete()) else {
        let reason = if exit_status.is_some() {
            "output withheld, only text can be released".to_owned()
        } else if invocation.outcome() == MailboxOutcome::Refused(MailboxReason::InvalidProtocol) {
            "refused: a machine that declares a typed reply is called, with \
             `machine run --detach` and then `machine call`"
                .to_owned()
        } else {
            format!("{:?}", invocation.outcome())
        };
        let failure = Box::new(MailboxRunFailure::new(
            format!("mailbox invocation {}: {reason}", invocation.attempt_id()),
            result.stopped.attempt_id,
            evidence,
        ));
        return Err(with_delivered(failure, &stdout, &stderr, exit_status));
    };
    let receipt = evidence
        .join(&result.stopped.attempt_id)
        .join("audit/execution.receipt");
    match output {
        Output::Text => writeln!(
            io::stderr(),
            "source: {}\nattempt: {}\nVM stopped; execution receipt: {}",
            source(&result.stopped),
            result.stopped.attempt_id,
            receipt.display()
        )?,
        Output::Json => {
            let mut report = json!({
                "status": "confirmed_stop", "attempt_id": result.stopped.attempt_id,
                "source": source(&result.stopped), "invocation_id": invocation.attempt_id(),
                "stdout": stdout, "stderr": stderr, "exit_status": status,
                "output_complete": true, "execution_receipt": receipt.display().to_string(),
            });
            if signer_enrolled {
                report["signer_enrolled"] = true.into();
            }
            Output::write_json(&report)?;
        }
    }
    if status == 0 {
        Ok(())
    } else {
        Err(Box::new(ProgramExit::from_status(status)))
    }
}

/// Text mode has streamed its output by the time a run fails; `--json` holds it,
/// so the failure report carries it, marked as not known to be whole.
fn with_delivered(error: Error, stdout: &str, stderr: &str, exit_status: Option<i32>) -> Error {
    if stdout.is_empty() && stderr.is_empty() && exit_status.is_none() {
        return error;
    }
    let mut fields = json!({"stdout": stdout, "stderr": stderr, "output_complete": false});
    if let Some(status) = exit_status {
        fields["exit_status"] = status.into();
    }
    WithFields::wrap(error, fields)
}

/// The most stdout and stderr together that the one `--json` report holds.
/// Runs without `--json` stream, and have no limit.
const JSON_OUTPUT_LIMIT: usize = 64 << 20;

/// Keep `text` for the report, or end the run: a cut report would look whole.
fn hold(stream: &mut String, held: usize, text: &str) -> io::Result<()> {
    if held + text.len() > JSON_OUTPUT_LIMIT {
        return Err(io::Error::other(
            "output passed 64 MiB, the most --json holds; machine run without --json to stream it",
        ));
    }
    stream.push_str(text);
    Ok(())
}

/// Control characters are escaped for a terminal, and only for one: data that
/// is redirected or piped is passed through.
fn write_output<W: io::Write + io::IsTerminal>(mut stream: W, text: &str) -> io::Result<()> {
    if stream.is_terminal() {
        stream.write_all(terminal_text(text).as_bytes())?;
    } else {
        stream.write_all(text.as_bytes())?;
    }
    stream.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_existing_file_or_folder_is_never_an_image() {
        // Tests run in the package's directory.
        for name in ["src", "Cargo.toml", "LICENSE", "src/main.rs"] {
            assert_eq!(image_name(Path::new(name)), None, "{name}");
        }
        for name in [
            "alpine",
            "alpine:3.21",
            "python:3.12-slim",
            "ghcr.io/a/b:v1",
        ] {
            assert_eq!(image_name(Path::new(name)), Some(name));
        }
    }

    #[test]
    fn dot_and_slash_paths_are_never_images() {
        for name in [
            ".",
            "..",
            "./alpine",
            "../alpine",
            "/alpine",
            "~/alpine",
            "alpine/",
            "alpine.tinymachine",
            "alpine.toml",
            "LICENSE/alpine",
        ] {
            assert_eq!(image_name(Path::new(name)), None, "{name}");
        }
    }

    #[test]
    fn detach_warm_and_pack_refuse_an_image() {
        #[derive(clap::Parser)]
        struct Cli {
            #[command(flatten)]
            args: Args,
        }
        let refused = |line: &str| {
            let cli = <Cli as clap::Parser>::try_parse_from(line.split(' ')).unwrap();
            cli.args.run(Output::Json).unwrap_err().to_string()
        };
        for option in ["--detach", "--require-warm", "--pack tools.tinypack"] {
            let error = refused(&format!("run {option} no-such-image"));
            let option = option.split(' ').next().unwrap();
            assert!(error.starts_with(&format!("{option} takes a ")), "{error}");
        }
        for line in [
            "run alpine -- echo",
            "run --pack tools.tinypack alpine -- echo",
        ] {
            let error = refused(line);
            assert!(error.contains("takes no arguments after --"), "{error}");
        }
        for target in ["absent.tinymachine", "src", "LICENSE", "-- LICENSE"] {
            let error = refused(&format!("run --pull {target}"));
            assert!(error.starts_with("--pull takes"), "{error}");
        }
    }

    #[test]
    fn a_failed_json_run_still_reports_what_was_delivered() {
        let failed = || -> Error { "teardown failed".into() };
        let error = with_delivered(failed(), "out", "", Some(3));
        let with = error.downcast_ref::<WithFields>().unwrap();
        assert_eq!(with.to_string(), "teardown failed");
        assert_eq!(
            with.fields,
            json!({"stdout": "out", "stderr": "", "exit_status": 3, "output_complete": false})
        );
        // Nothing delivered adds nothing to the report.
        assert!(!with_delivered(failed(), "", "", None).is::<WithFields>());
        // A program's own exit status is not a failure to report.
        let exited = with_delivered(Box::new(ProgramExit(3)), "out", "", Some(3));
        assert!(exited.is::<ProgramExit>());
    }

    #[test]
    fn a_json_report_holds_its_limit_and_not_a_byte_more() {
        let mut stream = String::new();
        assert!(hold(&mut stream, JSON_OUTPUT_LIMIT - 1, "a").is_ok());
        assert!(hold(&mut stream, JSON_OUTPUT_LIMIT - 1, "ab").is_err());
        assert_eq!(stream, "a");
    }
}
