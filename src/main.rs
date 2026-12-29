//! TinyMachines host command-line entry point.

mod commands;
mod error;
mod local;
mod output;

use std::io::Write as _;
use std::process::ExitCode;

fn main() -> ExitCode {
    // Before anything else: the sandbox needs a single-threaded process that
    // still owns its own /proc files, and it holds no secret.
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
    // First, before any key, input or guest memory is in this process.
    #[cfg(unix)]
    if let Err(error) = tm_client::protect_own_memory() {
        let _ = writeln!(
            std::io::stderr(),
            "could not keep this process out of crash dumps: {error}"
        );
        return ExitCode::FAILURE;
    }
    #[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
    {
        let mut args = std::env::args_os().skip(1);
        let mode = args.next();
        if mode
            .as_ref()
            .is_some_and(|arg| arg == tm_client::NATIVE_WORKER_ARG)
        {
            return if args.next().is_none() && tm_client::run_native_worker().is_ok() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            };
        }
        if mode.is_some_and(|arg| arg == tm_client::WARM_JANITOR_ARG) {
            return if tm_client::run_warm_janitor(args) {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            };
        }
    }
    let (command, name) = commands::Cli::from_process();
    let output = command.output();
    match tm_telemetry::init()
        .map_err(error::Error::from)
        .and_then(|telemetry| {
            let result = command.run(&name);
            telemetry.finish();
            result
        }) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            if let Some(&error::ProgramExit(code)) = error.downcast_ref() {
                return ExitCode::from(code);
            }
            if let Err(report_error) = output.failure(&error) {
                // A closed stderr must not turn the failure into a panic.
                let _ = writeln!(std::io::stderr(), "{report_error}");
            }
            ExitCode::FAILURE
        }
    }
}
