//! The smallest program that can set up our namespace sandbox. A program that
//! launches machines does this before anything else; the native tests use this
//! one.

use std::process::ExitCode;

fn main() -> ExitCode {
    #[cfg(target_os = "linux")]
    {
        let mut args = std::env::args_os().skip(1);
        if args
            .next()
            .is_some_and(|arg| arg == tm_vmm::backends::SANDBOX_SETUP_ARG)
        {
            return ExitCode::from(tm_vmm::backends::run_sandbox_setup(args));
        }
    }
    ExitCode::FAILURE
}
