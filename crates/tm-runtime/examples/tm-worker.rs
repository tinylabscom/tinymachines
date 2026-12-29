//! The smallest embedding program: be the sandboxed worker that runs a guest.
//!
//! A program that launches machines passes its own path as the worker and calls
//! this first. The native tests use this one. It needs the hypervisor
//! entitlement in `crates/tm-vmm/examples/hvf.entitlements`.

use std::process::ExitCode;

fn main() -> ExitCode {
    #[cfg(target_os = "linux")]
    {
        let mut args = std::env::args_os().skip(1);
        if args
            .next()
            .is_some_and(|arg| arg == tm_runtime::SANDBOX_SETUP_ARG)
        {
            return ExitCode::from(tm_runtime::run_sandbox_setup(args));
        }
    }
    let mut args = std::env::args_os().skip(1);
    if args
        .next()
        .is_some_and(|arg| arg == tm_runtime::launch::WARM_JANITOR_ARG)
        && tm_runtime::launch::run_warm_janitor(args)
    {
        return ExitCode::SUCCESS;
    }
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    if std::env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == tm_runtime::mailbox::NATIVE_WORKER_ARG)
        && tm_runtime::mailbox::run_native_worker().is_ok()
    {
        return ExitCode::SUCCESS;
    }
    ExitCode::FAILURE
}
