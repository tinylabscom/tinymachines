//! CLI translation for keeping one machine warm.

use std::path::PathBuf;

use crate::{error::Error, local::run_config::Settings, output::Output};

#[derive(clap::Args)]
pub(super) struct Args {
    /// The signed `.tinymachine` file to keep warm, until this command is stopped.
    machine: PathBuf,
    /// The run configuration to use instead of the one installed on this machine.
    #[arg(long)]
    config: Option<PathBuf>,
    #[command(flatten)]
    settings: Settings,
}

impl Args {
    #[cfg(not(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64"))))]
    pub(super) fn run(self, _output: Output) -> Result<(), Error> {
        let _ = (self.machine, self.config, self.settings);
        Err("keeping a machine warm requires Linux or Apple Silicon macOS".into())
    }

    #[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
    pub(super) fn run(self, output: Output) -> Result<(), Error> {
        use serde_json::json;
        use tm_client::{Client, WarmError};

        use crate::error::RunFailure;
        use crate::local::{warm_name, warm_root};

        warm_root()?;
        let name = warm_name(&self.machine)
            .ok_or_else(|| format!("no machine at {}", self.machine.display()))?;
        let from = (self.config.as_deref(), self.settings);
        super::run::with_launch_config(&self.machine, from, Default::default(), |request, owner| {
            let ended = Client::local().keep_warm(&request, &owner, &name, |ready| {
                let millis = ready.prepared.as_millis();
                // Losing the terminal is no reason to stop serving launches.
                let _ = output.summary(
                    format_args!(
                        "warm: a VM is waiting (prepared in {millis} ms); stop with Ctrl-C\n\
                         base: {}\nsnapshot: {}",
                        ready.base, ready.snapshot
                    ),
                    || {
                        json!({
                            "status": "warm", "base": ready.base.to_string(),
                            "snapshot": ready.snapshot.to_string(),
                            "prepared_us": u64::try_from(ready.prepared.as_micros()).unwrap_or(u64::MAX),
                        })
                    },
                );
            });
            match ended {
                Ok(never) => match never {},
                Err(WarmError::Launch(error)) => {
                    Err(Box::new(RunFailure::new(error, owner.evidence_root)))
                }
                Err(error) => Err(Box::new(error)),
            }
        })
    }
}
