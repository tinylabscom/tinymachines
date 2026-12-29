//! Scaffold a project or initialize the local evidence state.

use std::path::PathBuf;

use crate::{error::Error, output::Output};
use serde_json::json;
use tm_client::Client;

use crate::local::Evidence;
#[derive(clap::Args)]
pub(super) struct Args {
    /// New project directory. Without it, only prepare this host's evidence signer.
    project: Option<PathBuf>,
}

impl Args {
    pub(super) fn run(self, output: Output) -> Result<(), Error> {
        if let Some(project) = self.project {
            Client::local().init_project(&project)?;
            return output.summary(
                format_args!(
                    "created project at {}\nRun it with: tinymachine machine run {}",
                    project.display(),
                    project.display()
                ),
                || json!({"status": "created", "project": project, "definition": project.join("tinymachine.toml")}),
            );
        }
        initialize_evidence(output)
    }
}

fn initialize_evidence(output: Output) -> Result<(), Error> {
    let evidence = Evidence::open()?;
    output.summary(
        format_args!(
            "local evidence ready: {}\nverification key: {}",
            evidence.root.display(),
            evidence.public_key.display(),
        ),
        || {
            json!({
                "status": "initialized",
                "evidence": evidence.root.display().to_string(),
                "evidence_public_key": evidence.public_key.display().to_string(),
            })
        },
    )
}
