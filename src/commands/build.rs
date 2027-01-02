//! CLI adapter for the local signed development build operation.

use std::path::{Path, PathBuf};

use serde_json::json;
use tm_client::{BuildOverrides, Client};

use crate::{
    error::Error,
    local::{publish_with, unused_output},
    output::Output,
};

#[derive(clap::Args)]
pub(super) struct Args {
    /// Directory containing tinymachine.toml, or an explicit definition file.
    #[arg(default_value = ".")]
    project: PathBuf,
    /// Override the local operator's owner-build.toml.
    #[arg(long)]
    config: Option<PathBuf>,
    /// New signed archive. Defaults to the project directory's name, here,
    /// with `.tinymachine` added. Never overwrites a file.
    #[arg(long, short)]
    output: Option<PathBuf>,
    /// Override the project memory request in MiB before sealing.
    #[arg(long)]
    memory_mib: Option<std::num::NonZeroU32>,
    /// Select an independently provisioned base by name, or `default`.
    #[arg(long)]
    base: Option<String>,
    /// Select an operator-provisioned pack by name. Repeat to set composition order.
    #[arg(long = "pack")]
    packs: Vec<String>,
}

impl Args {
    pub(super) fn run(self, output: Output) -> Result<(), Error> {
        let path = match self.output {
            Some(path) => path,
            None => default_output(&self.project)?,
        };
        unused_output(&path)?;
        let config = match self.config {
            Some(config) => config,
            #[cfg(unix)]
            None => crate::local::operator_profile("owner-build.toml")?,
            #[cfg(not(unix))]
            None => return Err("managed builds require Apple Silicon macOS".into()),
        };
        #[cfg(unix)]
        let key = super::project::default_signing_key(&config)?;
        #[cfg(not(unix))]
        let key: Option<Vec<u8>> = None;
        #[cfg(unix)]
        let packs =
            super::project::fetch_project_packs(&self.packs, &[], &self.project, &config, output)?;
        #[cfg(not(unix))]
        let packs = self.packs;
        let built = Client::local().build_with(
            &self.project,
            &config,
            &std::env::current_exe()?,
            BuildOverrides {
                memory_mib: self.memory_mib,
                base: self.base.as_deref(),
                packs: (!packs.is_empty()).then_some(packs.as_slice()),
                app_signing_key: key.as_deref(),
            },
        )?;
        let tm_client::BuiltApplication {
            machine: mut built,
            provenance,
            ..
        } = built;
        #[cfg(unix)]
        let enrolled = key.is_some() && super::project::enroll(output)?.1;
        #[cfg(not(unix))]
        let enrolled = false;
        let machine = publish_with(&path, |file| built.write_archive(file))?;
        let builder = provenance.builder.as_str();
        let source = hex(&provenance.source);
        let lock = hex(&provenance.lock);
        let toolchain = hex(&provenance.toolchain);
        let memory = built
            .memory_mib
            .map_or_else(|| "backend default".to_owned(), |m| format!("{m} MiB"));
        output.summary(format_args!(
            "built {} using {builder}\nmachine: sha384:{}\napplication: sha384:{}\ninput base: sha384:{}\nbase: sha384:{}\nentrypoint: sha384:{}\nsource: sha384:{source}\nlock: sha384:{lock}\ntoolchain: sha384:{toolchain}\nmemory request: {memory}",
            path.display(), machine, built.application, built.input_base, built.base, built.entrypoint,
        ), || {
            let mut report = json!({
            "status": "built", "path": path.display().to_string(), "builder": builder,
            "application": format!("sha384:{}", built.application), "base": format!("sha384:{}", built.base),
            "machine": format!("sha384:{machine}"),
            "entrypoint": format!("sha384:{}", built.entrypoint), "source": format!("sha384:{source}"),
            "lock": format!("sha384:{lock}"), "toolchain": format!("sha384:{toolchain}"),
            "memory_mib": built.memory_mib,
            "input_base": format!("sha384:{}", built.input_base),
            });
            if enrolled {
                report["signer_enrolled"] = true.into();
            }
            report
        })
    }
}

/// `<project directory>.tinymachine` in the current directory.
fn default_output(project: &Path) -> Result<PathBuf, Error> {
    let project = project.canonicalize()?;
    let directory = if project.is_dir() {
        Some(project.as_path())
    } else {
        project.parent()
    };
    let mut name = directory
        .and_then(Path::file_name)
        .ok_or("the project directory has no name; pass --output")?
        .to_owned();
    name.push(".tinymachine");
    Ok(name.into())
}

fn hex(digest: &[u8; 48]) -> String {
    use std::fmt::Write;
    let mut text = String::with_capacity(64);
    for byte in digest {
        let _ = write!(text, "{byte:02x}");
    }
    text
}
