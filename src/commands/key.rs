//! Signing keys the owner makes for publishers and bases.

use std::path::PathBuf;

use clap::Subcommand;
use serde_json::json;

use crate::{error::Error, output::Output};

#[derive(clap::Args)]
pub(super) struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Make an ML-DSA-87 signing key: NAME.key, which stays secret, and
    /// NAME.public, which you give out. On a Mac with a Secure Enclave the
    /// private key is held there and NAME.key works on that Mac only.
    Generate {
        /// Path and name for the two new files.
        name: PathBuf,
    },
}

impl Args {
    pub(super) fn run(self, output: Output) -> Result<(), Error> {
        let Command::Generate { name } = self.command;
        // Appended, not substituted: `v1.2` must not become `v1.key`.
        let with = |suffix| {
            let mut path = name.clone().into_os_string();
            path.push(suffix);
            PathBuf::from(path)
        };
        let (secret, public) = (with(".key"), with(".public"));
        let (id, storage) = tm_client::local::create_key(&secret, &public)?;
        output.summary(
            format_args!(
                "private key: {}\npublic key: {}\nkey id: {id}\nheld in: {storage}",
                secret.display(),
                public.display()
            ),
            || {
                json!({
                    "private_key": secret.display().to_string(),
                    "public_key": public.display().to_string(),
                    "key_id": id.to_string(), "storage": storage,
                })
            },
        )
    }
}
