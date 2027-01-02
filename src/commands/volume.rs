//! Named volumes on this host.

use std::io::{self, Write};

use clap::Subcommand;
use serde_json::json;
use tm_client::Volume;

use crate::{error::Error, output::Output};

#[derive(clap::Args)]
pub(super) struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Make an empty volume with its own key.
    Create {
        name: String,
        /// Bytes, or a number with K, M, G or T (powers of 1024).
        #[arg(long, value_parser = size)]
        size: u64,
    },
    /// List volumes.
    Ls,
    /// Destroy a volume, its data and its key. This cannot be undone.
    Rm { name: String },
}

fn size(text: &str) -> Result<u64, String> {
    let (digits, shift) = match text.strip_suffix(['K', 'M', 'G', 'T']) {
        Some(digits) => {
            let unit = text.as_bytes()[digits.len()];
            let shift = match unit {
                b'K' => 10,
                b'M' => 20,
                b'G' => 30,
                _ => 40,
            };
            (digits, shift)
        }
        None => (text, 0),
    };
    digits
        .parse::<u64>()
        .ok()
        .and_then(|number| number.checked_mul(1 << shift))
        .ok_or_else(|| "a size is a number of bytes, or one with K, M, G or T".to_owned())
}

fn value(volume: &Volume) -> serde_json::Value {
    json!({"name": volume.name, "id": volume.id, "size": volume.size})
}

impl Args {
    pub(super) fn run(self, output: Output) -> Result<(), Error> {
        match self.command {
            Command::Create { name, size } => {
                let volume = tm_client::create_volume(&name, size)?;
                output.summary(format_args!("created volume {name}"), || value(&volume))
            }
            Command::Rm { name } => {
                let volume = tm_client::remove_volume(&name)?;
                output.summary(format_args!("removed volume {name}"), || value(&volume))
            }
            Command::Ls => {
                let volumes = tm_client::volumes()?;
                if matches!(output, Output::Json) {
                    let volumes: Vec<_> = volumes.iter().map(value).collect();
                    return Output::write_json(&json!({ "volumes": volumes }));
                }
                let mut out = io::stdout().lock();
                for volume in volumes {
                    writeln!(out, "{}\t{} bytes", volume.name, volume.size)?;
                }
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::size;

    #[test]
    fn sizes_are_bytes_or_binary_units_and_never_wrap() {
        assert_eq!(size("4096"), Ok(4096));
        assert_eq!(size("4K"), Ok(4096));
        assert_eq!(size("2G"), Ok(2 << 30));
        assert_eq!(size("1T"), Ok(1 << 40));
        for bad in ["", "G", "2g", "-1", "1.5G", "99999999999T"] {
            assert!(size(bad).is_err(), "{bad}");
        }
    }
}
