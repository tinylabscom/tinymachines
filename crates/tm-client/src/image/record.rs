//! What a kept machine was made from, so that it is built only when that changes.

use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tm_oci::Image;

use crate::local::publish_with;
use crate::{MachineFile, OperatorTrust, PackageDigest};

/// Which file is at `path`, and whether it was written since. A user cannot set
/// the change time, so a rewrite shows.
fn state(path: &Path) -> io::Result<String> {
    let info = fs::metadata(path)?;
    Ok(format!(
        "{path:?} {} {} {} {}.{} {}.{}\n",
        info.dev(),
        info.ino(),
        info.len(),
        info.mtime(),
        info.mtime_nsec(),
        info.ctime(),
        info.ctime_nsec()
    ))
}

/// Everything a machine for `image` is made from: the image, this program, the
/// keys that sign it, the build configuration and each file that names.
pub(super) fn inputs(image: &Image, config: &Path, keys: [&[u8]; 2]) -> io::Result<PackageDigest> {
    let text = fs::read_to_string(config)?;
    let table: toml::Table = toml::from_str(&text).map_err(io::Error::other)?;
    let root = config.parent().unwrap_or(Path::new("."));
    let mut all = format!("{config:?}\n{}\n", image.digest);
    all += &state(&std::env::current_exe()?)?;
    all += &state(&image.disk)?;
    let mut values: Vec<_> = table.values().collect();
    while let Some(value) = values.pop() {
        match value {
            toml::Value::Table(table) => values.extend(table.values()),
            toml::Value::Array(array) => values.extend(array),
            // A name that is no file, such as a publisher's, changes with the text.
            toml::Value::String(name) if root.join(name).is_file() => {
                all += &state(&root.join(name))?;
            }
            _ => {}
        }
    }
    let mut bytes = all.into_bytes();
    for part in [text.as_bytes(), &image.record, keys[0], keys[1]] {
        bytes.extend_from_slice(PackageDigest::of(part).to_string().as_bytes());
    }
    Ok(PackageDigest::of(&bytes))
}

#[derive(Serialize, Deserialize)]
struct Trust(PathBuf, String, u64);

#[derive(Serialize, Deserialize)]
struct Record {
    inputs: String,
    /// The signed disk and the machine, as they were written.
    outputs: String,
    application: String,
    base: String,
    input_base: String,
    memory_mib: u32,
    base_trust: Trust,
    pack_trust: Vec<Trust>,
}

/// The files that sit beside an image's disk.
pub(super) struct Kept {
    pub(super) pack: PathBuf,
    record: PathBuf,
}

impl Kept {
    pub(super) fn beside(disk: &Path) -> Self {
        Self {
            pack: disk.with_file_name("root.tinypack"),
            record: disk.with_file_name("machine.json"),
        }
    }

    fn outputs(&self, machine: &Path) -> io::Result<String> {
        Ok(state(&self.pack)? + &state(machine)?)
    }

    /// The machine made from `inputs`, if it is still here as written.
    pub(super) fn reuse(&self, inputs: PackageDigest) -> Option<MachineFile> {
        let record: Record = serde_json::from_slice(&fs::read(&self.record).ok()?).ok()?;
        let application: PackageDigest = record.application.parse().ok()?;
        let archive = self
            .record
            .with_file_name(format!("{application}.tinymachine"));
        if record.inputs != inputs.to_string() || record.outputs != self.outputs(&archive).ok()? {
            return None;
        }
        let trust = |Trust(snapshot, publisher, minimum_generation)| OperatorTrust {
            snapshot,
            publisher,
            minimum_generation,
        };
        Some(MachineFile {
            archive,
            application,
            base: record.base.parse().ok()?,
            input_base: record.input_base.parse().ok()?,
            memory_mib: record.memory_mib,
            base_trust: trust(record.base_trust),
            pack_trust: record.pack_trust.into_iter().map(trust).collect(),
        })
    }

    pub(super) fn remember(&self, inputs: PackageDigest, machine: &MachineFile) -> io::Result<()> {
        let trust = |trust: &OperatorTrust| {
            Trust(
                trust.snapshot.clone(),
                trust.publisher.clone(),
                trust.minimum_generation,
            )
        };
        let record = Record {
            inputs: inputs.to_string(),
            outputs: self.outputs(&machine.archive)?,
            application: machine.application.to_string(),
            base: machine.base.to_string(),
            input_base: machine.input_base.to_string(),
            memory_mib: machine.memory_mib,
            base_trust: trust(&machine.base_trust),
            pack_trust: machine.pack_trust.iter().map(trust).collect(),
        };
        let bytes = serde_json::to_vec(&record).map_err(io::Error::other)?;
        replace(&self.record, |file| io::Write::write_all(file, &bytes))
    }
}

/// Put what `write` makes at `path`, whole, in place of what is there.
pub(super) fn replace<T>(
    path: &Path,
    write: impl FnOnce(&mut fs::File) -> io::Result<T>,
) -> io::Result<T> {
    match fs::remove_file(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => publish_with(path, write),
    }
}
