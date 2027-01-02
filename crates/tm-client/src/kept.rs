//! What a kept machine was made from, so that it is built only when that changes.

use std::ffi::OsString;
use std::fs::{self, File};
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::local::publish_with;
use crate::{
    BuildEvidenceError, Client, MachineFile, OperatorTrust, PackageDigest, ProgramSelection,
};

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

/// Everything a machine is made from: this program, `parts`, `files`, the build
/// configuration and each file that names.
pub(crate) fn inputs(config: &Path, files: &[&Path], parts: &[&[u8]]) -> io::Result<PackageDigest> {
    let text = fs::read_to_string(config)?;
    let table: toml::Table = toml::from_str(&text).map_err(io::Error::other)?;
    let root = config.parent().unwrap_or(Path::new("."));
    let mut all = format!("{config:?}\n");
    all += &state(&std::env::current_exe()?)?;
    for file in files {
        all += &state(file)?;
    }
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
    for part in [text.as_bytes()].iter().chain(parts) {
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

/// A record beside a kept machine, and the signed pack it was made with, if the
/// machine's own.
pub(crate) struct Kept {
    pub(crate) record: PathBuf,
    pub(crate) pack: Option<PathBuf>,
}

impl Kept {
    fn outputs(&self, machine: &Path) -> io::Result<String> {
        let pack = self.pack.as_deref().map(state).transpose()?;
        Ok(pack.unwrap_or_default() + &state(machine)?)
    }

    /// The machine made from `inputs`, if it is still here as written.
    fn recorded(&self, inputs: PackageDigest) -> Option<MachineFile> {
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

    /// The recorded machine, in use while the returned file is open. Its parent base
    /// is checked again here, since expiry changes no file; launching checks the rest.
    pub(crate) fn reuse(
        &self,
        config: &Path,
        inputs: PackageDigest,
    ) -> Result<Option<(MachineFile, File)>, BuildEvidenceError> {
        let Some(machine) = self.recorded(inputs) else {
            return Ok(None);
        };
        tm_build::check_base(config, machine.input_base)?;
        // A run that has since removed it leaves this one to build it again.
        let Ok(in_use) = File::open(&machine.archive) else {
            return Ok(None);
        };
        in_use.lock_shared().map_err(BuildEvidenceError::Io)?;
        Ok(Some((machine, in_use)))
    }

    pub(crate) fn remember(&self, inputs: PackageDigest, machine: &MachineFile) -> io::Result<()> {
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
pub(crate) fn replace<T>(
    path: &Path,
    write: impl FnOnce(&mut fs::File) -> io::Result<T>,
) -> io::Result<T> {
    match fs::remove_file(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => publish_with(path, write),
    }
}

/// The machine a command was last sealed into, in the directory that keeps it.
pub struct KeptProgram {
    kept: Kept,
    config: PathBuf,
    inputs: PackageDigest,
}

impl Client {
    /// Look in `dir` for the machine that `words` and `env` were sealed into with
    /// `selection`, to use it again while nothing it was made from has changed.
    ///
    /// # Errors
    /// Refuses an unreadable build configuration or a file it names.
    pub fn kept_program(
        &self,
        (words, env): (&[OsString], &[String]),
        owner_config: &Path,
        selection: &ProgramSelection<'_>,
        dir: &Path,
    ) -> Result<KeptProgram, BuildEvidenceError> {
        let io = BuildEvidenceError::Io;
        // The record keeps paths, which the next run may read from elsewhere.
        let config = fs::canonicalize(owner_config).map_err(io)?;
        let first = words.first().map(Path::new);
        let words: Vec<_> = words.iter().map(|word| word.as_encoded_bytes()).collect();
        let command = serde_json::to_vec(&(
            words,
            env,
            selection.packs,
            selection.base,
            selection.memory_mib,
        ))
        .map_err(|error| io(error.into()))?;
        // A first word that names a file may be the script to seal.
        let script: Vec<&Path> = first.filter(|path| path.is_file()).into_iter().collect();
        let inputs = inputs(
            &config,
            &script,
            &[&command, selection.app_signing_key.unwrap_or_default()],
        )
        .map_err(io)?;
        Ok(KeptProgram {
            kept: Kept {
                record: dir.join("machine.json"),
                pack: None,
            },
            config,
            inputs,
        })
    }
}

impl KeptProgram {
    /// The kept machine, in use while the returned file is open, if it is still good.
    ///
    /// # Errors
    /// Refuses a parent base that is no longer trusted.
    pub fn reuse(&self) -> Result<Option<(MachineFile, File)>, BuildEvidenceError> {
        self.kept.reuse(&self.config, self.inputs)
    }

    /// Record that `machine` is what this command seals into.
    pub fn remember(&self, machine: &MachineFile) {
        // Only saves the next run the work, so failing to is no reason to stop.
        let _ = self.kept.remember(self.inputs, machine);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image::tests::Home;
    use crate::local::keep;
    use crate::{Program, Signer};

    #[test]
    fn a_command_reuses_its_machine_until_something_changes() {
        let home = Home::new("command");
        let config = home.0.join("owner.toml");
        // A base that takes a program with no pack, unlike the image one.
        let boot_key = fs::read(home.0.join("boot.key")).unwrap();
        let initramfs = crate::packs::tests::cpio(&[("init", 0o100_755, b"init")]);
        let provenance = PackageDigest::of(b"provenance");
        let arch = crate::image::host().unwrap();
        let boot =
            tm_runtime::boot::seal_fixture_for(arch, b"kernel", &initramfs, provenance, &boot_key)
                .unwrap();
        let base = tm_runtime::boot::digest(&boot).unwrap();
        fs::write(home.0.join("image.boot"), boot).unwrap();
        let text = fs::read_to_string(&config).unwrap();
        let text = text.replace(&home.1.to_string(), &base.to_string());
        fs::write(&config, text.replace("'absent'", "'image.boot'")).unwrap();
        let script = home.0.join("script");
        fs::write(&script, "#!/bin/sh\n").unwrap();
        let words = [script.clone().into_os_string()];
        let env: [String; 0] = [];
        let key = tm_keys::generate().unwrap();
        assert!(Signer::load(&key).is_ok());
        let selection = ProgramSelection {
            app_signing_key: Some(&key),
            ..ProgramSelection::default()
        };
        let client = Client::at(&home.0);
        let look = |env: &[String]| {
            client
                .kept_program((&words, env), &config, &selection, &home.0)
                .unwrap()
        };

        let first = look(&env);
        assert!(first.reuse().unwrap().is_none());
        let program = Program::Words {
            words: &words,
            env: &env,
        };
        let mut sealed = client.seal_program(program, &config, selection).unwrap();
        let archive = home.0.join(format!("{}.tinymachine", sealed.application));
        keep(&home.0, &archive, |file| {
            sealed.write_archive(file).map(drop)
        })
        .unwrap();
        let machine = MachineFile {
            memory_mib: sealed.launch_memory_mib(),
            archive,
            application: sealed.application,
            base: sealed.base,
            input_base: sealed.input_base,
            base_trust: sealed.base_trust,
            pack_trust: sealed.pack_trust,
        };
        first.remember(&machine);
        assert_eq!(look(&env).reuse().unwrap().unwrap().0, machine);

        assert!(look(&["A=1".into()]).reuse().unwrap().is_none());
        fs::write(&script, "#!/bin/sh\nexit 1\n").unwrap();
        assert!(look(&env).reuse().unwrap().is_none());
    }
}
