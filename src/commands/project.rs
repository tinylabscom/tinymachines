//! Running a project folder: build it, sign it with this machine's own key,
//! and launch it through the same verification and admission as a file.

use std::ffi::OsString;
use std::fs;
use std::io::{self, IsTerminal as _};
use std::path::{Path, PathBuf};

use serde_json::json;
use tm_client::{
    BuildOverrides, Client, LaunchRequest, LaunchTrust, LocalBackend, LocalPolicy, LocalRun,
    MAX_KEY_BYTES, ModelGrant, OperatorTrust, PackPublisher, PackageDigest, Program,
    ProgramSelection, SealedMachine, TrustSource, add_pack, add_published_pack, choose_word,
    claimed_applications, pack_names, read_bounded,
};

use super::reply::read_input;
use super::run::{launch, piped_input};
use crate::local::run_config;
use crate::local::{
    Evidence, app_signing_key, developer_dir, enroll_developer, operator_profile, publish_with,
};
use crate::{
    error::{Error, WithFields},
    output::Output,
};

/// The `--pack` and `--key` values given to `machine run`.
pub(super) struct Packs {
    pub(super) packs: Vec<String>,
    pub(super) keys: Vec<PathBuf>,
}

impl Packs {
    /// Download and install each published pack named and not yet installed.
    fn fetch(&self, config: &Path, output: Output) -> Result<(), Error> {
        pack_names(config, &self.packs)?;
        for pack in self.packs.iter().filter(|p| !p.ends_with(".tinypack")) {
            add_published_pack(pack, config, &mut |url, size| {
                if let Some(message) = downloading(pack, url, size, output) {
                    eprintln!("{message}");
                }
            })?;
        }
        Ok(())
    }

    /// Install the pack files and return every pack's name, in order.
    fn add(&self, config: &Path, output: Output) -> Result<Vec<String>, Error> {
        let mut names = pack_names(config, &self.packs)?;
        let keys = self
            .keys
            .iter()
            .map(|key| read_bounded(key, MAX_KEY_BYTES))
            .collect::<io::Result<Vec<_>>>()?;
        for (pack, name) in self.packs.iter().zip(&mut names) {
            if pack.ends_with(".tinypack") {
                // What was installed, should the file have changed since it was read.
                *name = add_pack(Path::new(pack), config, &keys, &mut |asked| {
                    ask(asked, output)
                })?;
            }
        }
        Ok(names)
    }
}

/// What a person is told before a pack is fetched.
fn downloading(pack: &str, url: &str, size: u64, output: Output) -> Option<String> {
    let megabytes = size / 1_000_000;
    matches!(output, Output::Text)
        .then(|| format!("Downloading pack {pack} ({megabytes} MB) from {url}"))
}

/// Trust on first use: only a person at a terminal can say yes.
fn ask(asked: &PackPublisher, output: Output) -> io::Result<bool> {
    let PackPublisher {
        pack,
        publisher,
        key_id,
    } = asked;
    if !matches!(output, Output::Text) || !io::stdin().is_terminal() || !io::stderr().is_terminal()
    {
        return Err(io::Error::other(format!(
            "publisher {publisher:?} of pack {pack} is not trusted on this machine; \
             pass --key with its public key file"
        )));
    }
    eprint!("New publisher {publisher:?}, pack {pack}\nkey SHA-384: {key_id}\nTrust it? [y/N] ");
    let mut answer = String::new();
    io::stdin().read_line(&mut answer)?;
    Ok(matches!(answer.trim(), "y" | "Y" | "yes"))
}

fn owner_config(config: Option<PathBuf>) -> io::Result<PathBuf> {
    config.map_or_else(|| operator_profile("owner-build.toml"), Ok)
}

fn announce(doing: &str, output: Output) {
    if matches!(output, Output::Text) {
        eprintln!("{doing} and signing it with this machine's key.");
    }
}

/// Build `project` and run it. Its program gets `input`, or what
/// was piped to this command, as its standard input.
pub(super) fn run(
    project: &Path,
    config: Option<PathBuf>,
    packs: &Packs,
    input: Option<&Path>,
    output: Output,
) -> Result<(), Error> {
    announce(
        &format!("Building {} from source", project.display()),
        output,
    );
    let input = input.map(read_input).transpose()?;
    let config = owner_config(config)?;
    packs.fetch(&config, output)?;
    let names = packs.add(&config, output)?;
    let key = app_signing_key()?;
    let built = Client::local().build_with(
        project,
        &config,
        &std::env::current_exe()?,
        BuildOverrides {
            app_signing_key: Some(&key),
            packs: (!names.is_empty()).then_some(names.as_slice()),
            ..BuildOverrides::default()
        },
    )?;
    launch_built(
        built.machine,
        built.model_credential,
        &config,
        input,
        output,
    )
}

/// Seal a pack's application or a `#!` script, building nothing, and run it.
pub(super) fn run_words(
    words: &[OsString],
    env: &[String],
    config: Option<PathBuf>,
    packs: &Packs,
    input: Option<&Path>,
    output: Output,
) -> Result<(), Error> {
    let config = owner_config(config)?;
    // What a published pack offers can only be read once it is here.
    packs.fetch(&config, output)?;
    refuse_early(words, env, &config, packs)?;
    let shown = Path::new(&words[0]).display();
    announce(&format!("Sealing {shown}"), output);
    let input = input.map(read_input).transpose()?;
    let names = packs.add(&config, output)?;
    let key = app_signing_key()?;
    let built = Client::local().seal_program(
        Program::Words { words, env },
        &config,
        ProgramSelection {
            packs: &names,
            app_signing_key: Some(&key),
            ..ProgramSelection::default()
        },
    )?;
    launch_built(built, None, &config, input, output)
}

/// Refuse a mistyped command before any pack is installed or publisher trusted.
/// Sealing decides again, from what each pack's publisher signed.
fn refuse_early(
    words: &[OsString],
    env: &[String],
    config: &Path,
    packs: &Packs,
) -> Result<(), Error> {
    choose_word(words, env, &claimed_applications(config, &packs.packs)?)?;
    Ok(())
}

/// Sign with this machine's trust, keep the archive, and launch it.
fn launch_built(
    mut built: SealedMachine,
    model_credential: Option<PathBuf>,
    config: &Path,
    input: Option<Vec<u8>>,
    output: Output,
) -> Result<(), Error> {
    let worker = std::env::current_exe()?;
    let owner = read_bounded(config, 64 * 1024)?;
    let root = config
        .parent()
        .ok_or("the build configuration has no directory")?;
    let backend = owner_backend(&owner, root)?;
    #[cfg(target_os = "linux")]
    tm_client::use_fast_cores();
    // Only after the build succeeds: a failed one must not change what is trusted.
    let (trust, enrolled) = enroll_developer()?;
    if enrolled && matches!(output, Output::Text) {
        eprintln!("This machine now trusts its own signer for the folders you run.");
    }
    // The trust change stands even if the run then fails, so both reports say it.
    let ran = || -> Result<(), Error> {
        let input = match input {
            Some(input) => input,
            None => piped_input()?,
        };
        let dir = developer_dir()?;
        let archive = dir.join(format!("{}.tinymachine", built.application));
        // Only the newest build is kept.
        for entry in fs::read_dir(&dir)? {
            let path = entry?.path();
            if path != archive && path.extension() == Some("tinymachine".as_ref()) {
                fs::remove_file(path)?;
            }
        }
        match publish_with(&archive, |file| built.write_archive(file)) {
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            written => {
                written?;
            }
        }
        let evidence = Evidence::open()?;
        let model = model_credential
            .as_deref()
            .map(ModelGrant::anthropic)
            .transpose()?;
        let packs: Vec<_> = built.pack_trust.iter().map(source).collect();
        launch(
            &LaunchRequest {
                application: &archive,
                boot_bundle: None,
            },
            &LocalRun {
                trust: LaunchTrust {
                    packs: &packs,
                    expected_application: built.application,
                    expected_boot_bundle: Some(built.base),
                    application: TrustSource {
                        snapshot: &trust,
                        publisher: "fixture",
                        minimum_generation: 1,
                    },
                    boot_bundle: source(&built.base_trust),
                },
                policy: LocalPolicy {
                    digest: PackageDigest::of(&owner),
                    max_vcpus: 1,
                    max_memory_mib: built.launch_memory_mib(),
                    backend,
                },
                evidence_root: &evidence.root,
                evidence_key: &evidence.key,
                worker: &worker,
                model: model.as_ref(),
                warm: Default::default(),
                ahead: Default::default(),
            },
            &input,
            output,
            enrolled,
        )
    };
    ran().map_err(|error| {
        if enrolled {
            WithFields::wrap(error, json!({"signer_enrolled": true}))
        } else {
            error
        }
    })
}

fn source(trust: &OperatorTrust) -> TrustSource<'_> {
    TrustSource {
        snapshot: &trust.snapshot,
        publisher: &trust.publisher,
        minimum_generation: trust.minimum_generation,
    }
}

/// The backend for what `owner-build.toml` seals: its `[firecracker]` pin on
/// Linux, else HVF. The rest of that file is the builder's to check.
fn owner_backend(config: &[u8], root: &Path) -> Result<LocalBackend, Error> {
    #[derive(serde::Deserialize)]
    struct Owner {
        firecracker: Option<run_config::Firecracker>,
    }
    let owner: Owner = toml::from_str(std::str::from_utf8(config)?)
        .map_err(|_| "invalid [firecracker] in the build configuration")?;
    Ok(run_config::backend(owner.firecracker.as_ref(), root))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tm_client::FirecrackerSandbox;

    #[test]
    fn only_a_person_is_told_of_a_download() {
        let told = downloading("python", "https://a/p", 67_119_290, Output::Text);
        assert_eq!(
            told.as_deref(),
            Some("Downloading pack python (67 MB) from https://a/p")
        );
        assert!(downloading("python", "https://a/p", 1, Output::Json).is_none());
    }

    #[test]
    fn the_owner_config_pins_the_vmm_for_what_it_builds() {
        let root = Path::new("/operator");
        let owner = "workload_base = 'base'\n[builder.trust]\nsnapshot = 'x'\n";
        assert_eq!(
            owner_backend(owner.as_bytes(), root).unwrap(),
            LocalBackend::Hvf
        );
        let pin = PackageDigest::of(b"firecracker");
        let pinned = format!("{owner}[firecracker]\nprogram = 'bin/fc'\nsha384 = '{pin}'\n");
        assert_eq!(
            owner_backend(pinned.as_bytes(), root).unwrap(),
            LocalBackend::Firecracker {
                program: root.join("bin/fc"),
                digest: pin,
                sandbox: FirecrackerSandbox::Namespaces,
            }
        );
        let unpinned = format!("{owner}[firecracker]\nprogram = 'bin/fc'\n");
        assert!(owner_backend(unpinned.as_bytes(), root).is_err());
    }
}
