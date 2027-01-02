//! Running a project folder, a script or a public image: build or seal it, sign it
//! with this machine's own key, and launch it through the same verification and
//! admission as a file.

use std::ffi::OsString;
use std::fs::File;
use std::io::{self, BufRead, IsTerminal as _};
use std::path::{Path, PathBuf};

use serde_json::json;
use std::num::NonZeroU32;
use tm_client::{
    BuildOverrides, Client, LaunchRequest, LaunchTrust, LocalPolicy, LocalRun, MAX_KEY_BYTES,
    MachineFile, ModelGrant, OperatorTrust, PackPublisher, PackageDigest, Program,
    ProgramSelection, SealedMachine, TrustSource, add_pack, add_published_pack, add_url_pack,
    choose_word, claimed_applications, ensure_set_up, pack_names, parse_url, project_packs,
    read_bounded,
};

use super::reply::read_input;
use super::run::{launch, piped_input};
use crate::local::run_config::{backend, owner_firecracker};
use crate::local::{
    DEVELOPER, Evidence, LocalTree, app_signing_key, developer_dir, enroll_developer, images_dir,
    keep, local_root, operator_profile,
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
    /// Install the pack files and return every pack's name, in order.
    fn add(&self, config: &Path, output: Output) -> Result<Vec<String>, Error> {
        let mut names = pack_names(config, &self.packs)?;
        let keys = read_keys(&self.keys)?;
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

/// Install each published or URL pack named and not yet installed, and update
/// those installed from the list. Returns the names to select the packs by: a
/// URL gives its entry's, and a file stays as given.
pub(super) fn fetch_packs(
    packs: &[String],
    keys: &[PathBuf],
    config: &Path,
    output: Output,
) -> Result<Vec<String>, Error> {
    if packs.is_empty() {
        return Ok(Vec::new());
    }
    pack_names(config, packs)?;
    let keys = read_keys(keys)?;
    let mut names = Vec::new();
    for pack in packs {
        if parse_url(pack)?.is_some() {
            names.push(add_url_pack(
                pack,
                config,
                &keys,
                &mut |asked| ask(asked, output),
                &mut |url| {
                    if matches!(output, Output::Text) {
                        eprintln!("Downloading a pack from {url}");
                    }
                },
            )?);
            continue;
        }
        names.push(pack.clone());
        if pack.ends_with(".tinypack") {
            continue;
        }
        let update = add_published_pack(pack, config, &mut |url, size| {
            downloading(pack, url, size, output);
        })?;
        // On standard error whatever the output, which stays machine-readable.
        match update {
            Some(Ok((old, new))) => eprintln!("Updated pack {pack} from {old} to {new}"),
            Some(Err(why)) => eprintln!("Warning: pack {pack} was not updated: {why}"),
            None => {}
        }
    }
    Ok(names)
}

/// [`fetch_packs`] for what a build of `project` takes: `named`, or else what
/// the project asks for. Returns the names in place of `named`.
pub(super) fn fetch_project_packs(
    named: &[String],
    keys: &[PathBuf],
    project: &Path,
    config: &Path,
    output: Output,
) -> Result<Vec<String>, Error> {
    if !named.is_empty() {
        return fetch_packs(named, keys, config, output);
    }
    let asked = project_packs(project)?;
    fetch_packs(&asked, keys, config, output)?;
    Ok(Vec::new())
}

fn read_keys(keys: &[PathBuf]) -> io::Result<Vec<Vec<u8>>> {
    keys.iter()
        .map(|key| read_bounded(key, MAX_KEY_BYTES))
        .collect()
}

/// Tell a person that a pack is about to be fetched.
fn downloading(pack: &str, url: &str, size: u64, output: Output) {
    if matches!(output, Output::Text) {
        let megabytes = size / 1_000_000;
        eprintln!("Downloading pack {pack} ({megabytes} MB) from {url}");
    }
}

/// Trust on first use: only a person at a terminal can say yes. The terminal
/// itself is read, so what is piped to the program is left to the program.
fn ask(asked: &PackPublisher, output: Output) -> io::Result<bool> {
    let PackPublisher {
        pack, publisher, ..
    } = asked;
    let nobody = || {
        io::Error::other(format!(
            "publisher {publisher:?} of pack {pack} is not trusted on this machine; \
             pass --key with its public key file to `machine run`, or add #<key ID> to its URL"
        ))
    };
    if !matches!(output, Output::Text) || !io::stderr().is_terminal() {
        return Err(nobody());
    }
    let mut terminal = std::fs::File::options()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|_| nobody())?;
    // A `y` typed while the pack downloaded is not an answer to this question.
    tm_client::discard_typed_ahead(&terminal)?;
    question(&mut terminal, asked)
}

/// Ask whether to trust the publisher; anything but a yes is a no.
fn question(terminal: &mut (impl io::Read + io::Write), asked: &PackPublisher) -> io::Result<bool> {
    let PackPublisher {
        pack,
        version,
        publisher,
        key_id,
    } = asked;
    write!(
        terminal,
        "New publisher {publisher:?}, pack {pack} {version}\nkey SHA-384: {key_id}\nTrust it? [y/N] "
    )?;
    let mut answer = String::new();
    io::BufReader::new(terminal).read_line(&mut answer)?;
    Ok(matches!(answer.trim(), "y" | "Y" | "yes"))
}

/// This machine's key for `build` and `package seal` to sign with, unless the build
/// configuration names one. A configuration that cannot be read is theirs to report.
pub(super) fn default_signing_key(config: &Path) -> Result<Option<Vec<u8>>, Error> {
    #[derive(serde::Deserialize)]
    struct Owner {
        app_signing_key: Option<PathBuf>,
    }
    let owner = read_bounded(config, 64 * 1024)
        .ok()
        .and_then(|raw| toml::from_slice::<Owner>(&raw).ok());
    match owner {
        Some(Owner {
            app_signing_key: None,
        }) => Ok(Some(app_signing_key()?)),
        _ => Ok(None),
    }
}

/// Trust this machine's own signer, and say so the first time. Returns the trust file
/// and whether this call wrote it.
pub(super) fn enroll(output: Output) -> io::Result<(PathBuf, bool)> {
    let (trust, enrolled) = enroll_developer()?;
    if enrolled && matches!(output, Output::Text) {
        eprintln!("This machine now trusts its own signer for the machines it builds.");
    }
    Ok((trust, enrolled))
}

/// Set this machine up, when it needs it, before an image or a pack is run
/// without `--config`.
fn set_up() -> Result<(), Error> {
    let config = local_root(LocalTree::Config)?.join("owner-build.toml");
    let warning = ensure_set_up(&config, &mut |url, size| {
        let megabytes = size.div_ceil(1_000_000);
        eprintln!("Setting up this machine: downloading {megabytes} MB from {url}");
    })?;
    // On standard error whatever the output, which stays machine-readable.
    if let Some(warning) = warning {
        eprintln!("Warning: {warning}");
    }
    Ok(())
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
    memory_mib: Option<NonZeroU32>,
    model_credential: Option<PathBuf>,
    input: Option<&Path>,
    output: Output,
) -> Result<(), Error> {
    // `owner-build.toml` may still name another key than the environment's.
    let environment = environment_model_credential(packs);
    check_model_credential(model_credential.as_deref().or(environment.as_deref()))?;
    announce(
        &format!("Building {} from source", project.display()),
        output,
    );
    let input = input.map(read_input).transpose()?;
    let config = owner_config(config)?;
    let mut packs = Packs {
        packs: packs.packs.clone(),
        keys: packs.keys.clone(),
    };
    let named = fetch_project_packs(&packs.packs, &packs.keys, project, &config, output)?;
    packs.packs = named;
    let names = packs.add(&config, output)?;
    let key = app_signing_key()?;
    let built = Client::local().build_with(
        project,
        &config,
        &std::env::current_exe()?,
        BuildOverrides {
            app_signing_key: Some(&key),
            packs: (!names.is_empty()).then_some(names.as_slice()),
            memory_mib,
            ..BuildOverrides::default()
        },
    )?;
    refuse_unused_memory(memory_mib, &built.machine)?;
    let added = model_credential.is_some() || built.model_credential.is_none();
    launch_built(
        |dir| kept(built.machine, dir),
        model_credential.or(built.model_credential).or(environment),
        added,
        &config,
        input,
        output,
    )
}

/// Seal a pack's application or a `#!` script, building nothing, and run it.
pub(super) fn run_words(
    (words, env): (&[OsString], &[String]),
    config: Option<PathBuf>,
    packs: &Packs,
    memory_mib: Option<NonZeroU32>,
    model_credential: Option<PathBuf>,
    input: Option<&Path>,
    output: Output,
) -> Result<(), Error> {
    let model_credential = model_credential.or_else(|| environment_model_credential(packs));
    check_model_credential(model_credential.as_deref())?;
    if config.is_none() && !packs.packs.is_empty() {
        set_up()?;
    }
    let config = owner_config(config)?;
    // What a published pack offers can only be read once it is here.
    let packs = &Packs {
        packs: fetch_packs(&packs.packs, &packs.keys, &config, output)?,
        keys: packs.keys.clone(),
    };
    refuse_early(words, env, &config, packs)?;
    let shown = Path::new(&words[0]).display();
    let input = input.map(read_input).transpose()?;
    let names = packs.add(&config, output)?;
    let key = app_signing_key()?;
    let selection = ProgramSelection {
        packs: &names,
        app_signing_key: Some(&key),
        memory_mib,
        ..ProgramSelection::default()
    };
    let dir = developer_dir()?;
    let last = Client::local().kept_program((words, env), &config, &selection, &dir)?;
    // Sealing and writing a pack's disk takes far longer than a launch.
    let (machine, in_use) = match last.reuse()? {
        Some((machine, in_use)) => (machine, Some(in_use)),
        None => {
            announce(&format!("Sealing {shown}"), output);
            let built =
                Client::local().seal_program(Program::Words { words, env }, &config, selection)?;
            refuse_unused_memory(memory_mib, &built)?;
            let (machine, in_use) = kept(built, &dir)?;
            last.remember(&machine);
            (machine, in_use)
        }
    };
    launch_built(
        |_| Ok((machine, in_use)),
        model_credential,
        true,
        &config,
        input,
        output,
    )
}

/// What a receipt records as the policy: the owner file's digest, unless the run
/// was also granted a key that the file does not name.
fn policy_digest(owner: &[u8], added_key: Option<&Path>) -> PackageDigest {
    match added_key {
        None => PackageDigest::of(owner),
        Some(key) => PackageDigest::of(
            &[
                owner,
                b"\0model_credential=",
                key.as_os_str().as_encoded_bytes(),
            ]
            .concat(),
        ),
    }
}

/// `TINYMACHINES_MODEL_CREDENTIAL`, which a run gets only when it names a pack.
fn environment_model_credential(packs: &Packs) -> Option<PathBuf> {
    std::env::var_os("TINYMACHINES_MODEL_CREDENTIAL")
        .filter(|path| !packs.packs.is_empty() && !path.is_empty())
        .map(PathBuf::from)
}

/// Refuse a bad key file before anything is downloaded, built or trusted.
fn check_model_credential(path: Option<&Path>) -> Result<(), Error> {
    path.map(ModelGrant::anthropic).transpose()?;
    Ok(())
}

/// A machine without a software disk boots one size only.
fn refuse_unused_memory(memory: Option<NonZeroU32>, built: &SealedMachine) -> Result<(), Error> {
    if memory.is_some() && !built.has_software_disk() {
        return Err("only a machine with a software disk takes --memory-mib".into());
    }
    Ok(())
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

/// What writes a build configuration with the base that images run on.
const MAKE_IMAGE_BASE: &str = if cfg!(target_os = "macos") {
    "`just builder` in a TinyMachines checkout makes one"
} else {
    "`just run` in a TinyMachines checkout makes one, in .fixtures/run: set TINYMACHINES_HOME to it"
};

/// Run the own command of the public image `name`. What an earlier run pulled is
/// used without the network, unless `fresh`.
pub(super) fn run_image(
    name: &str,
    fresh: bool,
    config: Option<PathBuf>,
    input: Option<&Path>,
    output: Output,
) -> Result<(), Error> {
    if let Err(error) = tm_oci::ImageReference::parse(name) {
        return Err(not_an_image(name, error));
    }
    // Ahead of the download and of any new key.
    let no_base = |why: String| {
        format!(
            "no file or folder is named {name}, and it cannot run as an image: {why}; \
             {MAKE_IMAGE_BASE}"
        )
    };
    if config.is_none() {
        set_up()?;
    }
    let config = owner_config(config).map_err(|error| no_base(error.to_string()))?;
    if !has_image_base(&read_bounded(&config, 64 * 1024)?)? {
        return Err(no_base(format!("{} has no base named image", config.display())).into());
    }
    let input = input.map(read_input).transpose()?;
    let arch = match std::env::consts::ARCH {
        "aarch64" => "arm64",
        "x86_64" => "amd64",
        arch => return Err(format!("images do not run on {arch}").into()),
    };
    let mut asked = false;
    let image = tm_oci::pull(name, arch, &images_dir()?, fresh, || {
        asked = true;
        if matches!(output, Output::Text) {
            eprintln!("Pulling {name} for {arch}");
        }
    })
    .map_err(|error| not_an_image(name, error))?;
    if matches!(output, Output::Text) {
        eprintln!("Running image {name} ({})", image.digest);
        if asked {
            eprintln!("It is what the registry names, but no publisher's signature was checked.");
        }
    }
    let (machine, in_use) = Client::local().seal_image(&image, &config)?;
    launch_built(
        |_| Ok((machine, Some(in_use))),
        None,
        false,
        &config,
        input,
        output,
    )
}

/// `error`, and where it means that `name` is no image, that it is no file either.
fn not_an_image(name: &str, error: tm_oci::Error) -> Error {
    match error {
        tm_oci::Error::InvalidReference(_)
        | tm_oci::Error::Status {
            code: 401 | 403 | 404,
            ..
        } => {
            format!("{name:?} is neither a file or folder here nor a public image: {error}").into()
        }
        tm_oci::Error::Status { code: 429, .. } => {
            format!("{error}: the registry limits anonymous downloads; try again later").into()
        }
        error => error.into(),
    }
}

/// Keep `built` in `dir`, in use while the returned file is open.
fn kept(mut built: SealedMachine, dir: &Path) -> Result<(MachineFile, Option<File>), Error> {
    // This digest covers the base, and so an image's disk too.
    let archive = dir.join(format!("{}.tinymachine", built.application));
    let in_use = keep(dir, &archive, |file| built.write_archive(file).map(drop))?;
    let machine = MachineFile {
        memory_mib: built.launch_memory_mib(),
        archive,
        application: built.application,
        base: built.base,
        input_base: built.input_base,
        base_trust: built.base_trust,
        pack_trust: built.pack_trust,
    };
    Ok((machine, Some(in_use)))
}

/// Sign with this machine's trust and launch the machine.
fn launch_built(
    machine: impl FnOnce(&Path) -> Result<(MachineFile, Option<File>), Error>,
    model_credential: Option<PathBuf>,
    // Whether the key, if any, was named outside `config`.
    added: bool,
    config: &Path,
    input: Option<Vec<u8>>,
    output: Output,
) -> Result<(), Error> {
    let worker = std::env::current_exe()?;
    let owner = read_bounded(config, 64 * 1024)?;
    let policy = policy_digest(&owner, model_credential.as_deref().filter(|_| added));
    let root = config
        .parent()
        .ok_or("the build configuration has no directory")?;
    let backend = backend(owner_firecracker(&owner)?.as_ref(), root);
    #[cfg(target_os = "linux")]
    tm_client::use_fast_cores();
    // Only after the build succeeds: a failed one must not change what is trusted.
    let (trust, enrolled) = enroll(output)?;
    // The trust change stands even if the run then fails, so both reports say it.
    let ran = || -> Result<(), Error> {
        let input = match input {
            Some(input) => input,
            None => piped_input()?,
        };
        let dir = developer_dir()?;
        let (machine, _in_use) = machine(&dir)?;
        let evidence = Evidence::open()?;
        let model = model_credential
            .as_deref()
            .map(ModelGrant::anthropic)
            .transpose()?;
        let packs: Vec<_> = machine.pack_trust.iter().map(source).collect();
        launch(
            &LaunchRequest {
                application: &machine.archive,
                boot_bundle: None,
            },
            &LocalRun {
                trust: LaunchTrust {
                    packs: &packs,
                    expected_application: machine.application,
                    expected_boot_bundle: Some(machine.base),
                    application: TrustSource {
                        snapshot: &trust,
                        publisher: DEVELOPER,
                        minimum_generation: 1,
                    },
                    boot_bundle: source(&machine.base_trust),
                },
                policy: LocalPolicy {
                    digest: policy,
                    max_vcpus: 1,
                    max_memory_mib: machine.memory_mib,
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

/// Whether that file names the base that images run on. Sealing checks the rest.
fn has_image_base(config: &[u8]) -> Result<bool, Error> {
    #[derive(serde::Deserialize)]
    struct Owner {
        #[serde(default)]
        custom_bases: toml::Table,
    }
    let owner: Owner = toml::from_str(std::str::from_utf8(config)?)
        .map_err(|_| "invalid [custom_bases] in the build configuration")?;
    Ok(owner.custom_bases.contains_key("image"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unknown() -> PackPublisher {
        PackPublisher {
            pack: "tools".into(),
            version: "2".into(),
            publisher: "someone".into(),
            key_id: PackageDigest::of(b"key"),
        }
    }

    #[cfg(unix)]
    #[test]
    fn only_a_yes_trusts_a_publisher() {
        use std::{io::Write as _, net::Shutdown, os::unix::net::UnixStream};

        let asked = unknown();
        for (typed, trusted) in [
            ("y\n", true),
            ("Y\n", true),
            ("yes\n", true),
            ("n\n", false),
            ("\n", false),
            ("yep\n", false),
            ("", false),
        ] {
            // Two ends of a socket stand in for the terminal and the person.
            let (mut terminal, mut person) = UnixStream::pair().unwrap();
            person.write_all(typed.as_bytes()).unwrap();
            person.shutdown(Shutdown::Write).unwrap();
            assert_eq!(
                question(&mut terminal, &asked).unwrap(),
                trusted,
                "{typed:?}"
            );
            drop(terminal);
            let shown = io::read_to_string(person).unwrap();
            assert!(shown.contains("\"someone\", pack tools 2"), "{shown}");
            assert!(shown.contains(&asked.key_id.to_string()), "{shown}");
        }
    }

    #[test]
    fn a_machine_readable_run_is_never_asked() {
        let refused = ask(&unknown(), Output::Json).unwrap_err().to_string();
        assert!(refused.contains("is not trusted"), "{refused}");
        assert!(refused.contains("#<key ID>"), "{refused}");
    }

    #[test]
    fn a_key_the_owner_file_does_not_name_changes_the_policy_digest() {
        let alone = policy_digest(b"owner", None);
        assert_eq!(alone, PackageDigest::of(b"owner"));
        assert_ne!(policy_digest(b"owner", Some(Path::new("key"))), alone);
    }
    use std::fs;
    use tm_client::{FirecrackerSandbox, LocalBackend};

    #[test]
    fn no_image_base_names_the_command_to_run() {
        let dir = std::env::temp_dir().join(format!("tm-no-image-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let config = dir.join("owner-build.toml");
        fs::write(
            &config,
            "workload_base = 'base'\n[custom_bases.disk-packs]\n",
        )
        .unwrap();
        // A registry that cannot exist: asking it would fail in another way.
        let error = run_image("no.invalid/a", false, Some(config), None, Output::Json);
        fs::remove_dir_all(&dir).unwrap();
        let error = error.unwrap_err().to_string();
        assert!(error.contains("no base named image"), "{error}");
        let command = if cfg!(target_os = "macos") {
            "`just builder`"
        } else {
            "`just run`"
        };
        assert!(error.contains(command), "{error}");
    }

    #[test]
    fn unknown_name_says_neither_file_nor_image() {
        let error = run_image("No Such", false, None, None, Output::Json).unwrap_err();
        assert!(error.to_string().contains("neither a file or folder"));
        let answered = |code| {
            let host = "registry".into();
            not_an_image("absent", tm_oci::Error::Status { host, code }).to_string()
        };
        for code in [401, 403, 404] {
            let error = answered(code);
            assert!(error.contains("neither a file or folder"), "{error}");
            assert!(error.contains(&code.to_string()), "{error}");
        }
        // The registry's own trouble says nothing about the name.
        assert!(!answered(500).contains("neither"));
        let limited = answered(429);
        assert!(limited.contains("429"), "{limited}");
        assert!(limited.contains("try again later"), "{limited}");
    }

    #[test]
    fn a_download_is_announced_in_either_output() {
        for output in [Output::Text, Output::Json] {
            downloading("python", "https://a/p", 67_119_290, output);
        }
    }

    #[test]
    fn the_owner_config_pins_the_vmm_for_what_it_builds() {
        let root = Path::new("/operator");
        let owner = "workload_base = 'base'\n[builder.trust]\nsnapshot = 'x'\n";
        let owner_backend = |config: &str| -> Result<LocalBackend, Error> {
            Ok(backend(
                owner_firecracker(config.as_bytes())?.as_ref(),
                root,
            ))
        };
        assert_eq!(owner_backend(owner).unwrap(), LocalBackend::Hvf);
        let pin = PackageDigest::of(b"firecracker");
        let pinned = format!("{owner}[firecracker]\nprogram = 'bin/fc'\nsha384 = '{pin}'\n");
        assert_eq!(
            owner_backend(&pinned).unwrap(),
            LocalBackend::Firecracker {
                program: root.join("bin/fc"),
                digest: pin,
                sandbox: FirecrackerSandbox::Namespaces,
            }
        );
        let unpinned = format!("{owner}[firecracker]\nprogram = 'bin/fc'\n");
        assert!(owner_backend(&unpinned).is_err());
    }
}
