//! File and process boundary for development package commands.

use std::ffi::OsStr;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs;
use std::io::{self, Write as _};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};

use clap::Subcommand;
use serde_json::json;
use tm_client::{
    Application, Client, Encoding, GuestArch, GuestTarget, MAX_MEMBER_BYTES, MailboxBodyType,
    MailboxContract, PackContents, PackResources, PackSeal, PackageDigest, Program,
    ProgramSelection, Role, TrustSource, VerifiedPackage, read_bounded,
};

#[cfg(unix)]
use tm_client::{LockUse, Recipe, write_prefix};

use crate::{error::Error, local, output::Output};

#[derive(clap::Args)]
#[command(disable_help_subcommand = true)]
pub(super) struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// List local .tinymachine files without verifying them.
    List {
        /// Scan this directory instead of the managed package store (not recursive).
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// Search the published packs that `--pack NAME` can fetch on this host.
    ///
    /// Reads the list in the tinymachines-packs repository; offline, the copy
    /// last read. Installs and trusts nothing.
    #[cfg(unix)]
    Search {
        /// Part of a pack's name; all packs if omitted.
        #[arg(default_value = "", hide_default_value = true)]
        query: String,
    },
    /// Seal a known Linux development application fixture.
    SealFixture {
        /// Application fixture bytes (not a bootable filesystem image).
        #[arg(long)]
        app: PathBuf,
        /// Exact digest of the separately signed boot bundle. This command does not open it.
        #[arg(long)]
        base_digest: PackageDigest,
        /// Development P-256 PKCS#8 DER key; defaults to the separate local app signer.
        #[arg(long)]
        key: Option<PathBuf>,
        /// Guest architecture the app was built for (aarch64 or x86_64).
        #[arg(long, default_value_t = GuestArch::Aarch64)]
        arch: GuestArch,
        /// New archive path (must not already exist).
        output: PathBuf,
    },
    /// Seal a program compiled elsewhere, with signed packs, into a machine.
    ///
    /// Builds nothing, so it works on Mac and Linux, for the architecture of
    /// whichever base owner-build.toml selects.
    Seal(SealArgs),
    /// Sign software as a `.tinypack` that `build --pack` can add to a machine.
    ///
    /// The operator enrolls the publisher's key and pins the file in
    /// owner-build.toml independently; signing grants no trust.
    SealPack(SealPackArgs),
    /// Build and sign a pack for both guest architectures from one recipe file.
    ///
    /// Downloads the Alpine packages the recipe names, and what they need, and
    /// checks them against the recipe's lock file, which the first build writes.
    #[cfg(unix)]
    Build(BuildArgs),
    /// Verify a publisher's `.tinypack` and let builds here select it by name.
    ///
    /// Trusts the publisher's key for packs only, and only if it has the ID you
    /// got from the publisher. Adds the pack to owner-build.toml.
    #[cfg(unix)]
    Install(InstallArgs),
    /// Verify application bytes offline. Does not verify the boot bundle or admit a VM.
    Verify(VerifyArgs),
    /// Draw a verified .tinymachine inventory without opening its pinned boot bundle.
    ///
    /// Without trust flags, uses the app and pack publishers in installed.toml.
    // The trust flags are all-or-none here; `verify` still requires them.
    #[command(mut_args(|arg| if arg.get_long().is_some() { arg.required(false) } else { arg }))]
    Inspect(InspectArgs),
}

#[derive(clap::Args)]
struct SealArgs {
    /// Linux program for the base's architecture, or a `#!` script whose
    /// interpreter is on a software disk.
    #[arg(long, conflicts_with = "words", required_unless_present = "words")]
    program: Option<PathBuf>,
    /// A value the application accepts. Anyone holding the sealed machine can
    /// read it, so never a credential.
    #[arg(
        long = "env",
        value_name = "NAME=VALUE",
        requires = "words",
        conflicts_with = "program"
    )]
    env: Vec<String>,
    /// Override the local operator's owner-build.toml.
    #[arg(long)]
    config: Option<PathBuf>,
    /// Select an independently provisioned base by name, or `default`.
    #[arg(long)]
    base: Option<String>,
    /// Select an operator-provisioned pack by name. Repeat to set composition order.
    #[arg(long = "pack")]
    packs: Vec<String>,
    /// Memory request in MiB; otherwise the last pack's default.
    #[arg(long)]
    memory_mib: Option<NonZeroU32>,
    /// New .tinymachine path (must not already exist).
    output: PathBuf,
    /// After `--`, in place of --program: an application a `--pack` declares
    /// and its arguments. Anyone holding the sealed machine can read them.
    #[arg(last = true, value_name = "APPLICATION")]
    words: Vec<OsString>,
}

impl SealArgs {
    fn run(self, format: Output) -> Result<(), Error> {
        local::unused_output(&self.output)?;
        let config = match self.config {
            Some(config) => config,
            #[cfg(unix)]
            None => local::operator_profile("owner-build.toml")?,
            #[cfg(not(unix))]
            None => return Err("pass --config".into()),
        };
        let program = self.program.as_deref().map_or_else(
            || Program::Words {
                words: &self.words,
                env: &self.env,
            },
            Program::File,
        );
        #[cfg(unix)]
        let key = super::project::default_signing_key(&config)?;
        #[cfg(not(unix))]
        let key: Option<Vec<u8>> = None;
        #[cfg(unix)]
        super::project::fetch_packs(&self.packs, &config, format)?;
        let mut sealed = Client::local().seal_program(
            program,
            &config,
            ProgramSelection {
                memory_mib: self.memory_mib,
                base: self.base.as_deref(),
                packs: &self.packs,
                app_signing_key: key.as_deref(),
                image_root: None,
            },
        )?;
        #[cfg(unix)]
        let enrolled = key.is_some() && super::project::enroll(format)?.1;
        #[cfg(not(unix))]
        let enrolled = false;
        let machine = local::publish_with(&self.output, |file| sealed.write_archive(file))?;
        let arch = sealed.arch.as_str();
        let memory = sealed
            .memory_mib
            .map_or_else(|| "backend default".to_owned(), |m| format!("{m} MiB"));
        format.summary(
            format_args!(
                "sealed {} for {arch}\nmachine: sha384:{machine}\napplication: sha384:{}\ninput base: sha384:{}\nbase: sha384:{}\nprogram: sha384:{}\nmemory request: {memory}",
                self.output.display(),
                sealed.application,
                sealed.input_base,
                sealed.base,
                sealed.entrypoint,
            ),
            || {
                let mut report = json!({
                    "status": "sealed", "artifact": "machine", "arch": arch,
                    "path": self.output.display().to_string(),
                    "machine": format!("sha384:{machine}"),
                    "application": format!("sha384:{}", sealed.application),
                    "input_base": format!("sha384:{}", sealed.input_base),
                    "base": format!("sha384:{}", sealed.base),
                    "program": format!("sha384:{}", sealed.entrypoint),
                    "memory_mib": sealed.memory_mib,
                });
                if enrolled {
                    report["signer_enrolled"] = true.into();
                }
                report
            },
        )
    }
}

#[derive(clap::Args)]
struct SealPackArgs {
    /// Pack name; a software disk is mounted at `/software/NAME`.
    #[arg(long)]
    name: String,
    /// The pack's version, such as `3.14.11-r2`.
    #[arg(long, value_name = "VERSION")]
    pack_version: String,
    /// Publisher name the operator will enroll.
    #[arg(long)]
    publisher: String,
    #[command(flatten)]
    contents: PackFile,
    /// Guest the contents were made for (aarch64 or x86_64).
    #[arg(long, default_value_t = GuestArch::Aarch64)]
    arch: GuestArch,
    /// Publisher signing key, used for nothing else. Without it, this machine's
    /// pack key is used, and made the first time.
    #[arg(long)]
    key: Option<PathBuf>,
    /// Type of a call's input: `empty` or `utf8`.
    #[arg(long, value_parser = body_type, requires = "reply")]
    input: Option<MailboxBodyType>,
    /// Type of a call's reply: `empty` or `utf8`.
    #[arg(long, value_parser = body_type, requires = "input")]
    reply: Option<MailboxBodyType>,
    /// Memory request used when the project names none.
    #[arg(long)]
    default_memory_mib: Option<NonZeroU32>,
    /// Memory the software cannot run without.
    #[arg(long)]
    minimum_memory_mib: Option<NonZeroU32>,
    /// TOML file of `[[application]]` tables naming the programs on the disk.
    #[arg(long, value_name = "FILE")]
    applications: Option<PathBuf>,
    /// New pack path (must not already exist).
    output: PathBuf,
}

#[derive(clap::Args)]
#[group(required = true, multiple = false)]
struct PackFile {
    /// Uncompressed newc archive of files under `opt/tinymachine`.
    #[arg(long)]
    rootfs: Option<PathBuf>,
    /// Raw read-only disk image.
    #[arg(long)]
    disk: Option<PathBuf>,
}

fn body_type(value: &str) -> Result<MailboxBodyType, &'static str> {
    [MailboxBodyType::Empty, MailboxBodyType::Utf8]
        .into_iter()
        .find(|kind| kind.to_string() == value)
        .ok_or("expected empty or utf8")
}

fn read_applications(path: &Path) -> Result<Vec<Application>, Error> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct File {
        application: Vec<Application>,
    }
    let bytes = read_bounded(path, 64 * 1024)?;
    let file: File = toml::from_str(std::str::from_utf8(&bytes)?)
        .map_err(|error| format!("{}: {error}", path.display()))?;
    Ok(file.application)
}

impl SealPackArgs {
    fn run(self, format: Output) -> Result<(), Error> {
        local::unused_output(&self.output)?;
        let contents = match (&self.contents.rootfs, &self.contents.disk) {
            (Some(rootfs), None) => PackContents::Rootfs(rootfs),
            (None, Some(disk)) => PackContents::SoftwareDisk(disk),
            _ => return Err("name one of --rootfs and --disk".into()),
        };
        let applications = self
            .applications
            .as_deref()
            .map(read_applications)
            .transpose()?
            .unwrap_or_default();
        let (key, own_public) = pack_key(self.key.as_deref())?;
        let mut sealed = Client::local().seal_pack(
            &PackSeal {
                applications: &applications,
                version: &self.pack_version,
                name: &self.name,
                publisher: &self.publisher,
                arch: self.arch,
                contents,
                resources: PackResources {
                    default_memory_mib: self.default_memory_mib,
                    minimum_memory_mib: self.minimum_memory_mib,
                },
                mailbox: self
                    .input
                    .zip(self.reply)
                    .map(|(input, reply)| MailboxContract { input, reply }),
            },
            &key,
        )?;
        let pin = local::publish_with(&self.output, |file| sealed.write(file))?;
        let public_line = own_public.as_ref().map_or_else(String::new, |public| {
            format!("\npublisher public key: {}", public.display())
        });
        format.summary(
            format_args!(
                "sealed pack {} in {}\nversion: {}\narchive pin: {pin}\nmanifest: {}\npublisher key id: {}{public_line}",
                self.name,
                self.output.display(),
                self.pack_version,
                sealed.manifest,
                sealed.key_id,
            ),
            || {
                json!({
                    "status": "sealed", "artifact": "pack", "name": self.name,
                    "version": self.pack_version,
                    "path": self.output.display().to_string(), "archive_pin": pin.to_string(),
                    "manifest": sealed.manifest.to_string(), "key_id": sealed.key_id.to_string(),
                    "public_key": own_public.map(|public| public.display().to_string()),
                })
            },
        )
    }
}

#[cfg(unix)]
#[derive(clap::Args)]
struct BuildArgs {
    /// The recipe, such as `python.toml`. Its lock is beside it: `python.lock`.
    recipe: PathBuf,
    /// Directory for the new `NAME-ARCH.tinypack` files.
    #[arg(default_value = ".")]
    output: PathBuf,
    /// Take the newest packages and accept the disks they make into the lock.
    #[arg(long, conflicts_with = "check")]
    update: bool,
    /// Only check that the recipe still makes the disks in its lock. Signs and
    /// writes nothing.
    #[arg(long, conflicts_with_all = ["key", "output"])]
    check: bool,
    /// Publisher signing key, used for nothing else. Without it, this machine's
    /// pack key is used, and made the first time.
    #[arg(long)]
    key: Option<PathBuf>,
}

#[cfg(unix)]
impl BuildArgs {
    fn run(self, format: Output) -> Result<(), Error> {
        let recipe = Recipe::load(&self.recipe)?;
        let lock = match (self.check, self.update) {
            (true, _) => LockUse::Check,
            (_, true) => LockUse::Update,
            _ => LockUse::Keep,
        };
        let outputs =
            GuestArch::ALL.map(|arch| self.output.join(format!("{}-{arch}.tinypack", recipe.name)));
        if !self.check {
            fs::create_dir_all(&self.output)?;
            for output in &outputs {
                local::unused_output(output)?;
                if !recipe.publishes_disk() {
                    local::unused_output(&prefix_of(output))?;
                }
            }
        }
        let built = recipe.disks(lock)?;
        let mut lines = format!("{} {}", recipe.name, recipe.version);
        let mut packs = Vec::new();
        if self.check {
            lines.push_str(": both disks match the lock");
        } else {
            let (key, own_public) = pack_key(self.key.as_deref())?;
            let mut key_id = String::new();
            for ((arch, disk), output) in built.disks.iter().zip(&outputs) {
                let mut sealed = Client::local().seal_pack(&recipe.seal(*arch, disk), &key)?;
                let pin = local::publish_with(output, |file| sealed.write(file))?;
                key_id = sealed.key_id.to_string();
                let _ = write!(lines, "\nsealed {}\n  archive pin: {pin}", output.display());
                let prefix = if recipe.publishes_disk() {
                    None
                } else {
                    let prefix = prefix_of(output);
                    local::publish_with(&prefix, |file| write_prefix(output, disk, file))?;
                    let _ = write!(lines, "\n  to publish: {}", prefix.display());
                    Some(prefix.display().to_string())
                };
                packs.push(json!({
                    "arch": arch.as_str(), "path": output.display().to_string(),
                    "archive_pin": pin.to_string(), "manifest": sealed.manifest.to_string(),
                    "prefix": prefix,
                }));
            }
            let _ = write!(lines, "\npublisher key id: {key_id}");
            if !recipe.publishes_disk() {
                lines.push_str(
                    "\nthe packs hold software from elsewhere: publish the prefix, never a pack",
                );
            }
            if let Some(public) = own_public {
                let _ = write!(lines, "\npublisher public key: {}", public.display());
            }
        }
        format.summary(format_args!("{lines}"), || {
            json!({
                "status": if self.check { "checked" } else { "sealed" }, "artifact": "pack",
                "name": recipe.name, "version": recipe.version, "packs": packs,
            })
        })
    }
}

/// Where the part of `pack` that may be published goes.
#[cfg(unix)]
fn prefix_of(pack: &Path) -> PathBuf {
    let mut name = pack.as_os_str().to_owned();
    name.push("-prefix");
    name.into()
}

/// The key file's bytes, or this machine's own pack key and its public half's path.
fn pack_key(key: Option<&Path>) -> Result<(Vec<u8>, Option<PathBuf>), Error> {
    Ok(match key {
        Some(key) => (read_bounded(key, tm_client::MAX_KEY_BYTES)?, None),
        None => {
            let (key, public) = tm_client::local::pack_signing_key()?;
            (key, Some(public))
        }
    })
}

#[cfg(unix)]
#[derive(clap::Args)]
struct InstallArgs {
    /// The publisher's public key file.
    #[arg(long)]
    key: PathBuf,
    /// SHA-384 of that key, from the publisher and not from beside the download.
    #[arg(long)]
    key_id: PackageDigest,
    /// Override the local operator's owner-build.toml.
    #[arg(long)]
    config: Option<PathBuf>,
    /// The .tinypack to install.
    pack: PathBuf,
}

#[cfg(unix)]
impl InstallArgs {
    fn run(self, format: Output) -> Result<(), Error> {
        let config = match self.config {
            Some(config) => config,
            None => local::operator_profile("owner-build.toml")?,
        };
        let key = read_bounded(&self.key, tm_client::MAX_KEY_BYTES)?;
        let pack = tm_client::install_pack(&self.pack, &key, self.key_id, &config)?;
        format.summary(
            format_args!(
                "installed pack {} {} from {} for {}\narchive pin: {}\nselect it with: --pack {}",
                pack.name, pack.version, pack.publisher, pack.arch, pack.archive_pin, pack.name,
            ),
            || {
                json!({
                    "status": "installed", "artifact": "pack", "name": pack.name,
                    "publisher": pack.publisher, "arch": pack.arch,
                    "version": pack.version,
                    "archive_pin": pack.archive_pin.to_string(),
                    "config": config.display().to_string(),
                })
            },
        )
    }
}

#[derive(clap::Args)]
struct VerifyArgs {
    #[command(flatten)]
    publisher: ExplicitTrust,
    archive: PathBuf,
}

#[derive(clap::Args)]
struct InspectArgs {
    #[command(flatten)]
    publisher: Option<ExplicitTrust>,
    archive: PathBuf,
}

#[derive(clap::Args)]
struct ExplicitTrust {
    /// Trusted local snapshot provided by the operator, not the package publisher.
    #[arg(long)]
    trust: PathBuf,
    /// Independently configured expected publisher.
    #[arg(long)]
    publisher: String,
    /// Independently configured guest architecture.
    #[arg(long)]
    arch: String,
    /// Independently configured guest ABI.
    #[arg(long)]
    abi: String,
    /// Minimum trust generation from independent local policy.
    #[arg(long)]
    minimum_generation: u64,
}

impl Args {
    pub(super) fn run(self, output: Output) -> Result<(), Error> {
        self.command.run(output)
    }
}

impl Command {
    fn run(self, format: Output) -> Result<(), Error> {
        match self {
            Self::List { dir } => list(dir, format),
            #[cfg(unix)]
            Self::Search { query } => search(&query, format),
            Self::SealFixture {
                app,
                base_digest,
                key,
                arch,
                output,
            } => {
                local::unused_output(&output)?;
                let app = read_bounded(&app, MAX_MEMBER_BYTES)?;
                let key = match key {
                    Some(key) => read_bounded(&key, tm_client::MAX_KEY_BYTES)?,
                    None => local::app_signing_key()?,
                };
                let archive =
                    Client::local().seal_application_for(arch, &app, base_digest, &key)?;
                local::publish(&output, &archive)?;
                let digest = format!("sha384:{}", PackageDigest::of(&archive));
                format.summary(format_args!("sealed development package {digest}"), ||
                    json!({"status": "sealed", "artifact": "application", "arch": arch.as_str(), "abi": GuestTarget::fixture(arch).abi, "digest": digest, "path": output.display().to_string()}))
            }
            Self::Seal(args) => args.run(format),
            Self::SealPack(args) => args.run(format),
            #[cfg(unix)]
            Self::Build(args) => args.run(format),
            #[cfg(unix)]
            Self::Install(args) => args.run(format),
            Self::Verify(args) => {
                let verified = args.verify()?;
                let digest = format!("sha384:{}", verified.digest());
                format.summary(
                    format_args!("verified development package {digest} (boot bundle not verified; not admitted)"),
                    || json!({"status": "verified", "digest": digest, "boot_bundle_verified": false, "admitted": false}),
                )
            }
            Self::Inspect(args) => {
                let (verified, mailbox, packs_verified) = args.verify()?;
                match format {
                    Output::Text => Ok(io::stdout()
                        .lock()
                        .write_all(draw(&verified, mailbox, packs_verified).as_bytes())?),
                    Output::Json => Output::write_json(&json!({
                        "status": "verified",
                        "digest": format!("sha384:{}", verified.digest()),
                        "boot_bundle_verified": false,
                        "admitted": false,
                        "packs_verified": packs_verified,
                        "mailbox": mailbox,
                        "manifest": verified.manifest(),
                    })),
                }
            }
        }
    }
}

fn managed_package_dir() -> Result<PathBuf, Error> {
    Ok(local::local_root(local::LocalTree::Packages)
        .map_err(|error| format!("cannot locate the package store: {error}, or pass --dir"))?)
}

fn discover_packages(dir: &Path, managed: bool) -> io::Result<Vec<PathBuf>> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if managed && error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let mut packages = Vec::new();
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        if path.extension() == Some(OsStr::new("tinymachine")) && entry.file_type()?.is_file() {
            packages.push(path);
        }
    }
    packages.sort_unstable();
    Ok(packages)
}

fn list(dir: Option<PathBuf>, format: Output) -> Result<(), Error> {
    let managed = dir.is_none();
    let dir = match dir {
        Some(dir) => dir,
        None => managed_package_dir()?,
    };
    let packages = discover_packages(&dir, managed)
        .map_err(|error| format!("cannot list packages in {dir:?}: {error}"))?;
    match format {
        Output::Text => {
            let mut out = io::stdout().lock();
            writeln!(
                out,
                "{} package candidate(s) in {dir:?} (not verified)",
                packages.len()
            )?;
            for path in &packages {
                writeln!(out, "{path:?}")?;
            }
            Ok(())
        }
        Output::Json => {
            let paths: Vec<_> = packages.iter().map(|path| path.to_string_lossy()).collect();
            Output::write_json(&json!({
                "status": "discovered",
                "directory": dir.to_string_lossy(),
                "packages": paths,
            }))
        }
    }
}

#[cfg(unix)]
fn search(query: &str, format: Output) -> Result<(), Error> {
    let packs = tm_client::search_packs(query)?;
    let mut text = format!("{} published pack(s) for this host", packs.len());
    for (name, url) in &packs {
        write!(text, "\n{name} {url}")?;
    }
    format.summary(format_args!("{text}"), || {
        let packs: Vec<_> = packs
            .iter()
            .map(|(name, url)| json!({ "name": name, "url": url }))
            .collect();
        json!({ "status": "discovered", "packs": packs })
    })
}

impl VerifyArgs {
    fn verify(self) -> Result<VerifiedPackage, Error> {
        let publisher = self.publisher;
        Ok(Client::local().verify_application(
            &self.archive,
            publisher.source(),
            &GuestTarget {
                arch: publisher.arch.clone(),
                abi: publisher.abi.clone(),
            },
        )?)
    }
}

impl ExplicitTrust {
    fn source(&self) -> TrustSource<'_> {
        TrustSource {
            snapshot: &self.trust,
            publisher: &self.publisher,
            minimum_generation: self.minimum_generation,
        }
    }
}

/// The verified app, its packs' Call contract, and whether packs were checked.
type Inspected = (VerifiedPackage, Option<MailboxContract>, bool);

impl InspectArgs {
    fn verify(self) -> Result<Inspected, Error> {
        if let Some(publisher) = self.publisher {
            let verified = VerifyArgs {
                publisher,
                archive: self.archive,
            }
            .verify()?;
            // One app publisher says nothing about the packs' publishers.
            let unpacked = verified.pack_evidence().len() == 0;
            return Ok((verified, None, unpacked));
        }
        #[cfg(unix)]
        {
            let resolved = local::run_config::Settings::default()
                .resolve(&self.archive, local::installed::load()?)?;
            let (app, packs) = resolved.publishers()?;
            let (verified, mailbox) =
                Client::local().inspect_application(&self.archive, app, &packs)?;
            Ok((verified, mailbox, true))
        }
        #[cfg(not(unix))]
        Err("pass --trust, --publisher, --arch, --abi and --minimum-generation".into())
    }
}

/// The whole inventory as one string, so output has a single failure point.
fn draw(
    package: &VerifiedPackage,
    mailbox: Option<MailboxContract>,
    packs_verified: bool,
) -> String {
    let manifest = package.manifest();
    let mut out = String::new();
    // Formatting into a String cannot fail.
    let _ = writeln!(
        out,
        ".tinymachine sha384:{} (verified; not admitted)",
        package.digest()
    );
    let _ = writeln!(
        out,
        "├── signed manifest v{} ({})",
        manifest.version, manifest.suite
    );
    let _ = writeln!(out, "│   ├── publisher: {}", manifest.publisher.name);
    let _ = writeln!(
        out,
        "│   ├── target: {} / {}",
        manifest.target.arch, manifest.target.abi
    );
    let _ = writeln!(out, "│   ├── entrypoint: {}", manifest.entrypoint);
    let _ = writeln!(
        out,
        "│   ├── required capabilities: {}",
        if manifest.required_capabilities.is_empty() {
            "none".into()
        } else {
            manifest.required_capabilities.join(", ")
        }
    );
    let memory = manifest
        .memory_mib
        .map_or_else(|| "none".into(), |mib| format!("{mib} MiB"));
    let _ = writeln!(out, "│   ├── memory request: {memory}");
    let contract = match mailbox {
        Some(MailboxContract { input, reply }) => format!("{input} input, {reply} reply"),
        None if packs_verified => "no declared contract".into(),
        None => "unknown (packs not verified)".into(),
    };
    let _ = writeln!(out, "│   ├── mailbox: {contract}");
    let _ = writeln!(
        out,
        "│   └── provenance: {} (input sha384:{})",
        manifest.provenance.source, manifest.provenance.input_digest
    );
    let _ = writeln!(out, "├── included members ({})", manifest.members.len());
    for (index, member) in manifest.members.iter().enumerate() {
        let branch = if index + 1 == manifest.members.len() {
            "└──"
        } else {
            "├──"
        };
        let role = match member.role {
            Role::Application => "application",
            Role::Dependency => "dependency",
            Role::PackManifest => "pack_manifest",
            Role::PackSignature => "pack_signature",
        };
        let encoding = match member.encoding {
            Encoding::Zlib => "zlib",
            Encoding::Identity => "identity",
        };
        let _ = writeln!(
            out,
            "│   {branch} {} [{role}, {encoding}]: {} stored bytes → {} verified bytes",
            member.name, member.stored_len, member.decoded_len
        );
    }
    let _ = writeln!(
        out,
        "└── boot bundle pin: sha384:{} (declared; base not verified)",
        manifest.base_digest
    );
    out
}
