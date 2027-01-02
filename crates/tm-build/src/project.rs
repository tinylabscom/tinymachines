//! Operator-provisioned development build path. This never admits a workload.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Seek, Write};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use serde::Deserialize;
use tm_contract::{
    builder_job::{BuildTarget, OutputKind},
    workload::{BuilderKind, ResourceRequest, WorkloadSpec, valid_artifact_selector},
};
use tm_package::pack::Application;
use tm_package::{
    GuestArch, GuestTarget, MAX_TRUST_BYTES, PackageDigest, PublisherIdentity, TrustEvidence,
};

use tm_runtime::{
    boot, config,
    input::{PackPayload, VerifiedPackInput, read_bounded},
    policy,
};

use super::{
    BuildEvidenceError, BuildProvenance, CandidateImage, PinnedBuildInputs,
    rootfs::{PreparedRootfs, prepare_contributions, prepare_rootfs},
    seal_pack::{DigestWriter, ext4_with_whole_blocks},
};

pub(crate) const IMAGE_DOMAIN: &[u8] = b"tinymachines/builder/manifest/v1\0";
const MAX_MANIFEST: usize = 16 * 1024;
/// A signing key file: PKCS#8, or a hardware blob holding a public key and a handle.
const DEFAULT_TEMPLATE: &[u8] = include_bytes!("../templates/default.toml");

/// Create a new project: a C entrypoint that replies `hello` to one mailbox call,
/// and no host authority.
///
/// # Errors
/// Refuses an existing path or an incomplete write. Never overwrites a project.
pub fn init_project(project: &Path) -> std::io::Result<()> {
    use std::fs;
    use std::io::Write;

    let files: [(&str, &[u8]); 2] = [
        ("app.c", include_bytes!("../../../examples/hello/app.c")),
        (
            "tinymachine.toml",
            include_bytes!("../../../examples/hello/tinymachine.toml"),
        ),
    ];
    fs::create_dir(project)?;
    let mut created = Vec::new();
    let result = (|| {
        for (name, bytes) in files {
            let path = project.join(name);
            let mut file = fs::File::create_new(&path)?;
            created.push(path);
            file.write_all(bytes)?;
        }
        Ok(())
    })();
    if result.is_err() {
        for file in created {
            let _ = fs::remove_file(file);
        }
        let _ = fs::remove_dir(project);
    }
    result
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Trust {
    snapshot: PathBuf,
    publisher: String,
    minimum_generation: u64,
}

/// Where the operator's trust for one signer of a built machine lives.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OperatorTrust {
    /// The operator's trust snapshot, as an absolute path.
    pub snapshot: PathBuf,
    /// The base publisher it speaks for.
    pub publisher: String,
    /// The oldest generation to accept.
    pub minimum_generation: u64,
}

impl Trust {
    fn resolved(&self, root: &Path) -> OperatorTrust {
        OperatorTrust {
            snapshot: root.join(&self.snapshot),
            publisher: self.publisher.clone(),
            minimum_generation: self.minimum_generation,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BuilderConfig {
    manifest: PathBuf,
    manifest_pin: PackageDigest,
    signature: PathBuf,
    trust: Trust,
    kernel: PathBuf,
    payload: PathBuf,
    base: PathBuf,
    lock: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnerConfig {
    /// Needed to build; sealing a compiled program uses none.
    builder: Option<BuilderConfig>,
    workload_base: PathBuf,
    workload_base_pin: PackageDigest,
    workload_base_trust: Trust,
    #[serde(default)]
    custom_bases: BTreeMap<String, CustomBase>,
    app_signing_key: Option<PathBuf>,
    boot_signing_key: Option<PathBuf>,
    #[serde(default)]
    pack_sources: BTreeMap<String, PackConfig>,
    prepared_base_trust: Option<Trust>,
    /// Private file holding the end-user key for model turns when the built
    /// project is run at once. Building never opens it.
    model_credential: Option<PathBuf>,
    /// The Linux VMM pin. Read by the command that launches; building never is.
    #[serde(rename = "firecracker")]
    _firecracker: Option<toml::Table>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CustomBase {
    archive: PathBuf,
    pin: PackageDigest,
    trust: Trust,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PackConfig {
    archive: PathBuf,
    archive_pin: PackageDigest,
    trust: Trust,
}

/// Each software disk's retained bytes and block hashes, in pack order.
type SoftwareMembers = Vec<(File, tm_runtime::disk::Tree)>;

struct PreparedPack {
    inputs: Vec<VerifiedPackInput>,
    resources: Vec<tm_package::pack::PackResources>,
    base: boot::VerifiedBootBundle,
    software: SoftwareMembers,
    /// What each disk pack offers, under its signed name.
    applications: Vec<(String, Vec<Application>)>,
    trust: OperatorTrust,
    pack_trust: Vec<OperatorTrust>,
}

impl PreparedPack {
    fn evidence(&self) -> Vec<tm_package::pack::PackEvidence<'_>> {
        self.inputs
            .iter()
            .map(VerifiedPackInput::evidence)
            .collect()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    version: u32,
    boot_abi: u32,
    architecture: String,
    toolchain: String,
    publisher: PublisherIdentity,
    kernel: PackageDigest,
    payload: PackageDigest,
    base: PackageDigest,
    lock: PackageDigest,
}

// Verified kernel, ABI payload, and read-only base, in boot order.
pub(crate) type VerifiedBuilder = (Vec<u8>, Vec<u8>, Vec<u8>);

pub(crate) struct BuildLane {
    pub(crate) kind: BuilderKind,
    pub(crate) target: BuildTarget,
    pub(crate) max_base_bytes: usize,
    pub(crate) stage: fn(&Path, &WorkloadSpec) -> Result<Vec<u8>, BuildEvidenceError>,
    pub(crate) produce: fn(
        &VerifiedBuilder,
        &Path,
        &PinnedBuildInputs<'_>,
    ) -> Result<CandidateImage, BuildEvidenceError>,
}

const LANES: &[BuildLane] = &[
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    super::builders::nix::LANE,
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    super::builders::bitbake::LANE,
    #[cfg(all(test, target_os = "linux"))]
    super::stand_in::NIX,
    #[cfg(all(test, target_os = "linux"))]
    super::stand_in::BITBAKE,
];

impl BuildLane {
    fn select(kind: BuilderKind, target: BuildTarget) -> Result<&'static Self, BuildEvidenceError> {
        LANES
            .iter()
            .find(|lane| lane.kind == kind && lane.target == target)
            .ok_or(BuildEvidenceError::Unavailable)
    }
}

#[cfg(any(
    all(target_os = "macos", target_arch = "aarch64"),
    all(test, target_os = "linux")
))]
pub(crate) fn stage_c_entrypoint(
    root: &Path,
    spec: &WorkloadSpec,
) -> Result<Vec<u8>, BuildEvidenceError> {
    use tm_contract::workload::BuildSource;
    let BuildSource::Project { path, .. } = &spec.source else {
        return Err(BuildEvidenceError::Project);
    };
    if spec.entrypoint != "/bin/app"
        || spec.build != Default::default()
        || spec.policy != Default::default()
    {
        return Err(BuildEvidenceError::Project);
    }
    let source = root
        .join(path)
        .canonicalize()
        .map_err(BuildEvidenceError::Io)?;
    if !source.starts_with(root) {
        return Err(BuildEvidenceError::Project);
    }
    read_source(&source.join("app.c"))
}

/// Read one authored source file.
fn read_source(path: &Path) -> Result<Vec<u8>, BuildEvidenceError> {
    read_named(path, tm_contract::builder_job::MAX_SOURCE_BYTES as usize)
}

/// Read a file the operator named or authored, naming it if it cannot be read.
fn read_named(path: &Path, max: usize) -> Result<Vec<u8>, BuildEvidenceError> {
    read_bounded(path, max)
        .map_err(|error| BuildEvidenceError::Input(path.to_owned(), error.kind()))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ImageTemplate {
    files: BTreeMap<String, String>,
}

fn stage_template(bytes: &[u8]) -> Result<Vec<u8>, BuildEvidenceError> {
    let template: ImageTemplate = parse_toml(bytes).map_err(|_| BuildEvidenceError::Template)?;
    if template.files.is_empty() || template.files.len() > 64 {
        return Err(BuildEvidenceError::Template);
    }
    for name in template.files.keys() {
        if name.is_empty()
            || name.len() > 64
            || name.starts_with('.')
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err(BuildEvidenceError::Template);
        }
    }
    stage_files(
        template
            .files
            .iter()
            .map(|(name, data)| (name.as_str(), data.as_bytes())),
    )
}

/// The guest's flat file framing. Names are already validated.
fn stage_files<'a>(
    files: impl Iterator<Item = (&'a str, &'a [u8])>,
) -> Result<Vec<u8>, BuildEvidenceError> {
    let mut staged = Vec::new();
    for (name, data) in files {
        staged.push(name.len() as u8);
        staged.extend_from_slice(
            &(u32::try_from(data.len()).map_err(|_| BuildEvidenceError::Template)?).to_be_bytes(),
        );
        staged.extend_from_slice(name.as_bytes());
        staged.extend_from_slice(data);
    }
    Ok(staged)
}

/// The sources of the mailbox init, as the builder base's recipe names them.
const INIT_SOURCES: [&str; 2] = ["guest-init.c", "mailbox-app.h"];

/// The builder's selection alone, so an init can be built before any boot base
/// exists. A whole owner configuration is accepted too.
#[derive(Deserialize)]
struct InitConfig {
    builder: BuilderConfig,
}

/// An unsigned mailbox boot archive and the exact inputs that produced it.
#[derive(Debug)]
pub struct BuiltInit {
    /// A newc archive holding only `/init`.
    pub initramfs: Vec<u8>,
    /// Digest of that archive.
    pub digest: PackageDigest,
    /// Host-owned producer provenance.
    pub provenance: BuildProvenance,
}

/// Compile the mailbox init from `sources` with the managed offline Nix builder.
/// The result is not signed and no workload is started.
///
/// # Errors
/// Refuses unsupported hosts, invalid builder trust, unreadable sources, failed
/// builder jobs, and any archive other than one static `/init`.
pub fn build_init(
    sources: &Path,
    config: &Path,
    worker: &Path,
) -> Result<BuiltInit, BuildEvidenceError> {
    let lane = BuildLane::select(BuilderKind::Nix, BuildTarget::Aarch64Linux)?;
    let files = INIT_SOURCES
        .iter()
        .map(|name| read_source(&sources.join(name)))
        .collect::<Result<Vec<_>, _>>()?;
    let source = stage_files(
        INIT_SOURCES
            .into_iter()
            .zip(files.iter().map(Vec::as_slice)),
    )?;
    let root = config.parent().ok_or(BuildEvidenceError::Manifest)?;
    let owner: InitConfig = read_toml(config)?;
    let (manifest, _) = verified_manifest(root, &owner.builder, lane)?;
    let builder = Builder::read(root, &owner.builder, lane, manifest)?;
    let candidate = builder.build(lane, worker, &source, OutputKind::Init)?;
    Ok(BuiltInit {
        initramfs: candidate.init().ok_or(BuildEvidenceError::Result)?.to_vec(),
        digest: candidate.digest(),
        provenance: candidate.provenance(),
    })
}

/// The new signed base and the exact template and builder identities used.
#[derive(Debug)]
pub struct BuiltBase {
    /// Signed boot bytes and new exact base identity.
    pub boot: PreparedRootfs,
    /// Digest of the exact user-supplied or bundled template.
    pub template: PackageDigest,
    /// Host-owned producer provenance.
    pub provenance: BuildProvenance,
}

/// Build a bootable development base from a pinned template with the managed
/// offline Nix builder. An omitted template selects the bundled template.
/// The signed parent supplies the kernel and init. The result is a new base
/// that apps can pin; no workload is started and no pack is composed here.
///
/// # Errors
/// Refuses unsupported hosts, invalid trust or template inputs, failed builder
/// jobs, and unsafe or unsealable rootfs candidates.
pub fn build_base(
    template: Option<&Path>,
    owner: &Path,
    worker: &Path,
) -> Result<BuiltBase, BuildEvidenceError> {
    let lane = BuildLane::select(BuilderKind::Nix, BuildTarget::Aarch64Linux)?;
    let bytes = template
        .map(|path| read_bounded(path, MAX_MANIFEST))
        .transpose()
        .map_err(BuildEvidenceError::Io)?;
    let template = bytes.as_deref().unwrap_or(DEFAULT_TEMPLATE);
    let template_pin = PackageDigest::of(template);
    let source = stage_template(template)?;
    let (builder, provisioned) = provision(owner, lane, SignerRole::Boot, None, &[], None)?;
    let candidate = builder.build(lane, worker, &source, OutputKind::Rootfs)?;
    let rootfs = candidate.rootfs().ok_or(BuildEvidenceError::Template)?;
    let boot = prepare_rootfs(
        &provisioned.workload_base,
        provisioned.workload_base.digest(),
        rootfs,
        candidate.digest(),
        &provisioned.signing_key,
    )
    .map_err(BuildEvidenceError::Rootfs)?;
    Ok(BuiltBase {
        boot,
        template: template_pin,
        provenance: candidate.provenance(),
    })
}

/// The self-contained signed machine and what went into it.
#[derive(Debug)]
pub struct SealedMachine {
    app: Vec<u8>,
    boot: boot::VerifiedBootBundle,
    software: SoftwareMembers,
    /// Resolved memory request signed into the application.
    pub memory_mib: Option<NonZeroU32>,
    /// Exact signed application archive digest.
    pub application: PackageDigest,
    /// Exact signed workload base digest, reused without changing its bytes.
    pub base: PackageDigest,
    /// The guest architecture the base is signed for.
    pub arch: GuestArch,
    /// The operator trust that verifies that base.
    pub base_trust: OperatorTrust,
    /// The operator trust that verifies each pack, in composition order.
    pub pack_trust: Vec<OperatorTrust>,
    /// Exact signed parent base selected before any pack contribution.
    pub input_base: PackageDigest,
    /// Program identity measured by the host.
    pub entrypoint: PackageDigest,
}

/// Verified preparation report of a machine built from a project.
#[derive(Debug)]
pub struct BuiltApplication {
    /// The sealed result.
    pub machine: SealedMachine,
    /// The operator's key file for model turns, if named. It was not opened,
    /// and it is never part of the archive.
    pub model_credential: Option<PathBuf>,
    /// Input pins recorded for this build.
    pub provenance: BuildProvenance,
}

impl SealedMachine {
    /// Memory to launch with: the signed request, else what its disks need,
    /// else the development default.
    #[must_use]
    pub fn launch_memory_mib(&self) -> u32 {
        match self.memory_mib {
            Some(memory) => memory.get(),
            None if self.boot.software_disks().is_empty() => 128,
            None => tm_runtime::launch::SOFTWARE_MEMORY_MIB,
        }
    }

    /// Whether a pack's software disk is part of this machine.
    #[must_use]
    pub fn has_software_disk(&self) -> bool {
        !self.boot.software_disks().is_empty()
    }

    /// Stream the exact sealed machine and return the digest of the written bytes.
    ///
    /// # Errors
    /// On an incomplete write the caller must discard the output.
    pub fn write_archive(&mut self, output: impl Write) -> io::Result<PackageDigest> {
        let mut output = DigestWriter::new(output);
        let boot_base = self.boot.archive();
        let members = tm_runtime::machine::MachineMembers {
            application: &self.app,
            boot_base: &boot_base,
        };
        let signed = self.boot.software_disks();
        if signed.len() != self.software.len() {
            return Err(io::Error::other("prepared software member is inconsistent"));
        }
        if signed.is_empty() {
            members.write_to(&mut output)?;
        } else {
            let mut disks = Vec::with_capacity(signed.len());
            for ((file, tree), disk) in self.software.iter_mut().zip(signed) {
                file.rewind()?;
                disks.push(tm_runtime::machine::DiskSource {
                    bytes: file,
                    len: disk.len.get(),
                    tree,
                });
            }
            members.write_with_software(&mut output, &mut disks)?;
        }
        Ok(output.finish())
    }
}

/// Explicit authoring options overriding the project definition at build time.
#[derive(Clone, Copy, Debug, Default)]
pub struct BuildOverrides<'a> {
    /// Explicit authoring memory request in MiB.
    pub memory_mib: Option<NonZeroU32>,
    /// Explicit owner-provisioned base name, or `default`.
    pub base: Option<&'a str>,
    /// Explicit ordered replacement for the project's pack selectors.
    pub packs: Option<&'a [String]>,
    /// Sign the application with this key instead of the one the build
    /// configuration names. The caller still has to enroll its public half.
    pub app_signing_key: Option<&'a [u8]>,
}

/// Build one pinned development C project with its selected offline builder.
///
/// The operator selects the build config and all trust roots. The only initial
/// project format is `[source] project` with one `app.c`, `/bin/app`, and no
/// extra files or package requests. An explicit incompatible selection never
/// falls back. Path arguments specify bytes, not trust. The result embeds
/// the independently signed base and requires no separate boot artifact.
///
/// # Errors
/// Refuses unsupported projects, unavailable builders, invalid trust or
/// pins, failed builds, invalid results, or unconfirmed builder teardown.
pub fn build_project(
    project: &Path,
    owner_config: &Path,
    worker: &Path,
    overrides: BuildOverrides<'_>,
) -> Result<BuiltApplication, BuildEvidenceError> {
    let project = project.canonicalize().map_err(BuildEvidenceError::Io)?;
    let mut definition = config::load(&project).map_err(BuildEvidenceError::Config)?;
    if let Some(memory) = overrides.memory_mib {
        definition = definition.with_memory_override(memory);
    }
    let spec = definition.spec();
    let kind = spec
        .source
        .managed_builder()
        .ok_or(BuildEvidenceError::NotManaged)?;
    let target = BuildTarget::Aarch64Linux;
    let lane = BuildLane::select(kind, target)?;
    let project_root = if project.is_dir() {
        project.as_path()
    } else {
        project.parent().ok_or(BuildEvidenceError::Project)?
    };
    let source = (lane.stage)(project_root, spec)?;

    let selection = overrides.base.or(spec.base.as_deref());
    let packs = overrides.packs.unwrap_or(&spec.packs);
    let (builder, provisioned) = provision(
        owner_config,
        lane,
        SignerRole::App,
        selection,
        packs,
        overrides.app_signing_key,
    )?;
    let memory_mib = resolve_memory(&definition, provisioned.resources())?;
    provisioned.approve(memory_mib, overrides.memory_mib)?;
    let candidate = builder.build(lane, worker, &source, OutputKind::Entrypoint)?;
    let entrypoint = candidate
        .entrypoint()
        .ok_or(BuildEvidenceError::Entrypoint)?;
    let model_credential = provisioned.model_credential.clone();
    Ok(BuiltApplication {
        machine: provisioned.seal(entrypoint, candidate.digest(), memory_mib)?,
        model_credential,
        provenance: candidate.provenance(),
    })
}

/// The pack names `project` asks for, before anything is built.
///
/// # Errors
/// Refuses a project that cannot be read, as [`build_project`] would.
pub fn project_packs(project: &Path) -> Result<Vec<String>, BuildEvidenceError> {
    let project = project.canonicalize().map_err(BuildEvidenceError::Io)?;
    let definition = config::load(&project).map_err(BuildEvidenceError::Config)?;
    Ok(definition.spec().packs.clone())
}

/// What to seal around an already compiled program.
#[derive(Clone, Copy, Debug, Default)]
pub struct ProgramSelection<'a> {
    /// Explicit memory request in MiB; packs supply a default otherwise.
    pub memory_mib: Option<NonZeroU32>,
    /// Owner-provisioned base name, or `default`. Its architecture is the machine's.
    pub base: Option<&'a str>,
    /// Owner-provisioned pack names, in composition order.
    pub packs: &'a [String],
    /// The one pack of an image launch record, in place of `packs`.
    pub image_root: Option<ImageRoot<'a>>,
    /// As [`BuildOverrides::app_signing_key`].
    pub app_signing_key: Option<&'a [u8]>,
}

/// A disk pack signed as `root` that the operator's configuration does not name.
/// It is verified as those it names are.
#[derive(Clone, Copy, Debug)]
pub struct ImageRoot<'a> {
    /// The `.tinypack` file.
    pub archive: &'a Path,
    /// Digest of that whole file.
    pub pin: PackageDigest,
    /// The trust snapshot that verifies it.
    pub trust: &'a Path,
    /// The publisher that snapshot speaks for.
    pub publisher: &'a str,
}

impl ImageRoot<'_> {
    fn pack(&self) -> io::Result<PackConfig> {
        // Paths of the configuration are relative to it; these are not.
        Ok(PackConfig {
            archive: std::path::absolute(self.archive)?,
            archive_pin: self.pin,
            trust: Trust {
                snapshot: std::path::absolute(self.trust)?,
                publisher: self.publisher.into(),
                minimum_generation: 1,
            },
        })
    }
}

/// What a machine sealed from a compiled program or a pack runs.
#[derive(Clone, Copy, Debug)]
pub enum Program<'a> {
    /// A compiled program, a `#!` script or an image launch record.
    File(&'a Path),
    /// The same, already read.
    Bytes(&'a [u8]),
    /// The words after `--`: a pack's application (`NAME` or `PACK:NAME`) and
    /// its arguments, or a script's path.
    Words {
        /// The name or path first.
        words: &'a [OsString],
        /// `NAME=VALUE` entries for an application.
        env: &'a [String],
    },
}

/// Seal a program compiled elsewhere, or a pack's application, with signed
/// packs into a machine.
///
/// Nothing is built or started, so this works on any Unix host for either
/// guest architecture. Trust, keys and packs come from the operator's config,
/// as for [`build_project`].
///
/// # Errors
/// Refuses a program that is not an ELF for the base's architecture, a `#!`
/// script or an image launch record; a word that names neither an application nor
/// a script; what an application does not declare; a record without the base
/// `image` or a disk pack signed as `root`; an image root with other packs or
/// another program; and invalid trust or pins, incompatible packs and
/// overlapping signers.
pub fn seal_program(
    program: Program<'_>,
    owner_config: &Path,
    selection: ProgramSelection<'_>,
) -> Result<SealedMachine, BuildEvidenceError> {
    let mut bytes = match program {
        Program::File(path) => {
            read_bounded(path, tm_package::MAX_MEMBER_BYTES).map_err(BuildEvidenceError::Io)?
        }
        Program::Bytes(bytes) => bytes.to_vec(),
        Program::Words { .. } => Vec::new(),
    };
    let root = owner_config.parent().ok_or(BuildEvidenceError::Manifest)?;
    let owner: OwnerConfig = read_toml(owner_config)?;
    // What an image launch record needs from the machine, only that base has.
    let image = bytes.starts_with(b"TMIMAGE1");
    if selection.image_root.is_some() && !(image && selection.packs.is_empty()) {
        return Err(BuildEvidenceError::ImageRoot);
    }
    let base = if image {
        if selection.base.unwrap_or(IMAGE_BASE) != IMAGE_BASE
            || !owner.custom_bases.contains_key(IMAGE_BASE)
        {
            return Err(BuildEvidenceError::ImageBase);
        }
        if selection.packs.is_empty() && selection.image_root.is_none() {
            return Err(BuildEvidenceError::ImageRoot);
        }
        Some(IMAGE_BASE)
    } else {
        selection.base
    };
    let image_root = selection
        .image_root
        .map(|root| root.pack())
        .transpose()
        .map_err(BuildEvidenceError::Io)?;
    let provisioned = select(
        root,
        owner,
        &GuestArch::ALL,
        SignerRole::App,
        base,
        selection.packs,
        image_root.as_ref(),
        selection.app_signing_key,
        None,
        unix_now()?,
    )?;
    match program {
        Program::Words { words, env } => {
            let offered = provisioned
                .pack
                .as_ref()
                .map_or(&[][..], |pack| pack.applications.as_slice());
            bytes = match choose_word(words, env, offered)? {
                Word::Application(pack, application) => {
                    application_record(pack, application, &words[1..], env)?
                }
                Word::Script(script) if words.len() == 1 && env.is_empty() => script,
                Word::Script(script) => script_record(&script, &words[1..], env)?,
            };
        }
        // The guest finds the disk by its signed name, not by the operator's name for it.
        Program::File(_) | Program::Bytes(_) if image => {
            if !provisioned.has_disk("root") {
                return Err(BuildEvidenceError::ImageRoot);
            }
        }
        Program::File(_) | Program::Bytes(_) => {
            if !runs_on(&bytes, provisioned.arch) {
                return Err(BuildEvidenceError::Program);
            }
        }
    }
    let program = bytes;
    let resources = provisioned.resources();
    let memory_mib = selection
        .memory_mib
        .or_else(|| resources.iter().rev().find_map(|r| r.default_memory_mib))
        // Else the least they run with: a script has nowhere else to ask.
        .or_else(|| resources.iter().filter_map(|r| r.minimum_memory_mib).max());
    check_memory(provisioned.resources(), memory_mib)?;
    provisioned.approve(memory_mib, selection.memory_mib)?;
    let digest = PackageDigest::of(&program);
    provisioned.seal(&program, digest, memory_mib)
}

/// What the word after `--` names.
pub enum Word<'a> {
    /// A pack's name and the application it declares.
    Application(&'a str, &'a Application),
    /// A `#!` script's bytes.
    Script(Vec<u8>),
}

/// The one owner of what a word after `--` means, and of what it accepts. A
/// declared application wins over any file of its name, which is then not read.
///
/// # Errors
/// Refuses a word that is neither, one that more than one pack offers, arguments
/// or environment an application does not take, and for a script an environment
/// entry that is not `NAME=VALUE`, repeats a name or sets a loader variable.
pub fn choose_word<'a>(
    words: &[OsString],
    env: &[String],
    offered: &'a [(String, Vec<Application>)],
) -> Result<Word<'a>, BuildEvidenceError> {
    let [word, args @ ..] = words else {
        return Err(BuildEvidenceError::Program);
    };
    let named = word.to_str().map_or_else(Vec::new, |word| {
        let (pack, name) = match word.split_once(':') {
            Some((pack, name)) => (Some(pack), name),
            None => (None, word),
        };
        offered
            .iter()
            .filter(|(owner, _)| pack.is_none_or(|pack| pack == owner))
            .filter_map(|(owner, applications)| {
                let found = applications.iter().find(|app| app.name == name)?;
                Some((owner.as_str(), found))
            })
            .collect()
    });
    let shown = word.to_string_lossy().into_owned();
    // Only the name is shown: the value may be a credential.
    let refuse_env = |entry: &str| {
        let name = entry.split_once('=').map_or(entry, |(name, _)| name);
        Err(BuildEvidenceError::ApplicationEnvironment(name.to_owned()))
    };
    // The first entry that is not `NAME=VALUE` with an allowed name, used once.
    let refused = |allowed: &dyn Fn(&str) -> bool| {
        let name = |entry: &String| entry.split_once('=').map(|(name, _)| name.to_owned());
        env.iter().enumerate().find_map(|(index, entry)| {
            let fine = name(entry).is_some_and(|own| {
                allowed(&own)
                    && !env[..index]
                        .iter()
                        .any(|other| name(other).as_ref() == Some(&own))
            });
            (!fine).then(|| refuse_env(entry))
        })
    };
    match named.as_slice() {
        [(pack, application)] => {
            if !args.is_empty() && !application.takes_args {
                return Err(BuildEvidenceError::ApplicationArguments(
                    application.name.clone(),
                ));
            }
            if let Some(refusal) =
                refused(&|name| application.env.iter().any(|allowed| allowed == name))
            {
                return refusal;
            }
            Ok(Word::Application(pack, application))
        }
        [] => {
            let script = match read_bounded(Path::new(word), tm_package::MAX_MEMBER_BYTES) {
                Ok(bytes) if bytes.starts_with(b"#!") => bytes,
                Ok(_) => return Err(not_a_script(shown, offered)),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    return Err(not_a_script(shown, offered));
                }
                Err(error) => return Err(BuildEvidenceError::Io(error)),
            };
            // The publisher's interpreter is the operator's own to configure, but
            // loader variables decide what code it is.
            if let Some(refusal) = refused(&|name| !name.is_empty() && !name.starts_with("LD_")) {
                return refusal;
            }
            Ok(Word::Script(script))
        }
        several => Err(BuildEvidenceError::AmbiguousApplication(
            several
                .iter()
                .map(|(pack, application)| format!("{pack}:{}", application.name))
                .collect::<Vec<_>>()
                .join(" or "),
        )),
    }
}

fn not_a_script(word: String, offered: &[(String, Vec<Application>)]) -> BuildEvidenceError {
    BuildEvidenceError::NotAScript {
        word,
        offered: offered
            .iter()
            .map(|(pack, applications)| {
                let names = applications.iter().map(|app| app.name.clone()).collect();
                (pack.clone(), names)
            })
            .collect(),
    }
}

fn application_record(
    pack: &str,
    application: &Application,
    args: &[OsString],
    env: &[String],
) -> Result<Vec<u8>, BuildEvidenceError> {
    let set: Vec<String> = application
        .set
        .iter()
        .map(|(name, value)| format!("{name}={value}"))
        .collect();
    let path = format!("/software/{pack}/{}", application.program);
    let argv: Vec<&[u8]> = std::iter::once(path.as_bytes())
        .chain(application.args.iter().map(String::as_bytes))
        .chain(args.iter().map(|arg| arg.as_encoded_bytes()))
        .collect();
    let env: Vec<&[u8]> = set.iter().chain(env).map(String::as_bytes).collect();
    tm_package::record::encode(&argv, &env).map_err(BuildEvidenceError::ArtifactTrust)
}

/// The script, its arguments and its environment, for the guest to start.
fn script_record(
    script: &[u8],
    args: &[OsString],
    env: &[String],
) -> Result<Vec<u8>, BuildEvidenceError> {
    let argv: Vec<&[u8]> = std::iter::once(&b"/app"[..])
        .chain(args.iter().map(|arg| arg.as_encoded_bytes()))
        .collect();
    let env: Vec<&[u8]> = env.iter().map(String::as_bytes).collect();
    tm_package::record::encode_file(&argv, &env, "/app", script)
        .map_err(BuildEvidenceError::ArtifactTrust)
}

/// Whether the guest of `arch` can start these bytes: its own ELF, or a script.
fn runs_on(program: &[u8], arch: GuestArch) -> bool {
    // ELF64, little endian, then `e_machine` at byte 18.
    let machine: [u8; 2] = match arch {
        GuestArch::Aarch64 => [183, 0],
        GuestArch::X86_64 => [62, 0],
    };
    program.starts_with(b"#!")
        || (program.starts_with(b"\x7fELF\x02\x01") && program.get(18..20) == Some(&machine))
}

fn check_memory(
    resources: &[tm_package::pack::PackResources],
    memory: Option<NonZeroU32>,
) -> Result<(), BuildEvidenceError> {
    if resources.iter().all(|r| r.allows_memory(memory)) {
        Ok(())
    } else {
        Err(BuildEvidenceError::PackMemoryRequirement)
    }
}

fn resolve_memory(
    definition: &config::LoadedWorkload,
    resources: &[tm_package::pack::PackResources],
) -> Result<Option<NonZeroU32>, BuildEvidenceError> {
    let defaults = resources
        .iter()
        .rev()
        .find_map(|r| r.default_memory_mib)
        .map(|memory| policy::NamedDefaults {
            authority: "signed pack defaults".into(),
            resources: ResourceRequest {
                cpus: None,
                memory_mib: Some(memory),
            },
        });
    let policy = policy::resolve(
        definition,
        &policy::OwnerGrants::default(),
        &[],
        &policy::ResourceDefaults {
            pack: defaults.as_ref(),
            ..Default::default()
        },
    )
    .map_err(|_| BuildEvidenceError::Project)?;
    let memory = policy
        .memory_mib()
        .requested
        .as_ref()
        .map(|setting| setting.value);
    check_memory(resources, memory)?;
    Ok(memory)
}

enum SignerRole {
    App,
    Boot,
}

/// The builder's verified parts and one job's correlation identifier.
struct Builder {
    parts: VerifiedBuilder,
    manifest: Manifest,
    lock: Vec<u8>,
    id: [u8; 16],
}

impl Builder {
    fn read(
        root: &Path,
        config: &BuilderConfig,
        lane: &BuildLane,
        manifest: Manifest,
    ) -> Result<Self, BuildEvidenceError> {
        let parts = (
            read_pinned(root, &config.kernel, 8 << 20, manifest.kernel)?,
            read_pinned(root, &config.payload, 24 << 20, manifest.payload)?,
            read_pinned(root, &config.base, lane.max_base_bytes, manifest.base)?,
        );
        let lock = read_pinned(root, &config.lock, 4 << 20, manifest.lock)?;
        let mut id = [0; 16];
        SystemRandom::new()
            .fill(&mut id)
            .map_err(|_| BuildEvidenceError::Request)?;
        Ok(Self {
            parts,
            manifest,
            lock,
            id,
        })
    }
}

fn verified_manifest(
    root: &Path,
    config: &BuilderConfig,
    lane: &BuildLane,
) -> Result<(Manifest, u64), BuildEvidenceError> {
    let bytes = read_pinned(root, &config.manifest, MAX_MANIFEST, config.manifest_pin)?;
    let manifest: Manifest = parse_toml(&bytes)?;
    let now = unix_now()?;
    verify_manifest(root, config, &manifest, &bytes, now, lane.kind, lane.target)?;
    Ok((manifest, now))
}

struct Provisioned {
    arch: GuestArch,
    workload_base: boot::VerifiedBootBundle,
    workload_trust: OperatorTrust,
    signing_key: Vec<u8>,
    pack: Option<PreparedPack>,
    model_credential: Option<PathBuf>,
}

impl Provisioned {
    fn resources(&self) -> &[tm_package::pack::PackResources] {
        self.pack
            .as_ref()
            .map_or(&[][..], |pack| pack.resources.as_slice())
    }

    /// A project or a pack cannot take host memory on its own say: past the
    /// default, a machine with a software disk is signed only at a size the
    /// user asked for.
    fn approve(
        &self,
        memory: Option<NonZeroU32>,
        asked: Option<NonZeroU32>,
    ) -> Result<(), BuildEvidenceError> {
        let disk = self
            .pack
            .as_ref()
            .is_some_and(|pack| !pack.base.software_disks().is_empty());
        match memory {
            Some(memory)
                if disk
                    && asked.is_none()
                    && memory.get() > tm_runtime::launch::SOFTWARE_MEMORY_MIB =>
            {
                Err(BuildEvidenceError::MemoryApproval(memory))
            }
            _ => Ok(()),
        }
    }

    /// Whether a composed pack holds a disk signed under this name.
    fn has_disk(&self, name: &str) -> bool {
        self.pack
            .as_ref()
            .is_some_and(|pack| pack.base.software_disks().iter().any(|d| d.name == name))
    }

    /// Sign `program` against the base, composed with any packs.
    fn seal(
        self,
        program: &[u8],
        entrypoint: PackageDigest,
        memory_mib: Option<NonZeroU32>,
    ) -> Result<SealedMachine, BuildEvidenceError> {
        let input_base = self.workload_base.digest();
        let (boot_archive, evidence) = self.pack.as_ref().map_or_else(
            || (&self.workload_base, Vec::new()),
            |pack| (&pack.base, pack.evidence()),
        );
        let app = tm_package::seal_fixture_with_packs(
            self.arch,
            program,
            boot_archive.digest(),
            &self.signing_key,
            &evidence,
            memory_mib,
        )
        .map_err(BuildEvidenceError::ArtifactTrust)?;
        let (boot, software, base_trust, pack_trust) = match self.pack {
            Some(pack) => (pack.base, pack.software, pack.trust, pack.pack_trust),
            None => (
                self.workload_base,
                SoftwareMembers::new(),
                self.workload_trust,
                Vec::new(),
            ),
        };
        Ok(SealedMachine {
            application: PackageDigest::of(&app),
            app,
            memory_mib,
            base: boot.digest(),
            arch: self.arch,
            base_trust,
            pack_trust,
            input_base,
            entrypoint,
            boot,
            software,
        })
    }
}

impl Builder {
    fn build(
        &self,
        lane: &BuildLane,
        worker: &Path,
        source: &[u8],
        output: OutputKind,
    ) -> Result<CandidateImage, BuildEvidenceError> {
        (lane.produce)(
            &self.parts,
            worker,
            &PinnedBuildInputs {
                output,
                id: self.id,
                source,
                source_digest: PackageDigest::of(source),
                lock: &self.lock,
                lock_digest: self.manifest.lock,
                toolchain: self.manifest.base,
            },
        )
    }
}

fn unix_now() -> Result<u64, BuildEvidenceError> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| BuildEvidenceError::Clock)?
        .as_secs())
}

/// Verify the builder, then everything that goes around what it produces.
fn provision(
    owner_config: &Path,
    lane: &BuildLane,
    role: SignerRole,
    selection: Option<&str>,
    pack_names: &[String],
    signing_override: Option<&[u8]>,
) -> Result<(Builder, Provisioned), BuildEvidenceError> {
    let root = owner_config.parent().ok_or(BuildEvidenceError::Manifest)?;
    let mut owner: OwnerConfig = read_toml(owner_config)?;
    let config = owner.builder.take().ok_or(BuildEvidenceError::NoBuilder)?;
    let (manifest, now) = verified_manifest(root, &config, lane)?;
    let provisioned = select(
        root,
        owner,
        &[GuestArch::Aarch64],
        role,
        selection,
        pack_names,
        None,
        signing_override,
        Some(manifest.publisher.key_id),
        now,
    )?;
    Ok((Builder::read(root, &config, lane, manifest)?, provisioned))
}

/// The base `just builder` provisions for packs that hold a disk.
const DISK_BASE: &str = "disk-packs";
/// The base it provisions for programs that run on a container image's filesystem.
const IMAGE_BASE: &str = "image";

/// The base at `archive`, verified for the first of `arches` it is built for.
fn verified_base(
    root: &Path,
    archive: &Path,
    trust: &Trust,
    arches: &[GuestArch],
    now: u64,
) -> Result<(boot::VerifiedBootBundle, GuestArch), BuildEvidenceError> {
    let bytes = read_bounded(&root.join(archive), boot::MAX_BOOT_BUNDLE_BYTES)
        .map_err(BuildEvidenceError::Io)?;
    let evidence = load_trust(root, trust)?;
    let mut verified = Err(tm_package::Error::Target);
    let mut found = None;
    for &arch in arches {
        verified = boot::verify(
            &bytes,
            &evidence,
            &trust.publisher,
            &GuestTarget::fixture(arch),
            now,
            trust.minimum_generation,
        );
        if !matches!(verified, Err(tm_package::Error::Target)) {
            found = Some(arch);
            break;
        }
    }
    let base = verified.map_err(BuildEvidenceError::ArtifactTrust)?;
    let arch = found.ok_or(BuildEvidenceError::ArtifactTrust(tm_package::Error::Target))?;
    Ok((base, arch))
}

/// Refuse the base `image` of `owner_config` if it is no longer trusted now. A
/// machine kept from an earlier build needs this: expiry changes no file.
///
/// # Errors
/// Refuses a missing base, and one that does not verify.
pub fn check_image_base(owner_config: &Path) -> Result<(), BuildEvidenceError> {
    let root = owner_config.parent().ok_or(BuildEvidenceError::Manifest)?;
    let owner: OwnerConfig = read_toml(owner_config)?;
    let base = owner
        .custom_bases
        .get(IMAGE_BASE)
        .ok_or(BuildEvidenceError::BaseUnavailable)?;
    verified_base(
        root,
        &base.archive,
        &base.trust,
        &GuestArch::ALL,
        unix_now()?,
    )
    .map(drop)
}

/// Refuse the base of `owner_config` that `pin` names if it is no longer trusted
/// now, for a kept machine that was composed on it.
///
/// # Errors
/// Refuses a base the configuration no longer names, and one that does not verify.
pub fn check_base(owner_config: &Path, pin: PackageDigest) -> Result<(), BuildEvidenceError> {
    let root = owner_config.parent().ok_or(BuildEvidenceError::Manifest)?;
    let owner: OwnerConfig = read_toml(owner_config)?;
    // A named base first, as `launch_trust` looks them up.
    let default = (
        owner.workload_base_pin,
        &owner.workload_base,
        &owner.workload_base_trust,
    );
    let (_, archive, trust) = owner
        .custom_bases
        .values()
        .map(|base| (base.pin, &base.archive, &base.trust))
        .chain([default])
        .find(|(own, ..)| *own == pin)
        .ok_or(BuildEvidenceError::BaseUnavailable)?;
    verified_base(root, archive, trust, &GuestArch::ALL, unix_now()?).map(drop)
}

/// Verify the operator's selected base, signing key and packs.
#[allow(clippy::too_many_arguments)]
fn select(
    root: &Path,
    owner: OwnerConfig,
    arches: &[GuestArch],
    role: SignerRole,
    selection: Option<&str>,
    pack_names: &[String],
    image_root: Option<&PackConfig>,
    signing_override: Option<&[u8]>,
    builder_signer: Option<PackageDigest>,
    now: u64,
) -> Result<Provisioned, BuildEvidenceError> {
    if pack_names.len() > tm_package::pack::MAX_PACKS {
        return Err(BuildEvidenceError::Manifest);
    }
    let packs = pack_names
        .iter()
        .map(|name| {
            owner
                .pack_sources
                .get(name)
                .filter(|_| valid_artifact_selector(name))
                .ok_or(BuildEvidenceError::PackUnavailable)
        })
        .chain(image_root.map(Ok))
        .collect::<Result<Vec<_>, _>>()?;
    // Only a base that mounts disks can take a disk pack, so with none named
    // prefer the operator's `disk-packs`. A pack that cannot be read is left for
    // its verification to report.
    let disk_pack = selection.is_none()
        && packs.iter().any(|pack| {
            tm_runtime::input::pack_manifest(&root.join(&pack.archive))
                .is_ok_and(|claims| claims.software_disk.is_some())
        });
    let selection = selection
        .or((disk_pack && owner.custom_bases.contains_key(DISK_BASE)).then_some(DISK_BASE));
    let (archive, pin, trust) = match selection {
        None | Some("default") => (
            &owner.workload_base,
            owner.workload_base_pin,
            &owner.workload_base_trust,
        ),
        Some(name) if valid_artifact_selector(name) => {
            let base = owner
                .custom_bases
                .get(name)
                .ok_or(BuildEvidenceError::BaseUnavailable)?;
            (&base.archive, base.pin, &base.trust)
        }
        Some(_) => return Err(BuildEvidenceError::BaseUnavailable),
    };
    let (workload_base, arch) = verified_base(root, archive, trust, arches, now)?;
    if workload_base.digest() != pin {
        return Err(BuildEvidenceError::Digest);
    }
    if !workload_base.software_disks().is_empty()
        || (packs.is_empty() && workload_base.mounts_software())
    {
        return Err(BuildEvidenceError::BaseUnavailable);
    }
    if disk_pack && !workload_base.mounts_software() {
        return Err(BuildEvidenceError::DiskPackBase);
    }
    let signing_key = if let Some(key) = signing_override {
        key.to_vec()
    } else {
        let path = match role {
            SignerRole::App => owner.app_signing_key.as_ref(),
            SignerRole::Boot => owner.boot_signing_key.as_ref(),
        }
        .ok_or(BuildEvidenceError::Manifest)?;
        read_bounded(&root.join(path), tm_keys::MAX_KEY_BYTES).map_err(BuildEvidenceError::Io)?
    };
    let signer = tm_keys::Signer::load(&signing_key)
        .map_err(|_| BuildEvidenceError::ArtifactTrust(tm_package::Error::Signing))?;
    let output_signer = PackageDigest::of(signer.public_key());
    if builder_signer == Some(output_signer)
        || (matches!(role, SignerRole::App) && output_signer == workload_base.signer())
        || builder_signer == Some(workload_base.signer())
    {
        return Err(BuildEvidenceError::SignerOverlap);
    }
    let pack = if !packs.is_empty() {
        let key = owner
            .boot_signing_key
            .as_ref()
            .ok_or(BuildEvidenceError::Manifest)?;
        let prepared = prepare_packs(root, &owner, &packs, &workload_base, key, now)?;
        if prepared.base.signer() == output_signer || builder_signer == Some(prepared.base.signer())
        {
            return Err(BuildEvidenceError::SignerOverlap);
        }
        // Whoever signs a pulled disk must not also be able to sign what runs it.
        if image_root.is_some() {
            for input in &prepared.inputs {
                let signer = input
                    .evidence()
                    .claims()
                    .map_err(BuildEvidenceError::ArtifactTrust)?
                    .publisher
                    .key_id;
                if [
                    output_signer,
                    prepared.base.signer(),
                    workload_base.signer(),
                ]
                .contains(&signer)
                {
                    return Err(BuildEvidenceError::SignerOverlap);
                }
            }
        }
        Some(prepared)
    } else {
        None
    };
    Ok(Provisioned {
        arch,
        workload_base,
        workload_trust: trust.resolved(root),
        signing_key,
        pack,
        model_credential: owner.model_credential.map(|path| root.join(path)),
    })
}

fn prepare_packs(
    root: &Path,
    owner: &OwnerConfig,
    packs: &[&PackConfig],
    base: &boot::VerifiedBootBundle,
    key: &Path,
    now: u64,
) -> Result<PreparedPack, BuildEvidenceError> {
    use tm_package::pack::merge_mailbox_contract;

    let target = base.target().clone();
    let staging = std::env::temp_dir();
    let inputs = packs
        .iter()
        .map(|pack| {
            VerifiedPackInput::capture(
                &root.join(&pack.archive),
                pack.archive_pin,
                &tm_runtime::launch::TrustSource {
                    snapshot: &root.join(&pack.trust.snapshot),
                    publisher: &pack.trust.publisher,
                    minimum_generation: pack.trust.minimum_generation,
                },
                &target,
                &staging,
            )
            .map_err(|error| {
                match error
                    .get_ref()
                    .and_then(|e| e.downcast_ref::<tm_package::Error>())
                {
                    Some(tm_package::Error::Digest) => BuildEvidenceError::Digest,
                    Some(error) => BuildEvidenceError::ArtifactTrust(*error),
                    None => BuildEvidenceError::Io(error),
                }
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mut resources = Vec::new();
    let mut contributions = Vec::new();
    let mut contract = None;
    let mut disks: Vec<boot::PackDisk> = Vec::new();
    let mut applications = Vec::new();
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut software = SoftwareMembers::new();
    for input in &inputs {
        let verified = input.declaration();
        contract = merge_mailbox_contract(contract, verified.mailbox())
            .map_err(BuildEvidenceError::ArtifactTrust)?;
        resources.push(verified.resources());
        match input.payload() {
            PackPayload::Rootfs(bytes) => contributions.push(bytes.as_slice()),
            #[cfg(unix)]
            PackPayload::Software(_, disk) => {
                // Its publisher may have signed it without this check.
                if !ext4_with_whole_blocks(disk.file()).map_err(BuildEvidenceError::Io)? {
                    return Err(BuildEvidenceError::DiskFilesystem);
                }
                if let Some(disk) = verified.pack_disk() {
                    if !verified.applications().is_empty() {
                        applications.push((disk.name.clone(), verified.applications().to_vec()));
                    }
                    disks.push(disk);
                }
                software.push((
                    disk.file().try_clone().map_err(BuildEvidenceError::Io)?,
                    disk.tree().clone(),
                ));
            }
        }
    }
    boot::PackDisk::validate_all(&disks).map_err(BuildEvidenceError::ArtifactTrust)?;
    let trust = owner
        .prepared_base_trust
        .as_ref()
        .ok_or(BuildEvidenceError::Manifest)?;
    let key =
        read_bounded(&root.join(key), tm_keys::MAX_KEY_BYTES).map_err(BuildEvidenceError::Io)?;
    let prepared = prepare_contributions(base, &contributions, &disks, &key)
        .map_err(BuildEvidenceError::Rootfs)?;
    let base = boot::verify(
        &prepared.archive,
        &load_trust(root, trust)?,
        &trust.publisher,
        &target,
        now,
        trust.minimum_generation,
    )
    .map_err(BuildEvidenceError::ArtifactTrust)?;
    Ok(PreparedPack {
        inputs,
        resources,
        base,
        software,
        applications,
        trust: trust.resolved(root),
        pack_trust: packs.iter().map(|pack| pack.trust.resolved(root)).collect(),
    })
}

fn parse_toml<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, BuildEvidenceError> {
    toml::from_str(std::str::from_utf8(bytes).map_err(|_| BuildEvidenceError::Manifest)?)
        .map_err(|_| BuildEvidenceError::Manifest)
}

fn read_toml<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T, BuildEvidenceError> {
    parse_toml(&read_named(path, MAX_MANIFEST)?)
}

/// The trust `owner_config` names for the base and for each pack that `application`
/// was sealed with. A pack whose publisher it does not name is left out, so a launch
/// refuses for want of it.
///
/// # Errors
/// Refuses a configuration no build would accept.
pub fn launch_trust(
    owner_config: &Path,
    application: Option<&tm_package::VerifiedPackage>,
) -> Result<(OperatorTrust, Vec<OperatorTrust>), BuildEvidenceError> {
    let root = owner_config.parent().ok_or(BuildEvidenceError::Manifest)?;
    let owner: OwnerConfig = read_toml(owner_config)?;
    let packs: Vec<_> = application
        .into_iter()
        .flat_map(tm_package::VerifiedPackage::pack_evidence)
        .collect();
    let base = if packs.is_empty() {
        application.and_then(|application| {
            let pin = application.manifest().base_digest;
            let mut bases = owner.custom_bases.values();
            bases.find(|base| base.pin == pin).map(|base| &base.trust)
        })
    } else {
        // Sealing with packs signs a new base.
        owner.prepared_base_trust.as_ref()
    };
    let packs = packs.iter().filter_map(|pack| {
        let publisher = pack.claims().ok()?.publisher.name;
        let mut sources = owner.pack_sources.values();
        let source = sources.find(|source| source.trust.publisher == publisher)?;
        Some(source.trust.resolved(root))
    });
    Ok((
        base.unwrap_or(&owner.workload_base_trust).resolved(root),
        packs.collect(),
    ))
}

/// The archive `owner_config` holds for the pack `name`, as written there.
///
/// # Errors
/// As [`pack_pin`].
pub fn pack_archive(owner_config: &str, name: &str) -> Result<Option<PathBuf>, BuildEvidenceError> {
    Ok(owner_pack(owner_config, name)?.map(|pack| pack.archive))
}

/// The pin `owner_config` holds for the pack `name`, if it names one.
///
/// # Errors
/// Refuses text no build would accept and a name no build can select.
pub fn pack_pin(
    owner_config: &str,
    name: &str,
) -> Result<Option<PackageDigest>, BuildEvidenceError> {
    Ok(owner_pack(owner_config, name)?.map(|pack| pack.archive_pin))
}

fn owner_pack(owner_config: &str, name: &str) -> Result<Option<PackConfig>, BuildEvidenceError> {
    if !valid_artifact_selector(name) {
        return Err(BuildEvidenceError::PackUnavailable);
    }
    if owner_config.len() > MAX_MANIFEST {
        return Err(BuildEvidenceError::Manifest);
    }
    let mut owner: OwnerConfig = parse_toml(owner_config.as_bytes())?;
    Ok(owner.pack_sources.remove(name))
}

fn read_pinned(
    root: &Path,
    path: &Path,
    max: usize,
    expected: PackageDigest,
) -> Result<Vec<u8>, BuildEvidenceError> {
    let bytes = read_bounded(&root.join(path), max).map_err(BuildEvidenceError::Io)?;
    if PackageDigest::of(&bytes) != expected {
        return Err(BuildEvidenceError::Digest);
    }
    Ok(bytes)
}

fn load_trust(root: &Path, trust: &Trust) -> Result<TrustEvidence, BuildEvidenceError> {
    let bytes = read_bounded(&root.join(&trust.snapshot), MAX_TRUST_BYTES)
        .map_err(BuildEvidenceError::Io)?;
    TrustEvidence::parse(&bytes).map_err(BuildEvidenceError::ArtifactTrust)
}

fn verify_manifest(
    root: &Path,
    config: &BuilderConfig,
    manifest: &Manifest,
    bytes: &[u8],
    now: u64,
    kind: BuilderKind,
    target: BuildTarget,
) -> Result<(), BuildEvidenceError> {
    let architecture = match target {
        BuildTarget::Aarch64Linux => "aarch64",
        BuildTarget::X86_64Linux => "x86_64",
    };
    if manifest.version != 1
        || manifest.boot_abi != 2
        || manifest.architecture != architecture
        || manifest.toolchain != kind.as_str()
    {
        return Err(BuildEvidenceError::Manifest);
    }
    let signature = read_bounded(&root.join(&config.signature), tm_keys::SIGNATURE_LEN)
        .map_err(BuildEvidenceError::Io)?;
    load_trust(root, &config.trust)?
        .verify_statement(
            &manifest.publisher,
            &config.trust.publisher,
            &[IMAGE_DOMAIN, bytes].concat(),
            &signature,
            now,
            config.trust.minimum_generation,
        )
        .map_err(BuildEvidenceError::ArtifactTrust)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_packs_a_project_asks_for_are_read_before_it_is_built() {
        let dir = std::env::temp_dir().join(format!("tm-project-packs-{}", std::process::id()));
        init_project(&dir).unwrap();
        assert!(project_packs(&dir).unwrap().is_empty());
        let file = dir.join("tinymachine.toml");
        let text = std::fs::read_to_string(&file).unwrap();
        std::fs::write(&file, format!("packs = [\"python\"]\n{text}")).unwrap();
        assert_eq!(project_packs(&dir).unwrap(), ["python"]);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_configuration_without_a_builder_names_the_command_that_adds_one() {
        let dir = std::env::temp_dir().join(format!("tm-no-builder-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let config = dir.join("owner-build.toml");
        let text = format!(
            "workload_base = 'b'\nworkload_base_pin = '{}'\n[workload_base_trust]\n\
             snapshot = 't'\npublisher = 'p'\nminimum_generation = 1\n",
            "0".repeat(96)
        );
        std::fs::write(&config, text).unwrap();
        let Err(error) = provision(&config, &LANES[0], SignerRole::App, None, &[], None) else {
            panic!("built without a builder");
        };
        assert!(error.to_string().contains("just builder"), "{error}");
        std::fs::remove_dir_all(dir).unwrap();
    }
    use aws_lc_rs::signature::{KeyPair, ML_DSA_87_SIGNING, PqdsaKeyPair};

    fn verify_nix_manifest(
        root: &Path,
        config: &BuilderConfig,
        manifest: &Manifest,
        bytes: &[u8],
        now: u64,
    ) -> Result<(), BuildEvidenceError> {
        verify_manifest(
            root,
            config,
            manifest,
            bytes,
            now,
            BuilderKind::Nix,
            BuildTarget::Aarch64Linux,
        )
    }

    struct Scratch(PathBuf);

    impl Scratch {
        fn new() -> Result<Self, Box<dyn std::error::Error>> {
            let mut nonce = [0; 16];
            SystemRandom::new()
                .fill(&mut nonce)
                .map_err(|_| "test entropy unavailable")?;
            let path = Path::new("/tmp").join(format!(
                "tm-builder-trust-{:032x}",
                u128::from_be_bytes(nonce)
            ));
            let mut builder = std::fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder.create(&path)?;
            Ok(Self(path))
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn memory_defaults_follow_pack_order_but_minima_are_sticky()
    -> Result<(), Box<dyn std::error::Error>> {
        use tm_package::pack::PackResources;
        let scratch = Scratch::new()?;
        let project = scratch.0.join("tinymachine.toml");
        let source = "entrypoint = '/bin/app'\n[source]\nproject = '.'\n";
        std::fs::write(&project, source)?;
        let packs = [
            PackResources {
                default_memory_mib: NonZeroU32::new(80),
                minimum_memory_mib: NonZeroU32::new(90),
            },
            PackResources {
                default_memory_mib: NonZeroU32::new(96),
                minimum_memory_mib: None,
            },
        ];
        let definition = config::load(&project)?;
        assert_eq!(resolve_memory(&definition, &packs)?, NonZeroU32::new(96));
        assert!(matches!(
            resolve_memory(&definition, &[packs[1], packs[0]]),
            Err(BuildEvidenceError::PackMemoryRequirement)
        ));
        std::fs::write(&project, format!("{source}[resources]\nmemory_mib = 112\n"))?;
        let definition = config::load(&project)?;
        assert_eq!(resolve_memory(&definition, &packs)?, NonZeroU32::new(112));
        let definition = definition.with_memory_override(128.try_into()?);
        assert_eq!(resolve_memory(&definition, &packs)?, NonZeroU32::new(128));
        Ok(())
    }

    #[test]
    fn default_and_local_templates_lower_to_the_same_bounded_format() {
        let bundled = stage_template(DEFAULT_TEMPLATE).unwrap();
        assert_eq!(bundled[0], 7);
        assert_eq!(&bundled[5..12], b"message");
        assert_ne!(
            bundled,
            stage_template(b"[files]\nmessage = 'local'\n").unwrap()
        );
        let first = stage_template(b"[files]\nb = '2'\na = '1'\n").unwrap();
        let second = stage_template(b"[files]\na = '1'\nb = '2'\n").unwrap();
        assert_eq!(first, second);
        for bad in [
            "[files]",
            "[files]\n'../init' = 'script'",
            "[files]\n'.hidden' = 'script'",
            "[files]\nname = [1]",
            "[files]\nname = 'text'\n[grant]\nnetwork = true",
            "[files]\n'two words' = 'x'",
            "[files]\n'' = 'x'",
        ] {
            assert!(matches!(
                stage_template(bad.as_bytes()),
                Err(BuildEvidenceError::Template)
            ));
        }
    }

    #[test]
    fn template_names_keep_the_guest_file_alphabet_and_length() {
        let named = |name: &str| stage_template(format!("[files]\n'{name}' = 'x'").as_bytes());
        assert!(named("A-b_c.9").is_ok());
        assert!(named(&"n".repeat(64)).is_ok());
        assert!(matches!(
            named(&"n".repeat(65)),
            Err(BuildEvidenceError::Template)
        ));
    }

    #[test]
    fn verified_builder_manifest_binds_target_members_signer_and_freshness()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::fs;
        let scratch = Scratch::new()?;
        let signer = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).map_err(|_| "fixture key")?;
        let public = signer.public_key().as_ref();
        let pub_hex: String = public.iter().map(|byte| format!("{byte:02x}")).collect();
        let pin = PackageDigest::of(b"fixture bytes");
        let bytes = format!(
            r#"version = 1
boot_abi = 2
architecture = "aarch64"
toolchain = "nix"
kernel = "{pin}"
payload = "{pin}"
base = "{pin}"
lock = "{pin}"
[publisher]
name = "builder"
key_id = "{}"
"#,
            PackageDigest::of(public)
        );
        let statement = [IMAGE_DOMAIN, bytes.as_bytes()].concat();
        let mut signature = vec![0; tm_keys::SIGNATURE_LEN];
        let len = signer
            .sign(&statement, &mut signature)
            .map_err(|_| "fixture signature")?;
        signature.truncate(len);
        let signature_file = scratch.0.join("builder.sig");
        fs::write(&signature_file, &signature)?;
        let trust_file = scratch.0.join("trust.toml");
        let trust = format!(
            r#"version = 1
suite = "tm-dev-mldsa87-sha384-v1"
generation = 2
valid_from = 1
valid_until = 10
publisher = "builder"
public_key = "{pub_hex}"
revoked_keys = []
revoked_manifests = []
"#
        );
        fs::write(&trust_file, &trust)?;
        fs::write(scratch.0.join("builder.toml"), &bytes)?;
        let mut builder = BuilderConfig {
            manifest: "builder.toml".into(),
            manifest_pin: PackageDigest::of(bytes.as_bytes()),
            signature: "builder.sig".into(),
            trust: Trust {
                snapshot: "trust.toml".into(),
                publisher: "builder".into(),
                minimum_generation: 2,
            },
            kernel: "Image".into(),
            payload: "payload".into(),
            base: "base".into(),
            lock: "lock".into(),
        };
        let manifest: Manifest = read_toml(&scratch.0.join(&builder.manifest))?;
        verify_nix_manifest(&scratch.0, &builder, &manifest, bytes.as_bytes(), 5)?;
        assert!(matches!(
            verify_nix_manifest(&scratch.0, &builder, &manifest, bytes.as_bytes(), 10),
            Err(BuildEvidenceError::ArtifactTrust(
                tm_package::Error::TrustEvidence
            ))
        ));
        assert!(matches!(
            verify_manifest(
                &scratch.0,
                &builder,
                &manifest,
                bytes.as_bytes(),
                5,
                BuilderKind::Nix,
                BuildTarget::X86_64Linux,
            ),
            Err(BuildEvidenceError::Manifest)
        ));
        for (key, value) in [
            ("version = 1", "version = 2"),
            ("boot_abi = 2", "boot_abi = 1"),
            ("aarch64", "x86_64"),
            ("\"nix\"", "\"bitbake\""),
        ] {
            let altered = bytes.replacen(key, value, 1);
            let other = parse_toml(altered.as_bytes())?;
            assert!(matches!(
                verify_nix_manifest(&scratch.0, &builder, &other, altered.as_bytes(), 5),
                Err(BuildEvidenceError::Manifest)
            ));
        }
        let changed = format!("{bytes}\n# same fields, different bytes\n");
        assert!(matches!(
            verify_nix_manifest(&scratch.0, &builder, &manifest, changed.as_bytes(), 5),
            Err(BuildEvidenceError::ArtifactTrust(
                tm_package::Error::Signature
            ))
        ));
        builder.trust.publisher = "wrong".into();
        assert!(matches!(
            verify_nix_manifest(&scratch.0, &builder, &manifest, bytes.as_bytes(), 5),
            Err(BuildEvidenceError::ArtifactTrust(
                tm_package::Error::Publisher
            ))
        ));
        builder.trust.publisher = "builder".into();
        builder.trust.minimum_generation = 3;
        assert!(matches!(
            verify_nix_manifest(&scratch.0, &builder, &manifest, bytes.as_bytes(), 5),
            Err(BuildEvidenceError::ArtifactTrust(
                tm_package::Error::TrustEvidence
            ))
        ));
        builder.trust.minimum_generation = 2;
        let revoking = trust.replace(
            "revoked_manifests = []",
            &format!(
                "revoked_manifests = [\"{}\"]",
                PackageDigest::of(&statement)
            ),
        );
        fs::write(trust_file, revoking)?;
        assert!(matches!(
            verify_nix_manifest(&scratch.0, &builder, &manifest, bytes.as_bytes(), 5),
            Err(BuildEvidenceError::ArtifactTrust(
                tm_package::Error::TrustEvidence
            ))
        ));
        fs::write(scratch.0.join(&builder.kernel), b"fixture bytes")?;
        assert_eq!(
            read_pinned(&scratch.0, &builder.kernel, 16, manifest.kernel)?,
            b"fixture bytes"
        );
        fs::write(scratch.0.join(&builder.kernel), b"changed")?;
        assert!(matches!(
            read_pinned(&scratch.0, &builder.kernel, 16, manifest.kernel),
            Err(BuildEvidenceError::Digest)
        ));
        assert!(matches!(
            read_pinned(&scratch.0, &builder.kernel, 2, manifest.kernel),
            Err(BuildEvidenceError::Io(_))
        ));
        assert!(matches!(
            parse_toml::<Manifest>(b"\xff"),
            Err(BuildEvidenceError::Manifest)
        ));
        Ok(())
    }
}

#[cfg(test)]
mod example_tests {
    #[test]
    fn a_program_is_an_elf_for_the_guest_or_a_script() {
        use tm_package::GuestArch::{Aarch64, X86_64};
        let mut elf = [0; 20];
        elf[..6].copy_from_slice(b"\x7fELF\x02\x01");
        elf[18] = 62;
        assert!(super::runs_on(&elf, X86_64) && !super::runs_on(&elf, Aarch64));
        elf[18] = 183;
        assert!(super::runs_on(&elf, Aarch64) && !super::runs_on(&elf, X86_64));
        assert!(super::runs_on(b"#!/bin/sh", X86_64));
        assert!(!super::runs_on(&elf[..19], Aarch64) && !super::runs_on(b"text", Aarch64));
    }

    #[test]
    fn example_owner_config_and_trust_parse() {
        let pin = "0".repeat(96);
        let owner = include_str!("../../../examples/config/owner-build.toml")
            .replace("<digest `base seal-fixture` prints, 96 hex digits>", &pin)
            .replace("<SHA-384 of builder.toml, 96 hex digits>", &pin);
        toml::from_str::<super::OwnerConfig>(&owner).unwrap();
        let trust = include_str!("../../../examples/config/app-trust.toml").replace(
            "<raw ML-DSA-87 public key, 5184 hex digits>",
            &"0".repeat(5184),
        );
        tm_package::TrustEvidence::parse(trust.as_bytes()).unwrap();
    }
}
