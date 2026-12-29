//! Load one project definition and its explicit, project-local fragments.

mod error;

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::num::{NonZeroU16, NonZeroU32};
use std::path::{Path, PathBuf};

use serde::Deserialize;
use tm_contract::workload::{
    BuildInputs, BuildSource, BuilderKind, Endpoint, PackageVersion, PolicyRequest,
    ResourceRequest, WorkloadSpec, valid_artifact_selector,
};

use crate::input::read_bounded;
use crate::policy::{Origin, Selected};

pub use error::LoadError;
use error::invalid;

const MAX_FILES: usize = 16;
const MAX_FILE_BYTES: usize = 64 * 1024;
const FILENAME: &str = "tinymachine.toml";

/// A workload definition and the exact origins of its author-supplied values.
#[derive(Debug)]
pub struct LoadedWorkload {
    spec: WorkloadSpec,
    source_file: PathBuf,
    entrypoint_file: PathBuf,
    pub(crate) permissions: AuthoredPermissions,
    pub(crate) resources: AuthoredResources,
    package_files: BTreeMap<String, PathBuf>,
    build_files: BTreeMap<String, PathBuf>,
}

impl LoadedWorkload {
    /// Apply an explicit authoring override without changing any owner authority.
    pub fn with_memory_override(mut self, memory: NonZeroU32) -> Self {
        self.spec.resources.memory_mib = Some(memory);
        self.resources.memory_mib = Some(Selected {
            value: memory,
            origin: Origin::CommandLine,
        });
        self
    }

    /// The portable workload intent, with sources relative to the project root.
    pub fn spec(&self) -> &WorkloadSpec {
        &self.spec
    }

    /// The file that declared the source.
    pub fn source_file(&self) -> &Path {
        &self.source_file
    }

    /// File that selected the package version request; the first wins ties.
    pub fn package_origin(&self, package: &str) -> Option<&Path> {
        self.package_files.get(package).map(PathBuf::as_path)
    }

    /// First file that listed this project-relative native build input.
    pub fn build_file_origin(&self, input: &str) -> Option<&Path> {
        self.build_files.get(input).map(PathBuf::as_path)
    }

    /// The file that decided the entrypoint.
    pub fn entrypoint_file(&self) -> &Path {
        &self.entrypoint_file
    }
}

/// Read a definition file or `tinymachine.toml` in a directory, then load includes depth first.
/// An explicit file uses its containing directory as the project root.
/// The declaring file overrides included entrypoints; build sources never override.
///
/// # Errors
/// Refuses unreadable, oversized, conflicting, cyclic, or invalid definitions.
pub fn load(path: &Path) -> Result<LoadedWorkload, LoadError> {
    let span = tracing::info_span!(
        target: "tinymachine::config",
        "config.load",
        operation_id = tm_telemetry::next_operation_id(),
        outcome = tracing::field::Empty
    );
    span.in_scope(|| {
        let result = load_definition(path);
        span.record("outcome", if result.is_ok() { "ok" } else { "refused" });
        result
    })
}

fn load_definition(path: &Path) -> Result<LoadedWorkload, LoadError> {
    let canonical = path
        .canonicalize()
        .map_err(|e| invalid(path, e.to_string()))?;
    let (root, manifest) = if canonical.is_dir() {
        let manifest = canonical.join(FILENAME);
        (canonical, manifest)
    } else {
        // A path that is not a directory has a name, or canonicalize refused it.
        let name = path.file_name().unwrap_or_default();
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let root = parent
            .canonicalize()
            .map_err(|e| invalid(path, e.to_string()))?;
        let manifest = root.join(name);
        (root, manifest)
    };
    let mut loader = Loader {
        root: &root,
        seen: BTreeSet::new(),
        active: BTreeSet::new(),
        source: None,
        base: None,
        packs: Vec::new(),
        entrypoint: None,
        permissions: AuthoredPermissions::default(),
        resources: AuthoredResources::default(),
        packages: BTreeMap::new(),
        build_files: BTreeMap::new(),
        build_order: Vec::new(),
    };
    loader.visit(&manifest)?;
    let (source, source_file) = loader
        .source
        .ok_or_else(|| invalid(&manifest, "missing source"))?;
    let (entrypoint, entrypoint_file) = loader
        .entrypoint
        .ok_or_else(|| invalid(&manifest, "missing entrypoint"))?;
    let (packages, package_files) = loader
        .packages
        .into_iter()
        .map(|(name, (version, file))| ((name.clone(), version), (name, file)))
        .unzip();
    Ok(LoadedWorkload {
        spec: WorkloadSpec {
            source,
            base: loader.base,
            packs: loader.packs,
            entrypoint,
            resources: ResourceRequest {
                cpus: loader.resources.cpus.as_ref().map(|v| v.value),
                memory_mib: loader.resources.memory_mib.as_ref().map(|v| v.value),
            },
            build: BuildInputs {
                packages,
                files: loader.build_order,
            },
            policy: PolicyRequest {
                egress: loader.permissions.requests.keys().cloned().collect(),
            },
        },
        source_file,
        entrypoint_file,
        permissions: loader.permissions,
        resources: loader.resources,
        package_files,
        build_files: loader.build_files,
    })
}

#[derive(Debug, Default)]
pub(crate) struct AuthoredPermissions {
    pub requests: BTreeMap<Endpoint, PathBuf>,
    pub denies: BTreeMap<Endpoint, PathBuf>,
    pub block: Option<PathBuf>,
}

#[derive(Debug, Default)]
pub(crate) struct AuthoredResources {
    pub cpus: Option<Selected<NonZeroU16>>,
    pub memory_mib: Option<Selected<NonZeroU32>>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Definition {
    include: Vec<String>,
    source: Option<Source>,
    base: Option<String>,
    packs: Option<Vec<String>>,
    entrypoint: Option<String>,
    permissions: Restrictions,
    resources: Resources,
    packages: Vec<PackageEntry>,
    build_files: Vec<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum PackageEntry {
    Name(String),
    Pin(BTreeMap<String, String>),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Source {
    nix: Option<String>,
    project: Option<String>,
    builder: Option<String>,
    yocto_rootfs: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Restrictions {
    egress: Vec<String>,
    deny_egress: Vec<String>,
    block_network: bool,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Resources {
    cpus: Option<NonZeroU16>,
    memory_mib: Option<NonZeroU32>,
}

struct Loader<'a> {
    root: &'a Path,
    seen: BTreeSet<PathBuf>,
    active: BTreeSet<PathBuf>,
    source: Option<(BuildSource, PathBuf)>,
    base: Option<String>,
    packs: Vec<String>,
    entrypoint: Option<(String, PathBuf)>,
    permissions: AuthoredPermissions,
    resources: AuthoredResources,
    packages: BTreeMap<String, (PackageVersion, PathBuf)>,
    build_files: BTreeMap<String, PathBuf>,
    build_order: Vec<String>,
}

impl Loader<'_> {
    fn visit(&mut self, path: &Path) -> Result<(), LoadError> {
        let file = path
            .canonicalize()
            .map_err(|e| invalid(path, e.to_string()))?;
        let Some((parent, base)) = file
            .parent()
            .and_then(|parent| Some((parent, parent.strip_prefix(self.root).ok()?)))
        else {
            return Err(invalid(path, "include escapes the project"));
        };
        if self.active.contains(&file) {
            return Err(invalid(&file, "include cycle"));
        }
        if !self.seen.insert(file.clone()) {
            return Err(invalid(&file, "duplicate include"));
        }
        if self.seen.len() > MAX_FILES {
            return Err(invalid(&file, "too many definition files"));
        }
        self.active.insert(file.clone());
        let bytes = tracing::debug_span!("config.read_definition")
            .in_scope(|| read_bounded(&file, MAX_FILE_BYTES))
            .map_err(|e| {
                invalid(
                    &file,
                    format!("expected a regular definition file of at most 64 KiB: {e}"),
                )
            })?;
        let definition: Definition = tracing::debug_span!("config.parse_toml")
            .in_scope(|| toml::from_slice(&bytes).map_err(|e| invalid(&file, e.to_string())))?;
        for include in definition.include {
            if include.is_empty() || Path::new(&include).is_absolute() {
                return Err(invalid(&file, "include must be a nonempty relative path"));
            }
            self.visit(&parent.join(include))?;
        }
        let relative = |input: &str, key: &str| {
            project_relative(base, input).ok_or_else(|| {
                invalid(
                    &file,
                    format!("{key} must be a nonempty project-relative path"),
                )
            })
        };
        if let Some(source) = definition.source {
            if let Some((_, prior)) = &self.source {
                return Err(invalid(
                    &file,
                    format!(
                        "conflicting source; already declared in {}",
                        prior.display()
                    ),
                ));
            }
            let source = match (
                source.nix,
                source.project,
                source.yocto_rootfs,
                source.builder,
            ) {
                (Some(nix), None, None, None) => BuildSource::Nix(relative(&nix, "source.nix")?),
                (None, Some(project), None, builder) => {
                    let builder = match builder.as_deref() {
                        None | Some("nix") => BuilderKind::Nix,
                        Some("bitbake" | "yocto") => BuilderKind::BitBake,
                        Some("buildroot") => BuilderKind::Buildroot,
                        Some(_) => {
                            return Err(invalid(
                                &file,
                                "source.builder must be nix, bitbake, or buildroot",
                            ));
                        }
                    };
                    BuildSource::Project {
                        path: relative(&project, "source.project")?,
                        builder,
                    }
                }
                (None, None, Some(yocto), None) => {
                    BuildSource::YoctoRootfs(relative(&yocto, "source.yocto_rootfs")?)
                }
                _ => {
                    return Err(invalid(
                        &file,
                        "source must declare exactly one of project, nix, or yocto_rootfs; builder requires project",
                    ));
                }
            };
            self.source = Some((source, file.clone()));
        }
        if let Some(base) = definition.base {
            if !valid_artifact_selector(&base) {
                return Err(invalid(&file, "base must name a build-time selector"));
            }
            self.base = Some(base);
        }
        if let Some(packs) = definition.packs {
            if !packs.iter().all(|pack| valid_artifact_selector(pack)) {
                return Err(invalid(&file, "packs must contain build-time selectors"));
            }
            self.packs = packs;
        }
        if let Some(entrypoint) = definition.entrypoint {
            if !entrypoint.starts_with('/')
                || entrypoint[1..]
                    .split('/')
                    .any(|part| matches!(part, "" | "." | ".."))
                || entrypoint.contains('\0')
            {
                return Err(invalid(
                    &file,
                    "entrypoint must name an absolute guest executable path",
                ));
            }
            self.entrypoint = Some((entrypoint, file.clone()));
        }
        if let Some(value) = definition.resources.cpus {
            self.resources.cpus = Some(Selected {
                value,
                origin: Origin::File(file.to_owned()),
            });
        }
        if let Some(value) = definition.resources.memory_mib {
            self.resources.memory_mib = Some(Selected {
                value,
                origin: Origin::File(file.to_owned()),
            });
        }
        for package in definition.packages {
            self.add_package(package, &file)?;
        }
        for input in definition.build_files {
            let input = relative(&input, "build_files")?;
            if input == "." {
                return Err(invalid(
                    &file,
                    "build_files must name files, not the project directory",
                ));
            }
            if let Entry::Vacant(entry) = self.build_files.entry(input) {
                self.build_order.push(entry.key().clone());
                entry.insert(file.to_owned());
            }
        }
        self.permissions.add(definition.permissions, &file)?;
        self.active.remove(&file);
        Ok(())
    }

    fn add_package(&mut self, request: PackageEntry, file: &Path) -> Result<(), LoadError> {
        use PackageVersion::{Exact, Latest};
        let (name, version) = match request {
            PackageEntry::Name(name) => (name, Latest),
            PackageEntry::Pin(pins) => {
                let mut pins = pins.into_iter();
                let Some((name, version)) = pins.next().filter(|_| pins.len() == 0) else {
                    return Err(invalid(file, "a package pin must name exactly one package"));
                };
                if !token(&version) || version == "*" {
                    return Err(invalid(file, "a package pin requires an exact version"));
                }
                (name, Exact(version))
            }
        };
        if !token(&name) {
            return Err(invalid(
                file,
                "packages requires nonempty package names without whitespace",
            ));
        }
        match self.packages.entry(name) {
            Entry::Vacant(entry) => {
                entry.insert((version, file.to_owned()));
            }
            Entry::Occupied(mut entry) => {
                let (current, origin) = entry.get();
                match (current, &version) {
                    (Latest, Exact(_)) => {
                        entry.insert((version, file.to_owned()));
                    }
                    (Exact(old), Exact(new)) if old != new => {
                        return Err(invalid(
                            file,
                            format!(
                                "conflicting pins for {}: {new} conflicts with {old} from {}",
                                entry.key(),
                                origin.display()
                            ),
                        ));
                    }
                    _ => {}
                }
            }
        }
        Ok(())
    }
}

fn token(value: &str) -> bool {
    !value.is_empty() && !value.chars().any(|c| c.is_whitespace() || c.is_control())
}

impl AuthoredPermissions {
    fn add(&mut self, layer: Restrictions, file: &Path) -> Result<(), LoadError> {
        for (key, entries, output) in [
            ("egress", layer.egress, &mut self.requests),
            ("deny_egress", layer.deny_egress, &mut self.denies),
        ] {
            for entry in entries {
                let endpoint = entry
                    .parse::<Endpoint>()
                    .map_err(|e| invalid(file, format!("permissions.{key}: {e}")))?;
                output.entry(endpoint).or_insert_with(|| file.to_owned());
            }
        }
        if layer.block_network {
            self.block.get_or_insert_with(|| file.to_owned());
        }
        Ok(())
    }
}

// Normalize locators, not filesystem objects. Producers must verify actual inputs later.
fn project_relative(base: &Path, input: &str) -> Option<String> {
    if input.is_empty() || input.starts_with('/') || input.contains(['\\', ':', '\0']) {
        return None;
    }
    let mut parts = base
        .iter()
        .map(std::ffi::OsStr::to_str)
        .collect::<Option<Vec<_>>>()?;
    for part in input.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            _ => parts.push(part),
        }
    }
    Some(if parts.is_empty() {
        ".".into()
    } else {
        parts.join("/")
    })
}
