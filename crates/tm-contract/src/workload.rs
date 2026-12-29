//! Workload intent shared by package producers and consumers, not proof of admission.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::num::{NonZeroU16, NonZeroU32};
use std::str::FromStr;

pub use crate::error::InvalidEndpoint;

/// A resolved workload definition. No filesystem access or authority is implied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkloadSpec {
    /// Input to image preparation, not a VM backend selection.
    pub source: BuildSource,
    /// Optional owner-provisioned base selector, never a launch-time reference.
    pub base: Option<String>,
    /// Ordered, operator-provisioned pack selectors resolved only during preparation.
    pub packs: Vec<String>,
    /// Absolute path of the declared executable inside the guest.
    pub entrypoint: String,
    /// Requested sizing before host defaults and ceilings.
    pub resources: ResourceRequest,
    /// Declarative and native build inputs, not instructions to execute on the host.
    pub build: BuildInputs,
    /// Requested effects, not grants.
    pub policy: PolicyRequest,
}

/// Optional sizing values; omitted fields may inherit defaults.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ResourceRequest {
    /// Requested virtual CPU count.
    pub cpus: Option<NonZeroU16>,
    /// Requested memory in MiB.
    pub memory_mib: Option<NonZeroU32>,
}

/// Check the syntax of a build-time base or pack selector without resolving it.
pub fn valid_artifact_selector(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name.as_bytes()[0].is_ascii_lowercase()
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Composed inputs for an image producer; no build code has been run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BuildInputs {
    /// Declarative package names and version requests; the producer resolves them.
    pub packages: BTreeMap<String, PackageVersion>,
    /// Explicit native inputs in composition order, relative to the project root.
    /// A producer must give these precedence over overlapping generated input.
    pub files: Vec<String>,
}

/// Version intent, not a resolved or pinned build artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PackageVersion {
    /// Choose the latest eligible published version at resolution time.
    Latest,
    /// Require this exact producer version.
    Exact(String),
}

/// Managed toolchain selection. This does not establish toolchain availability.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum BuilderKind {
    /// Nix; the default for an unqualified project source.
    #[default]
    Nix,
    /// Managed Yocto via BitBake, not an external rootfs import.
    BitBake,
    /// Managed Buildroot, not an external rootfs import.
    Buildroot,
}

impl BuilderKind {
    /// Canonical selector name in a workload definition.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Nix => "nix",
            Self::BitBake => "bitbake",
            Self::Buildroot => "buildroot",
        }
    }
}

/// Supported source declarations. Paths are relative to the project root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BuildSource {
    /// Local Nix flake directory.
    Nix(String),
    /// Explicit managed project source, with its resolved toolchain selection.
    Project {
        /// Source directory relative to the project root.
        path: String,
        /// Selected toolchain; never substituted at execution time.
        builder: BuilderKind,
    },
    /// Local Yocto root filesystem input; not a request to run BitBake.
    YoctoRootfs(String),
}

impl BuildSource {
    /// Selected managed toolchain; imported roots do not select one.
    pub const fn managed_builder(&self) -> Option<BuilderKind> {
        match self {
            Self::Nix(_) => Some(BuilderKind::Nix),
            Self::Project { builder, .. } => Some(*builder),
            Self::YoctoRootfs(_) => None,
        }
    }
}

/// Effects a workload would like to use.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PolicyRequest {
    /// Exact requested DNS names and ports.
    pub egress: BTreeSet<Endpoint>,
}

/// A literal DNS name and a nonzero port, without wildcards or URL syntax.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Endpoint {
    host: String,
    port: NonZeroU16,
}

impl FromStr for Endpoint {
    type Err = InvalidEndpoint;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (host, port) = value.rsplit_once(':').ok_or(InvalidEndpoint)?;
        let host = host.strip_suffix('.').unwrap_or(host);
        if host.len() > 253
            || !host.rsplit('.').next().is_some_and(|label| {
                label
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_alphabetic)
            })
            || host.split('.').any(|label| {
                label.is_empty()
                    || label.len() > 63
                    || label.starts_with('-')
                    || label.ends_with('-')
                    || !label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
            || !port.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(InvalidEndpoint);
        }
        Ok(Self {
            host: host.to_ascii_lowercase(),
            port: port.parse().map_err(|_| InvalidEndpoint)?,
        })
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.host, self.port)
    }
}
