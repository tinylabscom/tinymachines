//! Builder custody errors.

use std::fmt::Write as _;
use std::num::NonZeroU32;
use std::{fmt, io};

/// A builder response or a staged input was unacceptable.
#[derive(Debug)]
pub enum BuildEvidenceError {
    /// The authored project could not be loaded.
    Config(tm_runtime::config::LoadError),
    /// This initial development build does not implement the project's format.
    Project,
    /// A base template has invalid or out-of-scope fields.
    Template,
    /// A resolved memory setting does not meet a signed pack requirement.
    PackMemoryRequirement,
    /// A machine with a software disk asks for more than the default, unapproved.
    MemoryApproval(NonZeroU32),
    /// A software disk is not ext4 with 4096-byte blocks.
    DiskFilesystem,
    /// The selected base does not have an operator-provisioned entry.
    BaseUnavailable,
    /// The build configuration names no builder, and this work needs one.
    NoBuilder,
    /// A selected pack holds a disk and no base here can mount one.
    DiskPackBase,
    /// An image launch record was selected with another base, or none is provisioned.
    ImageBase,
    /// An image launch record has no disk pack whose signed name is `root`.
    ImageRoot,
    /// This machine could not sign a pulled image, or its cached files changed since.
    Image(io::Error),
    /// A pack selector does not name an independently provisioned pack.
    PackUnavailable,
    /// The word after `--` is offered by more than one pack; lists how to say which.
    AmbiguousApplication(String),
    /// Arguments for an application or script that takes none.
    ApplicationArguments(String),
    /// A value the application does not accept from the user.
    ApplicationEnvironment(String),
    /// The word after `--` is neither a declared application nor a `#!` script.
    NotAScript {
        /// What was typed.
        word: String,
        /// Each pack's declared applications.
        offered: Vec<(String, Vec<String>)>,
    },
    /// Missing, malformed or incompatible owner configuration or builder manifest.
    Manifest,
    /// No usable host timestamp for current trust evidence.
    Clock,
    /// A signed builder or workload artifact could not be verified or sealed.
    ArtifactTrust(tm_package::Error),
    /// A candidate could not be prepared as a bootable development base.
    Rootfs(RootfsError),
    /// Builder, boot and application keys must have distinct authority.
    SignerOverlap,
    /// The workload selected an import, not a managed source build.
    NotManaged,
    /// No compatible producer for the required builder and target was configured.
    Unavailable,
    /// The pinned request was malformed or did not match the staged bytes.
    Request,
    /// The result was malformed, mismatched, or carried extra bytes.
    Result,
    /// The returned bytes did not match their claimed digest.
    Digest,
    /// A supplied program cannot start on the selected base's architecture.
    Program,
    /// The output was not a static ELF entrypoint for the requested target.
    Entrypoint,
    /// Private disposable scratch could not be allocated or released.
    Scratch(io::Error),
    /// The result could not be added to the signed operation log.
    Unrecorded(io::Error),
    /// A named configuration or source file could not be read; nothing was built.
    Input(std::path::PathBuf, io::ErrorKind),
    /// A bounded read could not complete.
    Io(io::Error),
    /// The native builder did not complete the exchange and stop.
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    Backend(tm_vmm::ProbeError),
}

impl fmt::Display for BuildEvidenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Config(error) => return error.fmt(f),
            Self::Project => "expected a managed project with app.c, entrypoint /bin/app, and no added build inputs or policy effects",
            Self::Template => "expected a bounded template with safe flat file names and literal content",
            Self::PackMemoryRequirement => "resolved memory does not meet a signed pack minimum",
            Self::MemoryApproval(memory) => {
                return write!(
                    f,
                    "this machine asks for {memory} MiB; to give it that much, \
                     run again with --memory-mib {memory}"
                );
            }
            Self::DiskFilesystem => {
                "a software disk must be ext4 with 4096-byte blocks (mke2fs -t ext4 -b 4096)"
            }
            Self::BaseUnavailable => "selected workload base is unavailable; no fallback",
            Self::NoBuilder => {
                "the build configuration has no builder; `just builder` in a TinyMachines \
                 checkout adds one"
            }
            Self::DiskPackBase => {
                "a pack with a disk needs a base named disk-packs; `just builder` writes one"
            }
            Self::ImageBase => {
                "an image record runs only on a base named image; `just builder` or the Linux seed script writes one"
            }
            Self::ImageRoot => {
                "an image record needs a disk pack whose signed name is root (package seal-pack --name root --disk)"
            }
            Self::PackUnavailable => "selected pack is unavailable; no fallback",
            Self::AmbiguousApplication(choices) => {
                return write!(f, "more than one pack offers that application: write {choices}");
            }
            // What was typed is quoted, so it cannot drive the terminal.
            Self::ApplicationArguments(name) => return write!(f, "{name:?} takes no arguments"),
            Self::ApplicationEnvironment(value) => {
                return write!(f, "{value:?} is not an environment value the application accepts");
            }
            Self::NotAScript { word, offered } => {
                write!(f, "{word:?} is not an application of these packs or a #! script")?;
                for (pack, names) in offered {
                    write!(f, "; {pack} offers: {}", names.join(", "))?;
                }
                return Ok(());
            }
            Self::Manifest => "invalid builder manifest or owner configuration",
            Self::Clock => "trusted build clock unavailable",
            Self::ArtifactTrust(error) => return error.fmt(f),
            Self::Rootfs(error) => return error.fmt(f),
            Self::SignerOverlap => "builder, workload base, pulled image and application must have distinct signers",
            Self::NotManaged => "source is an import, not a managed build",
            Self::Unavailable => "selected builder is unavailable for this guest target",
            Self::Request => "builder request does not match pinned inputs",
            Self::Result => "invalid or uncorrelated builder result",
            Self::Digest => "builder artifact digest mismatch",
            Self::Program => "the program is not a Linux ELF for the selected base, a #! script, or an image record",
            Self::Entrypoint => "builder output is not a supported static Linux entrypoint",
            Self::Scratch(_) => "could not prepare private disposable builder scratch",
            Self::Unrecorded(error) | Self::Image(error) => return error.fmt(f),
            Self::Input(path, kind) => {
                f.write_str("cannot read ")?;
                // A project can name a path, so it must not drive the terminal.
                for character in path.display().to_string().chars() {
                    if character.is_control() {
                        write!(f, "{}", character.escape_default())?;
                    } else {
                        f.write_char(character)?;
                    }
                }
                return write!(f, ": {kind}");
            }
            Self::Io(error) => {
                return write!(
                    f,
                    "could not read a needed file or a complete builder result: {}",
                    error.kind()
                );
            }
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            Self::Backend(error) => return write!(f, "builder exchange or teardown failed: {error}"),
        })
    }
}

impl std::error::Error for BuildEvidenceError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error)
            | Self::Scratch(error)
            | Self::Unrecorded(error)
            | Self::Image(error) => Some(error),
            Self::Config(error) => Some(error),
            Self::ArtifactTrust(error) => Some(error),
            Self::Rootfs(error) => Some(error),
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            Self::Backend(error) => Some(error),
            _ => None,
        }
    }
}

/// A rootfs contribution could not be safely composed into a development base.
#[derive(Debug)]
pub enum RootfsError {
    /// Input content did not match an independent digest pin.
    Pin,
    /// The archive exceeds a byte or member bound.
    Limit,
    /// The input lacks an unambiguous bounded newc layout.
    Format,
    /// The independently verified base is not the supported one-init layout.
    BaseLayout,
    /// The signed parent and the selected disk do not form a supported software layout.
    SoftwareLayout,
    /// The contribution includes an unsafe entry or path.
    Entry,
    /// Two contributions claim the same file or incompatible directory metadata.
    Collision,
    /// The output could not be sealed.
    Package(tm_package::Error),
}

impl fmt::Display for RootfsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Pin => "rootfs or base digest does not match its pin",
            Self::Limit => "rootfs exceeds its byte or member limit",
            Self::Format => "invalid or unsupported newc archive",
            Self::BaseLayout => {
                "expected a development base containing only its verified boot init"
            }
            Self::SoftwareLayout => {
                "software disk requires exactly one compatible signed mount-only parent"
            }
            Self::Entry => {
                "rootfs must contain only safe regular files and directories under opt/tinymachine"
            }
            Self::Collision => "rootfs contributions collide",
            Self::Package(error) => return error.fmt(f),
        })
    }
}

impl std::error::Error for RootfsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Package(error) => Some(error),
            _ => None,
        }
    }
}
