//! Turns a public OCI image into an ext4 disk a TinyMachine can boot.

mod assemble;
pub mod ext4;
mod flatten;
mod guard;
mod http;
mod manifest;
mod pull;
mod record;
mod reference;
mod registry;

use std::path::PathBuf;

pub use assemble::assemble;
pub use flatten::Tree;
pub use manifest::{
    ContentDescriptor, ImageIndexManifest, ImageManifest, ManifestDescriptor, OciManifest,
    PlatformDescriptor,
};
pub use pull::{Image, MAX_DISK, pull};
pub use record::launch_record;
pub use reference::ImageReference;
pub use registry::{Registry, Resolved};

/// Why an image could not be named, fetched or converted.
#[derive(Debug)]
pub enum Error {
    /// The image name or digest is not one this crate accepts.
    InvalidReference(String),
    /// The image needs more blocks than one ext4 disk here can have.
    TooLarge {
        /// Data blocks needed.
        blocks: u64,
    },
    /// The image needs a longer disk than a machine takes.
    DiskTooLarge {
        /// Its length in bytes.
        len: u64,
        /// The most a disk may have.
        limit: u64,
    },
    /// A file is too long for a filesystem without the large-file feature.
    FileTooLarge {
        /// Its length in bytes.
        len: u64,
    },
    /// A symlink target is empty, has a NUL, or does not fit in one block. Only
    /// the length is reported.
    BadSymlinkTarget {
        /// Bytes in the target.
        len: usize,
    },
    /// A file needs more extents than a depth-1 extent tree addresses.
    FileTooFragmented {
        /// Inode of the file.
        ino: u32,
        /// Extents it needs.
        extents: usize,
    },
    /// A node's parent directory is not in the tree.
    MissingParent(String),
    /// A path is not absolute or has an empty, `.`, `..` or NUL component.
    BadPath(String),
    /// A node's parent is not a directory.
    NotADirectory(String),
    /// Two nodes claim one path.
    DuplicatePath(String),
    /// A path component is longer than a directory entry can hold. Only the
    /// length is reported; the name is the image's and unbounded.
    NameTooLong {
        /// Bytes in the component.
        len: usize,
    },
    /// A directory has more subdirectories than its link count can record.
    TooManySubdirectories {
        /// Inode of the directory.
        ino: u32,
    },
    /// The target of the hard link at this path is not a regular file's node.
    BadHardLink(String),
    /// A file has more names than its link count can record.
    TooManyNames {
        /// Inode of the file.
        ino: u32,
    },
    /// A spooled file could not be read at the length it was planned with.
    HostFileChanged {
        /// The host file.
        path: PathBuf,
        /// Why reading failed; `None` when the file is longer than planned.
        error: Option<std::io::Error>,
    },
    /// The image configuration cannot be run.
    BadConfig(&'static str),
    /// A layer is packed in a way that is not accepted.
    UnsupportedLayer {
        /// The start of the media type it declares.
        media_type: String,
    },
    /// A layer is not a readable tar.
    BadLayer(std::io::Error),
    /// A layer entry is of a kind, or has a field, that is not accepted.
    BadEntry {
        /// Its path in the image.
        path: String,
        /// What is wrong with it.
        why: &'static str,
    },
    /// A path is longer than Linux can open. Only the length is reported.
    PathTooLong {
        /// Bytes in the path.
        len: usize,
    },
    /// The layers hold more entries than this many.
    TooManyEntries {
        /// The limit.
        limit: u64,
    },
    /// The layers hold more bytes than this many.
    TooManyBytes {
        /// The limit.
        limit: u64,
    },
    /// A server could not be reached, or stopped sending in time.
    Unreachable {
        /// The server.
        host: String,
        /// Why.
        error: std::io::Error,
    },
    /// A server is not one an image may be downloaded from.
    Forbidden {
        /// The server.
        host: String,
        /// What is wrong with it.
        why: &'static str,
    },
    /// A server answered with a status that is not success.
    Status {
        /// The server.
        host: String,
        /// The HTTP status.
        code: u16,
    },
    /// A server's answer is malformed or over a limit.
    BadResponse(&'static str),
    /// Downloaded content is not what this digest names.
    WrongDigest {
        /// The digest it should have.
        expected: String,
    },
    /// The image is not built for Linux on this architecture.
    NoPlatform {
        /// The architecture asked for.
        arch: String,
    },
    /// Reading or writing a host file failed.
    Io(std::io::Error),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::InvalidReference(why) => write!(f, "invalid image reference: {why}"),
            Error::TooLarge { blocks } => {
                write!(f, "image needs {blocks} blocks, more than one disk holds")
            }
            Error::DiskTooLarge { len, limit } => write!(
                f,
                "image needs a disk of {len} bytes, more than the {limit} bytes allowed"
            ),
            Error::FileTooFragmented { ino, extents } => {
                write!(
                    f,
                    "inode {ino} needs {extents} extents, too many for one file"
                )
            }
            Error::MissingParent(path) => write!(f, "{path:?} has no parent directory"),
            Error::BadPath(path) => write!(f, "bad path {path:?}"),
            Error::NotADirectory(path) => write!(f, "parent of {path:?} is not a directory"),
            Error::DuplicatePath(path) => write!(f, "duplicate path {path:?}"),
            Error::NameTooLong { len } => {
                write!(f, "a path component of {len} bytes is longer than 255")
            }
            Error::TooManySubdirectories { ino } => {
                write!(f, "directory inode {ino} has too many subdirectories")
            }
            Error::BadHardLink(path) => {
                write!(f, "hard link {path:?} does not point at a regular file")
            }
            Error::TooManyNames { ino } => write!(f, "file inode {ino} has too many names"),
            Error::HostFileChanged { path, error } => {
                write!(f, "host file {path:?} changed or became unreadable")?;
                match error {
                    Some(error) => write!(f, ": {error}"),
                    None => Ok(()),
                }
            }
            Error::FileTooLarge { len } => write!(f, "a file of {len} bytes is too large"),
            Error::BadSymlinkTarget { len } => {
                write!(f, "bad symlink target of {len} bytes")
            }
            Error::BadConfig(why) => write!(f, "bad image configuration: {why}"),
            Error::UnsupportedLayer { media_type } => {
                write!(f, "image layer is {media_type:?}, not a gzip or plain tar")
            }
            Error::BadLayer(error) => write!(f, "bad image layer: {error}"),
            Error::BadEntry { path, why } => write!(f, "bad layer entry {path:?}: {why}"),
            Error::PathTooLong { len } => write!(f, "a path of {len} bytes is too long"),
            Error::TooManyEntries { limit } => {
                write!(f, "image has more than {limit} files and folders")
            }
            Error::TooManyBytes { limit } => write!(
                f,
                "image unpacks to over {limit} bytes; its disk may have at most {MAX_DISK}"
            ),
            Error::Unreachable { host, error } => write!(f, "cannot download from {host}: {error}"),
            Error::Forbidden { host, why } => write!(f, "refusing to connect to {host}: {why}"),
            Error::Status { host, code } => write!(f, "{host} answered HTTP {code}"),
            Error::BadResponse(why) => write!(f, "bad registry response: {why}"),
            Error::WrongDigest { expected } => {
                write!(f, "downloaded content does not match {expected}")
            }
            Error::NoPlatform { arch } => write!(f, "image is not built for linux/{arch}"),
            Error::Io(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        Error::Io(error)
    }
}

#[cfg(test)]
#[path = "../../../tests/support/fuzz.rs"]
mod fuzz_support;

#[cfg(test)]
mod tests {
    use super::Error;

    #[test]
    fn every_error_says_what_is_wrong() {
        let io = || std::io::Error::other("disk on fire");
        let path = || "/p".to_owned();
        let host = || "registry".to_owned();
        for (error, part) in [
            (Error::InvalidReference("no tag".into()), "no tag"),
            (Error::TooLarge { blocks: 7 }, "7 blocks"),
            (Error::DiskTooLarge { len: 7, limit: 6 }, "7 bytes"),
            (Error::FileTooFragmented { ino: 7, extents: 9 }, "9 extents"),
            (Error::MissingParent(path()), "no parent"),
            (Error::BadPath(path()), "bad path"),
            (Error::NotADirectory(path()), "not a directory"),
            (Error::DuplicatePath(path()), "duplicate"),
            (Error::NameTooLong { len: 300 }, "300 bytes"),
            (Error::TooManySubdirectories { ino: 7 }, "subdirectories"),
            (Error::BadHardLink(path()), "hard link"),
            (Error::TooManyNames { ino: 7 }, "too many names"),
            (
                Error::HostFileChanged {
                    path: path().into(),
                    error: Some(io()),
                },
                "disk on fire",
            ),
            (
                Error::HostFileChanged {
                    path: path().into(),
                    error: None,
                },
                "changed",
            ),
            (Error::FileTooLarge { len: 7 }, "too large"),
            (Error::BadSymlinkTarget { len: 0 }, "symlink"),
            (Error::BadConfig("no command"), "no command"),
            (
                Error::UnsupportedLayer {
                    media_type: "x/zstd".into(),
                },
                "x/zstd",
            ),
            (Error::BadLayer(io()), "disk on fire"),
            (
                Error::BadEntry {
                    path: path(),
                    why: "a device",
                },
                "a device",
            ),
            (Error::PathTooLong { len: 5000 }, "5000"),
            (Error::TooManyEntries { limit: 7 }, "more than 7"),
            (Error::TooManyBytes { limit: 7 }, "over 7 bytes"),
            (
                Error::Unreachable {
                    host: host(),
                    error: io(),
                },
                "disk on fire",
            ),
            (
                Error::Forbidden {
                    host: host(),
                    why: "not HTTPS",
                },
                "not HTTPS",
            ),
            (
                Error::Status {
                    host: host(),
                    code: 500,
                },
                "HTTP 500",
            ),
            (Error::BadResponse("body too long"), "body too long"),
            (
                Error::WrongDigest {
                    expected: "sha256:ab".into(),
                },
                "sha256:ab",
            ),
            (
                Error::NoPlatform {
                    arch: "arm64".into(),
                },
                "linux/arm64",
            ),
            (Error::from(io()), "disk on fire"),
        ] {
            let text = error.to_string();
            assert!(text.contains(part), "{text}");
        }
    }
}
