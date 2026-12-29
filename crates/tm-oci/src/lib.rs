//! Turns a public OCI image into an ext4 disk a TinyMachine can boot.

pub mod ext4;
mod manifest;
mod reference;

use std::path::PathBuf;

pub use manifest::{
    ContentDescriptor, ImageIndexManifest, ImageManifest, ManifestDescriptor, OciManifest,
    PlatformDescriptor,
};
pub use reference::ImageReference;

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
    /// A spooled file could not be read at the length it was planned with.
    HostFileChanged(PathBuf),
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
            Error::FileTooFragmented { ino, extents } => {
                write!(
                    f,
                    "inode {ino} needs {extents} extents, too many for one file"
                )
            }
            Error::MissingParent(path) => write!(f, "{path} has no parent directory"),
            Error::BadPath(path) => write!(f, "bad path {path:?}"),
            Error::NotADirectory(path) => write!(f, "parent of {path} is not a directory"),
            Error::DuplicatePath(path) => write!(f, "duplicate path {path}"),
            Error::NameTooLong { len } => {
                write!(f, "a path component of {len} bytes is longer than 255")
            }
            Error::TooManySubdirectories { ino } => {
                write!(f, "directory inode {ino} has too many subdirectories")
            }
            Error::HostFileChanged(path) => write!(
                f,
                "host file {} changed or became unreadable",
                path.display()
            ),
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
