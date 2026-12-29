//! Filesystem custody of an owner's Unix socket.

use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};

/// On Linux all socket operations resolve the final name relative to the same
/// verified directory, even if an ancestor of the supplied path is replaced.
pub(crate) struct SocketPath {
    path: PathBuf,
    #[cfg(target_os = "linux")]
    _directory: fs::File,
}

impl SocketPath {
    pub(crate) fn open(path: &Path) -> io::Result<Self> {
        let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

            let name = path.file_name().ok_or(io::ErrorKind::InvalidInput)?;
            let parent = if parent.as_os_str().is_empty() {
                Path::new(".")
            } else {
                parent
            };
            let directory = fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW)
                .open(parent)?;
            let info = directory.metadata()?;
            if info.uid() != tm_vmm::local_peer::effective_uid()
                || info.permissions().mode() & 0o077 != 0
            {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            Ok(Self {
                path: PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd())).join(name),
                _directory: directory,
            })
        }
        #[cfg(target_os = "macos")]
        {
            let info = fs::symlink_metadata(parent)?;
            if !info.is_dir() || info.permissions().mode() & 0o077 != 0 {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            Ok(Self { path: path.into() })
        }
    }

    pub(crate) fn bind(&self) -> io::Result<(UnixListener, BoundName<'_>)> {
        let listener = UnixListener::bind(&self.path)?;
        Ok((listener, BoundName(&self.path)))
    }

    #[cfg(target_os = "linux")]
    pub(super) fn connect(&self) -> io::Result<std::os::unix::net::UnixStream> {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        let info = fs::symlink_metadata(&self.path)?;
        if !info.file_type().is_socket() || info.uid() != tm_vmm::local_peer::effective_uid() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let stream = std::os::unix::net::UnixStream::connect(&self.path)?;
        // Authenticate the connected kernel peer before writing a message to it.
        tm_vmm::local_peer::require_same_user(&stream)?;
        Ok(stream)
    }
}

pub(crate) struct BoundName<'a>(&'a Path);

impl Drop for BoundName<'_> {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.0);
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, symlink};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Scratch(PathBuf);
    impl Scratch {
        fn new() -> io::Result<Self> {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            let root = std::env::temp_dir().join(format!("tmsock-{}-{id}", std::process::id()));
            fs::DirBuilder::new().mode(0o700).create(&root)?;
            Ok(Self(root))
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn bind_connect_and_cleanup_follow_the_verified_directory() -> io::Result<()> {
        let scratch = Scratch::new()?;
        let parent = scratch.0.join("run");
        let moved = scratch.0.join("original");
        fs::DirBuilder::new().mode(0o700).create(&parent)?;
        let socket = SocketPath::open(&parent.join("s"))?;
        fs::rename(&parent, &moved)?;
        fs::create_dir(&parent)?;
        fs::write(parent.join("s"), b"untouched")?;
        let (listener, bound) = socket.bind()?;
        let _client = socket.connect()?;
        tm_vmm::local_peer::require_same_user(&listener.accept()?.0)?;
        assert!(socket.bind().is_err(), "never take over an existing name");
        drop(bound);
        assert!(!moved.join("s").exists());
        assert_eq!(fs::read(parent.join("s"))?, b"untouched");
        Ok(())
    }

    #[test]
    fn shared_directory_and_symlink_names_are_not_endpoints() -> io::Result<()> {
        let scratch = Scratch::new()?;
        let parent = scratch.0.join("run");
        fs::DirBuilder::new().mode(0o700).create(&parent)?;
        let alias = scratch.0.join("alias");
        symlink(&parent, &alias)?;
        assert!(SocketPath::open(&alias.join("s")).is_err());
        let path = parent.join("s");
        let socket = SocketPath::open(&path)?;
        let _listener = UnixListener::bind(parent.join("other"))?;
        symlink("other", &path)?;
        assert_eq!(
            socket.connect().unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        fs::set_permissions(parent, fs::Permissions::from_mode(0o710))?;
        assert!(matches!(
            SocketPath::open(&path),
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied
        ));
        Ok(())
    }
}
