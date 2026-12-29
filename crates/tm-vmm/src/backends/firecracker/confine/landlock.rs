//! Optional Linux payload layer, not a replacement for namespaces, read-only
//! mounts, credential dropping, seccomp, or the launcher's descriptor hygiene.
//! Prepare in trusted setup; enforce in the single-threaded final exec child,
//! not before the sandbox is set up. Abort launch on **any** error.
//!
//! `stage` must be the launcher's trusted, owner-only per-VM tree, containing
//! regular boot files and a separate private `sockets/` subtree containing
//! only disposable sockets. Set the vsock path to `sockets/v.sock` and put
//! host listeners there too: REMOVE_FILE cannot distinguish sockets from
//! other non-directories. Bind mounts must expose the same objects to the child.
//! Use a static FC binary; no interpreter or shared-library tree is allowed.
//!
//! Pass config on the existing read-end as stdin; this layer grants no `/proc`
//! path. Reading an inherited fd is not a new open. FC's `--config-file
//! /proc/self/fd/0` *is* a reopen, requiring accessible procfs and anonymous
//! pipe semantics; verify it in the final mount layout before enabling. Never
//! substitute a broader procfs rule or inherit unrelated open files.

#[path = "landlock/abi.rs"]
mod abi;

use abi::{
    EXECUTE, IOCTL_DEV, MAKE_SOCK, READ_FILE, REMOVE_FILE, RESOLVE_UNIX, RulesetAttr, WRITE_FILE,
};
use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::Path;

pub(super) struct Policy {
    rules: OwnedFd,
}

fn checked(result: libc::c_long) -> io::Result<libc::c_long> {
    if result == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(result)
    }
}

fn pin(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
        .open(path)
}

impl Policy {
    pub(super) fn prepare(stage: &Path, staged: &[&str]) -> io::Result<Self> {
        let (policy, attr) = Self::create()?;
        policy.stage_rules(stage, staged, &attr)?;
        let kvm = pin(Path::new("/dev/kvm"))?;
        if !kvm.metadata()?.file_type().is_char_device() {
            return Err(io::Error::other("/dev/kvm is not a character device"));
        }
        policy.allow(&kvm, READ_FILE | WRITE_FILE | (attr.fs & IOCTL_DEV))?;
        Ok(policy)
    }

    #[expect(
        unsafe_code,
        reason = "Landlock UAPI version query and owned ruleset fd"
    )]
    fn create() -> io::Result<(Self, RulesetAttr)> {
        // SAFETY: VERSION takes a null attribute and zero size.
        let abi = checked(unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                std::ptr::null::<RulesetAttr>(),
                0usize,
                1u32,
            )
        })? as i64;
        let attr = RulesetAttr::for_abi(abi)?;
        // SAFETY: initialized fixed-width UAPI layout; older kernels accept a
        // larger struct iff its unknown tail is zero. Never retry with fewer rights.
        let fd = checked(unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                &raw const attr,
                size_of::<RulesetAttr>(),
                0u32,
            )
        })?;
        // SAFETY: successful ruleset creation transferred a fresh fd.
        let rules = unsafe { OwnedFd::from_raw_fd(fd as i32) };
        Ok((Self { rules }, attr))
    }

    fn stage_rules(&self, stage: &Path, staged: &[&str], attr: &RulesetAttr) -> io::Result<()> {
        for &name in staged {
            let file = pin(&stage.join(name))?;
            if !file.metadata()?.is_file() {
                return Err(io::Error::other("expected a regular staged file"));
            }
            let access = if name == "firecracker" {
                READ_FILE | EXECUTE
            } else {
                READ_FILE
            };
            self.allow(&file, access)?;
        }
        let sockets = pin(&stage.join("sockets"))?;
        let meta = sockets.metadata()?;
        if !meta.is_dir() || meta.mode() & 0o077 != 0 {
            return Err(io::Error::other("expected private socket directory"));
        }
        self.allow(&sockets, MAKE_SOCK | REMOVE_FILE | (attr.fs & RESOLVE_UNIX))
    }

    /// Read access to one file the parent already holds open.
    pub(super) fn allow_read(&self, file: &File) -> io::Result<()> {
        self.allow(file, READ_FILE)
    }

    #[expect(unsafe_code, reason = "Landlock path-beneath rule syscall")]
    fn allow(&self, file: &File, access: u64) -> io::Result<()> {
        #[repr(C, packed)]
        struct PathBeneath {
            allowed_access: u64,
            parent_fd: i32,
        }
        let rule = PathBeneath {
            allowed_access: access,
            parent_fd: file.as_raw_fd(),
        };
        // SAFETY: both descriptors and packed UAPI input live through the call.
        checked(unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                self.rules.as_raw_fd(),
                1u32,
                &raw const rule,
                0u32,
            )
        })?;
        Ok(())
    }

    #[expect(unsafe_code, reason = "irreversible Linux child confinement syscalls")]
    pub(super) fn enforce(&self) -> io::Result<()> {
        // SAFETY: scalar-only calls; ruleset fd is borrowed and valid.
        checked(
            unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1usize, 0usize, 0usize, 0usize) }
                .into(),
        )?;
        checked(unsafe {
            libc::syscall(
                libc::SYS_landlock_restrict_self,
                self.rules.as_raw_fd(),
                0u32,
            )
        })?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{self, DirBuilder};
    use std::io::{Read, Write};
    use std::os::unix::fs::DirBuilderExt;
    use std::os::unix::net::{UnixListener, UnixStream};

    // Requires enabled Landlock; no KVM access, FC binary or real boot files.
    #[test]
    #[ignore = "requires a Linux host with a supported, enabled Landlock ABI"]
    fn synthetic_payload() {
        let (policy, attr) = Policy::create().unwrap();
        let stage = std::env::temp_dir().join(format!("tm-landlock-test-{}", std::process::id()));
        DirBuilder::new().mode(0o700).create(&stage).unwrap();
        let sockets = stage.join("sockets");
        DirBuilder::new().mode(0o700).create(&sockets).unwrap();
        let staged = ["firecracker", "kernel", "extra"];
        for name in staged.into_iter().chain(["unlisted"]) {
            fs::write(stage.join(name), b"fixture").unwrap();
        }
        let host_socket = sockets.join("test.sock_4050");
        let _host = UnixListener::bind(&host_socket).unwrap();
        policy.stage_rules(&stage, &staged, &attr).unwrap();
        let (mut reader, mut writer) = io::pipe().unwrap();
        writer.write_all(b">config").unwrap();
        drop(writer);
        let result = std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    policy.enforce().unwrap();
                    let mut marker = [0];
                    reader.read_exact(&mut marker).unwrap();
                    assert_eq!(&marker, b">");
                    // The same anonymous pipe, reopened as FC would reopen stdin.
                    let config =
                        fs::read_to_string(format!("/proc/self/fd/{}", reader.as_raw_fd()))
                            .unwrap();
                    assert_eq!(config, "config");
                    assert_eq!(fs::read(stage.join("kernel")).unwrap(), b"fixture");
                    assert_eq!(fs::read(stage.join("extra")).unwrap(), b"fixture");
                    for error in [
                        File::open(stage.join("unlisted")).unwrap_err(),
                        OpenOptions::new()
                            .write(true)
                            .open(stage.join("kernel"))
                            .unwrap_err(),
                        UnixListener::bind(stage.join("wrong.sock")).unwrap_err(),
                    ] {
                        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
                    }
                    let socket = sockets.join("test.sock");
                    let _listener = UnixListener::bind(&socket).unwrap();
                    fs::remove_file(socket).unwrap();
                    UnixStream::connect(&host_socket).unwrap();
                })
                .join()
        });
        fs::remove_dir_all(stage).unwrap();
        result.unwrap();
    }
}
