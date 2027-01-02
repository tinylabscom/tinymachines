//! Spawn and reap an entitled native worker with explicitly inherited inputs.

#![expect(
    unsafe_code,
    reason = "the native worker boundary uses Darwin POSIX spawn and wait"
)]

use std::ffi::{CStr, CString};
use std::fs::File;
use std::io;
use std::mem::MaybeUninit;
use std::num::NonZeroI32;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::ExitStatus;
use std::ptr;

/// Owns the PID of one native worker until it is reaped.
pub struct NativeChild {
    state: State,
}

enum State {
    Running(NonZeroI32),
    Reaped(ExitStatus),
    Unavailable,
}

/// The first inherited file; each of a worker's file slots has its own number.
const FIRST_FD: libc::c_int = 3;
/// Its disk, then its snapshot.
const SLOTS: usize = 2;

/// A file a worker may inherit, open only for what its use needs. One that the
/// worker writes must also be unlinked.
#[derive(Clone, Copy)]
pub enum Disk<'a> {
    /// A read-only software disk, or a saved guest to carry on from.
    Software(&'a File),
    /// A builder's disposable scratch disk, or where to save a guest.
    Scratch(&'a File),
}

fn check_disk(file: &File, access: libc::c_int) -> io::Result<()> {
    // SAFETY: the file is live and F_GETFL only queries status flags.
    let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    let meta = file.metadata()?;
    // Scratch is disposable and must be anonymous. A software disk is
    // checked block by block on every read, so its file may have a name.
    let disposable = access == libc::O_RDWR;
    if flags & libc::O_ACCMODE != access || !meta.is_file() || (disposable && meta.nlink() != 0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "scratch must be anonymous and a disk open only as needed",
        ));
    }
    Ok(())
}

fn duplicate(fd: libc::c_int) -> io::Result<OwnedFd> {
    // SAFETY: fcntl validates the descriptor. Duplicate above the fixed child
    // descriptors so remapping cannot overwrite the source.
    let copy = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, FIRST_FD + SLOTS as libc::c_int) };
    if copy < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful fcntl returns a fresh descriptor owned by us.
    Ok(unsafe { OwnedFd::from_raw_fd(copy) })
}

impl NativeChild {
    /// Duplicate the file that the private worker inherited in `slot`.
    ///
    /// # Errors
    /// Refuses a missing descriptor, a linked file, or the wrong access mode.
    #[doc(hidden)]
    pub fn inherited(slot: usize, writable: bool) -> io::Result<File> {
        if slot >= SLOTS {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let file = File::from(duplicate(FIRST_FD + slot as libc::c_int)?);
        let access = if writable {
            libc::O_RDWR
        } else {
            libc::O_RDONLY
        };
        check_disk(&file, access)?;
        Ok(file)
    }

    /// Start an exact host executable with an anonymous socket on stdin and stdout.
    ///
    /// Only the explicit files, by slot, are inherited in addition to the socket.
    /// No credentials are passed; only `LLVM_PROFILE_FILE`, when set, is forwarded.
    /// With `own_group`, an interrupt typed at the owner's terminal misses it.
    ///
    /// # Errors
    /// Refuses invalid paths, non-anonymous or writable disk inputs, or spawn failure.
    // Starts our own worker binary; unlike `Command`, it can close every other descriptor.
    #[allow(clippy::disallowed_methods)]
    pub fn spawn(
        program: &Path,
        argument: &CStr,
        socket: BorrowedFd<'_>,
        files: [Option<Disk<'_>>; SLOTS],
        own_group: bool,
    ) -> io::Result<Self> {
        let program = CString::new(program.as_os_str().as_bytes())?;
        let argv = [
            program.as_ptr().cast_mut(),
            argument.as_ptr().cast_mut(),
            ptr::null_mut(),
        ];
        let profile = std::env::var_os("LLVM_PROFILE_FILE")
            .map(|value| {
                CString::new([b"LLVM_PROFILE_FILE=", value.as_os_str().as_bytes()].concat())
            })
            .transpose()?;
        let envp = [
            profile
                .as_ref()
                .map_or(ptr::null_mut(), |v| v.as_ptr().cast_mut()),
            ptr::null_mut(),
        ];

        let fd = duplicate(socket.as_raw_fd())?;
        let mut inherited = Vec::with_capacity(SLOTS);
        for (target, file) in (FIRST_FD..).zip(files) {
            let (file, access) = match file {
                None => continue,
                Some(Disk::Software(file)) => (file, libc::O_RDONLY),
                Some(Disk::Scratch(file)) => (file, libc::O_RDWR),
            };
            check_disk(file, access)?;
            inherited.push((duplicate(file.as_raw_fd())?, target));
        }
        let mut actions = MaybeUninit::uninit();
        let mut attrs = MaybeUninit::uninit();
        let mut pid = 0;
        // SAFETY: initialization writes to valid storage. Later calls use
        // only initialized handles, live descriptors, and nul-terminated
        // strings and pointer lists. Both initialized handles are destroyed
        // exactly once, including if an intermediate Darwin call fails.
        unsafe {
            check(libc::posix_spawn_file_actions_init(actions.as_mut_ptr()))?;
            let result = (|| {
                check(libc::posix_spawnattr_init(attrs.as_mut_ptr()))?;
                let result = (|| {
                    let mut flags = libc::POSIX_SPAWN_CLOEXEC_DEFAULT;
                    if own_group {
                        // The default group number, 0, makes a new one.
                        flags |= libc::POSIX_SPAWN_SETPGROUP;
                    }
                    check(libc::posix_spawnattr_setflags(
                        attrs.as_mut_ptr(),
                        flags as libc::c_short,
                    ))?;
                    for target in [libc::STDIN_FILENO, libc::STDOUT_FILENO] {
                        check(libc::posix_spawn_file_actions_adddup2(
                            actions.as_mut_ptr(),
                            fd.as_raw_fd(),
                            target,
                        ))?;
                    }
                    for (file, target) in &inherited {
                        check(libc::posix_spawn_file_actions_adddup2(
                            actions.as_mut_ptr(),
                            file.as_raw_fd(),
                            *target,
                        ))?;
                    }
                    check(libc::posix_spawn_file_actions_addopen(
                        actions.as_mut_ptr(),
                        libc::STDERR_FILENO,
                        c"/dev/null".as_ptr(),
                        libc::O_WRONLY,
                        0,
                    ))?;
                    check(libc::posix_spawn(
                        &mut pid,
                        program.as_ptr(),
                        actions.as_ptr(),
                        attrs.as_ptr(),
                        argv.as_ptr(),
                        envp.as_ptr(),
                    ))
                })();
                libc::posix_spawnattr_destroy(attrs.as_mut_ptr());
                result
            })();
            libc::posix_spawn_file_actions_destroy(actions.as_mut_ptr());
            result?;
        }
        let pid =
            NonZeroI32::new(pid).ok_or_else(|| io::Error::other("missing native worker PID"))?;
        Ok(Self {
            state: State::Running(pid),
        })
    }

    /// Poll and reap the exact child without blocking.
    ///
    /// # Errors
    /// An unavailable exit status is not evidence of native teardown.
    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        self.reap(libc::WNOHANG)
    }

    /// Terminate and reap a worker on failure; this is not native stop confirmation.
    ///
    /// # Errors
    /// Refuses a failed signal or wait operation.
    pub fn terminate(&mut self) -> io::Result<()> {
        if self.try_wait()?.is_none()
            && let State::Running(pid) = self.state
        {
            // SAFETY: this is our positive, unreaped child PID. It cannot
            // be reused while we retain the only wait owner.
            if unsafe { libc::kill(pid.get(), libc::SIGKILL) } < 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() != Some(libc::ESRCH) {
                    return Err(error);
                }
            }
            self.reap(0)?;
        }
        Ok(())
    }

    fn reap(&mut self, options: libc::c_int) -> io::Result<Option<ExitStatus>> {
        let pid = match self.state {
            State::Running(pid) => pid,
            State::Reaped(status) => return Ok(Some(status)),
            State::Unavailable => return Err(io::Error::from_raw_os_error(libc::ECHILD)),
        };
        let mut status = 0;
        loop {
            // SAFETY: waitpid targets the one owned child, with writable status storage.
            match unsafe { libc::waitpid(pid.get(), &mut status, options) } {
                0 => return Ok(None),
                n if n == pid.get() => {
                    let status = ExitStatus::from_raw(status);
                    self.state = State::Reaped(status);
                    return Ok(Some(status));
                }
                _ => {
                    let error = io::Error::last_os_error();
                    if error.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    // Never signal a PID once the kernel can no longer
                    // establish our ownership of the child.
                    self.state = State::Unavailable;
                    return Err(error);
                }
            }
        }
    }
}

impl Drop for NativeChild {
    fn drop(&mut self) {
        // The broker reports explicit cleanup failures; Drop is a final
        // best-effort guard for a handle not installed in a broker yet.
        if matches!(self.state, State::Running(_)) {
            let _cleanup = self.terminate();
        }
    }
}

fn check(code: libc::c_int) -> io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsFd;

    #[test]
    fn a_disk_open_for_more_than_its_use_or_still_named_is_refused() {
        let path = std::env::temp_dir().join(format!("tm-child-disk-{}", std::process::id()));
        let file = File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .expect("file");
        let (socket, _peer) = std::os::unix::net::UnixStream::pair().expect("socket");
        for disk in [Disk::Software(&file), Disk::Scratch(&file)] {
            let error = NativeChild::spawn(
                Path::new("/usr/bin/true"),
                c"unused",
                socket.as_fd(),
                [Some(disk), None],
                false,
            )
            .map(|_| ())
            .expect_err("refused");
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        }
        let missing = NativeChild::spawn(
            Path::new("/nonexistent"),
            c"unused",
            socket.as_fd(),
            [None, None],
            false,
        );
        assert!(missing.is_err());
        std::fs::remove_file(path).expect("cleanup");
    }

    /// Something else collected the child: its exit is unknown, and the PID,
    /// which may be reused, is never signalled.
    #[test]
    #[expect(unsafe_code, reason = "collects the child behind its owner's back")]
    fn a_child_reaped_elsewhere_is_not_reported_as_exited() {
        let (socket, _peer) = std::os::unix::net::UnixStream::pair().expect("socket");
        let mut child = NativeChild::spawn(
            Path::new("/usr/bin/true"),
            c"unused",
            socket.as_fd(),
            [None, None],
            false,
        )
        .expect("spawn");
        let State::Running(pid) = child.state else {
            panic!("not running");
        };
        let mut status = 0;
        // SAFETY: waits for the one child spawned above, with writable storage.
        assert_eq!(
            unsafe { libc::waitpid(pid.get(), &mut status, 0) },
            pid.get()
        );
        for _ in 0..2 {
            let error = child.try_wait().expect_err("status is gone");
            assert_eq!(error.raw_os_error(), Some(libc::ECHILD));
        }
        assert!(child.terminate().is_err());
    }
}
