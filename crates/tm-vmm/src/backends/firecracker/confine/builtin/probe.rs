//! Trusted readiness hook. Empty execve paths never resolve, even if every
//! restriction is missing; control never transfers to an executable image.

use std::io;
use std::os::fd::RawFd;

#[expect(
    unsafe_code,
    reason = "exercise the notification path without allocating after fork"
)]
pub(super) fn run(control: RawFd) -> io::Result<()> {
    let config = c"/proc/self/fd/0";
    let empty_exec = || {
        let args = [std::ptr::null::<libc::c_char>()];
        // SAFETY: empty pathname, terminated argv and envp. Do not use
        // Command (or execvp, which can fall back to a shell).
        unsafe { libc::syscall(libc::SYS_execve, c"".as_ptr(), args.as_ptr(), args.as_ptr()) }
    };
    let open_config = || {
        // SAFETY: fixed, terminated path, no creation or mode argument.
        unsafe {
            libc::syscall(
                libc::SYS_openat,
                libc::AT_FDCWD,
                config.as_ptr(),
                libc::O_RDONLY | libc::O_CLOEXEC,
                0,
            )
        }
    };
    let refused =
        |result, errno| result == -1 && io::Error::last_os_error().raw_os_error() == Some(errno);
    if !refused(empty_exec(), libc::ENOENT) {
        return Err(io::Error::from_raw_os_error(libc::EPROTO));
    }
    let reader = open_config();
    if reader < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: one byte exists at the source; the child owns the socket.
    if unsafe { libc::write(control, [1u8].as_ptr().cast(), 1) } != 1 {
        return Err(io::Error::from_raw_os_error(libc::EIO));
    }
    super::read_ack(control)?;
    if !refused(empty_exec(), libc::EPERM) || !refused(open_config(), libc::ENOENT) {
        return Err(io::Error::from_raw_os_error(libc::EPROTO));
    }
    let mut marker = [0; 5];
    // SAFETY: the read-end is ours and the array is writable. The parent has
    // already queued this complete marker; no other process consumes it.
    if unsafe { libc::read(reader as RawFd, marker.as_mut_ptr().cast(), marker.len()) } != 5
        || &marker != b"probe"
    {
        return Err(io::Error::from_raw_os_error(libc::EIO));
    }
    Ok(())
}
