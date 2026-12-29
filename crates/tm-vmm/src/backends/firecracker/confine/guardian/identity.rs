//! Transfer the actual provider's pidfd, not merely a PID that could be reused.
#![expect(unsafe_code, reason = "Unix SCM_RIGHTS has no stable std API")]

use std::io;
use std::mem::{self, size_of};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;

// A single cmsghdr + one aligned int; use word alignment for CMSG_FIRSTHDR.
type Control = [usize; 4];
const _: () = assert!(size_of::<Control>() >= unsafe { libc::CMSG_SPACE(4) } as usize);

fn message(pid: &mut i32, iov: &mut libc::iovec, control: &mut Control) -> libc::msghdr {
    iov.iov_base = std::ptr::from_mut(pid).cast();
    iov.iov_len = size_of::<i32>();
    // SAFETY: null name, no flags, remaining fields filled before use.
    let mut msg: libc::msghdr = unsafe { mem::zeroed() };
    msg.msg_iov = iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = unsafe { libc::CMSG_SPACE(4) } as _;
    msg
}

pub(super) fn send(socket: RawFd, mut pid: i32, identity: RawFd) -> bool {
    // SAFETY: all message storage is aligned, initialized, and live throughout.
    unsafe {
        let mut control = [0; 4];
        let mut iov = mem::zeroed();
        let msg = message(&mut pid, &mut iov, &mut control);
        let hdr = libc::CMSG_FIRSTHDR(&msg);
        (*hdr).cmsg_len = libc::CMSG_LEN(4) as _;
        (*hdr).cmsg_level = libc::SOL_SOCKET;
        (*hdr).cmsg_type = libc::SCM_RIGHTS;
        libc::CMSG_DATA(hdr).cast::<RawFd>().write(identity);
        libc::sendmsg(socket, &msg, libc::MSG_NOSIGNAL) == 4
    }
}

pub(super) fn receive(socket: &UnixStream) -> io::Result<(i32, OwnedFd)> {
    // SAFETY: the only sender is our guardian; it sends exactly one fd or none.
    unsafe {
        let mut pid = 0;
        let mut control = [0; 4];
        let mut iov = mem::zeroed();
        let mut msg = message(&mut pid, &mut iov, &mut control);
        let n = libc::recvmsg(
            socket.as_raw_fd(),
            &mut msg,
            libc::MSG_CMSG_CLOEXEC | libc::MSG_WAITALL,
        );
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let hdr = libc::CMSG_FIRSTHDR(&msg);
        if hdr.is_null()
            || (*hdr).cmsg_level != libc::SOL_SOCKET
            || (*hdr).cmsg_type != libc::SCM_RIGHTS
            || (*hdr).cmsg_len != libc::CMSG_LEN(4) as usize
        {
            return Err(io::Error::other("missing guardian provider identity"));
        }
        let fd = OwnedFd::from_raw_fd(libc::CMSG_DATA(hdr).cast::<RawFd>().read());
        if n != 4 || pid <= 0 {
            return Err(io::Error::other("incomplete guardian provider identity"));
        }
        Ok((pid, fd))
    }
}
