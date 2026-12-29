//! Kernel identity checks for local IPC, and passing open files over it. The
//! checks identify the OS user; they do not authorize any mailbox operation.

#![expect(
    unsafe_code,
    reason = "peer credentials, geteuid and passing descriptors have C interfaces"
)]

use std::io::{self, Read, Write};
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;

/// Effective UID used for owner directory and peer identity checks.
pub fn effective_uid() -> u32 {
    // SAFETY: geteuid takes no pointers and has no preconditions.
    unsafe { libc::geteuid() }
}

/// Require a connected peer owned by this effective user.
///
/// # Errors
/// Refuses an unavailable, truncated, anonymous, or foreign peer credential.
pub fn require_same_user(stream: &UnixStream) -> io::Result<()> {
    require_user(stream, effective_uid())
}

#[cfg(not(target_os = "linux"))]
fn require_user(stream: &UnixStream, uid: u32) -> io::Result<()> {
    let (mut peer, mut group) = (u32::MAX, u32::MAX);
    // SAFETY: the borrowed stream keeps the fd open, and both outputs are writable.
    if unsafe { libc::getpeereid(stream.as_raw_fd(), &raw mut peer, &raw mut group) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if peer != uid {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn require_user(stream: &UnixStream, uid: u32) -> io::Result<()> {
    let mut peer = libc::ucred {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let size = size_of::<libc::ucred>() as libc::socklen_t;
    let mut length = size;
    // SAFETY: the borrowed stream keeps the fd open. peer has room for size
    // bytes and length is a writable socklen_t initialized to that capacity.
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut peer).cast(),
            &raw mut length,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    if length != size || peer.uid == u32::MAX || peer.uid != uid {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

/// The most files one message can carry.
const MAX_FILES: usize = 4;

/// Room for one control message, aligned as the kernel requires.
#[repr(C)]
union Control {
    _align: libc::cmsghdr,
    bytes: [u8; 64],
}

/// Send `message` with `files` attached. The receiver gets its own copies.
///
/// # Errors
/// Refuses an empty message, too many files and a failed send.
pub fn send_with_files(
    stream: &mut UnixStream,
    message: &[u8],
    files: &[BorrowedFd<'_>],
) -> io::Result<()> {
    if message.is_empty() || files.is_empty() || files.len() > MAX_FILES {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let raw: Vec<RawFd> = files.iter().map(AsRawFd::as_raw_fd).collect();
    let len = size_of_val(&raw[..]) as u32;
    let mut control = Control { bytes: [0; 64] };
    let mut part = libc::iovec {
        iov_base: message.as_ptr().cast_mut().cast(),
        iov_len: message.len(),
    };
    // SAFETY: every pointer in the header outlives the call. The control buffer is
    // aligned, zeroed and has room for MAX_FILES descriptors, so CMSG_FIRSTHDR is
    // in it and CMSG_DATA has `len` writable bytes. The descriptors are borrowed.
    let sent = unsafe {
        let mut header: libc::msghdr = MaybeUninit::zeroed().assume_init();
        header.msg_iov = &raw mut part;
        header.msg_iovlen = 1;
        header.msg_control = (&raw mut control).cast();
        header.msg_controllen = libc::CMSG_SPACE(len) as _;
        let entry = libc::CMSG_FIRSTHDR(&raw const header);
        (*entry).cmsg_level = libc::SOL_SOCKET;
        (*entry).cmsg_type = libc::SCM_RIGHTS;
        (*entry).cmsg_len = libc::CMSG_LEN(len) as _;
        std::ptr::copy_nonoverlapping(raw.as_ptr(), libc::CMSG_DATA(entry).cast(), raw.len());
        libc::sendmsg(stream.as_raw_fd(), &raw const header, 0)
    };
    let sent = usize::try_from(sent).map_err(|_| io::Error::last_os_error())?;
    // The files went with the first byte.
    stream.write_all(&message[sent..])
}

/// Receive exactly `message.len()` bytes and the files sent with the first of them.
///
/// # Errors
/// Refuses a closed or failed connection, and a truncated list of files.
pub fn receive_with_files(stream: &mut UnixStream, message: &mut [u8]) -> io::Result<Vec<OwnedFd>> {
    let mut control = Control { bytes: [0; 64] };
    let mut part = libc::iovec {
        iov_base: message.as_mut_ptr().cast(),
        iov_len: message.len(),
    };
    let mut files = Vec::new();
    // SAFETY: every pointer in the header outlives the call and is writable for its
    // stated length. The kernel fills in the control messages that CMSG_* walk, and
    // each descriptor in an SCM_RIGHTS message is fresh and owned by us.
    let (read, flags) = unsafe {
        let mut header: libc::msghdr = MaybeUninit::zeroed().assume_init();
        header.msg_iov = &raw mut part;
        header.msg_iovlen = 1;
        header.msg_control = (&raw mut control).cast();
        header.msg_controllen = size_of::<Control>() as _;
        let read = libc::recvmsg(stream.as_raw_fd(), &raw mut header, 0);
        if read < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut entry = libc::CMSG_FIRSTHDR(&raw const header);
        while !entry.is_null() {
            if (*entry).cmsg_level == libc::SOL_SOCKET && (*entry).cmsg_type == libc::SCM_RIGHTS {
                // macOS gives a cut message its full length, so only what lies
                // inside the buffer is ours to take.
                #[allow(clippy::unnecessary_cast)] // u32 on macOS, usize on Linux
                let room =
                    header.msg_control as usize + header.msg_controllen as usize - entry as usize;
                let bytes = ((*entry).cmsg_len as usize).min(room) - libc::CMSG_LEN(0) as usize;
                let data: *const RawFd = libc::CMSG_DATA(entry).cast();
                for index in 0..bytes / size_of::<RawFd>() {
                    files.push(OwnedFd::from_raw_fd(data.add(index).read_unaligned()));
                }
            }
            entry = libc::CMSG_NXTHDR(&raw const header, entry);
        }
        (read as usize, header.msg_flags)
    };
    if read == 0 {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    if flags & libc::MSG_CTRUNC != 0 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    for file in &files {
        // SAFETY: this only sets a flag on a descriptor we own.
        if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    stream.read_exact(&mut message[read..])?;
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connected_peer_must_match_the_expected_effective_uid() -> io::Result<()> {
        let (client, owner) = UnixStream::pair()?;
        require_same_user(&client)?;
        require_same_user(&owner)?;
        let wrong_user = effective_uid() ^ 1;
        assert_eq!(
            require_user(&client, wrong_user).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        // Nobody is connected, so there is no one to name and nothing to receive.
        let alone = std::os::unix::net::UnixDatagram::unbound()?;
        let mut alone = UnixStream::from(OwnedFd::from(alone));
        assert!(require_same_user(&alone).is_err());
        alone.set_nonblocking(true)?;
        assert!(receive_with_files(&mut alone, &mut [0]).is_err());
        Ok(())
    }

    /// More descriptors than there is room for are refused, not quietly cut.
    #[test]
    fn a_flood_of_descriptors_is_refused() -> io::Result<()> {
        let (mut receiver, sender) = UnixStream::pair()?;
        let raw = [sender.as_raw_fd(); 32];
        let len = size_of_val(&raw) as u32;
        let mut control = [0_u64; 32];
        let mut byte = 0_u8;
        let mut part = libc::iovec {
            iov_base: (&raw mut byte).cast(),
            iov_len: 1,
        };
        // SAFETY: every pointer in the header outlives the call, and the control
        // buffer is aligned, zeroed and larger than these descriptors need.
        let sent = unsafe {
            let mut header: libc::msghdr = MaybeUninit::zeroed().assume_init();
            header.msg_iov = &raw mut part;
            header.msg_iovlen = 1;
            header.msg_control = control.as_mut_ptr().cast();
            header.msg_controllen = libc::CMSG_SPACE(len) as _;
            let entry = libc::CMSG_FIRSTHDR(&raw const header);
            (*entry).cmsg_level = libc::SOL_SOCKET;
            (*entry).cmsg_type = libc::SCM_RIGHTS;
            (*entry).cmsg_len = libc::CMSG_LEN(len) as _;
            std::ptr::copy_nonoverlapping(raw.as_ptr(), libc::CMSG_DATA(entry).cast(), raw.len());
            libc::sendmsg(sender.as_raw_fd(), &raw const header, 0)
        };
        assert_eq!(sent, 1, "{}", io::Error::last_os_error());
        let refused = receive_with_files(&mut receiver, &mut [0]).unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::InvalidData);
        Ok(())
    }

    #[test]
    fn a_file_arrives_open_with_its_whole_message() -> io::Result<()> {
        use std::os::fd::AsFd;
        let (mut sender, mut receiver) = UnixStream::pair()?;
        let (mut kept, given) = UnixStream::pair()?;
        // Longer than a socket buffer, so it cannot arrive in one piece.
        let message = vec![7; 1 << 20];
        let sent = message.clone();
        let sending = std::thread::spawn(move || {
            send_with_files(&mut sender, &sent, &[given.as_fd()]).map(|()| sender)
        });
        let mut received = vec![0; message.len()];
        let files = receive_with_files(&mut receiver, &mut received)?;
        let sender = sending.join().expect("sender")?;
        assert_eq!(received, message);
        let [file] = <[OwnedFd; 1]>::try_from(files).expect("one file");
        UnixStream::from(file).write_all(b"through")?;
        let mut through = [0; 7];
        kept.read_exact(&mut through)?;
        assert_eq!(&through, b"through");
        // The copy was the last one open.
        assert_eq!(kept.read(&mut through)?, 0);
        drop(sender);
        assert!(receive_with_files(&mut receiver, &mut received).is_err());
        assert!(send_with_files(&mut kept, b"", &[]).is_err());
        assert!(send_with_files(&mut kept, b"closed", &[receiver.as_fd()]).is_err());
        Ok(())
    }
}
