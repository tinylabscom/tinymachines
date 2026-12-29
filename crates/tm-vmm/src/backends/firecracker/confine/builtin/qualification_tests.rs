//! Runs in the same bounded pre-exec handoff as readiness. The executable is empty.
use super::*;
use std::ffi::CStr;
use std::mem::MaybeUninit;

const MARKER: &[u8; 5] = b"local";

fn denied(rc: libc::c_long, errno: i32) -> io::Result<()> {
    if rc == -1 && io::Error::last_os_error().raw_os_error() == Some(errno) {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(libc::EPROTO))
    }
}

#[expect(
    unsafe_code,
    reason = "fixed stack-only operations in the trusted pre-exec child"
)]
fn fixture(control: RawFd) -> io::Result<()> {
    let open = |path: &CStr| {
        // SAFETY: terminated fixture-relative pathname, no creation.
        unsafe {
            libc::openat(
                libc::AT_FDCWD,
                path.as_ptr(),
                libc::O_RDONLY | libc::O_CLOEXEC,
            )
        }
    };
    let stat = || {
        let mut buf = MaybeUninit::<libc::stat>::uninit();
        // SAFETY: writable stat storage and a terminated pathname.
        unsafe {
            libc::syscall(
                libc::SYS_newfstatat,
                libc::AT_FDCWD,
                c"kernel".as_ptr(),
                buf.as_mut_ptr(),
                0,
            )
        }
    };
    let access = || {
        // SAFETY: a fixed path in the fixture; no output pointer.
        unsafe {
            libc::syscall(
                libc::SYS_faccessat,
                libc::AT_FDCWD,
                c"kernel".as_ptr(),
                libc::R_OK,
            )
        }
    };
    let readlink = |buf: &mut [u8; 8]| {
        // SAFETY: the buffer is writable; the relative link is part of the fixture.
        unsafe {
            libc::readlinkat(
                libc::AT_FDCWD,
                c"link".as_ptr(),
                buf.as_mut_ptr().cast(),
                buf.len(),
            )
        }
    };
    let socket = || {
        // SAFETY: scalar arguments; successful socket returns a fresh descriptor.
        let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    };
    let bind = |fd: &OwnedFd, name: &CStr| {
        // SAFETY: zero initializes a valid sockaddr_un. Only short, fixed names
        // in the staged sockets directory are supplied below.
        let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        addr.sun_family = libc::AF_UNIX as _;
        for (dst, &src) in addr.sun_path.iter_mut().zip(name.to_bytes_with_nul()) {
            *dst = src as _;
        }
        unsafe {
            libc::bind(
                fd.as_raw_fd(),
                (&raw const addr).cast(),
                size_of_val(&addr) as _,
            )
        }
    };
    let listen = |fd: &OwnedFd| {
        // SAFETY: live local stream, no peers or accept calls.
        unsafe { libc::listen(fd.as_raw_fd(), 1) }
    };

    let fd = open(c"kernel");
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: open returned a fresh fd; buf is writable for exactly its length.
    let marker = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut buf = [0; MARKER.len()];
    let mut target = [0; 8];
    if unsafe { libc::read(marker.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) }
        != buf.len() as isize
        || &buf != MARKER
        || stat() != 0
        || access() != 0
        || readlink(&mut target) != 6
        || &target[..6] != b"kernel"
    {
        return Err(io::Error::from_raw_os_error(libc::EPROTO));
    }
    drop(marker);
    // This regular file exists but was not granted to Landlock.
    denied(open(c"unlisted").into(), libc::EACCES)?;
    let idle = socket()?;
    let bound = socket()?;
    let unbound = socket()?;
    if bind(&idle, c"sockets/before") != 0
        || listen(&idle) != 0
        || bind(&bound, c"sockets/bound") != 0
    {
        return Err(io::Error::last_os_error());
    }
    drop(idle);

    probe::run(control)?; // returns only after the production seal acknowledgement
    denied(open(c"kernel").into(), libc::ENOENT)?;
    denied(stat(), libc::ENOENT)?;
    denied(access(), libc::ENOENT)?;
    denied(readlink(&mut target) as _, libc::ENOENT)?;
    denied(bind(&unbound, c"sockets/after").into(), libc::EPERM)?;
    denied(listen(&bound).into(), libc::EPERM)?;
    // SAFETY: signal zero delivers nothing; the only target is this process.
    denied(unsafe { libc::kill(libc::getpid(), 0) }.into(), libc::EPERM)
}

#[test]
#[ignore = "rootless native Linux built-in sandbox qualification"]
#[expect(unsafe_code, reason = "geteuid has no preconditions")]
fn builtin_sealed_surface() -> io::Result<()> {
    if unsafe { libc::geteuid() } == 0 {
        return Err(io::Error::other("run as an ordinary user"));
    }
    let stage = StateDir::stage_boot(&std::env::temp_dir(), &[], MARKER, &[])?;
    fs::write(stage.path.join("unlisted"), MARKER)?;
    std::os::unix::fs::symlink("kernel", stage.path.join("link"))?;
    let mut process = start_with_probe(&stage, Payload::Readiness, fixture)?;
    assert!(
        process
            .wait_until(Instant::now() + STOP_TIMEOUT)
            .is_some_and(|s| s.success())
    );
    assert_eq!(fs::read(stage.path.join("kernel"))?, MARKER.as_slice());
    assert_eq!(
        fs::symlink_metadata(stage.path.join("sockets/after"))
            .unwrap_err()
            .kind(),
        io::ErrorKind::NotFound
    );
    Ok(())
}
