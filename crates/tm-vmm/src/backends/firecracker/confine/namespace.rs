//! The setup half of our own namespace sandbox. This program, executed again and
//! still single-threaded, builds the namespaces and the root, gives up every
//! privilege and becomes the payload as PID 1. Any failure exits before the
//! payload runs, and nothing falls back to less.
#![expect(
    unsafe_code,
    reason = "namespaces, mounts and privileges are Linux system calls"
)]

use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::ptr;

/// The first argument that turns the program into this setup process.
pub const SANDBOX_SETUP_ARG: &str = "__tinymachine_sandbox";

/// What the launcher asks for. Its descriptors are inherited.
struct Request {
    report: RawFd,
    policy: Option<RawFd>,
    drive: Option<RawFd>,
    state: PathBuf,
    members: Vec<OsString>,
    /// Empty for a readiness probe, which runs nothing.
    command: Vec<CString>,
}

fn invalid() -> io::Error {
    io::ErrorKind::InvalidInput.into()
}

/// `report policy drive state member... -- command...`, with `-` for no file.
fn parse(mut args: impl Iterator<Item = OsString>) -> io::Result<Request> {
    let descriptor = |arg: Option<OsString>| -> io::Result<Option<RawFd>> {
        let arg = arg.ok_or_else(invalid)?;
        if arg == "-" {
            return Ok(None);
        }
        let fd = arg.to_str().and_then(|arg| arg.parse().ok());
        fd.filter(|fd| *fd > 2).map(Some).ok_or_else(invalid)
    };
    let report = descriptor(args.next())?.ok_or_else(invalid)?;
    let policy = descriptor(args.next())?;
    let drive = descriptor(args.next())?;
    let state = PathBuf::from(args.next().ok_or_else(invalid)?);
    let mut members = Vec::new();
    loop {
        match args.next().ok_or_else(invalid)? {
            arg if arg == "--" => break,
            // A plain file name, which cannot reach outside either directory.
            arg if Path::new(&arg).file_name() == Some(&arg) => members.push(arg),
            _ => return Err(invalid()),
        }
    }
    let command = args
        .map(|arg| CString::new(arg.into_vec()).map_err(|_| invalid()))
        .collect::<io::Result<Vec<_>>>()?;
    // Nothing runs without a system call filter.
    if !command.is_empty() && policy.is_none() {
        return Err(invalid());
    }
    Ok(Request {
        report,
        policy,
        drive,
        state,
        members,
        command,
    })
}

/// Set up the sandbox the arguments describe and run its payload. Returns the
/// payload's exit status, for this program to exit with.
///
/// A program that launches machines calls this before starting any thread when
/// its first argument is [`SANDBOX_SETUP_ARG`].
pub fn run_sandbox_setup(args: impl Iterator<Item = OsString>) -> u8 {
    match parse(args).and_then(|request| supervise(&request)) {
        Ok(status) => status,
        Err(error) => {
            let _ = writeln!(io::stderr(), "sandbox setup failed: {error}");
            125
        }
    }
}

fn check(result: libc::c_long) -> io::Result<libc::c_long> {
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(result)
    }
}

/// Name the step that failed: an errno alone does not.
fn step<T>(what: &str, result: io::Result<T>) -> io::Result<T> {
    result.map_err(|error| io::Error::new(error.kind(), format!("{what}: {error}")))
}

fn unshare(flags: libc::c_int) -> io::Result<()> {
    // SAFETY: a scalar argument.
    check(unsafe { libc::unshare(flags) }.into()).map(drop)
}

/// A user namespace in which we are still only ourselves.
fn own_user_namespace(uid: u32, gid: u32) -> io::Result<()> {
    unshare(libc::CLONE_NEWUSER)?;
    fs::write("/proc/self/setgroups", "deny")?;
    fs::write("/proc/self/uid_map", format!("{uid} {uid} 1"))?;
    fs::write("/proc/self/gid_map", format!("{gid} {gid} 1"))
}

fn pidfd(pid: libc::pid_t) -> io::Result<OwnedFd> {
    // SAFETY: no pointers; a successful result is a new descriptor of ours.
    let fd = check(unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0_u32) })?;
    // SAFETY: just returned to us.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

/// Make the namespaces, start PID 1 in them, say which it is and wait for it.
fn supervise(request: &Request) -> io::Result<u8> {
    // SAFETY: no arguments.
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    step("user namespace", own_user_namespace(uid, gid))?;
    step(
        "namespaces",
        unshare(
            libc::CLONE_NEWNS
                | libc::CLONE_NEWPID
                | libc::CLONE_NEWNET
                | libc::CLONE_NEWIPC
                | libc::CLONE_NEWUTS
                | libc::CLONE_NEWCGROUP,
        ),
    )?;
    // Room for the one the payload is given below, and none inside that.
    step(
        "user namespace limit",
        fs::write("/proc/sys/user/max_user_namespaces", "1"),
    )?;
    // SAFETY: getpid has no arguments.
    let ourselves = pidfd(unsafe { libc::getpid() })?;
    // SAFETY: this process has one thread, so the child may do anything.
    let child = check(unsafe { libc::fork() }.into())? as libc::pid_t;
    if child == 0 {
        let error = match enter(request, &ourselves, uid, gid) {
            Ok(never) => match never {},
            Err(error) => error,
        };
        let _ = writeln!(io::stderr(), "sandbox setup failed: {error}");
        // SAFETY: leave at once, running nothing of the parent's.
        unsafe { libc::_exit(125) };
    }
    // SAFETY: inherited for this one message, and owned by nothing else here.
    let mut report = unsafe { File::from_raw_fd(request.report) };
    write!(report, "{{\"child-pid\": {child}}}")?;
    drop(report);
    let mut status = 0;
    loop {
        // SAFETY: status is writable for the call.
        match check(unsafe { libc::waitpid(child, &raw mut status, 0) }.into()) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            result => break result.map(drop)?,
        }
    }
    Ok(if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status) as u8
    } else {
        128 + libc::WTERMSIG(status) as u8
    })
}

fn c_path(path: &Path) -> io::Result<CString> {
    CString::new(path.as_os_str().as_bytes()).map_err(|_| invalid())
}

fn open_path(path: &Path) -> io::Result<File> {
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH)
        .open(path)
}

/// Find an inherited file again in this mount namespace, which is the only kind
/// that can be bound, and refuse anything but the very same file.
fn same_file(fd: RawFd) -> io::Result<File> {
    let name = fs::read_link(format!("/proc/self/fd/{fd}"))?;
    let found = open_path(&name)?;
    let held = fs::metadata(format!("/proc/self/fd/{fd}"))?;
    let actual = found.metadata()?;
    if (actual.dev(), actual.ino()) != (held.dev(), held.ino()) {
        return Err(io::Error::other("the verified file was replaced"));
    }
    Ok(found)
}

fn mount(
    source: &CStr,
    target: &CStr,
    kind: &CStr,
    flags: libc::c_ulong,
    data: &CStr,
) -> io::Result<()> {
    // SAFETY: four NUL-terminated strings, live for the call.
    let result = unsafe {
        libc::mount(
            source.as_ptr(),
            target.as_ptr(),
            kind.as_ptr(),
            flags,
            data.as_ptr().cast(),
        )
    };
    check(result.into()).map(drop)
}

/// Add attributes to a mount. Unlike a remount this can only tighten it.
fn set_attributes(fd: RawFd, path: &CStr, flags: libc::c_int, set: u64) -> io::Result<()> {
    let attributes = libc::mount_attr {
        attr_set: set,
        attr_clr: 0,
        propagation: 0,
        userns_fd: 0,
    };
    // SAFETY: the path and the struct are live, and the size is its size.
    check(unsafe {
        libc::syscall(
            libc::SYS_mount_setattr,
            fd,
            path.as_ptr(),
            flags,
            &raw const attributes,
            size_of::<libc::mount_attr>(),
        )
    })
    .map(drop)
}

/// Mount exactly the opened file or directory at `target`, with `attributes`.
fn bind(source: &File, target: &Path, attributes: u64) -> io::Result<()> {
    if source.metadata()?.is_dir() {
        fs::create_dir(target)?;
    } else {
        File::create_new(target)?;
    }
    let flags = libc::OPEN_TREE_CLONE | libc::OPEN_TREE_CLOEXEC | libc::AT_EMPTY_PATH as u32;
    // SAFETY: an empty path names the descriptor itself.
    let tree = check(unsafe {
        libc::syscall(libc::SYS_open_tree, source.as_raw_fd(), c"".as_ptr(), flags)
    })?;
    // SAFETY: just returned to us.
    let tree = unsafe { OwnedFd::from_raw_fd(tree as RawFd) };
    set_attributes(tree.as_raw_fd(), c"", libc::AT_EMPTY_PATH, attributes)?;
    let target = c_path(target)?;
    // SAFETY: two NUL-terminated paths and two descriptors, live for the call.
    check(unsafe {
        libc::syscall(
            libc::SYS_move_mount,
            tree.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_FDCWD,
            target.as_ptr(),
            libc::MOVE_MOUNT_F_EMPTY_PATH,
        )
    })
    .map(drop)
}

/// Make a new root holding only what the payload may see, and move into it.
fn build_root(request: &Request) -> io::Result<()> {
    const SEALED: u64 = libc::MOUNT_ATTR_RDONLY | libc::MOUNT_ATTR_NOSUID | libc::MOUNT_ATTR_NODEV;
    mount(c"none", c"/", c"", libc::MS_REC | libc::MS_PRIVATE, c"")?;
    // Sources are opened first: the new root may cover their paths.
    let kvm = step("/dev/kvm", open_path(Path::new("/dev/kvm")))?;
    let sockets = open_path(&request.state.join("sockets"))?;
    let members = request
        .members
        .iter()
        .map(|name| Ok((name, open_path(&request.state.join(name))?)))
        .collect::<io::Result<Vec<_>>>()?;
    let drive = request.drive.map(same_file).transpose()?;

    let guarded = libc::MS_NOSUID | libc::MS_NODEV;
    step(
        "new root",
        mount(c"tmpfs", c"/tmp", c"tmpfs", guarded, c"mode=0755"),
    )?;
    std::env::set_current_dir("/tmp")?;
    for directory in ["proc", "dev", "vm"] {
        fs::create_dir(directory)?;
    }
    // The device must stay a device.
    let device = libc::MOUNT_ATTR_NOSUID | libc::MOUNT_ATTR_NOEXEC;
    step("device", bind(&kvm, Path::new("dev/kvm"), device))?;
    let writable = libc::MOUNT_ATTR_NOSUID | libc::MOUNT_ATTR_NODEV | libc::MOUNT_ATTR_NOEXEC;
    step("sockets", bind(&sockets, Path::new("vm/sockets"), writable))?;
    let vm = Path::new("vm");
    for (name, file) in &members {
        step("member", bind(file, &vm.join(name), SEALED))?;
    }
    if let Some(drive) = &drive {
        let data = SEALED | libc::MOUNT_ATTR_NOEXEC;
        step("drive", bind(drive, &vm.join("disk"), data))?;
    }
    let process = guarded | libc::MS_NOEXEC;
    // Processes only. The kernel's controls check for root by number, which the
    // payload keeps when root launched it, so they must not be there at all.
    let only = c"subset=pid";
    step("proc", mount(c"proc", c"proc", c"proc", process, only))?;

    // Stack the old root on the new one, then drop it.
    // SAFETY: two NUL-terminated paths.
    step(
        "pivot",
        check(unsafe { libc::syscall(libc::SYS_pivot_root, c".".as_ptr(), c".".as_ptr()) }),
    )?;
    // SAFETY: a NUL-terminated path.
    step(
        "old root",
        check(unsafe { libc::umount2(c".".as_ptr(), libc::MNT_DETACH) }.into()),
    )?;
    std::env::set_current_dir("/")?;
    step(
        "read-only root",
        set_attributes(libc::AT_FDCWD, c"/", 0, SEALED),
    )
}

/// Empty every capability set.
fn drop_capabilities() -> io::Result<()> {
    for capability in 0..64 {
        // SAFETY: scalar arguments only.
        match check(unsafe { libc::prctl(libc::PR_CAPBSET_DROP, capability, 0, 0, 0) }.into()) {
            Ok(_) => {}
            // Past the last one this kernel knows.
            Err(error) if error.raw_os_error() == Some(libc::EINVAL) => break,
            Err(error) => return Err(error),
        }
    }
    let clear = libc::PR_CAP_AMBIENT_CLEAR_ALL;
    // SAFETY: scalar arguments only.
    check(unsafe { libc::prctl(libc::PR_CAP_AMBIENT, clear, 0, 0, 0) }.into())?;
    // Version 3 of the kernel's header, for ourselves, and two empty sets.
    let header: [u32; 2] = [0x2008_0522, 0];
    let none = [0_u32; 6];
    // SAFETY: both arrays have the kernel's layout and outlive the call.
    check(unsafe { libc::syscall(libc::SYS_capset, header.as_ptr(), none.as_ptr()) }).map(drop)
}

/// The sealed filter the launcher built, as the kernel's own structures.
fn install_filter(fd: RawFd) -> io::Result<()> {
    // SAFETY: inherited for this, and owned by nothing else here.
    let mut file = unsafe { File::from_raw_fd(fd) };
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    drop(file);
    let (instructions, rest) = bytes.as_chunks::<8>();
    if !rest.is_empty() || instructions.is_empty() {
        return Err(invalid());
    }
    let mut filter: Vec<libc::sock_filter> = instructions
        .iter()
        .map(|&[a, b, jt, jf, c, d, e, f]| libc::sock_filter {
            code: u16::from_ne_bytes([a, b]),
            jt,
            jf,
            k: u32::from_ne_bytes([c, d, e, f]),
        })
        .collect();
    let program = libc::sock_fprog {
        len: filter.len().try_into().map_err(|_| invalid())?,
        filter: filter.as_mut_ptr(),
    };
    // SAFETY: the kernel copies the program before returning.
    check(unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_SET_MODE_FILTER,
            0_u32,
            &raw const program,
        )
    })
    .map(drop)
}

/// Become the payload. Runs as PID 1 and returns only on failure.
// The sandbox replaces itself with the Firecracker we staged.
#[allow(clippy::disallowed_methods)]
fn enter(
    request: &Request,
    supervisor: &OwnedFd,
    uid: u32,
    gid: u32,
) -> io::Result<std::convert::Infallible> {
    // SAFETY: owned by the supervisor's report; this copy must not survive.
    unsafe { libc::close(request.report) };
    build_root(request)?;
    // This namespace owns none of the mounts or the network, and allows no other.
    step("inner user namespace", own_user_namespace(uid, gid))?;
    step("capabilities", drop_capabilities())?;
    // SAFETY: scalar arguments only, here and below.
    check(unsafe { libc::setsid() }.into())?;
    check(unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) }.into())?;
    // Armed after the credentials change, which would clear it.
    check(unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) }.into())?;
    let mut gone = libc::pollfd {
        fd: supervisor.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one initialized pollfd.
    if check(unsafe { libc::poll(&raw mut gone, 1, 0) }.into())? != 0 {
        return Err(io::Error::other("the sandbox supervisor is gone"));
    }
    std::env::set_current_dir("/vm")?;
    let Some(program) = request.command.first() else {
        io::copy(&mut io::stdin(), &mut io::sink())?;
        // SAFETY: the probe is done.
        unsafe { libc::_exit(0) };
    };
    let mut arguments: Vec<_> = request.command.iter().map(|arg| arg.as_ptr()).collect();
    arguments.push(ptr::null());
    let environment = [ptr::null()];
    // Everything above standard I/O closes at exec, the filter's file included.
    // SAFETY: scalar arguments only.
    check(unsafe {
        libc::syscall(
            libc::SYS_close_range,
            3_u32,
            u32::MAX,
            libc::CLOSE_RANGE_CLOEXEC,
        )
    })?;
    if let Some(policy) = request.policy {
        step("system call filter", install_filter(policy))?;
    }
    // SAFETY: NUL-terminated strings in null-terminated arrays.
    unsafe { libc::execve(program.as_ptr(), arguments.as_ptr(), environment.as_ptr()) };
    step(
        &OsStr::from_bytes(program.as_bytes()).to_string_lossy(),
        Err(io::Error::last_os_error()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(args: &[&str]) -> io::Result<Request> {
        parse(args.iter().map(OsString::from))
    }

    #[test]
    fn a_request_names_only_its_own_files() {
        let request = parsed(&["5", "7", "6", "/s", "kernel", "--", "/vm/x", "-a"]).unwrap();
        assert_eq!(
            (request.report, request.policy, request.drive),
            (5, Some(7), Some(6))
        );
        assert_eq!(request.members, ["kernel"]);
        assert_eq!(request.command.len(), 2);
        for refused in [
            &["-", "-", "-", "/s", "--"][..],
            &["1", "-", "-", "/s", "--"],
            &["5", "-", "-", "/s"],
            &["5", "-", "-", "/s", "../kernel", "--"],
            &["5", "-", "-", "/s", "/kernel", "--"],
            &["5", "-", "-", "/s", "--", "/vm/x"],
        ] {
            assert!(parsed(refused).is_err(), "accepted {refused:?}");
        }
    }
}
