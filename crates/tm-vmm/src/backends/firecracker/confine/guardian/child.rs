//! Runs in the forked process only. No heap, atfork callbacks, logging, locks,
//! or Rust-owned file descriptors. Only the provider returns to Command::spawn.
#![expect(
    unsafe_code,
    reason = "Linux post-fork process and descriptor operations"
)]

use std::io;
use std::mem;
use std::os::fd::RawFd;

fn watch(fd: RawFd) -> libc::pollfd {
    libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    }
}

fn poll(fds: &mut [libc::pollfd], timeout: i32) -> i32 {
    loop {
        // SAFETY: a valid mutable array of pollfd.
        let n = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as _, timeout) };
        if n >= 0 || errno() != libc::EINTR {
            return n;
        }
    }
}

fn errno() -> i32 {
    // SAFETY: Linux libc errno for the running thread.
    unsafe { *libc::__errno_location() }
}

pub(super) fn enter(owner: RawFd, peer: RawFd, local: RawFd) -> io::Result<()> {
    // SAFETY: single-threaded fork copy; all buffers are stack-owned, all
    // descriptors inherited from spawn or opened in this function.
    unsafe {
        let mut mask = mem::zeroed();
        let mut oldmask = mem::zeroed();
        libc::sigfillset(&mut mask);
        if libc::sigprocmask(libc::SIG_SETMASK, &mask, &mut oldmask) < 0 {
            return Err(io::Error::last_os_error());
        }
        // Atomically replace secure_exec's SIGKILL before creating any child.
        // A creating-thread exit now queues a cleanup event, not a fatal signal.
        // Reset its disposition first: a blocked but ignored signal can be lost.
        let mut default: libc::sigaction = mem::zeroed();
        libc::sigemptyset(&mut default.sa_mask);
        default.sa_sigaction = libc::SIG_DFL;
        let mut oldusr = mem::zeroed();
        let mut oldchld = mem::zeroed();
        if libc::sigaction(libc::SIGUSR1, &default, &mut oldusr) < 0
            || libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGUSR1, 0, 0, 0) < 0
            || libc::sigaction(libc::SIGCHLD, &default, &mut oldchld) < 0
            || libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) < 0
        {
            return Err(io::Error::last_os_error());
        }
        libc::close(local);
        libc::sigemptyset(&mut mask);
        libc::sigaddset(&mut mask, libc::SIGUSR1);
        let death = libc::signalfd(-1, &mask, libc::SFD_CLOEXEC);
        // Preflight access before making a tree that would need enumeration.
        let children = libc::open(
            c"/proc/thread-self/children".as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC,
        );
        if death < 0 || children < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut events = [watch(owner), watch(peer), watch(death), watch(-1)];
        if poll(&mut events, 0) != 0 {
            if events[0].revents != 0 || events[2].revents != 0 {
                // No receiver is guaranteed for Rust's spawn-error channel.
                libc::_exit(super::DRAINED);
            }
            return Err(io::Error::from_raw_os_error(libc::ECANCELED));
        }
        let guardian = libc::getpid();
        // Raw fork-equivalent clone avoids invoking libc's atfork handlers.
        let pid = libc::syscall(
            libc::SYS_clone,
            libc::SIGCHLD,
            0usize,
            0usize,
            0usize,
            0usize,
        ) as i32;
        if pid < 0 {
            return Err(io::Error::last_os_error());
        }
        if pid == 0 {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) < 0
                || libc::getppid() != guardian
                || libc::sigaction(libc::SIGUSR1, &oldusr, std::ptr::null_mut()) < 0
                || libc::sigaction(libc::SIGCHLD, &oldchld, std::ptr::null_mut()) < 0
                || libc::sigprocmask(libc::SIG_SETMASK, &oldmask, std::ptr::null_mut()) < 0
            {
                return Err(io::Error::from_raw_os_error(libc::ECANCELED));
            }
            for fd in [owner, peer, death, children] {
                libc::close(fd);
            }
            return Ok(());
        }
        let identity = libc::syscall(libc::SYS_pidfd_open, pid, 0u32) as i32;
        events[3] = watch(identity);
        let normal = identity >= 0
            && libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) == 0
            && close_except([owner, peer, death, children, identity])
            && super::identity::send(peer, pid, identity)
            && poll(&mut events, -1) > 0
            && events[..3].iter().all(|event| event.revents == 0)
            && events[3].revents & libc::POLLIN != 0;
        if !normal {
            libc::kill(pid, libc::SIGKILL);
        }
        let mut status = 0;
        let provider_ok = wait(pid, &mut status, 0) == pid && status == 0;
        let code = drain(children, normal && provider_ok, &mut events[..3]);
        libc::_exit(code);
    }
}

fn close_except(mut keep: [RawFd; 5]) -> bool {
    keep.sort_unstable();
    let mut first = 0;
    for fd in keep {
        let fd = fd as u32;
        if first < fd && unsafe { libc::syscall(libc::SYS_close_range, first, fd - 1, 0u32) } < 0 {
            return false;
        }
        first = fd + 1;
    }
    unsafe { libc::syscall(libc::SYS_close_range, first, u32::MAX, 0u32) == 0 }
}

fn wait(pid: i32, status: &mut i32, options: i32) -> i32 {
    loop {
        let n = unsafe { libc::waitpid(pid, status, options | libc::__WALL) };
        if n >= 0 || errno() != libc::EINTR {
            return n;
        }
    }
}

/// One second in all: half the owner's stop deadline, so a child that never
/// exits is still killed and reported in time.
const SETTLE_STEPS: u32 = 200;
const SETTLE_STEP_MS: i32 = 5;

fn drain(children: RawFd, mut clean: bool, lifetime: &mut [libc::pollfd]) -> i32 {
    let mut status = 0;
    let mut settling = if clean { SETTLE_STEPS } else { 0 };
    loop {
        match wait(-1, &mut status, libc::WNOHANG) {
            -1 if errno() == libc::ECHILD => return if clean { 0 } else { super::DRAINED },
            -1 => return 125,
            0 => (),
            _ => continue, // Already dead (e.g. a namespace reaper), not a live leak.
        }
        if settling > 0 {
            // The sandbox can report its exit before the namespace reaper
            // becomes waitable: 120 ms was seen on a busy host. Allow one bounded
            // window, never a fresh one per child; owner loss ends it at once.
            settling -= 1;
            if poll(lifetime, SETTLE_STEP_MS) != 0 {
                clean = false;
                settling = 0;
            }
            continue;
        }
        // No other thread can reap our children. Read just the first PID each
        // time; killing/reaping it can bring new orphans under our ownership.
        let mut buf = [0u8; 32];
        let n = unsafe { libc::pread(children, buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n < 0 && errno() == libc::EINTR {
            continue;
        }
        if n < 0 {
            return 125;
        }
        let mut pid = 0i32;
        for &b in &buf[..n as usize] {
            if b == b' ' {
                if pid != 0 {
                    break;
                }
            } else if b.is_ascii_digit() {
                pid = pid.saturating_mul(10).saturating_add(i32::from(b - b'0'));
            } else {
                return 125;
            }
        }
        if pid == 0 {
            continue;
        }
        if wait(pid, &mut status, libc::WNOHANG) == 0 {
            clean = false;
            if unsafe { libc::kill(pid, libc::SIGKILL) } < 0 && errno() != libc::ESRCH {
                return 125;
            }
            if wait(pid, &mut status, 0) != pid {
                return 125;
            }
        }
    }
}
