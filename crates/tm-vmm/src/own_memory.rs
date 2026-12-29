//! Keeps this process's keys and guest memory out of crash dumps.

use std::io;

/// Never write this process's memory to a crash dump. Call it before reading
/// any secret, in each process that will hold one: a new program starts without
/// this protection.
///
/// On Linux this also stops other processes of the same user from reading the
/// memory or attaching a debugger, and covers dumps piped to a program or sent
/// to a socket, which can ignore size limits. Elsewhere it permanently sets the
/// core file limit to zero, which child processes inherit.
///
/// # Errors
/// Returns the system error if the protection could not be set.
#[expect(
    unsafe_code,
    reason = "process dump policy has no standard library interface"
)]
pub fn protect_own_memory() -> io::Result<()> {
    // SAFETY: scalar arguments only.
    #[cfg(target_os = "linux")]
    let result = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
    #[cfg(not(target_os = "linux"))]
    let result = {
        let none = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: the pointer is to a live rlimit for the whole call.
        unsafe { libc::setrlimit(libc::RLIMIT_CORE, &raw const none) }
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;
    use std::process::Command;

    /// Crashes a copy of this test, allowed the largest dump the host permits.
    #[test]
    fn a_protected_process_leaves_no_dump() {
        const CRASH: &str = "TM_TEST_PROTECTED_CRASH";
        if std::env::var_os(CRASH).is_some() {
            protect_own_memory().unwrap();
            std::process::abort();
        }
        let status = Command::new("/bin/sh")
            .args(["-c", "ulimit -S -c \"$(ulimit -H -c)\"; exec \"$0\" \"$@\""])
            .arg(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "own_memory::tests::a_protected_process_leaves_no_dump",
            ])
            .current_dir(std::env::temp_dir())
            .env(CRASH, "1")
            .output()
            .unwrap()
            .status;
        assert_eq!(status.signal(), Some(libc::SIGABRT));
        assert!(!status.core_dumped());
    }
}
