//! Keeps a launch on one fast core of a processor that has two kinds.
//!
//! A warm launch does little but wait on one thread after another, so it takes
//! about a quarter longer on slow cores. An idle fast core is slow too until it has
//! sped up, so each move to another one costs milliseconds. This decides only
//! where work runs.

#![expect(unsafe_code, reason = "CPU affinity has no standard library interface")]

use std::sync::OnceLock;
use std::{fs, io};

/// Linux lists the fast cores here, only on x86 processors with two kinds.
const FAST: &str = "/sys/devices/cpu_core/cpus";

/// Where this process could run before [`use_fast_cores`].
static ALLOWED: OnceLock<libc::cpu_set_t> = OnceLock::new();

/// Keep this thread, and all that it starts, on the fast core it is moved to. A VM
/// gets every core back once its app is ready. Without two kinds of core, nothing
/// changes.
pub fn use_fast_cores() {
    if fs::read_to_string(FAST).is_ok_and(|list| restrict(&list))
        && let Ok(list) = own_core()
    {
        restrict(&list);
    }
}

/// Every CPU of the core that this thread is on, in the kernel's list format.
fn own_core() -> io::Result<String> {
    // SAFETY: this takes nothing and returns a number.
    let cpu = unsafe { libc::sched_getcpu() };
    fs::read_to_string(format!(
        "/sys/devices/system/cpu/cpu{cpu}/topology/thread_siblings_list"
    ))
}

/// Whether this thread now runs only on the cores in `list`.
fn restrict(list: &str) -> bool {
    let (Some(fast), Ok(allowed)) = (parse(list), affinity(0)) else {
        return false;
    };
    // SAFETY: an all-zero CPU set is valid and empty.
    let mut chosen: libc::cpu_set_t = unsafe { std::mem::zeroed() };
    for cpu in fast {
        // SAFETY: `parse` returns only numbers that fit a CPU set.
        unsafe {
            // Never one that the operator took away from us.
            if libc::CPU_ISSET(cpu, &allowed) {
                libc::CPU_SET(cpu, &mut chosen);
            }
        }
    }
    // The kernel refuses an empty set.
    let moved = set_affinity(0, &chosen).is_ok();
    if moved {
        ALLOWED.get_or_init(|| allowed);
    }
    moved
}

/// Let every thread of `pid`, which we started, use all the cores we could.
pub(crate) fn use_every_core(pid: u32) -> io::Result<()> {
    let Some(allowed) = ALLOWED.get() else {
        return Ok(());
    };
    for task in fs::read_dir(format!("/proc/{pid}/task"))? {
        if let Some(tid) = task?.file_name().to_str().and_then(|tid| tid.parse().ok()) {
            set_affinity(tid, allowed)?;
        }
    }
    Ok(())
}

/// The kernel's list format, such as `0-11` or `0,2-3`.
fn parse(list: &str) -> Option<Vec<usize>> {
    let mut cpus = Vec::new();
    for range in list.trim().split(',') {
        let (first, last) = range.split_once('-').unwrap_or((range, range));
        let (first, last): (usize, usize) = (first.parse().ok()?, last.parse().ok()?);
        if last >= libc::CPU_SETSIZE as usize {
            return None;
        }
        cpus.extend(first..=last);
    }
    Some(cpus)
}

/// The cores that thread `tid` may use, or this thread for 0.
fn affinity(tid: libc::pid_t) -> io::Result<libc::cpu_set_t> {
    // SAFETY: a zeroed set is valid, writable for its size and outlives the call.
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        match libc::sched_getaffinity(tid, size_of_val(&set), &raw mut set) {
            0 => Ok(set),
            _ => Err(io::Error::last_os_error()),
        }
    }
}

fn set_affinity(tid: libc::pid_t, set: &libc::cpu_set_t) -> io::Result<()> {
    // SAFETY: the set is readable for its size and outlives the call.
    match unsafe { libc::sched_setaffinity(tid, size_of_val(set), set) } {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use super::*;

    fn cpus(tid: libc::pid_t) -> Vec<usize> {
        let set = affinity(tid).expect("affinity");
        (0..libc::CPU_SETSIZE as usize)
            // SAFETY: every index fits the set.
            .filter(|&cpu| unsafe { libc::CPU_ISSET(cpu, &set) })
            .collect()
    }

    // One test, because the first restriction is remembered for the process.
    #[test]
    fn a_process_started_on_the_fast_cores_gets_every_core_back() -> io::Result<()> {
        let before = cpus(0);
        for unusable in ["", "x", "0-", "0-99999999", "1023"] {
            assert!(!restrict(unusable), "{unusable}");
            assert_eq!(cpus(0), before);
        }
        assert_eq!(parse("0,2-3\n"), Some(vec![0, 2, 3]));
        use_every_core(u32::MAX)?;

        assert!(restrict(&format!("{}\n", before[0])));
        let core = parse(&own_core()?).expect("a list of CPUs");
        assert!(core.contains(&before[0]), "{core:?}");
        // Choosing again must not forget where the process could run at first.
        assert!(restrict(&own_core()?));
        let mut child = Command::new("sleep").arg("60").spawn()?;
        let pid = child.id();
        let started = cpus(pid as libc::pid_t);
        let released = use_every_core(pid);
        let after = cpus(pid as libc::pid_t);
        child.kill()?;
        child.wait()?;
        assert_eq!(
            (cpus(0), started),
            (before[..1].to_vec(), before[..1].to_vec())
        );
        released?;
        assert_eq!(after, before);
        assert!(use_every_core(pid).is_err(), "it has ended");
        Ok(())
    }
}
