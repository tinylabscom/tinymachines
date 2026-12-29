//! Admission before application transfer, not before boot: the signed trusted
//! kernel and init have already executed. Stack counts are not filter identities;
//! this checks consistency with a trusted launch and a separately measured build.
//! Matching TID sets bracketing the scan detect visible churn, not a frozen VM.

use super::{PinnedPayload, remaining};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Read};
use std::num::NonZeroU32;
use std::ops::RangeInclusive;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

// Also bounds total status data to 8 MiB per scan. Churn must settle by the deadline.
const MAX_THREADS: usize = 128;
// Per thread, whether or not its table is shared with others.
const MAX_FDS: usize = 1024;
const MAX_BYTES: usize = 64 * 1024;
const MAX_TIME: Duration = Duration::from_secs(1);

/// Exact comm names and multiplicities measured for this launch configuration.
pub(super) struct Policy<'a> {
    pub(super) leader: &'a str,
    pub(super) vcpu: &'a str,
    pub(super) outer: NonZeroU32,
    pub(super) roles: BTreeMap<&'a str, Role>,
}

pub(super) struct Role {
    pub(super) threads: RangeInclusive<usize>,
    pub(super) firecracker: NonZeroU32,
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

pub(super) fn read_bounded(path: &Path) -> io::Result<String> {
    let mut text = String::new();
    fs::File::open(path)?
        .take(MAX_BYTES as u64 + 1)
        .read_to_string(&mut text)?;
    if text.len() > MAX_BYTES {
        return Err(invalid("proc record too large"));
    }
    Ok(text)
}

fn field<'a>(status: &'a str, key: &str) -> io::Result<&'a str> {
    let mut values = status.lines().filter_map(|line| line.strip_prefix(key));
    let value = values.next().unwrap_or("");
    if value.is_empty() || values.next().is_some() {
        return Err(invalid("missing, empty or duplicate proc field"));
    }
    Ok(value)
}

fn decimal(value: &str) -> io::Result<u32> {
    let value = value.trim();
    if !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(invalid("invalid proc number"));
    }
    value.parse().map_err(|_| invalid("invalid proc number"))
}

pub(super) fn baseline(status: &str) -> io::Result<u32> {
    let count = decimal(field(status, "Seccomp_filters:")?)?;
    match (field(status, "Seccomp:")?.trim(), count) {
        ("0", 0) | ("2", 1..) => Ok(count),
        _ => Err(invalid("unsupported inherited seccomp mode or count")),
    }
}

fn tids(task: &Path, deadline: Instant) -> io::Result<BTreeSet<u32>> {
    let mut ids = BTreeSet::new();
    for entry in fs::read_dir(task)? {
        remaining(deadline)?;
        let name = entry?.file_name();
        let id = decimal(name.to_str().ok_or_else(|| invalid("invalid task name"))?)?;
        if id == 0 || !ids.insert(id) || ids.len() > MAX_THREADS {
            return Err(invalid("invalid or excessive task set"));
        }
    }
    Ok(ids)
}

fn scan(
    task: &Path,
    pid: u32,
    inherited: u32,
    policy: &Policy<'_>,
    deadline: Instant,
) -> io::Result<BTreeSet<u32>> {
    let ids = tids(task, deadline)?;
    if !ids.contains(&pid) || policy.roles.len() > MAX_THREADS {
        return Err(invalid("missing VMM leader or excessive role set"));
    }
    let mut seen = BTreeMap::new();
    for tid in &ids {
        remaining(deadline)?;
        let status = read_bounded(&task.join(tid.to_string()).join("status"))?;
        #[cfg(target_arch = "aarch64")]
        if !matches!(
            field(&status, "Speculation_Store_Bypass:")?.trim(),
            "not vulnerable" | "globally mitigated" | "thread force mitigated"
        ) {
            return Err(invalid(
                "VMM task did not retain the host's speculative store bypass protection",
            ));
        }
        // Procfs inserts one tab; any further whitespace belongs to comm.
        let name = field(&status, "Name:")?
            .strip_prefix('\t')
            .filter(|name| !name.is_empty())
            .ok_or_else(|| invalid("malformed task name"))?;
        if (*tid == pid) != (name == policy.leader) {
            return Err(invalid("unexpected VMM leader role"));
        }
        let (name, role) = policy.roles.get_key_value(name).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unmeasured VMM thread role {name:?}"),
            )
        })?;
        let expected = inherited
            .checked_add(policy.outer.get())
            .and_then(|count| count.checked_add(role.firecracker.get()))
            .ok_or_else(|| invalid("filter count overflow"))?;
        let count = decimal(field(&status, "Seccomp_filters:")?)?;
        if decimal(field(&status, "Tgid:")?)? != pid
            || decimal(field(&status, "Pid:")?)? != *tid
            || field(&status, "NoNewPrivs:")?.trim() != "1"
            || field(&status, "Seccomp:")?.trim() != "2"
            || count > expected
        {
            return Err(invalid("VMM task identity or confinement mismatch"));
        }
        if count < expected || decimal(field(&status, "Threads:")?)? as usize != ids.len() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        *seen.entry(*name).or_insert(0usize) += 1;
    }
    if !seen.contains_key(policy.vcpu) {
        return Err(io::ErrorKind::WouldBlock.into());
    }
    if policy.leader == policy.vcpu
        || policy
            .roles
            .iter()
            .any(|(name, role)| !role.threads.contains(seen.get(name).unwrap_or(&0)))
    {
        return Err(invalid(
            "VMM thread set differs from measurement or changed during scan",
        ));
    }
    if ids != tids(task, deadline)? {
        return Err(io::ErrorKind::WouldBlock.into());
    }
    Ok(ids)
}

#[expect(unsafe_code, reason = "query the filesystem of an O_PATH descriptor")]
fn kernel_anon_inode(file: &fs::File) -> io::Result<bool> {
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: file is live and fstatfs initializes stat on success.
    if unsafe { libc::fstatfs(file.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { stat.assume_init() }.f_type == 0x0904_1934) // ANON_INODE_FS_MAGIC, linux/magic.h
}

#[derive(PartialEq, Eq)]
struct FdRecord {
    dev: u64,
    ino: u64,
    flags: u32,
}

/// Inspect each measured task, without assuming CLONE_FILES. This is admission
/// evidence for the trusted boot interval, not atomic inspection or a restriction
/// on future opens. No writable ordinary file (including a memfd) is expected.
fn fd_snapshot(
    task: &Path,
    ids: &BTreeSet<u32>,
    deadline: Instant,
) -> io::Result<BTreeMap<(u32, u32), FdRecord>> {
    let mut records = BTreeMap::new();
    for &tid in ids {
        let root = task.join(tid.to_string());
        for entry in fs::read_dir(root.join("fd"))? {
            remaining(deadline)?;
            if records.len() >= MAX_FDS {
                return Err(invalid("excessive VMM descriptor set"));
            }
            let entry = entry?;
            let name = entry.file_name();
            let fd = decimal(name.to_str().ok_or_else(|| invalid("invalid fd number"))?)?;
            // Pin the object for classification; don't reopen devices for I/O
            // or trust display names in proc magic links.
            let object = fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_PATH)
                .open(entry.path())?;
            let meta = object.metadata()?;
            let info = read_bounded(&root.join("fdinfo").join(name))?;
            let ino: u64 = field(&info, "ino:")?
                .trim()
                .parse()
                .map_err(|_| invalid("invalid fdinfo inode"))?;
            if ino != meta.ino() {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            let flags = field(&info, "flags:")?.trim();
            if !flags.bytes().all(|b| matches!(b, b'0'..=b'7')) {
                return Err(invalid("invalid fdinfo flags"));
            }
            let flags =
                u32::from_str_radix(flags, 8).map_err(|_| invalid("invalid fdinfo flags"))?;
            // anon_inodefs kernel handles (e.g. eventfd/KVM) can look like
            // regular or typeless inodes. tmpfs/memfd does not qualify.
            if flags & libc::O_ACCMODE as u32 != libc::O_RDONLY as u32
                && (meta.is_file() || meta.mode() & libc::S_IFMT == 0)
                && !kernel_anon_inode(&object)?
            {
                return Err(invalid("VMM retains writable regular file"));
            }
            let record = FdRecord {
                dev: meta.dev(),
                ino,
                flags,
            };
            if records.insert((tid, fd), record).is_some() {
                return Err(io::ErrorKind::WouldBlock.into());
            }
        }
    }
    Ok(records)
}

/// [`fd_snapshot`] of every task at the same time, because the app waits for it.
fn fd_snapshots(
    task: &Path,
    ids: &BTreeSet<u32>,
    deadline: Instant,
) -> io::Result<Vec<BTreeMap<(u32, u32), FdRecord>>> {
    thread::scope(|scope| {
        let scan = |&tid| {
            let one = move || fd_snapshot(task, &BTreeSet::from([tid]), deadline);
            thread::Builder::new().spawn_scoped(scope, one)
        };
        let scans: Vec<_> = ids.iter().map(scan).collect();
        let finish = |scan: io::Result<thread::ScopedJoinHandle<'_, _>>| {
            let panicked = |_| io::Error::other("descriptor scan panicked");
            scan?.join().map_err(panicked)?
        };
        scans.into_iter().map(finish).collect()
    })
}

pub(super) fn verify(
    payload: &PinnedPayload,
    policy: Option<&Policy<'_>>,
    deadline: Instant,
) -> io::Result<()> {
    let policy =
        policy.ok_or_else(|| invalid("missing installed outer filter or measured VMM policy"))?;
    let deadline = deadline.min(Instant::now() + MAX_TIME);
    remaining(deadline)?;
    let root = Path::new("/proc").join(payload.pid.to_string());
    loop {
        remaining(deadline)?;
        payload.verify_identity()?;
        let task = root.join("task");
        match scan(
            &task,
            payload.pid,
            payload.baseline.filters,
            policy,
            deadline,
        )
        .and_then(|ids| {
            // A close during inspection returns ENOENT; a visible close or
            // replacement between passes changes the snapshot. Retry both
            // under the same pidfd identity check and original deadline.
            let first = fd_snapshots(&task, &ids, deadline)?;
            if first != fd_snapshots(&task, &ids, deadline)? || ids != tids(&task, deadline)? {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            Ok(())
        }) {
            Ok(()) => break,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::WouldBlock
                ) || e.raw_os_error() == Some(libc::ESRCH) =>
            {
                thread::sleep(super::POLL.min(remaining(deadline)?))
            }
            Err(e) => return Err(e),
        }
    }
    let limits = read_bounded(&root.join("limits"))?;
    verify_core_limit(&limits, payload.baseline.core_bytes)?;
    payload.verify_identity()?;
    remaining(deadline).map(drop)
}

fn verify_core_limit(limits: &str, expected: libc::rlim_t) -> io::Result<()> {
    let value = expected.to_string();
    if !limits
        .lines()
        .filter_map(|s| s.strip_prefix("Max core file size"))
        .any(|v| {
            v.split_whitespace()
                .eq([value.as_str(), value.as_str(), "bytes"])
        })
    {
        return Err(invalid("VMM core limit not enforced after exec"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::StateDir;
    use super::*;

    #[test]
    fn the_payload_must_keep_both_core_limits_chosen_before_exec() {
        for bound in [0, 1] {
            for (soft, hard) in [(0, 0), (0, 1), (1, 1), (1, 2)] {
                let limits = format!("Max core file size    {soft}    {hard}    bytes\n");
                assert_eq!(
                    verify_core_limit(&limits, bound).is_ok(),
                    soft == bound && hard == bound
                );
            }
            assert!(
                verify_core_limit("Max core file size   0   unlimited   bytes", bound).is_err()
            );
        }
    }

    const LEADER: &str = "Name:\tleader\nPid:\t71\nTgid:\t71\nThreads:\t2\nNoNewPrivs:\t1\nSeccomp:\t2\nSeccomp_filters:\t6\nSpeculation_Store_Bypass:\tthread force mitigated\n";
    const WORKER: &str = "Name:\tworker\nPid:\t72\nTgid:\t71\nThreads:\t2\nNoNewPrivs:\t1\nSeccomp:\t2\nSeccomp_filters:\t7\nSpeculation_Store_Bypass:\tthread force mitigated\n";

    fn policy() -> Policy<'static> {
        // Synthetic counts only: inherited 3, outer 2, role-specific 1 or 2.
        let role = |delta| Role {
            threads: 1..=1,
            firecracker: NonZeroU32::new(delta).unwrap(),
        };
        Policy {
            leader: "leader",
            vcpu: "worker",
            outer: NonZeroU32::new(2).unwrap(),
            roles: BTreeMap::from([("leader", role(1)), ("worker", role(2))]),
        }
    }

    fn task_tree() -> StateDir {
        let root = StateDir::create(&std::env::temp_dir()).unwrap();
        for (id, status) in [("71", LEADER), ("72", WORKER)] {
            fs::create_dir(root.path.join(id)).unwrap();
            fs::write(root.path.join(id).join("status"), status).unwrap();
        }
        root
    }

    #[test]
    #[expect(
        unsafe_code,
        reason = "create private Linux kernel descriptor fixtures"
    )]
    fn descriptor_snapshot_checks_worker_access_and_kernel_object_type() {
        use std::os::fd::FromRawFd;
        use std::os::unix::fs::symlink;

        let root = task_tree();
        let ids = BTreeSet::from([71, 72]);
        for tid in &ids {
            for dir in ["fd", "fdinfo"] {
                fs::create_dir(root.path.join(tid.to_string()).join(dir)).unwrap();
            }
        }
        let snapshot = || fd_snapshot(&root.path, &ids, Instant::now() + MAX_TIME);
        let empty = snapshot().unwrap();
        let path = root.path.join("anon_inode:[eventfd]");
        fs::write(&path, []).unwrap();
        // SAFETY: these calls create new owned fds and take no borrowed storage.
        let event = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC) };
        let mem = unsafe { libc::memfd_create(c"fixture".as_ptr(), libc::MFD_CLOEXEC) };
        assert!(event >= 0 && mem >= 0);
        for (file, allowed) in [
            (fs::File::open(&path).unwrap(), true),
            (fs::File::options().write(true).open(&path).unwrap(), false),
            (
                fs::File::options()
                    .read(true)
                    .write(true)
                    .open(&path)
                    .unwrap(),
                false,
            ),
            // SAFETY: each raw descriptor is transferred exactly once.
            (unsafe { fs::File::from_raw_fd(event) }, true),
            (unsafe { fs::File::from_raw_fd(mem) }, false),
        ] {
            let fd = file.as_raw_fd();
            let link = root.path.join("72/fd/0");
            let info = root.path.join("72/fdinfo/0");
            symlink(format!("/proc/self/fd/{fd}"), &link).unwrap();
            symlink(format!("/proc/self/fdinfo/{fd}"), &info).unwrap();
            match snapshot() {
                Ok(records) => assert!(allowed && records != empty),
                Err(e) => assert!(
                    !allowed && e.to_string() == "VMM retains writable regular file",
                    "{e}"
                ),
            }
            fs::remove_file(info).unwrap();
            assert_eq!(snapshot().err().unwrap().kind(), io::ErrorKind::NotFound);
            fs::remove_file(link).unwrap();
            assert!(snapshot().unwrap() == empty);
        }
    }

    #[test]
    fn bounded_proc_record_accepts_exact_limit_but_not_one_more_byte() {
        let root = StateDir::create(&std::env::temp_dir()).unwrap();
        let path = root.path.join("status");
        let mut text = "x".repeat(MAX_BYTES);
        fs::write(&path, &text).unwrap();
        assert_eq!(read_bounded(&path).unwrap(), text);

        text.push('\n');
        fs::write(&path, text).unwrap();
        let err = read_bounded(&path).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(err.to_string(), "proc record too large");
    }

    #[test]
    fn scan_distinguishes_pending_worker_filters_from_excess_filters() {
        let root = task_tree();
        let path = root.path.join("72/status");
        let check = || scan(&root.path, 71, 3, &policy(), Instant::now() + MAX_TIME);
        fs::write(&path, WORKER.replace("filters:\t7", "filters:\t6")).unwrap();
        assert_eq!(check().unwrap_err().kind(), io::ErrorKind::WouldBlock);
        fs::write(&path, WORKER).unwrap();
        assert_eq!(check().unwrap(), BTreeSet::from([71, 72]));
        fs::write(&path, WORKER.replace("filters:\t7", "filters:\t8")).unwrap();
        let err = check().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(err.to_string(), "VMM task identity or confinement mismatch");
    }

    #[test]
    fn descriptor_snapshot_distinguishes_invalid_fdinfo_from_inode_churn() {
        let root = task_tree();
        fs::create_dir(root.path.join("72/fd")).unwrap();
        fs::create_dir(root.path.join("72/fdinfo")).unwrap();
        let object = root.path.join("72/fd/0");
        fs::write(&object, []).unwrap();
        let ino = fs::metadata(object).unwrap().ino();
        let info = root.path.join("72/fdinfo/0");
        let ids = BTreeSet::from([72]);
        let check = || fd_snapshot(&root.path, &ids, Instant::now() + MAX_TIME);

        for (record, message) in [
            ("ino:\tnone\nflags:\t0".to_owned(), "invalid fdinfo inode"),
            (format!("ino:\t{ino}\nflags:\t8"), "invalid fdinfo flags"),
        ] {
            fs::write(&info, record).unwrap();
            let err = check().err().expect("malformed fdinfo should be rejected");
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert_eq!(err.to_string(), message);
        }
        fs::write(&info, format!("ino:\t{}\nflags:\t0", ino ^ 1)).unwrap();
        let err = check().err().expect("changed inode should require a retry");
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
    }

    #[test]
    fn baseline_requires_consistent_mode_and_count() {
        for (text, want) in [
            ("Seccomp: 0\nSeccomp_filters: 0", 0),
            ("Seccomp: 2\nSeccomp_filters: 3", 3),
        ] {
            assert_eq!(baseline(text).unwrap(), want);
        }
        for bad in [
            "",
            "Seccomp: 0",
            "Seccomp: 1\nSeccomp_filters: 0",
            "Seccomp: 2\nSeccomp_filters: 0",
            "Seccomp: 0\nSeccomp_filters: 1",
        ] {
            assert!(baseline(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn every_role_needs_its_own_complete_stack() {
        let root = task_tree();
        let check = || scan(&root.path, 71, 3, &policy(), Instant::now() + MAX_TIME);
        check().unwrap();
        for bad in [
            WORKER.replace("filters:\t7", "filters:\t5"), // inherited + outer only
            WORKER.replace("filters:\t7", "filters:\t6"), // leader stack on worker
            WORKER.replace("worker", "leader"),
            WORKER.replace("worker", "worker "),
            WORKER.replace("Pid:\t72", "Pid:\t71"),
            WORKER.replace("Tgid:\t71", "Tgid:\t72"),
            WORKER.replace("Threads:\t2", "Threads:\t3"),
            WORKER.replace("Privs:\t1", "Privs:\t0"),
            WORKER.replace("Seccomp:\t2", "Seccomp:\t0"),
            format!("{WORKER}Seccomp_filters:\t7\n"),
            WORKER.replace("filters:\t7", "filters:\t+7"),
            "x".repeat(MAX_BYTES + 1),
        ] {
            fs::write(root.path.join("72/status"), bad).unwrap();
            assert!(check().is_err());
        }
        for line in WORKER.lines() {
            #[cfg(not(target_arch = "aarch64"))]
            if line.starts_with("Speculation_Store_Bypass:") {
                continue;
            }
            fs::write(root.path.join("72/status"), WORKER.replace(line, "")).unwrap();
            assert!(check().is_err(), "missing {line}");
        }
        fs::remove_file(root.path.join("72/status")).unwrap();
        assert!(check().is_err());
    }

    #[test]
    #[cfg(target_arch = "aarch64")]
    fn store_bypass_protection_must_hold_on_the_vcpu_too() {
        let root = task_tree();
        for (status, accepted) in [
            ("thread force mitigated", true),
            ("not vulnerable", true),
            ("globally mitigated", true),
            ("vulnerable", false),
            ("thread vulnerable", false),
            ("unknown", false),
        ] {
            fs::write(
                root.path.join("72/status"),
                WORKER.replace("thread force mitigated", status),
            )
            .unwrap();
            assert_eq!(
                scan(&root.path, 71, 3, &policy(), Instant::now() + MAX_TIME).is_ok(),
                accepted,
                "{status}"
            );
        }
    }

    #[test]
    fn optional_role_never_waives_required_vcpu_or_its_filter() {
        let root = task_tree();
        let mut policy = policy();
        policy.roles.insert(
            "helper",
            Role {
                threads: 0..=1,
                firecracker: NonZeroU32::new(2).unwrap(),
            },
        );
        let check = || scan(&root.path, 71, 3, &policy, Instant::now() + MAX_TIME);
        check().unwrap();
        fs::create_dir(root.path.join("73")).unwrap();
        let helper = WORKER
            .replace("worker", "helper")
            .replace("Pid:\t72", "Pid:\t73")
            .replace("Threads:\t2", "Threads:\t3");
        fs::write(root.path.join("73/status"), &helper).unwrap();
        fs::write(
            root.path.join("71/status"),
            LEADER.replace("Threads:\t2", "Threads:\t3"),
        )
        .unwrap();
        fs::write(
            root.path.join("72/status"),
            WORKER.replace("Threads:\t2", "Threads:\t3"),
        )
        .unwrap();
        check().unwrap();
        fs::write(
            root.path.join("73/status"),
            helper.replace("filters:\t7", "filters:\t5"),
        )
        .unwrap();
        assert!(check().is_err());
        fs::remove_dir_all(root.path.join("72")).unwrap();
        fs::write(
            root.path.join("73/status"),
            helper.replace("Threads:\t3", "Threads:\t2"),
        )
        .unwrap();
        fs::write(root.path.join("71/status"), LEADER).unwrap();
        assert!(check().is_err());
    }

    #[test]
    fn rejects_expired_empty_excessive_and_incomplete_scans() {
        let root = task_tree();
        let check = |deadline| scan(&root.path, 71, 3, &policy(), deadline);
        assert_eq!(
            check(Instant::now()).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        fs::remove_dir_all(root.path.join("72")).unwrap();
        fs::write(
            root.path.join("71/status"),
            LEADER.replace("Threads:\t2", "Threads:\t1"),
        )
        .unwrap();
        assert!(check(Instant::now() + MAX_TIME).is_err());
        fs::remove_dir_all(root.path.join("71")).unwrap();
        assert!(check(Instant::now() + MAX_TIME).is_err());
        for n in 1..=MAX_THREADS + 1 {
            fs::create_dir(root.path.join(n.to_string())).unwrap();
        }
        assert!(tids(&root.path, Instant::now() + MAX_TIME).is_err());
    }
}
