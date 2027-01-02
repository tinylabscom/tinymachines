//! Pre-exec ceiling for the static Linux Firecracker v1.17 no-API, diskless profile.
//! Keep FC's per-thread filters enabled: Linux stacks them with this filter.
//! The launcher must confine file opens/binds, control executable and inherited
//! FDs, and install in a single-threaded child before untrusted code runs.
//! A dynamically linked readiness helper is not representative: executable
//! mmap is forbidden. Only the private mount namespace permits pathname stat
//! without supervision. Its startup execve/bind/listen allowances persist in
//! this layer; FC's verified per-thread filters must deny them after startup.
//!
//! Upstream's runtime filters alone do not describe the static musl startup or
//! KVM bring-up path. This is a candidate cold-boot profile, not a qualification
//! of either architecture. Qualify each pinned binary on its target kernel,
//! including a bounded stop of a busy guest, before enabling the backend.
//! On Landlock ABI < 6 there is no signal scope. Do not fake success or
//! assume ABI detection establishes a signal boundary. To qualify a supervised kick, demonstrate
//! that only the pinned process's own live vCPU receives signal 35, it leaves
//! KVM_RUN, and a busy guest stops by the deadline on both architectures.
//! A saved or restored VM needs more, which `and_save` and `and_restore` add. Their
//! lists were traced with Firecracker 1.19: on Intel, and on a Raspberry Pi 4,
//! where only an unconfined VMM could run.
//! On an AMD host, Firecracker 1.19 makes one more KVM call as it starts: see `KVM_AMD`.
//!
//! Runtime reference: tag v1.17.0, `resources/seccomp/<arch>-unknown-linux-musl.json`.
//! The diskless passive-stream profile omits runtime permissions for block, tap,
//! io_uring, snapshots, outbound connections, and ancillary FD transfer. The
//! additional startup rules below (notably KVM setup) are not upstream runtime
//! permissions. The available x86_64 boot sample only counted mediated syscall
//! numbers, not arguments, other syscalls, or startup ioctl requests.

use std::io::{self, Write};
use std::os::fd::{FromRawFd, OwnedFd};

use libc as l;

#[cfg(not(all(
    target_os = "linux",
    target_pointer_width = "64",
    target_endian = "little",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
compile_error!("Firecracker confinement requires native Linux x86_64 or little-endian AArch64");

#[cfg(target_arch = "x86_64")]
pub(super) const AUDIT_ARCH: u32 = 0xc000003e;
#[cfg(target_arch = "aarch64")]
pub(super) const AUDIT_ARCH: u32 = 0xc00000b7;

/// Select the signal boundary, not just a reported kernel ABI version.
#[derive(Clone, Copy)]
pub(super) enum SignalPolicy {
    /// Requires staged mounts and the payload as the only signalable process
    /// in the private PID namespace.
    PrivatePidNamespace,
    /// An external supervisor must authorize every mediated operation.
    Supervised,
}

/// Operations requiring an explicit supervisor decision. Classify only after
/// verifying the audit architecture and native syscall ABI.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Notification {
    Open,
    Stat,
    Access,
    Readlink,
    Exec,
    Bind,
    Listen,
    Signal,
}

impl Notification {
    const CALLS: &[(l::c_long, Self)] = &[
        (l::SYS_openat, Self::Open),
        (l::SYS_openat2, Self::Open),
        (l::SYS_newfstatat, Self::Stat),
        (l::SYS_statx, Self::Stat),
        (l::SYS_faccessat, Self::Access),
        (l::SYS_faccessat2, Self::Access),
        (l::SYS_readlinkat, Self::Readlink),
        (l::SYS_execve, Self::Exec),
        (l::SYS_execveat, Self::Exec),
        (l::SYS_bind, Self::Bind),
        (l::SYS_listen, Self::Listen),
        (l::SYS_kill, Self::Signal),
        (l::SYS_tkill, Self::Signal),
        (l::SYS_tgkill, Self::Signal),
        #[cfg(target_arch = "x86_64")]
        (l::SYS_open, Self::Open),
        #[cfg(target_arch = "x86_64")]
        (l::SYS_stat, Self::Stat),
        #[cfg(target_arch = "x86_64")]
        (l::SYS_lstat, Self::Stat),
        #[cfg(target_arch = "x86_64")]
        (l::SYS_access, Self::Access),
        #[cfg(target_arch = "x86_64")]
        (l::SYS_readlink, Self::Readlink),
    ];

    pub(super) fn classify(nr: l::c_long) -> Option<Self> {
        Self::CALLS
            .iter()
            .find_map(|&(call, kind)| (call == nr).then_some(kind))
    }
}

// Classic BPF instruction encodings (linux/filter.h). Offsets below are from
// linux/seccomp.h: nr, arch, instruction_pointer, then six 64-bit arguments.
const LOAD: u16 = 0x20;
const EQ: u16 = 0x15;
const AND: u16 = 0x54;
const RET: u16 = 0x06;
const DENY: u32 = l::SECCOMP_RET_ERRNO | l::EPERM as u32;

#[cfg(target_arch = "x86_64")]
const LARGEFILE: i32 = 0o100000;
#[cfg(target_arch = "aarch64")]
const LARGEFILE: i32 = 0o400000;

fn ins(code: u16, k: u32, jt: u8, jf: u8) -> l::sock_filter {
    l::sock_filter { code, jt, jf, k }
}

/// Compiled once in the parent. Both installation paths use the same instructions.
pub(super) struct Filter(Vec<l::sock_filter>, SignalPolicy);

// (argument, mask, required value). Always check the full pointer/flag width.
type Check = (u32, u64, u64);
fn eq(arg: u32, value: u32) -> Check {
    (arg, u64::MAX, u64::from(value))
}

impl Filter {
    // A rule either returns its verdict or falls through to the next rule,
    // which reloads nr (the accumulator may now hold part of an argument).
    fn rule(&mut self, nr: l::c_long, checks: &[Check], verdict: u32) {
        let start = self.0.len();
        self.0.push(ins(LOAD, 0, 0, 0));
        self.0.push(ins(EQ, nr as u32, 0, 0));
        for &(arg, mask, value) in checks {
            for (shift, off) in [(0, 0), (32, 4)] {
                let mask = (mask >> shift) as u32;
                if mask == 0 {
                    continue;
                }
                self.0.push(ins(LOAD, 16 + 8 * arg + off, 0, 0));
                if mask != u32::MAX {
                    self.0.push(ins(AND, mask, 0, 0));
                }
                self.0.push(ins(EQ, (value >> shift) as u32, 0, 0));
            }
        }
        self.0.push(ins(RET, verdict, 0, 0));
        let end = self.0.len();
        for (i, op) in self.0[start..].iter_mut().enumerate() {
            if op.code == EQ {
                op.jf = u8::try_from(end - start - i - 1).expect("bounded rule body");
            }
        }
    }

    fn allow(&mut self, nr: l::c_long, checks: &[Check]) {
        self.rule(nr, checks, l::SECCOMP_RET_ALLOW);
    }

    /// Build before fork; never retry with a weaker profile on installation failure.
    pub(super) fn build(signals: SignalPolicy) -> io::Result<Self> {
        let page = crate::host_page::host_page_size()
            .and_then(|size| u32::try_from(size).ok())
            .ok_or_else(|| io::Error::other("invalid host page size"))?;
        let filter = Self::for_page(signals, page);
        #[cfg(target_arch = "x86_64")]
        if amd_host() {
            return Ok(filter.and(KVM_AMD, |_| {}));
        }
        Ok(filter)
    }

    fn for_page(signals: SignalPolicy, page: u32) -> Self {
        let mut f = Self(
            vec![
                ins(LOAD, 4, 0, 0),
                ins(EQ, AUDIT_ARCH, 1, 0),
                ins(RET, l::SECCOMP_RET_KILL_PROCESS, 0, 0),
            ],
            signals,
        );
        #[cfg(target_arch = "x86_64")]
        f.0.extend([
            ins(LOAD, 0, 0, 0),
            ins(AND, 0x4000_0000, 0, 0), // __X32_SYSCALL_BIT
            ins(EQ, 0, 1, 0),
            ins(RET, l::SECCOMP_RET_KILL_PROCESS, 0, 0),
        ]);

        match signals {
            SignalPolicy::Supervised => {
                for &(nr, _) in Notification::CALLS {
                    f.rule(nr, &[], l::SECCOMP_RET_USER_NOTIF);
                }
            }
            SignalPolicy::PrivatePidNamespace => {
                // The namespace reaper waits for any child, without resource usage.
                f.allow(
                    l::SYS_wait4,
                    &[(0, u32::MAX.into(), u32::MAX.into()), eq(2, 0), eq(3, 0)],
                );
                #[cfg(target_arch = "x86_64")]
                f.allow(l::SYS_stat, &[]);
                f.allow(l::SYS_newfstatat, &[]);
                // Pinned static musl vCPU kick, not the launcher libc's SIGRTMIN.
                f.allow(l::SYS_tkill, &[eq(1, 35)]);
            }
        }
        // libc may fall back to clone, whose thread flags we can actually inspect.
        f.rule(l::SYS_clone3, &[], l::SECCOMP_RET_ERRNO | l::ENOSYS as u32);
        // The 256-entry vsock ring occupies 4096 bytes rounded to a host page.
        f.allow(
            l::SYS_memfd_create,
            &[eq(1, l::MFD_CLOEXEC | l::MFD_ALLOW_SEALING)],
        );
        f.allow(l::SYS_ftruncate, &[eq(1, page.max(4096))]);
        let seals = l::F_SEAL_SEAL | l::F_SEAL_SHRINK | l::F_SEAL_GROW;
        f.allow(
            l::SYS_fcntl,
            &[eq(1, l::F_ADD_SEALS as u32), (2, !(seals as u64), 0)],
        );
        for nr in [
            // Static exec, thread-local runtime and allocation.
            l::SYS_execve,
            l::SYS_exit,
            l::SYS_exit_group,
            l::SYS_brk,
            l::SYS_mremap,
            l::SYS_restart_syscall,
            l::SYS_munmap,
            l::SYS_madvise,
            l::SYS_getrandom,
            l::SYS_set_tid_address,
            l::SYS_set_robust_list,
            l::SYS_getpid,
            l::SYS_gettid,
            l::SYS_sched_yield,
            l::SYS_sigaltstack,
            l::SYS_rt_sigaction,
            l::SYS_rt_sigprocmask,
            l::SYS_rt_sigreturn,
            l::SYS_clock_gettime,
            l::SYS_clock_nanosleep,
            l::SYS_nanosleep,
            // Images/config, poll loop, timers and the passive vsock listener.
            l::SYS_read,
            l::SYS_readv,
            l::SYS_pread64,
            l::SYS_write,
            l::SYS_writev,
            l::SYS_close,
            l::SYS_lseek,
            l::SYS_fstat,
            l::SYS_dup,
            l::SYS_epoll_create1,
            l::SYS_epoll_ctl,
            l::SYS_epoll_pwait,
            l::SYS_eventfd2,
            l::SYS_timerfd_create,
            l::SYS_timerfd_settime,
            l::SYS_bind,
            l::SYS_listen,
            l::SYS_accept4,
            l::SYS_recvfrom,
            l::SYS_shutdown,
        ] {
            f.allow(nr, &[]);
        }
        #[cfg(target_arch = "x86_64")]
        {
            f.allow(l::SYS_arch_prctl, &[eq(0, 0x1002)]); // ARCH_SET_FS
            f.allow(l::SYS_arch_prctl, &[eq(0, 0x1021)]); // ARCH_GET_XCOMP_SUPP
            // ARCH_REQ_XCOMP_GUEST_PERM for Intel AMX's tile data, and no other feature:
            // where the host has AMX, Firecracker asks for it and will not start without.
            f.allow(l::SYS_arch_prctl, &[eq(0, 0x1025), eq(1, 18)]);
            f.allow(l::SYS_epoll_wait, &[]);
            f.allow(l::SYS_poll, &[]);
        }
        f.allow(l::SYS_ppoll, &[]);
        for nr in [l::SYS_mmap, l::SYS_mprotect] {
            f.allow(nr, &[(2, l::PROT_EXEC as u64, 0)]);
        }
        for op in [0, 1, 128, 129, 137] {
            f.allow(l::SYS_futex, &[eq(1, op)]);
        }
        f.allow(l::SYS_sched_getaffinity, &[eq(0, 0)]);
        f.allow(l::SYS_prlimit64, &[eq(0, 0), eq(2, 0)]); // query self only

        // The payload is musl even if the launcher is glibc. musl's O_ACCMODE
        // includes O_SEARCH (= O_PATH); glibc's 64-bit O_LARGEFILE is zero.
        let flags = l::O_WRONLY
            | l::O_RDWR
            | l::O_CLOEXEC
            | l::O_NONBLOCK
            | l::O_NOFOLLOW
            | LARGEFILE
            | l::O_NOCTTY;
        f.allow(l::SYS_openat, &[(2, !(flags as u64), 0)]);
        #[cfg(target_arch = "x86_64")]
        f.allow(l::SYS_open, &[(1, !(flags as u64), 0)]);

        for cmd in [l::F_GETFD, l::F_SETFD, l::F_GETFL, l::F_DUPFD_CLOEXEC] {
            f.allow(l::SYS_fcntl, &[eq(1, cmd as u32)]);
        }
        f.allow(
            l::SYS_fcntl,
            &[eq(1, l::F_SETFL as u32), (2, !(flags as u64), 0)],
        );
        f.allow(
            l::SYS_socket,
            &[
                eq(0, l::AF_UNIX as u32),
                (
                    1,
                    !((l::SOCK_NONBLOCK | l::SOCK_CLOEXEC) as u64),
                    l::SOCK_STREAM as u64,
                ),
                eq(2, 0),
            ],
        );
        // Never dereference msghdr or sockaddr in cBPF: only a connected
        // stream with a NULL destination and zero address length can send.
        f.allow(l::SYS_sendto, &[eq(4, 0), eq(5, 0)]);

        let required = l::CLONE_THREAD | l::CLONE_VM | l::CLONE_SIGHAND;
        let optional = l::CLONE_FS
            | l::CLONE_FILES
            | l::CLONE_SYSVSEM
            | l::CLONE_SETTLS
            | l::CLONE_PARENT_SETTID
            | l::CLONE_CHILD_CLEARTID
            | l::CLONE_CHILD_SETTID
            | l::CLONE_DETACHED;
        f.allow(l::SYS_clone, &[(0, !(optional as u64), required as u64)]);

        f.allow(l::SYS_prctl, &[eq(0, l::PR_SET_NAME as u32)]);
        // Linux UAPI: PR_SET_SPECULATION_CTRL, PR_SPEC_STORE_BYPASS,
        // PR_SPEC_FORCE_DISABLE. Do not admit the inverse operation.
        #[cfg(target_arch = "aarch64")]
        {
            use super::store_bypass::{BYPASS, FORCE_DISABLE, SET};
            f.allow(
                l::SYS_prctl,
                &[
                    eq(0, SET),
                    eq(1, BYPASS),
                    eq(2, FORCE_DISABLE),
                    eq(3, 0),
                    eq(4, 0),
                ],
            );
        }
        f.allow(
            l::SYS_prctl,
            &[eq(0, l::PR_SET_NO_NEW_PRIVS as u32), eq(1, 1)],
        );
        f.allow(
            l::SYS_prctl,
            &[
                eq(0, l::PR_SET_SECCOMP as u32),
                eq(1, l::SECCOMP_MODE_FILTER),
            ],
        );
        f.allow(
            l::SYS_seccomp,
            &[eq(0, l::SECCOMP_SET_MODE_FILTER), eq(1, 0)],
        );
        for &request in KVM_COMMON.iter().chain(KVM_ARCH) {
            // ioctl's command is an unsigned int in the kernel. The caller
            // can pass the same command with the high register bits extended.
            f.allow(l::SYS_ioctl, &[(1, u32::MAX.into(), request.into())]);
        }
        f.allow(l::SYS_ioctl, &[eq(1, l::FIONBIO as u32)]);
        f.0.push(ins(RET, DENY, 0, 0));
        assert!(f.0.len() <= 4096, "classic BPF instruction limit");
        f
    }

    /// Also permit what loading a saved guest needs, as measured with strace on
    /// Firecracker 1.17 and 1.19. The guest gets its app under this filter.
    pub(super) fn and_restore(self) -> Self {
        self.and(KVM_RESTORE, Self::allow_api)
    }

    /// Also permit what saving a guest needs. That guest never gets an app.
    pub(super) fn and_save(self, memory_mib: u32) -> Self {
        self.and(KVM_SAVE, |f| {
            f.allow_api();
            let create = l::O_CREAT | l::O_TRUNC | l::O_WRONLY | l::O_RDWR | l::O_CLOEXEC;
            let flags = !((create | LARGEFILE) as u64);
            f.allow(l::SYS_openat, &[(2, flags, 0)]);
            #[cfg(target_arch = "x86_64")]
            f.allow(l::SYS_open, &[(1, flags, 0)]);
            // This guest's memory file and no other size; 4096 MiB overflows `eq`.
            f.allow(
                l::SYS_ftruncate,
                &[(1, u64::MAX, u64::from(memory_mib) << 20)],
            );
            f.allow(l::SYS_fsync, &[]);
        })
    }

    /// The API server reads its private socket with this. It has no peer but us.
    fn allow_api(&mut self) {
        self.allow(l::SYS_recvmsg, &[]);
    }

    fn and(mut self, ioctls: &[u32], more: impl FnOnce(&mut Self)) -> Self {
        let deny = self.0.pop().expect("a complete filter");
        for &request in ioctls {
            self.allow(l::SYS_ioctl, &[(1, u32::MAX.into(), request.into())]);
        }
        more(&mut self);
        self.0.push(deny);
        assert!(self.0.len() <= 4096, "classic BPF instruction limit");
        self
    }

    /// Serialize native `struct sock_filter[]`, without a count or pointer.
    /// The caller must rewind a seekable FD before handing it to the setup process.
    pub(super) fn write_bpf(&self, mut out: impl Write) -> io::Result<()> {
        if matches!(self.1, SignalPolicy::Supervised) {
            return Err(io::Error::from_raw_os_error(l::EINVAL));
        }
        self.encode(&mut out)
    }

    fn encode(&self, mut out: impl Write) -> io::Result<()> {
        for op in &self.0 {
            out.write_all(&op.code.to_ne_bytes())?;
            out.write_all(&[op.jt, op.jf])?;
            out.write_all(&op.k.to_ne_bytes())?;
        }
        Ok(())
    }

    /// Install the mediated policy and acquire its sole notification listener.
    /// No allocation in the single-threaded pre-exec child.
    /// The supervisor must take custody before exec. Never continue an operation
    /// based on a tracee pointer that could change after inspection.
    #[expect(
        unsafe_code,
        reason = "Linux prctl/seccomp and ownership of the fresh listener FD"
    )]
    pub(super) fn install_with_listener(&self) -> io::Result<OwnedFd> {
        if !matches!(self.1, SignalPolicy::Supervised) {
            return Err(io::Error::from_raw_os_error(l::EINVAL));
        }
        let program = l::sock_fprog {
            len: self.0.len() as u16,
            filter: self.0.as_ptr().cast_mut(),
        };
        // SAFETY: scalar prctl args; seccomp copies the initialized program and
        // its in-bounds immutable instruction array before returning.
        unsafe {
            if l::prctl(l::PR_SET_NO_NEW_PRIVS, 1_u64, 0_u64, 0_u64, 0_u64) < 0 {
                return Err(io::Error::last_os_error());
            }
            let ret = l::syscall(
                l::SYS_seccomp,
                l::SECCOMP_SET_MODE_FILTER,
                l::SECCOMP_FILTER_FLAG_NEW_LISTENER,
                &program,
            );
            if ret < 0 {
                Err(io::Error::last_os_error())
            } else {
                // NEW_LISTENER returns one fresh owned FD.
                Ok(OwnedFd::from_raw_fd(ret as i32))
            }
        }
    }
}

/// Firecracker decides by the same vendor name.
#[cfg(target_arch = "x86_64")]
fn amd_host() -> bool {
    let id = std::arch::x86_64::__cpuid(0);
    [id.ebx, id.edx, id.ecx] == [*b"Auth", *b"enti", *b"cAMD"].map(u32::from_le_bytes)
}

// linux/kvm.h UAPI request values, including direction and struct size.
// Do not permit the entire ioctl namespace (or even the whole KVM family).
const KVM_COMMON: &[u32] = &[
    0xae00,     // GET_API_VERSION
    0xae01,     // CREATE_VM
    0xae03,     // CHECK_EXTENSION
    0xae04,     // GET_VCPU_MMAP_SIZE
    0xae41,     // CREATE_VCPU
    0x4020ae46, // SET_USER_MEMORY_REGION
    0x4008ae6a, // SET_GSI_ROUTING
    0x4020ae76, // IRQFD
    0x4040ae79, // IOEVENTFD
    0xae80,     // RUN
    0x4068aea3, // ENABLE_CAP
    0x4004ae99, // SET_MP_STATE
];
#[cfg(target_arch = "x86_64")]
const KVM_ARCH: &[u32] = &[
    0xc004ae02, // GET_MSR_INDEX_LIST
    0xc008ae05, // GET_SUPPORTED_CPUID
    0xae60,     // CREATE_IRQCHIP
    0x4040ae77, // CREATE_PIT2
    0xae47,     // SET_TSS_ADDR
    0x4008ae48, // SET_IDENTITY_MAP_ADDR
    0x8090ae81, // GET_REGS
    0x4090ae82, // SET_REGS
    0x8138ae83, // GET_SREGS
    0x4138ae84, // SET_SREGS
    0x41a0ae8d, // SET_FPU
    0x8400ae8e, // GET_LAPIC
    0x4400ae8f, // SET_LAPIC
    0x4008ae90, // SET_CPUID2
    0xc008ae88, // GET_MSRS
    0x4008ae89, // SET_MSRS
    0xaea3,     // GET_TSC_KHZ
];
#[cfg(target_arch = "aarch64")]
const KVM_ARCH: &[u32] = &[
    0x8020aeaf, // ARM_PREFERRED_TARGET
    0x4020aeae, // ARM_VCPU_INIT
    0xc00caee0, // CREATE_DEVICE (VGIC)
    0x4018aee1, // SET_DEVICE_ATTR
    0x4018aee2, // GET_DEVICE_ATTR
    0x4018aee3, // HAS_DEVICE_ATTR
    0x4010aeab, // GET_ONE_REG
    0x4010aeac, // SET_ONE_REG
    0xc008aeb0, // GET_REG_LIST
    0x4004aec2, // ARM_VCPU_FINALIZE
];

#[cfg(target_arch = "x86_64")]
const KVM_RESTORE: &[u32] = &[
    0x4010aeac, // SET_ONE_REG (shadow stack pointer)
    0x4018aee1, // SET_DEVICE_ATTR (TSC offset)
    0x4018aee2, // GET_DEVICE_ATTR
    0x4018aee3, // HAS_DEVICE_ATTR
    0x4030ae7b, // SET_CLOCK
    0x4040aea0, // SET_VCPU_EVENTS
    0x4070aea0, // SET_PIT2
    0x4080aea2, // SET_DEBUGREGS
    0x4188aea7, // SET_XCRS
    0x5000aea5, // SET_XSAVE
    0x8208ae63, // SET_IRQCHIP
    0xaead,     // KVMCLOCK_CTRL
];
#[cfg(target_arch = "x86_64")]
const KVM_SAVE: &[u32] = &[
    0x4010ae42, // GET_DIRTY_LOG
    0x4010aeab, // GET_ONE_REG
    0x4018aee3, // HAS_DEVICE_ATTR
    0x8004ae98, // GET_MP_STATE
    0x8030ae7c, // GET_CLOCK
    0x8040ae9f, // GET_VCPU_EVENTS
    0x8070ae9f, // GET_PIT2
    0x8080aea1, // GET_DEBUGREGS
    0x8188aea6, // GET_XCRS
    0x9000aecf, // GET_XSAVE2
    0xc008ae91, // GET_CPUID2
    0xc208ae62, // GET_IRQCHIP
    0xaead,     // KVMCLOCK_CTRL
];
#[cfg(target_arch = "aarch64")]
const KVM_RESTORE: &[u32] = &[];
#[cfg(target_arch = "aarch64")]
const KVM_SAVE: &[u32] = &[
    0x8004ae98, // GET_MP_STATE
];

/// Firecracker hides AMD's performance counters from its guest with this, and will
/// not start without it. It reaches only a VM that the caller already holds, and
/// Firecracker's own filters refuse it once the guest runs.
#[cfg(target_arch = "x86_64")]
const KVM_AMD: &[u32] = &[
    0x4188aec6, // X86_SET_MSR_FILTER
];

#[cfg(test)]
mod tests {
    use super::AUDIT_ARCH as ARCH;
    use super::*;

    // Interpret the *serialized* program on synthetic seccomp_data; no target
    // syscall is executed, and a bad opcode, offset or branch fails the test.
    fn eval(policy: SignalPolicy, arch: u32, nr: l::c_long, args: [u64; 6]) -> u32 {
        eval_page(policy, 4096, arch, nr, args)
    }

    fn eval_page(policy: SignalPolicy, page: u32, arch: u32, nr: l::c_long, args: [u64; 6]) -> u32 {
        run(&Filter::for_page(policy, page), arch, nr, args)
    }

    fn run(filter: &Filter, arch: u32, nr: l::c_long, args: [u64; 6]) -> u32 {
        let mut bytes = Vec::new();
        filter.encode(&mut bytes).unwrap();
        let mut data = [0_u8; 64];
        data[0..4].copy_from_slice(&(nr as u32).to_le_bytes());
        data[4..8].copy_from_slice(&arch.to_le_bytes());
        for (slot, arg) in data[16..].as_chunks_mut::<8>().0.iter_mut().zip(args) {
            *slot = arg.to_le_bytes();
        }
        let (mut pc, mut a) = (0, 0);
        loop {
            let i = &bytes[pc..pc + 8];
            pc += 8;
            let k = u32::from_le_bytes(i[4..8].try_into().unwrap());
            match u16::from_le_bytes([i[0], i[1]]) {
                0x20 => a = u32::from_le_bytes(data[k as usize..][..4].try_into().unwrap()),
                0x15 => pc += 8 * usize::from(if a == k { i[2] } else { i[3] }),
                0x54 => a &= k,
                0x06 => return k,
                other => panic!("unexpected cBPF opcode {other:#x}"),
            }
        }
    }

    #[test]
    fn saving_and_restoring_each_add_only_what_they_need() {
        let cold = Filter::for_page(SignalPolicy::PrivatePidNamespace, 4096);
        let restore = Filter::for_page(SignalPolicy::PrivatePidNamespace, 4096).and_restore();
        let save = Filter::for_page(SignalPolicy::PrivatePidNamespace, 4096).and_save(128);
        // Every added rule follows the unchanged cold-boot ones.
        let common = cold.0.len() - 1;
        for filter in [&restore, &save] {
            assert!((cold.0[..common].iter().zip(&filter.0)).all(|(a, b)| (
                a.code, a.jt, a.jf, a.k
            ) == (
                b.code, b.jt, b.jf, b.k
            )));
        }
        let create = (l::O_CREAT | l::O_TRUNC | l::O_RDWR | l::O_CLOEXEC) as u64;
        let ioctl = |request: &u32| (l::SYS_ioctl, [3, u64::from(*request), 0, 0, 0, 0]);
        let files = [
            (l::SYS_openat, [0, 0, create, 0, 0, 0]),
            (l::SYS_ftruncate, [3, 128 << 20, 0, 0, 0, 0]),
            (l::SYS_fsync, [3, 0, 0, 0, 0, 0]),
        ];
        let allowed =
            |filter: &Filter, (nr, args)| run(filter, ARCH, nr, args) == l::SECCOMP_RET_ALLOW;
        for call in files.into_iter().chain(KVM_SAVE.iter().map(ioctl)) {
            assert!(allowed(&save, call), "{call:x?}");
            assert!(!allowed(&cold, call), "{call:x?}");
        }
        // Past 32 bits, and still only this guest's size.
        let larger = Filter::for_page(SignalPolicy::PrivatePidNamespace, 4096).and_save(4096);
        let resize = |mib: u64| (l::SYS_ftruncate, [3, mib << 20, 0, 0, 0, 0]);
        assert!(allowed(&larger, resize(4096)));
        assert!(!allowed(&larger, resize(128)) && !allowed(&save, resize(4096)));
        for call in KVM_RESTORE.iter().map(ioctl) {
            assert!(allowed(&restore, call), "{call:x?}");
            assert!(!allowed(&cold, call), "{call:x?}");
        }
        for call in files {
            assert!(!allowed(&restore, call), "{call:x?}");
        }
        for nr in [
            l::SYS_connect,
            l::SYS_sendmsg,
            l::SYS_unlinkat,
            l::SYS_socketpair,
        ] {
            assert!(!allowed(&restore, (nr, [0; 6])) && !allowed(&save, (nr, [0; 6])));
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn only_an_amd_host_may_hide_its_performance_counters() -> io::Result<()> {
        let vendor = std::fs::read_to_string("/proc/cpuinfo")?;
        let amd = vendor
            .lines()
            .any(|line| line == "vendor_id\t: AuthenticAMD");
        assert_eq!(amd_host(), amd);
        for policy in [SignalPolicy::PrivatePidNamespace, SignalPolicy::Supervised] {
            let allowed = |filter: &Filter, nr, request| {
                run(filter, ARCH, nr, [3, request, 0, 0, 0, 0]) == l::SECCOMP_RET_ALLOW
            };
            let call = 0x4188aec6;
            let plain = Filter::for_page(policy, 4096);
            assert!(!allowed(&plain, l::SYS_ioctl, call));
            assert_eq!(allowed(&Filter::build(policy)?, l::SYS_ioctl, call), amd);
            let more = plain.and(KVM_AMD, |_| {});
            assert!(allowed(&more, l::SYS_ioctl, call));
            // Nothing else comes with it.
            assert!(!allowed(&more, l::SYS_ioctl, call + 1));
            assert!(!allowed(&more, l::SYS_recvmsg, call));
        }
        Ok(())
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn only_amx_tile_data_may_be_requested_for_a_guest() {
        for policy in [SignalPolicy::PrivatePidNamespace, SignalPolicy::Supervised] {
            let request =
                |code, feature| eval(policy, ARCH, l::SYS_arch_prctl, [code, feature, 0, 0, 0, 0]);
            assert_eq!(request(0x1025, 18), l::SECCOMP_RET_ALLOW);
            // Another feature, one past 32 bits, and the same for Firecracker itself.
            for (code, feature) in [
                (0x1025, 17),
                (0x1025, 19),
                (0x1025, 1 << 32 | 18),
                (0x1023, 18),
            ] {
                assert_eq!(request(code, feature), DENY, "{code:#x} {feature}");
            }
        }
    }

    #[test]
    fn arch_gate_and_default_deny() {
        let policy = SignalPolicy::PrivatePidNamespace;
        assert_eq!(
            eval(policy, ARCH ^ 1, l::SYS_read, [0; 6]),
            l::SECCOMP_RET_KILL_PROCESS
        );
        #[cfg(target_arch = "x86_64")]
        assert_eq!(
            eval(policy, ARCH, l::SYS_read | 0x4000_0000, [0; 6]),
            l::SECCOMP_RET_KILL_PROCESS
        );
        assert_eq!(
            eval(policy, ARCH, l::SYS_read, [0; 6]),
            l::SECCOMP_RET_ALLOW
        );
        for nr in [
            9999,
            l::SYS_connect,
            l::SYS_socketpair,
            l::SYS_io_uring_setup,
            l::SYS_io_uring_register,
            l::SYS_io_uring_enter,
            l::SYS_sendmsg,
            l::SYS_sendmmsg,
            l::SYS_recvmsg,
            l::SYS_unshare,
            l::SYS_setns,
            l::SYS_ptrace,
            l::SYS_mount,
            l::SYS_pidfd_open,
            l::SYS_pidfd_getfd,
            l::SYS_pidfd_send_signal,
            l::SYS_statx,
            l::SYS_readlinkat,
            l::SYS_openat2,
            l::SYS_kill,
            l::SYS_rt_sigqueueinfo,
            l::SYS_rt_tgsigqueueinfo,
        ] {
            assert_eq!(eval(policy, ARCH, nr, [0; 6]), DENY, "syscall {nr}");
        }
    }

    #[test]
    fn argument_width_and_positive_masks() {
        let check = |nr, args, ok| {
            assert_eq!(
                eval(SignalPolicy::PrivatePidNamespace, ARCH, nr, args),
                if ok { l::SECCOMP_RET_ALLOW } else { DENY },
                "{nr} {args:?}"
            );
        };
        let stream = (l::SOCK_STREAM | l::SOCK_CLOEXEC | l::SOCK_NONBLOCK) as u64;
        check(l::SYS_socket, [1, stream, 0, 0, 0, 0], true);
        for (af, kind, proto) in [(2, stream, 0), (1, 2, 0), (1, stream, 1)] {
            check(l::SYS_socket, [af, kind, proto, 0, 0, 0], false);
        }
        check(l::SYS_sendto, [0; 6], true);
        for (addr, len) in [(1, 0), (1 << 32, 0), (0, 1)] {
            check(l::SYS_sendto, [0, 0, 1, 0, addr, len], false);
        }
        check(l::SYS_openat, [0, 0, l::O_RDWR as u64, 0, 0, 0], true);
        check(l::SYS_openat, [0, 0, l::O_PATH as u64, 0, 0, 0], false);
        let flags = (l::CLONE_VM | l::CLONE_THREAD | l::CLONE_SIGHAND | l::CLONE_SETTLS) as u64;
        check(l::SYS_clone, [flags, 0, 0, 0, 0, 0], true);
        for bad in [
            0,
            flags | 17,
            flags | l::CLONE_NEWUSER as u64,
            flags | (1 << 32),
        ] {
            check(l::SYS_clone, [bad, 0, 0, 0, 0, 0], false);
        }
        check(l::SYS_ioctl, [0, 0xae80, 0, 0, 0, 0], true);
        check(l::SYS_ioctl, [0, 0, 0, 0, 0, 0], false);
        check(l::SYS_fcntl, [0, l::F_SETOWN as u64, 0, 0, 0, 0], false);
        check(l::SYS_seccomp, [1, 0, 0, 0, 0, 0], true);
        check(l::SYS_seccomp, [1, 8, 0, 0, 0, 0], false);
    }

    #[test]
    fn ring_setup_and_reaping_have_bounded_arguments() {
        for policy in [SignalPolicy::PrivatePidNamespace, SignalPolicy::Supervised] {
            let allowed = |nr, args| eval(policy, ARCH, nr, args) == l::SECCOMP_RET_ALLOW;
            for flags in [0, 1, 2, 3, 7, (1_u64 << 32) | 3] {
                assert_eq!(
                    allowed(l::SYS_memfd_create, [0, flags, 0, 0, 0, 0]),
                    flags == 3
                );
            }
            for page in [4096, 16384, 65536] {
                for size in [0, 4095, 4096, 4097, 16384, 65536, (1_u64 << 32) | 4096] {
                    assert_eq!(
                        eval_page(policy, page, ARCH, l::SYS_ftruncate, [4, size, 0, 0, 0, 0])
                            == l::SECCOMP_RET_ALLOW,
                        size == u64::from(page)
                    );
                }
            }
            for seal in [1, 6, 7, 8, 15, 1_u64 << 32] {
                assert_eq!(
                    allowed(l::SYS_fcntl, [4, l::F_ADD_SEALS as u64, seal, 0, 0, 0]),
                    seal <= 7
                );
            }
            for pid in [0, 1, u64::from(u32::MAX), u64::MAX] {
                let args = [pid, 0x1000, 0, 0, 0, 0];
                assert_eq!(
                    allowed(l::SYS_wait4, args),
                    matches!(policy, SignalPolicy::PrivatePidNamespace) && pid as u32 == u32::MAX
                );
                assert!(!allowed(l::SYS_wait4, [pid, 0x1000, 1, 0, 0, 0]));
                assert!(!allowed(l::SYS_wait4, [pid, 0x1000, 0, 1, 0, 0]));
            }
            let request = *KVM_ARCH
                .iter()
                .chain(KVM_COMMON)
                .find(|&&n| n & (1 << 31) != 0)
                .unwrap();
            for cmd in [u64::from(request), request as i32 as i64 as u64] {
                assert!(allowed(l::SYS_ioctl, [3, cmd, 0, 0, 0, 0]));
                assert!(!allowed(l::SYS_ioctl, [3, cmd ^ (1 << 8), 0, 0, 0, 0]));
            }
            #[cfg(target_arch = "aarch64")]
            for (control, unused, ok) in [(8, 0, true), (2, 0, false), (8, 1, false)] {
                assert_eq!(allowed(l::SYS_prctl, [53, 0, control, unused, 0, 0]), ok);
            }
        }
    }

    #[test]
    fn signals_require_explicit_boundary() {
        let policy = SignalPolicy::PrivatePidNamespace;
        for signal in [0, 6, 9, 34, 36] {
            assert_eq!(
                eval(policy, ARCH, l::SYS_tkill, [77, signal, 0, 0, 0, 0]),
                DENY
            );
        }
        assert_eq!(
            eval(policy, ARCH, l::SYS_tgkill, [77, 78, 35, 0, 0, 0]),
            DENY
        );
        let kick = [77, 35, 0, 0, 0, 0];
        assert_eq!(eval(policy, ARCH, l::SYS_tkill, kick), l::SECCOMP_RET_ALLOW);
        assert_eq!(
            eval(SignalPolicy::Supervised, ARCH, l::SYS_tkill, kick),
            l::SECCOMP_RET_USER_NOTIF
        );
    }

    #[test]
    fn clone_fallback_resource_limits_and_namespace_stat() {
        for policy in [SignalPolicy::PrivatePidNamespace, SignalPolicy::Supervised] {
            assert_eq!(
                eval(policy, ARCH, l::SYS_clone3, [0; 6]),
                l::SECCOMP_RET_ERRNO | l::ENOSYS as u32
            );
            assert_eq!(
                eval(policy, ARCH, l::SYS_prlimit64, [0, 7, 0, 1, 0, 0]),
                l::SECCOMP_RET_ALLOW
            );
            for args in [[1, 7, 0, 1, 0, 0], [0, 7, 1 << 32, 1, 0, 0]] {
                assert_eq!(eval(policy, ARCH, l::SYS_prlimit64, args), DENY);
            }
            let stat = match policy {
                SignalPolicy::PrivatePidNamespace => l::SECCOMP_RET_ALLOW,
                SignalPolicy::Supervised => l::SECCOMP_RET_USER_NOTIF,
            };
            assert_eq!(eval(policy, ARCH, l::SYS_newfstatat, [0; 6]), stat);
            #[cfg(target_arch = "x86_64")]
            assert_eq!(eval(policy, ARCH, l::SYS_stat, [0; 6]), stat);
        }
    }

    #[test]
    fn supervisor_routes_before_static_rules_and_never_notifies_connect() {
        let policy = SignalPolicy::Supervised;
        for &(nr, group) in Notification::CALLS {
            assert_eq!(Notification::classify(nr), Some(group));
            assert_eq!(eval(policy, ARCH, nr, [0; 6]), l::SECCOMP_RET_USER_NOTIF);
        }
        for nr in [
            l::SYS_connect,
            l::SYS_sendmsg,
            l::SYS_sendmmsg,
            l::SYS_io_uring_setup,
            l::SYS_io_uring_enter,
            l::SYS_io_uring_register,
            l::SYS_pidfd_send_signal,
            l::SYS_rt_sigqueueinfo,
            l::SYS_rt_tgsigqueueinfo,
        ] {
            assert_eq!(Notification::classify(nr), None);
            assert_eq!(eval(policy, ARCH, nr, [0; 6]), DENY, "syscall {nr}");
        }
        assert_eq!(eval(policy, ARCH, l::SYS_sendto, [0, 0, 1, 0, 1, 1]), DENY);
        for family in [l::AF_INET, l::AF_INET6] {
            let args = [family as u64, l::SOCK_STREAM as u64, 0, 0, 0, 0];
            assert_eq!(eval(policy, ARCH, l::SYS_socket, args), DENY);
        }
        assert!(
            Filter::build(policy)
                .unwrap()
                .write_bpf(Vec::new())
                .is_err()
        );
    }
}
