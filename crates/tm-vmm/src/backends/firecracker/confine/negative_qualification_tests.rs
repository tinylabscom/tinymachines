//! Ignored native checks. No launch overrides exist outside the unit-test binary.
use super::super::{Firecracker, FirecrackerSandbox};
use super::*;
use crate::{BootImage, BootInputs, BootProtocol, ImageHash, RunningVm, Stop, Stopped, VmBackend};
use aws_lc_rs::digest::{SHA384, digest};
use std::cell::{Cell, RefCell};
use std::error::Error;

struct Sha384;

impl ImageHash for Sha384 {
    fn hash(bytes: &[u8]) -> [u8; 48] {
        digest(&SHA384, bytes).as_ref().try_into().expect("SHA384")
    }
}

fn pin(variable: &str) -> Result<[u8; 48], Box<dyn Error>> {
    let value = std::env::var(variable).map_err(|_| format!("set {variable}"))?;
    if value.len() != 96 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("invalid SHA384 pin in {variable}").into());
    }
    let mut bytes = [0; 48];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = u8::from_str_radix(&value[2 * i..2 * i + 2], 16)?;
    }
    Ok(bytes)
}

thread_local! {
    pub(super) static ACTIVE: Cell<bool> = const { Cell::new(false) };
    pub(in super::super) static EXCHANGED: Cell<bool> = const { Cell::new(false) };
    static OBSERVATION: RefCell<Option<io::Result<()>>> = const { RefCell::new(None) };
}

// The data socket is still held here: a guest that resets on EOF cannot
// disappear between rejection and the diagnostic scan.
pub(in super::super) fn observe_rejection(process: &Process) {
    if ACTIVE.get() {
        OBSERVATION.replace(Some(observe(process)));
    }
}

fn observe(process: &Process) -> io::Result<()> {
    let p = process.payload.as_ref().expect("production pinned payload");
    p.verify_identity()?;
    let mut leader = false;
    let mut vcpu = false;
    let mut outer_only = true;
    for task in fs::read_dir(format!("/proc/{}/task", p.pid))? {
        let task = task?;
        let status = thread_filters::read_bounded(&task.path().join("status"))?;
        let field = |key| {
            status
                .lines()
                .find_map(|l| l.strip_prefix(key))
                .map(str::trim)
                .ok_or_else(|| io::Error::other("missing task field"))
        };
        let name = field("Name:")?;
        let count = thread_filters::baseline(&status)?;
        let nnp = field("NoNewPrivs:")?;
        let mode = field("Seccomp:")?;
        let tid = field("Pid:")?;
        eprintln!(
            "pid={} tid={tid} name={name:?} nnp={nnp} seccomp={mode} filters={count} inherited={}",
            p.pid, p.baseline.filters
        );
        leader |= name == "firecracker" && tid == p.pid.to_string();
        vcpu |= name == "fc_vcpu 0" && tid != p.pid.to_string();
        outer_only &= Some(count) == p.baseline.filters.checked_add(1) && nnp == "1" && mode == "2";
    }
    p.verify_identity()?;
    if leader && vcpu && outer_only {
        Ok(())
    } else {
        Err(io::Error::other("expected outer-only leader and vCPU"))
    }
}

#[expect(
    unsafe_code,
    reason = "check effective uid and poll the retained payload pidfd"
)]
#[expect(
    clippy::disallowed_methods,
    reason = "operator supplies trusted fixture pins"
)]
fn qualify(mode: FirecrackerSandbox) -> Result<(), Box<dyn Error>> {
    // SAFETY: geteuid takes no arguments and has no preconditions.
    if unsafe { libc::geteuid() } == 0 {
        return Err("run as an ordinary user".into());
    }
    let program = fs::read(std::env::var_os("TM_FIRECRACKER").ok_or("set TM_FIRECRACKER")?)?;
    let vmm_pin = pin("TM_FIRECRACKER_SHA384")?;
    assert_eq!(
        Sha384::hash(&program),
        vmm_pin,
        "VMM differs from trusted qualification pin"
    );
    let dir = std::path::PathBuf::from(
        std::env::var_os("TM_FIRECRACKER_GUEST_DIR").ok_or("set TM_FIRECRACKER_GUEST_DIR")?,
    );
    let kernel =
        BootImage::check::<Sha384>(fs::read(dir.join("kernel"))?, &pin("TM_KERNEL_SHA384")?)?;
    let initramfs = BootImage::check::<Sha384>(
        fs::read(dir.join("initramfs.cpio"))?,
        &pin("TM_INITRAMFS_SHA384")?,
    )?;
    let app = fs::read(dir.join("fixture-app"))?;
    let root = StateDir::create(&std::env::temp_dir())?;
    let backend = Firecracker::new(program, root.path.clone())
        .with_sandbox(mode)
        .with_setup_program(super::namespace_tests::setup_program());
    let app_digest = Sha384::hash(&app);
    let prepared = backend.preflight(BootInputs {
        protocol: BootProtocol::Mailbox,
        kernel: &kernel,
        initramfs: &initramfs,
        application: &app,
        application_digest: &app_digest,
        software_disks: [None; 4],
        memory_mib: 128,
    })?;
    ACTIVE.set(true);
    let mut vm = backend.start(prepared)?;
    let fd = vm
        .process
        .payload
        .as_ref()
        .expect("pinned VMM")
        .fd
        .try_clone()?;
    assert_eq!(
        vm.process.namespace_init.is_some(),
        mode != FirecrackerSandbox::Builtin
    );
    assert_eq!(
        vm.process.supervisor.is_some(),
        mode == FirecrackerSandbox::Builtin
    );
    let ready = vm.wait_ready();
    ACTIVE.set(false);
    let stopped = vm.stop(Stop::Abort)?;
    assert_eq!(stopped, Stopped::HostDestroyed);
    let mut poll = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: poll points to one initialized record with a live pidfd.
    assert_eq!(unsafe { libc::poll(&mut poll, 1, 0) }, 1);
    assert_ne!(poll.revents & libc::POLLIN, 0, "payload has not exited");
    assert_eq!(fs::read_dir(&root.path)?.count(), 0);
    let rejection = ready
        .expect_err("outer filter alone must not admit app")
        .to_string();
    assert_eq!(
        rejection,
        format!(
            "VMM thread filters not verified: {}",
            io::Error::from(io::ErrorKind::TimedOut)
        )
    );
    OBSERVATION
        .take()
        .ok_or("did not observe gate rejection")??;
    assert!(!EXCHANGED.get(), "entered the application byte stream");
    eprintln!(
        "{mode:?} vmm_sha384={vmm_pin:02x?} rejection={rejection} exchange=false stop={stopped:?} payload_exited=true"
    );
    Ok(())
}

#[test]
#[ignore = "ordinary-user native namespaces/KVM qualification"]
fn namespaces() -> Result<(), Box<dyn Error>> {
    qualify(FirecrackerSandbox::Namespaces)
}

#[test]
#[ignore = "ordinary-user native builtin/KVM qualification"]
fn builtin() -> Result<(), Box<dyn Error>> {
    qualify(FirecrackerSandbox::Builtin)
}
