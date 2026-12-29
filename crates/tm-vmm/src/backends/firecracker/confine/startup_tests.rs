//! Dedicated readiness-only owners for tools/firecracker/startup-kill.py.
use super::*;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU8, Ordering};

static STOP: AtomicBool = AtomicBool::new(false);
static CHILD_STOP: AtomicU8 = AtomicU8::new(0);
static LOST_MARKER: AtomicI32 = AtomicI32::new(-1);

#[derive(Clone, Copy)]
pub(in super::super) enum ArmPoint {
    Before = 1,
    After,
    LostParent,
}

/// Read only fork-inherited test state. No allocation or locks in the child.
pub(in super::super) fn child_checkpoint(point: ArmPoint) {
    let request = CHILD_STOP.load(Ordering::Relaxed);
    if request == ArmPoint::Before as u8 && matches!(point, ArmPoint::LostParent) {
        // SAFETY: the test retains this writable file through the fork and the
        // marker is one static byte. A missing write fails the outside witness.
        #[expect(
            unsafe_code,
            reason = "record that the real parent check refused in the child"
        )]
        unsafe {
            libc::write(LOST_MARKER.load(Ordering::Relaxed), b"!".as_ptr().cast(), 1);
        }
    } else if request == point as u8 {
        // SAFETY: only stop this disposable child; the private subreaper resumes it.
        #[expect(unsafe_code, reason = "test-only child checkpoint")]
        unsafe {
            libc::kill(libc::getpid(), libc::SIGSTOP);
        }
    }
}

pub(super) fn checkpoint() {
    if STOP.load(Ordering::Relaxed) {
        // SAFETY: stop this process, not its child. Only the harness resumes/reaps it.
        #[expect(unsafe_code, reason = "test-only process checkpoint")]
        unsafe {
            libc::raise(libc::SIGSTOP);
        }
    }
}

// Exercise the real provider (including its KVM access check), not VM host
// admission. Neither test accepts a VMM, kernel, initramfs or application.
#[test]
#[ignore = "dedicated ordinary-user Linux qualification"]
fn builtin() {
    let _marker = if std::env::var("TM_TEST_CHILD_ARM_POINT").as_deref() == Ok("before-arm") {
        let file = std::fs::File::create_new(std::env::temp_dir().join("lost-parent")).unwrap();
        LOST_MARKER.store(file.as_raw_fd(), Ordering::Relaxed);
        Some(file)
    } else {
        None
    };
    CHILD_STOP.store(
        match std::env::var("TM_TEST_CHILD_ARM_POINT").as_deref() {
            Ok("before-arm") => ArmPoint::Before as u8,
            Ok("after-arm") => ArmPoint::After as u8,
            Err(std::env::VarError::NotPresent) => 0,
            _ => panic!("unknown child checkpoint"),
        },
        Ordering::Relaxed,
    );
    STOP.store(
        std::env::var_os("TM_TEST_STOP_READINESS").is_some(),
        Ordering::Relaxed,
    );
    super::builtin::preflight(&std::env::temp_dir()).expect("builtin readiness");
}

#[test]
#[ignore = "dedicated ordinary-user Linux qualification"]
fn namespaces() {
    STOP.store(
        std::env::var_os("TM_TEST_STOP_READINESS").is_some(),
        Ordering::Relaxed,
    );
    let program = super::namespace_tests::setup_program();
    preflight(&std::env::temp_dir(), &program).expect("namespace readiness");
}
