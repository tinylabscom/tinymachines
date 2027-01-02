//! Check host support without altering the calling thread's speculation controls.
use crate::ProbeError;
use std::{io, thread};

// Linux UAPI. Also used by the syscall filter to admit only FORCE_DISABLE.
pub(super) const SET: u32 = 53;
pub(super) const BYPASS: u32 = 0;
pub(super) const FORCE_DISABLE: u32 = 8;
const GET: u32 = 52;
const CONTROLLABLE: i32 = 1;

#[expect(
    unsafe_code,
    reason = "speculation control is a per-thread prctl interface"
)]
fn control(operation: u32, value: u32) -> io::Result<i32> {
    // SAFETY: all arguments to these two prctl operations are scalars.
    let result = unsafe {
        libc::prctl(
            operation as i32,
            BYPASS as libc::c_ulong,
            value as libc::c_ulong,
            0_usize,
            0_usize,
        )
    };
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(result)
    }
}

pub(in super::super) fn check_host() -> Result<(), ProbeError> {
    let check = || -> io::Result<bool> {
        let before = control(GET, 0)?;
        // Unaffected, already force-disabled, or disabled globally.
        if matches!(before, 0 | 4) || before == (CONTROLLABLE | FORCE_DISABLE as i32) {
            return Ok(true);
        }
        control(SET, FORCE_DISABLE)?;
        Ok(control(GET, 0)? == (CONTROLLABLE | FORCE_DISABLE as i32))
    };
    let checked = thread::Builder::new()
        .spawn(check)
        .map_err(|_| ProbeError::new("could not start CPU mitigation check"))?
        .join()
        .map_err(|_| ProbeError::new("CPU mitigation check interrupted"))?;
    match checked {
        Ok(true) => Ok(()),
        _ => Err(ProbeError::new(
            "host cannot enforce speculative store bypass protection; no setting turns this \
             check off; see the operator guide",
        )),
    }
}
