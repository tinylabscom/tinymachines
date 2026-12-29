//! Keeps guest memory out of host crash dumps.
//!
//! A limit of zero is not enough: Linux ignores it when `core_pattern` pipes
//! dumps to a program. A limit of exactly one byte stops both kinds, because
//! the kernel reserves it to refuse a pipe and it is too small for a file.
//! Dumps sent to a socket ignore every limit, so those hosts are refused.

use std::{fs, io};

use crate::ProbeError;

const PATTERN: &str = "/proc/sys/kernel/core_pattern";

/// The limit to set in the VMM's process before exec.
pub(super) fn limit() -> Result<libc::rlimit, ProbeError> {
    let pattern = fs::read(PATTERN)
        .map_err(|_| ProbeError::new("could not read the host crash dump policy"))?;
    let hard = hard_limit()
        .map_err(|_| ProbeError::new("could not read the host crash dump size limit"))?;
    let bytes = choose(&pattern, hard)?;
    Ok(libc::rlimit {
        rlim_cur: bytes,
        rlim_max: bytes,
    })
}

fn choose(pattern: &[u8], hard: libc::rlim_t) -> Result<libc::rlim_t, ProbeError> {
    match (pattern.first(), hard) {
        (Some(b'@'), _) => Err(ProbeError::new(
            "this host sends crash dumps to a socket, which could expose guest memory",
        )),
        // An ordinary user cannot raise a hard limit of zero to one.
        (Some(b'|'), 0) => Err(ProbeError::new(
            "crash dumps could expose guest memory: raise the hard core size limit to at least 1",
        )),
        (_, hard) => Ok(hard.min(1)),
    }
}

#[expect(unsafe_code, reason = "reading a resource limit is a libc call")]
fn hard_limit() -> io::Result<libc::rlim_t> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: the pointer is to a live, writable rlimit for the whole call.
    if unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut limit) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(limit.rlim_max)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_and_pipes_are_limited_to_one_byte() {
        for pattern in [
            &b"core\n"[..],
            b"/var/cores/%p",
            b"|/usr/bin/handler %p",
            b"",
        ] {
            for hard in [1, 4096, libc::RLIM_INFINITY] {
                assert_eq!(choose(pattern, hard).unwrap(), 1);
            }
        }
    }

    #[test]
    fn a_zero_hard_limit_is_kept_only_when_it_is_effective() {
        assert_eq!(choose(b"core\n", 0).unwrap(), 0);
        let error = choose(b"|/usr/bin/handler %p", 0).unwrap_err();
        assert!(error.to_string().contains("raise the hard core size limit"));
    }

    #[test]
    fn dump_sockets_are_refused_at_any_limit() {
        for hard in [0, 1, libc::RLIM_INFINITY] {
            let error = choose(b"@/run/dump.socket", hard).unwrap_err();
            assert!(error.to_string().contains("to a socket"));
        }
    }
}
