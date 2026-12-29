//! UAPI: torvalds/linux@19ccdec18fd37b0d8444f1eccf231f2e344450a2,
//! include/uapi/linux/landlock.h and Documentation/userspace-api/landlock.rst.

use std::io;

pub(super) const EXECUTE: u64 = 1;
pub(super) const WRITE_FILE: u64 = 1 << 1;
pub(super) const READ_FILE: u64 = 1 << 2;
pub(super) const REMOVE_FILE: u64 = 1 << 5;
pub(super) const MAKE_SOCK: u64 = 1 << 9;
const REFER: u64 = 1 << 13;
const TRUNCATE: u64 = 1 << 14;
pub(super) const IOCTL_DEV: u64 = 1 << 15;
pub(super) const RESOLVE_UNIX: u64 = 1 << 16;
const BIND_TCP: u64 = 1;
const CONNECT_TCP: u64 = 1 << 1;
const BIND_UDP: u64 = 1 << 2;
const CONNECT_SEND_UDP: u64 = 1 << 3;
const ABSTRACT_UNIX_SOCKET: u64 = 1;
const SIGNAL: u64 = 1 << 1;
const NAMESPACE_USE: u64 = 1;
const CAPABILITY_USE: u64 = 1 << 1;

#[repr(C)]
pub(super) struct RulesetAttr {
    pub(super) fs: u64,
    net: u64,
    scoped: u64,
    quiet: [u64; 3],
    permissions: u64,
}

impl RulesetAttr {
    pub(super) fn for_abi(abi: i64) -> io::Result<Self> {
        if !(2..=12).contains(&abi) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("unreviewed or insufficient Landlock ABI {abi}"),
            ));
        }
        // ABI 1 and 2 assign every filesystem bit from EXECUTE through REFER.
        let mut fs = (REFER << 1) - 1;
        if abi >= 3 {
            fs |= TRUNCATE;
        }
        if abi >= 5 {
            fs |= IOCTL_DEV;
        }
        if abi >= 9 {
            fs |= RESOLVE_UNIX;
        }
        let mut net = 0;
        if abi >= 4 {
            net |= BIND_TCP | CONNECT_TCP;
        }
        if abi >= 10 {
            net |= BIND_UDP | CONNECT_SEND_UDP;
        }
        Ok(Self {
            fs,
            net,
            scoped: if abi >= 6 {
                ABSTRACT_UNIX_SOCKET | SIGNAL
            } else {
                0
            },
            quiet: [0; 3],
            permissions: if abi >= 12 {
                NAMESPACE_USE | CAPABILITY_USE
            } else {
                0
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthetic_kernel_versions() {
        for abi in [0, 1, 13] {
            assert!(RulesetAttr::for_abi(abi).is_err());
        }
        for abi in 2..=12 {
            let a = RulesetAttr::for_abi(abi).unwrap();
            assert_eq!(a.fs & REFER, REFER);
            assert_eq!(a.fs & TRUNCATE != 0, abi >= 3);
            assert_eq!(a.fs & IOCTL_DEV != 0, abi >= 5);
            assert_eq!(a.fs & RESOLVE_UNIX != 0, abi >= 9);
            assert_eq!(
                a.net,
                if abi >= 10 {
                    15
                } else if abi >= 4 {
                    3
                } else {
                    0
                }
            );
            assert_eq!(a.scoped, if abi >= 6 { 3 } else { 0 });
            assert_eq!(a.permissions, if abi >= 12 { 3 } else { 0 });
        }
    }
}
