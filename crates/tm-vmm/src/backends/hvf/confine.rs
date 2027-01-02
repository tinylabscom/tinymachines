//! Put the process that runs a guest in the macOS sandbox.

#![expect(unsafe_code, reason = "the macOS sandbox has only a C interface")]

use std::ffi::{CStr, c_char, c_int};
use std::io;

/// Everything is denied. Inherited descriptors and Hypervisor.framework keep
/// working, which is all a guest needs.
const PROFILE: &CStr = c"(version 1)(deny default)";

// From libSystem, which every process already links. Apple marks these
// deprecated but offers no replacement for a command-line program.
unsafe extern "C" {
    fn sandbox_init(profile: *const c_char, flags: u64, error: *mut *mut c_char) -> c_int;
    fn sandbox_free_error(error: *mut c_char);
}

/// Deny this process files, the network and new programs, for the rest of its life.
///
/// Open everything the guest needs first: nothing can be opened afterwards.
///
/// # Errors
/// Fails if the sandbox could not be applied.
pub fn confine_process() -> io::Result<()> {
    apply(PROFILE)
}

fn apply(profile: &CStr) -> io::Result<()> {
    let mut error = std::ptr::null_mut();
    // SAFETY: the profile is nul-terminated and `error` is writable storage
    // that receives an allocation only on failure.
    if unsafe { sandbox_init(profile.as_ptr(), 0, &mut error) } == 0 {
        return Ok(());
    }
    let reason = if error.is_null() {
        String::new()
    } else {
        // SAFETY: a failed call left a nul-terminated string, freed once here.
        unsafe {
            let reason = CStr::from_ptr(error).to_string_lossy().into_owned();
            sandbox_free_error(error);
            reason
        }
    };
    Err(io::Error::other(format!(
        "the sandbox was refused: {reason}"
    )))
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::io::{ErrorKind, Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::os::fd::AsFd;
    use std::os::unix::fs::FileExt;
    use std::os::unix::net::UnixStream;
    use std::process::Command;

    use super::{apply, confine_process};
    use crate::local_peer::{receive_with_files, send_with_files};

    const CHILD: &str = "TM_CONFINE_CHILD";

    // The sandbox cannot be lifted, so it is applied in a copy of this test.
    #[test]
    fn a_confined_process_reaches_nothing_new() {
        if std::env::var_os(CHILD).is_none() {
            let status = Command::new(std::env::current_exe().expect("test program"))
                .args(["--exact", "--nocapture"])
                .arg("backends::hvf::confine::tests::a_confined_process_reaches_nothing_new")
                .env(CHILD, "1")
                .status()
                .expect("run the confined copy");
            assert!(status.success());
            return;
        }
        let manifest = concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml");
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let address = listener.local_addr().expect("address");
        let mut open = File::open(manifest).expect("open before confining");
        let (mut ours, mut theirs) = UnixStream::pair().expect("pair");
        let later = std::env::temp_dir().join(format!("tm-handed-{}", std::process::id()));
        let handed = File::create_new(&later).expect("a file to hand over");
        std::fs::remove_file(&later).expect("unlink");

        confine_process().expect("confine");

        let denied = |error: std::io::Error| assert_eq!(error.kind(), ErrorKind::PermissionDenied);
        denied(File::open(manifest).expect_err("files"));
        denied(File::create(std::env::temp_dir().join("tm-confined")).expect_err("writes"));
        denied(TcpStream::connect(address).expect_err("network"));
        denied(
            Command::new("/usr/bin/true")
                .status()
                .expect_err("programs"),
        );
        // What was opened beforehand still works.
        let mut byte = [0];
        open.read_exact(&mut byte).expect("inherited file");
        ours.write_all(&byte).expect("inherited socket");
        theirs.read_exact(&mut byte).expect("inherited socket");
        // A worker is sent the file it saves its VM into while it runs.
        send_with_files(&mut ours, &byte, &[handed.as_fd()]).expect("send");
        let mut received = receive_with_files(&mut theirs, &mut byte).expect("receive");
        let received = File::from(received.pop().expect("a file"));
        received.write_all_at(b"saved", 4096).expect("write to it");
        assert_eq!(handed.metadata().expect("size").len(), 4101);
    }

    #[test]
    fn a_profile_the_system_rejects_is_an_error() {
        let refused = apply(c"(not a profile").expect_err("refused");
        assert!(refused.to_string().starts_with("the sandbox was refused: "));
    }
}
