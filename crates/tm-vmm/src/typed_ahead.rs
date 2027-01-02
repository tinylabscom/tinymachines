//! Throws away what was typed before a question was asked.

use std::{io, os::fd::AsRawFd};

/// Discard the input waiting on `terminal`, so that only what is typed from now
/// on can answer the next question.
///
/// # Errors
/// Returns the system error, as when `terminal` is not a terminal.
#[expect(unsafe_code, reason = "no standard library terminal control")]
pub fn discard_typed_ahead(terminal: &impl AsRawFd) -> io::Result<()> {
    // SAFETY: scalar arguments only.
    if unsafe { libc::tcflush(terminal.as_raw_fd(), libc::TCIFLUSH) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs::File,
        io::{BufRead, BufReader, Write},
        os::fd::FromRawFd,
    };

    /// A pseudo-terminal: what is written to the first is typed at the second.
    #[expect(unsafe_code, reason = "no standard library pseudo-terminal")]
    fn terminal() -> (File, File) {
        let (mut keyboard, mut terminal) = (-1, -1);
        // SAFETY: both pointers are to live integers; null asks for defaults.
        let result = unsafe {
            libc::openpty(
                &raw mut keyboard,
                &raw mut terminal,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(result, 0, "{}", io::Error::last_os_error());
        // SAFETY: openpty opened both and nothing else owns them.
        unsafe { (File::from_raw_fd(keyboard), File::from_raw_fd(terminal)) }
    }

    /// Wait until a typed line has reached the terminal.
    #[expect(unsafe_code, reason = "no standard library readiness wait")]
    fn arrived(terminal: &File) {
        let mut waiting = libc::pollfd {
            fd: terminal.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one live pollfd for the whole call.
        assert_eq!(unsafe { libc::poll(&raw mut waiting, 1, -1) }, 1);
    }

    #[test]
    fn only_what_is_typed_after_the_discard_is_read() {
        let (mut keyboard, terminal) = terminal();
        keyboard.write_all(b"y\n").unwrap();
        arrived(&terminal);
        discard_typed_ahead(&terminal).unwrap();
        keyboard.write_all(b"n\n").unwrap();
        let mut answer = String::new();
        BufReader::new(terminal).read_line(&mut answer).unwrap();
        assert_eq!(answer, "n\n");
    }

    #[test]
    fn a_file_is_not_a_terminal() {
        let file = File::open("/dev/null").unwrap();
        assert!(discard_typed_ahead(&file).is_err());
    }
}
