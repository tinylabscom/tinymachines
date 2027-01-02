use std::ffi::OsStr;
use std::io;
use std::path::Path;
use std::process::Command;

/// The one place shipped code makes a [`Command`]: `just lint` refuses any other.
/// It is for our own programs and the Firecracker we stage, never a host tool, so a
/// bare name, which would be looked up on `PATH`, is refused.
///
/// # Errors
/// Refuses a `program` that is not an absolute path.
pub fn command(program: impl AsRef<OsStr>) -> io::Result<Command> {
    let program = program.as_ref();
    if !Path::new(program).is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a program to start must be an absolute path",
        ));
    }
    #[allow(clippy::disallowed_methods)]
    Ok(Command::new(program))
}

#[cfg(test)]
mod tests {
    use super::command;

    #[test]
    fn only_an_absolute_path_is_started() {
        assert_eq!(
            command("/proc/self/exe").unwrap().get_program(),
            "/proc/self/exe"
        );
        assert!(command("sh").is_err());
        assert!(command("./tinymachine").is_err());
        assert!(command("").is_err());
    }
}
