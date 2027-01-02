//! Shared terminal output for the command-line adapter.

pub(crate) mod style;

use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read, Seek, Write};
use std::path::PathBuf;

use serde_json::{Value, json};

use crate::commands::reply::{CallFailure, IncompleteView, UnconfirmedStop};
use crate::error::{Error, RunFailure, WithFields};

/// A program's stdout and stderr, each kept as the inside of a JSON string in a
/// private file with no name, so that a report of any size needs no memory.
#[derive(Debug)]
pub(crate) struct Held {
    directory: PathBuf,
    /// A stream's file and the bytes of it that were written whole.
    streams: [Option<(File, u64)>; 2],
}

impl Held {
    pub(crate) const STDOUT: usize = 0;
    pub(crate) const STDERR: usize = 1;

    pub(crate) fn new(directory: PathBuf) -> Self {
        Self {
            directory,
            streams: [None, None],
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.streams.iter().all(Option::is_none)
    }

    pub(crate) fn push(&mut self, stream: usize, text: &str) -> io::Result<()> {
        if self.streams[stream].is_none() {
            let name = format!(".json-{}-{stream}", std::process::id());
            let path = self.directory.join(name);
            let mut options = File::options();
            options.read(true).write(true).create_new(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
            let file = options.open(&path)?;
            fs::remove_file(&path)?;
            self.streams[stream] = Some((file, 0));
        }
        if let Some((file, length)) = &mut self.streams[stream] {
            let quoted = serde_json::to_string(text)?;
            let inside = &quoted.as_bytes()[1..quoted.len() - 1];
            file.write_all(inside)?;
            *length += inside.len() as u64;
        }
        Ok(())
    }

    /// Write `fields`, which must be a non-empty object, with `stdout` and
    /// `stderr` added to it.
    fn report(&self, out: &mut impl Write, fields: &Value) -> io::Result<()> {
        let fields = serde_json::to_vec(fields)?;
        out.write_all(&fields[..fields.len() - 1])?;
        for (name, stream) in ["stdout", "stderr"].iter().zip(&self.streams) {
            write!(out, ",\"{name}\":\"")?;
            if let Some((file, length)) = stream {
                let mut file = file;
                file.rewind()?;
                if io::copy(&mut file.take(*length), out)? != *length {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
            }
            out.write_all(b"\"")?;
        }
        out.write_all(b"}\n")
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Output {
    Text,
    Json,
}

impl Output {
    pub(crate) fn summary(
        self,
        text: fmt::Arguments<'_>,
        value: impl FnOnce() -> Value,
    ) -> Result<(), Error> {
        match self {
            Self::Text => Self::write_text(text),
            Self::Json => Self::write_json(&value()),
        }
    }

    pub(crate) fn write_text(text: fmt::Arguments<'_>) -> Result<(), Error> {
        Ok(writeln!(io::stdout().lock(), "{text}")?)
    }

    pub(crate) fn write_json(value: &Value) -> Result<(), Error> {
        let mut stdout = io::stdout().lock();
        serde_json::to_writer(&mut stdout, value)?;
        stdout.write_all(b"\n")?;
        Ok(())
    }

    pub(crate) fn write_json_holding(fields: &Value, held: &Held) -> Result<(), Error> {
        Ok(held.report(&mut io::stdout().lock(), fields)?)
    }

    pub(crate) fn failure(self, error: &Error) -> Result<(), Error> {
        match self {
            Self::Text => {
                let mut error = error;
                while let Some(with) = error.downcast_ref::<WithFields>() {
                    error = &with.error;
                }
                let mut stderr = io::stderr().lock();
                let launch = error.downcast_ref::<RunFailure>();
                if let Some(path) = launch.and_then(RunFailure::receipt_path) {
                    writeln!(stderr, "execution receipt: {}", path.display())?;
                }
                Ok(writeln!(stderr, "{error}")?)
            }
            Self::Json => {
                let report = failure_json(error);
                match held_by(error) {
                    Some(held) => Self::write_json_holding(&report, held),
                    None => Self::write_json(&report),
                }
            }
        }
    }
}

/// The output a failed run had delivered, under however many added fields.
fn held_by(mut error: &Error) -> Option<&Held> {
    while let Some(with) = error.downcast_ref::<WithFields>() {
        if with.held.is_some() {
            return with.held.as_ref();
        }
        error = &with.error;
    }
    None
}

fn failure_json(error: &Error) -> Value {
    if let Some(with) = error.downcast_ref::<WithFields>() {
        let mut report = failure_json(&with.error);
        for (key, value) in with.fields.as_object().into_iter().flatten() {
            report[key] = value.clone();
        }
        report
    } else if let Some(reason) = error.downcast_ref::<crate::error::DoctorRefused>() {
        reason.json()
    } else if let Some(start) = error.downcast_ref::<crate::commands::machine::StartFailed>() {
        start.0.clone()
    } else if error.is::<UnconfirmedStop>() {
        json!({"status": "unconfirmed_stop"})
    } else if let Some(view) = error.downcast_ref::<IncompleteView>() {
        view.json()
    } else if let Some(call) = error.downcast_ref::<CallFailure>() {
        call.json()
    } else if let Some(call) = error.downcast_ref::<crate::error::MailboxRunFailure>() {
        call.json()
    } else if let Some(launch) = error.downcast_ref::<RunFailure>() {
        launch.json()
    } else {
        json!({ "status": "error", "error": error.to_string() })
    }
}

#[cfg(test)]
mod held_tests {
    use super::*;

    fn report(held: &Held) -> Value {
        let mut out = Vec::new();
        held.report(&mut out, &json!({"status": "x"})).unwrap();
        serde_json::from_slice(&out).unwrap()
    }

    #[test]
    fn chunks_join_into_the_text_they_were() {
        let directory = std::env::temp_dir();
        let mut held = Held::new(directory.clone());
        assert!(held.is_empty());
        for chunk in ["a\"\\", "\n\u{1}", "é"] {
            held.push(Held::STDOUT, chunk).unwrap();
        }
        assert_eq!(
            report(&held),
            json!({"status": "x", "stdout": "a\"\\\n\u{1}é", "stderr": ""})
        );
        let name = format!(".json-{}-0", std::process::id());
        assert!(!directory.join(name).exists());
    }

    #[test]
    fn output_that_cannot_be_kept_is_an_error() {
        let mut held = Held::new(PathBuf::from("no-such-directory"));
        assert!(held.push(Held::STDERR, "a").is_err());
        assert!(held.is_empty());
    }
}
