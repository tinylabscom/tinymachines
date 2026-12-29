//! Shared terminal output for the command-line adapter.

pub(crate) mod style;

use std::fmt;
use std::io::{self, Write};

use serde_json::{Value, json};

use crate::commands::reply::{CallFailure, IncompleteView, UnconfirmedStop};
use crate::error::{Error, RunFailure, WithFields};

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
            Self::Json => Self::write_json(&failure_json(error)),
        }
    }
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
