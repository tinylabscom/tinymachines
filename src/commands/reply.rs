//! How replies, live output and mailbox failures are presented.

use std::fmt;
use std::io::{self, Read, Write};
use std::path::Path;

use serde_json::{Value, json};
use tm_client::{CallResult, LiveEvent, MAX_BODY_LEN, MailboxOutcome, OutputSource, read_bounded};

use crate::{error::Error, output::Output};

pub(super) fn show_reply(
    output: Output,
    result: CallResult,
    complete: Option<bool>,
) -> Result<(), Error> {
    let attempt_id = result.attempt_id();
    let Some(reply) = result.reply() else {
        return Err(Box::new(CallFailure {
            attempt_id: attempt_id.to_owned(),
            outcome: result.outcome(),
        }));
    };
    let note = if complete == Some(false) {
        "\nLive output incomplete"
    } else {
        ""
    };
    output.summary(format_args!("{}{note}", terminal_text(reply)), || {
        let mut value = json!({ "status": "replied", "attempt_id": attempt_id, "reply": reply });
        if let Some(complete) = complete {
            value["output_complete"] = json!(complete);
        }
        value
    })
}

pub(super) fn display_live(
    output: Output,
    attempt: &mut Option<String>,
    event: LiveEvent,
) -> io::Result<()> {
    match event {
        LiveEvent::Started {
            attempt_id,
            stdout,
            stderr,
        } => {
            let attempt = attempt.insert(attempt_id);
            match output {
                Output::Text => writeln!(
                    io::stdout().lock(),
                    "attached at stdout {stdout}, stderr {stderr}"
                ),
                Output::Json => live_json(
                    &json!({ "status": "attached", "attempt_id": attempt, "stdout_next": stdout, "stderr_next": stderr }),
                ),
            }
        }
        LiveEvent::Chunk {
            source,
            sequence,
            text,
        } => {
            let source = match source {
                OutputSource::Stdout => "stdout",
                OutputSource::Stderr => "stderr",
            };
            match output {
                Output::Text => write!(io::stdout().lock(), "{source}: {}", terminal_text(&text)),
                Output::Json => live_json(
                    &json!({"status": "output", "attempt_id": attempt, "source": source, "sequence": sequence, "text": text}),
                ),
            }
        }
    }
}

fn live_json(value: &Value) -> io::Result<()> {
    let mut output = io::stdout().lock();
    serde_json::to_writer(&mut output, value)?;
    output.write_all(b"\n")
}

#[derive(Debug)]
pub(crate) struct IncompleteView(pub(super) Option<String>);
impl IncompleteView {
    pub(crate) fn json(&self) -> Value {
        json!({"status": "incomplete", "attempt_id": self.0, "output_complete": false})
    }
}
impl fmt::Display for IncompleteView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            Some(id) => write!(f, "mailbox attempt {id}: output incomplete"),
            None => f.write_str("mailbox output incomplete before the invocation ID was received"),
        }
    }
}
impl std::error::Error for IncompleteView {}

#[derive(Debug)]
pub(crate) struct UnconfirmedStop;

impl fmt::Display for UnconfirmedStop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("native VM stop was not confirmed")
    }
}
impl std::error::Error for UnconfirmedStop {}

/// A call's input: a bounded regular file, or standard input for `-`.
pub(super) fn read_input(path: &Path) -> Result<Vec<u8>, Error> {
    if path != Path::new("-") {
        return Ok(read_bounded(path, MAX_BODY_LEN)?);
    }
    let mut input = Vec::new();
    io::stdin()
        .lock()
        .take(MAX_BODY_LEN as u64 + 1)
        .read_to_end(&mut input)?;
    if input.len() > MAX_BODY_LEN {
        return Err("input exceeds its byte limit".into());
    }
    Ok(input)
}

pub(super) fn terminal_text(text: &str) -> String {
    let mut rendered = String::with_capacity(text.len());
    for ch in text.chars() {
        if ch.is_control() && !matches!(ch, '\n' | '\t') {
            rendered.extend(ch.escape_default());
        } else {
            rendered.push(ch);
        }
    }
    rendered
}

#[derive(Debug)]
pub(crate) struct CallFailure {
    pub(super) attempt_id: String,
    pub(super) outcome: MailboxOutcome,
}

impl CallFailure {
    pub(crate) fn json(&self) -> Value {
        let status = match self.outcome {
            MailboxOutcome::Refused(_) => "refused",
            MailboxOutcome::Unknown(_) => "unknown",
            MailboxOutcome::Cancelled => "cancelled",
            _ => "failed",
        };
        json!({ "status": status, "attempt_id": self.attempt_id, "outcome": self.outcome })
    }
}

impl fmt::Display for CallFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "mailbox attempt {}: {:?}", self.attempt_id, self.outcome)
    }
}

impl std::error::Error for CallFailure {}
