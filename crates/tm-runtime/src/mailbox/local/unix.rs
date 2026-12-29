//! Unix socket adapter for the private local mailbox.

use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use tm_audit::{MailboxOutcome, valid_attempt_id};
use tm_contract::mailbox::{
    MAX_BODY_LEN, SIGNED_HEADER_LEN, SignedHeader, SignedOperation, Source, run_epoch,
};
use tm_keys::SIGNATURE_LEN;
use tm_package::PackageDigest;

use super::{
    AttachResult, CallResult, CancelResult, CastResult, LiveEvent, LocalEndpoint, Metadata,
    StopResult, StreamCallResult, invalid,
};

pub(super) const META_LIMIT: usize = 1024;
// The only expansion is replacement with the ten-byte "[REDACTED]" marker.
const REPLY_LIMIT: usize = MAX_BODY_LEN * 10;
pub(crate) const SEND_BODY: u8 = 1;
const FINAL: u8 = 2;
const ACCEPTED: u8 = 3;
const KEY_ID_LEN: usize = 48;
/// Random bytes that keep a signed commitment from revealing a short body.
const SALT_LEN: usize = 32;
/// How long after signing the host still accepts a message.
const MESSAGE_SECONDS: u64 = 24 * 60 * 60;
const ATTEMPT_LEN: usize = 32;
const WATCH_STARTED: u8 = 4;
const WATCH_STDOUT: u8 = 5;
const WATCH_STDERR: u8 = 6;
const WATCH_ENDED: u8 = 7;
const STOP_CONFIRMED: u8 = 8;
const OUTPUT_LIMIT: usize = 64 * 1024;

/// One signed request: what goes on the socket first, and the salt its body
/// was committed under.
pub(crate) struct Sealed {
    /// Kept for tests that alter a header and sign it again.
    #[cfg_attr(not(test), expect(dead_code))]
    pub(crate) header: SignedHeader,
    pub(crate) salt: [u8; SALT_LEN],
    /// `key_id || header || signature`.
    pub(crate) preamble: Vec<u8>,
}

impl Sealed {
    pub(crate) fn new(
        endpoint: &LocalEndpoint<'_>,
        operation: SignedOperation,
        body: &[u8],
    ) -> io::Result<Self> {
        let run = read_attempt(&mut endpoint.run_id.as_bytes())?;
        let mut random = [0; SALT_LEN + 16];
        SystemRandom::new()
            .fill(&mut random)
            .map_err(|_| io::Error::other("no entropy"))?;
        let mut salt = [0; SALT_LEN];
        let mut message = [0; 16];
        let mut workload = [0; 16];
        salt.copy_from_slice(&random[..SALT_LEN]);
        message.copy_from_slice(&random[SALT_LEN..]);
        workload.copy_from_slice(&endpoint.application.as_bytes()[..16]);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| io::Error::other("this host's clock is before 1970"))?;
        let header = SignedHeader {
            operation,
            host: *endpoint.host.as_bytes(),
            run,
            workload,
            epoch: run_epoch(run).get(),
            message,
            expiry: now.as_secs() + MESSAGE_SECONDS,
            commitment: *PackageDigest::of(&[&salt[..], body].concat()).as_bytes(),
        };
        Ok(Self {
            header,
            salt,
            preamble: seal(endpoint.signer, &header)?,
        })
    }

    /// The frame that carries the body this request committed to.
    pub(crate) fn field(&self, body: &[u8]) -> Vec<u8> {
        // Bodies are checked against `MAX_BODY_LEN` before anything is signed.
        let len = (SALT_LEN + body.len()) as u32;
        [&len.to_be_bytes()[..], &self.salt, body].concat()
    }
}

/// Sign `header` and put the signer's key ID ahead of it.
pub(crate) fn seal(signer: &tm_keys::Signer, header: &SignedHeader) -> io::Result<Vec<u8>> {
    let wire = header.encode();
    let signature = signer.sign(&wire).map_err(io::Error::other)?;
    Ok([
        PackageDigest::of(signer.public_key()).as_bytes(),
        &wire[..],
        &signature,
    ]
    .concat())
}

/// What a client presented, before anything about it is believed.
#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
pub(crate) struct Presented {
    pub(crate) key_id: PackageDigest,
    pub(crate) header: SignedHeader,
    pub(crate) wire: [u8; SIGNED_HEADER_LEN],
    pub(crate) signature: Vec<u8>,
}

#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
pub(crate) fn read_presented(stream: &mut impl Read) -> io::Result<Presented> {
    let mut key_id = [0; KEY_ID_LEN];
    let mut wire = [0; SIGNED_HEADER_LEN];
    let mut signature = vec![0; SIGNATURE_LEN];
    stream.read_exact(&mut key_id)?;
    stream.read_exact(&mut wire)?;
    stream.read_exact(&mut signature)?;
    Ok(Presented {
        key_id: PackageDigest::from_bytes(key_id),
        header: SignedHeader::decode(&wire).ok_or_else(|| invalid("invalid mailbox header"))?,
        wire,
        signature,
    })
}

#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
pub(crate) fn read_attempt(stream: &mut impl Read) -> io::Result<[u8; 16]> {
    let mut hex = [0; ATTEMPT_LEN];
    stream.read_exact(&mut hex)?;
    std::str::from_utf8(&hex)
        .ok()
        .filter(|hex| valid_attempt_id(hex))
        .and_then(|hex| u128::from_str_radix(hex, 16).ok())
        .map(u128::to_be_bytes)
        .ok_or_else(|| invalid("invalid attachment attempt id"))
}

pub(super) fn call(endpoint: &LocalEndpoint<'_>, input: &[u8]) -> io::Result<CallResult> {
    let (mut connection, phase) = submit(endpoint, input, SignedOperation::Call)?;
    if phase != FINAL {
        return Err(invalid("invalid call outcome frame"));
    }
    read_result(&mut connection)
}

pub(super) fn run(endpoint: &LocalEndpoint<'_>, input: &[u8]) -> io::Result<CallResult> {
    let (mut connection, phase) = submit(endpoint, input, SignedOperation::Run)?;
    if phase != FINAL {
        return Err(invalid("invalid run outcome frame"));
    }
    read_result(&mut connection)
}

pub(super) fn cast(endpoint: &LocalEndpoint<'_>, input: &[u8]) -> io::Result<CastResult> {
    let (mut connection, phase) = submit(endpoint, input, SignedOperation::Cast)?;
    read_cast_result(&mut connection, phase)
}

pub(crate) fn read_cast_result(stream: &mut impl Read, phase: u8) -> io::Result<CastResult> {
    match phase {
        ACCEPTED => {
            let mut bytes = [0; ATTEMPT_LEN];
            stream.read_exact(&mut bytes)?;
            let attempt_id = attempt_id(bytes.to_vec(), "invalid mailbox attempt id")?;
            Ok(CastResult::Accepted { attempt_id })
        }
        FINAL => {
            let result = read_result(stream)?;
            match result.meta.outcome {
                MailboxOutcome::Refused(reason) => Ok(CastResult::Refused {
                    attempt_id: result.meta.attempt_id,
                    reason,
                }),
                _ => Err(invalid("invalid Cast refusal")),
            }
        }
        _ => Err(invalid("invalid Cast outcome frame")),
    }
}

pub(super) fn cancel(endpoint: &LocalEndpoint<'_>, attempt: &str) -> io::Result<CancelResult> {
    if !valid_attempt_id(attempt) {
        return Err(invalid("invalid cancellation attempt id"));
    }
    let mut stream = send(endpoint, SignedOperation::Cancel, attempt.as_bytes())?;
    read_cancel(&mut stream, attempt)
}

pub(super) fn read_cancel(stream: &mut impl Read, attempt: &str) -> io::Result<CancelResult> {
    if read_byte(stream)? != FINAL {
        return Err(invalid("invalid cancellation result"));
    }
    let meta = read_metadata(stream)?;
    match meta.outcome {
        MailboxOutcome::Cancelled if meta.attempt_id == attempt => Ok(CancelResult::Cancelled),
        MailboxOutcome::Refused(reason) => Ok(CancelResult::Refused {
            attempt_id: meta.attempt_id,
            reason,
        }),
        _ => Err(invalid("invalid cancellation result")),
    }
}

pub(super) fn stop(endpoint: &LocalEndpoint<'_>) -> io::Result<StopResult> {
    let mut stream = send(endpoint, SignedOperation::Stop, b"")?;
    read_stop(&mut stream)
}

pub(super) fn read_stop(stream: &mut impl Read) -> io::Result<StopResult> {
    match watch_read(read_byte(stream))? {
        None => Ok(StopResult::Unconfirmed),
        Some(STOP_CONFIRMED) => {
            let Some(bytes) = watch_read(read_field(stream, ATTEMPT_LEN))? else {
                return Ok(StopResult::Unconfirmed);
            };
            let attempt_id = attempt_id(bytes, "invalid stop attempt id")?;
            Ok(StopResult::Confirmed { attempt_id })
        }
        Some(FINAL) => {
            let Some(meta) = watch_read(read_metadata(stream))? else {
                return Ok(StopResult::Unconfirmed);
            };
            let MailboxOutcome::Refused(reason) = meta.outcome else {
                return Err(invalid("invalid stop refusal"));
            };
            Ok(StopResult::Refused {
                attempt_id: meta.attempt_id,
                reason,
            })
        }
        _ => Err(invalid("invalid stop result")),
    }
}

#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
pub(crate) fn send_stop_confirmed(stream: &mut impl Write, attempt_id: &str) -> io::Result<()> {
    stream.write_all(&[STOP_CONFIRMED])?;
    write_field(stream, attempt_id.as_bytes())
}

pub(super) fn attach(
    endpoint: &LocalEndpoint<'_>,
    attempt: &str,
    on_event: impl FnMut(LiveEvent) -> io::Result<()>,
) -> io::Result<AttachResult> {
    if !valid_attempt_id(attempt) {
        return Err(invalid("invalid attachment attempt id"));
    }
    let mut connection = send(endpoint, SignedOperation::Attach, attempt.as_bytes())?;
    read_watch(&mut connection, attempt, on_event)
}

pub(super) fn read_watch(
    stream: &mut impl Read,
    attempt: &str,
    on_event: impl FnMut(LiveEvent) -> io::Result<()>,
) -> io::Result<AttachResult> {
    match read_live(stream, Some(attempt), on_event)? {
        StreamEnd::BeforeStart(meta) => {
            let MailboxOutcome::Refused(reason) = meta.outcome else {
                return Err(invalid("invalid attachment refusal"));
            };
            Ok(AttachResult::Refused {
                attempt_id: meta.attempt_id,
                reason,
            })
        }
        StreamEnd::Ended(complete, meta) => Ok(AttachResult::Ended {
            complete,
            outcome: meta.outcome,
        }),
        StreamEnd::Incomplete => Ok(AttachResult::Incomplete),
    }
}

pub(super) fn stream_call(
    endpoint: &LocalEndpoint<'_>,
    input: &[u8],
    on_event: impl FnMut(LiveEvent) -> io::Result<()>,
) -> io::Result<StreamCallResult> {
    check_input(input)?;
    let sealed = Sealed::new(endpoint, SignedOperation::StreamCall, input)?;
    let mut stream = connect(endpoint, &sealed)?;
    match read_byte(&mut stream)? {
        FINAL => {
            return Ok(StreamCallResult::Ended {
                complete: false,
                result: read_result(&mut stream)?,
            });
        }
        SEND_BODY => stream.write_all(&sealed.field(input))?,
        _ => return Err(invalid("invalid streaming call handshake")),
    }
    let (complete, meta) = match read_live(&mut stream, None, on_event)? {
        StreamEnd::BeforeStart(meta) => (false, meta),
        StreamEnd::Ended(complete, meta) => (complete, meta),
        StreamEnd::Incomplete => return Ok(StreamCallResult::Incomplete),
    };
    let Some(result) = watch_read(read_reply(&mut stream, meta))? else {
        return Ok(StreamCallResult::Incomplete);
    };
    Ok(StreamCallResult::Ended { complete, result })
}

enum StreamEnd {
    BeforeStart(Metadata),
    Ended(bool, Metadata),
    Incomplete,
}

fn read_live(
    stream: &mut impl Read,
    expected_attempt: Option<&str>,
    mut on_event: impl FnMut(LiveEvent) -> io::Result<()>,
) -> io::Result<StreamEnd> {
    match watch_read(read_byte(stream))? {
        None => return Ok(StreamEnd::Incomplete),
        Some(FINAL) => {
            return Ok(match watch_read(read_metadata(stream))? {
                Some(meta) => StreamEnd::BeforeStart(meta),
                None => StreamEnd::Incomplete,
            });
        }
        Some(WATCH_STARTED) => (),
        _ => return Err(invalid("invalid attachment handshake")),
    }
    let Some((attempt_id, mut expected)) = watch_read(read_start(stream))? else {
        return Ok(StreamEnd::Incomplete);
    };
    if expected_attempt.is_some_and(|expected| expected != attempt_id) {
        return Err(invalid("attachment attempt mismatch"));
    }
    on_event(LiveEvent::Started {
        attempt_id: attempt_id.clone(),
        stdout: expected[0],
        stderr: expected[1],
    })?;
    loop {
        let Some(event) = watch_read(
            read_byte(stream).and_then(|tag| read_live_event(stream, tag, &mut expected)),
        )?
        else {
            return Ok(StreamEnd::Incomplete);
        };
        match event {
            LiveFrame::Chunk(event) => on_event(event)?,
            LiveFrame::End(complete, result) => {
                if result.attempt_id != attempt_id {
                    return Err(invalid("attachment result mismatch"));
                }
                return Ok(StreamEnd::Ended(complete, result));
            }
        }
    }
}

fn read_start(stream: &mut impl Read) -> io::Result<(String, [u64; 2])> {
    let mut id = [0; ATTEMPT_LEN];
    stream.read_exact(&mut id)?;
    let id = attempt_id(id.to_vec(), "invalid live attempt id")?;
    Ok((id, [read_u64(stream)?, read_u64(stream)?]))
}

// A disconnected or stalled viewer has an incomplete stream, not a terminal
// application failure. Apply this only to wire reads, not caller callbacks.
fn watch_read<T>(result: io::Result<T>) -> io::Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::UnexpectedEof
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::TimedOut
                    | io::ErrorKind::WouldBlock
            ) =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

enum LiveFrame {
    Chunk(LiveEvent),
    End(bool, Metadata),
}

fn read_live_event(
    stream: &mut impl Read,
    tag: u8,
    expected: &mut [u64; 2],
) -> io::Result<LiveFrame> {
    match tag {
        WATCH_STDOUT | WATCH_STDERR => {
            let index = usize::from(tag == WATCH_STDERR);
            let sequence = read_u64(stream)?;
            if sequence != expected[index] {
                return Err(invalid("noncontiguous output sequence"));
            }
            expected[index] = sequence
                .checked_add(1)
                .ok_or_else(|| invalid("output sequence exhausted"))?;
            let text = String::from_utf8(read_field(stream, OUTPUT_LIMIT)?)
                .map_err(|_| invalid("invalid inspected output"))?;
            let source = if index == 0 {
                Source::Stdout
            } else {
                Source::Stderr
            };
            Ok(LiveFrame::Chunk(LiveEvent::Chunk {
                source,
                sequence,
                text,
            }))
        }
        WATCH_ENDED => {
            let complete = match read_byte(stream)? {
                0 => false,
                1 => true,
                _ => return Err(invalid("invalid output completeness")),
            };
            Ok(LiveFrame::End(complete, read_metadata(stream)?))
        }
        _ => Err(invalid("invalid live mailbox event")),
    }
}

fn read_byte(stream: &mut impl Read) -> io::Result<u8> {
    let mut byte = [0];
    stream.read_exact(&mut byte)?;
    Ok(byte[0])
}

fn read_u64(stream: &mut impl Read) -> io::Result<u64> {
    let mut bytes = [0; 8];
    stream.read_exact(&mut bytes)?;
    Ok(u64::from_be_bytes(bytes))
}

#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
pub(crate) fn send_attach_start(
    stream: &mut impl Write,
    attempt: &str,
    offsets: [u64; 2],
) -> io::Result<()> {
    let mut start = [WATCH_STARTED; 1 + ATTEMPT_LEN + 16];
    start[1..33].copy_from_slice(attempt.as_bytes());
    start[33..41].copy_from_slice(&offsets[0].to_be_bytes());
    start[41..].copy_from_slice(&offsets[1].to_be_bytes());
    stream.write_all(&start)
}

#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
pub(crate) fn send_chunk(
    stream: &mut impl Write,
    source: Source,
    sequence: u64,
    text: &str,
) -> io::Result<()> {
    if text.len() > OUTPUT_LIMIT {
        return Err(invalid("inspected live output exceeds limit"));
    }
    let mut header = [0; 9];
    header[0] = match source {
        Source::Stdout => WATCH_STDOUT,
        Source::Stderr => WATCH_STDERR,
    };
    header[1..].copy_from_slice(&sequence.to_be_bytes());
    stream.write_all(&header)?;
    write_field(stream, text.as_bytes())
}

#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
pub(crate) fn send_attach_end(
    stream: &mut impl Write,
    id: String,
    outcome: MailboxOutcome,
    complete: bool,
) -> io::Result<()> {
    stream.write_all(&[WATCH_ENDED, u8::from(complete)])?;
    write_metadata(stream, id, outcome)
}

#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
pub(crate) fn send_control_refusal(
    stream: &mut impl Write,
    id: String,
    reason: tm_audit::MailboxReason,
) -> io::Result<()> {
    send_control_result(stream, id, MailboxOutcome::Refused(reason))
}

#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
pub(crate) fn send_control_result(
    stream: &mut impl Write,
    id: String,
    outcome: MailboxOutcome,
) -> io::Result<()> {
    stream.write_all(&[FINAL])?;
    write_metadata(stream, id, outcome)
}

fn check_input(input: &[u8]) -> io::Result<()> {
    if input.len() > MAX_BODY_LEN {
        return Err(invalid("call input exceeds mailbox limit"));
    }
    Ok(())
}

fn submit(
    endpoint: &LocalEndpoint<'_>,
    input: &[u8],
    operation: SignedOperation,
) -> io::Result<(UnixStream, u8)> {
    check_input(input)?;
    let sealed = Sealed::new(endpoint, operation, input)?;
    let mut connection = connect(endpoint, &sealed)?;
    let mut phase = [0];
    connection.read_exact(&mut phase)?;
    // The body is released only after the owner asks for it.
    if phase[0] == SEND_BODY {
        connection.write_all(&sealed.field(input))?;
        connection.read_exact(&mut phase)?;
    }
    Ok((connection, phase[0]))
}

/// A request whose whole body the owner reads at once.
fn send(
    endpoint: &LocalEndpoint<'_>,
    operation: SignedOperation,
    body: &[u8],
) -> io::Result<UnixStream> {
    let sealed = Sealed::new(endpoint, operation, body)?;
    let mut connection = connect(endpoint, &sealed)?;
    connection.write_all(&sealed.field(body))?;
    Ok(connection)
}

fn connect(endpoint: &LocalEndpoint<'_>, sealed: &Sealed) -> io::Result<UnixStream> {
    #[cfg(target_os = "linux")]
    let mut connection = super::SocketPath::open(endpoint.socket)?.connect()?;
    #[cfg(not(target_os = "linux"))]
    let mut connection = UnixStream::connect(endpoint.socket)?;
    // No read timeout: the owner answers or closes the socket, however long the work takes.
    connection.set_write_timeout(Some(Duration::from_secs(5)))?;
    connection.write_all(&sealed.preamble)?;
    Ok(connection)
}

fn read_metadata(stream: &mut impl Read) -> io::Result<Metadata> {
    let meta = read_field(stream, META_LIMIT)?;
    let meta: Metadata =
        toml::from_str(std::str::from_utf8(&meta).map_err(|_| invalid("invalid call metadata"))?)
            .map_err(|_| invalid("invalid call metadata"))?;
    if !valid_attempt_id(&meta.attempt_id) {
        return Err(invalid("invalid mailbox attempt id"));
    }
    Ok(meta)
}

pub(super) fn read_result(stream: &mut impl Read) -> io::Result<CallResult> {
    let meta = read_metadata(stream)?;
    read_reply(stream, meta)
}

fn read_reply(stream: &mut impl Read, meta: Metadata) -> io::Result<CallResult> {
    let reply = read_field(stream, REPLY_LIMIT)?;
    let reply = if meta.outcome == MailboxOutcome::Replied {
        Some(String::from_utf8(reply).map_err(|_| invalid("invalid inspected reply"))?)
    } else if reply.is_empty() {
        None
    } else {
        return Err(invalid("unexpected reply bytes"));
    };
    Ok(CallResult { meta, reply })
}

/// A body frame as the signer committed to it: the digest of its salt and body,
/// and the body. `None` if it is too large to read.
#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
pub(crate) fn read_body(stream: &mut impl Read) -> io::Result<Option<([u8; 48], Vec<u8>)>> {
    let len = read_length(stream)?;
    if len > SALT_LEN + MAX_BODY_LEN {
        return Ok(None);
    }
    if len < SALT_LEN {
        return Err(invalid("local mailbox body is shorter than its salt"));
    }
    let mut field = vec![0; len];
    stream.read_exact(&mut field)?;
    let commitment = *PackageDigest::of(&field).as_bytes();
    field.drain(..SALT_LEN);
    Ok(Some((commitment, field)))
}

#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
pub(crate) fn send_result(
    stream: &mut impl Write,
    attempt_id: String,
    outcome: MailboxOutcome,
    reply: Option<&str>,
    // The program's exit status and whether all its output was released.
    exit: Option<(i32, bool)>,
) -> io::Result<()> {
    let reply = reply.unwrap_or_default();
    if reply.len() > REPLY_LIMIT {
        return Err(invalid("inspected reply exceeds local limit"));
    }
    stream.write_all(&[FINAL])?;
    write_metadata_with(stream, attempt_id, outcome, exit)?;
    write_field(stream, reply.as_bytes())
}

#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
fn write_metadata(
    stream: &mut impl Write,
    attempt_id: String,
    outcome: MailboxOutcome,
) -> io::Result<()> {
    write_metadata_with(stream, attempt_id, outcome, None)
}

fn write_metadata_with(
    stream: &mut impl Write,
    attempt_id: String,
    outcome: MailboxOutcome,
    exit: Option<(i32, bool)>,
) -> io::Result<()> {
    let meta = toml::to_string(&Metadata {
        attempt_id,
        outcome,
        exit: exit.map(|(status, _)| status),
        output_complete: exit.map(|(_, complete)| complete),
    })
    .map_err(|_| invalid("cannot encode call metadata"))?;
    write_field(stream, meta.as_bytes())
}

#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
pub(crate) fn send_accepted(stream: &mut impl Write, attempt_id: &str) -> io::Result<()> {
    let mut response = [ACCEPTED; 33];
    response[1..].copy_from_slice(attempt_id.as_bytes());
    stream.write_all(&response)
}

fn attempt_id(bytes: Vec<u8>, refusal: &'static str) -> io::Result<String> {
    String::from_utf8(bytes)
        .ok()
        .filter(|id| valid_attempt_id(id))
        .ok_or_else(|| invalid(refusal))
}

fn read_length(stream: &mut impl Read) -> io::Result<usize> {
    let mut len = [0; 4];
    stream.read_exact(&mut len)?;
    Ok(u32::from_be_bytes(len) as usize)
}

fn read_field(stream: &mut impl Read, limit: usize) -> io::Result<Vec<u8>> {
    let len = read_length(stream)?;
    if len > limit {
        return Err(invalid("local mailbox frame exceeds limit"));
    }
    let mut field = vec![0; len];
    stream.read_exact(&mut field)?;
    Ok(field)
}

pub(super) fn write_field(stream: &mut impl Write, field: &[u8]) -> io::Result<()> {
    let len =
        u32::try_from(field.len()).map_err(|_| invalid("local mailbox field exceeds limit"))?;
    stream.write_all(&len.to_be_bytes())?;
    stream.write_all(field)
}

#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
pub(crate) fn send_stream_reply(stream: &mut impl Write, reply: &str) -> io::Result<()> {
    if reply.len() > REPLY_LIMIT {
        return Err(invalid("inspected reply exceeds local limit"));
    }
    write_field(stream, reply.as_bytes())
}
