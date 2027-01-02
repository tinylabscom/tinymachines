//! The real broker driven by a scripted guest transport, so hostile guest and
//! local-client behaviour can be exercised without a VM.

use super::*;

use crate::mailbox::local;
use tm_keys::Signer;
use tm_package::PackageDigest;

use std::collections::VecDeque;
use std::fs;
use std::io::Read;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::UnixDatagram;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc::channel;

use aws_lc_rs::signature::{KeyPair, ML_DSA_87_SIGNING, PqdsaKeyPair};
use tm_audit::{Outcome, VerifiedReceipt, verify_receipt};
use tm_contract::mailbox::{
    Correlation, DomainEvent, DomainResult, Envelope, MAX_BODY_LEN, Message, ModelEnd, Source,
    TASK_REF_LEN,
};
use tm_contract::mailbox_carrier::{self, Decoder};
use tm_package::pack::{MailboxBodyType, MailboxContract};

use crate::mailbox::{
    AttachResult, CancelResult, CastResult, Enrolled, LiveEvent, LocalEndpoint, Rights, StopResult,
    StreamCallResult, attach_local, call_local, cancel_local, cast_local, stop_local,
    stream_call_local,
};
use tm_contract::mailbox::{SignedHeader, SignedOperation};

#[path = "tls_upstream.rs"]
mod stand_in;

const RUN: &str = "000102030405060708090a0b0c0d0e0f";
const PEER_RUN: &str = "101112131415161718191a1b1c1d1e1f";

#[derive(Clone, Copy, PartialEq)]
enum Fault {
    None,
    Begin,
    Queue,
    Pump,
    Read,
    ReadWhenDrained,
    Closed,
    Garbage,
    Unready,
}

type Script = Box<dyn FnMut(Option<&Message>) -> Vec<Message>>;

pub(crate) struct Guest {
    script: Script,
    fault: Fault,
    accept: usize,
    fragment: usize,
    decoder: Decoder,
    rx: VecDeque<u8>,
    correlation: Option<Correlation>,
    model_correlation: Option<Box<dyn FnMut(Correlation) -> Correlation>>,
}

impl Guest {
    pub(crate) fn new(script: impl FnMut(Option<&Message>) -> Vec<Message> + 'static) -> Self {
        Self {
            script: Box::new(script),
            fault: Fault::None,
            accept: usize::MAX,
            fragment: usize::MAX,
            decoder: Decoder::new(),
            rx: VecDeque::new(),
            correlation: None,
            model_correlation: None,
        }
    }

    /// A guest that closes before it is ready.
    pub(crate) fn unready() -> Self {
        Self::faulty(Fault::Unready)
    }

    fn faulty(fault: Fault) -> Self {
        let mut guest = Self::new(echo);
        guest.fault = fault;
        guest
    }

    fn emit(&mut self, messages: Vec<Message>) {
        let Some(correlation) = self.correlation else {
            return;
        };
        for message in messages {
            let correlation = if matches!(message, Message::ModelRequest(_)) {
                self.model_correlation
                    .as_mut()
                    .map_or(correlation, |rewrite| rewrite(correlation))
            } else {
                correlation
            };
            let wire = Envelope {
                correlation,
                message,
            }
            .encode()
            .unwrap();
            self.rx.extend(mailbox_carrier::encode(&wire).unwrap());
        }
    }

    fn check(&self, fault: Fault) -> io::Result<()> {
        if self.fault == fault {
            return Err(io::Error::other("scripted fault"));
        }
        Ok(())
    }
}

impl MailboxTransport for Guest {
    fn begin(&mut self) -> io::Result<()> {
        self.check(Fault::Begin)
    }

    fn queue_tx(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.check(Fault::Queue)?;
        let count = bytes.len().min(self.accept);
        let mut input = &bytes[..count];
        while !input.is_empty() {
            if let Some(wire) = self.decoder.push(&mut input).unwrap() {
                let envelope = Envelope::decode(&wire).unwrap();
                self.correlation = Some(envelope.correlation);
                let replies = (self.script)(Some(&envelope.message));
                self.emit(replies);
            }
        }
        Ok(count)
    }

    fn pump(&mut self) -> io::Result<MailboxProgress> {
        // The readiness pump runs before any submission.
        if self.correlation.is_none() {
            if self.fault == Fault::Unready {
                return Ok(MailboxProgress::PeerClosed);
            }
            return Ok(MailboxProgress::Running);
        }
        self.check(Fault::Pump)?;
        let replies = (self.script)(None);
        self.emit(replies);
        if self.fault == Fault::Garbage {
            self.rx.extend([0xff; 64]);
        }
        Ok(if self.fault == Fault::Closed {
            MailboxProgress::PeerClosed
        } else {
            MailboxProgress::Running
        })
    }

    fn read_rx(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.check(Fault::Read)?;
        if self.rx.is_empty() {
            self.check(Fault::ReadWhenDrained)?;
        }
        let count = bytes.len().min(self.rx.len()).min(self.fragment);
        for (to, from) in bytes.iter_mut().zip(self.rx.drain(..count)) {
            *to = from;
        }
        Ok(count)
    }

    fn vtimer_offset(&mut self) -> io::Result<Option<u64>> {
        Ok(Some(1))
    }
}

fn body(text: &str) -> Body {
    Body::from_slice(text.as_bytes()).unwrap()
}

fn finished(reply: Option<&str>, status: i32) -> Vec<Message> {
    let mut out: Vec<_> = reply
        .map(|text| Message::Reply(Reply(body(text))))
        .into_iter()
        .collect();
    out.extend([
        Message::OutputEnd(Source::Stdout),
        Message::OutputEnd(Source::Stderr),
        Message::Exited { status },
    ]);
    out
}

fn started() -> Vec<Message> {
    vec![Message::Delivered, Message::Acknowledged]
}

pub(crate) fn echo(message: Option<&Message>) -> Vec<Message> {
    let reply = match message {
        Some(Message::Call(_)) => Some("pong"),
        Some(Message::Cast(_)) => None,
        _ => return Vec::new(),
    };
    [started(), finished(reply, 0)].concat()
}

/// Accept a submission and hold it until `release`, then print and finish.
fn held(release: Arc<AtomicBool>) -> impl FnMut(Option<&Message>) -> Vec<Message> {
    let mut call = None;
    move |message| match message {
        Some(Message::Call(_) | Message::Cast(_)) => {
            call = Some(matches!(message, Some(Message::Call(_))));
            started()
        }
        _ if release.load(Ordering::Acquire) => {
            let Some(call) = call.take() else {
                return Vec::new();
            };
            let mut out = vec![
                Message::Output {
                    source: Source::Stdout,
                    sequence: 0,
                    body: body("line\n"),
                },
                Message::Output {
                    source: Source::Stderr,
                    sequence: 0,
                    body: body("warn\n"),
                },
            ];
            out.extend(finished(call.then_some("done"), 0));
            out
        }
        _ => {
            std::thread::sleep(Duration::from_millis(1));
            Vec::new()
        }
    }
}

fn scope(byte: u8) -> Scope {
    Scope {
        expected_application: tm_package::PackageDigest::from_bytes([byte; 48]),
        application: Some(tm_package::PackageDigest::from_bytes([byte; 48])),
        expected_boot_bundle: Some(tm_package::PackageDigest::from_bytes([2; 48])),
        boot_bundle: Some(tm_package::PackageDigest::from_bytes([2; 48])),
        policy: Some(tm_package::PackageDigest::from_bytes([3; 48])),
    }
}

struct Bed {
    root: PathBuf,
    socket: PathBuf,
    key: Vec<u8>,
    public: Vec<u8>,
    // One key with each right alone, and one with all three.
    submit: Signer,
    observe: Signer,
    stop: Signer,
    owner: Signer,
    /// Another key that may submit.
    second: Signer,
    enrolled: Box<Lookup>,
}

type Lookup = dyn Fn(&PackageDigest) -> Option<Enrolled> + Send + Sync;

/// A file key: tests never need the host's security hardware.
fn software_key() -> Signer {
    let pair = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).unwrap();
    Signer::load(pair.to_pkcs8v1().unwrap().as_ref()).unwrap()
}

impl Drop for Bed {
    fn drop(&mut self) {
        let _ = fs::set_permissions(&self.root, fs::Permissions::from_mode(0o700));
        let _ = fs::remove_dir_all(&self.root);
    }
}

type Served = Result<(), ColdFailure>;

struct StopOnPanic<'a>(&'a Bed);

impl Drop for StopOnPanic<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            let _ = stop_local(&self.0.as_stopper());
        }
    }
}

impl Bed {
    fn new() -> Self {
        let rng = SystemRandom::new();
        let mut nonce = [0; 6];
        rng.fill(&mut nonce).unwrap();
        let name: String = nonce.iter().map(|byte| format!("{byte:02x}")).collect();
        let root = std::env::temp_dir().join(format!("tms-{name}"));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        fs::DirBuilder::new()
            .mode(0o700)
            .create(root.join("run"))
            .unwrap();
        let key = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING)
            .and_then(|pair| pair.to_pkcs8v1())
            .unwrap()
            .as_ref()
            .to_vec();
        let public = PqdsaKeyPair::from_pkcs8(&ML_DSA_87_SIGNING, &key)
            .unwrap()
            .public_key()
            .as_ref()
            .to_vec();
        let [submit, observe, stop, owner, second] = std::array::from_fn(|_| software_key());
        let rights = |submit, observe, stop| Rights {
            submit,
            observe,
            stop,
        };
        let listed: Vec<_> = [
            ("sender", &submit, rights(true, false, false)),
            ("viewer", &observe, rights(false, true, false)),
            ("stopper", &stop, rights(false, false, true)),
            ("owner", &owner, rights(true, true, true)),
            ("second", &second, rights(true, false, false)),
        ]
        .map(|(name, key, rights)| {
            (
                PackageDigest::of(key.public_key()),
                Enrolled {
                    name: name.into(),
                    public_key: key.public_key().to_vec(),
                    rights,
                },
            )
        })
        .into();
        Self {
            socket: root.join("run/s"),
            root,
            key,
            public,
            submit,
            observe,
            stop,
            owner,
            second,
            enrolled: Box::new(move |id| {
                listed
                    .iter()
                    .find(|(known, _)| known == id)
                    .map(|(_, enrolled)| enrolled.clone())
            }),
        }
    }

    fn with<'a>(&'a self, signer: &'a Signer) -> LocalEndpoint<'a> {
        LocalEndpoint {
            socket: &self.socket,
            signer,
            host: PackageDigest::of(&self.public),
            run_id: RUN,
            application: scope(1).expected_application,
        }
    }

    fn endpoint(&self) -> LocalEndpoint<'_> {
        self.with(&self.submit)
    }

    fn as_stopper(&self) -> LocalEndpoint<'_> {
        self.with(&self.stop)
    }

    fn as_observer(&self) -> LocalEndpoint<'_> {
        self.with(&self.observe)
    }

    fn as_owner(&self) -> LocalEndpoint<'_> {
        self.with(&self.owner)
    }

    /// An owner that accepts `limit` submissions from the enrolled keys.
    fn counted(&self, limit: SubmissionLimit) -> LocalBrokerOptions<'_> {
        LocalBrokerOptions::new(limit).senders(Some(&*self.enrolled))
    }

    fn options(&self) -> LocalBrokerOptions<'_> {
        LocalBrokerOptions::new(SubmissionLimit::ONE)
            .until_stopped(true)
            .senders(Some(&*self.enrolled))
    }

    /// Serve on this thread while `client` talks to the socket.
    fn serve<'a, T: Send>(
        &'a self,
        guest: &mut Guest,
        peer: Option<&mut Guest>,
        contract: Option<MailboxContract>,
        options: LocalBrokerOptions<'a>,
        client: impl FnOnce() -> T + Send,
    ) -> (Served, Option<T>) {
        let (served, client) = self.serve_to_stop(guest, peer, contract, options, client);
        (served.map(|_| ()), client)
    }

    fn serve_to_stop<'a, T: Send>(
        &'a self,
        guest: &mut Guest,
        peer: Option<&mut Guest>,
        contract: Option<MailboxContract>,
        options: LocalBrokerOptions<'a>,
        client: impl FnOnce() -> T + Send,
    ) -> (Result<bool, ColdFailure>, Option<T>) {
        let (listening, wait) = channel();
        std::thread::scope(|threads| {
            let client = threads.spawn(move || {
                // A failed assertion must not leave an unbounded owner serving.
                let _guard = StopOnPanic(self);
                wait.recv().ok().map(|()| client())
            });
            let served = {
                let notify = move |_: &str, _| listening.send(()).map_err(io::Error::other);
                let resident = Resident {
                    primary: guest,
                    peer: peer
                        .map(|vm| PeerSession::granted(vm, PEER_RUN, scope(4)))
                        .transpose()
                        .unwrap(),
                    contract,
                    next_key: NextKey::start(&self.key),
                };
                serve(
                    resident,
                    RUN,
                    scope(1),
                    &self.root,
                    &self.key,
                    &self.socket,
                    options.on_listening(Some(&notify)),
                )
                .map(|end| {
                    if let Some(mut stopper) = end.requester {
                        local::send_stop_confirmed(&mut stopper, RUN).unwrap();
                    }
                    end.idle
                })
            };
            (served, client.join().unwrap())
        })
    }

    fn stop(&self) {
        assert!(matches!(
            stop_local(&self.as_stopper()).unwrap(),
            StopResult::Confirmed { .. }
        ));
    }

    fn receipt(&self, id: &str) -> VerifiedReceipt {
        let path = self.root.join(id).join("audit/execution.receipt");
        // An accepted Cast is answered before its terminal receipt commits.
        let deadline = Instant::now() + Duration::from_secs(5);
        while !path.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
        verify_receipt(&fs::read(path).unwrap(), &self.public, None).unwrap()
    }

    fn outcome(&self, id: &str) -> MailboxOutcome {
        match self.receipt(id).outcome() {
            Outcome::Mailbox(outcome) => outcome,
            other => panic!("not a mailbox receipt: {other:?}"),
        }
    }

    fn accepted(&self, input: &[u8]) -> String {
        match cast_local(&self.endpoint(), input).unwrap() {
            CastResult::Accepted { attempt_id } => attempt_id,
            other => panic!("{other:?}"),
        }
    }

    /// Accept a Cast and wait until it is the running invocation.
    fn running(&self, input: &[u8]) -> String {
        let id = self.accepted(input);
        // The fence removes the staged input after the invocation goes live.
        while self.root.join(&id).join("mailbox-input").exists() {
            std::thread::sleep(Duration::from_millis(1));
        }
        id
    }

    /// Send a signed request, and return the frame that would carry its body.
    fn raw(&self, operation: SignedOperation, body: &[u8]) -> (UnixStream, Vec<u8>) {
        let sealed = local::Sealed::new(&self.as_owner(), operation, body).unwrap();
        (self.send(&sealed.preamble, b""), sealed.field(body))
    }

    fn send(&self, preamble: &[u8], rest: &[u8]) -> UnixStream {
        let mut stream = UnixStream::connect(&self.socket).unwrap();
        stream.write_all(preamble).unwrap();
        stream.write_all(rest).unwrap();
        stream
    }
}

fn refused(reason: MailboxReason) -> MailboxOutcome {
    MailboxOutcome::Refused(reason)
}

fn unknown(reason: MailboxReason) -> MailboxOutcome {
    MailboxOutcome::Unknown(reason)
}

fn failed(reason: MailboxReason) -> MailboxOutcome {
    MailboxOutcome::Failed(reason)
}

#[test]
fn an_owner_refuses_open_directories_and_bad_routes() {
    let bed = Bed::new();
    let refuse = |options: LocalBrokerOptions<'_>, expected| {
        let mut guest = Guest::new(echo);
        let (served, _) = bed.serve(&mut guest, None, None, options, || ());
        assert_eq!(served, Err(expected));
        assert!(!bed.socket.exists());
    };
    let unavailable = ColdFailure::MailboxUnavailable;
    refuse(
        bed.options()
            .domain_event_socket(Some(Path::new("relative"))),
        unavailable,
    );
    let evidence = ColdFailure::EvidenceUnavailable;
    let absent = "f".repeat(32);
    refuse(bed.options().reconcile_fenced(Some(&absent)), evidence);
    refuse(bed.options().resume_pending(Some(&absent)), evidence);
    let parent = bed.socket.parent().unwrap();
    fs::set_permissions(parent, fs::Permissions::from_mode(0o750)).unwrap();
    refuse(bed.options(), unavailable);
}

#[test]
fn a_guest_that_cannot_start_is_not_offered_to_clients() {
    let bed = Bed::new();
    let mut guest = Guest::faulty(Fault::Begin);
    let (served, client) = bed.serve(&mut guest, None, None, bed.options(), || ());
    assert_eq!(served, Err(ColdFailure::ReadinessFailed));
    assert!(client.is_none());
}

#[test]
fn a_guest_that_leaves_at_readiness_gets_no_submission() {
    let bed = Bed::new();
    let mut guest = Guest::faulty(Fault::Unready);
    let (served, call) = bed.serve(&mut guest, None, None, bed.options(), || {
        call_local(&bed.endpoint(), b"ping")
    });
    assert_eq!(served, Err(ColdFailure::MailboxUnavailable));
    assert!(guest.correlation.is_none());
    // Recorded or refused, depending on which came first; never dispatched.
    if let Some(Ok(call)) = call {
        let reason = MailboxReason::Unavailable;
        assert!(
            [MailboxOutcome::Failed(reason), refused(reason)].contains(&call.outcome()),
            "{:?}",
            call.outcome()
        );
        assert_eq!(bed.outcome(call.attempt_id()), call.outcome());
    }
}

#[test]
fn local_clients_get_only_what_their_key_and_framing_allow() {
    let bed = Bed::new();
    let mut guest = Guest::new(echo);
    // The guest may split its frames arbitrarily.
    guest.fragment = 7;
    let (served, _) = bed.serve_to_stop(&mut guest, None, None, bed.options(), || {
        let reply = call_local(&bed.endpoint(), b"ping").unwrap();
        assert_eq!(reply.reply(), Some("pong"));
        assert_eq!(bed.outcome(reply.attempt_id()), MailboxOutcome::Replied);
        let cast = bed.accepted(b"ping");
        assert_eq!(bed.outcome(&cast), MailboxOutcome::Exited);

        // The observer grant neither submits nor cancels.
        let wrong = call_local(&bed.as_observer(), b"ping").unwrap();
        assert_eq!(wrong.outcome(), refused(MailboxReason::WrongCaller));
        assert!(matches!(
            cancel_local(&bed.as_observer(), &cast).unwrap(),
            CancelResult::Refused {
                reason: MailboxReason::WrongCaller,
                ..
            }
        ));
        // A finished invocation cannot be cancelled or watched.
        assert!(matches!(
            cancel_local(&bed.endpoint(), &cast).unwrap(),
            CancelResult::Refused {
                reason: MailboxReason::Conflict,
                ..
            }
        ));
        for (endpoint, reason) in [
            (bed.as_observer(), MailboxReason::Unavailable),
            (bed.endpoint(), MailboxReason::WrongCaller),
        ] {
            assert!(matches!(
                attach_local(&endpoint, &cast, |_| Ok(())).unwrap(),
                AttachResult::Refused { reason: got, .. } if got == reason
            ));
        }
        assert!(matches!(
            stop_local(&bed.endpoint()).unwrap(),
            StopResult::Refused {
                reason: MailboxReason::WrongCaller,
                ..
            }
        ));
        // Streaming needs both grants.
        let streamed = stream_call_local(&bed.endpoint(), b"ping", |_| Ok(())).unwrap();
        assert!(matches!(
            streamed,
            StreamCallResult::Ended { result, .. }
                if result.outcome() == refused(MailboxReason::WrongCaller)
        ));
        // And delivers the reply with both.
        let streamed = stream_call_local(&bed.as_owner(), b"ping", |_| Ok(())).unwrap();
        assert!(matches!(
            streamed,
            StreamCallResult::Ended { complete: true, result } if result.reply() == Some("pong")
        ));

        // Garbage is dropped without an answer: unknown operation, bad ids.
        let mut unknown = local::Sealed::new(&bed.as_owner(), SignedOperation::Call, b"")
            .unwrap()
            .preamble;
        // The operation follows the key ID, the domain and the suite.
        unknown[48 + 32] = 99;
        assert_eq!(bed.send(&unknown, b"").read(&mut [0]).unwrap_or(0), 0);
        for operation in [SignedOperation::Cancel, SignedOperation::Attach] {
            let (mut stream, field) = bed.raw(operation, &[b'z'; 32]);
            stream.write_all(&field).unwrap();
            assert_eq!(stream.read(&mut [0]).unwrap_or(0), 0);
        }
        // An oversize length is refused without reading the body.
        // The frame is a 32 byte salt and then the body.
        let too_long = u32::try_from(32 + MAX_BODY_LEN + 1).unwrap().to_be_bytes();
        let (mut stream, _) = bed.raw(SignedOperation::Call, b"");
        let mut phase = [0];
        stream.read_exact(&mut phase).unwrap();
        stream.write_all(&too_long).unwrap();
        stream.read_exact(&mut phase).unwrap();
        let result = local_result(&mut stream);
        assert_eq!(result, refused(MailboxReason::Oversized));
        // A truncated body is a protocol refusal.
        let (mut stream, _) = bed.raw(SignedOperation::Call, b"");
        stream.read_exact(&mut phase).unwrap();
        stream.write_all(&[0, 0, 0, 9, 1]).unwrap();
        stream.shutdown(std::net::Shutdown::Write).unwrap();
        stream.read_exact(&mut phase).unwrap();
        assert_eq!(
            local_result(&mut stream),
            refused(MailboxReason::InvalidProtocol)
        );
        // So is a signed control whose content never comes, which is on record:
        // the refusal it is answered with names its receipt.
        for operation in [
            SignedOperation::Stop,
            SignedOperation::Cancel,
            SignedOperation::Attach,
        ] {
            let (mut stream, _) = bed.raw(operation, b"");
            stream.shutdown(std::net::Shutdown::Write).unwrap();
            assert_eq!(stream.read(&mut phase).unwrap(), 1, "{operation:?}");
        }
        bed.stop();
    });
    assert_eq!(
        served,
        Ok(true),
        "a drained relay may request guest shutdown"
    );
}

/// Read the metadata of a final frame after its tag was consumed.
fn local_result(stream: &mut UnixStream) -> MailboxOutcome {
    #[derive(serde::Deserialize)]
    struct Meta {
        outcome: MailboxOutcome,
    }
    let mut length = [0; 4];
    stream.read_exact(&mut length).unwrap();
    let mut meta = vec![0; u32::from_be_bytes(length) as usize];
    stream.read_exact(&mut meta).unwrap();
    toml::from_slice::<Meta>(&meta).unwrap().outcome
}

#[test]
fn a_signed_contract_refuses_casts_and_input_or_reply_of_the_wrong_type() {
    let bed = Bed::new();
    let contract = MailboxContract {
        input: MailboxBodyType::Utf8,
        reply: MailboxBodyType::Empty,
    };
    let mut guest = Guest::new(echo);
    let (served, _) = bed.serve_to_stop(&mut guest, None, Some(contract), bed.options(), || {
        assert!(matches!(
            cast_local(&bed.endpoint(), b"ping").unwrap(),
            CastResult::Refused {
                reason: MailboxReason::InvalidProtocol,
                ..
            }
        ));
        let empty = call_local(&bed.endpoint(), b"").unwrap();
        assert_eq!(empty.outcome(), refused(MailboxReason::InvalidProtocol));
        // The guest's "pong" violates the signed empty reply and is withheld.
        let reply = call_local(&bed.endpoint(), b"ping").unwrap();
        assert_eq!(reply.outcome(), failed(MailboxReason::ResultWithheld));
        assert_eq!(reply.reply(), None);
        bed.stop();
    });
    assert_eq!(served, Ok(true), "withholding a reply does not undo exit");
}

#[test]
fn failed_exit_is_idle_but_a_successful_call_missing_its_reply_is_not() {
    for (status, reason, idle) in [
        (7, MailboxReason::GuestFailed, true),
        (0, MailboxReason::InvalidProtocol, false),
    ] {
        let bed = Bed::new();
        let mut guest = Guest::new(move |message| match message {
            Some(Message::Call(_)) => [started(), finished(None, status)].concat(),
            _ => Vec::new(),
        });
        let (served, _) = bed.serve_to_stop(&mut guest, None, None, bed.options(), || {
            let result = call_local(&bed.endpoint(), b"go").unwrap();
            assert_eq!(result.outcome(), failed(reason));
            bed.stop();
        });
        assert_eq!(served, Ok(idle));
    }
}

#[test]
fn guest_results_are_classified_without_trusting_the_guest() {
    let bed = Bed::new();
    let mut guest = Guest::new(|message| {
        let Some(Message::Call(Call(input))) = message else {
            return Vec::new();
        };
        let end = match input.as_bytes() {
            b"binary" => {
                let reply = Message::Reply(Reply(Body::from_slice(&[0xff]).unwrap()));
                [vec![reply], finished(None, 0)].concat()
            }
            b"exit" => finished(Some("partial"), 7),
            b"silent" => finished(None, 0),
            _ => [finished(Some("ok"), 0), vec![Message::Delivered]].concat(),
        };
        [started(), end].concat()
    });
    // Even trailing bytes in a separate transport read invalidate the exit.
    guest.fragment = 1;
    let (served, _) = bed.serve(&mut guest, None, None, bed.options(), || {
        for (input, expected) in [
            (&b"binary"[..], failed(MailboxReason::ResultWithheld)),
            (b"exit", failed(MailboxReason::GuestFailed)),
            (b"silent", failed(MailboxReason::InvalidProtocol)),
            // A frame after exit makes the whole exchange unknown.
            (b"trailing", unknown(MailboxReason::InvalidProtocol)),
        ] {
            let result = call_local(&bed.endpoint(), input).unwrap();
            assert_eq!(result.outcome(), expected, "{input:?}");
            assert_eq!(result.reply(), None);
        }
        // An unknown outcome halts the owner: nothing more is admitted.
        let _ = cast_local(&bed.endpoint(), b"more");
    });
    assert_eq!(served, Err(ColdFailure::MailboxUnavailable));
}

#[test]
fn every_transport_loss_is_unknown_and_halts_the_owner() {
    for (fault, reason) in [
        (Fault::Queue, MailboxReason::DeliveryUnknown),
        (Fault::Pump, MailboxReason::DeliveryUnknown),
        (Fault::Read, MailboxReason::DeliveryUnknown),
        (Fault::Closed, MailboxReason::DeliveryUnknown),
        (Fault::Garbage, MailboxReason::InvalidProtocol),
    ] {
        let bed = Bed::new();
        let mut guest = Guest::faulty(fault);
        if matches!(fault, Fault::Closed | Fault::Garbage) {
            // Nothing valid to read: only the loss or the corrupt bytes.
            guest.script = Box::new(|_| Vec::new());
        }
        let (served, _) = bed.serve(&mut guest, None, None, bed.options(), || {
            let result = call_local(&bed.endpoint(), b"ping").unwrap();
            assert_eq!(result.outcome(), unknown(reason));
            assert_eq!(bed.outcome(result.attempt_id()), unknown(reason));
        });
        assert_eq!(served, Err(ColdFailure::MailboxUnavailable));
    }
}

#[test]
fn a_bounded_run_stops_answering_after_its_refusal_budget() {
    let bed = Bed::new();
    let mut guest = Guest::new(echo);
    let options = bed.counted(SubmissionLimit::ONE);
    let (served, _) = bed.serve(&mut guest, None, None, options, || {
        for _ in 0..=REFUSAL_BUDGET {
            let result = call_local(&bed.as_observer(), b"x").unwrap();
            assert_eq!(result.outcome(), refused(MailboxReason::WrongCaller));
        }
    });
    assert_eq!(served, Err(ColdFailure::MailboxUnavailable));
}

#[test]
fn queued_work_is_bounded_cancellable_watchable_and_closed_by_stop() {
    let bed = Bed::new();
    let release = Arc::new(AtomicBool::new(false));
    let mut guest = Guest::new(held(release.clone()));
    let tapped = Mutex::new(String::new());
    let tap = |_, text: &str| {
        tapped.lock().unwrap().push_str(text);
        true
    };
    let options = bed.options().on_output(Some(&tap));
    let (served, _) = bed.serve_to_stop(&mut guest, None, None, options, || {
        let running = bed.running(b"1");
        std::thread::scope(|viewers| {
            let (seen, started) = channel();
            let (observer, id) = (bed.as_observer(), &running);
            let watcher = viewers.spawn(move || {
                let mut chunks = Vec::new();
                let result = attach_local(&observer, id, |event| {
                    match event {
                        LiveEvent::Started { .. } => seen.send(()).map_err(io::Error::other)?,
                        LiveEvent::Chunk { text, .. } => chunks.push(text),
                    }
                    Ok(())
                });
                (result.unwrap(), chunks)
            });
            started.recv().unwrap();
            assert!(matches!(
                attach_local(&bed.as_observer(), &running, |_| Ok(())).unwrap(),
                AttachResult::Refused {
                    reason: MailboxReason::QueueFull,
                    ..
                }
            ));
            let queued = [bed.accepted(b"2"), bed.accepted(b"3"), bed.accepted(b"4")];
            assert!(matches!(
                cast_local(&bed.endpoint(), b"5").unwrap(),
                CastResult::Refused {
                    reason: MailboxReason::QueueFull,
                    ..
                }
            ));
            assert!(matches!(
                cancel_local(&bed.endpoint(), &queued[0]).unwrap(),
                CancelResult::Cancelled
            ));
            assert_eq!(bed.outcome(&queued[0]), MailboxOutcome::Cancelled);
            release.store(true, Ordering::Release);
            let (result, chunks) = watcher.join().unwrap();
            assert!(
                !bed.receipt(&queued[0])
                    .events()
                    .contains(&Event::Mailbox(MailboxEvent::DispatchFenced))
            );
            assert!(matches!(
                result,
                AttachResult::Ended {
                    complete: true,
                    outcome: MailboxOutcome::Exited
                }
            ));
            assert_eq!(chunks, ["line\n", "warn\n"]);
            for id in &queued[1..] {
                assert_eq!(bed.outcome(id), MailboxOutcome::Exited);
            }
            // Cancelled entries retain their channel slot until dispatch drains
            // them. A completed Call is a barrier past those entries.
            assert_eq!(
                call_local(&bed.endpoint(), b"barrier").unwrap().reply(),
                Some("done")
            );
            release.store(false, Ordering::Release);
            let recovered = bed.running(b"recovered");
            let waiting = (0..MAX_OUTSTANDING - 1)
                .map(|_| bed.accepted(b"waiting"))
                .collect::<Vec<_>>();
            assert!(matches!(
                cast_local(&bed.endpoint(), b"full").unwrap(),
                CastResult::Refused {
                    reason: MailboxReason::QueueFull,
                    ..
                }
            ));
            release.store(true, Ordering::Release);
            assert_eq!(bed.outcome(&recovered), MailboxOutcome::Exited);
            for id in waiting {
                assert_eq!(bed.outcome(&id), MailboxOutcome::Exited);
            }
        });
        // Stop: the running invocation is interrupted, waiting ones never dispatch.
        release.store(false, Ordering::Release);
        let running = bed.running(b"6");
        let (watching, started) = channel();
        std::thread::scope(|callers| {
            let viewer = callers.spawn(|| {
                attach_local(&bed.as_observer(), &running, |_| {
                    watching.send(()).map_err(io::Error::other)
                })
                .unwrap()
            });
            started.recv().unwrap();
            let waiting = bed.accepted(b"7");
            let call = callers.spawn(|| call_local(&bed.endpoint(), b"8").unwrap());
            // The Call is queued once its durable input appears.
            while fs::read_dir(&bed.root)
                .unwrap()
                .filter(|entry| {
                    entry
                        .as_ref()
                        .unwrap()
                        .path()
                        .join("mailbox-input")
                        .exists()
                })
                .count()
                < 2
            {
                std::thread::sleep(Duration::from_millis(1));
            }
            bed.stop();
            assert_eq!(
                call.join().unwrap().outcome(),
                failed(MailboxReason::Unavailable)
            );
            viewer.join().unwrap();
            assert_eq!(bed.outcome(&running), unknown(MailboxReason::Interrupted));
            assert_eq!(bed.outcome(&waiting), failed(MailboxReason::Unavailable));
        });
    });
    assert_eq!(
        served,
        Ok(false),
        "an interrupted invocation requires destruction"
    );
    assert!(tapped.lock().unwrap().contains("line\nwarn\n"));
}

#[test]
fn cancellation_after_the_dispatch_fence_cannot_revoke_work() {
    let bed = Bed::new();
    let release = Arc::new(AtomicBool::new(false));
    let (dispatch, dispatched) = channel();
    let mut script = held(release.clone());
    let mut guest = Guest::new(move |message| {
        if matches!(message, Some(Message::Cast(_))) {
            dispatch.send(()).unwrap();
        }
        script(message)
    });
    let bed = &bed;
    let (served, _) = bed.serve(&mut guest, None, None, bed.options(), move || {
        let id = bed.accepted(b"fenced");
        // Receipt of guest input proves that the durable fence won; no sleeps
        // or concurrent journal writers are needed to order this boundary.
        dispatched.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(matches!(
            cancel_local(&bed.endpoint(), &id).unwrap(),
            CancelResult::Refused {
                reason: MailboxReason::Conflict,
                ..
            }
        ));
        release.store(true, Ordering::Release);
        let receipt = bed.receipt(&id);
        assert_eq!(receipt.outcome(), Outcome::Mailbox(MailboxOutcome::Exited));
        assert_eq!(
            receipt
                .events()
                .iter()
                .filter(|event| **event == Event::Mailbox(MailboxEvent::DispatchFenced))
                .count(),
            1
        );
        bed.stop();
    });
    assert_eq!(served, Ok(()));
}

#[test]
fn a_call_client_disconnect_after_dispatch_does_not_cancel_work() {
    let bed = Bed::new();
    let release = Arc::new(AtomicBool::new(false));
    let (dispatch, dispatched) = channel();
    let mut script = held(release.clone());
    let mut guest = Guest::new(move |message| {
        if matches!(message, Some(Message::Call(_))) {
            dispatch.send(()).unwrap();
        }
        script(message)
    });
    let bed = &bed;
    let (served, _) = bed.serve(&mut guest, None, None, bed.options(), move || {
        let (mut caller, field) = bed.raw(SignedOperation::Call, b"x");
        let mut phase = [0];
        caller.read_exact(&mut phase).unwrap();
        assert_eq!(phase[0], local::SEND_BODY);
        caller.write_all(&field).unwrap();
        dispatched.recv_timeout(Duration::from_secs(5)).unwrap();
        // This is the only attempt so far, and it has reached the guest.
        let id = fs::read_dir(&bed.root)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .find(|path| path.join("audit").is_dir())
            .unwrap()
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        drop(caller);
        release.store(true, Ordering::Release);
        let receipt = bed.receipt(&id);
        assert_eq!(receipt.outcome(), Outcome::Mailbox(MailboxOutcome::Replied));
        assert!(
            receipt
                .events()
                .contains(&Event::Mailbox(MailboxEvent::DispatchFenced))
        );
        assert_eq!(
            call_local(&bed.endpoint(), b"still serving")
                .unwrap()
                .reply(),
            Some("done")
        );
        bed.stop();
    });
    assert_eq!(served, Ok(()));
}

#[test]
fn a_viewer_that_hangs_up_or_sends_input_never_affects_the_invocation() {
    let bed = Bed::new();
    let release = Arc::new(AtomicBool::new(false));
    let mut guest = Guest::new(held(release.clone()));
    let (served, _) = bed.serve(&mut guest, None, None, bed.options(), || {
        let running = bed.running(b"1");
        let observe = |id: &str| {
            let sealed =
                local::Sealed::new(&bed.as_observer(), SignedOperation::Attach, id.as_bytes())
                    .unwrap();
            let mut stream = bed.send(&sealed.preamble, &sealed.field(id.as_bytes()));
            let mut start = [0; 49];
            stream.read_exact(&mut start).unwrap();
            stream
        };
        // A talking viewer is dropped, so another one is admitted.
        let mut talker = observe(&running);
        talker.write_all(b"x").unwrap();
        let gone = observe(&running);
        assert_eq!(talker.read(&mut [0]).unwrap_or(0), 0);
        // This one leaves before the output and terminal event are written.
        drop(gone);
        release.store(true, Ordering::Release);
        assert_eq!(bed.outcome(&running), MailboxOutcome::Exited);
        bed.stop();
    });
    assert_eq!(served, Ok(()));
}

/// A primary that proposes one peer submission and reports the host's decision.
fn proposer(request: PeerRequest) -> impl FnMut(Option<&Message>) -> Vec<Message> + 'static {
    move |message| match message {
        Some(Message::Call(_)) => [started(), vec![Message::PeerRequest(request.clone())]].concat(),
        Some(Message::PeerResult(result)) => {
            let text = match result {
                PeerResult::Replied(Reply(reply)) => {
                    String::from_utf8(reply.as_bytes().to_vec()).unwrap()
                }
                other => format!("{other:?}"),
            };
            finished(Some(&text), 0)
        }
        _ => Vec::new(),
    }
}

fn address(workload_byte: u8, epoch_of: &str) -> PeerAddress {
    PeerAddress {
        workload: WorkloadId([workload_byte; 16]),
        epoch: Epoch(epoch(local::read_attempt(&mut epoch_of.as_bytes()).unwrap()).unwrap()),
    }
}

fn to_peer(destination: PeerAddress, cast: bool) -> PeerRequest {
    PeerRequest {
        destination,
        invocation: if cast {
            PeerInvocation::Cast(Cast(body("peer input")))
        } else {
            PeerInvocation::Call(Call(body("peer input")))
        },
    }
}

#[test]
fn peer_proposals_reach_only_the_granted_incarnation() {
    for (request, peer_script, reply) in [
        (to_peer(address(4, PEER_RUN), false), 0, "pong"),
        (to_peer(address(4, PEER_RUN), false), 1, "Failed"),
        (to_peer(address(4, PEER_RUN), true), 0, "Accepted"),
        (to_peer(address(9, PEER_RUN), false), 0, "Denied"),
        (to_peer(address(4, RUN), false), 0, "StaleEpoch"),
    ] {
        let bed = Bed::new();
        let reached = Arc::new(AtomicUsize::new(0));
        let expected = usize::from(matches!(reply, "pong" | "Failed" | "Accepted"));
        let count = reached.clone();
        let mut peer = Guest::new(move |message| {
            if message.is_none() {
                return Vec::new();
            }
            count.fetch_add(1, Ordering::SeqCst);
            if peer_script == 0 {
                echo(message)
            } else {
                [started(), finished(None, 1)].concat()
            }
        });
        let mut guest = Guest::new(proposer(request.clone()));
        let (served, _) = bed.serve(&mut guest, Some(&mut peer), None, bed.options(), || {
            let result = call_local(&bed.endpoint(), b"go").unwrap();
            assert_eq!(result.reply(), Some(reply));
            // A Cast is accepted before the peer receives it, and a stop cancels it.
            let deadline = Instant::now() + Duration::from_secs(5);
            while reached.load(Ordering::SeqCst) < expected && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(1));
            }
            bed.stop();
        });
        assert_eq!(served, Ok(()));
        assert_eq!(reached.load(Ordering::SeqCst), expected, "{reply}");
    }
}

#[test]
fn peer_work_is_refused_without_capacity_and_halts_when_unknown() {
    // The bounded run has spent its only admission on the primary Call.
    let bed = Bed::new();
    let mut peer = Guest::new(echo);
    let mut guest = Guest::new(proposer(to_peer(address(4, PEER_RUN), false)));
    let options = bed.counted(SubmissionLimit::ONE);
    let (served, _) = bed.serve(&mut guest, Some(&mut peer), None, options, || {
        let result = call_local(&bed.endpoint(), b"go").unwrap();
        assert_eq!(result.reply(), Some("QueueFull"));
    });
    assert_eq!(served, Ok(()));

    // A peer that is lost makes the proposal unknown and halts the owner.
    for cast in [false, true] {
        let bed = Bed::new();
        let mut peer = Guest::faulty(Fault::Pump);
        let mut guest = Guest::new(proposer(to_peer(address(4, PEER_RUN), cast)));
        let (served, _) = bed.serve(&mut guest, Some(&mut peer), None, bed.options(), || {
            let result = call_local(&bed.endpoint(), b"go").unwrap();
            assert_eq!(
                result.reply(),
                Some(if cast { "Accepted" } else { "Unknown" })
            );
        });
        assert_eq!(served, Err(ColdFailure::MailboxUnavailable));
    }
}

#[test]
fn queued_peer_work_never_runs_once_the_primary_is_lost() {
    let bed = Bed::new();
    let mut peer = Guest::new(|_| panic!("a halted owner delivered a peer Cast"));
    let mut propose = proposer(to_peer(address(4, PEER_RUN), true));
    let mut guest = Guest::new(move |message| match message {
        Some(Message::PeerResult(_)) => finished(None, 0)
            .into_iter()
            .chain([Message::Delivered])
            .collect(),
        other => propose(other),
    });
    let (served, _) = bed.serve(&mut guest, Some(&mut peer), None, bed.options(), || {
        let result = call_local(&bed.endpoint(), b"go").unwrap();
        assert_eq!(result.outcome(), unknown(MailboxReason::InvalidProtocol));
    });
    assert_eq!(served, Err(ColdFailure::MailboxUnavailable));
}

#[test]
fn interrupting_a_peer_cast_prevents_clean_stop_after_the_primary_replied() {
    let bed = Bed::new();
    let (dispatch, active) = channel();
    let mut peer = Guest::new(move |message| match message {
        Some(Message::Cast(_)) => {
            dispatch.send(()).unwrap();
            started()
        }
        _ => Vec::new(),
    });
    let mut guest = Guest::new(proposer(to_peer(address(4, PEER_RUN), true)));
    let (served, _) = bed.serve_to_stop(&mut guest, Some(&mut peer), None, bed.options(), {
        let bed = &bed;
        move || {
            let result = call_local(&bed.endpoint(), b"go").unwrap();
            assert_eq!(result.reply(), Some("Accepted"));
            active.recv_timeout(Duration::from_secs(5)).unwrap();
            bed.stop();
        }
    });
    assert_eq!(served, Ok(false));
}

#[test]
fn a_guest_learns_only_its_task_reference_and_exports_only_with_a_grant() {
    let bed = Bed::new();
    let collector_path = bed.root.join("run/c");
    let collector = UnixDatagram::bind(&collector_path).unwrap();
    for (route, grant, expected) in [
        (1, true, DomainResult::Queued),
        (2, true, DomainResult::Denied),
        (1, false, DomainResult::Denied),
    ] {
        let seen = Arc::new(Mutex::new(None));
        let record = seen.clone();
        let mut guest = Guest::new(move |message| match message {
            Some(Message::Call(_)) => [started(), vec![Message::TaskRefRequest]].concat(),
            Some(Message::TaskRef(task)) => {
                record.lock().unwrap().replace((*task, None));
                vec![Message::DomainEvent(
                    DomainEvent::new(route, b"schema", b"claim").unwrap(),
                )]
            }
            Some(Message::DomainResult(result)) => {
                record.lock().unwrap().as_mut().unwrap().1 = Some(*result);
                finished(Some("ok"), 0)
            }
            _ => Vec::new(),
        });
        let options = bed
            .options()
            .domain_event_socket(grant.then_some(collector_path.as_path()));
        let (served, id) = bed.serve(&mut guest, None, None, options, || {
            let result = call_local(&bed.endpoint(), b"go").unwrap();
            bed.stop();
            result.attempt_id().to_owned()
        });
        assert_eq!(served, Ok(()));
        let (task, result): ([u8; TASK_REF_LEN], _) = seen.lock().unwrap().take().unwrap();
        assert_eq!(task.as_slice(), id.unwrap().as_bytes());
        assert_eq!(result, Some(expected));
    }
    // A granted collector that has gone is reported, not silently dropped.
    let gone_path = bed.root.join("run/g");
    let gone = UnixDatagram::bind(&gone_path).unwrap();
    let outcome = Arc::new(Mutex::new(None));
    let record = outcome.clone();
    let mut guest = Guest::new(move |message| match message {
        Some(Message::Call(_)) => {
            let event = DomainEvent::new(1, b"schema", b"claim").unwrap();
            [started(), vec![Message::DomainEvent(event)]].concat()
        }
        Some(Message::DomainResult(result)) => {
            record.lock().unwrap().replace(*result);
            finished(Some("ok"), 0)
        }
        _ => Vec::new(),
    });
    let options = bed.options().domain_event_socket(Some(&gone_path));
    let (served, _) = bed.serve(&mut guest, None, None, options, || {
        drop(gone);
        call_local(&bed.endpoint(), b"go").unwrap();
        bed.stop();
    });
    assert_eq!(served, Ok(()));
    assert_eq!(*outcome.lock().unwrap(), Some(DomainResult::Unavailable));

    let mut datagram = [0; 4096];
    let length = collector.recv(&mut datagram).unwrap();
    assert!(datagram[..length].starts_with(b"TME1"));
    collector.set_nonblocking(true).unwrap();
    assert!(
        collector.recv(&mut datagram).is_err(),
        "only one export was granted"
    );
}

#[test]
fn unwritable_evidence_stops_the_owner_instead_of_acting_unrecorded() {
    let absent = "f".repeat(32);
    let seal = |bed: &Bed| {
        fs::set_permissions(&bed.root, fs::Permissions::from_mode(0o500)).unwrap();
    };
    // Submission, stop, cancellation, attachment and refusal each need a record.
    for operation in 0..5 {
        let bed = Bed::new();
        let mut guest = Guest::new(echo);
        let (served, _) = bed.serve(&mut guest, None, None, bed.options(), || {
            seal(&bed);
            match operation {
                0 => assert!(call_local(&bed.endpoint(), b"x").is_err()),
                1 => assert!(matches!(
                    stop_local(&bed.as_stopper()),
                    Ok(StopResult::Unconfirmed)
                )),
                2 => assert!(cancel_local(&bed.endpoint(), &absent).is_err()),
                3 => assert!(matches!(
                    attach_local(&bed.as_observer(), &absent, |_| Ok(())),
                    Ok(AttachResult::Incomplete)
                )),
                _ => assert!(call_local(&bed.as_observer(), b"x").is_err()),
            }
        });
        assert_eq!(served, Err(ColdFailure::EvidenceUnavailable), "{operation}");
    }
}

#[test]
fn a_dispatch_fence_that_cannot_commit_releases_no_input() {
    for stop in [false, true] {
        let bed = Bed::new();
        let release = Arc::new(AtomicBool::new(false));
        let mut guest = Guest::new(held(release.clone()));
        let (served, queued) = bed.serve(&mut guest, None, None, bed.options(), || {
            bed.accepted(b"1");
            let queued = bed.accepted(b"2");
            fs::remove_file(bed.root.join(&queued).join("audit/journal.audit")).unwrap();
            if stop {
                // A failed shutdown must not claim a confirmed stop.
                assert!(matches!(
                    stop_local(&bed.as_stopper()),
                    Ok(StopResult::Unconfirmed)
                ));
            } else {
                release.store(true, Ordering::Release);
            }
            queued
        });
        assert_eq!(served, Err(ColdFailure::EvidenceUnavailable));
        let queued = bed.root.join(queued.unwrap());
        assert!(!queued.join("audit/execution.receipt").exists());
    }
}

#[test]
fn a_peer_cast_whose_fence_cannot_commit_is_never_delivered() {
    let bed = Bed::new();
    let mut peer = Guest::new(|_| panic!("unfenced input reached the peer"));
    let mut propose = proposer(to_peer(address(4, PEER_RUN), true));
    let root = bed.root.clone();
    let mut guest = Guest::new(move |message| {
        if let Some(Message::PeerResult(_)) = message {
            // The only staged input left belongs to the accepted peer Cast.
            for entry in fs::read_dir(&root).unwrap() {
                let path = entry.unwrap().path();
                if path.join("mailbox-input").exists() {
                    fs::remove_file(path.join("audit/journal.audit")).unwrap();
                }
            }
        }
        propose(message)
    });
    let (served, _) = bed.serve(&mut guest, Some(&mut peer), None, bed.options(), || {
        let result = call_local(&bed.endpoint(), b"go").unwrap();
        assert_eq!(result.reply(), Some("Accepted"));
    });
    assert_eq!(served, Err(ColdFailure::EvidenceUnavailable));
}

fn stage(bed: &Bed, epoch: u64) -> CommittedSubmission {
    let request = MailboxRequest {
        workload_id: [1; 16],
        original_epoch: epoch,
        current_epoch: epoch,
        message_id: [2; 16],
        sender: None,
        kind: InvocationKind::Call,
        verified_run: None,
        origin_attempt: None,
    };
    CommittedSubmission::stage(&bed.root, &bed.key, scope(1), request, body("x")).unwrap()
}

#[test]
fn read_failure_after_exit_leaves_the_reply_unconfirmed() {
    let bed = Bed::new();
    // Echo supplies a reply, both output ends and a successful exit. Only the
    // final read to check for trailing bytes fails.
    let done = native::exchange(
        &mut Guest::faulty(Fault::ReadWhenDrained),
        stage(&bed, 1).fence().unwrap(),
        &OutputInspector::new(&[]).unwrap(),
        || false,
        |_| {},
    )
    .unwrap();
    let expected = unknown(MailboxReason::DeliveryUnknown);
    assert_eq!(done.outcome, expected);
    assert!(done.reply.is_none());
    assert!(!done.output_complete);
    assert!(!done.idle);

    let receipt = bed.receipt(&done.attempt_id);
    assert_eq!(receipt.outcome(), Outcome::Mailbox(expected));
    assert!(
        receipt
            .events()
            .contains(&Event::Mailbox(MailboxEvent::ReplyObserved))
    );
    assert!(!receipt.events().iter().any(|event| matches!(
        event,
        Event::Mailbox(MailboxEvent::ChildExited(_) | MailboxEvent::Output(_))
    )));
}

#[test]
fn a_domain_export_without_a_durable_fence_never_reaches_the_collector() {
    let bed = Bed::new();
    let path = bed.root.join("run/c");
    let receiver = UnixDatagram::bind(&path).unwrap();
    receiver.set_nonblocking(true).unwrap();
    let collector = native::Collector::connect(&path).unwrap();
    let attempt = stage(&bed, 1).fence().unwrap();
    let audit = bed.root.join(attempt.attempt_id()).join("audit");
    let log = audit.join("journal.audit");
    let mut guest = Guest::new(move |message| match message {
        Some(Message::Call(_)) => [started(), vec![Message::TaskRefRequest]].concat(),
        Some(Message::TaskRef(_)) => {
            // The next commit would fence the export.
            fs::remove_file(&log).unwrap();
            vec![Message::DomainEvent(
                DomainEvent::new(1, b"s", b"x").unwrap(),
            )]
        }
        Some(_) => panic!("unexpected response after the export fence failed"),
        None => Vec::new(),
    });
    let result = native::exchange_with_effects(
        &mut guest,
        attempt,
        &OutputInspector::new(&[]).unwrap(),
        || false,
        |_| {},
        native::Effects {
            collector: Some(&collector),
            model: None,
            peer: |_: &str, _| Ok(native::PeerDecision::denied()),
            reply_type: None,
        },
    );
    assert!(matches!(result, Err(Error::Io(e)) if e.kind() == io::ErrorKind::NotFound));
    assert_eq!(
        receiver.recv(&mut [0]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert!(!audit.join("execution.receipt").exists());
}

#[test]
fn an_exchange_refuses_a_spent_frame_and_checks_its_bounds_before_each_effect() {
    let bed = Bed::new();
    let policy = OutputInspector::new(&[]).unwrap();

    let mut spent = stage(&bed, 1).fence().unwrap();
    assert!(spent.take_frame().is_some());
    assert!(spent.take_frame().is_none());
    let mut guest = Guest::new(echo);
    assert!(matches!(
        native::exchange(&mut guest, spent, &policy, || false, |_| {}),
        Err(Error::Format)
    ));

    // A proposal sent before the host finished writing the input is a violation.
    let mut early = Guest::new(|_| Vec::new());
    early.accept = 1;
    early.correlation = Some(Correlation {
        workload: WorkloadId([1; 16]),
        epoch: Epoch(NonZeroU64::MIN),
        message: tm_contract::mailbox::MessageId([2; 16]),
    });
    early.emit([started(), vec![Message::TaskRefRequest]].concat());
    let done = native::exchange(
        &mut early,
        stage(&bed, 1).fence().unwrap(),
        &policy,
        || false,
        |_| {},
    )
    .unwrap();
    assert_eq!(done.outcome, unknown(MailboxReason::InvalidProtocol));

    // Interruption or expiry between receipt and effect withholds the effect.
    let proposer = || {
        Guest::new(|message| match message {
            Some(Message::Call(_)) => [started(), vec![Message::TaskRefRequest]].concat(),
            Some(_) => panic!("effect after the bound"),
            None => Vec::new(),
        })
    };
    let polled = std::cell::Cell::new(false);
    let done = native::exchange(
        &mut proposer(),
        stage(&bed, 1).fence().unwrap(),
        &policy,
        || polled.replace(true),
        |_| {},
    )
    .unwrap();
    assert_eq!(done.outcome, unknown(MailboxReason::Interrupted));
    // The wrapper has no peer grants: a proposal is answered as denied.
    let denied = Arc::new(Mutex::new(None));
    let record = denied.clone();
    let mut ungranted = Guest::new(move |message| match message {
        Some(Message::Call(_)) => [
            started(),
            vec![Message::PeerRequest(to_peer(address(4, PEER_RUN), false))],
        ]
        .concat(),
        Some(Message::PeerResult(decision)) => {
            record.lock().unwrap().replace(decision.clone());
            finished(Some("ok"), 0)
        }
        _ => Vec::new(),
    });
    let done = native::exchange(
        &mut ungranted,
        stage(&bed, 1).fence().unwrap(),
        &policy,
        || false,
        |_| {},
    )
    .unwrap();
    assert_eq!(done.outcome, MailboxOutcome::Replied);
    assert_eq!(*denied.lock().unwrap(), Some(PeerResult::Denied));
}

#[test]
fn resumption_accepts_only_an_exact_private_staged_input() {
    let bed = Bed::new();
    let grant = hmac::Key::new(hmac::HMAC_SHA256, b"grant");
    let resume = |id: &str| {
        CommittedSubmission::resume(&bed.root, id, &bed.key, scope(1), 1, &grant).map(|_| ())
    };
    assert!(matches!(resume("short"), Err(Error::Format)));
    let not_a_directory = "a".repeat(32);
    fs::write(bed.root.join(&not_a_directory), b"").unwrap();
    assert!(matches!(resume(&not_a_directory), Err(Error::Format)));
    let id = "b".repeat(32);
    fs::create_dir_all(bed.root.join(&id).join("mailbox-input")).unwrap();
    assert!(matches!(resume(&id), Err(Error::Format)));
    let input = bed.root.join(&id).join("mailbox-input");
    fs::remove_dir(&input).unwrap();
    for (bytes, expected) in [
        (vec![0; 31], "format"),
        (vec![0; 32 + MAX_BODY_LEN + 1], "format"),
        (vec![0; 40], "integrity"),
    ] {
        fs::write(&input, bytes).unwrap();
        let error = resume(&id).unwrap_err();
        assert_eq!(
            matches!(error, Error::Integrity),
            expected == "integrity",
            "{error:?}"
        );
    }
}

#[test]
fn an_input_reserved_ahead_resumes_like_any_other_and_is_never_written_over() {
    let bed = Bed::new();
    let grant = hmac::Key::new(hmac::HMAC_SHA256, b"grant");
    // Shorter and longer than what is reserved.
    for text in ["late".to_owned(), "x".repeat(5000)] {
        let [_, message] = crate::launch::evidence::reserve(&bed.root, &bed.key, |_| {}).unwrap();
        let stage = |text: &str| {
            let request = MailboxRequest {
                workload_id: [3; 16],
                original_epoch: 1,
                current_epoch: 1,
                message_id: [2; 16],
                sender: None,
                kind: InvocationKind::Cast,
                verified_run: None,
                origin_attempt: None,
            };
            CommittedSubmission::stage_input(
                &bed.root,
                &bed.key,
                scope(1),
                request,
                None,
                body(text),
                Some(&grant),
                Some(message.clone()),
            )
            .map(|staged| staged.attempt_id().to_owned())
        };
        assert_eq!(stage(&text).unwrap(), message.0);
        let input = bed.root.join(&message.0).join("mailbox-input");
        let held = fs::read(&input).unwrap();
        assert_eq!(held[32..], *text.as_bytes());
        assert!(matches!(stage("another"), Err(Error::Integrity)));
        assert_eq!(fs::read(&input).unwrap(), held);
        CommittedSubmission::resume(&bed.root, &message.0, &bed.key, scope(1), 2, &grant).unwrap();
    }
}

/// A primary that holds its Call until `release`, then proposes to the peer.
fn late_proposer(
    release: Arc<AtomicBool>,
) -> impl FnMut(Option<&Message>) -> Vec<Message> + 'static {
    let mut propose = proposer(to_peer(address(4, PEER_RUN), false));
    let mut waiting = false;
    move |message| match message {
        Some(Message::Call(_)) => {
            waiting = true;
            started()
        }
        None if waiting && release.load(Ordering::Acquire) => {
            waiting = false;
            vec![Message::PeerRequest(to_peer(address(4, PEER_RUN), false))]
        }
        None => {
            std::thread::sleep(Duration::from_millis(1));
            Vec::new()
        }
        other => propose(other),
    }
}

#[test]
fn a_halted_owner_ends_the_call_it_can_no_longer_be_asked_to_stop() {
    let bed = Bed::new();
    // A guest that takes the Call and never answers it.
    let mut guest = Guest::new(held(Arc::new(AtomicBool::new(false))));
    let (served, _) = bed.serve(&mut guest, None, None, bed.options(), || {
        std::thread::scope(|callers| {
            let call = callers.spawn(|| call_local(&bed.endpoint(), b"go").unwrap());
            while fs::read_dir(&bed.root).unwrap().count() < 2 {
                std::thread::sleep(Duration::from_millis(1));
            }
            // Admission cannot record a refusal, so it halts and takes no more Stops.
            fs::set_permissions(&bed.root, fs::Permissions::from_mode(0o500)).unwrap();
            assert!(call_local(&bed.as_observer(), b"x").is_err());
            assert_eq!(call.join().unwrap().reply(), None);
        });
    });
    assert_eq!(served, Err(ColdFailure::EvidenceUnavailable));
}

#[test]
fn an_owner_that_lost_its_peer_still_takes_a_stop() {
    let bed = Bed::new();
    let mut peer = Guest::faulty(Fault::Pump);
    // The primary hears its peer is lost and then never answers.
    let mut guest = Guest::new(|message| match message {
        Some(Message::Call(_)) => [
            started(),
            vec![Message::PeerRequest(to_peer(address(4, PEER_RUN), false))],
        ]
        .concat(),
        _ => {
            std::thread::sleep(Duration::from_millis(1));
            Vec::new()
        }
    });
    let (_, stop) = bed.serve(&mut guest, Some(&mut peer), None, bed.options(), || {
        std::thread::scope(|callers| {
            let call = callers.spawn(|| call_local(&bed.endpoint(), b"go").unwrap());
            // The proposal is sealed once the owner knows the peer is gone.
            std::thread::sleep(Duration::from_millis(500));
            let stop = stop_local(&bed.as_stopper()).unwrap();
            call.join().unwrap();
            stop
        })
    });
    assert!(stop.is_some(), "the owner never answered Stop");
}

#[test]
fn a_reader_that_leaves_ends_an_owner_that_serves_until_stopped() {
    let bed = Bed::new();
    // This guest writes output, which the reader refuses.
    let mut guest = Guest::new(held(Arc::new(AtomicBool::new(true))));
    let tap = |_, _: &str| false;
    let options = bed.options().on_output(Some(&tap));
    let (served, _) = bed.serve(&mut guest, None, None, options, || {
        call_local(&bed.endpoint(), b"go").unwrap()
    });
    assert_eq!(served, Ok(()));
}

#[test]
fn a_client_that_leaves_before_it_is_accepted_does_not_end_the_owner() {
    let bed = Bed::new();
    let release = Arc::new(AtomicBool::new(false));
    let mut guest = Guest::new(held(release.clone()));
    let (served, _) = bed.serve(&mut guest, None, None, bed.options(), || {
        std::thread::scope(|callers| {
            let call = callers.spawn(|| call_local(&bed.endpoint(), b"go").unwrap());
            while fs::read_dir(&bed.root).unwrap().count() < 2 {
                std::thread::sleep(Duration::from_millis(1));
            }
            for _ in 0..32 {
                drop(UnixStream::connect(&bed.socket).unwrap());
            }
            std::thread::sleep(Duration::from_millis(100));
            release.store(true, Ordering::Release);
            assert_eq!(call.join().unwrap().reply(), Some("done"));
        });
        bed.stop();
    });
    assert_eq!(served, Ok(()));
}

#[test]
fn an_owner_its_own_process_gives_up_on_ends_without_the_socket() {
    let bed = Bed::new();
    let mut guest = Guest::new(echo);
    let abandon = AtomicBool::new(false);
    let options = bed.options().abandon(Some(&abandon));
    let (served, _) = bed.serve(&mut guest, None, None, options, || {
        abandon.store(true, Ordering::Release);
    });
    assert_eq!(served, Err(ColdFailure::MailboxUnavailable));
}

#[test]
fn a_full_or_halted_owner_grants_no_new_peer_work() {
    // Every slot is taken by queued work.
    let bed = Bed::new();
    let release = Arc::new(AtomicBool::new(false));
    let mut peer = Guest::new(|_| panic!("a full owner reached the peer"));
    let mut guest = Guest::new(late_proposer(release.clone()));
    let (served, _) = bed.serve(&mut guest, Some(&mut peer), None, bed.options(), || {
        std::thread::scope(|callers| {
            let call = callers.spawn(|| call_local(&bed.endpoint(), b"go").unwrap());
            while fs::read_dir(&bed.root).unwrap().count() < 2 {
                std::thread::sleep(Duration::from_millis(1));
            }
            for _ in 1..MAX_OUTSTANDING {
                bed.accepted(b"queued");
            }
            release.store(true, Ordering::Release);
            assert_eq!(call.join().unwrap().reply(), Some("QueueFull"));
        });
        // The queued Casts end the guest's scripted behaviour; stop clears them.
        bed.stop();
    });
    assert!(matches!(
        served,
        Ok(()) | Err(ColdFailure::MailboxUnavailable)
    ));

    // The intake lost its evidence store, so the owner is already halting.
    let bed = Bed::new();
    let release = Arc::new(AtomicBool::new(false));
    let mut peer = Guest::new(|_| panic!("a halted owner reached the peer"));
    let mut guest = Guest::new(late_proposer(release.clone()));
    let (served, _) = bed.serve(&mut guest, Some(&mut peer), None, bed.options(), || {
        std::thread::scope(|callers| {
            let call = callers.spawn(|| call_local(&bed.endpoint(), b"go"));
            while fs::read_dir(&bed.root).unwrap().count() < 2 {
                std::thread::sleep(Duration::from_millis(1));
            }
            fs::set_permissions(&bed.root, fs::Permissions::from_mode(0o500)).unwrap();
            assert!(call_local(&bed.as_observer(), b"x").is_err());
            release.store(true, Ordering::Release);
            // The halt may interrupt the Call before its proposal is answered;
            // either way the peer is never reached.
            match call.join().unwrap() {
                Ok(result) => assert!(matches!(result.reply(), None | Some("Denied"))),
                Err(error) => assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof),
            }
        });
    });
    assert_eq!(served, Err(ColdFailure::EvidenceUnavailable));
}

#[test]
fn a_bounded_run_never_admits_beyond_its_limit() {
    let bed = Bed::new();
    let release = Arc::new(AtomicBool::new(false));
    let mut peer = Guest::new(echo);
    let mut guest = Guest::new(late_proposer(release.clone()));
    let options = bed.counted(SubmissionLimit::new(2).unwrap());
    let (served, _) = bed.serve(&mut guest, Some(&mut peer), None, options, || {
        std::thread::scope(|callers| {
            let call = callers.spawn(|| call_local(&bed.endpoint(), b"go").unwrap());
            while fs::read_dir(&bed.root).unwrap().count() < 2 {
                std::thread::sleep(Duration::from_millis(1));
            }
            // This client passes admission, then the peer spends the last grant.
            let (mut late, field) = bed.raw(SignedOperation::Call, b"x");
            let mut phase = [0];
            late.read_exact(&mut phase).unwrap();
            release.store(true, Ordering::Release);
            // Send as soon as the peer's attempt exists: the owner drops a client
            // that takes two seconds, which the whole call can on a busy host.
            while fs::read_dir(&bed.root).unwrap().count() < 3 {
                std::thread::sleep(Duration::from_millis(1));
            }
            late.write_all(&field).unwrap();
            late.read_exact(&mut phase).unwrap();
            assert_eq!(local_result(&mut late), refused(MailboxReason::Unavailable));
            assert_eq!(call.join().unwrap().reply(), Some("pong"));
        });
    });
    assert_eq!(served, Ok(()));

    // Once the limit is spent, a running owner answers but takes no more.
    let bed = Bed::new();
    let release = Arc::new(AtomicBool::new(false));
    let mut guest = Guest::new(held(release.clone()));
    let options = bed.counted(SubmissionLimit::ONE);
    let (served, _) = bed.serve(&mut guest, None, None, options, || {
        bed.running(b"1");
        assert!(matches!(
            cast_local(&bed.endpoint(), b"2").unwrap(),
            CastResult::Refused {
                reason: MailboxReason::Unavailable,
                ..
            }
        ));
        release.store(true, Ordering::Release);
    });
    assert_eq!(served, Ok(()));
}

/// The request the guest's loopback client would send for prompt `go`.
fn model_request(extra_header: &str) -> Message {
    let body = r#"{"model":"claude-sonnet-4-6","stream":true,"max_tokens":256,
        "messages":[{"role":"user","content":[{"type":"text","text":"go"}]}],
        "tools":[],"system":[]}"#;
    let text = format!(
        "POST /v1/messages?beta=true HTTP/1.1\r\nhost: 127.0.0.1\r\nx-api-key: {}\r\n\
         anthropic-version: {}\r\nanthropic-beta: {}\r\ncontent-type: application/json\r\n\
         content-length: {}\r\n{extra_header}\r\n{body}",
        crate::claude::PLACEHOLDER,
        crate::claude::API_VERSION,
        crate::claude::API_BETA,
        body.len()
    );
    Message::ModelRequest(Body::from_slice(text.as_bytes()).unwrap())
}

/// Run one Call whose guest asks for a model turn; returns what the guest
/// received from the host and the receipt's mailbox events.
fn model_turn(
    grant: Option<&crate::mailbox::ModelGrant>,
    request: Message,
) -> (Vec<u8>, Option<ModelEnd>, Vec<MailboxEvent>) {
    let bed = Bed::new();
    let received = Arc::new(Mutex::new((Vec::new(), None)));
    let record = received.clone();
    let mut request = Some(request);
    let mut guest = Guest::new(move |message| match message {
        Some(Message::Call(_)) => [started(), request.take().into_iter().collect()].concat(),
        Some(Message::ModelData(piece)) => {
            record.lock().unwrap().0.extend_from_slice(piece.as_bytes());
            Vec::new()
        }
        Some(Message::ModelEnd(end)) => {
            record.lock().unwrap().1 = Some(*end);
            finished(Some("ok"), 0)
        }
        _ => Vec::new(),
    });
    // A bounded owner ends by itself after its one call.
    let options = bed.options().until_stopped(false).model(grant);
    let (served, id) = bed.serve(&mut guest, None, None, options, || {
        let result = call_local(&bed.endpoint(), b"go").unwrap();
        result.attempt_id().to_owned()
    });
    assert_eq!(served, Ok(()));
    let events = bed
        .receipt(&id.unwrap())
        .events()
        .iter()
        .filter_map(|event| match event {
            Event::Mailbox(event) => Some(event.clone()),
            _ => None,
        })
        .collect();
    let (bytes, end) = received.lock().unwrap().clone();
    (bytes, end, events)
}

fn grant(address: std::net::SocketAddr) -> crate::mailbox::ModelGrant {
    let credential = stand_in::credential(stand_in::KEY, 0o600).unwrap();
    crate::mailbox::ModelGrant {
        credential: Arc::new(credential),
        upstream: Arc::new(stand_in::upstream(address)),
    }
}

/// A refusal must not even connect. This fixture-only timeout bounds a regression
/// that starts an upstream turn, whose wait is excluded from the owner's deadline.
fn unused_upstream() -> (std::net::TcpListener, crate::mailbox::ModelGrant) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut grant = grant(listener.local_addr().unwrap());
    grant.upstream = Arc::new(
        stand_in::upstream(listener.local_addr().unwrap()).silence(Duration::from_millis(100)),
    );
    (listener, grant)
}

#[test]
fn a_granted_model_turn_streams_to_the_guest_and_is_audited_without_content() {
    let (address, seen) = stand_in::serve(|tls| {
        let events = stand_in::stream();
        let parts: Vec<&str> = events.iter().map(String::as_str).collect();
        stand_in::chunked(tls, &parts);
    });
    let (bytes, end, events) = model_turn(
        Some(&grant(address)),
        model_request("x-forwarded-host: blocked.invalid:444\r\n"),
    );
    assert_eq!(end, Some(ModelEnd::Complete));
    assert_eq!(bytes, stand_in::stream().concat().into_bytes());
    let request = seen.recv().unwrap();
    assert!(request.starts_with("POST /v1/messages HTTP/1.1\r\n"));
    assert!(request.contains(&format!(
        "\r\nhost: {}\r\n",
        crate::claude::upstream::ORIGIN
    )));
    assert!(request.contains(&format!("x-api-key: {}\r\n", stand_in::KEY)));
    // The upstream request is host-built: the guest's placeholder never leaves.
    assert!(!request.contains(crate::claude::PLACEHOLDER));
    assert!(!request.contains("blocked.invalid"));
    let model: Vec<_> = events
        .iter()
        .filter(|event| {
            matches!(
                event,
                MailboxEvent::ModelDenied
                    | MailboxEvent::ModelFenced
                    | MailboxEvent::ModelCompleted
                    | MailboxEvent::ModelFailed
            )
        })
        .collect();
    assert_eq!(
        model,
        [&MailboxEvent::ModelFenced, &MailboxEvent::ModelCompleted]
    );
}

#[test]
fn a_model_request_without_a_grant_or_with_an_invalid_shape_sends_nothing_upstream() {
    let (listener, grant) = unused_upstream();
    let replace = |from: &str, to: &str| {
        let Message::ModelRequest(request) = model_request("") else {
            unreachable!();
        };
        Message::ModelRequest(body(
            &std::str::from_utf8(request.as_bytes())
                .unwrap()
                .replace(from, to),
        ))
    };
    for (granted, request) in [
        (false, model_request("")),
        (true, model_request("authorization: Bearer x\r\n")),
        (true, Message::ModelRequest(body("not http"))),
        (true, replace("POST ", "GET ")),
        (true, replace("/v1/messages?beta=true", "/other")),
        (
            true,
            replace(
                "/v1/messages?beta=true",
                "https://blocked.invalid:444/v1/messages?beta=true",
            ),
        ),
        (
            true,
            replace(
                "/v1/messages?beta=true",
                &format!(
                    "https://{}:444/v1/messages?beta=true",
                    crate::claude::upstream::ORIGIN
                ),
            ),
        ),
        (true, replace("\"text\":\"go\"", "\"text\":\"no\"")),
    ] {
        let (bytes, end, events) = model_turn(granted.then_some(&grant), request);
        assert_eq!(end, Some(ModelEnd::Refused));
        assert!(bytes.is_empty());
        assert!(events.contains(&MailboxEvent::ModelDenied));
        assert!(!events.contains(&MailboxEvent::ModelFenced));
    }
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}

#[test]
fn a_model_grant_does_not_authorize_other_local_callers() {
    let (listener, grant) = unused_upstream();
    let bed = Bed::new();
    let dispatched = Arc::new(Mutex::new(Vec::new()));
    let mut guest = recording(dispatched.clone(), echo);
    let options = bed.options().model(Some(&grant));
    let (served, _) = bed.serve(&mut guest, None, None, options, || {
        let other = software_key();
        for signer in [&bed.observe, &bed.stop, &other] {
            let result = call_local(&bed.with(signer), b"go").unwrap();
            assert_eq!(result.outcome(), refused(MailboxReason::WrongCaller));
            let receipt = bed.receipt(result.attempt_id());
            assert_eq!(receipt.outcome(), Outcome::Mailbox(result.outcome()));
            assert!(!receipt.events().iter().any(|event| matches!(
                event,
                Event::Mailbox(MailboxEvent::DispatchFenced | MailboxEvent::ModelFenced)
            )));
        }
        bed.stop();
    });
    assert_eq!(served, Ok(()));
    assert!(dispatched.lock().unwrap().is_empty());
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}

#[test]
fn a_model_proposal_must_match_the_live_workload_epoch_and_message() {
    let corruptions: [fn(Correlation) -> Correlation; 3] = [
        |mut correlation| {
            correlation.workload.0[0] ^= 1;
            correlation
        },
        |mut correlation| {
            correlation.epoch = Epoch(correlation.epoch.0.checked_add(1).unwrap());
            correlation
        },
        |mut correlation| {
            correlation.message.0[0] ^= 1;
            correlation
        },
    ];
    for rewrite in corruptions {
        let (listener, grant) = unused_upstream();
        let bed = Bed::new();
        let mut guest = Guest::new(|message| match message {
            Some(Message::Call(_)) => [started(), vec![model_request("")]].concat(),
            _ => Vec::new(),
        });
        guest.model_correlation = Some(Box::new(rewrite));
        let options = bed.options().until_stopped(false).model(Some(&grant));
        let (served, id) = bed.serve(&mut guest, None, None, options, || {
            let result = call_local(&bed.endpoint(), b"go").unwrap();
            assert_eq!(result.outcome(), unknown(MailboxReason::InvalidProtocol));
            result.attempt_id().to_owned()
        });
        assert_eq!(served, Err(ColdFailure::MailboxUnavailable));
        let receipt = bed.receipt(&id.unwrap());
        assert!(
            receipt
                .events()
                .contains(&Event::Mailbox(MailboxEvent::DispatchFenced))
        );
        assert!(
            !receipt
                .events()
                .contains(&Event::Mailbox(MailboxEvent::ModelFenced))
        );
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }
}

#[test]
fn a_completed_invocations_model_proposal_cannot_be_replayed() {
    let (address, seen) = stand_in::serve(|tls| {
        let events = stand_in::stream();
        let parts: Vec<&str> = events.iter().map(String::as_str).collect();
        stand_in::chunked(tls, &parts);
    });
    let grant = grant(address);
    let bed = Bed::new();
    let mut guest = Guest::new(|message| match message {
        Some(Message::Call(_)) => [started(), vec![model_request("")]].concat(),
        Some(Message::ModelEnd(_)) => finished(Some("ok"), 0),
        _ => Vec::new(),
    });
    let mut previous = None;
    guest.model_correlation = Some(Box::new(move |current| {
        previous.replace(current).unwrap_or(current)
    }));
    let options = bed
        .counted(SubmissionLimit::new(2).unwrap())
        .model(Some(&grant));
    let (served, ids) = bed.serve(&mut guest, None, None, options, || {
        let first = call_local(&bed.endpoint(), b"go").unwrap();
        assert_eq!(first.reply(), Some("ok"));
        let replayed = call_local(&bed.endpoint(), b"go").unwrap();
        assert_eq!(replayed.outcome(), unknown(MailboxReason::InvalidProtocol));
        (
            first.attempt_id().to_owned(),
            replayed.attempt_id().to_owned(),
        )
    });
    assert_eq!(served, Err(ColdFailure::MailboxUnavailable));
    let (first, replayed) = ids.unwrap();
    assert_ne!(first, replayed);
    assert!(
        bed.receipt(&first)
            .events()
            .contains(&Event::Mailbox(MailboxEvent::ModelCompleted))
    );
    assert!(
        !bed.receipt(&replayed)
            .events()
            .contains(&Event::Mailbox(MailboxEvent::ModelFenced))
    );
    seen.recv().expect("first invocation reached the upstream");
}

#[test]
fn a_primary_model_grant_does_not_follow_a_peer_invocation() {
    let (listener, grant) = unused_upstream();
    let bed = Bed::new();
    let end = Arc::new(Mutex::new(None));
    let received = end.clone();
    let mut peer = Guest::new(move |message| match message {
        Some(Message::Call(_)) => [started(), vec![model_request("")]].concat(),
        Some(Message::ModelEnd(result)) => {
            *received.lock().unwrap() = Some(*result);
            finished(Some("refused"), 0)
        }
        _ => Vec::new(),
    });
    let mut request = to_peer(address(4, PEER_RUN), false);
    request.invocation = PeerInvocation::Call(Call(body("go")));
    let mut guest = Guest::new(proposer(request));
    let options = bed
        .counted(SubmissionLimit::new(2).unwrap())
        .model(Some(&grant));
    let (served, id) = bed.serve(&mut guest, Some(&mut peer), None, options, || {
        let result = call_local(&bed.endpoint(), b"go").unwrap();
        assert_eq!(result.reply(), Some("refused"));
        result.attempt_id().to_owned()
    });
    assert_eq!(served, Ok(()));
    assert_eq!(*end.lock().unwrap(), Some(ModelEnd::Refused));
    let receipt = bed.receipt(&id.unwrap());
    let peer_id = receipt
        .events()
        .iter()
        .find_map(|event| match event {
            Event::Mailbox(MailboxEvent::PeerAdmitted { attempt }) => {
                Some(format!("{:032x}", u128::from_be_bytes(*attempt)))
            }
            _ => None,
        })
        .expect("peer admission");
    let peer_receipt = bed.receipt(&peer_id);
    assert!(
        peer_receipt
            .events()
            .contains(&Event::Mailbox(MailboxEvent::ModelDenied))
    );
    assert!(
        !peer_receipt
            .events()
            .contains(&Event::Mailbox(MailboxEvent::ModelFenced))
    );
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}

#[test]
fn a_denied_model_proposal_cannot_be_retried_in_the_same_invocation() {
    let (listener, grant) = unused_upstream();
    let bed = Bed::new();
    let mut guest = Guest::new(|message| match message {
        Some(Message::Call(_)) => [
            started(),
            vec![model_request("authorization: Bearer x\r\n")],
        ]
        .concat(),
        Some(Message::ModelEnd(ModelEnd::Refused)) => vec![model_request("")],
        _ => Vec::new(),
    });
    let options = bed.options().until_stopped(false).model(Some(&grant));
    let (served, id) = bed.serve(&mut guest, None, None, options, || {
        let result = call_local(&bed.endpoint(), b"go").unwrap();
        assert_eq!(result.outcome(), unknown(MailboxReason::InvalidProtocol));
        result.attempt_id().to_owned()
    });
    assert_eq!(served, Err(ColdFailure::MailboxUnavailable));
    let receipt = bed.receipt(&id.unwrap());
    assert_eq!(
        receipt
            .events()
            .iter()
            .filter(|event| { **event == Event::Mailbox(MailboxEvent::ModelDenied) })
            .count(),
        1
    );
    assert!(
        !receipt
            .events()
            .contains(&Event::Mailbox(MailboxEvent::ModelFenced))
    );
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}

#[test]
fn a_refused_upstream_ends_the_turn_as_failed_after_the_fence() {
    let (address, _) = stand_in::serve(|tls| {
        tls.write_all(b"HTTP/1.1 401 Unauthorized\r\ncontent-length: 2\r\n\r\n{}")
            .unwrap();
    });
    let (bytes, end, events) = model_turn(Some(&grant(address)), model_request(""));
    assert_eq!(end, Some(ModelEnd::Failed));
    assert!(bytes.is_empty());
    let fenced = events
        .iter()
        .position(|event| *event == MailboxEvent::ModelFenced)
        .unwrap();
    assert_eq!(events[fenced + 1], MailboxEvent::ModelFailed);
}

#[test]
fn an_unrecorded_model_failure_is_not_relayed_to_the_guest() {
    let bed = Bed::new();
    let attempt = stage(&bed, 1).fence().unwrap();
    let audit = bed.root.join(attempt.attempt_id()).join("audit");
    let log = audit.join("journal.audit");
    let (address, _) = stand_in::serve(move |tls| {
        // The upstream has seen the fenced request. Block only the subsequent
        // commit before letting the host learn that the request failed.
        fs::remove_file(log).unwrap();
        tls.write_all(b"HTTP/1.1 401 Unauthorized\r\ncontent-length: 0\r\n\r\n")
            .unwrap();
    });
    let grant = grant(address);
    let model = native::ModelEffect {
        prompt: "go".to_owned(),
        credential: grant.credential,
        upstream: grant.upstream,
    };
    let mut guest = Guest::new(|message| match message {
        Some(Message::Call(_)) => [started(), vec![model_request("")]].concat(),
        Some(_) => panic!("unexpected response without a durable model result"),
        None => Vec::new(),
    });
    let result = native::exchange_with_effects(
        &mut guest,
        attempt,
        &OutputInspector::new(&[]).unwrap(),
        || false,
        |_| {},
        native::Effects {
            collector: None,
            model: Some(&model),
            peer: |_: &str, _| Ok(native::PeerDecision::denied()),
            reply_type: None,
        },
    );
    assert!(matches!(result, Err(Error::Io(e)) if e.kind() == io::ErrorKind::NotFound));
    assert!(!audit.join("execution.receipt").exists());
}

#[test]
fn a_stalled_model_turn_ends_with_a_stop_and_other_proposals_during_it_are_refused() {
    // The upstream accepts the request and then says nothing.
    let hold = |tls: &mut _| {
        let _ = tls;
        std::thread::sleep(Duration::from_secs(30));
    };
    let (address, seen) = stand_in::serve(hold);
    let bed = Bed::new();
    let grant = grant(address);
    let mut guest = Guest::new(|message| match message {
        Some(Message::Call(_)) => [started(), vec![model_request("")]].concat(),
        _ => Vec::new(),
    });
    let (served, id) = bed.serve(&mut guest, None, None, bed.options().model(Some(&grant)), {
        let bed = &bed;
        move || {
            std::thread::scope(|threads| {
                let call = threads.spawn(|| call_local(&bed.endpoint(), b"go").unwrap());
                seen.recv_timeout(Duration::from_secs(10))
                    .expect("the upstream saw the request");
                bed.stop();
                let result = call.join().unwrap();
                assert_eq!(result.outcome(), unknown(MailboxReason::Interrupted));
            });
        }
    });
    assert_eq!(served, Ok(()));
    assert!(id.is_some());

    // A guest that proposes anything else while its turn runs is out of protocol.
    let (address, _) = stand_in::serve(|_| std::thread::sleep(Duration::from_secs(30)));
    let grant = self::grant(address);
    let bed = Bed::new();
    let mut guest = Guest::new(|message| match message {
        Some(Message::Call(_)) => {
            [started(), vec![model_request(""), Message::TaskRefRequest]].concat()
        }
        _ => Vec::new(),
    });
    let (served, id) = bed.serve(
        &mut guest,
        None,
        None,
        bed.options().model(Some(&grant)),
        || {
            let result = call_local(&bed.endpoint(), b"go").unwrap();
            assert_eq!(result.outcome(), unknown(MailboxReason::InvalidProtocol));
        },
    );
    assert_eq!(served, Err(ColdFailure::MailboxUnavailable));
    assert!(id.is_some());
}

// The guarantees mailboxes share with Erlang's. Changing one is a design change.

/// A guest that notes each input it is handed, then behaves as `script` does.
fn recording(
    seen: Arc<Mutex<Vec<Vec<u8>>>>,
    mut script: impl FnMut(Option<&Message>) -> Vec<Message> + 'static,
) -> Guest {
    Guest::new(move |message| {
        if let Some(Message::Call(Call(input)) | Message::Cast(Cast(input))) = message {
            seen.lock().unwrap().push(input.as_bytes().to_vec());
        }
        script(message)
    })
}

#[test]
fn messages_from_one_sender_reach_the_guest_in_the_order_sent() {
    let bed = Bed::new();
    let seen = Arc::default();
    let release = Arc::new(AtomicBool::new(false));
    let mut guest = recording(Arc::clone(&seen), held(Arc::clone(&release)));
    let (served, _) = bed.serve(&mut guest, None, None, bed.options(), || {
        let mut sent = vec![bed.running(b"1")];
        sent.extend([b"2", b"3", b"4"].map(|input| bed.accepted(input)));
        release.store(true, Ordering::Release);
        for id in sent {
            assert_eq!(bed.outcome(&id), MailboxOutcome::Exited);
        }
        bed.stop();
    });
    assert_eq!(served, Ok(()));
    assert_eq!(*seen.lock().unwrap(), [b"1", b"2", b"3", b"4"]);
}

#[test]
fn a_dispatched_message_is_never_delivered_a_second_time() {
    let bed = Bed::new();
    let seen = Arc::default();
    // It acknowledges the input and never finishes it.
    let mut lost = recording(Arc::clone(&seen), |message| match message {
        Some(_) => started(),
        None => Vec::new(),
    });
    // The guest takes the input, then the transport dies before any answer.
    lost.fault = Fault::Closed;
    let (served, id) = bed.serve(&mut lost, None, None, bed.options(), || {
        let id = bed.accepted(b"pay once");
        assert!(matches!(bed.outcome(&id), MailboxOutcome::Unknown(_)));
        id
    });
    assert!(served.is_err());
    let mut next = recording(Arc::clone(&seen), echo);
    let options = bed.options().resume_pending(id.as_deref());
    let (served, _) = bed.serve(&mut next, None, None, options, || ());
    assert_eq!(served, Err(ColdFailure::EvidenceUnavailable));
    assert_eq!(*seen.lock().unwrap(), [b"pay once"]);
}

#[test]
fn a_message_that_was_never_dispatched_is_resumed_once_and_only_as_it_was() {
    let bed = Bed::new();
    let seen = Arc::default();
    let pending = |owner_key: &[u8], sender: &Signer| {
        let header = SignedHeader {
            operation: SignedOperation::Cast,
            host: [0; 48],
            run: [0; 16],
            workload: [3; 16],
            epoch: 1,
            message: [2; 16],
            expiry: 0,
            commitment: [0; 48],
        }
        .encode();
        let request = MailboxRequest {
            workload_id: [3; 16],
            original_epoch: 1,
            current_epoch: 1,
            message_id: [2; 16],
            sender: Some(SignedBy {
                header: header.to_vec(),
                key_id: PackageDigest::of(sender.public_key()),
                signature: sender.sign(&header).unwrap().to_vec(),
            }),
            kind: InvocationKind::Cast,
            verified_run: None,
            origin_attempt: None,
        };
        let grant = recovery_grant(owner_key);
        let (root, key) = (&bed.root, &bed.key);
        CommittedSubmission::stage_input(
            root,
            key,
            scope(1),
            request,
            Some(Sender {
                name: "sender".into(),
                public_key: sender.public_key().to_vec(),
            }),
            body("late"),
            Some(&grant),
            None,
        )
        .unwrap()
        .attempt_id()
        .to_owned()
    };
    // Staged by another owner's key.
    let id = pending(b"another owner", &bed.submit);
    let mut guest = recording(Arc::clone(&seen), echo);
    let options = bed.options().resume_pending(Some(&id));
    let (served, _) = bed.serve(&mut guest, None, None, options, || ());
    assert_eq!(served, Err(ColdFailure::EvidenceUnavailable));
    assert!(seen.lock().unwrap().is_empty());

    let id = pending(&bed.key, &bed.observe);
    let options = bed.options().resume_pending(Some(&id));
    let (served, _) = bed.serve(&mut guest, None, None, options, || ());
    // Its sender may no longer submit.
    assert_eq!(served, Err(ColdFailure::EvidenceUnavailable));

    let id = pending(&bed.key, &bed.submit);
    let options = bed.options().resume_pending(Some(&id));
    let (served, _) = bed.serve(&mut guest, None, None, options, || {
        assert_eq!(bed.outcome(&id), MailboxOutcome::Exited);
        bed.stop();
    });
    assert_eq!(served, Ok(()));
    let options = bed.options().resume_pending(Some(&id));
    let (served, _) = bed.serve(&mut guest, None, None, options, || ());
    assert_eq!(served, Err(ColdFailure::EvidenceUnavailable));
    assert_eq!(*seen.lock().unwrap(), [b"late"]);
}

#[test]
fn a_message_arrives_whole_or_not_at_all() {
    let bed = Bed::new();
    let seen = Arc::default();
    let mut guest = recording(Arc::clone(&seen), echo);
    // The guest takes the frame a few bytes at a time.
    guest.accept = 7;
    let largest: Vec<u8> = (0..MAX_BODY_LEN).map(|byte| (byte % 251) as u8).collect();
    let (served, _) = bed.serve(&mut guest, None, None, bed.options(), || {
        let id = bed.accepted(&largest);
        assert_eq!(bed.outcome(&id), MailboxOutcome::Exited);
        assert!(cast_local(&bed.endpoint(), &[0; MAX_BODY_LEN + 1]).is_err());
        bed.stop();
    });
    assert_eq!(served, Ok(()));
    assert_eq!(*seen.lock().unwrap(), std::slice::from_ref(&largest));
}

#[test]
fn a_cast_returns_without_waiting_for_the_guest() {
    let bed = Bed::new();
    let release = Arc::new(AtomicBool::new(false));
    let mut guest = Guest::new(held(Arc::clone(&release)));
    let (served, _) = bed.serve(&mut guest, None, None, bed.options(), || {
        let busy = bed.running(b"slow");
        // Both casts are answered while the guest still holds the first.
        let queued = bed.accepted(b"next");
        for id in [&busy, &queued] {
            assert!(!bed.root.join(id).join("audit/execution.receipt").exists());
        }
        release.store(true, Ordering::Release);
        assert_eq!(bed.outcome(&queued), MailboxOutcome::Exited);
        bed.stop();
    });
    assert_eq!(served, Ok(()));
}

/// Send `preamble` and, once asked for it, `body` under `salt`; return the
/// refusal or acceptance the owner answers with.
fn present(bed: &Bed, preamble: &[u8], salt: &[u8], body: &[u8]) -> CastResult {
    let mut stream = bed.send(preamble, b"");
    let mut phase = [0];
    stream.read_exact(&mut phase).unwrap();
    if phase[0] == local::SEND_BODY {
        let field = [salt, body].concat();
        stream
            .write_all(&u32::try_from(field.len()).unwrap().to_be_bytes())
            .unwrap();
        stream.write_all(&field).unwrap();
        stream.read_exact(&mut phase).unwrap();
    }
    local::read_cast_result(&mut stream, phase[0]).unwrap()
}

/// The reason a presented message was refused and who its receipt says sent it.
fn refusal(bed: &Bed, result: CastResult) -> (MailboxReason, Option<String>) {
    let CastResult::Refused { attempt_id, reason } = result else {
        panic!("{result:?}");
    };
    let receipt = bed.receipt(&attempt_id);
    assert!(!receipt.events().iter().any(|event| matches!(
        event,
        Event::Mailbox(MailboxEvent::Committed | MailboxEvent::DispatchFenced)
    )));
    // The presented key is on record either way.
    assert!(receipt.mailbox_request().unwrap().sender.is_some());
    let name = receipt.mailbox_sender().map(|sender| sender.name.clone());
    (reason, name)
}

#[test]
fn a_message_is_refused_before_dispatch_unless_its_signature_allows_it() {
    let bed = Bed::new();
    let dispatched = Arc::new(Mutex::new(Vec::new()));
    let mut guest = recording(dispatched.clone(), echo);
    let (served, _) = bed.serve_to_stop(&mut guest, None, None, bed.options(), || {
        let cast = |signer, body: &[u8]| {
            local::Sealed::new(&bed.with(signer), SignedOperation::Cast, body).unwrap()
        };
        let send = |sealed: &local::Sealed, body: &[u8]| {
            refusal(&bed, present(&bed, &sealed.preamble, &sealed.salt, body))
        };
        let named = |name: &str| Some(name.to_owned());

        let stranger = software_key();
        let unenrolled = cast(&stranger, b"x");
        assert_eq!(send(&unenrolled, b"x"), (MailboxReason::WrongCaller, None));

        // An enrolled key ID over another key's signature.
        let mut forged = cast(&bed.submit, b"x").preamble;
        let other = cast(&stranger, b"x").preamble;
        forged[48..].copy_from_slice(&other[48..]);
        let answer = present(&bed, &forged, &[0; 32], b"x");
        assert_eq!(refusal(&bed, answer), (MailboxReason::WrongCaller, None));

        let viewer = cast(&bed.observe, b"x");
        assert_eq!(
            send(&viewer, b"x"),
            (MailboxReason::WrongCaller, named("viewer"))
        );

        let changed = cast(&bed.submit, b"x");
        assert_eq!(
            send(&changed, b"y"),
            (MailboxReason::InvalidProtocol, named("sender"))
        );

        // For another run, or another host.
        let other_run = LocalEndpoint {
            run_id: PEER_RUN,
            ..bed.endpoint()
        };
        let other_host = LocalEndpoint {
            host: PackageDigest::from_bytes([9; 48]),
            ..bed.endpoint()
        };
        for endpoint in [other_run, other_host] {
            let sealed = local::Sealed::new(&endpoint, SignedOperation::Cast, b"x").unwrap();
            assert_eq!(
                send(&sealed, b"x"),
                (MailboxReason::StaleEpoch, named("sender"))
            );
        }

        let mut late = cast(&bed.submit, b"x");
        let header = SignedHeader {
            expiry: 1,
            ..late.header
        };
        late.preamble = local::seal(&bed.submit, &header).unwrap();
        assert_eq!(send(&late, b"x"), (MailboxReason::Expired, named("sender")));
        let CastResult::Refused { attempt_id, .. } =
            present(&bed, &late.preamble, &late.salt, b"x")
        else {
            panic!("an expired message was accepted");
        };
        let advice = bed.receipt(&attempt_id).diagnosis().unwrap().next;
        assert_eq!(advice, Some("send the message again"));
        bed.stop();
    });
    assert_eq!(served, Ok(true));
    assert!(dispatched.lock().unwrap().is_empty());
}

#[test]
fn a_message_is_accepted_once_and_its_receipt_names_the_sender_without_its_body() {
    let bed = Bed::new();
    let dispatched = Arc::new(Mutex::new(Vec::new()));
    let mut guest = recording(dispatched.clone(), echo);
    let (served, _) = bed.serve_to_stop(&mut guest, None, None, bed.options(), || {
        let body = b"a body no receipt holds";
        let sealed = local::Sealed::new(&bed.endpoint(), SignedOperation::Cast, body).unwrap();
        let send = || present(&bed, &sealed.preamble, &sealed.salt, body);
        let CastResult::Accepted { attempt_id } = send() else {
            panic!("not accepted");
        };
        assert_eq!(bed.outcome(&attempt_id), MailboxOutcome::Exited);
        let receipt = bed.receipt(&attempt_id);
        let sender = receipt.mailbox_sender().unwrap();
        assert_eq!(sender.name, "sender");
        assert_eq!(sender.public_key, bed.submit.public_key());
        let signed = receipt.mailbox_request().unwrap().sender.clone().unwrap();
        assert_eq!(signed.header, sealed.header.encode());
        for record in receipt.record_bodies() {
            assert!(!record.unwrap().contains("a body no receipt holds"));
        }
        // The same bytes again.
        assert_eq!(
            refusal(&bed, send()),
            (MailboxReason::Conflict, Some("sender".into()))
        );
        // Both presentations are listed against the run, and only against it.
        let run_id = bed.endpoint().run_id.to_owned();
        let listed = crate::launch::run_messages(&bed.root, &run_id, &bed.public).unwrap();
        let cast = listed
            .messages
            .iter()
            .find(|message| message.attempt_id == attempt_id)
            .unwrap();
        assert_eq!(cast.sender.as_deref(), Some("sender"));
        assert_eq!(cast.command, "cast");
        assert_eq!(cast.outcome, Some(Outcome::Mailbox(MailboxOutcome::Exited)));
        assert!(cast.unix_seconds.is_some());
        assert_eq!(listed.messages.len(), 2);
        assert_eq!(listed.unverified, 0);
        // One signed for another run is listed where it arrived, not there.
        let other = "0".repeat(31) + "1";
        let misdirected = LocalEndpoint {
            run_id: &other,
            ..bed.endpoint()
        };
        assert!(matches!(
            cast_local(&misdirected, b"elsewhere").unwrap(),
            CastResult::Refused { .. }
        ));
        let listed = crate::launch::run_messages(&bed.root, &run_id, &bed.public).unwrap();
        assert_eq!(listed.messages.len(), 3);
        assert!(
            crate::launch::run_messages(&bed.root, &other, &bed.public)
                .unwrap()
                .messages
                .is_empty()
        );
        let elsewhere = crate::launch::run_messages(&bed.root, &"0".repeat(32), &bed.public);
        assert!(elsewhere.unwrap().messages.is_empty());
        bed.stop();
    });
    assert_eq!(served, Ok(true));
    assert_eq!(dispatched.lock().unwrap().len(), 1);
}

#[test]
fn a_message_accepted_before_it_expires_still_runs_after() {
    let bed = Bed::new();
    let release = Arc::new(AtomicBool::new(false));
    let dispatched = Arc::new(Mutex::new(Vec::new()));
    let mut guest = recording(dispatched.clone(), held(release.clone()));
    let (served, _) = bed.serve_to_stop(&mut guest, None, None, bed.options(), || {
        bed.running(b"first");
        let mut queued =
            local::Sealed::new(&bed.endpoint(), SignedOperation::Cast, b"second").unwrap();
        let expiry = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 2;
        queued.header = SignedHeader {
            expiry,
            ..queued.header
        };
        queued.preamble = local::seal(&bed.submit, &queued.header).unwrap();
        let CastResult::Accepted { attempt_id } =
            present(&bed, &queued.preamble, &queued.salt, b"second")
        else {
            panic!("not accepted");
        };
        std::thread::sleep(Duration::from_secs(3));
        release.store(true, Ordering::Release);
        assert_eq!(bed.outcome(&attempt_id), MailboxOutcome::Exited);
        bed.stop();
    });
    assert_eq!(served, Ok(true));
}

#[test]
fn a_run_lists_work_in_progress_refused_controls_and_what_does_not_verify() {
    let bed = Bed::new();
    let release = Arc::new(AtomicBool::new(false));
    let dispatched = Arc::new(Mutex::new(Vec::new()));
    let mut guest = recording(dispatched, held(release.clone()));
    let run_id = Mutex::new(String::new());
    let (served, _) = bed.serve_to_stop(&mut guest, None, None, bed.options(), || {
        let running = bed.running(b"first");
        // A key that may submit and no more.
        assert!(matches!(
            crate::mailbox::stop_local(&bed.endpoint()).unwrap(),
            StopResult::Refused { .. }
        ));
        // Watching needs the observe right, and cancelling the submit right.
        assert!(matches!(
            crate::mailbox::attach_local(&bed.endpoint(), &running, |_| Ok(())).unwrap(),
            AttachResult::Refused { .. }
        ));
        assert!(matches!(
            crate::mailbox::cancel_local(&bed.as_observer(), &running).unwrap(),
            CancelResult::Refused { .. }
        ));
        // Evidence that does not verify belongs to no known run.
        let damaged = bed.root.join("e".repeat(32));
        for dir in [damaged.clone(), damaged.join("audit")] {
            fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
        }
        fs::write(damaged.join("audit/0000.audit"), b"not a record").unwrap();
        fs::write(bed.root.join("d".repeat(32)), b"not an attempt").unwrap();
        // One that has published nothing yet is neither.
        fs::DirBuilder::new()
            .mode(0o700)
            .create(bed.root.join("c".repeat(32)))
            .unwrap();
        *run_id.lock().unwrap() = bed.endpoint().run_id.to_owned();
        let listed =
            crate::launch::run_messages(&bed.root, &run_id.lock().unwrap(), &bed.public).unwrap();
        let open = listed
            .messages
            .iter()
            .find(|message| message.attempt_id == running)
            .unwrap();
        assert_eq!(
            (open.command, open.sender.as_deref(), open.outcome),
            ("cast", Some("sender"), None)
        );
        assert!(open.unix_seconds.is_some());
        let stop = listed
            .messages
            .iter()
            .find(|message| message.command == "stop")
            .unwrap();
        assert_eq!(
            stop.outcome,
            Some(Outcome::MailboxStop(MailboxControlDecision::Refused(
                MailboxReason::WrongCaller
            )))
        );
        for command in ["watch", "cancel"] {
            let refused = listed
                .messages
                .iter()
                .find(|message| message.command == command)
                .unwrap();
            // Its signature verified, so the record still says who asked.
            let receipt = bed.receipt(&refused.attempt_id);
            assert_eq!(
                receipt.mailbox_sender().map(|sender| &sender.name),
                refused.sender.as_ref()
            );
            assert!(refused.sender.is_some());
        }
        assert_eq!(listed.unverified, 1);
        release.store(true, Ordering::Release);
        bed.stop();
    });
    assert_eq!(served, Ok(true));
    assert!(crate::launch::run_messages(&bed.root, "not a run", &bed.public).is_err());
}

#[test]
fn a_sender_cancels_only_its_own_work() {
    let bed = Bed::new();
    let release = Arc::new(AtomicBool::new(false));
    let dispatched = Arc::new(Mutex::new(Vec::new()));
    let mut guest = recording(dispatched.clone(), held(release.clone()));
    let (served, _) = bed.serve_to_stop(&mut guest, None, None, bed.options(), || {
        bed.running(b"first");
        let CastResult::Accepted { attempt_id } = cast_local(&bed.endpoint(), b"queued").unwrap()
        else {
            panic!("not accepted");
        };
        assert!(matches!(
            cancel_local(&bed.with(&bed.second), &attempt_id).unwrap(),
            CancelResult::Refused {
                reason: MailboxReason::WrongCaller,
                ..
            }
        ));
        assert!(matches!(
            cancel_local(&bed.as_owner(), &attempt_id).unwrap(),
            CancelResult::Cancelled
        ));
        release.store(true, Ordering::Release);
        bed.stop();
    });
    assert_eq!(served, Ok(true));
    assert_eq!(dispatched.lock().unwrap().len(), 1);
}
