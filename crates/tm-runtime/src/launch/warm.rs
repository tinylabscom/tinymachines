//! Launching from a VM that a warm host saved before it ever had an app.
//!
//! The host lends a launch two things: a waiting VM, and the name of the launch's own
//! attempt, with an empty log and a key already certified for it. Neither grants
//! anything. The launch still verifies the app and the signed boot manifest under
//! current trust, and records its own admission before the VM gets the app, exactly as
//! when it boots one. Only the boot images go unread: the host checked them before it
//! booted this VM.

use std::ffi::OsString;
use std::io::BufRead;
use std::path::Path;
use std::sync::Mutex;
use std::{fs, io};

use tm_package::PackageDigest;

use super::evidence::Certified;

/// The argument that turns this program into the warm host's cleanup process.
pub const WARM_JANITOR_ARG: &str = "__tinymachine_warm_janitor";

/// Wait for the warm host to close our input, which its death also does, then
/// remove its socket, the socket's directory, the name if it still points there, and
/// the empty files of attempts that no launch was given. `args` are the directory, the
/// name and the folder of evidence; `false` means they were not.
///
/// The host writes a line with the attempts' names before it makes the files, and an empty
/// line before it lends the attempts.
pub fn run_warm_janitor(args: impl Iterator<Item = OsString>) -> bool {
    let args: Vec<_> = args.collect();
    let [directory, name, evidence] = &args[..] else {
        return false;
    };
    let host = io::stdin().lock();
    clean_when_closed(host, directory.as_ref(), name.as_ref(), evidence.as_ref());
    true
}

fn clean_when_closed(host: impl BufRead, directory: &Path, name: &Path, evidence: &Path) {
    // A broken pipe means the host is gone too.
    let last = host.lines().map_while(Result::ok).last();
    for attempt in last.iter().flat_map(|line| line.split(' ')) {
        if tm_audit::valid_attempt_id(attempt) {
            crate::mailbox::dispatch::remove_reserved(&evidence.join(attempt));
        }
    }
    let socket = directory.join("m");
    let _ = fs::remove_file(&socket);
    let _ = fs::remove_dir(directory);
    if fs::read_link(name).is_ok_and(|target| target == socket) {
        let _ = fs::remove_file(name);
    }
}

/// A VM that a warm host lent us, and the digest of what it was saved as.
#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
pub(super) type Lent = Option<(crate::mailbox::worker::Worker, PackageDigest)>;
#[cfg(not(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64"))))]
pub(super) type Lent = Option<std::convert::Infallible>;

/// What one launch may use in place of booting a VM. Each part is used once.
#[derive(Default)]
pub struct WarmStart {
    required: bool,
    certified: Mutex<Option<Certified>>,
    /// For the attempt of the launch's first message.
    message: Mutex<Option<Certified>>,
    vm: Mutex<Option<SavedVm>>,
}

/// A waiting VM and what it can be used for.
struct SavedVm {
    application: PackageDigest,
    base: PackageDigest,
    /// The run configuration it was made under, which selects the VM program and
    /// its sandbox.
    policy: PackageDigest,
    vm: Lent,
}

impl WarmStart {
    /// Refuse the launch instead of booting a VM when no lent one matches it.
    pub fn require(mut self) -> Self {
        self.required = true;
        self
    }

    /// Whether a VM was lent. It may still turn out not to match.
    pub(super) fn waits(&self) -> bool {
        self.vm.lock().is_ok_and(|vm| vm.is_some())
    }

    pub(super) fn required(&self) -> bool {
        self.required
    }

    pub(super) fn take_certified(&self) -> Option<Certified> {
        self.certified.lock().ok()?.take()
    }

    pub(super) fn take_message(&self) -> Option<Certified> {
        self.message.lock().ok()?.take()
    }

    /// The lent VM, if it booted exactly this base. The
    /// base's signature covers its software disks. Its run configuration must be
    /// the same too. A VM that does not match is given back unused.
    pub(super) fn take_vm(
        &self,
        application: PackageDigest,
        base: PackageDigest,
        policy: PackageDigest,
    ) -> Lent {
        let saved = self.vm.lock().ok()?.take()?;
        ((saved.application, saved.base, saved.policy) == (application, base, policy))
            .then_some(saved.vm)?
    }
}

#[cfg(not(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64"))))]
impl WarmStart {
    /// This host runs no VMs, so none waits at any socket.
    pub fn claim(_socket: &std::path::Path) -> Self {
        Self::default()
    }
}

#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
pub use native::{LentVm, WaitingVm, WarmHost};

#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
mod native {
    use std::fs::File;
    use std::io::{self, Read as _, Write as _};
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::net::UnixStream;
    use std::path::Path;
    use std::time::Duration;

    use aws_lc_rs::rand::{SecureRandom, SystemRandom};
    use tm_audit::{Event, Operation, OperationLog, Scope};
    use tm_package::{GuestTarget, PackageDigest};
    use tm_vmm::local_peer::{receive_with_files, require_same_user};
    use tm_vmm::{Snapshot, VmBackend};

    use super::super::accepted;
    use super::super::cold::{local, refuse};
    use super::super::evidence::{self, Attempt, Certified};
    use super::super::{
        ColdFailure, ColdRunError, InputFailure, LaunchRequest, Lender, LocalRun, Refusal,
        VerifiedArtifacts, VerifyLaunchError, refuse_inputs, verify_inputs,
    };
    use super::{SavedVm, WarmStart};
    use crate::mailbox::worker::{self, Worker};

    const MAGIC: &[u8; 8] = b"TMWARM05";
    /// Magic, worker protocol, ABI, application, base, policy, snapshot, lengths of the
    /// certified keys.
    const HEADER: usize = 8 + 8 + 4 * 48 + 2 * 4;
    const ID: usize = 32;
    /// Far more than a certificate and an ML-DSA-87 key.
    const MAX_CERTIFIED: usize = 64 * 1024;
    const IO_TIMEOUT: Duration = Duration::from_secs(15);

    /// One machine's clean VM, saved while it waited for its app.
    pub struct WarmHost {
        base: PackageDigest,
        /// Unlinked, so only this process and its workers can open it.
        file: File,
        digest: PackageDigest,
    }

    /// A VM that waits for one launch, and what that launch needs with it.
    pub struct WaitingVm {
        application: PackageDigest,
        base: PackageDigest,
        policy: PackageDigest,
        snapshot: PackageDigest,
        worker: Worker,
        /// For the launch, and for its first message.
        certified: [Certified; 2],
    }

    /// A VM that a launch has taken. Hold it until the launch is over.
    pub struct LentVm(worker::Lent);

    impl WarmHost {
        /// The base that the saved VM booted.
        pub fn base(&self) -> PackageDigest {
            self.base
        }

        /// Digest of the saved VM.
        pub fn snapshot(&self) -> PackageDigest {
            self.digest
        }

        /// Boot the machine's base without its app, save it, and destroy that VM.
        ///
        /// # Errors
        /// Refuses whatever a launch would, with a receipt for the refusal, and
        /// a base that does not get as far as asking for an app.
        pub fn prepare(
            request: &LaunchRequest<'_>,
            owner: &LocalRun<'_>,
        ) -> Result<Self, ColdRunError> {
            let mut scope = requested(owner);
            let artifacts = verify(request, owner, &mut scope)
                .map_err(|failure| refused(owner, scope, failure))?;
            let failed = |reason| not_prepared(owner, scope, reason);
            let selected = local::select(&owner.ahead, owner.worker, &owner.policy.backend, None)
                .map_err(failed)?;
            let (inputs, _) =
                local::boot_inputs(&selected, &artifacts, &owner.policy).map_err(failed)?;
            // One VM at a time for these files, as for any launch.
            let slot = local::reserve_slot(owner.evidence_root).map_err(failed)?;
            let (writer, file) = unlinked().map_err(|_| failed(ColdFailure::BackendPreflight))?;
            let digest = selected
                .backend
                .snapshot(inputs, &writer, crate::disk::hash)
                .map(PackageDigest::from_bytes)
                .map_err(|_| failed(ColdFailure::BackendPreflight))?;
            drop((writer, slot));
            let base = artifacts.base.head().digest();
            let taken = Operation::SnapshotTaken {
                base: base.to_string(),
                snapshot: digest.to_string(),
            };
            tracing::info!(operation = ?taken, "recording operation");
            tm_audit::record_operation(owner.evidence_root, owner.evidence_key, taken)
                .map_err(|_| failed(ColdFailure::EvidenceUnavailable))?;
            Ok(Self { base, file, digest })
        }

        /// Check the machine again under current trust, then have a VM wait. `reserving`
        /// hears the names of the attempts that will go with it, before their files are made.
        ///
        /// # Errors
        /// Refuses whatever a launch would, with a receipt for the refusal. The
        /// caller must then drop this host, and with it the saved VM.
        pub fn wait(
            &self,
            request: &LaunchRequest<'_>,
            owner: &LocalRun<'_>,
            reserving: impl FnOnce(&str),
        ) -> Result<WaitingVm, ColdRunError> {
            let mut scope = requested(owner);
            let artifacts = verify(request, owner, &mut scope)
                .map_err(|failure| refused(owner, scope, failure))?;
            // The files may hold another trusted base by now, but the saved VM does not.
            if artifacts.base.head().digest() != self.base {
                let failure = InputFailure::Refused(Refusal::BootBundleDigestMismatch);
                return Err(refused(owner, scope, failure));
            }
            let failed = |reason| not_prepared(owner, scope, reason);
            let selected = local::select(&owner.ahead, owner.worker, &owner.policy.backend, None)
                .map_err(failed)?;
            let (inputs, _) =
                local::boot_inputs(&selected, &artifacts, &owner.policy).map_err(failed)?;
            let snapshot = Snapshot {
                file: &self.file,
                digest: self.digest.as_bytes(),
                hash: crate::disk::hash,
            };
            let prepared = selected
                .backend
                .restore(inputs, snapshot)
                .map_err(|_| failed(ColdFailure::BackendPreflight))?;
            let local::Prepared::Waiting(worker, _) = prepared else {
                return Err(failed(ColdFailure::BackendPreflight));
            };
            Ok(WaitingVm {
                application: artifacts.application.digest(),
                base: self.base,
                policy: owner.policy.digest,
                snapshot: self.digest,
                worker,
                certified: evidence::reserve(owner.evidence_root, owner.evidence_key, reserving)
                    .map_err(|_| failed(ColdFailure::EvidenceUnavailable))?,
            })
        }
    }

    impl WaitingVm {
        /// Hand this VM to the launch at the other end of `launch`, which asked for it
        /// with one byte that the caller has read.
        ///
        /// # Errors
        /// Refuses another user, and a launch that has gone. The VM is destroyed.
        pub fn lend(self, launch: UnixStream) -> io::Result<LentVm> {
            require_same_user(&launch)?;
            launch.set_write_timeout(Some(IO_TIMEOUT))?;
            let message = offer(
                self.application,
                self.base,
                self.policy,
                self.snapshot,
                self.certified,
            );
            self.worker.lend(launch, &message).map(LentVm)
        }
    }

    /// What [`receive`] reads, sent along with the worker's socket.
    fn offer(
        application: PackageDigest,
        base: PackageDigest,
        policy: PackageDigest,
        snapshot: PackageDigest,
        certified: [Certified; 2],
    ) -> Vec<u8> {
        let [launch, message] = certified;
        let length = |key: &[u8]| (key.len() as u32).to_be_bytes();
        [
            &MAGIC[..],
            worker::HELLO,
            application.as_bytes(),
            base.as_bytes(),
            policy.as_bytes(),
            snapshot.as_bytes(),
            &length(&launch.1),
            &length(&message.1),
            launch.0.as_bytes(),
            &launch.1,
            message.0.as_bytes(),
            &message.1,
        ]
        .concat()
    }

    impl LentVm {
        /// Block until the launch's guest is ready or the launch is over, so that
        /// preparing the next VM does not slow this one down.
        pub fn wait_ready(&mut self) {
            self.0.wait_ready();
        }

        /// Block until the launch is over, and end whatever it left running.
        pub fn wait_done(self) {
            self.0.wait_done();
        }
    }

    impl WarmStart {
        /// Take the VM waiting at `socket`. Without one there is nothing to use,
        /// which is not an error: the launch then boots one, unless it may not.
        pub fn claim(socket: &Path) -> Self {
            match receive(socket) {
                Ok(([certified, message], vm)) => Self {
                    required: false,
                    certified: Some(certified).into(),
                    message: Some(message).into(),
                    vm: Some(vm).into(),
                },
                Err(error) => {
                    tracing::debug!(%error, "no waiting VM");
                    Self::default()
                }
            }
        }
    }

    fn receive(socket: &Path) -> io::Result<([Certified; 2], SavedVm)> {
        let invalid = || io::Error::from(io::ErrorKind::InvalidData);
        let mut host = UnixStream::connect(socket)?;
        require_same_user(&host)?;
        host.set_read_timeout(Some(IO_TIMEOUT))?;
        host.write_all(&[1])?;
        let mut header = [0; HEADER];
        let files = receive_with_files(&mut host, &mut header)?;
        let wire = files.into_iter().next().ok_or_else(invalid)?;
        let mut fields = &header[..];
        let mut take = |len: usize| fields.split_off(..len).ok_or_else(invalid);
        // Another build of this program may speak to its worker differently.
        if take(8)? != MAGIC || take(8)? != worker::HELLO {
            return Err(invalid());
        }
        let digest = |bytes: &[u8]| -> io::Result<PackageDigest> {
            Ok(PackageDigest::from_bytes(
                bytes.try_into().map_err(|_| invalid())?,
            ))
        };
        let application = digest(take(48)?)?;
        let (base, policy) = (digest(take(48)?)?, digest(take(48)?)?);
        let snapshot = digest(take(48)?)?;
        let lengths = [take(4)?, take(4)?];
        let mut certified = <[Certified; 2]>::default();
        for (length, (name, key)) in lengths.into_iter().zip(&mut certified) {
            let len = u32::from_be_bytes(length.try_into().map_err(|_| invalid())?) as usize;
            if len > MAX_CERTIFIED {
                return Err(invalid());
            }
            let mut id = [0; ID];
            host.read_exact(&mut id)?;
            let hex = |byte: &u8| matches!(byte, b'0'..=b'9' | b'a'..=b'f');
            if !id.iter().all(hex) {
                return Err(invalid());
            }
            *name = id.iter().copied().map(char::from).collect();
            key.resize(len, 0);
            host.read_exact(key)?;
        }
        let worker = Worker::borrowed(UnixStream::from(wire), host);
        let saved = SavedVm {
            application,
            base,
            policy,
            vm: Some((worker, snapshot)),
        };
        Ok((certified, saved))
    }

    fn requested(owner: &LocalRun<'_>) -> Scope {
        Scope {
            expected_application: owner.trust.expected_application,
            ..Scope::default()
        }
    }

    /// Verify as a launch does. Nothing is recorded unless it is refused, since
    /// nothing is launched.
    fn verify(
        request: &LaunchRequest<'_>,
        owner: &LocalRun<'_>,
        scope: &mut Scope,
    ) -> Result<VerifiedArtifacts, InputFailure> {
        let signer = tm_keys::Signer::load(owner.evidence_key)
            .map(|signer| PackageDigest::of(signer.public_key()))
            .map_err(|_| InputFailure::Evidence)?;
        let log = OperationLog::open(owner.evidence_root, owner.evidence_key)?;
        accepted::time_kept(accepted::keep_time(owner.evidence_root))
            .map_err(|_| Refusal::ApplicationTrustUnavailable)?;
        verify_inputs(
            &GuestTarget::fixture(owner.policy.backend.guest_arch()),
            request,
            &owner.ahead,
            &owner.trust,
            owner.evidence_root,
            &log,
            signer,
            scope,
            &mut Lender {
                from: None,
                application: owner.trust.expected_application,
                vm: None,
            },
            &mut (),
        )
    }

    /// Open an attempt for a refusal alone.
    fn record(owner: &LocalRun<'_>, scope: Scope) -> Result<Attempt, ColdRunError> {
        let opened = Attempt::with_scope(owner.evidence_root, owner.evidence_key, scope);
        opened
            .and_then(|mut attempt| attempt.observe(Event::Requested).map(|()| attempt))
            .map_err(|_| unavailable())
    }

    fn unavailable() -> ColdRunError {
        ColdRunError::Verification(VerifyLaunchError::EvidenceUnavailable { attempt_id: None })
    }

    fn refused(owner: &LocalRun<'_>, scope: Scope, failure: InputFailure) -> ColdRunError {
        let InputFailure::Refused(reason) = failure else {
            return unavailable();
        };
        record(owner, scope).map_or_else(
            |error| error,
            |attempt| ColdRunError::Verification(refuse_inputs(attempt, reason)),
        )
    }

    fn not_prepared(owner: &LocalRun<'_>, scope: Scope, reason: ColdFailure) -> ColdRunError {
        record(owner, scope)
            .and_then(|attempt| refuse(attempt, &owner.policy, reason))
            .map_or_else(|error| error, |_| unavailable())
    }

    /// A private file with no name, open once to write and once only to read.
    fn unlinked() -> io::Result<(File, File)> {
        let mut nonce = [0; 16];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| io::Error::other("host entropy unavailable"))?;
        let name = format!("tm-warm-{:032x}", u128::from_be_bytes(nonce));
        let path = std::env::temp_dir().join(name);
        let writer = File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        let reader = File::open(&path);
        std::fs::remove_file(&path)?;
        Ok((writer, reader?))
    }

    #[cfg(all(test, target_os = "linux"))]
    mod launches {
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/support/warm_launch.rs"
        ));
    }

    #[cfg(test)]
    mod tests {
        use std::os::fd::AsFd;
        use std::os::unix::net::UnixListener;
        use std::path::PathBuf;

        use tm_vmm::local_peer::send_with_files;

        use super::*;

        struct Scratch(PathBuf);

        impl Drop for Scratch {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        fn scratch(name: &str) -> Scratch {
            let path = std::env::temp_dir().join(format!("tmw-{name}-{}", std::process::id()));
            tm_audit::private_dir_builder()
                .create(&path)
                .expect("scratch");
            Scratch(path)
        }

        /// Claim from a host that answers with `message` and a socket.
        fn claim(message: &[u8]) -> WarmStart {
            static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            let next = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let scratch = scratch(&format!("claim{next}"));
            let socket = scratch.0.join("s");
            let listener = UnixListener::bind(&socket).expect("listen");
            std::thread::scope(|threads| {
                let host = threads.spawn(|| {
                    let (mut launch, _) = listener.accept().expect("accept");
                    launch.read_exact(&mut [0]).expect("asked");
                    let (wire, _) = UnixStream::pair().expect("pair");
                    let _ = send_with_files(&mut launch, message, &[wire.as_fd()]);
                    // A truncated offer must end here, not at the read timeout.
                    let _ = launch.shutdown(std::net::Shutdown::Write);
                    launch
                });
                let start = WarmStart::claim(&socket);
                // macOS refuses a read timeout on a socket whose peer has closed.
                drop(host.join().expect("host"));
                start
            })
        }

        #[test]
        fn a_lent_vm_is_used_once_and_only_for_its_own_base() {
            let (base, saved) = (PackageDigest::of(b"base"), PackageDigest::of(b"saved"));
            let policy = PackageDigest::of(b"policy");
            let certified = [("a".repeat(32), vec![1, 2, 3]), ("b".repeat(32), vec![4])];
            let app = PackageDigest::of(b"app");
            let offered = offer(app, base, policy, saved, certified.clone());
            let start = claim(&offered);
            let [launch, message] = certified;
            assert_eq!(start.take_certified(), Some(launch));
            assert!(start.take_certified().is_none());
            assert_eq!(start.take_message(), Some(message));
            assert!(start.take_message().is_none());
            let (_, snapshot) = start.take_vm(app, base, policy).expect("a match");
            assert_eq!(snapshot, saved);
            assert!(start.take_vm(app, base, policy).is_none());

            let other = PackageDigest::of(b"other");
            assert!(claim(&offered).take_vm(other, base, policy).is_none());
            assert!(claim(&offered).take_vm(app, other, policy).is_none());
            assert!(claim(&offered).take_vm(app, base, other).is_none());
        }

        #[test]
        fn a_malformed_offer_lends_nothing() {
            let digest = PackageDigest::of(b"base");
            let certified = [("a".repeat(32), vec![1, 2, 3]), ("b".repeat(32), vec![4])];
            let message = offer(digest, digest, digest, digest, certified);
            let refused = |message: &[u8]| {
                let start = claim(message);
                assert!(start.take_certified().is_none());
                assert!(start.take_message().is_none());
                assert!(start.take_vm(digest, digest, digest).is_none());
            };
            // The magic, the worker's version and the attempts' names.
            for at in [0, 8, HEADER, HEADER + ID + 3] {
                let mut altered = message.clone();
                altered[at] = b'/';
                refused(&altered);
            }
            refused(&message[..HEADER - 1]);
            refused(&message[..message.len() - 1]);
            let mut long = message;
            long[HEADER - 4..HEADER].fill(0xff);
            refused(&long);
        }

        #[test]
        fn a_reserved_log_is_used_once_and_never_erased() {
            let scratch = scratch("reserved");
            let key = tm_keys::generate().expect("key");
            let [named, _] = evidence::reserve(&scratch.0, &key, |_| {}).expect("reserved");
            let open = |key: &[u8]| {
                Attempt::create(&scratch.0, key, Scope::default(), Some(named.clone()))
            };
            let log = scratch.0.join(&named.0).join("audit/journal.audit");
            let empty = std::fs::read(&log).expect("log");
            assert!(empty.iter().all(|byte| *byte == 0));

            let mut attempt = open(&key).expect("attempt");
            assert_eq!(attempt.id(), named.0);
            attempt.record(Event::Requested).expect("recorded");
            let written = std::fs::read(&log).expect("log");
            assert_eq!(written.len(), empty.len());

            // Neither a second attempt nor one without a key touches what is there.
            let mut second = open(&key).expect("attempt");
            assert!(second.record(Event::Requested).is_err());
            assert!(open(b"not a key").is_err());
            assert_eq!(std::fs::read(&log).expect("log"), written);

            // Evidence kept somewhere else has no such log, and gets its own.
            let elsewhere = scratch.0.join("elsewhere");
            tm_audit::private_dir_builder()
                .create(&elsewhere)
                .expect("root");
            let scope = Scope::default();
            let mut other = Attempt::create(&elsewhere, &key, scope, Some(named)).expect("attempt");
            other.record(Event::Requested).expect("recorded");
        }

        #[test]
        fn what_is_reserved_for_a_message_is_removed_unless_it_is_taken_or_holds_anything() {
            let scratch = scratch("message");
            let key = tm_keys::generate().expect("key");
            for (taken, used) in [(false, false), (false, true), (true, false)] {
                let [_, message] = evidence::reserve(&scratch.0, &key, |_| {}).expect("reserved");
                let dir = scratch.0.join(&message.0);
                let input = dir.join("mailbox-input");
                if used {
                    std::fs::write(&input, b"a message").expect("input");
                }
                let mut next = evidence::NextKey::Reserved(evidence::Reserved(
                    scratch.0.clone(),
                    message.clone(),
                ));
                if taken {
                    assert_eq!(next.take(), Some(message));
                    assert!(next.take().is_none());
                }
                drop(next);
                assert_eq!(input.exists(), taken || used);
                assert_eq!(dir.join("audit/journal.audit").exists(), taken || used);
                assert_eq!(dir.exists(), taken || used);
            }
        }

        #[test]
        fn a_key_that_another_signer_certified_is_not_used() {
            let (ours, theirs) = (
                tm_keys::generate().expect("key"),
                tm_keys::generate().expect("key"),
            );
            let certified = evidence::certify(&ours).expect("certify");
            if certified.1.is_empty() {
                return; // This host keeps keys in files, which certify nothing.
            }
            let scratch = scratch("foreign");
            let open = |key: &[u8]| {
                Attempt::create(&scratch.0, key, Scope::default(), Some(certified.clone()))
                    .expect("attempt")
            };
            assert_ne!(open(&theirs).id(), certified.0);
            assert_eq!(open(&ours).id(), certified.0);

            let mut next = evidence::NextKey::start(&ours);
            let ahead = next.take().expect("a key made ahead");
            assert!(next.take().is_none());
            let id = ahead.0.clone();
            let attempt = Attempt::create(&scratch.0, &ours, Scope::default(), Some(ahead));
            assert_eq!(attempt.expect("attempt").id(), id);
        }
    }
}

#[cfg(all(test, unix))]
mod janitor_tests {
    use super::*;

    #[test]
    fn a_gone_host_leaves_nothing_but_a_name_that_is_no_longer_its_own() -> io::Result<()> {
        let root = std::env::temp_dir().join(format!("tm-janitor-{}", std::process::id()));
        let (directory, name) = (root.join("endpoint"), root.join("name"));
        for ours in [true, false] {
            fs::create_dir_all(&directory)?;
            fs::write(directory.join("m"), b"")?;
            let target = if ours {
                directory.join("m")
            } else {
                root.join("other")
            };
            std::os::unix::fs::symlink(target, &name)?;
            clean_when_closed(io::empty(), &directory, &name, &root);
            assert!(!directory.exists());
            assert_eq!(name.is_symlink(), !ours);
        }
        // Only the empty log of an attempt that was never lent is removed.
        for (index, lent, used, kept) in [
            (0, "", false, false),
            (2, "\n", false, true),
            (4, "", true, true),
        ] {
            let ids = [index, index + 1].map(|id| format!("{id:032x}"));
            let attempts = ids.each_ref().map(|id| root.join(id));
            for attempt in &attempts {
                fs::create_dir(attempt)?;
                tm_audit::reserve_log(attempt).map_err(io::Error::other)?;
                if used {
                    fs::write(attempt.join("audit/journal.audit"), b"evidence")?;
                }
            }
            let notes = format!("\n{} {}\n{lent}", ids[0], ids[1]);
            clean_when_closed(notes.as_bytes(), &directory, &name, &root);
            for attempt in attempts {
                assert_eq!(attempt.exists(), kept, "{index}");
            }
        }
        assert!(!run_warm_janitor(std::iter::empty()));
        fs::remove_dir_all(&root)
    }
}
