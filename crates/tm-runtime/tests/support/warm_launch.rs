// Whole launches from a lent VM, with a scripted guest in place of a real one.
// Everything else is real: signatures, trust, admission, evidence and the
// protocols between the launch, the warm host and the worker.

use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, channel};

use tm_vmm::Stop;

use super::*;
use crate::launch::sealed_machine::SealedMachine;
use crate::launch::{ColdRun, LocalBackend, LocalPolicy, ReadAhead, serve_mailbox};
use crate::mailbox::worker::tests::{StandIn, waiting};
use crate::mailbox::local::test_owner;
use crate::mailbox::{LocalBrokerOptions, LocalEndpoint, SubmissionLimit, call_local};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Stands in for Firecracker, which nothing here runs.
const PROGRAM: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"));
const READY: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/support/ready-worker.sh");

struct Bed {
    root: PathBuf,
    machine: SealedMachine,
}

impl Drop for Bed {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn policy() -> LocalPolicy {
    LocalPolicy {
        digest: PackageDigest::of(b"scripted guest policy"),
        max_vcpus: 1,
        max_memory_mib: 512,
        backend: LocalBackend::Firecracker {
            program: Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml"),
            digest: PackageDigest::of(PROGRAM),
            sandbox: Default::default(),
        },
    }
}

impl Bed {
    fn new(name: &str, disk: Option<&[u8]>) -> Result<Self, Box<dyn std::error::Error>> {
        let root = std::env::temp_dir().join(format!("tml-{name}-{}", std::process::id()));
        tm_audit::private_dir_builder().create(&root)?;
        // Enough of a header to pass for a kernel of this host's architecture.
        let mut kernel = [0; 64];
        if cfg!(target_arch = "x86_64") {
            kernel[..6].copy_from_slice(b"\x7fELF\x02\x01");
            kernel[18] = 62;
        } else {
            kernel[56..60].copy_from_slice(b"ARM\x64");
        }
        let arch = policy().backend.guest_arch();
        let machine = SealedMachine::new(&root, arch, &kernel, b"initramfs", disk)?;
        Ok(Self { root, machine })
    }

    fn owner<'a>(&'a self, worker: &'a Path, warm: WarmStart) -> LocalRun<'a> {
        LocalRun {
            trust: self.machine.trust(),
            policy: policy(),
            evidence_root: &self.root,
            evidence_key: &self.machine.evidence_key,
            worker,
            model: None,
            warm,
            ahead: Default::default(),
        }
    }

    /// A host for this machine whose saved VM is only a few bytes.
    fn host(&self) -> Result<WarmHost, Box<dyn std::error::Error>> {
        Ok(WarmHost {
            base: self.machine.base,
            file: File::open(&self.root)?,
            digest: PackageDigest::of(b"saved"),
        })
    }

    /// Lend a scripted guest to `launch`, and say how the guest was stopped.
    fn lend<T>(
        &self,
        guest: impl FnOnce(&[u8], std::sync::mpsc::Sender<Stop>) -> Option<StandIn> + Send + 'static,
        launch: impl FnOnce(WarmStart) -> T,
    ) -> Result<(T, Receiver<Stop>), Box<dyn std::error::Error>> {
        self.lend_from(self.host()?, guest, launch)
    }

    fn lend_from<T>(
        &self,
        host: WarmHost,
        guest: impl FnOnce(&[u8], std::sync::mpsc::Sender<Stop>) -> Option<StandIn> + Send + 'static,
        launch: impl FnOnce(WarmStart) -> T,
    ) -> Result<(T, Receiver<Stop>), Box<dyn std::error::Error>> {
        let (stops, stopped) = channel();
        let worker = waiting(move |app| guest(app, stops))?;
        let launched = self.lend_worker(host, worker, |warm| launch(warm.require()))?;
        Ok((launched, stopped))
    }

    fn lend_worker<T>(
        &self,
        host: WarmHost,
        worker: Worker,
        launch: impl FnOnce(WarmStart) -> T,
    ) -> Result<T, Box<dyn std::error::Error>> {
        let vm = WaitingVm {
            application: self.machine.trust().expected_application,
            base: host.base,
            policy: policy().digest,
            snapshot: host.digest,
            worker,
            certified: evidence::reserve(&self.root, &self.machine.evidence_key, |_| {})?,
        };
        let socket = self.root.join("w");
        let listener = std::os::unix::net::UnixListener::bind(&socket)?;
        let launched = std::thread::scope(|threads| -> io::Result<T> {
            let host = threads.spawn(|| -> io::Result<()> {
                let mut asking = listener.accept()?.0;
                io::Read::read_exact(&mut asking, &mut [0])?;
                let mut lent = vm.lend(asking)?;
                lent.wait_ready();
                lent.wait_done();
                Ok(())
            });
            let launched = launch(WarmStart::claim(&socket));
            host.join().expect("host")?;
            Ok(launched)
        })?;
        Ok(launched)
    }

    fn run(&self, warm: WarmStart) -> Result<ColdRun, ColdRunError> {
        self.serve(&self.owner(Path::new("/nonexistent"), warm))
    }

    /// One launch that serves one call and stops.
    fn serve(&self, owner: &LocalRun<'_>) -> Result<ColdRun, ColdRunError> {
        let (signer, senders) = test_owner();
        let socket = self.root.join("s");
        let (listening, wait) = channel();
        let notify = move |run: &str, _| listening.send(run.to_owned()).map_err(io::Error::other);
        let host = host_of(owner);
        let application = owner.trust.expected_application;
        std::thread::scope(|threads| {
            let (socket, signer) = (&socket, &signer);
            threads.spawn(move || {
                let run_id = wait.recv().ok()?;
                let endpoint =
                    LocalEndpoint { socket, signer, host, run_id: &run_id, application };
                call_local(&endpoint, b"ping").ok()
            });
            let options = LocalBrokerOptions::new(SubmissionLimit::ONE)
                .senders(Some(&senders))
                .on_listening(Some(&notify));
            let served = serve_mailbox(&self.machine.request(), owner, socket, options);
            // Unblock the client if the owner never listened.
            drop(notify);
            served
        })
    }
}

fn ready(app: &[u8], stops: std::sync::mpsc::Sender<Stop>) -> Option<StandIn> {
    assert_eq!(app, b"application");
    Some(StandIn::new(true, stops))
}

fn reason(result: Result<ColdRun, ColdRunError>) -> ColdFailure {
    match result {
        Err(ColdRunError::Attempt { reason, receipt: Some(_), .. }) => reason,
        other => panic!("expected a recorded failure: {other:?}"),
    }
}

#[test]
fn a_lent_vm_runs_the_app_after_admission_and_its_receipt_names_the_snapshot() -> TestResult {
    for (name, disk) in [("plain", None), ("disk", Some(&[7; 4096][..]))] {
        let bed = Bed::new(name, disk)?;
        let (launched, stopped) = bed.lend(ready, |warm| bed.run(warm))?;
        let plan = launched?.plan;
        let machine = plan.machine();
        assert_eq!(plan.boot_bundle(), bed.machine.base);
        assert_eq!(plan.policy(), policy().digest);
        assert_eq!(plan.capabilities(), ["vsock"]);
        assert_eq!(machine.snapshot, Some(PackageDigest::of(b"saved")));
        assert_eq!(machine.guest_checks_disks, disk.is_some());
        assert_eq!(stopped.recv()?, Stop::AcknowledgeReady);
    }
    Ok(())
}

/// The events of the one launch in `bed`, from its signed receipt.
fn events(bed: &Bed, attempt: &str) -> Result<Vec<Event>, Box<dyn std::error::Error>> {
    let receipt = std::fs::read(bed.root.join(attempt).join("audit/execution.receipt"))?;
    let signer = tm_keys::Signer::load(&bed.machine.evidence_key)?;
    Ok(tm_audit::verify_receipt(&receipt, signer.public_key(), None)?.events().to_vec())
}

#[test]
fn a_lent_vm_excuses_only_the_images_it_booted_and_the_receipt_says_so() -> TestResult {
    // With a disk, the images are followed by padding and by bytes that are checked.
    for (name, disk) in [("unread", None), ("unread-disk", Some(&[7; 4096][..]))] {
        let bed = Bed::new(name, disk)?;
        let path = bed.machine.request().application.to_owned();
        let whole = std::fs::read(&path)?;
        let image = whole.windows(9).rposition(|bytes| bytes == b"initramfs").ok_or("image")?;
        let mut damaged = whole.clone();
        damaged[image] ^= 1;
        std::fs::write(&path, &damaged)?;
        let (launched, _) = bed.lend(ready, |warm| bed.run(warm))?;
        let events = events(&bed, &launched?.attempt_id)?;
        assert!(events.contains(&Event::BootManifestVerified));
        assert!(!events.contains(&Event::BootBundleVerified));

        let refusal = |result| match result {
            Err(ColdRunError::Verification(VerifyLaunchError::Refused { reason, .. })) => reason,
            other => panic!("expected a refusal: {other:?}"),
        };
        // Anyone who would boot them reads them: a launch without a VM, and the host.
        assert_eq!(refusal(bed.run(WarmStart::default())), Refusal::BootBundleUnverified);
        let owner = bed.owner(Path::new(READY), WarmStart::default());
        let waited = bed.host()?.wait(&bed.machine.request(), &owner, |_| {});
        assert_eq!(refusal(waited.map(|_| unreachable!())), Refusal::BootBundleUnverified);

        // Nothing else in the file is excused.
        std::fs::remove_file(bed.root.join("w"))?;
        let signature = whole[..image].windows(8).rposition(|b| b == b"TINYBOT\x02").ok_or("head")?;
        let mut forged = whole.clone();
        forged[signature + 40] ^= 1;
        let longer = [&whole[..], b"x"].concat();
        for changed in [&forged[..], &whole[..whole.len() - 1], &longer] {
            std::fs::write(&path, changed)?;
            let (launched, _) = bed.lend(ready, |warm| bed.run(warm))?;
            assert_eq!(refusal(launched), Refusal::BootBundleUnverified);
            std::fs::remove_file(bed.root.join("w"))?;
        }
    }
    Ok(())
}

#[test]
fn a_machine_read_ahead_is_checked_like_any_other() -> TestResult {
    for (name, disk) in [("ahead", None), ("ahead-disk", Some(&[7; 4096][..]))] {
        let bed = Bed::new(name, disk)?;
        let request = bed.machine.request();
        let path = request.application;
        let read_ahead = || LocalRun {
            ahead: ReadAhead::start(path, &WarmStart::default()),
            ..bed.owner(Path::new(READY), WarmStart::default())
        };
        bed.host()?.wait(&request, &read_ahead(), |_| {})?;
        // The images were read, and then a VM is lent after all.
        let (launched, _) = bed.lend(ready, |warm| {
            let owner = LocalRun { warm, ..read_ahead() };
            bed.serve(&owner)
        })?;
        assert!(events(&bed, &launched?.attempt_id)?.contains(&Event::BootManifestVerified));
        std::fs::remove_file(bed.root.join("w"))?;

        // With a VM waiting nothing is read ahead, so this never sees the garbage.
        let mut whole = std::fs::read(path)?;
        let (launched, _) = bed.lend(ready, |warm| {
            std::fs::write(path, b"garbage").expect("machine");
            let ahead = ReadAhead::start(path, &warm);
            std::fs::write(path, &whole).expect("machine");
            let owner = LocalRun { ahead, ..bed.owner(Path::new(READY), warm) };
            bed.serve(&owner)
        })?;
        launched?;

        let image = whole.windows(9).rposition(|bytes| bytes == b"initramfs").ok_or("image")?;
        whole[image] ^= 1;
        std::fs::write(path, &whole)?;
        assert!(matches!(
            bed.host()?.wait(&request, &read_ahead(), |_| {}),
            Err(ColdRunError::Verification(VerifyLaunchError::Refused {
                reason: Refusal::BootBundleUnverified,
                ..
            }))
        ));
    }
    Ok(())
}

#[test]
fn a_lent_vm_of_another_base_excuses_nothing() -> TestResult {
    let bed = Bed::new("other", None)?;
    let mut host = bed.host()?;
    host.base = PackageDigest::of(b"another base");
    let (launched, _) = bed.lend_from(host, |_, _| panic!("it got the app"), |warm| bed.run(warm))?;
    let Err(ColdRunError::Attempt { reason: ColdFailure::NoWarmVm, receipt: Some(receipt), .. }) =
        launched
    else {
        panic!("expected a refusal");
    };
    let signer = tm_keys::Signer::load(&bed.machine.evidence_key)?;
    let receipt = tm_audit::verify_receipt(receipt.as_bytes(), signer.public_key(), None)?;
    assert!(receipt.events().contains(&Event::BootBundleVerified));
    Ok(())
}

#[test]
fn a_host_has_no_vm_wait_once_its_files_name_another_base() -> TestResult {
    let bed = Bed::new("moved", None)?;
    let mut host = bed.host()?;
    host.base = PackageDigest::of(b"another base");
    let owner = bed.owner(Path::new(READY), WarmStart::default());
    let Err(ColdRunError::Verification(VerifyLaunchError::Refused { reason, .. })) =
        host.wait(&bed.machine.request(), &owner, |_| {})
    else {
        panic!("expected a refusal");
    };
    assert_eq!(reason, Refusal::BootBundleDigestMismatch);
    Ok(())
}

#[test]
fn a_lent_vm_excuses_no_check_of_who_signed_the_base() -> TestResult {
    let bed = Bed::new("signer", None)?;
    let refused = |change: &dyn Fn(&mut LocalRun<'_>)| -> Result<Refusal, Box<dyn std::error::Error>> {
        let (launched, _) = bed.lend(|_, _| panic!("it got the app"), |warm| {
            let mut owner = bed.owner(Path::new("/nonexistent"), warm);
            change(&mut owner);
            bed.serve(&owner)
        })?;
        std::fs::remove_file(bed.root.join("w"))?;
        match launched {
            Err(ColdRunError::Verification(VerifyLaunchError::Refused { reason, .. })) => Ok(reason),
            other => panic!("expected a refusal: {other:?}"),
        }
    };
    let other = PackageDigest::of(b"another base");
    let pinned = refused(&|owner| owner.trust.expected_boot_bundle = Some(other))?;
    assert_eq!(pinned, Refusal::BootBundleDigestMismatch);
    let publisher = refused(&|owner| owner.trust.boot_bundle.publisher = "someone-else")?;
    assert_eq!(publisher, Refusal::BootBundleUnverified);

    // The host prepared its VM before the key was revoked.
    let signer = tm_keys::Signer::load(&bed.machine.boot_key)?;
    let host = bed.host()?;
    let trust = std::fs::read_to_string(&bed.machine.boot_trust)?;
    let revoked = trust.replace("generation = 1", "generation = 2").replace(
        "revoked_keys = []",
        &format!("revoked_keys = [\"{}\"]", PackageDigest::of(signer.public_key())),
    );
    let (launched, _) = bed.lend_from(host, |_, _| panic!("it got the app"), |warm| {
        std::fs::write(&bed.machine.boot_trust, &revoked).expect("trust");
        bed.run(warm)
    })?;
    let Err(ColdRunError::Verification(VerifyLaunchError::Refused { reason, .. })) = launched else {
        panic!("expected a refusal");
    };
    assert_eq!(reason, Refusal::BootBundleUnverified);
    Ok(())
}

#[test]
fn a_lent_vm_excuses_no_overlap_of_signers() -> TestResult {
    let mut bed = Bed::new("overlap", None)?;
    let host = bed.host()?;
    bed.machine.evidence_key.clone_from(&bed.machine.boot_key);
    let (launched, _) = bed.lend_from(host, |_, _| panic!("it got the app"), |warm| bed.run(warm))?;
    let Err(ColdRunError::Verification(VerifyLaunchError::Refused { reason, .. })) = launched else {
        panic!("expected a refusal");
    };
    assert_eq!(reason, Refusal::SignerRolesOverlap);
    Ok(())
}

#[test]
fn a_process_handoff_has_one_delivery_even_when_the_start_ack_is_lost() -> TestResult {
    use tm_audit::{Outcome, Reason, verify_receipt};
    use crate::mailbox::worker::tests::waiting_process;
    for (name, lose_ack) in [("acked", false), ("unacked", true)] {
        let bed = Bed::new(name, None)?;
        let marker = bed.root.join("delivered");
        let worker = waiting_process(&marker, lose_ack)?;
        // Ordinary run: fresh boot is permitted on a miss, but not on loss
        // of the start acknowledgment after the app has crossed this wire.
        let result = bed.lend_worker(bed.host()?, worker, |warm| bed.run(warm))?;
        let (id, outcome) = match result {
            Ok(run) if !lose_ack => {
                assert_eq!(run.plan.machine().snapshot, Some(PackageDigest::of(b"saved")));
                (run.attempt_id, Outcome::ConfirmedStop)
            }
            Err(ColdRunError::Attempt {
                attempt_id,
                reason: ColdFailure::StartUnconfirmed,
                receipt: Some(_),
            }) if lose_ack => (attempt_id, Outcome::Unknown(Reason::StartUnconfirmed)),
            other => panic!("unexpected launch result: {other:?}"),
        };
        assert_eq!(std::fs::read(marker)?, b"application");
        let mut journals = Vec::new();
        for entry in std::fs::read_dir(&bed.root)? {
            let path = entry?.path();
            if path.join("audit").is_dir() {
                journals.push(path);
            }
        }
        // The launch, and the call it served if it started: never a second launch.
        assert_eq!(journals.len(), if lose_ack { 1 } else { 2 }, "{journals:?}");
        assert!(journals.contains(&bed.root.join(&id)));
        let signer = tm_keys::Signer::load(&bed.machine.evidence_key)?;
        let bytes = std::fs::read(bed.root.join(&id).join("audit/execution.receipt"))?;
        let receipt = verify_receipt(&bytes, signer.public_key(), None)?;
        assert_eq!(receipt.attempt_id(), id);
        assert_eq!(receipt.outcome(), outcome);
    }
    Ok(())
}

#[test]
fn a_lent_vm_that_fails_is_never_reported_as_a_run() -> TestResult {
    let bed = Bed::new("failed", None)?;
    let (launched, _) = bed.lend(|_, _| None, |warm| bed.run(warm))?;
    assert_eq!(reason(launched), ColdFailure::StartUnconfirmed);
    std::fs::remove_file(bed.root.join("w"))?;
    let unready = |_: &[u8], stops| Some(StandIn::new(false, stops));
    let (launched, stopped) = bed.lend(unready, |warm| bed.run(warm))?;
    assert_eq!(reason(launched), ColdFailure::ReadinessFailed);
    assert_eq!(stopped.recv()?, Stop::Abort);
    // The one that was lent is gone, and this launch may not boot its own.
    let gone = WarmStart::claim(&bed.root.join("w")).require();
    assert_eq!(reason(bed.run(gone)), ColdFailure::NoWarmVm);
    Ok(())
}

#[test]
fn a_mailbox_is_served_from_a_lent_vm() -> TestResult {
    let bed = Bed::new("mailbox", None)?;
    let (signer, senders) = test_owner();
    let socket = bed.root.join("s");
    let (served, stopped) = bed.lend(ready, |warm| {
        let owner = bed.owner(Path::new("/nonexistent"), warm);
        let (listening, wait) = channel();
        let notify = move |run: &str, _| listening.send(run.to_owned()).map_err(io::Error::other);
        let host = host_of(&owner);
        let application = owner.trust.expected_application;
        std::thread::scope(|threads| {
            let (socket, signer) = (&socket, &signer);
            let client = threads.spawn(move || {
                let run_id = wait.recv().ok()?;
                let endpoint =
                    LocalEndpoint { socket, signer, host, run_id: &run_id, application };
                call_local(&endpoint, b"ping").ok()
            });
            let options = LocalBrokerOptions::new(SubmissionLimit::ONE)
                .senders(Some(&senders))
                .on_listening(Some(&notify));
            let served = serve_mailbox(&bed.machine.request(), &owner, socket, options);
            // Unblock the client if the owner never listened.
            drop(notify);
            (served, client.join().expect("client"))
        })
    })?;
    let (served, reply) = served;
    assert!(served?.plan.machine().snapshot.is_some());
    let reply = reply.ok_or("no reply")?;
    assert_eq!(reply.outcome(), tm_audit::MailboxOutcome::Replied);
    assert_eq!(stopped.recv()?, Stop::AcknowledgeReady);
    // The launch and its message used the two logs reserved for them, and made no other.
    let logs = std::fs::read_dir(&bed.root)?
        .filter_map(|entry| std::fs::read(entry.ok()?.path().join("audit/journal.audit")).ok())
        .collect::<Vec<_>>();
    assert_eq!(logs.len(), 2);
    assert!(logs.iter().all(|log| log.iter().any(|byte| *byte != 0)));
    let gone = bed.owner(Path::new("/nonexistent"), WarmStart::default().require());
    let options = LocalBrokerOptions::new(SubmissionLimit::ONE);
    let refused = serve_mailbox(&bed.machine.request(), &gone, &socket, options);
    assert_eq!(reason(refused), ColdFailure::NoWarmVm);
    Ok(())
}

#[test]
fn a_vm_waits_only_while_its_worker_and_its_trust_hold() -> TestResult {
    let bed = Bed::new("wait", Some(&[7; 4096]))?;
    let host = bed.host()?;
    let wait = |worker: &str| {
        let owner = bed.owner(Path::new(worker), WarmStart::default());
        host.wait(&bed.machine.request(), &owner, |_| {})
    };
    let waiting = wait(READY)?;
    assert_eq!((waiting.base, waiting.snapshot), (host.base(), host.snapshot()));
    // Nobody is on the other end, so the VM is ended and not lent.
    let (launch, _) = UnixStream::pair()?;
    assert!(waiting.lend(launch).is_err());
    for broken in ["/usr/bin/true", "/nonexistent"] {
        assert_eq!(reason(wait(broken).map(|_| unreachable!())), ColdFailure::BackendPreflight);
    }
    // The files hold a base that is trusted, but is not the one that was saved.
    let other = WarmHost { base: PackageDigest::of(b"another base"), ..bed.host()? };
    let owner = bed.owner(Path::new(READY), WarmStart::default());
    assert!(matches!(
        other.wait(&bed.machine.request(), &owner, |_| {}),
        Err(ColdRunError::Verification(VerifyLaunchError::Refused {
            reason: Refusal::BootBundleDigestMismatch,
            ..
        }))
    ));
    std::fs::write(bed.machine.trust().boot_bundle.snapshot, b"revoked")?;
    assert!(matches!(
        wait(READY),
        Err(ColdRunError::Verification(VerifyLaunchError::Refused {
            reason: Refusal::BootTrustUnavailable,
            ..
        }))
    ));
    Ok(())
}

fn host_of(owner: &LocalRun<'_>) -> PackageDigest {
    PackageDigest::of(tm_keys::Signer::load(owner.evidence_key).expect("evidence key").public_key())
}
