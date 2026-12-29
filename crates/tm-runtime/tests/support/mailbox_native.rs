// A real native mailbox transport witness, below the product client boundary.

include!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../tests/support/native_input.rs"
));
use std::fs::{self, DirBuilder};
use std::num::NonZeroU64;
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{KeyPair, ML_DSA_87_SIGNING, PqdsaKeyPair};
use tm_audit::{InvocationKind, MailboxOutcome, MailboxRequest, Outcome, Scope, verify_receipt};
use tm_contract::mailbox::{Body, Correlation, Epoch, MessageId, Source, WorkloadId};
use tm_package::PackageDigest;

use super::*;
use crate::mailbox::native::MailboxTransport;
use crate::mailbox::worker::Worker;
use crate::launch::{LaunchRequest, LaunchTrust, LocalRun, TrustSource, verify_for_fixture};
use crate::mailbox::{
    CommittedSubmission, LocalBrokerOptions, LocalEndpoint, Observation,
    OutputInspector, SubmissionLimit,
};

include!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/support/entitled_worker.rs"
));

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn native_mailbox_call_and_cast_exchange_on_signed_linux() -> TestResult {
    let Some(fixture) = native_input("TM_SLICE5_MAILBOX_PROBE_DIR") else {
        return Ok(());
    };
    let rng = SystemRandom::new();
    let mut nonce = [0; 16];
    rng.fill(&mut nonce)
        .map_err(|_| "fixture nonce unavailable")?;
    let root = std::env::temp_dir().join(format!(
        "tm-mailbox-native-{:032x}",
        u128::from_ne_bytes(nonce)
    ));
    DirBuilder::new().mode(0o700).create(&root)?;
    let scratch = Scratch(root);
    const CHILD: &str = "TM_RUNTIME_MAILBOX_PROBE_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let binary = scratch.0.join("mailbox-probe");
        fs::copy(std::env::current_exe()?, &binary)?;
        let signing = Command::new("/usr/bin/codesign")
            .args(["--force", "--sign", "-", "--entitlements"])
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../tm-vmm/examples/hvf.entitlements"
            ))
            .arg(&binary)
            .output()?;
        assert!(signing.status.success(), "{signing:?}");
        let run = Command::new(binary)
            .env(CHILD, "1")
            .env(WORKER, sign_worker(&scratch.0)?)
            .arg("native_mailbox_call_and_cast_exchange_on_signed_linux")
            .output()?;
        assert!(
            run.status.success() && String::from_utf8_lossy(&run.stdout).contains("1 passed"),
            "{run:?}"
        );
        return Ok(());
    }

    let fixture = PathBuf::from(fixture);
    // Short, because a Unix socket path is limited.
    let run = std::env::temp_dir().join(format!(
        "tmi-{:08x}",
        u32::from(nonce[0]) << 8 | u32::from(nonce[1])
    ));
    DirBuilder::new().mode(0o700).create(&run)?;
    let run = Scratch(run);
    let key = || {
        PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).and_then(|pair| pair.to_pkcs8v1())
            .map_err(|_| "fixture key unavailable")
    };
    let app_key = key()?;
    let boot_key = key()?;
    let evidence_key = key()?;
    let signer = |bytes: &[u8]| {
        PqdsaKeyPair::from_pkcs8(&ML_DSA_87_SIGNING, bytes)
            .map_err(|_| "fixture signer unavailable")
    };
    let evidence_signer = signer(evidence_key.as_ref())?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let trust = |publisher: &str, key: &[u8]| -> TestResult<PathBuf> {
        let key = signer(key)?;
        let public: String = key
            .public_key()
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let path = scratch.0.join(format!("{publisher}.toml"));
        fs::write(
            &path,
            format!(
                "version = 1\nsuite = \"tm-dev-mldsa87-sha384-v1\"\ngeneration = 1\nvalid_from = {now}\nvalid_until = {}\npublisher = \"{publisher}\"\npublic_key = \"{public}\"\nrevoked_keys = []\nrevoked_manifests = []\n",
                now + 600
            ),
        )?;
        Ok(path)
    };
    let archive = crate::boot::seal_fixture_for(
        tm_package::GuestArch::Aarch64,
        &fs::read(fixture.join("Image"))?,
        &fs::read(fixture.join("initramfs.cpio"))?,
        PackageDigest::of(&fs::read(fixture.join("boot.provenance"))?),
        boot_key.as_ref(),
    )?;
    let boot_digest = crate::boot::digest(&archive)?;
    let boot_bundle = scratch.0.join("probe.boot");
    fs::write(&boot_bundle, archive)?;
    let archive = tm_package::seal_fixture_for(
        tm_package::GuestArch::Aarch64,
        &fs::read(fixture.join("fixture-app"))?,
        boot_digest,
        app_key.as_ref(),
    )?;
    let app_digest = PackageDigest::of(&archive);
    let application = scratch.0.join("probe.tinymachine");
    fs::write(&application, archive)?;
    let mut verified = verify_for_fixture(
        tm_package::GuestArch::Aarch64,
        &LaunchRequest {
            application: &application,
            boot_bundle: Some(&boot_bundle),
        },
        &LaunchTrust {
            packs: &[],
            expected_boot_bundle: None,
            expected_application: app_digest,
            application: TrustSource {
                snapshot: &trust("fixture", app_key.as_ref())?,
                publisher: "fixture",
                minimum_generation: 1,
            },
            boot_bundle: TrustSource {
                snapshot: &trust("boot-fixture", boot_key.as_ref())?,
                publisher: "boot-fixture",
                minimum_generation: 1,
            },
        },
        &scratch.0,
        evidence_key.as_ref(),
        None,
        &crate::launch::ReadAhead::default(),
    )?;
    let policy = LocalPolicy {
        digest: PackageDigest::of(b"native mailbox witness"),
        max_vcpus: 1,
        max_memory_mib: 128,
backend: Default::default(),
    };
    verified.attempt.scope.policy = Some(policy.digest);
    let unrelated = LocalPolicy {
        digest: PackageDigest::of(b"unrelated policy"),
        backend: policy.backend.clone(),
        ..policy
    };
    let worker = test_worker()?;
    let selected = select(&crate::launch::ReadAhead::default(), &worker, &crate::launch::LocalBackend::Hvf, None).unwrap();
    let wrong = resolve(&selected, &verified.artifacts, &unrelated)
    .and_then(|plan| plan.reserve(&scratch.0))
    .map_err(|reason| format!("fixture preflight refused: {reason:?}"))?;
    assert!(matches!(
        wrong.commit(&mut verified.attempt),
        Err(ColdFailure::EvidenceUnavailable)
    ));
    let prepared = resolve(&selected, &verified.artifacts, &policy)
    .and_then(|plan| plan.reserve(&scratch.0))
    .map_err(|reason| format!("fixture admission refused: {reason:?}"))?;
    let machine = prepared.plan.machine();
    let admitted = prepared
        .commit(&mut verified.attempt)
        .map_err(|reason| format!("fixture commit failed: {reason:?}"))?;
    let (reservation, vm) = admitted.start(&selected.backend);
    let mut vm = vm?;
    let result = (|| -> TestResult {
        verified.attempt.record(Event::Started(machine))?;
        vm.wait_ready()?;
        verified.attempt.record(Event::Ready)?;
        vm.begin()?;
        let witness = Witness {
            root: &scratch.0,
            key: evidence_key.as_ref(),
            trust: evidence_signer.public_key().as_ref(),
            scope: verified.attempt.scope,
        };
        witness.stopped_fence_stays_unknown(&mut vm)?;
        witness.exchange(&mut vm, InvocationKind::Call, 1)?;
        witness.exchange(&mut vm, InvocationKind::Cast, 2)?;
        Ok(())
    })();
    assert_eq!(vm.stop(Stop::Abort)?, Stopped::HostDestroyed);
    result?;
    verified.attempt.record(Event::HostStopped)?;
    let receipt = verified.attempt.finish()?;
    let stopped = verify_receipt(
        receipt.as_bytes(),
        evidence_signer.public_key().as_ref(),
        None,
    )?;
    assert_eq!(stopped.outcome(), Outcome::ConfirmedStop);
    assert_eq!(stopped.events().last(), Some(&Event::HostStopped));

    // The same guest behind the local mailbox.
    drop(reservation);
    let (signer, senders) = crate::mailbox::local::test_owner();
    let socket = run.0.join("s");
    let host = tm_package::PackageDigest::of(evidence_signer.public_key().as_ref());
    let (listening, wait) = std::sync::mpsc::channel();
    let notify =
        move |run: &str, _| listening.send(run.to_owned()).map_err(std::io::Error::other);
    std::thread::scope(|threads| -> TestResult {
        // The receiver moves to the client, which alone waits on it.
        let (socket_ref, signer_ref) = (&socket, &signer);
        let client = threads.spawn(move || {
            let run_id = wait.recv().ok()?;
            let endpoint = LocalEndpoint {
                socket: socket_ref,
                signer: signer_ref,
                host,
                run_id: &run_id,
                application: app_digest,
            };
            Some(crate::mailbox::call_local(&endpoint, &[1]))
        });
        let served = crate::launch::serve_mailbox(
            &LaunchRequest {
                application: &application,
                boot_bundle: Some(&boot_bundle),
            },
            &LocalRun {
                trust: LaunchTrust {
                    packs: &[],
                    expected_boot_bundle: None,
                    expected_application: app_digest,
                    application: TrustSource {
                        snapshot: &scratch.0.join("fixture.toml"),
                        publisher: "fixture",
                        minimum_generation: 1,
                    },
                    boot_bundle: TrustSource {
                        snapshot: &scratch.0.join("boot-fixture.toml"),
                        publisher: "boot-fixture",
                        minimum_generation: 1,
                    },
                },
                policy,
                evidence_root: &scratch.0,
                evidence_key: evidence_key.as_ref(),
                worker: &worker,
model: None,
                warm: Default::default(),
                ahead: Default::default(),
            },
            &socket,
            LocalBrokerOptions::new(SubmissionLimit::ONE)
                .senders(Some(&senders))
                .on_listening(Some(&notify)),
        );
        // Unblock the client if the owner never listened.
        drop(notify);
        let reply = client.join().map_err(|_| "client panicked")?;
        let served = served?;
        let reply = reply.ok_or("owner never listened")??;
        assert_eq!(reply.outcome(), MailboxOutcome::Replied);
        let stopped = verify_receipt(
            served.receipt.as_bytes(),
            evidence_signer.public_key().as_ref(),
            None,
        )?;
        assert_eq!(stopped.outcome(), Outcome::ConfirmedStop);
        Ok(())
    })
}

struct Witness<'a> {
    root: &'a Path,
    key: &'a [u8],
    trust: &'a [u8],
    scope: Scope,
}

impl Witness<'_> {
    fn stopped_fence_stays_unknown(&self, vm: &mut Worker) -> TestResult {
        let request = MailboxRequest {
            workload_id: [1; 16],
            original_epoch: 1,
            current_epoch: 1,
            message_id: [200; 16],
            sender: None,
            kind: InvocationKind::Call,
            verified_run: None,
            origin_attempt: None,
        };
        let attempt = CommittedSubmission::stage(
            self.root,
            self.key,
            self.scope,
            request,
            Body::from_slice(&[1])?,
        )?
        .fence()?;
        let policy = OutputInspector::new(&[])?;
        let result = crate::mailbox::native::exchange(
            vm,
            attempt,
            &policy,
            || true,
            |_| panic!("stopped work cannot produce output"),
        )?;
        assert!(result.reply.is_none());
        let verified = verify_receipt(result.receipt.as_bytes(), self.trust, None)?;
        assert_eq!(
            verified.outcome(),
            Outcome::Mailbox(MailboxOutcome::Unknown(
                tm_audit::MailboxReason::Interrupted
            ))
        );
        assert!(
            !verified
                .events()
                .contains(&Event::Mailbox(tm_audit::MailboxEvent::Delivered))
        );
        Ok(())
    }

    fn exchange(&self, vm: &mut Worker, kind: InvocationKind, sequence: u8) -> TestResult {
        let correlation = Correlation {
            workload: WorkloadId([1; 16]),
            epoch: Epoch(NonZeroU64::MIN),
            message: MessageId([sequence; 16]),
        };
        let request = MailboxRequest {
            workload_id: correlation.workload.0,
            original_epoch: 1,
            current_epoch: 1,
            message_id: correlation.message.0,
            sender: None,
            kind,
            verified_run: None,
            origin_attempt: None,
        };
        let attempt = CommittedSubmission::stage(
            self.root,
            self.key,
            self.scope,
            request.clone(),
            Body::from_slice(&[if kind == InvocationKind::Call { 1 } else { 2 }])?,
        )?
        .fence()?;
        let policy = OutputInspector::new(&["fixture-log:"])?;
        let mut stdout = String::new();
        let mut stderr = String::new();
        let complete = crate::mailbox::native::exchange(
            vm,
            attempt,
            &policy,
            || false,
            |event| {
                match event {
                    Observation::Output {
                        source: Source::Stdout,
                        text,
                    } => stdout.push_str(text.as_str()),
                    Observation::Output {
                        source: Source::Stderr,
                        text,
                    } => stderr.push_str(text.as_str()),
                    Observation::OutputEnd(_) => (),
                    other => panic!("unexpected live observation {other:?}"),
                }
                assert!(
                    stdout.len() + stderr.len() <= 16 * 1024,
                    "unexpected fixture output budget"
                );
            },
        )?;
        let expected = match kind {
            InvocationKind::Call => {
                assert!(stdout.starts_with("listing /\n") && stdout.contains("init"));
                assert_eq!(
                    complete.reply.as_ref().map(|text| text.as_str()),
                    Some(stdout.as_str())
                );
                MailboxOutcome::Replied
            }
            InvocationKind::Cast => {
                assert!(complete.reply.is_none());
                assert!(stdout.contains("[REDACTED] first") && stdout.contains("[REDACTED] third"));
                assert_eq!(stderr, "follow: watching fixture.log\n");
                MailboxOutcome::Exited
            }
            InvocationKind::Run => panic!("this witness submits calls and casts"),
        };
        assert_eq!(complete.outcome, expected);
        let verified = verify_receipt(complete.receipt.as_bytes(), self.trust, None)?;
        assert_eq!(verified.attempt_id(), complete.attempt_id);
        assert_eq!(verified.outcome(), Outcome::Mailbox(expected));
        assert_eq!(verified.mailbox_request(), Some(&request));
        for body in verified.record_bodies() {
            let body = body?;
            assert!(!body.contains("listing /") && !body.contains("fixture-log:"));
        }
        Ok(())
    }
}
