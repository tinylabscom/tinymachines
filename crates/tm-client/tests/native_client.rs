//! Opt-in native witness through the product library, not the CLI.

#![cfg(all(target_os = "macos", target_arch = "aarch64"))]

#[path = "../../../tests/support/native_input.rs"]
mod native_input;
#[allow(unused_imports)]
use native_input::native_input;
use std::fs::{self, DirBuilder};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{KeyPair, ML_DSA_87_SIGNING, PqdsaKeyPair};
use tm_audit::{Outcome, Reason};
use tm_client::{
    Client, ColdRunError, LaunchRequest, LaunchTrust, LocalBackend, LocalPolicy, LocalRun,
    PackageDigest, TransientMailboxError, TrustSource, VerifyLaunchError, WarmError, WarmStart,
};

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

include!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../tm-runtime/tests/support/entitled_worker.rs"
));

#[test]
fn local_client_returns_native_success_and_refusal_receipts()
-> Result<(), Box<dyn std::error::Error>> {
    let Some(fixture) = native_input("TM_SLICE4_SIGNED_FIXTURE_DIR") else {
        return Ok(());
    };
    let fixture = PathBuf::from(fixture);
    let rng = SystemRandom::new();
    let mut nonce = [0; 16];
    rng.fill(&mut nonce)
        .map_err(|_| "native client test entropy unavailable")?;
    let path = std::env::temp_dir().join(format!(
        "tm-native-client-{:032x}",
        u128::from_ne_bytes(nonce)
    ));
    DirBuilder::new().mode(0o700).create(&path)?;
    let scratch = Scratch(path);
    const CHILD: &str = "TM_CLIENT_NATIVE_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let executable = scratch.0.join("native_client");
        fs::copy(std::env::current_exe()?, &executable)?;
        let sign = Command::new("/usr/bin/codesign")
            .args(["--force", "--sign", "-", "--entitlements"])
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../tm-vmm/examples/hvf.entitlements"
            ))
            .arg(&executable)
            .output()?;
        assert!(sign.status.success(), "{sign:?}");
        let run = Command::new(executable)
            .args([
                "--exact",
                "local_client_returns_native_success_and_refusal_receipts",
            ])
            .env(CHILD, "1")
            .env(WORKER, sign_worker(&scratch.0)?)
            .output()?;
        assert!(
            run.status.success() && String::from_utf8_lossy(&run.stdout).contains("1 passed"),
            "{run:?}"
        );
        return Ok(());
    }

    let tm_client::Readiness::Hvf(profile) = Client::local().doctor(Some("hvf"))? else {
        return Err("requested HVF, got a different backend".into());
    };
    assert_eq!(profile.capabilities, ["vsock"]);
    let key = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING)
        .and_then(|pair| pair.to_pkcs8v1())
        .map_err(|_| "native client signer unavailable")?;
    let signer = PqdsaKeyPair::from_pkcs8(&ML_DSA_87_SIGNING, key.as_ref())
        .map_err(|_| "native client signer invalid")?;
    let trust = signer.public_key().as_ref();
    let app_trust = fixture.join("app-trust.toml");
    let boot_trust = fixture.join("boot-trust.toml");
    let boot_bundle = fixture.join("fixture.boot");
    let owner = LocalRun {
        trust: LaunchTrust {
            packs: &[],
            expected_boot_bundle: None,
            expected_application: fs::read_to_string(fixture.join("expected-app.digest"))?
                .trim()
                .parse()?,
            application: TrustSource {
                snapshot: &app_trust,
                publisher: "fixture",
                minimum_generation: 1,
            },
            boot_bundle: TrustSource {
                snapshot: &boot_trust,
                publisher: "boot-fixture",
                minimum_generation: 1,
            },
        },
        policy: LocalPolicy {
            digest: PackageDigest::of(b"native product client test policy"),
            max_vcpus: 1,
            max_memory_mib: 128,
            backend: Default::default(),
        },
        evidence_root: &scratch.0,
        evidence_key: key.as_ref(),
        worker: &test_worker()?,
        model: None,
        warm: Default::default(),
        ahead: Default::default(),
    };
    let client = Client::local();
    let mut ignore = |_, _: &str| Ok(());
    let accepted = client
        .run(
            &LaunchRequest {
                application: &fixture.join("fixture.tinymachine"),
                boot_bundle: Some(&boot_bundle),
            },
            &owner,
            sender,
            b"",
            &mut ignore,
        )?
        .stopped;
    let observed = client.verify_execution_receipt(&accepted.receipt.bytes()?[..], trust, None)?;
    assert_eq!(observed.outcome(), Outcome::ConfirmedStop);
    assert_eq!(
        accepted.plan.application(),
        owner.trust.expected_application
    );
    assert_eq!(
        accepted.plan.boot_bundle(),
        tm_client::boot_digest(&fs::read(&boot_bundle)?)?
    );
    assert_eq!(accepted.plan.policy(), owner.policy.digest);
    assert_eq!(accepted.plan.capabilities(), ["vsock"]);
    assert_eq!(observed.machine(), Some(accepted.plan.machine()));
    let profile = accepted.plan.machine();
    assert_eq!((profile.vcpus, profile.memory_mib), (1, 128));
    let refused = client.run(
        &LaunchRequest {
            application: &fixture.join("other.tinymachine"),
            boot_bundle: Some(&boot_bundle),
        },
        &owner,
        sender,
        b"",
        &mut ignore,
    );
    let Err(TransientMailboxError::Launch(ColdRunError::Verification(
        VerifyLaunchError::Refused { receipt, .. },
    ))) = refused
    else {
        panic!("expected an independently verifiable refusal receipt");
    };
    let observed = client.verify_execution_receipt(&receipt.bytes()?[..], trust, None)?;
    assert_eq!(
        observed.outcome(),
        Outcome::Refused(Reason::ApplicationDigestMismatch)
    );
    assert_eq!(observed.machine(), None);
    keeps_one_vm_waiting_until_its_base_is_refused(&fixture, &scratch.0, &owner)
}

/// Runs in the entitled child above, with its `owner`.
fn keeps_one_vm_waiting_until_its_base_is_refused(
    fixture: &Path,
    scratch: &Path,
    owner: &LocalRun<'_>,
) -> Result<(), Box<dyn std::error::Error>> {
    let client = Client::local();
    let (machine, boot_bundle) = (
        fixture.join("fixture.tinymachine"),
        fixture.join("fixture.boot"),
    );
    let request = LaunchRequest {
        application: &machine,
        boot_bundle: Some(&boot_bundle),
    };
    let with = |boot_trust, evidence_root, backend, warm| LocalRun {
        trust: LaunchTrust {
            application: TrustSource {
                ..owner.trust.application
            },
            boot_bundle: TrustSource {
                snapshot: boot_trust,
                ..owner.trust.boot_bundle
            },
            ..owner.trust
        },
        policy: LocalPolicy {
            backend,
            ..owner.policy
        },
        evidence_root,
        evidence_key: owner.evidence_key,
        worker: owner.worker,
        model: None,
        warm,
        ahead: Default::default(),
    };
    let name = scratch.join("warm");
    let trusted = fixture.join("boot-trust.toml");
    let refusal = |request: &LaunchRequest<'_>, owner: &LocalRun<'_>, name: &Path| {
        let never = |_| panic!("no VM can be waiting");
        client
            .keep_warm(request, owner, name, never)
            .expect_err("a refused machine")
    };

    // Another host is listening, then is gone but left its name behind.
    let other = std::env::temp_dir().join(format!("tmo-{}", std::process::id()));
    let listener = std::os::unix::net::UnixListener::bind(&other)?;
    std::os::unix::fs::symlink(&other, &name)?;
    let refused = refusal(&request, owner, &name);
    assert_eq!(refused.to_string(), "this machine is already kept warm");
    drop(listener);
    fs::remove_file(&other)?;
    assert!(name.is_symlink());

    let elsewhere = LaunchRequest {
        application: &fixture.join("other.tinymachine"),
        ..request
    };
    assert!(matches!(
        refusal(&elsewhere, owner, &name),
        WarmError::Launch(ColdRunError::Verification(
            VerifyLaunchError::Refused { .. }
        ))
    ));
    assert!(!name.is_symlink());
    let firecracker = LocalBackend::Firecracker {
        program: PathBuf::from("/firecracker"),
        digest: PackageDigest::of(b"firecracker"),
        sandbox: Default::default(),
    };
    let unsupported = with(&trusted, scratch, firecracker, Default::default());
    let refused = refusal(&request, &unsupported, &name);
    let WarmError::Launch(cause) = &refused else {
        return Err(refused.into());
    };
    assert_eq!(refused.to_string(), cause.to_string());
    let missing = scratch.join("missing");
    let unrecorded = with(&trusted, &missing, Default::default(), Default::default());
    assert!(matches!(
        refusal(&request, &unrecorded, &name),
        WarmError::Launch(ColdRunError::Verification(
            VerifyLaunchError::EvidenceUnavailable { .. }
        ))
    ));
    let refused = refusal(&request, owner, &missing.join("warm"));
    assert!(
        refused
            .to_string()
            .starts_with("could not keep the machine warm")
    );

    // No host answers, and this launch may not boot a VM of its own.
    let cold = WarmStart::claim(&name).require();
    let cold = with(&trusted, scratch, Default::default(), cold);
    let mut ignore = |_, _: &str| Ok(());
    let refused = client.run(&request, &cold, sender, b"", &mut ignore);
    assert!(matches!(
        refused,
        Err(TransientMailboxError::Launch(ColdRunError::Attempt {
            reason: tm_runtime::launch::ColdFailure::NoWarmVm,
            ..
        }))
    ));

    let changing = scratch.join("changing-trust.toml");
    fs::copy(&trusted, &changing)?;
    let (ready, waiting) = std::sync::mpsc::channel();
    std::thread::scope(|threads| -> Result<(), Box<dyn std::error::Error>> {
        let host = threads.spawn(|| {
            let host = with(&changing, scratch, Default::default(), Default::default());
            let ready = ready;
            Client::local().keep_warm(&request, &host, &name, |vm| {
                let _ = ready.send(vm);
            })
        });
        for last in [false, true] {
            let vm = waiting.recv()?;
            if last {
                let expired = fs::read_to_string(&changing)?
                    .replace("\nvalid_until = ", "\nvalid_until = 1 # ");
                fs::write(&changing, expired)?;
            }
            let warm = WarmStart::claim(&name.read_link()?).require();
            let owner = with(&trusted, scratch, Default::default(), warm);
            let run = client
                .run(&request, &owner, sender, b"", &mut ignore)?
                .stopped;
            assert_eq!(run.plan.machine().snapshot, Some(vm.snapshot));
        }
        assert!(
            waiting.recv().is_err(),
            "a VM of a refused base was offered"
        );
        let ended = host.join().map_err(|_| "the warm host panicked")?;
        assert!(matches!(
            ended,
            Err(WarmError::Launch(ColdRunError::Verification(
                VerifyLaunchError::Refused { .. }
            )))
        ));
        assert!(!name.is_symlink());
        Ok(())
    })
}

#[test]
#[ignore = "requires an entitled executable and operator-provisioned builder trust fixtures"]
fn build_returns_a_verified_preparation_without_launching_a_workload()
-> Result<(), Box<dyn std::error::Error>> {
    let project =
        PathBuf::from(std::env::var_os("TM_NIX_PRODUCT_PROJECT").ok_or("missing project")?);
    let config =
        PathBuf::from(std::env::var_os("TM_NIX_PRODUCT_CONFIG").ok_or("missing build config")?);
    let expected_base: PackageDigest = std::env::var("TM_NIX_PRODUCT_BASE_PIN")?.parse()?;
    let scratch = std::env::temp_dir().join(format!("tm-client-build-{}", std::process::id()));
    std::fs::create_dir_all(&scratch)?;
    let worker = sign_worker(&scratch)?;
    let mut built = Client::at(scratch.join("home")).build(&project, &config, &worker)?;
    assert_eq!(built.machine.base, expected_base);
    let mut archive = Vec::new();
    assert_eq!(
        built.machine.write_archive(&mut archive)?,
        PackageDigest::of(&archive)
    );
    let members = tm_runtime::machine::MachineMembers::read(&archive)?;
    assert_eq!(
        built.machine.application,
        PackageDigest::of(members.application)
    );
    assert_eq!(built.provenance.builder.as_str(), "nix");
    assert_ne!(built.provenance.id, [0; 16]);
    Ok(())
}

/// A software key, so the test never needs the host's security hardware.
fn sender() -> std::io::Result<tm_client::Signer> {
    let key = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING)
        .and_then(|pair| pair.to_pkcs8v1())
        .map_err(|_| std::io::Error::other("sender key unavailable"))?;
    tm_client::Signer::load(key.as_ref()).map_err(std::io::Error::other)
}
