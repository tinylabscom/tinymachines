//! Host verification for a local launch attempt. Verification is not admission.

mod accepted;
mod ahead;
mod cold;
mod effects;
mod error;
pub(crate) mod evidence;
mod messages;
mod pins;
mod warm;

pub use ahead::ReadAhead;
#[cfg(all(
    test,
    any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64"))
))]
#[path = "../../tests/support/sealed_machine.rs"]
mod sealed_machine;

pub use cold::serve_mailbox;
pub use cold::{ColdRun, ExecutionPlan, FirecrackerSandbox, LocalBackend, LocalPolicy};
pub use error::{ColdFailure, ColdRunError, Refusal, VerifyLaunchError};
pub use messages::{RunMessage, RunMessages, run_messages};
#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
pub use warm::{LentVm, WaitingVm, WarmHost};
pub use warm::{WARM_JANITOR_ARG, WarmStart, run_warm_janitor};

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use tm_audit::{Event, OperationLog, Scope, valid_attempt_id};
use tm_package::pack::{MailboxContract, PackDisk};
use tm_package::{
    GuestArch, GuestTarget, MAX_TRUST_BYTES, PackageDigest, TrustEvidence, VerifiedPackage,
};

use crate::boot::{self, VerifiedBootBundle, VerifiedBootHead};
use crate::input::read_bounded;

use self::evidence::Attempt;
use self::warm::Lent;

/// Files requested for a local boot; their paths confer no authority.
pub struct LaunchRequest<'a> {
    /// Machine archive, or the development app archive when a base is supplied.
    pub application: &'a Path,
    /// Independent development base; `None` requires an embedded base.
    pub boot_bundle: Option<&'a Path>,
}

/// A trust source selected by the local operator, not by the archive.
pub struct TrustSource<'a> {
    /// Independent local trust snapshot.
    pub snapshot: &'a Path,
    /// Expected publisher from local policy.
    pub publisher: &'a str,
    /// Minimum generation from local policy.
    pub minimum_generation: u64,
}

/// Independently provisioned authority for this local launch request.
pub struct LaunchTrust<'a> {
    /// Exact expected application archive digest, never read from the archive.
    pub expected_application: PackageDigest,
    /// Optional owner pin in addition to the base pin signed by the app.
    pub expected_boot_bundle: Option<PackageDigest>,
    /// Authority for the application publisher.
    pub application: TrustSource<'a>,
    /// Separate authority for the boot bundle signer.
    pub boot_bundle: TrustSource<'a>,
    /// Independently provisioned authority for a composed pack, if permitted.
    pub packs: &'a [TrustSource<'a>],
}

/// Independently provisioned local authority for one launch.
pub struct LocalRun<'a> {
    /// Application and boot trust and an independent expected app digest.
    pub trust: LaunchTrust<'a>,
    /// Owner CPU and memory ceilings.
    pub policy: LocalPolicy,
    /// Private directory for local audit scopes.
    pub evidence_root: &'a Path,
    /// Separate evidence signing key, as `tm_keys::generate` makes it.
    pub evidence_key: &'a [u8],
    /// Entitled executable for the Apple Silicon HVF worker. Firecracker
    /// uses the separate executable identified by its backend configuration.
    pub worker: &'a Path,
    /// Host-held authority for each invocation's one model turn, if granted.
    pub model: Option<&'a crate::mailbox::ModelGrant>,
    /// What a warm host lent this launch. The default boots a VM.
    pub warm: WarmStart,
    /// The machine, if it is already being read. The default reads it when needed.
    pub ahead: ReadAhead,
}

/// Verified objects retained for later policy, capability and resource admission.
pub struct VerifiedLaunchInputs {
    attempt: Attempt,
    /// The VM to use instead of booting one. Always there for a lent base.
    lent: Lent,
    artifacts: VerifiedArtifacts,
}

/// The verified base, and where its VM comes from.
enum Base {
    /// The images were read and checked, to boot them.
    Boot(VerifiedBootBundle),
    /// A lent VM had booted them, so they were not read.
    Lent(VerifiedBootHead),
}

impl Base {
    fn head(&self) -> &VerifiedBootHead {
        match self {
            Self::Boot(bundle) => bundle,
            Self::Lent(head) => head,
        }
    }
}

struct VerifiedArtifacts {
    application: VerifiedPackage,
    base: Base,
    mailbox_contract: Option<tm_package::pack::MailboxContract>,
    /// Each disk with its signed pack name, in the base's order.
    #[cfg(unix)]
    software_disks: Vec<(String, crate::disk::VerifiedDisk)>,
}

impl VerifiedLaunchInputs {
    /// Stable identity assigned before checking request inputs.
    pub fn attempt_id(&self) -> &str {
        self.attempt.id()
    }

    /// Application verified against independent trust and the operator's expected digest.
    pub fn application(&self) -> &VerifiedPackage {
        &self.artifacts.application
    }

    /// Separately verified boot bundle whose exact digest matches the signed app
    /// pin. `None` if a lent VM had booted it, so that its images were not read.
    pub fn boot_bundle(&self) -> Option<&VerifiedBootBundle> {
        match &self.artifacts.base {
            Base::Boot(bundle) => Some(bundle),
            Base::Lent(_) => None,
        }
    }

    /// Call contract authenticated from the ordered publisher evidence.
    pub fn mailbox_contract(&self) -> Option<tm_package::pack::MailboxContract> {
        self.artifacts.mailbox_contract
    }

    /// Whether a verified read-only software disk is held for this attempt.
    pub fn has_software_disk(&self) -> bool {
        #[cfg(unix)]
        return !self.artifacts.software_disks.is_empty();
        #[cfg(not(unix))]
        false
    }
}

/// Verify fresh local trust and both exact pins, recording a signed refusal on failure.
///
/// The evidence root and local P-256 PKCS#8 signer must come from the trusted
/// operator. A successful result is not permission to run: policy, backend
/// capabilities, reservations and durable admission are subsequent checks.
///
/// # Errors
/// Refuses missing or untrusted inputs, pins that differ, incompatible targets,
/// overlapping signer roles, or unavailable evidence. It never starts a VM.
pub fn verify_for_launch(
    request: &LaunchRequest<'_>,
    trust: &LaunchTrust<'_>,
    evidence_root: &Path,
    evidence_key: &[u8],
) -> Result<VerifiedLaunchInputs, VerifyLaunchError> {
    verify_for_fixture(
        boot::LOCAL_GUEST_ARCH,
        request,
        trust,
        evidence_root,
        evidence_key,
        None,
        &ReadAhead::default(),
    )
}

fn verify_for_fixture(
    arch: GuestArch,
    request: &LaunchRequest<'_>,
    trust: &LaunchTrust<'_>,
    evidence_root: &Path,
    evidence_key: &[u8],
    warm: Option<(&WarmStart, PackageDigest)>,
    ahead: &ReadAhead,
) -> Result<VerifiedLaunchInputs, VerifyLaunchError> {
    let scope = Scope {
        expected_application: trust.expected_application,
        ..Scope::default()
    };
    let timing = tm_telemetry::Timing::start("launch.open_evidence");
    let certified = warm.and_then(|(warm, _)| warm.take_certified());
    let created = Attempt::create(evidence_root, evidence_key, scope, certified);
    timing.finish(&created);
    let mut attempt =
        created.map_err(|_| VerifyLaunchError::EvidenceUnavailable { attempt_id: None })?;
    let keeping = accepted::keep_time(evidence_root);
    let attempt_id = attempt.id().to_owned();
    let unavailable = |_: tm_audit::Error| VerifyLaunchError::EvidenceUnavailable {
        attempt_id: Some(attempt_id.clone()),
    };
    attempt.observe(Event::Requested).map_err(unavailable)?;
    // Held only while verifying: its certificate vouches for the whole log.
    let log = OperationLog::open(evidence_root, evidence_key).map_err(unavailable)?;
    let _span = effects::verification_span(attempt.id());
    let mut scope = attempt.scope;
    let signer = attempt.signer();
    let mut lender = Lender {
        from: warm,
        application: trust.expected_application,
        vm: None,
    };
    let verified = verify_inputs(
        &GuestTarget::fixture(arch),
        request,
        ahead,
        trust,
        evidence_root,
        &log,
        signer,
        &mut scope,
        &mut lender,
        &mut attempt,
    );
    attempt.scope = scope;
    let verified = match accepted::time_kept(keeping) {
        Ok(()) => verified,
        Err(_) => Err(Refusal::ApplicationTrustUnavailable.into()),
    };
    match verified {
        Ok(artifacts) => Ok(VerifiedLaunchInputs {
            attempt,
            lent: lender.vm,
            artifacts,
        }),
        Err(InputFailure::Evidence) => Err(VerifyLaunchError::EvidenceUnavailable {
            attempt_id: Some(attempt_id),
        }),
        Err(InputFailure::Refused(reason)) => Err(refuse_inputs(attempt, reason)),
    }
}

/// Record a refused verification, and return it with its receipt.
fn refuse_inputs(mut attempt: Attempt, reason: Refusal) -> VerifyLaunchError {
    let attempt_id = attempt.id().to_owned();
    let recorded = attempt
        .record(Event::Refused(reason.audit_reason()))
        .and_then(|()| attempt.finish());
    let Ok(receipt) = recorded else {
        return VerifyLaunchError::EvidenceUnavailable {
            attempt_id: Some(attempt_id),
        };
    };
    effects::refused(reason);
    VerifyLaunchError::Refused {
        attempt_id,
        reason,
        receipt,
    }
}

/// The operator's answer to a host clock that was once ahead: hold expiry
/// against the clock again. Publisher generations, keys and revocations stay.
/// Returns the time held before, or `None` if the clock was not behind it.
///
/// # Errors
/// Refuses an unavailable clock, record or operation log.
pub fn reset_clock(
    evidence_root: &Path,
    evidence_key: &[u8],
) -> Result<Option<u64>, tm_package::Error> {
    let clock = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| tm_package::Error::TrustEvidence)?
        .as_secs();
    accepted::reset_time(evidence_root, evidence_key, clock)
}

/// Let a new development trust file at `file` name `key`, whatever key it named
/// before. `compose` makes the file's contents from the generation to write and
/// the revocations to repeat, so nothing this host accepted from `publisher` is
/// taken back. If it returns `None`, nothing changes. Otherwise the enrollment is
/// logged and recorded, and the caller writes the returned contents.
///
/// # Errors
/// Refuses an unavailable record, operation log or directory.
pub fn enroll_key<T>(
    evidence_root: &Path,
    evidence_key: &[u8],
    file: &Path,
    publisher: &str,
    key: PackageDigest,
    compose: impl FnOnce(u64, &[PackageDigest]) -> Option<T>,
) -> Result<Option<T>, tm_package::Error> {
    accepted::enroll(evidence_root, evidence_key, file, publisher, key, compose)
}

/// Remember `snapshot`, then refuse it if only a time this host once saw, and
/// not its clock, puts it out of date.
fn accept(
    evidence_root: &Path,
    log: &OperationLog<'_>,
    source: &TrustSource<'_>,
    snapshot: &TrustEvidence,
    (clock, now): (u64, u64),
) -> Result<(), tm_package::Error> {
    accepted::remember(evidence_root, log, source, snapshot)?;
    if snapshot.expires_between(clock, now) {
        return Err(tm_package::Error::ClockBehind);
    }
    Ok(())
}

fn load_trust(
    source: &TrustSource<'_>,
    refusal: Refusal,
    evidence_root: &Path,
    log: &OperationLog<'_>,
    times: (u64, u64),
) -> Result<TrustEvidence, Refusal> {
    let bytes = read_bounded(source.snapshot, MAX_TRUST_BYTES).map_err(|_| refusal)?;
    let snapshot = TrustEvidence::parse(&bytes).map_err(|_| refusal)?;
    accept(evidence_root, log, source, &snapshot, times)
        .map_err(|error| acceptance_or(&error, refusal))?;
    Ok(snapshot)
}

fn acceptance_or(error: &tm_package::Error, otherwise: Refusal) -> Refusal {
    match error {
        tm_package::Error::TrustRolledBack => Refusal::TrustRolledBack,
        tm_package::Error::TrustKeyChanged => Refusal::TrustKeyChanged,
        tm_package::Error::ClockBehind => Refusal::ClockBehind,
        tm_package::Error::OlderPack => Refusal::OlderPack,
        _ => otherwise,
    }
}

/// Authenticate every composed pack under its independently provisioned publisher.
///
/// Returns the merged Call contract and the signed software disks in pack order.
/// `accept` sees each snapshot before it is relied on; admission uses it to
/// refuse rolled-back trust. This is verification, not admission.
///
/// # Errors
/// Refuses missing or surplus trust, unauthenticated packs, an unmet memory
/// minimum, conflicting contracts and two software disks with one name.
pub fn verify_packs(
    application: &VerifiedPackage,
    sources: &[TrustSource<'_>],
    target: &GuestTarget,
    now: u64,
    accept: impl Fn(&TrustSource<'_>, &TrustEvidence) -> Result<(), tm_package::Error>,
) -> Result<(Option<MailboxContract>, Vec<PackDisk>), tm_package::Error> {
    use tm_package::Error;
    let packs = application.pack_evidence();
    if packs.len() != 0 && packs.len() != sources.len() {
        return Err(Error::TrustEvidence);
    }
    let mut mailbox = None;
    let mut disks = Vec::new();
    for (evidence, source) in packs.zip(sources) {
        let bytes =
            read_bounded(source.snapshot, MAX_TRUST_BYTES).map_err(|_| Error::TrustEvidence)?;
        let snapshot = TrustEvidence::parse(&bytes)?;
        accept(source, &snapshot)?;
        let verified = evidence.verify(
            &snapshot,
            source.publisher,
            target,
            now,
            source.minimum_generation,
        )?;
        if !verified
            .resources()
            .allows_memory(application.manifest().memory_mib)
        {
            return Err(Error::Manifest);
        }
        mailbox = tm_package::pack::merge_mailbox_contract(mailbox, verified.mailbox())?;
        disks.extend(verified.pack_disk());
    }
    PackDisk::validate_all(&disks)?;
    Ok((mailbox, disks))
}

enum InputFailure {
    Refused(Refusal),
    Evidence,
}

impl From<tm_audit::Error> for InputFailure {
    fn from(_: tm_audit::Error) -> Self {
        Self::Evidence
    }
}

impl From<Refusal> for InputFailure {
    fn from(reason: Refusal) -> Self {
        Self::Refused(reason)
    }
}

/// Where a waiting VM may come from, and the one taken.
struct Lender<'a> {
    /// What a warm host lent, and the run policy its VM must have been saved with.
    from: Option<(&'a WarmStart, PackageDigest)>,
    /// The operator's pin, which the application is checked against before this is used.
    application: PackageDigest,
    vm: Lent,
}

impl Lender<'_> {
    /// Take the VM that already booted this base, if one waits.
    fn lend(&mut self, base: PackageDigest) -> bool {
        let Some((warm, policy)) = self.from else {
            return false;
        };
        self.vm = warm.take_vm(self.application, base, policy);
        self.vm.is_some()
    }
}

/// Take the images unless a VM that already booted this head is lent, and say which.
/// Apart from its caller, whose translation would hold everything after this twice.
fn choose_base(
    head: VerifiedBootHead,
    file: &mut effects::BaseFile,
    lender: &mut Lender<'_>,
) -> Result<(Base, Event), Refusal> {
    if lender.lend(head.digest()) {
        // Its host read, checked and booted the images that this head names.
        effects::skip_images(file, &head)?;
        return Ok((Base::Lent(head), Event::BootManifestVerified));
    }
    let (kernel, initramfs) = effects::images(file, &head)?;
    // Aeneas translates a closure here, but not the name of a function.
    let refused = |error| effects::base_refusal(error);
    let bundle = head.with_images(kernel, initramfs).map_err(refused)?;
    Ok((Base::Boot(bundle), Event::BootBundleVerified))
}

/// Explicit observer state avoids a captured mutable borrow at the translation boundary.
trait InputObserver {
    fn observe(&mut self, event: Event, scope: Scope) -> Result<(), tm_audit::Error>;
}

impl InputObserver for Attempt {
    fn observe(&mut self, event: Event, scope: Scope) -> Result<(), tm_audit::Error> {
        self.scope = scope;
        self.observe(event)
    }
}

impl InputObserver for () {
    fn observe(&mut self, _: Event, _: Scope) -> Result<(), tm_audit::Error> {
        Ok(())
    }
}

/// `target` comes from the caller, never from either artifact being verified.
/// `lender` takes the VM that already booted this base, if one waits.
/// `observe` hears each check that passed, with what `scope` holds by then.
#[expect(
    clippy::too_many_arguments,
    reason = "one caller records the checks and one does not; each input is distinct"
)]
fn verify_inputs(
    target: &GuestTarget,
    request: &LaunchRequest<'_>,
    ahead: &ReadAhead,
    trust: &LaunchTrust<'_>,
    evidence_root: &Path,
    log: &OperationLog<'_>,
    evidence_signer: PackageDigest,
    scope: &mut Scope,
    lender: &mut Lender<'_>,
    observe: &mut impl InputObserver,
) -> Result<VerifiedArtifacts, InputFailure> {
    let clock = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Refusal::ClockUnavailable)?
        .as_secs();
    let now = accepted::latest_time(evidence_root, clock)
        .map_err(|_| Refusal::ApplicationTrustUnavailable)?;
    let (mut machine, bytes, base) = effects::application_bytes(request, ahead)?;
    let application = {
        let _span = effects::application_span();
        let snapshot = load_trust(
            &trust.application,
            Refusal::ApplicationTrustUnavailable,
            evidence_root,
            log,
            (clock, now),
        )?;
        tm_package::verify(
            &bytes,
            &snapshot,
            trust.application.publisher,
            target,
            now,
            trust.application.minimum_generation,
        )
        .map_err(|error| match error {
            tm_package::Error::ColdModeRemoved => Refusal::ColdApplication,
            _ => Refusal::ApplicationUnverified,
        })?
    };
    let has_packs = effects::has_packs(&application);
    if has_packs && machine.is_none() {
        return Err(Refusal::ApplicationUnverified.into());
    }
    let (mailbox_contract, pack_disks) = effects::packs(
        &application,
        trust.packs,
        target,
        evidence_root,
        log,
        (clock, now),
    )?;
    scope.application = Some(application.digest());
    scope.expected_boot_bundle = Some(application.manifest().base_digest);
    observe.observe(Event::ApplicationVerified, *scope)?;
    if application.digest() != trust.expected_application {
        return Err(Refusal::ApplicationDigestMismatch.into());
    }
    observe.observe(Event::ApplicationPinned, *scope)?;

    let _span = effects::boot_span();
    let snapshot = load_trust(
        &trust.boot_bundle,
        Refusal::BootTrustUnavailable,
        evidence_root,
        log,
        (clock, now),
    )?;
    let refused = |error| effects::base_refusal(error);
    let (mut file, head) = effects::base_head(base, request)?;
    let head = boot::verify_head(
        head,
        &snapshot,
        trust.boot_bundle.publisher,
        target,
        now,
        trust.boot_bundle.minimum_generation,
    )
    .map_err(refused)?;
    if effects::base_len(&file) != head.archive_len() as u64 {
        return Err(Refusal::BootBundleUnverified.into());
    }
    let (base, verified) = choose_base(head, &mut file, lender)?;
    effects::end_base(&mut machine)?;
    let bundle = base.head();
    scope.boot_bundle = Some(bundle.digest());
    observe.observe(verified, *scope)?;
    pins::check(
        &application,
        bundle,
        trust.expected_boot_bundle,
        evidence_signer,
    )?;
    let software = bundle.software_disks();
    if bundle.mounts_software() || (has_packs && !effects::disks_match(software, &pack_disks)) {
        return Err(Refusal::BootBundleUnverified.into());
    }
    let member = effects::software_member_len(software);
    if effects::software_len(&machine) != member {
        return Err(Refusal::BootBundleUnverified.into());
    }
    #[cfg(unix)]
    let software_disks = effects::disks(&mut machine, software)?;
    #[cfg(not(unix))]
    {
        let _ = evidence_root;
        if !software.is_empty() {
            return Err(Refusal::BootBundleUnverified.into());
        }
    }
    effects::finish(machine)?;
    observe.observe(Event::BootBundlePinned, *scope)?;
    Ok(VerifiedArtifacts {
        application,
        base,
        mailbox_contract,
        #[cfg(unix)]
        software_disks,
    })
}

pub use tm_vmm::{BackendProfile, SOFTWARE_MEMORY_MIB, backends::ReadinessRefusal};

/// Host checks completed without admitting a workload.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Readiness {
    /// HVF availability and entitlement checks passed for this profile.
    Hvf(BackendProfile),
    /// KVM access and the named Firecracker sandbox probe both passed.
    Firecracker(FirecrackerSandbox),
}

/// Inspect native launch readiness without resolving inputs or granting authority.
///
/// # Errors
/// Refuses unsupported selections or failed native readiness checks.
pub fn doctor(backend: Option<&str>) -> Result<Readiness, ReadinessRefusal> {
    doctor_with_sandbox(backend, None)
}

/// Probe only the selected provider; omitted Firecracker confinement means our own namespaces.
///
/// # Errors
/// Refuses failed probes and sandbox selections on other backends.
pub fn doctor_with_sandbox(
    backend: Option<&str>,
    sandbox: Option<FirecrackerSandbox>,
) -> Result<Readiness, ReadinessRefusal> {
    let native = if cfg!(target_os = "linux") {
        "firecracker"
    } else {
        "hvf"
    };
    match backend.unwrap_or(native) {
        "hvf" if sandbox.is_none() => tm_vmm::backends::hvf_readiness().map(Readiness::Hvf),
        #[cfg(target_os = "linux")]
        "firecracker" => {
            let sandbox = sandbox.unwrap_or_default();
            tm_vmm::backends::Firecracker::readiness_for(sandbox.into())
                .map(|()| Readiness::Firecracker(sandbox))
                .map_err(|error| {
                    let advice = match sandbox {
                        FirecrackerSandbox::Namespaces => "A host that restricts user namespaces needs the AppArmor profile; see the operator guide.",
                        FirecrackerSandbox::Builtin => "To check the default sandbox instead, rerun doctor without --sandbox.",
                    };
                    ReadinessRefusal::FirecrackerUnavailable(format!(
                        "Firecracker probe (sandbox={}): {error}. {advice}", sandbox.as_str()
                    ))
                })
        }
        #[cfg(not(target_os = "linux"))]
        "firecracker" => Err(ReadinessRefusal::UnsupportedHost),
        _ => Err(ReadinessRefusal::UnsupportedBackend),
    }
}

/// Read the terminal evidence for a local launch attempt from a private store.
///
/// The local OS user is the principal: the caller must be able to traverse
/// the private store. The trust key must be independently provisioned. An
/// incomplete result does not imply the VM is running or stopped.
///
/// # Errors
/// Refuses unsupported local authorization, invalid IDs, inaccessible or
/// non-private stores, and invalid or mismatched signed evidence.
pub fn inspect_attempt(
    evidence_root: &Path,
    attempt_id: &str,
    trusted_key: &[u8],
) -> Result<tm_audit::Recovery, tm_audit::Error> {
    if !valid_attempt_id(attempt_id) {
        return Err(tm_audit::Error::Format);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let attempt = evidence_root.join(attempt_id);
        for dir in [
            evidence_root.to_path_buf(),
            attempt.clone(),
            attempt.join("audit"),
        ] {
            let meta = std::fs::symlink_metadata(dir)?;
            if !meta.is_dir() || meta.permissions().mode() & 0o7777 != 0o700 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "attempt evidence must be private",
                )
                .into());
            }
        }
        let result = tm_audit::inspect_journal(&attempt, trusted_key)?;
        if let tm_audit::Recovery::Closed(receipt) = &result
            && receipt.attempt_id() != attempt_id
        {
            return Err(tm_audit::Error::Integrity);
        }
        Ok(result)
    }
    #[cfg(not(unix))]
    {
        let _ = (evidence_root, trusted_key);
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "private local evidence inspection requires Unix",
        )
        .into())
    }
}
