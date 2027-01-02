//! Shared local admission, readiness, and VM ownership lifecycle.

use std::path::PathBuf;
use std::time::Instant;

use tm_audit::{Event, ExecutionReceipt, Machine};
use tm_package::{GuestArch, PackageDigest};

use super::{
    ColdFailure, ColdRunError, LaunchRequest, LocalRun, ReadAhead,
    evidence::{Attempt, NextKey, Reserved},
    verify_for_fixture,
};

/// Operator-selected Firecracker confinement. Failed preflight never changes providers.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum FirecrackerSandbox {
    /// Our own namespace sandbox, which needs no program on the host but the
    /// one running.
    #[default]
    Namespaces,
    /// Explicitly test the built-in sandbox.
    Builtin,
}

impl FirecrackerSandbox {
    /// Provider name used in operator configuration and diagnostics.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Namespaces => "namespaces",
            Self::Builtin => "builtin",
        }
    }
}

#[cfg(target_os = "linux")]
impl From<FirecrackerSandbox> for tm_vmm::backends::FirecrackerSandbox {
    fn from(sandbox: FirecrackerSandbox) -> Self {
        match sandbox {
            FirecrackerSandbox::Namespaces => Self::Namespaces,
            FirecrackerSandbox::Builtin => Self::Builtin,
        }
    }
}

/// Backend chosen by the local operator. An unavailable choice refuses; nothing substitutes.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum LocalBackend {
    /// Hypervisor.framework, available only on Apple Silicon macOS.
    #[default]
    Hvf,
    /// Firecracker on Linux/KVM, booting guests of the host architecture.
    Firecracker {
        /// Firecracker executable to read.
        program: PathBuf,
        /// Exact expected SHA-384 of that executable.
        digest: PackageDigest,
        /// Required sandbox for preflight and launch.
        sandbox: FirecrackerSandbox,
    },
}

impl LocalBackend {
    pub(super) fn guest_arch(&self) -> GuestArch {
        match self {
            Self::Firecracker { .. } if cfg!(target_arch = "x86_64") => GuestArch::X86_64,
            Self::Hvf | Self::Firecracker { .. } => GuestArch::Aarch64,
        }
    }
}

/// Independently configured local ceiling for the fixture's only supported posture.
pub struct LocalPolicy {
    /// Digest of the trusted owner record, not supplied by the application.
    pub digest: PackageDigest,
    /// Guest CPU ceiling (aggregate for the primary of a pair), not CPU affinity.
    pub max_vcpus: u16,
    /// Guest memory ceiling in MiB (aggregate for the primary of a pair).
    pub max_memory_mib: u32,
    /// Backend this launch must use.
    pub backend: LocalBackend,
}

/// Verified artifacts and effective settings resolved for one launch, not a permit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExecutionPlan {
    application: PackageDigest,
    boot_bundle: PackageDigest,
    policy: PackageDigest,
    machine: Machine,
    capabilities: &'static [&'static str],
}

impl ExecutionPlan {
    /// Exact signed application archive digest.
    pub fn application(&self) -> PackageDigest {
        self.application
    }

    /// Independently verified, application-pinned boot bundle digest.
    pub fn boot_bundle(&self) -> PackageDigest {
        self.boot_bundle
    }

    /// Identity of the local policy used to resolve the launch.
    pub fn policy(&self) -> PackageDigest {
        self.policy
    }

    /// Selected backend and effective guest resources, not the operator's ceilings.
    pub fn machine(&self) -> Machine {
        self.machine
    }

    /// Granted launch capabilities, distinct from mailbox and egress grants.
    pub fn capabilities(&self) -> &[&str] {
        self.capabilities
    }
}

/// Confirmed cold readiness and teardown for the development fixture.
#[derive(Debug)]
pub struct ColdRun {
    /// Attempt containing the signed admission and lifecycle observations.
    pub attempt_id: String,
    /// Host command processing time through committed readiness, in microseconds.
    pub ready_us: u64,
    /// The terminal signed receipt and its complete attached audit scope.
    pub receipt: ExecutionReceipt,
    /// The immutable resolved plan the host admitted for this run.
    pub plan: ExecutionPlan,
    /// Separately verified launch and stop evidence for an admitted peer.
    pub peer_attempt_id: Option<String>,
}

/// Record a terminal refusal before any backend start.
pub(super) fn refuse(
    attempt: Attempt,
    policy: &LocalPolicy,
    reason: ColdFailure,
) -> Result<ColdRun, ColdRunError> {
    let (attempt_id, receipt) = record_refusal(attempt, policy, reason)?;
    Err(ColdRunError::Attempt {
        attempt_id,
        reason,
        receipt: Some(receipt),
    })
}

fn record_refusal(
    mut attempt: Attempt,
    policy: &LocalPolicy,
    reason: ColdFailure,
) -> Result<(String, ExecutionReceipt), ColdRunError> {
    attempt.scope.policy = Some(policy.digest);
    let id = attempt.id().to_owned();
    let unavailable = |_| ColdRunError::Attempt {
        attempt_id: id.clone(),
        reason: ColdFailure::EvidenceUnavailable,
        receipt: None,
    };
    attempt
        .record(Event::Refused(reason.audit_reason()))
        .map_err(unavailable)?;
    let receipt = attempt.finish().map_err(unavailable)?;
    Ok((id, receipt))
}

/// Serve bounded local mailbox submissions independently of the submitting processes.
///
/// The owner verifies the mailbox ABI and exact artifact pins. It serves until
/// its submissions are spent or it is stopped, with no time limit, so without a
/// Stop grant it may never return.
/// Live attach and explicit stop require their own grants; no crash replay is implied.
///
/// # Errors
/// Refuses failed admission, unavailable local serving, and uncertain teardown.
pub fn serve_mailbox(
    request: &LaunchRequest<'_>,
    owner: &LocalRun<'_>,
    socket: &std::path::Path,
    options: crate::mailbox::LocalBrokerOptions<'_>,
) -> Result<ColdRun, ColdRunError> {
    let LocalRun {
        trust,
        policy,
        evidence_root,
        evidence_key,
        worker,
        model,
        warm,
        ahead,
    } = owner;
    let options = options.model(*model);
    crate::mailbox::check_local_transport().map_err(|_| ColdRunError::UnsupportedLocalTransport)?;
    // Taken first, so that a refused launch removes what was reserved for its message.
    let reserved = warm
        .take_message()
        .map(|message| Reserved(evidence_root.to_path_buf(), message));
    let mut inputs = verify_for_fixture(
        policy.backend.guest_arch(),
        request,
        trust,
        evidence_root,
        evidence_key,
        Some((warm, policy.digest)),
        ahead,
    )
    .map_err(ColdRunError::Verification)?;
    let lent = inputs.lent.take();
    if lent.is_none() && warm.required() {
        return refuse(inputs.attempt, policy, ColdFailure::NoWarmVm);
    }
    // A mixed pair cannot share this host. Never substitute the primary's
    // backend (or its executable pin) for the peer's selection.
    if options.peer.as_ref().is_some_and(|peer| {
        std::mem::discriminant(&peer.policy.backend) != std::mem::discriminant(&policy.backend)
    }) {
        return refuse(inputs.attempt, policy, ColdFailure::UnsupportedRequirements);
    }
    #[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
    {
        use crate::mailbox::owner::{self, PeerSession, Resident};
        let mut options = options;
        let peer = options.peer.take();
        let mut requester = None;
        let mut peer_result = None;
        let peer_digest = peer.as_ref().map(|peer| peer.trust.expected_application);
        let contract = inputs.mailbox_contract();
        // After this launch's own attempt, which waits for the same hardware.
        let next_key = reserved.map_or_else(|| NextKey::start(evidence_key), NextKey::Reserved);
        let selected = match local::select(ahead, worker, &policy.backend, lent) {
            Ok(selected) => selected,
            Err(reason) => return refuse(inputs.attempt, policy, reason),
        };
        // Verify and preflight both workloads before either crosses admission.
        // The nested launch borrows the retained artifacts, not the input paths.
        let peer_inputs = if let Some(peer) = peer {
            match verify_for_fixture(
                peer.policy.backend.guest_arch(),
                &peer.request,
                &peer.trust,
                evidence_root,
                evidence_key,
                None,
                &ReadAhead::default(),
            ) {
                Ok(verified) => {
                    let selected_peer = match local::select(
                        &ReadAhead::default(),
                        worker,
                        &peer.policy.backend,
                        None,
                    ) {
                        Ok(selected) => selected,
                        Err(reason) => {
                            record_refusal(verified.attempt, &peer.policy, reason)?;
                            return refuse(inputs.attempt, policy, reason);
                        }
                    };
                    Some(((peer, selected_peer, verified.artifacts), verified.attempt))
                }
                Err(error) => {
                    record_refusal(inputs.attempt, policy, ColdFailure::UnsupportedRequirements)?;
                    return Err(ColdRunError::Verification(error));
                }
            }
        } else {
            None
        };
        let (peer_inputs, attempt) = peer_inputs.unzip();
        let mut pending = if let Some(((peer, selected, artifacts), attempt)) =
            peer_inputs.as_ref().zip(attempt)
        {
            let resolved =
                if artifacts.mailbox_contract.is_some() || !artifacts.software_disks.is_empty() {
                    Err(ColdFailure::UnsupportedRequirements)
                } else {
                    local::resolve(selected, artifacts, &peer.policy)
                };
            match resolved {
                Ok(resolved) => Some((peer, selected, attempt, resolved)),
                Err(reason) => {
                    record_refusal(attempt, &peer.policy, reason)?;
                    return refuse(inputs.attempt, policy, reason);
                }
            }
        } else {
            None
        };
        let idle = std::cell::Cell::new(false);
        let mut result = local::launch(
            &selected,
            inputs,
            policy,
            evidence_root,
            Instant::now(),
            local::RunMode::mailbox(peer_digest).with_idle(&idle),
            |vm, id, _, scope, slot| {
                if let Some((peer, selected, attempt, resolved)) = pending.take() {
                    let result = local::run_prepared(
                        selected,
                        attempt,
                        resolved.shared(slot),
                        evidence_root,
                        Instant::now(),
                        local::RunMode::mailbox(None).with_idle(&idle),
                        |peer_vm, peer_id, _, peer_scope, _| {
                            owner::activate(peer_vm)?;
                            let granted = peer
                                .allow_from_primary
                                .then(|| PeerSession::granted(peer_vm, peer_id, peer_scope))
                                .transpose()?;
                            let served = owner::serve(
                                Resident {
                                    primary: vm,
                                    peer: granted,
                                    contract,
                                    next_key,
                                },
                                id,
                                scope,
                                evidence_root,
                                evidence_key,
                                socket,
                                options,
                            )?;
                            idle.set(served.idle);
                            requester = served.requester;
                            Ok(())
                        },
                    );
                    let ready = result.is_ok();
                    peer_result = Some(result);
                    if ready {
                        Ok(())
                    } else {
                        Err(ColdFailure::MailboxUnavailable)
                    }
                } else {
                    let served = owner::serve(
                        Resident {
                            primary: vm,
                            peer: None,
                            contract,
                            next_key,
                        },
                        id,
                        scope,
                        evidence_root,
                        evidence_key,
                        socket,
                        options,
                    )?;
                    idle.set(served.idle);
                    requester = served.requester;
                    Ok(())
                }
            },
        );
        if let Some((peer, _, attempt, _)) = pending {
            // Primary refused or failed before its ready callback.
            record_refusal(attempt, &peer.policy, ColdFailure::MailboxUnavailable)?;
        }
        if let Some(peer) = peer_result {
            let peer = peer?;
            if let Ok(stopped) = &mut result {
                stopped.peer_attempt_id = Some(peer.attempt_id);
            }
        }
        // A grant is not a stop confirmation. Only report confirmation after
        // the original owner destroyed the VM and sealed the launch receipt.
        if let (Ok(stopped), Some(mut peer)) = (&result, requester)
            && let Err(error) =
                crate::mailbox::local::send_stop_confirmed(&mut peer, &stopped.attempt_id)
        {
            tracing::debug!(kind = ?error.kind(), "stop requester did not receive confirmation");
        }
        result
    }
    #[cfg(not(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64"))))]
    {
        let _ = (worker, socket, options);
        refuse(inputs.attempt, policy, ColdFailure::UnsupportedHost)
    }
}

fn finish_attempt(
    attempt: Attempt,
    result: Result<(u64, ExecutionPlan), ColdFailure>,
) -> Result<ColdRun, ColdRunError> {
    let attempt_id = attempt.id().to_owned();
    let receipt = attempt.finish().map_err(|_| ColdRunError::Attempt {
        attempt_id: attempt_id.clone(),
        reason: ColdFailure::EvidenceUnavailable,
        receipt: None,
    })?;
    match result {
        Ok((ready_us, plan)) => Ok(ColdRun {
            attempt_id,
            ready_us,
            receipt,
            plan,
            peer_attempt_id: None,
        }),
        Err(reason) => Err(ColdRunError::Attempt {
            attempt_id,
            reason,
            receipt: Some(receipt),
        }),
    }
}

#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
pub(super) mod local {
    use std::fs::{File, OpenOptions};
    use std::os::unix::fs::OpenOptionsExt;

    use tm_audit::{Backend, Event, Machine, Reason, Scope};
    use tm_package::{GuestArch, GuestTarget, PackageDigest, Role};
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    use tm_vmm::backends::Hvf;
    #[cfg(target_os = "linux")]
    use tm_vmm::backends::{Firecracker, FirecrackerVm, PreparedFirecracker};
    use tm_vmm::{
        BackendProfile, BootInputs, BootProtocol, DISK_HASH_BYTES, DiskHash, MailboxProgress,
        ProbeError, RunningVm, Snapshot, SoftwareDisks, Stop, Stopped, VmBackend,
    };

    use std::path::Path;

    use super::{ColdRun, ColdRunError, ExecutionPlan, Instant, LocalPolicy, finish_attempt};
    use crate::launch::{
        Base, ColdFailure, ReadAhead, VerifiedLaunchInputs, evidence::Attempt, warm::Lent,
    };
    use crate::mailbox::worker::Worker;

    pub(in crate::launch) struct Selected<B> {
        pub(in crate::launch) backend: B,
        identity: Backend,
        guest_arch: GuestArch,
        /// Digest of the saved VM a waiting one came from. `None` boots one.
        snapshot: Option<PackageDigest>,
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    pub(in crate::launch) fn select<'a>(
        _: &ReadAhead,
        worker: &'a Path,
        backend: &super::LocalBackend,
        lent: Lent,
    ) -> Result<Selected<HvfAdapter<'a>>, ColdFailure> {
        if !matches!(backend, super::LocalBackend::Hvf) {
            return Err(ColdFailure::UnsupportedHost);
        }
        let (lent, snapshot) = lent.unzip();
        Ok(Selected {
            backend: HvfAdapter {
                program: worker,
                lent: std::cell::Cell::new(lent),
            },
            identity: Backend::MacosArm64Hvf,
            guest_arch: GuestArch::Aarch64,
            snapshot,
        })
    }

    /// Read the executable once and check its pin; those exact bytes are what runs.
    #[cfg(target_os = "linux")]
    pub(in crate::launch) fn read_vmm(
        backend: &super::LocalBackend,
    ) -> Result<Firecracker, ColdFailure> {
        const MAX_PROGRAM: usize = 32 * 1024 * 1024;
        let super::LocalBackend::Firecracker {
            program,
            digest,
            sandbox,
        } = backend
        else {
            return Err(ColdFailure::UnsupportedHost);
        };
        let bytes = crate::input::read_bounded(program, MAX_PROGRAM)
            .ok()
            .filter(|bytes| PackageDigest::of(bytes) == *digest)
            .ok_or(ColdFailure::BackendPreflight)?;
        Ok(vmm(bytes, *sandbox))
    }

    #[cfg(target_os = "linux")]
    fn vmm(program: Vec<u8>, sandbox: super::FirecrackerSandbox) -> Firecracker {
        // Not the evidence root: Unix socket paths have a short limit.
        Firecracker::new(program, std::env::temp_dir()).with_sandbox(sandbox.into())
    }

    #[cfg(target_os = "linux")]
    pub(in crate::launch) fn select<'a>(
        ahead: &ReadAhead,
        worker: &'a Path,
        backend: &super::LocalBackend,
        lent: Lent,
    ) -> Result<Selected<FirecrackerAdapter<'a>>, ColdFailure> {
        let super::LocalBackend::Firecracker { sandbox, .. } = backend else {
            return Err(ColdFailure::UnsupportedHost);
        };
        // A lent VM came from this same policy, so its host checked this same pin,
        // and nothing is left for this process to run.
        let vmm = if lent.is_some() {
            vmm(Vec::new(), *sandbox)
        } else {
            ahead.vmm(backend).unwrap_or_else(|| read_vmm(backend))?
        };
        let (lent, snapshot) = lent.unzip();
        Ok(Selected {
            backend: FirecrackerAdapter {
                vmm,
                worker,
                lent: std::cell::Cell::new(lent),
            },
            identity: match sandbox {
                super::FirecrackerSandbox::Namespaces => Backend::LinuxFirecrackerNamespaces,
                super::FirecrackerSandbox::Builtin => Backend::LinuxFirecrackerBuiltin,
            },
            guest_arch: backend.guest_arch(),
            snapshot,
        })
    }

    pub(super) struct Resolved<P> {
        plan: ExecutionPlan,
        prepared: P,
    }

    impl<P> Resolved<P> {
        fn reserve(self, root: &Path) -> Result<PreparedLaunch<'static, P>, ColdFailure> {
            Ok(PreparedLaunch {
                plan: self.plan,
                prepared: self.prepared,
                reservation: Reservation::Owned(reserve_slot(root)?),
            })
        }

        pub(super) fn shared(self, slot: &File) -> PreparedLaunch<'_, P> {
            PreparedLaunch {
                plan: self.plan,
                prepared: self.prepared,
                reservation: Reservation::Shared(slot),
            }
        }
    }

    pub(super) struct PreparedLaunch<'slot, P> {
        plan: ExecutionPlan,
        prepared: P,
        reservation: Reservation<'slot>,
    }

    struct AdmittedLaunch<'slot, P>(PreparedLaunch<'slot, P>);

    enum Reservation<'a> {
        Owned(File),
        Shared(&'a File),
    }

    impl Reservation<'_> {
        fn slot(&self) -> &File {
            match self {
                Self::Owned(file) => file,
                Self::Shared(file) => file,
            }
        }
    }

    impl<'slot, P> PreparedLaunch<'slot, P> {
        fn commit(self, attempt: &mut Attempt) -> Result<AdmittedLaunch<'slot, P>, ColdFailure> {
            let application = self.plan.application;
            let boot = self.plan.boot_bundle;
            let scope = Scope {
                expected_application: application,
                application: Some(application),
                expected_boot_bundle: Some(boot),
                boot_bundle: Some(boot),
                policy: Some(self.plan.policy),
            };
            if attempt.scope != scope {
                return Err(ColdFailure::EvidenceUnavailable);
            }
            attempt
                .record(Event::Admitted(self.plan.machine()))
                .map_err(|_| ColdFailure::EvidenceUnavailable)?;
            Ok(AdmittedLaunch(self))
        }
    }

    impl<'slot, P> AdmittedLaunch<'slot, P> {
        fn start<'a, B: VmBackend<Prepared<'a> = P>>(
            self,
            backend: &B,
        ) -> (Reservation<'slot>, Result<B::Running<'a>, ProbeError>) {
            let PreparedLaunch {
                prepared,
                reservation,
                ..
            } = self.0;
            let started = tm_telemetry::timed!("launch.start", || backend.start(prepared));
            // Hold the reservation through start-failure evidence, too.
            (reservation, started)
        }
    }

    pub(super) struct RunMode<'a> {
        peer_digest: Option<PackageDigest>,
        idle: Option<&'a std::cell::Cell<bool>>,
    }

    impl<'a> RunMode<'a> {
        pub(super) fn mailbox(peer_digest: Option<PackageDigest>) -> Self {
            Self {
                peer_digest,
                idle: None,
            }
        }

        pub(super) fn with_idle(mut self, idle: &'a std::cell::Cell<bool>) -> Self {
            self.idle = Some(idle);
            self
        }

        fn stop(&self, backend: Backend, ready: bool) -> Stop {
            let clean_mailbox = matches!(
                backend,
                Backend::LinuxFirecrackerNamespaces | Backend::LinuxFirecrackerBuiltin
            ) && self.idle.is_some_and(std::cell::Cell::get);
            if ready && clean_mailbox {
                Stop::AcknowledgeReady
            } else {
                Stop::Abort
            }
        }
    }

    /// The verified application, for a guest that lacks nothing else.
    #[derive(Clone, Copy)]
    pub(in crate::launch) struct App<'a> {
        bytes: &'a [u8],
        digest: &'a [u8; DISK_HASH_BYTES],
    }

    impl<'a> App<'a> {
        fn of(inputs: &BootInputs<'a>) -> Self {
            Self {
                bytes: inputs.application,
                digest: inputs.application_digest,
            }
        }
    }

    /// A backend that can go on with a VM that a warm host lent.
    pub(super) trait Adopts: VmBackend {
        /// Like `preflight`, for the lent VM.
        fn adopt<'a>(&self, app: App<'a>) -> Result<Self::Prepared<'a>, ProbeError>;
    }

    /// Take the lent worker, if it can be sent `app`.
    fn adopt(lent: &std::cell::Cell<Option<Worker>>, app: App<'_>) -> Result<Worker, ProbeError> {
        lent.take()
            .filter(|_| (1..=tm_vmm::MAX_APPLICATION_BYTES).contains(&app.bytes.len()))
            .ok_or(ProbeError::new("no lent VM can take this application"))
    }

    // HVF runs in an entitled, sandboxed worker process. Nothing above the
    // adapter needs to speak the worker protocol.
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    pub(in crate::launch) struct HvfAdapter<'a> {
        program: &'a Path,
        /// A worker that already holds a saved guest for these inputs.
        lent: std::cell::Cell<Option<Worker>>,
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[expect(
        clippy::large_enum_variant,
        reason = "one exists per launch, and it holds references, not images"
    )]
    pub(in crate::launch) enum Prepared<'a> {
        Boot(Worker, BootInputs<'a>),
        Waiting(Worker, App<'a>),
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    impl Adopts for HvfAdapter<'_> {
        fn adopt<'a>(&self, app: App<'a>) -> Result<Self::Prepared<'a>, ProbeError> {
            Ok(Prepared::Waiting(adopt(&self.lent, app)?, app))
        }
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    impl VmBackend for HvfAdapter<'_> {
        type Prepared<'a> = Prepared<'a>;
        type Running<'a> = Worker;

        fn profile(&self) -> BackendProfile {
            Hvf.profile()
        }

        fn software_profile(&self) -> Option<BackendProfile> {
            Hvf.software_profile()
        }

        fn preflight<'a>(&self, inputs: BootInputs<'a>) -> Result<Self::Prepared<'a>, ProbeError> {
            // Refuse unusable inputs and hosts before admission.
            Hvf.preflight(inputs)?;
            // As its own worker, this executable's entitlement is known now, so
            // a missing one is a refusal and not an unconfirmed start.
            if std::env::current_exe().is_ok_and(|current| current == self.program) {
                tm_vmm::backends::hvf_readiness()
                    .map_err(|reason| ProbeError::new(reason.code()))?;
            }
            // Starting and confining a process takes as long as committing
            // admission, so let them overlap. It gets nothing to run until `start`.
            let worker = Worker::ready_for(self.program, &inputs)
                .map_err(|_| ProbeError::new("native worker unavailable"))?;
            Ok(Prepared::Boot(worker, inputs))
        }

        fn snapshot(
            &self,
            inputs: BootInputs<'_>,
            file: &File,
            _hash: DiskHash,
        ) -> Result<[u8; DISK_HASH_BYTES], ProbeError> {
            Worker::snapshot(self.program, &inputs, file)
                .map_err(|_| ProbeError::new("native worker could not save the guest"))
        }

        fn restore<'a>(
            &self,
            inputs: BootInputs<'a>,
            snapshot: Snapshot<'_>,
        ) -> Result<Self::Prepared<'a>, ProbeError> {
            Hvf.preflight(inputs)?;
            let worker = Worker::ready_from(self.program, &inputs, &snapshot)
                .map_err(|_| ProbeError::new("native worker refused the saved guest"))?;
            Ok(Prepared::Waiting(worker, App::of(&inputs)))
        }

        fn start<'a>(&self, prepared: Self::Prepared<'a>) -> Result<Self::Running<'a>, ProbeError> {
            match prepared {
                Prepared::Boot(worker, inputs) => worker.start(&inputs),
                Prepared::Waiting(worker, app) => worker.resume(app.bytes),
            }
            .map_err(|_| ProbeError::new("native worker start unconfirmed"))
        }
    }

    /// Firecracker runs under this process, unless a warm host's worker owns it.
    #[cfg(target_os = "linux")]
    pub(in crate::launch) struct FirecrackerAdapter<'a> {
        vmm: Firecracker,
        /// The program that owns a VM made to be lent.
        worker: &'a Path,
        lent: std::cell::Cell<Option<Worker>>,
    }

    #[cfg(target_os = "linux")]
    #[expect(
        clippy::large_enum_variant,
        reason = "one exists per launch, and it holds references, not images"
    )]
    pub(in crate::launch) enum Prepared<'a> {
        Boot(PreparedFirecracker<'a>),
        Waiting(Worker, App<'a>),
    }

    #[cfg(target_os = "linux")]
    pub(in crate::launch) enum Running<'a> {
        Booted(FirecrackerVm<'a>),
        Lent(Worker),
    }

    #[cfg(target_os = "linux")]
    impl Adopts for FirecrackerAdapter<'_> {
        fn adopt<'a>(&self, app: App<'a>) -> Result<Self::Prepared<'a>, ProbeError> {
            Ok(Prepared::Waiting(adopt(&self.lent, app)?, app))
        }
    }

    #[cfg(target_os = "linux")]
    impl VmBackend for FirecrackerAdapter<'_> {
        type Prepared<'a> = Prepared<'a>;
        type Running<'a> = Running<'a>;

        fn profile(&self) -> BackendProfile {
            self.vmm.profile()
        }

        fn software_profile(&self) -> Option<BackendProfile> {
            self.vmm.software_profile()
        }

        fn preflight<'a>(&self, inputs: BootInputs<'a>) -> Result<Self::Prepared<'a>, ProbeError> {
            self.vmm.preflight(inputs).map(Prepared::Boot)
        }

        fn snapshot(
            &self,
            inputs: BootInputs<'_>,
            file: &File,
            hash: DiskHash,
        ) -> Result<[u8; DISK_HASH_BYTES], ProbeError> {
            self.vmm.preflight(inputs)?;
            self.vmm.snapshot(inputs, file, hash)
        }

        fn restore<'a>(
            &self,
            inputs: BootInputs<'a>,
            snapshot: Snapshot<'_>,
        ) -> Result<Self::Prepared<'a>, ProbeError> {
            Firecracker::check(inputs)?;
            let worker = Worker::ready_from(self.worker, &self.vmm, &inputs, &snapshot)
                .map_err(|_| ProbeError::new("native worker refused the saved guest"))?;
            Ok(Prepared::Waiting(worker, App::of(&inputs)))
        }

        fn start<'a>(&self, prepared: Self::Prepared<'a>) -> Result<Self::Running<'a>, ProbeError> {
            match prepared {
                Prepared::Boot(prepared) => self.vmm.start(prepared).map(Running::Booted),
                Prepared::Waiting(worker, app) => worker
                    .resume(app.bytes)
                    .map(Running::Lent)
                    .map_err(|_| ProbeError::new("native worker start unconfirmed")),
            }
        }
    }

    #[cfg(target_os = "linux")]
    macro_rules! either {
        ($self:expr, $vm:ident => $call:expr) => {
            match $self {
                Self::Booted($vm) => $call,
                Self::Lent($vm) => $call,
            }
        };
    }

    #[cfg(target_os = "linux")]
    impl RunningVm for Running<'_> {
        fn wait_ready(&mut self) -> Result<(), ProbeError> {
            either!(self, vm => RunningVm::wait_ready(vm))
        }

        fn begin_mailbox(&mut self) -> Result<(), ProbeError> {
            either!(self, vm => RunningVm::begin_mailbox(vm))
        }

        fn queue_mailbox_tx(&mut self, bytes: &[u8]) -> Result<usize, ProbeError> {
            either!(self, vm => RunningVm::queue_mailbox_tx(vm, bytes))
        }

        fn read_mailbox_rx(&mut self, out: &mut [u8]) -> Result<usize, ProbeError> {
            either!(self, vm => RunningVm::read_mailbox_rx(vm, out))
        }

        fn run_mailbox_slice(&mut self) -> Result<MailboxProgress, ProbeError> {
            either!(self, vm => RunningVm::run_mailbox_slice(vm))
        }

        fn save(
            &mut self,
            file: &File,
            hash: DiskHash,
        ) -> Result<[u8; DISK_HASH_BYTES], ProbeError> {
            either!(self, vm => RunningVm::save(vm, file, hash))
        }

        fn stop(self, mode: Stop) -> Result<Stopped, ProbeError> {
            either!(self, vm => RunningVm::stop(vm, mode))
        }
    }

    impl RunningVm for Worker {
        fn wait_ready(&mut self) -> Result<(), ProbeError> {
            Worker::wait_ready(self)
                .map_err(|_| ProbeError::new("native worker readiness unconfirmed"))
        }

        fn begin_mailbox(&mut self) -> Result<(), ProbeError> {
            Worker::begin_mailbox(self)
                .map_err(|_| ProbeError::new("native worker mailbox start unconfirmed"))
        }

        fn queue_mailbox_tx(&mut self, bytes: &[u8]) -> Result<usize, ProbeError> {
            Worker::queue_mailbox_tx(self, bytes)
                .map_err(|_| ProbeError::new("native worker mailbox write unconfirmed"))
        }

        fn read_mailbox_rx(&mut self, out: &mut [u8]) -> Result<usize, ProbeError> {
            Worker::read_mailbox_rx(self, out)
                .map_err(|_| ProbeError::new("native worker mailbox read unconfirmed"))
        }

        fn run_mailbox_slice(&mut self) -> Result<MailboxProgress, ProbeError> {
            Worker::run_mailbox_slice(self)
                .map_err(|_| ProbeError::new("native worker mailbox slice unconfirmed"))
        }

        fn save(
            &mut self,
            file: &File,
            _hash: DiskHash,
        ) -> Result<[u8; DISK_HASH_BYTES], ProbeError> {
            // The worker hashes what it writes itself.
            Worker::save(self, file)
                .map_err(|_| ProbeError::new("native worker could not save the VM"))
        }

        fn vtimer_offset(&mut self) -> Result<Option<u64>, ProbeError> {
            Worker::vtimer_offset(self)
                .map_err(|_| ProbeError::new("native worker timer unconfirmed"))
        }

        fn stop(self, mode: Stop) -> Result<Stopped, ProbeError> {
            Worker::stop(self, mode).map_err(|error| {
                // Its standard error is discarded, so this is where its reason shows.
                tracing::warn!(%error, "the VM's worker did not confirm the stop");
                ProbeError::new("native worker teardown unconfirmed")
            })
        }
    }

    // One admitted lifecycle. The ready callback can hold the owned VM for
    // resident work, but cannot start it or acknowledge uncommitted readiness.
    pub(super) fn launch<B: Adopts>(
        selected: &Selected<B>,
        inputs: VerifiedLaunchInputs,
        policy: &LocalPolicy,
        evidence_root: &Path,
        started: Instant,
        mode: RunMode<'_>,
        on_ready: impl for<'a> FnOnce(
            &mut B::Running<'a>,
            &str,
            u64,
            Scope,
            &File,
        ) -> Result<(), ColdFailure>,
    ) -> Result<ColdRun, ColdRunError> {
        let local_only = inputs.mailbox_contract().is_some() || inputs.has_software_disk();
        let resolved = tm_telemetry::timed!("launch.preflight", || {
            // Contracted packages currently accept local Calls only.
            if local_only && mode.peer_digest.is_some() {
                return Err(ColdFailure::UnsupportedRequirements);
            }
            if let Some(peer) = mode.peer_digest {
                if peer == inputs.attempt.scope.expected_application {
                    return Err(ColdFailure::UnsupportedRequirements);
                }
                let profile = selected.backend.profile();
                if policy.max_vcpus < 2 * profile.vcpus
                    || policy.max_memory_mib < 2 * profile.memory_mib
                {
                    return Err(ColdFailure::ResourceCeiling);
                }
            }
            resolve(selected, &inputs.artifacts, policy)?.reserve(evidence_root)
        });
        let prepared = match resolved {
            Ok(prepared) => prepared,
            Err(reason) => return super::refuse(inputs.attempt, policy, reason),
        };
        run_prepared(
            selected,
            inputs.attempt,
            prepared,
            evidence_root,
            started,
            mode,
            on_ready,
        )
    }

    pub(super) fn run_prepared<'a, B: VmBackend>(
        selected: &Selected<B>,
        mut attempt: Attempt,
        prepared: PreparedLaunch<'_, B::Prepared<'a>>,
        _evidence_root: &Path,
        started: Instant,
        mode: RunMode<'_>,
        on_ready: impl FnOnce(&mut B::Running<'a>, &str, u64, Scope, &File) -> Result<(), ColdFailure>,
    ) -> Result<ColdRun, ColdRunError> {
        let id = attempt.id().to_owned();
        attempt.scope.policy = Some(prepared.plan.policy);
        let span = tracing::info_span!("launch.run", attempt = %id, backend = ?selected.identity);
        let result = span.in_scope(|| {
            let plan = prepared.plan;
            let scope = attempt.scope;
            let admitted = tm_telemetry::timed!("launch.admit", || prepared.commit(&mut attempt))?;
            // `staged` events only become durable with the next one that is not.
            let mut evidence = |event, staged: bool| {
                if staged {
                    attempt.observe(event)
                } else {
                    attempt.record(event)
                }
                .map_err(|_| ColdFailure::EvidenceUnavailable)
            };
            let (reservation, started_vm) = admitted.start(&selected.backend);
            let mut vm = match started_vm {
                Ok(vm) => vm,
                Err(_) => {
                    evidence(Event::Unknown(Reason::StartUnconfirmed), false)?;
                    return Err(ColdFailure::StartUnconfirmed);
                }
            };
            let ready = (|| {
                evidence(Event::Started(plan.machine()), true)?;
                tm_telemetry::timed!("launch.wait_ready", || vm.wait_ready()).map_err(|error| {
                    tracing::debug!(%error, "backend readiness failed");
                    ColdFailure::ReadinessFailed
                })?;
                #[cfg(all(test, target_os = "macos", target_arch = "aarch64"))]
                tests::before_ready_commit(_evidence_root, &id);
                evidence(Event::Ready, false)?;
                let micros = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
                // The launch benchmark waits for this line.
                tracing::info!(ready_us = micros, "ready");
                on_ready(&mut vm, &id, micros, scope, reservation.slot())?;
                Ok::<_, ColdFailure>(micros)
            })();
            let stop = mode.stop(selected.identity, ready.is_ok());
            let stopped = tm_telemetry::timed!("launch.stop", || vm.stop(stop));
            match &stopped {
                Ok(
                    step @ (Stopped::FinishUnconfirmed
                    | Stopped::ExitUnconfirmed
                    | Stopped::ExitFailed),
                ) => tracing::warn!(?step, "the VM did not stop cleanly"),
                Err(error) => tracing::warn!(%error, "the VM's stop was not confirmed"),
                Ok(_) => {}
            }
            #[cfg(all(test, target_os = "macos", target_arch = "aarch64"))]
            tests::observe_stop(stopped.as_ref().ok().copied());
            let (event, failure) = conclude(
                stopped,
                ready.as_ref().err().copied(),
                selected.identity == Backend::MacosArm64Hvf,
            );
            evidence(event, false)?;
            // A refused block explains a failed boot, so the caller hears what the receipt says.
            if failure == Some(ColdFailure::DiskBlockRefused) {
                return Err(ColdFailure::DiskBlockRefused);
            }
            let ready_us = ready?;
            if let Some(reason) = failure {
                return Err(reason);
            }
            Ok((ready_us, plan))
        });
        finish_attempt(attempt, result)
    }

    pub(super) fn resolve<'a, B: Adopts>(
        selected: &Selected<B>,
        artifacts: &'a super::super::VerifiedArtifacts,
        policy: &LocalPolicy,
    ) -> Result<Resolved<B::Prepared<'a>>, ColdFailure> {
        // Backend preflight checks confinement in its actual state directory.
        let (prepared, profile) = match &artifacts.base {
            Base::Boot(_) => {
                let (inputs, profile) = boot_inputs(selected, artifacts, policy)?;
                (selected.backend.preflight(inputs), profile)
            }
            Base::Lent(_) => {
                let (app, profile) = workload(selected, artifacts, policy)?;
                (selected.backend.adopt(app), profile)
            }
        };
        let prepared = prepared.map_err(|_| ColdFailure::BackendPreflight)?;
        Ok(Resolved {
            plan: ExecutionPlan {
                application: artifacts.application.digest(),
                boot_bundle: artifacts.base.head().digest(),
                policy: policy.digest,
                machine: Machine {
                    vcpus: profile.vcpus,
                    memory_mib: profile.memory_mib,
                    backend: selected.identity,
                    snapshot: selected.snapshot,
                    // Only HVF serves verified disks from the host.
                    guest_checks_disks: selected.identity != Backend::MacosArm64Hvf
                        && !artifacts.software_disks.is_empty(),
                },
                capabilities: profile.capabilities,
            },
            prepared,
        })
    }

    /// Gather what a VM for this application boots, once `workload` allows it.
    pub(in crate::launch) fn boot_inputs<'a, B: VmBackend>(
        selected: &Selected<B>,
        artifacts: &'a super::super::VerifiedArtifacts,
        policy: &LocalPolicy,
    ) -> Result<(BootInputs<'a>, BackendProfile), ColdFailure> {
        let (app, profile) = workload(selected, artifacts, policy)?;
        let Base::Boot(bundle) = &artifacts.base else {
            return Err(ColdFailure::BackendPreflight);
        };
        let mut software_disks = [None; tm_vmm::MAX_SOFTWARE_DISKS];
        for (slot, (name, disk)) in software_disks.iter_mut().zip(&artifacts.software_disks) {
            *slot = Some(disk.vmm(name));
        }
        let inputs = assemble_boot_inputs(
            bundle,
            app.bytes,
            app.digest,
            software_disks,
            profile.memory_mib,
        );
        Ok((inputs, profile))
    }

    // Only called after workload selection and the fresh Base::Boot match.
    fn assemble_boot_inputs<'a>(
        bundle: &'a crate::boot::VerifiedBootBundle,
        application: &'a [u8],
        application_digest: &'a [u8; DISK_HASH_BYTES],
        software_disks: SoftwareDisks<'a>,
        memory_mib: u32,
    ) -> BootInputs<'a> {
        BootInputs {
            protocol: BootProtocol::Mailbox,
            kernel: bundle.kernel(),
            initramfs: bundle.initramfs(),
            application,
            application_digest,
            software_disks,
            memory_mib,
        }
    }

    /// Check what the application needs against the backend and the owner's limits.
    fn workload<'a, B: VmBackend>(
        selected: &Selected<B>,
        artifacts: &'a super::super::VerifiedArtifacts,
        policy: &LocalPolicy,
    ) -> Result<(App<'a>, BackendProfile), ColdFailure> {
        let application = &artifacts.application;
        let manifest = application.manifest();
        let profile = if !artifacts.software_disks.is_empty() {
            let mut profile = selected
                .backend
                .software_profile()
                .ok_or(ColdFailure::UnsupportedRequirements)?;
            // A machine with a software disk boots with the size it was signed with.
            profile.memory_mib = manifest
                .memory_mib
                .map_or(profile.memory_mib, std::num::NonZeroU32::get);
            profile
        } else {
            selected.backend.profile()
        };
        // Publisher evidence is already authenticated by verify_inputs and
        // never becomes a guest artifact. Other dependencies remain unsupported.
        let mut guest_members = manifest
            .members
            .iter()
            .filter(|member| !matches!(member.role, Role::PackManifest | Role::PackSignature));
        let (Some(member), None) = (guest_members.next(), guest_members.next()) else {
            return Err(ColdFailure::UnsupportedRequirements);
        };
        // Both verified fixture ABIs need vsock. Other requirements must be
        // supported, but extra capabilities on the backend are not grants.
        if manifest.target != GuestTarget::fixture(selected.guest_arch)
            || manifest
                .memory_mib
                .is_some_and(|memory| memory.get() != profile.memory_mib)
            || manifest.entrypoint != member.name
            || member.role != Role::Application
            || !manifest
                .required_capabilities
                .iter()
                .any(|name| name == "vsock")
            || !manifest
                .required_capabilities
                .iter()
                .all(|name| profile.capabilities.contains(&name.as_str()))
        {
            return Err(ColdFailure::UnsupportedRequirements);
        }
        if policy.max_vcpus < profile.vcpus || policy.max_memory_mib < profile.memory_mib {
            return Err(ColdFailure::ResourceCeiling);
        }
        let app = App {
            bytes: application
                .artifact(&member.name)
                .ok_or(ColdFailure::UnsupportedRequirements)?,
            digest: member.decoded_digest.as_bytes(),
        };
        Ok((app, profile))
    }

    pub(in crate::launch) fn reserve_slot(evidence_root: &Path) -> Result<File, ColdFailure> {
        let slot = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(evidence_root.join("cold-slot.lock"))
            .map_err(|_| ColdFailure::SlotUnavailable)?;
        if !slot
            .metadata()
            .map_err(|_| ColdFailure::SlotUnavailable)?
            .is_file()
        {
            return Err(ColdFailure::SlotUnavailable);
        }
        slot.try_lock().map_err(|_| ColdFailure::SlotUnavailable)?;
        Ok(slot)
    }

    /// The one record a teardown earns, and the failure it leaves, if any.
    pub(super) fn conclude(
        stopped: Result<Stopped, ProbeError>,
        not_ready: Option<ColdFailure>,
        host_stop_allowed: bool,
    ) -> (Event, Option<ColdFailure>) {
        let ready = not_ready.is_none();
        match stopped {
            Ok(Stopped::GuestPoweredOff) if ready => (Event::GuestPoweredOff, None),
            Ok(Stopped::HostDestroyed) if ready && host_stop_allowed => (Event::HostStopped, None),
            Ok(Stopped::DiskRefused) => (
                Event::HostDestroyed(Reason::DiskBlockRefused),
                Some(ColdFailure::DiskBlockRefused),
            ),
            Ok(_) => (
                Event::HostDestroyed(not_ready.unwrap_or(ColdFailure::StopFailed).audit_reason()),
                Some(ColdFailure::StopFailed),
            ),
            Err(_) => (
                Event::Unknown(Reason::StopUnconfirmed),
                Some(ColdFailure::StopFailed),
            ),
        }
    }

    #[test]
    fn mailbox_stop_requires_idle_in_addition_to_readiness_for_firecracker() {
        let idle = std::cell::Cell::new(false);
        let mailbox = RunMode::mailbox(None).with_idle(&idle);
        for backend in [
            Backend::LinuxFirecrackerNamespaces,
            Backend::LinuxFirecrackerNamespaces,
            Backend::LinuxFirecrackerBuiltin,
        ] {
            assert_eq!(RunMode::mailbox(None).stop(backend, true), Stop::Abort);
            idle.set(false);
            assert_eq!(mailbox.stop(backend, true), Stop::Abort);
            idle.set(true);
            assert_eq!(mailbox.stop(backend, true), Stop::AcknowledgeReady);
            assert_eq!(mailbox.stop(backend, false), Stop::Abort);
        }
        assert_eq!(mailbox.stop(Backend::MacosArm64Hvf, true), Stop::Abort);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn mailbox_selects_the_pinned_firecracker_provider_without_starting_it() {
        use super::{FirecrackerSandbox, LocalBackend};
        use tm_vmm::backends::FirecrackerSandbox as Provider;

        // Selection reads and pins regular bytes; it must not probe or execute them.
        let program = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        let digest = PackageDigest::of(include_bytes!("../../Cargo.toml"));
        for (sandbox, provider, identity) in [
            (
                FirecrackerSandbox::Namespaces,
                Provider::Namespaces,
                Backend::LinuxFirecrackerNamespaces,
            ),
            (
                FirecrackerSandbox::Builtin,
                Provider::Builtin,
                Backend::LinuxFirecrackerBuiltin,
            ),
        ] {
            let backend = LocalBackend::Firecracker {
                program: program.clone(),
                digest,
                sandbox,
            };
            assert_eq!(Provider::from(sandbox), provider);
            let selected =
                select(&ReadAhead::default(), Path::new("unused"), &backend, None).unwrap();
            assert_eq!(selected.identity, identity);
        }
    }

    #[cfg(all(test, target_os = "linux"))]
    #[test]
    fn destroying_a_firecracker_resident_does_not_confirm_a_clean_stop() {
        assert_eq!(
            conclude(Ok(Stopped::HostDestroyed), None, false),
            (
                Event::HostDestroyed(ColdFailure::StopFailed.audit_reason()),
                Some(ColdFailure::StopFailed)
            )
        );
        assert_eq!(
            conclude(Ok(Stopped::GuestPoweredOff), None, false),
            (Event::GuestPoweredOff, None)
        );
        // Naming the failed step changes nothing that is recorded.
        for step in [
            Stopped::FinishUnconfirmed,
            Stopped::ExitUnconfirmed,
            Stopped::ExitFailed,
        ] {
            assert_eq!(
                conclude(Ok(step), None, false),
                conclude(Ok(Stopped::HostDestroyed), None, false)
            );
        }
        assert_eq!(
            conclude(Ok(Stopped::DiskRefused), None, false),
            (
                Event::HostDestroyed(Reason::DiskBlockRefused),
                Some(ColdFailure::DiskBlockRefused)
            )
        );
        assert_eq!(
            conclude(Err(ProbeError::new("no answer")), None, false),
            (
                Event::Unknown(Reason::StopUnconfirmed),
                Some(ColdFailure::StopFailed)
            )
        );
    }

    #[cfg(test)]
    mod custody_tests {
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/support/backend_custody.rs"
        ));
    }

    #[cfg(all(test, target_os = "linux"))]
    mod native_custody {
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/support/firecracker_custody.rs"
        ));
    }

    #[cfg(all(test, target_os = "macos", target_arch = "aarch64"))]
    mod mailbox_native {
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/support/mailbox_native.rs"
        ));
    }

    #[cfg(all(test, target_os = "macos", target_arch = "aarch64"))]
    mod tests {
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/support/cold_native.rs"
        ));
    }
}
