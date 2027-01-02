//! Typed TinyMachines operations for local library consumers.

use std::path::Path;

pub use tm_audit::{
    ExecutionReceipt, Recovery as AttemptEvidence, VerifiedCheckpoint, VerifiedReceipt,
    valid_attempt_id,
};
pub use tm_audit::{MailboxOutcome, MailboxReason};
pub use tm_audit::{
    Operation, OperationLog, Operations, order_directory, private_dir_builder, read_operations,
    record_operation, sync_directory, sync_ordered,
};
pub use tm_build::rootfs::{MAX_ROOTFS_BYTES, PreparedRootfs};
pub use tm_build::{
    BuildEvidenceError, BuildOverrides, BuilderSeal, BuiltApplication, BuiltBase, BuiltInit,
    ImageRoot, OperatorTrust, PackContents, PackSeal, Program, ProgramSelection, SealedBuilder,
    SealedMachine, SealedPack, choose_word, launch_trust, project_packs,
};
pub use tm_keys::{
    Error as KeyError, MAX_KEY_BYTES, PUBLIC_KEY_LEN, Signer, generate as generate_key,
};
#[cfg(unix)]
mod image;
#[cfg(unix)]
mod ipc;
#[cfg(unix)]
mod kept;
pub mod local;
#[cfg(unix)]
mod managed;
#[cfg(unix)]
mod names;
#[cfg(unix)]
mod pack_list;
#[cfg(unix)]
mod packs;
#[cfg(unix)]
mod recipe;
#[cfg(unix)]
mod senders;
#[cfg(unix)]
mod setup;
mod transient;
#[cfg(unix)]
mod volumes;
#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
mod warm;
#[cfg(unix)]
pub use kept::KeptProgram;
#[cfg(unix)]
pub use managed::{LogChunk, ManagedRunError, RunHandle, RunState, RunSummary};
#[cfg(unix)]
pub use packs::{
    InstalledPack, PackPublisher, PackUpdate, add_pack, add_published_pack, add_url_pack,
    claimed_applications, install_pack, pack_names, parse_url, search_packs,
};
#[cfg(unix)]
pub use recipe::{LockUse, Recipe, RecipeDisks};
#[cfg(unix)]
pub use senders::SenderList;
#[cfg(unix)]
pub use setup::ensure_set_up;
pub use tm_package::pack::{Application, MailboxBodyType, MailboxContract, PackResources};
pub use tm_package::{
    Encoding, GuestArch, GuestTarget, MAX_MEMBER_BYTES, PackageDigest, Role, VerifiedPackage,
};
pub use tm_runtime::boot::{
    LOCAL_GUEST_ARCH, MAX_BOOT_BUNDLE_BYTES, VerifiedBootBundle, digest as boot_digest,
};
pub use tm_runtime::config::{LoadError, LoadedWorkload};
#[doc(hidden)]
pub use tm_runtime::input::{open_regular, read_bounded};
pub use tm_runtime::launch::{
    BackendProfile, ColdRun, ColdRunError, ExecutionPlan, FirecrackerSandbox, LaunchRequest,
    LaunchTrust, LocalBackend, LocalPolicy, LocalRun, ReadAhead, Readiness, ReadinessRefusal,
    RunMessage, RunMessages, SOFTWARE_MEMORY_MIB, TrustSource, VerifyLaunchError, WarmStart,
};
pub use tm_runtime::launch::{
    WARM_JANITOR_ARG, command, enroll_key, reset_clock, run_warm_janitor,
};
pub use tm_runtime::mailbox::{
    AttachResult, CallResult, CancelResult, CastResult, Enrolled, LiveEvent, LocalBrokerOptions,
    LocalEndpoint, MAX_BODY_LEN, MailboxPeer, ModelGrant, OutputSource, Rights, Senders,
    StopResult, StreamCallResult, SubmissionLimit,
};
#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
#[doc(hidden)]
pub use tm_runtime::mailbox::{NATIVE_WORKER_ARG, run_native_worker};
#[cfg(target_os = "linux")]
pub use tm_runtime::use_fast_cores;
#[cfg(target_os = "linux")]
pub use tm_runtime::{SANDBOX_SETUP_ARG, run_sandbox_setup};
use tm_runtime::{boot, config, launch};
#[cfg(unix)]
pub use tm_runtime::{discard_typed_ahead, protect_own_memory};
pub use transient::{TransientMailboxError, TransientMailboxRun};
#[cfg(unix)]
pub use volumes::{Volume, create_volume, remove_volume, volumes};

#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
pub use warm::{WarmError, WarmReady};

mod error;
pub use error::Error;

/// A signed machine kept on disk, and what launching it needs to know.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MachineFile {
    /// The `.tinymachine` file.
    pub archive: std::path::PathBuf,
    /// Its application archive digest.
    pub application: PackageDigest,
    /// Its signed workload base digest.
    pub base: PackageDigest,
    /// The parent base selected before any pack contribution.
    pub input_base: PackageDigest,
    /// Memory to launch it with.
    pub memory_mib: u32,
    /// The operator trust that verifies its base.
    pub base_trust: OperatorTrust,
    /// The operator trust that verifies each pack, in composition order.
    pub pack_trust: Vec<OperatorTrust>,
}

/// Product entry point; delegates each operation to its authority.
#[derive(Debug, Default)]
pub struct Client {
    home: Option<std::path::PathBuf>,
}

/// Inputs to offline rootfs preparation; the contribution confers no authority.
pub struct RootfsPreparation<'a> {
    /// Independently signed input cold base bytes.
    pub base: Vec<u8>,
    /// Independent pin of the input base.
    pub base_pin: PackageDigest,
    /// Local operator trust for the input base.
    pub base_trust: TrustSource<'a>,
    /// Exact contribution bytes (bounded newc).
    pub rootfs: &'a [u8],
    /// Independent pin of the contribution.
    pub rootfs_pin: PackageDigest,
    /// Developer boot artifact signer in PKCS#8 DER.
    pub signing_key: &'a [u8],
}

impl Client {
    /// Scaffold a new supported project without provisioning host trust or launching.
    ///
    /// # Errors
    /// Refuses an existing path or an incomplete write.
    pub fn init_project(&self, project: &Path) -> std::io::Result<()> {
        tm_build::init_project(project)
    }

    /// Sign a headless builder's kernel, payload, base and lock under one manifest.
    /// This grants no trust: the operator enrolls the publisher independently.
    ///
    /// # Errors
    /// Refuses unknown toolchains, invalid publisher names, unreadable inputs
    /// and unusable signing keys.
    pub fn seal_builder(
        &self,
        seal: &BuilderSeal<'_>,
        key: &[u8],
    ) -> Result<SealedBuilder, BuildEvidenceError> {
        let sealed = tm_build::seal_builder(seal, key)?;
        self.record(Operation::BuilderSealed {
            manifest: sealed.manifest_pin.to_string(),
        })
        .map_err(BuildEvidenceError::Unrecorded)?;
        Ok(sealed)
    }

    /// Sign one rootfs contribution or software disk as a `.tinypack`.
    /// This grants no trust: the operator enrolls the publisher independently.
    ///
    /// # Errors
    /// Refuses contents and declarations no build would accept, unreadable
    /// inputs and unusable signing keys.
    pub fn seal_pack(
        &self,
        seal: &PackSeal<'_>,
        key: &[u8],
    ) -> Result<SealedPack, BuildEvidenceError> {
        let sealed = tm_build::seal_pack(seal, key)?;
        self.record(Operation::PackSealed {
            manifest: sealed.manifest.to_string(),
        })
        .map_err(BuildEvidenceError::Unrecorded)?;
        Ok(sealed)
    }

    /// Use the local trusted-host authority, without fleet enrollment.
    pub fn local() -> Self {
        Self::default()
    }

    /// [`Client::local`] with its operation log under `home`, an absolute path,
    /// instead of the directory the environment names.
    pub fn at(home: impl Into<std::path::PathBuf>) -> Self {
        Self {
            home: Some(home.into()),
        }
    }

    /// Add what this client did to the signed operation log, or fail.
    fn record(&self, operation: Operation) -> std::io::Result<()> {
        local::record_in(self.home.as_deref(), operation)
    }

    /// Inspect native backend readiness without launching or admitting a workload.
    ///
    /// # Errors
    /// Refuses unsupported selections or failed native readiness checks.
    pub fn doctor(&self, backend: Option<&str>) -> Result<Readiness, ReadinessRefusal> {
        launch::doctor(backend)
    }

    /// Probe native readiness with an explicit Firecracker sandbox, without launching.
    ///
    /// # Errors
    /// Refuses failed probes and sandbox selections on other backends.
    pub fn doctor_with_sandbox(
        &self,
        backend: Option<&str>,
        sandbox: Option<FirecrackerSandbox>,
    ) -> Result<Readiness, ReadinessRefusal> {
        launch::doctor_with_sandbox(backend, sandbox)
    }

    /// Load and validate a workload definition without granting authority.
    ///
    /// # Errors
    /// Refuses unreadable or invalid definitions.
    pub fn load_workload(&self, path: &Path) -> Result<LoadedWorkload, LoadError> {
        config::load(path)
    }

    /// Prepare a signed development app using a configured, verified headless builder.
    /// The builder guest runs in `worker`, a signed program that serves the
    /// worker argument.
    ///
    /// # Errors
    /// Refuses unsupported builds, unavailable builders, invalid inputs, or failed execution.
    pub fn build(
        &self,
        project: &Path,
        owner_config: &Path,
        worker: &Path,
    ) -> Result<BuiltApplication, BuildEvidenceError> {
        self.build_with(project, owner_config, worker, BuildOverrides::default())
    }

    /// Prepare a signed development app with optional explicit authoring overrides.
    ///
    /// # Errors
    /// Refuses invalid inputs, unmet signed requirements, or failed builds.
    pub fn build_with(
        &self,
        project: &Path,
        owner_config: &Path,
        worker: &Path,
        overrides: BuildOverrides<'_>,
    ) -> Result<BuiltApplication, BuildEvidenceError> {
        let built = tm_build::build_project(project, owner_config, worker, overrides)?;
        self.record(Operation::MachineBuilt {
            application: built.machine.application.to_string(),
            base: built.machine.base.to_string(),
        })
        .map_err(BuildEvidenceError::Unrecorded)?;
        Ok(built)
    }

    /// Seal an already compiled program with signed packs, building nothing.
    ///
    /// # Errors
    /// Refuses a program for another architecture, untrusted bases or packs,
    /// and overlapping signers.
    pub fn seal_program(
        &self,
        program: Program<'_>,
        owner_config: &Path,
        selection: ProgramSelection<'_>,
    ) -> Result<SealedMachine, BuildEvidenceError> {
        self.sealed(tm_build::seal_program(program, owner_config, selection)?)
    }

    fn sealed(&self, sealed: SealedMachine) -> Result<SealedMachine, BuildEvidenceError> {
        self.record(Operation::MachineBuilt {
            application: sealed.application.to_string(),
            base: sealed.base.to_string(),
        })
        .map_err(BuildEvidenceError::Unrecorded)?;
        Ok(sealed)
    }

    /// Build and seal a bootable development base from a built-in or local template.
    ///
    /// # Errors
    /// Refuses invalid templates or trust, unavailable builders, and failed preparation.
    pub fn build_base(
        &self,
        template: Option<&Path>,
        owner_config: &Path,
        worker: &Path,
    ) -> Result<BuiltBase, BuildEvidenceError> {
        let built = tm_build::build_base(template, owner_config, worker)?;
        self.record(Operation::BaseBuilt {
            base: built.boot.digest.to_string(),
            template: built.template.to_string(),
        })
        .map_err(BuildEvidenceError::Unrecorded)?;
        Ok(built)
    }

    /// Compile the mailbox init from source with the configured headless builder.
    /// The result is unsigned: seal it into a boot bundle separately.
    ///
    /// # Errors
    /// Refuses invalid builder trust, unreadable sources and failed builds.
    pub fn build_init(
        &self,
        sources: &Path,
        builder_config: &Path,
        worker: &Path,
    ) -> Result<BuiltInit, BuildEvidenceError> {
        let built = tm_build::build_init(sources, builder_config, worker)?;
        self.record(Operation::InitBuilt {
            init: built.digest.to_string(),
            builder: PackageDigest::from_bytes(built.provenance.toolchain).to_string(),
        })
        .map_err(BuildEvidenceError::Unrecorded)?;
        Ok(built)
    }

    /// Verify the input base and compose a pinned rootfs into a newly signed base.
    /// This is offline preparation, not workload admission.
    ///
    /// # Errors
    /// Refuses untrusted or mismatched bases, invalid contributions, or signing failure.
    pub fn prepare_rootfs(&self, request: RootfsPreparation<'_>) -> Result<PreparedRootfs, Error> {
        // Composing is offline, so the base may be for either guest architecture.
        let mut arches = GuestArch::ALL.into_iter();
        let mut arch = arches.next().ok_or(tm_package::Error::Target)?;
        let base = loop {
            match self.verify_boot_bundle(
                request.base.clone(),
                copy(&request.base_trust),
                &GuestTarget::fixture(arch),
            ) {
                Err(Error::Package(tm_package::Error::Target)) => {
                    arch = arches.next().ok_or(tm_package::Error::Target)?;
                }
                verified => break verified?,
            }
        };
        let prepared = tm_build::rootfs::prepare_rootfs(
            &base,
            request.base_pin,
            request.rootfs,
            request.rootfs_pin,
            request.signing_key,
        )
        .map_err(Error::Rootfs)?;
        self.record_boot(prepared.digest)?;
        Ok(prepared)
    }

    /// Seal arm64 fixture application bytes under the development app signer.
    ///
    /// # Errors
    /// Refuses invalid signing keys, oversize application inputs and an
    /// unwritable operation log.
    pub fn seal_application(
        &self,
        app: &[u8],
        boot_pin: PackageDigest,
        key: &[u8],
    ) -> Result<Vec<u8>, Error> {
        self.seal_application_for(GuestArch::Aarch64, app, boot_pin, key)
    }

    /// Seal a development application for an explicitly selected architecture and base pin.
    ///
    /// # Errors
    /// Refuses invalid signing keys, oversize application inputs and an
    /// unwritable operation log.
    pub fn seal_application_for(
        &self,
        arch: GuestArch,
        app: &[u8],
        boot_pin: PackageDigest,
        key: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let archive = tm_package::seal_fixture_for(arch, app, boot_pin, key)?;
        self.record(Operation::ApplicationSealed {
            application: PackageDigest::of(&archive).to_string(),
            base: boot_pin.to_string(),
        })?;
        Ok(archive)
    }

    /// Seal arm64 fixture boot objects under a separate development boot signer.
    ///
    /// # Errors
    /// Refuses invalid signing keys, empty or oversize boot inputs and an
    /// unwritable operation log.
    pub fn seal_boot_bundle(
        &self,
        kernel: &[u8],
        initramfs: &[u8],
        provenance: PackageDigest,
        key: &[u8],
    ) -> Result<Vec<u8>, Error> {
        self.seal_boot_bundle_for(GuestArch::Aarch64, kernel, initramfs, provenance, key)
    }

    /// Seal exact development boot bytes for an explicitly selected guest architecture.
    ///
    /// # Errors
    /// Refuses invalid signing keys, empty or oversize boot inputs and an
    /// unwritable operation log.
    pub fn seal_boot_bundle_for(
        &self,
        arch: GuestArch,
        kernel: &[u8],
        initramfs: &[u8],
        provenance: PackageDigest,
        key: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let archive = boot::seal_fixture_for(arch, kernel, initramfs, provenance, key)?;
        self.record_boot(boot_digest(&archive)?)?;
        Ok(archive)
    }

    /// Like [`Client::seal_boot_bundle_for`], for an init that mounts software
    /// disks. Only such a base takes disk packs.
    ///
    /// # Errors
    /// Refuses invalid signing keys, empty or oversize boot inputs and an
    /// unwritable operation log.
    pub fn seal_software_boot_bundle_for(
        &self,
        arch: GuestArch,
        kernel: &[u8],
        initramfs: &[u8],
        provenance: PackageDigest,
        key: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let archive =
            boot::seal_fixture_with_software_mount(arch, kernel, initramfs, provenance, key)?;
        self.record_boot(boot_digest(&archive)?)?;
        Ok(archive)
    }

    fn record_boot(&self, digest: PackageDigest) -> std::io::Result<()> {
        self.record(Operation::BootSealed {
            boot: digest.to_string(),
        })
    }

    /// Verify a standalone or embedded application under fresh local publisher trust.
    ///
    /// This does not verify the base or admit a launch.
    ///
    /// # Errors
    /// Refuses missing evidence, invalid archives, untrusted publishers or incompatible targets.
    pub fn verify_application(
        &self,
        archive: &Path,
        trust: TrustSource<'_>,
        target: &GuestTarget,
    ) -> Result<VerifiedPackage, Error> {
        let evidence = load_trust(&trust)?;
        let archive = tm_runtime::machine::read_application(archive)?;
        Ok(tm_package::verify(
            &archive,
            &evidence,
            trust.publisher,
            target,
            trust_time()?,
            trust.minimum_generation,
        )?)
    }

    /// Verify an application for whichever supported architecture its publisher signed.
    /// Neither its packs nor its base are checked.
    ///
    /// # Errors
    /// Refuses the same inputs as [`Client::verify_application`].
    pub fn verify_publisher(
        &self,
        archive: &Path,
        trust: TrustSource<'_>,
    ) -> Result<(GuestTarget, VerifiedPackage), Error> {
        // Every target the publisher could have signed; only the exact one verifies.
        let mut targets = GuestArch::ALL.into_iter().map(GuestTarget::fixture);
        loop {
            let target = targets.next().ok_or(tm_package::Error::Target)?;
            match self.verify_application(archive, copy(&trust), &target) {
                Err(Error::Package(tm_package::Error::Target)) => {}
                verified => break Ok((target, verified?)),
            }
        }
    }

    /// Verify an application and its composed packs for display, not admission.
    ///
    /// Returns the packs' merged Call contract. The pinned base is not opened.
    ///
    /// # Errors
    /// Refuses the same application inputs as [`Client::verify_application`], and
    /// missing, surplus or unacceptable pack trust.
    pub fn inspect_application(
        &self,
        archive: &Path,
        trust: TrustSource<'_>,
        packs: &[TrustSource<'_>],
    ) -> Result<(VerifiedPackage, Option<MailboxContract>), Error> {
        let (target, verified) = self.verify_publisher(archive, trust)?;
        // Inspection grants nothing, so it records no trust position.
        let (mailbox, _) =
            launch::verify_packs(&verified, packs, &target, trust_time()?, |_, _| Ok(()))?;
        Ok((verified, mailbox))
    }

    /// Verify separately authorized boot bytes against fresh boot trust before caching.
    /// This grants no launch authority; `run` still verifies both artifacts and admits the VM.
    ///
    /// # Errors
    /// Refuses untrusted bundles, incompatible targets and stale trust evidence.
    pub fn verify_boot_bundle(
        &self,
        archive: Vec<u8>,
        trust: TrustSource<'_>,
        target: &GuestTarget,
    ) -> Result<VerifiedBootBundle, Error> {
        let evidence = load_trust(&trust)?;
        Ok(boot::verify(
            &archive,
            &evidence,
            trust.publisher,
            target,
            trust_time()?,
            trust.minimum_generation,
        )?)
    }

    /// Own one admitted mailbox VM in this process, as configured by `options`.
    ///
    /// # Errors
    /// Refuses failed admission, unavailable serving, or unconfirmed VM teardown.
    pub fn serve_mailbox(
        &self,
        request: &LaunchRequest<'_>,
        owner: &LocalRun<'_>,
        socket: &std::path::Path,
        options: LocalBrokerOptions<'_>,
    ) -> Result<ColdRun, ColdRunError> {
        launch::serve_mailbox(request, owner, socket, options)
    }

    /// Call the signed workload pinned by the foreground owner. Returns the
    /// inspected reply or a typed outcome, with an ID for separate receipt readback.
    ///
    /// # Errors
    /// Refuses oversize input or an invalid or unavailable local transport.
    pub fn call_mailbox(
        &self,
        endpoint: &LocalEndpoint<'_>,
        input: &[u8],
    ) -> std::io::Result<CallResult> {
        tm_runtime::mailbox::call_local(endpoint, input)
    }

    /// Submit a Cast without waiting for guest execution or an application reply.
    ///
    /// # Errors
    /// Refuses oversize input or an invalid or unavailable local transport.
    pub fn cast_mailbox(
        &self,
        endpoint: &LocalEndpoint<'_>,
        input: &[u8],
    ) -> std::io::Result<CastResult> {
        tm_runtime::mailbox::cast_local(endpoint, input)
    }

    /// Submit a Call and stream its inspected output before the application's reply.
    ///
    /// The endpoint's key needs both the submit and the observe right. Returning an
    /// error from the callback detaches without cancelling the invocation.
    /// # Errors
    /// Refuses oversized input, invalid framing, unavailable transport, and callback failures.
    pub fn stream_mailbox_call(
        &self,
        endpoint: &LocalEndpoint<'_>,
        input: &[u8],
        on_event: impl FnMut(LiveEvent) -> std::io::Result<()>,
    ) -> std::io::Result<StreamCallResult> {
        tm_runtime::mailbox::stream_call_local(endpoint, input, on_event)
    }

    /// Attach to live-only output with a key that may observe.
    ///
    /// Returning a callback error detaches the viewer without stopping the VM.
    ///
    /// # Errors
    /// Refuses invalid framing or unavailable transport, and propagates callback errors.
    pub fn attach_mailbox(
        &self,
        endpoint: &LocalEndpoint<'_>,
        attempt: &str,
        on_event: impl FnMut(LiveEvent) -> std::io::Result<()>,
    ) -> std::io::Result<AttachResult> {
        tm_runtime::mailbox::attach_local(endpoint, attempt, on_event)
    }

    /// Cancel a still-pending invocation with a key that may submit.
    ///
    /// # Errors
    /// Refuses invalid framing or unavailable transport. A transport failure
    /// does not establish whether cancellation committed.
    pub fn cancel_mailbox(
        &self,
        endpoint: &LocalEndpoint<'_>,
        attempt: &str,
    ) -> std::io::Result<CancelResult> {
        tm_runtime::mailbox::cancel_local(endpoint, attempt)
    }

    /// Stop the VM at the foreground endpoint with a key that may stop.
    ///
    /// A confirmed stop refers only to VM teardown and its durable launch receipt.
    /// # Errors
    /// Refuses invalid framing or unavailable local transport.
    pub fn stop_mailbox(&self, endpoint: &LocalEndpoint<'_>) -> std::io::Result<StopResult> {
        tm_runtime::mailbox::stop_local(endpoint)
    }

    /// Inspect authorized local launch evidence by attempt ID without changing state.
    ///
    /// # Errors
    /// Refuses invalid IDs, non-private or inaccessible stores and invalid evidence.
    pub fn inspect_attempt(
        &self,
        evidence_root: &Path,
        attempt_id: &str,
        trusted_key: &[u8],
    ) -> Result<AttemptEvidence, tm_audit::Error> {
        launch::inspect_attempt(evidence_root, attempt_id, trusted_key)
    }

    /// The signed messages presented to the run `run_id`, with who sent each.
    ///
    /// # Errors
    /// Refuses an invalid run ID or an unreadable evidence store.
    pub fn run_messages(
        &self,
        evidence_root: &Path,
        run_id: &str,
        trusted_key: &[u8],
    ) -> Result<RunMessages, tm_audit::Error> {
        launch::run_messages(evidence_root, run_id, trusted_key)
    }

    /// Read and verify a mailbox execution receipt from an authorized local evidence file.
    ///
    /// File access remains governed by the owner of the evidence directory.
    /// A Cast acceptance does not create a terminal receipt until it closes.
    ///
    /// # Errors
    /// Refuses missing, non-mailbox, or unauthenticated receipts.
    pub fn read_mailbox_receipt(
        &self,
        path: &Path,
        trusted_key: &[u8],
    ) -> Result<VerifiedReceipt, tm_audit::Error> {
        let (file, _) = open_regular(path, u64::MAX)?;
        let verified = self.verify_execution_receipt(file, trusted_key, None)?;
        if verified.mailbox_request().is_none() {
            return Err(tm_audit::Error::Format);
        }
        Ok(verified)
    }

    /// Verify a complete receipt of any size, as it is read, without consulting runtime state or telemetry.
    ///
    /// # Errors
    /// Refuses missing, tampered, or untrusted evidence and incompatible checkpoints.
    pub fn verify_execution_receipt(
        &self,
        receipt: impl std::io::Read,
        trusted_key: &[u8],
        known_prefix: Option<&VerifiedCheckpoint>,
    ) -> Result<VerifiedReceipt, tm_audit::Error> {
        tm_audit::verify_receipt_from(receipt, trusted_key, known_prefix)
    }

    /// Authenticate a separately acquired audit checkpoint for use as a trusted prefix.
    ///
    /// # Errors
    /// Refuses malformed or untrusted commitments.
    pub fn verify_audit_checkpoint(
        &self,
        bytes: &[u8],
        trusted_key: &[u8],
    ) -> Result<VerifiedCheckpoint, tm_audit::Error> {
        tm_audit::verify_checkpoint(bytes, trusted_key)
    }
}

fn copy<'a>(source: &TrustSource<'a>) -> TrustSource<'a> {
    TrustSource { ..*source }
}

fn load_trust(trust: &TrustSource<'_>) -> Result<tm_package::TrustEvidence, Error> {
    let bytes = read_bounded(trust.snapshot, tm_package::MAX_TRUST_BYTES)
        .map_err(|_| tm_package::Error::TrustEvidence)?;
    Ok(tm_package::TrustEvidence::parse(&bytes)?)
}

fn trust_time() -> Result<u64, Error> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| Error::Clock)?
        .as_secs())
}
