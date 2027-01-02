//! Native HVF Linux machine setup, exit handling, and teardown.

use crate::backends::shared::devices::builder_block::{BuilderBlock, BuilderScratch};
use std::time::{Duration, Instant};

use vm_fdt::{FdtWriter, FdtWriterResult};

use crate::{
    BackendProfile, BootInputs, BootProtocol, ProbeError, RunningVm, Stop, Stopped, VmBackend,
};

use crate::backends::MailboxProgress;
use crate::backends::shared::arch::arm64::{kernel_end, kernel_offset};
use crate::backends::shared::devices::boot_vsock::BootVsock;

use super::probe::{
    CODE, CPSR, EL1H_MASKED, Machine, PC, Ram, Vcpu, X0, check_host, failure, host_entropy,
};
use super::snapshot::{self, CheckedSnapshot};
use super::{INTID, MMIO_BASE, MMIO_LEN};

const MIB: usize = 1024 * 1024;
const RAM_BYTES: usize = 128 * MIB;
const BUILDER_RAM_BYTES: usize = 512 * MIB;
const INITRD_OFFSET: usize = 8 * MIB;
const DTB_OFFSET: usize = 32 * MIB;

/// Where the kernel, initramfs and device tree sit in guest RAM. A kernel and
/// initramfs that fit the minimum layout keep it exactly; larger ones move the
/// parts above them, so no input is refused for being merely large.
#[derive(Clone, Copy, Debug)]
pub(super) struct Layout {
    kernel: usize,
    initrd: usize,
    dtb: usize,
}

impl Layout {
    fn plan(image: &[u8], initrd_len: usize, ram_bytes: usize) -> Result<Self, &'static str> {
        let align = |value: usize| value.next_multiple_of(2 * MIB);
        let initrd = INITRD_OFFSET.max(align(kernel_end(image)?));
        let dtb = DTB_OFFSET.max(align(initrd.saturating_add(initrd_len)));
        let kernel = kernel_offset(image, initrd)?;
        if initrd_len == 0 || dtb.saturating_add(2 * MIB) > ram_bytes {
            return Err("kernel and initramfs do not fit the guest RAM");
        }
        Ok(Self {
            kernel,
            initrd,
            dtb,
        })
    }
}
const MPIDR_EL1: u16 = 0xc005;
const SCTLR_EL1: u16 = 0xc080;
const SCTLR_EL1_RES1: u64 = 0x30d0_0800;
const PSCI_VERSION: u64 = 0x8400_0000;
const BUILDER_UART: u64 = 0x0900_0000;
const BLOCK_MMIO: u64 = 0x0a00_1000;
const BLOCK_IRQ: u32 = 50;
/// Block device `slot` sits this far from `BLOCK_MMIO`, on interrupt
/// `BLOCK_IRQ + slot`. A builder's scratch disk is slot 1.
const BLOCK_STRIDE: u64 = 0x1000;
const BLOCK_SLOTS: u64 = crate::MAX_SOFTWARE_DISKS as u64;
const BUILDER_CONSOLE_LIMIT: usize = 16 * 1024;
const PSCI_SYSTEM_OFF: u64 = 0x8400_0008;
const PSCI_FEATURES: u64 = 0x8400_000a;
const MAILBOX_QUANTUM: Duration = Duration::from_millis(5);
const MAILBOX_EXIT_BUDGET: usize = 64;
/// How long a guest may take to answer about a save: as long as it may to boot.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(8);
/// The word to hold: a length no mailbox frame has.
const HOLD: [u8; 4] = [0xff; 4];

/// Direct Apple Hypervisor.framework cold backend for the Slice 4 arm64 profile.
pub struct Hvf;

/// Retained inputs and devices. Only a saved guest has its VM already.
pub struct PreparedHvf<'a> {
    pub(super) device: BootVsock<'a>,
    pub(super) blocks: Vec<BuilderBlock<'a>>,
    pub(super) origin: Origin<'a>,
}

/// Where a VM starts from.
pub(super) enum Origin<'a> {
    Boot {
        kernel: &'a [u8],
        initramfs: &'a [u8],
        dtb: Vec<u8>,
        layout: Layout,
        ram_bytes: usize,
    },
    Saved(CheckedSnapshot),
}

/// Owned native VM and its one guest-initiated vsock stream.
pub struct HvfVm<'a> {
    pub(super) cpu: Vcpu,
    pub(super) device: BootVsock<'a>,
    pub(super) blocks: Vec<BuilderBlock<'a>>,
    phase: Phase,
    /// A copy arrives with its mailbox running, and its owner still begins it.
    carried: bool,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Phase {
    Boot,
    Ready,
    Mailbox,
    MailboxFailed,
    PoweredOff,
}

impl HvfVm<'_> {
    /// Diagnostic offset satisfying `CNTVCT_EL0 = mach_absolute_time() - offset`.
    ///
    /// # Errors
    /// Propagates native vCPU query failure.
    pub fn vtimer_offset(&self) -> Result<u64, ProbeError> {
        self.cpu.vtimer_offset()
    }

    /// Permit the mailbox acknowledgement and enable byte transport on the boot stream.
    ///
    /// Does not run the guest. The caller must have committed readiness before calling this.
    ///
    /// # Errors
    /// Requires a successful `wait_ready` and no prior transition to mailbox mode.
    pub fn begin_mailbox(&mut self) -> Result<(), ProbeError> {
        if std::mem::take(&mut self.carried) && self.phase == Phase::Mailbox {
            return Ok(());
        }
        if self.phase != Phase::Ready {
            return Err(failure("mailbox requires observed boot readiness"));
        }
        self.device.begin_mailbox().map_err(failure)?;
        self.phase = Phase::Mailbox;
        Ok(())
    }

    /// Queue as many bytes as fit for later delivery; a zero count means no space or input.
    ///
    /// # Errors
    /// Requires an active mailbox and an open peer stream.
    pub fn queue_mailbox_tx(&mut self, bytes: &[u8]) -> Result<usize, ProbeError> {
        if self.phase != Phase::Mailbox {
            return Err(failure("mailbox is not running"));
        }
        self.device.queue_mailbox_tx(bytes).map_err(failure)
    }

    /// Copy buffered bytes into `out`; a zero count alone does not indicate EOF.
    ///
    /// # Errors
    /// Requires a mailbox session that has not failed.
    pub fn read_mailbox_rx(&mut self, out: &mut [u8]) -> Result<usize, ProbeError> {
        if !matches!(self.phase, Phase::Mailbox | Phase::PoweredOff) {
            return Err(failure("mailbox is not available"));
        }
        self.device.read_mailbox_rx(out).map_err(failure)
    }

    /// Pause this VM, save it to the empty `file` and let it carry on. Returns
    /// the digest of what was saved, for [`CheckedSnapshot::carry_on`].
    ///
    /// Call it between submissions: the guest takes the word to hold only then.
    ///
    /// # Errors
    /// Requires an idle mailbox, and fails if the guest cannot be saved or does
    /// not answer.
    pub fn save(
        &mut self,
        file: &std::fs::File,
        hash: crate::DiskHash,
    ) -> Result<[u8; crate::DISK_HASH_BYTES], ProbeError> {
        self.ask(&HOLD, b"TMHELD01")?;
        let digest = snapshot::write(self, file, hash);
        // It carries on even if it could not be saved.
        self.ask(b"TMBACK01", b"TMBACKOK")?;
        digest
    }

    /// Send `word` on the mailbox and require `answer`. A guest that does not
    /// give it can only be stopped.
    fn ask(&mut self, word: &[u8], answer: &[u8; 8]) -> Result<(), ProbeError> {
        let deadline = Instant::now() + ANSWER_TIMEOUT;
        let (mut sent, mut got, mut received) = (0, [0; 8], 0);
        while received < got.len() {
            if sent < word.len() {
                sent += self.queue_mailbox_tx(&word[sent..])?;
            }
            let progress = self.run_mailbox_slice()?;
            received += self.read_mailbox_rx(&mut got[received..])?;
            if received < got.len()
                && (progress != MailboxProgress::Running || Instant::now() >= deadline)
            {
                break;
            }
        }
        if &got != answer {
            self.phase = Phase::MailboxFailed;
            return Err(failure("the guest did not answer about a save"));
        }
        Ok(())
    }

    /// Run the mailbox VM for one fixed time and exit budget, then return it paused.
    ///
    /// The watchdog asks HVF to cancel execution at the time limit; actual latency depends
    /// on host scheduling. This function never waits for a complete application message.
    ///
    /// # Errors
    /// Requires an active mailbox. A transport or VM exit error ends the session;
    /// call `stop` to confirm teardown.
    pub fn run_mailbox_slice(&mut self) -> Result<MailboxProgress, ProbeError> {
        if self.phase == Phase::PoweredOff {
            return Ok(MailboxProgress::GuestPoweredOff);
        }
        if self.phase != Phase::Mailbox {
            return Err(failure("mailbox is not running"));
        }
        match run_linux_until(
            &mut self.cpu,
            Some(&mut self.device),
            &mut slots(&mut self.blocks),
            None,
            Goal::MailboxSlice,
        ) {
            Ok(RunExit::PoweredOff) => {
                self.phase = Phase::PoweredOff;
                Ok(MailboxProgress::GuestPoweredOff)
            }
            Ok(_) if self.device.mailbox_closed() => Ok(MailboxProgress::PeerClosed),
            Ok(_) => Ok(MailboxProgress::Running),
            Err(err) => {
                self.phase = Phase::MailboxFailed;
                Err(err)
            }
        }
    }
}

impl VmBackend for Hvf {
    type Prepared<'a> = PreparedHvf<'a>;
    type Running<'a> = HvfVm<'a>;

    fn profile(&self) -> BackendProfile {
        BackendProfile {
            vcpus: 1,
            memory_mib: (RAM_BYTES / MIB) as u32,
            capabilities: &["vsock"],
        }
    }

    fn software_profile(&self) -> Option<BackendProfile> {
        Some(BackendProfile {
            memory_mib: crate::SOFTWARE_MEMORY_MIB,
            ..self.profile()
        })
    }

    fn preflight<'a>(&self, inputs: BootInputs<'a>) -> Result<PreparedHvf<'a>, ProbeError> {
        if matches!(
            inputs.protocol,
            BootProtocol::BuilderProbe | BootProtocol::BuilderJob
        ) {
            return Err(failure("builder probe is not a workload boot protocol"));
        }
        // A mailbox worker can run in another executable, so this confirms
        // only that the host can start it.
        check_host()?;
        let names = crate::software_names(&inputs.software_disks)?;
        let (device, blocks) = devices(
            inputs.protocol,
            inputs.application,
            inputs.application_digest,
            inputs.software_disks,
        )?;
        let ram_bytes = ram_bytes(inputs.memory_mib);
        let layout =
            Layout::plan(inputs.kernel, inputs.initramfs.len(), ram_bytes).map_err(failure)?;
        // Without one, the first program to ask for random bytes waits for seconds.
        let seed = host_entropy()?;
        let dtb = boot_tree(
            layout.initrd,
            inputs.initramfs.len(),
            Some(&seed),
            ram_bytes,
            blocks.len(),
            false,
            &names,
        )
        .map_err(|_| failure("could not build HVF device tree"))?;
        Ok(PreparedHvf {
            device,
            blocks,
            origin: Origin::Boot {
                ram_bytes,
                kernel: inputs.kernel,
                initramfs: inputs.initramfs,
                dtb,
                layout,
            },
        })
    }

    fn start<'a>(&self, prepared: Self::Prepared<'a>) -> Result<Self::Running<'a>, ProbeError> {
        let PreparedHvf {
            mut device,
            mut blocks,
            origin,
        } = prepared;
        let cpu = match origin {
            Origin::Boot {
                kernel,
                initramfs,
                dtb,
                layout,
                ram_bytes,
            } => {
                let mut cpu = create_cpu(kernel, initramfs, &dtb, layout, true, ram_bytes)?;
                check_block_interrupts(&cpu, blocks.len())?;
                initialize_cpu(&mut cpu, layout)?;
                cpu
            }
            Origin::Saved(saved) => saved.resume(&mut device, &mut blocks)?,
        };
        Ok(HvfVm {
            cpu,
            device,
            blocks,
            phase: Phase::Boot,
            carried: false,
        })
    }

    fn snapshot(
        &self,
        inputs: BootInputs<'_>,
        file: &std::fs::File,
        hash: crate::DiskHash,
    ) -> Result<[u8; crate::DISK_HASH_BYTES], ProbeError> {
        // The device needs an app to exist. The guest never gets this one.
        let inputs = BootInputs {
            application: &[0],
            ..inputs
        };
        let mut vm = self.start(self.preflight(inputs)?)?;
        let exit = run_linux_until(
            &mut vm.cpu,
            Some(&mut vm.device),
            &mut slots(&mut vm.blocks),
            None,
            Goal::Waiting,
        )?;
        if !matches!(exit, RunExit::Waiting) || vm.blocks.iter().any(BuilderBlock::refused) {
            return Err(failure("guest stopped before asking for its app"));
        }
        let digest = snapshot::write(&mut vm, file, hash)?;
        vm.cpu.destroy()?;
        Ok(digest)
    }

    fn restore<'a>(
        &self,
        inputs: BootInputs<'a>,
        snapshot: crate::Snapshot<'_>,
    ) -> Result<Self::Prepared<'a>, ProbeError> {
        let disks = inputs.software_disks.iter().flatten().count();
        CheckedSnapshot::open(&snapshot, disks, inputs.memory_mib)?.prepare(
            inputs.protocol,
            inputs.application,
            inputs.application_digest,
            inputs.software_disks,
        )
    }
}

impl CheckedSnapshot {
    /// Run a copy of a guest that [`HvfVm::save`] saved. It has its app already.
    /// It takes messages once it confirms new random state.
    ///
    /// # Errors
    /// Refuses a guest saved before it had its app, other software disks, and a
    /// guest that does not confirm.
    pub fn carry_on<'a>(
        self,
        software_disks: crate::SoftwareDisks<'a>,
    ) -> Result<HvfVm<'a>, ProbeError> {
        // Never sent: the guest's app is in its saved memory.
        let (mut device, mut blocks) =
            devices(BootProtocol::Mailbox, &[0], &[0; 48], software_disks)?;
        self.check_disks(blocks.len())?;
        if !self.is_running() {
            return Err(failure("snapshot is of a waiting guest"));
        }
        let cpu = self.resume(&mut device, &mut blocks)?;
        let mut vm = HvfVm {
            cpu,
            device,
            blocks,
            phase: Phase::Mailbox,
            carried: true,
        };
        let seed = [
            &b"TMSEED01"[..],
            &host_entropy::<48>()?,
            &snapshot::unix_nanos()?.to_be_bytes(),
        ]
        .concat();
        vm.ask(&seed, b"TMSEEDED")?;
        Ok(vm)
    }
}

/// The devices a workload guest sees, wherever it starts from.
pub(super) fn devices<'a>(
    protocol: BootProtocol,
    application: &'a [u8],
    application_digest: &[u8; 48],
    software_disks: crate::SoftwareDisks<'a>,
) -> Result<(BootVsock<'a>, Vec<BuilderBlock<'a>>), ProbeError> {
    let device = BootVsock::new(protocol, application, application_digest).map_err(failure)?;
    let blocks = software_disks
        .into_iter()
        .flatten()
        .map(BuilderBlock::software)
        .collect::<Result<_, _>>()
        .map_err(failure)?;
    Ok((device, blocks))
}

pub(super) fn ram_bytes(memory_mib: u32) -> usize {
    memory_mib as usize * MIB
}

pub(crate) fn readiness() -> Result<(), super::super::ReadinessRefusal> {
    evaluate_readiness(super::entitlement::hypervisor(), check_host)
}

fn evaluate_readiness(
    entitlement: Option<bool>,
    check_host: impl FnOnce() -> Result<(), ProbeError>,
) -> Result<(), super::super::ReadinessRefusal> {
    use super::super::ReadinessRefusal;
    match entitlement {
        Some(true) => (),
        Some(false) => return Err(ReadinessRefusal::MissingEntitlement),
        None => return Err(ReadinessRefusal::EntitlementUnchecked),
    }
    check_host().map_err(|_| ReadinessRefusal::HvfUnavailable)
}

#[cfg(test)]
#[test]
fn readiness_fails_closed_without_switching_backends() {
    use super::super::ReadinessRefusal;
    for (entitlement, refusal) in [
        (None, ReadinessRefusal::EntitlementUnchecked),
        (Some(false), ReadinessRefusal::MissingEntitlement),
    ] {
        assert_eq!(
            evaluate_readiness(entitlement, || panic!("must not query HVF")),
            Err(refusal)
        );
    }
    assert_eq!(
        evaluate_readiness(Some(true), || Err(ProbeError::new("unavailable"))),
        Err(ReadinessRefusal::HvfUnavailable)
    );
    assert_eq!(evaluate_readiness(Some(true), || Ok(())), Ok(()));
}

impl RunningVm for HvfVm<'_> {
    fn save(
        &mut self,
        file: &std::fs::File,
        hash: crate::DiskHash,
    ) -> Result<[u8; crate::DISK_HASH_BYTES], ProbeError> {
        HvfVm::save(self, file, hash)
    }

    fn wait_ready(&mut self) -> Result<(), ProbeError> {
        if self.phase == Phase::Boot {
            run_linux(
                &mut self.cpu,
                Some(&mut self.device),
                &mut slots(&mut self.blocks),
                Goal::Ready,
            )?;
            self.phase = Phase::Ready;
        }
        Ok(())
    }

    fn begin_mailbox(&mut self) -> Result<(), ProbeError> {
        HvfVm::begin_mailbox(self)
    }

    fn queue_mailbox_tx(&mut self, bytes: &[u8]) -> Result<usize, ProbeError> {
        HvfVm::queue_mailbox_tx(self, bytes)
    }

    fn read_mailbox_rx(&mut self, out: &mut [u8]) -> Result<usize, ProbeError> {
        HvfVm::read_mailbox_rx(self, out)
    }

    fn run_mailbox_slice(&mut self) -> Result<MailboxProgress, ProbeError> {
        HvfVm::run_mailbox_slice(self)
    }

    fn vtimer_offset(&mut self) -> Result<Option<u64>, ProbeError> {
        Ok(HvfVm::vtimer_offset(self).ok())
    }

    fn stop(mut self, _: Stop) -> Result<Stopped, ProbeError> {
        // A guest is asked to finish over its mailbox; here it has or has not.
        let graceful = self.phase == Phase::PoweredOff;
        self.cpu.destroy()?;
        Ok(if self.blocks.iter().any(BuilderBlock::refused) {
            Stopped::DiskRefused
        } else if graceful {
            Stopped::GuestPoweredOff
        } else {
            Stopped::HostDestroyed
        })
    }
}

pub(crate) fn linux_probe(image: &[u8], initrd: &[u8], dtb: &[u8]) -> Result<(), ProbeError> {
    // The caller's device tree names the fixed initramfs address.
    let layout = Layout {
        kernel: kernel_offset(image, INITRD_OFFSET).map_err(failure)?,
        initrd: INITRD_OFFSET,
        dtb: DTB_OFFSET,
    };
    if initrd.is_empty()
        || initrd.len() > DTB_OFFSET - INITRD_OFFSET
        || dtb.len() < 40
        || dtb.len() > 2 * MIB
        || dtb[..4] != [0xd0, 0x0d, 0xfe, 0xed]
    {
        return Err(failure("diagnostic initramfs or device tree does not fit"));
    }
    let mut cpu = create_cpu(image, initrd, dtb, layout, false, RAM_BYTES)?;
    initialize_cpu(&mut cpu, layout)?;
    let result = run_linux(&mut cpu, None, &mut [], Goal::Shutdown);
    cpu.destroy()?;
    result
}

/// Boot a prepared ABI 2 smoke payload with one read-only builder disk.
///
/// The caller must verify the kernel, payload and disk before calling this
/// mechanism. This probe is not workload admission or a builder job transport.
///
/// # Errors
/// Refuses an unavailable host, invalid boot layout, failed guest probe, or
/// unconfirmed VM destruction.
pub fn builder_boot_probe(image: &[u8], initrd: &[u8], disk: &[u8]) -> Result<(), ProbeError> {
    let mut channel =
        BootVsock::new(BootProtocol::BuilderProbe, b"nix-version", &[0; 48]).map_err(failure)?;
    run_builder_exchange(
        BuilderBoot {
            kernel: image,
            payload: initrd,
            base: disk,
            scratch: None,
        },
        &mut channel,
        |_| Ok(()),
    )
}

/// Boot inputs retained by the builder host, separate from workload input.
pub struct BuilderBoot<'a> {
    /// Exact independently verified builder kernel.
    pub kernel: &'a [u8],
    /// Exact independently verified builder boot payload.
    pub payload: &'a [u8],
    /// Exact read-only builder base bytes.
    pub base: &'a [u8],
    /// Separate disposable regular file owned exclusively by this job.
    /// The caller must provision capacity and own its removal; the device
    /// never grows it, follows paths, or writes to the builder base.
    pub scratch: Option<&'a BuilderScratch>,
}

/// Witness builder-only scratch attachment with a prepared probe guest.
///
/// # Errors
/// Refuses invalid boot or scratch inputs, missing probe result, or unconfirmed teardown.
pub fn builder_scratch_probe(boot: BuilderBoot<'_>) -> Result<(), ProbeError> {
    if boot.scratch.is_none() {
        return Err(failure("builder scratch is required for this probe"));
    }
    let mut channel =
        BootVsock::new(BootProtocol::BuilderProbe, b"nix-version", &[0; 48]).map_err(failure)?;
    run_builder_exchange(boot, &mut channel, |_| Ok(()))
}

/// Run the one-time bootstrap seed until its guest powers off.
///
/// The seed is a stock distro kernel with a throwaway root that builds our own
/// kernel once; it has no vsock channel, so its console is returned and its
/// results are read back from the scratch disk by the caller. The caller sizes
/// the guest's RAM to the build. Callers verify
/// the kernel, payload and base first. This grants no workload authority.
///
/// # Errors
/// Refuses an unavailable host, invalid boot layout, a guest that does not power
/// off, or unconfirmed VM destruction.
pub fn builder_seed_run(boot: BuilderBoot<'_>, ram_bytes: usize) -> Result<Vec<u8>, ProbeError> {
    let mut channel =
        BootVsock::new(BootProtocol::BuilderProbe, b"seed", &[0; 48]).map_err(failure)?;
    readiness().map_err(|reason| ProbeError::new(reason.code()))?;
    let BuilderBoot {
        kernel: image,
        payload: initrd,
        base: disk,
        scratch,
    } = boot;
    let layout = Layout::plan(image, initrd.len(), ram_bytes).map_err(failure)?;
    let seed = host_entropy()?;
    let dtb = boot_tree(
        layout.initrd,
        initrd.len(),
        Some(&seed),
        ram_bytes,
        1 + usize::from(scratch.is_some()),
        true,
        &[],
    )
    .map_err(|_| failure("could not build seed device tree"))?;
    let mut block = BuilderBlock::new(disk).map_err(failure)?;
    let mut scratch = scratch.map(BuilderBlock::scratch);
    let mut cpu = create_cpu(image, initrd, &dtb, layout, true, ram_bytes)?;
    let mut console = Vec::new();
    let result = check_block_interrupts(&cpu, 1 + usize::from(scratch.is_some()))
        .and_then(|()| initialize_cpu(&mut cpu, layout))
        .and_then(|()| {
            run_linux_until(
                &mut cpu,
                Some(&mut channel),
                &mut builder_slots(&mut block, scratch.as_mut()),
                Some(&mut console),
                Goal::Seed,
            )
            .map(|_| ())
        });
    cpu.destroy()?;
    result.map(|()| console)
}

/// Exchange one bounded ABI 2 build job with a separately verified builder VM.
///
/// The caller supplies exact pinned boot inputs and verifies the received
/// result before the guest is acknowledged. Only confirmed guest power-off
/// and VM destruction return the verified result to the caller.
///
/// # Errors
/// Refuses bad boot inputs, an invalid exchange, a verifier refusal, or
/// unconfirmed teardown. This mechanism grants no workload authority.
pub fn builder_job_exchange<T>(
    boot: BuilderBoot<'_>,
    request: &[u8],
    request_digest: &[u8; 48],
    result_limit: usize,
    verify: impl FnOnce(&[u8]) -> Result<T, ProbeError>,
) -> Result<T, ProbeError> {
    let mut channel =
        BootVsock::builder_job(request, request_digest, result_limit).map_err(failure)?;
    run_builder_exchange(boot, &mut channel, |channel| {
        verify(
            channel
                .builder_result()
                .ok_or_else(|| failure("builder closed without a complete result"))?,
        )
    })
}

fn run_builder_exchange<T>(
    boot: BuilderBoot<'_>,
    channel: &mut BootVsock<'_>,
    verify: impl FnOnce(&BootVsock<'_>) -> Result<T, ProbeError>,
) -> Result<T, ProbeError> {
    readiness().map_err(|reason| ProbeError::new(reason.code()))?;
    let BuilderBoot {
        kernel: image,
        payload: initrd,
        base: disk,
        scratch,
    } = boot;
    let layout = Layout::plan(image, initrd.len(), BUILDER_RAM_BYTES).map_err(failure)?;
    let seed = host_entropy()?;
    let dtb = boot_tree(
        layout.initrd,
        initrd.len(),
        Some(&seed),
        BUILDER_RAM_BYTES,
        1 + usize::from(scratch.is_some()),
        true,
        &[],
    )
    .map_err(|_| failure("could not build builder probe device tree"))?;
    let mut block = BuilderBlock::new(disk).map_err(failure)?;
    let mut scratch = scratch.map(BuilderBlock::scratch);
    let mut cpu = create_cpu(image, initrd, &dtb, layout, true, BUILDER_RAM_BYTES)?;
    let mut console = Vec::new();
    let result = check_block_interrupts(&cpu, 1 + usize::from(scratch.is_some()))
        .and_then(|()| initialize_cpu(&mut cpu, layout))
        .and_then(|()| {
            // `Goal::Ready` and `Goal::Shutdown` end only as ready and powered off.
            run_linux_until(
                &mut cpu,
                Some(channel),
                &mut builder_slots(&mut block, scratch.as_mut()),
                Some(&mut console),
                Goal::Ready,
            )?;
            let verified = verify(channel)?;
            let old_irq = channel.interrupt();
            channel.begin_shutdown(cpu.ram()?, CODE).map_err(failure)?;
            if old_irq != channel.interrupt() {
                cpu.set_spi(INTID, channel.interrupt())?;
            }
            run_linux_until(
                &mut cpu,
                Some(channel),
                &mut builder_slots(&mut block, scratch.as_mut()),
                Some(&mut console),
                Goal::Shutdown,
            )
            .map(|_| verified)
        });
    cpu.destroy()?;
    // A worker's stderr is discarded, so the console travels with the error.
    result.map_err(|error| with_console(error, &console))
}

/// Console bytes a failure report keeps, so that it fits one worker field.
const BUILDER_REPORT_BYTES: usize = 3 * 1024;

/// The failure, then the end of the guest console, where a compiler says why.
/// The guest is not trusted: control characters other than newlines are escaped.
fn with_console(error: ProbeError, console: &[u8]) -> ProbeError {
    let text = String::from_utf8_lossy(console);
    let mut tail = Vec::new();
    let mut size = 0;
    for character in text.trim_end().chars().rev() {
        let shown = match character {
            '\r' => continue,
            '\n' | '\t' => character.to_string(),
            other if other.is_control() => other.escape_default().to_string(),
            other => other.to_string(),
        };
        size += shown.len();
        if size > BUILDER_REPORT_BYTES {
            break;
        }
        tail.push(shown);
    }
    if tail.is_empty() {
        return error;
    }
    tail.reverse();
    ProbeError::reported(format!("{error}\nbuilder console:\n{}", tail.concat()))
}

fn create_cpu(
    image: &[u8],
    initrd: &[u8],
    dtb: &[u8],
    layout: Layout,
    vsock: bool,
    ram_bytes: usize,
) -> Result<Vcpu, ProbeError> {
    let mut ram = Ram::allocate(ram_bytes)?;
    ram.load(layout.kernel, image)?;
    ram.load(layout.initrd, initrd)?;
    ram.load(layout.dtb, dtb)?;
    let cpu = Vcpu::create(Machine::create(ram, true)?)?;
    if vsock {
        cpu.check_spi(INTID)?;
    }
    Ok(cpu)
}

fn initialize_cpu(cpu: &mut Vcpu, layout: Layout) -> Result<(), ProbeError> {
    cpu.set_sys(MPIDR_EL1, 0x8000_0000)?;
    cpu.set_sys(SCTLR_EL1, SCTLR_EL1_RES1)?;
    for (register, value) in [
        (PC, CODE + layout.kernel as u64),
        (CPSR, EL1H_MASKED),
        (X0, CODE + layout.dtb as u64),
        (1, 0),
        (2, 0),
        (3, 0),
    ] {
        cpu.set_reg(register, value)?;
    }
    Ok(())
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Goal {
    Ready,
    Shutdown,
    MailboxSlice,
    /// Stop when the guest announces its first packet, with the store that
    /// announces it not yet done, so the host has seen no connection.
    Waiting,
    /// The bootstrap seed runs a build of any length and ends by powering off.
    Seed,
}

enum RunExit {
    Ready,
    Waiting,
    PoweredOff,
    SliceEnded,
}

fn run_linux(
    cpu: &mut Vcpu,
    device: Option<&mut BootVsock<'_>>,
    blocks: &mut [&mut BuilderBlock<'_>],
    goal: Goal,
) -> Result<(), ProbeError> {
    run_linux_until(cpu, device, blocks, None, goal).map(|_| ())
}

/// The devices in slot order, as the run loop takes them.
fn slots<'b, 'a>(blocks: &'b mut [BuilderBlock<'a>]) -> Vec<&'b mut BuilderBlock<'a>> {
    blocks.iter_mut().collect()
}

fn builder_slots<'b, 'a>(
    base: &'b mut BuilderBlock<'a>,
    scratch: Option<&'b mut BuilderBlock<'a>>,
) -> Vec<&'b mut BuilderBlock<'a>> {
    std::iter::once(base).chain(scratch).collect()
}

fn check_block_interrupts(cpu: &Vcpu, count: usize) -> Result<(), ProbeError> {
    (0..count as u32).try_for_each(|slot| cpu.check_spi(BLOCK_IRQ + slot))
}

fn run_linux_until(
    cpu: &mut Vcpu,
    mut device: Option<&mut BootVsock<'_>>,
    blocks: &mut [&mut BuilderBlock<'_>],
    mut console: Option<&mut Vec<u8>>,
    goal: Goal,
) -> Result<RunExit, ProbeError> {
    let mailbox = goal == Goal::MailboxSlice;
    let timeout = if mailbox {
        MAILBOX_QUANTUM
    } else if goal == Goal::Seed {
        Duration::MAX
    } else if !blocks.is_empty() && matches!(goal, Goal::Ready | Goal::Waiting) {
        Duration::from_secs(90)
    } else {
        Duration::from_secs(8)
    };
    let start = Instant::now();
    cpu.with_deadline(timeout, |cpu| {
        if mailbox {
            let dev = device
                .as_deref_mut()
                .ok_or_else(|| failure("unconfigured mailbox device"))?;
            let old_irq = dev.interrupt();
            dev.pump(cpu.ram()?, CODE).map_err(failure)?;
            if dev.interrupt() != old_irq {
                cpu.set_spi(INTID, dev.interrupt())?;
            }
            if dev.mailbox_has_input() {
                return Ok(RunExit::SliceEnded);
            }
        }
        let exits = if mailbox {
            MAILBOX_EXIT_BUDGET
        } else if !blocks.is_empty() {
            1_048_576
        } else {
            65536
        };
        for _ in 0..exits {
            if mailbox && start.elapsed() >= timeout {
                return Ok(RunExit::SliceEnded);
            }
            let exit = cpu.run()?;
            match (exit.reason, exit.syndrome >> 26) {
                // Linux unlocks OSDLR_EL1 and OSLAR_EL1 with XZR during boot.
                // This diagnostic configuration exposes neither debug lock.
                (1, 0x18) if matches!(exit.syndrome, 0x6228_07e6 | 0x6228_07e0) => {
                    let next = cpu
                        .reg(PC)?
                        .checked_add(4)
                        .ok_or_else(|| failure("guest PC overflow"))?;
                    cpu.set_reg(PC, next)?;
                }
                (1, 0x16) => {
                    let value = match cpu.reg(X0)? {
                        PSCI_SYSTEM_OFF if goal != Goal::Ready => return Ok(RunExit::PoweredOff),
                        PSCI_SYSTEM_OFF => {
                            return Err(failure("guest stopped before application readiness"));
                        }
                        0x8400_0009 => {
                            return Err(failure("diagnostic Linux requested failure reboot"));
                        }
                        PSCI_VERSION => 0x1_0000,
                        PSCI_FEATURES
                            if matches!(
                                cpu.reg(1)?,
                                PSCI_VERSION | PSCI_FEATURES | PSCI_SYSTEM_OFF
                            ) =>
                        {
                            0
                        }
                        _ => u64::MAX,
                    };
                    cpu.set_reg(X0, value)?;
                }
                (1, 0x24 | 0x25)
                    if console.is_some()
                        && (BUILDER_UART..BUILDER_UART + 0x1000)
                            .contains(&exit.physical_address) =>
                {
                    let esr = exit.syndrome;
                    if esr & (1 << 24) == 0 {
                        return Err(failure("unsupported builder console access"));
                    }
                    let register = ((esr >> 16) & 31) as u32;
                    let offset = exit.physical_address - BUILDER_UART;
                    if esr & (1 << 6) != 0 {
                        if offset == 0
                            && let Some(bytes) = console.as_deref_mut()
                            // A probe keeps the start of its console; a seed
                            // build keeps the end, where it says what failed.
                            && (goal == Goal::Seed || bytes.len() < BUILDER_CONSOLE_LIMIT)
                        {
                            if bytes.len() >= BUILDER_CONSOLE_LIMIT {
                                bytes.drain(..BUILDER_CONSOLE_LIMIT / 2);
                            }
                            bytes.push(if register == 31 {
                                0
                            } else {
                                cpu.reg(register)? as u8
                            });
                        }
                    } else if register != 31 {
                        // PL011 flag register: empty receive and transmit FIFOs.
                        cpu.set_reg(register, if offset == 0x18 { 0x90 } else { 0 })?;
                    }
                    cpu.set_reg(
                        PC,
                        cpu.reg(PC)?
                            .checked_add(4)
                            .ok_or_else(|| failure("guest PC overflow"))?,
                    )?;
                }
                (1, 0x24 | 0x25)
                    if (MMIO_BASE..MMIO_BASE + MMIO_LEN).contains(&exit.physical_address)
                        || (BLOCK_MMIO..BLOCK_MMIO + BLOCK_SLOTS * BLOCK_STRIDE)
                            .contains(&exit.physical_address) =>
                {
                    let esr = exit.syndrome;
                    if esr & (1 << 24) == 0
                        || (esr >> 22) & 3 != 2
                        || exit.physical_address & 3 != 0
                    {
                        return Err(failure("unsupported access width for virtio-MMIO"));
                    }
                    let register = ((esr >> 16) & 31) as u32;
                    let (mmio, intid, slot) = if exit.physical_address >= BLOCK_MMIO {
                        let slot = (exit.physical_address - BLOCK_MMIO) / BLOCK_STRIDE;
                        (
                            BLOCK_MMIO + slot * BLOCK_STRIDE,
                            BLOCK_IRQ + slot as u32,
                            Some(slot as usize),
                        )
                    } else {
                        (MMIO_BASE, INTID, None)
                    };
                    let offset = exit.physical_address - mmio;
                    let write = esr & (1 << 6) != 0;
                    let value = if write && register != 31 {
                        cpu.reg(register)? as u32
                    } else {
                        0
                    };
                    if goal == Goal::Waiting
                        && slot.is_none()
                        && write
                        && offset == 0x050
                        && value == 1
                    {
                        return Ok(RunExit::Waiting);
                    }
                    let (read, old_irq, irq) = if let Some(slot) = slot {
                        let block = blocks
                            .get_mut(slot)
                            .ok_or_else(|| failure("no builder block device attached"))?;
                        let old_irq = block.interrupt();
                        if write {
                            block
                                .write(offset, value, cpu.ram()?, CODE)
                                .map_err(failure)?;
                        }
                        (block.read(offset), old_irq, block.interrupt())
                    } else {
                        let dev = device
                            .as_deref_mut()
                            .ok_or_else(|| failure("unconfigured virtio-MMIO device"))?;
                        let old_irq = dev.interrupt();
                        if write {
                            dev.write(offset, value, cpu.ram()?, CODE)
                                .map_err(failure)?;
                        }
                        (dev.read(offset), old_irq, dev.interrupt())
                    };
                    if !write && register != 31 {
                        cpu.set_reg(register, u64::from(read))?;
                    }
                    if irq != old_irq {
                        cpu.set_spi(intid, irq)?;
                    }
                    let next = cpu
                        .reg(PC)?
                        .checked_add(4)
                        .ok_or_else(|| failure("guest PC overflow"))?;
                    cpu.set_reg(PC, next)?;
                    if goal == Goal::Ready && device.as_deref().is_some_and(BootVsock::ready) {
                        // Stay paused at the MMIO boundary until the host commits readiness.
                        return Ok(RunExit::Ready);
                    }
                    if mailbox && device.as_deref().is_some_and(BootVsock::mailbox_has_input) {
                        // Return newly available messages instead of holding them until the watchdog.
                        return Ok(RunExit::SliceEnded);
                    }
                }
                (0, _) if mailbox => return Ok(RunExit::SliceEnded),
                (0, _) => return Err(failure("diagnostic Linux power-off deadline exceeded")),
                (2, _) => return Err(failure("unexpected virtual timer exit from native GIC")),
                _ => {
                    eprintln!(
                        "diagnostic HVF exit: reason={} syndrome={:#x} ipa={:#x} pc={:#x}",
                        exit.reason,
                        exit.syndrome,
                        exit.physical_address,
                        cpu.reg(PC)?
                    );
                    return Err(failure("unexpected native Linux probe exit"));
                }
            }
        }
        if mailbox {
            Ok(RunExit::SliceEnded)
        } else {
            Err(failure("diagnostic Linux exit limit exceeded"))
        }
    })
}

fn boot_tree(
    initrd_offset: usize,
    initramfs_len: usize,
    seed: Option<&[u8; 32]>,
    ram_bytes: usize,
    block_count: usize,
    builder_console: bool,
    software: &[&str],
) -> FdtWriterResult<Vec<u8>> {
    let mut writer = FdtWriter::new()?;
    let root = writer.begin_node("")?;
    writer.property_string("compatible", "tinymachines,hvf-arm64")?;
    writer.property_u32("#address-cells", 2)?;
    writer.property_u32("#size-cells", 2)?;
    writer.property_u32("interrupt-parent", 1)?;
    let node = writer.begin_node("chosen")?;
    let mut bootargs = String::from(if builder_console {
        "quiet panic=0 rdinit=/init console=ttyAMA0 random.trust_bootloader=on"
    } else if seed.is_some() {
        "quiet panic=0 rdinit=/init random.trust_bootloader=on"
    } else {
        "quiet panic=0 rdinit=/init"
    });
    // Linux hands a `NAME=value` it does not know to init's environment.
    if !software.is_empty() {
        bootargs.push_str(" TM_SOFTWARE=");
        bootargs.push_str(&software.join(","));
    }
    writer.property_string("bootargs", &bootargs)?;
    if let Some(seed) = seed {
        writer.property("rng-seed", seed)?;
    }
    let initrd = CODE + initrd_offset as u64;
    writer.property_u64("linux,initrd-start", initrd)?;
    writer.property_u64("linux,initrd-end", initrd + initramfs_len as u64)?;
    writer.end_node(node)?;
    let node = writer.begin_node("memory@40000000")?;
    writer.property_string("device_type", "memory")?;
    writer.property_array_u64("reg", &[CODE, ram_bytes as u64])?;
    writer.end_node(node)?;
    let cpus = writer.begin_node("cpus")?;
    writer.property_u32("#address-cells", 1)?;
    writer.property_u32("#size-cells", 0)?;
    let cpu = writer.begin_node("cpu@0")?;
    writer.property_string("device_type", "cpu")?;
    writer.property_string("compatible", "arm,arm-v8")?;
    writer.property_u32("reg", 0)?;
    writer.property_string("enable-method", "psci")?;
    writer.end_node(cpu)?;
    writer.end_node(cpus)?;
    let node = writer.begin_node("psci")?;
    writer.property_string_list(
        "compatible",
        vec!["arm,psci-1.0".into(), "arm,psci-0.2".into()],
    )?;
    writer.property_string("method", "hvc")?;
    writer.end_node(node)?;
    let node = writer.begin_node("interrupt-controller@8000000")?;
    writer.property_string("compatible", "arm,gic-v3")?;
    writer.property_u32("#interrupt-cells", 3)?;
    writer.property_u32("#address-cells", 0)?;
    writer.property_null("interrupt-controller")?;
    writer.property_phandle(1)?;
    writer.property_array_u64("reg", &[0x0800_0000, 0x10000, 0x080a_0000, 0x20000])?;
    writer.end_node(node)?;
    let node = writer.begin_node("timer")?;
    writer.property_string("compatible", "arm,armv8-timer")?;
    writer.property_array_u32("interrupts", &[1, 13, 8, 1, 14, 8, 1, 11, 8, 1, 10, 8])?;
    writer.end_node(node)?;
    if builder_console {
        let node = writer.begin_node("builder-clock")?;
        writer.property_string("compatible", "fixed-clock")?;
        writer.property_u32("#clock-cells", 0)?;
        writer.property_u32("clock-frequency", 24_000_000)?;
        writer.property_phandle(2)?;
        writer.end_node(node)?;
        let node = writer.begin_node("serial@9000000")?;
        writer.property_string_list(
            "compatible",
            vec!["arm,pl011".into(), "arm,primecell".into()],
        )?;
        writer.property_array_u64("reg", &[BUILDER_UART, 0x1000])?;
        writer.property_u32("arm,primecell-periphid", 0x0004_1011)?;
        writer.property_array_u32("clocks", &[2, 2])?;
        writer.property_string_list("clock-names", vec!["uartclk".into(), "apb_pclk".into()])?;
        writer.property_array_u32("interrupts", &[0, 1, 4])?;
        writer.end_node(node)?;
    }
    let blocks = (0..block_count as u32).map(|slot| {
        (
            BLOCK_MMIO + u64::from(slot) * BLOCK_STRIDE,
            BLOCK_IRQ + slot,
        )
    });
    for (address, interrupt) in std::iter::once((MMIO_BASE, INTID)).chain(blocks) {
        let node = writer.begin_node(&format!("virtio_mmio@{address:x}"))?;
        writer.property_string("compatible", "virtio,mmio")?;
        writer.property_array_u64("reg", &[address, MMIO_LEN])?;
        writer.property_array_u32("interrupts", &[0, interrupt - 32, 4])?;
        writer.property_null("dma-coherent")?;
        writer.end_node(node)?;
    }
    writer.end_node(root)?;
    writer.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builder_failure_keeps_the_console_tail_printable() {
        let plain = with_console(failure("stopped"), b"");
        assert_eq!(plain.to_string(), "stopped");
        let mut console = vec![b'x'; 8192];
        console.extend_from_slice(b"\r\n\x1b[31minit.c:1: error: nope\r\n");
        let report = with_console(failure("stopped"), &console).to_string();
        assert!(report.starts_with("stopped\nbuilder console:\nxxx"));
        assert!(report.ends_with("\n\\u{1b}[31minit.c:1: error: nope"));
        assert!(!report.contains(['\x1b', '\r']));
        assert!(report.len() < BUILDER_REPORT_BYTES + 64);
    }

    #[test]
    fn probe_refuses_missing_initramfs_before_hvf() {
        let mut image = [0; 64];
        image[56..60].copy_from_slice(b"ARM\x64");
        image[16..24].copy_from_slice(&64u64.to_le_bytes());
        let err = linux_probe(&image, &[], &[]).expect_err("refuse missing boot artifacts");
        assert_eq!(
            err.operation,
            "diagnostic initramfs or device tree does not fit"
        );
    }

    fn image(size: u64) -> Vec<u8> {
        let mut image = vec![0; 64];
        image[56..60].copy_from_slice(b"ARM\x64");
        image[16..24].copy_from_slice(&size.to_le_bytes());
        image
    }

    struct AnyBytes;

    impl crate::ImageHash for AnyBytes {
        fn hash(_: &[u8]) -> [u8; 48] {
            [0; 48]
        }
    }

    #[expect(clippy::disallowed_methods, reason = "this image is never booted")]
    fn boot_image(bytes: Vec<u8>) -> crate::BootImage {
        crate::BootImage::check::<AnyBytes>(bytes, &[0; 48]).expect("stand-in hash")
    }

    #[test]
    fn every_guest_gets_its_own_random_seed() {
        let (kernel, initramfs) = (boot_image(image(64)), boot_image(vec![1]));
        let tree = || {
            let inputs = BootInputs {
                // Unlike a cold guest's, this preflight needs no entitlement.
                protocol: BootProtocol::Mailbox,
                kernel: &kernel,
                initramfs: &initramfs,
                application: b"app",
                application_digest: &[0; 48],
                software_disks: Default::default(),
                memory_mib: 128,
            };
            match Hvf.preflight(inputs).expect("prepared guest").origin {
                Origin::Boot { dtb, .. } => dtb,
                Origin::Saved(_) => panic!("a preflight boots"),
            }
        };
        let tree = [tree(), tree()];
        for dtb in &tree {
            for needed in [&b"rng-seed"[..], b"random.trust_bootloader=on"] {
                assert!(dtb.windows(needed.len()).any(|bytes| bytes == needed));
            }
        }
        assert_ne!(
            tree[0], tree[1],
            "nothing but the seed differs between them"
        );
    }

    #[test]
    fn what_fits_the_minimum_layout_keeps_it_and_larger_inputs_move_the_parts_above() {
        let small = Layout::plan(&image(6 * MIB as u64), MIB, BUILDER_RAM_BYTES).expect("small");
        assert_eq!(
            (small.initrd, small.dtb),
            (INITRD_OFFSET, DTB_OFFSET),
            "unchanged for anything that fits today"
        );
        // A 38 MB kernel and a 40 MiB initramfs.
        let large = Layout::plan(&image(38_207_488), 40 * MIB, BUILDER_RAM_BYTES).expect("large");
        assert_eq!(large.initrd, 38 * MIB);
        assert_eq!(large.dtb, 78 * MIB);
        assert!(large.initrd.is_multiple_of(2 * MIB) && large.dtb.is_multiple_of(2 * MIB));
        // Nothing may run past RAM, and an empty initramfs is no boot.
        assert!(Layout::plan(&image(38_207_488), 500 * MIB, BUILDER_RAM_BYTES).is_err());
        assert!(Layout::plan(&image(6 * MIB as u64), 0, BUILDER_RAM_BYTES).is_err());
        assert!(Layout::plan(&image(u64::MAX / 2), MIB, BUILDER_RAM_BYTES).is_err());
        assert!(Layout::plan(&[0; 64], MIB, BUILDER_RAM_BYTES).is_err());
    }
}
