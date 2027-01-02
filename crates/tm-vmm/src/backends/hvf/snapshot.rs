//! Save a guest, waiting for its app or running it, and carry on from such a copy.
//!
//! The file holds the guest's RAM, then the processor and device words, then
//! the interrupt controller's own state.

use std::fs::File;
use std::os::unix::fs::FileExt;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::backends::shared::devices::boot_vsock::{BootVsock, SAVED_WORDS, STREAM_WORD};
use crate::backends::shared::devices::builder_block::{self, BuilderBlock};
use crate::{BootProtocol, DISK_HASH_BYTES, DiskHash, ProbeError, SoftwareDisks};

use super::linux_probe::{HvfVm, Origin, PreparedHvf, devices, ram_bytes};
use super::probe::{CODE, Machine, Ram, Vcpu, failure, host_entropy, host_ticks};

const ID_AA64PFR1_EL1: u16 = 0xc021;
/// X0 to X30, PC, FPCR, FPSR and CPSR.
const REGS: u32 = 35;
const VECTORS: u32 = 32;
/// Everything the guest can change that is not an ID register. Hardware
/// breakpoints are left out: the guest exposes no debugger.
const SYS: [u16; 38] = [
    0x8010, // MDCCINT_EL1
    0x8012, // MDSCR_EL1
    0xc005, // MPIDR_EL1
    0xc080, // SCTLR_EL1
    0xc082, // CPACR_EL1
    0xc100, // TTBR0_EL1
    0xc101, // TTBR1_EL1
    0xc102, // TCR_EL1
    0xc108, 0xc109, 0xc10a, 0xc10b, // pointer keys A and B, instructions
    0xc110, 0xc111, 0xc112, 0xc113, // pointer keys A and B, data
    0xc118, 0xc119, // generic pointer key
    0xc200, // SPSR_EL1
    0xc201, // ELR_EL1
    0xc208, // SP_EL0
    0xc288, // AFSR0_EL1
    0xc289, // AFSR1_EL1
    0xc290, // ESR_EL1
    0xc300, // FAR_EL1
    0xc3a0, // PAR_EL1
    0xc510, // MAIR_EL1
    0xc518, // AMAIR_EL1
    0xc600, // VBAR_EL1
    0xc681, // CONTEXTIDR_EL1
    0xc684, // TPIDR_EL1
    0xc708, // CNTKCTL_EL1
    0xd000, // CSSELR_EL1
    0xde82, // TPIDR_EL0
    0xde83, // TPIDRRO_EL0
    0xdf1a, // CNTV_CVAL_EL0
    0xdf19, // CNTV_CTL_EL0
    0xe208, // SP_EL1
];
/// Matrix (SME) controls, on CPUs that have them. Their contents are not saved:
/// a guest is saved with its programs stopped, so the kernel holds theirs.
const SME: [u16; 3] = [
    0xc094, // SMPRI_EL1
    0xc096, // SMCR_EL1
    0xde85, // TPIDR2_EL0
];
/// System register access comes first; the running priority is read-only.
const ICC: [u16; 9] = [
    0xc665, // SRE_EL1
    0xc664, // CTLR_EL1
    0xc230, // PMR_EL1
    0xc643, // BPR0_EL1
    0xc663, // BPR1_EL1
    0xc644, // AP0R0_EL1
    0xc648, // AP1R0_EL1
    0xc666, // IGRPEN0_EL1
    0xc667, // IGRPEN1_EL1
];
/// Without the software disks, which add `builder_block::SAVED_WORDS` each.
const WORDS: usize = CPU_WORDS + 1 + SAVED_WORDS;
const CPU_WORDS: usize = REGS as usize + 2 * VECTORS as usize + SYS.len() + ICC.len() + SME.len();
/// Zeroes are not written: most of a fresh guest's RAM was never touched.
const WRITE_BYTES: usize = 64 * 1024;
/// The page size of every Apple Silicon Mac.
const PAGE_BYTES: usize = 16 * 1024;

/// A saved guest whose bytes matched their digest, in a VM that has not run.
pub struct CheckedSnapshot {
    cpu: Vcpu,
    /// The timer and device words. The processor has the others.
    words: Vec<u64>,
}

impl CheckedSnapshot {
    /// Map a saved guest copy-on-write, compare it with its digest, and create
    /// its VM. `disks` and `memory_mib` say how many software disks and how much
    /// memory the guest was saved with.
    ///
    /// The slow work is here, so that a warm launch does not wait for it: macOS
    /// takes 2 to 7 ms to read the interrupt controller's state.
    ///
    /// # Errors
    /// Refuses a snapshot that is short, changed, or of another kind of machine.
    pub fn open(
        snapshot: &crate::Snapshot<'_>,
        disks: usize,
        memory_mib: u32,
    ) -> Result<Self, ProbeError> {
        let unreadable = |_| failure("could not read the snapshot");
        let ram_bytes = ram_bytes(memory_mib);
        let words_len = 8 * (WORDS + disks * builder_block::SAVED_WORDS);
        let len = snapshot.file.metadata().map_err(unreadable)?.len();
        let state_len = usize::try_from(len)
            .ok()
            .and_then(|len| len.checked_sub(ram_bytes))
            .filter(|len| *len > words_len)
            .ok_or_else(|| failure("snapshot is too short"))?;
        let mut state = vec![0; state_len];
        snapshot
            .file
            .read_exact_at(&mut state, ram_bytes as u64)
            .map_err(unreadable)?;
        let ram = Ram::copy_on_write(snapshot.file, ram_bytes)?;
        if digest(snapshot.hash, ram.bytes(), &state) != *snapshot.digest {
            return Err(failure("snapshot does not match its digest"));
        }
        let gic = state.split_off(words_len);
        let words = state.as_chunks().0.iter();
        let mut words: Vec<_> = words.map(|word| u64::from_le_bytes(*word)).collect();
        let devices = words.split_off(CPU_WORDS);
        let mut cpu = Vcpu::create(Machine::create(ram, true)?)?;
        copy_used_pages(cpu.ram()?);
        restore_cpu(&mut cpu, &words, &gic)?;
        Ok(Self {
            cpu,
            words: devices,
        })
    }

    /// Give the saved guest its app. Nothing runs until the backend starts it.
    ///
    /// # Errors
    /// Refuses an app or disks that the devices cannot serve.
    pub fn prepare<'a>(
        self,
        protocol: BootProtocol,
        application: &'a [u8],
        application_digest: &[u8; 48],
        software_disks: SoftwareDisks<'a>,
    ) -> Result<PreparedHvf<'a>, ProbeError> {
        let (device, blocks) = devices(protocol, application, application_digest, software_disks)?;
        self.check_disks(blocks.len())?;
        if self.is_running() {
            return Err(failure("snapshot is of a running guest"));
        }
        Ok(PreparedHvf {
            device,
            blocks,
            origin: Origin::Saved(self),
        })
    }

    pub(super) fn check_disks(&self, count: usize) -> Result<(), ProbeError> {
        if self.words.len() != WORDS - CPU_WORDS + count * builder_block::SAVED_WORDS {
            return Err(failure("snapshot has other software disks"));
        }
        Ok(())
    }

    /// Whether the guest had its app and an open stream when it was saved. The
    /// device's words follow the timer's.
    pub(super) fn is_running(&self) -> bool {
        self.words[1 + STREAM_WORD] != 0
    }

    /// Restore the timer and devices. A waiting guest gets new random state.
    pub(super) fn resume(
        mut self,
        device: &mut BootVsock<'_>,
        blocks: &mut [BuilderBlock<'_>],
    ) -> Result<Vcpu, ProbeError> {
        restore_devices(&mut self.cpu, device, blocks, &self.words)?;
        Ok(self.cpu)
    }
}

/// Write a guest to `file`, which is empty, and return its digest.
pub(super) fn write(
    vm: &mut HvfVm<'_>,
    file: &File,
    hash: DiskHash,
) -> Result<[u8; DISK_HASH_BYTES], ProbeError> {
    let mut state: Vec<u8> = save(&vm.cpu, &vm.device, &vm.blocks)?
        .iter()
        .flat_map(|word| word.to_le_bytes())
        .collect();
    state.extend(vm.cpu.gic_state()?);
    let ram = vm.cpu.ram()?;
    let unwritten = |_| failure("could not write the snapshot");
    for (index, bytes) in ram.chunks(WRITE_BYTES).enumerate() {
        if *bytes != [0; WRITE_BYTES][..bytes.len()] {
            file.write_all_at(bytes, (index * WRITE_BYTES) as u64)
                .map_err(unwritten)?;
        }
    }
    file.write_all_at(&state, ram.len() as u64)
        .map_err(unwritten)?;
    Ok(digest(hash, ram, &state))
}

fn digest(hash: DiskHash, ram: &[u8], state: &[u8]) -> [u8; DISK_HASH_BYTES] {
    hash(&[&hash(ram)[..], state].concat())
}

fn save(
    cpu: &Vcpu,
    device: &BootVsock<'_>,
    blocks: &[BuilderBlock<'_>],
) -> Result<Vec<u64>, ProbeError> {
    let mut words = Vec::with_capacity(WORDS);
    for register in 0..REGS {
        words.push(cpu.reg(register)?);
    }
    for register in 0..VECTORS {
        let value = cpu.simd(register)?;
        words.extend([value as u64, (value >> 64) as u64]);
    }
    for register in SYS {
        words.push(cpu.sys(register)?);
    }
    for register in ICC {
        words.push(cpu.icc(register)?);
    }
    for register in SME {
        words.push(if has_sme(cpu)? { cpu.sys(register)? } else { 0 });
    }
    // The guest's own clock, so that no time passes for it while it is saved.
    words.push(host_ticks().wrapping_sub(cpu.vtimer_offset()?));
    words.extend(device.save().map_err(failure)?);
    words.extend(blocks.iter().flat_map(BuilderBlock::save));
    Ok(words)
}

/// Write one byte of each page that holds data, unchanged. The mapping then has
/// its own copy, which the guest would otherwise wait for at its first write.
fn copy_used_pages(ram: &mut [u8]) {
    for page in ram.chunks_mut(PAGE_BYTES) {
        if *page != [0; PAGE_BYTES][..page.len()] {
            page[0] = std::hint::black_box(page[0]);
        }
    }
}

fn restore_cpu(cpu: &mut Vcpu, words: &[u64], gic: &[u8]) -> Result<(), ProbeError> {
    let mut words = words.iter().copied();
    let mut next = || words.next().ok_or_else(|| failure("snapshot is too short"));
    for register in 0..REGS {
        cpu.set_reg(register, next()?)?;
    }
    for register in 0..VECTORS {
        let value = u128::from(next()?) | u128::from(next()?) << 64;
        cpu.set_simd(register, value)?;
    }
    for register in SYS {
        cpu.set_sys(register, next()?)?;
    }
    // The controller's state names CPUs by MPIDR_EL1, so it follows the registers.
    cpu.set_gic_state(gic)?;
    for register in ICC {
        cpu.set_icc(register, next()?)?;
    }
    for register in SME {
        let value = next()?;
        if has_sme(cpu)? {
            cpu.set_sys(register, value)?;
        }
    }
    Ok(())
}

fn restore_devices(
    cpu: &mut Vcpu,
    device: &mut BootVsock<'_>,
    blocks: &mut [BuilderBlock<'_>],
    words: &[u64],
) -> Result<(), ProbeError> {
    let mut words = words.iter().copied();
    let mut next = || words.next().ok_or_else(|| failure("snapshot is too short"));
    cpu.set_vtimer_offset(host_ticks().wrapping_sub(next()?))?;
    let mut saved = [0; SAVED_WORDS];
    for word in &mut saved {
        *word = next()?;
    }
    for block in blocks {
        let mut saved = [0; builder_block::SAVED_WORDS];
        for word in &mut saved {
            *word = next()?;
        }
        block.restore(&saved, cpu.ram()?, CODE).map_err(failure)?;
    }
    device
        .restore(&saved, cpu.ram()?, CODE, &host_entropy()?, unix_nanos()?)
        .map_err(failure)
}

pub(super) fn unix_nanos() -> Result<u64, ProbeError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|time| u64::try_from(time.as_nanos()).ok())
        .ok_or_else(|| failure("host clock is out of range"))
}

fn has_sme(cpu: &Vcpu) -> Result<bool, ProbeError> {
    Ok((cpu.sys(ID_AA64PFR1_EL1)? >> 24) & 0xf != 0)
}
