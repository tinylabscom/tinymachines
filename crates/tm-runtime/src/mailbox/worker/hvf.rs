//! The worker on Apple Silicon: an entitled process that confines itself, then
//! boots, saves or restores one guest, or runs one builder job.

#[cfg(test)]
#[path = "../../../tests/support/mailbox_worker_wire.rs"]
mod tests;

use std::ffi::CString;
use std::path::Path;

pub(super) use tm_vmm::backends::NativeChild;
use tm_vmm::backends::{
    BuilderBoot, BuilderScratch, CheckedSnapshot, Disk, Hvf, builder_job_exchange,
};
use tm_vmm::{BootImage, DISK_HASH_BYTES, ProbeError, Snapshot, VmBackend};

use super::*;

/// A pack name is at most this long; the VMM checks its characters.
const MAX_NAME_BYTES: usize = 64;
// A third kind of session, after cold and mailbox guests.
const BUILD: u8 = 2;
const BUILD_RESULT: u8 = 2;
/// Save a guest that is waiting for its app.
const SNAPSHOT: u8 = 3;
/// What a worker may inherit, by slot.
const DISK: usize = 0;
const SAVED: usize = 1;

/// Every software disk lies in the one machine file.
fn software_file<'a>(inputs: &BootInputs<'a>) -> Option<Disk<'a>> {
    inputs.software_disks[0].map(|disk| Disk::Software(disk.file))
}

fn write_guest(wire: &mut impl Write, inputs: &BootInputs<'_>) -> io::Result<()> {
    let protocol = protocol_byte(inputs.protocol)?;
    let disks = inputs.software_disks.iter().flatten().count();
    wire.write_all(&[protocol, disks as u8])?;
    wire.write_all(&inputs.memory_mib.to_be_bytes())
}

fn write_images(wire: &mut impl Write, inputs: &BootInputs<'_>) -> io::Result<()> {
    for image in [inputs.kernel, inputs.initramfs] {
        // The worker checks the image again; only that lets it reach a backend.
        wire.write_all(image.digest())?;
        write_field(wire, image)?;
    }
    Ok(())
}

fn write_disks(wire: &mut impl Write, inputs: &BootInputs<'_>) -> io::Result<()> {
    for disk in inputs.software_disks.iter().flatten() {
        // The worker re-reads the block hashes and checks them against this root.
        let root = crate::disk::Tree::from_leaves(disk.leaves.to_vec()).root();
        write_field(wire, disk.name.as_bytes())?;
        wire.write_all(&disk.offset.to_be_bytes())?;
        wire.write_all(&disk.len.to_be_bytes())?;
        wire.write_all(root.as_bytes())?;
    }
    Ok(())
}

impl Worker {
    /// Send an admitted launch to the worker made for it, and boot its VM.
    pub(crate) fn start(mut self, inputs: &BootInputs<'_>) -> io::Result<Self> {
        let wire = &mut self.wire;
        write_guest(wire, inputs)?;
        wire.write_all(inputs.application_digest)?;
        write_images(wire, inputs)?;
        write_field(wire, inputs.application)?;
        write_disks(wire, inputs)?;
        read_ack(wire)?;
        Ok(self)
    }

    /// Start a confined worker and greet it.
    fn spawn(program: &Path, files: [Option<Disk<'_>>; 2], own_group: bool) -> io::Result<Self> {
        let (wire, inherited) = UnixStream::pair()?;
        wire.set_read_timeout(Some(IO_TIMEOUT))?;
        wire.set_write_timeout(Some(IO_TIMEOUT))?;
        let child = NativeChild::spawn(
            program,
            &CString::new(ARG)?,
            inherited.as_fd(),
            files,
            own_group,
        )?;
        drop(inherited);
        let mut worker = Self {
            owner: Owner::Us(child),
            wire,
            synchronized: true,
        };
        worker.wire.write_all(HELLO)?;
        Ok(worker)
    }

    /// Start the worker that will run `inputs`, before the launch is admitted. It
    /// confines itself and waits, holding only the verified read-only disk file.
    pub(crate) fn ready_for(program: &Path, inputs: &BootInputs<'_>) -> io::Result<Self> {
        Self::spawn(program, [software_file(inputs), None], false)
    }

    /// Boot a guest until it asks for its app, and save it to `file`. The worker
    /// destroys that guest, which was never sent the app.
    pub(crate) fn snapshot(
        program: &Path,
        inputs: &BootInputs<'_>,
        file: &File,
    ) -> io::Result<[u8; DISK_HASH_BYTES]> {
        let files = [software_file(inputs), Some(Disk::Scratch(file))];
        let mut worker = Self::spawn(program, files, false)?;
        // The guest's own deadline bounds its boot; the pipe need not.
        worker.wire.set_read_timeout(None)?;
        let wire = &mut worker.wire;
        wire.write_all(&[SNAPSHOT])?;
        write_guest(wire, inputs)?;
        write_images(wire, inputs)?;
        write_disks(wire, inputs)?;
        read_ack(wire)?;
        let mut digest = [0; DISK_HASH_BYTES];
        wire.read_exact(&mut digest)?;
        worker.finish()?;
        Ok(digest)
    }

    /// Start the worker that will carry on from `snapshot`, before the launch is
    /// admitted. Returns once it has checked the snapshot. It has no app yet, and
    /// it may outlive this process group's terminal: see [`Worker::lend`].
    pub(crate) fn ready_from(
        program: &Path,
        inputs: &BootInputs<'_>,
        snapshot: &Snapshot<'_>,
    ) -> io::Result<Self> {
        let files = [software_file(inputs), Some(Disk::Software(snapshot.file))];
        let mut worker = Self::spawn(program, files, true)?;
        worker.wire.write_all(&[RESTORE])?;
        write_guest(&mut worker.wire, inputs)?;
        worker.wire.write_all(snapshot.digest)?;
        worker.wire.write_all(inputs.application_digest)?;
        write_disks(&mut worker.wire, inputs)?;
        read_ack(&mut worker.wire)?;
        Ok(worker)
    }
}

impl Worker {
    /// Start a worker that runs a copy of the guest `snapshot` was saved from,
    /// which has its app already. Returns once the copy has new random state.
    #[expect(dead_code, reason = "the clone request is not built yet")]
    pub(crate) fn copy_from(
        program: &Path,
        inputs: &BootInputs<'_>,
        snapshot: &Snapshot<'_>,
    ) -> io::Result<Self> {
        let files = [software_file(inputs), Some(Disk::Software(snapshot.file))];
        let mut worker = Self::spawn(program, files, false)?;
        // Reading the saved memory grows with its size.
        worker.wire.set_read_timeout(None)?;
        worker.wire.write_all(&[COPY])?;
        write_guest(&mut worker.wire, inputs)?;
        worker.wire.write_all(snapshot.digest)?;
        write_disks(&mut worker.wire, inputs)?;
        read_ack(&mut worker.wire)?;
        worker.wire.set_read_timeout(Some(IO_TIMEOUT))?;
        Ok(worker)
    }
}

/// Run one builder job in a confined worker and return its unverified result.
/// Success means the worker also confirmed the guest was shut down.
///
/// # Errors
/// Refuses a worker that cannot start, a failed exchange or unconfirmed teardown.
pub fn run_builder(
    program: &Path,
    boot: BuilderBoot<'_>,
    request: &[u8],
    digest: &[u8; 48],
    result_limit: usize,
) -> Result<Vec<u8>, ProbeError> {
    let _span = tracing::info_span!("build.worker").entered();
    let exchange = || -> io::Result<Result<Vec<u8>, String>> {
        let disk = boot.scratch.map(|scratch| Disk::Scratch(scratch.file()));
        let mut worker = Worker::spawn(program, [disk, None], false)?;
        // The guest's own deadlines bound a build; the pipe need not.
        worker.wire.set_read_timeout(None)?;
        let wire = &mut worker.wire;
        wire.write_all(&[BUILD, u8::from(boot.scratch.is_some())])?;
        wire.write_all(digest)?;
        write_count(wire, result_limit)?;
        for member in [boot.kernel, boot.payload, boot.base, request] {
            write_field(wire, member)?;
        }
        let mut result = None;
        loop {
            match read_byte(wire)? {
                BUILD_RESULT => result = Some(read_field(wire, result_limit)?),
                0 => break,
                _ => {
                    let reason = read_field(wire, CHUNK)?;
                    return Ok(Err(printable(&reason)));
                }
            }
        }
        worker.finish()?;
        result.map(Ok).ok_or_else(invalid)
    };
    match exchange() {
        Ok(Ok(result)) => Ok(result),
        // The worker's own words, so the cause is not lost between processes.
        Ok(Err(reason)) => Err(ProbeError::reported(reason)),
        Err(error) => {
            tracing::warn!(%error, "builder worker exchange failed");
            Err(ProbeError::new("the builder worker exchange failed"))
        }
    }
}

/// A worker's words, safe to print. It parses an untrusted guest, so the
/// control characters are escaped here, on the trusted side.
fn printable(reason: &[u8]) -> String {
    String::from_utf8_lossy(reason)
        .chars()
        .map(|character| match character {
            '\n' | '\t' => character.to_string(),
            other if other.is_control() => other.escape_default().to_string(),
            other => other.to_string(),
        })
        .collect()
}

/// The worker's side of [`run_builder`].
fn build(
    mut input: impl Read,
    mut output: impl Write,
    inherited: impl Fn(usize, bool) -> io::Result<File>,
) -> io::Result<()> {
    let scratch = match read_byte(&mut input)? {
        0 => None,
        1 => Some(BuilderScratch::inherited(inherited(DISK, true)?)?),
        _ => return Err(invalid()),
    };
    let mut digest = [0; 48];
    input.read_exact(&mut digest)?;
    let result_limit = read_count(&mut input, u32::MAX as usize)?;
    let mut member = || read_field(&mut input, u32::MAX as usize);
    let (kernel, payload, base, request) = (member()?, member()?, member()?, member()?);
    let boot = BuilderBoot {
        kernel: &kernel,
        payload: &payload,
        base: &base,
        scratch: scratch.as_ref(),
    };
    // The result leaves before shutdown; the final byte confirms shutdown.
    let outcome = builder_job_exchange(boot, &request, &digest, result_limit, |result| {
        output
            .write_all(&[BUILD_RESULT])
            .and_then(|()| write_field(&mut output, result))
            .map_err(|_| ProbeError::new("could not return the builder result"))
    });
    match outcome {
        Ok(()) => output.write_all(&[0]),
        Err(error) => {
            let reason = error.to_string();
            output.write_all(&[1])?;
            write_field(&mut output, &reason.as_bytes()[..reason.len().min(CHUNK)])
        }
    }
}

/// Run the native mechanics worker on inherited anonymous socket descriptors.
///
/// The process sandboxes itself before it reads anything: the guest and its
/// parsers run with no files, network or new programs, and no signing key.
///
/// # Errors
/// Refuses non-socket stdio, a sandbox that cannot be applied, invalid framing,
/// and incomplete native operations.
#[doc(hidden)]
pub fn run() -> io::Result<()> {
    let (input, output) = parent()?;
    tm_vmm::backends::confine_process()?;
    run_session(input, output, NativeChild::inherited)
}

fn run_session(
    mut input: impl Wire,
    mut output: impl Write,
    inherited: impl Fn(usize, bool) -> io::Result<File>,
) -> io::Result<()> {
    let mut magic = [0; HELLO.len()];
    input.read_exact(&mut magic)?;
    if &magic != HELLO {
        return Err(invalid());
    }
    let kind = read_byte(&mut input)?;
    let protocol = match kind {
        BUILD => return build(input, output, inherited),
        SNAPSHOT | RESTORE | COPY => read_protocol(&mut input)?,
        protocol => read_protocol(&mut [protocol].as_slice())?,
    };
    let count = usize::from(read_byte(&mut input)?);
    if count > tm_vmm::MAX_SOFTWARE_DISKS {
        return Err(invalid());
    }
    let mut memory_mib = [0; 4];
    input.read_exact(&mut memory_mib)?;
    let memory_mib = u32::from_be_bytes(memory_mib);
    if kind == COPY {
        let digest = read_digest(&mut input)?;
        let disks = read_disks(&mut input, count, &inherited)?;
        let file = inherited(SAVED, false)?;
        let snapshot = Snapshot {
            file: &file,
            digest: &digest,
            hash: crate::disk::hash,
        };
        let vm = CheckedSnapshot::open(&snapshot, count, memory_mib)
            .and_then(|saved| saved.carry_on(software(&disks)));
        return serve(vm.map_err(io::Error::other)?, input, output);
    }
    if kind == RESTORE {
        let digest = read_digest(&mut input)?;
        let app_digest = read_digest(&mut input)?;
        let disks = read_disks(&mut input, count, &inherited)?;
        let file = inherited(SAVED, false)?;
        let snapshot = Snapshot {
            file: &file,
            digest: &digest,
            hash: crate::disk::hash,
        };
        let saved =
            CheckedSnapshot::open(&snapshot, count, memory_mib).map_err(io::Error::other)?;
        output.write_all(&[0])?;
        let app = read_admitted_app(&mut input, &app_digest)?;
        let prepared = saved.prepare(protocol, &app, &app_digest, software(&disks));
        let vm = prepared.and_then(|prepared| Hvf.start(prepared));
        return serve(vm.map_err(io::Error::other)?, input, output);
    }
    let saving = kind == SNAPSHOT;
    let digest = if saving {
        [0; 48]
    } else {
        read_digest(&mut input)?
    };
    let (kernel, initramfs) = read_boot_images(&mut input)?;
    let app = if saving {
        Vec::new()
    } else {
        read_field(&mut input, MAX_MEMBER_BYTES)?
    };
    let disks = read_disks(&mut input, count, &inherited)?;
    let inputs = boot_inputs(
        protocol,
        &kernel,
        &initramfs,
        &app,
        &digest,
        software(&disks),
        memory_mib,
    );
    if saving {
        let digest = Hvf
            .snapshot(inputs, &inherited(SAVED, true)?, crate::disk::hash)
            .map_err(io::Error::other)?;
        output.write_all(&[0])?;
        return output.write_all(&digest);
    }
    let vm = Hvf
        .preflight(inputs)
        .and_then(|prepared| Hvf.start(prepared));
    serve(vm.map_err(io::Error::other)?, input, output)
}

fn boot_inputs<'a>(
    protocol: tm_vmm::BootProtocol,
    kernel: &'a BootImage,
    initramfs: &'a BootImage,
    application: &'a [u8],
    application_digest: &'a [u8; 48],
    software_disks: tm_vmm::SoftwareDisks<'a>,
    memory_mib: u32,
) -> BootInputs<'a> {
    BootInputs {
        protocol,
        kernel,
        initramfs,
        application,
        application_digest,
        software_disks,
        memory_mib,
    }
}

type NamedDisk = (String, crate::disk::VerifiedDisk);

fn read_disks(
    input: &mut impl Read,
    count: usize,
    inherited: impl Fn(usize, bool) -> io::Result<File>,
) -> io::Result<Vec<NamedDisk>> {
    let mut disks = Vec::with_capacity(count);
    if count != 0 {
        let file = inherited(DISK, false)?;
        for _ in 0..count {
            let name =
                String::from_utf8(read_field(input, MAX_NAME_BYTES)?).map_err(|_| invalid())?;
            let mut offset = [0; 8];
            let mut len = [0; 8];
            input.read_exact(&mut offset)?;
            input.read_exact(&mut len)?;
            let disk = crate::disk::VerifiedDisk::open(
                file.try_clone()?,
                u64::from_be_bytes(offset),
                u64::from_be_bytes(len),
                tm_package::PackageDigest::from_bytes(read_digest(input)?),
            )?;
            disks.push((name, disk));
        }
    }
    Ok(disks)
}

fn software(disks: &[NamedDisk]) -> tm_vmm::SoftwareDisks<'_> {
    let mut software_disks = [None; tm_vmm::MAX_SOFTWARE_DISKS];
    for (slot, (name, disk)) in software_disks.iter_mut().zip(disks) {
        *slot = Some(disk.vmm(name));
    }
    software_disks
}

#[expect(
    clippy::disallowed_methods,
    reason = "the parent sends the digest of an image it already checked"
)]
fn read_image(stream: &mut impl Read) -> io::Result<BootImage> {
    let mut digest = [0; 48];
    stream.read_exact(&mut digest)?;
    match BootImage::check::<crate::boot::Sha384>(read_field(stream, MAX_MEMBER_BYTES)?, &digest) {
        Ok(image) => Ok(image),
        Err(error) => Err(invalid_image(error)),
    }
}

fn read_boot_images(stream: &mut impl Read) -> io::Result<(BootImage, BootImage)> {
    Ok((read_image(stream)?, read_image(stream)?))
}

fn invalid_image(error: ProbeError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

#[cfg(test)]
#[test]
fn normal_boot_inputs_keep_both_worker_checked_images() -> io::Result<()> {
    let mut frame = Vec::new();
    for bytes in [b"first".as_slice(), b"second".as_slice()] {
        frame.extend(crate::disk::hash(bytes));
        write_field(&mut frame, bytes)?;
    }
    let (kernel, initramfs) = read_boot_images(&mut frame.as_slice())?;
    let digest = [0x39; 48];
    let inputs = boot_inputs(
        tm_vmm::BootProtocol::Mailbox,
        &kernel,
        &initramfs,
        b"application",
        &digest,
        Default::default(),
        128,
    );
    assert!(std::ptr::eq(inputs.kernel, &kernel));
    assert!(std::ptr::eq(inputs.initramfs, &initramfs));
    assert_eq!(&inputs.kernel[..], b"first");
    assert_eq!(&inputs.initramfs[..], b"second");
    assert_eq!(inputs.application, b"application");
    assert_eq!(inputs.application_digest, &digest);
    Ok(())
}
