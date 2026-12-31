//! Operational effects and library adapters outside the translated verification control flow.

use std::fs::File;
use std::io::{Seek, SeekFrom};
use std::path::Path;
use std::thread::JoinHandle;

use tm_audit::OperationLog;
use tm_package::pack::{MailboxContract, PackDisk};
use tm_package::{GuestTarget, MAX_ARCHIVE_BYTES, VerifiedPackage};

use tm_vmm::BootImage;

use super::{LaunchRequest, ReadAhead, Refusal, TrustSource};
use crate::boot::{self, VerifiedBootHead};
use crate::input::{open_regular, read_bounded};
use crate::machine::MachineFile;

pub(super) fn application_span() -> tracing::span::EnteredSpan {
    tracing::debug_span!(target: "tm_runtime::launch", "launch.verify_application").entered()
}

pub(super) fn boot_span() -> tracing::span::EnteredSpan {
    tracing::debug_span!(target: "tm_runtime::launch", "launch.verify_boot_bundle").entered()
}

pub(super) fn verification_span(attempt: &str) -> tracing::span::EnteredSpan {
    tracing::info_span!(target: "tm_runtime::launch", "launch.verify", attempt = %attempt).entered()
}

pub(super) fn refused(reason: Refusal) {
    tracing::info!(target: "tm_runtime::launch", ?reason, "recorded launch verification refusal");
}

/// The machine file, if there is one, the application's bytes, and that file's base.
type Inputs = (Option<MachineFile>, Vec<u8>, Option<BaseHead>);
/// Where the base is and the bytes of its head, or why they could not be read.
pub(super) type BaseHead = Result<(BaseFile, Vec<u8>), Refusal>;
type Images = Result<(BootImage, BootImage), Refusal>;

/// A machine file holds both archives, so its base is opened along with its application.
pub(super) fn application_bytes(
    request: &LaunchRequest<'_>,
    ahead: &ReadAhead,
) -> Result<Inputs, Refusal> {
    // The attempt and the operation log are open by now.
    ahead.certified();
    if request.boot_bundle.is_none() {
        let machine = ahead.finish(request.application)?;
        return Ok((Some(machine.file), machine.application, Some(machine.base)));
    }
    let bytes = read_bounded(request.application, MAX_ARCHIVE_BYTES)
        .map_err(|_| Refusal::ApplicationUnavailable)?;
    let base = ahead.boots().then(|| {
        base_head(None, request).map(|(mut base, head)| {
            base.read_ahead(&head);
            (base, head)
        })
    });
    Ok((None, bytes, base))
}

/// Where the boot base is read from, and its length there.
pub(super) struct BaseFile {
    /// Shares its position with the machine file that it came from.
    file: File,
    len: u64,
    /// The images, if they are read ahead. The position is after them once this ends.
    images: Option<JoinHandle<Images>>,
}

impl BaseFile {
    /// Read the head at `file`'s position, and nothing after it.
    pub(super) fn read((mut file, len): (File, u64)) -> BaseHead {
        let head = boot::read_head(&mut file).map_err(base_refusal)?;
        let images = None;
        Ok((Self { file, len, images }, head))
    }

    /// Start reading and hashing the images that `head` names, which nothing
    /// vouches for yet. The launch may wait for the drive meanwhile.
    pub(super) fn read_ahead(&mut self, head: &[u8]) {
        let head = head.to_owned();
        self.images = self.file.try_clone().ok().map(|mut file| {
            std::thread::spawn(move || boot::read_images(&head, &mut file).map_err(base_refusal))
        });
    }

    /// What was read ahead, if anything was.
    fn ahead(&mut self) -> Option<Images> {
        let reading = self.images.take()?;
        Some(reading.join().unwrap_or(Err(Refusal::BootBundleUnverified)))
    }
}

pub(super) fn base_refusal(error: tm_package::Error) -> Refusal {
    match error {
        tm_package::Error::ColdModeRemoved => Refusal::ColdBootBundle,
        tm_package::Error::Target | tm_package::Error::Version => Refusal::BootBundleIncompatible,
        _ => Refusal::BootBundleUnverified,
    }
}

pub(super) fn base_head(base: Option<BaseHead>, request: &LaunchRequest<'_>) -> BaseHead {
    if let Some(base) = base {
        return base;
    }
    let opened = open_regular(
        request.boot_bundle.ok_or(Refusal::BootBundleUnavailable)?,
        boot::MAX_BOOT_BUNDLE_BYTES as u64,
    );
    BaseFile::read(opened.map_err(|_| Refusal::BootBundleUnavailable)?)
}

pub(super) fn base_len(base: &BaseFile) -> u64 {
    base.len
}

pub(super) fn images(base: &mut BaseFile, head: &VerifiedBootHead) -> Images {
    base.ahead()
        .unwrap_or_else(|| boot::read_images(head.bytes(), &mut base.file).map_err(base_refusal))
}

pub(super) fn skip_images(base: &mut BaseFile, head: &VerifiedBootHead) -> Result<(), Refusal> {
    if let Some(read) = base.ahead() {
        return read.map(drop);
    }
    base.file
        .seek(SeekFrom::Current(head.payload_len() as i64))
        .map(drop)
        .map_err(|_| Refusal::BootBundleUnverified)
}

pub(super) fn end_base(machine: &mut Option<MachineFile>) -> Result<(), Refusal> {
    machine
        .as_mut()
        .map_or(Ok(()), MachineFile::end_base)
        .map_err(|_| Refusal::BootBundleUnverified)
}

pub(super) fn software_len(machine: &Option<MachineFile>) -> u64 {
    machine.as_ref().map_or(0, MachineFile::software_len)
}

pub(super) fn software_member_len(software: &[PackDisk]) -> u64 {
    software
        .iter()
        .map(|disk| crate::disk::member_len(disk.len.get()))
        .sum()
}

pub(super) fn disks_match(software: &[PackDisk], packs: &[PackDisk]) -> bool {
    software == packs
}

pub(super) fn finish(machine: Option<MachineFile>) -> Result<(), Refusal> {
    if let Some(machine) = machine {
        machine
            .finish()
            .map_err(|_| Refusal::BootBundleUnverified)?;
    }
    Ok(())
}

pub(super) fn has_packs(application: &VerifiedPackage) -> bool {
    application.pack_evidence().len() != 0
}

pub(super) fn packs(
    application: &VerifiedPackage,
    sources: &[TrustSource<'_>],
    target: &GuestTarget,
    evidence_root: &Path,
    log: &OperationLog<'_>,
    (clock, now): (u64, u64),
) -> Result<(Option<MailboxContract>, Vec<PackDisk>), Refusal> {
    super::verify_packs(application, sources, target, now, |source, snapshot| {
        super::accept(evidence_root, log, source, snapshot, (clock, now))
    })
    .map_err(|error| super::acceptance_or(&error, Refusal::ApplicationUnverified))
}

#[cfg(unix)]
pub(super) fn disks(
    machine: &mut Option<crate::machine::MachineFile>,
    software: &[PackDisk],
) -> Result<Vec<(String, crate::disk::VerifiedDisk)>, Refusal> {
    software
        .iter()
        .map(|signed| {
            let reader = machine
                .as_mut()
                .ok_or(Refusal::BootBundleUnverified)?
                .software();
            // Only the signed block-hash list is checked here; the VMM checks each
            // disk block when the guest reads it.
            let length = signed.len.get();
            let offset = reader
                .stream_position()
                .map_err(|_| Refusal::BootBundleUnverified)?;
            let disk = reader
                .try_clone()
                .and_then(|file| {
                    crate::disk::VerifiedDisk::open(file, offset, length, signed.digest)
                })
                .map_err(|_| Refusal::BootBundleUnverified)?;
            reader
                .seek(SeekFrom::Start(offset + crate::disk::member_len(length)))
                .map_err(|_| Refusal::BootBundleUnverified)?;
            Ok((signed.name.clone(), disk))
        })
        .collect()
}
