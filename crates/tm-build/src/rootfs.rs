//! Bounded offline composition of a bootable development base.
//!
//! The external payload can add files only under `/opt/tinymachine`.
//! It cannot replace the independently verified base's privileged boot init.

use std::collections::BTreeMap;

use tm_contract::builder_job::BuildTarget;
use tm_package::{GuestArch, GuestTarget, PackageDigest};
use tm_runtime::boot::{
    PackDisk, VerifiedBootBundle, seal_fixture_for, seal_fixture_with_software,
};

pub use crate::error::RootfsError;

/// Maximum byte length of an imported, uncompressed newc payload.
pub const MAX_ROOTFS_BYTES: usize = tm_package::pack::MAX_CONTRIBUTION_BYTES;
const MAX_FILES: usize = 1024;
const MAX_PATH: usize = 255;
const FILE: u32 = 0o100_000;
const DIR: u32 = 0o040_000;
const MODE_TYPE: u32 = 0o170_000;
const COMPOSITION_DOMAIN: &[u8] = b"tinymachines/rootfs-overlay/v1\0";

/// Verified and newly sealed development boot bytes, without launch authority.
#[derive(Debug)]
pub struct PreparedRootfs {
    /// Exact newly signed boot bundle required by the application pin.
    pub archive: Vec<u8>,
    /// Digest of the new signed bundle.
    pub digest: PackageDigest,
    /// Exact verified input base.
    pub input_base: PackageDigest,
    /// Exact operator-pinned rootfs bytes.
    pub rootfs: PackageDigest,
}

/// Compose a pinned rootfs contribution into a new signed arm64 cold base.
///
/// The input base must have been verified for the cold ABI under separate
/// trust. The supported input initramfs layout is exactly one regular `/init`
/// entry. Newc payloads may only add regular files and directories in the
/// dedicated data subtree; they can't overlay init, devices, or host paths.
/// The output is a new base identity; no application pin changes in place.
///
/// # Errors
/// Refuses wrong pins, oversized or incompatible archives, unsafe entries,
/// and invalid signing material.
pub fn prepare_rootfs(
    base: &VerifiedBootBundle,
    expected_base: PackageDigest,
    rootfs: &[u8],
    expected_rootfs: PackageDigest,
    key: &[u8],
) -> Result<PreparedRootfs, RootfsError> {
    if rootfs.len() > MAX_ROOTFS_BYTES {
        return Err(RootfsError::Limit);
    }
    if base.digest() != expected_base || PackageDigest::of(rootfs) != expected_rootfs {
        return Err(RootfsError::Pin);
    }
    prepare_contributions(base, &[rootfs], &[], key)
}

pub(crate) fn prepare_contributions(
    base: &VerifiedBootBundle,
    contributions: &[&[u8]],
    software: &[PackDisk],
    key: &[u8],
) -> Result<PreparedRootfs, RootfsError> {
    if !base.software_disks().is_empty() || base.mounts_software() == software.is_empty() {
        return Err(RootfsError::SoftwareLayout);
    }
    // The signed base names its architecture, and the new base keeps it.
    let arch = GuestArch::ALL
        .into_iter()
        .find(|arch| base.target() == &GuestTarget::fixture(*arch))
        .ok_or(RootfsError::BaseLayout)?;
    let mut init_count = 0;
    visit(base.initramfs(), |entry| {
        init_count += 1;
        if init_count != 1
            || entry.name != "init"
            || entry.mode & MODE_TYPE != FILE
            || entry.data.is_empty()
        {
            return Err(RootfsError::BaseLayout);
        }
        Ok(())
    })
    .map_err(|_| RootfsError::BaseLayout)?;
    if init_count != 1 {
        return Err(RootfsError::BaseLayout);
    }
    let mut paths = BTreeMap::new();
    let mut rootfs = Vec::new();
    for contribution in contributions {
        let offset = align4(rootfs.len()).ok_or(RootfsError::Limit)?;
        let end = offset
            .checked_add(contribution.len())
            .ok_or(RootfsError::Limit)?;
        if end > MAX_ROOTFS_BYTES {
            return Err(RootfsError::Limit);
        }
        let entries = contribution_entries(contribution)?;
        for (path, metadata) in entries {
            if let Some(previous) = paths.insert(path, metadata)
                && (metadata.0 & MODE_TYPE != DIR || previous != metadata)
            {
                return Err(RootfsError::Collision);
            }
            if paths.len() > MAX_FILES {
                return Err(RootfsError::Limit);
            }
        }
        rootfs.resize(offset, 0);
        rootfs.extend_from_slice(contribution);
    }
    let expected_base = base.digest();
    let expected_rootfs = PackageDigest::of(&rootfs);
    let mut initramfs = base.initramfs().to_vec();
    initramfs.resize(align4(initramfs.len()).ok_or(RootfsError::Limit)?, 0);
    initramfs.extend_from_slice(&rootfs);
    // Bind the original signed input and the exact contribution in the new seal.
    let provenance = PackageDigest::of(
        &[
            COMPOSITION_DOMAIN,
            expected_base.as_bytes(),
            expected_rootfs.as_bytes(),
        ]
        .concat(),
    );
    let archive = if software.is_empty() {
        seal_fixture_for(arch, base.kernel(), &initramfs, provenance, key)
    } else {
        seal_fixture_with_software(arch, base.kernel(), &initramfs, provenance, key, software)
    }
    .map_err(RootfsError::Package)?;
    Ok(PreparedRootfs {
        digest: tm_runtime::boot::digest(&archive).map_err(RootfsError::Package)?,
        archive,
        input_base: expected_base,
        rootfs: expected_rootfs,
    })
}

/// A boot archive holding one static, root-owned `/init` and nothing else.
pub(crate) fn validate_init(archive: &[u8], target: BuildTarget) -> Result<(), RootfsError> {
    let mut found = false;
    visit(archive, |entry| {
        if found
            || entry.name != "init"
            || entry.mode != FILE | 0o755
            || entry.uid != 0
            || entry.gid != 0
            || entry.links != 1
            || entry.has_device
            || !crate::static_entrypoint(entry.data, target)
        {
            return Err(RootfsError::Entry);
        }
        found = true;
        Ok(())
    })?;
    if found {
        Ok(())
    } else {
        Err(RootfsError::Entry)
    }
}

pub(crate) fn validate_contribution(rootfs: &[u8]) -> Result<(), RootfsError> {
    contribution_entries(rootfs).map(drop)
}

fn contribution_entries(rootfs: &[u8]) -> Result<BTreeMap<&str, (u32, u32)>, RootfsError> {
    if rootfs.len() > MAX_ROOTFS_BYTES {
        return Err(RootfsError::Limit);
    }
    let mut paths = BTreeMap::new();
    visit(rootfs, |entry| {
        if paths.len() == MAX_FILES {
            return Err(RootfsError::Limit);
        }
        let is_dir = entry.mode & MODE_TYPE == DIR;
        let approved = (is_dir && matches!(entry.name, "opt" | "opt/tinymachine"))
            || entry.name.starts_with("opt/tinymachine/");
        if !approved
            || !canonical_path(entry.name)
            || entry.mode & !(MODE_TYPE | 0o755) != 0
            || entry.uid != 0
            || entry.gid != 0
            || entry.has_device
        {
            return Err(RootfsError::Entry);
        }
        match entry.mode & MODE_TYPE {
            DIR if entry.data.is_empty() && entry.links >= 1 => (),
            FILE if entry.links == 1 => (),
            _ => return Err(RootfsError::Entry),
        }
        if let Some((parent, _)) = entry.name.rsplit_once('/')
            && !paths
                .get(parent)
                .is_some_and(|(mode, _)| mode & MODE_TYPE == DIR)
        {
            return Err(RootfsError::Entry);
        }
        if paths
            .insert(entry.name, (entry.mode, entry.mtime))
            .is_some()
        {
            return Err(RootfsError::Entry);
        }
        Ok(())
    })?;
    if !paths.values().any(|(mode, _)| mode & MODE_TYPE == FILE) {
        return Err(RootfsError::Entry);
    }
    Ok(paths)
}

struct Entry<'a> {
    name: &'a str,
    data: &'a [u8],
    mode: u32,
    mtime: u32,
    uid: u32,
    gid: u32,
    links: u32,
    has_device: bool,
}

fn canonical_path(path: &str) -> bool {
    path.len() <= MAX_PATH
        && path.split('/').all(|part| {
            !part.is_empty()
                && part != "."
                && part != ".."
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        })
}

fn align4(position: usize) -> Option<usize> {
    position.checked_add(3).map(|p| p & !3)
}

fn visit<'a>(
    mut bytes: &'a [u8],
    mut apply: impl FnMut(Entry<'a>) -> Result<(), RootfsError>,
) -> Result<(), RootfsError> {
    loop {
        let (header, _) = bytes
            .split_first_chunk::<110>()
            .ok_or(RootfsError::Format)?;
        if &header[..6] != b"070701" {
            return Err(RootfsError::Format);
        }
        let mut fields = [0; 13];
        for (field, encoded) in fields.iter_mut().zip(header[6..].as_chunks::<8>().0) {
            let value = std::str::from_utf8(encoded).map_err(|_| RootfsError::Format)?;
            if !encoded.iter().all(u8::is_ascii_hexdigit) {
                return Err(RootfsError::Format);
            }
            *field = u32::from_str_radix(value, 16).map_err(|_| RootfsError::Format)?;
        }
        let [
            _,
            mode,
            uid,
            gid,
            links,
            mtime,
            size,
            _,
            _,
            major,
            minor,
            name_len,
            checksum,
        ] = fields;
        if checksum != 0 || name_len == 0 || name_len as usize > MAX_PATH + 1 {
            return Err(RootfsError::Format);
        }
        let name_end = 110 + name_len as usize;
        let data_start = align4(name_end).ok_or(RootfsError::Format)?;
        let data_end = data_start
            .checked_add(size as usize)
            .ok_or(RootfsError::Format)?;
        let next = align4(data_end).ok_or(RootfsError::Format)?;
        let name = bytes
            .get(110..name_end)
            .and_then(|s| s.strip_suffix(&[0]))
            .ok_or(RootfsError::Format)?;
        if name.contains(&0) {
            return Err(RootfsError::Format);
        }
        let name = std::str::from_utf8(name).map_err(|_| RootfsError::Format)?;
        let data = bytes.get(data_start..data_end).ok_or(RootfsError::Format)?;
        let rest = bytes.get(next..).ok_or(RootfsError::Format)?;
        if bytes[name_end..data_start]
            .iter()
            .chain(&bytes[data_end..next])
            .any(|&b| b != 0)
        {
            return Err(RootfsError::Format);
        }
        if name == "TRAILER!!!" {
            return if size == 0 && rest.iter().all(|&byte| byte == 0) {
                Ok(())
            } else {
                Err(RootfsError::Format)
            };
        }
        apply(Entry {
            name,
            data,
            mode,
            mtime,
            uid,
            gid,
            links,
            has_device: major != 0 || minor != 0,
        })?;
        bytes = rest;
    }
}
