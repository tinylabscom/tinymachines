//! Software disks under Firecracker: the whole machine file is one read-only
//! drive, and the guest kernel builds a verified device over each disk in it.
//! The host does not check the blocks here; the guest does, against roots that
//! the host takes from signed evidence and puts on the kernel command line.

use std::fmt::Write as _;
use std::fs::File;
use std::os::unix::fs::MetadataExt;

use super::{MEMORY_MIB, SOFTWARE_MEMORY_MIB};
use crate::{DISK_BLOCK_BYTES, ProbeError, SoftwareDisks, software_names};

const BOOT_ARGS: &str = "reboot=k panic=1 nomodule 8250.nr_uarts=0 i8042.noaux i8042.nomux i8042.dumbkbd TM_HOST_CONNECTS=1";
const SECTOR: u64 = 512;

/// The retained machine file and what the guest is told about the disks in it.
pub(super) struct Drive {
    pub(super) file: File,
    arguments: String,
}

impl Drive {
    /// The machine file again, for a saved guest that already knows its disks.
    pub(super) fn attach(file: File) -> Self {
        Self {
            file,
            arguments: String::new(),
        }
    }
}

/// Check the disks and describe them for the guest kernel. No disks, no drive.
pub(super) fn prepare(disks: &SoftwareDisks<'_>) -> Result<Option<Drive>, ProbeError> {
    let names = software_names(disks)?;
    let Some(first) = disks.iter().flatten().next() else {
        return Ok(None);
    };
    let invalid = || ProbeError::new("software disks do not fit one machine file");
    let whole = first.file.metadata().map_err(|_| invalid())?;
    let mut tables = Vec::new();
    for (index, disk) in disks.iter().flatten().enumerate() {
        let member = disk.file.metadata().map_err(|_| invalid())?;
        if (member.dev(), member.ino()) != (whole.dev(), whole.ino())
            || disk.len == 0
            || !disk.len.is_multiple_of(DISK_BLOCK_BYTES)
            || !disk.offset.is_multiple_of(SECTOR)
            || disk
                .offset
                .checked_add(disk.len)
                .is_none_or(|end| end > whole.len())
        {
            return Err(invalid());
        }
        // The linear device runs to the end of the file: verity reads only the
        // disk and the hashes after it.
        let rest = (whole.len() - disk.offset) / SECTOR;
        let start = disk.offset / SECTOR;
        let blocks = disk.len / DISK_BLOCK_BYTES;
        let (linear, verity) = (2 * index, 2 * index + 1);
        let mut root = String::new();
        for byte in disk.root {
            write!(root, "{byte:02x}").expect("write to a string");
        }
        tables.push(format!(
            "linear{index},,{linear},ro,0 {rest} linear /dev/vda {start}"
        ));
        tables.push(format!(
            "verity{index},,{verity},ro,0 {sectors} verity 1 /dev/dm-{linear} /dev/dm-{linear} \
             {DISK_BLOCK_BYTES} {DISK_BLOCK_BYTES} {blocks} {blocks} sha384 {root} -",
            sectors = disk.len / SECTOR,
        ));
    }
    Ok(Some(Drive {
        file: first.file.try_clone().map_err(|_| invalid())?,
        arguments: format!(
            " TM_SOFTWARE={} TM_VERITY=1 dm-mod.create=\\\"{}\\\"",
            names.join(","),
            tables.join(";")
        ),
    }))
}

/// Paths are relative to the private directory Firecracker runs in, or name a
/// descriptor it inherited, so the configuration contains no caller-supplied
/// text: names are checked and everything else is a number or a hash.
pub(super) fn config(drive: Option<(&Drive, &str)>) -> String {
    let (arguments, drives, memory) = match drive {
        None => ("", String::new(), MEMORY_MIB),
        Some((drive, path)) => (
            drive.arguments.as_str(),
            format!(
                r#"{{"drive_id":"machine","path_on_host":"{path}","is_root_device":false,"is_read_only":true}}"#
            ),
            SOFTWARE_MEMORY_MIB,
        ),
    };
    format!(
        r#"{{
  "boot-source": {{
    "kernel_image_path": "kernel",
    "initrd_path": "initramfs",
    "boot_args": "{BOOT_ARGS}{arguments}"
  }},
  "drives": [{drives}],
  "machine-config": {{ "vcpu_count": 1, "mem_size_mib": {memory} }},
  "vsock": {{ "guest_cid": 3, "uds_path": "sockets/v.sock" }}
}}
"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SoftwareDisk;

    fn disk<'a>(name: &'a str, file: &'a File, offset: u64, len: u64) -> SoftwareDisk<'a> {
        SoftwareDisk {
            name,
            file,
            offset,
            len,
            leaves: &[],
            root: &[0xab; 48],
            hash: crate::SoftwareDiskHash::new(|_| [0; 48]),
        }
    }

    #[test]
    fn disks_become_verity_devices_over_one_read_only_drive()
    -> Result<(), Box<dyn std::error::Error>> {
        let path = std::env::temp_dir().join(format!("tm-drive-{}", std::process::id()));
        File::create(&path)?.set_len(6 * 4096)?;
        let file = File::open(&path)?;
        let other = File::open("/dev/null")?;
        std::fs::remove_file(path)?;
        let disks = |first, second| [Some(first), Some(second), None, None];
        let drive = prepare(&disks(
            disk("one", &file, 4096, 8192),
            disk("two", &file, 16384, 4096),
        ))?
        .ok_or("no drive")?;
        let config = config(Some((&drive, "disk")));
        let root = "ab".repeat(48);
        for expected in [
            " TM_SOFTWARE=one,two TM_VERITY=1 dm-mod.create=\\\"".to_owned(),
            "linear0,,0,ro,0 40 linear /dev/vda 8;".to_owned(),
            format!(
                "verity0,,1,ro,0 16 verity 1 /dev/dm-0 /dev/dm-0 4096 4096 2 2 sha384 {root} -;"
            ),
            "linear1,,2,ro,0 16 linear /dev/vda 32;".to_owned(),
            format!("verity1,,3,ro,0 8 verity 1 /dev/dm-2 /dev/dm-2 4096 4096 1 1 sha384 {root} -"),
            r#""path_on_host":"disk","is_root_device":false,"is_read_only":true"#.to_owned(),
            r#""mem_size_mib": 512"#.to_owned(),
        ] {
            assert!(config.contains(&expected), "{expected} not in {config}");
        }
        for bad in [
            disks(
                disk("one", &file, 4096, 8192),
                disk("two", &other, 16384, 4096),
            ),
            disks(
                disk("one", &file, 4096, 8192),
                disk("two", &file, 20480, 8192),
            ),
            disks(
                disk("one", &file, 4096, 8192),
                disk("two", &file, 100, 4096),
            ),
            disks(
                disk("one", &file, 4096, 8192),
                disk("one", &file, 16384, 4096),
            ),
            disks(
                disk("one", &file, 4096, 8192),
                disk("a b", &file, 16384, 4096),
            ),
        ] {
            assert!(prepare(&bad).is_err());
        }
        assert!(prepare(&[None; 4])?.is_none());
        assert!(super::config(None).contains(r#""drives": []"#));
        assert!(super::config(None).contains(r#""mem_size_mib": 128"#));
        Ok(())
    }
}
