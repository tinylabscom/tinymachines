//! The `guest/` lines of `tools/pins.txt`: the only files setup may download.

use std::io;

use tm_package::{GuestArch, PackageDigest};

const FILES: [&str; 6] = [
    "kernel",
    "initramfs.cpio",
    "boot.provenance",
    "image-kernel",
    "image-initramfs.cpio",
    "image-boot.provenance",
];
const RELEASES: &str = "https://github.com/tinylabscom/tinymachines/releases/download";

/// One published file and what its bytes must be.
pub(super) struct Pin {
    pub file: &'static str,
    pub url: String,
    pub sha256: [u8; 32],
    pub len: u64,
}

/// Everything setup downloads on this host.
pub(super) struct GuestPins {
    /// What the files were built for, and so what the bases are sealed for.
    pub arch: GuestArch,
    pub files: Vec<Pin>,
    /// Of the guest lines alone, so another tool's pin does not rerun setup.
    pub digest: PackageDigest,
}

/// The guest files pinned for this host. `None` when nothing is pinned for this
/// architecture yet; a set that is only partly pinned is an error.
pub(super) fn guest_pins(
    pins: &str,
    arch: GuestArch,
    linux: bool,
) -> io::Result<Option<GuestPins>> {
    let mut files = Vec::new();
    let mut lines = String::new();
    let wanted: Vec<&'static str> = FILES
        .into_iter()
        .chain(linux.then_some("firecracker"))
        .collect();
    for line in pins.lines() {
        let mut words = line.split_ascii_whitespace();
        let Some(name) = words.next().and_then(|name| name.strip_prefix("guest/")) else {
            continue;
        };
        let Some(&file) = wanted
            .iter()
            .find(|file| name.strip_suffix(arch.as_str()) == Some(&format!("{file}-")))
        else {
            continue;
        };
        let pin = pin(file, arch, words).ok_or_else(|| malformed(line))?;
        if files.iter().any(|known: &Pin| known.file == file) {
            return Err(malformed(line));
        }
        files.push(pin);
        lines.push_str(line);
        lines.push('\n');
    }
    if files.is_empty() {
        return Ok(None);
    }
    if files.len() != wanted.len() {
        return Err(malformed(&format!("not every file is pinned for {arch}")));
    }
    // Setup runs again when this changes: raise it when the bases it writes from
    // the same files change.
    lines.push_str("bases 2\n");
    Ok(Some(GuestPins {
        arch,
        files,
        digest: PackageDigest::of(lines.as_bytes()),
    }))
}

/// The rest of a pin line: release tag, digest and length, and nothing after.
fn pin<'a>(
    file: &'static str,
    arch: GuestArch,
    mut words: impl Iterator<Item = &'a str>,
) -> Option<Pin> {
    let tag = words.next()?;
    let digest = words.next()?.strip_prefix("sha256:")?;
    let len = words.next()?.parse().ok().filter(|&len| len > 0)?;
    let safe = tag.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    if words.next().is_some() || !safe || digest.len() != 64 {
        return None;
    }
    if !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut sha256 = [0; 32];
    for (byte, pair) in sha256.iter_mut().zip(digest.as_bytes().as_chunks::<2>().0) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(Pin {
        file,
        url: format!("{RELEASES}/{tag}/{file}-{arch}"),
        sha256,
        len,
    })
}

fn malformed(what: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("the guest files are not pinned correctly: {what}"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::digest::{SHA256, digest};

    fn line(file: &str, arch: &str) -> String {
        format!(
            "guest/{file}-{arch} guest-1 sha256:{} 17\n",
            "a1".repeat(32)
        )
    }

    fn set(arch: &str, linux: bool) -> String {
        FILES
            .iter()
            .chain(linux.then_some(&"firecracker"))
            .map(|file| line(file, arch))
            .collect()
    }

    fn read(pins: &str, linux: bool) -> io::Result<Option<GuestPins>> {
        guest_pins(pins, GuestArch::Aarch64, linux)
    }

    #[test]
    fn no_guest_lines_for_this_architecture_means_no_setup() {
        let other = format!("linux 6.1 sha256:aa x\n{}", set("x86_64", false));
        assert!(read(&other, false).unwrap().is_none());
    }

    #[test]
    fn a_complete_set_names_each_file_its_url_digest_and_length() {
        let pins = read(&set("aarch64", false), false).unwrap().unwrap();
        assert_eq!(pins.files.len(), 6);
        assert_eq!(pins.files[0].file, "kernel");
        assert_eq!(
            pins.files[0].url,
            "https://github.com/tinylabscom/tinymachines/releases/download/guest-1/kernel-aarch64"
        );
        assert_eq!(pins.files[0].sha256, [0xa1; 32]);
        assert_eq!(pins.files[0].len, 17);
        let linux = read(&set("aarch64", true), true).unwrap().unwrap();
        assert_eq!(linux.files.len(), 7);
    }

    #[test]
    fn only_the_guest_lines_of_this_host_change_the_digest() {
        let digest = |pins: &str| read(pins, false).unwrap().unwrap().digest;
        let base = set("aarch64", false);
        let unrelated = format!("zig 1 sha256:bb\n{}{base}", set("x86_64", false));
        assert_eq!(digest(&base), digest(&unrelated));
        assert_ne!(digest(&base), digest(&base.replace("guest-1", "guest-2")));
    }

    #[test]
    fn a_partial_or_malformed_set_is_refused() {
        let complete = set("aarch64", false);
        for bad in [
            complete.replace(&line("boot.provenance", "aarch64"), ""),
            complete.clone() + &line("kernel", "aarch64"),
            complete.replacen(&"a1".repeat(32), &"a1".repeat(31), 1),
            complete.replacen(&"a1".repeat(32), &"+1".repeat(32), 1),
            complete.replacen(" 17\n", "\n", 1),
            complete.replacen(" 17\n", " 0\n", 1),
            complete.replacen(" 17\n", " 17 more\n", 1),
            complete.replacen("sha256:", "sha512:", 1),
            complete.replacen("guest-1", "../x", 1),
        ] {
            assert!(read(&bad, false).is_err(), "{bad}");
        }
        assert!(
            read(&complete, true).is_err(),
            "Linux also needs firecracker"
        );
    }

    fn sha256(bytes: &[u8]) -> String {
        let digest = digest(&SHA256, bytes);
        digest.as_ref().iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Why the provenance committed for `arch` does not show that its pinned
    /// files were built from this tree.
    fn stale(pins: &str, arch: GuestArch, committed: &dyn Fn(&str) -> String) -> Vec<String> {
        let Some(guests) = guest_pins(pins, arch, true).unwrap() else {
            return Vec::new();
        };
        let pinned = |file: &str| {
            let pin = guests.files.iter().find(|pin| pin.file == file).unwrap();
            pin.sha256
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        };
        let linux = pins
            .lines()
            .find(|line| line.starts_with("linux "))
            .unwrap();
        let source = linux.split(' ').nth(2).unwrap();
        let source = source.strip_prefix("sha256:").unwrap();
        let kernel = match arch {
            GuestArch::Aarch64 => "Image",
            GuestArch::X86_64 => "vmlinux",
        };
        let mut wrong = Vec::new();
        // The Firecracker published must be out of the archive pinned now.
        let upstream = format!("firecracker/linux-{arch} ");
        let archive = pins.lines().find(|line| line.starts_with(&upstream));
        let archive = archive.and_then(|line| line.split("sha256:").nth(1));
        let text = committed("firecracker.provenance");
        for line in [
            format!("source_sha256={}", archive.unwrap()),
            format!("{}  firecracker", pinned("firecracker")),
        ] {
            if !text.lines().any(|found| found == line) {
                wrong.push(format!("{arch} firecracker.provenance lacks {line}"));
            }
        }
        for guest in ["", "image-"] {
            let name = format!("{guest}boot.provenance");
            let text = committed(&name);
            if sha256(text.as_bytes()) != pinned(&name) {
                wrong.push(format!("{arch} {name} is not the pinned file"));
            }
            let mut expected = vec![
                format!("source_sha256={source}"),
                format!("{}  {kernel}", pinned(&format!("{guest}kernel"))),
                format!(
                    "{}  initramfs.cpio",
                    pinned(&format!("{guest}initramfs.cpio"))
                ),
            ];
            for (file, contents) in SOURCES {
                expected.push(format!("{}  {file}", sha256(contents.as_bytes())));
            }
            wrong.extend(
                expected
                    .iter()
                    .filter(|line| !text.lines().any(|found| found == line.as_str()))
                    .map(|line| format!("{arch} {name} lacks {line}")),
            );
        }
        wrong
    }

    const SOURCES: [(&str, &str); 4] = [
        (
            "guest-init.c",
            include_str!("../../../../tools/boot-bundle/guest-init.c"),
        ),
        (
            "mailbox-app.h",
            include_str!("../../../../tools/boot-bundle/mailbox-app.h"),
        ),
        (
            "build-kernel.sh",
            include_str!("../../../../tools/boot-bundle/build-kernel.sh"),
        ),
        (
            "build-initramfs.sh",
            include_str!("../../../../tools/boot-bundle/build-initramfs.sh"),
        ),
    ];

    #[test]
    fn a_provenance_from_other_sources_is_stale() {
        let built = |init: &str| {
            let mut text = format!(
                "source_sha256={}\n{} Image\n{}  initramfs.cpio\n",
                "cc".repeat(32),
                "a1".repeat(32) + " ",
                "a1".repeat(32),
            );
            for (file, contents) in SOURCES {
                let contents = if file == "guest-init.c" {
                    init
                } else {
                    contents
                };
                text.push_str(&format!("{}  {file}\n", sha256(contents.as_bytes())));
            }
            text
        };
        let pins = |provenance: &str| {
            let files = set("aarch64", true);
            let digest = sha256(provenance.as_bytes());
            let files: String = files
                .lines()
                .map(|line| match line.contains("boot.provenance") {
                    true => format!("{}\n", line.replace(&"a1".repeat(32), &digest)),
                    false => format!("{line}\n"),
                })
                .collect();
            format!(
                "linux 1 sha256:{} signer\nfirecracker/linux-aarch64 1 sha256:{}\n{files}",
                "cc".repeat(32),
                "dd".repeat(32)
            )
        };
        let vmm = |archive: &str| {
            format!(
                "source_sha256={archive}\n{}  firecracker\n",
                "a1".repeat(32)
            )
        };
        let good = vmm(&"dd".repeat(32));
        let check = |text: String, pins: String| {
            stale(&pins, GuestArch::Aarch64, &|name| match name {
                "firecracker.provenance" => good.clone(),
                _ => text.clone(),
            })
        };
        let current = built(SOURCES[0].1);
        assert_eq!(check(current.clone(), pins(&current)), Vec::<String>::new());
        let old = built("an older init");
        assert_eq!(check(old.clone(), pins(&old)).len(), 2);
        assert_eq!(check(current.clone(), pins(&old)).len(), 2);
        // A VMM from another archive than the one pinned now.
        let other = vmm(&"ee".repeat(32));
        let wrong = stale(&pins(&current), GuestArch::Aarch64, &|name| match name {
            "firecracker.provenance" => other.clone(),
            _ => current.clone(),
        });
        assert_eq!(wrong.len(), 1, "{wrong:?}");
    }

    /// Guest sources changed since the guest files were published, as
    /// `SHA-256  NAME`. The Guest files workflow builds only `main`, so a guest
    /// change merges declared here, and the pull request that pins the new files
    /// empties this.
    const UNPUBLISHED: &[&str] = &[
        "b27d906793415288b51604b2c4d411ecca120de064e0371915527919a08c516f  guest-init.c",
        "2bcad7c761261f3a2e700f3957dcf7a53857b3d2bd0f8e5c971c15da39804c54  build-kernel.sh",
    ];

    #[test]
    fn pinned_guest_files_were_built_from_this_tree() {
        let pins = include_str!("../../../../tools/pins.txt");
        let tools = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tools");
        for arch in GuestArch::ALL {
            let mut wrong = stale(pins, arch, &|name| {
                std::fs::read_to_string(format!("{tools}/guest/{arch}/{name}")).unwrap()
            });
            for source in UNPUBLISHED {
                let lacks = format!("boot.provenance lacks {source}");
                let found = wrong.len();
                wrong.retain(|line| !line.ends_with(&lacks));
                // Both guests were built from it, or the entry is left over.
                assert_eq!(
                    found - wrong.len(),
                    2,
                    "update or remove {source} in UNPUBLISHED"
                );
            }
            assert!(
                wrong.is_empty(),
                "publish the guest files again: {wrong:#?}"
            );
        }
    }
}
