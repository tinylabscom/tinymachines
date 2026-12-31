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
    Ok(Some(GuestPins {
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
}
