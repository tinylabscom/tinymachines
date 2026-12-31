//! Setting a host up from the pinned guest files.

mod pins;

use std::fs;
use std::io;
use std::path::Path;

use pins::GuestPins;
use tm_package::PackageDigest;

/// Starts the first line of a file setup wrote.
const SETUP_MARKER: &str = "# Written by tinymachine setup from sha384:";
/// The first line `tools/seed/builder-install.sh` writes.
const BUILDER_MARKER: &str = "# Written by `just builder`. It is replaced on the next run.";

/// What an existing `owner-build.toml` means for setup.
#[derive(Debug, PartialEq)]
enum State {
    /// Setup wrote it from the pins this program carries.
    Current,
    /// It is missing, or setup wrote it from other pins and nobody edited it.
    Needed,
    /// Someone else's. `builder_is_old` when `just builder` made it from other
    /// guest sources than this program's.
    Theirs { builder_is_old: bool },
}

/// The first line of the file setup writes. `body` is everything it writes
/// after that line, so an edit shows; pack sections are added later and are not
/// part of it.
fn marker(pins: PackageDigest, body: &str) -> String {
    let body = PackageDigest::of(body.trim_end().as_bytes());
    format!("{SETUP_MARKER}{pins}, contents sha384:{body}.")
}

/// Where the pack sections start, or the end of `text`.
fn packs_at(text: &str) -> usize {
    let mut at = 0;
    for line in text.split_inclusive('\n') {
        if line.starts_with("[pack_sources.") {
            break;
        }
        at += line.len();
    }
    at
}

/// The sources a guest is built from, as `guest_sources_digest` in
/// `tools/seed/seal-lib.sh` computes it.
fn guest_sources() -> PackageDigest {
    let mut sources = [
        include_str!("../../../../tools/boot-bundle/guest-init.c"),
        include_str!("../../../../tools/boot-bundle/mailbox-app.h"),
        include_str!("../../../../tools/boot-bundle/build-kernel.sh"),
        include_str!("../../../../tools/boot-bundle/build-initramfs.sh"),
    ]
    .concat();
    for line in include_str!("../../../../tools/pins.txt").lines() {
        if line.starts_with("linux ") {
            sources.push_str(line);
            sources.push('\n');
        }
    }
    PackageDigest::of(sources.as_bytes())
}

fn state(config: &Path, pins: &GuestPins, sources: PackageDigest) -> io::Result<State> {
    let text = match fs::read_to_string(config) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(State::Needed),
        result => result?,
    };
    let (first, rest) = text.split_once('\n').unwrap_or((&text, ""));
    let written_for = first
        .strip_prefix(SETUP_MARKER)
        .and_then(|words| words.split_once(','))
        .and_then(|(digest, _)| digest.parse::<PackageDigest>().ok())
        .filter(|&digest| marker(digest, &rest[..packs_at(rest)]) == first);
    Ok(match written_for {
        Some(digest) if digest == pins.digest => State::Current,
        Some(_) => State::Needed,
        None => State::Theirs {
            builder_is_old: first == BUILDER_MARKER
                && rest.lines().next() != Some(&format!("# guest sources sha384:{sources}")),
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn pins() -> GuestPins {
        GuestPins {
            files: Vec::new(),
            digest: PackageDigest::of(b"these pins"),
        }
    }

    fn own(pins: PackageDigest, body: &str) -> String {
        format!("{}\n{body}", marker(pins, body))
    }

    #[test]
    fn only_a_missing_or_unedited_setup_file_for_other_pins_is_replaced() {
        let dir = std::env::temp_dir().join(format!("tm-state-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let config = dir.join("owner-build.toml");
        let sources = guest_sources();
        let of = |text: &str| {
            fs::write(&config, text).unwrap();
            state(&config, &pins(), sources).unwrap()
        };
        let body = "workload_base = \"a\"\n";
        let packs = "\n[pack_sources.python]\narchive = 'p'\n";
        let current = own(pins().digest, body);
        let older = own(PackageDigest::of(b"older pins"), body);
        let builder = "# Written by `just builder`. It is replaced on the next run.\n";

        assert_eq!(
            state(&dir.join("none"), &pins(), sources).unwrap(),
            State::Needed
        );
        assert_eq!(of(&current), State::Current);
        assert_eq!(of(&older), State::Needed);
        assert_eq!(of(&format!("{current}{packs}")), State::Current);
        assert_eq!(of(&format!("{older}{packs}")), State::Needed);
        let theirs = State::Theirs {
            builder_is_old: false,
        };
        assert_eq!(of(&current.replace("\"a\"", "\"b\"")), theirs);
        assert_eq!(of(&older.replace("\"a\"", "\"b\"")), theirs);
        assert_eq!(of("workload_base = \"a\"\n"), theirs);
        assert_eq!(of("# Written by tinymachine setup from sha384:x\n"), theirs);
        assert_eq!(
            of(&format!(
                "{builder}# guest sources sha384:{sources}\n{body}"
            )),
            theirs
        );
        assert_eq!(
            of(&format!("{builder}{body}")),
            State::Theirs {
                builder_is_old: true
            }
        );
        fs::remove_dir_all(dir).unwrap();
    }
}
