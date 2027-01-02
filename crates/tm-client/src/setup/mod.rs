//! Setting a host up from the pinned guest files.

mod pins;

use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use aws_lc_rs::digest::{SHA256, digest};
use pins::GuestPins;
use tm_package::{GuestArch, PackageDigest};
use tm_runtime::boot;

use crate::Operation;
use crate::local::{self, record_in};
use crate::packs::locked_config;

/// Starts the first line of a file setup wrote.
const SETUP_MARKER: &str = "# Written by tinymachine setup from sha384:";
/// The first line `tools/seed/builder-install.sh` writes.
const BUILDER_MARKER: &str = "# Written by `just builder`. It is replaced on the next run.";

/// How to get a configuration without setup, ending the reason a download failed.
const WITHOUT_SETUP: &str = if cfg!(target_os = "macos") {
    "`just builder` in a TinyMachines checkout sets up without it"
} else {
    "`just run` in a TinyMachines checkout makes a configuration in .fixtures/run without it: \
     set TINYMACHINES_HOME to that"
};

/// What an existing `owner-build.toml` means for setup.
#[derive(Debug, PartialEq)]
enum State {
    /// Setup wrote it from the pins this program carries.
    Current,
    /// It is missing, or setup wrote it from other pins and nobody edited it.
    Needed,
    /// Someone else's. `old` when `just builder` made it from other guest
    /// sources than this program's, or setup from other pins before an edit.
    Theirs { old: bool },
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
        .and_then(|(digest, _)| digest.parse::<PackageDigest>().ok());
    Ok(match written_for {
        Some(digest) if marker(digest, &rest[..packs_at(rest)]) != first => State::Theirs {
            old: digest != pins.digest,
        },
        Some(digest) if digest == pins.digest => State::Current,
        Some(_) => State::Needed,
        None => State::Theirs {
            old: first == BUILDER_MARKER
                && rest.lines().next() != Some(&format!("# guest sources sha384:{sources}")),
        },
    })
}

/// Writes the file at a URL, of at most that many bytes.
type Download<'a> = &'a dyn Fn(&str, u64, &mut dyn Write) -> io::Result<()>;

/// Set up the host whose configuration is `config` from `pins`: download the
/// guest files, sign three bases over them with this host's own key and write
/// the configuration last. Does nothing when that configuration is current or
/// someone else's. Records under `home`, or under the environment's root.
///
/// # Errors
/// Refuses a file that is not the pinned one, a failed download, signing or
/// write, and a setup that cannot be recorded. The configuration is then left
/// as it was.
fn set_up(
    home: Option<&Path>,
    config: &Path,
    pins: &GuestPins,
    download: Download,
    announce: &mut dyn FnMut(&str, u64),
) -> io::Result<()> {
    let result = replace(home, config, pins, download, announce);
    if let Err(error) = &result {
        // The setup's own error matters more than a log that cannot take this.
        let _ = record_in(
            home,
            Operation::HostSetUp {
                pins: pins.digest.to_string(),
                config: None,
                refused: Some(error.to_string()),
            },
        );
    }
    result
}

fn replace(
    home: Option<&Path>,
    config: &Path,
    pins: &GuestPins,
    download: Download,
    announce: &mut dyn FnMut(&str, u64),
) -> io::Result<()> {
    let root = config.parent().ok_or_else(|| io::Error::other("no home"))?;
    let builder = root.join("builder");
    local::private_root_in(&builder, home.is_some())?;
    // One setup at a time, and no `package install` beside it.
    let turn = File::create(builder.join("setup.lock"))?;
    turn.lock()?;
    let _held = match locked_config(config) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        held => Some(held?),
    };
    if state(config, pins, guest_sources())? != State::Needed {
        return Ok(());
    }
    let old = read_or_empty(config)?;
    // Deleting either withdraws the trust, which only the owner can give again.
    // Without a configuration this is a setup that was interrupted.
    for file in ["boot.der", "boot-trust.toml"] {
        let file = builder.join(file);
        if !old.is_empty() && fs::symlink_metadata(&file).is_err() {
            return Err(io::Error::other(format!(
                "{} is gone, so setup will not trust a key in its place; move {} away to set \
                 up anew",
                file.display(),
                config.display()
            )));
        }
    }
    let files = fetch(pins, download, announce)?;
    let key = boot_key(home, &builder)?;

    let name = pins.digest.to_string();
    let new = builder.join(format!(".new-{name}"));
    remove_dir(&new)?;
    local::private_dir(&new)?;
    let body = body(home, &new, &name, pins.arch, &key, &files)?;
    // No configuration names this folder, or setup would not be needed.
    remove_dir(&builder.join(&name))?;
    fs::rename(&new, builder.join(&name))?;
    crate::sync_directory(&builder)?;

    let mut text = format!("{}\n{body}", marker(pins.digest, &body));
    let packs = &old[packs_at(&old)..];
    if !packs.is_empty() {
        text = format!("{text}\n{packs}");
    }
    let pending = root.join(".owner-build.toml.new");
    match fs::remove_file(&pending) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    local::publish(&pending, text.as_bytes())?;
    // Fails closed: a key that does not match the kept trust stops here.
    tm_build::check_image_base(&pending).map_err(io::Error::other)?;
    // Editors and `just builder` take no lock.
    if read_or_empty(config)? != old {
        return Err(io::Error::other(format!(
            "{} changed while setting up, so it was left as it is",
            config.display()
        )));
    }
    record_in(
        home,
        Operation::HostSetUp {
            pins: name.clone(),
            config: Some(PackageDigest::of(text.as_bytes()).to_string()),
            refused: None,
        },
    )?;
    if old.is_empty() {
        // Fails rather than replaces a file made since the check above.
        fs::hard_link(&pending, config)?;
        let _ = fs::remove_file(&pending);
    } else {
        fs::rename(&pending, config)?;
    }
    crate::sync_directory(root)?;
    // The new configuration is live: what is left over only takes disk space.
    let _ = remove_older(&builder, &name, &old);
    Ok(())
}

fn read_or_empty(path: &Path) -> io::Result<String> {
    match fs::read_to_string(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(String::new()),
        text => text,
    }
}

/// Every pinned file, in memory, each checked before anything reads it.
fn fetch(
    pins: &GuestPins,
    download: Download,
    announce: &mut dyn FnMut(&str, u64),
) -> io::Result<Vec<(&'static str, Vec<u8>)>> {
    for pin in &pins.files {
        announce(&pin.url, pin.len);
    }
    pins.files
        .iter()
        .map(|pin| {
            let mut bytes = Vec::new();
            download(&pin.url, pin.len, &mut bytes)
                .and_then(|()| {
                    let same = bytes.len() as u64 == pin.len
                        && digest(&SHA256, &bytes).as_ref() == pin.sha256;
                    same.then_some(())
                        .ok_or_else(|| io::Error::other("it is not the pinned file"))
                })
                .map_err(|error| {
                    io::Error::other(format!(
                        "cannot download {}: {error}; {WITHOUT_SETUP}",
                        pin.url
                    ))
                })?;
            Ok((pin.file, bytes))
        })
        .collect()
}

/// The boot signing key `just builder` would use, and its trust, each made
/// once. A new key at an accepted trust generation is refused, so both are kept.
fn boot_key(home: Option<&Path>, builder: &Path) -> io::Result<Vec<u8>> {
    let path = builder.join("boot.der");
    let key = match local::private_file(&path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let key = crate::generate_key().map_err(io::Error::other)?;
            let signer = crate::Signer::load(&key).map_err(io::Error::other)?;
            record_in(
                home,
                Operation::KeyCreated {
                    public_key: PackageDigest::of(signer.public_key()).to_string(),
                    storage: signer.storage().into(),
                },
            )?;
            local::publish(&path, &key)?;
            key
        }
        key => key?,
    };
    let signer = crate::Signer::load(&key).map_err(io::Error::other)?;
    local::enroll_own(
        home,
        &builder.join("boot-trust.toml"),
        "boot-fixture",
        &signer,
    )?;
    Ok(key)
}

/// Sign the bases into `folder`, which will be `builder/<name>`, and give the
/// configuration that selects them: what `just builder` writes, without the
/// builder.
fn body(
    home: Option<&Path>,
    folder: &Path,
    name: &str,
    arch: GuestArch,
    key: &[u8],
    files: &[(&str, Vec<u8>)],
) -> io::Result<String> {
    let file = |wanted: &str| {
        files
            .iter()
            .find(|(file, _)| *file == wanted)
            .map(|(_, bytes)| bytes.as_slice())
            .ok_or_else(|| io::Error::other(format!("{wanted} is not pinned")))
    };
    let trust = "snapshot = \"builder/boot-trust.toml\"\npublisher = \"boot-fixture\"\n\
                 minimum_generation = 1\n";
    // A base that mounts disk packs takes no program without a pack, so it is
    // not the default. Packs hold ordinary programs, so `disk-packs` has the same
    // guest as `image`, which runs programs on a container image.
    let mut pinned = Vec::new();
    for (base, guest, mounts) in [
        ("fixture", "", false),
        ("disk-packs", "image-", true),
        ("image", "image-", true),
    ] {
        let seal = if mounts {
            boot::seal_fixture_with_software_mount
        } else {
            boot::seal_fixture_for
        };
        let archive = seal(
            arch,
            file(&format!("{guest}kernel"))?,
            file(&format!("{guest}initramfs.cpio"))?,
            PackageDigest::of(file(&format!("{guest}boot.provenance"))?),
            key,
        )
        .map_err(io::Error::other)?;
        let pin = boot::digest(&archive).map_err(io::Error::other)?;
        record_in(
            home,
            Operation::BootSealed {
                boot: pin.to_string(),
            },
        )?;
        local::publish(&folder.join(format!("{base}.boot")), &archive)?;
        pinned.push(pin);
    }
    let dir = format!("builder/{name}");
    let mut body = format!(
        "boot_signing_key = \"builder/boot.der\"\nworkload_base = \"{dir}/fixture.boot\"\n\
         workload_base_pin = \"{}\"\n\n[workload_base_trust]\n{trust}\n\
         [prepared_base_trust]\n{trust}",
        pinned[0]
    );
    for (base, pin) in ["disk-packs", "image"].into_iter().zip(&pinned[1..]) {
        let _ = write!(
            body,
            "\n[custom_bases.{base}]\narchive = \"{dir}/{base}.boot\"\npin = \"{pin}\"\n\n\
             [custom_bases.{base}.trust]\n{trust}"
        );
    }
    if let Ok(vmm) = file("firecracker") {
        let path = folder.join("firecracker");
        local::publish(&path, vmm)?;
        fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
        let _ = write!(
            body,
            "\n[firecracker]\nprogram = \"{dir}/firecracker\"\nsha384 = \"{}\"\n",
            PackageDigest::of(vmm)
        );
    }
    Ok(body)
}

fn remove_dir(path: &Path) -> io::Result<()> {
    match fs::remove_dir_all(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

/// Remove setup's folders that neither the new configuration nor the one it
/// replaced names; a run in progress may still use the latter's.
fn remove_older(builder: &Path, new: &str, old: &str) -> io::Result<()> {
    for entry in fs::read_dir(builder)? {
        let path: PathBuf = entry?.path();
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        let digest = name.strip_prefix(".new-").unwrap_or(name);
        if digest.parse::<PackageDigest>().is_ok() && name != new && !old.contains(name) {
            remove_dir(&path)?;
        }
    }
    Ok(())
}

/// Set this host up if `config` is missing or setup wrote it for other guest
/// files. Returns a warning when `just builder` made it from older sources than
/// this program's guest files. Does nothing before any guest file is pinned.
///
/// # Errors
/// Refuses a host that cannot start a VM, before downloading anything, and
/// whatever setup refuses. The configuration is then left as it was.
pub fn ensure_set_up(
    config: &Path,
    announce: &mut dyn FnMut(&str, u64),
) -> io::Result<Option<&'static str>> {
    ensure(
        local::chosen_home().as_deref(),
        config,
        include_str!("../../../../tools/pins.txt"),
        &|| {
            let ready = crate::Client::local().doctor(None);
            ready.map(drop).map_err(io::Error::other)
        },
        &tm_runtime::fetch::download,
        announce,
    )
}

fn ensure(
    home: Option<&Path>,
    config: &Path,
    pins: &str,
    can_run: &dyn Fn() -> io::Result<()>,
    download: Download,
    announce: &mut dyn FnMut(&str, u64),
) -> io::Result<Option<&'static str>> {
    let linux = cfg!(target_os = "linux");
    let host = crate::image::host().map_err(io::Error::other)?;
    let Some(pins) = pins::guest_pins(pins, host, linux)? else {
        return Ok(None);
    };
    match state(config, &pins, guest_sources())? {
        State::Current => {}
        State::Theirs { old } => {
            return Ok(old.then_some(
                "the machine bases in owner-build.toml come from older guest files than this \
                 tinymachine's and will not be updated; run `just builder` again if it made them, \
                 or move the file away to set up again",
            ));
        }
        State::Needed => {
            can_run()?;
            set_up(home, config, &pins, download, announce)?;
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn pins() -> GuestPins {
        GuestPins {
            arch: crate::image::host().unwrap(),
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
        let theirs = State::Theirs { old: false };
        assert_eq!(of(&current.replace("\"a\"", "\"b\"")), theirs);
        // Edited, and so left alone, but a run says it is behind.
        assert_eq!(
            of(&older.replace("\"a\"", "\"b\"")),
            State::Theirs { old: true }
        );
        assert_eq!(of("workload_base = \"a\"\n"), theirs);
        assert_eq!(of("# Written by tinymachine setup from sha384:x\n"), theirs);
        assert_eq!(
            of(&format!(
                "{builder}# guest sources sha384:{sources}\n{body}"
            )),
            theirs
        );
        assert_eq!(of(&format!("{builder}{body}")), State::Theirs { old: true });
        fs::remove_dir_all(dir).unwrap();
    }

    use std::io::Write;
    use std::path::PathBuf;

    use aws_lc_rs::digest::{SHA256, digest};
    use pins::Pin;

    use crate::Operation;
    use crate::local::Evidence;

    const LINUX: [&str; 7] = [
        "kernel",
        "initramfs.cpio",
        "boot.provenance",
        "image-kernel",
        "image-initramfs.cpio",
        "image-boot.provenance",
        "firecracker",
    ];

    /// Pins whose files hold their own name, then `version`.
    fn release(version: &str) -> GuestPins {
        let files = LINUX
            .iter()
            .map(|&file| {
                let body = format!("{file} {version}");
                let url = format!("https://releases.test/{version}/{file}");
                Pin {
                    file,
                    url,
                    sha256: digest(&SHA256, body.as_bytes())
                        .as_ref()
                        .try_into()
                        .unwrap(),
                    len: body.len() as u64,
                }
            })
            .collect();
        GuestPins {
            arch: crate::image::host().unwrap(),
            files,
            digest: PackageDigest::of(version.as_bytes()),
        }
    }

    fn serve(url: &str, _: u64, out: &mut dyn Write) -> io::Result<()> {
        let mut words = url.rsplit('/');
        let (file, version) = (words.next().unwrap(), words.next().unwrap());
        write!(out, "{file} {version}")
    }

    struct Home(PathBuf);

    impl Drop for Home {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    impl Home {
        fn new(label: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("tm-setup-{}-{label}", std::process::id()));
            crate::local::private_dir(&dir).unwrap();
            Self(dir)
        }

        fn config(&self) -> PathBuf {
            self.0.join("owner-build.toml")
        }

        fn run(&self, pins: &GuestPins, download: Download) -> io::Result<()> {
            set_up(
                Some(&self.0),
                &self.config(),
                pins,
                download,
                &mut |_, _| {},
            )
        }

        fn text(&self) -> String {
            fs::read_to_string(self.config()).unwrap()
        }

        fn read(&self, file: &str) -> Vec<u8> {
            fs::read(self.0.join("builder").join(file)).unwrap()
        }

        fn folder(&self, pins: &GuestPins) -> PathBuf {
            self.0.join("builder").join(pins.digest.to_string())
        }

        fn operations(&self) -> Vec<Operation> {
            let evidence = Evidence::open_in(Some(&self.0)).unwrap();
            let signer = crate::Signer::load(&evidence.key).unwrap();
            crate::read_operations(&evidence.root, signer.public_key())
                .unwrap()
                .entries
                .into_iter()
                .map(|(_, operation)| operation)
                .collect()
        }
    }

    #[test]
    fn a_fresh_home_is_set_up_and_recorded() {
        let (home, pins) = (Home::new("fresh"), release("1"));
        let mut announced = Vec::new();
        set_up(
            Some(&home.0),
            &home.config(),
            &pins,
            &serve,
            &mut |url, len| {
                announced.push((url.to_owned(), len));
            },
        )
        .unwrap();
        assert_eq!(announced.len(), 7);
        assert_eq!(announced[0], ("https://releases.test/1/kernel".into(), 8));
        tm_build::check_image_base(&home.config()).unwrap();
        for base in ["fixture", "disk-packs", "image"] {
            assert!(home.folder(&pins).join(format!("{base}.boot")).is_file());
        }
        // Ordinary programs, in a pack too, need the image guest's `epoll` and `futex`.
        let disks = home.read(&format!("{}/disk-packs.boot", pins.digest));
        assert!(disks.windows(14).any(|bytes| bytes == b"image-kernel 1"));
        assert_eq!(
            home.read(&format!("{}/firecracker", pins.digest)),
            b"firecracker 1"
        );
        assert!(home.text().contains("[firecracker]"));
        assert_eq!(
            state(&home.config(), &pins, guest_sources()).unwrap(),
            State::Current
        );
        let operations = home.operations();
        assert_eq!(
            operations.last().unwrap(),
            &Operation::HostSetUp {
                pins: pins.digest.to_string(),
                config: Some(PackageDigest::of(home.text().as_bytes()).to_string()),
                refused: None,
            }
        );
        let sealed = operations
            .iter()
            .filter(|op| matches!(op, Operation::BootSealed { .. }));
        assert_eq!(sealed.count(), 3);
        assert!(
            operations
                .iter()
                .any(|op| matches!(op, Operation::KeyCreated { .. }))
        );
    }

    #[test]
    fn a_failed_setup_is_recorded_changes_nothing_and_can_be_rerun() {
        let (home, old, new) = (Home::new("failed"), release("1"), release("2"));
        home.run(&old, &serve).unwrap();
        let before = home.text();
        let other =
            |url: &str, len: u64, out: &mut dyn Write| serve(&url.replace("/2/", "/3/"), len, out);
        let short = |_: &str, _: u64, out: &mut dyn Write| out.write_all(b"k");
        let long = |url: &str, len: u64, out: &mut dyn Write| {
            serve(url, len, out)?;
            out.write_all(b"more")
        };
        let proxy = |_: &str, _: u64, _: &mut dyn Write| Err(io::Error::other("unreachable"));
        for download in [&other as Download, &short, &long, &proxy] {
            let error = home.run(&new, download).unwrap_err().to_string();
            assert!(error.contains("https://releases.test/2/kernel"), "{error}");
            assert!(error.ends_with(WITHOUT_SETUP), "{error}");
            assert_eq!(home.text(), before);
            assert!(matches!(
                home.operations().last().unwrap(),
                Operation::HostSetUp {
                    config: None,
                    refused: Some(_),
                    ..
                }
            ));
        }
        // What a full disk does: a file of the new folder cannot be written.
        fs::write(home.folder(&new), "in the way").unwrap();
        home.run(&new, &serve).unwrap_err();
        assert_eq!(home.text(), before);
        fs::remove_file(home.folder(&new)).unwrap();
        home.run(&new, &serve).unwrap();
        tm_build::check_image_base(&home.config()).unwrap();
    }

    #[test]
    fn new_pins_keep_keys_packs_and_one_older_folder() {
        let home = Home::new("upgrade");
        let [one, two, three] = ["1", "2", "3"].map(release);
        home.run(&one, &serve).unwrap();
        let key = home.read("boot.der");
        let pin = "0".repeat(96);
        let packs = format!(
            "\n[pack_sources.python]\narchive = 'packs/p.tinypack'\narchive_pin = '{pin}'\n\n\
             [pack_sources.python.trust]\nsnapshot = 'packs/p-trust.toml'\npublisher = 'p'\n\
             minimum_generation = 1\n"
        );
        fs::write(home.config(), home.text() + &packs).unwrap();
        home.run(&two, &serve).unwrap();
        assert!(home.text().ends_with(packs.trim_start()), "{}", home.text());
        assert!(home.folder(&one).is_dir(), "a run may still be using it");
        home.run(&three, &serve).unwrap();
        assert!(!home.folder(&one).exists());
        assert!(home.folder(&two).is_dir());
        // Back again, as when two versions of the program take turns.
        home.run(&two, &serve).unwrap();
        assert!(home.folder(&three).is_dir());
        assert_eq!(home.read("boot.der"), key);
        tm_build::check_image_base(&home.config()).unwrap();
    }

    #[test]
    fn a_key_left_without_its_trust_is_kept() {
        let (home, pins) = (Home::new("key"), release("1"));
        home.run(&pins, &serve).unwrap();
        let key = home.read("boot.der");
        fs::remove_file(home.0.join("builder/boot-trust.toml")).unwrap();
        fs::remove_file(home.config()).unwrap();
        home.run(&pins, &serve).unwrap();
        assert_eq!(home.read("boot.der"), key);
        tm_build::check_image_base(&home.config()).unwrap();
    }

    #[test]
    fn a_configuration_of_the_owners_is_left_alone() {
        let home = Home::new("theirs");
        fs::write(home.config(), "workload_base = 'mine'\n").unwrap();
        home.run(&release("1"), &|_, _, _| panic!("downloaded"))
            .unwrap();
        assert_eq!(home.text(), "workload_base = 'mine'\n");
    }

    #[test]
    fn nothing_is_written_when_the_setup_cannot_be_recorded() {
        let (home, pins) = (Home::new("unrecorded"), release("1"));
        let log = home.0.join("state/evidence/operations.log");
        Evidence::open_in(Some(&home.0)).unwrap();
        fs::remove_file(&log).unwrap();
        fs::create_dir(&log).unwrap();
        home.run(&pins, &serve).unwrap_err();
        assert!(!home.config().exists());
    }

    #[test]
    fn two_runs_at_once_set_up_once() {
        let (home, pins) = (Home::new("together"), release("1"));
        let downloads = std::sync::atomic::AtomicUsize::new(0);
        std::thread::scope(|scope| {
            let run = || {
                home.run(&pins, &|url, len, out| {
                    downloads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    serve(url, len, out)
                })
                .unwrap();
            };
            scope.spawn(run);
            scope.spawn(run);
        });
        assert_eq!(downloads.into_inner(), 7);
    }

    fn pin_lines() -> String {
        // The machine running this, which is not always the Mac's guest.
        let arch = std::env::consts::ARCH;
        LINUX
            .iter()
            .map(|file| format!("guest/{file}-{arch} guest-1 sha256:{} 1\n", "0".repeat(64)))
            .collect()
    }

    fn ensured(
        home: &Home,
        pins: &str,
        can_run: &dyn Fn() -> io::Result<()>,
    ) -> io::Result<Option<&'static str>> {
        let download: Download = &|url, _, _| Err(io::Error::other(format!("downloaded {url}")));
        ensure(
            Some(&home.0),
            &home.config(),
            pins,
            can_run,
            download,
            &mut |_, _| {},
        )
    }

    #[test]
    fn nothing_happens_without_pins_and_nothing_downloads_without_a_backend() {
        let home = Home::new("ensure");
        let unable = || Err(io::Error::other("no entitlement"));
        // Nothing is published yet: runs behave as before.
        assert_eq!(
            ensured(&home, "linux 1 sha256:aa x\n", &unable).unwrap(),
            None
        );
        let error = ensured(&home, &pin_lines(), &unable).unwrap_err();
        assert_eq!(error.to_string(), "no entitlement");
        assert!(!home.config().exists() && !home.0.join("builder").exists());
        let error = ensured(&home, &pin_lines(), &|| Ok(())).unwrap_err();
        assert!(error.to_string().contains("downloaded https://"), "{error}");
        let file = format!("-{}", std::env::consts::ARCH);
        assert!(error.to_string().contains(&file), "{error}");
    }

    #[test]
    fn an_old_just_builder_configuration_is_warned_about_and_left() {
        let home = Home::new("old-builder");
        let marker = "# Written by `just builder`. It is replaced on the next run.\n";
        fs::write(home.config(), marker).unwrap();
        let checked = || panic!("checked the backend");
        let warning = ensured(&home, &pin_lines(), &checked).unwrap().unwrap();
        assert!(warning.contains("just builder"), "{warning}");
        assert_eq!(home.text(), marker);
    }

    #[test]
    fn the_builder_script_and_the_program_agree_on_the_sources() {
        let repo = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
        let script = ". \"$1/tools/seed/seal-lib.sh\"; guest_sources_digest \"$1\"";
        let run = std::process::Command::new("bash")
            .args(["-c", script, "-", repo])
            .output()
            .unwrap();
        let printed = String::from_utf8(run.stdout).unwrap();
        assert_eq!(printed.trim(), guest_sources().to_string());
    }

    #[test]
    fn withdrawn_trust_is_not_enrolled_again() {
        for gone in ["boot-trust.toml", "boot.der"] {
            let (home, old, new) = (Home::new(gone), release("1"), release("2"));
            home.run(&old, &serve).unwrap();
            let before = home.text();
            fs::remove_file(home.0.join("builder").join(gone)).unwrap();
            let error = home.run(&new, &|_, _, _| panic!("downloaded")).unwrap_err();
            assert!(error.to_string().contains(gone), "{error}");
            assert_eq!(home.text(), before);
            assert!(!home.0.join("builder").join(gone).exists());
        }
    }

    #[test]
    fn a_configuration_written_during_the_download_is_kept() {
        let (old, new) = (release("1"), release("2"));
        for (label, configured) in [("appears", false), ("changes", true)] {
            let home = Home::new(label);
            if configured {
                home.run(&old, &serve).unwrap();
            }
            let mine = "workload_base = 'mine'\n";
            let error = home
                .run(&new, &|url, len, out| {
                    fs::write(home.config(), mine).unwrap();
                    serve(url, len, out)
                })
                .unwrap_err();
            assert!(error.to_string().contains("changed while"), "{error}");
            assert_eq!(home.text(), mine);
        }
    }

    #[test]
    fn a_folder_that_cannot_be_removed_does_not_fail_the_setup() {
        let (home, pins) = (Home::new("cleanup"), release("1"));
        crate::local::private_dir(&home.0.join("builder")).unwrap();
        let stuck = PackageDigest::of(b"long ago").to_string();
        fs::write(home.0.join("builder").join(stuck), "a file").unwrap();
        home.run(&pins, &serve).unwrap();
        assert!(matches!(
            home.operations().last().unwrap(),
            Operation::HostSetUp { refused: None, .. }
        ));
    }

    /// Run `function` of `tools/seed/seal-lib.sh` on `config`.
    fn shell(function: &str, config: &Path) -> bool {
        let repo = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
        let script = format!(". \"$1/tools/seed/seal-lib.sh\"; {function} \"$2\"");
        std::process::Command::new("bash")
            .args(["-c", &script, "-", repo])
            .arg(config)
            .status()
            .unwrap()
            .success()
    }

    #[test]
    fn the_scripts_replace_only_what_setup_wrote_and_nobody_edited() {
        let home = Home::new("shell");
        assert!(shell("needs_builder", &home.config()), "nothing there");
        home.run(&release("1"), &serve).unwrap();
        let written = home.text();
        let packs = "\n[pack_sources.python]\narchive = 'p'\n";
        for unedited in [written.clone(), format!("{written}{packs}")] {
            fs::write(home.config(), unedited).unwrap();
            assert!(shell("unedited_setup_config", &home.config()));
            assert!(shell("needs_builder", &home.config()));
        }
        for other in [
            written.replace("generation = 1", "generation = 2"),
            format!("{written}[custom_bases.mine]\n"),
            "workload_base = 'mine'\n".to_owned(),
        ] {
            fs::write(home.config(), other).unwrap();
            assert!(!shell("unedited_setup_config", &home.config()));
            assert!(!shell("needs_builder", &home.config()));
        }
    }

    #[test]
    fn the_builder_script_does_not_enroll_withdrawn_trust_again() {
        for gone in ["boot-trust.toml", "boot.der"] {
            let home = Home::new(&format!("script-{gone}"));
            home.run(&release("1"), &serve).unwrap();
            fs::remove_file(home.0.join("builder").join(gone)).unwrap();
            assert!(!shell("needs_builder", &home.config()), "no long build");
            let script = concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../tools/seed/builder-install.sh"
            );
            let run = std::process::Command::new("bash")
                .arg(script)
                .args([&home.0, &home.0])
                .arg("/usr/bin/true")
                .output()
                .unwrap();
            let said = String::from_utf8_lossy(&run.stderr);
            assert!(!run.status.success() && said.contains("withdraw"), "{said}");
            assert!(!home.0.join("builder").join(gone).exists());
        }
    }
}
