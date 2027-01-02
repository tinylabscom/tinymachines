//! Sealing a pulled image into a machine under this user's own keys.

use std::fs::{self, File};
use std::io;
use std::path::Path;

use tm_oci::Image;
use tm_runtime::disk::Tree;
use tm_runtime::input::{check_pack, pack_claims};

use crate::kept::{self, Kept, replace};
use crate::local::{LocalTree, chosen_home, enroll_own, invalid, keep, own_key, root_in};
use crate::{
    BuildEvidenceError, Client, GuestArch, GuestTarget, ImageRoot, MachineFile, PackContents,
    PackSeal, PackageDigest, Program, ProgramSelection, TrustSource,
};
/// The publisher name of the images this user pulled.
const PUBLISHER: &str = "local-image";
/// The guest finds an image's disk by this name.
const NAME: &str = "root";
/// Every pack states a version. An image is told apart by its disk's digest.
const VERSION: &str = "1";

const _: () = assert!(tm_oci::MAX_DISK == tm_package::pack::MAX_SOFTWARE_DISK_BYTES);

impl Client {
    /// Seal a pulled image into a machine for this host, on the base `image` of
    /// `owner_config`.
    ///
    /// The disk is signed with this user's image key and the machine with this
    /// user's application key, both made on first use. The signed disk and the
    /// machine are kept beside the image's own disk. The machine is used again
    /// until something it was made from changes, and is in use while the returned
    /// file is open. Launching it verifies it.
    ///
    /// # Errors
    /// Refuses what [`Client::seal_program`] does, and cached files that changed
    /// after they were signed.
    pub fn seal_image(
        &self,
        image: &Image,
        owner_config: &Path,
    ) -> Result<(MachineFile, File), BuildEvidenceError> {
        let home = self.home.clone().or_else(chosen_home);
        let home = home.as_deref();
        key_not_lost(home).map_err(BuildEvidenceError::Image)?;
        let (keys, key, signer) = own_key(home, "image").map_err(BuildEvidenceError::Image)?;
        let trust = keys.join("image.trust");
        enroll_own(home, &trust, PUBLISHER, &signer).map_err(BuildEvidenceError::Image)?;
        let (_, app_key, _) = own_key(home, "app").map_err(BuildEvidenceError::Image)?;

        // Another run of this image waits here, then finds what this one made.
        let turn = File::open(&image.disk).map_err(BuildEvidenceError::Image)?;
        turn.lock().map_err(BuildEvidenceError::Image)?;
        let pack = image.disk.with_file_name("root.tinypack");
        let kept = Kept {
            record: image.disk.with_file_name("machine.json"),
            pack: Some(pack.clone()),
        };
        // The record keeps paths, which the next run may read from elsewhere.
        let owner_config = fs::canonicalize(owner_config).map_err(BuildEvidenceError::Io)?;
        // Read before building, so that a change made meanwhile builds again.
        let inputs =
            image_inputs(image, &owner_config, [&key, &app_key]).map_err(BuildEvidenceError::Io)?;
        if let Some(reused) = kept.reuse(&owner_config, inputs)? {
            return Ok(reused);
        }
        let archive = pack;
        let key_id = PackageDigest::of(signer.public_key().as_slice());
        let pin = self.signed_disk(&image.disk, &archive, &key, key_id)?;
        let sealed = tm_build::seal_program(
            Program::Bytes(&image.record),
            &owner_config,
            ProgramSelection {
                image_root: Some(ImageRoot {
                    archive: &archive,
                    pin,
                    trust: &trust,
                    publisher: PUBLISHER,
                }),
                app_signing_key: Some(&app_key),
                ..ProgramSelection::default()
            },
        )
        .map_err(|error| blame(error, &archive, &trust))?;
        let mut sealed = self.sealed(sealed)?;
        let dir = image.disk.parent().unwrap_or(Path::new("."));
        let path = dir.join(format!("{}.tinymachine", sealed.application));
        let in_use = keep(dir, &path, |file| sealed.write_archive(file).map(drop))
            .map_err(BuildEvidenceError::Image)?;
        let machine = MachineFile {
            memory_mib: sealed.launch_memory_mib(),
            archive: path,
            application: sealed.application,
            base: sealed.base,
            input_base: sealed.input_base,
            base_trust: sealed.base_trust,
            pack_trust: sealed.pack_trust,
        };
        // Only saves the next run the work, so failing to is no reason to stop.
        let _ = kept.remember(inputs, &machine);
        Ok((machine, in_use))
    }

    /// The digest of the pack at `archive`, which holds `disk` and says that the
    /// key `key_id` signed it. Any other pack there is replaced. Whoever uses it
    /// still has to verify the signature.
    fn signed_disk(
        &self,
        disk: &Path,
        archive: &Path,
        key: &[u8],
        key_id: PackageDigest,
    ) -> Result<PackageDigest, BuildEvidenceError> {
        let host = host()?;
        let file = File::open(disk).map_err(BuildEvidenceError::Image)?;
        if let Ok((claims, pin)) = pack_claims(archive)
            && claims.publisher.key_id == key_id
            && claims.publisher.name == PUBLISHER
            && claims.name == NAME
            && claims.target == GuestTarget::fixture(host)
            && let Some(signed) = claims.software_disk
        {
            let len = file.metadata().map_err(BuildEvidenceError::Image)?.len();
            // Signing again would sign whatever changed the disk.
            if len != signed.len.get()
                || Tree::of(&file, len)
                    .map_err(BuildEvidenceError::Image)?
                    .root()
                    != signed.digest
            {
                return Err(changed(archive));
            }
            return Ok(pin);
        }
        // This trusts the private cache as the pull left it, disk and record: nothing
        // here checks them against the image's digest.
        let mut sealed = self.seal_pack(
            &PackSeal {
                name: NAME,
                publisher: PUBLISHER,
                version: VERSION,
                arch: host,
                contents: PackContents::SoftwareDisk(disk),
                resources: Default::default(),
                mailbox: None,
                applications: &[],
            },
            key,
        )?;
        replace(archive, |file| sealed.write(file)).map_err(BuildEvidenceError::Image)
    }
}

fn image_inputs(image: &Image, config: &Path, keys: [&[u8]; 2]) -> io::Result<PackageDigest> {
    kept::inputs(
        config,
        &[&image.disk],
        &[image.digest.as_bytes(), &image.record, keys[0], keys[1]],
    )
}

/// The guest of this host.
pub(crate) fn host() -> Result<GuestArch, BuildEvidenceError> {
    GuestArch::ALL
        .into_iter()
        .find(|arch| arch.as_str() == std::env::consts::ARCH)
        .ok_or(BuildEvidenceError::Unavailable)
}

/// `error`, unless its cause is the pack at `archive`: then what to delete.
fn blame(error: BuildEvidenceError, archive: &Path, trust: &Path) -> BuildEvidenceError {
    use tm_package::Error::{Publisher, TrustEvidence};
    if !matches!(
        error,
        BuildEvidenceError::Io(_)
            | BuildEvidenceError::ArtifactTrust(_)
            | BuildEvidenceError::Digest
    ) {
        return error;
    }
    let trust = TrustSource {
        snapshot: trust,
        publisher: PUBLISHER,
        minimum_generation: 1,
    };
    let Ok(host) = host() else { return error };
    match check_pack(archive, &trust, &GuestTarget::fixture(host)) {
        Err(why)
            if matches!(
                why.kind(),
                io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof
            ) && !matches!(
                why.get_ref().and_then(|why| why.downcast_ref()),
                // The trust file's fault: a new pack would fail the same way.
                Some(Publisher | TrustEvidence)
            ) =>
        {
            changed(archive)
        }
        _ => error,
    }
}

/// Refuses to make a new image key while the old one's trust file is there: it
/// would not verify what the new one signs.
fn key_not_lost(home: Option<&Path>) -> io::Result<()> {
    let keys = root_in(home, LocalTree::State)?.join("keys");
    let [key, public, trust] =
        ["image.pkcs8", "image.public", "image.trust"].map(|name| keys.join(name));
    // The trust file is written last, so look for it first.
    if trust.symlink_metadata().is_ok() && key.symlink_metadata().is_err() {
        return Err(invalid(format!(
            "{} is missing; restore it, or remove {} and {} to start with a new key",
            key.display(),
            trust.display(),
            public.display()
        )));
    }
    Ok(())
}

fn changed(archive: &Path) -> BuildEvidenceError {
    let entry = archive.parent().unwrap_or(archive);
    BuildEvidenceError::Image(invalid(format!(
        "the image in {entry:?} changed after this machine signed it; delete that folder and pull it again"
    )))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::path::PathBuf;

    use crate::Signer;
    use crate::local::{enroll, private_dir};
    use crate::packs::tests::cpio;

    /// A user's directory: a base `image` signed by `boot.key`, and no packs.
    pub(crate) struct Home(pub(crate) PathBuf, pub(crate) PackageDigest);

    impl Drop for Home {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    impl Home {
        pub(crate) fn new(label: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("tm-image-{}-{label}", std::process::id()));
            private_dir(&dir).unwrap();
            let key = tm_keys::generate().unwrap();
            let boot = tm_runtime::boot::seal_fixture_with_software_mount(
                host().unwrap(),
                b"kernel",
                &cpio(&[("init", 0o100_755, b"init")]),
                PackageDigest::of(b"provenance"),
                &key,
            )
            .unwrap();
            let base = tm_runtime::boot::digest(&boot).unwrap();
            fs::write(dir.join("boot.key"), &key).unwrap();
            fs::write(dir.join("image.boot"), boot).unwrap();
            let public = Signer::load(&key).unwrap().public_key().to_vec();
            enroll(
                Some(&dir),
                &dir.join("boot.trust"),
                "boot-fixture",
                &public,
                |_| Ok(()),
            )
            .unwrap();
            let trust =
                "snapshot = 'boot.trust'\npublisher = 'boot-fixture'\nminimum_generation = 1\n";
            fs::write(
                dir.join("owner.toml"),
                format!(
                    "boot_signing_key = 'boot.key'\nworkload_base = 'absent'\n\
                     workload_base_pin = '{base}'\n[workload_base_trust]\n{trust}\
                     [prepared_base_trust]\n{trust}[custom_bases.image]\n\
                     archive = 'image.boot'\npin = '{base}'\n[custom_bases.image.trust]\n{trust}"
                ),
            )
            .unwrap();
            Self(dir, base)
        }

        /// What a pull leaves for an image whose one file is `fill`.
        fn image(&self, fill: u8) -> Image {
            let entry = self.0.join(format!("image-{fill}"));
            private_dir(&entry).unwrap();
            let mut disk = vec![fill; 8192];
            disk[1024 + 56..][..2].copy_from_slice(&[0x53, 0xef]);
            disk[1024 + 24..][..4].copy_from_slice(&2u32.to_le_bytes());
            fs::write(entry.join("root.ext4"), disk).unwrap();
            Image {
                disk: entry.join("root.ext4"),
                record: b"TMIMAGE1 one record".to_vec(),
                digest: format!("sha256:{fill}"),
            }
        }

        fn seal(&self, image: &Image) -> Result<MachineFile, BuildEvidenceError> {
            let (machine, _) = Client::at(&self.0).seal_image(image, &self.0.join("owner.toml"))?;
            Ok(machine)
        }

        fn refused(&self, image: &Image) {
            let error = self.seal(image).unwrap_err();
            assert!(matches!(error, BuildEvidenceError::Image(_)), "{error:?}");
            let entry = image.disk.parent().unwrap().to_str().unwrap();
            assert!(error.to_string().contains(entry), "{error}");
        }
    }

    /// Which file is at `path` now.
    fn file(path: &Path) -> u64 {
        use std::os::unix::fs::MetadataExt as _;
        fs::metadata(path).unwrap().ino()
    }

    #[test]
    fn an_unchanged_image_reuses_its_machine() {
        let home = Home::new("reuse");
        let image = home.image(1);
        let first = home.seal(&image).unwrap();
        let written = file(&first.archive);
        let again = home.seal(&image).unwrap();
        assert_eq!(again, first);
        assert_eq!(file(&again.archive), written);
    }

    #[test]
    fn a_change_to_anything_it_was_made_from_builds_the_machine_again() {
        let home = Home::new("rebuild");
        let image = home.image(1);
        let mut machine = home.seal(&image).unwrap().archive;
        let mut rebuilt = |what: &str, change: &dyn Fn(&Path)| {
            change(&machine);
            // Each build signs anew, so its name is new. Linux reuses inodes.
            let next = home.seal(&image).unwrap().archive;
            assert_ne!(next, machine, "{what}");
            machine = next;
        };
        let append = |path: &Path| {
            let mut bytes = fs::read(path).unwrap();
            bytes.push(b'\n');
            fs::write(path, bytes).unwrap();
        };
        let record = |machine: &Path| machine.with_file_name("machine.json");
        rebuilt("the configuration", &|_| append(&home.0.join("owner.toml")));
        rebuilt("a file the configuration names", &|_| {
            append(&home.0.join("boot.trust"));
        });
        rebuilt("the machine itself", &append);
        rebuilt("its record", &|machine| {
            fs::remove_file(record(machine)).unwrap()
        });
        rebuilt("an unreadable record", &|machine| {
            fs::write(record(machine), "no record").unwrap()
        });
    }

    // Expiry changes no file, so a kept machine must still have its base checked.
    #[test]
    fn a_kept_machine_is_refused_once_its_base_is_no_longer_trusted() {
        let home = Home::new("expired");
        let image = home.image(1);
        let first = home.seal(&image).unwrap();
        let trust = home.0.join("boot.trust");
        let text = fs::read_to_string(&trust).unwrap();
        let expired: String = text
            .lines()
            .map(|line| match line.split_once(" = ") {
                Some(("valid_until", _)) => "valid_until = 1\n".to_owned(),
                _ => format!("{line}\n"),
            })
            .collect();
        assert_ne!(expired, text);
        fs::write(&trust, expired).unwrap();
        // As if time had passed: the record matches every file as it is now.
        let keys = ["image", "app"]
            .map(|name| fs::read(home.0.join(format!("state/keys/{name}.pkcs8"))).unwrap());
        let config = fs::canonicalize(home.0.join("owner.toml")).unwrap();
        let inputs = image_inputs(&image, &config, [&keys[0], &keys[1]]).unwrap();
        let path = first.archive.with_file_name("machine.json");
        let mut record: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        record["inputs"] = inputs.to_string().into();
        fs::write(&path, serde_json::to_vec(&record).unwrap()).unwrap();
        let error = home.seal(&image).unwrap_err();
        assert!(
            matches!(error, BuildEvidenceError::ArtifactTrust(_)),
            "{error:?}"
        );
    }

    #[test]
    fn a_machine_in_use_outlives_the_next_build() {
        let home = Home::new("in-use");
        let image = home.image(1);
        let other = |command: &str| Image {
            record: format!("TMIMAGE1 {command}").into_bytes(),
            ..image.clone()
        };
        let client = Client::at(&home.0);
        let config = home.0.join("owner.toml");
        let (first, in_use) = client.seal_image(&image, &config).unwrap();
        let pending = first.archive.with_file_name(".pending-0");
        fs::write(&pending, "a killed run's").unwrap();
        let second = home.seal(&other("second")).unwrap();
        assert_ne!(second.archive, first.archive);
        assert!(first.archive.exists() && !pending.exists());
        drop(in_use);
        let third = home.seal(&other("third")).unwrap();
        assert!(third.archive.exists());
        assert!(!first.archive.exists() && !second.archive.exists());
    }

    fn pack(image: &Image) -> PathBuf {
        image.disk.with_file_name("root.tinypack")
    }

    /// Changes one bit, `from_end` bytes before the end.
    fn flip(path: &Path, from_end: usize) {
        let mut bytes = fs::read(path).unwrap();
        let at = bytes.len() - from_end;
        bytes[at] ^= 1;
        fs::write(path, bytes).unwrap();
    }

    #[test]
    fn an_image_seals_without_a_pack_source() {
        let home = Home::new("seals");
        let config = fs::read(home.0.join("owner.toml")).unwrap();
        let image = home.image(1);
        let sealed = home.seal(&image).unwrap();
        assert_eq!(sealed.input_base, home.1);
        assert_eq!(sealed.memory_mib, 512);
        assert_eq!(sealed.pack_trust.len(), 1);
        assert_eq!(sealed.pack_trust[0].publisher, "local-image");
        assert_eq!(
            sealed.pack_trust[0].snapshot,
            home.0.join("state/keys/image.trust")
        );
        let machine = fs::read(&sealed.archive).unwrap();
        let disk = fs::read(&image.disk).unwrap();
        assert!(machine.windows(disk.len()).any(|at| at == disk));

        let signed = fs::read(pack(&image)).unwrap();
        home.seal(&image).unwrap();
        assert_eq!(fs::read(pack(&image)).unwrap(), signed);
        assert_eq!(fs::read(home.0.join("owner.toml")).unwrap(), config);
    }

    #[test]
    fn the_image_key_differs_from_the_app_and_boot_keys() {
        let home = Home::new("keys");
        let image = home.image(1);
        home.seal(&image).unwrap();
        let keys = home.0.join("state/keys");
        let image_key = fs::read(keys.join("image.public")).unwrap();
        let boot = Signer::load(&fs::read(home.0.join("boot.key")).unwrap()).unwrap();
        assert_ne!(image_key, fs::read(keys.join("app.public")).unwrap());
        assert_ne!(image_key, boot.public_key().as_slice());
        let (claims, _) = pack_claims(&pack(&image)).unwrap();
        assert_eq!(claims.public_key, image_key);
    }

    #[test]
    fn two_images_with_one_record_get_different_bases() {
        let home = Home::new("two");
        let (one, two) = (home.image(1), home.image(2));
        assert_eq!(one.record, two.record);
        let sealed = [&one, &two].map(|image| home.seal(image).unwrap());
        assert_ne!(sealed[0].base, sealed[1].base);
        // `run` keeps its archives by this digest.
        assert_ne!(sealed[0].application, sealed[1].application);
        assert_eq!(sealed[0].input_base, sealed[1].input_base);
        // Each pack is validly signed, but it is not the other image's.
        fs::copy(pack(&one), pack(&two)).unwrap();
        home.refused(&two);
    }

    #[test]
    fn a_changed_cached_disk_is_refused() {
        let home = Home::new("changed");
        let image = home.image(1);
        home.seal(&image).unwrap();
        let signed = fs::read(pack(&image)).unwrap();
        flip(&pack(&image), 1);
        home.refused(&image);
        // The signature, just before the 8192 bytes of disk.
        fs::write(pack(&image), &signed).unwrap();
        flip(&pack(&image), 8193);
        home.refused(&image);
        for len in [signed.len() - 1, signed.len() - 8192] {
            fs::write(pack(&image), &signed[..len]).unwrap();
            home.refused(&image);
        }
        // The disk itself is not signed as it is now.
        fs::write(pack(&image), &signed).unwrap();
        flip(&image.disk, 1);
        home.refused(&image);
        assert_eq!(fs::read(pack(&image)).unwrap(), signed);
    }

    #[test]
    fn what_is_not_the_packs_fault_is_not_blamed_on_it() {
        let home = Home::new("blame");
        let image = home.image(1);
        home.seal(&image).unwrap();
        let trust = home.0.join("state/keys/image.trust");
        let staging = || BuildEvidenceError::Io(io::ErrorKind::InvalidData.into());
        let blamed = blame(staging(), &pack(&image), &trust);
        assert!(matches!(blamed, BuildEvidenceError::Io(_)), "{blamed:?}");
        let blamed = blame(staging(), &pack(&image), &home.0.join("boot.trust"));
        assert!(matches!(blamed, BuildEvidenceError::Io(_)), "{blamed:?}");
        // The base's own signature, with a good pack.
        flip(&home.0.join("image.boot"), 1);
        let error = home.seal(&image).unwrap_err();
        assert!(!matches!(error, BuildEvidenceError::Image(_)), "{error:?}");
    }

    #[test]
    fn a_missing_image_key_beside_its_trust_names_the_files() {
        let home = Home::new("missing-key");
        let image = home.image(1);
        home.seal(&image).unwrap();
        let keys = home.0.join("state/keys");
        fs::remove_file(keys.join("image.pkcs8")).unwrap();
        for public in [true, false] {
            if !public {
                fs::remove_file(keys.join("image.public")).unwrap();
            }
            let error = home.seal(&image).unwrap_err().to_string();
            for file in ["image.pkcs8", "image.public", "image.trust"] {
                let path = keys.join(file);
                assert!(error.contains(path.to_str().unwrap()), "{error}");
            }
            assert!(!keys.join("image.pkcs8").exists());
        }
        fs::remove_file(keys.join("image.trust")).unwrap();
        home.seal(&image).unwrap();
    }

    #[test]
    fn a_pack_this_key_did_not_sign_is_replaced() {
        let home = Home::new("foreign");
        let (image, other) = (home.image(1), home.image(2));
        let mut foreign = Vec::new();
        tm_build::seal_pack(
            &PackSeal {
                name: NAME,
                publisher: PUBLISHER,
                version: VERSION,
                arch: host().unwrap(),
                contents: PackContents::SoftwareDisk(&other.disk),
                resources: Default::default(),
                mailbox: None,
                applications: &[],
            },
            &tm_keys::generate().unwrap(),
        )
        .unwrap()
        .write(&mut foreign)
        .unwrap();
        let disk = fs::read(&image.disk).unwrap();
        for stale in [foreign.as_slice(), b"no pack", b""] {
            fs::write(pack(&image), stale).unwrap();
            home.seal(&image).unwrap();
            assert!(fs::read(pack(&image)).unwrap().ends_with(&disk));
        }
        // A new image key does not accept what the old one signed.
        let old = fs::read(pack(&image)).unwrap();
        for file in ["image.pkcs8", "image.public", "image.trust"] {
            fs::remove_file(home.0.join("state/keys").join(file)).unwrap();
        }
        home.seal(&image).unwrap();
        assert_ne!(fs::read(pack(&image)).unwrap(), old);
    }

    #[test]
    fn concurrent_seals_of_one_image_share_its_pack() {
        let home = Home::new("concurrent");
        let image = home.image(1);
        // The keys exist from here on, so nothing but the pack makes them wait.
        home.seal(&image).unwrap();
        for _ in 0..4 {
            fs::write(pack(&image), "stale").unwrap();
            std::thread::scope(|scope| {
                for _ in 0..4 {
                    scope.spawn(|| home.seal(&image).unwrap());
                }
            });
        }
    }
}
