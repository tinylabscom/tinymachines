//! One freshly signed machine file, and the local trust that verifies it.

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::signature::{KeyPair, ML_DSA_87_SIGNING, PqdsaKeyPair};
use tm_package::{GuestArch, PackageDigest};

use super::{LaunchRequest, LaunchTrust, TrustSource};
use crate::machine::{DiskSource, MachineMembers};

pub(super) struct SealedMachine {
    path: PathBuf,
    application: PackageDigest,
    pub(super) base: PackageDigest,
    app_trust: PathBuf,
    pub(super) boot_trust: PathBuf,
    #[allow(dead_code)]
    pub(super) boot_key: Vec<u8>,
    pub(super) evidence_key: Vec<u8>,
}

impl SealedMachine {
    pub(super) fn new(
        root: &Path,
        arch: GuestArch,
        kernel: &[u8],
        initramfs: &[u8],
        disk: Option<&[u8]>,
    ) -> Result<Self, Box<dyn Error>> {
        Self::with_application(root, arch, kernel, initramfs, b"application", disk)
    }

    pub(super) fn with_application(
        root: &Path,
        arch: GuestArch,
        kernel: &[u8],
        initramfs: &[u8],
        app: &[u8],
        disk: Option<&[u8]>,
    ) -> Result<Self, Box<dyn Error>> {
        let key = || {
            PqdsaKeyPair::generate(&ML_DSA_87_SIGNING)
                .and_then(|pair| pair.to_pkcs8v1())
                .map(|key| key.as_ref().to_vec())
                .map_err(|_| "fixture key unavailable")
        };
        let (app_key, boot_key, evidence_key) = (key()?, key()?, key()?);
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let trust = |publisher: &str, key: &[u8]| -> Result<PathBuf, Box<dyn Error>> {
            let key =
                PqdsaKeyPair::from_pkcs8(&ML_DSA_87_SIGNING, key).map_err(|_| "fixture signer")?;
            let public: String = key
                .public_key()
                .as_ref()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            let path = root.join(format!("{publisher}.toml"));
            fs::write(
                &path,
                format!(
                    "version = 1\nsuite = \"tm-dev-mldsa87-sha384-v1\"\ngeneration = 1\n\
                     valid_from = {now}\nvalid_until = {}\npublisher = \"{publisher}\"\n\
                     public_key = \"{public}\"\nrevoked_keys = []\nrevoked_manifests = []\n",
                    now + 600
                ),
            )?;
            Ok(path)
        };
        let provenance = PackageDigest::of(b"native refusal witness");
        let tree = disk
            .map(|disk| crate::disk::Tree::of(disk, disk.len() as u64))
            .transpose()?;
        let base = match disk.zip(tree.as_ref()) {
            Some((disk, tree)) => crate::boot::seal_fixture_with_software(
                arch,
                kernel,
                initramfs,
                provenance,
                &boot_key,
                &[crate::boot::PackDisk {
                    name: "software".into(),
                    len: u64::try_from(disk.len())?.try_into()?,
                    digest: tree.root(),
                }],
            )?,
            None => crate::boot::seal_fixture_for(arch, kernel, initramfs, provenance, &boot_key)?,
        };
        let base_digest = crate::boot::digest(&base)?;
        let application = tm_package::seal_fixture_for(arch, app, base_digest, &app_key)?;
        let path = root.join("sealed.tinymachine");
        let members = MachineMembers {
            application: &application,
            boot_base: &base,
        };
        match disk.zip(tree.as_ref()) {
            Some((mut disk, tree)) => members.write_with_software(
                fs::File::create(&path)?,
                &mut [DiskSource {
                    len: u64::try_from(disk.len())?,
                    bytes: &mut disk,
                    tree,
                }],
            )?,
            None => fs::write(&path, members.encode()?)?,
        }
        Ok(Self {
            path,
            application: PackageDigest::of(&application),
            base: base_digest,
            app_trust: trust("fixture", &app_key)?,
            boot_trust: trust("boot-fixture", &boot_key)?,
            boot_key,
            evidence_key,
        })
    }

    pub(super) fn request(&self) -> LaunchRequest<'_> {
        LaunchRequest {
            application: &self.path,
            boot_bundle: None,
        }
    }

    pub(super) fn trust(&self) -> LaunchTrust<'_> {
        let source = |snapshot, publisher| TrustSource {
            snapshot,
            publisher,
            minimum_generation: 1,
        };
        LaunchTrust {
            packs: &[],
            expected_boot_bundle: Some(self.base),
            expected_application: self.application,
            application: source(&self.app_trust, "fixture"),
            boot_bundle: source(&self.boot_trust, "boot-fixture"),
        }
    }
}
