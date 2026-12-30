//! Everything the host checks before, and after, it lets a builder VM run.
//!
//! The refusal cases need no VM: an unentitled test process stops at the
//! builder boot, so reaching `Backend` proves provisioning accepted the inputs.
//! Hosts without a builder run this suite in the crate, against `stand_in`.

#[cfg(all(
    feature = "native-witness",
    target_os = "macos",
    target_arch = "aarch64"
))]
#[allow(
    dead_code,
    reason = "shared with tm-vmm; not every helper is used here"
)]
#[path = "../../../tm-vmm/tests/support/guest.rs"]
mod guest;

use std::fs::{self, DirBuilder};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::signature::{KeyPair, ML_DSA_87_SIGNING, PqdsaKeyPair};
use tm_build::{
    BuildEvidenceError, BuildOverrides, build_base, build_init, build_project, init_project,
    rootfs::RootfsError,
};
use tm_package::pack::{PackEvidence, PackMembers};
use tm_package::{GuestArch, GuestTarget, PackageDigest};
use tm_runtime::boot::{seal_fixture_for, seal_fixture_with_software_mount};

type Error = BuildEvidenceError;

const KERNEL: &[u8] = b"workload kernel";
const PROVENANCE: &[u8] = b"parent provenance";

fn newc(entries: &[(&str, u32, &[u8])]) -> Vec<u8> {
    let mut output = Vec::new();
    for &(name, mode, data) in entries.iter().chain(&[("TRAILER!!!", 0, b"".as_slice())]) {
        let mut header = String::from("070701");
        let (size, name_len) = (data.len() as u32, name.len() as u32 + 1);
        for field in [0, mode, 0, 0, 1, 0, size, 0, 0, 0, 0, name_len, 0] {
            header.push_str(&format!("{field:08x}"));
        }
        output.extend(header.bytes().chain(name.bytes()).chain([0]));
        output.resize(output.len().next_multiple_of(4), 0);
        output.extend_from_slice(data);
        output.resize(output.len().next_multiple_of(4), 0);
    }
    output
}

fn contribution(file: &str) -> Vec<u8> {
    newc(&[
        ("opt", 0o40755, b""),
        ("opt/tinymachine", 0o40755, b""),
        (file, 0o100644, b"pack data"),
    ])
}

struct Owner {
    root: PathBuf,
    /// Runs builder guests. A program that is no worker stands in where a test
    /// only needs to know that provisioning got as far as booting.
    worker: PathBuf,
}

impl Drop for Owner {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

impl Owner {
    /// A complete owner directory: signed builder, signed parent base, keys.
    fn new(name: &str) -> Self {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let root = Path::new("/tmp").join(format!("tm-provision-{name}-{stamp}"));
        DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .expect("private directory");
        let owner = Self {
            root,
            worker: "/usr/bin/true".into(),
        };
        for (key, publisher) in [
            ("builder", "builder"),
            ("app", "fixture"),
            ("base", "boot-fixture"),
            ("pack", "tools-fixture"),
        ] {
            owner.key(key, publisher);
        }
        owner.builder("nix", b"builder kernel", b"builder payload");
        owner.parent(&[("init", 0o100755, b"init")]);
        init_project(&owner.project()).expect("project");
        owner
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }

    fn project(&self) -> PathBuf {
        self.path("project")
    }

    fn write(&self, name: &str, bytes: &[u8]) {
        fs::write(self.path(name), bytes).expect("fixture write");
    }

    fn read(&self, name: &str) -> Vec<u8> {
        fs::read(self.path(name)).expect("fixture read")
    }

    fn pin(&self, name: &str) -> PackageDigest {
        PackageDigest::of(&self.read(name))
    }

    fn base_pin(&self) -> PackageDigest {
        tm_runtime::boot::digest(&self.read("parent.boot")).expect("fixture base")
    }

    fn pair(&self, name: &str) -> PqdsaKeyPair {
        PqdsaKeyPair::from_pkcs8(&ML_DSA_87_SIGNING, &self.read(&format!("{name}.der")))
            .expect("fixture key")
    }

    fn key(&self, name: &str, publisher: &str) {
        let key = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING)
            .expect("fixture key")
            .to_pkcs8v1()
            .expect("fixture pkcs8");
        self.write(&format!("{name}.der"), key.as_ref());
        let public: String = self
            .pair(name)
            .public_key()
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        self.write(
            &format!("{name}.toml"),
            format!(
                "version = 1\nsuite = 'tm-dev-mldsa87-sha384-v1'\ngeneration = 1\n\
                 valid_from = 1\nvalid_until = 99999999999\npublisher = '{publisher}'\n\
                 public_key = '{public}'\nrevoked_keys = []\nrevoked_manifests = []\n"
            )
            .as_bytes(),
        );
    }

    fn sign(&self, key: &str, domain: &[u8], statement: &[u8]) -> Vec<u8> {
        let mut signature = vec![0; tm_keys::SIGNATURE_LEN];
        let len = self
            .pair(key)
            .sign(&[domain, statement].concat(), &mut signature)
            .expect("signature");
        signature.truncate(len);
        signature
    }

    fn manifest(&self, text: &str) {
        self.write("builder.manifest", text.as_bytes());
        self.write(
            "builder.sig",
            &self.sign(
                "builder",
                b"tinymachines/builder/manifest/v1\0",
                text.as_bytes(),
            ),
        );
    }

    fn builder(&self, toolchain: &str, kernel: &[u8], payload: &[u8]) {
        self.write("Image", kernel);
        self.write("payload", payload);
        self.write("disk", &[0; 512]);
        self.write("lock", b"lock");
        // The same function the product uses to seal a builder.
        let sealed = tm_build::seal_builder(
            &tm_build::BuilderSeal {
                toolchain,
                architecture: "aarch64",
                publisher: "builder",
                kernel: &self.path("Image"),
                payload: &self.path("payload"),
                base: &self.path("disk"),
                lock: &self.path("lock"),
            },
            &self.read("builder.der"),
        )
        .expect("sealed builder");
        self.write("builder.manifest", sealed.manifest.as_bytes());
        self.write("builder.sig", &sealed.signature);
    }

    fn parent(&self, init: &[(&str, u32, &[u8])]) {
        let base = seal_fixture_for(
            GuestArch::Aarch64,
            KERNEL,
            &newc(init),
            PackageDigest::of(PROVENANCE),
            &self.read("base.der"),
        )
        .expect("parent");
        self.write("parent.boot", &base);
    }

    fn mounting_parent(&self) {
        let base = seal_fixture_with_software_mount(
            GuestArch::Aarch64,
            KERNEL,
            &newc(&[("init", 0o100755, b"init")]),
            PackageDigest::of(PROVENANCE),
            &self.read("base.der"),
        )
        .expect("mounting parent");
        self.write("parent.boot", &base);
    }

    /// Write a signed pack; `extra` is appended to its manifest.
    fn pack(&self, name: &str, kind: &str, body: &[u8], extra: &str) {
        self.pack_stating("pack_version = '1'\n", name, kind, body, extra);
    }

    /// [`Self::pack`], with `version` as its manifest's version line.
    fn pack_stating(&self, version: &str, name: &str, kind: &str, body: &[u8], extra: &str) {
        // A software disk is signed by the root of its block hashes, a rootfs by its digest.
        let digest = if kind == "software_disk" {
            tm_runtime::disk::Tree::of(body, body.len() as u64)
                .expect("tree")
                .root()
        } else {
            PackageDigest::of(body)
        };
        let public_key: String = self
            .pair("pack")
            .public_key()
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let manifest = format!(
            "version = 1\n{version}suite = 'tm-dev-mldsa87-sha384-v1'\nname = '{name}'\n\
             contribution_kind = '{kind}'\ncontribution_len = {}\ncontribution_digest = '{}'\n\
             public_key = '{public_key}'\n[publisher]\nname = 'tools-fixture'\nkey_id = '{}'\n\
             [target]\narch = 'aarch64'\nabi = '{}'\n{extra}",
            body.len(),
            digest,
            PackageDigest::of(self.pair("pack").public_key().as_ref()),
            GuestTarget::fixture(GuestArch::Aarch64).abi,
        );
        let signature = self.sign(
            "pack",
            b"tinymachines/pack/manifest/v1\0",
            manifest.as_bytes(),
        );
        let evidence = PackEvidence {
            manifest: manifest.as_bytes(),
            signature: &signature,
        };
        let bytes = if kind == "rootfs" {
            PackMembers {
                evidence,
                contribution: body,
            }
            .encode()
            .expect("pack")
        } else {
            let mut bytes = evidence.encode_prefix().expect("pack prefix");
            bytes.extend_from_slice(body);
            bytes
        };
        self.write(&format!("{name}.tinypack"), &bytes);
    }

    fn trust(table: &str, key: &str, publisher: &str) -> String {
        format!(
            "[{table}]\nsnapshot = '{key}.toml'\npublisher = '{publisher}'\nminimum_generation = 1\n"
        )
    }

    /// The owner configuration for the current files, with the named packs.
    fn config(&self, packs: &[&str]) -> String {
        let mut config = format!(
            "workload_base = 'parent.boot'\nworkload_base_pin = '{}'\n\
             app_signing_key = 'app.der'\nboot_signing_key = 'base.der'\n{}{}",
            self.base_pin(),
            Self::trust("workload_base_trust", "base", "boot-fixture"),
            Self::trust("prepared_base_trust", "base", "boot-fixture"),
        );
        for name in packs {
            config.push_str(&format!(
                "[pack_sources.{name}]\narchive = '{name}.tinypack'\narchive_pin = '{}'\n{}",
                self.pin(&format!("{name}.tinypack")),
                Self::trust(
                    &format!("pack_sources.{name}.trust"),
                    "pack",
                    "tools-fixture"
                ),
            ));
        }
        config.push_str(&format!(
            "[builder]\nmanifest = 'builder.manifest'\nmanifest_pin = '{}'\n\
             signature = 'builder.sig'\nkernel = 'Image'\npayload = 'payload'\nbase = 'disk'\n\
             lock = 'lock'\n{}",
            self.pin("builder.manifest"),
            Self::trust("builder.trust", "builder", "builder"),
        ));
        config
    }

    fn app(&self, config: &str, overrides: BuildOverrides<'_>) -> Result<(), Error> {
        self.write("build.toml", config.as_bytes());
        build_project(
            &self.project(),
            &self.path("build.toml"),
            &self.worker,
            overrides,
        )
        .map(drop)
    }

    fn refusal(&self, config: &str) -> Error {
        self.app(config, BuildOverrides::default())
            .expect_err("must refuse")
    }

    fn refusal_with(&self, config: &str, packs: &[&str]) -> Error {
        let packs: Vec<String> = packs.iter().map(|name| (*name).into()).collect();
        self.app(
            config,
            BuildOverrides {
                packs: Some(&packs),
                ..BuildOverrides::default()
            },
        )
        .expect_err("must refuse")
    }

    /// Remove or corrupt one file, check the refusal, then restore it.
    fn with_file(&self, name: &str, bytes: Option<&[u8]>, check: impl FnOnce()) {
        let original = self.read(name);
        match bytes {
            Some(bytes) => self.write(name, bytes),
            None => fs::remove_file(self.path(name)).expect("remove"),
        }
        check();
        self.write(name, &original);
    }
}

/// Provisioning accepted everything and only the stand-in worker failed.
fn reached_the_builder(error: Error) {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    let reached = matches!(&error, Error::Backend(cause) if cause.to_string() == "the builder worker exchange failed");
    #[cfg(target_os = "linux")]
    let reached = matches!(&error, Error::Scratch(_));
    assert!(reached, "{error:?}");
}

macro_rules! assert_refused {
    ($error:expr, $pattern:pat) => {{
        let error = $error;
        assert!(matches!(error, $pattern), "{error:?}");
    }};
}

#[test]
fn builder_members_and_manifest_are_verified_before_boot() {
    let owner = Owner::new("builder");
    let config = owner.config(&[]);
    reached_the_builder(owner.refusal(&config));

    assert_refused!(
        build_project(
            &owner.project(),
            &owner.path("absent"),
            &owner.worker,
            BuildOverrides::default()
        )
        .unwrap_err(),
        Error::Input(..)
    );
    assert_refused!(owner.refusal("not toml ["), Error::Manifest);
    for name in ["builder.manifest", "Image", "payload", "disk", "lock"] {
        owner.with_file(name, Some(b"substituted"), || {
            assert_refused!(owner.refusal(&config), Error::Digest);
        });
        owner.with_file(name, None, || {
            assert_refused!(owner.refusal(&config), Error::Io(_));
        });
    }
    // A base is identified by its signed head, so it has to be one before it can differ.
    let pinned = owner.read("parent.boot");
    owner.with_file("parent.boot", Some(b"substituted"), || {
        assert_refused!(
            owner.refusal(&config),
            Error::ArtifactTrust(tm_package::Error::Format)
        );
    });
    owner.with_file("parent.boot", None, || {
        assert_refused!(owner.refusal(&config), Error::Io(_));
    });
    owner.parent(&[("init", 0o100755, b"another init")]);
    assert_refused!(owner.refusal(&config), Error::Digest);
    owner.write("parent.boot", &pinned);
    owner.with_file("builder.sig", None, || {
        assert_refused!(owner.refusal(&config), Error::Io(_));
    });
    owner.with_file("builder.sig", Some(&[1; tm_keys::SIGNATURE_LEN]), || {
        assert_refused!(
            owner.refusal(&config),
            Error::ArtifactTrust(tm_package::Error::Signature)
        );
    });
    owner.with_file("builder.toml", None, || {
        assert_refused!(owner.refusal(&config), Error::Io(_));
    });
    owner.with_file("builder.toml", Some(b"nonsense"), || {
        assert_refused!(owner.refusal(&config), Error::ArtifactTrust(_));
    });
    // Correctly pinned and signed, but not a manifest.
    owner.manifest("version = 'one'");
    assert_refused!(owner.refusal(&owner.config(&[])), Error::Manifest);
    // A valid manifest for the other toolchain.
    owner.builder("bitbake", b"builder kernel", b"builder payload");
    assert_refused!(owner.refusal(&owner.config(&[])), Error::Manifest);
}

#[test]
fn bitbake_lane_provisions_scratch_and_reaches_the_builder() {
    let owner = Owner::new("bitbake");
    owner.builder("bitbake", b"builder kernel", b"builder payload");
    owner.write(
        "project/tinymachine.toml",
        b"entrypoint = '/bin/app'\n[source]\nproject = '.'\nbuilder = 'bitbake'\n",
    );
    reached_the_builder(owner.refusal(&owner.config(&[])));
}

#[test]
fn projects_outside_the_supported_shape_never_reach_provisioning() {
    let owner = Owner::new("project");
    let config = owner.config(&[]);
    let manifest = "entrypoint = '/bin/app'\n";
    for (source, check) in [
        (
            "[source]\nnix = '.'\n",
            (|e| matches!(e, Error::Project)) as fn(Error) -> bool,
        ),
        ("[source]\nproject = 'absent'\n", |e| {
            matches!(e, Error::Io(_))
        }),
        ("[source]\nyocto_rootfs = 'root.tar'\n", |e| {
            matches!(e, Error::NotManaged)
        }),
        ("[source]\nproject = '.'\nbuilder = 'buildroot'\n", |e| {
            matches!(e, Error::Unavailable)
        }),
        ("unknown = true\n", |e| matches!(e, Error::Config(_))),
    ] {
        owner.write(
            "project/tinymachine.toml",
            format!("{manifest}{source}").as_bytes(),
        );
        let error = owner.refusal(&config);
        let text = format!("{error:?}");
        assert!(check(error), "{source}: {text}");
    }
    // A source directory that resolves outside the project is not staged.
    std::os::unix::fs::symlink("/tmp", owner.path("project/outside")).expect("link");
    owner.write(
        "project/tinymachine.toml",
        format!("{manifest}[source]\nproject = 'outside'\n").as_bytes(),
    );
    assert_refused!(owner.refusal(&config), Error::Project);
    owner.write(
        "project/tinymachine.toml",
        b"entrypoint = '/bin/other'\n[source]\nproject = '.'\n",
    );
    assert_refused!(owner.refusal(&config), Error::Project);
    owner.write(
        "project/tinymachine.toml",
        b"entrypoint = '/bin/app'\n[source]\nproject = '.'\n",
    );
    owner.with_file("project/app.c", None, || {
        assert_refused!(owner.refusal(&config), Error::Input(..));
    });
    assert_refused!(
        build_project(
            &owner.path("absent"),
            &owner.path("build.toml"),
            &owner.worker,
            BuildOverrides::default()
        )
        .unwrap_err(),
        Error::Io(_)
    );
}

#[test]
fn an_incomplete_scaffold_is_removed() {
    let owner = Owner::new("scaffold");
    // Long enough that `app.c` still fits under PATH_MAX (which counts the NUL)
    // and the longer `tinymachine.toml` does not.
    let path_max = if cfg!(target_os = "linux") {
        4096
    } else {
        1024
    };
    let target = path_max - 1 - "/app.c".len();
    let mut path = owner.root.canonicalize().expect("canonical");
    while path.as_os_str().len() + 201 < target {
        path.push("d".repeat(200));
        fs::create_dir(&path).expect("nested");
    }
    path.push("p".repeat(target - path.as_os_str().len() - 1));
    let error = init_project(&path).expect_err("second file cannot be created");
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidFilename);
    assert!(!path.exists(), "partial project left behind");
}

#[test]
fn base_selection_and_trust_have_no_fallback() {
    let owner = Owner::new("bases");
    let config = owner.config(&[]);
    let custom = format!(
        "{config}[custom_bases.mine]\narchive = 'parent.boot'\npin = '{}'\n{}",
        owner.base_pin(),
        Owner::trust("custom_bases.mine.trust", "base", "boot-fixture"),
    );
    let select = |config: &str, base| {
        owner
            .app(
                config,
                BuildOverrides {
                    base: Some(base),
                    memory_mib: 96.try_into().ok(),
                    ..BuildOverrides::default()
                },
            )
            .expect_err("no VM")
    };
    reached_the_builder(select(&custom, "mine"));
    reached_the_builder(select(&custom, "default"));
    assert_refused!(select(&config, "mine"), Error::BaseUnavailable);
    assert_refused!(select(&custom, "../mine"), Error::BaseUnavailable);

    owner.with_file("base.toml", None, || {
        assert_refused!(owner.refusal(&config), Error::Io(_));
    });
    owner.with_file("base.toml", Some(&owner.read("app.toml")), || {
        assert_refused!(owner.refusal(&config), Error::ArtifactTrust(_));
    });
    // A base that expects a software disk cannot be used without its pack.
    owner.mounting_parent();
    assert_refused!(owner.refusal(&owner.config(&[])), Error::BaseUnavailable);
}

#[test]
fn signing_authorities_must_exist_and_stay_distinct() {
    let owner = Owner::new("signers");
    let config = owner.config(&[]);
    let line = "app_signing_key = 'app.der'\n";
    assert_refused!(owner.refusal(&config.replace(line, "")), Error::Manifest);
    owner.with_file("app.der", None, || {
        assert_refused!(owner.refusal(&config), Error::Io(_));
    });
    owner.with_file("app.der", Some(b"not a key"), || {
        assert_refused!(
            owner.refusal(&config),
            Error::ArtifactTrust(tm_package::Error::Signing)
        );
    });
    for other in ["builder.der", "base.der"] {
        assert_refused!(
            owner.refusal(&config.replace("'app.der'", &format!("'{other}'"))),
            Error::SignerOverlap
        );
    }
    // The base may not be signed by the builder either.
    owner.write("base.der", &owner.read("builder.der"));
    owner.write(
        "base.toml",
        String::from_utf8(owner.read("builder.toml"))
            .expect("utf8")
            .replace("'builder'", "'boot-fixture'")
            .as_bytes(),
    );
    owner.parent(&[("init", 0o100755, b"init")]);
    assert_refused!(owner.refusal(&owner.config(&[])), Error::SignerOverlap);
}

#[test]
fn packs_are_verified_composed_and_sealed_by_a_distinct_authority() {
    let owner = Owner::new("packs");
    owner.pack(
        "tools",
        "rootfs",
        &contribution("opt/tinymachine/tools"),
        "",
    );
    let config = owner.config(&["tools"]);
    reached_the_builder(owner.refusal_with(&config, &["tools"]));

    assert_refused!(
        owner.refusal_with(&config, &["other"]),
        Error::PackUnavailable
    );
    assert_refused!(owner.refusal_with(&config, &["tools"; 5]), Error::Manifest);
    for line in ["boot_signing_key = 'base.der'\n", "[prepared_base_trust]\n"] {
        let without = if line.starts_with('[') {
            config.replace(
                &Owner::trust("prepared_base_trust", "base", "boot-fixture"),
                "",
            )
        } else {
            config.replace(line, "")
        };
        assert_refused!(owner.refusal_with(&without, &["tools"]), Error::Manifest);
    }
    assert_refused!(
        owner.refusal_with(
            &config.replace("boot_signing_key = 'base.der'", "boot_signing_key = 'gone'"),
            &["tools"]
        ),
        Error::Io(_)
    );
    let unsnapshotted = config.replace(
        &Owner::trust("prepared_base_trust", "base", "boot-fixture"),
        &Owner::trust("prepared_base_trust", "gone", "boot-fixture"),
    );
    assert_refused!(owner.refusal_with(&unsnapshotted, &["tools"]), Error::Io(_));
    owner.with_file("tools.tinypack", None, || {
        assert_refused!(owner.refusal_with(&config, &["tools"]), Error::Io(_));
    });
    let mut substituted = owner.read("tools.tinypack");
    *substituted.last_mut().expect("pack bytes") ^= 1;
    owner.with_file("tools.tinypack", Some(&substituted), || {
        assert_refused!(
            owner.refusal_with(&config, &["tools"]),
            Error::ArtifactTrust(tm_package::Error::Integrity)
        );
    });
    let unpinned = config.replace(
        &owner.pin("tools.tinypack").to_string(),
        &PackageDigest::of(b"another pack").to_string(),
    );
    assert_refused!(owner.refusal_with(&unpinned, &["tools"]), Error::Digest);
    owner.with_file("pack.toml", Some(&owner.read("app.toml")), || {
        assert_refused!(
            owner.refusal_with(&config, &["tools"]),
            Error::ArtifactTrust(_)
        );
    });
    // The composed base is checked against its own trust root.
    let wrong_prepared = config.replace(
        &Owner::trust("prepared_base_trust", "base", "boot-fixture"),
        &Owner::trust("prepared_base_trust", "pack", "boot-fixture"),
    );
    assert_refused!(
        owner.refusal_with(&wrong_prepared, &["tools"]),
        Error::ArtifactTrust(_)
    );
    // Neither the app key nor the builder key may seal the composed base.
    for (key, publisher) in [("app", "fixture"), ("builder", "builder")] {
        let trust = String::from_utf8(owner.read(&format!("{key}.toml")))
            .expect("utf8")
            .replace(&format!("'{publisher}'"), "'boot-fixture'");
        owner.write("sealer.toml", trust.as_bytes());
        let config = config
            .replace(
                "boot_signing_key = 'base.der'",
                &format!("boot_signing_key = '{key}.der'"),
            )
            .replace(
                &Owner::trust("prepared_base_trust", "base", "boot-fixture"),
                &Owner::trust("prepared_base_trust", "sealer", "boot-fixture"),
            );
        assert_refused!(
            owner.refusal_with(&config, &["tools"]),
            Error::SignerOverlap
        );
    }
    // The parent must be exactly one boot init.
    owner.parent(&[("init", 0o100755, b"init"), ("extra", 0o100644, b"x")]);
    assert_refused!(
        owner.refusal_with(&owner.config(&["tools"]), &["tools"]),
        Error::Rootfs(RootfsError::BaseLayout)
    );
}

/// An operator who installed it earlier has to be told what to do.
#[test]
fn an_installed_pack_without_a_version_asks_to_be_sealed_again() {
    let owner = Owner::new("unversioned");
    owner.parent(&[("init", 0o100755, b"init")]);
    owner.pack_stating(
        "",
        "old",
        "rootfs",
        &contribution("opt/tinymachine/old"),
        "",
    );
    assert_refused!(
        owner.refusal_with(&owner.config(&["old"]), &["old"]),
        Error::ArtifactTrust(tm_package::Error::OlderPack)
    );
}

#[test]
fn pack_declarations_constrain_the_whole_composition() {
    let owner = Owner::new("declarations");
    owner.parent(&[("init", 0o100755, b"init")]);
    for (name, file, contract) in [
        (
            "one",
            "opt/tinymachine/one",
            "input = 'empty'\nreply = 'utf8'",
        ),
        (
            "two",
            "opt/tinymachine/two",
            "input = 'utf8'\nreply = 'utf8'",
        ),
    ] {
        owner.pack(
            name,
            "rootfs",
            &contribution(file),
            &format!("[resources]\nminimum_memory_mib = 112\n[mailbox]\n{contract}\n"),
        );
    }
    let config = owner.config(&["one", "two"]);
    assert_refused!(
        owner.refusal_with(&config, &["one", "two"]),
        Error::ArtifactTrust(_)
    );
    // Each pack alone composes; the signed minimum still applies to the app.
    let low = BuildOverrides {
        memory_mib: 64.try_into().ok(),
        packs: Some(&["one".to_owned()]),
        ..BuildOverrides::default()
    };
    assert_refused!(
        owner.app(&config, low).unwrap_err(),
        Error::PackMemoryRequirement
    );
    // Two contributions may not claim one file.
    owner.pack(
        "two",
        "rootfs",
        &contribution("opt/tinymachine/one"),
        "[resources]\nminimum_memory_mib = 64\n",
    );
    let config = owner.config(&["one", "two"]);
    let both = ["one".to_owned(), "two".to_owned()];
    let roomy = BuildOverrides {
        memory_mib: 128.try_into().ok(),
        packs: Some(&both),
        ..BuildOverrides::default()
    };
    assert_refused!(
        owner.app(&config, roomy).unwrap_err(),
        Error::Rootfs(RootfsError::Collision)
    );
}

/// The superblock fields a build reads: ext4, blocks of `1024 << log` bytes.
fn disk(log: u8) -> [u8; 4096] {
    let mut image = [7; 4096];
    image[1048..1052].copy_from_slice(&[log, 0, 0, 0]);
    image[1080..1082].copy_from_slice(&[0x53, 0xef]);
    image
}

#[test]
fn software_disks_need_a_parent_that_mounts_them() {
    let owner = Owner::new("software");
    for name in ["disk-a", "disk-b"] {
        owner.pack(name, "software_disk", &disk(2), "");
    }
    let packs = ["disk-a", "disk-b"];
    assert_refused!(
        owner.refusal_with(&owner.config(&packs), &["disk-a"]),
        Error::DiskPackBase
    );
    owner.mounting_parent();
    let config = owner.config(&packs);
    // The project asks for 128 MiB, which no launch with a disk would give it.
    let refused = owner.refusal_with(&config, &["disk-a"]);
    assert!(
        refused.to_string().contains("runs with 512 MiB"),
        "{refused}"
    );
    assert_refused!(refused, Error::DiskMemory);
    let launchable = |packs: &[&str]| {
        let packs: Vec<String> = packs.iter().map(|name| (*name).into()).collect();
        let overrides = BuildOverrides {
            memory_mib: 512.try_into().ok(),
            packs: Some(&packs),
            ..BuildOverrides::default()
        };
        owner.app(&config, overrides).expect_err("no VM")
    };
    reached_the_builder(launchable(&["disk-a"]));
    // Each pack keeps its own disk, so two compose.
    reached_the_builder(launchable(&packs));

    // Validly signed, but Linux could not mount 1024-byte blocks or another format.
    for unusable in [disk(0), [7; 4096]] {
        owner.pack("disk-b", "software_disk", &unusable, "");
        assert_refused!(
            owner.refusal_with(&owner.config(&packs), &packs),
            Error::DiskFilesystem
        );
    }
}

/// A default base that mounts no disk, one disk pack and one rootfs pack, and
/// `disk-packs` naming `archive`.
fn disk_pack_bases(name: &str, archive: &str) -> (Owner, String) {
    let owner = Owner::new(name);
    owner.mounting_parent();
    owner.write("mounting.boot", &owner.read("parent.boot"));
    let mounting = owner.base_pin();
    owner.parent(&[("init", 0o100755, b"init")]);
    owner.pack("disk", "software_disk", &disk(2), "");
    owner.pack("tools", "rootfs", &contribution("opt/tinymachine/tool"), "");
    let config = format!(
        "{}[custom_bases.disk-packs]\narchive = '{archive}'\npin = '{mounting}'\n{}",
        owner.config(&["disk", "tools"]),
        Owner::trust("custom_bases.disk-packs.trust", "base", "boot-fixture"),
    );
    (owner, config)
}

fn with_pack(owner: &Owner, config: &str, pack: &str, base: Option<&str>) -> Error {
    let packs = [pack.to_owned()];
    let overrides = BuildOverrides {
        base,
        packs: Some(&packs),
        memory_mib: 512.try_into().ok(),
        ..BuildOverrides::default()
    };
    owner.app(config, overrides).expect_err("no VM")
}

#[test]
fn a_disk_pack_with_no_base_named_uses_disk_packs() {
    let (owner, config) = disk_pack_bases("disk-default", "mounting.boot");
    reached_the_builder(with_pack(&owner, &config, "disk", None));
}

#[test]
fn a_rootfs_pack_keeps_the_default_base() {
    let (owner, config) = disk_pack_bases("rootfs-default", "absent.boot");
    let packs = ["tools".to_owned()];
    let overrides = BuildOverrides {
        packs: Some(&packs),
        ..BuildOverrides::default()
    };
    reached_the_builder(owner.app(&config, overrides).expect_err("no VM"));
}

#[test]
fn a_disk_pack_without_that_base_names_it() {
    let (owner, _) = disk_pack_bases("disk-unprovisioned", "mounting.boot");
    let refused = with_pack(&owner, &owner.config(&["disk"]), "disk", None);
    assert!(refused.to_string().contains("disk-packs"), "{refused}");
    assert_refused!(refused, Error::DiskPackBase);
}

#[test]
fn an_explicit_base_is_never_replaced() {
    let (owner, config) = disk_pack_bases("disk-explicit", "mounting.boot");
    assert_refused!(
        with_pack(&owner, &config, "disk", Some("default")),
        Error::Rootfs(RootfsError::SoftwareLayout)
    );
}

#[test]
fn a_machine_with_a_disk_launches_with_512_mib() {
    let (owner, config) = disk_pack_bases("disk-memory", "mounting.boot");
    // The command that launches reads this table; building only lets it be there.
    let config = format!("{config}[firecracker]\nprogram = 'vmm'\n");
    owner.write("owner.toml", config.as_bytes());
    owner.write("script", b"#!/bin/sh");
    for (pack, expected) in [("disk", 512), ("tools", 128)] {
        let sealed = tm_build::seal_program(
            tm_build::Program::File(&owner.path("script")),
            &owner.path("owner.toml"),
            tm_build::ProgramSelection {
                packs: &[pack.to_owned()],
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(sealed.launch_memory_mib(), expected, "{pack}");
    }
}

/// The guest runs an image record only on the `image` base's kernel, from the disk
/// whose signed name is `root`. Anything else would only fail inside the machine.
#[test]
fn an_image_record_needs_the_image_base_and_a_disk_signed_as_root() {
    let owner = Owner::new("image-record");
    owner.mounting_parent();
    owner.write("mounting.boot", &owner.read("parent.boot"));
    let image = owner.base_pin();
    owner.parent(&[("init", 0o100755, b"init")]);
    owner.pack("root", "software_disk", &disk(2), "");
    owner.pack("tools", "software_disk", &disk(2), "");
    let base = |name: &str, archive: &str| {
        format!(
            "[custom_bases.{name}]\narchive = '{archive}'\npin = '{image}'\n{}",
            Owner::trust(
                &format!("custom_bases.{name}.trust"),
                "base",
                "boot-fixture"
            ),
        )
    };
    let config = |packs: &[&str]| {
        owner.config(packs) + &base("disk-packs", "mounting.boot") + &base("image", "mounting.boot")
    };
    owner.write("record", b"TMIMAGE1rest");
    let seal = |config: &str, base, packs: &[&str]| {
        owner.write("owner.toml", config.as_bytes());
        let packs: Vec<String> = packs.iter().map(|name| (*name).into()).collect();
        tm_build::seal_program(
            tm_build::Program::File(&owner.path("record")),
            &owner.path("owner.toml"),
            tm_build::ProgramSelection {
                base,
                packs: &packs,
                ..Default::default()
            },
        )
    };

    // With no base named it takes `image`, not the `disk-packs` of other disk packs.
    let unusable = owner.config(&["root"])
        + &base("disk-packs", "absent.boot")
        + &base("image", "mounting.boot");
    for named in [None, Some("image")] {
        let sealed = seal(&unusable, named, &["root"]).expect("sealed");
        assert_eq!(sealed.input_base, image);
    }
    for (config, named) in [
        (config(&["root"]), Some("default")),
        (config(&["root"]), Some("disk-packs")),
        (owner.config(&["root"]), None),
    ] {
        let refused = seal(&config, named, &["root"]).unwrap_err();
        assert!(
            refused.to_string().contains("base named image"),
            "{refused}"
        );
        assert_refused!(refused, Error::ImageBase);
    }

    // The signed name counts, not the operator's name for the pack.
    let renamed = |from: &str, to: &str| {
        config(&[from]).replace(
            &format!("pack_sources.{from}"),
            &format!("pack_sources.{to}"),
        )
    };
    seal(&renamed("root", "alpine"), None, &["alpine"]).expect("sealed");
    let refused = seal(&renamed("tools", "root"), None, &["root"]).unwrap_err();
    assert!(
        refused.to_string().contains("signed name is root"),
        "{refused}"
    );
    assert_refused!(refused, Error::ImageRoot);
    assert_refused!(
        seal(&config(&["root"]), None, &[]).unwrap_err(),
        Error::ImageRoot
    );
    // A pack without a disk has nothing to mount.
    owner.pack("root", "rootfs", &contribution("opt/tinymachine/tool"), "");
    assert!(seal(&config(&["root"]), None, &["root"]).is_err());
}

/// The owner's configuration names no pack; the caller brings the one disk.
#[test]
fn an_image_root_is_the_only_pack_and_is_verified_like_one() {
    let owner = Owner::new("image-root");
    owner.mounting_parent();
    owner.pack("root", "software_disk", &disk(2), "");
    owner.pack("tools", "software_disk", &disk(2), "");
    let config = format!(
        "{}[custom_bases.image]\narchive = 'parent.boot'\npin = '{}'\n{}",
        owner.config(&["tools"]),
        owner.base_pin(),
        Owner::trust("custom_bases.image.trust", "base", "boot-fixture"),
    );
    owner.write("owner.toml", config.as_bytes());
    owner.write("record", b"TMIMAGE1rest");
    owner.write("script", b"#!/bin/sh");
    let (archive, trust) = (owner.path("root.tinypack"), owner.path("pack.toml"));
    let good = tm_build::ImageRoot {
        archive: &archive,
        pin: owner.pin("root.tinypack"),
        trust: &trust,
        publisher: "tools-fixture",
    };
    let seal = |program: &str, root, packs: &[String]| {
        tm_build::seal_program(
            tm_build::Program::File(&owner.path(program)),
            &owner.path("owner.toml"),
            tm_build::ProgramSelection {
                image_root: Some(root),
                packs,
                ..Default::default()
            },
        )
    };
    let sealed = seal("record", good, &[]).expect("sealed");
    assert_eq!(sealed.pack_trust.len(), 1);
    assert_eq!(sealed.pack_trust[0].snapshot, trust);

    for (program, packs) in [("record", &["tools".to_owned()][..]), ("script", &[])] {
        assert_refused!(seal(program, good, packs).unwrap_err(), Error::ImageRoot);
    }
    let pin = PackageDigest::of(b"other");
    assert_refused!(
        seal("record", tm_build::ImageRoot { pin, ..good }, &[]).unwrap_err(),
        Error::Digest
    );
    let trust = owner.path("base.toml");
    for other in [
        tm_build::ImageRoot {
            publisher: "someone",
            ..good
        },
        tm_build::ImageRoot {
            trust: &trust,
            ..good
        },
    ] {
        assert_refused!(
            seal("record", other, &[]).unwrap_err(),
            Error::ArtifactTrust(_)
        );
    }
    // Its key may be neither the application's nor the base's.
    let archive = owner.path("overlap.tinypack");
    let trusts = ["app.toml", "base.toml"].map(|name| owner.path(name));
    for (key, publisher, trust) in [
        ("app", "fixture", &trusts[0]),
        ("base", "boot-fixture", &trusts[1]),
    ] {
        owner.write("root.ext4", &disk(2));
        let mut bytes = Vec::new();
        tm_build::seal_pack(
            &tm_build::PackSeal {
                name: "root",
                publisher,
                version: "1",
                arch: GuestArch::Aarch64,
                contents: tm_build::PackContents::SoftwareDisk(&owner.path("root.ext4")),
                resources: Default::default(),
                mailbox: None,
                applications: &[],
            },
            &owner.read(&format!("{key}.der")),
        )
        .expect("signed")
        .write(&mut bytes)
        .expect("written");
        owner.write("overlap.tinypack", &bytes);
        let overlap = tm_build::ImageRoot {
            archive: &archive,
            pin: PackageDigest::of(&bytes),
            trust,
            publisher,
        };
        assert_refused!(
            seal("record", overlap, &[]).unwrap_err(),
            Error::SignerOverlap
        );
    }
    let archive = owner.path("tools.tinypack");
    let pin = owner.pin("tools.tinypack");
    assert_refused!(
        seal(
            "record",
            tm_build::ImageRoot {
                archive: &archive,
                pin,
                ..good
            },
            &[]
        )
        .unwrap_err(),
        Error::ImageRoot
    );
}

/// A script has nowhere else to ask for memory.
#[test]
fn a_script_takes_a_packs_minimum_when_it_gives_no_default() {
    let owner = Owner::new("minimum-only");
    owner.parent(&[("init", 0o100755, b"init")]);
    owner.pack(
        "tools",
        "rootfs",
        &contribution("opt/tinymachine/tool"),
        "[resources]\nminimum_memory_mib = 96\n",
    );
    owner.write("owner.toml", owner.config(&["tools"]).as_bytes());
    owner.write("script", b"#!/bin/sh");
    let sealed = tm_build::seal_program(
        tm_build::Program::File(&owner.path("script")),
        &owner.path("owner.toml"),
        tm_build::ProgramSelection {
            packs: &["tools".to_owned()],
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(sealed.launch_memory_mib(), 96);
}

#[test]
fn base_templates_are_validated_and_sealed_only_with_a_boot_key() {
    let owner = Owner::new("template");
    let config = owner.config(&[]);
    owner.write("build.toml", config.as_bytes());
    let build = |template: Option<&Path>| {
        build_base(template, &owner.path("build.toml"), &owner.worker)
            .map(drop)
            .expect_err("no VM")
    };
    reached_the_builder(build(None));
    assert_refused!(build(Some(&owner.path("absent"))), Error::Io(_));
    owner.write("template.toml", b"[files]");
    assert_refused!(build(Some(&owner.path("template.toml"))), Error::Template);
    owner.write(
        "build.toml",
        config
            .replace("boot_signing_key = 'base.der'\n", "")
            .as_bytes(),
    );
    assert_refused!(build(None), Error::Manifest);
    // An owner configuration with no directory has nothing to resolve against.
    assert_refused!(
        build_base(None, Path::new("/"), &owner.worker)
            .map(drop)
            .expect_err("no VM"),
        Error::Manifest
    );
}

#[test]
fn an_init_build_needs_the_builder_and_its_sources_but_no_boot_base() {
    let owner = Owner::new("init");
    let config = owner.config(&[]);
    // Only the builder's selection, as an install writes it before any base.
    let builder_only = &config[config.find("[builder]").expect("builder table")..];
    owner.write("builder.config", builder_only.as_bytes());
    fs::remove_file(owner.path("parent.boot")).expect("no base yet");
    let build = |config: &str| {
        build_init(&owner.root, &owner.path(config), &owner.worker)
            .map(drop)
            .expect_err("no VM")
    };
    assert_refused!(build("builder.config"), Error::Input(..));
    owner.write("guest-init.c", b"int main(void) { return 0; }");
    assert_refused!(build("builder.config"), Error::Input(..));
    owner.write("mailbox-app.h", b"");
    reached_the_builder(build("builder.config"));
    assert_refused!(build("absent"), Error::Input(..));
    owner.write("builder.config", b"not toml [");
    assert_refused!(build("builder.config"), Error::Manifest);
}

#[test]
fn contributions_are_bounded_across_packs_not_only_one_by_one() {
    let owner = Owner::new("combined");
    let packs = ["one", "two"];
    let compose = |files: u32, size: usize| {
        for name in packs {
            let paths: Vec<String> = (0..files)
                .map(|index| format!("opt/tinymachine/{name}-{index}"))
                .collect();
            let data = vec![1; size];
            let mut members: Vec<(&str, u32, &[u8])> =
                vec![("opt", 0o40755, b""), ("opt/tinymachine", 0o40755, b"")];
            members.extend(
                paths
                    .iter()
                    .map(|path| (path.as_str(), 0o100644, &data[..])),
            );
            owner.pack(name, "rootfs", &newc(&members), "");
        }
        owner.refusal_with(&owner.config(&packs), &packs)
    };
    // Each contribution fits; together they pass the byte or member bound.
    assert_refused!(compose(1, 3 << 20), Error::Rootfs(RootfsError::Limit));
    assert_refused!(compose(600, 1), Error::Rootfs(RootfsError::Limit));
}

#[cfg(any(feature = "native-witness", target_os = "linux"))]
mod answered {
    use super::*;
    use std::io::{self, Write};

    /// An owner whose builders answer.
    fn answering_owner(name: &str) -> Owner {
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        return native::owner(name);
        #[cfg(target_os = "linux")]
        Owner::new(name)
    }

    /// A builder that answers any job with `artifact`, claiming `digest`.
    fn builder(owner: &Owner, artifact: &[u8], digest: PackageDigest) {
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        native::builder(owner, artifact, digest);
        #[cfg(target_os = "linux")]
        owner.builder(
            "nix",
            b"builder kernel",
            &crate::stand_in::payload(artifact, digest),
        );
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    mod native {
        use super::*;
        use guest::{Guest, REQUEST, RW, SHUTDOWN};
        use tm_contract::builder_job::ArtifactHeader;

        #[allow(dead_code)]
        mod signed {
            use std::fs;
            use std::path::{Path, PathBuf};
            use std::process::Command;

            include!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../tm-runtime/tests/support/entitled_worker.rs"
            ));

            pub(super) fn worker(root: &Path) -> PathBuf {
                sign_worker(root).expect("signed worker")
            }
        }

        /// An owner whose builder guests really boot.
        pub(super) fn owner(name: &str) -> Owner {
            let mut owner = Owner::new(name);
            owner.worker = signed::worker(&owner.root);
            owner
        }

        // Where the job id arrives in the second receive buffer, and where the
        // reply expects it in the second transmit packet.
        const JOB_ID: usize = 0x11000 + 44 + 60 + 10;
        const REPLY_ID: usize = 0x21000 + 44 + 8;

        pub(super) fn builder(owner: &Owner, artifact: &[u8], digest: PackageDigest) {
            let mut reply = ArtifactHeader {
                id: [1; 16],
                artifact_len: artifact.len() as u32,
                artifact: *digest.as_bytes(),
            }
            .encode()
            .expect("header")
            .to_vec();
            reply.extend_from_slice(artifact);
            let mut guest = Guest::new();
            guest.open_vsock();
            guest.send(REQUEST, 0, b"");
            guest.copy(JOB_ID, REPLY_ID, 16);
            guest.send(RW, 0, &reply);
            guest.send(SHUTDOWN, 2, b"");
            guest.power_off();
            owner.builder("nix", &guest.image(), &guest.shared);
        }
    }

    fn static_elf() -> [u8; 121] {
        let mut bytes = [0; 121];
        bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        bytes[16] = 2;
        bytes[18] = 183;
        bytes[20] = 1;
        bytes[24..32].copy_from_slice(&0x1000_u64.to_le_bytes());
        bytes[32] = 64;
        bytes[52..58].copy_from_slice(&[64, 0, 56, 0, 1, 0]);
        bytes[64] = 1;
        bytes[68] = 5;
        bytes[72] = 120;
        bytes[80..88].copy_from_slice(&0x1000_u64.to_le_bytes());
        bytes[96] = 1;
        bytes[104] = 1;
        bytes
    }

    /// A destination that runs out of room.
    struct Full(usize);
    impl Write for Full {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0 = self
                .0
                .checked_sub(bytes.len())
                .ok_or_else(|| io::Error::from(io::ErrorKind::StorageFull))?;
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_verified_candidate_becomes_a_signed_self_contained_machine() {
        let owner = answering_owner("machine");
        let elf = static_elf();
        builder(&owner, &elf, PackageDigest::of(&elf));
        let build = |config: &str, packs: &[String]| {
            owner.write("build.toml", config.as_bytes());
            // A machine with a software disk boots with more than the project asks.
            let memory_mib = 512.try_into().ok().filter(|_| !packs.is_empty());
            build_project(
                &owner.project(),
                &owner.path("build.toml"),
                &owner.worker,
                BuildOverrides {
                    memory_mib,
                    packs: Some(packs),
                    ..BuildOverrides::default()
                },
            )
        };
        let mut built = build(&owner.config(&[]), &[]).expect("built");
        assert_eq!(built.machine.entrypoint, PackageDigest::of(&elf));
        assert_eq!(built.machine.base, owner.base_pin());
        assert_eq!(built.machine.input_base, built.machine.base);
        assert_eq!(built.model_credential, None);
        // Building names the key file for the caller without needing it to exist.
        let with_key = format!("model_credential = 'model.key'\n{}", owner.config(&[]));
        let named = build(&with_key, &[]).expect("built");
        assert_eq!(named.model_credential, Some(owner.path("model.key")));
        let mut machine = Vec::new();
        let digest = built.machine.write_archive(&mut machine).expect("written");
        assert_eq!(digest, PackageDigest::of(&machine));
        let members = tm_runtime::machine::MachineMembers::read(&machine).expect("machine");
        assert_eq!(
            PackageDigest::of(members.application),
            built.machine.application
        );
        assert_eq!(members.boot_base, owner.read("parent.boot"));
        assert_eq!(
            built
                .machine
                .write_archive(Full(16))
                .expect_err("full")
                .kind(),
            io::ErrorKind::StorageFull
        );

        // A software pack travels inside the machine, after the composed base.
        owner.mounting_parent();
        let disk = disk(2);
        owner.pack("disk", "software_disk", &disk, "");
        let mut built = build(&owner.config(&["disk"]), &["disk".into()]).expect("built");
        assert_ne!(built.machine.base, built.machine.input_base);
        let mut machine = Vec::new();
        built.machine.write_archive(&mut machine).expect("written");
        assert!(machine.windows(4096).any(|window| window == disk));
        // Rewritable: the disk is rewound for each copy.
        let mut again = Vec::new();
        built
            .machine
            .write_archive(&mut again)
            .expect("written again");
        assert_eq!(machine, again);
        for room in [16, machine.len() - 256] {
            assert_eq!(
                built
                    .machine
                    .write_archive(Full(room))
                    .expect_err("full")
                    .kind(),
                io::ErrorKind::StorageFull
            );
        }
    }

    #[test]
    fn a_candidate_the_host_rejects_is_reported_by_its_own_reason() {
        let owner = answering_owner("rejected");
        let elf = static_elf();
        let project = |owner: &Owner| owner.refusal(&owner.config(&[]));
        builder(&owner, &elf, PackageDigest::of(b"something else"));
        assert_refused!(project(&owner), Error::Digest);
        builder(&owner, b"script", PackageDigest::of(b"script"));
        assert_refused!(project(&owner), Error::Entrypoint);

        let template = |owner: &Owner| {
            owner.write("build.toml", owner.config(&[]).as_bytes());
            build_base(None, &owner.path("build.toml"), &owner.worker)
        };
        builder(&owner, b"junk", PackageDigest::of(b"junk"));
        assert_refused!(
            template(&owner).unwrap_err(),
            Error::Rootfs(RootfsError::Format)
        );
        let rootfs = contribution("opt/tinymachine/message");
        builder(&owner, &rootfs, PackageDigest::of(&rootfs));
        let base = template(&owner).expect("sealed base");
        assert_eq!(base.boot.rootfs, PackageDigest::of(&rootfs));
        assert_eq!(base.boot.input_base, owner.base_pin());
        assert_ne!(base.boot.digest, base.boot.input_base);
        owner.parent(&[("other", 0o100755, b"init")]);
        assert_refused!(
            template(&owner).unwrap_err(),
            Error::Rootfs(RootfsError::BaseLayout)
        );
    }
}

/// Two disk packs that each offer `show`; `disk` also offers `fixed`.
fn application_packs(name: &str) -> Owner {
    let (owner, stale) = disk_pack_bases(name, "mounting.boot");
    let show = "[[application]]\nname = 'show'\nprogram = 'bin/show'\nargs = ['-I']\n\
                takes_args = true\nenv = ['K']\nset = { HOME = '/tmp' }\n";
    let fixed = "[[application]]\nname = 'fixed'\nprogram = 'bin/fixed'\n";
    owner.pack("disk", "software_disk", &disk(2), &format!("{show}{fixed}"));
    owner.pack("tools", "software_disk", &disk(2), show);
    // The packs changed, so their pins did.
    let bases = &stale[stale.find("[custom_bases").expect("disk base")..];
    let config = format!("{}{bases}", owner.config(&["disk", "tools"]));
    owner.write("owner.toml", config.as_bytes());
    owner
}

fn seal_words(
    owner: &Owner,
    packs: &[&str],
    words: &[&str],
    env: &[&str],
) -> Result<tm_build::SealedMachine, tm_build::BuildEvidenceError> {
    let words: Vec<std::ffi::OsString> = words.iter().map(Into::into).collect();
    let env: Vec<String> = env.iter().map(|value| (*value).to_owned()).collect();
    let packs: Vec<String> = packs.iter().map(|value| (*value).to_owned()).collect();
    tm_build::seal_program(
        tm_build::Program::Words {
            words: &words,
            env: &env,
        },
        &owner.path("owner.toml"),
        tm_build::ProgramSelection {
            packs: &packs,
            ..Default::default()
        },
    )
}

fn record(argv: &[&str], env: &[&str]) -> PackageDigest {
    let bytes = |strings: &[&str]| -> Vec<Vec<u8>> {
        strings.iter().map(|s| s.as_bytes().to_vec()).collect()
    };
    let (argv, env) = (bytes(argv), bytes(env));
    let argv: Vec<&[u8]> = argv.iter().map(Vec::as_slice).collect();
    let env: Vec<&[u8]> = env.iter().map(Vec::as_slice).collect();
    PackageDigest::of(&tm_package::record::encode(&argv, &env).unwrap())
}

#[test]
fn a_declared_application_is_sealed_as_its_record() {
    let owner = application_packs("application-record");
    let expected = record(
        &["/software/disk/bin/show", "-I", "a b", ""],
        &["HOME=/tmp", "K=v"],
    );
    for word in ["show", "disk:show"] {
        let sealed = seal_words(&owner, &["disk"], &[word, "a b", ""], &["K=v"]).unwrap();
        assert_eq!(sealed.entrypoint, expected, "{word}");
    }
}

#[test]
fn a_name_two_packs_offer_must_say_which() {
    let owner = application_packs("application-ambiguous");
    let refused = seal_words(&owner, &["disk", "tools"], &["show"], &[])
        .err()
        .unwrap();
    assert!(
        refused.to_string().contains("disk:show or tools:show"),
        "{refused}"
    );
    let sealed = seal_words(&owner, &["disk", "tools"], &["tools:show"], &[]).unwrap();
    assert_eq!(
        sealed.entrypoint,
        record(&["/software/tools/bin/show", "-I"], &["HOME=/tmp"])
    );
}

#[test]
fn what_an_application_does_not_declare_is_refused() {
    let owner = application_packs("application-refused");
    for (words, env) in [
        (vec!["fixed", "a"], vec![]),
        (vec!["show"], vec!["OTHER=v"]),
        (vec!["show"], vec!["HOME=/"]),
        (vec!["show"], vec!["K=a", "K=b"]),
        (vec!["show"], vec!["K"]),
    ] {
        assert!(
            seal_words(&owner, &["disk"], &words, &env).is_err(),
            "{words:?} {env:?}"
        );
    }
}

#[test]
fn a_word_no_pack_declares_is_a_script_or_refused() {
    let owner = application_packs("application-script");
    owner.write("show", b"#!/bin/sh");
    owner.write("plain", b"not a script");
    let script = owner.path("show").display().to_string();
    // A path is never an application name, so this is the file.
    let sealed = seal_words(&owner, &["disk"], &[&script], &[]).unwrap();
    assert_eq!(sealed.entrypoint, PackageDigest::of(b"#!/bin/sh"));
    assert!(seal_words(&owner, &["disk"], &[&script, "a"], &[]).is_err());
    assert!(seal_words(&owner, &["disk"], &[&script], &["K=v"]).is_err());
    for word in ["pyhton", &owner.path("plain").display().to_string()] {
        let refused = seal_words(&owner, &["disk"], &[word], &[]).err().unwrap();
        assert!(
            refused.to_string().contains("disk offers: show, fixed"),
            "{refused}"
        );
    }
}

#[test]
fn a_declared_application_wins_over_a_folder_of_its_name() {
    // Tests run in the crate's folder, so `src` is a directory here.
    let offered = [(
        "disk".to_owned(),
        vec![tm_package::pack::Application {
            name: "src".into(),
            program: "bin/src".into(),
            args: Vec::new(),
            takes_args: false,
            env: Vec::new(),
            set: Default::default(),
        }],
    )];
    let chosen = tm_build::choose_word(&["src".into()], &[], &offered).unwrap();
    assert!(matches!(chosen, tm_build::Word::Application("disk", app) if app.name == "src"));
    let refused = tm_build::choose_word(&["src".into()], &["TOKEN=secret".into()], &offered)
        .err()
        .unwrap()
        .to_string();
    assert!(
        refused.contains("TOKEN") && !refused.contains("secret"),
        "{refused}"
    );
}
