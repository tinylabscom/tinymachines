//! Offline development boot bundle packaging.

use std::path::PathBuf;

use clap::Subcommand;
use serde_json::json;
use tm_client::{
    BuilderSeal, Client, GuestArch, MAX_BOOT_BUNDLE_BYTES, MAX_MEMBER_BYTES, MAX_ROOTFS_BYTES,
    PackageDigest, RootfsPreparation, TrustSource, read_bounded,
};

use crate::local::{self, publish as write_new};
use crate::{error::Error, output::Output};

#[derive(clap::Args)]
pub(super) struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Build a signed base from the bundled template or a local template.
    BuildTemplate {
        /// Use a local template instead of the bundled default.
        #[arg(long)]
        template: Option<PathBuf>,
        /// Operator-provisioned builder trust and parent base policy.
        #[arg(long)]
        config: PathBuf,
        /// New signed boot base path.
        output: PathBuf,
    },
    /// Compile the mailbox init from source with the headless builder. Writes
    /// `initramfs.cpio` and `boot.provenance` to a new directory, for
    /// `seal-fixture`.
    BuildInit {
        /// Directory holding `guest-init.c` and `mailbox-app.h`.
        #[arg(long)]
        sources: PathBuf,
        /// A file with the builder's `[builder]` selection, or a whole owner
        /// configuration.
        #[arg(long)]
        config: PathBuf,
        /// New directory for the archive and its input record.
        output: PathBuf,
    },
    /// Verify a pinned rootfs contribution and seal a new development base.
    PrepareRootfs {
        #[arg(long)]
        rootfs: PathBuf,
        #[arg(long)]
        rootfs_digest: PackageDigest,
        #[arg(long)]
        base: PathBuf,
        #[arg(long)]
        base_digest: PackageDigest,
        #[arg(long)]
        base_trust: PathBuf,
        #[arg(long)]
        base_publisher: String,
        #[arg(long, default_value_t = 1)]
        base_minimum_generation: u64,
        #[arg(long)]
        key: PathBuf,
        output: PathBuf,
    },
    /// Sign a headless builder's kernel, payload, base and lock under one manifest.
    /// Writes `builder.toml` and `builder.sig` to a new directory. The operator
    /// enrolls the publisher's key and pins the manifest independently.
    SealBuilder {
        /// `nix` or `bitbake`.
        #[arg(long)]
        toolchain: String,
        /// `aarch64`, the only architecture builds support today.
        #[arg(long, default_value = "aarch64")]
        architecture: String,
        /// Publisher name the operator will enroll.
        #[arg(long)]
        publisher: String,
        #[arg(long)]
        kernel: PathBuf,
        /// ABI 2 boot payload.
        #[arg(long)]
        payload: PathBuf,
        /// Read-only toolchain base.
        #[arg(long)]
        base: PathBuf,
        /// Pinned toolchain input lock.
        #[arg(long)]
        lock: PathBuf,
        /// Separate builder signing key.
        #[arg(long)]
        key: PathBuf,
        /// New directory for the manifest and signature.
        output: PathBuf,
    },
    /// Sign exact Linux boot inputs using the separate offline boot key.
    SealFixture {
        /// Kernel image for the selected architecture (an uncompressed Image on arm64).
        #[arg(long)]
        kernel: PathBuf,
        /// Linux initramfs including the trusted TinyMachines init.
        #[arg(long)]
        initramfs: PathBuf,
        /// Build inputs and provenance record.
        #[arg(long)]
        provenance: PathBuf,
        /// Separate disposable boot P-256 PKCS#8 DER key.
        #[arg(long)]
        key: PathBuf,
        /// Guest architecture the inputs were built for (aarch64 or x86_64).
        #[arg(long, default_value_t = GuestArch::Aarch64)]
        arch: GuestArch,
        /// Declare that this init mounts software disks, so that disk packs
        /// can be composed onto the base.
        #[arg(long)]
        software_mount: bool,
        /// New boot bundle path.
        output: PathBuf,
    },
}

impl Args {
    pub(super) fn run(self, format: Output) -> Result<(), Error> {
        let (kernel, initramfs, provenance, key, arch, software_mount, output) = match self.command
        {
            Command::BuildTemplate {
                template,
                config,
                output,
            } => {
                local::unused_output(&output)?;
                let built = Client::local().build_base(
                    template.as_deref(),
                    &config,
                    &std::env::current_exe()?,
                )?;
                write_new(&output, &built.boot.archive)?;
                return format.summary(format_args!(
                    "built {} using {}\nbase: sha384:{}\nparent: sha384:{}\ntemplate: sha384:{}\nrootfs: sha384:{}",
                    output.display(), built.provenance.builder.as_str(), built.boot.digest, built.boot.input_base, built.template, built.boot.rootfs,
                ), || json!({
                    "status": "built", "artifact": "boot_bundle", "path": output.display().to_string(),
                    "builder": built.provenance.builder.as_str(), "digest": format!("sha384:{}", built.boot.digest),
                    "input_base": format!("sha384:{}", built.boot.input_base), "template": format!("sha384:{}", built.template),
                    "rootfs": format!("sha384:{}", built.boot.rootfs),
                }));
            }
            Command::BuildInit {
                sources,
                config,
                output,
            } => {
                let built =
                    Client::local().build_init(&sources, &config, &std::env::current_exe()?)?;
                let builder = PackageDigest::from_bytes(built.provenance.toolchain);
                let record = format!(
                    "guest_mode=mailbox\nbuilder=sha384:{builder}\nsource=sha384:{}\nlock=sha384:{}\ninitramfs=sha384:{}\n",
                    PackageDigest::from_bytes(built.provenance.source),
                    PackageDigest::from_bytes(built.provenance.lock),
                    built.digest,
                );
                local::create_output_dir(&output)?;
                write_new(&output.join("initramfs.cpio"), &built.initramfs)?;
                write_new(&output.join("boot.provenance"), record.as_bytes())?;
                return format.summary(format_args!(
                    "built init in {}\ninitramfs: sha384:{}\nbuilder: sha384:{builder}",
                    output.display(), built.digest,
                ), || json!({
                    "status": "built", "artifact": "init", "path": output.display().to_string(),
                    "digest": format!("sha384:{}", built.digest), "builder": format!("sha384:{builder}"),
                }));
            }
            Command::PrepareRootfs {
                rootfs,
                rootfs_digest,
                base,
                base_digest,
                base_trust,
                base_publisher,
                base_minimum_generation,
                key,
                output,
            } => {
                local::unused_output(&output)?;
                let prepared = Client::local().prepare_rootfs(RootfsPreparation {
                    base: read_bounded(&base, MAX_BOOT_BUNDLE_BYTES)?,
                    base_pin: base_digest,
                    base_trust: TrustSource {
                        snapshot: &base_trust,
                        publisher: &base_publisher,
                        minimum_generation: base_minimum_generation,
                    },
                    rootfs: &read_bounded(&rootfs, MAX_ROOTFS_BYTES)?,
                    rootfs_pin: rootfs_digest,
                    signing_key: &read_bounded(&key, tm_client::MAX_KEY_BYTES)?,
                })?;
                write_new(&output, &prepared.archive)?;
                return format.summary(format_args!("sealed new development base sha384:{}\ninput base: sha384:{}\nrootfs: sha384:{}\npath: {}", prepared.digest, prepared.input_base, prepared.rootfs, output.display()), || json!({
                    "status": "sealed", "artifact": "boot_bundle", "digest": format!("sha384:{}", prepared.digest),
                    "input_base": format!("sha384:{}", prepared.input_base), "rootfs": format!("sha384:{}", prepared.rootfs),
                    "path": output.display().to_string(),
                }));
            }
            Command::SealBuilder {
                toolchain,
                architecture,
                publisher,
                kernel,
                payload,
                base,
                lock,
                key,
                output,
            } => {
                let sealed = Client::local().seal_builder(
                    &BuilderSeal {
                        toolchain: &toolchain,
                        architecture: &architecture,
                        publisher: &publisher,
                        kernel: &kernel,
                        payload: &payload,
                        base: &base,
                        lock: &lock,
                    },
                    &read_bounded(&key, tm_client::MAX_KEY_BYTES)?,
                )?;
                local::create_output_dir(&output)?;
                write_new(&output.join("builder.toml"), sealed.manifest.as_bytes())?;
                write_new(&output.join("builder.sig"), &sealed.signature)?;
                return format.summary(format_args!(
                    "sealed builder in {}\nmanifest pin: {}\npublisher key id: {}",
                    output.display(), sealed.manifest_pin, sealed.key_id,
                ), || json!({
                    "status": "sealed", "artifact": "builder", "path": output.display().to_string(),
                    "manifest_pin": sealed.manifest_pin.to_string(), "key_id": sealed.key_id.to_string(),
                }));
            }
            Command::SealFixture {
                kernel,
                initramfs,
                provenance,
                key,
                arch,
                software_mount,
                output,
            } => (
                kernel,
                initramfs,
                provenance,
                key,
                arch,
                software_mount,
                output,
            ),
        };
        local::unused_output(&output)?;
        let kernel = read_bounded(&kernel, MAX_MEMBER_BYTES)?;
        let initramfs = read_bounded(&initramfs, MAX_MEMBER_BYTES - kernel.len())?;
        let provenance = PackageDigest::of(&read_bounded(&provenance, 64 * 1024)?);
        let key = read_bounded(&key, tm_client::MAX_KEY_BYTES)?;
        let seal = if software_mount {
            Client::seal_software_boot_bundle_for
        } else {
            Client::seal_boot_bundle_for
        };
        let archive = seal(
            &Client::local(),
            arch,
            &kernel,
            &initramfs,
            provenance,
            &key,
        )?;
        let digest = tm_client::boot_digest(&archive)?;
        write_new(&output, &archive)?;
        let digest = format!("sha384:{digest}");
        // Scripts read the digest from this line, so it stays the only one.
        format.summary(format_args!("sealed development boot bundle {digest}"), ||
            json!({"status": "sealed", "artifact": "boot_bundle", "arch": arch.as_str(), "abi": tm_client::GuestTarget::fixture(arch).abi, "digest": digest, "path": output.display().to_string()}))
    }
}
