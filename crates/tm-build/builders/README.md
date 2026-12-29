# TinyMachines headless builder base

These recipes are for builder-image producers, not TinyMachines users. They
assemble arm64 and amd64 Linux ext4 bases. TinyMachines init and the job runner
are built separately and supplied in the ABI 2 boot payload.

| Path | Owns |
|---|---|
| `flake.nix` / `flake.lock` | Host/target matrix and the pinned package source |
| `image/` | Shared ext4 assembly, root ownership, ABI marker, and checks |
| `toolchains/nix/` | Nix closure and the offline recipes: one C program, a filesystem template, the mailbox init |
| `toolchains/bitbake/` | Pinned Poky source and BitBake tool closure |
| `payload/` | Guest init, job handling, and development probes |

The flake exposes `builder-aarch64-linux` and `builder-x86_64-linux` for
Nix, and `bitbake-aarch64-linux` and `bitbake-x86_64-linux` for the BitBake
bases. Those selectors are available to both architectures on macOS and
Linux. `default` selects the Nix image for the host’s architecture. On
macOS, assembly still runs on a configured `x86_64-linux` Nix builder, not
Darwin. An image output is not a native runtime or managed-toolchain support
claim. TinyMachines users do not install host Nix or another build toolchain.

```sh
nix build --no-link --print-out-paths --no-write-lock-file --no-update-lock-file \
  --no-use-registries "path:$PWD/crates/tm-build/builders#builder-aarch64-linux"
```

If Nix reports `Required system: x86_64-linux` on macOS, the flake resolved
but no suitable builder is configured. With an existing Linux Nix builder
reachable as `linux-builder`, a producer can dispatch assembly explicitly:

```sh
nix build --builders 'ssh-ng://linux-builder x86_64-linux' --max-jobs 0 \
  --no-link --print-out-paths --no-write-lock-file --no-update-lock-file \
  --no-use-registries "path:$PWD/crates/tm-build/builders"
```

The Nix daemon needs SSH access to that builder; alternatively, run the first
command directly on the provisioned Linux producer. This is not the
TinyMachines headless job path.

Build the separate arm64 builder kernel on the Linux image producer, using
[the pinned upstream tarball and independently provisioned keyring](../../../tools/boot-bundle/README.md):

```sh
read -r _ linux_version linux_sha256 linux_signer < <(grep '^linux ' tools/pins.txt)
linux_sha256=${linux_sha256#sha256:}
bash tools/boot-bundle/build-kernel.sh \
  "linux-$linux_version.tar.xz" "linux-$linux_version.tar.sign" linux-release.gpg \
  /tmp/tm-builder-kernel --builder
```

The builder profile adds ext4 and the Linux namespaces used by the builder;
it still refuses a kernel with network-device support. The default workload
profile stays unchanged.

Build the unsigned ABI 2 block-boot smoke payload alongside the kernel:

```sh
bash crates/tm-build/builders/payload/build-boot-probe.sh /tmp/tm-builder-kernel /tmp/tm-builder-probe
```

This payload checks the mounted base markers, receives the fixed `nix-version`
probe over vsock, and runs `nix --version` as an unprivileged process. It
returns a distinct probe result and waits for host acknowledgement before
powering off. It is a development probe, not the managed job runner.

The output is an **unsigned base candidate**, not a bootable TinyMachines
builder distribution. It needs a verified kernel for the selected guest
architecture with built-in ext4, virtio-blk and vsock, its matching ABI 2 boot payload, and independent sealing
and verification before native boot. Do not use the workload boot fixture as
a builder kernel or install Nix on the workload host. The image does not
contain BitBake, Buildroot, or any MVM binaries.

## Seal the builder

Once the kernel, ABI 2 payload, read-only base and input lock exist, sign
their exact digests under one manifest with a key used for nothing else:

```sh
tinymachine base seal-builder --toolchain nix --publisher my-builder \
  --kernel Image --payload builder-job.cpio --base builder-rootfs.ext4 \
  --lock nix-inputs.lock --key builder.der ./builder
```

This writes `builder/builder.toml` and `builder/builder.sig` (`--architecture`
defaults to `aarch64`; a second seal into the same directory refuses) and
records `BuilderSealed` in the operation log. It prints the manifest pin and
the publisher key ID. The operator then enrolls that key in a trust snapshot
and puts the pin in `[builder]` of `owner-build.toml`. Sealing grants no
trust, and `build` verifies the manifest and every part again before a job
runs. TinyMachines uses the same function for its own builders.

## Workload builder selection

The workload definition selects the producer independently of the VM backend:

```toml
entrypoint = "/bin/example"
[source]
project = "."
builder = "nix"
```

Omitting `builder` for a `project` selects Nix. An explicit `bitbake`
(also `yocto`) selects the offline C-entrypoint developer lane, not general
Yocto image/template support. `buildroot` is a recognized but unqualified selection. An unavailable or
incompatible selection refuses rather than falling back to Nix. An external
`yocto_rootfs` input remains an import and cannot select a managed builder.

## Operator-provisioned development build

The first `tinymachine build` format compiles a single `app.c` in an offline
arm64 Nix or BitBake builder on Apple Silicon. Use the configuration above with
`entrypoint = "/bin/app"`. The source directory contains `app.c`; extra
package requests, build files, or policy effects are not implemented by this
initial format. Nix does not run on the host. `build` prepares a signed app;
it does not launch it or alter the independently signed workload base.

```sh
tinymachine build PROJECT --config /path/to/operator/build.toml \
  --output /path/to/new-app.tinymachine --json
```

`build.toml` is selected by the operator, not taken from the project. Paths
are relative to that file (absolute paths are accepted). A development
operator config has this structure:

```toml
workload_base = "fixture.boot"
workload_base_pin = "<digest printed when the workload base was signed, in hex>"
app_signing_key = "app.der"

[workload_base_trust]
snapshot = "boot-trust.toml"
publisher = "boot-fixture"
minimum_generation = 1

[builder]
manifest = "builder.toml"
manifest_pin = "<sha384 hex of the exact builder manifest>"
signature = "builder.sig"
kernel = "Image"
payload = "builder-probe.cpio"
base = "builder-rootfs.ext4"
lock = "nix-inputs.lock"

[builder.trust]
snapshot = "builder-trust.toml"
publisher = "builder-fixture"
minimum_generation = 1
```

The development builder publisher signs the exact UTF-8 bytes of
`builder.toml` prefixed with `tinymachines/builder/manifest/v1` and a NUL byte.
The detached signature is a raw 4627-byte ML-DSA-87 signature, not an
ASN.1 wrapper. The manifest has `version = 1`, `boot_abi = 2`,
`architecture = "aarch64"`, the exact `toolchain` (`"nix"` or `"bitbake"`),
SHA-384 fields `kernel`,
`payload`, `base`, and `lock`, plus `[publisher]` with `name` and `key_id`
(SHA-384 of the raw ML-DSA-87 public key). Enroll that key independently
in the same bounded trust-snapshot format as the workload base. The builder,
workload base, and application signers must be distinct. This is local
development trust, not public builder distribution or release signing.

For the job payload, pass `--nix-job` to `payload/build-boot-probe.sh` and use the
`nix-inputs.lock` emitted next to the corresponding Nix base. This prepares
an offline, pre-provisioned compiler closure. The guest uses an unprivileged
job process and a private writable overlay; the verified base stays read-only.

For native development coverage, set `TM_NIX_BUILD_FIXTURE_DIR` to a private
prepared directory containing `owner-build.toml` and its inputs, including
`fixture.boot`. The native CLI acceptance test then exercises default and
explicit Nix builds, no-clobber output, and unavailable BitBake refusal. Keep
disposable keys, downloaded inputs, and coverage artifacts outside the checkout.

## Builder-only scratch witness

`payload/build-boot-probe.sh ... --scratch-probe` builds a guest that writes,
flushes, and reads one marker sector on the separate `/dev/vdb` device.
Pass a fresh path inside a private `/tmp` directory as the optional fourth
argument to `hvf_builder_boot_probe`. The probe creates an 8 MiB disposable
file, unlinks it before boot, checks the guest marker after confirmed teardown,
and refuses to overwrite an existing path. The verified base remains
read-only; normal Nix jobs and workload VMs do not get this scratch device.
This demonstrates the block mechanism, not BitBake execution or a reservation
of free host disk space.

Use `--bitbake-job` and the corresponding `bitbake-inputs.lock` for the
BitBake C-entrypoint lane. It runs the pinned BitBake engine with the
fixture recipe inside the VM and formats a fresh 128 MiB anonymous scratch
file. This capacity applies to the fixture alone, not Yocto images. A full
Yocto build requires larger admitted storage and pinned staged dependencies.

## Build a signed workload base from a template

Use the same verified Nix builder provisioning above, with a payload and base
that support the template output format. Select the independently enrolled
boot signing key with `boot_signing_key` in the operator config. The input
`workload_base` is the signed parent with the exact supported kernel and init;
it is not modified or substituted.

```sh
tinymachine base build-template --config owner-build.toml default.boot
tinymachine base build-template --config owner-build.toml \
  --template custom.toml custom.boot --json
```

Omit `--template` to use the bundled development template. A local template
uses the same bounded literal-file schema:

```toml
[files]
message = "Example data\n"
```

Names are flat and limited to letters, digits, dots, hyphens and underscores;
leading dots are not accepted. The files appear only below
`/opt/tinymachine`. The guest invokes its pinned Nix recipe rather than
executing a template-provided shell command. The host validates the exact
returned archive and seals a new boot base. Apps must pin that digest;
future signed packs are preparation inputs, not layers merged at launch.
This first format is not general distribution-image or pack support.
