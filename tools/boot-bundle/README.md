# Boot bundle inputs

Builds the Linux kernel, the initramfs, and a test app that TinyMachines boots
in a VM. The outputs are **unsigned**; the `tinymachine` CLI signs them
separately.

```text
tools/pins.txt   + kernel.org source --> build-kernel.sh ----> Image ------------+
                                                                                       |
guest-init.c ---------------------------> build-initramfs.sh -> initramfs.cpio --+-> base seal-fixture ----> .boot
                                                   |
mailbox-fixture-app.c -----------------------------+--------------> fixture-app ---------> package seal-fixture -> .tinymachine
```

At launch, the host verifies both signed archives. The guest's `/init` then
receives the app over vsock, checks its SHA-384, and runs it as an unprivileged
user. The app is never part of the initramfs.

`/init` stays up and serves the mailbox: it runs the app for each Call or Cast,
or once as a plain program.

## Build

The commands below use x86_64 Debian 12 and cross-compile, so no arm64 machine
or KVM is required. An aarch64 Linux host with `gcc` and static zlib can also
build the arm64 guest natively; [`tools/seed`](../seed/README.md) does this.

```sh
sudo dpkg --add-architecture arm64
sudo apt-get update
sudo apt-get install --no-install-recommends \
  bc binutils-aarch64-linux-gnu bison ca-certificates curl flex gcc \
  gcc-12-aarch64-linux-gnu gpgv libc6-dev libc6-dev-arm64-cross make \
  xz-utils zlib1g-dev:arm64
```

Download the pinned kernel source and its signature, and provide a keyring
containing the pinned signer as `linux-release.gpg`
([how to get them](REFERENCE.md#development-arm64-linux-kernel-builder)).
Then, from the repository root:

```sh
read -r _ version _ < <(grep '^linux ' tools/pins.txt)
mkdir -p target
bash tools/boot-bundle/build-kernel.sh \
  "linux-$version.tar.xz" "linux-$version.tar.sign" linux-release.gpg target/boot-kernel
bash tools/boot-bundle/build-initramfs.sh target/boot-kernel target/boot-mailbox
```

A volume's first launch also appends `format.cpio`, which holds only `mke2fs`,
built from the source pinned as `e2fsprogs` in `tools/pins.txt`:

```sh
bash tools/boot-bundle/build-format.sh \
  target/boot-kernel "e2fsprogs-$e2fsprogs_version.tar.xz" target/boot-format
```

The same arm64 guest boots under HVF and Firecracker. A host that connects to
the guest puts `TM_HOST_CONNECTS=1` on the kernel command line, as the Linux
host does; without it the guest dials the host, as HVF expects.

For x86_64, install `libelf-dev` and `zlib1g-dev:amd64`, add `--arch x86_64`
to the kernel command, and use separate output directories. The kernel is then
named `vmlinux` instead of `Image`. The initramfs script detects x86_64 from
the kernel config.

`build-kernel.sh` makes the workload kernel unless given a profile: `--builder`
for the isolated builder toolchain, or `--image` for programs that run on a
container image's filesystem (PID and IPC support, threads, event and overlay
filesystem calls, but no user or network namespaces). The profile goes before
`--arch x86_64`. `just builder` seals the image kernel as the custom base
`image` and as `disk-packs`, both of which mount software disks.

**Signed Firecracker base migration:** The listening PID 1 requires a matching
host that initiates the connections. Old signed bases dial out; signing them
again without replacing `/init` does not migrate them. For each supported
architecture, rebuild the Firecracker initramfs, verify its hashes and
`guest_transport=firecracker-host-connect-v1` in `boot.provenance`, then seal
and sign a new `.boot`. Re-seal applications against the new base digest and
distribute the new boot and application pins together. Do not reuse old pins
or relax signature checks. HVF bases and their pins do not change.

Output directories must not already exist. Next, [seal and run the
result](../../README.md#local-cold-launch-development-fixture).

To try TinyMachines without building anything, use the
[signed-boot demo](../../examples/signed-boot/README.md), which includes
prebuilt guest files.

## Architecture support

macOS uses Hypervisor.framework (HVF) and Linux uses Firecracker on KVM. The
x86_64 requirement above is for the build machine, not the guest.

| Guest | Host | Sign and verify | Build scripts | Boot |
| --- | --- | --- | --- | --- |
| arm64 | macOS (HVF) | Yes | Yes | Yes |
| arm64 | Linux (KVM) | Yes | Yes | [Previous guest-connect boot witnessed on one board, not qualified](../../specs/plans/assurance.md#arm64-linux-on-one-board); launch now refuses that board |
| x86_64 | Linux (KVM) | Yes, with `--arch x86_64` | Yes | Previous guest-connect boot witnessed on AMD and Intel; host-connect boot not yet witnessed |

Both `seal-fixture` commands accept `--arch` and default to `aarch64`. The flag
records what the files were built for; it does not check them. Launch refuses a
bundle signed for an architecture the local backend cannot boot.

To run on Linux, [pin a Firecracker
executable](../../README.md#local-cold-launch-development-fixture) in `run.toml`.
To run the native tests on a KVM host, put `kernel` (the matching `vmlinux` or
`Image`), `initramfs.cpio`, and `fixture-app` in one
directory. Provision namespace permissions
and read/write access to `/dev/kvm` for the user running the test.

```sh
TM_FIRECRACKER=/absolute/path/to/firecracker \
TM_FIRECRACKER_GUEST_DIR=/absolute/path/to/guest \
  sh -c 'cargo build --locked --example mailbox_driver &&
    cargo test --locked --workspace --test native_firecracker --test firecracker_cli \
      -- --ignored --test-threads=1'
```

For the guest-response witness, use provisioned guest files from this checkout.
On Mac, set `TM_SLICE4_SIGNED_FIXTURE_DIR` to the signed `boot/` fixture from
`tools/seed/coverage-fixtures.sh`, then run:

```sh
cargo test --locked -p tm-vmm --features native-witness --test native_hvf \
  native_fixture_replies_and_changed_app_is_refused -- --exact
```

The witness fails without its fixture. It requires an opcode-2 reply from the
fixture app through the mailbox and a successful exit, then supplies changed
app bytes under the original digest and requires boot readiness to fail.
This is evidence for a particular native run, conditional on the provisioned
guest and trusted native backend; it does not prove hypervisor instruction
execution or which kernel/initramfs bytes executed. The VMM-level test
supplies the fixture's raw kernel, initramfs and app; it does not authenticate
the signed package or its publisher (the runtime custody tests exercise that
separate boundary).

To add an architecture or host:

1. Add a backend that implements `VmBackend` in `crates/tm-vmm`, including
   kernel loading, CPU setup, and device discovery.
2. Add it to `LocalBackend` in `crates/tm-runtime/src/launch/cold.rs`, with the
   guest architecture it boots.
3. For a new guest architecture, add its compiler, libraries, kernel image, and
   kernel options to the build scripts, and its timer to
   `mailbox-fixture-app.c`. Add it to `GuestArch` if it is not there.
4. Boot it on real hardware. A cross-compile or emulated boot does not qualify
   a backend; see [the plan](../../specs/plan.md#8-second-backend-pinning-and-portability).

## More detail

- [Guest protocol and app pipe ABI](REFERENCE.md#slice-5-mailbox-initramfs-and-app)
- [Native test fixtures](REFERENCE.md#native-mailbox-transport-witness)
- [Adding files to the guest rootfs](REFERENCE.md#prepare-a-pinned-rootfs-contribution)
