# Boot bundle reference

Detailed build notes, guest protocols, and native test fixtures. Start with
the [README](README.md) for an overview and the short build path.

## Development arm64 Linux kernel builder

`build-kernel.sh` builds the Linux component of the Slice 4 boot bundle
on **x86_64 Linux**. It does not produce an initramfs, sign a TinyMachines boot
bundle, start a VM, or require KVM. Use the same script on a developer Linux
builder or a GitHub Actions Linux runner; an HVF witness is a different job.

On Debian 12, the additional build packages are `gcc-12-aarch64-linux-gnu`,
`binutils-aarch64-linux-gnu`, `bc`, `bison`, and `flex` (without recommends).
The builder also needs native `make` and a C toolchain for Kbuild's host
utilities plus `tar`, `xz`, `gpgv`, and standard coreutils. It needs no
container engine, emulation, compiler cache, or arm64 userspace sysroot.

The `linux` line of [`tools/pins.txt`](../pins.txt) is the single reviewed source for the upstream version,
compressed source SHA-256, and release signer fingerprint. Download the
archive and detached signature from kernel.org. Provision a GnuPG public
keyring independently using [kernel.org’s signing guidance][keys] and the
pinned fingerprint, not a key obtained from the detached signature.

```sh
read -r _ linux_version linux_sha256 linux_signer < <(grep '^linux ' tools/pins.txt)
linux_sha256=${linux_sha256#sha256:}
linux_series=${linux_version%%.*}
source_url="https://cdn.kernel.org/pub/linux/kernel/v${linux_series}.x/linux-${linux_version}.tar"
curl -fSLO "$source_url.xz"
curl -fSLO "$source_url.sign"
JOBS=8 bash tools/boot-bundle/build-kernel.sh \
  "linux-$linux_version.tar.xz" "linux-$linux_version.tar.sign" linux-release.gpg \
  /tmp/tm-workload-kernel
```

For an advisory, update the pin deliberately, independently verify any new
signer, and rebuild and qualify both kernel profiles before advancing the
signed image pins. The recipe never follows a moving tag or refreshes trust.

Pass `--arch x86_64` for a Firecracker guest. It builds `vmlinux` with ACPI and
KVM guest support, and needs `libelf-dev`. One `init` serves both transports.
With `TM_HOST_CONNECTS` on the kernel command line, `guest-init.c` listens on guest vsock port **4050** for the boot stream.
PID 1 accepts only host CID 2 and closes each listener after one accept,
before reading the app header. It never falls back to dialing. Without that
argument the guest dials the host, as HVF expects.
A reset alone looks the same to the host as a crash, so PID 1 also listens on guest port **4051**. Both listeners
are ready before PID 1 accepts the host's **4051** finish connection first,
then its **4050** ABI-2 boot/carrier connection. The relay closes its copy of 4051 before reading even the
app header, so its app never holds the finish socket. To stop, the host ends
the idle carrier after acknowledging readiness. Only after the relay has read
EOF between complete submissions and exited successfully does PID 1 send
`0xae` on 4051. It waits for host EOF there before resetting. A truncated
frame, failed relay or lost VM is not a confirmed stop. Never interpret a
carrier byte or a successful Firecracker process exit alone as confirmation.

The output directory must not already exist. The script verifies the exact
compressed source digest and upstream signature, builds only the uncompressed
arm64 `Image` with a checked built-in device configuration, and records the
resolved config, tools, source signer, and hashes next to the image. Keep
`Image`, `kernel.config`, `kernel.provenance`, and `source-signature.txt` as build
outputs; the extracted `source/` and `kbuild/` trees are working files.

Development baseline: the Ryzen 5 3600 Debian 12 builder, with GCC 12.2.0,
binutils 2.40, and `JOBS=8`, completed source verification, extraction,
configuration and a clean build in **107.93 seconds** from downloaded inputs.
`Image` was **4,528,136 bytes**. Source and build trees occupied about 1.8 GiB
combined. This is one build sample, not a runtime or GitHub Actions timing.

## TinyMachines development initramfs

On the same x64 Linux builder, install `libc6-dev-arm64-cross` (without
recommends) for statically linking the small guest executables. This package
is not needed to build Linux itself. From the kernel recipe's output:

```sh
bash tools/boot-bundle/build-initramfs.sh target/boot-kernel-arm64 target/boot-initramfs-arm64
```

The builder needs zlib; see [the next section](#slice-5-mailbox-initramfs-and-app). The resulting `initramfs.cpio` contains only `/init`; `fixture-app` is a
**separate** input to the application sealer. On HVF, PID 1 connects to host CID 2,
port 4050, for the boot and mailbox stream.
A host that restored the guest from a snapshot first sends `TMSEED01`, 48
random bytes and the time as big-endian 64-bit nanoseconds since 1970. Every
guest restored from one snapshot has the same random state and clock, so PID 1
reseeds the kernel with them, sets the clock, and answers `TMSEEDED`. The host
sends no part of the app, nor `TMBOOT02`, before that answer. A guest without this step refuses the message and closes the stream.
While a guest is idle, the host can save it as it runs. It sends the envelope
length `0xffffffff` in place of a message. PID 1 stops every other process,
listens on **4051** again and answers `TMHELD01`. From then the closed
connection is a save, not a lost host. The original and every restored copy
accept a new 4051 connection, then 4050, and read `TMBACK01` (the original,
answered `TMBACKOK`) or `TMSEED01` with its bytes as above (a copy, answered
`TMSEEDED`). Only then do the stopped processes continue, so none runs in a copy
on the original's random state.

That is Firecracker, where the host connects. A guest that dials out (HVF) keeps
its one stream through a save: it answers `TMHELD01` and reads `TMBACK01` or
`TMSEED01` on the same connection, and neither side reconnects.

The host supplies the overall deadline. This is not a generic guest execution
service. Building it is not evidence
that a native launch or readiness exchange has run.

Before PID 1 runs an app it installs a seccomp filter in that process. A new
`AF_VSOCK` socket fails with `EAFNOSUPPORT`, `io_uring_setup` fails with
`ENOSYS`, and a system call from another architecture kills the app. PID 1 and
the relay are not filtered. An app is never run without the filter, so this
`init` needs a kernel built with `SECCOMP` and `SECCOMP_FILTER`: rebuild the
kernel and reseal the boot base together. A base built earlier keeps its old
behaviour and gains no new guarantee.

## Slice 5 mailbox initramfs and app

On the same Debian 12 x64 builder, additionally provision the **arm64** zlib
development package (not the host's amd64 `libz.a`):

```sh
sudo dpkg --add-architecture arm64
sudo apt-get update
sudo apt-get install --no-install-recommends zlib1g-dev:arm64
bash tools/boot-bundle/build-initramfs.sh \
  target/boot-kernel-arm64 target/boot-initramfs-arm64
```

The builder needs `zlib.h`, the target's `zconf.h`, and static
`/usr/lib/aarch64-linux-gnu/libz.a`. The Debian package version is recorded in
`boot.provenance`. zlib is statically linked into `/init` only; no guest
userspace packages are installed. Seal the new `initramfs.cpio` and the separate
`fixture-app` with `base seal-fixture` and `package seal-fixture`. Pin the digest
that sealing the boot bundle prints in the application. Both commands sign the
`linux-mailbox-v1` ABI and report it in `--json`. Sealing labels and
authenticates the bytes; it does not prove they boot.

`/init` requires `TMBOOT02`, a big-endian 32-bit length (1 byte to 4 MiB), the
48-byte SHA-384 of the exact admitted decoded app member, and the app bytes. It
checks that digest with Linux AF_ALG, seals the executable in a memory file,
and hands the app and vsock descriptors to a relay child. PID 1 closes its
copies, waits for the relay, and retains shutdown authority. The relay drops
to UID/GID 65534 with no supplementary groups and `no_new_privs`, disables
process dumping, and only then sends `TMREADY2`, **before** any app execution.
Before readiness the relay reads back its real, effective, and saved IDs,
supplementary groups, `no_new_privs`, and dumpable state. The signed fixture app
independently checks its IDs, groups, and `no_new_privs` before acknowledging
input.
The app inherits the relay's unprivileged credentials, but not its vsock
socket. A workload can still interfere with a same-UID process inside its own
VM; separate guest principals are not claimed here. The relay waits for
`0xad`, then processes serial invocations on the same vsock until the host
closes it; there is no legacy fallback. Each frame is prefixed with a 32-bit
big-endian complete-frame
length (max 66,565), then version `1`, a 32-bit big-endian decoded length
(max 65,536), and exactly one zlib stream. Correlation and envelope tags are
defined by `crates/tm-contract/src/mailbox.rs`. Malformed submissions terminate
the carrier instead of attempting resynchronization.

Each complete Call/Cast gets `Delivered` from the relay. Only the retained
sealed app is invoked, with `argv = ["app"]`, an empty environment, UID/GID
65534, no supplementary groups, and `no_new_privs`.

A program that starts with `TMIMAGE1` is not executable code but a record of what
to run with the software disk `root` as `/`. For it alone the relay keeps root,
which building the sandbox needs, and accepts only plain runs. The command gets
its own PID, IPC and mount namespaces, a writable in-memory layer over the disk, the
record's user and environment, `no_new_privs`, the vsock filter, and at most the
capabilities `CHOWN DAC_OVERRIDE FOWNER FSETID KILL SETGID SETUID SETPCAP
NET_BIND_SERVICE`. As root on Linux with a static BusyBox at `/bin/busybox`, run
`cargo test --test boot_bundle -- --ignored` to check it, as the **Image sandbox** CI
job does.
Image programs see a full `/proc`, including `/proc/cmdline`.

The guest also avoids routine VM-identifying metadata at this application
boundary. When packs require procfs, PID 1 mounts it with `subset=pid`, retaining
per-process entries such as `/proc/self/fd` but omitting global CPU, command-line,
device-tree and interrupt entries. Mounted virtual block-device nodes are
unlinked, `/init` becomes unreadable before the credential drop, and the app
memfd has the generic name `app`. A kernel without `subset=pid` support refuses
the mount and does not launch the app. Rebuild and reseal the boot base to apply
these rules. The Firecracker software-disk native test checks this view from
the unprivileged app.

This is metadata reduction, **not a guarantee that virtualization is
undetectable**. Native app code can still execute architecture instructions such
as CPUID and can measure timing and device behavior. Concealment is not a VM
escape boundary; the VMM, guest kernel and host sandbox remain that boundary.

Its pipes have this ABI:

- **stdin:** one kind byte (`01` Call, `02` Cast), then up to 65,495 binary
  body bytes, then EOF. No terminal or subsequent input.
- **Plain runs (`run`):** stdin is the body alone, fd 3 has no reader, and
  there is no `Acknowledged` or `Reply`. fd 4 and fd 5 work from the start.
- **fd 3:** the app may write `01` once after accepting the input;
  `Acknowledged` is emitted only for that app byte. A Call app may follow the
  ACK with a 32-bit big-endian reply length and exactly that many bytes
  (max 65,495), then EOF. A missing or invalid reply is not synthesized; Cast
  cannot emit `Reply` even if its app writes extra data to fd 3.
- **fd 4 / fd 5:** after acknowledging input, the app can propose one peer
  operation on fd 4: kind (`01` Call, `02` Cast), big-endian `u32` length,
  then a 16-byte destination workload, an 8-byte nonzero destination epoch,
  and up to 65,471 input bytes. The relay supplies source correlation from
  the active invocation, never from app bytes. The response on fd 5 is a
  tag byte, big-endian `u32` length, and a status byte or Call reply body.
  Tag `13` carries an inspected peer Call reply only. Tag `14` carries one
  status byte: `0` accepted (Cast only), `1` not granted, `2` stale destination,
  `3` queue or submission budget full, `4` failed, or `5` unknown. These
  are private pipes, not access to a direct guest network endpoint.
- **fd 4 / fd 5, domain event extensions:** after the ACK, write tag `15`
  (decimal, no length or payload) to query the opaque task reference once.
  Response tag `16` carries 32 ASCII lowercase hex bytes matching the signed
  mailbox attempt ID. Write tag `17`, then a big-endian `u32` payload length,
  a one-byte route, a big-endian `u16` schema length, then schema and body
  bytes. Schema length is 1–255 bytes; schema and body together are at most
  2,000 bytes. The schema is a label, not a registered type or text field.
  Read each response before another request; at most eight event proposals
  are allowed per invocation, including denied proposals. Response tag `18`
  carries one status byte (`0` queued to socket, `1` denied, `2` unavailable
  including backpressure). Both new responses keep the existing tag and
  big-endian `u32` response length prefix. Malformed or over-budget
  requests fail the exchange.
- **stdout and stderr:** separate bounded pipes and raw chunks up to 4,096
  bytes, with independent zero-based sequences and separate EOF events. Pipe
  readiness and carrier backpressure control the stream; there is no guest
  spool. `Exited` comes last, from `waitpid` on the exact child (negative for
  a signal), not from the app. The host owns the overall deadline and output
  policy.

Fixture body `01` (hex) lists the actual guest `/`, with metadata and an
`init` entry. Fixture body `02` follows timed appends to a fixed anonymous
`fixture.log`; it streams `fixture-log: first`, `second`, and `third` on stdout
and `follow: watching fixture.log` on stderr. Fixture body `03` extends that
stream for native detach/reattach tests; rebuild the app before testing the
new opcode. Call replies carry the listing or
`follow complete\n`; Cast has the same observable output and no reply. Other
payloads exit `2` without an ACK. Neither operation takes a caller-selected
path.

In a disposable Linux VM with AF_ALG SHA-384, a native C toolchain, and native
zlib development headers, run `sudo python3 tools/boot-bundle/test-mailbox-relay.py`
for the sealed-app, carrier and Firecracker shutdown checks over local Unix sockets.
`python3 tools/boot-bundle/test-mailbox-relay.py --shutdown-only` runs just the
unprivileged connection and supervisor checks, including non-host CID rejection
on each port and a simulated successful relay exit. That form also runs in the
workspace tests on Linux. Both build the init and relay with AddressSanitizer and
UndefinedBehaviorSanitizer; the guest apps are static and unchecked.
Neither test exercises the actual virtio-vsock device, signed bundle admission,
or a hypervisor.

## Volume message

Before the app (and after any `TMSEED01`), a host that attached volume disks
sends `TMVOLS01`, a count of 1 to 8, and for each volume: the disk's index
(`/dev/vda` is 0), `1` to format it or `0`, the path's length, the path below
`/data`, and its 64-byte key. The guest opens each disk with dm-crypt
(AES-256-XTS, 4096-byte sectors), formats only when told to with the `/mke2fs`
that `format.cpio` adds, mounts it `nosuid,nodev`, and answers `TMVOLSOK`. Any
failure ends the machine. The volumes are unmounted before the reset.

## Native mailbox transport witness

On Apple Silicon, set `TM_SLICE5_MAILBOX_PROBE_DIR` to a private directory with
`Image`, `initramfs.cpio`, `fixture-app`, and `boot.provenance` from the
mailbox build above. Copy `Image` from the same verified kernel build. Both `just coverage` and `just coverage-check` reject stale mailbox guest
sources or artifact hashes that do not match `boot.provenance`. Set
`TM_SLICE5_MAILBOX_PROBE_DIR` to the prepared fixture for an explicit selection.
Without an override they prefer a fixture in the current user's private
`/tmp/tinymachines-fixtures-$(id -u)/slice5-mailbox-probe` directory, then the
one `just coverage-fixtures` builds if none has been prepared there. The temporary
fixture may need to be restored after a reboot. To run just this witness:

```sh
TM_SLICE5_MAILBOX_PROBE_DIR="$PWD/target/slice5-mailbox-probe" \
  cargo test --locked -p tm-runtime --lib native_mailbox_call_and_cast_exchange_on_signed_linux
```

Rebuild both guest artifacts after changes to the relay or fixture app. The
CLI/client witness exercises fixture opcodes for a redacted split value, a
bounded output flood, peer routing, and virtual-counter timing; older fixture
binaries do not support these cases. The performance workload emits fixed
17-byte records. The receiving client uses the offset reported by the actual
HVF worker to compare guest `CNTVCT_EL0` ticks with the host monotonic counter.

The test seals the supplied development fixtures under separate disposable
keys, verifies the app and its exact base pin, commits admission, and uses
an entitled native HVF process. It observes a listing reply, a Cast with
filtered stdout and separate stderr but no application reply, and confirmed
native destruction. It verifies the attempt receipts offline. This is a
transport witness below the product client: it does not qualify caller
authority, client streaming, saturation, crash replay, or VM-to-VM routing.

### Native domain event witness

With both guest binaries rebuilt as above, place `Image`, `initramfs.cpio`,
`fixture-app`, and `boot.provenance` in `target/slice9-mailbox-probe` and run:

```sh
cargo build --locked --example mailbox_driver
TM_SLICE9_MAILBOX_PROBE_DIR="$PWD/target/slice9-mailbox-probe" \
  cargo test --locked --test mailbox_cli domain_events_on_native_hvf \
    -- --exact --nocapture
```

Fixture opcode `0b` (hex) sends only synthetic data. The collector receives
one datagram per granted event: ASCII `TME1`, the 32 ASCII task-reference
bytes supplied by the broker, a big-endian `u16` schema length, the exact
schema bytes, and the exact body as the remainder (2,038 bytes maximum).
The MedLog-compatible fixture is an example body, not a MedLog server or
adapter; the broker handles the unregistered binary event identically.

## Signed fixture in the native test lane

The native custody test verifies `fixture.tinymachine` against the independent
application pin, verifies the pinned `fixture.boot` with separate trust, and
compares the retained bytes to `Image`, `initramfs.cpio` and `fixture-app`
before replacing the staged archives and booting. On Apple Silicon,
`just coverage-check` runs this test with the prepared fixtures. It does not
fetch, rebuild, or sign them.

For a future release job, use an x64 Linux runner (for example `ubuntu-24.04`),
pin toolchain packages, and record the actual runner image version. The runner
label alone is not a reproducibility pin. Start by caching the checksum-pinned
source archive, not an opaque build tree. Retain unsigned output and
provenance and pass verified outputs to a separate restricted signing job.
The upstream signature authenticates the Linux source; it does not authenticate
the locally built `Image` or qualify the boot bundle. The Linux build job
does not replace the separate native macOS launch witness.

[keys]: https://www.kernel.org/signature.html

## Prepare a pinned rootfs contribution

For the first offline development format, `base prepare-rootfs` composes an
uncompressed `newc` contribution with an independently verified cold base.
The input base must contain only its signed `/init` in a `newc` initramfs.
The contribution is bounded to 4 MiB and may add regular files and directories
only under `opt/tinymachine`, with explicit parent directories. It cannot
replace `/init`, introduce devices or links, or traverse out of that subtree.

```sh
tinymachine base prepare-rootfs \
  --base input.boot --base-digest "$base_pin" \
  --base-trust input-boot-trust.toml --base-publisher boot-fixture \
  --rootfs contribution.cpio --rootfs-digest "$rootfs_pin" \
  --key developer-boot.der output.boot --json
```

The locally selected signer produces a new base identity; enroll it
independently and seal the app with the exact new pin. The original base is
not modified. Launch still verifies the exact app and base and never composes
files from the contribution. This is a separately pinned import, not a
managed source build, arbitrary rootfs support, or a public catalog.

## Development-only Claude Code startup witness

This boots the unmodified Linux arm64 Claude Code `2.1.358` from one sealed
machine on Apple Silicon. The guest checks the exact `--version` output and
the host independently checks the confirmed-stop receipt. It is not a pack
build, credential flow, live model call, or permission to redistribute.

`just coverage-fixtures` stages this fixture. To do it by hand, use a private,
ignored directory. Verify the
[versioned npm tarball](https://registry.npmjs.org/@anthropic-ai/claude-code-linux-arm64/-/claude-code-linux-arm64-2.1.358.tgz)
against SRI
`sha512-Ygp6cwBQruDgABJMGuNqU9vzBke06TY2XnS6TWr+7LgQfiKSBwqrrTFmKCICdVQRZIw1+Z8OToxAMqvUq+caEg==`
before extracting only `package/claude`. Check its size (350,676,552 bytes)
and SHA-256
`8e28298e689f84b8fbe66f09ecf9acade601a50383a2bf4631bb33dd1c21c401`.
Place the executable at `root/claude` and regular copies of the pinned arm64
loader and libraries under `root/lib` (no absolute symlinks). The witness
used Debian 12 slim arm64 image ID
`sha256:c59f6dfd26567827bcebbcfcf10ee0c255d63f93153b1f27256309d2c4db8de5`
from `debian@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e`,
copying these exact files from `/lib/aarch64-linux-gnu`:

| File | SHA-256 |
| --- | --- |
| `ld-linux-aarch64.so.1` | `17538b8f9889a470c061f69a8fea8124da89627311cd16546c133a89f09056df` |
| `libc.so.6` | `e4ac8ae1d81e4865e3aadedb962879cf9415903b3f2ba81ec75e9962b86ab8b0` |
| `libdl.so.2` | `e5e9474a683596d59cc9e13246bc83878433e53c3befbabd73e3da9ccb5fe174` |
| `libm.so.6` | `3c4cb3be0b974edf05f023f85ab15107fb5afc2687163593d0d4cf8e80c17b39` |
| `libpthread.so.0` | `434dcd27f22fc8bf236c0c00541a1e503d302aa796c333729a2cd15a4cfe4814` |
| `librt.so.1` | `41d135537fba3875ebccccace6e4bb5e546941877376504b3921e663f83e42e7` |

Stage a verified arm64 `Image` with built-in ext4, virtio-blk, and the usual
guest prerequisites. The witness reuses the development builder kernel
`tools/seed` builds (the test pins its SHA-384) for those capabilities, not the builder rootfs, lifecycle, or toolchain.
Use the official [Zig 0.16.0](https://ziglang.org/download/0.16.0/zig-aarch64-macos-0.16.0.tar.xz)
(SHA-256 `b23d70deaa879b5c2d486ed3316f7eaa53e84acf6fc9cc747de152450d401489`).
The test pins the compiled inits and app by digest. Homebrew's Zig generates the
same code but writes its own name and Clang version into `.comment`, so its
output does not match.
The guest mounts the disk at `/software/claude`, after the pack's name.
With `d` set to the absolute fixture directory and `e2fsprogs` and
that Zig available, from the repository root run:

```sh
mke2fs -q -F -t ext4 -b 4096 -m 0 -d "$d/root" "$d/software.ext4" 448M
e2fsck -fn "$d/software.ext4"
debugfs -R "dump /claude $d/readback.elf" "$d/software.ext4"
cmp "$d/root/claude" "$d/readback.elf"
```

Compile the init into `$d/mailbox-init` from the repository root, with the same
Zig options, the zlib include path and the arm64 musl static library. The
witness used [zlib 1.3.1](https://zlib.net/fossils/zlib-1.3.1.tar.gz),
SHA-256 `9a93b2b7dfdac77ceba5a558a580e74667dd6fede4585b91eefb60f03b72df23`.
After checking the source archive and extracting it to `$z`, build with
`CC='zig cc -target aarch64-linux-musl' ./configure --static` and
`make libz.a`. On macOS, archive the resulting ELF objects with
`(cd "$z" && zig ar rcs libz-arm64.a ./*.o)` rather than linking the
archive produced by the system `libtool`. Pass `-I "$z"` and
`"$z/libz-arm64.a"` to the init build, with the archive after the C source.

```sh
TM_CLAUDE_HVF_FIXTURE_DIR="$d" \
  TM_NIX_BUILD_FIXTURE_DIR="$builder_fixture" \
  cargo test --locked --test cold_cli \
    native_sealed_claude_version_streams_through_mailbox_worker -- --exact --nocapture
```

The test checks the exact kernel, init, and entrypoint pins before sealing. It
makes its own disposable keys, needs no Anthropic credential, and does nothing
without the fixture variable, so a run without it is not qualification. Keep the
binary, disk, and development keys out of the repo and any shared artifacts.

The test stages the disk as a disposable signed `.tinypack` and signs a
parent base declaring software-mount support. The normal `build --pack`
path checks the pack pin and publisher signature, runs the managed Nix
builder for the signed entrypoint, and streams a single sealed machine to
the output. The test removes the pack file before `run`, then checks a
streamed version string, an identical mailbox reply, and independently
verified invocation and stop receipts. It does not contact Anthropic or
exercise credentials.

### Offline request-shape preflight

With the same verified `root` directory containing the pinned executable,
loader and libraries, the probe below runs the exact binary in isolated
arm64 Linux. Its loopback collector observes only protocol metadata and
refuses the request. It never returns a model response or uses a real key.
The Python container is only the test harness, not TinyMachines' Python pack.

```sh
docker run --rm --network none --read-only --cap-drop ALL \
  --security-opt=no-new-privileges --user 65534:65534 \
  --tmpfs /tmp:rw,nosuid,nodev,noexec,size=16m \
  --mount "type=bind,source=$d/root,target=/software,readonly" \
  --mount "type=bind,source=$PWD/tests/support/claude-gateway-preflight.py,target=/probe.py,readonly" \
  sha256:4be5d4ca113d1a039585fa443f597720537df7936dbd24c078a17aae840bbb1d \
  python3 /probe.py
```

The image ID above is the local `linux/arm64` image from
`python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7`.
This does not verify upstream compatibility, live streaming, FIPS, or
post-quantum encryption.

To exercise the host request checks, run the same container command with
`python3 /probe.py --fixture > "$d/messages-shape.json"` as its final line.
That emits only the fixed test prompt, the observed protocol shape, and
sanitized system text and metadata. Then run:

```sh
TM_CLAUDE_MESSAGES_SHAPE_FIXTURE="$d/messages-shape.json" \
  cargo test --locked -p tm-runtime claude::tests
```

This checks the actual CLI request shape without invoking an upstream or
turning body validation into authority to make an API call.

The upstream TLS check is separate. On macOS arm64, Homebrew OpenSSL 3.6.4
with its default provider negotiated `X25519MLKEM768` when that was the
only group offered. It verified the Anthropic hostname and refused when
`-verify_hostname` was changed to `wrong.example`. The command sends no
HTTP request or credential:

```sh
/opt/homebrew/opt/openssl@3/bin/openssl s_client \
  -connect api.anthropic.com:443 -servername api.anthropic.com \
  -verify_hostname api.anthropic.com -verify_return_error \
  -tls1_3 -groups X25519MLKEM768 -brief </dev/null
```

This is a host-side feasibility check, not a TinyMachines gateway
implementation or evidence of an approved-mode FIPS deployment.

## Development-only Python pack witness

This runs Alpine's CPython `3.14.11` from a sealed pack on Apple Silicon, with a
script sealed into the signed entrypoint. It has no `pip`, compiler, install
step or network. It is not a published pack or permission to redistribute.

`just coverage-fixtures` builds its disk in `.fixtures/fixtures/python`, with
[`python-fixture.sh`](../seed/python-fixture.sh) and the Alpine packages pinned
in [`pins.txt`](../pins.txt). The packages come from
`latest-stable`, so one can disappear from it.

With `TM_PYTHON_FIXTURE_DIR="$d"`, the Claude Code mailbox variables and
`TM_NIX_BUILD_FIXTURE_DIR` set, one test seals both packs into one machine:

```sh
cargo test --locked --test cold_cli \
  native_sealed_python_runs_claude_from_a_second_pack -- --exact --nocapture
```

Each disk is mounted at `/software/<pack name>`. The run profile lists one
`[[packs]]` trust entry for each pack, and the reply holds Python's line and
then Claude Code's version.

```sh
TM_PYTHON_FIXTURE_DIR="$d" TM_NIX_BUILD_FIXTURE_DIR="$builder_fixture" \
  cargo test --locked --test cold_cli native_sealed_python_computes_offline_from_a_pack \
    -- --exact --nocapture
```

## Development-only Alpine image witness

This runs commands with Alpine's minirootfs `3.25.1` as their `/`, on the `image`
base that `just builder` seals. Download
`alpine-minirootfs-3.25.1-<aarch64 or x86_64>.tar.gz` from
`https://dl-cdn.alpinelinux.org/alpine/v3.25/releases/`; its digests are in
[`pins.txt`](../pins.txt). [`image-fixture.sh`](../seed/image-fixture.sh) makes the
disk and a launch record. Run it as root or with `fakeroot`, for example in a Debian
container with `e2fsprogs`, so that the files belong to root.

Then, on the Mac, with `home` the TinyMachines directory that `just builder` wrote
(`$TINYMACHINES_HOME`, or `~/.config/tinymachines`). `key_id` is the SHA-384 that
`key generate` prints:

```sh
bash tools/seed/image-fixture.sh "$downloads" "$d" -- cat /etc/alpine-release  # in the container
key_id=$(tinymachine key generate packs | sed -n 's/^key id: //p')
tinymachine package seal-pack --name root --pack-version 1 --publisher images \
  --disk "$d/root.ext4" --key packs.key root.tinypack
tinymachine package install root.tinypack --key packs.public --key-id "$key_id"
application=$(tinymachine package seal --program "$d/launch" --pack root release.tinymachine |
  sed -n 's/^application: sha384://p')
cat > run.toml <<CONFIG
expected_application = "$application"
app_trust = "$home/builder/app-trust.toml"
app_publisher = "fixture"
app_minimum_generation = 1
boot_trust = "$home/builder/boot-trust.toml"
boot_publisher = "boot-fixture"
boot_minimum_generation = 1
max_vcpus = 1
max_memory_mib = 512
evidence = "$home/state/evidence"
evidence_key = "$home/state/keys/evidence.pkcs8"

[[packs]]
trust = "$home/packs/images-trust.toml"
publisher = "images"
minimum_generation = 1
CONFIG
tinymachine machine run release.tinymachine --config run.toml < /dev/null
```

`package seal` puts a launch record on the base named `image`, refuses any other base,
and requires a disk pack whose signed name is `root`. On 2026-12-29 this ran on an
Apple M4 Max with macOS 27.3, under HVF:

| Command | Result |
| --- | --- |
| `cat /etc/alpine-release` | `3.25.1`, exit 0 |
| `sh -c 'echo ok >/x; cat /x; exit 3'` | `ok`, exit 3 |
| `sh -c 'test ! -e /x && touch /x'`, run twice on one machine | exit 0 both times |
| `cat /etc/alpine-release`, one bit of that disk block changed | refused: `DiskBlockRefused` |

A disk block is checked when it is read, so a changed block that no program reads
does not stop a run.

`machine run --json` of the first command took 133 ms from start to exit (median of
20; 122 to 170 ms). A static program that reads the same file from the same disk as
an ordinary pack, on the `disk-packs` base, took 142 ms (122 to 169 ms). The runs
alternated and the host was busy, so this shows no difference between them.
`root.ext4` is 16 MiB (16,777,216 bytes) and the sealed machine 22,237,184 bytes.

The same cases under Firecracker are `native_alpine_runs_as_the_root_filesystem` in
`tests/firecracker_cli.rs`. There the guest kernel checks the disk, so a changed block
is a read error inside the guest (`cat` exits 1 and prints nothing), not the host's
`DiskBlockRefused`. `tools/firecracker/vm-sandboxes.sh`, which both KVM workflows call,
runs it; it passed in both, on x86_64 and arm64, at `main` commit `7c1b495` on
2026-12-30 (UTC). By hand, the
guest directory is `fixtures/image` from `tools/seed/linux-fixtures.sh`, with the
`--image` kernel, as `kernel`, and `initramfs.cpio`:

```sh
TM_ALPINE_FIXTURE_DIR="$d" TM_FIRECRACKER="$firecracker" TM_FIRECRACKER_GUEST_DIR="$guest" \
  cargo test --locked --test firecracker_cli native_alpine -- --ignored
```
