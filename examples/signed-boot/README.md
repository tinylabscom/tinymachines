# Verification at the byte level and inside the kernel

Boot a VM from a signed kernel on an Apple Silicon Mac, verify the receipt,
then change one kernel byte and watch the host refuse the same launch.

## Run it

**Run the demo from a fresh clone** on an Apple Silicon Mac:

```sh
git clone https://github.com/tinylabscom/tinymachines
cd tinymachines
./examples/signed-boot/prepare-demo.sh
```

You need Apple's Command Line Tools (`xcode-select --install`) and `jq`. You
don't need Docker or an existing Rust install. The first run needs a network
connection to install the pinned Rust toolchain and build the CLI. **Do that
first run well before a talk.** Later runs reuse the results.

The guest kernel, initramfs and app are committed in [`guest/`](guest/), because
macOS can't readily compile Linux. See [their
licenses](guest/NOTICE.md). Each `boot.provenance` records the kernel
source URL, toolchain and hashes. `build.sh` checks the files against those
hashes and this checkout's guest sources. After changing the guest sources or
kernel pin, maintainers rebuild them with [`build-guest.sh`](build-guest.sh). The
files committed now were built on a Mac with [`tools/seed`](../../tools/seed/).
`build-guest.sh` uses a different compiler and C library, so it makes a
replacement set with different bytes; it cannot confirm where the committed
files came from.

The CLI build and Rust toolchain stay in the checkout's gitignored `.demo/`
directory, which `just clean` leaves alone. Delete `.demo/` to start over. The
scripts write nothing to your home directory. To build without opening the
demo, run `./examples/signed-boot/build.sh`.

Use `./examples/signed-boot/prepare-demo.sh` to type commands live, or
`bash examples/signed-boot/launch-demo.sh` for the guided Return-to-advance rehearsal.
You do **not** need to set `INPUTS`, define `demo()`, or run the manual setup below.
`prepare-demo.sh` prepares the fixture and opens a Bash prompt in its directory.
Nothing boots until you type `demo boot`. Type the commands yourself, inspect
files between steps, and type `exit` to return to your original shell.
Each invocation prepares a fresh private
directory, so no reset is needed between talks. The printed directory retains
the receipts and disposable development keys; keep it private. Set `INPUTS` to
a directory of other guest inputs to use instead.

Giving the talk? The speaker notes are in [TALK.md](TALK.md).

## What it verifies

TinyMachines (formerly MVM) is a Rust runtime that runs a declared application
in its own lightweight virtual machine. It's designed for operators of critical
systems in healthcare, government, defense, flight navigation, and other highly
regulated settings. After an incident, “the VM started” doesn't tell a reviewer
which build ran or what privileges the application had. Checking the app alone isn't enough:
the guest kernel loads the executable and enforces its privileges. A VM can
boot successfully with the wrong kernel.

We're building **immutable systems**: each approved VM build has a fixed
identity. The boot publisher signs a manifest identifying the exact kernel and
initramfs bytes; the signed application pins that sealed boot bundle by digest.
That's what it means here to sign a VM: the signature refers to a specific
build, not a filename that might point to different bytes tomorrow. Changing a
boot input creates a different build that needs its own approval. Immutability
applies to the launch inputs, not to the running VM's memory.

Our validation borrows a principle from Lean 4: state the claim precisely and
spell out what it assumes. For example, given the operator's trusted publisher
keys, the kernel bytes handed to the VM backend must match the digest in the
authenticated manifest. The demo checks a real launch; a machine-checked proof
of that handoff for every admitted launch is still an [open proof target](../../specs/plan.md#4-one-real-cold-launch).

Publishers and the host sign with ML-DSA-87, a post-quantum signature, and every
digest is SHA-384.

Before boot, the host verifies the publisher signatures and checks the kernel
and initramfs bytes against the signed manifest and the app's pinned boot
bundle. After boot, the demo app asks Linux which user and group it actually
runs as and whether it can gain privileges through `exec`. Those checks answer
different questions: did we boot the approved build, and did the app start
under the intended restrictions? The signed receipt gives a reviewer evidence
about that launch; it does not certify the system's safety or regulatory compliance.

## What changes between the two launches?

The first launch doesn't modify the kernel. Preparation makes two identical
files: `signed.boot` is the reference; `launch.boot` is the copy named in
`run.toml`. Both launches read `launch.boot`. Between them, **`demo flip` is
the only step that writes to that file**. It changes one bit in the first byte
of the embedded kernel. It does not edit the original `Image`, rebuild Linux,
sign anything again, or change the app or the operator's config.

```text
launch.boot:  header | manifest | signature | kernel Image | initramfs
                                              ^
                                    demo flip edits kernel[0]
```

There are two different hashes to look at. The `[kernel]` digest in the
manifest covers **just the kernel**; the boot publisher signed a statement
covering that manifest. The base digest pinned by the signed application
covers **the signed manifest and its signature**, so it is the same for both
copies. The two hashes printed by `demo flip` are of the whole files, one for
each copy. On retry, the manifest and signature
are still intact, but hashing the kernel now gives a different result from
`[kernel].digest`. The host reports `boot_bundle_unverified` at this check,
before it admits a VM. It never executes the changed byte.

**Why might real bytes differ?** A damaged copy can keep the right filename
and length but contain the wrong data, just like the flipped byte here. A
perfectly good rebuild with a different kernel config can also produce a
different `Image`. If you package and sign that rebuild correctly, its own
manifest can verify, but an app pinned to yesterday's bundle still hasn't
approved today's bundle. These are different failures. A mismatch tells you
the bytes aren't the ones expected; it doesn't tell you who changed them or why.
Compare the two copies *within one rehearsal*: fresh demo preparation generates
new signing keys, so a different bundle hash across rehearsals is normal.

**What do the receipts establish?** The evidence key is separate from the
app and boot signing keys. With its public key, `audit verify` authenticates the
host's recorded outcome and attached log. In `verified.json`, look for
`admitted → started → ready → guest_powered_off`. In `refusal.json`, the log
ends at `refused` without `admitted` or `started`. Both records verify; only
one describes a VM that ran. Neither is a proof that Linux is bug-free.

## Alternative: prepare the fixture in your current shell

**Offstage.** From the repository root, build the CLI and use the guest files directly:

```sh
./examples/signed-boot/build.sh
TALK="$PWD/examples/signed-boot"
INPUTS="$PWD/examples/signed-boot/guest/mailbox"
export PATH="$PWD/.demo/bin:$PATH"
cd "$(mktemp -d)"
export TINYMACHINES_HOME="$PWD/.tinymachines"  # keep CLI state out of your home
bash "$TALK/prepare-terminal.sh" "$INPUTS"
demo() { bash "$TALK/terminal-demo.sh" "$@"; }
```

Prep signs the manifest covering the exact kernel and initramfs, pins the sealed bundle's digest in the signed app, and enrolls a separate local evidence signer. These are disposable development keys, not release trust. Don't show private keys.

**Reset between takes:** `demo flip` deliberately leaves `launch.boot` corrupted. Run `demo reset` and then `demo boot` in the same fixture directory. Reset copies back `signed.boot`; it preserves keys, pins and previous receipts. It does not renew trust. After 24 hours, repeat the offstage setup in a fresh directory.

## Optional live entrypoint: list the guest's root directory

For a visible result, call the signed app. Its `01` operation reads `/`
**inside the guest** and returns the directory listing. No SSH, shell command,
or caller-selected path.

Offstage, open a **separate** mailbox rehearsal. It uses the committed
mailbox [initramfs and app](../../tools/boot-bundle/REFERENCE.md#slice-5-mailbox-initramfs-and-app):

```sh
./examples/signed-boot/prepare-demo.sh --mailbox
```

On stage, start the machine in the background and call it:

```sh
tinymachine machine run hello.tinymachine --detach --name demo --config run.toml
tinymachine machine call demo --input mailbox/list-root.input
tinymachine machine stop demo
```

Point to `init` in the reply: that's guest userspace, not a listing from the Mac.
The listing is the app's reply; the launch and call receipts are separate
evidence.
