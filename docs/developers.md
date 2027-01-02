# Developer guide

A developer signs software that an operator may choose to trust. Signing never
grants trust: the operator's pins and trust snapshots do. This guide is about
signing and building; provisioning trust is in the
[operator guide](operators.md), and running a signed machine is in the
[quick start](quickstart.md).

## Edit, build and run

Builds use the toolchain and base that `owner-build.toml` selects. An operator
can provision it (see the [operator guide](operators.md)). On Apple Silicon you
can instead make your own from this repository, without installing Nix. `just run`
does all of this and then boots `examples/hello`; the steps are:

```sh
brew install dtc e2fsprogs openssl@3
just builder    # first run: about 20 minutes and several GiB; also builds the CLI
```

`just builder` builds the Nix builder inside TinyMachines' own VM, has that
builder compile the guest's init for a mailbox boot base, signs both with new keys in the TinyMachines directory's
`builder/`, and writes `owner-build.toml` there. Run it again to update; the keys
are kept. These are development keys for this machine, not release evidence.
`tinymachine` needs the HVF entitlement to start VMs. `just builder` and
`just build` leave a signed `target/release/tinymachine`; a plain `cargo build`
does not.

For your projects the builder compiles one offline C file, `app.c`. Then:

```sh
tinymachine init hello                 # a program that prints `hello`
tinymachine machine run hello                  # build it and run it
echo hi | tinymachine machine run hello        # with that on its stdin
```

`run` takes a project folder, a signed `.tinymachine` file or a public image
name. A name ending in
`.tinymachine` is always verified as a file, even if it is a directory. Given a
folder, it
builds the project, signs it with this machine's own signer, keeps only the
newest archive, and any still running, under the state directory's `dev/`, and runs it through the same
verification and admission as a file, pinning the digest it just built. A
mailbox machine's program gets `--input` or piped data as stdin, and empty input
without either. There is no digest to copy and no configuration to edit. Change
what `app.c` prints and run it again: the new archive has a new digest and the
changed output comes back.

The first successful build from a folder trusts your local signer on this
machine, creating it if needed, and records that in the operation log. It is
separate from release trust and from the operator's pins, and never applies to a
file you give to `run`. `tinymachine trust enroll` does the same on its own, for
files you package yourself; delete `keys/app.trust` in the state directory to
withdraw it. To replace the signer, delete `app.trust`, `app.pkcs8` and
`app.public` there: the next enrollment trusts the new key and keeps every
generation and revocation this machine has accepted.

## Programs in any language

`package seal` takes a static Linux binary for the base's architecture, or a
script whose `#!` line names an interpreter in the machine, such as one from a
pack. `#!/usr/bin/env NAME` runs `NAME` from the first pack that has it in
`usr/bin` or `bin`, with no options. The guest runs a script from `/app`. A base built before the guest could
do that refuses to start one, so build it again.

## Make a pack

Most packs need one file, a recipe that names Alpine packages:

```toml
# tool.toml
name = "tool"
version = "1"
publisher = "YOUR-NAME"
alpine = "3.25"
packages = ["jq"]

[[application]]
name = "jq"
program = "usr/bin/jq"
takes_args = true
```

```sh
tinymachine package build tool.toml
```

This works on Mac and Linux with no other tools. It downloads the packages and
what they need, and writes `tool-aarch64.tinypack`, `tool-x86_64.tinypack` and
`tool.lock`. The lock holds the SHA-256 of each package and disk; keep it with the
recipe, and later builds give the same disks or refuse. `--update` takes the newest
packages and writes the lock again. `--check` only compares, for CI.

A recipe can also have:

| Field | Meaning |
| --- | --- |
| `memory_mib` | Default and least memory |
| `exclude` | Needed packages to leave out |
| `remove` | Files and directories to leave out; `*` stands for part of a name |
| `licenses` | License texts to put in `/licenses`, from the recipe's folder or below it |
| `mirror` | URL under which packages Alpine has deleted are kept, each named by its SHA-256 |
| `[[source]]` | A `.tar.gz` from a URL: `into`, the folder to unpack it in, and an `aarch64` and an `x86_64` HTTPS URL |

Programs are changed to use the loader and libraries on the pack's own disk, so they
start from `/software/NAME`. Other absolute paths in a package are not changed.
When several packages provide what one needs, name the one to use in `packages`.
Only Alpine's `main` repository is read, and install scripts are not run. Alpine's
signature on its index is not checked when a lock is written, so review what it pins.

A source is for software you may use but not redistribute. The lock holds each
download's SHA-256, nothing of it goes to the `mirror`, and its files are not
changed (entries named `.wh.*` and device nodes are skipped): `remove` and the loader change do not reach them. The build then also
writes `NAME-ARCH.tinypack-prefix`, the signature without the disk. Publish that
and the recipe and lock, never the pack.

To sign contents made another way, use `package seal-pack`.

A pack adds software to a machine without changing its entrypoint. Give
`package seal-pack` one of:

- `--rootfs FILE`: an uncompressed `newc` archive, at most 4 MiB, holding only
  root-owned files and directories under `opt/tinymachine`;
- `--disk FILE`: a raw read-only disk image, at most 512 MiB in whole
  4096-byte blocks, that the guest mounts at `/software/NAME`.

```sh
tinymachine key generate tools
tinymachine package seal-pack --name tools --pack-version 1 --publisher tools-publisher \
  --rootfs tools.cpio --key tools.key tools.tinypack
```

Without `--key`, the pack is signed with this machine's pack key,
`keys/pack.pkcs8` under the state directory, made the first time. The command
then prints where the public key is. Keep the private key: installed copies of a
pack trust that key and no other.

`--input` and `--reply` (`empty` or `utf8`) also fix the types of a call;
`--default-memory-mib` and `--minimum-memory-mib` state what the software needs.
Contents that no build would accept are refused before signing.

The command prints the archive pin for `[pack_sources.tools]` in
`owner-build.toml`, and the key ID to give to whoever installs the pack with
[`package install`](../README.md): a pack is never trusted on its own say-so. `--arch`
names the guest it is for. To try a pack, run a script
with it: `tinymachine machine run --pack ./tools.tinypack -- main.py`. `build` makes only `aarch64` machines; `package seal`
makes either.

## Signing keys

Every signature is ML-DSA-87 (FIPS 204) over SHA-384 digests. A key
TinyMachines creates is held by the Secure Enclave on Apple Silicon macOS 26
or later; the `.pkcs8` file then holds a handle that opens only on that
machine. Everywhere else the file holds the key itself, because TPM 2.0 and the
Windows Platform Crypto Provider cannot yet sign post-quantum. The Enclave is
optional, signatures verify the same way, and `tinymachine audit operations`
shows where each key lives. Hardware stops a key being copied, not being used:
anything running as your user can still ask it to sign. Public keys are the raw
2,592-byte ML-DSA-87 key, stored as `keys/<role>.public`.

## Witness a development-signed installation

On the build host, build the CLI once with `cargo build --locked --release`.
Copy it to a staging directory as `tinymachine`, apply the macOS HVF
entitlement, then use a disposable development signer to sign those exact
bytes. For example, from the repository root, with an operator-owned
staging directory and a separately held ML-DSA-87 signing key:

```sh
install -m 0755 target/release/tinymachine "$stage/tinymachine"
codesign --force --sign - --entitlements crates/tm-vmm/examples/hvf.entitlements \
  "$stage/tinymachine"
openssl pkeyutl -sign -inkey "$development_private_key" -keyform DER -rawin \
  -in "$stage/tinymachine" -out "$stage/tinymachine.sig"
```

The ad hoc macOS signature carries the entitlement; the detached signature
authenticates the candidate under a separately enrolled development public
key. Neither is official release trust or notarization.

On a clean Apple Silicon macOS host, provide the candidate and detached
signature, the independently enrolled public key, and the signed cold
fixture. Run the explicit acceptance lane from a test checkout:

```sh
TM_DEV_INSTALL_CANDIDATE="$stage/tinymachine" \
TM_DEV_INSTALL_TRUST_KEY="$development_public_key" \
TM_SLICE4_SIGNED_FIXTURE_DIR="$fixture" \
  cargo test --locked --test cold_cli \
    native_installed_run_uses_only_the_embedded_pinned_base \
    -- --exact --nocapture
```

Cargo builds the test driver, not the candidate it installs and runs. The
driver installs into a fresh user-local prefix, verifies both signatures on
the installed bytes, and launches with no inherited environment, cache, or
runtime state. It boots the embedded base, verifies the teardown receipt,
and checks that installed launch never creates a cache. A run on a
developer machine with a fresh profile is a useful
preflight, not proof that a separate clean host was tested.

