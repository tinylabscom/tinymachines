# tm-package

Seals and verifies backend-neutral `.tinymachine` application packages. This
crate owns the envelope, publisher verification, offline development trust,
and immutable verified application bytes. It has no filesystem, CLI,
subscriber, policy evaluator, or VMM. The host supplies bounded input bytes,
independent trust evidence, expected publisher and guest target, trusted time,
and a minimum trust generation.

## Application archive vs. boot bundle

An **application archive** (`.tinymachine`) carries workload bytes, an
entrypoint, and signed requirements. It is not a bootable image or permission
to launch. Packs compose before sealing the application.

A **boot bundle** is the separately signed Linux kernel and initramfs that
start the guest runtime. Keeping it separate lets applications pin the same
boot environment without each carrying a kernel or acquiring authority to
change it. The signed v1 application field `base_digest` is the SHA-384 of
the bundle's head: its signed manifest and the signature. The manifest holds the
length and SHA-384 of the kernel and initramfs, so this identifies the complete
bundle. `base` in existing
v1 field and flag names means the boot bundle; it is not an app layer or a
runnable machine.

`tm-package` does not open, verify, or boot that bundle. The host owns boot
bundle verification under a separate trust policy. Launch admission must
match the signed pin and retain both verified objects before starting a VM.

## Envelope v1

A `.tinymachine` application package, in on-disk byte order:

```text
  Start of file
+------------------------------------------------------+
| Magic: TINYMAC\x01                           8 bytes |
| Manifest length: big-endian u32              4 bytes |
+------------------------------------------------------+
| Manifest: uncompressed UTF-8 TOML            N bytes |
|   +-- Version and signature suite                    |
|   +-- Publisher name and key fingerprint             |
|   +-- Guest architecture and ABI                     |
|   +-- base_digest -----------------------------------+--> Signed boot bundle
|   +-- Entrypoint, required capabilities, provenance  |    (separate file)
|   `-- Member table, in payload order                 |
|       `-- Name, role, encoding, stored and decoded   |
|           lengths and SHA-384 digests                |
+------------------------------------------------------+
| ML-DSA-87 signature                       4627 bytes |
+------------------------------------------------------+
| Payload: stored member bytes, back-to-back           |
|   +-- Member 1 (e.g. the app, uncompressed)          |
|   `-- More members, if any                           |
+------------------------------------------------------+
  End of file
```

- Eight bytes `TINYMAC\x01`, a big-endian `u32` manifest length, then the exact
  uncompressed UTF-8 TOML manifest (at most 64 KiB). Unknown or duplicate
  fields and unsupported versions or suites refuse.
- The signature follows the manifest. The implemented suite,
  `tm-dev-mldsa87-sha384-v1`, uses 4627-byte ML-DSA-87 (FIPS 204)
  signatures over `tinymachines/package/manifest\0` followed by the exact
  header and manifest bytes. There is no reserialization or crypto fallback.
- The member table describes the payload in order. It is followed by exactly
  those bytes and EOF; no member headers, filesystem paths, link metadata,
  or extraction. Each of up to 16 members has an independently bounded
  stored and decoded size and digest. Each aggregate is capped at 64 MiB.
  The verifier checks the signature and **all** stored digests before
  materializing a single zlib stream per compressed member. `identity`
  preserves bytes already in their required representation and does not
  expand an inner encoding. Apps are sealed as `identity`: unpacking one took
  longer at every launch than reading and hashing the extra bytes. Compressed
  apps sealed earlier still verify. Decoded sizes and digests must match before
  `VerifiedPackage` hands out a reference to immutable owned bytes.

`PackageDigest` addresses the complete distributed archive, including its
signature. Re-signing can change it even when the signed statement is unchanged.
The same envelope and verification path apply across backends. The fixture,
key, and available suite are development-only; this is not release qualification.

## Draw an archive

Inspect a `.tinymachine` with the same trust and target arguments as `verify`:

```sh
tinymachine package inspect --trust trust.toml --publisher fixture \
  --arch aarch64 --abi linux-mailbox-v1 --minimum-generation 2 fixture.tinymachine
```

This prints a tree from a fully verified inventory: publisher, target,
entrypoint, required capabilities, provenance, included members and sizes, and
an **external** boot bundle pin. It neither prints the payload nor opens the
boot bundle. If verification fails, it prints no tree.

`.tinypack` is the working name for signed reusable build inputs (for example,
Python or tools), not runnable applications. Packs compose before sealing; they
are not layers read at launch. There is no `.tinypack` reader or inspector yet.

## Local trust and fixture witness

`tinymachine package seal-fixture` takes fixture input bytes, a separately
provided boot bundle digest (`--base-digest`), a disposable ML-DSA-87 PKCS#8 DER
signing key, and a new output path. `tinymachine package verify` takes that
archive, an independent `--trust` snapshot, `--publisher`, `--arch`, `--abi`, and `--minimum-generation`.
It needs neither the signing key nor the fixture source. It never starts a VM.

The operator supplies a trusted local TOML snapshot: `version = 1`, `suite`,
positive `generation`, `valid_from` and exclusive `valid_until` (Unix seconds),
`publisher`, lowercase hex `public_key` (2592-byte raw ML-DSA-87 key), and both
`revoked_keys` and `revoked_manifests` SHA-384 lists. Key revocation hashes the
raw public key bytes. Manifest revocation hashes the domain-separated signed statement,
not its signature, so a different signature over the same statement cannot
bypass revocation. A snapshot must not come from the package or its publisher.
Authenticated status feeds and durable anti-rollback state are not implemented.

Run the crate scenarios with `cargo test --locked -p tm-package --test
signed_archive` and the separate-process witness with `cargo test --locked -p
tinymachine --test package_cli` from the workspace root. The latter generates a
throwaway key, seals in one process, then verifies in another without the key.
See the [release requirements](../../specs/plan.md#release-requirements-fips-and-post-quantum-encryption)
for the approved-service and post-quantum release gates that the fixture does not satisfy.
