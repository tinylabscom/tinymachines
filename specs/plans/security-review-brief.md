# Brief for a human security review

**Owner decision, 2027-01-01:** our AI reviews are accepted as the review
required before shipping, until the owner says otherwise. No human review is
being sought. This brief lists what a review covers; it makes no claim that the
code is sound.

## What must hold

A hostile guest, or a flaw in the VM program, must not reach the host's files,
network or other processes. A guest reaches the outside only over vsock, to
operations the host names ([guest boundary](../adrs/decisions.md#guest-boundary-and-external-effects)).

## Where to look, most exposed first

1. **Device emulation on macOS**, which parses guest-controlled memory in our
   process: `crates/tm-vmm/src/backends/shared/devices/` and
   `crates/tm-vmm/src/backends/hvf/`.
2. **The macOS worker sandbox**: `backends/hvf/confine.rs` applies
   `(deny default)`. Check what inherited descriptors still allow, and that
   nothing guest-driven runs before it is applied.
3. **The Linux sandbox**: `backends/firecracker/confine/namespace.rs`,
   `seccomp.rs`, `thread_filters.rs` and `notify.rs`. The twelve requirements
   are in [namespace-sandbox.md](namespace-sandbox.md#what-must-hold).
4. **The `builtin` Linux sandbox**: `confine/builtin.rs`, `landlock.rs` and
   `guardian/`, selectable instead of the default.
5. **The mailbox boundary**: what the host accepts from a guest, in
   `crates/tm-contract` and `crates/tm-runtime/src/mailbox/`.

6. **What is trusted before boot**: signature, trust, revocation and rollback
   checks in `crates/tm-package`, sealing in `crates/tm-build`, and
   `src/commands/package.rs`, where an operator installs a publisher's pack.
7. **The builder**: it runs untrusted source in a VM and returns bytes and
   console text to the host (`crates/tm-build`, `backends/hvf/linux_probe.rs`,
   `crates/tm-runtime/src/mailbox/worker/hvf.rs`).

8. **First-run setup**: `crates/tm-client/src/setup/` downloads the guest
   files pinned in `tools/pins.txt`, signs them with a local key and writes the
   build configuration. Check that removed trust is never enrolled again and an
   owner's configuration is never replaced. The files come from
   `.github/workflows/guest-files.yml`, which builds and attests in one job.

## Two passes

A human reviewer, if the owner asks for one, needs Linux sandbox and
hypervisor experience. Each pass names the commit reviewed and returns findings with a severity and how to
reproduce them.

1. **Before anything is public:** everything above.
2. **Before Slice 6b (packs) ships:** the signed boot request and the guest
   starting a declared application. Both are new ways into a machine.

## Known weaknesses

- With our AppArmor profile installed, any local user can get a user namespace
  through `tinymachine` with `LD_PRELOAD` or a debugger. Accepted and
  documented; see "Measured on a restricted host".
- The AppArmor check boots no VM on a restricted host, and no self-hosted CI
  runner restricts user namespaces.
- On Linux, software disks are checked by the guest kernel, which is not a
  validated cryptographic module, and guest root can read the rest of the
  machine file.

## Open code-scanning alerts

The repository's Security tab lists them. On 2027-01-01 there were eight, 2
critical and 6 high. An AI read them as false positives; none is dismissed: world-writable modes in `guest-init.c` (`/dev/null`,
`/tmp`), `escape-probe.c`, `mkroot.py` and a test program, and "hard-coded"
cryptographic values in `mailbox/local/unix.rs` and a mailbox test.

## Evidence to rerun

The custody, startup, teardown and negative-qualification tests beside the
sandbox code, and `confine/escape-probe.c`. The KVM jobs on x86_64 and arm64
run them; `.github/workflows/apparmor.yml` covers the restricted host.
