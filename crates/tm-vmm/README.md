# tm-vmm

Native VM mechanics for TinyMachines. The host runtime owns artifact trust,
policy, admission, and durable evidence. This crate owns the machinery that
will consume retained boot objects, including native VM, memory and vCPU
ownership. It does not decide what code may run.

`src/backends/mod.rs` selects platform implementations. The shared `VmBackend`
contract reports an enforceable resource and capability profile, prepares inputs
without launch effects, and starts only from those prepared inputs after the
host commits admission. The owned running handle observes readiness and confirms
stop. Backend capabilities are not grants. Pause/resume, checkpoint/restore,
and reclaim are not mandatory methods for backends that cannot enforce them.

Backends with a userspace device model can reuse `backends/shared/devices/` for
virtio-vsock and split queues; the caller supplies guest RAM and places the MMIO
and IRQ. `backends/shared/arch/arm64.rs` parses Linux Image headers against a caller's
load bound. The HVF backend still owns its machine/device-tree layout, Darwin
worker and clock, and register and exit handling. A backend that provides its
own devices does not have to use these userspace implementations.

A separate Rust crate can implement `VmBackend` and `RunningVm` using the
public types; `tests/backend_contract.rs` demonstrates the compile-time
boundary without using the native adapter. The product runtime still selects
only its registered backend. In-process Rust traits are not a dynamic loading
ABI. Runtime-loaded backends need an explicit, versioned interface plus a
review of backend identity, trust, and custody before they can be selectable.

## Apple Hypervisor.framework probe

The `hvf_probe` example uses direct Hypervisor.framework on Apple Silicon
macOS 15 or later. It creates one VM, maps guest RAM, creates Apple's native
GICv3 and one vCPU, runs a fixed two-instruction arm64 program, checks the
register and trap it produced, and confirms native object destruction.

```sh
cargo build --locked -p tm-vmm --example hvf_probe
codesign --force --sign - --entitlements crates/tm-vmm/examples/hvf.entitlements \
  target/debug/examples/hvf_probe
target/debug/examples/hvf_probe
```

Run `cargo test --locked -p tm-vmm --features native-witness --test native_hvf`
for the same probe in an entitled copy of the test executable. The default
test suite does not create a VM. On macOS/arm64 the workspace all-features
coverage run includes the native probe and requires working HVF; it does not
substitute a mock or exclude the native code from the gate.

This is a real native primitive probe, not a Linux boot, admitted readiness,
or a performance benchmark. The probe is not called by package commands.
It has no guest NIC, device model, app input, or fallback.

## Diagnostic Linux boot

`hvf_linux_probe` boots an actual arm64 Linux `Image` and an initramfs whose PID
1 requests power-off. This witnesses the arm64 handoff and PSCI shutdown on
native HVF, but **does not verify a signature, start an application, or report
admitted readiness**. Supply only trusted diagnostic inputs.

Build the `Image` with `tools/boot-bundle/build-kernel.sh`. With the
verified Linux source tree, Zig and `dtc` available on the Mac:

```sh
bash crates/tm-vmm/examples/hvf-linux/build.sh /path/to/verified/linux-source target/hvf-linux-probe
cp /path/to/verified-build/Image target/hvf-linux-probe/Image
cargo build --locked -p tm-vmm --example hvf_linux_probe
codesign --force --sign - --entitlements crates/tm-vmm/examples/hvf.entitlements \
  target/debug/examples/hvf_linux_probe
target/debug/examples/hvf_linux_probe target/hvf-linux-probe/{Image,initrd,guest.dtb}
```

Set `TM_HVF_LINUX_PROBE_DIR` to the absolute path of that diagnostic output
directory to also run the Linux boot in the opted-in native test and its
all-features coverage run. No Linux boot is tested by that suite without the
diagnostic inputs. The normal default-feature tests do not boot a VM.

## Restoring a saved guest

`just coverage-fixtures` prepares the guest files in `.fixtures/fixtures/boot`.

```sh
TM_SLICE4_SIGNED_FIXTURE_DIR="$PWD/.fixtures/fixtures/boot" \
  cargo test --locked -p tm-vmm --features native-witness --test native_hvf
```

Without that variable the native test boots no guest. It bypasses host
admission; it is not `tinymachine machine run` and emits no execution receipt.

## Post-readiness mailbox byte stream

The host sends `TMBOOT02` with the app's length and digest. The guest **does not
execute the app in the boot handshake**: it sends `TMREADY2`, waits for `0xad`,
and exchanges carrier bytes on the same AF_VSOCK connection to host CID 2, port
4050. A fixture may close the whole stream and request PSCI power-off after its
final response.

After `wait_ready` and the host's readiness commit, `HvfVm::begin_mailbox`
enables `0xad`. `queue_mailbox_tx` and `read_mailbox_rx` operate on two 64 KiB
byte buffers; callers handle partial writes and arbitrary read boundaries.
The VMM does not interpret the carrier length or zlib frame. Drive the VM
with `run_mailbox_slice`; even after `PeerClosed`, RX can be drained and the
VM can be driven to power-off. Call `stop(Stop::Abort)` to confirm native
destruction whether or not the guest requested power-off; it reports a clean
stop only when the guest was seen to power off.

On Linux, `FirecrackerVm` exposes the same four carrier methods. A slice
fetches at most 4 KiB from the nonblocking Unix socket; reads drain only that
slice, so a continuously writing guest cannot hold the host in a drain loop.
Firecracker runs independently between calls; the adapter does not pause its
vCPU or report power-off merely because a socket closed.

A Firecracker guest listens on two guest ports. The host connects to
4051 **before** opening the boot/carrier stream on 4050. PID 1 owns the second stream, not the
application. An authorized idle stop half-closes the carrier. The host requires
carrier EOF without trailing data, PID 1's `0xae` on 4051, and a successful
process exit after the host closes its side. An abort kills and reaps without
acknowledging. The runtime must abort rather than authorize a clean stop while
an invocation is unresolved.

By default all launches run in our own namespace sandbox and require accessible
`/dev/kvm` and kernel support for the required namespaces, pidfds and
`close_range`. Preflight actually starts a confined, trusted host no-op; it does
not run the operator's executable or create a VM. Failure is a refusal, never
a direct-exec fallback. `run` starts that no-op early, while it verifies its inputs. The target is a static Firecracker executable, with
its own default seccomp filters enabled.

The VMM sees its PID namespace's `/proc`, `/dev/kvm`, and one private staging
directory (`/vm`) for the read-only executable, kernel and initramfs and the
vsock endpoints. The VMM receives its fixed configuration through a private
stdin pipe **after** the namespace init is pinned and the VMM is executing.
If the owner dies during setup, EOF is not a valid configuration and cannot
authorize a boot.
It does not see the host's home, evidence, credentials, other guest state or
network interfaces. Only `/vm/sockets` is writable for the vsock endpoint. The
host unlinks staged paths after the guest has connected; unlinking does not
revoke mounted/open files. `/dev/kvm` and the host kernel remain in the trusted
boundary. The host holds a pidfd for the sandbox's namespace init and checks
its exit as well as the launcher status at teardown.

The explicitly selected built-in provider instead pins the direct child.
Its filesystem rules grant access to the staged manifest and `/dev/kvm`,
with execute permission confined to the pinned executable. A trusted broker
holds the sole seccomp listener after exec. Startup may open boot files;
after the thread-filter gate the broker seals those exceptions before any
application bytes leave the host. A sealed pathname request is denied
without reading the pathname. For a vCPU kick, the broker supplies the
owned thread-group ID to the kernel. It cannot reap the leader while it is
still mediating signals. Both providers require the VMM's own runtime filters
in addition to the launcher's filter. Inspecting counts is not verifying
filter content: the fixed command, authenticated executable and independently
trusted boot base are part of this boundary.

Use `TM_TEST_SANDBOX=builtin` only on the native VMM test binary to exercise
this candidate. A no-guest readiness check does not prove boot, pause,
crash containment or confirmed stop. Namespace confinement remains the
recommended provider; there is no automatic fallback.

On arm64, both providers require the host to rule out speculative store
bypass or enforce its mitigation. `doctor` tests the ordinary user's kernel
interface in a disposable thread; before sending the app the launcher checks
the VMM tasks themselves. A kernel that accepts the request but still reports
`vulnerable` is refused. On x86_64 the filter permits the read-only extended
state query used by the pinned binary; guest AMX permission requests have
not been qualified and are denied.

A crashing VMM must not leave guest memory in a host crash dump. Every launch
caps the soft and hard limits at one byte (zero is retained for file-pattern
hosts whose hard limit is already zero). Zero is not always enough: Linux
ignores it when `core_pattern` pipes dumps to a program. Launch is refused if
the host sends dumps to a socket, which ignores every limit, or if it pipes
them and the hard limit is already zero, which an ordinary user cannot raise.

The `tinymachine` command protects its own process too, before it reads any key.
On Linux it marks itself not dumpable, which covers every kind of dump and stops
other processes of the same user from reading its memory or attaching a debugger.
On macOS it sets the core file limit to zero. A program that embeds `tm-client`
calls `protect_own_memory` itself; the library does not change its host's process.

No installer is part of launch or readiness. Provision the system package
separately before running native tests. The socket/process stand-ins exercise
transport only; they do not qualify the
confinement provider, Firecracker, KVM, or the guest ABI.

**Owner death during setup is not confirmed teardown.** The namespace provider
may fork a setup helper before it can report the namespace identity. Killing
the launcher in that interval can strand the helper without a VM. Both the
readiness probe and VM launch therefore start under a dedicated child
subreaper. Cancellation asks it to terminate and reap its own descendants;
it does not search for processes by name or rely on their process group.
The config pipe still gates VM startup. The direct-child provider does not
need a namespace subreaper. Neither path can publish a stop receipt for an
owner that has been killed.

SIGKILL also bypasses Rust's directory cleanup. A crash before the guest
connects can leave a private `fc-*` staging directory containing executable and
boot-image copies and sockets. Operators must establish that a directory no
longer belongs to a live launch before removing it; another launch never
sweeps entries by name or age.

### Built-in seal qualification (opt-in)

Run `just builtin-seal-qualification` as an ordinary user on native Linux with
the built-in backend's Landlock, seccomp notification and pidfd support and
`/dev/kvm` present for policy preparation. No guest or VMM binary is needed.
The trusted child reads its own staged marker and binds private Unix sockets;
after the normal seal acknowledgement it requires `ENOENT` for path lookups
and `EPERM` for bind, listen and signal zero to itself. Prohibited outbound,
signal and io_uring classes are checked as policy data, not live operations.
The extended checks do not run during normal preflight.

### Negative runtime-filter qualification

The **Linux KVM scenarios** check runs this through `just sandbox-vms`, along with
the guest tests in our own namespace and built-in modes and the built-in
mode's command tests. It takes its
pins from the fixtures it just built, so it catches regressions; it does not
qualify a host.

To qualify one, run on it as an ordinary user with
`TM_FIRECRACKER` and `TM_FIRECRACKER_GUEST_DIR` pointing to the trusted VMM
and guest fixtures. Export `TM_FIRECRACKER_SHA384`, `TM_KERNEL_SHA384`
and `TM_INITRAMFS_SHA384` from the independently verified pins, not by hashing
whatever files happen to be present. First exercise the same artifacts with
the inner filter enabled in each mode:

```sh
for mode in namespaces builtin; do
    TM_TEST_SANDBOX="$mode" cargo test --locked -p tm-vmm --test native_firecracker \
        native_guest_runs_the_app_and_shuts_down -- --ignored --exact --nocapture || exit 1
done
cargo test --locked -p tm-vmm --lib negative_qualification:: -- --ignored --nocapture --test-threads=1
```

Require one executed positive control per mode and **two executed negative
tests**, `namespaces` and `builtin`; a filtered-out
test, missing prerequisite, or zero-test run is not a qualification. Only the
unit-test executable varies the VMM argument. The outer policy, executable
custody, boot configuration, socket connection and admission decision are real.
Retain the output with the host architecture, kernel, fixture pins and positive
control results. At rejection each test records task IDs, names, modes and
filter counts; it requires both leader and vCPU with only the inherited stack
plus the outer filter. It checks the app exchange was never entered, abort
returned `HostDestroyed`, the pinned payload exited and the stage was removed.
This qualifies that launch, not the identities of filters from counts alone.

To check abrupt owner death on a dedicated native Linux host, set the same
`TM_FIRECRACKER` and `TM_FIRECRACKER_GUEST_DIR` as the native test and run
`python3 tools/firecracker/startup-kill.py /path/to/native_firecracker`.
This opt-in stress check starts its kill clock at the first fork, not at guest
readiness. Its private subreaper reports and then reaps survivors, returning
failure even for a setup process with no VM. One run without a survivor does
not rule out the setup race.

To qualify **readiness children only**, use the `tm-vmm` unit-test executable,
not `native_firecracker`. As an ordinary Linux user with access to `/dev/kvm`:

```sh
cargo test --locked --offline -p tm-vmm --lib --no-run
owner=/path/to/tm_vmm-...  # executable printed above
for provider in builtin namespaces; do
    for point in control first-observed late; do
        python3 tools/firecracker/startup-kill.py "$owner" \
            --readiness "$provider" --point "$point" || exit 1
    done
done
```

Each invocation owns one process tree as a fresh subreaper (Python 3.9+ with
Linux pidfds). `control` requires the real provider probe to complete.
`first-observed` kills after `/proc` first shows a child; it does **not**
establish which side of handoff won. `late` waits for a test-only owner stop:
after the setup process's report and namespace-init pin (not necessarily before
its no-op exec), or after builtin broker sealing and before its final readiness
acknowledgement. The harness kills only the owner at the measurement point;
any surviving children after the grace period fail the case before cleanup.
These tests stage empty inputs and call the provider preflight, not the full
host admission check. Passing them does not qualify a host to run a VM.

For deterministic direct-child checks, repeat with `--readiness builtin
--point before-arm` and `--point after-arm`. The child stops on the selected
side of installing its parent-death signal. Before arming, the harness kills
the owner, resumes the pinned child, and requires evidence that it noticed
its parent had changed and exited. After arming, the harness does not resume
the child: it requires termination by the kernel's `SIGKILL`. Neither case
signals a process by its name.
