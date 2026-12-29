# Our own namespace sandbox for Firecracker

Status: the default since 2026-12-28; bubblewrap is removed. The sections below record how that was reached.

## Why

TinyMachines starts no program the host must install. The default Linux sandbox is `/usr/bin/bwrap`, and its
readiness probe also runs the host's `/usr/bin/cat` and libraries. The built-in Landlock sandbox cannot replace
it: it has no namespaces, cannot run where Landlock is absent (the tested Raspberry Pi kernels) and cannot save a
VM. Security outranks schedule: nothing is removed until the replacement is at least as strong.

## Shape

The launcher re-executes our own binary as a single-threaded setup process. It creates the namespaces, builds the
root, drops privilege, installs the system-call filter and executes the staged, verified Firecracker from the
read-only root. Nothing is set up between `fork` and `exec` in a threaded process. Firecracker is PID 1 of its PID
namespace. The setup process reports its PID, and the launcher takes a pidfd only after checking that it is that
process's child and PID 1, then waits for the `exec` before releasing the configuration, as with bubblewrap. A
library that launches machines must dispatch `SANDBOX_SETUP_ARG` to `run_sandbox_setup` before starting a thread.

It applies to every payload (cold, mailbox, save, restore, readiness) on x86_64 and arm64. HVF is unchanged: its
worker already denies itself files, network and new programs.

## What must hold

Each row needs a test that passes, and one showing that the refusal or denial really happens.

| # | Requirement (what bubblewrap does today) |
|---|---|
| 1 | New user, PID, network, mount, IPC, UTS and cgroup namespaces |
| 2 | No further user namespaces can be created inside |
| 3 | No capabilities in any set, `no_new_privs`, new session, empty environment |
| 4 | Root holds only `/proc` with processes and no kernel controls, `/dev/kvm`, the verified members and drive read-only, and one writable socket folder |
| 5 | Root is read-only, mounts are private, `nosuid` and `nodev` apply, and the old root is unreachable |
| 6 | The drive is the verified descriptor, never a path resolved again |
| 7 | No descriptor above standard I/O survives into Firecracker |
| 8 | Our sealed system-call filter is installed last, before `exec`; Firecracker's own filters stay on |
| 9 | Core dumps stay disabled |
| 10 | The tree dies with its owner, including an owner killed during setup |
| 11 | Stop is confirmed through the pidfd of the namespace's PID 1 |
| 12 | Any failed step refuses the launch before admission. No fallback to another sandbox |

## Gates, in order

1. **Hosts.** On every Linux test host, can our unprivileged binary create these namespaces? Recent Ubuntu
   restricts this through AppArmor. If a host refuses, the owner decides what to do before more is built.
2. **Provider.** Add it as an explicit `sandbox` choice, never the default.
3. **Same tests.** The custody, startup, teardown and negative-qualification tests run against both providers, and
   an escape probe (our own static binary, not `cat`) tries to read host files, reach the network, signal host
   processes, create namespaces and write outside the socket folder.
4. **Review.** An adversarial review by a reviewer who did not write it.
5. **Switch.** Make it the default and delete bubblewrap, its probe and its docs, in one change.

Row 4 is stricter than first written because a program launched by root keeps host uid 0 inside, and the kernel
controls under `/proc` ask for that number, not for a capability.

## Gate 2, 2026-12-27

Selectable for cold launches, saved and restored guests, `doctor` and receipts. On a real kernel the escape probe
was held on every attempt, run as root and as an ordinary user. The VM tests take `TM_TEST_SANDBOX=namespaces`;
the ARM64 KVM job runs them. The x86_64 KVM runner restricted user namespaces until the owner lifted that on
2026-12-28; the x86_64 job now runs them too.

## Gate 3, 2026-12-27

Both providers now run the same refusal, custody, negative-filter and startup owner-kill tests; a drive replaced under
its name is refused. The owner-kill points are before, at and after the first child, with no survivor allowed. The
ARM64 KVM job runs the parts that need KVM. Still open: these on an AppArmor-restricted host with the profile loaded,
and a warm restore from end to end.

An independent review the same day found no escape. Its open question: the AppArmor profile grants `userns` to our
binary, and any local user can run that binary with code of their own injected (`LD_PRELOAD`, `ptrace`). If the grant
survives that, the profile lifts the host's restriction for everyone, which row 2 does not address. Test this on a
restricted host before the switch.

## Gate 1 results, 2026-12-27

Read from each host's kernel settings; no namespace was created.

| Host | Unprivileged namespaces | Landlock |
|---|---|---|
| x86_64, Debian 12, Linux 6.1 | allowed | yes |
| x86_64, Ubuntu 26.04, Linux 7.0 | restricted by AppArmor; bubblewrap works through Ubuntu's own profile | yes |
| Raspberry Pi 4, Debian 13, Linux 6.18 | allowed | no |
| Raspberry Pi 5, Debian 13, Linux 6.18 | allowed | no |

## Decided: ship an AppArmor profile, 2026-12-27

On a host that restricts user namespaces, the owner installs a profile we ship, once, with root. Launches stay
unprivileged. The profile grants `userns` to our binary by path, so the installed binary and every directory above
it must be writable by root only. Without the profile such a host is refused before admission.

The profile is `tools/apparmor/tinymachine`, for `/usr/local/bin/tinymachine`. It confines nothing, and whatever
our binary executes keeps it, the VM program included. Row 2 is therefore what stops that program from using the
grant, and its test must run on a restricted host. Still to do there: load the profile and pass gate 3. The
operator guide gets the install step when the sandbox ships.

## Measured on a restricted host, 2026-12-28

`.github/workflows/apparmor.yml` runs `tools/apparmor/check.sh` on a hosted Ubuntu 24.04 machine. Without the
profile our sandbox is refused. With it, `doctor`'s probe passes; no VM is booted there. The review's open question
is answered: the grant does survive injected code. Both `LD_PRELOAD` and a debugger get a user namespace with usable
capabilities through `tinymachine`, and neither does through another program. The check asserts this, so a change
that closes it has to update the check.

On the same machine as installed, any user already gets this without TinyMachines, by `aa-exec` into one of
Ubuntu's own profiles (`kernel.apparmor_restrict_unprivileged_unconfined=0`).

A separate static setup program under a strict profile was tried (#199) and is not built. It ignores
`LD_PRELOAD`, and what it starts is left with nothing. But a debugger still calls in and gets both capabilities,
whatever that setting is and although the profile denied `ptrace tracedby`; a static program entered with
`aa-exec` got them too unless the setting was 1. So the grant stays on `tinymachine`, documented, and hosts that
set 1 are told not to install it.

The other item left open by gate 3, a warm restore from end to end, now runs in both KVM jobs: `machine warm`,
then `machine run --require-warm` through the worker process.

## Gate 5, 2026-12-28

The namespace sandbox became the default (#203), then bubblewrap was removed. On a restricted Ubuntu 24.04 host
bubblewrap does not work either (`loopback: Failed RTM_NEWADDR`; no profile for it is shipped there), so removal
loses nothing on that host. Whether it would have worked on a hardened 26.04 host through Ubuntu's own profile was
not checked. The audit log keeps the `linux_firecracker_bubblewrap` backend name so that receipts already written
still verify. A configuration that still says `sandbox = "bubblewrap"` is refused.
