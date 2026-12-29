# Speaker notes: signed boot

Prepare the demo with the [README](README.md) well before the talk.

## Phone notes · five commands, then Q&A

**Opening · about 2 minutes · hands off the keyboard**

I’m Ari Lerner. We’re building TinyMachines for the people responsible for clinical systems, government services, defense, and flight navigation. For any application, “did it boot?” is only the first question. What was it allowed to do, and what can you verify afterward?

For the case of AI applications, a model can request a job through an authorized mailbox. Think Erlang-style mailboxes over vsock. There’s no SSH access, no shell for the caller, and no guest network interface. That keeps the VM small and gives us fewer ways in or out to secure.

The first thing I want to know is whether the app **and its kernel** are the ones I approved. Later, when the VM is gone, I want to be able to check what happened. That’s what the host’s signed receipt is for.

A Dockerfile tells a builder what to do. A boot manifest answers a different question: what did we actually build? Think of it as a packing list for the sealed bundle. For the kernel and the initial filesystem it gives a length and a digest, so the host can check the contents, not just the filenames.

The boot publisher signs that list. The signed app names the exact bundle it needs. Together those give the VM an **immutable base**: change the kernel and it’s no longer the build you approved. That doesn’t mean everything has to be read-only. The design lets operators customize non-critical paths with separate mounted volumes, without replacing the signed base. Tonight’s fixture needs no volumes.

We designed for multiple backends, from Apple’s Hypervisor.framework down to bare-metal targets. What you’ll see running on this Mac is the HVF backend.

**Demo setup · turn to the terminal**

Today I’ll follow one workload from preparation through shutdown: what we signed, what the host checks before boot, what the app checks while it’s running, and what evidence survives after it stops. Then I’ll change one kernel byte and repeat the launch. Watch where the second log stops.

**`demo manifest` · point to `[kernel].digest`**

Here's the filename. Here's the SHA-384 digest. The host checks the publisher's signature, hashes the actual kernel and initramfs, and checks that the bundle matches the app's pin.

**`demo boot` · wait for `confirmed_stop`**

Inside the guest, Linux lets init seal the checked app against writes and execute that same file. The app asks Linux which user and group it's running as and checks `no_new_privs`. Only then does a successful exit tell init to signal readiness.

**`demo audit` · point to `ready`**

The VM is gone, but I still have the full audit log for this launch: admission, readiness, power-off. Before boot, the publisher signed what we were allowed to run. After boot, the host signed a receipt that binds the log and its outcome. Different keys, same idea: if I change a record, verification fails. I can check that offline.

**`demo flip` · show the two hex values**

That's the first byte of the kernel in my launch copy. I changed it. I left the signature alone.

**`demo retry` · leave `refused` on screen**

Same command. The manifest is still signed, but the kernel no longer matches it. No `started` event. Both receipts verify. Only one VM ran.

**Close · then Q&A**

That's why Rattle is exciting to me. We already borrow a discipline from Lean 4: say exactly what you claim and what you trust. In my UOR work, too, we distinguish what we measured from what we proved. We check the bytes on every cold launch. What I'd like to prove is that the loader can **only** receive the bytes that passed those checks.

At 30,000 feet, nobody wants to discover they’re running the wrong navigation build. A receipt doesn’t prove it’s safe to fly. What we can give the engineer is an exact description of the app, kernel, and initial filesystem, a lightweight execution environment built from those immutable inputs, and a record they can verify after shutdown.

If you're building systems where that matters, or backing teams that do, I'd love to compare notes afterward. Questions?
