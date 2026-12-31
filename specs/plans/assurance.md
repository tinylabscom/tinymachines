# Assurance register

What TinyMachines claims, what shows it, and what is still missing. The rule
behind this file is in the [design decisions](../adrs/decisions.md#verification-and-validation).

- **Verification** asks whether the code does what the claim says: tests that
  accept, tests that refuse, fuzzing and proofs.
- **Validation** asks whether the real system does what its user needs: the exact
  artifact, on a supported host, through the normal command.

A claim is only as strong as its evidence level:

| Level | What ran |
| --- | --- |
| `fixture` | Host code with disposable keys, stand-in guests or small inputs. |
| `native` | A real VM on a named backend. |
| `installed` | The exact signed release, installed on a clean supported host. |

A native test whose guest files are absent returns early and still counts as
passed, but writes `NOT RUN` with its name, so a passing `cargo test` is not
native evidence. `just coverage-check` on Apple Silicon builds or renews missing,
stale or expired fixtures, stops if any is still unusable, and sets
`TM_REQUIRE_NATIVE`, which fails such a test. The check of a captured Claude
request is never required, and ignored tests do not run.
No claim is at `installed` yet: there is no official release.

`tests/assurance.rs` fails if a claim lacks a field, or names a test that is gone
or ignored. It cannot tell whether a test is a good one, or whether a native test
ran. Review does that.

## arm64 Linux on one board

At commit `4d852cd` an arm64 guest booted and ran mailboxes under Firecracker on
a Raspberry Pi. This is a hand-run witness, **not a qualification of arm64**. It
used only our own fixtures, on a host **without speculative store bypass
protection**. Later commits refuse to launch on this board for that reason, and
change how the guest connects at boot, so this says nothing about them.

- **Host:** Raspberry Pi 4 Model B rev 1.4 (Cortex-A72, 4 cores, 8 GB), Debian 13,
  Linux 6.18.50+rpt-rpi-v8, bubblewrap 0.12.0, Firecracker 1.19.0, as an
  unprivileged user. The host has no Landlock.
- **Guest:** Linux 6.12.121 from the pinned, signature-checked source, built on the
  board with GCC 14.2.0, and `build-initramfs.sh` with `--mailbox --firecracker`
  and with `--firecracker`.
- **Store bypass:** the host reports `Vulnerable`. Firecracker's
  `prctl(PR_SET_SPECULATION_CTRL, ..., PR_SPEC_FORCE_DISABLE)` returns 0 and it
  logs nothing about it, yet its VMM and vCPU threads still read
  `Speculation_Store_Bypass: vulnerable` while a VM runs. Launch did not check at
  that commit; it now refuses such a host.
- **Real-VM tests:** the three ignored tests in `tests/firecracker_cli.rs` and the
  four in `tests/native_firecracker.rs` passed with umask 022. With the Debian
  default of 002, `a_killed_broker_does_not_block_the_next_run` and
  `native_signed_mailbox_cli_lifecycle` failed: the test wrote group-writable
  operator files, which are refused. With that test fixed, all 14 tests in both
  files passed under 002.
- **Command scenarios:** run with the Linux harness before it merged (`d9cb264`,
  test files only).
  With umask 022, 35 passed and 5 were skipped, three times in a row: four need
  the Apple Silicon builder, so `build` was not exercised, and one needs macOS.
  With umask 002 the run stopped at `a builder is sealed into a new directory
  only`, refused for a group-writable directory.
- **Launch times:** a whole cold `run`, release build, took 412 to 433 ms over nine
  timed launches. That is over the 300 ms target, which is not applied to this
  board. Debug builds reported 662 to 702 ms to ready through the command, and
  112 to 162 ms inside the backend alone. The board also runs CI and has
  throttled since it started, so these are not a benchmark.

## Claims

### Only the pinned application launches

- **Boundary:** the application archive, up to backend start.
- **Accepts:** `tests/launch_verification.rs::admits_no_authority_but_retains_verified_objects_after_paths_are_replaced`
- **Refuses:** `tests/launch_verification.rs::authentic_but_different_app_is_refused_and_recorded_before_boot_lookup`, `crates/tm-package/tests/fuzz.rs::a_mutated_archive_never_verifies`
- **Level:** `fixture`
- **Missing:** a refusal witness against an installed release.

### Guest procfs omits global VM metadata

- **Boundary:** the procfs view mounted by the shared HVF/Firecracker guest init for an unprivileged application with software packs.
- **Accepts:** `tests/boot_bundle.rs::guest_procfs_is_process_only_and_fails_closed`
- **Refuses:** `tests/boot_bundle.rs::guest_procfs_is_process_only_and_fails_closed`
- **Level:** `fixture`
- **Missing:** the fixture checks the real mount call and refusal, not Linux's presentation of `subset=pid`. The ignored `crates/tm-runtime/tests/firecracker_software.rs::native_guest_checks_its_software_disks` app checks the resulting procfs, device-node, `/init` and memfd view in a real guest; that native witness has not run for this change. CPUID, timing and device behavior can still reveal virtualization, so this is not an undetectability or escape-prevention claim.

### The application cannot open a new vsock

- **Boundary:** the application process and its children in a guest booted by the shared HVF/Firecracker init, from just before `execveat`. PID 1 and the relay are not filtered. `socket` and `socketpair` for `AF_VSOCK` fail, `io_uring_setup` fails, a call from another architecture kills the process, and an application is not run without the filter.
- **Accepts:** `tests/boot_bundle.rs::the_app_is_refused_new_vsock_sockets`
- **Refuses:** `tests/boot_bundle.rs::the_app_is_refused_new_vsock_sockets`
- **Level:** `native`
- **Missing:** the native witness is the `the guest reaches no network` scenario, which requires the refusal; it passed on x86_64 and arm64 Firecracker in CI. On HVF it and `an application started from a waiting VM is refused a new vsock too` were run by hand on an M4 Max, macOS 27.3: the Mac CI job does not run command scenarios. No native witness tries `io_uring`, another architecture or a failed filter install. A boot base built before this change has no filter. This says nothing about descriptors the application already holds, or about CPUID, timing and device observation, and is not an escape-prevention claim.

### Only the boot base the application signed launches

- **Boundary:** the boot bundle, embedded or beside the application, up to backend start. An owner pin narrows it further.
- **Accepts:** `tests/launch_verification.rs::machine_verifies_embedded_base_without_a_sidecar`
- **Refuses:** `tests/launch_verification.rs::refuses_missing_unsigned_incompatible_or_mismatched_boot_bundle`, `crates/tm-runtime/tests/fuzz.rs::a_mutated_boot_bundle_never_verifies`
- **Level:** `fixture`
- **Missing:** the [proof](../../proofs/README.md) covers successful caller and public-wrapper returns and the boot-input constructor, but not generic dispatch into the backend. Application authentication, I/O and cryptographic primitives remain assumed boundaries.

### The VM receives the bytes that were verified

- **Boundary:** from verification to the running guest, on HVF. A backend takes the kernel and initramfs only as a `BootImage`, whose bytes matched an expected digest, and the worker process checks both again. The guest checks the application.
- **Accepts:** `crates/tm-runtime/tests/support/cold_native.rs::native_custody_ignores_replaced_staging_files`, `crates/tm-runtime/tests/support/backend_custody.rs::cold_resolve_passes_verified_bytes_to_preflight_after_source_replacement`
- **Refuses:** `crates/tm-vmm/tests/native_hvf.rs::native_vcpu_runs_and_tears_down`, `crates/tm-vmm/tests/boot_image.rs::only_bytes_with_the_expected_digest_become_an_image`, `crates/tm-runtime/tests/support/mailbox_worker_wire.rs::a_worker_refuses_an_image_that_does_not_match_its_digest`
- **Level:** `native`
- **Missing:** the fixture witnesses the real `resolve` caller with a recording preflight, including source replacement, and on Linux also calls Firecracker's input validator; it does not run the real backend. The ignored `native_firecracker_custody_runs_verified_bytes_after_source_replacement` test is explicitly run with `TM_REQUIRE_NATIVE=1` in the built-in KVM sandbox by `just sandbox-vms`: it requires the original signed app to run after its machine path is replaced, and checks the closed receipt's original pins. It does not exercise this handoff in the namespace sandbox or prove hypervisor semantics. The type shows that bytes match a digest, not that the digest is trusted; a lint and review cover who supplies one. The image refusals run without a VM. The native refusal covers the application, through a diagnostic probe. Firecracker stages images in private files that nothing rechecks; other native tests do not run by default. Builder VMs and diagnostic probes still take plain bytes.

### Each software disk is the one signed for its pack name

- **Boundary:** up to four read-only software disks, from their publishers' packs to the block devices of an HVF guest. The signed base lists each disk's name, length and block-hash root; composed packs must match that list in order.
- **Accepts:** `crates/tm-package/tests/pack.rs::a_machine_takes_one_named_disk_per_pack`, `crates/tm-vmm/tests/native_guest.rs::each_software_disk_is_its_own_read_only_block_device`
- **Refuses:** `crates/tm-runtime/tests/support/mailbox_worker_wire.rs::a_worker_refuses_disks_whose_roots_were_swapped`, `tests/launch_verification.rs::software_pack_custody_binds_publisher_bytes_to_the_prepared_disk`, `crates/tm-package/tests/pack.rs::a_machine_takes_one_named_disk_per_pack`
- **Level:** `native`
- **Missing:** the guest init, trusted, mounts the disks at `/software/<name>` in the order the kernel command line gives. The guest with two real packs, `tests/cold_cli.rs::native_sealed_python_runs_claude_from_a_second_pack`, returns early without its fixtures, so only `just coverage-check` on Apple Silicon is evidence for it. The [proof](../../proofs/README.md) does not say which disk lists are refused.

### Application, boot and evidence signers are different keys

- **Boundary:** the three signers of one launch.
- **Accepts:** `tests/launch_verification.rs::admits_no_authority_but_retains_verified_objects_after_paths_are_replaced`
- **Refuses:** `tests/launch_verification.rs::the_evidence_signer_cannot_double_as_a_publisher`, `tests/launch_verification.rs::one_key_cannot_sign_both_application_and_boot_base`
- **Level:** `fixture`
- **Missing:** separate keys do not show separate custody. One person may hold all three.

### Accepted trust cannot be rolled back

- **Boundary:** one evidence directory on a trusted host. Deleting its record is the deliberate way to forget. `trust reset-clock` lowers only the held time, and takes back no generation or revocation. `trust enroll`, and the first run of a project folder, let `keys/app.trust` name a new key at the generation already held, and repeats every held revocation. Both are in the signed operation log.
- **Accepts:** `tests/launch_verification.rs::newly_accepted_trust_is_in_the_operation_log_once`, `tests/launch_verification.rs::enrolling_a_replaced_development_key_keeps_what_the_host_accepted`
- **Refuses:** `tests/launch_verification.rs::trust_older_than_the_host_accepted_is_refused`, `tests/launch_verification.rs::a_clock_turned_back_does_not_revive_expired_trust`, `tests/launch_verification.rs::a_new_key_needs_a_new_generation`, `tests/local_state.rs::an_enrollment_that_cannot_repeat_every_revocation_changes_nothing`
- **Level:** `fixture`
- **Missing:** a host that never ran after an expiry cannot know of it without a trusted time source. A key change is judged per trust file, not per publisher, so a configuration pointed at a different file is not refused.

### A launch runs on the backend its owner named, or not at all

- **Boundary:** the owner's run configuration, up to backend start. A mailbox peer has its own.
- **Accepts:** `tests/mailbox_cli.rs::signed_mailbox_cli_and_client_on_native_hvf`
- **Refuses:** `tests/firecracker_cli.rs::refuses_firecracker_on_a_host_that_cannot_run_it`, `tests/firecracker_cli.rs::refuses_mixed_mailbox_backends_before_starting_either`, `tests/firecracker_cli.rs::a_bad_peer_pin_closes_both_verified_attempts_without_admission`, `tests/firecracker_cli.rs::refuses_other_architectures_and_an_unselected_backend`
- **Level:** `fixture`
- **Missing:** regular native CI acceptance covers HVF. The separate ignored `firecracker_cli` witness ran on AMD and Intel Linux, including installed and explicit policy, a permitted peer, refusal receipts, replay, and stop. The `firecracker_cli` witness also ran once by hand on one arm64 board ([below](#arm64-linux-on-one-board)). Neither is an arm64 or release qualification. The command scenarios ran by hand with `just bdd`, three times in a row, on one x86_64 Intel host (Core i5-13500, Ubuntu 26.04, Linux 7.0, Firecracker 1.19.0, bubblewrap 0.11.1) as an unprivileged user with the kvm group: 35 passed and 5 were listed as skipped each time (four need the Apple Silicon builder, so `build` is not exercised there; one needs macOS), and the nine timed cold launches took 161 to 213 ms of the 300 ms budget. On an AMD host (Ryzen 5 3600, Debian 12, state on a spinning disk) the other 34 scenarios passed but the cold-launch budget did not: 466 and 485 ms in two full runs. That host is not qualified. The `Linux KVM scenarios` job ran them once on the Intel host, at `6a029a8`, with the same counts. On arm64 they ran only by hand, on [that board](#arm64-linux-on-one-board).

### No application bytes are released on an unverified confinement state

- **Boundary:** the pinned VMM, after its trusted kernel and init have booted but before the host sends the application. The sealer checks the task and file descriptor state under pinned process custody. In built-in mode the broker completes its switch from startup to sealed decisions before the transfer.
- **Accepts:** `crates/tm-vmm/src/backends/firecracker/confine/thread_filters.rs::every_role_needs_its_own_complete_stack`, `crates/tm-vmm/src/backends/firecracker/confine/notify.rs::seal_ack_follows_inflight_reply_and_idle_shutdown_joins`
- **Refuses:** `crates/tm-vmm/src/backends/firecracker/tests.rs::application_gate_refusal_closes_both_channels_without_sending_any_bytes`, `crates/tm-vmm/src/backends/firecracker/confine/thread_filters.rs::store_bypass_protection_must_hold_on_the_vcpu_too`
- **Level:** `fixture`
- **Missing:** task and descriptor observations are bounded snapshots, not a VM pause or a proof of filter identity. Passing the policy fixtures or the provider readiness check does not establish native qualification or equivalence between providers.

### A Firecracker stop is recorded as clean only if the guest reported it

- **Boundary:** a cold guest, from the readiness acknowledgement to the end of its VM. The guest is trusted to report honestly; this separates a finish from a crash, not from a lie.
- **Accepts:** `crates/tm-vmm/src/backends/firecracker/cold_tests.rs::acknowledged_readiness_ends_in_a_clean_exit`
- **Refuses:** `crates/tm-vmm/src/backends/firecracker/cold_tests.rs::a_reset_is_not_a_clean_exit_unless_the_guest_said_it_finished`, `crates/tm-vmm/src/backends/firecracker/cold_tests.rs::a_guest_that_ignores_the_acknowledgement_is_destroyed`
- **Level:** `fixture`
- **Missing:** real guests that finish and that reset silently were witnessed by hand on x86_64, not in CI. An arm64 guest has finished cleanly in Firecracker only by hand, on [one board](#arm64-linux-on-one-board).

### A Firecracker mailbox cannot claim an idle stop from a guest reset

- **Boundary:** PID 1 keeps a second connection that neither the app nor the relay inherits. Only a drained relay and the expected finish exchange followed by VM teardown qualify for `GuestPoweredOff`. HVF instead records `HostStopped` after confirmed worker teardown.
- **Accepts:** `crates/tm-vmm/src/backends/firecracker/tests.rs::mailbox_transport_is_bounded_and_confirms_idle_stop`
- **Refuses:** `crates/tm-vmm/src/backends/firecracker/tests.rs::clean_stop_requires_only_the_pid1_marker_then_successful_exit`, `crates/tm-vmm/src/backends/firecracker/tests.rs::peer_close_is_not_a_poweroff_and_last_bytes_are_drainable`
- **Level:** `fixture`
- **Missing:** real mailbox idle stop and abort were also exercised on AMD and Intel KVM outside CI. Neither those tests nor a clean exit prove survival of every early host-death race: forced termination can leave staged files and a sandbox setup helper without a VM. The same hand-run tests passed on [one arm64 board](#arm64-linux-on-one-board), which does not qualify arm64 mailbox VMs.

### Nothing launches unrecorded, and receipts cannot be altered

- **Boundary:** the evidence journal and its receipt, on a trusted host. A compromised host can still record falsehoods.
- **Accepts:** `crates/tm-audit/tests/receipts.rs::complete_success_is_bound_to_independently_observed_prefix`
- **Refuses:** `tests/launch_verification.rs::evidence_unavailability_fails_closed`, `crates/tm-audit/tests/fuzz.rs::a_mutated_receipt_never_verifies`, `crates/tm-runtime/tests/support/cold_native.rs::native_audit_write_failure_destroys_vm_without_a_receipt`
- **Level:** `native`
- **Missing:** a power-loss test. Durability on macOS rests on how the system documents its write barrier.

### A receipt of any size accounts for every stream chunk in its log

A receipt's log has no limit on records or chunks. Verification reads it as a stream
and states the chunks and bytes of each stream and sender. After a crash the receipt
also states how many of the last chunks no signature had reached.

- **Boundary:** the evidence journal and its receipt, on a trusted host. Entries after the newest signature are linked, not signed. Until a crashed attempt is recovered, whoever can write its evidence folder can change them, and can delete `chain.root` to make every chunk since the last signed record unsigned; the receipt counts these. They can also cut entries off the end, signed records included, and nothing shows it. An attempt closed by its own writer has no unsigned entries.
- **Accepts:** `crates/tm-audit/tests/receipts.rs::a_receipt_totals_each_stream`, `crates/tm-audit/tests/receipts.rs::a_receipt_of_a_hundred_thousand_chunks_verifies`, `crates/tm-audit/tests/receipts.rs::more_than_thirty_two_signed_records_are_sealed`, `crates/tm-audit/tests/receipts.rs::a_receipt_says_how_far_a_signature_reached_before_a_crash`
- **Refuses:** `crates/tm-audit/tests/receipts.rs::a_truncated_or_altered_stream_receipt_is_refused`, `crates/tm-audit/tests/receipts.rs::only_the_chain_signature_catches_a_relinked_change`, `crates/tm-audit/tests/receipts.rs::a_known_checkpoint_must_be_a_prefix`, `crates/tm-audit/tests/receipts.rs::a_log_changed_before_it_is_sealed_gets_no_receipt`
- **Level:** `fixture`
- **Missing:** no command records stream chunks yet, so only the audit library's tests exercise them. The totals are what the host recorded, not what a program read. Verification keeps the signed records in memory, but not the chunks. A log whose last commit was cut short cannot be sealed, nor can one whose sealing was interrupted by a crash or a full disk; sealing takes longer and needs more disk as the log grows.

### Mailbox delivery keeps Erlang's guarantees

One sender's messages reach the guest in the order sent, at most once and
whole, and a `cast` does not wait for the guest.

- **Boundary:** the local mailbox owner on Apple Silicon and Linux. A stand-in guest plays the VM.
- **Accepts:** `crates/tm-runtime/tests/support/mailbox_scripted.rs::messages_from_one_sender_reach_the_guest_in_the_order_sent`, `crates/tm-runtime/tests/support/mailbox_scripted.rs::a_cast_returns_without_waiting_for_the_guest`
- **Refuses:** `crates/tm-runtime/tests/support/mailbox_scripted.rs::a_dispatched_message_is_never_delivered_a_second_time`, `crates/tm-runtime/tests/support/mailbox_scripted.rs::a_message_arrives_whole_or_not_at_all`
- **Level:** `fixture`
- **Missing:** no native VM run witnesses any of the four. A killed owner process is stood in for by a lost
  transport. At most four messages may be outstanding, where Erlang's mailbox is
  limited only by memory. Peers get no `down` message, and a caller cannot choose
  how long to wait.

### Mailbox work needs an enrolled key and a durable record first

- **Boundary:** the local mailbox owner on Apple Silicon and Linux. A stand-in guest plays the VM.
- **Accepts:** `crates/tm-runtime/tests/support/mailbox_scripted.rs::local_clients_get_only_what_their_key_and_framing_allow`
- **Refuses:** `crates/tm-runtime/tests/support/mailbox_scripted.rs::a_dispatch_fence_that_cannot_commit_releases_no_input`, `crates/tm-runtime/tests/support/mailbox_scripted.rs::a_model_request_without_a_grant_or_with_an_invalid_shape_sends_nothing_upstream`
- **Level:** `fixture`
- **Missing:** scripted tests exercise the socket and the owner's authorization and journaling, not Firecracker, KVM, or HVF. An ignored native CLI witness is separate from required CI.

### Every message names who signed it

A message reaches the guest only if an enrolled key signed it for this host,
this run and this body, unexpired and not already accepted. Its receipt names
that key and can be verified offline, and holds no body.

- **Boundary:** the local mailbox owner on Apple Silicon and Linux. The keys belong to one OS user, so this separates what a key holder may do, not what that account can read.
- **Accepts:** `crates/tm-runtime/tests/support/mailbox_scripted.rs::a_message_is_accepted_once_and_its_receipt_names_the_sender_without_its_body`, `crates/tm-runtime/tests/support/mailbox_scripted.rs::a_message_accepted_before_it_expires_still_runs_after`
- **Refuses:** `crates/tm-runtime/tests/support/mailbox_scripted.rs::a_message_is_refused_before_dispatch_unless_its_signature_allows_it`, `crates/tm-audit/tests/receipts.rs::a_signature_that_does_not_cover_the_request_is_never_recorded_as_verified`
- **Level:** `fixture`
- **Missing:** the scripted broker tests use software keys. A key held in security hardware is exercised by the real-VM scenarios on a Mac only. Requests the broker routes between its own guests are not signed.

### Other senders are only those listed when the message arrives

A key other than this host's own is accepted only while `senders.toml` lists it.
Such a sender may send and watch, not stop or cancel another's work. A list or key that others can read,
or a malformed list, admits nobody but the owner. One key cannot be listed under
two names. Each different list the host reads is in its operation log before a
message is accepted under it.

- **Boundary:** the client and the running machine's host process. All senders belong to one OS user and can read each other's keys.
- **Accepts:** `crates/tm-client/src/ipc.rs::a_host_reads_the_list_for_each_message_and_records_each_change`, `crates/tm-client/src/ipc.rs::a_removal_is_recorded_whoever_sends_next_and_in_a_later_run`, `crates/tm-client/src/ipc.rs::a_list_removed_while_no_machine_ran_is_recorded_by_the_next_one`, `crates/tm-audit/src/operations.rs::a_sender_list_of_any_length_is_recorded_whole`, `crates/tm-client/src/senders.rs::a_listed_sender_is_found_once_its_key_is_made_and_not_after_removal`
- **Refuses:** `crates/tm-client/src/senders.rs::a_list_or_key_that_cannot_be_trusted_is_refused_without_its_contents`, `crates/tm-client/src/senders.rs::two_names_for_one_key_are_refused`, `crates/tm-runtime/tests/support/mailbox_scripted.rs::a_sender_cancels_only_its_own_work`
- **Level:** `fixture`
- **Missing:** the scenarios in `tests/features/detached.feature` run it in real VMs on HVF and on x86_64 Firecracker in CI; on arm64 Firecracker they ran once by hand on one board. No command scenario cancels work; `tests/support/firecracker_mailbox.rs` watches and cancels through the library on x86_64 Firecracker. The log records what a machine read, so an entry added and removed between messages is not recorded.

### The existing service grant stays with its admitted invocation

- **Boundary:** the existing model operation, from the local submitter's signature check through the active workload, epoch and message correlation to the host-built request. Refusals must not cross the model fence; unused-grant cases also check that the local service listener received no connection.
- **Accepts:** `crates/tm-runtime/tests/support/mailbox_scripted.rs::a_granted_model_turn_streams_to_the_guest_and_is_audited_without_content`
- **Refuses:** `crates/tm-runtime/tests/support/mailbox_scripted.rs::a_model_grant_does_not_authorize_other_local_callers`, `crates/tm-runtime/tests/support/mailbox_scripted.rs::a_model_proposal_must_match_the_live_workload_epoch_and_message`, `crates/tm-runtime/tests/support/mailbox_scripted.rs::a_completed_invocations_model_proposal_cannot_be_replayed`, `crates/tm-runtime/tests/support/mailbox_scripted.rs::a_primary_model_grant_does_not_follow_a_peer_invocation`, `crates/tm-runtime/tests/support/mailbox_scripted.rs::a_denied_model_proposal_cannot_be_retried_in_the_same_invocation`, `crates/tm-runtime/tests/support/mailbox_scripted.rs::a_model_request_without_a_grant_or_with_an_invalid_shape_sends_nothing_upstream`
- **Level:** `fixture`
- **Missing:** these witnesses use a scripted guest and a redirected local TLS endpoint on an arm64 development host. They do not exercise the production port, a native guest transport, restart or restore, or a distinct OS user. Broader service operations and arbitrary response-secret inspection are not qualified.
