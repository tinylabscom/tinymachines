@vm
Feature: Starting a machine from a VM that is already waiting

Scenario: the same run boots fresh or uses the waiting VM, with a receipt for each
  Given a built machine from the "random" project
  And a file "input" containing "hi"
  When I run "--json machine run owner/app.tinymachine --input input"
  Then it succeeds
  And the field "source" is "cold"
  When I save "attempt_id" as "fresh"
  And I run "machine inspect ${fresh}"
  Then it succeeds
  And the output contains "ConfirmedStop"
  And the output does not contain "snapshot ="
  When I start "--json machine warm owner/app.tinymachine"
  And it reports "warm" "1" times
  And I run "--json machine run owner/app.tinymachine --input input"
  Then it succeeds
  And the field "source" is "warm"
  And the output does not contain "${fresh}"
  And the application's clock was current
  When I save "stdout" as "first"
  And I save "attempt_id" as "one"
  And it reports "warm" "2" times
  And I run "--json machine run owner/app.tinymachine --require-warm --input input"
  Then it succeeds
  And the field "source" is "warm"
  And the output does not contain "${first}"
  And the output does not contain "${one}"
  And the application's clock was current
  When I run "machine inspect ${one}"
  Then it succeeds
  And the output contains "ConfirmedStop"
  And the output contains "snapshot ="
  When I run "audit operations"
  Then it succeeds
  And the output contains "SnapshotTaken"

Scenario: an application started from a waiting VM is refused a new vsock too
  Given a built machine from the "isolated" project
  And a file "input" containing ""
  When I start "--json machine warm owner/app.tinymachine"
  And it reports "warm" "1" times
  And I run "machine run owner/app.tinymachine --require-warm --input input"
  Then it succeeds
  And the output contains "vsock: refused"

Scenario: without a waiting VM a run boots one, or refuses if it may not
  Given a built machine
  And a file "input" containing "hi"
  When I run "--json machine run owner/app.tinymachine --input input"
  Then it succeeds
  And the field "source" is "cold"
  When I run "--json machine run owner/app.tinymachine --require-warm --input input"
  Then it is refused
  And the field "reason" is "no_warm_vm"
  When I save "attempt_id" as "attempt"
  And I run "machine inspect ${attempt}"
  Then it succeeds
  And the output contains "guest work may have run: no"
  And the output does not contain "Admitted"

Scenario: one host keeps a machine warm, and leaves nothing when killed
  Given a built machine
  And a file "input" containing "hi"
  When I start "--json machine warm owner/app.tinymachine --config owner/run.toml"
  And it reports "warm" "1" times
  And I run "machine warm owner/app.tinymachine"
  Then it is refused
  And the output contains "already kept warm"
  When I kill it
  Then no process or socket of it is left
  When I run "--json machine run owner/app.tinymachine --input input"
  Then it succeeds
  And the field "source" is "cold"

Scenario: a base that is no longer trusted is not run and not kept warm
  Given a built machine
  And a file "input" containing "hi"
  When I start "--json machine warm owner/app.tinymachine"
  And it reports "warm" "1" times
  Given I replace "valid_until = " with "valid_until = 1 #" in "home/boot-trust.toml"
  When I run "--json machine run owner/app.tinymachine --require-warm --input input"
  Then it is refused
  And the field "reason" is "boot_bundle_unverified"
  When I save "attempt_id" as "attempt"
  And I run "machine inspect ${attempt}"
  Then it succeeds
  And the output contains "guest work may have run: no"
  And the output does not contain "Admitted"
  And the background command is refused
  And the output contains "boot_bundle_unverified"
  And no process or socket of it is left

Scenario: base files damaged while a VM waits are never booted
  Given a built machine
  And a file "input" containing "hi"
  When I start "--json machine warm owner/app.tinymachine"
  And it reports "warm" "1" times
  Given I change the last byte of "owner/app.tinymachine"
  When I run "--json machine run owner/app.tinymachine --require-warm --input input"
  Then it succeeds
  And the field "source" is "warm"
  When I save "attempt_id" as "attempt"
  And I run "machine inspect ${attempt}"
  Then it succeeds
  And the output contains "boot_manifest_verified"
  And the background command is refused
  And the output contains "boot_bundle_unverified"
  When I run "--json machine run owner/app.tinymachine --input input"
  Then it is refused
  And the field "reason" is "boot_bundle_unverified"

Scenario: a machine that would not run is not kept warm
  Given a built machine
  And I change the last byte of "owner/app.tinymachine"
  When I run "machine warm owner/app.tinymachine"
  Then it is refused
