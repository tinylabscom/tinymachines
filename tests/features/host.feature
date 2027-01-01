Feature: Setting up and checking this host

Scenario: init writes a starter project and never overwrites one
  When I run "init hello"
  Then it succeeds
  And the output contains "created project at hello"
  When I run "init hello"
  Then it is refused

Scenario: a workload definition is checked without running anything
  Given a private directory "broken"
  And a file "broken/tinymachine.toml" containing "not = a workload"
  When I run "init hello"
  And I run "config check hello"
  Then it succeeds
  And the output contains "configuration is valid"
  When I run "config check broken"
  Then it is refused

@macos
Scenario: doctor reports a ready Mac
  When I run "doctor"
  Then it succeeds
  And the output contains "0 failed"

@vm @linux
Scenario: doctor probes the sandbox it is asked about
  When I run "--json doctor --backend firecracker --sandbox namespaces"
  Then it succeeds
  And the field "firecracker_sandbox" is "namespaces"

Scenario: doctor refuses a backend it cannot check
  When I run "doctor --backend unknown"
  Then it is refused
  And the output contains "unsupported_backend"

Scenario: a developer signer is enrolled once
  When I run "trust enroll"
  Then it succeeds
  And the output contains "developer signer enrolled"
  When I run "trust enroll"
  Then it succeeds
  And the output contains "already enrolled"

Scenario: an enrollment anyone could have written is refused
  Given a private directory "home/state/keys"
  And a file "home/state/keys/app.trust" writable by others containing "x"
  When I run "trust enroll"
  Then it is refused

Scenario: a folder that cannot be built is refused
  When I run "machine run ."
  Then it is refused
  And the output contains "operator profile"

Scenario: an image is refused before anything is downloaded or signed
  Given a private directory "home"
  And a file "home/owner-build.toml" containing ""
  When I run "machine run alpine:3.21"
  Then it is refused
  And the output contains "has no base named image"
  And the output contains "in a TinyMachines checkout makes one"
  When I run "machine run No:Image:Name"
  Then it is refused
  And the output contains "neither a file or folder here nor a public image"
  When I run "audit operations"
  Then it is refused

Scenario: a new host has no background runs
  When I run "machine ps"
  Then it succeeds
  When I run "--json machine ps"
  Then it succeeds
  And the output contains "[]"

Scenario: a runs directory that is not a directory is refused
  Given a private directory "home/state"
  And a file "home/state/runs" containing "x"
  When I run "machine ps"
  Then it is refused
  When I run "machine ps --all"
  Then it is refused

Scenario: the operation log lists new keys, and damage to it is refused
  When I run "trust enroll"
  And I run "audit operations"
  Then it succeeds
  And the output contains "DeveloperEnrolled"
  Given a file "home/state/evidence/operations.log" containing "damaged"
  When I run "audit operations"
  Then it is refused

Scenario: another evidence store is read and changed only with its own keys
  When I run "init"
  And I run "trust reset-clock --evidence-root home/state/evidence --evidence-key home/state/keys/evidence.pkcs8"
  Then it succeeds
  When I run "trust enroll"
  And I run "--json audit operations --evidence-root home/state/evidence --trust-key home/state/keys/evidence.public"
  Then it succeeds
  And the field "status" is "verified"
  When I run "audit operations --evidence-root home/state/evidence --trust-key home/state/keys/app.public"
  Then it is refused

Scenario: the remembered clock can be reset
  When I run "init"
  And I run "trust reset-clock"
  Then it succeeds
  When I run "trust reset-clock --evidence-root absent --evidence-key absent"
  Then it is refused

Scenario: run commands refuse a run that does not exist
  When I run "machine call 00000000000000000000000000000000"
  Then it is refused
  When I run "machine logs 00000000000000000000000000000000"
  Then it is refused
  When I run "machine wait 00000000000000000000000000000000"
  Then it is refused
  When I run "machine stop 00000000000000000000000000000000"
  Then it is refused
  When I run "machine send 00000000000000000000000000000000"
  Then it is refused

Scenario: machine commands refuse a machine that does not exist
  When I run "machine run absent.tinymachine"
  Then it is refused
  When I run "machine run --detach absent.tinymachine"
  Then it is refused
  When I run "build . --config absent.toml"
  Then it is refused
  When I run "base build-template --config absent.toml base.boot"
  Then it is refused
  When I run "machine inspect 00000000000000000000000000000000"
  Then it is refused

Scenario: there is one way to serve a machine
  When I run "mailbox serve absent.tinymachine"
  Then it is refused
  And the output contains "unrecognized subcommand 'mailbox'"
