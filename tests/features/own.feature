@vm
Feature: Running what this machine built, with as little configuration as needed

Scenario: a built file runs with no configuration at all
  Given a machine built here
  When I run "machine run app.tinymachine"
  Then it succeeds
  And the output contains "hello"
  When I run "package inspect app.tinymachine"
  Then it succeeds
  And the output contains "publisher: fixture"

Scenario: the background and warm forms need none either
  Given a machine built here
  When I run "--json machine run app.tinymachine --detach"
  Then it succeeds
  When I save "run_id" as "id"
  And I run "machine stop ${id}"
  Then it succeeds
  When I start "--json machine warm app.tinymachine"
  And it reports "warm" "1" times
  And I run "--json machine run app.tinymachine --require-warm"
  Then it succeeds
  And the field "source" is "warm"

Scenario: a flag wins over the file, the file over the environment, and that over the default
  Given a machine built here
  And a file "small.toml" containing "max_memory_mib = 64"
  And a file "enough.toml" containing "max_memory_mib = 128"
  When I run "--json machine run app.tinymachine" with "TINYMACHINES_MAX_MEMORY_MIB" set to "64"
  Then it is refused
  And the field "reason" is "resource_ceiling"
  When I run "--json machine run app.tinymachine --config enough.toml" with "TINYMACHINES_MAX_MEMORY_MIB" set to "64"
  Then it succeeds
  When I run "--json machine run app.tinymachine --config small.toml"
  Then it is refused
  And the field "reason" is "resource_ceiling"
  When I run "--json machine run app.tinymachine --config small.toml --max-memory-mib 128"
  Then it succeeds
  When I run "--json machine run app.tinymachine --detach --config enough.toml --max-memory-mib 64"
  Then it is refused
  And the field "reason" is "resource_ceiling"
  When I run "--json machine warm app.tinymachine --max-memory-mib 64"
  Then it is refused
  And the field "reason" is "resource_ceiling"

Scenario: one build can be pinned, by a flag or by an installed profile that names nothing else
  Given a machine built here
  And a file "small" containing "another build"
  And I save the SHA-384 of "small" as "other"
  When I run "--json machine run app.tinymachine --expected-application ${other}"
  Then it is refused
  And the field "reason" is "application_digest_mismatch"
  Given a file "home/installed.toml" containing "expected_application = '${other}'"
  When I run "--json machine run app.tinymachine"
  Then it is refused
  And the field "reason" is "application_digest_mismatch"
  When I run "--json machine run app.tinymachine --expected-application ${app}"
  Then it succeeds

Scenario: a file changed after it was signed is refused, and the refusal is recorded
  Given a machine built here
  And I change the last byte of "app.tinymachine"
  When I run "--json machine run app.tinymachine"
  Then it is refused
  And the field "reason" is "boot_bundle_unverified"
  When I save "attempt_id" as "attempt"
  And I run "machine inspect ${attempt}"
  Then it succeeds
  And the output contains "guest work may have run: no"

Scenario: another signer's file is refused
  Given a machine built here
  And I copy "home/boot-trust.toml" to "home/state/keys/app.trust"
  And I replace "boot-fixture" with "fixture" in "home/state/keys/app.trust"
  And I replace "generation = 1" with "generation = 2" in "home/state/keys/app.trust"
  When I run "--json machine run app.tinymachine"
  Then it is refused
  And the field "reason" is "application_unverified"
  When I run "package inspect app.tinymachine"
  Then it is refused

Scenario: a base that is no longer trusted is refused
  Given a machine built here
  And I replace "valid_until = " with "valid_until = 1 #" in "home/boot-trust.toml"
  When I run "--json machine run app.tinymachine"
  Then it is refused
  And the field "reason" is "boot_bundle_unverified"

Scenario: a machine that trusts no signer or no base is not made to by running a file
  Given a machine built here
  And I copy "home/state/keys/app.trust" to "maker.toml"
  And I remove "home/state/keys/app.trust"
  When I run "machine run app.tinymachine"
  Then it is refused
  And the output contains "signed no application"
  When I run "machine run app.tinymachine"
  Then it is refused
  When I run "machine run app.tinymachine --app-trust maker.toml,fixture,1"
  Then it succeeds
  Given I remove "home/owner-build.toml"
  When I run "machine run app.tinymachine --app-trust maker.toml,fixture,1"
  Then it is refused
  And the output contains "trusts no base"

Scenario: a file with packs takes their publishers from the build configuration
  Given a machine with a typed contract built here
  When I run "--json package inspect app.tinymachine"
  Then it succeeds
  And the field "packs_verified" is "true"
  When I run "--json machine run app.tinymachine --detach"
  Then it succeeds
  When I save "run_id" as "id"
  And I run "machine stop ${id}"
  Then it succeeds
  When I run "--json machine run app.tinymachine --detach --pack-trust home/pack-trust.toml,pack-fixture,1"
  Then it succeeds
  When I save "run_id" as "id"
  And I run "machine stop ${id}"
  Then it succeeds
  When I start "--json machine warm app.tinymachine --pack-trust home/pack-trust.toml,pack-fixture,1"
  And it reports "warm" "1" times
  And I kill it
  And I run "--json machine run app.tinymachine --detach --pack-trust home/boot-trust.toml,boot-fixture,1"
  Then it is refused
  And the field "reason" is "application_unverified"

Scenario: the launch settings are not for a folder, and one named in part is refused
  Given a machine built here
  And a file "partial.toml" containing "app_trust = 'maker.toml'"
  When I run "machine run hello --max-vcpus 1"
  Then it is refused
  And the output contains "owner-build.toml"
  When I run "machine run app.tinymachine --config partial.toml"
  Then it is refused
  And the output contains "app_publisher"

Scenario: every setting can be a flag, with no file to fall back on
  Given a machine built here
  And a file "token" containing "sk-scenario"
  And I remove "home/owner-build.toml"
  When I run "machine run app.tinymachine --expected-application ${app} --expected-boot-bundle ${base} --app-trust home/state/keys/app.trust,fixture,1 --boot-trust home/boot-trust.toml,boot-fixture,1 --max-vcpus 1 --max-memory-mib 128 --evidence home/state/evidence,home/state/keys/evidence.pkcs8 --model-credential token ${vmm}"
  Then it succeeds

Scenario: warm takes the same flags, and serves the run that names the same
  Given a machine built here
  And a file "token" containing "sk-scenario"
  When I start "--json machine warm app.tinymachine --expected-application ${app} --expected-boot-bundle ${base} --app-trust home/state/keys/app.trust,fixture,1 --boot-trust home/boot-trust.toml,boot-fixture,1 --max-vcpus 1 --max-memory-mib 128 --evidence home/state/evidence,home/state/keys/evidence.pkcs8 --model-credential token"
  And it reports "warm" "1" times
  And I run "--json machine run app.tinymachine --require-warm --expected-application ${app} --expected-boot-bundle ${base} --app-trust home/state/keys/app.trust,fixture,1 --boot-trust home/boot-trust.toml,boot-fixture,1 --max-vcpus 1 --max-memory-mib 128 --evidence home/state/evidence,home/state/keys/evidence.pkcs8 --model-credential token"
  Then it succeeds
  And the field "source" is "warm"

Scenario: an application sealed apart from its base is given one
  Given a machine built here
  When I run "package seal-fixture --arch ${arch} --app owner/app --base-digest ${base} apart.tinymachine"
  Then it succeeds
  When I run "--json machine run apart.tinymachine"
  Then it is refused
  When I run "machine run apart.tinymachine --boot-bundle home/mailbox.boot"
  Then it succeeds
  When I start "--json machine warm apart.tinymachine --boot-bundle home/mailbox.boot"
  And it reports "warm" "1" times

@linux
Scenario: a flag names the Firecracker to run
  Given a machine built here
  When I run "--json machine run app.tinymachine --firecracker /nonexistent,${base}"
  Then it is refused
  And the field "reason" is "backend_preflight"
  When I run "machine run app.tinymachine --firecracker ${firecracker}"
  Then it succeeds
  When I start "--json machine warm app.tinymachine --firecracker ${firecracker}"
  And it reports "warm" "1" times
