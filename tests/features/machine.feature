@vm
Feature: Building and running a machine

Scenario: build, run and check the evidence
  Given a built machine
  And a file "input" containing "hi"
  When I run "--json machine run owner/app.tinymachine --config owner/run.toml --input input"
  Then it succeeds
  And the output contains "hello"
  When I save "attempt_id" as "attempt"
  And I run "machine inspect ${attempt}"
  Then it succeeds
  And the output contains "ConfirmedStop"

Scenario: an installed profile runs a machine without --config
  Given a built machine
  And a file "input" containing "hi"
  When I run "machine run owner/app.tinymachine --input input"
  Then it succeeds
  And the output contains "hello"
  And the output contains "execution receipt"

@builder
Scenario: the development loop runs a project
  Given a developer machine
  And a file "input" containing "hi"
  # Without its enrollment, the folder run enrolls this machine's signer itself.
  Given I remove "home/state/keys/app.trust"
  When I run "--json machine run hello --config owner/owner-build.toml --input input"
  Then it succeeds
  And the output contains "hello"
  And the field "signer_enrolled" is "true"
  When I run "machine run hello --config owner/owner-build.toml --input input"
  Then it succeeds
  And the output contains "hello"

@builder
Scenario: the builder compiles the mailbox init
  Given a developer machine
  And the init sources in "sources"
  When I run "base build-init --sources sources --config owner/owner-build.toml init"
  Then it succeeds
  And the output contains "initramfs: sha384:"

@builder
Scenario: build writes a signed machine and refuses to overwrite it
  Given a developer machine
  When I run "build hello --config owner/owner-build.toml -o owner/app.tinymachine"
  Then it succeeds
  When I run "build hello --config owner/owner-build.toml -o owner/app.tinymachine"
  Then it is refused

@builder
Scenario: a base is built from the bundled template
  Given a developer machine
  When I run "base build-template --config owner/owner-build.toml template.boot"
  Then it succeeds
  Given a file "local.toml" containing "files = { message = 'local' }"
  When I run "base build-template --template local.toml --config owner/owner-build.toml local.boot"
  Then it succeeds

@builder
Scenario: build uses the base, pack and memory it is told to
  Given a developer machine
  And a "aarch64" typed pack in that config
  When I run "--json build hello --config owner/owner-build.toml --base default --pack typed --memory-mib 256 --output owner/app.tinymachine"
  Then it succeeds
  And the field "memory_mib" is "256"
  When I run "build hello --config owner/owner-build.toml --base absent --output owner/other.tinymachine"
  Then it is refused
  And the output contains "selected workload base is unavailable"
