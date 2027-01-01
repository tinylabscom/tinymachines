# Runs README.md's own commands. "means" gives its placeholders something real.
Feature: The README's commands work as written

Scenario: local packages and state
  Then the README's "tinymachine package list" works
  And the README's "tinymachine package list --dir . --json" works
  And the README's "tinymachine init" works
  And the README's "tinymachine init --json" works

# Sealing reads these files and boots nothing.
Scenario: keys, a base, an application and its trust are made by hand
  Given a file "Image" containing "kernel"
  And a guest archive "initramfs.cpio" containing "init"
  And a file "boot.provenance" containing "built by a scenario"
  And a file "fixture-app" containing "application"
  Then the README block with "tinymachine key generate" works
  And the README block with "-trust.toml" works

Scenario: a publisher's pack is installed
  When I run "trust enroll"
  Given a file "kernel" containing "kernel"
  And a file "provenance" containing "built by a scenario"
  And a guest archive "base.cpio" containing "init"
  And an owner config for a "x86_64" base
  And a "x86_64" typed pack in that config
  Given a guest archive "extra.cpio" containing "opt/tinymachine/extra"
  When I run "package seal-pack --name tools --publisher tools-publisher --pack-version 1 --arch x86_64 --rootfs extra.cpio --key owner/pack-signer/state/keys/app.pkcs8 tools.tinypack"
  Then it succeeds
  When I save the SHA-384 of "owner/pack-signer/state/keys/app.public" as "publisher"
  Given in the README "tools.public" means "owner/pack-signer/state/keys/app.public"
  And in the README "<SHA-384 of the key>" means "${publisher} --config owner/owner-build.toml"
  Then the README's "tinymachine package install" works

@vm @macos
Scenario: the hand-made fixture boots
  Given the boot builder's outputs
  Then the README block with "tinymachine key generate" works
  And the README block with "-trust.toml" works
  And the README's "tinymachine init" works
  When I save the SHA-384 of "hello.tinymachine" as "app_digest"
  Given in the README "<96 lowercase hex characters, provisioned by the owner>" means "${app_digest}"
  And in the README "/Users/you/.config/tinymachines" means "${dir}/home"
  And the README configuration with "expected_application =" is saved as "run.toml"
  Then the README's "tinymachine machine run hello.tinymachine --config run.toml" works

@vm @builder
Scenario: a project is built and run with explicit pins
  Given a developer machine
  When I run "init ./project"
  Given in the README "./owner-build.toml" means "owner/owner-build.toml"
  And in the README "./app.tinymachine --config ./run.toml" means "./app.tinymachine --config owner/run.toml"
  And in the README "--output ./app.tinymachine" means "--output ./app.tinymachine --json"
  Then the README's "tinymachine build ./project" works
  Given the run configurations are written for what was built
  Then the README's "tinymachine init --json" works
  And the README's "tinymachine machine run ./app.tinymachine" works

@linux @vm
Scenario: a script runs with a pack file
  Given a file "script" containing "#!/software/typed/show"
  And a machine that runs the script "script"
  And the pack is not yet named in that config
  Given in the README "--pack ./python.tinypack" means "--config owner/owner-build.toml --pack owner/typed.tinypack --key owner/pack-signer/state/keys/app.public"
  And in the README "main.py" means "script"
  Then the README's "--pack ./python.tinypack -- main.py" works
  And the README's "--env GREETING=hi -- main.py one two" works

@vm
Scenario: a built file runs on piped input and on a named file
  Given a built machine
  And a file "artifact" containing "hi"
  And in the README "./checker.tinymachine" means "owner/app.tinymachine"
  Then the README's "| tinymachine machine run ./checker.tinymachine" works
  And the output contains "hello"
  And the README's "tinymachine machine run ./checker.tinymachine --input artifact" works
  And the output contains "hello"

@vm
Scenario: a run is inspected and its receipt verified
  Given a built machine
  When I run "--json machine run owner/app.tinymachine"
  And I save "attempt_id" as "attempt"
  Given in the README "path/to/execution.receipt" means "home/state/evidence/${attempt}/audit/execution.receipt"
  And in the README "$HOME/.config/tinymachines" means "home"
  And in the README "./target/release/tinymachine" means "tinymachine"
  And in the README "ATTEMPT_ID" means "${attempt}"
  Then the README's "tinymachine audit verify" works
  And the output contains "${attempt}"
  And the README's "machine inspect ATTEMPT_ID" works
  And the output contains "ConfirmedStop"

@vm
Scenario: a warm machine serves the runs after it
  Given a built machine
  And in the README "app.tinymachine" means "owner/app.tinymachine"
  When the README's "tinymachine machine warm app.tinymachine" is started
  Then it prints "a VM is waiting" "1" times
  And the README's "tinymachine machine run app.tinymachine" works
  And the output contains "source: warm"
  And it prints "a VM is waiting" "2" times
  And the README's "tinymachine machine run app.tinymachine --require-warm" works
  And the output contains "source: warm"

@vm
Scenario: a machine is managed by name
  Given a built machine from the "service" project
  And I copy "owner/app.tinymachine" to "app.tinymachine"
  And a file "input" containing "hi"
  And in the README "FILE" means "input"
  Then the README's "tinymachine machine run --detach app.tinymachine --name builder" works
  And the README's "tinymachine machine ps" works
  And the output contains "builder"
  And the README's "cat FILE | tinymachine machine call builder" works
  And the output contains "hello"
  And the README's "tinymachine machine send builder --input FILE" works
  And the README's "tinymachine machine logs builder" works
  And the README's "tinymachine machine stop builder" works
  And the README's "tinymachine machine wait builder" works
  And the README's "tinymachine machine inspect builder" works

# From here on, the recipes themselves. They take hours.

@slow @vm @builder
Scenario: the quick start, public images, packs, and the checker
  Then the README's "just builder" works
  And the README's "just run" works
  And the output contains "hello"
  Given in the README "/path/to/project" means "${root}/examples/hello"
  Then the README's "just run /path/to/project" works
  And the README's "| just run examples/checker" works
  And the output contains "accepted"
  # The builder's configuration is what public images and published packs boot on.
  Then the README's "machine run alpine:3.21" works
  And the README's "machine run python:3.12-slim" works
  And the output contains "42"
  And the README's "just images" works
  Given a file "main.py" containing "#!/usr/bin/env python3"
  And I add "print(6 * 7)" to "main.py"
  Then the README's "--pack python -- main.py" works
  And the output contains "42"
  # The file just downloaded, as a pack given by path.
  Given in the README "./python.tinypack" means "home/packs/python-*.tinypack"
  Then the README's "python.tinypack -- main.py" works
  And the README's "python.tinypack -- python -c" works
  And the README's "tinymachine package seal --pack python" works
  Given in the README "./target/release/tinymachine" means "tinymachine"
  And in the README "examples/c" means "${root}/examples/c"
  And in the README "checker.tinymachine" means "${dir}/checker.tinymachine"
  Then the README block with "build examples/checker" works

@slow
Scenario: configuration checks with each level of tracing
  Then the README's "cargo run --locked -- config check tests/fixtures/composed" works
  And the README's "RUST_LOG=info cargo run" works
  And the README's "RUST_LOG=debug cargo run" works
  Given in the README "https://collector.example.com" means "http://127.0.0.1:9"
  Then the README's "--features otlp -- config check" works

@slow
Scenario: listing, building and diagnosing recipes
  Then the README's "just" works
  And the README's "just --list" works
  And the README's "just build" works
  And the README's "just build-otlp" works
  And the README's "just doctor" works
  And the README's "just doctor -- --json" works
  And the README's "just deps" works

@slow @linux
Scenario: the FIPS build
  Then the README's "just build-fips" works

# A scratch crate, so that cleaning cannot delete this run's own binary.
@slow
Scenario: cleanup recipes remove only what they name
  Given a private directory "scratch/target"
  # Without this mark Cargo will not delete a directory it was pointed at.
  And a file "scratch/target/CACHEDIR.TAG" containing "Signature: 8a477f597d28d172789f06886806bc55"
  And a private directory "store/fixtures/bitbake"
  And a file "scratch/lib.rs" containing ""
  And a file "scratch/Cargo.toml" containing "package = { name = 'scratch', version = '0.0.0' }"
  And I add "lib = { path = 'lib.rs' }" to "scratch/Cargo.toml"
  And I add "workspace = {}" to "scratch/Cargo.toml"
  And a file "scratch/Cargo.lock" containing "version = 4"
  And I add "[[package]]" to "scratch/Cargo.lock"
  And I add "name = 'scratch'" to "scratch/Cargo.lock"
  And I add "version = '0.0.0'" to "scratch/Cargo.lock"
  And I copy "${root}/justfile" to "scratch/justfile"
  And in the README "just " means "TM_COVERAGE_FIXTURES=${dir}/store just --justfile ${dir}/scratch/justfile "
  Then the README's "just clean-preview" works
  And the README's "just clean-bitbake-fixtures" works
  And the output contains "Removed the BitBake builder"
  And the README's "just clean" works

@slow
Scenario: the development checks
  Then the README block with "just bootstrap" works
  And the README's "just check" works
  And the README's "just fmt" works
  And the README's "just lint" works
  And the README's "just test" works
  And the README's "just test-otlp" works
  And the README's "just doc" works
  And the README's "just proofs" works
  And the README block with "just contract-wasm" works

@slow
Scenario: benchmarks
  Then the README's "just bench" works
  And the README's "just bench-otlp" works
  And the README's "just bench-launch" works

@slow @macos
Scenario: coverage fixtures
  Then the README's "just coverage-fixtures" works

@slow @macos
Scenario: the coverage report
  Then the README's "just coverage" works

@slow @macos
Scenario: the coverage gate
  Then the README's "just coverage-check" works

@slow @vm @macos
Scenario: the mailbox latency qualification
  Given in the README "$PWD/target/slice5-mailbox-probe" means "${fixtures}/mailbox"
  Then the README's "just mailbox-perf" works
  And the README block with "--example mailbox_driver" works

@slow @vm
Scenario: the cold launch trace
  Then the README block with "TM_BDD_LAUNCH_TRACE" works
  And the output contains "operation timing"
