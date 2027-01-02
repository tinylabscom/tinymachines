# The `fips` feature builds only on Linux.
all_features := if os() == "linux" { "--all-features" } else { "--features otlp,native-witness" }

# Default list just commands
default:
    @just --list

# Boot a project folder in a VM, first building whatever is missing. Mac or Linux with KVM.
run project="examples/hello":
    @bash tools/seed/run.sh "${TM_COVERAGE_FIXTURES:-.fixtures}" {{quote(project)}}

# Prepare the pinned developer toolchain, dependencies and proof tools.
bootstrap:
    cargo fetch --locked
    bash proofs/check.sh --bootstrap

# Build the optimized CLI without optional exporters.
build: && _sign
    cargo build --locked --release

# Build the optimized CLI with the FIPS-validated crypto module. Linux only.
build-fips:
    cargo build --locked --release --features fips

# Build the optimized CLI with the opt-in OTLP path.
build-otlp: && _sign
    cargo build --locked --release --features otlp

# macOS refuses to start a VM from a binary without the hypervisor entitlement.
[private]
_sign:
    #!/bin/sh
    set -eu
    if [ "$(uname -sm)" = "Darwin arm64" ]; then
        codesign --force --sign - --entitlements crates/tm-vmm/examples/hvf.entitlements "${CARGO_TARGET_DIR:-target}/release/tinymachine"
    fi

# Check readiness using a development-entitled copy on Apple Silicon.
[positional-arguments]
doctor *args:
    #!/bin/sh
    set -eu
    if [ "${1-}" = -- ]; then shift; fi
    stage=$(mktemp -d /tmp/tinymachines-doctor.XXXXXX)
    trap 'rm -rf "$stage"' EXIT
    cargo build --quiet --locked --bin tinymachine --target-dir "$stage/build"
    bin="$stage/build/debug/tinymachine"
    if [ "$(uname -sm)" = "Darwin arm64" ]; then
        if ! signing=$(/usr/bin/codesign --force --sign - --entitlements crates/tm-vmm/examples/hvf.entitlements "$bin" 2>&1); then
            printf '%s\n' "$signing" >&2
            exit 1
        fi
    fi
    "$bin" doctor "$@"

# Remove only this checkout's Cargo build outputs.
clean: (_clean "apply")

# Preview exactly what Cargo would remove from this checkout.
clean-preview: (_clean "preview")

[private]
_clean mode:
    #!/bin/sh
    set -eu
    if [ -L target ]; then
        printf '%s\n' 'Refusing to clean a symlinked target directory.' >&2
        exit 1
    fi
    set -- --locked --offline --target-dir "$(pwd -P)/target" --config 'build.build-dir="target"'
    if [ '{{mode}}' = preview ]; then set -- "$@" --dry-run; fi
    cargo clean "$@"

# Run the local development checks (no extra targets or hardware required).
check: fmt lint test doc

# Format the rust chode
fmt:
    cargo fmt --all --check

# Run clippy across the workspace
lint:
    cargo clippy --workspace --locked --all-targets {{all_features}} -- -D warnings
    # Shipped code starts processes in one place (tools/launch-lint/clippy.toml).
    CLIPPY_CONF_DIR="{{justfile_directory()}}/tools/launch-lint" cargo clippy --workspace --locked --lib --bins {{all_features}} -- -A warnings -A clippy::all -D clippy::disallowed_methods

# Run workspace tests
test:
    cargo test --workspace --locked

# Qualify the built-in seal on a native Linux host without booting a VM.
builtin-seal-qualification:
    sh tools/firecracker/linux-fixtures.sh seal

# Everything to run on an Apple Silicon Mac before cutting a release. Slow.
release-check:
    #!/bin/sh
    set -eu
    if [ "$(uname -sm)" != "Darwin arm64" ]; then
        printf 'A release is checked on Apple Silicon, where guests can boot.\n' >&2
        exit 1
    fi
    just check
    # Builds or renews the fixtures that `bdd` needs.
    just coverage-check
    # Also runs the README's recipes.
    TM_BDD_SLOW=1 just bdd

# Run every command scenario. On Apple Silicon and x86_64 Linux this boots VMs and times launches.
bdd:
    #!/bin/sh
    set -eu
    if [ "$(uname -sm)" = "Darwin arm64" ]; then
        store="${TM_COVERAGE_FIXTURES:-$PWD/.fixtures}"
        # Fixtures built from older sources fail scenarios, so bring our own up to
        # date; unchanged stages are reused. A caller's fixtures are left alone.
        if [ -z "${TM_BDD_FIXTURES:-}" ]; then
            without=
            [ -d "$store/stage/base-bitbake" ] || without=--without-bitbake
            bash tools/seed/coverage-fixtures.sh $without "$store"
        fi
        export TM_BDD_FIXTURES="${TM_BDD_FIXTURES:-$store/fixtures}" TM_BDD_REQUIRE_VM=1 TM_BDD_TIMING=1
    elif [ "$(uname -sm)" = "Linux x86_64" ]; then
        store="${TM_COVERAGE_FIXTURES:-$PWD/.fixtures}"
        if [ -z "${TM_BDD_FIXTURES:-}" ]; then bash tools/seed/linux-fixtures.sh "$store"; fi
        export TM_BDD_FIXTURES="${TM_BDD_FIXTURES:-$store/fixtures}" TM_BDD_REQUIRE_VM=1 TM_BDD_TIMING=1
        export TM_FIRECRACKER="${TM_FIRECRACKER:-$TM_BDD_FIXTURES/firecracker}"
    else
        printf 'No fixtures for this host: scenarios that boot VMs are skipped.\n' >&2
    fi
    # Build first and flush, so the launch-time scenario does not measure the
    # disk writing back a kernel or test binary that was just built.
    cargo test --release --locked --test bdd --no-run
    sync
    cargo test --release --locked --test bdd -- --nocapture

# Pull public images and run them in VMs, on the base `just builder` made on a Mac or `just run` on Linux.
images:
    #!/bin/sh
    set -eu
    if [ "$(uname -s)" = Darwin ]; then
        home="${TINYMACHINES_HOME:-${XDG_CONFIG_HOME:-$HOME/.config}/tinymachines}" make='just builder'
    else
        home="${TM_COVERAGE_FIXTURES:-$PWD/.fixtures}/run" make='just run'
    fi
    if [ ! -r "$home/owner-build.toml" ]; then
        printf 'No build configuration in %s. Run `%s` first.\n' "$home" "$make" >&2
        exit 1
    fi
    # Only the configuration is used from there: each scenario has a home of its own.
    TM_BDD_IMAGES="$home/owner-build.toml" TM_BDD_ONLY='public ' \
        cargo test --release --locked --test bdd every_command -- --nocapture

# Boot guests in each Linux sandbox. Needs x86_64 Linux with KVM.
sandbox-vms *flags:
    #!/bin/sh
    set -eu
    store="${TM_COVERAGE_FIXTURES:-$PWD/.fixtures}"
    bash tools/seed/linux-fixtures.sh "$store"
    bash tools/firecracker/vm-sandboxes.sh "$store/fixtures" {{flags}}

# Generate rust docs
doc:
    cargo doc --workspace --locked --no-deps

# Count unique direct and transitive normal/build dependencies across all targets.
deps:
    #!/bin/sh
    set -eu
    count() {
        tree=$(cargo tree --locked --color never --target all -e normal,build --prefix none --format '{p}' "$@")
        printf '%s\n' "$tree" | awk 'NR > 1 { sub(/ \(\*\)$/, ""); seen[$0] = 1 } END { for (id in seen) n++; print n+0 }'
    }
    report() {
        label=$1; shift
        direct=$(count --depth 1 "$@")
        total=$(count "$@")
        printf '%-20s %8d %10d %8d\n' "$label" "$direct" "$((total - direct))" "$total"
    }
    printf '%-20s %8s %10s %8s\n' Profile Direct Indirect Total
    report 'Host default' -p tinymachine
    report 'Host + OTLP' -p tinymachine --features otlp
    report 'Portable contract' -p tm-contract
    awk '/^\[\[package\]\]$/ { n++ } END { printf "\nCargo.lock: %d packages (including workspace crates)\n", n }' Cargo.lock

# Check launch identity and caller-success proofs against the current Rust source.
proofs:
    bash proofs/check.sh

# Compile the portable contract for both optional Wasm targets.
contract-wasm:
    cargo check --locked -p tm-contract --target wasm32-unknown-unknown
    cargo check --locked -p tm-contract --target wasm32-wasip1

# Time host operations, not VMs; timings are not pass/fail gates.
bench:
    cargo bench --locked --bench operations

# Check that 95% of cold VM launches take under 300 ms, and of warm ones under 50 ms.
bench-launch:
    cargo bench --locked --bench launch

# Qualify resident Call, Cast and live output on native Apple Silicon HVF.
mailbox-perf:
    #!/bin/sh
    set -eu
    if [ "$(uname -sm)" != "Darwin arm64" ]; then
        printf 'Mailbox performance qualification requires Apple Silicon HVF.\n' >&2
        exit 1
    fi
    : "${TM_SLICE5_MAILBOX_PROBE_DIR:=$PWD/target/slice5-mailbox-probe}"
    export TM_SLICE5_MAILBOX_PROBE_DIR
    for input in Image initramfs.cpio fixture-app boot.provenance; do
        if [ ! -r "$TM_SLICE5_MAILBOX_PROBE_DIR/$input" ]; then
            printf 'Native mailbox fixture missing: %s/%s\n' "$TM_SLICE5_MAILBOX_PROBE_DIR" "$input" >&2
            exit 1
        fi
    done
    # Choosing one test does not build the examples; the test runs this one.
    cargo build --locked --release --example mailbox_driver
    TM_MAILBOX_PERF_GATE=1 exec cargo test --locked --test mailbox_cli --release -- --nocapture

# Build the native fixtures coverage needs, inside our own VM, on Apple Silicon.
coverage-fixtures:
    bash tools/seed/coverage-fixtures.sh "${TM_COVERAGE_FIXTURES:-.fixtures}"

# Delete the BitBake builder fixture to free about 2 GB; coverage-check builds it again.
clean-bitbake-fixtures:
    #!/bin/sh
    set -eu
    store="${TM_COVERAGE_FIXTURES:-.fixtures}"
    if [ ! -d "$store" ]; then
        printf 'No coverage fixtures in %s.\n' "$store"
        exit 0
    fi
    # The fixture build holds the same lock.
    if ! mkdir "$store/lock" 2>/dev/null; then
        printf 'A fixture build is using %s. If none is, remove %s/lock.\n' "$store" "$store" >&2
        exit 1
    fi
    trap 'rmdir "$store/lock"' EXIT
    rm -rf "$store/fixtures/bitbake"
    for stage in base cache plan; do
        rm -rf "$store/stage/$stage-bitbake" "$store/stage/$stage-bitbake.previous"
    done
    printf 'Removed the BitBake builder from %s.\n' "$store"

# Build the Nix builder here and select it for `build` and `run`, on Apple Silicon.
builder: && _sign
    #!/bin/sh
    set -eu
    home="${TINYMACHINES_HOME:-${XDG_CONFIG_HOME:-$HOME/.config}/tinymachines}"
    bash tools/seed/coverage-fixtures.sh --builder "$home" "${TM_COVERAGE_FIXTURES:-.fixtures}"

# Generate an HTML coverage report; skips the BitBake builder unless it is already built.
coverage: (_coverage "html")

# Require 98% line and 94% region coverage with native Mac guests, or 90% of both elsewhere.
coverage-check: (_coverage "check")

[private]
_coverage mode:
    #!/bin/sh
    set -eu
    partial=
    if [ "$(uname -sm)" = "Darwin arm64" ]; then
        # Outside target/, so cleaning a build does not discard them. Tests run in
        # each crate's directory, so the path must be absolute.
        fixtures="${TM_COVERAGE_FIXTURES:-$PWD/.fixtures}"
        case "$fixtures" in /*) ;; *) fixtures="$PWD/$fixtures" ;; esac
        store=$fixtures
        fixtures="$fixtures/fixtures"
        : "${TM_HVF_LINUX_PROBE_DIR:=$fixtures/linux-probe}"
        : "${TM_SLICE4_SIGNED_FIXTURE_DIR:=$fixtures/boot}"
        : "${TM_NIX_BUILD_FIXTURE_DIR:=$fixtures/build}"
        : "${TM_NIX_BASE_TEMPLATE_FIXTURE_DIR:=$fixtures/template}"
        # One test needs the BitBake builder, and it is the largest fixture. The
        # report can do without it; the gate, or a caller who names one, cannot.
        optional=
        if [ '{{mode}}' = html ] && [ -z "${TM_BITBAKE_BUILD_FIXTURE_DIR:-}" ]; then optional=1; fi
        : "${TM_BITBAKE_BUILD_FIXTURE_DIR:=$fixtures/bitbake}"
        : "${TM_CLAUDE_HVF_FIXTURE_DIR:=$fixtures/claude}"
        : "${TM_CLAUDE_ARM64_CUSTODY_FIXTURE:=$fixtures/claude/root/claude}"
        : "${TM_PYTHON_FIXTURE_DIR:=$fixtures/python}"
        # The VM command scenarios are slow and belong to `just release-check`.
        unset TM_BDD_FIXTURES TM_BDD_REQUIRE_VM TM_BDD_TIMING
        # Prefer a prepared per-user fixture outside the checkout. Do not
        # follow a shared or symlinked /tmp directory for implicit selection.
        fixture_home="/tmp/tinymachines-fixtures-$(id -u)"
        if [ -z "${TM_SLICE5_MAILBOX_PROBE_DIR:-}" ] && [ ! -L "$fixture_home" ] && \
           [ -O "$fixture_home" ] && [ "$(stat -f '%Lp' "$fixture_home")" = 700 ] && \
           [ -d "$fixture_home/slice5-mailbox-probe" ] && [ ! -L "$fixture_home/slice5-mailbox-probe" ]; then
            TM_SLICE5_MAILBOX_PROBE_DIR="$fixture_home/slice5-mailbox-probe"
        fi
        : "${TM_SLICE5_MAILBOX_PROBE_DIR:=$fixtures/mailbox}"
        : "${TM_SLICE9_MAILBOX_PROBE_DIR:=$TM_SLICE5_MAILBOX_PROBE_DIR}"
        export TM_HVF_LINUX_PROBE_DIR TM_SLICE4_SIGNED_FIXTURE_DIR TM_SLICE5_MAILBOX_PROBE_DIR TM_SLICE9_MAILBOX_PROBE_DIR
        export TM_NIX_BUILD_FIXTURE_DIR TM_NIX_BASE_TEMPLATE_FIXTURE_DIR TM_BITBAKE_BUILD_FIXTURE_DIR
        # The gate fails, rather than passes, a native test that cannot run.
        if [ '{{mode}}' = check ]; then export TM_REQUIRE_NATIVE=1; fi
        export TM_CLAUDE_HVF_FIXTURE_DIR TM_CLAUDE_ARM64_CUSTODY_FIXTURE TM_PYTHON_FIXTURE_DIR
        # Print the first problem, leave its path in $bad, and fail.
        verify_fixtures() {
            now=$(date +%s)
            partial=
            if [ -n "$optional" ]; then
                until=$(sed -n 's/^valid_until = //p' "$TM_BITBAKE_BUILD_FIXTURE_DIR/boot-trust.toml" 2>/dev/null) || until=0
                if [ ! -r "$TM_BITBAKE_BUILD_FIXTURE_DIR/owner-build.toml" ] || [ "${until:-0}" -le "$now" ]; then partial=1; fi
            fi
            # A native test returns early, and passes, when its fixture is not set.
            for input in \
                "$TM_HVF_LINUX_PROBE_DIR/Image" \
                "$TM_SLICE4_SIGNED_FIXTURE_DIR/fixture.tinymachine" \
                "$TM_SLICE5_MAILBOX_PROBE_DIR/Image" \
                "$TM_SLICE5_MAILBOX_PROBE_DIR/initramfs.cpio" \
                "$TM_SLICE5_MAILBOX_PROBE_DIR/fixture-app" \
                "$TM_SLICE5_MAILBOX_PROBE_DIR/boot.provenance" \
                "$TM_SLICE9_MAILBOX_PROBE_DIR/fixture-app" \
                "$TM_NIX_BUILD_FIXTURE_DIR/owner-build.toml" \
                "$TM_NIX_BASE_TEMPLATE_FIXTURE_DIR/owner-build.toml" \
                "$TM_BITBAKE_BUILD_FIXTURE_DIR/owner-build.toml" \
                "$TM_CLAUDE_HVF_FIXTURE_DIR/mailbox-init" \
                "$TM_CLAUDE_ARM64_CUSTODY_FIXTURE" \
                "$TM_PYTHON_FIXTURE_DIR/software.ext4"; do
                if [ -n "$partial" ] && [ "$input" = "$TM_BITBAKE_BUILD_FIXTURE_DIR/owner-build.toml" ]; then continue; fi
                if [ ! -r "$input" ]; then
                    bad=$input
                    printf 'Native coverage fixture missing: %s\nSee tools/seed/README.md. A skipped native lane does not produce a valid coverage report.\n' "$input" >&2
                    return 1
                fi
            done
            for trust in "$TM_SLICE4_SIGNED_FIXTURE_DIR" "$TM_NIX_BUILD_FIXTURE_DIR" \
                "$TM_NIX_BASE_TEMPLATE_FIXTURE_DIR" "$TM_BITBAKE_BUILD_FIXTURE_DIR"; do
                if [ -n "$partial" ] && [ "$trust" = "$TM_BITBAKE_BUILD_FIXTURE_DIR" ]; then continue; fi
                until=$(sed -n 's/^valid_until = //p' "$trust/boot-trust.toml")
                if [ "${until:-0}" -le "$now" ]; then
                    bad=$trust
                    printf 'Development trust in %s has expired.\n' "$trust" >&2
                    return 1
                fi
            done
            # A fixture built from older sources fails its test's digest pin.
            for built in "$fixtures/claude" "$fixtures/python"; do
                if ! shasum -a 256 -c "$built/sources" >/dev/null 2>&1; then
                    bad=$built
                    printf 'Native coverage fixture is stale: %s\n' "$built" >&2
                    return 1
                fi
            done
            for source in guest-init.c mailbox-app.h mailbox-fixture-app.c; do
                path="tools/boot-bundle/$source"
                digest=$(shasum -a 256 "$path")
                digest=${digest%% *}
                if ! grep -qxF "$digest  $source" "$TM_SLICE5_MAILBOX_PROBE_DIR/boot.provenance" && \
                   ! grep -qxF "$digest  $path" "$TM_SLICE5_MAILBOX_PROBE_DIR/boot.provenance"; then
                    bad=$TM_SLICE5_MAILBOX_PROBE_DIR
                    printf 'Native mailbox coverage fixture is stale or unverified for %s: %s\nRebuild the Slice 5 fixture from this checkout and set TM_SLICE5_MAILBOX_PROBE_DIR to its directory. See tools/boot-bundle/README.md.\n' "$source" "$TM_SLICE5_MAILBOX_PROBE_DIR" >&2
                    return 1
                fi
            done
            for artifact in Image initramfs.cpio fixture-app; do
                digest=$(shasum -a 256 "$TM_SLICE5_MAILBOX_PROBE_DIR/$artifact")
                digest=${digest%% *}
                if ! grep -qxF "$digest  $artifact" "$TM_SLICE5_MAILBOX_PROBE_DIR/boot.provenance"; then
                    bad=$TM_SLICE5_MAILBOX_PROBE_DIR
                    printf 'Native mailbox coverage fixture digest mismatch for %s: %s\n' "$artifact" "$TM_SLICE5_MAILBOX_PROBE_DIR" >&2
                    return 1
                fi
            done
        }
        if ! verify_fixtures; then
            # Build our own fixtures, but never replace ones the caller supplied.
            case "$bad" in "$fixtures"/*) ;; *) exit 1 ;; esac
            printf 'Preparing coverage fixtures in %s. The first build of the kernels takes about 20 minutes; the results use up to about 7 GB.\n' "$store" >&2
            # Once someone has built the BitBake builder, keep renewing it.
            if [ -d "$store/stage/base-bitbake" ]; then partial=; fi
            bash tools/seed/coverage-fixtures.sh ${partial:+--without-bitbake} "$store"
            verify_fixtures || exit 1
        fi
        # Its test returns early when the variable is not set.
        if [ -n "$partial" ]; then unset TM_BITBAKE_BUILD_FIXTURE_DIR; fi
    fi
    case '{{mode}}' in
        html) set -- --html ;;
        check)
            # Only a Mac runs guests here, so other hosts cannot reach the full gate.
            if [ "$(uname -sm)" = "Darwin arm64" ]; then lines=98 regions=94; else lines=90 regions=90; fi
            set -- --fail-under-lines "$lines" --fail-under-regions "$regions" --show-missing-lines
            ;;
        *) exit 2 ;;
    esac
    # `cargo llvm-cov` alone skips examples, and the native tests launch guests
    # in one. So instrument a plain `cargo test`, then report.
    export CARGO_TARGET_DIR="$PWD/target/llvm-cov-target"
    eval "$(cargo llvm-cov show-env --sh)"
    if [ "$(uname -s)" = Darwin ]; then
        # Guest workers give up file access before they exit, so map their counters
        # to disk at startup (`%c`) instead of writing them at the end.
        export LLVM_PROFILE_FILE="${LLVM_PROFILE_FILE%.profraw}%c.profraw"
        # Mapped counters must start on a page; Apple Silicon pages are 16 KiB.
        for section in cnts bits data; do
            RUSTFLAGS="${RUSTFLAGS:-} -C link-arg=-Wl,-sectalign,__DATA,__llvm_prf_$section,0x4000"
        done
        export RUSTFLAGS
    elif [ "$(uname -s)" = Linux ]; then
        # Forked sandbox processes end in `_exit` or exec, which skips writing
        # counters at exit. Mapped ones are shared across the fork and survive.
        export LLVM_PROFILE_FILE="${LLVM_PROFILE_FILE%.profraw}%c.profraw"
        export RUSTFLAGS="${RUSTFLAGS:-} -C llvm-args=-runtime-counter-relocation"
    fi
    cargo llvm-cov clean --workspace
    cargo test --workspace --locked {{all_features}}
    if [ "$(uname -s)" = Linux ]; then
        case "${TM_LINUX_COVERAGE:-landlock}" in
            landlock|builtin) sh tools/firecracker/linux-fixtures.sh "${TM_LINUX_COVERAGE:-landlock}" ;;
            *) echo 'TM_LINUX_COVERAGE must be landlock or builtin' >&2; exit 2 ;;
        esac
    fi
    # `report` covers only the root package unless every crate is named.
    for crate in crates/*; do set -- "$@" --package "${crate#crates/}"; done
    cargo llvm-cov report --package tinymachine "$@"
    if [ -n "$partial" ]; then
        printf 'Partial report: the BitBake builder test did not run. Run `just coverage-fixtures` once to include it.\n' >&2
    fi

# Exercise the opt-in OTLP wire path without a deployed collector.
test-otlp:
    cargo test --locked --features otlp --test otlp -- --nocapture

# Measure end-to-end OTLP overhead in release mode using a loopback receiver.
bench-otlp:
    cargo test --release --locked --features otlp --test otlp -- --ignored --nocapture --test-threads=1
