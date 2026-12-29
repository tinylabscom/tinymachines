# tm-runtime

Single local authority for workload configuration, boot bundle trust,
admission, resource reservations and execution lifecycle. It hands retained
objects to `tm-vmm` only after admission is durable, and records its
observations through `tm-audit`. It never starts an alternate backend.

Consumers use the product API in `tm-client` rather than calling native VM
primitives or parsing CLI output. The current development launch target is
macOS arm64 HVF; other architectures are not claimed by this crate boundary.

Run `cargo test --locked -p tm-runtime`. On Apple Silicon, the native custody
and audit-write-failure tests are opt-in with prepared arm64 fixtures.
`just coverage-check` requires and provides that fixture directory:

```sh
TM_SLICE4_SIGNED_FIXTURE_DIR="$PWD/.fixtures/fixtures/boot" \
  cargo test --locked -p tm-runtime --lib
```

The fault test prevents the readiness record from committing on a live VM.
It requires confirmed host destruction, no readiness acknowledgment, and no receipt.
