# External dependencies

Each direct external dependency and why this repository does not write it.
`tests/dependencies.rs` compares this table with every `Cargo.toml`.

| Crate | Why it is here |
|---|---|
| aws-lc-rs | Signatures, hashing and randomness from AWS-LC (the FIPS-validated module with the `fips` feature). Never hand-write cryptography. |
| clap | Argument parsing, help and usage errors for the CLI. |
| flate2 | Reads the gzip framing of image layers, checksums included, over miniz_oxide: Rust only, no C. The caller bounds its output. |
| libc | System call declarations for HVF, Unix sockets, process control and the macOS write barrier. |
| mkext4 | Test only: writes the software disk a scenario boots, in-process, so no host `mke2fs` is run. Safe Rust, pinned. |
| miniz_oxide | Bounded zlib for signed archives and frames; a safe-Rust decoder of untrusted input. |
| rustls | TLS 1.3, on AWS-LC, to the one approved model API origin (hybrid X25519MLKEM768 offered first), to the public registries images are downloaded from and, in an `otlp` build, to the collector. Never hand-write TLS. |
| serde | Typed decoding of configuration, manifests and receipts. |
| serde_json | Machine-readable output and local control messages. |
| sha2 | SHA-384 for the required UOR content address in `tm-contract`, which must also build for Wasm. |
| tar | Parses the tar headers, long names and PAX records of an image's layers. Only its reader is used; it never writes to the host. |
| toml | Parses operator and project configuration. |
| tracing | Span and event interface for diagnostics. |
| tracing-subscriber | Formats and filters local traces. |
| vm-fdt | Builds the flattened device tree the Linux guest boots from. |
| webpki-roots | The public CA roots the model API, registry and collector certificates are verified against; data only, no native code. |
