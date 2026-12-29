# tm-contract

Portable workload intent, bounded message framing, and content labels. This
crate does not load host files, resolve owner grants, verify archive
publishers, or give workloads authority.

Run `cargo test --locked -p tm-contract` from the workspace root.
`just contract-wasm` checks the two optional Wasm targets.
