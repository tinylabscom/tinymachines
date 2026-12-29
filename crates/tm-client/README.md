# tm-client

Product-wide Rust interface for the TinyMachines CLI and embedded callers.
`Client::local()` delegates to the existing configuration, packaging,
runtime and audit owners. It does not create a second admission path.
It offers supported operations only, with no remote transport or SDK
placeholder. A future remote adapter need not link the native runtime.

Run `cargo test --locked -p tm-client`. Native execution integration is
witnessed in the `tinymachine` CLI suite using the same library client.
