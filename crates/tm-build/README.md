# tm-build

Host orchestration for managed source builds. The client selects the authored
project and separately provisioned operator configuration. This crate selects
one `WorkloadImageProducer`, stages exact source and lock inputs, authenticates
the builder boot artifacts, verifies the returned candidate, and prepares a
signed application. It does not authorize or start a workload.

`tm-contract` owns the portable build envelope. `tm-vmm` provides native
builder mechanics. `tm-runtime` owns workload admission and lifecycle; it
never depends on this crate. The build path currently reuses its workload
loader, bounded reads, and signed base verifier instead of duplicating policy
or artifact checks. Guest init and build payloads live under
[`builders/`](builders/). Rust producer adapters are grouped in
[`src/builders/`](src/builders/); BitBake is the engine for the Yocto lane.

The offline Nix and BitBake C-entrypoint development lanes are registered.
General image templates and Buildroot remain unqualified. Incomplete or
unavailable selections refuse; they do not fall back to Nix.
