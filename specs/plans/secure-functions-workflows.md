# Secure functions and workflows: product direction

Status: proposed product plan; not a shipped interface or a new assurance claim.
Baseline: `daf5cba82d521155d38d14081e79a7b390033b13` (main).
The [assurance register](assurance.md), [rewrite plan](../plan.md), and
[ADRs](../adrs/decisions.md) remain the sources of truth for implemented
security and release requirements.

## Product thesis

TinyMachines is the foundation of a security company, not merely a sandbox
provider. Teams increasingly generate code and assemble workflows with AI.
The important problem is granting that code only the authority required for
its task, executing it, controlling side effects, and retaining evidence of
what happened. The product direction is prompt to production: secure
functions and workflows as a service, with a local/self-hosted path first.

A function is a versioned admitted workload with a declared entrypoint,
bounded input/output, explicit capabilities, execution limits, and verifiable
evidence. A workflow composes those functions using typed edges and separate
authorizations rather than granting a model ambient credentials. A model may
propose source or a workflow, but proposal is not deployment or authorization.

## What exists

The README and assurance register describe signed `.tinymachine` packages,
independently pinned boot bases, host-owned mailbox authorization, calls/casts,
typed input and reply witnesses, offline receipts, warm launches, peer
invocation, and host-held model access. Apple Silicon HVF and Linux
Firecracker have native witnesses with platform-specific qualifications.
Native evidence is not an installed-release claim. The README explicitly
states there is no official release trust; the new image/pack and snapshot
paths do not independently qualify multi-tenant service use. Guest networking
and arbitrary remote shell are not product prerequisites. Shared OS-account
sender keys are not independent tenant credentials. Consult the current
register before quoting a capability, performance result, or security claim.

## First paid product: a dedicated-host workflow pilot

Buyer: CTO or platform/security lead deploying AI-generated code or giving
agents access to internal tools. Sell a scoped integration and evaluation
on an approved customer-owned or isolated host, not a public multi-tenant
cloud. Example: process a synthetic invoice into a typed extraction, validate
it in a second function, present the proposed action and proof to a reviewer.
Do not perform a payment or external write in the initial demo.

1. Register an immutable signed function (package digest, pinned base,
   input/reply contract, selected policy). Keep trust and admission in the
   existing mechanisms. Do not invent a second policy engine or loader.
2. Invoke using the existing `tm-client` and mailbox broker. Use one authorized
   principal with explicit resource bounds; deliver the result only to the
   correct caller. Do not expose a generic exec endpoint. No credential in a
   guest or signed package. A function request may be rejected before dispatch.
3. Bind the typed result and terminal outcome to independently verifiable
   evidence (verify exactly what current receipts cover; extend the existing
   audit contract only for what is missing). Include canonical encoding,
   invocation ID, workload/base digest, caller/authorization, result digest,
   and terminal status as necessary. Do not log sensitive bodies in receipts.
   Restrict low-entropy digest exposure; reuse the existing salted commitment
   approach where appropriate.
4. Chain two admitted functions. Each has its own grant and no implicit
   authority inheritance. A typed edge validates the previous result and
   references its verified receipt. Reject incompatible schema or policy,
   tampered results, replay and unauthorized downstream calls.
5. Add an external durable workflow journal only when the two-step
   demonstration needs recovery. Record intent, accepted dispatch, result,
   finalization and uncertainty. On a restart reconcile with the broker;
   unknown execution is never blindly retried. Idempotency keys and explicit
   approval of external actions do not make arbitrary effects exactly once.
   Bound concurrency, deadlines, cancellation, output and resident lifetime.
6. Add a narrow authenticated control API and developer SDK examples after
   the dedicated-host boundary works, reusing existing client and contracts.
   No scheduler, database, billing or additional protocol until a current
   requirement justifies it. Managed multi-tenant operation requires separate
   identity, key custody, isolation, resource-accounting and incident-response
   evidence, plus release gates.

For builds: do not execute uploaded or generated build commands on a trusted
host. Start with reviewed, prebuilt signed fixtures; qualify an isolated build
pipeline before promising arbitrary prompt-to-deploy. Public image digest
verification is not publisher provenance. Snapshot/copy support does not
establish fresh identity, one-time authorization, secret erasure, or safe
cross-tenant reuse: exclude cloning from the pilot unless these are witnessed.

## Proof and delivery gates

Present a working example rather than promising blanket security.
For each step demonstrate an allowed and a refusing case on the target
native platform; include unauthorized caller, invalid typed input/output,
tampered evidence, duplicate message, expired/cancelled work, timeout and
crash uncertainty. Assert that no unauthorized invocation is dispatched.
Measure cold launch, warm call, total workflow latency and evidence cost on
named hardware and exact commit, including sample sizes and failures.
Use synthetic data and explicit consent for any future customer data.
No claims of FIPS certification, universal host support, absolute isolation,
production readiness or compliance until the applicable requirements are met.

## 90-day validation sequence

- Weeks 1–2: demonstrate a single signed function and verified receipt.
  Interview prospective AI platform/security buyers; test whether they pay
  for a scoped architecture and security review, not merely express interest.
- Weeks 3–4: demonstrate two independently authorized functions and a typed
  edge; document evidence gaps, refusal tests, security model and limits.
  Propose a fixed-scope dedicated-host pilot with acceptance criteria.
- Weeks 5–8: fill gaps identified by the pilot (result linkage, deadlines,
  recovery, scoped credentials); deliver in an agreed nonproduction
  environment and obtain permission before sharing any customer evidence.
- Weeks 9–13: package the repeatable portion as a local/self-hosted developer
  offering. Trial support, integration and evaluation subscriptions.
  Only expand to managed execution if buyer demand and release assurance
  warrant it.

Illustrative pricing hypotheses to test (not existing offers or booked sales):
a fixed-scope assessment, followed by a paid implementation pilot and
monthly support. Separate customer-specific work from reusable upstream
engineering; clarify IP and open-source contribution terms before engagement.
No public service, paid infrastructure, or external integrations are required
for the first demonstration. Do not build a broad orchestration product
without paying users. Publish small, reproducible examples and technical
explanations as the acquisition channel.
