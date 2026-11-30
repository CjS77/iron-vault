# Policy remediation guide

Review date: 2026-11-30. Current HEAD: `9c32432cc1203f02f510502f6be3305126d62264`; policy sources are unchanged from `05a89b29a896ca8942fdcc8fcaeb224edee26b12`. Static review only. Acceptance checks below are proposed, not executed. No attribution of malice is made.

## P1 — Bind final checking to the authorized route

**Severity: medium, defensive API weakness. Confidence: high in the source-level gap; no demonstrated external exploit.**

Evidence: [authorization.rs:36](../../crates/iron-vault-policy/src/authorization.rs#L36), lines 36–42, records route name, method, path and query, but no immutable route policy. [upstream_target.rs:58](../../crates/iron-vault-policy/src/upstream_target.rs#L58), lines 58–65, accepts an independent upstream. [outgoing_request.rs:100](../../crates/iron-vault-policy/src/outgoing_request.rs#L100), lines 100–118, accepts independent slot and credential name. [final_check.rs:122](../../crates/iron-vault-policy/src/final_check.rs#L122), lines 122–135 and 205–224, checks the supplied upstream and slot without looking up `authorized.route()`. [bound_credential.rs:34](../../crates/iron-vault-policy/src/bound_credential.rs#L34), lines 34–36, publicly pairs arbitrary value and origins; its documentation correctly admits this trust requirement at lines 20–23.

**Trigger and consequence:** an internal adapter accidentally authorizes route A, then supplies route B's upstream, slot and resolved credential consistently to construction and final checking. With identical base paths and compatible authorized method/path, all final checks can pass even if the caller has no grant to B. This requires incorrect trusted adapter wiring; it is not a claim that a network caller can choose these arguments in the present service. The API's final-check comment at lines 119–120 (“None of the arguments is trusted to belong to the others”) overstates what it establishes. The glossary's absolute bound-credential guarantee and lib.rs lines 6–7 similarly need to state the adapter trust assumption.

**Smallest remediation:** carry a borrowed immutable selected `RouteConfig` (or an equivalent minimal policy projection) inside `AuthorizedRequest`, populated only by `authorize`. Derive upstream, slot and credential name from it at construction and final checking, instead of taking those facts independently. Bind resolved material to the expected credential identity at the adapter boundary; keep store types out of policy. Do not introduce a generic capability framework or move I/O into this crate. If the API is intentionally retained, explicitly document its preconditions and narrow the claims; that addresses documentation, not the defensive gap.

**Test acceptance:** two valid routes with the same base path/method, different origins and credentials, and a caller granted only A; attempt to build and check using B's policy and material. This must be unrepresentable or refused. Repeat with the same origin but different slot/credential and across two policy snapshots sharing a route name. Normal A requests must still pass. Existing [destination.rs:267](../../crates/iron-vault-policy/tests/policy/destination.rs#L267), lines 267–287, varies construction inputs but keeps final-check inputs from the correct selected route. Extend that property rather than replacing its existing hostile-input cases. [final_check/tests.rs:202](../../crates/iron-vault-policy/src/final_check/tests.rs#L202), lines 202–210, currently permits coordinated port changes; update its setup to authorize the intended port first.

## P2 — Hash a presented token once per identification

**Severity: low, performance. Confidence: high; magnitude unbenchmarked.**

Evidence: [caller_identity.rs:135](../../crates/iron-vault-policy/src/caller_identity.rs#L135), lines 135–141, invokes `hash.matches(token)` for each token caller. [token_hash.rs:64](../../crates/iron-vault-policy/src/token_hash.rs#L64), lines 64–72, recomputes BLAKE2b-256 on every comparison. Caller filtering at caller_identity.rs lines 75–80 also allocates a temporary vector each request.

**Trigger and consequence:** N callers share a token listener; every syntactically valid presented token, including an unknown token, incurs N identical digest calculations before authorization/rate charging. This is unnecessary CPU work, not a demonstrated denial of service or timing exploit. Exhaustively comparing all candidates is intentional and must remain.

**Smallest remediation:** compute `TokenHash::of(&token)` once in `token_holder`, then compare that digest against every candidate using constant-time equality in a crate-private helper. Avoid a secret-keyed lookup that changes the intended comparison behavior. Defer a listener index until profiling establishes its value; do not expand this small fix into an architecture rewrite.

**Test acceptance:** retain first/middle/last/no-match and duplicate-match cases, prove all candidates are still visited, and add an instrumented seam or focused benchmark showing one digest calculation per identification as N grows. No wall-clock assertion in an ordinary unit test.

## P3 — Share only duplicated test setup

**Severity: low, maintainability. Confidence: high.**

Evidence: [outgoing_request/tests.rs:19](../../crates/iron-vault-policy/src/outgoing_request/tests.rs#L19), lines 19–46, and [final_check/tests.rs:22](../../crates/iron-vault-policy/src/final_check/tests.rs#L22), lines 22–57, repeat the catalog mapping, specification parsing, and replacement of the same three path restrictions with `/**`. Other pipeline tests have similar catalog setup, but not all share the same semantics.

**Trigger and consequence:** a specification route or credential changes; parallel fixtures require coordinated edits and can drift. This is test maintenance cost, not a production defect. The independent expected outputs and hostile-input oracles are valuable duplication and should stay independent.

**Smallest remediation:** extract the common catalog and explicitly named permissive policy fixture into existing test-only support, preserving module-specific request builders and assertions. Do not reuse production rendering to generate expected wire output, and do not force deliberately different catalogs into one highly configurable fixture.

**Test acceptance:** unchanged scenario counts and explicit expected outputs; private unchecked constructors remain under `cfg(test)`; integration test generators still meet their non-vacuity thresholds. The refactor must not alter the actual policy config used by each test.

## P4 — Redact unchecked provider-plan URLs in Debug

**Severity: low, conditional diagnostic exposure. Confidence: high for formatting behavior; no observed production logging path.**

Evidence: [provider_request.rs:51](../../crates/iron-vault-policy/src/provider_request.rs#L51), lines 51–57 and the public `url: Url` fields through line 95, claim Debug redacts every secret but derive Debug over an unchecked URL. Validation later rejects user-info, query and fragment. [secret_types_tests.rs:207](../../crates/iron-vault-policy/src/secret_types_tests.rs#L207), lines 207–245, tests secret fields using only clean endpoint URLs.

**Trigger and consequence:** a malformed plan contains a secret in its query or user-info and is debug-formatted before checking. Ordinary `Url` formatting exposes those fields despite the plan's redaction claim. Normal plans obtained from a valid sealed provider definition do not have them; no current log leak is asserted.

**Smallest remediation:** implement a manual Debug for `ProviderRequestPlan` that identifies the purpose and omits the unchecked URL (or prints a fixed redacted marker). Keep checked endpoint diagnostics separate. Do not rely on callers remembering that this one secret-bearing type is safe only after validation.

**Test acceptance:** place a planted marker separately in query, user-info, fragment, and path of each public plan variant; neither normal nor pretty Debug may reveal it. Existing valid provider-request construction and error classification stay unchanged.

## Preserve-values

No concrete defect identified for rows linked here. Keep private fields, checked parsing/deserialization, canonical host equality, exact ports, nonzero rate values, and typed errors. Preserve distinctions between account names and config names, and between static, Basic, client and account credentials. Do not combine types merely because their parsing skeletons resemble one another. When changing a value object, preserve boundary-value and malformed-input cases, serialization round trips where supported, and redacted/escaped errors. Config paths validate syntax; filesystem canonicalization and ownership checks belong to adapters.

## Preserve-config

No additional remediation required for rows linked here. Keep parsing, cross-section validation and runtime activation distinct. Unknown keys, missing restrictions, unsupported touch, ambiguous prefixes, shared peer/token identities and incompatible slot kinds must fail closed. Unusable records and pinned CAs disable only their routes. Preserve deterministic error order and approval summaries; account resolution remains supplied through ports, never embedded filesystem access. Header/token collisions are checked only for reachable routes deliberately. Validate document examples when changing the schema; do not claim those checks prove deployment isolation.

## Preserve-request

No additional defect identified for rows linked here. Preserve raw-path rejection before normalization, one representation for authorization and forwarding, exact URL read-back, byte-preserving non-slot query handling, reserved-header removal, and explicit final checking. Keep the request and upstream escape policies distinct where their documented trust and canonicalization rules differ. Preserve redirect refusal outside the base and for relative cross-origin references; response scrubbing is a separate service responsibility. Keep URL residual memory-copy limitations documented instead of claiming complete zeroization. The proposed P1 change must preserve all these local invariants.

## Preserve-provider

No additional defect identified for rows linked here. Preserve strict definition decoding, canonical sealed data, enrollment-only public-suffix checks, one-label wildcard semantics, fixed provider purposes and field order, endpoint equality, origin checks, and pre-sized wiped secret buffers. Skipping the suffix check when reopening already sealed canonical data is an explicit design choice, not a backdoor. Mechanism strings and timing follow the OAuth design; do not invent stricter enrollment rules without a product requirement.

## Preserve-rate

No remediation required for rows linked here. Preserve integer token arithmetic, empty startup buckets, injected time, conservative backward-time handling and atomic route/caller spending under one route lock. Keep the concurrency race and no-partial-charge tests. A synchronous route mutex and stateful counter are reasonable infrastructure around pure policy arithmetic; do not describe every crate operation as a stateless pure function.

## Preserve-tests

No additional defect identified for rows linked here. Preserve independent expected outputs, hostile encoding generators, reference matching, known-answer tokens and hash vectors, compile-time secret trait assertions and deterministic samples checking that generated cases actually reach authorization/final checking. `unwrap`, panics and fake RNGs in test-only code are not production backdoors. The documentation tests verify examples/schema vocabulary, not every prose claim. Future remediation acceptance tests listed above have not been run by this reviewer.
