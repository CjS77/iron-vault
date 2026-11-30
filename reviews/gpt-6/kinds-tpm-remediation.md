# Kinds and TPM remediation

Reviewed by GPT-6; finalized 2026-11-30. HEAD `9c32432cc1203f02f510502f6be3305126d62264`. Assigned crates and the principal normative documents have no diff from the source-reading baseline `05a89b29a896ca8942fdcc8fcaeb224edee26b12`. These are instructions for subsequent work, not changes made by this review. No builds or tests were run. See [module scores](kinds-tpm-modules.md) and [crate summary](kinds-tpm-summary.md).

## D1 — Destructive emulator tests accept hardware targets

**Confirmed test-safety defect. High consequence conditional on operator misconfiguration; high confidence.** Not a remotely reachable production vulnerability.

Evidence: [swtpm.rs](../../crates/iron-vault-tpm-signer/tests/swtpm.rs), lines 48–52 read `IRON_VAULT_SWTPM` and immediately call `set_da`; lines 58–69 reset lockout settings and expose `tpm2_clear`; lines 79–85 pass the unchecked TCTI to both tools and ESAPI. The clear test invokes this at lines 298–304. The file warning at lines 12–14 says never to target a real TPM, but nothing enforces it.

**Trigger/consequence:** explicitly running the ignored feature-gated suite with a device TCTI and sufficient device/hierarchy permissions changes the shared TPM's dictionary-attack settings. The clear test can invalidate keys belonging to other applications. The environment-variable name alone does not constrain what it contains. Normal workspace tests do not run these ignored tests.

**Normative basis:** [TPM design: Testing](../../design/tpm-approval-signer.md#testing) assigns these destructive tests to `swtpm`; [product §16](../../design/iron-vault-specification.md#16-administration-recovery-and-migration) requires checking other TPM users before clearing a shared TPM. The test's own warning establishes the intended boundary.

**Minimal repair:** validate and parse the target before executing any tool. Permit only the explicit software-emulator transport and local disposable endpoints; reject device, empty/default, arbitrary-library and other TCTIs. Prefer launching and owning a disposable emulator fixture rather than accepting an arbitrary pre-existing target. Never weaken the production helper's configurable adapter as a substitute: the defect is in test setup.

**Validation:** test the validator with real-device strings, empty strings and alternate transports using a fake command executor; assert zero commands for every rejection. Run the existing destructive tests only on an owned disposable emulator. No real TPM is needed to validate rejection.

## D2 — A null error field becomes token success

**Confirmed contract defect. Medium severity; high confidence from static control flow and serde Option semantics.** No runtime reproduction was executed.

Evidence: [oauth_token_response.rs](../../crates/iron-vault-kinds/src/oauth_token_response.rs), lines 85–92 model `error` as `Option<Cow<str>>`; lines 95–110 promise any error field is a refusal but treat `None` as success. JSON null deserializes to `None`, just as absence does.

**Trigger:** `{"error":null,"access_token":"token","expires_in":3600}`. **Consequence:** the parser produces a successful token response, contradicting the fail-closed rule; downstream code may accept this malformed provider response. It still comes through the trusted endpoint transport. This is not evidence of cross-account access or caller-controlled token injection.

**Normative basis:** [OAuth design: Provider definitions](../../design/oauth.md#provider-definitions) states that a response with an error field is an error regardless of HTTP status; the parser's public contract repeats it. [token-response tests](../../crates/iron-vault-kinds/src/oauth_token_response/tests.rs) test string-valued errors but miss null.

**Minimal repair:** distinguish absent from present-null. A field deserializer invoked only for present fields can reject null as `Malformed`, while a missing field defaults to absence. Keep borrowed secret strings and sanitized errors; avoid converting the entire response to a generic JSON tree. Do not weaken the documented rule to accommodate null.

**Validation:** absent error plus valid fields succeeds; null, number, boolean, array and object errors never succeed; string errors retain their typed refusals; duplicate errors remain rejected. Assert no secret text appears in returned errors.

## D3 — Peer-rejection test assumes a non-root runner

**Confirmed test-portability defect. Low severity; high confidence.**

Evidence: [swtpm.rs](../../crates/iron-vault-tpm-signer/tests/swtpm.rs), lines 325–334 start the helper with accepted user `root`, then expect rejection in under four seconds without sending a request. When the runner is root, the socket peer is exactly the accepted UID. The helper correctly waits for its five-second request deadline, and the timing assertion fails.

**Normative basis:** [TPM design: helper process](../../design/tpm-approval-signer.md#the-helper-process) requires rejection of a *different* UID, not of root by name. [connection.rs](../../crates/iron-vault-tpm-signer/src/helper/connection.rs), lines 30–35 implement that correctly.

**Minimal repair:** choose an existing local account whose UID differs from the runner's; assert this precondition before spawning. If no suitable account exists, give an explicit environment limitation. Do not change production peer authentication to make the test pass.

**Validation:** exercise the fixture under root and a non-root account, using a disposable emulator; in both cases the selected peer UID differs and rejection occurs before reading. Keep a separate accepted-peer/deadline case.

## D4 — CredentialMaterial Debug documentation is stale

**Confirmed documentation defect. Low severity; high confidence.**

Evidence: [material.rs](../../crates/iron-vault-kinds/src/material.rs), lines 19–23 say Debug shows only the variant and every field is a secrecy type. OAuth variants at lines 36–43 contain structured public metadata; derived Debug traverses it. [oauth_material.rs](../../crates/iron-vault-kinds/src/oauth_material.rs), lines 20–45 explicitly expose client/account metadata through Debug. Secret fields remain redacted.

**Normative basis:** [secret handling](../../design/secret-handling.md) distinguishes secret token fields from non-secret client ID, provider definition and verified account. The implementation follows that distinction, but the older material comment does not.

**Minimal repair:** document that Debug redacts secret fields while exposing the variant and non-secret metadata. Preserve the current secret-type assertions; do not hide all useful metadata or claim a secret leak.

**Validation:** inspect representative static, Basic and OAuth Debug output against the revised contract; retain the existing secret marker tests. This is a documentation-only repair.

## R1 — Make PIN construction enforce its domain invariant

**Recommendation, not a demonstrated production enrollment bypass. Low urgency; high confidence.** [pin.rs](../../crates/iron-vault-tpm-protocol/src/pin.rs), lines 55–83 publicly offers unchecked `new`, although `answered` and `from_entries` enforce six Unicode scalars. The production prompt paths use the checked entry points. The unchecked path is explicitly documented, so this is an architectural weakness rather than hidden behavior.

Basis: [AGENTS.md](../../AGENTS.md) asks for value objects valid on construction; [glossary: TPM approval PIN](../../design/glossary.md) gives the six-scalar rule. Make the unchecked allocator private, or replace the public constructor with a fallible constructor. Update test fixtures to use valid checked PINs. Preserve byte-exact, untrimmed Unicode behavior and the derivation known answer. Validate short, empty, combining-character and whitespace inputs. Do not add a slow password hash contrary to the TPM design.

## R2 — Bound protocol encoding before allocation and clarify decoder preconditions

**Hardening/performance recommendation. Low urgency; high confidence; no demonstrated network denial of service.**

Evidence: [request.rs](../../crates/iron-vault-tpm-protocol/src/request.rs), lines 54–70, [response.rs](../../crates/iron-vault-tpm-protocol/src/response.rs), lines 78–91, and [blob.rs](../../crates/iron-vault-tpm-protocol/src/blob.rs), lines 49–55 build buffers before enforcing the output bound. Request encoding appends the auth value to a growing Vec, so reallocations can also leave unwiped old allocations even though the final buffer is Zeroizing. Direct request/response decoders at lines 74 and 95 do not independently enforce the frame limit. The actual socket reader checks 8192 bytes before allocating, and the blob decoder checks 4096, so the external ingress path is bounded.

Basis: [TPM helper protocol](../../design/tpm-approval-signer.md#helper-protocol), [key blob](../../design/tpm-approval-signer.md#the-tpm-key-blob), and [secret handling](../../design/secret-handling.md). Precompute encoded sizes with checked arithmetic; reject oversize values before copying; allocate the exact request capacity before inserting authorization bytes. Share only the small sizing helper that the formats genuinely need. Either enforce the same limit in direct decoders or document that they require an already bounded frame. Avoid the extra zeroizing-frame-to-Vec response copy if a simple non-secret encoder suffices.

Validation: exact-bound and one-byte-over inputs, huge logical fields, truncated frames, trailing bytes and fixed byte vectors. Verify buffer capacity does not grow after authorization bytes are inserted. Do not use large allocation stress tests as a substitute for checked sizing.

## R3 — Protect the account-proof transport precondition

**API hardening recommendation; no confirmed signature bypass in the intended flow.** [oauth_account_proof.rs](../../crates/iron-vault-kinds/src/oauth_account_proof.rs), lines 104–144, reads claims without verifying the JWT signature by deliberate design. [OAuth login step 5](../../design/oauth.md#login) permits this only for a direct token-endpoint response over verified TLS. An arbitrary caller can construct a TokenResponse from bytes, so the pure API itself does not encode that provenance.

Minimal improvement: repeat the provenance precondition prominently on `verify_id_token` itself, rather than only in the module docs; keep transport enforcement at the service boundary. If additional consumers appear, pass a provenance-bearing wrapper from that boundary. Do not introduce JWKS fetching or signature infrastructure merely to remove a documented design choice. As parser hardening, explicitly require an object-shaped claims payload, as TokenResponse already does, and add malformed-shape tests. This review did not execute a sequence-shaped claims reproduction and does not count it as a confirmed defect.

Validation: keep issuer, audience, expiry, verified-email and subject checks; preserve negative cases and verify the service never supplies caller-provided ID tokens. Consult the owner before changing the approved trust model.

## Preservation guide

No specific defect was established for modules linked here. Scores of 4 indicate strong implementation with finite review evidence, not a hidden mandatory repair; 5 is reserved for especially small, clear responsibilities with direct invariant coverage. Preserve these properties:

- Kinds return a bare slot value together with its scrub patterns; policy owns slot formatting and final destinations. Record identity remains a checked GUID. OAuth client/account association is checked by `CredentialRecord::resolve_token` in the store before the kinds function is called; do not report its absence inside kinds as an observed cross-account vulnerability.
- Static and Basic validation stays shared between material validation and resolution. Keep deterministic sets, empty-pattern rejection, case-sensitive raw matching, encoded variants and secret-safe diagnostics. Basic username-only scrubbing when the password is empty is intentional and documented.
- OAuth materials stay valid on construction, token-bearing types stay non-cloneable where currently asserted, and parse errors do not format provider bodies. Existing small repeated test fixtures are usually clearer than a new framework.
- The protocol stays independent of TPM libraries. Preserve exact framing, version/tag checks, length-safe reads, trailing-byte rejection and blob approver-ID checks.
- The signer library stays pure and binary helpers own I/O. Preserve peer UID verification, the absolute request-read deadline, salted sessions, DA-protected keys, loaded-key comparison, message-domain restriction, low-S signatures and handle-flush attempts on every result path. Serialization by the packaged socket and hardware/runtime behavior require integration/release evidence beyond these Rust files.
- Keep ignored emulator tests explicitly destructive and isolated. Add targeted regression cases for D1–D3 before broadening the suite. Do not interpret the coordinator's green default test run as execution of ignored hardware tests.

No malicious intent is inferred from any finding. No production backdoor was identified in the assigned source. This is source review, not a guarantee of absence of vulnerabilities or a dependency/firmware audit.
