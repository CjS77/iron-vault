# IT1 — remediation guide

## Scope

The proxy and upstream integration-test binaries, the three top-level Linux test files named in the assignment, and the shared harness code they rely on. The tests run the real request server, pipeline, upstream client and service context against recording TLS upstreams; the findings are about what those tests do and do not prove, not about the production path.

## Findings

### IT1-01 — Generated egress does not forbid caller `Authorization` on FX and Brave

- **Severity:** medium
- **Confidence:** confirmed
- **Axis:** Performance/security
- **Evidence:** [hostile_egress.rs](../../crates/iron-vault/tests/proxy/hostile_egress.rs#L485), [hostile_egress.rs](../../crates/iron-vault/tests/proxy/hostile_egress.rs#L315), [hostile_egress.rs](../../crates/iron-vault/tests/proxy/hostile_egress.rs#L511)
- **What happens:** `FORBIDDEN_HEADERS` omits `authorization`, while `HEADER_NAMES` generates caller `Authorization` values. `check_request` and `check_slot` assert that the route's own slot is right and that later checks see no other credential, but they never require a caller `Authorization` header to disappear on the FX query-slot route or the Brave header-slot route. A forwarding regression there would pass the generated property.
- **Why it matters:** Specification §9 requires caller authentication to be removed before forwarding. A caller credential leaking to a provider upstream is a confidentiality defect the end-to-end suite claims to prevent.
- **Smallest fix:** In `check_request`, reject any `authorization` header for a route whose slot is neither Basic nor the Authorization header, and add one fixed `pipeline_egress` case for Brave.
- **Acceptance check:** Send a Brave request with a caller `Authorization` header and assert the recorded upstream request has no `authorization`; a deliberately forwarded header must make the test fail.

### IT1-02 — `assert_sent_once` accepts a request that was never sent

- **Severity:** medium
- **Confidence:** confirmed
- **Axis:** Fit for purpose
- **Evidence:** [upstream_client_h2.rs](../../crates/iron-vault/tests/upstream/upstream_client_h2.rs#L218), [upstream_client_h2.rs](../../crates/iron-vault/tests/upstream/upstream_client_h2.rs#L68)
- **What happens:** `assert_sent_once` asserts `request_heads() <= 1`, and `assert_safe_502` allows `TransportError::Connect`. A client that connects but fails before writing a HEADERS frame leaves zero request heads and still passes, so the test cannot distinguish "sent exactly once" from "never sent".
- **Why it matters:** The test's purpose is to prove the custom retry policy does not re-send a refused HTTP/2 request. Zero heads proves nothing and masks a regression that loses the request entirely.
- **Smallest fix:** Replace the inequality with `assert_eq!(upstream.request_heads(), 1, "the request was not sent")`.
- **Acceptance check:** A client that fails before its HEADERS frame must fail the test; the two refusal tests must still pass with exactly one head.

### IT1-03 — Secret-prefix guarantees are checked as complete strings only

- **Severity:** medium
- **Confidence:** confirmed
- **Axis:** Performance/security
- **Evidence:** [proxy_coding.rs](../../crates/iron-vault/tests/proxy/proxy_coding.rs#L130), [proxy_scrub.rs](../../crates/iron-vault/tests/proxy/proxy_scrub.rs#L290)
- **What happens:** `assert_aborted` checks only `contains(raw, secret)` for the complete key. The cut-short-body test constructs the full held prefix but then asserts only the first three characters are absent. A one-byte or tail release of a possible secret prefix passes both tests.
- **Why it matters:** Specification §11 requires the scrubber not to emit a possible secret prefix before deciding whether the next chunk completes a match. A partial leak is exactly the failure this test names.
- **Smallest fix:** In `assert_aborted`, assert the secret minus its last byte is absent as well; in the cut-short test, assert the entire held prefix is absent and compare the surviving chunk body exactly.
- **Acceptance check:** A deliberately released one-byte prefix must fail; the unchanged reply tests must still pass.

### IT1-04 — The two-caller bucket test does not prove both callers are served

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Fit for purpose
- **Evidence:** [release_restrictions.rs](../../crates/iron-vault/tests/proxy/release_restrictions.rs#L218)
- **What happens:** The test sends alternating requests from two tokens and counts only the aggregate `200` and `429` statuses. A regression that refuses one caller's valid token but still produces the same aggregate statuses would pass.
- **Why it matters:** The v0 acceptance row says two callers share one route's bucket; sharing is only shown if both callers can spend the bucket.
- **Smallest fix:** Keep the call index in `send_all` and assert at least one even-index and one odd-index answer are `200`.
- **Acceptance check:** A route that serves only the first caller must fail; the shared-bucket total must still be exactly the burst.

### IT1-05 — Request-event redaction is exercised only on refusal paths

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Performance/security
- **Evidence:** [request_events.rs](../../crates/iron-vault/tests/proxy/request_events.rs#L258), [request_events.rs](../../crates/iron-vault/tests/proxy/request_events.rs#L308)
- **What happens:** The token/query/header redaction test uses a `path_not_allowed` refusal, and the body-redaction test uses a `method_not_allowed` refusal. No allowed POST body, caller token or query is checked against the request event written after a relayed response.
- **Why it matters:** A regression that logs the body or caller material only on the allowed path would pass both tests, despite the tests' broad names.
- **Smallest fix:** Add one allowed POST route with a unique body, token and query, relay a reply from the recording upstream, and assert none of them appears in the captured log.
- **Acceptance check:** The unique body/token/query must be absent from the log for the allowed request.

### IT1-06 — The decompression-bomb test compares a hard-coded key literal

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Fit for purpose
- **Evidence:** [proxy_coding_stream.rs](../../crates/iron-vault/tests/proxy/proxy_coding_stream.rs#L451), [proxy_coding_stream.rs](../../crates/iron-vault/tests/proxy/proxy_coding_stream.rs#L406), [scrub_stream.rs](../../crates/iron-vault/tests/common/scrub_stream.rs#L41)
- **What happens:** `bomb()` derives the key from the credential's forms, but the final leak assertion compares a 32-byte literal. If the shared fixture's key changes, the bomb carries the new key while the assertion looks for the old literal, and the test passes vacuously.
- **Why it matters:** The bomb test is the main check that a secret planted past the decompression limit never reaches the caller; a stale literal silently removes that check.
- **Smallest fix:** Bind the key found in `bomb()` and use that same value in the negative assertion.
- **Acceptance check:** Changing the fixture key must still make the assertion test the value actually planted in the bomb.

### IT1-07 — The SSE secret test checks only the middle event

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Fit for purpose
- **Evidence:** [proxy_scrub_stream.rs](../../crates/iron-vault/tests/proxy/proxy_scrub_stream.rs#L115)
- **What happens:** The test builds three expected events and asserts only `received[1]`. Bytes belonging to the first or last event are not compared with their scrubbed forms.
- **Why it matters:** A bug that corrupts or leaks into the first or last event of the stream would pass while the middle event looks correct.
- **Smallest fix:** Assert `received == scrubbed` for all three events.
- **Acceptance check:** Altering the first or last event must fail the test.

### IT1-08 — Port selection races in the listener tests

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Fit for purpose
- **Evidence:** [proxy_harness.rs](../../crates/iron-vault/tests/common/proxy_harness.rs#L194), [listener_failures_linux.rs](../../crates/iron-vault/tests/listener_failures_linux.rs#L27), [release_safe_states.rs](../../crates/iron-vault/tests/proxy/release_safe_states.rs#L128), [proxy_handler.rs](../../crates/iron-vault/tests/proxy/proxy_handler.rs#L139)
- **What happens:** `next_free_port` binds a port, reads it and closes it; another process can take it before the listener or the connection test uses it. `listener_failures_linux` then sees a `Bind` failure instead of `TlsKeyMismatch`, and the safe-state test can see a successful connect instead of `ConnectionRefused`. The harness already has `RefusingPort` for exactly this, but these tests do not use it.
- **Why it matters:** These are intermittent failures on a loaded or shared CI machine, and a `Bind` reason can mask the TLS failure the test claims to show.
- **Smallest fix:** Use a held `RefusingPort` for closed-port checks, and retry the listener-failure approval on `AddrInUse` or assert only the TLS reason after a successful bind.
- **Acceptance check:** Run the two listener tests repeatedly with the port taken by another process; they must either retry or fail with a clear bind-independent reason.

### IT1-09 — Compression and dechunking helpers are duplicated with divergent contracts

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** DRY
- **Evidence:** [proxy_coding.rs](../../crates/iron-vault/tests/proxy/proxy_coding.rs#L160), [proxy_coding_stream.rs](../../crates/iron-vault/tests/proxy/proxy_coding_stream.rs#L23), [request_events_relayed.rs](../../crates/iron-vault/tests/proxy/request_events_relayed.rs#L71), [proxy_scrub.rs](../../crates/iron-vault/tests/proxy/proxy_scrub.rs#L78)
- **What happens:** `gzip`, `deflate` and `br` encoders exist in three files, and chunked-body decoders exist in four files with different return types (`Option<Vec<u8>>`, `Option<String>`, `(Vec<u8>, bool)`). A fix to one parser or encoder does not reach the others.
- **Why it matters:** Divergent local helpers are how test fixtures drift from each other and stop matching the wire format they claim to decode.
- **Smallest fix:** Move the three encoders and one general chunked-body decoder into `tests/common` and call them from all four files.
- **Acceptance check:** No test file defines a local `gzip`/`deflate`/`br` encoder or chunked-body parser; the inspection is a simple `grep`.

### IT1-10 — `refusal_events` is unrelated to the proxy and duplicates existing approval coverage

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Parsimony
- **Evidence:** [main.rs](../../crates/iron-vault/tests/proxy/main.rs#L19), [refusal_events.rs](../../crates/iron-vault/tests/proxy/refusal_events.rs#L1), [config_approve.rs](../../crates/iron-vault/tests/credentials/config_approve.rs#L115)
- **What happens:** The proxy binary includes a test module that drives `config approve` and `rm` through the approval harness; its wrong-passphrase and audit-record assertions repeat the existing `config_approve` coverage. Only the empty-input case is new.
- **Why it matters:** The test lives far from the feature it exercises, and the duplicated case must be maintained twice if the refusal record changes.
- **Smallest fix:** Move the empty-input case into `credentials/config_approve.rs`, or merge it with the existing wrong-passphrase test, and remove `mod refusal_events` from the proxy binary.
- **Acceptance check:** The proxy binary no longer declares `refusal_events`; the approval-refusal cases run from the credentials binary.

### IT1-11 — The "streamed" Venice egress test pre-opens its gate

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Documentation
- **Evidence:** [pipeline_egress.rs](../../crates/iron-vault/tests/proxy/pipeline_egress.rs#L358), [v0-acceptance.md](../../design/v0-acceptance.md#L34), [proxy_handler.rs](../../crates/iron-vault/tests/proxy/proxy_handler.rs#L180)
- **What happens:** `gate.notify_one()` is called before the upstream starts, so the second chunk is already available when the caller reads. The test verifies the POST body, bearer slot and chunked framing, but not that the first chunk reaches the caller before the second exists.
- **Why it matters:** The acceptance index calls the row "streamed POST"; the test does not prove streaming, and a buffering relay could pass it. The gated `proxy_handler` test is the actual streaming proof.
- **Smallest fix:** Read the first chunk before notifying the gate, or change the index row to cite `proxy_handler::a_streamed_body_reaches_the_caller_chunk_by_chunk` for the streaming part.
- **Acceptance check:** A relay that waits for the second chunk must fail the Venice test, or the index must name the gated test instead.

### IT1-12 — The HEAD tests never observe the upstream method

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Fit for purpose
- **Evidence:** [proxy_coding.rs](../../crates/iron-vault/tests/proxy/proxy_coding.rs#L253), [proxy_scrub.rs](../../crates/iron-vault/tests/proxy/proxy_scrub.rs#L262)
- **What happens:** Both tests send `HEAD` to the caller socket and inspect only the response head and body. Neither reads the recorded upstream request line, so a service that sends `GET` upstream while suppressing the body still passes.
- **Why it matters:** Specification §8 step 4 selects the method; HEAD/GET fidelity is part of the request plan and should be visible at the recording upstream.
- **Smallest fix:** Assert the recorded upstream request line starts with `HEAD` in both tests.
- **Acceptance check:** An upstream request line beginning with `GET` must fail the test.

## Preservation checks

- Keep `hostile_egress`'s multi-pass percent-decoding model and its `MIN_FORWARDED_PER_ROUTE` guard; they are what stop the generated property from passing vacuously ([hostile_egress.rs](../../crates/iron-vault/tests/proxy/hostile_egress.rs#L41)).
- Keep the negative egress assertions using `connections() == 0`, not just an empty request list ([pipeline_egress.rs](../../crates/iron-vault/tests/proxy/pipeline_egress.rs#L213)).
- Keep the exact form set and the `assert_audit_record` field-set check in the scrub tests ([proxy_scrub.rs](../../crates/iron-vault/tests/proxy/proxy_scrub.rs#L100), [proxy_scrub.rs](../../crates/iron-vault/tests/proxy/proxy_scrub.rs#L303)).
- Keep the "no head is an abort" semantics of `assert_aborted`; the service legitimately closes before a frame when the first body frame fails ([proxy_coding.rs](../../crates/iron-vault/tests/proxy/proxy_coding.rs#L130)).
- Keep the three distinct hosts and the SNI/authority checks in `release_egress`; they prove the credential is bound to the enrolled origin, not only a port ([release_egress.rs](../../crates/iron-vault/tests/proxy/release_egress.rs#L69)).
- Keep the touch-route approval and startup tests; they show the refusal happens before any prompt and any version is reserved ([release_restrictions.rs](../../crates/iron-vault/tests/proxy/release_restrictions.rs#L424)).
- Keep the `TURN` serialization and byte-offset log windows in `config_uncertain_linux`; the shared captured log otherwise makes event-order assertions unreliable ([config_uncertain_linux.rs](../../crates/iron-vault/tests/config_uncertain_linux.rs#L36)).
- Keep the single-test global subscriber in `log_destination_switch_linux`; a second test installing a global subscriber would fail or dislodge the captured log ([log_destination_switch_linux.rs](../../crates/iron-vault/tests/log_destination_switch_linux.rs#L102)).
- Keep the child-process hostile-environment design; it avoids `unsafe` environment mutation and observes the mock servers rather than the client builder ([upstream_hostile_env.rs](../../crates/iron-vault/tests/upstream/upstream_hostile_env.rs#L8)).
- Keep the `acceptance_index` gate and the practice of citing exact `path::function`; every proxy, upstream and Linux reference in `v0-acceptance.md`, `v1-acceptance.md` and `secret-handling.md` resolves today ([v0-acceptance.md](../../design/v0-acceptance.md#L20)).
- Keep the SPDX headers and the Linux gates on every affected test module; they match the repository rules.

## Cross-references

- A10/A11 for request-server limits, final-check wiring and the proxy pipeline; the request/header-size status assertions belong there, not in this egress suite.
- A13 for upstream TLS construction, retry control and trust; IT1-02 is the integration check for the retry policy.
- A16 for the dependency log caps; the `upstream_hostile_env` doc correctly points at the unit test that actually proves the caps.
- P3 for the final outgoing-request check; the v0 index's documented gap ("A mismatched final URL has no egress-level test") remains a policy-level mitigation, not an end-to-end proof.
- IT5 for the shared harness; IT1-08 and IT1-09 overlap its scope and should be coordinated with the harness owner.
