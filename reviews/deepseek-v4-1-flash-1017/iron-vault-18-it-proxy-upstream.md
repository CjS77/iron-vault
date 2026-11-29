# IT1 — Proxy, upstream and listener tests

- Crate: `iron-vault` (integration tests)
- Review unit: `crates/iron-vault/tests/proxy/**`, `crates/iron-vault/tests/upstream/**`, `crates/iron-vault/tests/config_uncertain_linux.rs`, `crates/iron-vault/tests/listener_failures_linux.rs`, `crates/iron-vault/tests/log_destination_switch_linux.rs`
- Baseline: `05a89b29a896ca8942fdcc8fcaeb224edee26b12`
- Reviewer: deepseek-v4-1-flash-1017 (`it-proxy-upstream`)

## Scores

| Axis | Score | Rationale |
|---|---:|---|
| DDD architecture | 4/5 | Tests drive the real request server, pipeline, upstream client and service context through public APIs, with the recording upstream as the observation point; only `refusal_events` sits in the wrong test binary. |
| Fit for purpose | 4/5 | Very broad coverage of specification §8–§11 and §19, including generated hostile egress and every-offset stream splitting, but several security assertions can pass without exercising the full property. |
| Parsimony | 3/5 | Measurement tests, a misplaced approval test and large duplicated fixtures make the default `cargo test` run heavier than the checks require. |
| DRY | 3/5 | `gzip`/`deflate`/`br` encoders, dechunkers and response parsers are copied into four test files with divergent return shapes. |
| Performance/security | 3/5 | The exact-wire and secret checks are strong, but caller `Authorization` is unchecked on two routes, partial secret prefixes and zero-request sends can pass, and several port choices race. |
| Documentation | 4/5 | Module and test docs are unusually precise about what each test observes; the "streamed" Venice claim and the unguarded numeric figures in `secret-handling.md` are the weak spots. |
| Design intent | 4/5 | The tests map cleanly to §8–§11 and the v0/v1 acceptance rows; the documented final-check gap is handled honestly rather than papered over. |

**Module overall:** 3.6/5 (mean of the seven axes).

## Assessment

IT1 is the end-to-end proof of the request path: the real request server, pipeline and upstream client in front of recording TLS upstreams, plus the `add`/`config approve` release paths and the Linux listener, approval-state and log-switch paths. Its strongest feature is the observation point. The mock upstream records the exact request head and body and counts connections separately, so the egress tests assert credentials and headers on the wire rather than in policy types; `hostile_egress` generates 8,192 hostile cases and refuses to pass vacuously when too few are forwarded; the scrub and compression tests split bodies at every offset and gate SSE events to prove incremental relay. The weaknesses are mostly assertion gaps rather than missing concepts. The generated property does not forbid caller `Authorization` on FX and Brave, the cut-short and coded-body tests check only complete secrets, the HTTP/2 refusal control accepts a request that was never sent, and the two-caller bucket test does not show the second caller was served. There is also avoidable duplication of compression and dechunking helpers and a misplaced approval-refusal test in the proxy binary. The broad coverage is credible; the specific gaps should be tickets, not treated as proof of the corresponding property.

## Key findings

- **Medium/confirmed — Generated egress does not forbid caller `Authorization` on FX and Brave.** [`hostile_egress.rs`](../../crates/iron-vault/tests/proxy/hostile_egress.rs#L485) omits `authorization` from `FORBIDDEN_HEADERS`, while the generator supplies caller `Authorization` values at [`hostile_egress.rs`](../../crates/iron-vault/tests/proxy/hostile_egress.rs#L315); only Basic and Authorization-slot routes assert that header exactly.
- **Medium/confirmed — `assert_sent_once` accepts a request that was never sent.** [`upstream_client_h2.rs`](../../crates/iron-vault/tests/upstream/upstream_client_h2.rs#L223) asserts `request_heads() <= 1`, and `assert_safe_502` accepts `TransportError::Connect` at [`upstream_client_h2.rs`](../../crates/iron-vault/tests/upstream/upstream_client_h2.rs#L69), so zero request heads passes the "sent once, not retried" check.
- **Medium/confirmed — Secret-prefix guarantees are checked as complete strings only.** [`proxy_coding.rs`](../../crates/iron-vault/tests/proxy/proxy_coding.rs#L135) checks `contains(raw, secret)` and [`proxy_scrub.rs`](../../crates/iron-vault/tests/proxy/proxy_scrub.rs#L290) checks only the first three characters of the held prefix; a one-byte or tail release passes both.
- **Low/confirmed — The two-caller bucket test does not prove both callers are served.** [`release_restrictions.rs`](../../crates/iron-vault/tests/proxy/release_restrictions.rs#L218) counts only aggregate statuses; a regression where one caller's valid token is refused with the same `429` count would pass.
- **Low/confirmed — Request-event redaction is exercised only on refusal paths.** [`request_events.rs`](../../crates/iron-vault/tests/proxy/request_events.rs#L258) and its body test at [`request_events.rs`](../../crates/iron-vault/tests/proxy/request_events.rs#L308) both use refused requests; no allowed POST body, caller token or query is checked against the log.
- **Low/confirmed — The decompression-bomb test compares a hard-coded key literal.** [`proxy_coding_stream.rs`](../../crates/iron-vault/tests/proxy/proxy_coding_stream.rs#L451) uses a literal while `bomb()` derives the key from the credential at [`proxy_coding_stream.rs`](../../crates/iron-vault/tests/proxy/proxy_coding_stream.rs#L406); changing the fixture makes the assertion vacuous.
- **Low/confirmed — The SSE secret test checks only the middle event.** [`proxy_scrub_stream.rs`](../../crates/iron-vault/tests/proxy/proxy_scrub_stream.rs#L127) asserts `received[1]` and never compares the first or last relayed event with the scrubbed expectation.
- **Low/confirmed — Port selection races in the listener tests.** [`proxy_harness.rs`](../../crates/iron-vault/tests/common/proxy_harness.rs#L194) binds and closes a port before use; [`listener_failures_linux.rs`](../../crates/iron-vault/tests/listener_failures_linux.rs#L27) can then see a `Bind` failure instead of the TLS mismatch, and [`release_safe_states.rs`](../../crates/iron-vault/tests/proxy/release_safe_states.rs#L128) asserts `ConnectionRefused` on a port another process may take.
- **Low/confirmed — Compression and dechunking helpers are duplicated with divergent contracts.** [`proxy_coding.rs`](../../crates/iron-vault/tests/proxy/proxy_coding.rs#L160), [`proxy_coding_stream.rs`](../../crates/iron-vault/tests/proxy/proxy_coding_stream.rs#L23) and [`request_events_relayed.rs`](../../crates/iron-vault/tests/proxy/request_events_relayed.rs#L71) each define the three encoders; [`proxy_scrub.rs`](../../crates/iron-vault/tests/proxy/proxy_scrub.rs#L78) and [`proxy_coding.rs`](../../crates/iron-vault/tests/proxy/proxy_coding.rs#L79) define separate dechunkers.
- **Low/confirmed — `refusal_events` is unrelated to the proxy and duplicates existing approval coverage.** [`proxy/main.rs`](../../crates/iron-vault/tests/proxy/main.rs#L19) compiles [`refusal_events.rs`](../../crates/iron-vault/tests/proxy/refusal_events.rs#L1), which drives `config approve` and `rm`; its wrong-passphrase case repeats [`config_approve.rs`](../../crates/iron-vault/tests/credentials/config_approve.rs#L115).
- **Low/confirmed — The "streamed" Venice egress test pre-opens its gate.** [`pipeline_egress.rs`](../../crates/iron-vault/tests/proxy/pipeline_egress.rs#L358) notifies the gate before the upstream starts, so the test shows chunked framing but not first-chunk-before-second; the v0 row at [`v0-acceptance.md`](../../design/v0-acceptance.md#L34) calls it "streamed" while the real gated proof is [`proxy_handler.rs`](../../crates/iron-vault/tests/proxy/proxy_handler.rs#L180).
- **Low/confirmed — The HEAD tests never observe the upstream method.** [`proxy_coding.rs`](../../crates/iron-vault/tests/proxy/proxy_coding.rs#L253) and [`proxy_scrub.rs`](../../crates/iron-vault/tests/proxy/proxy_scrub.rs#L262) send `HEAD` but never inspect the recorded request line, so a GET-for-HEAD regression passes.

## Remediation

[Detailed remediation guide](iron-vault-18-it-proxy-upstream-remediation.md)
