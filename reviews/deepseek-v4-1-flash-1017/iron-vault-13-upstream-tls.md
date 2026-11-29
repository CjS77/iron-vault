# A13 — Upstream client and TLS trust

- Crate: `iron-vault`
- Review unit: `crates/iron-vault/src/upstream.rs`, `crates/iron-vault/src/upstream/{body,client,clients,provider,transport_error,trust}.rs` with their `tests.rs`, and `crates/iron-vault/src/tls.rs`
- Baseline: `05a89b29a896ca8942fdcc8fcaeb224edee26b12`
- Reviewer: deepseek-v4-1-flash-1017 (module reviewer, outbound HTTP and TLS trust)

## Scores

| Axis | Score | Rationale |
|---|---:|---|
| DDD architecture | 5/5 | The module is a clean adapter behind policy's `CheckedRequest`/`CheckedProviderRequest` gate, with trust a value object validated at construction and no policy or storage model leaking in. |
| Fit for purpose | 5/5 | Trust selection and pinning, redirect/proxy/retry refusal, timeouts, streamed and length-checked bodies, the provider cap and every error class are implemented and tested at the right boundary. |
| Parsimony | 4/5 | The design is lean and every abstraction earns its place, but a public trust selector and a getter are unused outside tests. |
| DRY | 5/5 | Method, header and TLS-config conversion and the transport-error classification are shared between the caller and provider paths rather than copied. |
| Performance/security | 5/5 | One constructor, preconfigured pinned roots, no ambient proxy/provider/key-log, sensitive headers, non-reallocating bounded provider read, no panics on hostile input and no needless buffering. |
| Documentation | 4/5 | Documentation is unusually precise, but the module diagram names an unused selector and the constructor doc overstates exclusivity and default headers. |
| Design intent | 5/5 | Spec §§9–11 and implementation spec §1 are followed clause by clause, including redirect refusal, pinned CA without an origin change and built-in-roots-only provider trust. |

**Module overall:** 4.7/5 (mean of the seven axes).

## Assessment

This unit is the service's only route to a network peer: `client.rs` owns the single reqwest constructor and the checked-request send, `trust.rs` decides which certificates an upstream must chain to, `clients.rs` builds and holds one client per distinct trust in the serving snapshot, `body.rs` forwards caller bytes with declared-length enforcement, and `provider.rs` carries the service's OAuth provider exchanges. Its strongest property is that the unsafe configuration surface is closed by construction: no proxy, no redirect, no retry (and therefore no retry copy of the credential), HTTPS only, no `Referer` or cookies, a preconfigured rustls config over exactly the built-in or pinned roots, an explicitly passed crypto provider, no key log, and every outgoing header value marked sensitive. Failures are classified from reqwest predicates and source types and dropped unformatted, so neither the URL nor the credential can reach a log, and the provider body is capped at 16 KiB in zeroizing memory. Tests are unusually deep, with in-memory handshakes, hostile-environment child processes, HTTP/2 never-indexed checks and a control showing the retry policy is load-bearing; most behavioural coverage lives in IT1. The weaknesses are small: a public trust selector and a getter are unused outside tests while the module diagram names the selector, and the constructor's doc overstates exclusivity and default headers. No authorization bypass, credential disclosure or TLS weakening was found.

## Key findings

- **Low/confirmed — `trust_for`, `select` and `PinnedCa::path` are unused outside tests, and the module diagram names `trust_for` as the selection path.** [`trust_for`](../../crates/iron-vault/src/upstream/trust.rs#L172), its private [`select`](../../crates/iron-vault/src/upstream/trust.rs#L177) and [`PinnedCa::path`](../../crates/iron-vault/src/upstream/trust.rs#L144) have no production caller; the real path is [`UpstreamClients::new`](../../crates/iron-vault/src/upstream/clients.rs#L73) passing a closure that calls [`UpstreamTrust::pinned`](../../crates/iron-vault/src/upstream/clients.rs#L74), while the module doc draws `route ── trust::trust_for ──►` ([upstream.rs:9](../../crates/iron-vault/src/upstream.rs#L9)).
- **Low/confirmed — `UpstreamClient::new`'s doc overstates what it guarantees.** It says it is "the only way to build one" ([client.rs:118](../../crates/iron-vault/src/upstream/client.rs#L118)) while three `test-support` constructors exist ([client.rs:169](../../crates/iron-vault/src/upstream/client.rs#L169), [:178](../../crates/iron-vault/src/upstream/client.rs#L178), [:191](../../crates/iron-vault/src/upstream/client.rs#L191)), and that the client "adds no default header of its own choosing" ([client.rs:122](../../crates/iron-vault/src/upstream/client.rs#L122)) while `send` correctly documents reqwest's `Accept: */*` ([client.rs:208](../../crates/iron-vault/src/upstream/client.rs#L208)).

## Remediation

[Detailed remediation guide](iron-vault-13-upstream-tls-remediation.md)
