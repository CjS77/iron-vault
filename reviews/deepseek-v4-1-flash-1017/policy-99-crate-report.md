# `iron-vault-policy` — crate report

- Crate: `iron-vault-policy`
- Review units: P1–P4
- Baseline: `05a89b29a896ca8942fdcc8fcaeb224edee26b12`
- Reviewer: deepseek-v4-1-flash-1017 (`crate synthesizer`)

## 1. Crate role and bounded-context boundary

`iron-vault-policy` is the pure decision layer of Iron Vault. It owns config parsing and cross-section validation; caller identity, caller tokens and rate limits; route authorization, request-target parsing, upstream canonicalization, slot filling and the final outgoing-request check; provider definitions, provider-request construction and activation of an approved config against service-held facts. Every stage produces a value object with private fields and a fallible constructor, so the binary consumes decisions rather than re-deriving them.

The boundary is real, not aspirational: no unit performs I/O, spawns work, or reads another context's storage, wire or TPM model. Inputs are bytes and already-resolved service facts (`CredentialCatalog`, `AccountDirectory`); outputs are validated values and typed errors. The CI policy dependency guard and the crate's lack of I/O dependencies corroborate the boundary. The only cross-context couplings are deliberate vocabulary imports (kinds' credential identity, store's approved-config shape) and are consumed as immutable facts.

## 2. Module scores

| Unit | Report | DDD | Fit | Parsimony | DRY | Perf/Sec | Docs | Design | Overall |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| P1 Config and value objects | [policy-01](policy-01-config-and-value-objects.md) | 5 | 4 | 5 | 4 | 5 | 4 | 4 | 4.4 |
| P2 Rate limits, caller identity and tokens | [policy-02](policy-02-rate-callers-tokens.md) | 5 | 5 | 4 | 5 | 5 | 4 | 4 | 4.6 |
| P3 Authorization and outgoing request | [policy-03](policy-03-authorization-request.md) | 5 | 4 | 5 | 5 | 4 | 4 | 4 | 4.4 |
| P4 Providers, activation and approval summary | [policy-04](policy-04-providers-activation.md) | 5 | 4 | 5 | 5 | 4 | 4 | 4 | 4.4 |

Module overalls are the means of each report's seven axes, as published there: P1 `31/7 = 4.43`, P2 `32/7 = 4.57`, P3 `31/7 = 4.43`, P4 `31/7 = 4.43`.

## 3. Crate aggregate

Per-axis means across the four units:

| Axis | P1 | P2 | P3 | P4 | Sum | Mean |
|---|---:|---:|---:|---:|---:|---:|
| DDD architecture | 5 | 5 | 5 | 5 | 20 | **5.00** |
| Fit for purpose | 4 | 5 | 4 | 4 | 17 | **4.25** |
| Parsimony | 5 | 4 | 5 | 5 | 19 | **4.75** |
| DRY | 4 | 5 | 5 | 5 | 19 | **4.75** |
| Performance/security | 5 | 5 | 4 | 4 | 18 | **4.50** |
| Documentation | 4 | 4 | 4 | 4 | 16 | **4.00** |
| Design intent | 4 | 4 | 4 | 4 | 16 | **4.00** |

Mean overall, computed both ways and agreeing:

```text
mean of axis means  = (5.00 + 4.25 + 4.75 + 4.75 + 4.50 + 4.00 + 4.00) / 7
                    = 31.25 / 7 = 4.464  -> 4.46
mean of module sums = (31/7 + 32/7 + 31/7 + 31/7) / 4
                    = (125/7) / 4 = 125/28 = 4.464  -> 4.46
```

**Crate overall: 4.5/5.** No unit scored below 4 on any axis; DDD is a uniform 5.00, while Fit and Documentation are the drags.

## 4. Cross-module findings

Each finding ends with the action taken in epic EP-51. A commit is the last commit of that ticket on `main`, and the ticket's other commits come just before it.

Ranked by consequence, deduplicated across the four reports. Each is recorded once here; local evidence and fixes are in the linked module guides.

1. **Medium/confirmed — Listener endpoint validation is absent while the runtime rebuild assumes uniqueness.** `ValidatedConfig`'s `CHECKS` list never compares listener endpoints ([validated.rs](../../crates/iron-vault-policy/src/validated.rs#L186)), so two listeners may name the same TCP address or Unix socket ([listener.rs](../../crates/iron-vault-policy/src/listener.rs#L52)). At activation, `RequestListeners::rebuild` opens each ([request_listeners.rs](../../crates/iron-vault/src/request_listeners.rs#L222)) and `remove_stale` unlinks any service-owned socket at the path ([socket_file.rs](../../crates/iron-vault/src/socket_file.rs#L201)), so the second bind removes the first live socket; the TCP case merely fails and the listener is left out. This contradicts the glossary's "listeners ... cannot conflict" ([glossary.md](../../design/glossary.md#L337)) and is the clearest policy/runtime contract mismatch in the crate. See [P1 guide](policy-01-config-and-value-objects-remediation.md).

   **Action:** Fixed (K-484 `5e8a653e`).

2. **Medium/confirmed — Wildcard provider host patterns admit public-suffix children.** `HostPattern::names_public_suffix` tests only the name after `*.` ([host_pattern.rs](../../crates/iron-vault-policy/src/provider_definition/host_pattern.rs#L50)), while `matches` accepts a child of that name ([host_pattern.rs](../../crates/iron-vault-policy/src/provider_definition/host_pattern.rs#L35)). PSL wildcard rules make `x.compute.amazonaws.com` a public suffix even though the bare parent is not, so an over-broad pattern enrolls despite the multi-tenant refusal rationale ([provider_definition.rs](../../crates/iron-vault-policy/src/provider_definition.rs#L315)). This weakens the crate's one resource-host boundary. See [P4 guide](policy-04-providers-activation-remediation.md).

   **Action:** Fixed (K-483 `fdca802a`).

3. **Medium/confirmed (cross-cutting) — Rate-limit buckets start at the config-check instant, not when Ready begins.** `RateLimiter::new` starts every bucket at the `now` it is given ([rate_limiter.rs](../../crates/iron-vault-policy/src/rate_limiter.rs#L108)), and the config check passes `Instant::now()` before the listener rebuild and snapshot publish ([config_check.rs](../../crates/iron-vault/src/config_check.rs#L454), [service_context.rs](../../crates/iron-vault/src/service_context.rs#L1070)). The reference promises buckets start empty when the service becomes Ready and that neither restart nor reload hands out a fresh burst ([configuration.md](../../book/src/reference/configuration.md#L518)); a slow check/rebuild lets a high-rate route begin serving already-refilled. Policy supplies the mechanism; the binary chooses the wrong instant. See [P2 guide](policy-02-rate-callers-tokens-remediation.md).

   **Action:** Fixed (K-485 `5c1150a7`).

4. **Low/confirmed — The final check and base-path parsing disagree with caller-path strictness.** `upstream::parse_segment` refuses only an exact `.` or `..` ([upstream.rs](../../crates/iron-vault-policy/src/upstream.rs#L221)), so `..;x` and `..%3Bx` survive in a configured base segment, and encoded `?`/`#` are likewise kept ([upstream.rs](../../crates/iron-vault-policy/src/upstream.rs#L257)). Caller segments refuse dot-segments, empty segments and encoded delimiters after decoding ([request_target.rs](../../crates/iron-vault-policy/src/request_target.rs#L360)). The final check therefore reads the assembled URL as inside the base while a `;`-stripping upstream resolves outside it. Only an approved config can introduce the pattern, which bounds severity. This is the same "two parsers, one charset" divergence family as the duplicate unreserved set below. See [P3 guide](policy-03-authorization-request-remediation.md).

   **Action:** Won't Fix.

5. **Low/confirmed — `AuthorizedRequest`'s derived `Debug` prints the caller query that the service redacts.** The request plan derives `Debug` over `query: Option<RawQuery>` ([authorization.rs](../../crates/iron-vault-policy/src/authorization.rs#L36), [request_target.rs](../../crates/iron-vault-policy/src/request_target.rs#L280)); the service redacts the same text in `RequestHead` because a query may hold caller secrets ([pipeline.rs](../../crates/iron-vault/src/pipeline.rs#L91), [secret-handling.md](../../design/secret-handling.md#L69)), and `Admitted` documents "redacted `Debug` of each part" ([pipeline.rs](../../crates/iron-vault/src/pipeline.rs#L114)). No production path logs it today, so this is a latent leak rather than a disclosure. See [P3 guide](policy-03-authorization-request-remediation.md).

   **Action:** Fixed (K-476 `a3564e4f`).

6. **Low/confirmed — The RFC 3986 unreserved set is hand-written twice.** [escape.rs](../../crates/iron-vault-policy/src/escape.rs#L13) and [slot.rs](../../crates/iron-vault-policy/src/slot.rs#L144) each hard-code the set; path parsing uses the first and `QueryParamName` the second, so a future edit can make query-name validation disagree with path-segment handling. The matching header/format constants are pinned by equality tests; these two character sets are not. See [P1 guide](policy-01-config-and-value-objects-remediation.md).

   **Action:** Won't Fix.

7. **Low/confirmed — Documentation drift is broad and shallow.** Distinct instances, grouped because they share a cause: the man page omits the non-empty method list, duplicate-pattern rule, non-empty query name and log-destination control-character rule ([iron-vault-config.5](../../packaging/linux/man/iron-vault-config.5#L163)); `config_man_page` claims to probe every key and value but never surfaces `basic`, `stdout`, `touch` or method tokens ([config_man_page.rs](../../crates/iron-vault-policy/tests/policy/config_man_page.rs#L75)); the `outgoing_request` example shows a caller target `RequestTarget::parse` refuses ([outgoing_request.rs](../../crates/iron-vault-policy/src/outgoing_request.rs#L9)); `TokenBucket`'s helper docs claim production consumers that do not exist ([token_bucket.rs](../../crates/iron-vault-policy/src/token_bucket.rs#L88)); three book passages carry a stale origin-refusal message ([configuration.md](../../book/src/reference/configuration.md#L404)); the approval-summary docs omit the command-appended accounts section ([approval_summary.rs](../../crates/iron-vault-policy/src/approval_summary.rs#L9)); the glossary has no `Configuration` entry and overstates `Validated config` ([glossary.md](../../design/glossary.md#L83)); and `design/config-approval.md` item 5 still claims a restart marker the decided design and code omit ([config-approval.md](../../design/config-approval.md#L540)). Module-level docs are consistently stronger than the derived reference. See the [P1](policy-01-config-and-value-objects-remediation.md), [P2](policy-02-rate-callers-tokens-remediation.md), [P3](policy-03-authorization-request-remediation.md) and [P4](policy-04-providers-activation-remediation.md) guides.

   **Action:** Fixed (K-505 `240d77fe`, K-484 `5e8a653e`). False Positive: the origin-refusal message in the book (P4-02) is the one `config approve` prints, since `activation_detail` in `config_check.rs` leaves out the upstream's host and port.

8. **Low/confirmed — Deny-list tests iterate their lists instead of pinning members.** `proxy-connection`, `via` and `x-real-ip` appear in no assertion, and the sanitizer tests iterate the reserved list ([reserved_headers.rs](../../crates/iron-vault-policy/src/reserved_headers.rs#L99), [sanitize.rs](../../crates/iron-vault-policy/src/outgoing_headers/sanitize.rs#L147)), so deleting any entry leaves the suite green. Combined with the man-page probe gap above, the crate's security-relevant enumerations lack exact-member tests. See [P3 guide](policy-03-authorization-request-remediation.md).

   **Action:** Won't Fix.

Preservation: the crate's central invariants — pure boundary, constant-time token comparison (`subtle::ConstantTimeEq`), both-or-neither bucket charge, destination property tests through `RequestTarget::parse` → `final_check`, and the sealed provider-definition bytes — are well evidenced and must not regress during any of the fixes above.

## 5. Assessment

`iron-vault-policy` turns an approved config and a caller's request into an authorization decision, and does so with no I/O. Across the four units the standard is consistent: value objects with private fields and fallible constructors; secret-bearing types with redacted `Debug`; deterministic `BTreeMap`/`BTreeSet` order; rejection of hostile text before decoding; and final checks re-derived from the assembled request rather than trusted from an earlier stage. DDD scores a uniform 5.00 and no unit scored below 4 on any axis; no authorization bypass, injection, panic or secret disclosure was found in reviewed scope. Tests are a real strength — known-answer token vectors, a 64-thread race, property tests from parse to final check, miswired-upstream and omitted-origin cases built to fail when a rule is weakened.

The weaknesses cluster at boundaries, not in the core logic. Three medium findings each describe validation one step too narrow for what the runtime then does: `ValidatedConfig` does not compare listener endpoints while the listener rebuild unlinks live sockets; `HostPattern` checks only the bare parent against the PSL and misses wildcard rules; and the rate limiter's clock starts at config check rather than at Ready. Two lower findings erode the secrecy posture: the caller query reaches `AuthorizedRequest`'s derived `Debug` that the service redacts elsewhere, and the upstream base-path parser is more lenient than the caller-path parser it is checked against. Documentation drift is broad but shallow, and deny-list tests iterate rather than pin.

Highest-value remediation: close the three medium boundary validations at the point of construction — reject duplicate listener endpoints in `ValidatedConfig` and test `HostPattern` against wildcard PSL rules — then move the limiter's start to the Ready transition.

## 6. Project context

Crate findings are folded into the [project report](01-project-report.md); per-finding evidence, smallest fixes, acceptance checks and preservation checks are in the four module remediation guides linked above.
