# P2 — remediation guide

## Scope

`iron-vault-policy` caller tokens (`caller_token.rs` and tests), token hashes (`token_hash.rs`), caller identification (`caller_identity.rs` and tests), route/caller rate limits (`rate_limit.rs`), the shared limiter (`rate_limiter.rs`) and the token bucket (`token_bucket.rs`), plus the rate/caller behaviour asserted by `crates/iron-vault-policy/tests/policy/`.

## Findings

### P2-01 — Rate-limit buckets start at the config-check instant, not when Ready begins

- **Severity:** medium
- **Confidence:** confirmed
- **Axis:** Design intent
- **Evidence:** [rate_limiter.rs](../../crates/iron-vault-policy/src/rate_limiter.rs#L108), [config_check.rs](../../crates/iron-vault/src/config_check.rs#L454), [service_context.rs](../../crates/iron-vault/src/service_context.rs#L1070), [configuration.md](../../book/src/reference/configuration.md#L518)
- **What happens:** `RateLimiter::new(policy, now)` sets every bucket's `updated` to the supplied `now`, and `config_check::run` supplies `Instant::now()` while the service is in Checking. The listener rebuild and the snapshot publish in `enter_ready` happen after that, so the bucket clock runs during the remainder of the check and the rebuild. `rate_limiter.rs` itself is correct; the integration chooses the start instant. The reference says "**Every bucket starts empty** each time the service becomes Ready … Neither a restart nor a reload ever hands out a fresh burst. In the example, the first request is allowed one second after the service becomes Ready".
- **Why it matters:** A slow config check or listener rebuild lets a route begin serving with tokens already accrued. For a high-rate route (for example 100 requests/s) even a check/rebuild of a few hundred milliseconds yields tokens at the first served request, and a delay of `burst / rate` seconds yields the whole burst. That contradicts the reference's stronger promise and weakens the rate-limit behaviour an operator relies on across unlock, approval, SIGHUP reload and repair. The product specification §8's "cannot replenish an allowance instantly" is narrower, but the reference's "never hands out a fresh burst" is not met.
- **Smallest fix:** Start the clock when the snapshot becomes servable. Either add `RateLimiter::restart_at(now)` that empties every route bucket and call it in `enter_ready` after `RequestListeners::rebuild` and before `serve`/`serve_writing_through`, or construct the limiter there and move it into the snapshot. If the pre-Ready refill is intended, change the reference and the specification wording to say the buckets start when the config check builds them and remove the "first request one second after Ready" example. Coordinate the change with the A10/A14 units.
- **Acceptance check:** A test that gives the limiter a deliberately late first charge (or delays delivery of an already-built snapshot) for a high-rate route shows the first request at Ready is refused while it would be admitted under the current early-start code; or the reference/design wording is updated and a policy test pins the documented start instant.

### P2-02 — `TokenBucket` public helpers are test-only with false doc claims

- **Severity:** low
- **Confidence:** confirmed
- **Axis:** Documentation
- **Evidence:** [token_bucket.rs](../../crates/iron-vault-policy/src/token_bucket.rs#L62), [token_bucket.rs](../../crates/iron-vault-policy/src/token_bucket.rs#L88), [token_bucket.rs](../../crates/iron-vault-policy/src/token_bucket.rs#L135), [rate_limiter.rs](../../crates/iron-vault-policy/src/rate_limiter.rs#L161), [lib.rs](../../crates/iron-vault-policy/src/lib.rs#L137), [status.rs](../../crates/iron-vault/src/admin/protocol/status.rs#L38)
- **What happens:** `try_take` and `level_at` are public; `level_at`'s doc says it is intended for "tests and the `status` report" and that "enforcement goes through `TokenBucket::try_take`". In fact the limiter's enforcement path is `refill_and_check` followed by `spend`, `StatusReport` has no rate or bucket field, and `try_take`, `level_at` and `as_duration` are called only from tests. `TokenBucket` is also re-exported from the crate root although no crate outside `iron-vault-policy` names it.
- **Why it matters:** A maintainer reading the docs would believe the single-bucket `try_take` path or a status consumer exists and could change the limiter to match, losing the both-or-neither property; the public surface also promises more than the crate actually supports.
- **Smallest fix:** Correct the doc comments: `try_take` is a single-bucket convenience used by tests, and enforcement is `refill_and_check`/`spend`. Make `try_take`, `level_at` and `as_duration` `pub(crate)` (or `#[cfg(test)]` where the API allows), and drop `TokenBucket` from the public re-export in `lib.rs` if no downstream crate needs it; keep `RetryAfter` public because `RateLimited::retry_after` returns it.
- **Acceptance check:** `rg -n "try_take|level_at|as_duration|TokenBucket" crates` shows no production use outside `iron-vault-policy`; `cargo test -p iron-vault-policy` passes; the `level_at`/`try_take` docs no longer claim a status or enforcement consumer.

## Preservation checks

- `TokenHash::matches` compares the 32-byte digests with `subtle::ConstantTimeEq` ([token_hash.rs](../../crates/iron-vault-policy/src/token_hash.rs#L71)); keep a byte-difference test in place.
- `sole_match` consumes every candidate without an early return, so timing does not reveal a matching caller's position ([caller_identity.rs](../../crates/iron-vault-policy/src/caller_identity.rs#L150)); the `matching_visits_every_candidate…` test must remain.
- A peer listener never reaches the sole-isolated-caller or token branches ([caller_identity.rs](../../crates/iron-vault-policy/src/caller_identity.rs#L77)); keep the tests that a token cannot rescue a peer listener and that another listener's uid is refused.
- The charge checks the route and caller buckets before spending either, so a caller-limit refusal costs the shared route bucket nothing ([rate_limiter.rs](../../crates/iron-vault-policy/src/rate_limiter.rs#L160)); the `caller_limit_refusals_cost_the_route_nothing` and `route_limit_refusals_cost_the_caller_nothing` tests must remain.
- Buckets start empty, refill continuously in integer units, cap at `burst` and treat a backwards clock as no elapsed time ([token_bucket.rs](../../crates/iron-vault-policy/src/token_bucket.rs#L46), [token_bucket.rs](../../crates/iron-vault-policy/src/token_bucket.rs#L96)); the empty-start, fractional-rate, backwards-clock and extreme-value tests must remain.
- Token generation uses `try_fill_bytes` with a `CryptoRngCore` bound, holds the raw bytes in `Zeroizing`, and reports a failed draw rather than falling back ([caller_token.rs](../../crates/iron-vault-policy/src/caller_token.rs#L71)); keep the failing-source and scripted-source tests.
- `CallerToken` stays secret-bearing: `SecretString`, redacted `Debug`, no `Clone`/`Copy`/`Display`/serde ([caller_token.rs](../../crates/iron-vault-policy/src/caller_token.rs#L37), [caller_token.rs](../../crates/iron-vault-policy/src/caller_token.rs#L150)); the compile-time assertions in `secret_types_tests` must remain.
- Parsing keeps the prefix/length/base64url/canonical-ending checks and never echoes the presented value in an error ([caller_token.rs](../../crates/iron-vault-policy/src/caller_token.rs#L100)); keep the non-canonical-ending and error-text tests, and keep `TokenHashError` free of the rejected text.
- The token hash covers the full token text including the `ivt_` prefix ([token_hash.rs](../../crates/iron-vault-policy/src/token_hash.rs#L64)); keep the known-answer test computed independently of the crate.
- The request interface still answers an unidentified caller with `401` and a constant body, and a limited caller with `429` plus `Retry-After`; that mapping lives in the A11 pipeline and must not start naming the scheme, token header, caller or route.

## Cross-references

- P1: [`ValidatedConfig`](../../crates/iron-vault-policy/src/validated.rs#L290) owns the per-caller "never looser" limit check and the shared-token-hash check; those remain the only validation of these invariants.
- A10/A14: the P2-01 start-instant fix belongs in `ServiceContext::enter_ready`/`config_check`; the current integration test uses a one-token-per-hour route, so it cannot detect the early-start refill.
- A11: the charge is deliberately after sanitizing and before credential lookup, with the malformed-framing rationale documented in `pipeline.rs`; the 429 response uses only `retry_after` and a constant body. Do not change the both-or-neither rule while moving the charge.
- Global: the workspace still carries two generations of `rand`/`rand_core`/`getrandom`; this unit uses `rand_core` 0.6.4, the same version the binary and `age` use, so it adds no new copy.
